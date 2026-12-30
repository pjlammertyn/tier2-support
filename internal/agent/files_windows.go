//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/protocol"
)

func validateNoReparsePoints(target string) error {
	clean := filepath.Clean(target)
	if clean == "" {
		return nil
	}
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	rest = strings.TrimLeft(rest, `\/`)
	cur := vol + `\`
	parts := []string{cur}
	if rest != "" {
		for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
			cur = filepath.Join(cur, seg)
			parts = append(parts, cur)
		}
	}
	for _, p := range parts {
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				continue
			}
			return fmt.Errorf("GetFileAttributes(%q): %w", p, err)
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("reparse points and symlinks are not allowed: %q", p)
		}
	}
	return nil
}

func openReadOnlyNoShareWrite(cleanPath string) (*os.File, error) {
	if err := validateNoReparsePoints(cleanPath); err != nil {
		return nil, err
	}
	ptr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("reparse points and symlinks are not allowed: %q", cleanPath)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, errors.New("target path is not a regular file")
	}
	return os.NewFile(uintptr(h), cleanPath), nil
}

func commitUploadedFile(tmpPath, destPath string, overwrite bool) error {
	if err := validateNoReparsePoints(destPath); err != nil {
		return err
	}
	srcPtr, err := windows.UTF16PtrFromString(filepath.Clean(tmpPath))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		srcPtr,
		windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("temporary upload file became a reparse point")
	}

	destUTF16, err := windows.UTF16FromString(filepath.Clean(destPath))
	if err != nil {
		return err
	}
	if len(destUTF16) > 0 {
		destUTF16 = destUTF16[:len(destUTF16)-1] // FileNameLength excludes trailing NUL
	}
	nameBytes := len(destUTF16) * 2
	// FILE_RENAME_INFO layout on 64-bit Windows:
	//   offset 0:  BOOLEAN ReplaceIfExists (+7 bytes padding)
	//   offset 8:  HANDLE RootDirectory
	//   offset 16: DWORD FileNameLength
	//   offset 20: WCHAR FileName[N]
	buf := make([]byte, 20+nameBytes)
	if overwrite {
		buf[0] = 1
	}
	*(*uint32)(unsafe.Pointer(&buf[16])) = uint32(nameBytes)
	for i, ch := range destUTF16 {
		buf[20+i*2] = byte(ch)
		buf[20+i*2+1] = byte(ch >> 8)
	}
	err = windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return os.ErrExist
		}
		return err
	}
	return nil
}

func listRootEntries() []protocol.FileEntry {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		mask = 1 << ('C' - 'A')
	}
	entries := make([]protocol.FileEntry, 0, 8)
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A' + i))
		drive := letter + `:\`
		entry := protocol.FileEntry{
			Name:  letter + `:`,
			Path:  drive,
			IsDir: true,
		}
		if info, err := os.Stat(drive); err == nil {
			entry.ModTime = info.ModTime().UTC()
		}
		entries = append(entries, entry)
	}
	return entries
}

// execFileTransferWithPAM authenticates req.Credentials via LogonUserW + TokenLinkedToken and delegates
// the file operation to an isolated `tier2-agent --file-worker` child process running under that token.
func execFileTransferWithPAM(ctx context.Context, a *Agent, stream net.Conn, req protocol.FileTransferRequest) {
	primaryToken, displayUser, err := logonElevatedPrimaryToken(req.Credentials)
	req.Credentials = nil
	if err != nil {
		code := protocol.ErrCodePAMLogonFailed
		msg := err.Error()
		var pamErr *PAMLogonError
		if errors.As(err, &pamErr) {
			code = pamErr.Code
			msg = pamErr.Message
		}
		writeFileErr(stream, code, msg)
		return
	}
	defer func() { _ = primaryToken.Close() }()
	execFileTransferWithToken(ctx, a, stream, req, primaryToken, displayUser)
}

// execFileTransferAsConsoleUser delegates user-context file operations to `--file-worker` running
// strictly under the active interactive console user's primary token (never LocalSystem).
func execFileTransferAsConsoleUser(ctx context.Context, a *Agent, stream net.Conn, req protocol.FileTransferRequest) {
	req.Credentials = nil
	primaryToken, _, displayUser, err := openActiveUserPrimaryToken()
	if err != nil {
		writeFileErr(stream, protocol.ErrCodeNoActiveSession, fmt.Sprintf("interactive console user unavailable: %v", err))
		return
	}
	defer func() { _ = primaryToken.Close() }()
	execFileTransferWithToken(ctx, a, stream, req, primaryToken, displayUser)
}

func execFileTransferWithToken(ctx context.Context, a *Agent, stream net.Conn, req protocol.FileTransferRequest, primaryToken windows.Token, displayUser string) {
	exePath, err := os.Executable()
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("resolving agent executable: %v", err))
		return
	}
	cleanExe := filepath.Clean(exePath)

	hJob, err := createKillOnCloseJob()
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("creating job object: %v", err))
		return
	}
	jobID := protocol.NewUUID()
	a.registerFileWorkerCancel(jobID, func() {
		_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
		_ = stream.Close()
	})
	defer func() {
		a.unregisterFileWorkerCancel(jobID)
		_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
		_ = windows.CloseHandle(hJob)
	}()

	var envBlock unsafe.Pointer
	rEnv, _, envErr := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if rEnv == 0 || envBlock == nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreateEnvironmentBlock: %v", envErr))
		return
	}
	defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()

	exePtr, err := windows.UTF16PtrFromString(cleanExe)
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", err.Error())
		return
	}
	cmdLineStr := buildWindowsCommandLine(cleanExe, []string{"--file-worker"})
	cmdPtr, err := windows.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", err.Error())
		return
	}

	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var inRead, inWrite, outRead, outWrite windows.Handle
	closeChild := func() {
		if inRead != 0 {
			_ = windows.CloseHandle(inRead)
			inRead = 0
		}
		if outWrite != 0 {
			_ = windows.CloseHandle(outWrite)
			outWrite = 0
		}
	}
	closeParent := func() {
		if inWrite != 0 {
			_ = windows.CloseHandle(inWrite)
			inWrite = 0
		}
		if outRead != 0 {
			_ = windows.CloseHandle(outRead)
			outRead = 0
		}
	}

	spawnPipeMu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			spawnPipeMu.Unlock()
		}
	}
	defer unlock()

	if err := windows.CreatePipe(&inRead, &inWrite, &sa, 0); err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreatePipe stdin: %v", err))
		return
	}
	if err := windows.CreatePipe(&outRead, &outWrite, &sa, 0); err != nil {
		closeChild()
		closeParent()
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreatePipe stdout: %v", err))
		return
	}
	_ = windows.SetHandleInformation(inWrite, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(outRead, windows.HANDLE_FLAG_INHERIT, 0)

	attrBuf, attrPtr, handleList, cleanupAttr, attrErr := createHandleListAttr(inRead, outWrite)
	if attrErr != nil {
		closeChild()
		closeParent()
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreateProcess attribute list: %v", attrErr))
		return
	}
	defer cleanupAttr()

	// Keep si.Desktop == nil for Session 0 PAM tokens to avoid STATUS_DLL_INIT_FAILED (0xC0000142).
	siEx := startupInfoExW{
		StartupInfo: windows.StartupInfo{
			Cb:        uint32(unsafe.Sizeof(startupInfoExW{})),
			Flags:     windows.STARTF_USESTDHANDLES,
			StdInput:  inRead,
			StdOutput: outWrite,
			StdErr:    windows.InvalidHandle,
		},
		AttributeList: attrPtr,
	}
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED | extendedStartupInfoPresent)

	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(
		primaryToken,
		exePtr,
		cmdPtr,
		nil,
		nil,
		true,
		flags,
		(*uint16)(envBlock),
		nil,
		&siEx.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(handleList)
	runtime.KeepAlive(attrBuf)
	closeChild()
	unlock()
	if err != nil {
		closeParent()
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreateProcessAsUser(--file-worker): %v", err))
		return
	}
	defer func() { _ = windows.CloseHandle(pi.Process) }()
	if okAssign, _, assignErr := procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process)); okAssign == 0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		closeParent()
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("AssignProcessToJobObject: %v", assignErr))
		return
	}
	if _, resumeErr := windows.ResumeThread(pi.Thread); resumeErr != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		closeParent()
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("ResumeThread: %v", resumeErr))
		return
	}
	_ = windows.CloseHandle(pi.Thread)

	slog.Debug("agent spawned PAM file worker", "op", req.Op, "pam_user", displayUser, "pid", pi.ProcessId)

	childIn := os.NewFile(uintptr(inWrite), "file-worker-in")
	childOut := os.NewFile(uintptr(outRead), "file-worker-out")
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
			_ = childIn.Close()
			_ = childOut.Close()
			_ = stream.Close()
		case <-watchDone:
		}
	}()
	defer func() {
		_ = childIn.Close()
		_ = childOut.Close()
	}()

	reqEnv, err := protocol.NewEnvelope("FILE_REQ", "", req)
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("marshaling file worker request: %v", err))
		return
	}
	wErr := protocol.WriteFrame(childIn, reqEnv)
	clear(reqEnv.Payload)
	if wErr != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("writing request to file worker: %v", wErr))
		return
	}

	if req.Op == protocol.FileOpUpload {
		type respRes struct {
			env protocol.Envelope
			err error
		}
		respCh := make(chan respRes, 1)
		go func() {
			env, rErr := protocol.ReadFrame(childOut)
			respCh <- respRes{env: env, err: rErr}
		}()

		copyDone := make(chan error, 1)
		go func() {
			n, cErr := io.CopyBuffer(childIn, io.LimitReader(stream, req.Size), make([]byte, 128<<10))
			if cErr == nil && n != req.Size {
				cErr = io.ErrUnexpectedEOF
			}
			_ = childIn.Close()
			copyDone <- cErr
		}()

		var res respRes
		select {
		case res = <-respCh:
			_ = childIn.Close()
			_ = stream.SetReadDeadline(time.Unix(1, 0))
			<-copyDone
		case <-copyDone:
			res = <-respCh
		}
		if res.err != nil {
			writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("reading upload response from file worker: %v", res.err))
			return
		}
		_ = protocol.WriteFrame(stream, res.env)
		_, _ = windows.WaitForSingleObject(pi.Process, 2000)
		return
	}

	_ = childIn.Close()
	respEnv, err := protocol.ReadFrame(childOut)
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("reading response from file worker: %v", err))
		return
	}
	var resp protocol.FileTransferResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("decoding response from file worker: %v", err))
		return
	}
	if err := protocol.WriteFrame(stream, respEnv); err != nil {
		return
	}
	if req.Op == protocol.FileOpDownload && resp.OK && resp.Size > 0 {
		_, _ = io.CopyN(stream, childOut, resp.Size)
	}
	_, _ = windows.WaitForSingleObject(pi.Process, 2000)
}

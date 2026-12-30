//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/protocol"
)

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
func execFileTransferWithPAM(stream net.Conn, req protocol.FileTransferRequest) {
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
	execFileTransferWithToken(stream, req, primaryToken, displayUser)
}

// execFileTransferAsConsoleUser delegates user-context file operations to `--file-worker` running
// strictly under the active interactive console user's primary token (never LocalSystem).
func execFileTransferAsConsoleUser(stream net.Conn, req protocol.FileTransferRequest) {
	req.Credentials = nil
	primaryToken, _, displayUser, err := openActiveUserPrimaryToken()
	if err != nil {
		writeFileErr(stream, protocol.ErrCodeNoActiveSession, fmt.Sprintf("interactive console user unavailable: %v", err))
		return
	}
	defer func() { _ = primaryToken.Close() }()
	execFileTransferWithToken(stream, req, primaryToken, displayUser)
}

func execFileTransferWithToken(stream net.Conn, req protocol.FileTransferRequest, primaryToken windows.Token, displayUser string) {

	exePath, err := os.Executable()
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("resolving agent executable: %v", err))
		return
	}

	hJob, err := createKillOnCloseJob()
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("creating job object: %v", err))
		return
	}
	defer func() {
		_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
		_ = windows.CloseHandle(hJob)
	}()

	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var inRead, inWrite, outRead, outWrite windows.Handle
	if err := windows.CreatePipe(&inRead, &inWrite, &sa, 0); err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreatePipe stdin: %v", err))
		return
	}
	if err := windows.CreatePipe(&outRead, &outWrite, &sa, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreatePipe stdout: %v", err))
		return
	}
	_ = windows.SetHandleInformation(inWrite, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(outRead, windows.HANDLE_FLAG_INHERIT, 0)

	cmdLineStr := buildWindowsCommandLine(exePath, []string{"--file-worker"})
	cmdPtr, err := windows.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		_ = windows.CloseHandle(outWrite)
		writeFileErr(stream, "ERR_FILE_WORKER", err.Error())
		return
	}

	// Keep si.Desktop == nil for Session 0 PAM tokens to avoid STATUS_DLL_INIT_FAILED (0xC0000142).
	si := windows.StartupInfo{
		Cb:        uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Flags:     windows.STARTF_USESTDHANDLES,
		StdInput:  inRead,
		StdOutput: outWrite,
		StdErr:    windows.InvalidHandle,
	}
	var envBlock unsafe.Pointer
	flags := uint32(windows.CREATE_NO_WINDOW)
	if rEnv, _, _ := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0); rEnv != 0 {
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
		defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()
	}

	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(
		primaryToken,
		nil,
		cmdPtr,
		nil,
		nil,
		true,
		flags,
		(*uint16)(envBlock),
		nil,
		&si,
		&pi,
	)
	_ = windows.CloseHandle(inRead)
	_ = windows.CloseHandle(outWrite)
	if err != nil {
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("CreateProcessAsUser(--file-worker): %v", err))
		return
	}
	_ = windows.CloseHandle(pi.Thread)
	defer func() { _ = windows.CloseHandle(pi.Process) }()
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))

	slog.Debug("agent spawned PAM file worker", "op", req.Op, "pam_user", displayUser, "pid", pi.ProcessId)

	childIn := os.NewFile(uintptr(inWrite), "file-worker-in")
	childOut := os.NewFile(uintptr(outRead), "file-worker-out")
	defer func() {
		_ = childIn.Close()
		_ = childOut.Close()
	}()

	reqEnv, err := protocol.NewEnvelope("FILE_REQ", "", req)
	if err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("marshaling file worker request: %v", err))
		return
	}
	if err := protocol.WriteFrame(childIn, reqEnv); err != nil {
		writeFileErr(stream, "ERR_FILE_WORKER", fmt.Sprintf("writing request to file worker: %v", err))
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

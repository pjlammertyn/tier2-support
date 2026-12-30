//go:build windows

package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/protocol"
)

var (
	termKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procCreatePseudoConsole       = termKernel32.NewProc("CreatePseudoConsole")
	procResizePseudoConsole       = termKernel32.NewProc("ResizePseudoConsole")
	procClosePseudoConsole        = termKernel32.NewProc("ClosePseudoConsole")
	procInitProcThreadAttrList    = termKernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttr      = termKernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttrList  = termKernel32.NewProc("DeleteProcThreadAttributeList")
	procCreateJobObjectW          = termKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject   = termKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject  = termKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject        = termKernel32.NewProc("TerminateJobObject")
	procGetExitCodeProcess        = termKernel32.NewProc("GetExitCodeProcess")
)

const (
	extendedStartupInfoPresent      = 0x00080000
	procThreadAttributePseudoConsole = 0x00020016
	jobObjectExtendedLimitInfoClass = 9
	jobObjectLimitKillOnJobClose    = 0x00002000
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type startupInfoExW struct {
	StartupInfo   windows.StartupInfo
	AttributeList uintptr
}

func packCoord(cols, rows int) uintptr {
	if cols < 20 {
		cols = 80
	}
	if cols > 500 {
		cols = 500
	}
	if rows < 5 {
		rows = 24
	}
	if rows > 200 {
		rows = 200
	}
	return uintptr(uint32(uint16(cols)) | (uint32(uint16(rows)) << 16))
}

func createKillOnCloseJob() (windows.Handle, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return 0, fmt.Errorf("CreateJobObjectW: %w", err)
	}
	job := windows.Handle(h)
	info := jobObjectExtendedLimitInformation{}
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, setErr := procSetInformationJobObject.Call(
		uintptr(job),
		jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("SetInformationJobObject: %w", setErr)
	}
	return job, nil
}

type managedShellProcess struct {
	ptyMu   sync.Mutex
	hPC     windows.Handle
	hJob    windows.Handle
	hProc   windows.Handle
	pid     int
	conpty  bool
	inPipe  *os.File
	outPipe *os.File
	errPipe *os.File
	user    string
	once    sync.Once
}

func (m *managedShellProcess) Resize(cols, rows int) {
	m.ptyMu.Lock()
	hPC := m.hPC
	m.ptyMu.Unlock()
	if m.conpty && hPC != 0 && procResizePseudoConsole.Find() == nil {
		_, _, _ = procResizePseudoConsole.Call(uintptr(hPC), packCoord(cols, rows))
	}
}

func (m *managedShellProcess) ClosePTY() {
	m.ptyMu.Lock()
	hPC := m.hPC
	m.hPC = 0
	m.ptyMu.Unlock()
	if hPC != 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
	}
}

func (m *managedShellProcess) Close() {
	m.once.Do(func() {
		if m.hJob != 0 {
			_, _, _ = procTerminateJobObject.Call(uintptr(m.hJob), 1)
		}
		m.ClosePTY()
		if m.inPipe != nil {
			_ = m.inPipe.Close()
		}
		if m.outPipe != nil {
			_ = m.outPipe.Close()
		}
		if m.errPipe != nil {
			_ = m.errPipe.Close()
		}
		if m.hProc != 0 {
			_, _ = windows.WaitForSingleObject(m.hProc, 1000)
			_ = windows.CloseHandle(m.hProc)
			m.hProc = 0
		}
		if m.hJob != 0 {
			_ = windows.CloseHandle(m.hJob)
			m.hJob = 0
		}
	})
}

func (m *managedShellProcess) WaitExitCode() int {
	if m.hProc == 0 {
		return 0
	}
	_, _ = windows.WaitForSingleObject(m.hProc, windows.INFINITE)
	var code uint32
	r1, _, _ := procGetExitCodeProcess.Call(uintptr(m.hProc), uintptr(unsafe.Pointer(&code)))
	if r1 != 0 {
		return int(code)
	}
	return 0
}

func resolveShellBinary(shell string, useConPTY bool) (exe string, args []string) {
	if strings.EqualFold(strings.TrimSpace(shell), protocol.TerminalShellCMD) {
		comSpec := os.Getenv("ComSpec")
		if comSpec == "" {
			comSpec = `C:\Windows\System32\cmd.exe`
		}
		return comSpec, nil
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	psPath := filepath.Clean(filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	if useConPTY {
		return psPath, []string{"-NoLogo", "-NoProfile"}
	}
	return psPath, []string{"-NoLogo", "-NoProfile", "-Command", "-"}
}

func openActiveUserPrimaryToken() (windows.Token, uint32, string, error) {
	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return 0, 0, "", ErrNoActiveConsoleSession
	}
	var userToken windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &userToken); err != nil {
		return 0, 0, "", fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer func() { _ = userToken.Close() }()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return 0, 0, "", fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	username, _ := GetActiveConsoleUser()
	if username == "" {
		username = "active-user"
	}
	return primaryToken, sessionID, username, nil
}

func spawnManagedShell(req protocol.TerminalOpenRequest) (*managedShellProcess, error) {
	var primaryToken windows.Token
	var userSessionID uint32
	var username string
	asElevated := strings.EqualFold(req.Privilege, protocol.TerminalPrivilegeElevated)
	if asElevated {
		if req.Credentials != nil {
			tok, displayUser, err := logonElevatedPrimaryToken(req.Credentials)
			if err != nil {
				return nil, err
			}
			primaryToken = tok
			username = displayUser + " (elevated)"
			defer func() { _ = primaryToken.Close() }()
		} else {
			username = `NT AUTHORITY\SYSTEM (elevated)`
		}
	} else {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		tok, sessID, u, err := openActiveUserPrimaryToken()
		if err != nil {
			return nil, fmt.Errorf("user privilege requires an active interactive desktop session: %w", err)
		}
		primaryToken = tok
		userSessionID = sessID
		username = u
		defer func() { _ = primaryToken.Close() }()
	}

	hJob, err := createKillOnCloseJob()
	if err != nil {
		return nil, err
	}

	allowConPTY := procCreatePseudoConsole.Find() == nil
	if allowConPTY && !asElevated {
		var curSessionID uint32
		if sessErr := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &curSessionID); sessErr != nil || curSessionID != userSessionID {
			allowConPTY = false
			slog.Debug("skipping ConPTY for cross-session user shell",
				"service_session", curSessionID,
				"user_session", userSessionID,
				"user", username,
			)
		}
	}

	if allowConPTY {
		exe, args := resolveShellBinary(req.Shell, true)
		cmdLine := buildWindowsCommandLine(exe, args)
		p, ptyErr := spawnWithConPTY(cmdLine, primaryToken, asElevated, hJob, username, req.Cols, req.Rows)
		if ptyErr == nil {
			return p, nil
		}
		slog.Warn("ConPTY shell spawn failed; falling back to pipes", "privilege", req.Privilege, "shell", req.Shell, "error", ptyErr)
	}

	pipeExe, pipeArgs := resolveShellBinary(req.Shell, false)
	pipeCmdLine := buildWindowsCommandLine(pipeExe, pipeArgs)
	p, pipeErr := spawnWithPipes(pipeCmdLine, primaryToken, asElevated, hJob, username)
	if pipeErr != nil {
		_ = windows.CloseHandle(hJob)
		return nil, pipeErr
	}
	return p, nil
}

func spawnWithConPTY(cmdLine string, token windows.Token, asElevated bool, hJob windows.Handle, username string, cols, rows int) (*managedShellProcess, error) {
	var inRead, inWrite windows.Handle
	var outRead, outWrite windows.Handle
	if err := windows.CreatePipe(&inRead, &inWrite, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outRead, &outWrite, nil, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		return nil, err
	}

	var hPC windows.Handle
	r1, _, ptyErr := procCreatePseudoConsole.Call(
		packCoord(cols, rows),
		uintptr(inRead),
		uintptr(outWrite),
		0,
		uintptr(unsafe.Pointer(&hPC)),
	)
	_ = windows.CloseHandle(inRead)
	_ = windows.CloseHandle(outWrite)
	if r1 != 0 || hPC == 0 {
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, fmt.Errorf("CreatePseudoConsole hr=0x%x err=%v", r1, ptyErr)
	}

	var attrSize uintptr
	_, _, _ = procInitProcThreadAttrList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if attrSize == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, fmt.Errorf("InitializeProcThreadAttributeList size=0")
	}
	attrBuf := make([]byte, attrSize)
	attrPtr := uintptr(unsafe.Pointer(&attrBuf[0]))
	ok, _, initErr := procInitProcThreadAttrList.Call(attrPtr, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if ok == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, fmt.Errorf("InitializeProcThreadAttributeList: %w", initErr)
	}
	defer func() {
		_, _, _ = procDeleteProcThreadAttrList.Call(attrPtr)
		runtime.KeepAlive(attrBuf)
	}()

	ok, _, updErr := procUpdateProcThreadAttr.Call(
		attrPtr,
		0,
		procThreadAttributePseudoConsole,
		uintptr(unsafe.Pointer(&hPC)),
		unsafe.Sizeof(hPC),
		0,
		0,
	)
	if ok == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, fmt.Errorf("UpdateProcThreadAttribute: %w", updErr)
	}

	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, err
	}

	var siEx startupInfoExW
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	siEx.AttributeList = attrPtr

	var pi windows.ProcessInformation
	var envBlock unsafe.Pointer
	flags := uint32(extendedStartupInfoPresent | windows.CREATE_NO_WINDOW)
	if token != 0 {
		if rEnv, _, _ := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(token), 0); rEnv != 0 {
			flags |= windows.CREATE_UNICODE_ENVIRONMENT
			defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()
		}
		err = windows.CreateProcessAsUser(
			token,
			nil,
			cmdPtr,
			nil,
			nil,
			false,
			flags,
			(*uint16)(envBlock),
			nil,
			&siEx.StartupInfo,
			&pi,
		)
	} else {
		err = windows.CreateProcess(
			nil,
			cmdPtr,
			nil,
			nil,
			false,
			flags,
			nil,
			nil,
			&siEx.StartupInfo,
			&pi,
		)
	}
	runtime.KeepAlive(attrBuf)
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return nil, err
	}

	_ = windows.CloseHandle(pi.Thread)
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))

	return &managedShellProcess{
		hPC:     hPC,
		hJob:    hJob,
		hProc:   pi.Process,
		pid:     int(pi.ProcessId),
		conpty:  true,
		inPipe:  os.NewFile(uintptr(inWrite), "pty-in"),
		outPipe: os.NewFile(uintptr(outRead), "pty-out"),
		user:    username,
	}, nil
}

func spawnWithPipes(cmdLine string, token windows.Token, asElevated bool, hJob windows.Handle, username string) (*managedShellProcess, error) {
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	var inRead, inWrite, outRead, outWrite, errRead, errWrite windows.Handle
	if err := windows.CreatePipe(&inRead, &inWrite, &sa, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outRead, &outWrite, &sa, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		return nil, err
	}
	if err := windows.CreatePipe(&errRead, &errWrite, &sa, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		_ = windows.CloseHandle(outWrite)
		return nil, err
	}
	_ = windows.SetHandleInformation(inWrite, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(outRead, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(errRead, windows.HANDLE_FLAG_INHERIT, 0)

	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		_ = windows.CloseHandle(outWrite)
		_ = windows.CloseHandle(errRead)
		_ = windows.CloseHandle(errWrite)
		return nil, err
	}

	si := windows.StartupInfo{
		Cb:        uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Flags:     windows.STARTF_USESTDHANDLES,
		StdInput:  inRead,
		StdOutput: outWrite,
		StdErr:    errWrite,
	}
	var pi windows.ProcessInformation
	var envBlock unsafe.Pointer
	flags := uint32(windows.CREATE_NO_WINDOW)
	if token != 0 {
		// Only assign WinSta0\Default for interactive user-session shells; Session 0 PAM tokens must keep si.Desktop == nil.
		if !asElevated {
			if desktopPtr, dErr := windows.UTF16PtrFromString(`WinSta0\Default`); dErr == nil {
				si.Desktop = desktopPtr
			}
		}
		if rEnv, _, _ := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(token), 0); rEnv != 0 {
			flags |= windows.CREATE_UNICODE_ENVIRONMENT
			defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()
		}
		err = windows.CreateProcessAsUser(token, nil, cmdPtr, nil, nil, true, flags, (*uint16)(envBlock), nil, &si, &pi)
	} else {
		err = windows.CreateProcess(nil, cmdPtr, nil, nil, true, flags, nil, nil, &si, &pi)
	}
	_ = windows.CloseHandle(inRead)
	_ = windows.CloseHandle(outWrite)
	_ = windows.CloseHandle(errWrite)
	if err != nil {
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		_ = windows.CloseHandle(errRead)
		return nil, err
	}

	_ = windows.CloseHandle(pi.Thread)
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))

	return &managedShellProcess{
		hJob:    hJob,
		hProc:   pi.Process,
		pid:     int(pi.ProcessId),
		conpty:  false,
		inPipe:  os.NewFile(uintptr(inWrite), "pipe-in"),
		outPipe: os.NewFile(uintptr(outRead), "pipe-out"),
		errPipe: os.NewFile(uintptr(errRead), "pipe-err"),
		user:    username,
	}, nil
}

func writeTermFrame(w io.Writer, mu *sync.Mutex, msgType string, payload any) error {
	env, err := protocol.NewEnvelope(msgType, "", payload)
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	return protocol.WriteFrame(w, env)
}

func (a *Agent) handleTerminalStream(parent context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()
	var writeMu sync.Mutex

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	openEnv, err := protocol.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil || openEnv.Type != protocol.MsgTermOpen {
		_ = writeTermFrame(stream, &writeMu, protocol.MsgTermError, protocol.TerminalErrorFrame{
			Code:    "ERR_BAD_OPEN",
			Message: "expected TERM_OPEN frame",
		})
		return
	}

	var req protocol.TerminalOpenRequest
	if err := openEnv.DecodePayload(&req); err != nil {
		_ = writeTermFrame(stream, &writeMu, protocol.MsgTermError, protocol.TerminalErrorFrame{
			Code:    "ERR_BAD_OPEN",
			Message: "invalid TERM_OPEN payload",
		})
		return
	}
	if !req.ExpiresAt.IsZero() && time.Now().UTC().After(req.ExpiresAt) {
		_ = writeTermFrame(stream, &writeMu, protocol.MsgTermError, protocol.TerminalErrorFrame{
			Code:    "ERR_EXPIRED",
			Message: "terminal authorization has expired",
		})
		return
	}

	shellProc, err := spawnManagedShell(req)
	if err != nil {
		slog.Warn("agent managed shell spawn failed", "terminal_id", req.TerminalID, "privilege", req.Privilege, "shell", req.Shell, "error", err)
		errCode := "ERR_SHELL_SPAWN"
		errMsg := err.Error()
		var pamErr *PAMLogonError
		if errors.As(err, &pamErr) {
			errCode = pamErr.Code
			errMsg = pamErr.Message
		}
		_ = writeTermFrame(stream, &writeMu, protocol.MsgTermError, protocol.TerminalErrorFrame{
			Code:    errCode,
			Message: errMsg,
		})
		return
	}
	defer shellProc.Close()
	slog.Info("agent managed shell started",
		"terminal_id", req.TerminalID,
		"privilege", req.Privilege,
		"shell", req.Shell,
		"user", shellProc.user,
		"pid", shellProc.pid,
		"conpty", shellProc.conpty,
	)

	termCtx, cancel := context.WithCancel(parent)
	if !req.ExpiresAt.IsZero() {
		var ttlCancel context.CancelFunc
		termCtx, ttlCancel = context.WithDeadline(parent, req.ExpiresAt)
		defer ttlCancel()
	}
	defer cancel()

	termID := req.TerminalID
	if termID == "" {
		termID = protocol.NewUUID()
	}
	a.registerTerminalCancel(termID, cancel)
	defer a.unregisterTerminalCancel(termID)

	if err := writeTermFrame(stream, &writeMu, protocol.MsgTermReady, protocol.TerminalReadyEvent{
		TerminalID: termID,
		Privilege:  req.Privilege,
		Shell:      req.Shell,
		Username:   shellProc.user,
		PID:        shellProc.pid,
		ConPTY:     shellProc.conpty,
	}); err != nil {
		return
	}

	go func() {
		<-termCtx.Done()
		shellProc.Close()
		_ = stream.Close()
	}()

	pumpOut := func(r io.Reader) {
		buf := make([]byte, 16*1024)
		for {
			n, readErr := r.Read(buf)
			if n > 0 {
				enc := base64.StdEncoding.EncodeToString(buf[:n])
				if wErr := writeTermFrame(stream, &writeMu, protocol.MsgTermOutput, protocol.TerminalDataFrame{Data: enc}); wErr != nil {
					cancel()
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	}

	var outWG sync.WaitGroup
	outWG.Add(1)
	go func() {
		defer outWG.Done()
		pumpOut(shellProc.outPipe)
	}()
	if shellProc.errPipe != nil {
		outWG.Add(1)
		go func() {
			defer outWG.Done()
			pumpOut(shellProc.errPipe)
		}()
	}

	// Read stdin / resize / close frames from Console.
	go func() {
		for {
			env, fErr := protocol.ReadFrame(stream)
			if fErr != nil {
				cancel()
				return
			}
			switch env.Type {
			case protocol.MsgTermInput:
				var df protocol.TerminalDataFrame
				if err := env.DecodePayload(&df); err == nil {
					if raw, decErr := base64.StdEncoding.DecodeString(df.Data); decErr == nil && len(raw) > 0 {
						_, _ = shellProc.inPipe.Write(raw)
					}
				}
			case protocol.MsgTermResize:
				var rf protocol.TerminalResizeFrame
				if err := env.DecodePayload(&rf); err == nil {
					shellProc.Resize(rf.Cols, rf.Rows)
				}
			case protocol.MsgTermClose:
				cancel()
				return
			}
		}
	}()

	exitCode := shellProc.WaitExitCode()
	_ = shellProc.inPipe.Close()
	// Close ConPTY handle before waiting on outPipe so Windows flushes output and signals EOF.
	shellProc.ClosePTY()
	outWG.Wait()
	slog.Info("agent managed shell exited", "terminal_id", termID, "pid", shellProc.pid, "exit_code", exitCode)
	_ = writeTermFrame(stream, &writeMu, protocol.MsgTermClose, protocol.TerminalCloseFrame{
		Reason:   "process_exited",
		ExitCode: exitCode,
	})
}

// Keep unused error import satisfied on older SDK configurations if needed.
var _ = errors.Is
var _ = json.Unmarshal

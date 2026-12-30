//go:build windows

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// ErrNoActiveConsoleSession indicates no interactive user session is attached to the physical console.
	ErrNoActiveConsoleSession = errors.New("no active console session")

	spawnPipeMu sync.Mutex

	userenvDLL               = windows.NewLazySystemDLL("userenv.dll")
	procCreateEnvBlock       = userenvDLL.NewProc("CreateEnvironmentBlock")
	procDestroyEnvBlock      = userenvDLL.NewProc("DestroyEnvironmentBlock")
	wtsapi32DLL              = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInfoW = wtsapi32DLL.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory        = wtsapi32DLL.NewProc("WTSFreeMemory")

	integrityGateMu     sync.RWMutex
	pinnedGateHashes    = map[string]binaryGateSpec{}
)

type binaryGateSpec struct {
	expectedSHA256     string
	expectedThumbprint string
}

// RegisterIntegrityGate pins expected SHA-256 and Authenticode thumbprint for an executable path
// so RunInActiveUserSession enforces binary integrity verification before spawning any process in WinSta0\Default.
func RegisterIntegrityGate(exePath, expectedSHA256, expectedThumbprint string) {
	integrityGateMu.Lock()
	defer integrityGateMu.Unlock()
	pinnedGateHashes[strings.ToLower(filepath.Clean(exePath))] = binaryGateSpec{
		expectedSHA256:     expectedSHA256,
		expectedThumbprint: expectedThumbprint,
	}
}

func checkRegisteredIntegrityGate(exePath string) error {
	integrityGateMu.RLock()
	spec, ok := pinnedGateHashes[strings.ToLower(filepath.Clean(exePath))]
	integrityGateMu.RUnlock()
	if !ok {
		return nil
	}
	return VerifyBinaryIntegrity(exePath, spec.expectedSHA256, spec.expectedThumbprint)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// RunInActiveUserSession executes exePath inside the active interactive desktop session (WinSta0\Default)
// using WTSQueryUserToken + DuplicateTokenEx + CreateEnvironmentBlock + CreateProcessAsUser (never cmd/powershell).
func RunInActiveUserSession(exePath string, args []string) (string, string, error) {
	return RunInActiveUserSessionWithInput(exePath, args, nil)
}

// RunInActiveUserSessionWithInput executes exePath inside WinSta0\Default and optionally feeds stdinData.
func RunInActiveUserSessionWithInput(exePath string, args []string, stdinData []byte) (string, string, error) {
	return runWithSpawn(exePath, func() (windows.ProcessInformation, windows.Handle, windows.Handle, error) {
		return spawnInUserSession(exePath, args, true, stdinData)
	})
}

// RunInConsoleSessionAsSystem executes exePath inside the active console session using a session-scoped
// SYSTEM primary token (fallback strictly for unattended sessions when no interactive user session is unlocked).
func RunInConsoleSessionAsSystem(exePath string, args []string) (string, string, error) {
	return RunInConsoleSessionAsSystemWithInput(exePath, args, nil)
}

// RunInConsoleSessionAsSystemWithInput executes exePath inside the active console session as SYSTEM
// and feeds stdinData via an anonymous pipe (never CLI arguments).
func RunInConsoleSessionAsSystemWithInput(exePath string, args []string, stdinData []byte) (string, string, error) {
	return runWithSpawn(exePath, func() (windows.ProcessInformation, windows.Handle, windows.Handle, error) {
		return spawnInConsoleSessionAsSystem(exePath, args, true, stdinData)
	})
}

func runWithSpawn(exePath string, spawn func() (windows.ProcessInformation, windows.Handle, windows.Handle, error)) (string, string, error) {
	if err := checkRegisteredIntegrityGate(exePath); err != nil {
		return "", "", fmt.Errorf("INTEGRITY_VIOLATION: %w", err)
	}

	pi, outRead, errRead, err := spawn()
	if err != nil {
		return "", "", err
	}
	defer func() {
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(pi.Thread)
	}()

	var stdoutBuf, stderrBuf lockedBuffer
	defer func() { clear(stdoutBuf.buf.Bytes()) }()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		f := os.NewFile(uintptr(outRead), "stdout")
		_, _ = io.Copy(&stdoutBuf, f)
		_ = f.Close()
	}()
	go func() {
		defer wg.Done()
		f := os.NewFile(uintptr(errRead), "stderr")
		_, _ = io.Copy(&stderrBuf, f)
		_ = f.Close()
	}()

	_, waitErr := windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	// Bound post-exit pipe draining in case a detached grandchild inherited stdout/stderr handles.
	wgDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(wgDone)
	}()
	drainTimer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-wgDone:
		drainTimer.Stop()
	case <-drainTimer.C:
	}

	if waitErr != nil {
		return stdoutBuf.String(), stderrBuf.String(), waitErr
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		return stdoutBuf.String(), stderrBuf.String(), err
	}
	if exitCode != 0 {
		return stdoutBuf.String(), stderrBuf.String(), fmt.Errorf("process exited with code %d", exitCode)
	}
	return stdoutBuf.String(), stderrBuf.String(), nil
}

// StartProcessInActiveUserSession spawns a long-lived UI or helper process in WinSta0\Default and returns its handle.
func StartProcessInActiveUserSession(exePath string, args []string) (windows.Handle, uint32, error) {
	return StartProcessInActiveUserSessionWithInput(exePath, args, nil)
}

// StartProcessInActiveUserSessionWithInput spawns a UI/helper process in WinSta0\Default and optionally feeds stdinData.
func StartProcessInActiveUserSessionWithInput(exePath string, args []string, stdinData []byte) (windows.Handle, uint32, error) {
	pi, _, _, err := spawnInUserSession(exePath, args, false, stdinData)
	if err != nil {
		return 0, 0, err
	}
	_ = windows.CloseHandle(pi.Thread)
	return pi.Process, pi.ProcessId, nil
}

func spawnInUserSession(exePath string, args []string, capturePipes bool, stdinData []byte) (windows.ProcessInformation, windows.Handle, windows.Handle, error) {
	var pi windows.ProcessInformation

	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return pi, 0, 0, ErrNoActiveConsoleSession
	}

	var userToken windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &userToken); err != nil {
		return pi, 0, 0, fmt.Errorf("WTSQueryUserToken(session=%d): %w", sessionID, err)
	}
	defer func() { _ = userToken.Close() }()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return pi, 0, 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer func() { _ = primaryToken.Close() }()

	return spawnWithPrimaryToken(primaryToken, exePath, args, capturePipes, stdinData)
}

func spawnInConsoleSessionAsSystem(exePath string, args []string, capturePipes bool, stdinData []byte) (windows.ProcessInformation, windows.Handle, windows.Handle, error) {
	var pi windows.ProcessInformation

	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return pi, 0, 0, ErrNoActiveConsoleSession
	}

	var selfToken windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_SESSIONID,
		&selfToken,
	); err != nil {
		return pi, 0, 0, fmt.Errorf("OpenProcessToken(self): %w", err)
	}
	defer func() { _ = selfToken.Close() }()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		selfToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return pi, 0, 0, fmt.Errorf("DuplicateTokenEx(system): %w", err)
	}
	defer func() { _ = primaryToken.Close() }()

	var curSessionID uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &curSessionID); err != nil || curSessionID != sessionID {
		if err := windows.SetTokenInformation(
			primaryToken,
			windows.TokenSessionId,
			(*byte)(unsafe.Pointer(&sessionID)),
			uint32(unsafe.Sizeof(sessionID)),
		); err != nil {
			return pi, 0, 0, fmt.Errorf("SetTokenInformation(TokenSessionId=%d): %w", sessionID, err)
		}
	}

	return spawnWithPrimaryToken(primaryToken, exePath, args, capturePipes, stdinData)
}

func spawnWithPrimaryToken(primaryToken windows.Token, exePath string, args []string, capturePipes bool, stdinData []byte) (windows.ProcessInformation, windows.Handle, windows.Handle, error) {
	var pi windows.ProcessInformation

	var envBlock unsafe.Pointer
	r1, _, envErr := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if r1 == 0 {
		return pi, 0, 0, fmt.Errorf("CreateEnvironmentBlock: %w", envErr)
	}
	defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()

	desktopPtr, err := windows.UTF16PtrFromString(`WinSta0\Default`)
	if err != nil {
		return pi, 0, 0, err
	}

	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktopPtr,
	}

	var outRead, outWrite, errRead, errWrite windows.Handle
	var inRead, inWrite windows.Handle
	inheritHandles := false
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	spawnPipeMu.Lock()
	if capturePipes {
		if err := windows.CreatePipe(&outRead, &outWrite, &sa, 0); err != nil {
			spawnPipeMu.Unlock()
			return pi, 0, 0, fmt.Errorf("CreatePipe stdout: %w", err)
		}
		if err := windows.CreatePipe(&errRead, &errWrite, &sa, 0); err != nil {
			_ = windows.CloseHandle(outRead)
			_ = windows.CloseHandle(outWrite)
			spawnPipeMu.Unlock()
			return pi, 0, 0, fmt.Errorf("CreatePipe stderr: %w", err)
		}
		_ = windows.SetHandleInformation(outRead, windows.HANDLE_FLAG_INHERIT, 0)
		_ = windows.SetHandleInformation(errRead, windows.HANDLE_FLAG_INHERIT, 0)
		si.Flags = windows.STARTF_USESTDHANDLES
		si.StdOutput = outWrite
		si.StdErr = errWrite
		inheritHandles = true
	}
	if len(stdinData) > 0 {
		if err := windows.CreatePipe(&inRead, &inWrite, &sa, 0); err != nil {
			if capturePipes {
				_ = windows.CloseHandle(outRead)
				_ = windows.CloseHandle(outWrite)
				_ = windows.CloseHandle(errRead)
				_ = windows.CloseHandle(errWrite)
			}
			spawnPipeMu.Unlock()
			return pi, 0, 0, fmt.Errorf("CreatePipe stdin: %w", err)
		}
		_ = windows.SetHandleInformation(inWrite, windows.HANDLE_FLAG_INHERIT, 0)
		si.Flags |= windows.STARTF_USESTDHANDLES
		si.StdInput = inRead
		inheritHandles = true
	}

	cmdLineStr := buildWindowsCommandLine(exePath, args)
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		if capturePipes {
			_ = windows.CloseHandle(outRead)
			_ = windows.CloseHandle(outWrite)
			_ = windows.CloseHandle(errRead)
			_ = windows.CloseHandle(errWrite)
		}
		if len(stdinData) > 0 {
			_ = windows.CloseHandle(inRead)
			_ = windows.CloseHandle(inWrite)
		}
		spawnPipeMu.Unlock()
		return pi, 0, 0, err
	}

	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW)
	err = windows.CreateProcessAsUser(
		primaryToken,
		nil,
		cmdLinePtr,
		nil,
		nil,
		inheritHandles,
		flags,
		(*uint16)(envBlock),
		nil,
		&si,
		&pi,
	)
	spawnPipeMu.Unlock()

	if capturePipes {
		_ = windows.CloseHandle(outWrite)
		_ = windows.CloseHandle(errWrite)
	}
	if len(stdinData) > 0 {
		_ = windows.CloseHandle(inRead)
	}
	if err != nil {
		if capturePipes {
			_ = windows.CloseHandle(outRead)
			_ = windows.CloseHandle(errRead)
		}
		if len(stdinData) > 0 {
			_ = windows.CloseHandle(inWrite)
		}
		return pi, 0, 0, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	if len(stdinData) > 0 {
		buf := append([]byte(nil), stdinData...)
		go func(h windows.Handle, payload []byte) {
			f := os.NewFile(uintptr(h), "stdin")
			_, _ = f.Write(payload)
			clear(payload)
			_ = f.Close()
		}(inWrite, buf)
	}
	return pi, outRead, errRead, nil
}

func buildWindowsCommandLine(exePath string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, syscall.EscapeArg(exePath))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

// GetActiveConsoleUser queries WTS for the active console session's DOMAIN\Username and session state.
func GetActiveConsoleUser() (username string, sessionState string) {
	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return "", "no_user"
	}

	user := queryWTSString(sessionID, 5)   // WTSUserName
	domain := queryWTSString(sessionID, 7) // WTSDomainName
	if user == "" {
		return "", "no_user"
	}
	full := user
	if domain != "" {
		full = domain + `\` + user
	}
	if isSessionLocked(sessionID) {
		return full, "locked"
	}
	return full, "active"
}

func queryWTSString(sessionID uint32, infoClass uint32) string {
	var buf *uint16
	var bytesReturned uint32
	r1, _, _ := procWTSQuerySessionInfoW.Call(
		0,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r1 == 0 || buf == nil {
		return ""
	}
	defer func() { _, _, _ = procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf))) }()
	return windows.UTF16PtrToString(buf)
}

const (
	wtsInfoClassConnectState    uint32 = 8
	wtsInfoClassSessionInfoEx   uint32 = 25
	wtsConnectStateDisconnected uint32 = 4
	wtsSessionStateLock         int32  = 0
	wtsSessionStateUnlock       int32  = 1
)

type wtsInfoExLevel1W struct {
	SessionId               uint32
	SessionState            uint32
	SessionFlags            int32
	WinStationName          [33]uint16
	UserName                [21]uint16
	DomainName              [18]uint16
	LogonTime               int64
	ConnectTime             int64
	DisconnectTime          int64
	LastInputTime           int64
	CurrentTime             int64
	IncomingBytes           uint32
	OutgoingBytes           uint32
	IncomingFrames          uint32
	OutgoingFrames          uint32
	IncomingCompressedBytes uint32
	OutgoingCompressedBytes uint32
}

type wtsInfoExW struct {
	Level uint32
	Data  wtsInfoExLevel1W
}

var consoleSessionLockHint atomic.Int32 // 0 = unknown, 1 = unlocked, 2 = locked

// RecordConsoleSessionChange updates the in-process console lock hint from SCM SessionChange events.
func RecordConsoleSessionChange(eventType uint32) {
	switch eventType {
	case 7: // WTS_SESSION_LOCK
		consoleSessionLockHint.Store(2)
	case 5, 8: // WTS_SESSION_LOGON, WTS_SESSION_UNLOCK
		consoleSessionLockHint.Store(1)
	case 6: // WTS_SESSION_LOGOFF
		consoleSessionLockHint.Store(0)
	}
}

func interpretWTSSessionLock(sessionFlags int32, sessionState uint32) bool {
	switch sessionFlags {
	case wtsSessionStateLock:
		return true
	case wtsSessionStateUnlock:
		return false
	default:
		return sessionState == wtsConnectStateDisconnected
	}
}

func parseWTSSessionInfoEx(raw []byte, expectedSessionID uint32) (locked bool, ok bool) {
	if len(raw) < int(unsafe.Sizeof(wtsInfoExW{})) {
		return false, false
	}
	info := (*wtsInfoExW)(unsafe.Pointer(&raw[0]))
	if info.Level != 1 || info.Data.SessionId != expectedSessionID {
		return false, false
	}
	switch info.Data.SessionFlags {
	case wtsSessionStateLock:
		return true, true
	case wtsSessionStateUnlock:
		return false, true
	default:
		return false, false
	}
}

func isSessionLocked(sessionID uint32) bool {
	var buf *byte
	var bytesReturned uint32
	r1, _, _ := procWTSQuerySessionInfoW.Call(
		0,
		uintptr(sessionID),
		uintptr(wtsInfoClassSessionInfoEx),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r1 != 0 && buf != nil {
		defer func() { _, _, _ = procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf))) }()
		if locked, ok := parseWTSSessionInfoEx(unsafe.Slice(buf, bytesReturned), sessionID); ok {
			return locked
		}
	}

	switch consoleSessionLockHint.Load() {
	case 2:
		return true
	case 1:
		return false
	}

	var stateBuf *uint32
	var stateBytes uint32
	r2, _, _ := procWTSQuerySessionInfoW.Call(
		0,
		uintptr(sessionID),
		uintptr(wtsInfoClassConnectState),
		uintptr(unsafe.Pointer(&stateBuf)),
		uintptr(unsafe.Pointer(&stateBytes)),
	)
	if r2 != 0 && stateBuf != nil {
		defer func() { _, _, _ = procWTSFreeMemory.Call(uintptr(unsafe.Pointer(stateBuf))) }()
		if stateBytes >= 4 {
			return *stateBuf == wtsConnectStateDisconnected
		}
	}
	return false
}

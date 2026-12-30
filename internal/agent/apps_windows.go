//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/protocol"
)

var (
	appUser32DLL           = windows.NewLazySystemDLL("user32.dll")
	procOpenWindowStationW = appUser32DLL.NewProc("OpenWindowStationW")
	procCloseWindowStation = appUser32DLL.NewProc("CloseWindowStation")
	procOpenDesktopW       = appUser32DLL.NewProc("OpenDesktopW")
	procCloseDesktop       = appUser32DLL.NewProc("CloseDesktop")
)

const (
	winStaReadWriteDAC uint32 = 0x00060000 // READ_CONTROL | WRITE_DAC
	winStaGUIRights    uint32 = 0x0002037F // WINSTA_ALL_ACCESS without DELETE, WRITE_DAC, WRITE_OWNER
	desktopGUIRights   uint32 = 0x000201FF // DESKTOP_ALL_ACCESS without DELETE, WRITE_DAC, WRITE_OWNER
	seGroupLogonID     uint32 = 0xC0000000 // SE_GROUP_LOGON_ID
)

type elevatedAppLaunchError struct {
	code string
	msg  string
}

func (e *elevatedAppLaunchError) Error() string {
	return fmt.Sprintf("%s: %s", e.code, e.msg)
}

type managedElevatedApp struct {
	info     protocol.ElevatedAppInfo
	logonSID string
	handleMu sync.Mutex
	hJob     windows.Handle
	hProc    windows.Handle
	cancel   context.CancelFunc
	once     sync.Once
	relOnce  sync.Once
}

func collectProcessTreePIDs(rootPID uint32) []uint32 {
	if rootPID == 0 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return []uint32{rootPID}
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	children := make(map[uint32][]uint32)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return []uint32{rootPID}
	}
	for {
		if pe.ProcessID != 0 {
			children[pe.ParentProcessID] = append(children[pe.ParentProcessID], pe.ProcessID)
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	selfPID := uint32(os.Getpid())
	visited := make(map[uint32]struct{})
	var postOrder []uint32
	var walk func(pid uint32)
	walk = func(pid uint32) {
		if pid == 0 || pid == selfPID {
			return
		}
		if _, seen := visited[pid]; seen {
			return
		}
		visited[pid] = struct{}{}
		for _, child := range children[pid] {
			walk(child)
		}
		postOrder = append(postOrder, pid)
	}
	walk(rootPID)
	return postOrder
}

func terminatePIDs(pids []uint32) {
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			continue
		}
		_ = windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(h)
	}
}

func (m *managedElevatedApp) Close() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
		m.handleMu.Lock()
		hJob := m.hJob
		hProc := m.hProc
		m.handleMu.Unlock()
		rootPID := uint32(m.info.PID)
		prePIDs := collectProcessTreePIDs(rootPID)
		if hJob != 0 {
			_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
		}
		if hProc != 0 {
			_ = windows.TerminateProcess(hProc, 1)
		}
		terminatePIDs(prePIDs)
		terminatePIDs(collectProcessTreePIDs(rootPID))
		if m.logonSID != "" {
			if selfExe, eErr := os.Executable(); eErr == nil {
				_, _, _ = RunInConsoleSessionAsSystem(selfExe, []string{"--revoke-desktop-sid", m.logonSID})
			}
		}
	})
}

func (m *managedElevatedApp) Release() {
	if m == nil {
		return
	}
	m.Close()
	m.relOnce.Do(func() {
		m.handleMu.Lock()
		hJob := m.hJob
		hProc := m.hProc
		m.hJob = 0
		m.hProc = 0
		m.handleMu.Unlock()
		if hJob != 0 {
			_ = windows.CloseHandle(hJob)
		}
		if hProc != 0 {
			_ = windows.CloseHandle(hProc)
		}
	})
}

func validateElevatedAppExecutable(exe string) (string, error) {
	trimmed := strings.TrimSpace(exe)
	if trimmed == "" {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  "executable path is required",
		}
	}
	if err := validateAgentLocalPath(trimmed); err != nil {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  err.Error(),
		}
	}
	normSlash := strings.ReplaceAll(trimmed, "/", `\`)
	cleaned := filepath.Clean(normSlash)
	if err := validateNoReparsePoints(cleaned); err != nil {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  err.Error(),
		}
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  fmt.Sprintf("executable not found (%v)", err),
		}
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  "executable path must refer to a regular file",
		}
	}
	return cleaned, nil
}

func validateElevatedAppWorkingDir(wd string) (string, error) {
	trimmed := strings.TrimSpace(wd)
	if trimmed == "" {
		return "", nil
	}
	if err := validateAgentLocalPath(trimmed); err != nil {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  fmt.Sprintf("invalid working directory: %v", err),
		}
	}
	cleaned := filepath.Clean(strings.ReplaceAll(trimmed, "/", `\`))
	if err := validateNoReparsePoints(cleaned); err != nil {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  fmt.Sprintf("invalid working directory: %v", err),
		}
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !info.IsDir() {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  "working directory does not exist or is not a directory",
		}
	}
	return cleaned, nil
}

func extractTokenLogonSID(tok windows.Token) (string, error) {
	groups, err := tok.GetTokenGroups()
	if err != nil || groups == nil {
		return "", fmt.Errorf("unable to query token groups for logon SID: %v", err)
	}
	for _, g := range groups.AllGroups() {
		if (g.Attributes&seGroupLogonID) == seGroupLogonID && g.Sid != nil {
			return g.Sid.String(), nil
		}
	}
	return "", fmt.Errorf("token has no SE_GROUP_LOGON_ID SID")
}

// RunGrantDesktopSID executes the --grant-desktop-sid <SID> helper inside the active console session.
func RunGrantDesktopSID(args []string) int {
	if len(args) < 1 {
		return 2
	}
	if err := GrantDesktopAccessToSID(args[0]); err != nil {
		slog.Warn("grant-desktop-sid failed", "sid", args[0], "error", err)
		return 1
	}
	return 0
}

// RunRevokeDesktopSID executes the --revoke-desktop-sid <SID> helper inside the active console session.
func RunRevokeDesktopSID(args []string) int {
	if len(args) < 1 {
		return 2
	}
	if err := RevokeDesktopAccessForSID(args[0]); err != nil {
		slog.Warn("revoke-desktop-sid failed", "sid", args[0], "error", err)
		return 1
	}
	return 0
}

// GrantDesktopAccessToSID adds minimal GUI WinSta0 and Default desktop DACL ACEs for a logon SID
// so a secondary PAM logon token can render GUI windows inside the active console user's session.
func GrantDesktopAccessToSID(sidStr string) error {
	return updateDesktopSIDAccess(sidStr, windows.GRANT_ACCESS)
}

// RevokeDesktopAccessForSID removes previously granted WinSta0 and Default desktop DACL ACEs for a logon SID.
func RevokeDesktopAccessForSID(sidStr string) error {
	return updateDesktopSIDAccess(sidStr, windows.REVOKE_ACCESS)
}

func updateDesktopSIDAccess(sidStr string, mode windows.ACCESS_MODE) error {
	sidStr = strings.TrimSpace(sidStr)
	if !strings.HasPrefix(sidStr, "S-1-5-5-") {
		return fmt.Errorf("refusing desktop ACL update for non-logon SID %q", sidStr)
	}
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return fmt.Errorf("StringToSid(%q): %w", sidStr, err)
	}

	winstaName, err := windows.UTF16PtrFromString("WinSta0")
	if err != nil {
		return err
	}
	hWinSta, _, wErr := procOpenWindowStationW.Call(
		uintptr(unsafe.Pointer(winstaName)),
		0,
		uintptr(winStaReadWriteDAC),
	)
	if hWinSta == 0 {
		return fmt.Errorf("OpenWindowStationW(WinSta0): %w", wErr)
	}
	defer func() { _, _, _ = procCloseWindowStation.Call(hWinSta) }()

	winstaEntries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.ACCESS_MASK(winStaGUIRights),
			AccessMode:        mode,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
		{
			AccessPermissions: windows.ACCESS_MASK(desktopGUIRights),
			AccessMode:        mode,
			Inheritance:       windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE | windows.INHERIT_ONLY_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
	}
	if err := addWindowObjectACE(windows.Handle(hWinSta), sid, winstaEntries); err != nil {
		return fmt.Errorf("updating WinSta0 DACL: %w", err)
	}

	deskName, err := windows.UTF16PtrFromString("Default")
	if err != nil {
		return err
	}
	hDesk, _, dErr := procOpenDesktopW.Call(
		uintptr(unsafe.Pointer(deskName)),
		0,
		0,
		uintptr(winStaReadWriteDAC),
	)
	if hDesk == 0 {
		return fmt.Errorf("OpenDesktopW(Default): %w", dErr)
	}
	defer func() { _, _, _ = procCloseDesktop.Call(hDesk) }()

	if err := addWindowObjectACE(windows.Handle(hDesk), sid, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.ACCESS_MASK(desktopGUIRights),
			AccessMode:        mode,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
	}); err != nil {
		return fmt.Errorf("updating Default desktop DACL: %w", err)
	}
	return nil
}

func addWindowObjectACE(obj windows.Handle, _ *windows.SID, entries []windows.EXPLICIT_ACCESS) error {
	sd, err := windows.GetSecurityInfo(
		obj,
		windows.SE_WINDOW_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	oldDACL, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return err
	}
	newDACL, err := windows.ACLFromEntries(entries, oldDACL)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		obj,
		windows.SE_WINDOW_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
		nil,
		nil,
		newDACL,
		nil,
	)
}

func duplicateSelfPrimaryToken() (windows.Token, error) {
	var selfToken windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_SESSIONID,
		&selfToken,
	); err != nil {
		return 0, fmt.Errorf("OpenProcessToken(self): %w", err)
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
		return 0, fmt.Errorf("DuplicateTokenEx(system): %w", err)
	}
	return primaryToken, nil
}

func spawnElevatedGUIApp(req protocol.ElevatedAppRequest) (*managedElevatedApp, error) {
	exePath, err := validateElevatedAppExecutable(req.Executable)
	if err != nil {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		return nil, err
	}

	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		return nil, &elevatedAppLaunchError{
			code: protocol.ErrCodeNoActiveSession,
			msg:  "no active console user session is present for elevated GUI launch",
		}
	}
	consoleUser, consoleState := GetActiveConsoleUser()
	if consoleUser == "" || consoleState == "no_user" {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		return nil, &elevatedAppLaunchError{
			code: protocol.ErrCodeNoActiveSession,
			msg:  "no logged-in user desktop session is available",
		}
	}
	if consoleState == "locked" {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		return nil, &elevatedAppLaunchError{
			code: protocol.ErrCodeSessionLocked,
			msg:  "endpoint desktop is locked; unlock the console before launching elevated GUI tools",
		}
	}

	if req.Credentials == nil {
		return nil, &elevatedAppLaunchError{
			code: protocol.ErrCodePAMCredentialsRequired,
			msg:  "explicit PAM administrator credentials are required to launch elevated GUI applications",
		}
	}
	cleanWD, err := validateElevatedAppWorkingDir(req.WorkingDir)
	if err != nil {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		return nil, err
	}

	primaryToken, displayUser, err := logonElevatedPrimaryToken(req.Credentials)
	if err != nil {
		return nil, err
	}
	defer func() { _ = primaryToken.Close() }()

	logonSID, sErr := extractTokenLogonSID(primaryToken)
	if sErr != nil {
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("failed extracting PAM logon SID: %v", sErr),
		}
	}
	if selfExe, eErr := os.Executable(); eErr == nil {
		if _, stderr, gErr := RunInConsoleSessionAsSystem(selfExe, []string{"--grant-desktop-sid", logonSID}); gErr != nil {
			return nil, &elevatedAppLaunchError{
				code: "ERR_APP_LAUNCH",
				msg:  fmt.Sprintf("desktop DACL grant failed (%s): %v", strings.TrimSpace(stderr), gErr),
			}
		}
	} else {
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("resolving agent executable: %v", eErr),
		}
	}
	revokeOnErr := true
	defer func() {
		if revokeOnErr {
			if selfExe, eErr := os.Executable(); eErr == nil {
				_, _, _ = RunInConsoleSessionAsSystem(selfExe, []string{"--revoke-desktop-sid", logonSID})
			}
		}
	}()

	var curSessionID uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &curSessionID); err != nil || curSessionID != sessionID {
		if err := windows.SetTokenInformation(
			primaryToken,
			windows.TokenSessionId,
			(*byte)(unsafe.Pointer(&sessionID)),
			uint32(unsafe.Sizeof(sessionID)),
		); err != nil {
			return nil, &elevatedAppLaunchError{
				code: "ERR_APP_LAUNCH",
				msg:  fmt.Sprintf("SetTokenInformation(TokenSessionId=%d): %v", sessionID, err),
			}
		}
	}

	hJob, err := createKillOnCloseJob()
	if err != nil {
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  err.Error(),
		}
	}

	var envBlock unsafe.Pointer
	rEnv, _, envErr := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if rEnv == 0 || envBlock == nil {
		_ = windows.CloseHandle(hJob)
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("CreateEnvironmentBlock: %v", envErr),
		}
	}
	defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()
	flags := uint32(windows.CREATE_NEW_CONSOLE | windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)

	desktopPtr, err := windows.UTF16PtrFromString(`WinSta0\Default`)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}
	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktopPtr,
	}

	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}
	cmdLine := buildWindowsCommandLine(exePath, req.Args)
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}

	var workDirPtr *uint16
	if cleanWD != "" {
		p, pErr := windows.UTF16PtrFromString(cleanWD)
		if pErr != nil {
			_ = windows.CloseHandle(hJob)
			return nil, pErr
		}
		workDirPtr = p
	}

	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		primaryToken,
		exePtr,
		cmdPtr,
		nil,
		nil,
		false,
		flags,
		(*uint16)(envBlock),
		workDirPtr,
		&si,
		&pi,
	); err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("CreateProcessAsUser(%s): %v", exePath, err),
		}
	}
	r1, _, assignErr := procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))
	if r1 == 0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("AssignProcessToJobObject(%s): %v", exePath, assignErr),
		}
	}
	if _, resumeErr := windows.ResumeThread(pi.Thread); resumeErr != nil {
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		return nil, &elevatedAppLaunchError{
			code: "ERR_APP_LAUNCH",
			msg:  fmt.Sprintf("ResumeThread(%s): %v", exePath, resumeErr),
		}
	}
	_ = windows.CloseHandle(pi.Thread)
	revokeOnErr = false

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = protocol.NewUUID()
	}

	return &managedElevatedApp{
		info: protocol.ElevatedAppInfo{
			AppID:      appID,
			Preset:     req.Preset,
			Executable: exePath,
			Args:       append([]string(nil), req.Args...),
			Username:   displayUser,
			Actor:      req.Actor,
			TicketRef:  req.TicketRef,
			PID:        int(pi.ProcessId),
			StartedAt:  time.Now().UTC(),
			ExpiresAt:  req.ExpiresAt,
		},
		logonSID: logonSID,
		hJob:     hJob,
		hProc:    pi.Process,
	}, nil
}

func writeElevatedAppResp(w *net.Conn, resp protocol.ElevatedAppResponse) {
	if w == nil {
		return
	}
	env, err := protocol.NewEnvelope("APP_RESP", "", resp)
	if err != nil {
		return
	}
	_ = protocol.WriteFrame(*w, env)
}

func (a *Agent) registerElevatedApp(app *managedElevatedApp) {
	a.mu.Lock()
	if a.activeElevatedApps == nil {
		a.activeElevatedApps = make(map[string]*managedElevatedApp)
	}
	a.activeElevatedApps[app.info.AppID] = app
	a.mu.Unlock()
}

func (a *Agent) unregisterElevatedApp(appID string) *managedElevatedApp {
	a.mu.Lock()
	app := a.activeElevatedApps[appID]
	delete(a.activeElevatedApps, appID)
	a.mu.Unlock()
	return app
}

func (a *Agent) listElevatedApps() []protocol.ElevatedAppInfo {
	a.mu.Lock()
	out := make([]protocol.ElevatedAppInfo, 0, len(a.activeElevatedApps))
	for _, app := range a.activeElevatedApps {
		out = append(out, app.info)
	}
	a.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

func (a *Agent) killAllElevatedApps() int {
	a.mu.Lock()
	apps := make([]*managedElevatedApp, 0, len(a.activeElevatedApps))
	for _, app := range a.activeElevatedApps {
		apps = append(apps, app)
	}
	a.activeElevatedApps = nil
	a.mu.Unlock()
	for _, app := range apps {
		app.Close()
	}
	return len(apps)
}

func (a *Agent) handleElevatedAppStream(_ context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	env, err := protocol.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	defer clear(env.Payload)
	if err != nil {
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "failed reading elevated app request header",
		})
		return
	}

	var req protocol.ElevatedAppRequest
	err = env.DecodePayload(&req)
	clear(env.Payload)
	if err != nil {
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "invalid elevated app request payload",
		})
		return
	}
	defer func() {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
	}()

	switch req.Op {
	case protocol.ElevatedAppOpList:
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:   true,
			Apps: a.listElevatedApps(),
		})

	case protocol.ElevatedAppOpStop:
		if strings.TrimSpace(req.AppID) != "" {
			app := a.unregisterElevatedApp(strings.TrimSpace(req.AppID))
			if app == nil {
				writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
					OK:    false,
					Code:  "ERR_NOT_FOUND",
					Error: "elevated app process not found or already exited",
				})
				return
			}
			app.Close()
			writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
				OK:      true,
				Stopped: 1,
			})
			return
		}
		stopped := a.killAllElevatedApps()
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:      true,
			Stopped: stopped,
		})

	case protocol.ElevatedAppOpLaunch:
		hasActiveSession := a.hasActiveSession()
		promptOpen := a.isUnattendedPromptOpen()
		hasConnectedViewer := a.relay != nil && a.relay.HasActiveViewer()
		if !hasActiveSession || promptOpen || !hasConnectedViewer {
			if req.Credentials != nil {
				req.Credentials.Password = ""
			}
			writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
				OK:    false,
				Code:  protocol.ErrCodeActiveSupportSessionRequired,
				Error: "an approved and connected support session is required on this endpoint to launch elevated apps",
			})
			return
		}
		if !req.ExpiresAt.IsZero() && time.Now().UTC().After(req.ExpiresAt) {
			if req.Credentials != nil {
				req.Credentials.Password = ""
			}
			writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
				OK:    false,
				Code:  "ERR_EXPIRED",
				Error: "elevated app launch authorization has expired",
			})
			return
		}
		app, err := spawnElevatedGUIApp(req)
		if err != nil {
			code := "ERR_APP_LAUNCH"
			msg := err.Error()
			var pamErr *PAMLogonError
			var launchErr *elevatedAppLaunchError
			if errors.As(err, &pamErr) {
				code = pamErr.Code
				msg = pamErr.Message
			} else if errors.As(err, &launchErr) {
				code = launchErr.code
				msg = launchErr.msg
			}
			writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
				OK:    false,
				Code:  code,
				Error: msg,
			})
			return
		}

		ctx, cancel := context.WithCancel(context.Background())
		if !req.ExpiresAt.IsZero() {
			var ttlCancel context.CancelFunc
			ctx, ttlCancel = context.WithDeadline(context.Background(), req.ExpiresAt)
			app.cancel = func() {
				ttlCancel()
				cancel()
			}
		} else {
			app.cancel = cancel
		}

		a.registerElevatedApp(app)
		slog.Info("agent launched elevated GUI app",
			"app_id", app.info.AppID,
			"executable", app.info.Executable,
			"pid", app.info.PID,
			"user", app.info.Username,
			"actor", app.info.Actor,
			"ticket", app.info.TicketRef,
		)

		// Supervise process exit and hard TTL expiry in the background.
		go func(m *managedElevatedApp, watchCtx context.Context) {
			m.handleMu.Lock()
			hProc := m.hProc
			m.handleMu.Unlock()
			procExited := make(chan struct{})
			go func() {
				if hProc != 0 {
					_, _ = windows.WaitForSingleObject(hProc, windows.INFINITE)
				}
				close(procExited)
			}()
			select {
			case <-procExited:
			case <-watchCtx.Done():
			}
			a.unregisterElevatedApp(m.info.AppID)
			m.Close()
			<-procExited
			m.Release()
			a.recordSessionActivityEnd()
		}(app, ctx)

		infoCopy := app.info
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:  true,
			App: &infoCopy,
		})

	default:
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:    false,
			Code:  "ERR_UNSUPPORTED_OP",
			Error: fmt.Sprintf("unknown elevated app operation %q", req.Op),
		})
	}
}

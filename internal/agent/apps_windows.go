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
	winStaAllAccess    uint32 = 0x000F037F // WINSTA_ALL_ACCESS
	desktopAllAccess   uint32 = 0x000F01FF // DESKTOP_ALL_ACCESS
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
	info   protocol.ElevatedAppInfo
	hJob   windows.Handle
	hProc  windows.Handle
	cancel context.CancelFunc
	once   sync.Once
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
		rootPID := uint32(m.info.PID)
		prePIDs := collectProcessTreePIDs(rootPID)
		if m.hJob != 0 {
			_, _, _ = procTerminateJobObject.Call(uintptr(m.hJob), 1)
			_ = windows.CloseHandle(m.hJob)
			m.hJob = 0
		}
		terminatePIDs(prePIDs)
		terminatePIDs(collectProcessTreePIDs(rootPID))
		if m.hProc != 0 {
			_ = windows.CloseHandle(m.hProc)
			m.hProc = 0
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
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  "UNC network executable paths are prohibited",
		}
	}
	if len(trimmed) < 3 || !isASCIIAlpha(trimmed[0]) || trimmed[1] != ':' || (trimmed[2] != '\\' && trimmed[2] != '/') {
		return "", &elevatedAppLaunchError{
			code: protocol.ErrCodeInvalidExecutable,
			msg:  "executable must be an absolute Windows drive path (e.g. C:\\Windows\\System32\\mmc.exe)",
		}
	}
	normSlash := strings.ReplaceAll(trimmed, "/", `\`)
	for _, seg := range strings.Split(normSlash, `\`) {
		if seg == ".." {
			return "", &elevatedAppLaunchError{
				code: protocol.ErrCodeInvalidExecutable,
				msg:  "executable path must not contain '..' traversal segments",
			}
		}
	}
	cleaned := filepath.Clean(normSlash)
	info, err := os.Stat(cleaned)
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

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func extractTokenLogonOrUserSID(tok windows.Token) (string, error) {
	if groups, err := tok.GetTokenGroups(); err == nil && groups != nil {
		for _, g := range groups.AllGroups() {
			if (g.Attributes&seGroupLogonID) == seGroupLogonID && g.Sid != nil {
				return g.Sid.String(), nil
			}
		}
	}
	if usr, err := tok.GetTokenUser(); err == nil && usr != nil && usr.User.Sid != nil {
		return usr.User.Sid.String(), nil
	}
	return "", fmt.Errorf("unable to extract token logon or user SID")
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

// GrantDesktopAccessToSID adds explicit WinSta0 and Default desktop DACL ACEs for sidStr so a
// secondary PAM logon token can render GUI windows inside the active console user's session.
func GrantDesktopAccessToSID(sidStr string) error {
	sidStr = strings.TrimSpace(sidStr)
	if !strings.HasPrefix(sidStr, "S-1-") {
		return fmt.Errorf("invalid SID %q", sidStr)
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

	if err := addWindowObjectACE(windows.Handle(hWinSta), sid, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.ACCESS_MASK(winStaAllAccess),
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
		{
			AccessPermissions: windows.ACCESS_MASK(windows.GENERIC_ALL),
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE | windows.INHERIT_ONLY_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
	}); err != nil {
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
			AccessPermissions: windows.ACCESS_MASK(desktopAllAccess),
			AccessMode:        windows.GRANT_ACCESS,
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

	var primaryToken windows.Token
	var displayUser string
	if req.Credentials != nil {
		tok, u, err := logonElevatedPrimaryToken(req.Credentials)
		if err != nil {
			return nil, err
		}
		primaryToken = tok
		displayUser = u
	} else {
		tok, err := duplicateSelfPrimaryToken()
		if err != nil {
			return nil, &elevatedAppLaunchError{
				code: "ERR_APP_LAUNCH",
				msg:  err.Error(),
			}
		}
		primaryToken = tok
		displayUser = `NT AUTHORITY\SYSTEM`
	}
	defer func() { _ = primaryToken.Close() }()

	if req.Credentials != nil {
		if sidStr, sErr := extractTokenLogonOrUserSID(primaryToken); sErr == nil && sidStr != "" {
			if selfExe, eErr := os.Executable(); eErr == nil {
				if _, stderr, gErr := RunInConsoleSessionAsSystem(selfExe, []string{"--grant-desktop-sid", sidStr}); gErr != nil {
					slog.Warn("desktop DACL grant helper failed (continuing launch)", "sid", sidStr, "stderr", strings.TrimSpace(stderr), "error", gErr)
				}
			}
		}
	}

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
	flags := uint32(windows.CREATE_NEW_CONSOLE | windows.CREATE_SUSPENDED)
	if rEnv, _, _ := procCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0); rEnv != 0 {
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
		defer func() { _, _, _ = procDestroyEnvBlock.Call(uintptr(envBlock)) }()
	}

	desktopPtr, err := windows.UTF16PtrFromString(`WinSta0\Default`)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}
	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktopPtr,
	}

	cmdLine := buildWindowsCommandLine(exePath, req.Args)
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		_ = windows.CloseHandle(hJob)
		return nil, err
	}

	var workDirPtr *uint16
	if wd := strings.TrimSpace(req.WorkingDir); wd != "" {
		cleanWD := filepath.Clean(wd)
		if info, stErr := os.Stat(cleanWD); stErr == nil && info.IsDir() {
			if p, pErr := windows.UTF16PtrFromString(cleanWD); pErr == nil {
				workDirPtr = p
			}
		}
	}

	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		primaryToken,
		nil,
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
		slog.Warn("AssignProcessToJobObject failed for elevated app", "exe", exePath, "pid", pi.ProcessId, "error", assignErr)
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
		hJob:  hJob,
		hProc: pi.Process,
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
	if err != nil {
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "failed reading elevated app request header",
		})
		return
	}

	var req protocol.ElevatedAppRequest
	if err := env.DecodePayload(&req); err != nil {
		writeElevatedAppResp(&stream, protocol.ElevatedAppResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "invalid elevated app request payload",
		})
		return
	}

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
		a.mu.Lock()
		hasActiveSession := a.activeSession != nil
		a.mu.Unlock()
		hasConnectedViewer := a.relay != nil && a.relay.HasActiveViewer()
		if !hasActiveSession || !hasConnectedViewer {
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
			procExited := make(chan struct{})
			go func() {
				if m.hProc != 0 {
					_, _ = windows.WaitForSingleObject(m.hProc, windows.INFINITE)
				}
				close(procExited)
			}()
			select {
			case <-procExited:
			case <-watchCtx.Done():
			}
			a.unregisterElevatedApp(m.info.AppID)
			m.Close()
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

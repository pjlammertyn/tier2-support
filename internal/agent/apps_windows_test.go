//go:build windows

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func TestValidateElevatedAppExecutable(t *testing.T) {
	dir := t.TempDir()
	validExe := filepath.Join(dir, "tool.exe")
	if err := os.WriteFile(validExe, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("write dummy exe: %v", err)
	}

	got, err := validateElevatedAppExecutable(validExe)
	if err != nil {
		t.Fatalf("expected valid executable, got err: %v", err)
	}
	if got != filepath.Clean(validExe) {
		t.Fatalf("got %q, want %q", got, filepath.Clean(validExe))
	}

	badCases := []struct {
		name string
		path string
	}{
		{"empty", "   "},
		{"unc_backslash", `\\fileserver\share\tool.exe`},
		{"unc_slash", `//fileserver/share/tool.exe`},
		{"relative", `System32\cmd.exe`},
		{"traversal", dir + `\..\` + filepath.Base(dir) + `\tool.exe`},
		{"directory", dir},
		{"missing", filepath.Join(dir, "missing.exe")},
	}
	for _, tc := range badCases {
		_, err := validateElevatedAppExecutable(tc.path)
		if err == nil {
			t.Errorf("%s (%q): expected validation error", tc.name, tc.path)
			continue
		}
		var launchErr *elevatedAppLaunchError
		if !errors.As(err, &launchErr) || launchErr.code != protocol.ErrCodeInvalidExecutable {
			t.Errorf("%s: expected ERR_INVALID_EXECUTABLE, got %v", tc.name, err)
		}
	}
}

func TestHandleElevatedAppStream_RequiresActiveSupportSession(t *testing.T) {
	ag := NewAgent(config.DefaultAgentConfig(), "", "dev", &mockPlatform{})
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.handleElevatedAppStream(context.Background(), c2)
	}()

	creds := &protocol.PAMCredentials{
		Domain:   "CORP",
		Username: "t2-adm1",
		Password: "AppSecret!99",
	}
	env, err := protocol.NewEnvelope("APP_REQ", "", protocol.ElevatedAppRequest{
		Op:          protocol.ElevatedAppOpLaunch,
		AppID:       "app-1",
		Executable:  `C:\Windows\System32\cmd.exe`,
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		Credentials: creds,
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	if err := protocol.WriteFrame(c1, env); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	respEnv, err := protocol.ReadFrame(c1)
	_ = c1.Close()
	<-done
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var resp protocol.ElevatedAppResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if resp.OK || resp.Code != protocol.ErrCodeActiveSupportSessionRequired {
		t.Fatalf("expected ERR_ACTIVE_SESSION_REQUIRED, got %+v", resp)
	}

	// Active session without a connected viewer must also be rejected.
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{id: "sess-unconnected"}
	ag.mu.Unlock()
	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		ag.handleElevatedAppStream(context.Background(), c4)
	}()
	if err := protocol.WriteFrame(c3, env); err != nil {
		t.Fatalf("WriteFrame(2): %v", err)
	}
	respEnv2, err := protocol.ReadFrame(c3)
	_ = c3.Close()
	<-done2
	if err != nil {
		t.Fatalf("ReadFrame(2): %v", err)
	}
	var resp2 protocol.ElevatedAppResponse
	if err := respEnv2.DecodePayload(&resp2); err != nil {
		t.Fatalf("DecodePayload(2): %v", err)
	}
	if resp2.OK || resp2.Code != protocol.ErrCodeActiveSupportSessionRequired {
		t.Fatalf("expected ERR_ACTIVE_SESSION_REQUIRED without connected viewer, got %+v", resp2)
	}
}

func isProcessAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	rc, _ := windows.WaitForSingleObject(h, 0)
	return rc == uint32(windows.WAIT_TIMEOUT)
}

func TestManagedElevatedAppCloseKillsChildProcesses(t *testing.T) {
	hJob, err := createKillOnCloseJob()
	if err != nil {
		t.Fatalf("createKillOnCloseJob: %v", err)
	}
	cmdPath := `C:\Windows\System32\cmd.exe`
	if _, err := os.Stat(cmdPath); err != nil {
		_ = windows.CloseHandle(hJob)
		t.Skip("cmd.exe unavailable")
	}

	cmdLine, _ := windows.UTF16PtrFromString(`"C:\Windows\System32\cmd.exe" /c ping -n 60 127.0.0.1 > NUL`)
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdLine, nil, nil, false, windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW, nil, nil, &si, &pi); err != nil {
		_ = windows.CloseHandle(hJob)
		t.Fatalf("CreateProcess: %v", err)
	}
	if r1, _, assignErr := procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process)); r1 == 0 {
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		t.Fatalf("AssignProcessToJobObject: %v", assignErr)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(hJob)
		t.Fatalf("ResumeThread: %v", err)
	}
	_ = windows.CloseHandle(pi.Thread)

	parentPID := pi.ProcessId
	app := &managedElevatedApp{
		info:  protocol.ElevatedAppInfo{AppID: "test-tree", PID: int(parentPID)},
		hJob:  hJob,
		hProc: pi.Process,
	}
	t.Cleanup(func() { app.Close() })

	var tree []uint32
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tree = collectProcessTreePIDs(parentPID)
		if len(tree) >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(tree) < 2 {
		t.Fatalf("expected parent + child process in tree, got %v", tree)
	}

	app.Close()

	exitDeadline := time.Now().Add(3 * time.Second)
	for _, pid := range tree {
		for isProcessAlive(pid) {
			if time.Now().After(exitDeadline) {
				t.Fatalf("process %d in elevated app tree was not terminated on Close()", pid)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}

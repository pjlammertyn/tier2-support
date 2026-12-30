//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"tier2-support/internal/protocol"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	uacKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	uacUser32                       = windows.NewLazySystemDLL("user32.dll")
	procCreateNamedPipeW            = uacKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe            = uacKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe         = uacKernel32.NewProc("DisconnectNamedPipe")
	procGetNamedPipeClientProcessId = uacKernel32.NewProc("GetNamedPipeClientProcessId")
	procFlushFileBuffers            = uacKernel32.NewProc("FlushFileBuffers")

	procOpenInputDesktop         = uacUser32.NewProc("OpenInputDesktop")
	procSetThreadDesktop         = uacUser32.NewProc("SetThreadDesktop")
	procGetThreadDesktop         = uacUser32.NewProc("GetThreadDesktop")
	procGetUserObjectInformation = uacUser32.NewProc("GetUserObjectInformationW")
	procGetForegroundWindow      = uacUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessId = uacUser32.NewProc("GetWindowThreadProcessId")
	procSendInput                = uacUser32.NewProc("SendInput")
	procGetAsyncKeyState         = uacUser32.NewProc("GetAsyncKeyState")
)

const (
	winInputKeyboard uint32 = 1
	keyeventfKeyUp   uint32 = 0x0002
	keyeventfUnicode uint32 = 0x0004
	uoiName          uint32 = 2

	vkBack     uint16 = 0x08
	vkTab      uint16 = 0x09
	vkShift    uint16 = 0x10
	vkControl  uint16 = 0x11
	vkMenu     uint16 = 0x12
	vkLShift   uint16 = 0xA0
	vkRShift   uint16 = 0xA1
	vkLControl uint16 = 0xA2
	vkRControl uint16 = 0xA3
	vkLMenu    uint16 = 0xA4
	vkRMenu    uint16 = 0xA5
	vkKeyA     uint16 = 0x41
)

type winKeybdInput struct {
	wVk         uint16
	wScan       uint16
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
}

type winInput struct {
	inputType uint32
	ki        winKeybdInput
	_         [8]byte // pad union to sizeof(MOUSEINPUT) so sizeof(winInput) == 40 on 64-bit / 28 on 32-bit
}

const (
	uacPipeAccessDuplex          uint32 = 0x00000003 | windows.FILE_FLAG_OVERLAPPED
	uacPipeTypeMessageMode       uint32 = 0x00000004 | 0x00000002 | 0x00000000 | 0x00000008 // PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
	uacPipeMaxInstances          uint32 = 4
	uacPipeBufferSize            uint32 = 4096
	uacCredProviderRegKey               = `SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\` + UACCredProviderCLSID
	uacCLSIDRegKey                      = `SOFTWARE\Classes\CLSID\` + UACCredProviderCLSID
	uacInprocServerRegKey               = uacCLSIDRegKey + `\InprocServer32`
)

// StartUACPipeServer serves the SYSTEM-only Named Pipe consumed by Tier2CredProvider.dll on WinSta0\Winlogon.
func (a *Agent) StartUACPipeServer(ctx context.Context) {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)")
	if err != nil {
		slog.Warn("UAC broker failed building SYSTEM-only SDDL", "error", err)
		return
	}
	pipeNamePtr, err := windows.UTF16PtrFromString(UACPipeName)
	if err != nil {
		return
	}

	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	broker := a.getUACBroker()
	slog.Info("UAC Secure-Desktop Named Pipe broker starting", "pipe", UACPipeName)

	const fileFlagFirstPipeInstance uint32 = 0x00080000
	firstInstance := true

	for {
		if ctx.Err() != nil {
			return
		}
		accessFlags := uacPipeAccessDuplex
		if firstInstance {
			accessFlags |= fileFlagFirstPipeInstance
			firstInstance = false
		}

		hPipeRaw, _, createErr := procCreateNamedPipeW.Call(
			uintptr(unsafe.Pointer(pipeNamePtr)),
			uintptr(accessFlags),
			uintptr(uacPipeTypeMessageMode),
			uintptr(uacPipeMaxInstances),
			uintptr(uacPipeBufferSize),
			uintptr(uacPipeBufferSize),
			0,
			uintptr(unsafe.Pointer(&sa)),
		)
		runtime.KeepAlive(sd)

		hPipe := windows.Handle(hPipeRaw)
		if hPipe == windows.InvalidHandle || hPipe == 0 {
			var errno syscall.Errno
			if errors.As(createErr, &errno) && errno == windows.ERROR_ACCESS_DENIED {
				slog.Debug("UAC Named Pipe server skipped (insufficient privilege outside SCM)", "error", createErr)
				return
			}
			slog.Warn("UAC CreateNamedPipeW failed", "error", createErr)
			return
		}

		connected, waitErr := waitNamedPipeClient(ctx, hPipe)
		if waitErr != nil || !connected {
			_ = windows.CloseHandle(hPipe)
			if ctx.Err() != nil {
				return
			}
			continue
		}

		// Handle each pipe client sequentially/quickly and immediately close instance.
		trusted := isTrustedUACCredentialClient(hPipe)
		if !trusted {
			slog.Warn("rejected untrusted client on UAC Named Pipe broker")
		}
		f := os.NewFile(uintptr(hPipe), "uac-pipe")
		broker.HandleT2CPConnection(f, trusted)
		_, _, _ = procFlushFileBuffers.Call(uintptr(hPipe))
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(hPipe))
		_ = f.Close()
	}
}

func waitNamedPipeClient(ctx context.Context, hPipe windows.Handle) (bool, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev

	r1, _, connErr := procConnectNamedPipe.Call(uintptr(hPipe), uintptr(unsafe.Pointer(&ov)))
	if r1 != 0 {
		return true, nil
	}
	var errno syscall.Errno
	if errors.As(connErr, &errno) {
		switch errno {
		case windows.ERROR_PIPE_CONNECTED:
			return true, nil
		case windows.ERROR_IO_PENDING:
		default:
			return false, connErr
		}
	} else {
		return false, connErr
	}

	waitDone := make(chan uint32, 1)
	go func() {
		res, _ := windows.WaitForSingleObject(ev, windows.INFINITE)
		waitDone <- res
	}()

	select {
	case <-ctx.Done():
		_ = windows.CancelIoEx(hPipe, &ov)
		<-waitDone
		return false, ctx.Err()
	case res := <-waitDone:
		if res != windows.WAIT_OBJECT_0 {
			return false, fmt.Errorf("WaitForSingleObject returned %d", res)
		}
		var transferred uint32
		if err := windows.GetOverlappedResult(hPipe, &ov, &transferred, false); err != nil {
			return false, err
		}
		return true, nil
	}
}

func isTrustedUACCredentialClient(hPipe windows.Handle) bool {
	var pid uint32
	r1, _, _ := procGetNamedPipeClientProcessId.Call(uintptr(hPipe), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 || pid == 0 {
		return false
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(hProc) }()

	var tok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer func() { _ = tok.Close() }()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil || tu.User.Sid.String() != "S-1-5-18" {
		return false
	}
	var clientSessionID uint32
	if err := windows.ProcessIdToSessionId(pid, &clientSessionID); err != nil {
		return false
	}
	if activeSess := windows.WTSGetActiveConsoleSessionId(); activeSess != 0xFFFFFFFF && clientSessionID != activeSess {
		return false
	}

	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(hProc, 0, &buf[0], &size); err != nil {
		return false
	}
	exePath := filepath.Clean(windows.UTF16ToString(buf[:size]))
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	consentPath := filepath.Clean(filepath.Join(sysRoot, "System32", "consent.exe"))
	logonUIPath := filepath.Clean(filepath.Join(sysRoot, "System32", "LogonUI.exe"))
	return strings.EqualFold(exePath, consentPath) || strings.EqualFold(exePath, logonUIPath)
}

func isUACCredProviderInstalled() bool {
	k1, err := registry.OpenKey(registry.LOCAL_MACHINE, uacCredProviderRegKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k1.Close()

	k2, err := registry.OpenKey(registry.LOCAL_MACHINE, uacInprocServerRegKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer func() { _ = k2.Close() }()

	dllPath, _, err := k2.GetStringValue("")
	if err != nil || strings.TrimSpace(dllPath) == "" {
		return false
	}
	info, stErr := os.Stat(filepath.Clean(dllPath))
	return stErr == nil && !info.IsDir()
}

// InstallUACCredProvider registers Tier2CredProvider.dll in HKLM for CPUS_CREDUI UAC prompts.
func InstallUACCredProvider(dllPath string) error {
	cleanDLL := filepath.Clean(strings.TrimSpace(dllPath))
	if cleanDLL == "" {
		return fmt.Errorf("path to Tier2CredProvider.dll is required")
	}
	info, err := os.Stat(cleanDLL)
	if err != nil || info.IsDir() {
		return fmt.Errorf("Credential Provider DLL not found at %q", cleanDLL)
	}

	clsidKey, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uacCLSIDRegKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("creating CLSID registry key: %w", err)
	}
	_ = clsidKey.SetStringValue("", "Tier2 Support PAM UAC Credential Provider")
	_ = clsidKey.Close()

	inprocKey, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uacInprocServerRegKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("creating InprocServer32 registry key: %w", err)
	}
	if err := inprocKey.SetStringValue("", cleanDLL); err != nil {
		_ = inprocKey.Close()
		return fmt.Errorf("setting InprocServer32 path: %w", err)
	}
	if err := inprocKey.SetStringValue("ThreadingModel", "Apartment"); err != nil {
		_ = inprocKey.Close()
		return fmt.Errorf("setting ThreadingModel: %w", err)
	}
	_ = inprocKey.Close()

	cpKey, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uacCredProviderRegKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("registering Credential Provider key: %w", err)
	}
	if err := cpKey.SetStringValue("", "Tier2 Support PAM UAC Credential Provider"); err != nil {
		_ = cpKey.Close()
		return fmt.Errorf("setting Credential Provider display name: %w", err)
	}
	_ = cpKey.Close()
	return nil
}

// UninstallUACCredProvider removes Tier2CredProvider.dll COM and Credential Provider registrations from HKLM.
func UninstallUACCredProvider() error {
	var firstErr error
	for _, keyPath := range []string{uacCredProviderRegKey, uacInprocServerRegKey, uacCLSIDRegKey} {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, keyPath); err != nil && !errors.Is(err, registry.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func typeUACCredentialsOS(creds *protocol.PAMCredentials, mode string, allowLogonUI, logonUIOnly bool) (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "ERR_UAC_TYPE_FAILED", fmt.Errorf("resolving agent executable: %w", err)
	}

	in := uacTypeWorkerInput{
		Domain:       creds.Domain,
		Username:     creds.Username,
		Password:     creds.Password,
		Mode:         mode,
		AllowLogonUI: allowLogonUI,
		LogonUIOnly:  logonUIOnly,
	}
	payloadBytes, err := json.Marshal(in)
	in.Password = ""
	if err != nil {
		return "ERR_UAC_TYPE_FAILED", fmt.Errorf("encoding UAC worker payload: %w", err)
	}
	defer clear(payloadBytes)

	stdout, stderr, runErr := RunInConsoleSessionAsSystemWithInput(filepath.Clean(exePath), []string{"--uac-type"}, payloadBytes)
	trimmed := strings.TrimSpace(stdout)
	if trimmed != "" {
		var out uacTypeWorkerOutput
		if jErr := json.Unmarshal([]byte(trimmed), &out); jErr == nil {
			if out.OK {
				return "", nil
			}
			code := strings.TrimSpace(out.Code)
			if code == "" {
				code = "ERR_UAC_TYPE_FAILED"
			}
			msg := strings.TrimSpace(out.Error)
			if msg == "" {
				msg = "UAC keystroke injection failed"
			}
			return code, errors.New(msg)
		}
	}
	if runErr != nil {
		errMsg := strings.TrimSpace(stderr)
		if errMsg == "" {
			errMsg = runErr.Error()
		}
		return "ERR_UAC_TYPE_FAILED", fmt.Errorf("uac-type worker failed: %s", errMsg)
	}
	return "ERR_UAC_TYPE_FAILED", errors.New("uac-type worker produced empty output")
}

// RunUACTypeWorker executes inside the active console session as SYSTEM (--uac-type), switches to the
// current input desktop (Winlogon or Default), verifies the foreground window belongs to Windows UAC,
// and injects the credential keystrokes via layout-independent SendInput KEYEVENTF_UNICODE events.
func RunUACTypeWorker(r io.Reader, w io.Writer) int {
	writeResult := func(out uacTypeWorkerOutput) int {
		_ = json.NewEncoder(w).Encode(out)
		return 0
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	raw, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if len(raw) > 0 {
		defer clear(raw)
	}
	if err != nil {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: fmt.Sprintf("reading UAC worker input: %v", err),
		})
	}

	var in uacTypeWorkerInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "invalid UAC worker payload",
		})
	}
	defer func() {
		in.Password = ""
		in.Username = ""
		in.Domain = ""
	}()

	if in.Password == "" {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "empty PAM password",
		})
	}
	if in.Mode == "" {
		in.Mode = protocol.UACTypeModePasswordOnly
	}
	if in.Mode != protocol.UACTypeModePasswordOnly && in.Mode != protocol.UACTypeModeUserAndPassword {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: fmt.Sprintf("unsupported UAC type mode %q", in.Mode),
		})
	}

	origDesk, _, _ := procGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	hDesk, _, openErr := procOpenInputDesktop.Call(0, 0, uintptr(desktopAllAccess))
	if hDesk == 0 {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  protocol.ErrCodeUACNotActive,
			Error: fmt.Sprintf("No active input desktop available for UAC injection (%v).", openErr),
		})
	}
	defer func() {
		if origDesk != 0 {
			_, _, _ = procSetThreadDesktop.Call(origDesk)
		}
		_, _, _ = procCloseDesktop.Call(hDesk)
	}()

	if r1, _, setErr := procSetThreadDesktop.Call(hDesk); r1 == 0 {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  protocol.ErrCodeUACNotActive,
			Error: fmt.Sprintf("Failed attaching to active input desktop (%v).", setErr),
		})
	}

	desktopName := queryDesktopName(hDesk)
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  protocol.ErrCodeUACNotActive,
			Error: "No foreground window detected on active desktop. Click inside the UAC Password field first.",
		})
	}

	exePath, err := queryWindowProcessPath(hwnd)
	if err != nil {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  protocol.ErrCodeUACNotActive,
			Error: fmt.Sprintf("Unable to verify active UAC prompt window: %v", err),
		})
	}

	if !isAllowedUACForegroundPath(exePath, os.Getenv("SystemRoot"), desktopName, in.AllowLogonUI, in.LogonUIOnly) {
		base := filepath.Base(exePath)
		if base == "" || base == "." {
			base = "unknown"
		}
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  protocol.ErrCodeUACNotActive,
			Error: fmt.Sprintf("No active Windows UAC prompt is focused (active window: %s on desktop %s). Click inside the UAC Password field first.", base, desktopName),
		})
	}

	releaseStuckModifiers()

	if in.Mode == protocol.UACTypeModeUserAndPassword {
		acct := formatUACAccount(in.Domain, in.Username)
		if acct == "" {
			return writeResult(uacTypeWorkerOutput{
				OK:    false,
				Code:  "ERR_BAD_REQUEST",
				Error: "PAM username is required for username_and_password mode",
			})
		}
		if err := sendCtrlA(); err != nil {
			return writeResult(uacTypeWorkerOutput{OK: false, Code: "ERR_UAC_TYPE_FAILED", Error: err.Error()})
		}
		time.Sleep(20 * time.Millisecond)
		if err := sendVirtualKey(vkBack); err != nil {
			return writeResult(uacTypeWorkerOutput{OK: false, Code: "ERR_UAC_TYPE_FAILED", Error: err.Error()})
		}
		time.Sleep(20 * time.Millisecond)
		if err := sendUnicodeText(acct, hwnd); err != nil {
			return writeResult(uacTypeWorkerOutput{OK: false, Code: "ERR_UAC_TYPE_FAILED", Error: err.Error()})
		}
		time.Sleep(30 * time.Millisecond)
		if err := sendVirtualKey(vkTab); err != nil {
			return writeResult(uacTypeWorkerOutput{OK: false, Code: "ERR_UAC_TYPE_FAILED", Error: err.Error()})
		}
		time.Sleep(45 * time.Millisecond)
	}

	if err := sendUnicodeText(in.Password, hwnd); err != nil {
		return writeResult(uacTypeWorkerOutput{
			OK:    false,
			Code:  "ERR_UAC_TYPE_FAILED",
			Error: err.Error(),
		})
	}

	return writeResult(uacTypeWorkerOutput{OK: true})
}

func queryDesktopName(hDesk uintptr) string {
	var buf [256]uint16
	var needed uint32
	r1, _, _ := procGetUserObjectInformation.Call(
		hDesk,
		uintptr(uoiName),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

func queryWindowProcessPath(hwnd uintptr) (string, error) {
	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return "", errors.New("window has zero PID")
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(hProc) }()

	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(hProc, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return filepath.Clean(windows.UTF16ToString(buf[:size])), nil
}

func dispatchSendInput(events []winInput) error {
	if len(events) == 0 {
		return nil
	}
	sent, _, callErr := procSendInput.Call(
		uintptr(len(events)),
		uintptr(unsafe.Pointer(&events[0])),
		unsafe.Sizeof(winInput{}),
	)
	if int(sent) != len(events) {
		return fmt.Errorf("SendInput sent %d/%d events: %w", sent, len(events), callErr)
	}
	return nil
}

func releaseStuckModifiers() {
	mods := []uint16{vkShift, vkLShift, vkRShift, vkControl, vkLControl, vkRControl, vkMenu, vkLMenu, vkRMenu}
	var release []winInput
	for _, vk := range mods {
		st, _, _ := procGetAsyncKeyState.Call(uintptr(vk))
		if uint16(st)&0x8000 != 0 {
			release = append(release, winInput{
				inputType: winInputKeyboard,
				ki: winKeybdInput{
					wVk:     vk,
					dwFlags: keyeventfKeyUp,
				},
			})
		}
	}
	if len(release) > 0 {
		_ = dispatchSendInput(release)
		time.Sleep(10 * time.Millisecond)
	}
}

func sendVirtualKey(vk uint16) error {
	events := []winInput{
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vk}},
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vk, dwFlags: keyeventfKeyUp}},
	}
	return dispatchSendInput(events)
}

func sendCtrlA() error {
	events := []winInput{
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vkControl}},
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vkKeyA}},
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vkKeyA, dwFlags: keyeventfKeyUp}},
		{inputType: winInputKeyboard, ki: winKeybdInput{wVk: vkControl, dwFlags: keyeventfKeyUp}},
	}
	return dispatchSendInput(events)
}

func sendUnicodeText(text string, expectedHWND uintptr) error {
	if text == "" {
		return nil
	}
	u16 := utf16.Encode([]rune(text))
	defer clear(u16)

	const chunkSize = 16
	for i := 0; i < len(u16); i += chunkSize {
		if expectedHWND != 0 {
			curHWND, _, _ := procGetForegroundWindow.Call()
			if curHWND != expectedHWND {
				return errors.New("foreground window changed during credential typing; aborted")
			}
		}
		end := i + chunkSize
		if end > len(u16) {
			end = len(u16)
		}
		chunk := u16[i:end]
		events := make([]winInput, 0, len(chunk)*2)
		for _, ch := range chunk {
			events = append(events,
				winInput{
					inputType: winInputKeyboard,
					ki: winKeybdInput{
						wScan:   ch,
						dwFlags: keyeventfUnicode,
					},
				},
				winInput{
					inputType: winInputKeyboard,
					ki: winKeybdInput{
						wScan:   ch,
						dwFlags: keyeventfUnicode | keyeventfKeyUp,
					},
				},
			)
		}
		err := dispatchSendInput(events)
		clear(events)
		if err != nil {
			return err
		}
		if end < len(u16) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	return nil
}

const softwareSASPolicyKeyPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

// sendSASOS triggers a Secure Attention Sequence (Ctrl+Alt+Del) via Windows sas.dll
// from the LocalSystem agent service, ensuring SoftwareSASGeneration is enabled.
func sendSASOS() (string, error) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, softwareSASPolicyKeyPath, registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "ERR_SAS_FAILED", fmt.Errorf("opening SoftwareSASGeneration policy key: %w", err)
	}
	val, _, getErr := k.GetIntegerValue("SoftwareSASGeneration")
	if getErr != nil || val < 1 {
		if setErr := k.SetDWordValue("SoftwareSASGeneration", 1); setErr != nil {
			_ = k.Close()
			return "ERR_SAS_FAILED", fmt.Errorf("enabling SoftwareSASGeneration policy value: %w", setErr)
		}
	}
	_ = k.Close()

	sasDLL := windows.NewLazySystemDLL("sas.dll")
	procSendSAS := sasDLL.NewProc("SendSAS")
	if err := procSendSAS.Find(); err != nil {
		return "ERR_SAS_FAILED", fmt.Errorf("loading sas.dll SendSAS: %w", err)
	}
	// VOID WINAPI SendSAS(BOOL AsUser): FALSE (0) when called from LocalSystem service.
	_, _, _ = procSendSAS.Call(0)
	return "", nil
}

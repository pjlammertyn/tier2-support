//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/branding"
)

var (
	user32DLL                     = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW          = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW           = user32DLL.NewProc("CreateWindowExW")
	procAdjustWindowRectEx        = user32DLL.NewProc("AdjustWindowRectEx")
	procDefWindowProcW            = user32DLL.NewProc("DefWindowProcW")
	procShowWindow                = user32DLL.NewProc("ShowWindow")
	procUpdateWindow              = user32DLL.NewProc("UpdateWindow")
	procSetForegroundWindow       = user32DLL.NewProc("SetForegroundWindow")
	procGetMessageW               = user32DLL.NewProc("GetMessageW")
	procIsDialogMessageW          = user32DLL.NewProc("IsDialogMessageW")
	procTranslateMessage          = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW          = user32DLL.NewProc("DispatchMessageW")
	procPostQuitMessage           = user32DLL.NewProc("PostQuitMessage")
	procDestroyWindow             = user32DLL.NewProc("DestroyWindow")
	procSetTimer                  = user32DLL.NewProc("SetTimer")
	procKillTimer                 = user32DLL.NewProc("KillTimer")
	procSendMessageW              = user32DLL.NewProc("SendMessageW")
	procMessageBoxW               = user32DLL.NewProc("MessageBoxW")
	procGetSystemMetrics          = user32DLL.NewProc("GetSystemMetrics")
	procSystemParametersInfoW     = user32DLL.NewProc("SystemParametersInfoW")
	procBeginPaint                = user32DLL.NewProc("BeginPaint")
	procEndPaint                  = user32DLL.NewProc("EndPaint")
	procFillRect                  = user32DLL.NewProc("FillRect")
	procInvalidateRect            = user32DLL.NewProc("InvalidateRect")
	procGetClientRect             = user32DLL.NewProc("GetClientRect")
	procDrawTextW                 = user32DLL.NewProc("DrawTextW")
	procGetDpiForWindow           = user32DLL.NewProc("GetDpiForWindow")
	procSetProcessDpiAwarenessCtx = user32DLL.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware        = user32DLL.NewProc("SetProcessDPIAware")
	procLoadCursorW               = user32DLL.NewProc("LoadCursorW")
	procTrackMouseEvent           = user32DLL.NewProc("TrackMouseEvent")
	procSetFocus                  = user32DLL.NewProc("SetFocus")
	procSetWindowPos              = user32DLL.NewProc("SetWindowPos")
	procBringWindowToTop          = user32DLL.NewProc("BringWindowToTop")
	procGetWindowTextW            = user32DLL.NewProc("GetWindowTextW")
	procGetWindowTextLengthW      = user32DLL.NewProc("GetWindowTextLengthW")
	procSetWindowTextW            = user32DLL.NewProc("SetWindowTextW")
	procEnableWindow              = user32DLL.NewProc("EnableWindow")

	gdi32DLL              = windows.NewLazySystemDLL("gdi32.dll")
	procCreateSolidBrush  = gdi32DLL.NewProc("CreateSolidBrush")
	procCreatePen         = gdi32DLL.NewProc("CreatePen")
	procSelectObject      = gdi32DLL.NewProc("SelectObject")
	procDeleteObject      = gdi32DLL.NewProc("DeleteObject")
	procSetBkMode         = gdi32DLL.NewProc("SetBkMode")
	procSetTextColor      = gdi32DLL.NewProc("SetTextColor")
	procRoundRect         = gdi32DLL.NewProc("RoundRect")
	procEllipse           = gdi32DLL.NewProc("Ellipse")
	procCreateFontW       = gdi32DLL.NewProc("CreateFontW")
	procSetDIBitsToDevice = gdi32DLL.NewProc("SetDIBitsToDevice")

	dwmapiDLL            = windows.NewLazySystemDLL("dwmapi.dll")
	procDwmSetWindowAttr = dwmapiDLL.NewProc("DwmSetWindowAttribute")

	comctl32DLL              = windows.NewLazySystemDLL("comctl32.dll")
	procInitCommonControlsEx = comctl32DLL.NewProc("InitCommonControlsEx")
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsVisible      = 0x10000000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	wsBorder       = 0x00800000
	wsPopup        = 0x80000000
	wsClipChildren = 0x02000000

	esPassword    = 0x0020
	esAutoHScroll = 0x0080

	wsExTopmost   = 0x00000008
	wsExToolWin   = 0x00000080
	wsExAppWindow = 0x00040000

	wmDestroy        = 0x0002
	wmSetFocus       = 0x0007
	wmKillFocus      = 0x0008
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmSetFont        = 0x0030
	wmKeyDown        = 0x0100
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmMouseMove      = 0x0200
	wmLButtonDown    = 0x0201
	wmLButtonUp      = 0x0202
	wmMouseLeave     = 0x02A3
	wmCtlColorStatic = 0x0138

	vkReturn = 0x0D
	vkEscape = 0x1B
	vkSpace  = 0x20

	dtmFirst      = 0x1000
	dtmGetSysTime = dtmFirst + 1
	dtmSetSysTime = dtmFirst + 2
	dtsTimeFormat = 0x0009
	dtsShortDate  = 0x0000

	dtLeft        = 0x0000
	dtCenter      = 0x0001
	dtRight       = 0x0002
	dtVCenter     = 0x0004
	dtWordBreak   = 0x0010
	dtSingleLine  = 0x0020
	dtNoPrefix    = 0x0800
	dtEndEllipsis = 0x8000

	transparentBk = 1
	psSolid       = 0
	psNull        = 5
	tmeLeave      = 0x00000002
	swpNoSize     = 0x0001
	swpNoMove     = 0x0002
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	swpShowWindow = 0x0040

	spiGetWorkArea       = 0x0030
	idcArrow             = 32512
	idcHand              = 32649
	dwmWindowCornerPref  = 33
	dwmCornerRound       = 2
	dwmCaptionColor      = 35
	dwmBorderColor       = 34
	dpiAwarePerMonitorV2 = ^uintptr(3) // (HANDLE)-4

	idBtnApprove = 101
	idBtnDeny    = 102
	idBtnOK      = 103
	idStartDate  = 201
	idStartTime  = 202
	idEndDate    = 203
	idEndTime    = 204
	idUnlockPwd  = 205
	timerTick    = 1
)

var (
	colCanvas         = rgbColor(248, 250, 252) // #F8FAFC
	colWhite          = rgbColor(255, 255, 255) // #FFFFFF
	colBorder         = rgbColor(226, 232, 240) // #E2E8F0
	colRowDivider     = rgbColor(241, 245, 249) // #F1F5F9
	colBrandNavy      = rgbColor(59, 89, 114)   // #3B5972
	colBannerBg       = rgbColor(30, 58, 82)    // #1E3A52
	colBrandSky       = rgbColor(123, 185, 232) // #7BB9E8
	colPrimary        = rgbColor(46, 106, 148)  // #2E6A94
	colPrimaryHover   = rgbColor(35, 85, 120)   // #235578
	colPrimaryPress   = rgbColor(27, 67, 95)    // #1B435F
	colSecondary      = rgbColor(241, 245, 249) // #F1F5F9
	colSecondaryHover = rgbColor(254, 226, 226) // #FEE2E2
	colSecondaryPress = rgbColor(254, 202, 202) // #FECACA
	colSecondaryBdr   = rgbColor(203, 213, 225) // #CBD5E1
	colDangerText     = rgbColor(185, 28, 28)   // #B91C1C
	colDangerBorder   = rgbColor(239, 68, 68)   // #EF4444
	colAlertBorder    = rgbColor(220, 38, 38)   // #DC2626
	colBadgeBg        = rgbColor(239, 246, 255) // #EFF6FF
	colText           = rgbColor(15, 23, 42)    // #0F172A
	colTextBody       = rgbColor(51, 65, 85)    // #334155
	colTextMuted      = rgbColor(100, 116, 139) // #64748B
	colEmerald        = rgbColor(52, 211, 153)  // #34D399
)

func rgbColor(r, g, b uint8) uint32 {
	return uint32(r) | uint32(g)<<8 | uint32(b)<<16
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type point struct {
	x, y int32
}

type rect struct {
	left, top, right, bottom int32
}

type paintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     rect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type msgStruct struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type systemTime struct {
	wYear         uint16
	wMonth        uint16
	wDayOfWeek    uint16
	wDay          uint16
	wHour         uint16
	wMinute       uint16
	wSecond       uint16
	wMilliseconds uint16
}

type initCommonControlsExStruct struct {
	dwSize uint32
	dwICC  uint32
}

type trackMouseEventStruct struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   windows.Handle
	dwHoverTime uint32
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type uiFontSet struct {
	title   uintptr
	body    uintptr
	label   uintptr
	value   uintptr
	badge   uintptr
	button  uintptr
	picker  uintptr
	mutedSm uintptr
}

func newUIFontSet(scale float64) uiFontSet {
	return uiFontSet{
		title:   createSegoeFont(px(20, scale), 600),
		body:    createSegoeFont(px(13.5, scale), 400),
		label:   createSegoeFont(px(11.5, scale), 600),
		value:   createSegoeFont(px(14, scale), 600),
		badge:   createSegoeFont(px(11, scale), 700),
		button:  createSegoeFont(px(14, scale), 600),
		picker:  createSegoeFont(px(14.5, scale), 400),
		mutedSm: createSegoeFont(px(12, scale), 400),
	}
}

func (f uiFontSet) destroy() {
	for _, h := range []uintptr{f.title, f.body, f.label, f.value, f.badge, f.button, f.picker, f.mutedSm} {
		if h != 0 {
			_, _, _ = procDeleteObject.Call(h)
		}
	}
}

type buttonState struct {
	parent  windows.Handle
	id      uint16
	text    string
	primary bool
	font    uintptr
	scale   float64
	hovered bool
	pressed bool
	focused bool
}

var (
	btnMu     sync.Mutex
	btnStates = make(map[windows.Handle]*buttonState)
	btnClass  sync.Once
)

func ensureButtonClassRegistered(hInst windows.Handle) {
	btnClass.Do(func() {
		cb := syscall.NewCallback(buttonWndProc)
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   cb,
			hInstance:     hInst,
			hCursor:       loadCursor(idcHand),
			lpszClassName: utf16Ptr("Tier2ModernButton"),
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})
}

func createModernButton(hInst, parent windows.Handle, text string, primary bool, font uintptr, scale float64, x, y, w, h int32, id uint16) windows.Handle {
	ensureButtonClassRegistered(hInst)
	hwnd := createChild(hInst, parent, "Tier2ModernButton", text, wsChild|wsVisible|wsTabStop, 0, x, y, w, h, int32(id))
	btnMu.Lock()
	btnStates[hwnd] = &buttonState{
		parent:  parent,
		id:      id,
		text:    text,
		primary: primary,
		font:    font,
		scale:   scale,
	}
	btnMu.Unlock()
	return hwnd
}

func buttonWndProc(h windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	btnMu.Lock()
	st := btnStates[h]
	btnMu.Unlock()

	if st == nil {
		ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
		return ret
	}

	switch msg {
	case wmEraseBkgnd:
		return 1
	case wmMouseMove:
		if !st.hovered {
			st.hovered = true
			tme := trackMouseEventStruct{
				cbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
				dwFlags:   tmeLeave,
				hwndTrack: h,
			}
			_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		}
		return 0
	case wmMouseLeave:
		st.hovered = false
		st.pressed = false
		_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		return 0
	case wmLButtonDown:
		_, _, _ = procSetFocus.Call(uintptr(h))
		st.pressed = true
		_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		return 0
	case wmLButtonUp:
		wasPressed := st.pressed
		st.pressed = false
		_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		if wasPressed && st.hovered {
			_, _, _ = procSendMessageW.Call(uintptr(st.parent), wmCommand, uintptr(st.id), uintptr(h))
		}
		return 0
	case wmSetFocus:
		st.focused = true
		_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		return 0
	case wmKillFocus:
		st.focused = false
		st.pressed = false
		_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
		return 0
	case wmKeyDown:
		if wParam == vkSpace || wParam == vkReturn {
			_, _, _ = procSendMessageW.Call(uintptr(st.parent), wmCommand, uintptr(st.id), uintptr(h))
			return 0
		}
		if wParam == vkEscape {
			_, _, _ = procSendMessageW.Call(uintptr(st.parent), wmCommand, uintptr(idBtnDeny), 0)
			return 0
		}
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
		var rc rect
		_, _, _ = procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&rc)))
		fillSolidRect(hdc, rc, colCanvas)

		bgCol := colSecondary
		bdrCol := colSecondaryBdr
		txtCol := colTextBody
		if st.primary {
			bgCol = colPrimary
			bdrCol = colPrimary
			txtCol = colWhite
			if st.pressed {
				bgCol = colPrimaryPress
				bdrCol = colPrimaryPress
			} else if st.hovered {
				bgCol = colPrimaryHover
				bdrCol = colPrimaryHover
			}
		} else {
			if st.pressed {
				bgCol = colSecondaryPress
				bdrCol = colDangerBorder
				txtCol = colDangerText
			} else if st.hovered {
				bgCol = colSecondaryHover
				bdrCol = colDangerBorder
				txtCol = colDangerText
			}
		}
		if st.focused && !st.hovered && !st.pressed {
			bdrCol = colBrandSky
		}

		radius := px(8, st.scale)
		drawRoundRect(hdc, 0, 0, rc.right-1, rc.bottom-1, radius, bgCol, bdrCol, 1)
		drawText(hdc, st.text, rc, st.font, txtCol, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)
		_, _, _ = procEndPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
		return 0
	case wmDestroy:
		btnMu.Lock()
		delete(btnStates, h)
		btnMu.Unlock()
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
	return ret
}

// DesktopConsentPrompt invokes the interactive WinSta0\Default consent dialog via the current binary.
func DesktopConsentPrompt(techName, ticketRef, reason string, opts UIOptions, timeoutSeconds int) (bool, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, "exec_path_error", err
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 45
	}
	args := []string{
		"--ui-consent",
		"--tech", techName,
		"--ticket", ticketRef,
		"--timeout", fmt.Sprintf("%d", timeoutSeconds),
		"--branding-stdin",
	}
	if strings.TrimSpace(reason) != "" {
		args = append(args, "--reason", reason)
	}
	stdinBytes, _ := json.Marshal(opts)
	defer clear(stdinBytes)
	stdout, _, err := RunInActiveUserSessionWithInput(exe, args, stdinBytes)
	if err != nil {
		return false, "consent_denied_or_closed", err
	}
	var res struct {
		Granted bool   `json:"granted"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
		return false, "invalid_consent_output", err
	}
	return res.Granted, res.Reason, nil
}

// DesktopUnattendedPrompt displays the editable Maintenance Window approval UI inside WinSta0\Default.
func DesktopUnattendedPrompt(techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool, opts UIOptions) (UnattendedUIDecision, error) {
	return DesktopUnattendedPromptContext(context.Background(), techName, ticketRef, reason, proposedStart, proposedEnd, maxWindowHours, timeoutSeconds, allowUserUnlock, opts)
}

// DesktopUnattendedPromptContext displays the Maintenance Window UI and terminates it if ctx is cancelled.
func DesktopUnattendedPromptContext(ctx context.Context, techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool, opts UIOptions) (UnattendedUIDecision, error) {
	exe, err := os.Executable()
	if err != nil {
		return UnattendedUIDecision{}, err
	}
	args := []string{
		"--ui-unattended",
		"--tech", techName,
		"--ticket", ticketRef,
		"--reason", reason,
		"--start", proposedStart.UTC().Format(time.RFC3339),
		"--end", proposedEnd.UTC().Format(time.RFC3339),
		"--max-hours", fmt.Sprintf("%d", maxWindowHours),
		"--timeout", fmt.Sprintf("%d", timeoutSeconds),
		"--branding-stdin",
	}
	if allowUserUnlock {
		args = append(args, "--allow-user-unlock")
	}
	stdinBytes, _ := json.Marshal(opts)
	defer clear(stdinBytes)
	stdout, _, err := RunInActiveUserSessionWithContext(ctx, exe, args, stdinBytes)
	if err != nil {
		return UnattendedUIDecision{Granted: false, Reason: "dialog_closed_or_denied"}, nil
	}
	var out UnattendedUIDecision
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out); err != nil {
		return UnattendedUIDecision{Granted: false, Reason: "invalid_dialog_output"}, nil
	}
	return out, nil
}

func resolveDisconnectNoticeTexts(lang, orgName, titleOverride, headingOverride, messageOverride string) (winTitle, badge, heading, message, btnOK string) {
	cleanOrg := strings.TrimSpace(orgName)
	if cleanOrg == "" {
		cleanOrg = branding.DefaultOrganizationName
	}
	switch branding.NormalizeLanguage(lang) {
	case "nl":
		winTitle = "{org} — Verbinding verbroken"
		badge = "VERBROKEN"
		heading = "Verbinding met supportserver verbroken"
		message = "De verbinding met de supportserver op afstand is verbroken. De actieve supportsessie is voor uw veiligheid gesloten."
		btnOK = "OK"
	case "fr":
		winTitle = "{org} — Connexion perdue"
		badge = "DÉCONNECTÉ"
		heading = "Connexion au serveur de support perdue"
		message = "La connexion au serveur d'assistance à distance a été perdue. La session d'assistance active a été fermée pour votre sécurité."
		btnOK = "OK"
	default:
		winTitle = "{org} — Connection Lost"
		badge = "DISCONNECTED"
		heading = "Connection to Support Server Lost"
		message = "The connection to the remote support server was lost. The active support session has been closed for your security."
		btnOK = "OK"
	}
	if v := strings.TrimSpace(titleOverride); v != "" {
		winTitle = v
	}
	if v := strings.TrimSpace(headingOverride); v != "" {
		heading = v
	}
	if v := strings.TrimSpace(messageOverride); v != "" {
		message = v
	}
	winTitle = strings.ReplaceAll(winTitle, "{org}", cleanOrg)
	heading = strings.ReplaceAll(heading, "{org}", cleanOrg)
	message = strings.ReplaceAll(message, "{org}", cleanOrg)
	return winTitle, badge, heading, message, btnOK
}

// DesktopDisconnectNotice displays a non-blocking always-on-top red-bordered error notice inside WinSta0\Default.
func DesktopDisconnectNotice(title, heading, message string, opts UIOptions) error {
	user, state := GetActiveConsoleUser()
	if user == "" || state != "active" {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"--ui-notice", "--branding-stdin"}
	if strings.TrimSpace(title) != "" {
		args = append(args, "--title", title)
	}
	if strings.TrimSpace(heading) != "" {
		args = append(args, "--heading", heading)
	}
	if strings.TrimSpace(message) != "" {
		args = append(args, "--message", message)
	}
	stdinBytes, _ := json.Marshal(opts)
	proc, _, err := StartProcessInActiveUserSessionWithInput(exe, args, stdinBytes)
	if err != nil {
		return err
	}
	_ = windows.CloseHandle(proc)
	return nil
}

// RunNoticeUI renders a branded Win32 always-on-top error notification popup with a red alert border.
func RunNoticeUI(title, heading, message string, opts UIOptions, timeoutSeconds int) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enableDPIAwareness()
	_, orgName := resolveUIOptions(opts)
	winTitle, badgeText, resolvedHeading, resolvedMsg, btnText := resolveDisconnectNoticeTexts(opts.Language, orgName, title, heading, message)
	remaining := timeoutSeconds

	hInst := getModuleHandle()
	className := utf16Ptr("Tier2NoticeClass")

	var hwnd, btnOK windows.Handle
	scale := 1.0
	var fonts uiFontSet
	var logoPixels []byte
	var logoW, logoH int

	wndProc := syscall.NewCallback(func(h windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
		switch msg {
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			var ps paintStruct
			hdc, _, _ := procBeginPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			var rc rect
			_, _, _ = procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&rc)))
			paintNoticeWindow(hdc, rc, scale, fonts, orgName, logoPixels, logoW, logoH, badgeText, resolvedHeading, resolvedMsg)
			_, _, _ = procEndPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			return 0
		case wmKeyDown:
			if wParam == vkReturn || wParam == vkEscape {
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmClose:
			_, _, _ = procDestroyWindow.Call(uintptr(h))
			return 0
		case wmCommand:
			if uint16(wParam&0xFFFF) == idBtnOK {
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmTimer:
			ensureTopmost(h)
			if timeoutSeconds > 0 {
				remaining--
				if remaining <= 0 {
					_, _, _ = procDestroyWindow.Call(uintptr(h))
					return 0
				}
			}
			return 0
		case wmDestroy:
			_, _, _ = procKillTimer.Call(uintptr(h), timerTick)
			fonts.destroy()
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
		return ret
	})

	registerWindowClass(hInst, className, wndProc)
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsClipChildren)
	exStyle := uint32(wsExTopmost | wsExAppWindow)
	hwnd = createCenteredDialog(hInst, className, winTitle, style, exStyle, 460, 260, &scale)
	fonts = newUIFontSet(scale)
	logoPixels, logoW, logoH, _ = renderLogoBGRAFromBase64(opts.LogoBase64, int(px(155, scale)), int(px(52, scale)), 255, 255, 255)

	btnOK = createModernButton(hInst, hwnd, btnText, true, fonts.button, scale, px(316, scale), px(210, scale), px(120, scale), px(36, scale), idBtnOK)
	showTopmostDialog(hwnd, btnOK)

	_, _, _ = procSetTimer.Call(uintptr(hwnd), timerTick, 1000, 0)
	runDialogMessageLoop(hwnd)
	return 0
}

func paintNoticeWindow(hdc uintptr, rc rect, s float64, f uiFontSet, orgName string, logo []byte, logoW, logoH int, badgeText, heading, message string) {
	fillSolidRect(hdc, rc, colCanvas)
	headerH := px(80, s)
	fillSolidRect(hdc, rect{left: 0, top: 0, right: rc.right, bottom: headerH}, colWhite)
	fillSolidRect(hdc, rect{left: 0, top: 0, right: rc.right, bottom: px(4, s)}, colAlertBorder)
	fillSolidRect(hdc, rect{left: 0, top: headerH - 1, right: rc.right, bottom: headerH}, colBorder)

	if len(logo) > 0 && logoW > 0 && logoH > 0 {
		logoX := px(24, s)
		logoY := px(4, s) + (headerH-px(4, s)-int32(logoH))/2
		blitBGRA(hdc, logoX, logoY, logoW, logoH, logo)
	} else {
		drawText(hdc, defaultStr(strings.ToUpper(strings.TrimSpace(orgName)), "MY ORGANIZATION"), rect{left: px(24, s), top: px(20, s), right: px(240, s), bottom: px(60, s)}, f.title, colBrandNavy, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)
	}

	badgeW := px(122, s)
	badgeH := px(24, s)
	badgeR := rc.right - px(24, s)
	badgeL := badgeR - badgeW
	badgeT := (headerH - badgeH) / 2
	drawRoundRect(hdc, badgeL, badgeT, badgeR, badgeT+badgeH, px(12, s), colSecondaryHover, colAlertBorder, 1)
	drawText(hdc, badgeText, rect{left: badgeL, top: badgeT, right: badgeR, bottom: badgeT + badgeH}, f.badge, colDangerText, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)

	drawText(hdc, heading, rect{left: px(24, s), top: px(94, s), right: rc.right - px(24, s), bottom: px(122, s)}, f.title, colDangerText, dtLeft|dtSingleLine|dtEndEllipsis|dtNoPrefix)
	drawRoundRect(hdc, px(24, s), px(128, s), rc.right-px(24, s), px(198, s), px(10, s), colWhite, colDangerBorder, 1)
	drawText(hdc, message, rect{left: px(38, s), top: px(138, s), right: rc.right - px(38, s), bottom: px(190, s)}, f.body, colTextBody, dtLeft|dtWordBreak|dtEndEllipsis|dtNoPrefix)

	paintAlertFrame(hdc, rc, px(4, s), colAlertBorder)
}

// RunConsentUI renders the branded Win32 attended consent dialog on stdout as JSON.
func RunConsentUI(techName, ticketRef, supportReason string, opts UIOptions, timeoutSeconds int) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enableDPIAwareness()
	tr, orgName := resolveUIOptions(opts)
	if timeoutSeconds <= 0 {
		timeoutSeconds = 45
	}
	remaining := timeoutSeconds
	granted := false
	reason := "user_denied"

	hInst := getModuleHandle()
	className := utf16Ptr("Tier2ConsentClass")

	var hwnd, btnApprove windows.Handle
	scale := 1.0
	var fonts uiFontSet
	var logoPixels []byte
	var logoW, logoH int

	wndProc := syscall.NewCallback(func(h windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
		switch msg {
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			var ps paintStruct
			hdc, _, _ := procBeginPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			var rc rect
			_, _, _ = procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&rc)))
			paintConsentWindow(hdc, rc, scale, fonts, tr, orgName, logoPixels, logoW, logoH, techName, ticketRef, supportReason, remaining, timeoutSeconds)
			_, _, _ = procEndPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			return 0
		case wmKeyDown:
			if wParam == vkReturn {
				granted = true
				reason = "user_approved"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
			if wParam == vkEscape {
				granted = false
				reason = "user_denied"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmClose:
			granted = false
			reason = "user_denied"
			_, _, _ = procDestroyWindow.Call(uintptr(h))
			return 0
		case wmCommand:
			id := uint16(wParam & 0xFFFF)
			if id == idBtnApprove {
				granted = true
				reason = "user_approved"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
			if id == idBtnDeny {
				granted = false
				reason = "user_denied"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmTimer:
			remaining--
			if remaining <= 0 {
				granted = false
				reason = "consent_timeout"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
			ensureTopmost(h)
			cdRect := rect{left: 0, top: px(250, scale), right: px(480, scale), bottom: px(296, scale)}
			_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&cdRect)), 0)
			return 0
		case wmDestroy:
			_, _, _ = procKillTimer.Call(uintptr(h), timerTick)
			fonts.destroy()
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
		return ret
	})

	registerWindowClass(hInst, className, wndProc)
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsClipChildren)
	exStyle := uint32(wsExTopmost | wsExAppWindow)
	hwnd = createCenteredDialog(hInst, className, tr.ConsentWindowTitle, style, exStyle, 480, 350, &scale)
	fonts = newUIFontSet(scale)
	logoPixels, logoW, logoH, _ = renderLogoBGRAFromBase64(opts.LogoBase64, int(px(155, scale)), int(px(52, scale)), 255, 255, 255)

	createModernButton(hInst, hwnd, tr.BtnDecline, false, fonts.button, scale, px(202, scale), px(300, scale), px(104, scale), px(36, scale), idBtnDeny)
	btnApprove = createModernButton(hInst, hwnd, tr.BtnAllow, true, fonts.button, scale, px(316, scale), px(300, scale), px(140, scale), px(36, scale), idBtnApprove)

	showTopmostDialog(hwnd, btnApprove)

	_, _, _ = procSetTimer.Call(uintptr(hwnd), timerTick, 1000, 0)
	runDialogMessageLoop(hwnd)

	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"granted": granted,
		"reason":  reason,
	})
	return 0
}

func paintConsentWindow(hdc uintptr, rc rect, s float64, f uiFontSet, tr uiStrings, orgName string, logo []byte, logoW, logoH int, techName, ticketRef, supportReason string, remaining, total int) {
	fillSolidRect(hdc, rc, colCanvas)
	paintHeaderBand(hdc, rc.right, s, f, orgName, logo, logoW, logoH, colBrandSky, tr.BadgeSupport)

	drawText(hdc, tr.ConsentHeading, rect{left: px(24, s), top: px(96, s), right: rc.right - px(24, s), bottom: px(124, s)}, f.title, colText, dtLeft|dtSingleLine|dtNoPrefix)
	drawText(hdc, tr.ConsentSubtitle, rect{left: px(24, s), top: px(124, s), right: rc.right - px(24, s), bottom: px(162, s)}, f.body, colTextMuted, dtLeft|dtWordBreak|dtNoPrefix)

	cleanTicket := strings.TrimSpace(ticketRef)
	cleanReason := strings.TrimSpace(supportReason)
	refLabel := tr.LabelTicketRef
	refValue := "—"
	switch {
	case cleanTicket != "" && cleanReason != "":
		refValue = cleanTicket + " — " + cleanReason
	case cleanTicket != "":
		refValue = cleanTicket
	case cleanReason != "":
		refLabel = tr.LabelReason
		refValue = cleanReason
	}

	// Session details card
	drawRoundRect(hdc, px(24, s), px(166, s), rc.right-px(24, s), px(244, s), px(10, s), colWhite, colBorder, 1)
	paintInfoRow(hdc, s, f, 178, rc.right, tr.LabelTechnician, defaultStr(techName, tr.FallbackTech), colText)
	fillSolidRect(hdc, rect{left: px(40, s), top: px(204, s), right: rc.right - px(40, s), bottom: px(205, s)}, colRowDivider)
	paintInfoRow(hdc, s, f, 214, rc.right, refLabel, refValue, colPrimary)

	paintCountdownBar(hdc, s, f, tr.CountdownFmt, rc.right, 256, remaining, total)
	paintAlertFrame(hdc, rc, px(4, s), colAlertBorder)
}

// RunUnattendedUI renders the branded Win32 editable maintenance-window dialog and outputs UnattendedUIDecision JSON.
func RunUnattendedUI(techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool, opts UIOptions) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enableDPIAwareness()
	tr, orgName := resolveUIOptions(opts)
	if timeoutSeconds <= 0 {
		timeoutSeconds = 120
	}
	if maxWindowHours <= 0 {
		maxWindowHours = 24
	}
	if proposedStart.IsZero() {
		proposedStart = time.Now().UTC()
	}
	if proposedEnd.IsZero() || !proposedEnd.After(proposedStart) {
		proposedEnd = proposedStart.Add(2 * time.Hour)
	}
	remaining := timeoutSeconds

	icc := initCommonControlsExStruct{
		dwSize: uint32(unsafe.Sizeof(initCommonControlsExStruct{})),
		dwICC:  0x00000100, // ICC_DATE_CLASSES
	}
	_, _, _ = procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	dec := UnattendedUIDecision{
		Granted:        false,
		ApprovedByUser: currentLocalUser(),
		Reason:         "user_denied",
	}

	hInst := getModuleHandle()
	className := utf16Ptr("Tier2UnattendedClass")
	var hwnd, btnApprove, hStartDate, hStartTime, hEndDate, hEndTime, hPwdEdit windows.Handle
	scale := 1.0
	var fonts uiFontSet
	var logoPixels []byte
	var logoW, logoH int
	unlockAttempts := 0
	yOffset := 0.0
	if allowUserUnlock {
		yOffset = 136.0
	}
	whiteBrush, _, _ := procCreateSolidBrush.Call(uintptr(colWhite))

	wndProc := syscall.NewCallback(func(h windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
		switch msg {
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			var ps paintStruct
			hdc, _, _ := procBeginPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			var rc rect
			_, _, _ = procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&rc)))
			paintUnattendedWindow(hdc, rc, scale, fonts, tr, orgName, logoPixels, logoW, logoH, techName, ticketRef, reason, maxWindowHours, remaining, timeoutSeconds, allowUserUnlock)
			_, _, _ = procEndPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			return 0
		case wmCtlColorStatic:
			_, _, _ = procSetBkMode.Call(wParam, transparentBk)
			_, _, _ = procSetTextColor.Call(wParam, uintptr(colText))
			return whiteBrush
		case wmKeyDown:
			if wParam == vkEscape {
				dec.Granted = false
				dec.UnlockPassword = ""
				dec.Reason = "user_denied"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmClose:
			dec.Granted = false
			dec.UnlockPassword = ""
			dec.Reason = "user_denied"
			_, _, _ = procDestroyWindow.Call(uintptr(h))
			return 0
		case wmCommand:
			id := uint16(wParam & 0xFFFF)
			if id == idBtnApprove {
				appStart := readDateTimePickers(hStartDate, hStartTime)
				appEnd := readDateTimePickers(hEndDate, hEndTime)
				maxDur := time.Duration(maxWindowHours) * time.Hour
				if !appEnd.After(appStart) || appEnd.Sub(appStart) > maxDur {
					_, _, _ = procMessageBoxW.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(branding.FormatInt(tr.InvalidWindowFmt, maxWindowHours)))), uintptr(unsafe.Pointer(utf16Ptr(tr.InvalidWindowTitle))), 0x30)
					return 0
				}
				if allowUserUnlock && hPwdEdit != 0 {
					nLen, _, _ := procGetWindowTextLengthW.Call(uintptr(hPwdEdit))
					if int(nLen) > 0 {
						buf := make([]uint16, int(nLen)+1)
						_, _, _ = procGetWindowTextW.Call(uintptr(hPwdEdit), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
						pwd := windows.UTF16ToString(buf)
						clear(buf)
						if pwd != "" {
							if vErr := VerifyWindowsUserPassword(dec.ApprovedByUser, pwd); vErr != nil {
								pwd = ""
								unlockAttempts++
								_, _, _ = procSetWindowTextW.Call(uintptr(hPwdEdit), uintptr(unsafe.Pointer(utf16Ptr(""))))
								_, _, _ = procMessageBoxW.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(tr.UnlockInvalidMsg))), uintptr(unsafe.Pointer(utf16Ptr(tr.UnlockInvalidTitle))), 0x30)
								if unlockAttempts >= 3 {
									_, _, _ = procEnableWindow.Call(uintptr(hPwdEdit), 0)
								} else {
									_, _, _ = procSetFocus.Call(uintptr(hPwdEdit))
								}
								return 0
							}
							dec.UnlockPassword = pwd
							pwd = ""
						}
					}
				}
				dec.Granted = true
				dec.ApprovedStart = appStart.UTC()
				dec.ApprovedEnd = appEnd.UTC()
				dec.UserAdjusted = !appStart.UTC().Equal(proposedStart.UTC()) || !appEnd.UTC().Equal(proposedEnd.UTC())
				dec.Reason = "user_approved"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
			if id == idBtnDeny {
				dec.Granted = false
				dec.UnlockPassword = ""
				dec.Reason = "user_denied"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
		case wmTimer:
			remaining--
			if remaining <= 0 {
				dec.Granted = false
				dec.UnlockPassword = ""
				dec.Reason = "approval_timeout"
				_, _, _ = procDestroyWindow.Call(uintptr(h))
				return 0
			}
			ensureTopmost(h)
			cdRect := rect{left: 0, top: px(390+yOffset, scale), right: px(540, scale), bottom: px(434+yOffset, scale)}
			_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&cdRect)), 0)
			return 0
		case wmDestroy:
			_, _, _ = procKillTimer.Call(uintptr(h), timerTick)
			if whiteBrush != 0 {
				_, _, _ = procDeleteObject.Call(whiteBrush)
			}
			fonts.destroy()
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
		return ret
	})

	registerWindowClass(hInst, className, wndProc)
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsClipChildren)
	exStyle := uint32(wsExTopmost | wsExAppWindow)
	hwnd = createCenteredDialog(hInst, className, tr.UnattendedWindowTitle, style, exStyle, 540, 484+yOffset, &scale)
	fonts = newUIFontSet(scale)
	logoPixels, logoW, logoH, _ = renderLogoBGRAFromBase64(opts.LogoBase64, int(px(155, scale)), int(px(52, scale)), 255, 255, 255)

	hStartDate = createChild(hInst, hwnd, "SysDateTimePick32", "", wsChild|wsVisible|wsTabStop|dtsShortDate, 0, px(152, scale), px(304, scale), px(176, scale), px(28, scale), idStartDate)
	hStartTime = createChild(hInst, hwnd, "SysDateTimePick32", "", wsChild|wsVisible|wsTabStop|dtsTimeFormat, 0, px(338, scale), px(304, scale), px(160, scale), px(28, scale), idStartTime)
	hEndDate = createChild(hInst, hwnd, "SysDateTimePick32", "", wsChild|wsVisible|wsTabStop|dtsShortDate, 0, px(152, scale), px(344, scale), px(176, scale), px(28, scale), idEndDate)
	hEndTime = createChild(hInst, hwnd, "SysDateTimePick32", "", wsChild|wsVisible|wsTabStop|dtsTimeFormat, 0, px(338, scale), px(344, scale), px(160, scale), px(28, scale), idEndTime)

	for _, p := range []windows.Handle{hStartDate, hStartTime, hEndDate, hEndTime} {
		_, _, _ = procSendMessageW.Call(uintptr(p), wmSetFont, fonts.picker, 1)
	}
	setDateTimePickers(hStartDate, hStartTime, proposedStart.Local())
	setDateTimePickers(hEndDate, hEndTime, proposedEnd.Local())

	if allowUserUnlock {
		hPwdEdit = createChild(hInst, hwnd, "EDIT", "", wsChild|wsVisible|wsTabStop|wsBorder|esPassword|esAutoHScroll, 0, px(196, scale), px(476, scale), px(304, scale), px(28, scale), idUnlockPwd)
		_, _, _ = procSendMessageW.Call(uintptr(hPwdEdit), wmSetFont, fonts.picker, 1)
	}

	createModernButton(hInst, hwnd, tr.BtnDecline, false, fonts.button, scale, px(244, scale), px(434+yOffset, scale), px(104, scale), px(36, scale), idBtnDeny)
	btnApprove = createModernButton(hInst, hwnd, tr.BtnApproveWindow, true, fonts.button, scale, px(358, scale), px(434+yOffset, scale), px(158, scale), px(36, scale), idBtnApprove)

	showTopmostDialog(hwnd, btnApprove)

	_, _, _ = procSetTimer.Call(uintptr(hwnd), timerTick, 1000, 0)
	runDialogMessageLoop(hwnd)

	_ = json.NewEncoder(os.Stdout).Encode(dec)
	dec.UnlockPassword = ""
	return 0
}

func paintUnattendedWindow(hdc uintptr, rc rect, s float64, f uiFontSet, tr uiStrings, orgName string, logo []byte, logoW, logoH int, techName, ticketRef, reason string, maxHours, remaining, total int, allowUserUnlock bool) {
	fillSolidRect(hdc, rc, colCanvas)
	paintHeaderBand(hdc, rc.right, s, f, orgName, logo, logoW, logoH, colBrandNavy, tr.BadgeMaintenance)

	drawText(hdc, tr.UnattendedHeading, rect{left: px(24, s), top: px(94, s), right: rc.right - px(24, s), bottom: px(122, s)}, f.title, colText, dtLeft|dtSingleLine|dtNoPrefix)
	drawText(hdc, tr.UnattendedSubtitle, rect{left: px(24, s), top: px(122, s), right: rc.right - px(24, s), bottom: px(160, s)}, f.body, colTextMuted, dtLeft|dtWordBreak|dtNoPrefix)

	// Request details card
	drawRoundRect(hdc, px(24, s), px(164, s), rc.right-px(24, s), px(252, s), px(10, s), colWhite, colBorder, 1)
	if cleanTicket := strings.TrimSpace(ticketRef); cleanTicket != "" {
		paintInfoRow(hdc, s, f, 176, rc.right-px(150, s), tr.LabelTechnician, defaultStr(techName, tr.FallbackTech), colText)
		drawText(hdc, tr.LabelTicketPrefix+cleanTicket, rect{left: rc.right - px(190, s), top: px(176, s), right: rc.right - px(40, s), bottom: px(196, s)}, f.badge, colPrimary, dtRight|dtVCenter|dtSingleLine|dtNoPrefix)
	} else {
		paintInfoRow(hdc, s, f, 176, rc.right, tr.LabelTechnician, defaultStr(techName, tr.FallbackTech), colText)
	}
	fillSolidRect(hdc, rect{left: px(40, s), top: px(202, s), right: rc.right - px(40, s), bottom: px(203, s)}, colRowDivider)
	drawText(hdc, tr.LabelReason, rect{left: px(40, s), top: px(211, s), right: px(142, s), bottom: px(244, s)}, f.label, colTextMuted, dtLeft|dtSingleLine|dtNoPrefix)
	drawText(hdc, defaultStr(reason, tr.FallbackReason), rect{left: px(148, s), top: px(210, s), right: rc.right - px(40, s), bottom: px(246, s)}, f.body, colText, dtLeft|dtWordBreak|dtEndEllipsis|dtNoPrefix)

	// Schedule card
	drawRoundRect(hdc, px(24, s), px(264, s), rc.right-px(24, s), px(384, s), px(10, s), colWhite, colBorder, 1)
	drawText(hdc, tr.ScheduleHeading, rect{left: px(40, s), top: px(274, s), right: px(290, s), bottom: px(294, s)}, f.label, colTextMuted, dtLeft|dtSingleLine|dtNoPrefix)
	drawText(hdc, branding.FormatInt(tr.MaxWindowFmt, maxHours), rect{left: px(290, s), top: px(274, s), right: rc.right - px(40, s), bottom: px(294, s)}, f.mutedSm, colTextMuted, dtRight|dtSingleLine|dtNoPrefix)
	drawText(hdc, tr.LabelWindowStart, rect{left: px(40, s), top: px(306, s), right: px(148, s), bottom: px(332, s)}, f.value, colTextBody, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)
	drawText(hdc, tr.LabelWindowEnd, rect{left: px(40, s), top: px(346, s), right: px(148, s), bottom: px(372, s)}, f.value, colTextBody, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)

	yOffset := 0.0
	if allowUserUnlock {
		drawRoundRect(hdc, px(24, s), px(396, s), rc.right-px(24, s), px(522, s), px(10, s), colWhite, colBorder, 1)
		drawText(hdc, tr.UnlockSectionHeading, rect{left: px(40, s), top: px(404, s), right: rc.right - px(40, s), bottom: px(424, s)}, f.label, colTextMuted, dtLeft|dtSingleLine|dtNoPrefix)
		drawText(hdc, tr.UnlockNotice, rect{left: px(40, s), top: px(426, s), right: rc.right - px(40, s), bottom: px(466, s)}, f.mutedSm, colTextMuted, dtLeft|dtWordBreak|dtNoPrefix)
		drawText(hdc, tr.UnlockPasswordLabel, rect{left: px(40, s), top: px(476, s), right: px(190, s), bottom: px(504, s)}, f.value, colTextBody, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)
		yOffset = 136.0
	}

	paintCountdownBar(hdc, s, f, tr.CountdownFmt, rc.right, 396+yOffset, remaining, total)
	paintAlertFrame(hdc, rc, px(4, s), colAlertBorder)
}

func paintHeaderBand(hdc uintptr, width int32, s float64, f uiFontSet, orgName string, logo []byte, logoW, logoH int, accentCol uint32, badgeText string) {
	headerH := px(80, s)
	fillSolidRect(hdc, rect{left: 0, top: 0, right: width, bottom: headerH}, colWhite)
	fillSolidRect(hdc, rect{left: 0, top: 0, right: width, bottom: px(4, s)}, accentCol)
	fillSolidRect(hdc, rect{left: 0, top: headerH - 1, right: width, bottom: headerH}, colBorder)

	if len(logo) > 0 && logoW > 0 && logoH > 0 {
		logoX := px(24, s)
		logoY := px(4, s) + (headerH-px(4, s)-int32(logoH))/2
		blitBGRA(hdc, logoX, logoY, logoW, logoH, logo)
	} else {
		drawText(hdc, defaultStr(strings.ToUpper(strings.TrimSpace(orgName)), "MY ORGANIZATION"), rect{left: px(24, s), top: px(20, s), right: px(240, s), bottom: px(60, s)}, f.title, colBrandNavy, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)
	}

	badgeW := px(116, s)
	badgeH := px(24, s)
	badgeR := width - px(24, s)
	badgeL := badgeR - badgeW
	badgeT := (headerH - badgeH) / 2
	drawRoundRect(hdc, badgeL, badgeT, badgeR, badgeT+badgeH, px(12, s), colBadgeBg, colBrandSky, 1)
	drawText(hdc, badgeText, rect{left: badgeL, top: badgeT, right: badgeR, bottom: badgeT + badgeH}, f.badge, colPrimary, dtCenter|dtVCenter|dtSingleLine|dtNoPrefix)
}

func paintInfoRow(hdc uintptr, s float64, f uiFontSet, yLogical float64, rightEdge int32, label, val string, valCol uint32) {
	top := px(yLogical, s)
	bot := px(yLogical+20, s)
	drawText(hdc, label, rect{left: px(40, s), top: top, right: px(146, s), bottom: bot}, f.label, colTextMuted, dtLeft|dtVCenter|dtSingleLine|dtNoPrefix)
	drawText(hdc, val, rect{left: px(148, s), top: top, right: rightEdge - px(40, s), bottom: bot}, f.value, valCol, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
}

func paintCountdownBar(hdc uintptr, s float64, f uiFontSet, countdownFmt string, width int32, yLogical float64, remaining, total int) {
	fillSolidRect(hdc, rect{left: 0, top: px(yLogical-4, s), right: width, bottom: px(yLogical+34, s)}, colCanvas)

	left := px(24, s)
	right := width - px(24, s)
	drawText(hdc, branding.FormatInt(countdownFmt, remaining), rect{left: left, top: px(yLogical, s), right: right, bottom: px(yLogical+18, s)}, f.mutedSm, colTextMuted, dtLeft|dtSingleLine|dtNoPrefix)

	trackT := px(yLogical+22, s)
	trackB := px(yLogical+28, s)
	trackW := right - left
	drawRoundRect(hdc, left, trackT, right, trackB, px(3, s), colBorder, colBorder, 0)

	if total > 0 && remaining > 0 {
		frac := float64(remaining) / float64(total)
		if frac > 1 {
			frac = 1
		}
		fillW := int32(math.Round(float64(trackW) * frac))
		if fillW < px(6, s) {
			fillW = px(6, s)
		}
		barCol := colBrandSky
		if remaining <= 10 {
			barCol = colDangerBorder
		}
		drawRoundRect(hdc, left, trackT, left+fillW, trackB, px(3, s), barCol, barCol, 0)
	}
}

func enableDPIAwareness() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		if ret, _, _ := procSetProcessDpiAwarenessCtx.Call(dpiAwarePerMonitorV2); ret != 0 {
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

func windowDPIScale(hwnd windows.Handle) float64 {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if dpi, _, _ := procGetDpiForWindow.Call(uintptr(hwnd)); dpi > 0 {
			return float64(dpi) / 96.0
		}
	}
	return 1.0
}

func px(logical float64, scale float64) int32 {
	return int32(math.Round(logical * scale))
}

func applyModernDWM(hwnd windows.Handle) {
	if procDwmSetWindowAttr.Find() != nil {
		return
	}
	corner := uint32(dwmCornerRound)
	_, _, _ = procDwmSetWindowAttr.Call(uintptr(hwnd), dwmWindowCornerPref, uintptr(unsafe.Pointer(&corner)), 4)
	capColor := colWhite
	_, _, _ = procDwmSetWindowAttr.Call(uintptr(hwnd), dwmCaptionColor, uintptr(unsafe.Pointer(&capColor)), 4)
	bdrColor := colAlertBorder
	_, _, _ = procDwmSetWindowAttr.Call(uintptr(hwnd), dwmBorderColor, uintptr(unsafe.Pointer(&bdrColor)), 4)
}

func applyRoundedCorners(hwnd windows.Handle) {
	if procDwmSetWindowAttr.Find() != nil {
		return
	}
	corner := uint32(dwmCornerRound)
	_, _, _ = procDwmSetWindowAttr.Call(uintptr(hwnd), dwmWindowCornerPref, uintptr(unsafe.Pointer(&corner)), 4)
	bdrColor := colAlertBorder
	_, _, _ = procDwmSetWindowAttr.Call(uintptr(hwnd), dwmBorderColor, uintptr(unsafe.Pointer(&bdrColor)), 4)
}

func ensureTopmost(hwnd windows.Handle) {
	if hwnd == 0 {
		return
	}
	_, _, _ = procSetWindowPos.Call(uintptr(hwnd), hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
}

func showTopmostDialog(hwnd, focusChild windows.Handle) {
	if hwnd == 0 {
		return
	}
	_, _, _ = procSetWindowPos.Call(uintptr(hwnd), hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpShowWindow)
	_, _, _ = procShowWindow.Call(uintptr(hwnd), 5)
	_, _, _ = procBringWindowToTop.Call(uintptr(hwnd))
	_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
	if focusChild != 0 {
		_, _, _ = procSetFocus.Call(uintptr(focusChild))
	}
	_, _, _ = procUpdateWindow.Call(uintptr(hwnd))
}

func getModuleHandle() windows.Handle {
	var h windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &h)
	return h
}

func loadCursor(id uintptr) windows.Handle {
	cur, _, _ := procLoadCursorW.Call(0, id)
	return windows.Handle(cur)
}

func registerWindowClass(hInst windows.Handle, className *uint16, wndProc uintptr) {
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hCursor:       loadCursor(idcArrow),
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
}

func createRawWindow(hInst windows.Handle, className *uint16, title string, style, exStyle uint32, x, y, w, h int32) windows.Handle {
	hwnd, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, uintptr(hInst), 0,
	)
	return windows.Handle(hwnd)
}

func createCenteredDialog(hInst windows.Handle, className *uint16, title string, style, exStyle uint32, clientW, clientH float64, outScale *float64) windows.Handle {
	// Create hidden first so measuring DPI never triggers a premature WM_DESTROY/WM_QUIT.
	cleanStyle := style &^ wsVisible
	hwnd := createRawWindow(hInst, className, title, cleanStyle, exStyle, 0, 0, 100, 100)
	scale := windowDPIScale(hwnd)
	if outScale != nil {
		*outScale = scale
	}

	r := rect{left: 0, top: 0, right: px(clientW, scale), bottom: px(clientH, scale)}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), uintptr(cleanStyle), 0, uintptr(exStyle))
	winW := r.right - r.left
	winH := r.bottom - r.top

	var wa rect
	if ok, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0); ok == 0 {
		wa = rect{right: 1280, bottom: 720}
	}
	x := wa.left + ((wa.right-wa.left)-winW)/2
	y := wa.top + ((wa.bottom-wa.top)-winH)/2
	if x < wa.left {
		x = wa.left
	}
	if y < wa.top {
		y = wa.top
	}

	zOrder := uintptr(0)
	swpFlags := uintptr(swpNoZOrder | swpNoActivate)
	if exStyle&wsExTopmost != 0 {
		zOrder = hwndTopmost
		swpFlags = swpNoActivate
	}
	_, _, _ = procSetWindowPos.Call(uintptr(hwnd), zOrder, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), swpFlags)
	applyModernDWM(hwnd)
	return hwnd
}

func createChild(hInst, parent windows.Handle, className, text string, style, exStyle uint32, x, y, w, h, id int32) windows.Handle {
	hwnd, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(utf16Ptr(className))),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(parent), uintptr(id), uintptr(hInst), 0,
	)
	return windows.Handle(hwnd)
}

func createSegoeFont(heightPx int32, weight int32) uintptr {
	h, _, _ := procCreateFontW.Call(
		uintptr(-heightPx), // negative = character height in device pixels
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		1, // DEFAULT_CHARSET
		0, 0,
		5, // CLEARTYPE_QUALITY
		0,
		uintptr(unsafe.Pointer(utf16Ptr("Segoe UI"))),
	)
	return h
}

func fillSolidRect(hdc uintptr, rc rect, color uint32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(color))
	if brush == 0 {
		return
	}
	_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), brush)
	_, _, _ = procDeleteObject.Call(brush)
}

func paintAlertFrame(hdc uintptr, rc rect, thickness int32, color uint32) {
	if thickness < 1 {
		thickness = 1
	}
	fillSolidRect(hdc, rect{left: rc.left, top: rc.top, right: rc.right, bottom: rc.top + thickness}, color)
	fillSolidRect(hdc, rect{left: rc.left, top: rc.bottom - thickness, right: rc.right, bottom: rc.bottom}, color)
	fillSolidRect(hdc, rect{left: rc.left, top: rc.top, right: rc.left + thickness, bottom: rc.bottom}, color)
	fillSolidRect(hdc, rect{left: rc.right - thickness, top: rc.top, right: rc.right, bottom: rc.bottom}, color)
}

func drawRoundRect(hdc uintptr, left, top, right, bottom, radius int32, fillCol, borderCol uint32, borderWidth int32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(fillCol))
	penStyle := uintptr(psSolid)
	if borderWidth <= 0 {
		penStyle = psNull
	}
	pen, _, _ := procCreatePen.Call(penStyle, uintptr(borderWidth), uintptr(borderCol))

	oldBrush, _, _ := procSelectObject.Call(hdc, brush)
	oldPen, _, _ := procSelectObject.Call(hdc, pen)
	_, _, _ = procRoundRect.Call(hdc, uintptr(left), uintptr(top), uintptr(right), uintptr(bottom), uintptr(radius), uintptr(radius))
	_, _, _ = procSelectObject.Call(hdc, oldBrush)
	_, _, _ = procSelectObject.Call(hdc, oldPen)
	_, _, _ = procDeleteObject.Call(brush)
	_, _, _ = procDeleteObject.Call(pen)
}

func drawEllipse(hdc uintptr, left, top, right, bottom int32, fillCol, borderCol uint32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(fillCol))
	pen, _, _ := procCreatePen.Call(psSolid, 1, uintptr(borderCol))
	oldBrush, _, _ := procSelectObject.Call(hdc, brush)
	oldPen, _, _ := procSelectObject.Call(hdc, pen)
	_, _, _ = procEllipse.Call(hdc, uintptr(left), uintptr(top), uintptr(right), uintptr(bottom))
	_, _, _ = procSelectObject.Call(hdc, oldBrush)
	_, _, _ = procSelectObject.Call(hdc, oldPen)
	_, _, _ = procDeleteObject.Call(brush)
	_, _, _ = procDeleteObject.Call(pen)
}

func drawText(hdc uintptr, text string, rc rect, font uintptr, color uint32, flags uint32) {
	if text == "" {
		return
	}
	var oldFont uintptr
	if font != 0 {
		oldFont, _, _ = procSelectObject.Call(hdc, font)
	}
	_, _, _ = procSetBkMode.Call(hdc, transparentBk)
	_, _, _ = procSetTextColor.Call(hdc, uintptr(color))
	_, _, _ = procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(utf16Ptr(text))), uintptr(^uint32(0)), uintptr(unsafe.Pointer(&rc)), uintptr(flags))
	if oldFont != 0 {
		_, _, _ = procSelectObject.Call(hdc, oldFont)
	}
}

func blitBGRA(hdc uintptr, dstX, dstY int32, w, h int, pixels []byte) {
	if len(pixels) < w*h*4 {
		return
	}
	bmi := bitmapInfoHeader{
		biSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		biWidth:    int32(w),
		biHeight:   -int32(h), // negative height = top-down BGRA rows
		biPlanes:   1,
		biBitCount: 32,
	}
	_, _, _ = procSetDIBitsToDevice.Call(
		hdc,
		uintptr(dstX), uintptr(dstY),
		uintptr(w), uintptr(h),
		0, 0, 0, uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bmi)),
		0,
	)
}

func setDateTimePickers(hDate, hTime windows.Handle, t time.Time) {
	st := systemTime{
		wYear:   uint16(t.Year()),
		wMonth:  uint16(t.Month()),
		wDay:    uint16(t.Day()),
		wHour:   uint16(t.Hour()),
		wMinute: uint16(t.Minute()),
		wSecond: uint16(t.Second()),
	}
	_, _, _ = procSendMessageW.Call(uintptr(hDate), dtmSetSysTime, 0, uintptr(unsafe.Pointer(&st)))
	_, _, _ = procSendMessageW.Call(uintptr(hTime), dtmSetSysTime, 0, uintptr(unsafe.Pointer(&st)))
}

func readDateTimePickers(hDate, hTime windows.Handle) time.Time {
	var sd, st systemTime
	_, _, _ = procSendMessageW.Call(uintptr(hDate), dtmGetSysTime, 0, uintptr(unsafe.Pointer(&sd)))
	_, _, _ = procSendMessageW.Call(uintptr(hTime), dtmGetSysTime, 0, uintptr(unsafe.Pointer(&st)))
	return time.Date(int(sd.wYear), time.Month(sd.wMonth), int(sd.wDay), int(st.wHour), int(st.wMinute), int(st.wSecond), 0, time.Local)
}

func runDialogMessageLoop(dlg windows.Handle) {
	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		if dlg != 0 {
			if handled, _, _ := procIsDialogMessageW.Call(uintptr(dlg), uintptr(unsafe.Pointer(&m))); handled != 0 {
				continue
			}
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func utf16Ptr(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func currentLocalUser() string {
	u := os.Getenv("USERNAME")
	d := os.Getenv("USERDOMAIN")
	if d != "" && u != "" {
		return d + `\` + u
	}
	return u
}

// GetOwnExeOldPath returns the rollback backup path next to the current tier2-agent.exe.
func GetOwnExeOldPath() (string, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	clean := filepath.Clean(exe)
	return clean, clean + ".old", nil
}

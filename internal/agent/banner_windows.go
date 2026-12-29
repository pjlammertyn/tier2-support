//go:build windows

package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/branding"
)

var (
	shell32DLL                 = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW       = shell32DLL.NewProc("Shell_NotifyIconW")
	procGetCursorPos           = user32DLL.NewProc("GetCursorPos")
	procPostMessageW           = user32DLL.NewProc("PostMessageW")
	procSetCursor              = user32DLL.NewProc("SetCursor")
	procSetCapture             = user32DLL.NewProc("SetCapture")
	procReleaseCapture         = user32DLL.NewProc("ReleaseCapture")
	procCreateIconIndirect     = user32DLL.NewProc("CreateIconIndirect")
	procDestroyIcon            = user32DLL.NewProc("DestroyIcon")
	procRegisterWindowMessageW = user32DLL.NewProc("RegisterWindowMessageW")
	procCreateDIBSection       = gdi32DLL.NewProc("CreateDIBSection")
	procCreateBitmap           = gdi32DLL.NewProc("CreateBitmap")
	procMoveToEx               = gdi32DLL.NewProc("MoveToEx")
	procLineTo                 = gdi32DLL.NewProc("LineTo")
)

const (
	wsExNoActivate   = 0x08000000
	swHide           = 0
	swShowNoActivate = 4
	hwndTopmost      = ^uintptr(0) // (HWND)-1

	wmSetCursor      = 0x0020
	wmLButtonDblClk  = 0x0203
	wmCaptureChanged = 0x0215
	wmTrayIcon       = 0x8001 // WM_APP + 1

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	timerBannerAnim = 2
	timerTrayBlink  = 3

	bannerExitUserDisconnect = 10
)

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             windows.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     windows.Handle
}

type iconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type bitmapInfo struct {
	bmiHeader bitmapInfoHeader
	bmiColors [1]uint32
}

type bannerSlideState struct {
	pinned     bool
	revealed   bool
	currentY   int32
	hidden     bool
	leaveTicks int
	winX       int32
	winW       int32
	winH       int32
	screenW    int32
	triggerPx  int32
	zonePadPx  int32
	minStepPx  int32
	graceTicks int
}

func newBannerSlideState(winX, winW, winH, screenW int32, scale float64) bannerSlideState {
	trig := px(3, scale)
	if trig < 3 {
		trig = 3
	}
	pad := px(8, scale)
	if pad < 6 {
		pad = 6
	}
	minStep := px(3, scale)
	if minStep < 2 {
		minStep = 2
	}
	return bannerSlideState{
		pinned:     true,
		revealed:   true,
		currentY:   0,
		hidden:     false,
		winX:       winX,
		winW:       winW,
		winH:       winH,
		screenW:    screenW,
		triggerPx:  trig,
		zonePadPx:  pad,
		minStepPx:  minStep,
		graceTicks: 16, // ~480 ms at 30 ms ticks
	}
}

func (s *bannerSlideState) togglePin() {
	s.pinned = !s.pinned
	s.revealed = s.pinned
	s.leaveTicks = 0
}

func (s *bannerSlideState) revealFromTray() {
	s.revealed = true
	s.leaveTicks = 0
}

func (s *bannerSlideState) step(cursorX, cursorY int32) (moved bool, showNoActivate bool, hideWindow bool) {
	if !s.pinned {
		onTopEdge := cursorX >= 0 && cursorX < s.screenW && cursorY <= s.triggerPx
		inBannerZone := cursorX >= s.winX-s.zonePadPx &&
			cursorX <= s.winX+s.winW+s.zonePadPx &&
			cursorY >= 0 && cursorY <= s.winH+s.zonePadPx

		if !s.revealed && onTopEdge {
			s.revealed = true
			s.leaveTicks = 0
		} else if s.revealed {
			if inBannerZone || onTopEdge {
				s.leaveTicks = 0
			} else {
				s.leaveTicks++
				if s.leaveTicks >= s.graceTicks {
					s.revealed = false
				}
			}
		}
	}

	targetY := -s.winH
	if s.pinned || s.revealed {
		targetY = 0
	}

	if s.currentY != targetY {
		if s.hidden && targetY == 0 {
			showNoActivate = true
			s.hidden = false
		}
		delta := targetY - s.currentY
		stepY := delta / 3
		if delta > 0 && stepY < s.minStepPx {
			stepY = s.minStepPx
			if stepY > delta {
				stepY = delta
			}
		} else if delta < 0 && stepY > -s.minStepPx {
			stepY = -s.minStepPx
			if stepY < delta {
				stepY = delta
			}
		}
		s.currentY += stepY
		moved = true
		if s.currentY == -s.winH && !s.hidden {
			hideWindow = true
			s.hidden = true
		}
	}
	return moved, showNoActivate, hideWindow
}

// DesktopBannerProcess spawns the persistent always-on-top active session banner in WinSta0\Default.
func DesktopBannerProcess(techName, ticketRef string, unattended bool, opts UIOptions) (BannerHandle, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	mode := "attended"
	if unattended {
		mode = "unattended"
	}
	hEvent, eventName, _ := createBannerStopEvent()
	hConnEvent, connEventName, _ := createBannerNamedEvent("Tier2BannerConn")
	args := []string{
		"--ui-banner",
		"--tech", techName,
		"--ticket", ticketRef,
		"--mode", mode,
		"--branding-stdin",
	}
	if eventName != "" {
		args = append(args, "--stop-event", eventName)
	}
	if connEventName != "" {
		args = append(args, "--connected-event", connEventName)
	}
	stdinBytes, _ := json.Marshal(opts)
	hProc, _, err := StartProcessInActiveUserSessionWithInput(exe, args, stdinBytes)
	if err != nil {
		if hEvent != 0 {
			_ = windows.CloseHandle(hEvent)
		}
		if hConnEvent != 0 {
			_ = windows.CloseHandle(hConnEvent)
		}
		return nil, err
	}
	h := &winBannerHandle{
		proc:         hProc,
		stopEvent:    hEvent,
		connEvent:    hConnEvent,
		disconnectCh: make(chan struct{}),
		waitDone:     make(chan struct{}),
	}
	go func() {
		defer close(h.waitDone)
		_, _ = windows.WaitForSingleObject(hProc, windows.INFINITE)
		var exitCode uint32
		exitErr := windows.GetExitCodeProcess(hProc, &exitCode)
		h.mu.Lock()
		if !h.closed && exitErr == nil && exitCode == bannerExitUserDisconnect {
			close(h.disconnectCh)
		}
		h.mu.Unlock()
	}()
	return h, nil
}

type winBannerHandle struct {
	mu           sync.Mutex
	closed       bool
	proc         windows.Handle
	stopEvent    windows.Handle
	connEvent    windows.Handle
	disconnectCh chan struct{}
	waitDone     chan struct{}
}

func (b *winBannerHandle) DisconnectRequested() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.disconnectCh
}

func (b *winBannerHandle) SetConnected(connected bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed || b.connEvent == 0 {
		b.mu.Unlock()
		return
	}
	connEv := b.connEvent
	b.mu.Unlock()
	if connected {
		_ = windows.SetEvent(connEv)
	} else {
		_ = windows.ResetEvent(connEv)
	}
}

func (b *winBannerHandle) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	stopEv := b.stopEvent
	connEv := b.connEvent
	proc := b.proc
	b.stopEvent = 0
	b.connEvent = 0
	b.proc = 0
	waitDone := b.waitDone
	b.mu.Unlock()

	if connEv != 0 {
		_ = windows.CloseHandle(connEv)
	}
	if stopEv != 0 {
		_ = windows.SetEvent(stopEv)
		if proc != 0 && waitDone != nil {
			select {
			case <-waitDone:
			case <-time.After(1500 * time.Millisecond):
				_ = windows.TerminateProcess(proc, 0)
				<-waitDone
			}
		}
		_ = windows.CloseHandle(stopEv)
	} else if proc != 0 {
		_ = windows.TerminateProcess(proc, 0)
		if waitDone != nil {
			<-waitDone
		}
	}
	var err error
	if proc != 0 {
		err = windows.CloseHandle(proc)
	}
	return err
}

func createBannerStopEvent() (windows.Handle, string, error) {
	return createBannerNamedEvent("Tier2BannerStop")
}

func createBannerNamedEvent(prefix string) (windows.Handle, string, error) {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	baseName := fmt.Sprintf("%s-%d-%d-%s", prefix, os.Getpid(), time.Now().UnixNano(), hex.EncodeToString(rnd[:]))

	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;0x00100000;;;WD)")
	if err == nil {
		sa := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
		globalName := "Global\\" + baseName
		if h, createErr := windows.CreateEvent(&sa, 1, 0, utf16Ptr(globalName)); createErr == nil && h != 0 {
			return h, globalName, nil
		}
	}

	localName := "Local\\" + baseName
	h, err := windows.CreateEvent(nil, 1, 0, utf16Ptr(localName))
	if err != nil {
		return 0, "", err
	}
	return h, localName, nil
}

// RunBannerUI renders the persistent pinnable top-of-screen active support banner and blinking tray icon.
func RunBannerUI(techName, ticketRef string, unattended bool, opts UIOptions, stopEventName, connectedEventName string) int {
	// Win32 HWNDs have strict OS-thread affinity; lock this goroutine so GetMessageW always pumps hwnd's thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enableDPIAwareness()
	tr, orgName := resolveUIOptions(opts)
	hInst := getModuleHandle()
	className := utf16Ptr("Tier2BannerClass")

	scale := 1.0
	var fonts uiFontSet
	var logoPixels []byte
	var logoW, logoH int
	var hwnd windows.Handle

	tech := defaultStr(techName, tr.FallbackTech)
	tkt := defaultStr(ticketRef, "—")
	bannerFmt := tr.BannerAttendedFmt
	if unattended {
		bannerFmt = tr.BannerUnattendedFmt
	}
	label := branding.FormatBanner(bannerFmt, tech, tkt)
	approvedLabel := defaultStr(tr.BannerStatusApproved, "Approved")
	connectedLabel := defaultStr(tr.BannerStatusConnected, "Connected")
	discLabel := defaultStr(tr.BtnBannerDisconnect, "Disconnect")
	winTitle := defaultStr(tr.BannerWindowTitle, orgName+" Tier2 Support")

	var hConnEvent windows.Handle
	if connectedEventName != "" {
		if hEv, err := windows.OpenEvent(windows.SYNCHRONIZE, false, utf16Ptr(connectedEventName)); err == nil && hEv != 0 {
			hConnEvent = hEv
			defer func() { _ = windows.CloseHandle(hConnEvent) }()
		}
	}
	pollConnected := func() bool {
		if hConnEvent == 0 {
			return false
		}
		res, _ := windows.WaitForSingleObject(hConnEvent, 0)
		return res == windows.WAIT_OBJECT_0
	}
	viewerConnected := pollConnected()
	currentTooltip := func() string {
		st := approvedLabel
		if viewerConnected {
			st = connectedLabel
		}
		return st + " — " + defaultStr(label, winTitle)
	}

	iconActive := createTrayIcon(true)
	iconAlt := createTrayIcon(false)
	blinkOn := true
	curHand := loadCursor(idcHand)
	curArrow := loadCursor(idcArrow)

	screenW, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	var state bannerSlideState
	var pinRect rect
	var dotRect rect
	var disconnectRect rect
	var trackingMouse bool
	var pinHovered, pinPressed bool
	var discHovered, discPressed bool
	var userDisconnected bool
	var connPollTick int

	taskbarCreatedMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16Ptr("TaskbarCreated"))))

	wndProc := syscall.NewCallback(func(h windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
		if taskbarCreatedMsg != 0 && uintptr(msg) == taskbarCreatedMsg {
			ic := iconActive
			if !blinkOn {
				ic = iconAlt
			}
			addOrUpdateTrayIcon(h, ic, currentTooltip(), nimAdd)
			return 0
		}

		switch msg {
		case wmEraseBkgnd:
			return 1
		case wmMouseMove:
			if !trackingMouse {
				tme := trackMouseEventStruct{
					cbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
					dwFlags:   tmeLeave,
					hwndTrack: h,
				}
				_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
				trackingMouse = true
			}
			x, y := lParamXY(lParam)
			nowPinHover := ptInRect(pinRect, x, y)
			if nowPinHover != pinHovered {
				pinHovered = nowPinHover
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&pinRect)), 0)
			}
			nowDiscHover := ptInRect(disconnectRect, x, y)
			if nowDiscHover != discHovered {
				discHovered = nowDiscHover
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&disconnectRect)), 0)
			}
			return 0
		case wmMouseLeave:
			trackingMouse = false
			if pinHovered || pinPressed {
				pinHovered = false
				pinPressed = false
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&pinRect)), 0)
			}
			if discHovered || discPressed {
				discHovered = false
				discPressed = false
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&disconnectRect)), 0)
			}
			return 0
		case wmSetCursor:
			if uint16(lParam&0xFFFF) == 1 {
				var pt point
				if ok, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt))); ok != 0 {
					lx := pt.x - state.winX
					ly := pt.y - state.currentY
					if ptInRect(pinRect, lx, ly) || ptInRect(disconnectRect, lx, ly) {
						_, _, _ = procSetCursor.Call(uintptr(curHand))
						return 1
					}
				}
				_, _, _ = procSetCursor.Call(uintptr(curArrow))
				return 1
			}
		case wmLButtonDown:
			x, y := lParamXY(lParam)
			if ptInRect(pinRect, x, y) {
				pinPressed = true
				_, _, _ = procSetCapture.Call(uintptr(h))
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&pinRect)), 0)
				return 0
			}
			if ptInRect(disconnectRect, x, y) {
				discPressed = true
				_, _, _ = procSetCapture.Call(uintptr(h))
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&disconnectRect)), 0)
				return 0
			}
		case wmLButtonUp:
			x, y := lParamXY(lParam)
			wasPinPressed := pinPressed
			wasDiscPressed := discPressed
			pinPressed = false
			discPressed = false
			if wasPinPressed || wasDiscPressed {
				_, _, _ = procReleaseCapture.Call()
			}
			if wasPinPressed {
				if ptInRect(pinRect, x, y) {
					state.togglePin()
				}
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&pinRect)), 0)
			}
			if wasDiscPressed {
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&disconnectRect)), 0)
				if ptInRect(disconnectRect, x, y) {
					userDisconnected = true
					_, _, _ = procPostMessageW.Call(uintptr(h), wmClose, 0, 0)
				}
			}
			return 0
		case wmCaptureChanged:
			if pinPressed {
				pinPressed = false
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&pinRect)), 0)
			}
			if discPressed {
				discPressed = false
				_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&disconnectRect)), 0)
			}
			return 0
		case wmTrayIcon:
			if lParam == wmLButtonUp || lParam == wmLButtonDblClk {
				wasHidden := state.hidden
				state.revealFromTray()
				if wasHidden {
					state.hidden = false
					_, _, _ = procShowWindow.Call(uintptr(h), swShowNoActivate)
					_, _, _ = procSetWindowPos.Call(uintptr(h), hwndTopmost, uintptr(state.winX), uintptr(state.currentY), uintptr(state.winW), uintptr(state.winH), swpNoActivate)
				}
			}
			return 0
		case wmTimer:
			switch wParam {
			case timerBannerAnim:
				connPollTick++
				if connPollTick >= 10 {
					connPollTick = 0
					if nowConn := pollConnected(); nowConn != viewerConnected {
						viewerConnected = nowConn
						ic := iconActive
						if !blinkOn {
							ic = iconAlt
						}
						addOrUpdateTrayIcon(h, ic, currentTooltip(), nimModify)
						_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
					}
				}
				var pt point
				if ok, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt))); ok == 0 {
					return 0
				}
				moved, showNoAct, hideWin := state.step(pt.x, pt.y)
				if showNoAct {
					_, _, _ = procShowWindow.Call(uintptr(h), swShowNoActivate)
				}
				if moved || showNoAct {
					_, _, _ = procSetWindowPos.Call(uintptr(h), hwndTopmost, uintptr(state.winX), uintptr(state.currentY), uintptr(state.winW), uintptr(state.winH), swpNoActivate)
				}
				if hideWin {
					_, _, _ = procShowWindow.Call(uintptr(h), swHide)
				}
			case timerTrayBlink:
				blinkOn = !blinkOn
				connChanged := false
				if nowConn := pollConnected(); nowConn != viewerConnected {
					viewerConnected = nowConn
					connChanged = true
				}
				ic := iconActive
				if !blinkOn {
					ic = iconAlt
				}
				addOrUpdateTrayIcon(h, ic, currentTooltip(), nimModify)
				if !state.hidden {
					ensureTopmost(h)
					if connChanged {
						_, _, _ = procInvalidateRect.Call(uintptr(h), 0, 0)
					} else {
						_, _, _ = procInvalidateRect.Call(uintptr(h), uintptr(unsafe.Pointer(&dotRect)), 0)
					}
				}
			}
			return 0
		case wmPaint:
			var ps paintStruct
			hdc, _, _ := procBeginPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			var rc rect
			_, _, _ = procGetClientRect.Call(uintptr(h), uintptr(unsafe.Pointer(&rc)))
			fillSolidRect(hdc, rc, colBannerBg)

			if pinPressed {
				drawRoundRect(hdc, pinRect.left, pinRect.top, pinRect.right, pinRect.bottom, px(6, scale), colPrimaryPress, colBrandSky, 1)
			} else if pinHovered {
				drawRoundRect(hdc, pinRect.left, pinRect.top, pinRect.right, pinRect.bottom, px(6, scale), colPrimaryHover, colBrandSky, 1)
			} else if state.pinned {
				drawRoundRect(hdc, pinRect.left, pinRect.top, pinRect.right, pinRect.bottom, px(6, scale), rgbColor(39, 73, 102), rgbColor(58, 100, 134), 1)
			}
			drawPushpinIcon(hdc, pinRect, scale, state.pinned, pinHovered)

			divX := px(42, scale)
			fillSolidRect(hdc, rect{left: divX, top: px(9, scale), right: divX + 1, bottom: rc.bottom - px(10, scale)}, rgbColor(51, 83, 110))

			var dotCol uint32
			if viewerConnected {
				dotCol = colEmerald
				if !blinkOn {
					dotCol = rgbColor(16, 128, 92)
				}
			} else {
				dotCol = rgbColor(245, 158, 11) // #F59E0B amber
				if !blinkOn {
					dotCol = rgbColor(180, 83, 9) // #B45309 dim amber
				}
			}
			dotD := px(10, scale)
			dotX := px(52, scale)
			dotY := (rc.bottom - dotD) / 2
			drawEllipse(hdc, dotX, dotY, dotX+dotD, dotY+dotD, dotCol, dotCol)

			textL := dotX + px(18, scale)
			if len(logoPixels) > 0 && logoW > 0 {
				logoY := (rc.bottom - int32(logoH)) / 2
				blitBGRA(hdc, textL, logoY, logoW, logoH, logoPixels)
				textL += int32(logoW) + px(12, scale)
			}

			pillRect := rect{left: textL, top: px(8, scale), right: textL + px(92, scale), bottom: rc.bottom - px(8, scale)}
			if viewerConnected {
				drawRoundRect(hdc, pillRect.left, pillRect.top, pillRect.right, pillRect.bottom, px(10, scale), rgbColor(6, 95, 70), rgbColor(16, 185, 129), 1)
				drawText(hdc, connectedLabel, pillRect, fonts.badge, colWhite, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
			} else {
				drawRoundRect(hdc, pillRect.left, pillRect.top, pillRect.right, pillRect.bottom, px(10, scale), rgbColor(120, 53, 15), rgbColor(245, 158, 11), 1)
				drawText(hdc, approvedLabel, pillRect, fonts.badge, rgbColor(254, 243, 199), dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)
			}
			textL = pillRect.right + px(10, scale)

			drawText(hdc, label, rect{left: textL, top: 0, right: disconnectRect.left - px(10, scale), bottom: rc.bottom}, fonts.button, colWhite, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)

			discFill := rgbColor(185, 28, 28)   // #B91C1C
			discBorder := rgbColor(239, 68, 68) // #EF4444
			if discPressed {
				discFill = rgbColor(153, 27, 27) // #991B1B
				discBorder = rgbColor(252, 165, 165)
			} else if discHovered {
				discFill = rgbColor(220, 38, 38) // #DC2626
				discBorder = rgbColor(252, 165, 165)
			}
			drawRoundRect(hdc, disconnectRect.left, disconnectRect.top, disconnectRect.right, disconnectRect.bottom, px(6, scale), discFill, discBorder, 1)
			drawText(hdc, discLabel, disconnectRect, fonts.button, colWhite, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis|dtNoPrefix)

			paintAlertFrame(hdc, rc, px(3, scale), colAlertBorder)

			_, _, _ = procEndPaint.Call(uintptr(h), uintptr(unsafe.Pointer(&ps)))
			return 0
		case wmClose:
			_, _, _ = procDestroyWindow.Call(uintptr(h))
			return 0
		case wmDestroy:
			_, _, _ = procKillTimer.Call(uintptr(h), timerBannerAnim)
			_, _, _ = procKillTimer.Call(uintptr(h), timerTrayBlink)
			deleteTrayIcon(h)
			if iconActive != 0 {
				_, _, _ = procDestroyIcon.Call(uintptr(iconActive))
				iconActive = 0
			}
			if iconAlt != 0 {
				_, _, _ = procDestroyIcon.Call(uintptr(iconAlt))
				iconAlt = 0
			}
			fonts.destroy()
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(uintptr(h), uintptr(msg), wParam, lParam)
		return ret
	})

	registerWindowClass(hInst, className, wndProc)
	hwnd = createRawWindow(hInst, className, winTitle, wsPopup, wsExTopmost|wsExToolWin|wsExNoActivate, 0, 0, 740, 40)
	scale = windowDPIScale(hwnd)
	winW := px(740, scale)
	winH := px(40, scale)
	x := (int32(screenW) - winW) / 2
	if x < 0 {
		x = 0
	}
	state = newBannerSlideState(x, winW, winH, int32(screenW), scale)
	pinRect = rect{left: px(8, scale), top: px(6, scale), right: px(36, scale), bottom: winH - px(6, scale)}
	dotRect = rect{left: px(50, scale), top: px(8, scale), right: px(66, scale), bottom: winH - px(6, scale)}
	disconnectRect = rect{left: winW - px(112, scale), top: px(6, scale), right: winW - px(8, scale), bottom: winH - px(6, scale)}

	_, _, _ = procSetWindowPos.Call(uintptr(hwnd), hwndTopmost, uintptr(x), 0, uintptr(winW), uintptr(winH), swpNoActivate)
	applyRoundedCorners(hwnd)
	fonts = newUIFontSet(scale)
	logoPixels, logoW, logoH, _ = renderLogoBGRAFromBase64(opts.LogoBase64, int(px(86, scale)), int(px(28, scale)), 30, 58, 82)

	addOrUpdateTrayIcon(hwnd, iconActive, currentTooltip(), nimAdd)
	_, _, _ = procSetTimer.Call(uintptr(hwnd), timerBannerAnim, 30, 0)
	_, _, _ = procSetTimer.Call(uintptr(hwnd), timerTrayBlink, 600, 0)

	watchBannerExitSignals(hwnd, stopEventName)

	_, _, _ = procShowWindow.Call(uintptr(hwnd), swShowNoActivate)
	_, _, _ = procUpdateWindow.Call(uintptr(hwnd))
	runDialogMessageLoop(0)
	if userDisconnected {
		return bannerExitUserDisconnect
	}
	return 0
}

func watchBannerExitSignals(hwnd windows.Handle, stopEventName string) {
	if stopEventName != "" {
		go func() {
			hEv, err := windows.OpenEvent(windows.SYNCHRONIZE, false, utf16Ptr(stopEventName))
			if err != nil || hEv == 0 {
				return
			}
			_, _ = windows.WaitForSingleObject(hEv, windows.INFINITE)
			_ = windows.CloseHandle(hEv)
			_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
	}()
}

func lParamXY(lParam uintptr) (int32, int32) {
	return int32(int16(lParam & 0xFFFF)), int32(int16((lParam >> 16) & 0xFFFF))
}

func ptInRect(r rect, x, y int32) bool {
	return x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

func drawPushpinIcon(hdc uintptr, rc rect, scale float64, pinned, hovered bool) {
	col := colBrandSky
	if !pinned {
		col = rgbColor(186, 204, 222)
	}
	if hovered {
		col = colWhite
	}
	cx := (rc.left + rc.right) / 2
	cy := (rc.top + rc.bottom) / 2
	penW := px(1.5, scale)
	if penW < 1 {
		penW = 1
	}
	pen, _, _ := procCreatePen.Call(psSolid, uintptr(penW), uintptr(col))
	oldPen, _, _ := procSelectObject.Call(hdc, pen)

	if pinned {
		// Vertical pushpin (locked open)
		capW := px(4, scale)
		flangeW := px(6, scale)
		bodyW := px(3, scale)
		drawSolidBar(hdc, cx-capW, cy-px(6, scale), cx+capW, cy-px(4, scale), col)
		drawSolidBar(hdc, cx-bodyW, cy-px(4, scale), cx+bodyW, cy+px(1, scale), col)
		drawSolidBar(hdc, cx-flangeW, cy+px(1, scale), cx+flangeW, cy+px(3, scale), col)
		drawLine(hdc, cx, cy+px(3, scale), cx, cy+px(7, scale))
	} else {
		// Horizontal pushpin rotated 90 degrees left (auto-hide unlocked)
		capH := px(4, scale)
		flangeH := px(6, scale)
		bodyH := px(3, scale)
		drawSolidBar(hdc, cx+px(4, scale), cy-capH, cx+px(6, scale), cy+capH, col)
		drawSolidBar(hdc, cx-px(1, scale), cy-bodyH, cx+px(4, scale), cy+bodyH, col)
		drawSolidBar(hdc, cx-px(3, scale), cy-flangeH, cx-px(1, scale), cy+flangeH, col)
		drawLine(hdc, cx-px(3, scale), cy, cx-px(7, scale), cy)
	}

	_, _, _ = procSelectObject.Call(hdc, oldPen)
	_, _, _ = procDeleteObject.Call(pen)
}

func drawSolidBar(hdc uintptr, left, top, right, bottom int32, color uint32) {
	if right <= left {
		right = left + 1
	}
	if bottom <= top {
		bottom = top + 1
	}
	fillSolidRect(hdc, rect{left: left, top: top, right: right, bottom: bottom}, color)
}

func drawLine(hdc uintptr, x1, y1, x2, y2 int32) {
	_, _, _ = procMoveToEx.Call(hdc, uintptr(x1), uintptr(y1), 0)
	_, _, _ = procLineTo.Call(hdc, uintptr(x2), uintptr(y2))
}

func createTrayIcon(activeFrame bool) windows.Handle {
	const size = 32
	bi := bitmapInfo{
		bmiHeader: bitmapInfoHeader{
			biSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			biWidth:    size,
			biHeight:   -size,
			biPlanes:   1,
			biBitCount: 32,
		},
	}
	var bits unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hColor == 0 || bits == nil {
		return 0
	}
	pixels := unsafe.Slice((*byte)(bits), size*size*4)

	var fillR, fillG, fillB uint8
	var ringR, ringG, ringB uint8
	var coreR, coreG, coreB uint8
	if activeFrame {
		fillR, fillG, fillB = 16, 185, 129 // #10B981
		ringR, ringG, ringB = 6, 78, 59    // #064E3B
		coreR, coreG, coreB = 255, 255, 255
	} else {
		fillR, fillG, fillB = 30, 58, 82    // #1E3A52
		ringR, ringG, ringB = 123, 185, 232 // #7BB9E8
		coreR, coreG, coreB = 123, 185, 232
	}

	cx := 15.5
	cy := 15.5
	const rOuter = 14.0
	const rFill = 11.5
	const rCore = 4.2

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) + 0.5 - cx
			dy := float64(y) + 0.5 - cy
			dist := math.Hypot(dx, dy)
			outerCov := clamp01(rOuter + 0.5 - dist)
			if outerCov <= 0 {
				continue
			}

			r, g, b := float64(ringR), float64(ringG), float64(ringB)
			fillMix := clamp01(rFill + 0.5 - dist)
			if fillMix > 0 {
				r = lerp(r, float64(fillR), fillMix)
				g = lerp(g, float64(fillG), fillMix)
				b = lerp(b, float64(fillB), fillMix)
			}
			coreMix := clamp01(rCore + 0.5 - dist)
			if coreMix > 0 {
				r = lerp(r, float64(coreR), coreMix)
				g = lerp(g, float64(coreG), coreMix)
				b = lerp(b, float64(coreB), coreMix)
			}

			off := (y*size + x) * 4
			pixels[off+0] = uint8(math.Round(b * outerCov))
			pixels[off+1] = uint8(math.Round(g * outerCov))
			pixels[off+2] = uint8(math.Round(r * outerCov))
			pixels[off+3] = uint8(math.Round(255.0 * outerCov))
		}
	}

	hMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, 0)
	ii := iconInfo{
		fIcon:    1,
		hbmMask:  hMask,
		hbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hMask != 0 {
		_, _, _ = procDeleteObject.Call(hMask)
	}
	_, _, _ = procDeleteObject.Call(hColor)
	return windows.Handle(hIcon)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}

func addOrUpdateTrayIcon(hwnd, icon windows.Handle, tooltip string, msg uint32) {
	if hwnd == 0 || icon == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayIcon,
		hIcon:            icon,
	}
	if u16, err := windows.UTF16FromString(tooltip); err == nil {
		n := len(u16)
		if n > len(nid.szTip)-1 {
			n = len(nid.szTip) - 1
		}
		copy(nid.szTip[:], u16[:n])
	}
	_, _, _ = procShellNotifyIconW.Call(uintptr(msg), uintptr(unsafe.Pointer(&nid)))
}

func deleteTrayIcon(hwnd windows.Handle) {
	if hwnd == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   hwnd,
		uID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

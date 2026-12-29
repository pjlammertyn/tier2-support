//go:build windows

package agent

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestBannerWin32StructSizes(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("exact byte assertions apply to windows/amd64")
	}
	if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
		t.Fatalf("notifyIconDataW size = %d, want 976", got)
	}
	if got := unsafe.Sizeof(iconInfo{}); got != 32 {
		t.Fatalf("iconInfo size = %d, want 32", got)
	}
}

func TestBannerSlideStateMachine(t *testing.T) {
	st := newBannerSlideState(660, 600, 40, 1920, 1.0)

	// Default is pinned open at y=0 even when cursor moves far below banner.
	for i := 0; i < 30; i++ {
		moved, showNoAct, hideWin := st.step(900, 700)
		if moved || showNoAct || hideWin || st.currentY != 0 || st.hidden {
			t.Fatalf("pinned banner unexpectedly changed state at tick %d: %+v", i, st)
		}
	}

	// Unpinning immediately slides banner off screen and hides it, even with cursor on the pin button.
	st.togglePin()
	if st.pinned || st.revealed {
		t.Fatalf("expected unpinned and unrevealed immediately after togglePin, state=%+v", st)
	}
	hid := false
	for i := 0; i < 40; i++ {
		_, _, hideWin := st.step(700, 20)
		if hideWin {
			hid = true
			break
		}
	}
	if !hid || !st.hidden || st.currentY != -st.winH {
		t.Fatalf("expected banner to hide immediately on unpin, hid=%v state=%+v", hid, st)
	}

	// Hovering top screen edge reveals banner cleanly without activating and slides back to y=0.
	shown := false
	for i := 0; i < 40; i++ {
		_, showNoAct, _ := st.step(200, 2)
		if showNoAct {
			shown = true
		}
		if st.currentY == 0 && shown {
			break
		}
	}
	if !shown || st.hidden || !st.revealed || st.currentY != 0 {
		t.Fatalf("expected top-edge hover to reveal banner to y=0, shown=%v state=%+v", shown, st)
	}

	// Keeping cursor inside banner zone keeps the revealed unpinned banner open.
	for i := 0; i < 20; i++ {
		_, _, hideWin := st.step(700, 20)
		if hideWin || !st.revealed || st.currentY != 0 {
			t.Fatalf("expected unpinned revealed banner to stay visible while hovered, state=%+v", st)
		}
	}

	// Moving cursor away starts grace countdown and slides banner off screen again, then tray click reveals.
	for i := 0; i < 60 && !st.hidden; i++ {
		st.step(900, 500)
	}
	if !st.hidden || st.currentY != -st.winH {
		t.Fatalf("expected banner to auto-hide after leaving banner zone, state=%+v", st)
	}
	st.revealFromTray()
	if !st.revealed {
		t.Fatal("expected revealFromTray to set revealed=true")
	}
	_, showNoAct, _ := st.step(900, 500)
	if !showNoAct || st.hidden {
		t.Fatalf("expected revealFromTray to show banner immediately, showNoAct=%v state=%+v", showNoAct, st)
	}

	// Re-pinning locks it open even with cursor elsewhere.
	st.togglePin()
	if !st.pinned {
		t.Fatal("expected pinned after second togglePin")
	}
	for i := 0; i < 40; i++ {
		st.step(900, 500)
	}
	if st.hidden || st.currentY != 0 {
		t.Fatalf("expected re-pinned banner locked at y=0, state=%+v", st)
	}
}

func TestCreateTrayIcons(t *testing.T) {
	active := createTrayIcon(true)
	if active == 0 {
		t.Fatal("createTrayIcon(true) returned zero handle")
	}
	_, _, _ = procDestroyIcon.Call(uintptr(active))

	alt := createTrayIcon(false)
	if alt == 0 {
		t.Fatal("createTrayIcon(false) returned zero handle")
	}
	_, _, _ = procDestroyIcon.Call(uintptr(alt))
}

func TestBannerStopEventLifecycle(t *testing.T) {
	hCreate, name, err := createBannerStopEvent()
	if err != nil {
		t.Fatalf("createBannerStopEvent failed: %v", err)
	}
	defer func() { _ = windows.CloseHandle(hCreate) }()
	if hCreate == 0 || name == "" {
		t.Fatalf("invalid stop event handle=%v name=%q", hCreate, name)
	}

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	hOpen, err := windows.OpenEvent(windows.SYNCHRONIZE, false, namePtr)
	if err != nil {
		t.Fatalf("OpenEvent(%q) failed: %v", name, err)
	}
	defer func() { _ = windows.CloseHandle(hOpen) }()

	if err := windows.SetEvent(hCreate); err != nil {
		t.Fatalf("SetEvent failed: %v", err)
	}
	waitRes, err := windows.WaitForSingleObject(hOpen, 500)
	if err != nil {
		t.Fatalf("WaitForSingleObject failed: %v", err)
	}
	if waitRes != windows.WAIT_OBJECT_0 {
		t.Fatalf("expected WAIT_OBJECT_0, got %d", waitRes)
	}
}

//go:build windows

package agent

import (
	"testing"
	"unsafe"
)

func TestWinInputStructSizeMatchesWin32ABI(t *testing.T) {
	want := uintptr(40)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		want = 28
	}
	if got := unsafe.Sizeof(winInput{}); got != want {
		t.Fatalf("unsafe.Sizeof(winInput{}) = %d, want %d for Win32 SendInput ABI", got, want)
	}
}

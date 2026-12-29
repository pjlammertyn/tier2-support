//go:build windows

package agent

import (
	"runtime"
	"testing"
	"unsafe"
)

func TestJobObjectStructSizeAmd64(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("exact byte size assertion applies to windows/amd64")
	}
	if got := unsafe.Sizeof(jobObjectExtendedLimitInformation{}); got != 144 {
		t.Fatalf("jobObjectExtendedLimitInformation size = %d, want 144", got)
	}
}

//go:build windows

package agent

import (
	"testing"
	"unsafe"
)

func TestInterpretWTSSessionLock(t *testing.T) {
	cases := []struct {
		name         string
		sessionFlags int32
		sessionState uint32
		wantLocked   bool
	}{
		{
			name:         "locked flag returns true",
			sessionFlags: wtsSessionStateLock,
			sessionState: 0,
			wantLocked:   true,
		},
		{
			name:         "unlocked flag returns false",
			sessionFlags: wtsSessionStateUnlock,
			sessionState: 0,
			wantLocked:   false,
		},
		{
			name:         "unknown flag active state returns false",
			sessionFlags: -1,
			sessionState: 0,
			wantLocked:   false,
		},
		{
			name:         "unknown flag disconnected state returns true",
			sessionFlags: -1,
			sessionState: wtsConnectStateDisconnected,
			wantLocked:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := interpretWTSSessionLock(tc.sessionFlags, tc.sessionState); got != tc.wantLocked {
				t.Fatalf("interpretWTSSessionLock(%d, %d) = %v, want %v", tc.sessionFlags, tc.sessionState, got, tc.wantLocked)
			}
		})
	}
}

func TestWTSSessionInfoExStructLayout(t *testing.T) {
	if got := unsafe.Sizeof(wtsInfoExW{}); got != 232 {
		t.Fatalf("wtsInfoExW size = %d, want 232", got)
	}
	if got := unsafe.Offsetof(wtsInfoExW{}.Level); got != 0 {
		t.Fatalf("wtsInfoExW.Level offset = %d, want 0", got)
	}
	if got := unsafe.Offsetof(wtsInfoExW{}.Data); got != 8 {
		t.Fatalf("wtsInfoExW.Data offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(wtsInfoExLevel1W{}.SessionId); got != 0 {
		t.Fatalf("wtsInfoExLevel1W.SessionId offset = %d, want 0", got)
	}
	if got := unsafe.Offsetof(wtsInfoExLevel1W{}.SessionState); got != 4 {
		t.Fatalf("wtsInfoExLevel1W.SessionState offset = %d, want 4", got)
	}
	if got := unsafe.Offsetof(wtsInfoExLevel1W{}.SessionFlags); got != 8 {
		t.Fatalf("wtsInfoExLevel1W.SessionFlags offset = %d, want 8", got)
	}
	if got := unsafe.Offsetof(wtsInfoExLevel1W{}.LogonTime); got != 160 {
		t.Fatalf("wtsInfoExLevel1W.LogonTime offset = %d, want 160", got)
	}
}

func TestParseWTSSessionInfoEx(t *testing.T) {
	encode := func(level uint32, sid uint32, state uint32, flags int32) []byte {
		info := wtsInfoExW{
			Level: level,
			Data: wtsInfoExLevel1W{
				SessionId:    sid,
				SessionState: state,
				SessionFlags: flags,
			},
		}
		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	}

	if locked, ok := parseWTSSessionInfoEx(encode(1, 2, 0, wtsSessionStateLock), 2); !ok || !locked {
		t.Fatalf("expected (true, true) for LOCK, got (%v, %v)", locked, ok)
	}
	if locked, ok := parseWTSSessionInfoEx(encode(1, 2, 0, wtsSessionStateUnlock), 2); !ok || locked {
		t.Fatalf("expected (false, true) for UNLOCK, got (%v, %v)", locked, ok)
	}
	if locked, ok := parseWTSSessionInfoEx(encode(1, 2, 0, -1), 2); ok || locked {
		t.Fatalf("expected (false, false) for WTS_SESSIONSTATE_UNKNOWN, got (%v, %v)", locked, ok)
	}
	if locked, ok := parseWTSSessionInfoEx(encode(2, 2, 0, wtsSessionStateLock), 2); ok || locked {
		t.Fatalf("expected (false, false) for wrong Level, got (%v, %v)", locked, ok)
	}
	if locked, ok := parseWTSSessionInfoEx(encode(1, 9, 0, wtsSessionStateLock), 2); ok || locked {
		t.Fatalf("expected (false, false) for mismatched SessionId, got (%v, %v)", locked, ok)
	}
	if locked, ok := parseWTSSessionInfoEx([]byte{1, 2, 3}, 2); ok || locked {
		t.Fatalf("expected (false, false) for truncated buffer, got (%v, %v)", locked, ok)
	}
}

func TestRecordConsoleSessionChangeHint(t *testing.T) {
	defer consoleSessionLockHint.Store(0)
	consoleSessionLockHint.Store(0)

	RecordConsoleSessionChange(7) // WTS_SESSION_LOCK
	if got := consoleSessionLockHint.Load(); got != 2 {
		t.Fatalf("after LOCK hint = %d, want 2", got)
	}
	RecordConsoleSessionChange(8) // WTS_SESSION_UNLOCK
	if got := consoleSessionLockHint.Load(); got != 1 {
		t.Fatalf("after UNLOCK hint = %d, want 1", got)
	}
	RecordConsoleSessionChange(5) // WTS_SESSION_LOGON
	if got := consoleSessionLockHint.Load(); got != 1 {
		t.Fatalf("after LOGON hint = %d, want 1", got)
	}
	RecordConsoleSessionChange(6) // WTS_SESSION_LOGOFF
	if got := consoleSessionLockHint.Load(); got != 0 {
		t.Fatalf("after LOGOFF hint = %d, want 0", got)
	}
}

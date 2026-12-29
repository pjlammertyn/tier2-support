//go:build windows

package agent

import (
	"errors"
	"syscall"
	"testing"

	"tier2-support/internal/protocol"
)

func TestMapWindowsLogonError(t *testing.T) {
	cases := []struct {
		errno    syscall.Errno
		wantCode string
	}{
		{winErrLogonFailure, protocol.ErrCodePAMInvalidCredentials},
		{winErrInvalidPassword, protocol.ErrCodePAMInvalidCredentials},
		{winErrAccountLockedOut, protocol.ErrCodePAMAccountLocked},
		{winErrAccountDisabled, protocol.ErrCodePAMAccountLocked},
		{winErrPasswordExpired, protocol.ErrCodePAMAccountLocked},
		{winErrPasswordMustChange, protocol.ErrCodePAMAccountLocked},
		{winErrNoLogonServers, protocol.ErrCodePAMDCUnreachable},
		{winErrNoSuchDomain, protocol.ErrCodePAMDCUnreachable},
		{winErrNetlogonNotStarted, protocol.ErrCodePAMDCUnreachable},
		{syscall.Errno(5), protocol.ErrCodePAMLogonFailed},
	}
	for _, tc := range cases {
		got := mapWindowsLogonError(tc.errno)
		if got.Code != tc.wantCode {
			t.Errorf("errno %d: got code %q, want %q", tc.errno, got.Code, tc.wantCode)
		}
		if !errors.Is(got, tc.errno) {
			t.Errorf("errno %d: expected Unwrap() to match original errno", tc.errno)
		}
	}
}

func TestZeroUTF16AndEmptyPAMCredentials(t *testing.T) {
	buf := []uint16{'S', 'e', 'c', 'r', 'e', 't', 0}
	zeroUTF16(buf)
	for i, v := range buf {
		if v != 0 {
			t.Fatalf("expected buf[%d] == 0 after zeroUTF16, got %d", i, v)
		}
	}

	if _, _, err := logonElevatedPrimaryToken(nil); err == nil {
		t.Fatal("expected error for nil PAM credentials")
	}
	creds := &protocol.PAMCredentials{Username: "t2-alice", Password: ""}
	_, _, err := logonElevatedPrimaryToken(creds)
	var pamErr *PAMLogonError
	if !errors.As(err, &pamErr) || pamErr.Code != protocol.ErrCodePAMCredentialsRequired {
		t.Fatalf("expected ERR_PAM_CREDENTIALS_REQUIRED, got %v", err)
	}
}

//go:build !windows

package agent

import "fmt"

// PAMLogonError represents a PAM authentication failure on non-Windows hosts.
type PAMLogonError struct {
	Code    string
	Message string
	WinErr  error
}

func (e *PAMLogonError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// VerifyWindowsUserPassword is unsupported on non-Windows hosts.
func VerifyWindowsUserPassword(_, _ string) error {
	return fmt.Errorf("Windows credential verification requires Windows")
}

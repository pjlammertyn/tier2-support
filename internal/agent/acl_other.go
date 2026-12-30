//go:build !windows

package agent

// ApplyStrictAdminFileACL is a no-op on non-Windows platforms.
func ApplyStrictAdminFileACL(_ string) error {
	return nil
}

func applyStrictAdminFileACL(_ string) error {
	return nil
}

//go:build !windows

package config

func applyStrictAdminConfigACL(_ string) error {
	return nil
}

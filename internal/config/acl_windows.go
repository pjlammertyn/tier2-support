//go:build windows

package config

import "golang.org/x/sys/windows"

const strictAdminSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func applyStrictAdminConfigACL(path string) error {
	sd, err := windows.SecurityDescriptorFromString(strictAdminSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

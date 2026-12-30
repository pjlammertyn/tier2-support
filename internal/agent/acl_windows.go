//go:build windows

package agent

import "golang.org/x/sys/windows"

const (
	strictAdminSDDL   = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	strictServiceSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
)

// HardenProcessSearchPath restricts dynamic DLL resolution to System32 to mitigate DLL hijacking.
func HardenProcessSearchPath() error {
	return windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
}

// ApplyStrictServiceACL restricts an SCM service object's DACL to SYSTEM and Administrators.
func ApplyStrictServiceACL(serviceName string) error {
	sd, err := windows.SecurityDescriptorFromString(strictServiceSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		serviceName,
		windows.SE_SERVICE,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// ApplyStrictAdminFileACL restricts a file or directory to SYSTEM and Administrators with protected inheritance.
func ApplyStrictAdminFileACL(path string) error {
	return applyStrictAdminFileACL(path)
}

func applyStrictAdminFileACL(path string) error {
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

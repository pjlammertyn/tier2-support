package console

import "testing"

func TestValidateEndpointLocalPath(t *testing.T) {
	valid := []struct {
		path       string
		allowEmpty bool
	}{
		{"", true},
		{`C:\`, false},
		{`C:\Users\Public`, false},
		{`D:/Logs/app.log`, false},
	}
	for _, tc := range valid {
		if err := validateEndpointLocalPath(tc.path, tc.allowEmpty); err != nil {
			t.Errorf("expected valid %q (allowEmpty=%v), got err: %v", tc.path, tc.allowEmpty, err)
		}
	}

	invalid := []string{
		"",
		`\\server\share\file.txt`,
		`\\?\C:\Windows\System32`,
		`\\.\PhysicalDrive0`,
		`//server/share`,
		`C:\Users\..\Windows`,
		`C:/Users/../Windows`,
		`C:\temp\file.txt:ads`,
		`C:relative\path`,
		`relative\path`,
		`/etc/passwd`,
		"C:\\bad\npath",
	}
	for _, p := range invalid {
		if err := validateEndpointLocalPath(p, false); err == nil {
			t.Errorf("expected error for invalid path %q, got nil", p)
		}
	}
}

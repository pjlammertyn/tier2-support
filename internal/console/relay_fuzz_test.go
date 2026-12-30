package console

import (
	"strings"
	"testing"
)

func FuzzRewriteSDPBodyEx(f *testing.F) {
	f.Add([]byte("v=0\r\na=ice-ufrag:tail1\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=candidate:1 1 udp 2122260223 192.168.1.50 51234 typ host\r\n"), "application/sdp")
	f.Add([]byte(`{"sdp":"v=0\r\na=ice-ufrag:tail2\r\nc=IN IP4 10.0.0.5\r\n"}`), "application/json")
	f.Add([]byte("{}"), "application/json")
	f.Add([]byte(""), "")

	f.Fuzz(func(_ *testing.T, body []byte, contentType string) {
		_ = RewriteSDPBodyEx(body, contentType, "10.27.82.93", 3478)
	})
}

func FuzzValidateEndpointLocalPath(f *testing.F) {
	seeds := []string{
		"",
		`C:\Windows\System32\cmd.exe`,
		`C:\Temp\a\b.txt`,
		`C:\Temp\..\Windows\System32`,
		`\\server\share\file.txt`,
		`\\.\PhysicalDrive0`,
		`\\?\C:\Windows`,
		"C:\\Temp\\bad\x00name",
		"../etc/passwd",
		`D:relative\path`,
	}
	for _, s := range seeds {
		f.Add(s, false)
		f.Add(s, true)
	}

	f.Fuzz(func(t *testing.T, raw string, allowEmpty bool) {
		err := validateEndpointLocalPath(raw, allowEmpty)
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			if !allowEmpty {
				t.Fatalf("accepted empty path when allowEmpty=false: %q", raw)
			}
			return
		}
		if strings.HasPrefix(trimmed, `\\`) {
			t.Fatalf("accepted UNC/device path: %q", raw)
		}
		norm := strings.ReplaceAll(trimmed, "/", `\`)
		for _, seg := range strings.Split(norm, `\`) {
			if seg == ".." {
				t.Fatalf("accepted traversal segment in path: %q", raw)
			}
		}
	})
}

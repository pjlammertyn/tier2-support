package agent

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// TailRemoteLoopbackHost enforces loopback-only binding per CyFun PR.PS.
	TailRemoteLoopbackHost = "127.0.0.1"
	// TailRemoteLoopbackPort is the fixed local TailHTTP port.
	TailRemoteLoopbackPort = 7444
	// TailRemoteLoopbackAddr is the exclusive bind address permitted for tailremote.exe.
	TailRemoteLoopbackAddr = "127.0.0.1:7444"
)

// SessionExecutor abstracts running a binary inside the active Windows desktop session (WinSta0\Default).
type SessionExecutor func(exePath string, args []string) (stdout string, stderr string, err error)

// TailRemoteCLI wraps tailremote.exe with a strict allowlist of loopback-only operations.
type TailRemoteCLI struct {
	binPath      string
	execFn       SessionExecutor
	systemExecFn SessionExecutor
}

// NewTailRemoteCLI creates a constrained TailRemote CLI wrapper.
func NewTailRemoteCLI(binPath string) *TailRemoteCLI {
	return &TailRemoteCLI{
		binPath:      filepath.Clean(binPath),
		execFn:       RunInActiveUserSession,
		systemExecFn: RunInConsoleSessionAsSystem,
	}
}

// SetExecutor overrides the user-session process execution hook (used in unit tests).
func (t *TailRemoteCLI) SetExecutor(fn SessionExecutor) {
	if fn != nil {
		t.execFn = fn
	}
}

// SetSystemExecutor overrides the console-session SYSTEM execution hook (used in unit tests).
func (t *TailRemoteCLI) SetSystemExecutor(fn SessionExecutor) {
	if fn != nil {
		t.systemExecFn = fn
	}
}

func (t *TailRemoteCLI) exec(asSystem bool, args []string) (string, string, error) {
	if asSystem && t.systemExecFn != nil {
		return t.systemExecFn(t.binPath, args)
	}
	return t.execFn(t.binPath, args)
}

// BinPath returns the configured tailremote.exe path.
func (t *TailRemoteCLI) BinPath() string {
	return t.binPath
}

// EnableDirectLoopback configures TailRemote in direct mode on TailRemoteLoopbackPort (7444) in the active user session.
func (t *TailRemoteCLI) EnableDirectLoopback() error {
	return t.EnableDirectLoopbackAs(false)
}

// EnableDirectLoopbackAs configures TailRemote in direct mode in either user context or console SYSTEM fallback context.
func (t *TailRemoteCLI) EnableDirectLoopbackAs(asSystem bool) error {
	_, stderr, err := t.exec(asSystem, []string{"direct", "on", "--port", strconv.Itoa(TailRemoteLoopbackPort)})
	if err != nil {
		return fmt.Errorf("tailremote direct on: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// RotateToken rotates the local TailRemote ephemeral access token in the active user session.
func (t *TailRemoteCLI) RotateToken() (string, error) {
	return t.RotateTokenAs(false)
}

// RotateTokenAs rotates the local TailRemote ephemeral access token in the selected execution context.
func (t *TailRemoteCLI) RotateTokenAs(asSystem bool) (string, error) {
	stdout, stderr, err := t.exec(asSystem, []string{"direct", "rotate-token"})
	if err != nil {
		return "", fmt.Errorf("tailremote rotate-token: %w (%s)", err, strings.TrimSpace(stderr))
	}
	tok := parseTokenOutput(stdout)
	if tok == "" {
		return "", fmt.Errorf("tailremote rotate-token produced empty token")
	}
	return tok, nil
}

// Start launches the local TailRemote host in headless mode in the active user session and returns the TailRTC UDP port.
func (t *TailRemoteCLI) Start() (int, error) {
	return t.StartAs(false)
}

// StartAs launches the local TailRemote host in headless mode in the selected execution context and returns the TailRTC UDP port.
func (t *TailRemoteCLI) StartAs(asSystem bool) (int, error) {
	stdout, stderr, err := t.exec(asSystem, []string{"start", "--headless"})
	if err != nil {
		return 0, fmt.Errorf("tailremote start: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if port := parseRTCPort(stdout); port > 0 {
		return port, nil
	}
	return 7445, nil
}

// Stop terminates the active TailRemote host process in the active user session.
func (t *TailRemoteCLI) Stop() error {
	return t.StopAs(false)
}

// StopAs terminates the active TailRemote host process in the selected execution context.
func (t *TailRemoteCLI) StopAs(asSystem bool) error {
	_, stderr, err := t.exec(asSystem, []string{"stop"})
	if err != nil {
		return fmt.Errorf("tailremote stop: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// Version reads the embedded Windows PE FileVersion metadata without launching tailremote.exe.
func (t *TailRemoteCLI) Version() string {
	return readPEFileVersion(t.binPath)
}

// InstallService is a no-op because TailRemote v1.2.x has no `service install` CLI
// subcommand and must only run on-demand under Tier2SupportAgent's control.
func (t *TailRemoteCLI) InstallService() error {
	return nil
}

var vsFixedFileInfoPrefix = []byte{0xBD, 0x04, 0xEF, 0xFE, 0x00, 0x00, 0x01, 0x00}

func readPEFileVersion(binPath string) string {
	f, err := pe.Open(filepath.Clean(binPath))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	rsrc := f.Section(".rsrc")
	if rsrc == nil {
		return ""
	}
	data, err := rsrc.Data()
	if err != nil {
		return ""
	}
	idx := bytes.Index(data, vsFixedFileInfoPrefix)
	if idx < 0 || idx+16 > len(data) {
		return ""
	}
	ms := binary.LittleEndian.Uint32(data[idx+8 : idx+12])
	ls := binary.LittleEndian.Uint32(data[idx+12 : idx+16])
	major, minor := ms>>16, ms&0xffff
	patch, build := ls>>16, ls&0xffff
	if build == 0 {
		return fmt.Sprintf("%d.%d.%d", major, minor, patch)
	}
	return fmt.Sprintf("%d.%d.%d.%d", major, minor, patch, build)
}

// ValidateLoopbackOnlyAddress verifies an endpoint address stays strictly on loopback.
func ValidateLoopbackOnlyAddress(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("non-loopback address %q is prohibited", addr)
	}
	return nil
}

var (
	tokenLineRe = regexp.MustCompile(`(?i)(?:token\s*[:=]\s*)?([A-Za-z0-9._~-]{12,})`)
	rtcPortRe   = regexp.MustCompile(`(?i)(?:tailrtc|udp|rtc_port)\s*[:=]\s*(\d{2,5})`)
)

func parseTokenOutput(stdout string) string {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := tokenLineRe.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func parseRTCPort(stdout string) int {
	if m := rtcPortRe.FindStringSubmatch(stdout); len(m) == 2 {
		var p int
		if _, err := fmt.Sscanf(m[1], "%d", &p); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

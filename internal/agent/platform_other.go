//go:build !windows

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var errWindowsOnly = errors.New("Windows desktop/service operation requires Windows")

type defaultPlatformOps struct {
	uiOpts UIOptions
}

func (*defaultPlatformOps) SetUIOptions(UIOptions) {}
func (*defaultPlatformOps) VerifyTailRemote(binPath, expectedSHA256, _ string) error {
	return VerifyBinaryIntegrity(binPath, expectedSHA256, "")
}
func (*defaultPlatformOps) IsTailRemoteRunning() bool      { return false }
func (*defaultPlatformOps) KillTailRemoteProcesses() error { return nil }
func (*defaultPlatformOps) CheckRogueListeners(int, bool, string) (bool, string, error) {
	return false, "", nil
}
func (*defaultPlatformOps) EnsureTailRemoteFirewallBlock(string) error { return nil }
func (*defaultPlatformOps) DisableTailRemoteStartup() error            { return nil }
func (*defaultPlatformOps) GetActiveConsoleUser() (string, string) { return "", "no_user" }
func (*defaultPlatformOps) PromptAttendedConsent(string, string, string, int) (bool, string, error) {
	return false, "unsupported_os", errWindowsOnly
}
func (*defaultPlatformOps) PromptUnattendedApproval(string, string, string, time.Time, time.Time, int, int, bool) (UnattendedUIDecision, error) {
	return UnattendedUIDecision{Granted: false, Reason: "unsupported_os"}, errWindowsOnly
}
func (*defaultPlatformOps) ShowBanner(string, string, bool) (BannerHandle, error) {
	return nil, errWindowsOnly
}
func (*defaultPlatformOps) ShowDisconnectNotice(string, string, string) error {
	return errWindowsOnly
}
func (*defaultPlatformOps) ApplyUpdate(context.Context, *http.Client, *config.AgentConfig, string, protocol.DeployUpdateCommand) error {
	return errWindowsOnly
}

// RegisterIntegrityGate is a no-op on non-Windows hosts.
func RegisterIntegrityGate(_, _, _ string) {}

// HardenProcessSearchPath is a no-op on non-Windows hosts.
func HardenProcessSearchPath() error { return nil }

// RunInActiveUserSession returns an error on non-Windows hosts.
func RunInActiveUserSession(string, []string) (string, string, error) {
	return "", "", errWindowsOnly
}

// RunInConsoleSessionAsSystem returns an error on non-Windows hosts.
func RunInConsoleSessionAsSystem(string, []string) (string, string, error) {
	return "", "", errWindowsOnly
}

// RunInConsoleSessionAsSystemWithInput returns an error on non-Windows hosts.
func RunInConsoleSessionAsSystemWithInput(string, []string, []byte) (string, string, error) {
	return "", "", errWindowsOnly
}

// VerifyBinaryIntegrity checks SHA-256 on non-Windows hosts (Authenticode requires Windows).
func VerifyBinaryIntegrity(filePath, expectedSHA256, _ string) error {
	if expectedSHA256 == "" {
		return nil
	}
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expectedSHA256)) {
		return fmt.Errorf("SHA-256 mismatch for %q: got %s, want %s", filePath, actual, expectedSHA256)
	}
	return nil
}

// RunWindowsService runs the agent loop directly on non-Windows hosts.
func RunWindowsService(a *Agent) error { return a.Run(context.Background()) }

// InstallService is unsupported on non-Windows hosts.
func InstallService(string, string) error { return errWindowsOnly }

// UninstallService is unsupported on non-Windows hosts.
func UninstallService() error { return errWindowsOnly }

// RunConsentUI is unsupported on non-Windows hosts.
func RunConsentUI(string, string, string, UIOptions, int) int { return 1 }

// RunUnattendedUI is unsupported on non-Windows hosts.
func RunUnattendedUI(string, string, string, time.Time, time.Time, int, int, bool, UIOptions) int {
	return 1
}

// RunBannerUI is unsupported on non-Windows hosts.
func RunBannerUI(string, string, bool, UIOptions, string, string) int { return 1 }

// RunNoticeUI is unsupported on non-Windows hosts.
func RunNoticeUI(string, string, string, UIOptions, int) int { return 1 }

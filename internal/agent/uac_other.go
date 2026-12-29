//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"tier2-support/internal/protocol"
)

// StartUACPipeServer is a no-op on non-Windows hosts.
func (a *Agent) StartUACPipeServer(_ context.Context) {}

func isUACCredProviderInstalled() bool {
	return false
}

// InstallUACCredProvider is unsupported on non-Windows hosts.
func InstallUACCredProvider(_ string) error {
	return fmt.Errorf("Tier2 Credential Provider is only supported on Windows")
}

// UninstallUACCredProvider is unsupported on non-Windows hosts.
func UninstallUACCredProvider() error {
	return fmt.Errorf("Tier2 Credential Provider is only supported on Windows")
}

func typeUACCredentialsOS(_ *protocol.PAMCredentials, _ string, _, _ bool) (string, error) {
	return "ERR_UNSUPPORTED_OS", errors.New("Windows UAC typing requires Windows")
}

func sendSASOS() (string, error) {
	return "ERR_UNSUPPORTED", errors.New("SendSAS is only supported on Windows")
}

// RunUACTypeWorker is unsupported on non-Windows hosts.
func RunUACTypeWorker(_ io.Reader, w io.Writer) int {
	_ = json.NewEncoder(w).Encode(uacTypeWorkerOutput{
		OK:    false,
		Code:  "ERR_UNSUPPORTED_OS",
		Error: "Windows UAC typing requires Windows",
	})
	return 0
}

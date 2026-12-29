//go:build !windows

package agent

import (
	"context"
	"net"

	"tier2-support/internal/protocol"
)

type managedElevatedApp struct{}

// RunGrantDesktopSID is unsupported on non-Windows hosts.
func RunGrantDesktopSID(_ []string) int {
	return 1
}

func (a *Agent) killAllElevatedApps() int {
	return 0
}

func (a *Agent) handleElevatedAppStream(_ context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()
	env, err := protocol.NewEnvelope("APP_RESP", "", protocol.ElevatedAppResponse{
		OK:    false,
		Code:  "ERR_UNSUPPORTED_OS",
		Error: "elevated GUI app launcher is only supported on Windows endpoints",
	})
	if err == nil {
		_ = protocol.WriteFrame(stream, env)
	}
}

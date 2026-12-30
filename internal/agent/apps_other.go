//go:build !windows

package agent

import (
	"context"
	"net"

	"tier2-support/internal/protocol"
)

type managedElevatedApp struct {
	info protocol.ElevatedAppInfo
}

// RunGrantDesktopSID is unsupported on non-Windows hosts.
func RunGrantDesktopSID(_ []string) int {
	return 1
}

// RunRevokeDesktopSID is unsupported on non-Windows hosts.
func RunRevokeDesktopSID(_ []string) int {
	return 1
}

func (a *Agent) listElevatedApps() []protocol.ElevatedAppInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]protocol.ElevatedAppInfo, 0, len(a.activeElevatedApps))
	for _, app := range a.activeElevatedApps {
		if app != nil {
			out = append(out, app.info)
		}
	}
	return out
}

func (a *Agent) killAllElevatedApps() int {
	a.mu.Lock()
	n := len(a.activeElevatedApps)
	a.activeElevatedApps = nil
	a.mu.Unlock()
	return n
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

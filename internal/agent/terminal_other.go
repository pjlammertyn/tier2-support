//go:build !windows

package agent

import (
	"context"
	"net"

	"tier2-support/internal/protocol"
)

func (a *Agent) handleTerminalStream(_ context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()
	env, err := protocol.NewEnvelope(protocol.MsgTermError, "", protocol.TerminalErrorFrame{
		Code:    "ERR_UNSUPPORTED_OS",
		Message: "managed endpoint terminal is only supported on Windows endpoints",
	})
	if err == nil {
		_ = protocol.WriteFrame(stream, env)
	}
}

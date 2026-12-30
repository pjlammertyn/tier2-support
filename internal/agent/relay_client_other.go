//go:build !windows

package agent

import "net"

func verifyLoopbackUDPOwner(_ net.IP, _ int, _ string) error {
	return nil
}

func verifyLoopbackTCPOwner(_ int, _ string) error {
	return nil
}

//go:build !windows

package agent

func verifyLoopbackUDPOwner(_ int, _ string) error {
	return nil
}

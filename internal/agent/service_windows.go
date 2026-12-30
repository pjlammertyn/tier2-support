//go:build windows

package agent

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "Tier2SupportAgent"

type windowsService struct {
	agent *Agent
}

// RunWindowsService runs the Tier2SupportAgent under the Windows Service Control Manager (SCM).
func RunWindowsService(a *Agent) error {
	isSvc, err := svc.IsWindowsService()
	if err == nil && !isSvc {
		return a.Run(context.Background())
	}
	return svc.Run(ServiceName, &windowsService{agent: a})
}

func (ws *windowsService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const acceptedCmds = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ws.agent.Run(ctx)
	}()

	// Post-update health watchdog: if .exe.old exists and mTLS fails to connect within 60s, roll back.
	go monitorPostUpdateRollback(ctx, ws.agent)

	changes <- svc.Status{State: svc.Running, Accepts: acceptedCmds}

	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}
				return false, 0
			case svc.SessionChange:
				RecordConsoleSessionChange(c.EventType)
				// WTS_SESSION_LOCK (7) or WTS_SESSION_LOGOFF (6) terminates active ATTENDED sessions immediately.
				if c.EventType == 6 || c.EventType == 7 {
					ws.agent.TerminateAttendedOnLockOrLogoff()
				}
				// WTS_SESSION_LOGON (5) or WTS_SESSION_UNLOCK (8) re-checks unattended session approver guard.
				if c.EventType == 5 || c.EventType == 8 {
					ws.agent.CheckActiveUnattendedUser()
				}
				// Push an immediate heartbeat on LOGON (5), LOGOFF (6), LOCK (7), or UNLOCK (8).
				if c.EventType == 5 || c.EventType == 6 || c.EventType == 7 || c.EventType == 8 {
					go ws.agent.TriggerHeartbeat(ctx)
				}
			}
		}
	}
}

func monitorPostUpdateRollback(ctx context.Context, a *Agent) {
	exePath, oldPath, err := GetOwnExeOldPath()
	if err != nil {
		return
	}
	if _, err := os.Stat(oldPath); os.IsNotExist(err) {
		return
	}

	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if a.IsHealthy() {
				_ = os.Remove(oldPath)
				return
			}
		case <-deadline.C:
			if !a.IsHealthy() {
				thumb := ""
				if a != nil && a.cfg != nil {
					thumb = a.cfg.Updates.ExpectedAgentSignerThumbprint
				}
				if thumb == "" {
					return
				}
				if vErr := VerifyAuthenticode(oldPath, thumb); vErr != nil {
					return
				}
				failedPath := exePath + ".failed"
				_ = os.Remove(failedPath)
				if err := os.Rename(exePath, failedPath); err == nil {
					if err := os.Rename(oldPath, exePath); err != nil {
						_ = os.Rename(failedPath, exePath)
						return
					}
					_ = os.Remove(failedPath)
					os.Exit(43)
				}
			}
			return
		}
	}
}

// InstallService registers Tier2SupportAgent with Windows SCM and configures 2s failure recovery.
func InstallService(exePath, configPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to SCM: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	if s, err := m.OpenService(ServiceName); err == nil {
		_ = s.Close()
		if err := ApplyStrictServiceACL(ServiceName); err != nil {
			return fmt.Errorf("hardening service ACL: %w", err)
		}
		return nil
	}

	s, err := m.CreateService(ServiceName, exePath, mgr.Config{
		DisplayName: "Tier2 Support Remote Orchestrator",
		Description: "Security-hardened on-demand remote support orchestration service.",
		StartType:   mgr.StartAutomatic,
	}, "run", "--config", configPath)
	if err != nil {
		return fmt.Errorf("creating service: %w", err)
	}

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	_ = s.Close()
	if err := ApplyStrictServiceACL(ServiceName); err != nil {
		return fmt.Errorf("hardening service ACL: %w", err)
	}
	return nil
}

// UninstallService removes Tier2SupportAgent from Windows SCM.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to SCM: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	_, _ = s.Control(svc.Stop)
	return s.Delete()
}

//go:build windows

package agent

import (
	"context"
	"net/http"
	"sync"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

type defaultPlatformOps struct {
	mu     sync.RWMutex
	uiOpts UIOptions
}

func (p *defaultPlatformOps) SetUIOptions(opts UIOptions) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uiOpts = opts
}

func (p *defaultPlatformOps) snapshotUIOptions() UIOptions {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.uiOpts
}

func (*defaultPlatformOps) VerifyTailRemote(binPath, expectedSHA256, expectedThumbprint string) error {
	return VerifyBinaryIntegrity(binPath, expectedSHA256, expectedThumbprint)
}

func (*defaultPlatformOps) IsTailRemoteRunning() bool {
	return IsTailRemoteRunning()
}

func (*defaultPlatformOps) KillTailRemoteProcesses() error {
	return KillTailRemoteProcesses()
}

func (*defaultPlatformOps) CheckRogueListeners(port int, sessionActive bool, tailRemoteBinPath string) (bool, string, error) {
	return CheckRogueListenersForSession(port, sessionActive, tailRemoteBinPath)
}

func (*defaultPlatformOps) EnsureTailRemoteFirewallBlock(binPath string) error {
	return EnsureInboundFirewallBlockRule(binPath)
}

func (*defaultPlatformOps) DisableTailRemoteStartup() error {
	return DisableTailRemoteStartup()
}

func (*defaultPlatformOps) GetActiveConsoleUser() (string, string) {
	return GetActiveConsoleUser()
}

func (p *defaultPlatformOps) PromptAttendedConsent(techName, ticketRef, reason string, timeoutSeconds int) (bool, string, error) {
	return DesktopConsentPrompt(techName, ticketRef, reason, p.snapshotUIOptions(), timeoutSeconds)
}

func (p *defaultPlatformOps) PromptUnattendedApproval(techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool) (UnattendedUIDecision, error) {
	return DesktopUnattendedPrompt(techName, ticketRef, reason, proposedStart, proposedEnd, maxWindowHours, timeoutSeconds, allowUserUnlock, p.snapshotUIOptions())
}

func (p *defaultPlatformOps) PromptUnattendedApprovalContext(ctx context.Context, techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool) (UnattendedUIDecision, error) {
	return DesktopUnattendedPromptContext(ctx, techName, ticketRef, reason, proposedStart, proposedEnd, maxWindowHours, timeoutSeconds, allowUserUnlock, p.snapshotUIOptions())
}

func (p *defaultPlatformOps) ShowBanner(techName, ticketRef string, unattended bool) (BannerHandle, error) {
	return DesktopBannerProcess(techName, ticketRef, unattended, p.snapshotUIOptions())
}

func (p *defaultPlatformOps) ShowDisconnectNotice(title, heading, message string) error {
	return DesktopDisconnectNotice(title, heading, message, p.snapshotUIOptions())
}

func (*defaultPlatformOps) ApplyUpdate(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath string, cmd protocol.DeployUpdateCommand) error {
	return ApplyUpdate(ctx, httpClient, cfg, configPath, cmd)
}

func (*defaultPlatformOps) ApplyUpdateWithVersion(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath, currentVersion string, cmd protocol.DeployUpdateCommand) error {
	return ApplyUpdateWithCurrentVersion(ctx, httpClient, cfg, configPath, currentVersion, cmd)
}

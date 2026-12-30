//go:build windows

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var (
	releaseUUIDRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	releaseDownloadRe   = regexp.MustCompile(`^/api/releases/[0-9a-fA-F-]{36}/download$`)
)

// ApplyUpdate downloads, verifies SHA-256 + Authenticode thumbprint, and atomically installs an update.
func ApplyUpdate(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath string, cmd protocol.DeployUpdateCommand) error {
	if cmd.Component != "tailremote" && cmd.Component != "tier2-agent" {
		return fmt.Errorf("unknown update component %q", cmd.Component)
	}
	if !releaseUUIDRe.MatchString(strings.TrimSpace(cmd.ReleaseID)) {
		return fmt.Errorf("invalid release_id %q", cmd.ReleaseID)
	}
	if !releaseDownloadRe.MatchString(strings.TrimSpace(cmd.DownloadPath)) {
		return fmt.Errorf("invalid download_path %q", cmd.DownloadPath)
	}
	if strings.TrimSpace(cmd.SignerThumbprint) == "" {
		return fmt.Errorf("signer_thumbprint is required for updates")
	}
	baseURL := strings.TrimRight(cfg.Console.BaseURL, "/")
	if baseURL == "" {
		return fmt.Errorf("console.base_url is not configured")
	}
	url := baseURL + strings.TrimSpace(cmd.DownloadPath)

	stagingDir := filepath.Join(filepath.Dir(cfg.Identity.ClientCertPath), "staging")
	if strings.TrimSpace(filepath.Dir(cfg.Identity.ClientCertPath)) == "." || strings.TrimSpace(cfg.Identity.ClientCertPath) == "" {
		return fmt.Errorf("client_cert_path is not configured for safe staging directory")
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return fmt.Errorf("creating staging dir: %w", err)
	}
	if err := applyStrictAdminFileACL(stagingDir); err != nil {
		return fmt.Errorf("securing staging dir ACL: %w", err)
	}
	stagedPath := filepath.Join(stagingDir, fmt.Sprintf("%s-%s.exe.tmp", cmd.Component, strings.TrimSpace(cmd.ReleaseID)))
	defer func() { _ = os.Remove(stagedPath) }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("downloading update: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("update download returned HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("creating staged file: %w", err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hasher), io.LimitReader(resp.Body, 256<<20))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		return fmt.Errorf("saving staged update: %v / %v", copyErr, closeErr)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, strings.TrimSpace(cmd.SHA256)) {
		return fmt.Errorf("downloaded update SHA-256 mismatch: got %s, want %s", actualSHA, cmd.SHA256)
	}
	if err := VerifyBinaryIntegrity(stagedPath, cmd.SHA256, cmd.SignerThumbprint); err != nil {
		return fmt.Errorf("authenticode/integrity check failed: %w", err)
	}

	switch cmd.Component {
	case "tailremote":
		dest := filepath.Clean(cfg.TailRemote.BinPath)
		oldDest := dest + ".old"
		_ = KillTailRemoteProcesses()
		_ = os.Remove(oldDest)
		if _, err := os.Stat(dest); err == nil {
			if err := os.Rename(dest, oldDest); err != nil {
				return fmt.Errorf("backing up tailremote.exe: %w", err)
			}
		}
		if err := copyOrMoveFile(stagedPath, dest); err != nil {
			_ = os.Rename(oldDest, dest)
			return fmt.Errorf("installing new tailremote.exe: %w", err)
		}
		_ = applyStrictAdminFileACL(dest)
		_ = os.Remove(oldDest)
		cfg.TailRemote.ExpectedSHA256 = strings.ToLower(cmd.SHA256)
		if cmd.SignerThumbprint != "" {
			cfg.TailRemote.ExpectedSignerThumbprint = cmd.SignerThumbprint
		}
		if configPath != "" {
			_ = config.SaveAgentConfig(configPath, cfg)
		}
		RegisterIntegrityGate(cfg.TailRemote.BinPath, cfg.TailRemote.ExpectedSHA256, cfg.TailRemote.ExpectedSignerThumbprint)
		return nil

	case "tier2-agent":
		exePath, oldPath, err := GetOwnExeOldPath()
		if err != nil {
			return err
		}
		_ = os.Remove(oldPath)
		if err := os.Rename(exePath, oldPath); err != nil {
			return fmt.Errorf("renaming running tier2-agent.exe to .old: %w", err)
		}
		if err := copyOrMoveFile(stagedPath, exePath); err != nil {
			_ = os.Rename(oldPath, exePath)
			return fmt.Errorf("placing new tier2-agent.exe: %w", err)
		}
		_ = applyStrictAdminFileACL(exePath)
		// Exit non-zero so Windows SCM restarts Tier2SupportAgent in 2 seconds with the new binary.
		go func() {
			time.Sleep(300 * time.Millisecond)
			os.Exit(42)
		}()
		return nil

	default:
		return fmt.Errorf("unknown update component %q", cmd.Component)
	}
}

func copyOrMoveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

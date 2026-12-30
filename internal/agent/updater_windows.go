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
	"strconv"
	"strings"
	"sync"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var (
	releaseUUIDRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	releaseDownloadRe = regexp.MustCompile(`^/api/releases/[0-9a-fA-F-]{36}/download$`)
	configSaveMu      sync.Mutex
)

func parseSemverParts(v string) ([]int, bool) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if s == "" || s == "dev" {
		return nil, false
	}
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	raw := strings.Split(s, ".")
	if len(raw) < 2 || len(raw) > 4 {
		return nil, false
	}
	parts := make([]int, len(raw))
	for i, r := range raw {
		n, err := strconv.Atoi(r)
		if err != nil || n < 0 {
			return nil, false
		}
		parts[i] = n
	}
	return parts, true
}

func isVersionDowngrade(currentVersion, targetVersion string) bool {
	cur, curOK := parseSemverParts(currentVersion)
	tgt, tgtOK := parseSemverParts(targetVersion)
	if !curOK || !tgtOK {
		return false
	}
	maxLen := len(cur)
	if len(tgt) > maxLen {
		maxLen = len(tgt)
	}
	for i := 0; i < maxLen; i++ {
		cv, tv := 0, 0
		if i < len(cur) {
			cv = cur[i]
		}
		if i < len(tgt) {
			tv = tgt[i]
		}
		if tv < cv {
			return true
		}
		if tv > cv {
			return false
		}
	}
	return false
}

func normalizeThumbprint(tp string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(tp), ":", ""))
}

// ApplyUpdate downloads, verifies SHA-256 + locally pinned Authenticode thumbprint, rejects downgrades, and installs an update.
func ApplyUpdate(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath string, cmd protocol.DeployUpdateCommand) error {
	return ApplyUpdateWithCurrentVersion(ctx, httpClient, cfg, configPath, "", cmd)
}

// ApplyUpdateWithCurrentVersion enforces monotonic version checks against currentVersion when non-empty.
func ApplyUpdateWithCurrentVersion(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath, currentVersion string, cmd protocol.DeployUpdateCommand) error {
	if cmd.Component != "tailremote" && cmd.Component != "tier2-agent" {
		return fmt.Errorf("unknown update component %q", cmd.Component)
	}
	relID := strings.TrimSpace(cmd.ReleaseID)
	if !releaseUUIDRe.MatchString(relID) {
		return fmt.Errorf("invalid release_id %q", cmd.ReleaseID)
	}
	expectedPath := "/api/releases/" + relID + "/download"
	if !releaseDownloadRe.MatchString(strings.TrimSpace(cmd.DownloadPath)) || !strings.EqualFold(strings.TrimSpace(cmd.DownloadPath), expectedPath) {
		return fmt.Errorf("invalid download_path %q for release %s", cmd.DownloadPath, relID)
	}

	var pinnedThumb string
	switch cmd.Component {
	case "tailremote":
		pinnedThumb = normalizeThumbprint(cfg.TailRemote.ExpectedSignerThumbprint)
	case "tier2-agent":
		pinnedThumb = normalizeThumbprint(cfg.Updates.ExpectedAgentSignerThumbprint)
	}
	if pinnedThumb == "" {
		return fmt.Errorf("local signer thumbprint pin is required for %s updates", cmd.Component)
	}
	cmdThumb := normalizeThumbprint(cmd.SignerThumbprint)
	if cmdThumb != "" && cmdThumb != pinnedThumb {
		return fmt.Errorf("update signer_thumbprint %s does not match local pin %s", cmdThumb, pinnedThumb)
	}
	if currentVersion != "" && isVersionDowngrade(currentVersion, cmd.Version) {
		return fmt.Errorf("refusing downgrade for %s from %s to %s", cmd.Component, currentVersion, cmd.Version)
	}
	if strings.TrimSpace(cmd.SHA256) == "" {
		return fmt.Errorf("sha256 digest is required for updates")
	}

	baseURL := strings.TrimRight(cfg.Console.BaseURL, "/")
	if baseURL == "" {
		return fmt.Errorf("console.base_url is not configured")
	}
	url := baseURL + expectedPath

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
	if err := VerifyBinaryIntegrity(stagedPath, cmd.SHA256, pinnedThumb); err != nil {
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
		if err := VerifyBinaryIntegrity(dest, cmd.SHA256, pinnedThumb); err != nil {
			_ = os.Remove(dest)
			_ = os.Rename(oldDest, dest)
			return fmt.Errorf("post-install integrity check failed: %w", err)
		}
		if err := applyExecutableACL(dest); err != nil {
			_ = os.Remove(dest)
			_ = os.Rename(oldDest, dest)
			return fmt.Errorf("applying ACL to tailremote.exe: %w", err)
		}
		_ = os.Remove(oldDest)
		cfg.TailRemote.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(cmd.SHA256))
		if configPath != "" {
			configSaveMu.Lock()
			saveErr := config.SaveAgentConfig(configPath, cfg)
			configSaveMu.Unlock()
			if saveErr != nil {
				return fmt.Errorf("persisting updated agent config: %w", saveErr)
			}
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
		if err := VerifyBinaryIntegrity(exePath, cmd.SHA256, pinnedThumb); err != nil {
			_ = os.Remove(exePath)
			_ = os.Rename(oldPath, exePath)
			return fmt.Errorf("post-install agent integrity check failed: %w", err)
		}
		if err := applyExecutableACL(exePath); err != nil {
			_ = os.Remove(exePath)
			_ = os.Rename(oldPath, exePath)
			return fmt.Errorf("applying ACL to tier2-agent.exe: %w", err)
		}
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

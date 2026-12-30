package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"tier2-support/internal/agent"
)

//go:embed assets
var embeddedAssets embed.FS

// ErrEmbeddedTailRemoteMissing indicates tailremote.exe was not embedded at build time.
var ErrEmbeddedTailRemoteMissing = errors.New("embedded tailremote.exe is not present in this build")

// ExtractEmbeddedTailRemote atomically writes the embedded tailremote.exe to destPath,
// verifies its SHA-256 (when expectedSHA256 is non-empty) and Authenticode signature,
// and optionally installs TailRemote's Remote Unlock Windows service.
func ExtractEmbeddedTailRemote(destPath, expectedSHA256, expectedThumbprint string, installService bool) (string, error) {
	data, err := fs.ReadFile(embeddedAssets, "assets/tailremote.exe")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", ErrEmbeddedTailRemoteMissing
		}
		return "", fmt.Errorf("reading embedded tailremote.exe: %w", err)
	}
	if len(data) == 0 {
		return "", ErrEmbeddedTailRemoteMissing
	}

	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	if expectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(expectedSHA256), actualSHA) {
		return "", fmt.Errorf("embedded tailremote.exe SHA-256 mismatch: got %s, want %s", actualSHA, expectedSHA256)
	}

	cleanDest := filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(cleanDest), 0o755); err != nil {
		return "", fmt.Errorf("creating destination directory: %w", err)
	}

	tmpPath := cleanDest + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o755); err != nil {
		return "", fmt.Errorf("writing staged tailremote.exe: %w", err)
	}

	if err := agent.VerifyBinaryIntegrity(tmpPath, actualSHA, expectedThumbprint); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("verifying extracted tailremote.exe: %w", err)
	}

	if err := os.Rename(tmpPath, cleanDest); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("installing tailremote.exe to %q: %w", cleanDest, err)
	}
	_ = agent.ApplyStrictAdminFileACL(cleanDest)

	if err := extractEmbeddedSiblingAssets(filepath.Dir(cleanDest)); err != nil {
		return "", fmt.Errorf("extracting tailremote sibling assets: %w", err)
	}

	if installService {
		tr := agent.NewTailRemoteCLI(cleanDest)
		if err := tr.InstallService(); err != nil {
			return actualSHA, fmt.Errorf("registering TailRemote Remote Unlock service: %w", err)
		}
	}
	return actualSHA, nil
}

func extractEmbeddedSiblingAssets(destDir string) error {
	cleanRoot := filepath.Clean(destDir)
	return fs.WalkDir(embeddedAssets, "assets", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || p == "assets/tailremote.exe" || p == "assets/.gitkeep" {
			return nil
		}
		rel := strings.TrimPrefix(p, "assets/")
		if rel == "" || rel == p {
			return nil
		}
		target := filepath.Join(cleanRoot, filepath.FromSlash(rel))
		relCheck, err := filepath.Rel(cleanRoot, target)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			return fmt.Errorf("invalid embedded asset path %q", p)
		}
		data, err := fs.ReadFile(embeddedAssets, p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

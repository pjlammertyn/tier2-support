package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"tier2-support/internal/config"
)

func TestLoadPreviewUIOptionsFromDotEnv(t *testing.T) {
	tmp := t.TempDir()

	redWebP := []byte{
		'R', 'I', 'F', 'F', 0x1a, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P',
		'V', 'P', '8', 'L', 0x0d, 0x00, 0x00, 0x00, 0x2f, 0x01, 0x40, 0x00,
		0x10, 0x28, 0x40, 0xff, 0x0b, 0xd0, 0xff, 0x02, 0x00, 0x00,
	}
	if err := os.WriteFile(filepath.Join(tmp, "logo.webp"), redWebP, 0o600); err != nil {
		t.Fatalf("write logo.webp: %v", err)
	}

	agentTOML := `[ui]
language = "fr"
organization_name = "Env Org"
logo_path = "./logo.webp"

[ui.texts]
banner_attended_fmt = "Custom Banner {tech} {ref}"
`
	if err := os.WriteFile(filepath.Join(tmp, "custom-agent.toml"), []byte(agentTOML), 0o600); err != nil {
		t.Fatalf("write custom-agent.toml: %v", err)
	}

	dotEnv := "\ufeffTIER2_AGENT_CONFIG=./custom-agent.toml\n"
	if err := os.WriteFile(filepath.Join(tmp, ".env"), []byte(dotEnv), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	for _, envKey := range []string{
		"TIER2_AGENT_CONFIG",
		"TIER2_AGENT_UI_LANGUAGE",
		"TIER2_AGENT_UI_ORGANIZATION_NAME",
		"TIER2_AGENT_UI_LOGO_PATH",
	} {
		t.Setenv(envKey, "")
		_ = os.Unsetenv(envKey)
	}

	t.Chdir(tmp)
	config.LoadDotEnv(".env")

	opts := loadPreviewUIOptions(false, "", "", "", "")
	if opts.Language != "fr" {
		t.Fatalf("Language = %q, want %q", opts.Language, "fr")
	}
	if opts.OrganizationName != "Env Org" {
		t.Fatalf("OrganizationName = %q, want %q", opts.OrganizationName, "Env Org")
	}
	if opts.Texts.BannerAttendedFmt != "Custom Banner {tech} {ref}" {
		t.Fatalf("BannerAttendedFmt = %q, want custom banner format", opts.Texts.BannerAttendedFmt)
	}
	decoded, err := base64.StdEncoding.DecodeString(opts.LogoBase64)
	if err != nil {
		t.Fatalf("LogoBase64 decode failed: %v", err)
	}
	if !bytes.Equal(decoded, redWebP) {
		t.Fatalf("decoded logo mismatch: got %d bytes, want %d bytes", len(decoded), len(redWebP))
	}

	override := loadPreviewUIOptions(false, "", "en", "Override Org", "")
	if override.Language != "en" || override.OrganizationName != "Override Org" {
		t.Fatalf("CLI flag override failed: lang=%q org=%q", override.Language, override.OrganizationName)
	}
}

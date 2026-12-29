package branding

import (
	"bytes"
	"strings"
	"testing"
)

func TestResolveTextsAndOrgSubstitution(t *testing.T) {
	nl := ResolveTexts("nl-BE", "Clinique Test", Texts{BtnAllow: "Accepteren"})
	if nl.BtnAllow != "Accepteren" {
		t.Fatalf("expected override BtnAllow, got %q", nl.BtnAllow)
	}
	if !strings.Contains(nl.ConsentWindowTitle, "Clinique Test") {
		t.Fatalf("expected org substitution in ConsentWindowTitle, got %q", nl.ConsentWindowTitle)
	}
	if !strings.Contains(nl.ConsentSubtitle, "Clinique Test") {
		t.Fatalf("expected org substitution in ConsentSubtitle, got %q", nl.ConsentSubtitle)
	}
	if !strings.Contains(nl.BannerWindowTitle, "Clinique Test") {
		t.Fatalf("expected org substitution in BannerWindowTitle, got %q", nl.BannerWindowTitle)
	}

	defMap := DefaultTextsByLanguage("")
	if len(defMap) != 3 || !strings.Contains(defMap["en"].ConsentWindowTitle, DefaultOrganizationName) {
		t.Fatalf("unexpected DefaultTextsByLanguage: %+v", defMap)
	}
}

func TestMergeSettings(t *testing.T) {
	a := Settings{
		OrganizationName: "OrgA",
		Language:         "nl",
		Texts:            Texts{BtnAllow: "Yes", BtnDecline: "No"},
	}
	b := Settings{
		Language: "fr-BE",
		Texts:    Texts{BtnAllow: "Oui"},
	}
	merged := Merge(a, b)
	if merged.OrganizationName != "OrgA" {
		t.Fatalf("expected OrgA kept, got %q", merged.OrganizationName)
	}
	if merged.Language != "fr" {
		t.Fatalf("expected normalized language fr, got %q", merged.Language)
	}
	if merged.Texts.BtnAllow != "Oui" || merged.Texts.BtnDecline != "No" {
		t.Fatalf("unexpected merged texts: %+v", merged.Texts)
	}
}

var testRedWebP = []byte{
	'R', 'I', 'F', 'F', 0x1a, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P',
	'V', 'P', '8', 'L', 0x0d, 0x00, 0x00, 0x00, 0x2f, 0x01, 0x40, 0x00,
	0x10, 0x28, 0x40, 0xff, 0x0b, 0xd0, 0xff, 0x02, 0x00, 0x00,
}

func TestValidateLogo(t *testing.T) {
	mime, err := ValidateLogo(DefaultLogoPNG())
	if err != nil || mime != "image/png" {
		t.Fatalf("expected embedded default PNG valid, got mime=%q err=%v", mime, err)
	}
	webpMime, err := ValidateLogo(testRedWebP)
	if err != nil || webpMime != "image/webp" {
		t.Fatalf("expected valid WebP logo, got mime=%q err=%v", webpMime, err)
	}
	if _, err := ValidateLogo([]byte("RIFF\x10\x00\x00\x00WEBPVP8L\x04\x00\x00\x00\x2f\x00\x00\x00")); err == nil {
		t.Fatal("expected error for truncated WebP bytes")
	}
	if _, err := ValidateLogo([]byte("not an image")); err == nil {
		t.Fatal("expected error for invalid image bytes")
	}
	if _, err := ValidateLogo(bytes.Repeat([]byte{0x01}, MaxLogoBytes+1)); err == nil {
		t.Fatal("expected error for oversized logo")
	}
}

func TestFormatHelpers(t *testing.T) {
	if got := FormatInt("Auto deny in {n}s", 15); got != "Auto deny in 15s" {
		t.Fatalf("FormatInt placeholder: got %q", got)
	}
	if got := FormatInt("Auto %ds", 10); got != "Auto 10s" {
		t.Fatalf("FormatInt %%d: got %q", got)
	}
	if got := FormatInt("Literal without verbs", 10); got != "Literal without verbs" {
		t.Fatalf("FormatInt literal: got %q", got)
	}
	if got := FormatBanner("Tech {tech} ({ref})", "Alice", "INC-1"); got != "Tech Alice (INC-1)" {
		t.Fatalf("FormatBanner placeholders: got %q", got)
	}
	if got := FormatBanner("Support %s - %s", "Alice", "INC-1"); got != "Support Alice - INC-1" {
		t.Fatalf("FormatBanner %%s: got %q", got)
	}
	if got := FormatBanner("Static banner", "Alice", "INC-1"); got != "Static banner" {
		t.Fatalf("FormatBanner literal: got %q", got)
	}
}

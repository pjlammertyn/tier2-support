package agent

import (
	"testing"

	"tier2-support/internal/branding"
)

func TestResolveUIStrings(t *testing.T) {
	nl := resolveUIStrings("nl")
	nlBE := resolveUIStrings("nl-BE")
	fr := resolveUIStrings("fr")
	frBE := resolveUIStrings("fr_BE")
	en := resolveUIStrings("en")
	enUS := resolveUIStrings("en-US")
	def := resolveUIStrings("")

	if nl != nlBE {
		t.Fatalf("expected nl and nl-BE to match")
	}
	if wantDef := resolveUIStrings(branding.DefaultLanguage); def != wantDef {
		t.Fatalf("expected default %q to match resolved strings", branding.DefaultLanguage)
	}
	if fr != frBE {
		t.Fatalf("expected fr and fr_BE to match")
	}
	if en != enUS {
		t.Fatalf("expected en and en-US to match")
	}
	if nl.BtnAllow == fr.BtnAllow || nl.BtnAllow == en.BtnAllow || fr.BtnAllow == en.BtnAllow {
		t.Fatalf("expected distinct allow button text per language: nl=%q fr=%q en=%q", nl.BtnAllow, fr.BtnAllow, en.BtnAllow)
	}
	if nl.ConsentHeading == "" || fr.ConsentHeading == "" || en.ConsentHeading == "" {
		t.Fatal("expected non-empty consent headings")
	}
	if nl.BtnBannerDisconnect != "Verbreken" || fr.BtnBannerDisconnect != "Déconnecter" || en.BtnBannerDisconnect != "Disconnect" {
		t.Fatalf("unexpected banner disconnect translations: nl=%q fr=%q en=%q", nl.BtnBannerDisconnect, fr.BtnBannerDisconnect, en.BtnBannerDisconnect)
	}
	if nl.BannerStatusApproved != "Goedgekeurd" || fr.BannerStatusApproved != "Approuvé" || en.BannerStatusApproved != "Approved" {
		t.Fatalf("unexpected banner approved translations: nl=%q fr=%q en=%q", nl.BannerStatusApproved, fr.BannerStatusApproved, en.BannerStatusApproved)
	}
	if nl.BannerStatusConnected != "Verbonden" || fr.BannerStatusConnected != "Connecté" || en.BannerStatusConnected != "Connected" {
		t.Fatalf("unexpected banner connected translations: nl=%q fr=%q en=%q", nl.BannerStatusConnected, fr.BannerStatusConnected, en.BannerStatusConnected)
	}
}

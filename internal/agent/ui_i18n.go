package agent

import "tier2-support/internal/branding"

// UIOptions bundles branding, logo, language, and text overrides for endpoint desktop dialogs.
type UIOptions struct {
	Language         string         `json:"language,omitempty"`
	OrganizationName string         `json:"organization_name,omitempty"`
	LogoBase64       string         `json:"logo_base64,omitempty"`
	Texts            branding.Texts `json:"texts,omitempty"`
}

type uiStrings = branding.Texts

func resolveUIStrings(lang string) uiStrings {
	return branding.ResolveTexts(lang, "", branding.Texts{})
}

func resolveUIOptions(opts UIOptions) (branding.Texts, string) {
	org := opts.OrganizationName
	if org == "" {
		org = branding.DefaultOrganizationName
	}
	lang := opts.Language
	if lang == "" {
		lang = branding.DefaultLanguage
	}
	return branding.ResolveTexts(lang, org, opts.Texts), org
}

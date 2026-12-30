package branding

import (
	"bytes"
	_ "embed"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strconv"
	"strings"

	_ "golang.org/x/image/webp"
)

const (
	DefaultOrganizationName = "My Org"
	DefaultConsoleTitle     = "Tier2 Support"
	DefaultConsoleSubtitle  = "Remote Helpdesk Orchestrator"
	DefaultLanguage         = "en"
	MaxLogoBytes            = 512 * 1024
)

//go:embed assets/logo.png
var defaultLogoPNG []byte

// DefaultLogoPNG returns a copy of the built-in default PNG logo.
func DefaultLogoPNG() []byte {
	out := make([]byte, len(defaultLogoPNG))
	copy(out, defaultLogoPNG)
	return out
}

// Texts defines all user-visible strings rendered in endpoint dialogs and the active-session banner.
// Non-empty fields override the localized defaults for the selected language; "{org}" is expanded to OrganizationName.
type Texts struct {
	ConsentWindowTitle string `toml:"consent_window_title" json:"consent_window_title,omitempty"`
	BadgeSupport       string `toml:"badge_support" json:"badge_support,omitempty"`
	ConsentHeading     string `toml:"consent_heading" json:"consent_heading,omitempty"`
	ConsentSubtitle    string `toml:"consent_subtitle" json:"consent_subtitle,omitempty"`
	LabelTechnician    string `toml:"label_technician" json:"label_technician,omitempty"`
	LabelTicketRef     string `toml:"label_ticket_ref" json:"label_ticket_ref,omitempty"`
	FallbackTech       string `toml:"fallback_tech" json:"fallback_tech,omitempty"`
	CountdownFmt       string `toml:"countdown_fmt" json:"countdown_fmt,omitempty"`
	BtnDecline         string `toml:"btn_decline" json:"btn_decline,omitempty"`
	BtnAllow           string `toml:"btn_allow" json:"btn_allow,omitempty"`

	UnattendedWindowTitle string `toml:"unattended_window_title" json:"unattended_window_title,omitempty"`
	BadgeMaintenance      string `toml:"badge_maintenance" json:"badge_maintenance,omitempty"`
	UnattendedHeading     string `toml:"unattended_heading" json:"unattended_heading,omitempty"`
	UnattendedSubtitle    string `toml:"unattended_subtitle" json:"unattended_subtitle,omitempty"`
	LabelReason           string `toml:"label_reason" json:"label_reason,omitempty"`
	FallbackReason        string `toml:"fallback_reason" json:"fallback_reason,omitempty"`
	LabelTicketPrefix     string `toml:"label_ticket_prefix" json:"label_ticket_prefix,omitempty"`
	ScheduleHeading       string `toml:"schedule_heading" json:"schedule_heading,omitempty"`
	MaxWindowFmt          string `toml:"max_window_fmt" json:"max_window_fmt,omitempty"`
	LabelWindowStart      string `toml:"label_window_start" json:"label_window_start,omitempty"`
	LabelWindowEnd        string `toml:"label_window_end" json:"label_window_end,omitempty"`
	BtnApproveWindow      string `toml:"btn_approve_window" json:"btn_approve_window,omitempty"`
	InvalidWindowTitle    string `toml:"invalid_window_title" json:"invalid_window_title,omitempty"`
	InvalidWindowFmt      string `toml:"invalid_window_fmt" json:"invalid_window_fmt,omitempty"`
	UnlockSectionHeading  string `toml:"unlock_section_heading" json:"unlock_section_heading,omitempty"`
	UnlockPasswordLabel   string `toml:"unlock_password_label" json:"unlock_password_label,omitempty"`
	UnlockNotice          string `toml:"unlock_notice" json:"unlock_notice,omitempty"`
	UnlockInvalidTitle    string `toml:"unlock_invalid_title" json:"unlock_invalid_title,omitempty"`
	UnlockInvalidMsg      string `toml:"unlock_invalid_msg" json:"unlock_invalid_msg,omitempty"`

	BannerWindowTitle     string `toml:"banner_window_title" json:"banner_window_title,omitempty"`
	BannerAttendedFmt     string `toml:"banner_attended_fmt" json:"banner_attended_fmt,omitempty"`
	BannerUnattendedFmt   string `toml:"banner_unattended_fmt" json:"banner_unattended_fmt,omitempty"`
	BannerStatusApproved  string `toml:"banner_status_approved" json:"banner_status_approved,omitempty"`
	BannerStatusConnected string `toml:"banner_status_connected" json:"banner_status_connected,omitempty"`
	BtnBannerDisconnect   string `toml:"btn_banner_disconnect" json:"btn_banner_disconnect,omitempty"`
}

// Settings configures visible branding and endpoint popup texts across TOML and Console GUI layers.
type Settings struct {
	OrganizationName string `toml:"organization_name" json:"organization_name,omitempty"`
	ConsoleTitle     string `toml:"console_title" json:"console_title,omitempty"`
	ConsoleSubtitle  string `toml:"console_subtitle" json:"console_subtitle,omitempty"`
	Language         string `toml:"language" json:"language,omitempty"`
	LogoPath         string `toml:"logo_path" json:"logo_path,omitempty"`
	LogoBase64       string `toml:"-" json:"logo_base64,omitempty"`
	LogoMIMEType     string `toml:"-" json:"logo_mime_type,omitempty"`
	Texts            Texts  `toml:"texts" json:"texts,omitempty"`
}

var translations = map[string]Texts{
	"nl": {
		ConsentWindowTitle:    "{org} — Verzoek voor hulp op afstand",
		BadgeSupport:          "IT SUPPORT",
		ConsentHeading:        "Verzoek voor hulp op afstand",
		ConsentSubtitle:       "{org} IT Support vraagt toegang om mee te kijken en te helpen op deze computer.",
		LabelTechnician:       "TECHNICUS",
		LabelTicketRef:        "TICKETREF",
		FallbackTech:          "IT-medewerker",
		CountdownFmt:          "Automatisch geweigerd over %ds",
		BtnDecline:            "Weigeren",
		BtnAllow:              "Toegang geven",
		UnattendedWindowTitle: "{org} — Onderhoudsvenster op afstand",
		BadgeMaintenance:      "ONDERHOUD",
		UnattendedHeading:     "Aanvraag onderhoud zonder toezicht",
		UnattendedSubtitle:    "Geef tijdelijk toestemming voor IT-onderhoud wanneer u niet aan uw bureau zit. Pas indien nodig het tijdstip aan.",
		LabelReason:           "REDEN",
		FallbackReason:        "Gepland IT-onderhoud",
		LabelTicketPrefix:     "TICKET: ",
		ScheduleHeading:       "TOEGESTAAN TIJDSVENSTER",
		MaxWindowFmt:          "Max. venster: %du",
		LabelWindowStart:      "Start venster",
		LabelWindowEnd:        "Einde venster",
		BtnApproveWindow:      "Venster goedkeuren",
		InvalidWindowTitle:    "Ongeldig onderhoudsvenster",
		InvalidWindowFmt:      "Het eindtijdstip moet na het starttijdstip liggen en binnen maximaal %d uur.",
		UnlockSectionHeading:  "OPTIONEEL: SCHERM ONTGRENDELEN TIJDENS VENSTER",
		UnlockPasswordLabel:   "Windows-wachtwoord",
		UnlockNotice:          "Optioneel: vul uw wachtwoord alleen in als IT uw vergrendelde sessie moet openen terwijl u afwezig bent. Het wordt uitsluitend tijdelijk versleuteld/in servergeheugen bewaard voor dit venster, is nooit zichtbaar voor de ondersteuner en wordt automatisch gewist na afloop.",
		UnlockInvalidTitle:    "Ongeldig wachtwoord",
		UnlockInvalidMsg:      "Windows heeft het ingevoerde wachtwoord geweigerd. Probeer het opnieuw of laat het veld leeg om goed te keuren zonder ontgrendeling.",
		BannerWindowTitle:     "{org} Tier2 Support",
		BannerAttendedFmt:     "IT Support  •  %s  •  %s",
		BannerUnattendedFmt:   "Onderhoud op afstand  •  %s  •  %s",
		BannerStatusApproved:  "Goedgekeurd",
		BannerStatusConnected: "Verbonden",
		BtnBannerDisconnect:   "Verbreken",
	},
	"fr": {
		ConsentWindowTitle:    "{org} — Demande d'assistance à distance",
		BadgeSupport:          "SUPPORT IT",
		ConsentHeading:        "Demande d'assistance à distance",
		ConsentSubtitle:       "Le support IT d'{org} demande l'accès pour visualiser et vous assister sur cet ordinateur.",
		LabelTechnician:       "TECHNICIEN",
		LabelTicketRef:        "RÉF. TICKET",
		FallbackTech:          "Technicien IT",
		CountdownFmt:          "Refus automatique dans %ds",
		BtnDecline:            "Refuser",
		BtnAllow:              "Autoriser",
		UnattendedWindowTitle: "{org} — Fenêtre de maintenance",
		BadgeMaintenance:      "MAINTENANCE",
		UnattendedHeading:     "Demande de maintenance sans surveillance",
		UnattendedSubtitle:    "Autorisez une plage temporaire pour la maintenance IT en votre absence. Vous pouvez ajuster les heures ci-dessous.",
		LabelReason:           "MOTIF",
		FallbackReason:        "Maintenance IT planifiée",
		LabelTicketPrefix:     "TICKET : ",
		ScheduleHeading:       "PLAGE HORAIRE AUTORISÉE",
		MaxWindowFmt:          "Plage max. : %dh",
		LabelWindowStart:      "Début de plage",
		LabelWindowEnd:        "Fin de plage",
		BtnApproveWindow:      "Approuver la plage",
		InvalidWindowTitle:    "Plage de maintenance invalide",
		InvalidWindowFmt:      "L'heure de fin doit être postérieure au début et inférieure à %d heures.",
		UnlockSectionHeading:  "OPTIONNEL : DÉVERROUILLAGE PENDANT LA MAINTENANCE",
		UnlockPasswordLabel:   "Mot de passe Windows",
		UnlockNotice:          "Optionnel : saisissez votre mot de passe uniquement si l'IT doit déverrouiller votre session en votre absence. Conservé uniquement en mémoire serveur pour cette plage, jamais visible par le technicien et effacé automatiquement à la fin.",
		UnlockInvalidTitle:    "Mot de passe invalide",
		UnlockInvalidMsg:      "Windows a refusé le mot de passe saisi. Réessayez ou laissez le champ vide pour approuver sans déverrouillage.",
		BannerWindowTitle:     "{org} Tier2 Support",
		BannerAttendedFmt:     "Support IT  •  %s  •  %s",
		BannerUnattendedFmt:   "Support sans surveillance  •  %s  •  %s",
		BannerStatusApproved:  "Approuvé",
		BannerStatusConnected: "Connecté",
		BtnBannerDisconnect:   "Déconnecter",
	},
	"en": {
		ConsentWindowTitle:    "{org} — Remote Assistance Request",
		BadgeSupport:          "IT SUPPORT",
		ConsentHeading:        "Remote Assistance Request",
		ConsentSubtitle:       "{org} IT Support is requesting access to view and assist with this computer.",
		LabelTechnician:       "TECHNICIAN",
		LabelTicketRef:        "TICKET REF",
		FallbackTech:          "IT Technician",
		CountdownFmt:          "Automatically declines in %ds",
		BtnDecline:            "Decline",
		BtnAllow:              "Allow Connection",
		UnattendedWindowTitle: "{org} — Unattended Maintenance Window",
		BadgeMaintenance:      "MAINTENANCE",
		UnattendedHeading:     "Unattended Maintenance Request",
		UnattendedSubtitle:    "Authorize a temporary window for IT Support while away from your desk. You may adjust the times below.",
		LabelReason:           "REASON",
		FallbackReason:        "Scheduled IT maintenance",
		LabelTicketPrefix:     "TICKET: ",
		ScheduleHeading:       "ALLOWED TIME WINDOW",
		MaxWindowFmt:          "Max window: %dh",
		LabelWindowStart:      "Window Start",
		LabelWindowEnd:        "Window End",
		BtnApproveWindow:      "Approve Window",
		InvalidWindowTitle:    "Invalid Maintenance Window",
		InvalidWindowFmt:      "Window end must be after start and within %d hours.",
		UnlockSectionHeading:  "OPTIONAL: ALLOW UNLOCK DURING WINDOW",
		UnlockPasswordLabel:   "Windows password",
		UnlockNotice:          "Optional: enter your password only if IT needs to unlock your desktop while away. Held temporarily in server RAM only for this window, never shown to the support engineer, and erased automatically when the window ends.",
		UnlockInvalidTitle:    "Invalid Windows Password",
		UnlockInvalidMsg:      "Windows rejected the password entered. Try again or leave it blank to approve without user unlock.",
		BannerWindowTitle:     "{org} Tier2 Support",
		BannerAttendedFmt:     "IT Support  •  %s  •  %s",
		BannerUnattendedFmt:   "Unattended IT Support  •  %s  •  %s",
		BannerStatusApproved:  "Approved",
		BannerStatusConnected: "Connected",
		BtnBannerDisconnect:   "Disconnect",
	},
}

// NormalizeLanguage canonicalizes locale tags (e.g. "nl-BE" -> "nl", "" -> "nl").
func NormalizeLanguage(lang string) string {
	clean := strings.ToLower(strings.TrimSpace(lang))
	if clean == "" {
		return DefaultLanguage
	}
	if idx := strings.IndexAny(clean, "-_"); idx > 0 {
		clean = clean[:idx]
	}
	return clean
}

// IsValidLanguage reports whether lang normalizes to one of nl, fr, or en.
func IsValidLanguage(lang string) bool {
	switch NormalizeLanguage(lang) {
	case "nl", "fr", "en":
		return true
	default:
		return false
	}
}

// ValidateLogo validates size (<= MaxLogoBytes) and PNG/JPEG/WebP image format, returning its MIME type.
func ValidateLogo(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("logo image is empty")
	}
	if len(data) > MaxLogoBytes {
		return "", fmt.Errorf("logo exceeds maximum size of %d bytes", MaxLogoBytes)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("invalid image: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 1024 || cfg.Height > 1024 {
		return "", fmt.Errorf("invalid image dimensions %dx%d (max 1024x1024)", cfg.Width, cfg.Height)
	}
	if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
		return "", fmt.Errorf("invalid or corrupt %s image: %w", format, err)
	}
	switch strings.ToLower(format) {
	case "png":
		return "image/png", nil
	case "jpeg":
		return "image/jpeg", nil
	case "webp":
		return "image/webp", nil
	default:
		return "", fmt.Errorf("unsupported logo format %q (allowed: png, jpeg, webp)", format)
	}
}

// Merge overlays non-empty Settings values from lowest to highest precedence.
func Merge(layers ...Settings) Settings {
	var out Settings
	for _, layer := range layers {
		if v := strings.TrimSpace(layer.OrganizationName); v != "" {
			out.OrganizationName = v
		}
		if v := strings.TrimSpace(layer.ConsoleTitle); v != "" {
			out.ConsoleTitle = v
		}
		if v := strings.TrimSpace(layer.ConsoleSubtitle); v != "" {
			out.ConsoleSubtitle = v
		}
		if v := strings.TrimSpace(layer.Language); v != "" {
			out.Language = NormalizeLanguage(v)
		}
		if v := strings.TrimSpace(layer.LogoPath); v != "" {
			out.LogoPath = v
		}
		if v := strings.TrimSpace(layer.LogoBase64); v != "" {
			out.LogoBase64 = v
		}
		if v := strings.TrimSpace(layer.LogoMIMEType); v != "" {
			out.LogoMIMEType = v
		}
		out.Texts = MergeTexts(out.Texts, layer.Texts)
	}
	return out
}

// MergeTexts returns base with every non-empty field from overlay applied.
func MergeTexts(base, overlay Texts) Texts {
	pick := func(cur, next string) string {
		if t := strings.TrimSpace(next); t != "" {
			return t
		}
		return cur
	}
	return Texts{
		ConsentWindowTitle:    pick(base.ConsentWindowTitle, overlay.ConsentWindowTitle),
		BadgeSupport:          pick(base.BadgeSupport, overlay.BadgeSupport),
		ConsentHeading:        pick(base.ConsentHeading, overlay.ConsentHeading),
		ConsentSubtitle:       pick(base.ConsentSubtitle, overlay.ConsentSubtitle),
		LabelTechnician:       pick(base.LabelTechnician, overlay.LabelTechnician),
		LabelTicketRef:        pick(base.LabelTicketRef, overlay.LabelTicketRef),
		FallbackTech:          pick(base.FallbackTech, overlay.FallbackTech),
		CountdownFmt:          pick(base.CountdownFmt, overlay.CountdownFmt),
		BtnDecline:            pick(base.BtnDecline, overlay.BtnDecline),
		BtnAllow:              pick(base.BtnAllow, overlay.BtnAllow),
		UnattendedWindowTitle: pick(base.UnattendedWindowTitle, overlay.UnattendedWindowTitle),
		BadgeMaintenance:      pick(base.BadgeMaintenance, overlay.BadgeMaintenance),
		UnattendedHeading:     pick(base.UnattendedHeading, overlay.UnattendedHeading),
		UnattendedSubtitle:    pick(base.UnattendedSubtitle, overlay.UnattendedSubtitle),
		LabelReason:           pick(base.LabelReason, overlay.LabelReason),
		FallbackReason:        pick(base.FallbackReason, overlay.FallbackReason),
		LabelTicketPrefix:     pick(base.LabelTicketPrefix, overlay.LabelTicketPrefix),
		ScheduleHeading:       pick(base.ScheduleHeading, overlay.ScheduleHeading),
		MaxWindowFmt:          pick(base.MaxWindowFmt, overlay.MaxWindowFmt),
		LabelWindowStart:      pick(base.LabelWindowStart, overlay.LabelWindowStart),
		LabelWindowEnd:        pick(base.LabelWindowEnd, overlay.LabelWindowEnd),
		BtnApproveWindow:      pick(base.BtnApproveWindow, overlay.BtnApproveWindow),
		InvalidWindowTitle:    pick(base.InvalidWindowTitle, overlay.InvalidWindowTitle),
		InvalidWindowFmt:      pick(base.InvalidWindowFmt, overlay.InvalidWindowFmt),
		UnlockSectionHeading:  pick(base.UnlockSectionHeading, overlay.UnlockSectionHeading),
		UnlockPasswordLabel:   pick(base.UnlockPasswordLabel, overlay.UnlockPasswordLabel),
		UnlockNotice:          pick(base.UnlockNotice, overlay.UnlockNotice),
		UnlockInvalidTitle:    pick(base.UnlockInvalidTitle, overlay.UnlockInvalidTitle),
		UnlockInvalidMsg:      pick(base.UnlockInvalidMsg, overlay.UnlockInvalidMsg),
		BannerWindowTitle:     pick(base.BannerWindowTitle, overlay.BannerWindowTitle),
		BannerAttendedFmt:     pick(base.BannerAttendedFmt, overlay.BannerAttendedFmt),
		BannerUnattendedFmt:   pick(base.BannerUnattendedFmt, overlay.BannerUnattendedFmt),
		BannerStatusApproved:  pick(base.BannerStatusApproved, overlay.BannerStatusApproved),
		BannerStatusConnected: pick(base.BannerStatusConnected, overlay.BannerStatusConnected),
		BtnBannerDisconnect:   pick(base.BtnBannerDisconnect, overlay.BtnBannerDisconnect),
	}
}

// ResolveTexts returns localized texts for lang, merged with overrides and with "{org}" expanded to orgName.
func ResolveTexts(lang, orgName string, overrides Texts) Texts {
	norm := NormalizeLanguage(lang)
	base, ok := translations[norm]
	if !ok {
		base = translations[DefaultLanguage]
	}
	org := strings.TrimSpace(orgName)
	if org == "" {
		org = DefaultOrganizationName
	}
	merged := MergeTexts(base, overrides)
	return expandOrgTexts(merged, org)
}

// DefaultTextsByLanguage returns resolved default texts for nl, fr, and en for a given organization name.
func DefaultTextsByLanguage(orgName string) map[string]Texts {
	return map[string]Texts{
		"nl": ResolveTexts("nl", orgName, Texts{}),
		"fr": ResolveTexts("fr", orgName, Texts{}),
		"en": ResolveTexts("en", orgName, Texts{}),
	}
}

func expandOrgTexts(t Texts, org string) Texts {
	rep := func(s string) string {
		return strings.ReplaceAll(s, "{org}", org)
	}
	return Texts{
		ConsentWindowTitle:    rep(t.ConsentWindowTitle),
		BadgeSupport:          rep(t.BadgeSupport),
		ConsentHeading:        rep(t.ConsentHeading),
		ConsentSubtitle:       rep(t.ConsentSubtitle),
		LabelTechnician:       rep(t.LabelTechnician),
		LabelTicketRef:        rep(t.LabelTicketRef),
		FallbackTech:          rep(t.FallbackTech),
		CountdownFmt:          rep(t.CountdownFmt),
		BtnDecline:            rep(t.BtnDecline),
		BtnAllow:              rep(t.BtnAllow),
		UnattendedWindowTitle: rep(t.UnattendedWindowTitle),
		BadgeMaintenance:      rep(t.BadgeMaintenance),
		UnattendedHeading:     rep(t.UnattendedHeading),
		UnattendedSubtitle:    rep(t.UnattendedSubtitle),
		LabelReason:           rep(t.LabelReason),
		FallbackReason:        rep(t.FallbackReason),
		LabelTicketPrefix:     rep(t.LabelTicketPrefix),
		ScheduleHeading:       rep(t.ScheduleHeading),
		MaxWindowFmt:          rep(t.MaxWindowFmt),
		LabelWindowStart:      rep(t.LabelWindowStart),
		LabelWindowEnd:        rep(t.LabelWindowEnd),
		BtnApproveWindow:      rep(t.BtnApproveWindow),
		InvalidWindowTitle:    rep(t.InvalidWindowTitle),
		InvalidWindowFmt:      rep(t.InvalidWindowFmt),
		UnlockSectionHeading:  rep(t.UnlockSectionHeading),
		UnlockPasswordLabel:   rep(t.UnlockPasswordLabel),
		UnlockNotice:          rep(t.UnlockNotice),
		UnlockInvalidTitle:    rep(t.UnlockInvalidTitle),
		UnlockInvalidMsg:      rep(t.UnlockInvalidMsg),
		BannerWindowTitle:     rep(t.BannerWindowTitle),
		BannerAttendedFmt:     rep(t.BannerAttendedFmt),
		BannerUnattendedFmt:   rep(t.BannerUnattendedFmt),
		BannerStatusApproved:  rep(t.BannerStatusApproved),
		BannerStatusConnected: rep(t.BannerStatusConnected),
		BtnBannerDisconnect:   rep(t.BtnBannerDisconnect),
	}
}

// FormatInt safely formats single-integer UI templates supporting "{n}" or one "%d" verb.
func FormatInt(tmpl string, n int) string {
	if strings.Contains(tmpl, "{n}") {
		return strings.ReplaceAll(tmpl, "{n}", strconv.Itoa(n))
	}
	if strings.Count(tmpl, "%d") == 1 {
		return strings.Replace(tmpl, "%d", strconv.Itoa(n), 1)
	}
	return tmpl
}

// FormatBanner safely formats banner templates supporting "{tech}"/"{ref}" or 1-2 "%s" verbs.
func FormatBanner(tmpl, tech, ref string) string {
	if strings.Contains(tmpl, "{tech}") || strings.Contains(tmpl, "{ref}") {
		r := strings.NewReplacer("{tech}", tech, "{ref}", ref)
		return r.Replace(tmpl)
	}
	switch strings.Count(tmpl, "%s") {
	case 2:
		out := strings.Replace(tmpl, "%s", tech, 1)
		return strings.Replace(out, "%s", ref, 1)
	case 1:
		return strings.Replace(tmpl, "%s", tech, 1)
	default:
		return tmpl
	}
}

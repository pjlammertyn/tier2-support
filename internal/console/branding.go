package console

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"tier2-support/internal/branding"
	"tier2-support/internal/protocol"
)

const brandingSettingKey = "branding"

// BrandingResponse is returned by GET/PUT/DELETE /api/branding and broadcast over /ws/ui.
type BrandingResponse struct {
	Effective          branding.Settings         `json:"effective"`
	Overrides          branding.Settings         `json:"overrides"`
	HasCustomLogo      bool                      `json:"has_custom_logo"`
	LogoVersion        string                    `json:"logo_version"`
	DefaultsByLanguage map[string]branding.Texts `json:"defaults_by_language"`
}

// BrandingUpdateRequest carries admin GUI updates for branding and endpoint popup texts.
type BrandingUpdateRequest struct {
	OrganizationName string         `json:"organization_name"`
	ConsoleTitle     string         `json:"console_title"`
	ConsoleSubtitle  string         `json:"console_subtitle"`
	Language         string         `json:"language"`
	LogoBase64       string         `json:"logo_base64,omitempty"`
	ClearLogo        bool           `json:"clear_logo,omitempty"`
	Texts            branding.Texts `json:"texts"`
}

// BrandingManager resolves, persists, and syncs Console/endpoint branding across defaults, TOML, SQLite, and agents.
type BrandingManager struct {
	cfg   branding.Settings
	store *Store
	hub   *Hub

	cacheMu         sync.RWMutex
	cacheValid      bool
	cachedLogo      []byte
	cachedMIME      string
	cachedVersion   string
	cachedLogoB64   string
	cachedHasCustom bool
}

func (m *BrandingManager) invalidateLogoCache() {
	m.cacheMu.Lock()
	m.cacheValid = false
	m.cachedLogo = nil
	m.cachedMIME = ""
	m.cachedVersion = ""
	m.cachedLogoB64 = ""
	m.cachedHasCustom = false
	m.cacheMu.Unlock()
}

func (m *BrandingManager) loadEffectiveLogoCached(ctx context.Context) (raw []byte, mime, version, b64 string, hasCustom bool) {
	m.cacheMu.RLock()
	if m.cacheValid {
		rawCopy := append([]byte(nil), m.cachedLogo...)
		mime, version, b64, hasCustom = m.cachedMIME, m.cachedVersion, m.cachedLogoB64, m.cachedHasCustom
		m.cacheMu.RUnlock()
		return rawCopy, mime, version, b64, hasCustom
	}
	m.cacheMu.RUnlock()

	if dbCfg, err := m.loadDBOverrides(ctx); err == nil && strings.TrimSpace(dbCfg.LogoBase64) != "" {
		if decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(dbCfg.LogoBase64)); decErr == nil {
			if mType, valErr := branding.ValidateLogo(decoded); valErr == nil {
				raw, mime, hasCustom = decoded, mType, true
			}
		}
	}
	if len(raw) == 0 {
		if cfgRaw, cfgMIME, cfgB64, ok := m.resolveLogoFromConfig(); ok {
			raw, mime, b64, hasCustom = cfgRaw, cfgMIME, cfgB64, true
		} else {
			raw, mime = branding.DefaultLogoPNG(), "image/png"
		}
	}
	if hasCustom && b64 == "" {
		b64 = base64.StdEncoding.EncodeToString(raw)
	}
	sum := sha256.Sum256(raw)
	version = hex.EncodeToString(sum[:])[:12]

	m.cacheMu.Lock()
	m.cacheValid = true
	m.cachedLogo = append([]byte(nil), raw...)
	m.cachedMIME = mime
	m.cachedVersion = version
	m.cachedLogoB64 = b64
	m.cachedHasCustom = hasCustom
	m.cacheMu.Unlock()
	return raw, mime, version, b64, hasCustom
}

func validateBrandingTextLengths(req BrandingUpdateRequest) error {
	check := func(name, val string, max int) error {
		if utf8.RuneCountInString(val) > max {
			return fmt.Errorf("%s exceeds maximum length of %d characters", name, max)
		}
		return nil
	}
	if err := check("organization_name", req.OrganizationName, 120); err != nil {
		return err
	}
	if err := check("console_title", req.ConsoleTitle, 120); err != nil {
		return err
	}
	if err := check("console_subtitle", req.ConsoleSubtitle, 200); err != nil {
		return err
	}
	fields := map[string]string{
		"consent_window_title":    req.Texts.ConsentWindowTitle,
		"badge_support":           req.Texts.BadgeSupport,
		"consent_heading":         req.Texts.ConsentHeading,
		"consent_subtitle":        req.Texts.ConsentSubtitle,
		"label_technician":        req.Texts.LabelTechnician,
		"label_ticket_ref":        req.Texts.LabelTicketRef,
		"fallback_tech":           req.Texts.FallbackTech,
		"countdown_fmt":           req.Texts.CountdownFmt,
		"btn_decline":             req.Texts.BtnDecline,
		"btn_allow":               req.Texts.BtnAllow,
		"unattended_window_title": req.Texts.UnattendedWindowTitle,
		"badge_maintenance":       req.Texts.BadgeMaintenance,
		"unattended_heading":      req.Texts.UnattendedHeading,
		"unattended_subtitle":     req.Texts.UnattendedSubtitle,
		"label_reason":            req.Texts.LabelReason,
		"fallback_reason":         req.Texts.FallbackReason,
		"label_ticket_prefix":     req.Texts.LabelTicketPrefix,
		"schedule_heading":        req.Texts.ScheduleHeading,
		"max_window_fmt":          req.Texts.MaxWindowFmt,
		"label_window_start":      req.Texts.LabelWindowStart,
		"label_window_end":        req.Texts.LabelWindowEnd,
		"btn_approve_window":      req.Texts.BtnApproveWindow,
		"invalid_window_title":    req.Texts.InvalidWindowTitle,
		"invalid_window_fmt":      req.Texts.InvalidWindowFmt,
		"unlock_section_heading":  req.Texts.UnlockSectionHeading,
		"unlock_password_label":   req.Texts.UnlockPasswordLabel,
		"unlock_notice":           req.Texts.UnlockNotice,
		"unlock_invalid_title":    req.Texts.UnlockInvalidTitle,
		"unlock_invalid_msg":      req.Texts.UnlockInvalidMsg,
		"banner_window_title":     req.Texts.BannerWindowTitle,
		"banner_attended_fmt":     req.Texts.BannerAttendedFmt,
		"banner_unattended_fmt":   req.Texts.BannerUnattendedFmt,
		"banner_status_approved":  req.Texts.BannerStatusApproved,
		"banner_status_connected": req.Texts.BannerStatusConnected,
		"btn_banner_disconnect":   req.Texts.BtnBannerDisconnect,
	}
	for name, val := range fields {
		if err := check(name, val, 500); err != nil {
			return err
		}
	}
	return nil
}

// NewBrandingManager constructs a BrandingManager backed by SQLite app_settings and Hub.
func NewBrandingManager(cfg branding.Settings, store *Store, hub *Hub) *BrandingManager {
	return &BrandingManager{
		cfg:   cfg,
		store: store,
		hub:   hub,
	}
}

func (m *BrandingManager) loadDBOverrides(ctx context.Context) (branding.Settings, error) {
	raw, ok, err := m.store.GetSetting(ctx, brandingSettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return branding.Settings{}, err
	}
	var out branding.Settings
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return branding.Settings{}, fmt.Errorf("decoding saved branding settings: %w", err)
	}
	return out, nil
}

func (m *BrandingManager) resolveLogoFromConfig() ([]byte, string, string, bool) {
	path := strings.TrimSpace(m.cfg.LogoPath)
	if path == "" {
		return nil, "", "", false
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, "", "", false
	}
	mime, err := branding.ValidateLogo(raw)
	if err != nil {
		return nil, "", "", false
	}
	return raw, mime, base64.StdEncoding.EncodeToString(raw), true
}

// GetLogo returns the effective logo bytes and MIME type (DB GUI upload > console.toml logo_path > built-in PNG).
func (m *BrandingManager) GetLogo(ctx context.Context) ([]byte, string, error) {
	raw, mime, _, _, _ := m.loadEffectiveLogoCached(ctx)
	return raw, mime, nil
}

// GetResponse returns sanitized effective branding, DB overrides, logo hash version, and localized text defaults.
func (m *BrandingManager) GetResponse(ctx context.Context) (BrandingResponse, error) {
	dbCfg, err := m.loadDBOverrides(ctx)
	if err != nil {
		return BrandingResponse{}, err
	}

	defaults := branding.Settings{
		OrganizationName: branding.DefaultOrganizationName,
		ConsoleTitle:     branding.DefaultConsoleTitle,
		ConsoleSubtitle:  branding.DefaultConsoleSubtitle,
		Language:         branding.DefaultLanguage,
	}
	effective := branding.Merge(defaults, m.cfg, dbCfg)
	_, _, version, _, hasCustomLogo := m.loadEffectiveLogoCached(ctx)

	// Never leak raw base64 logo or host filesystem path into general metadata JSON responses.
	effective.LogoBase64 = ""
	effective.LogoMIMEType = ""
	effective.LogoPath = ""

	overrides := dbCfg
	overrides.LogoBase64 = ""
	overrides.LogoMIMEType = ""
	overrides.LogoPath = ""

	return BrandingResponse{
		Effective:          effective,
		Overrides:          overrides,
		HasCustomLogo:      hasCustomLogo,
		LogoVersion:        version,
		DefaultsByLanguage: branding.DefaultTextsByLanguage(effective.OrganizationName),
	}, nil
}

// BuildAgentSyncCommand returns only Console-level overrides (TOML + DB GUI) to push to connected endpoints.
func (m *BrandingManager) BuildAgentSyncCommand(ctx context.Context) (protocol.SyncBrandingCommand, error) {
	dbCfg, err := m.loadDBOverrides(ctx)
	if err != nil {
		return protocol.SyncBrandingCommand{}, err
	}
	merged := branding.Merge(m.cfg, dbCfg)
	_, _, _, logoB64, hasCustomLogo := m.loadEffectiveLogoCached(ctx)

	return protocol.SyncBrandingCommand{
		OrganizationName: merged.OrganizationName,
		Language:         merged.Language,
		LogoBase64:       logoB64,
		HasCustomLogo:    hasCustomLogo,
		Texts:            merged.Texts,
	}, nil
}

// Update saves admin GUI branding overrides to SQLite, logs an audit entry, and pushes updates to UI and agents.
func (m *BrandingManager) Update(ctx context.Context, req BrandingUpdateRequest, actor *Identity) (BrandingResponse, error) {
	if err := validateBrandingTextLengths(req); err != nil {
		return BrandingResponse{}, err
	}
	lang := strings.TrimSpace(req.Language)
	if lang != "" {
		if !branding.IsValidLanguage(lang) {
			return BrandingResponse{}, fmt.Errorf("language must be one of nl, fr, or en")
		}
		lang = branding.NormalizeLanguage(lang)
	}

	existing, err := m.loadDBOverrides(ctx)
	if err != nil {
		return BrandingResponse{}, err
	}

	next := branding.Settings{
		OrganizationName: strings.TrimSpace(req.OrganizationName),
		ConsoleTitle:     strings.TrimSpace(req.ConsoleTitle),
		ConsoleSubtitle:  strings.TrimSpace(req.ConsoleSubtitle),
		Language:         lang,
		Texts:            branding.MergeTexts(branding.Texts{}, req.Texts),
	}

	switch {
	case req.ClearLogo:
		next.LogoBase64 = ""
		next.LogoMIMEType = ""
	case strings.TrimSpace(req.LogoBase64) != "":
		rawB64 := strings.TrimSpace(req.LogoBase64)
		if idx := strings.Index(rawB64, ","); idx >= 0 && strings.Contains(rawB64[:idx], ";base64") {
			rawB64 = rawB64[idx+1:]
		}
		rawBytes, decErr := base64.StdEncoding.DecodeString(rawB64)
		if decErr != nil {
			return BrandingResponse{}, fmt.Errorf("invalid base64 logo payload: %w", decErr)
		}
		mime, valErr := branding.ValidateLogo(rawBytes)
		if valErr != nil {
			return BrandingResponse{}, valErr
		}
		next.LogoBase64 = base64.StdEncoding.EncodeToString(rawBytes)
		next.LogoMIMEType = mime
	default:
		next.LogoBase64 = existing.LogoBase64
		next.LogoMIMEType = existing.LogoMIMEType
	}

	payload, err := json.Marshal(next)
	if err != nil {
		return BrandingResponse{}, fmt.Errorf("encoding branding settings: %w", err)
	}
	actorID := "system"
	actorRole := RoleAdmin
	if actor != nil {
		actorID = actor.Subject
		actorRole = actor.Role
	}
	if err := m.store.SetSetting(ctx, brandingSettingKey, string(payload), actorID); err != nil {
		return BrandingResponse{}, err
	}
	m.invalidateLogoCache()

	_, _ = m.store.AppendAudit(ctx, actorID, actorRole, "BRANDING_UPDATED", "", "", map[string]any{
		"organization_name": next.OrganizationName,
		"console_title":     next.ConsoleTitle,
		"language":          next.Language,
		"has_custom_logo":   next.LogoBase64 != "",
	})

	resp, err := m.GetResponse(ctx)
	if err != nil {
		return BrandingResponse{}, err
	}
	m.broadcast(ctx, resp)
	return resp, nil
}

// Reset clears GUI branding overrides from SQLite and broadcasts restored TOML/default settings.
func (m *BrandingManager) Reset(ctx context.Context, actor *Identity) (BrandingResponse, error) {
	if err := m.store.DeleteSetting(ctx, brandingSettingKey); err != nil {
		return BrandingResponse{}, err
	}
	m.invalidateLogoCache()
	actorID := "system"
	actorRole := RoleAdmin
	if actor != nil {
		actorID = actor.Subject
		actorRole = actor.Role
	}
	_, _ = m.store.AppendAudit(ctx, actorID, actorRole, "BRANDING_RESET", "", "", nil)

	resp, err := m.GetResponse(ctx)
	if err != nil {
		return BrandingResponse{}, err
	}
	m.broadcast(ctx, resp)
	return resp, nil
}

func (m *BrandingManager) broadcast(ctx context.Context, resp BrandingResponse) {
	if m.hub == nil {
		return
	}
	m.hub.BroadcastUI("BRANDING_UPDATED", resp)
	if cmd, err := m.BuildAgentSyncCommand(ctx); err == nil {
		m.hub.BroadcastCommand(protocol.MsgSyncBranding, cmd)
	}
}

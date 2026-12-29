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
	dbCfg, err := m.loadDBOverrides(ctx)
	if err == nil && strings.TrimSpace(dbCfg.LogoBase64) != "" {
		raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(dbCfg.LogoBase64))
		if decErr == nil {
			if mime, valErr := branding.ValidateLogo(raw); valErr == nil {
				return raw, mime, nil
			}
		}
	}
	if raw, mime, _, ok := m.resolveLogoFromConfig(); ok {
		return raw, mime, nil
	}
	return branding.DefaultLogoPNG(), "image/png", nil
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
	hasCustomLogo := strings.TrimSpace(dbCfg.LogoBase64) != ""
	if !hasCustomLogo {
		_, _, _, hasCustomLogo = m.resolveLogoFromConfig()
	}

	// Never leak raw base64 logo or host filesystem path into general metadata JSON responses.
	effective.LogoBase64 = ""
	effective.LogoMIMEType = ""
	effective.LogoPath = ""

	overrides := dbCfg
	overrides.LogoBase64 = ""
	overrides.LogoMIMEType = ""
	overrides.LogoPath = ""

	logoBytes, _, _ := m.GetLogo(ctx)
	sum := sha256.Sum256(logoBytes)
	version := hex.EncodeToString(sum[:])[:12]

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

	var logoB64 string
	hasCustomLogo := false
	if strings.TrimSpace(dbCfg.LogoBase64) != "" {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(dbCfg.LogoBase64)); err == nil {
			if _, err := branding.ValidateLogo(raw); err == nil {
				logoB64 = base64.StdEncoding.EncodeToString(raw)
				hasCustomLogo = true
			}
		}
	} else if _, _, b64, ok := m.resolveLogoFromConfig(); ok {
		logoB64 = b64
		hasCustomLogo = true
	}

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

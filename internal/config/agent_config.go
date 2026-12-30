package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"tier2-support/internal/branding"
)

// AgentConfig holds the runtime configuration for tier2-agent.exe.
type AgentConfig struct {
	Console    AgentConsoleConfig    `toml:"console"`
	Identity   AgentIdentityConfig   `toml:"identity"`
	TailRemote AgentTailRemoteConfig `toml:"tailremote"`
	Updates    AgentUpdatesConfig    `toml:"updates"`
	Policy     AgentPolicyConfig     `toml:"policy"`
	UI         AgentUIConfig         `toml:"ui"`
	Logging    LoggingConfig         `toml:"logging"`
}

// AgentUpdatesConfig pins Authenticode signer identity for self-updates and rollback verification.
type AgentUpdatesConfig struct {
	ExpectedAgentSignerThumbprint string `toml:"expected_agent_signer_thumbprint"`
}

// AgentUIConfig configures localization, branding, and custom visible texts for endpoint desktop dialogs.
type AgentUIConfig struct {
	Language         string         `toml:"language" json:"language,omitempty"` // "nl" | "fr" | "en" (default "nl")
	OrganizationName string         `toml:"organization_name" json:"organization_name,omitempty"`
	LogoPath         string         `toml:"logo_path" json:"logo_path,omitempty"`
	Texts            branding.Texts `toml:"texts" json:"texts,omitempty"`
}

// AgentConsoleConfig defines the Console endpoints the agent connects to outbound.
type AgentConsoleConfig struct {
	BaseURL  string `toml:"base_url"`
	WSURL    string `toml:"ws_url"`
	UDPRelay string `toml:"udp_relay"`
}

// AgentIdentityConfig defines the endpoint identity and mTLS certificate paths.
type AgentIdentityConfig struct {
	MachineID      string `toml:"machine_id"`
	ClientCertPath string `toml:"client_cert_path"`
	ClientKeyPath  string `toml:"client_key_path"`
	CACertPath     string `toml:"ca_cert_path"`
}

// AgentTailRemoteConfig pins the TailRemote binary location and cryptographic verification metadata.
type AgentTailRemoteConfig struct {
	BinPath                  string `toml:"bin_path"`
	ExpectedSHA256           string `toml:"expected_sha256"`
	ExpectedSignerThumbprint string `toml:"expected_signer_thumbprint"`
	ExtractEmbeddedIfMissing bool   `toml:"extract_embedded_if_missing"`
}

// AgentPolicyConfig defines local session timeouts and unattended anti-self-approval safeguards.
type AgentPolicyConfig struct {
	MaxSessionMinutes                   int `toml:"max_session_minutes"`
	IdleTimeoutMinutes                  int `toml:"idle_timeout_minutes"`
	UnattendedApprovalTimeoutSeconds    int `toml:"unattended_approval_timeout_seconds"`
	UnattendedPostSessionCooldownSeconds int `toml:"unattended_post_session_cooldown_seconds"`
	MaxUserWindowHours                  int `toml:"max_user_window_hours"`
}

// DefaultAgentConfig returns an AgentConfig initialized with hardened defaults.
func DefaultAgentConfig() *AgentConfig {
	return &AgentConfig{
		Console: AgentConsoleConfig{
			BaseURL:  "https://tier2.internal.lan",
			WSURL:    "wss://tier2.internal.lan/ws/agent",
			UDPRelay: "tier2.internal.lan:3478",
		},
		Identity: AgentIdentityConfig{
			ClientCertPath: `C:\ProgramData\Tier2Support\agent.crt`,
			ClientKeyPath:  `C:\ProgramData\Tier2Support\agent.key`,
			CACertPath:     `C:\ProgramData\Tier2Support\ca.crt`,
		},
		TailRemote: AgentTailRemoteConfig{
			BinPath:                  `C:\Program Files\TailRemote\tailremote.exe`,
			ExtractEmbeddedIfMissing: true,
		},
		Policy: AgentPolicyConfig{
			MaxSessionMinutes:                   60,
			IdleTimeoutMinutes:                  15,
			UnattendedApprovalTimeoutSeconds:    120,
			UnattendedPostSessionCooldownSeconds: 30,
			MaxUserWindowHours:                  24,
		},
		UI: AgentUIConfig{
			Language: "nl",
		},
	}
}

// LoadAgentConfig loads optional TOML configuration from path and applies TIER2_AGENT_* environment overrides.
func LoadAgentConfig(path string) (*AgentConfig, error) {
	cfg := DefaultAgentConfig()
	if strings.TrimSpace(path) != "" {
		cleanPath := filepath.Clean(path)
		data, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("reading agent config %q: %w", cleanPath, err)
		}
		if err := toml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parsing agent config %q: %w", cleanPath, err)
		}
	}

	applyAgentEnvOverrides(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// SaveAgentConfig atomically writes the AgentConfig TOML file to path.
func SaveAgentConfig(path string, cfg *AgentConfig) error {
	cleanPath := filepath.Clean(path)
	data, err := toml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling agent config: %w", err)
	}
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating config dir %q: %w", dir, err)
	}
	tmpPath := cleanPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("writing temp agent config: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replacing agent config %q: %w", cleanPath, err)
	}
	_ = applyStrictAdminConfigACL(cleanPath)
	return nil
}

// Validate checks that required policy and URL invariants hold.
func (c *AgentConfig) Validate() error {
	if c.Policy.MaxSessionMinutes <= 0 {
		return fmt.Errorf("policy.max_session_minutes must be positive")
	}
	if c.Policy.IdleTimeoutMinutes <= 0 {
		return fmt.Errorf("policy.idle_timeout_minutes must be positive")
	}
	if c.Policy.UnattendedApprovalTimeoutSeconds <= 0 {
		return fmt.Errorf("policy.unattended_approval_timeout_seconds must be positive")
	}
	if c.Policy.UnattendedPostSessionCooldownSeconds < 0 {
		return fmt.Errorf("policy.unattended_post_session_cooldown_seconds must be non-negative")
	}
	if c.Policy.MaxUserWindowHours <= 0 {
		return fmt.Errorf("policy.max_user_window_hours must be positive")
	}
	lang := branding.NormalizeLanguage(c.UI.Language)
	if !branding.IsValidLanguage(lang) {
		return fmt.Errorf("ui.language must be one of nl, fr, or en (got %q)", c.UI.Language)
	}
	c.UI.Language = lang
	return nil
}

func applyAgentEnvOverrides(cfg *AgentConfig) {
	overrideString("TIER2_AGENT_CONSOLE_BASE_URL", &cfg.Console.BaseURL)
	overrideString("TIER2_AGENT_CONSOLE_WS_URL", &cfg.Console.WSURL)
	overrideString("TIER2_AGENT_CONSOLE_UDP_RELAY", &cfg.Console.UDPRelay)

	overrideString("TIER2_AGENT_MACHINE_ID", &cfg.Identity.MachineID)
	overrideString("TIER2_AGENT_CLIENT_CERT_PATH", &cfg.Identity.ClientCertPath)
	overrideString("TIER2_AGENT_CLIENT_KEY_PATH", &cfg.Identity.ClientKeyPath)
	overrideString("TIER2_AGENT_CA_CERT_PATH", &cfg.Identity.CACertPath)

	overrideString("TIER2_AGENT_TAILREMOTE_BIN_PATH", &cfg.TailRemote.BinPath)
	overrideString("TIER2_AGENT_TAILREMOTE_EXPECTED_SHA256", &cfg.TailRemote.ExpectedSHA256)
	overrideString("TIER2_AGENT_TAILREMOTE_EXPECTED_SIGNER_THUMBPRINT", &cfg.TailRemote.ExpectedSignerThumbprint)
	overrideBool("TIER2_AGENT_TAILREMOTE_EXTRACT_EMBEDDED_IF_MISSING", &cfg.TailRemote.ExtractEmbeddedIfMissing)
	overrideString("TIER2_AGENT_EXPECTED_AGENT_SIGNER_THUMBPRINT", &cfg.Updates.ExpectedAgentSignerThumbprint)

	overrideInt("TIER2_AGENT_POLICY_MAX_SESSION_MINUTES", &cfg.Policy.MaxSessionMinutes)
	overrideInt("TIER2_AGENT_POLICY_IDLE_TIMEOUT_MINUTES", &cfg.Policy.IdleTimeoutMinutes)
	overrideInt("TIER2_AGENT_POLICY_UNATTENDED_APPROVAL_TIMEOUT_SECONDS", &cfg.Policy.UnattendedApprovalTimeoutSeconds)
	overrideInt("TIER2_AGENT_POLICY_UNATTENDED_POST_SESSION_COOLDOWN_SECONDS", &cfg.Policy.UnattendedPostSessionCooldownSeconds)
	overrideInt("TIER2_AGENT_POLICY_MAX_USER_WINDOW_HOURS", &cfg.Policy.MaxUserWindowHours)
	overrideString("TIER2_AGENT_UI_LANGUAGE", &cfg.UI.Language)
	overrideString("TIER2_AGENT_UI_ORGANIZATION_NAME", &cfg.UI.OrganizationName)
	overrideString("TIER2_AGENT_UI_LOGO_PATH", &cfg.UI.LogoPath)

	overrideBool("TIER2_AGENT_LOGGING_VERBOSE", &cfg.Logging.Verbose)
}

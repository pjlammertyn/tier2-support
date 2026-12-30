package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"tier2-support/internal/branding"
)

// ConsoleConfig holds the runtime configuration for tier2-console.
type ConsoleConfig struct {
	Server     ServerConfig      `toml:"server"`
	Storage    StorageConfig     `toml:"storage"`
	Auth       AuthConfig        `toml:"auth"`
	RBAC       RBACConfig        `toml:"rbac"`
	SIEM       SIEMConfig        `toml:"siem"`
	Unattended UnattendedConfig  `toml:"unattended"`
	PAM        PAMConfig         `toml:"pam"`
	Branding   branding.Settings `toml:"branding"`
	Logging    LoggingConfig     `toml:"logging"`
}

const (
	// PAMProviderSystem preserves legacy NT AUTHORITY\SYSTEM elevation behavior.
	PAMProviderSystem = "system"
	// PAMProviderOpenBao brokers ephemeral/rotated AD credentials from OpenBao's LDAP secrets engine.
	PAMProviderOpenBao = "openbao"
	// PAMProviderManual prompts the support engineer to enter their Tier2 admin password in the Console.
	PAMProviderManual = "manual"
)

// PAMConfig configures Privileged Access Management for elevated endpoint terminal and file operations.
type PAMConfig struct {
	Provider         string            `toml:"provider"`
	Domain           string            `toml:"domain"`
	UsernameTemplate string            `toml:"username_template"`
	UserOverrides    map[string]string `toml:"user_overrides"`
	OpenBao          PAMOpenBaoConfig  `toml:"openbao"`
	Manual           PAMManualConfig   `toml:"manual"`
}

// PAMOpenBaoConfig configures the OpenBao LDAP secrets engine client.
type PAMOpenBaoConfig struct {
	URL                   string            `toml:"url"`
	CACertPath            string            `toml:"ca_cert_path"`
	Namespace             string            `toml:"namespace"`
	MountPath             string            `toml:"mount_path"`
	RoleTemplate          string            `toml:"role_template"`
	RoleOverrides         map[string]string `toml:"role_overrides"`
	AuthMethod            string            `toml:"auth_method"`
	TokenEnv              string `toml:"token_env"`
	Token                 string `toml:"token"`
	AppRoleMount          string `toml:"approle_mount"`
	RoleID                string `toml:"role_id"`
	SecretIDEnv           string `toml:"secret_id_env"`
	SecretID              string `toml:"secret_id"`
	RotateOnSessionEnd    bool   `toml:"rotate_on_session_end"`
	RotateCooldownSeconds int    `toml:"rotate_cooldown_seconds"`
	TimeoutSeconds        int    `toml:"timeout_seconds"`
}

// PAMManualConfig configures interactive Console password prompting for Tier2 admin elevation.
type PAMManualConfig struct {
	LockUsername    bool `toml:"lock_username"`
	CacheTTLMinutes int  `toml:"cache_ttl_minutes"`
}

// LoggingConfig controls runtime log verbosity for Console and Agent processes.
type LoggingConfig struct {
	Verbose bool `toml:"verbose"`
}

// ServerConfig defines network listeners, public addresses, and TLS/mTLS materials.
type ServerConfig struct {
	ListenHTTPS      string   `toml:"listen_https"`
	ListenUDP        string   `toml:"listen_udp"`
	PublicHost       string   `toml:"public_host"`
	ViewerPublicHost string   `toml:"viewer_public_host"`
	PublicUDPIP      string   `toml:"public_udp_ip"`
	TLSCertPath      string   `toml:"tls_cert_path"`
	TLSKeyPath       string   `toml:"tls_key_path"`
	AgentCACertPath  string   `toml:"agent_ca_cert_path"`
	AgentCAKeyPath   string   `toml:"agent_ca_key_path"`
	EnrollmentTokens []string `toml:"enrollment_tokens"`
	SessionSecretEnv string   `toml:"session_secret_env"`
}

// StorageConfig defines SQLite database, release artifact, and encrypted backup settings.
type StorageConfig struct {
	DBPath                 string `toml:"db_path"`
	ReleasesDir            string `toml:"releases_dir"`
	BackupDir              string `toml:"backup_dir"`
	BackupIntervalHours    int    `toml:"backup_interval_hours"`
	BackupRetentionDays    int    `toml:"backup_retention_days"`
	BackupEncryptionKeyEnv string `toml:"backup_encryption_key_env"`
}

// AuthConfig configures identity providers and session MFA policy.
type AuthConfig struct {
	Providers         []string        `toml:"providers"`
	SessionTTLMinutes int             `toml:"session_ttl_minutes"`
	RequireMFA        bool            `toml:"require_mfa"`
	DevBypass         DevBypassConfig `toml:"dev_bypass"`
	OIDC              OIDCConfig      `toml:"oidc"`
	AD                ADConfig        `toml:"ad"`
}

// DevBypassConfig configures an optional local-only authentication bypass.
// NEVER enable in staging or production.
type DevBypassConfig struct {
	Enabled bool     `toml:"enabled"`
	User    string   `toml:"user"`
	Roles   []string `toml:"roles"`
}

// PrimaryRole resolves the highest-privilege Tier2 role from Roles (admin > technician > auditor).
func (d DevBypassConfig) PrimaryRole() (string, error) {
	if len(d.Roles) == 0 {
		return "admin", nil
	}
	hasTech := false
	hasAuditor := false
	for _, raw := range d.Roles {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "admin":
			return "admin", nil
		case "technician":
			hasTech = true
		case "auditor":
			hasAuditor = true
		}
	}
	if hasTech {
		return "technician", nil
	}
	if hasAuditor {
		return "auditor", nil
	}
	return "", fmt.Errorf("auth.dev_bypass.roles must contain at least one of admin, technician, or auditor")
}

// OIDCConfig configures OpenID Connect authentication with PKCE and MFA claims.
type OIDCConfig struct {
	Enabled      bool     `toml:"enabled"`
	IssuerURL    string   `toml:"issuer_url"`
	ClientID     string   `toml:"client_id"`
	ClientSecret string   `toml:"client_secret"`
	RedirectURL  string   `toml:"redirect_url"`
	Scopes       []string `toml:"scopes"`
	GroupsClaim  string   `toml:"groups_claim"`
	RolesClaim   string   `toml:"roles_claim"`
	MFAAMRValues []string `toml:"mfa_amr_values"`
}

// ADConfig configures Active Directory LDAPS authentication and TOTP step-up.
type ADConfig struct {
	Enabled             bool   `toml:"enabled"`
	URL                 string `toml:"url"`
	CACertPath          string `toml:"ca_cert_path"`
	BaseDN              string `toml:"base_dn"`
	BindDN              string `toml:"bind_dn"`
	BindPassword        string `toml:"bind_password"`
	UserFilter          string `toml:"user_filter"`
	ResolveNestedGroups bool   `toml:"resolve_nested_groups"`
	RequireTOTPStepUp   bool   `toml:"require_totp_stepup"`
	AllowSelfEnrollTOTP bool   `toml:"allow_self_enroll_totp"`
}

// RBACConfig maps IdP/AD groups and claims to Console roles.
type RBACConfig struct {
	AdminGroups      []string `toml:"admin_groups"`
	TechnicianGroups []string `toml:"technician_groups"`
	AuditorGroups    []string `toml:"auditor_groups"`
	AdminClaims      []string `toml:"admin_claims"`
	TechnicianClaims []string `toml:"technician_claims"`
	AuditorClaims    []string `toml:"auditor_claims"`
}

// SIEMConfig configures asynchronous tamper-evident log forwarding.
type SIEMConfig struct {
	Enabled    bool   `toml:"enabled"`
	Protocol   string `toml:"protocol"`
	Endpoint   string `toml:"endpoint"`
	CACertPath string `toml:"ca_cert_path"`
}

// UnattendedConfig governs maintenance-window grants and anti-self-approval cooldowns.
type UnattendedConfig struct {
	MaxUserWindowHours         int  `toml:"max_user_window_hours"`
	ApprovalTimeoutSeconds     int  `toml:"approval_timeout_seconds"`
	PostSessionCooldownSeconds int  `toml:"post_session_cooldown_seconds"`
	RequireTicketRef           bool `toml:"require_ticket_ref"`
}

// DefaultConsoleConfig returns a ConsoleConfig populated with hardened defaults.
func DefaultConsoleConfig() *ConsoleConfig {
	return &ConsoleConfig{
		Server: ServerConfig{
			ListenHTTPS:      "0.0.0.0:443",
			ListenUDP:        "0.0.0.0:3478",
			PublicHost:       "localhost",
			PublicUDPIP:      "127.0.0.1",
			TLSCertPath:      "/etc/tier2-support/certs/console.crt",
			TLSKeyPath:       "/etc/tier2-support/certs/console.key",
			AgentCACertPath:  "/etc/tier2-support/certs/agent-ca.crt",
			AgentCAKeyPath:   "/etc/tier2-support/certs/agent-ca.key",
			SessionSecretEnv: "TIER2_SESSION_SECRET",
		},
		Storage: StorageConfig{
			DBPath:                 "/var/lib/tier2-support/tier2.db",
			ReleasesDir:            "/var/lib/tier2-support/releases",
			BackupDir:              "/var/backups/tier2-support",
			BackupIntervalHours:    6,
			BackupRetentionDays:    14,
			BackupEncryptionKeyEnv: "TIER2_BACKUP_KEY",
		},
		Auth: AuthConfig{
			Providers:         []string{"oidc", "ad"},
			SessionTTLMinutes: 480,
			RequireMFA:        true,
			DevBypass: DevBypassConfig{
				Enabled: false,
				User:    "dev.admin@local",
				Roles:   []string{"admin"},
			},
			OIDC: OIDCConfig{
				Scopes:       []string{"openid", "profile", "email", "groups"},
				GroupsClaim:  "groups",
				RolesClaim:   "roles",
				MFAAMRValues: []string{"mfa", "hwk", "otp", "swk"},
			},
			AD: ADConfig{
				UserFilter:          "(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))",
				ResolveNestedGroups: true,
				RequireTOTPStepUp:   true,
			},
		},
		SIEM: SIEMConfig{
			Protocol: "syslog-tls",
		},
		Unattended: UnattendedConfig{
			MaxUserWindowHours:         24,
			ApprovalTimeoutSeconds:     120,
			PostSessionCooldownSeconds: 30,
			RequireTicketRef:           true,
		},
		PAM: PAMConfig{
			Provider:         PAMProviderSystem,
			UsernameTemplate: "t2-{{username}}",
			OpenBao: PAMOpenBaoConfig{
				MountPath:             "ldap",
				TokenEnv:              "TIER2_OPENBAO_TOKEN",
				AppRoleMount:          "approle",
				SecretIDEnv:           "TIER2_OPENBAO_SECRET_ID",
				RotateOnSessionEnd:    true,
				RotateCooldownSeconds: 30,
				TimeoutSeconds:        10,
			},
			Manual: PAMManualConfig{
				LockUsername:    true,
				CacheTTLMinutes: 0,
			},
		},
	}
}

// LoadConsoleConfig loads optional TOML configuration from path and applies TIER2_* environment overrides.
func LoadConsoleConfig(path string) (*ConsoleConfig, error) {
	cfg := DefaultConsoleConfig()
	if strings.TrimSpace(path) != "" {
		cleanPath := filepath.Clean(path)
		data, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("reading console config %q: %w", cleanPath, err)
		}
		if err := toml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parsing console config %q: %w", cleanPath, err)
		}
	}

	applyConsoleEnvOverrides(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate enforces startup security invariants for the Console configuration.
func (c *ConsoleConfig) Validate() error {
	if c.Auth.SessionTTLMinutes <= 0 {
		return fmt.Errorf("auth.session_ttl_minutes must be positive")
	}
	if c.Auth.DevBypass.Enabled {
		if _, err := c.Auth.DevBypass.PrimaryRole(); err != nil {
			return err
		}
	}
	if c.Unattended.MaxUserWindowHours <= 0 {
		return fmt.Errorf("unattended.max_user_window_hours must be positive")
	}
	if c.Unattended.ApprovalTimeoutSeconds <= 0 {
		return fmt.Errorf("unattended.approval_timeout_seconds must be positive")
	}
	if c.Unattended.PostSessionCooldownSeconds < 0 {
		return fmt.Errorf("unattended.post_session_cooldown_seconds must be non-negative")
	}
	if c.Auth.AD.Enabled && c.Auth.AD.URL != "" {
		lowerURL := strings.ToLower(strings.TrimSpace(c.Auth.AD.URL))
		if strings.HasPrefix(lowerURL, "ldap://") {
			return fmt.Errorf("plaintext ldap:// is forbidden for auth.ad.url; use ldaps://")
		}
		if !strings.HasPrefix(lowerURL, "ldaps://") {
			return fmt.Errorf("auth.ad.url must use ldaps:// scheme, got %q", c.Auth.AD.URL)
		}
	}
	if c.Auth.OIDC.Enabled {
		if strings.TrimSpace(c.Auth.OIDC.IssuerURL) != "" && !isAllowedHTTPSURL(c.Auth.OIDC.IssuerURL, c.Auth.DevBypass.Enabled) {
			return fmt.Errorf("auth.oidc.issuer_url must use https:// scheme, got %q", c.Auth.OIDC.IssuerURL)
		}
		if strings.TrimSpace(c.Auth.OIDC.RedirectURL) != "" && !isAllowedHTTPSURL(c.Auth.OIDC.RedirectURL, c.Auth.DevBypass.Enabled) {
			return fmt.Errorf("auth.oidc.redirect_url must use https:// scheme, got %q", c.Auth.OIDC.RedirectURL)
		}
	}
	if c.SIEM.Enabled {
		switch c.SIEM.Protocol {
		case "syslog-tls":
		case "webhook-json":
			if strings.TrimSpace(c.SIEM.Endpoint) != "" && !isAllowedHTTPSURL(c.SIEM.Endpoint, c.Auth.DevBypass.Enabled) {
				return fmt.Errorf("siem.endpoint must use https:// scheme for webhook-json, got %q", c.SIEM.Endpoint)
			}
		default:
			return fmt.Errorf("unsupported siem.protocol %q", c.SIEM.Protocol)
		}
	}
	if strings.TrimSpace(c.Branding.Language) != "" {
		lang := branding.NormalizeLanguage(c.Branding.Language)
		if !branding.IsValidLanguage(lang) {
			return fmt.Errorf("branding.language must be one of nl, fr, or en (got %q)", c.Branding.Language)
		}
		c.Branding.Language = lang
	}
	c.PAM.Provider = strings.ToLower(strings.TrimSpace(c.PAM.Provider))
	if c.PAM.Provider == "" {
		c.PAM.Provider = PAMProviderSystem
	}
	for k, v := range c.PAM.UserOverrides {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("pam.user_overrides contains an empty user key")
		}
		if err := validatePAMIdentifier(v, true); err != nil {
			return fmt.Errorf("pam.user_overrides[%q]: %w", k, err)
		}
	}
	for k, v := range c.PAM.OpenBao.RoleOverrides {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("pam.openbao.role_overrides contains an empty user key")
		}
		if err := validatePAMIdentifier(v, false); err != nil {
			return fmt.Errorf("pam.openbao.role_overrides[%q]: %w", k, err)
		}
	}
	switch c.PAM.Provider {
	case PAMProviderSystem:
	case PAMProviderOpenBao:
		obURL := strings.TrimSpace(c.PAM.OpenBao.URL)
		lowerOB := strings.ToLower(obURL)
		if obURL == "" {
			return fmt.Errorf("pam.openbao.url is required when pam.provider = %q", PAMProviderOpenBao)
		}
		if strings.HasPrefix(lowerOB, "http://") {
			return fmt.Errorf("plaintext http:// is forbidden for pam.openbao.url; use https://")
		}
		if !strings.HasPrefix(lowerOB, "https://") {
			return fmt.Errorf("pam.openbao.url must use https:// scheme, got %q", c.PAM.OpenBao.URL)
		}
		authMethod := strings.ToLower(strings.TrimSpace(c.PAM.OpenBao.AuthMethod))
		if authMethod == "" {
			if strings.TrimSpace(c.PAM.OpenBao.RoleID) != "" {
				authMethod = "approle"
			} else {
				authMethod = "token"
			}
		}
		c.PAM.OpenBao.AuthMethod = authMethod
		switch authMethod {
		case "approle":
			if strings.TrimSpace(c.PAM.OpenBao.RoleID) == "" {
				return fmt.Errorf("pam.openbao.role_id is required when pam.openbao.auth_method = %q", authMethod)
			}
			if strings.TrimSpace(c.PAM.OpenBao.SecretID) == "" && strings.TrimSpace(c.PAM.OpenBao.SecretIDEnv) == "" {
				return fmt.Errorf("pam.openbao.secret_id or pam.openbao.secret_id_env is required when pam.openbao.auth_method = %q", authMethod)
			}
		case "token":
			if strings.TrimSpace(c.PAM.OpenBao.Token) == "" && strings.TrimSpace(c.PAM.OpenBao.TokenEnv) == "" {
				return fmt.Errorf("pam.openbao.token or pam.openbao.token_env is required when pam.openbao.auth_method = %q", authMethod)
			}
		default:
			return fmt.Errorf("unsupported pam.openbao.auth_method %q (want approle or token)", c.PAM.OpenBao.AuthMethod)
		}
		if c.PAM.OpenBao.RotateCooldownSeconds < 0 {
			return fmt.Errorf("pam.openbao.rotate_cooldown_seconds must be non-negative")
		}
		if c.PAM.OpenBao.TimeoutSeconds < 0 {
			return fmt.Errorf("pam.openbao.timeout_seconds must be non-negative")
		}
		if err := validateVaultMountPath(c.PAM.OpenBao.MountPath, "pam.openbao.mount_path"); err != nil {
			return err
		}
		if err := validateVaultMountPath(c.PAM.OpenBao.AppRoleMount, "pam.openbao.approle_mount"); err != nil {
			return err
		}
	case PAMProviderManual:
		if c.PAM.Manual.CacheTTLMinutes < 0 || c.PAM.Manual.CacheTTLMinutes > 60 {
			return fmt.Errorf("pam.manual.cache_ttl_minutes must be between 0 and 60")
		}
	default:
		return fmt.Errorf("unsupported pam.provider %q (want system, openbao, or manual)", c.PAM.Provider)
	}
	return nil
}

func applyConsoleEnvOverrides(cfg *ConsoleConfig) {
	overrideString("TIER2_SERVER_LISTEN_HTTPS", &cfg.Server.ListenHTTPS)
	overrideString("TIER2_SERVER_LISTEN_UDP", &cfg.Server.ListenUDP)
	overrideString("TIER2_SERVER_PUBLIC_HOST", &cfg.Server.PublicHost)
	overrideString("TIER2_SERVER_VIEWER_PUBLIC_HOST", &cfg.Server.ViewerPublicHost)
	overrideString("TIER2_SERVER_PUBLIC_UDP_IP", &cfg.Server.PublicUDPIP)
	overrideString("TIER2_SERVER_TLS_CERT_PATH", &cfg.Server.TLSCertPath)
	overrideString("TIER2_SERVER_TLS_KEY_PATH", &cfg.Server.TLSKeyPath)
	overrideString("TIER2_SERVER_AGENT_CA_CERT_PATH", &cfg.Server.AgentCACertPath)
	overrideString("TIER2_SERVER_AGENT_CA_KEY_PATH", &cfg.Server.AgentCAKeyPath)
	overrideString("TIER2_SERVER_SESSION_SECRET_ENV", &cfg.Server.SessionSecretEnv)
	overrideCSV("TIER2_ENROLLMENT_TOKENS", &cfg.Server.EnrollmentTokens)

	overrideString("TIER2_STORAGE_DB_PATH", &cfg.Storage.DBPath)
	overrideString("TIER2_STORAGE_RELEASES_DIR", &cfg.Storage.ReleasesDir)
	overrideString("TIER2_STORAGE_BACKUP_DIR", &cfg.Storage.BackupDir)
	overrideInt("TIER2_STORAGE_BACKUP_INTERVAL_HOURS", &cfg.Storage.BackupIntervalHours)
	overrideInt("TIER2_STORAGE_BACKUP_RETENTION_DAYS", &cfg.Storage.BackupRetentionDays)
	overrideString("TIER2_STORAGE_BACKUP_ENCRYPTION_KEY_ENV", &cfg.Storage.BackupEncryptionKeyEnv)

	overrideCSV("TIER2_AUTH_PROVIDERS", &cfg.Auth.Providers)
	overrideInt("TIER2_AUTH_SESSION_TTL_MINUTES", &cfg.Auth.SessionTTLMinutes)
	overrideBool("TIER2_AUTH_REQUIRE_MFA", &cfg.Auth.RequireMFA)
	overrideBool("TIER2_DEV_AUTH", &cfg.Auth.DevBypass.Enabled)
	overrideString("TIER2_DEV_AUTH_USER", &cfg.Auth.DevBypass.User)
	overrideCSV("TIER2_DEV_AUTH_ROLE", &cfg.Auth.DevBypass.Roles)
	overrideBool("TIER2_AUTH_DEV_BYPASS_ENABLED", &cfg.Auth.DevBypass.Enabled)
	overrideString("TIER2_AUTH_DEV_BYPASS_USER", &cfg.Auth.DevBypass.User)
	overrideCSV("TIER2_AUTH_DEV_BYPASS_ROLES", &cfg.Auth.DevBypass.Roles)

	overrideBool("TIER2_AUTH_OIDC_ENABLED", &cfg.Auth.OIDC.Enabled)
	overrideString("TIER2_AUTH_OIDC_ISSUER_URL", &cfg.Auth.OIDC.IssuerURL)
	overrideString("TIER2_AUTH_OIDC_CLIENT_ID", &cfg.Auth.OIDC.ClientID)
	overrideString("TIER2_AUTH_OIDC_CLIENT_SECRET", &cfg.Auth.OIDC.ClientSecret)
	overrideString("TIER2_AUTH_OIDC_REDIRECT_URL", &cfg.Auth.OIDC.RedirectURL)
	overrideCSV("TIER2_AUTH_OIDC_SCOPES", &cfg.Auth.OIDC.Scopes)
	overrideString("TIER2_AUTH_OIDC_GROUPS_CLAIM", &cfg.Auth.OIDC.GroupsClaim)
	overrideString("TIER2_AUTH_OIDC_ROLES_CLAIM", &cfg.Auth.OIDC.RolesClaim)
	overrideCSV("TIER2_AUTH_OIDC_MFA_AMR_VALUES", &cfg.Auth.OIDC.MFAAMRValues)

	overrideBool("TIER2_AUTH_AD_ENABLED", &cfg.Auth.AD.Enabled)
	overrideString("TIER2_AUTH_AD_URL", &cfg.Auth.AD.URL)
	overrideString("TIER2_AUTH_AD_CA_CERT_PATH", &cfg.Auth.AD.CACertPath)
	overrideString("TIER2_AUTH_AD_BASE_DN", &cfg.Auth.AD.BaseDN)
	overrideString("TIER2_AUTH_AD_BIND_DN", &cfg.Auth.AD.BindDN)
	overrideString("TIER2_AUTH_AD_BIND_PASSWORD", &cfg.Auth.AD.BindPassword)
	overrideString("TIER2_AUTH_AD_USER_FILTER", &cfg.Auth.AD.UserFilter)
	overrideBool("TIER2_AUTH_AD_RESOLVE_NESTED_GROUPS", &cfg.Auth.AD.ResolveNestedGroups)
	overrideBool("TIER2_AUTH_AD_REQUIRE_TOTP_STEPUP", &cfg.Auth.AD.RequireTOTPStepUp)
	overrideBool("TIER2_AUTH_AD_ALLOW_SELF_ENROLL_TOTP", &cfg.Auth.AD.AllowSelfEnrollTOTP)

	overrideCSV("TIER2_RBAC_ADMIN_GROUPS", &cfg.RBAC.AdminGroups)
	overrideCSV("TIER2_RBAC_TECHNICIAN_GROUPS", &cfg.RBAC.TechnicianGroups)
	overrideCSV("TIER2_RBAC_AUDITOR_GROUPS", &cfg.RBAC.AuditorGroups)
	overrideCSV("TIER2_RBAC_ADMIN_CLAIMS", &cfg.RBAC.AdminClaims)
	overrideCSV("TIER2_RBAC_TECHNICIAN_CLAIMS", &cfg.RBAC.TechnicianClaims)
	overrideCSV("TIER2_RBAC_AUDITOR_CLAIMS", &cfg.RBAC.AuditorClaims)

	overrideBool("TIER2_SIEM_ENABLED", &cfg.SIEM.Enabled)
	overrideString("TIER2_SIEM_PROTOCOL", &cfg.SIEM.Protocol)
	overrideString("TIER2_SIEM_ENDPOINT", &cfg.SIEM.Endpoint)
	overrideString("TIER2_SIEM_CA_CERT_PATH", &cfg.SIEM.CACertPath)

	overrideInt("TIER2_UNATTENDED_MAX_USER_WINDOW_HOURS", &cfg.Unattended.MaxUserWindowHours)
	overrideInt("TIER2_UNATTENDED_APPROVAL_TIMEOUT_SECONDS", &cfg.Unattended.ApprovalTimeoutSeconds)
	overrideInt("TIER2_UNATTENDED_POST_SESSION_COOLDOWN_SECONDS", &cfg.Unattended.PostSessionCooldownSeconds)
	overrideBool("TIER2_UNATTENDED_REQUIRE_TICKET_REF", &cfg.Unattended.RequireTicketRef)

	overrideString("TIER2_BRANDING_ORGANIZATION_NAME", &cfg.Branding.OrganizationName)
	overrideString("TIER2_BRANDING_CONSOLE_TITLE", &cfg.Branding.ConsoleTitle)
	overrideString("TIER2_BRANDING_CONSOLE_SUBTITLE", &cfg.Branding.ConsoleSubtitle)
	overrideString("TIER2_BRANDING_LANGUAGE", &cfg.Branding.Language)
	overrideString("TIER2_BRANDING_LOGO_PATH", &cfg.Branding.LogoPath)

	overrideString("TIER2_PAM_PROVIDER", &cfg.PAM.Provider)
	overrideString("TIER2_PAM_DOMAIN", &cfg.PAM.Domain)
	overrideString("TIER2_PAM_USERNAME_TEMPLATE", &cfg.PAM.UsernameTemplate)
	overrideStringMap("TIER2_PAM_USER_OVERRIDES", &cfg.PAM.UserOverrides)

	overrideString("TIER2_PAM_OPENBAO_URL", &cfg.PAM.OpenBao.URL)
	overrideString("TIER2_PAM_OPENBAO_CA_CERT_PATH", &cfg.PAM.OpenBao.CACertPath)
	overrideString("TIER2_PAM_OPENBAO_NAMESPACE", &cfg.PAM.OpenBao.Namespace)
	overrideString("TIER2_PAM_OPENBAO_MOUNT_PATH", &cfg.PAM.OpenBao.MountPath)
	overrideString("TIER2_PAM_OPENBAO_ROLE_TEMPLATE", &cfg.PAM.OpenBao.RoleTemplate)
	overrideStringMap("TIER2_PAM_OPENBAO_ROLE_OVERRIDES", &cfg.PAM.OpenBao.RoleOverrides)
	overrideString("TIER2_PAM_OPENBAO_AUTH_METHOD", &cfg.PAM.OpenBao.AuthMethod)
	overrideString("TIER2_PAM_OPENBAO_TOKEN_ENV", &cfg.PAM.OpenBao.TokenEnv)
	overrideString("TIER2_PAM_OPENBAO_TOKEN", &cfg.PAM.OpenBao.Token)
	overrideString("TIER2_PAM_OPENBAO_APPROLE_MOUNT", &cfg.PAM.OpenBao.AppRoleMount)
	overrideString("TIER2_PAM_OPENBAO_ROLE_ID", &cfg.PAM.OpenBao.RoleID)
	overrideString("TIER2_PAM_OPENBAO_SECRET_ID_ENV", &cfg.PAM.OpenBao.SecretIDEnv)
	overrideString("TIER2_PAM_OPENBAO_SECRET_ID", &cfg.PAM.OpenBao.SecretID)
	overrideBool("TIER2_PAM_OPENBAO_ROTATE_ON_SESSION_END", &cfg.PAM.OpenBao.RotateOnSessionEnd)
	overrideInt("TIER2_PAM_OPENBAO_ROTATE_COOLDOWN_SECONDS", &cfg.PAM.OpenBao.RotateCooldownSeconds)
	overrideInt("TIER2_PAM_OPENBAO_TIMEOUT_SECONDS", &cfg.PAM.OpenBao.TimeoutSeconds)

	overrideBool("TIER2_PAM_MANUAL_LOCK_USERNAME", &cfg.PAM.Manual.LockUsername)
	overrideInt("TIER2_PAM_MANUAL_CACHE_TTL_MINUTES", &cfg.PAM.Manual.CacheTTLMinutes)

	overrideBool("TIER2_LOGGING_VERBOSE", &cfg.Logging.Verbose)
}

func overrideString(envKey string, dst *string) {
	if v, ok := os.LookupEnv(envKey); ok {
		*dst = strings.TrimSpace(v)
	}
}

func overrideInt(envKey string, dst *int) {
	if v, ok := os.LookupEnv(envKey); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			*dst = parsed
		}
	}
}

func overrideBool(envKey string, dst *bool) {
	if v, ok := os.LookupEnv(envKey); ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			*dst = parsed
		}
	}
}

func overrideCSV(envKey string, dst *[]string) {
	if v, ok := os.LookupEnv(envKey); ok {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		*dst = out
	}
}

func overrideStringMap(envKey string, dst *map[string]string) {
	if v, ok := os.LookupEnv(envKey); ok {
		out := make(map[string]string)
		for _, item := range strings.Split(v, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			k, val, hasEq := strings.Cut(item, "=")
			if !hasEq {
				continue
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
		*dst = out
	}
}

func isAllowedHTTPSURL(raw string, allowLocalHTTP bool) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		if !allowLocalHTTP {
			return false
		}
		h := strings.ToLower(u.Hostname())
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	default:
		return false
	}
}

func validateVaultMountPath(mount, field string) error {
	m := strings.Trim(strings.TrimSpace(mount), "/")
	if m == "" {
		return nil
	}
	if strings.Contains(m, "..") || strings.ContainsAny(m, "?#\\") {
		return fmt.Errorf("%s contains unsafe path characters: %q", field, mount)
	}
	for _, r := range m {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '/') {
			return fmt.Errorf("%s contains invalid character %q", field, r)
		}
	}
	return nil
}

func validatePAMIdentifier(val string, allowDomainPrefix bool) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fmt.Errorf("empty PAM account identifier")
	}
	if strings.Contains(trimmed, "..") || strings.ContainsRune(trimmed, '/') {
		return fmt.Errorf("unsafe path separator or traversal in %q", val)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("control character in PAM identifier %q", val)
		}
	}
	if !allowDomainPrefix {
		if strings.ContainsRune(trimmed, '\\') {
			return fmt.Errorf("backslash is not allowed in OpenBao role override %q", val)
		}
		return nil
	}
	if strings.ContainsRune(trimmed, '\\') {
		d, u, _ := strings.Cut(trimmed, `\`)
		if strings.TrimSpace(d) == "" || strings.TrimSpace(u) == "" || strings.ContainsRune(u, '\\') {
			return fmt.Errorf("invalid DOMAIN\\username format in %q", val)
		}
	}
	return nil
}

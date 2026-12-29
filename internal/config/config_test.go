package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConsoleConfig_EnvOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "console.toml")
	content := `
[server]
listen_https = "0.0.0.0:8443"
public_udp_ip = "10.1.2.3"

[auth]
providers = ["oidc"]
require_mfa = true

[auth.ad]
enabled = true
url = "ldaps://dc01.corp.lan:636"

[unattended]
max_user_window_hours = 12
post_session_cooldown_seconds = 45
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("TIER2_SERVER_PUBLIC_UDP_IP", "10.99.99.1")
	t.Setenv("TIER2_AUTH_PROVIDERS", "oidc,ad")
	t.Setenv("TIER2_RBAC_ADMIN_GROUPS", "G1, G2")
	t.Setenv("TIER2_UNATTENDED_MAX_USER_WINDOW_HOURS", "24")

	cfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig failed: %v", err)
	}

	if cfg.Server.ListenHTTPS != "0.0.0.0:8443" {
		t.Fatalf("expected ListenHTTPS 0.0.0.0:8443, got %q", cfg.Server.ListenHTTPS)
	}
	if cfg.Server.PublicUDPIP != "10.99.99.1" {
		t.Fatalf("expected env override PublicUDPIP 10.99.99.1, got %q", cfg.Server.PublicUDPIP)
	}
	if len(cfg.Auth.Providers) != 2 || cfg.Auth.Providers[0] != "oidc" || cfg.Auth.Providers[1] != "ad" {
		t.Fatalf("unexpected Auth.Providers: %+v", cfg.Auth.Providers)
	}
	if len(cfg.RBAC.AdminGroups) != 2 || cfg.RBAC.AdminGroups[1] != "G2" {
		t.Fatalf("unexpected RBAC.AdminGroups: %+v", cfg.RBAC.AdminGroups)
	}
	if cfg.Unattended.MaxUserWindowHours != 24 {
		t.Fatalf("expected MaxUserWindowHours 24, got %d", cfg.Unattended.MaxUserWindowHours)
	}
	if cfg.Unattended.PostSessionCooldownSeconds != 45 {
		t.Fatalf("expected PostSessionCooldownSeconds 45, got %d", cfg.Unattended.PostSessionCooldownSeconds)
	}
}

func TestLoadConsoleConfig_RejectsPlaintextLDAP(t *testing.T) {
	t.Setenv("TIER2_AUTH_AD_ENABLED", "true")
	t.Setenv("TIER2_AUTH_AD_URL", "ldap://dc01.corp.lan:389")

	if _, err := LoadConsoleConfig(""); err == nil {
		t.Fatal("expected error rejecting plaintext ldap:// URL")
	}
}

func TestLoadAndSaveAgentConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")

	cfg := DefaultAgentConfig()
	cfg.Identity.MachineID = "11111111-2222-4333-8444-555555555555"
	cfg.TailRemote.ExpectedSHA256 = "deadbeef"
	if err := SaveAgentConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveAgentConfig failed: %v", err)
	}

	t.Setenv("TIER2_AGENT_POLICY_MAX_SESSION_MINUTES", "90")
	loaded, err := LoadAgentConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig failed: %v", err)
	}
	if loaded.Identity.MachineID != cfg.Identity.MachineID {
		t.Fatalf("MachineID mismatch: got %q", loaded.Identity.MachineID)
	}
	if loaded.TailRemote.ExpectedSHA256 != "deadbeef" {
		t.Fatalf("ExpectedSHA256 mismatch: got %q", loaded.TailRemote.ExpectedSHA256)
	}
	if loaded.Policy.MaxSessionMinutes != 90 {
		t.Fatalf("expected env override MaxSessionMinutes=90, got %d", loaded.Policy.MaxSessionMinutes)
	}
}

func TestLoadConsoleConfig_DevBypass(t *testing.T) {
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "console.toml")
	content := `
[auth.dev_bypass]
enabled = true
user = "dev.admin@hospital.local"
roles = ["auditor", "corehr", "admin", "iam"]
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig failed: %v", err)
	}
	if !cfg.Auth.DevBypass.Enabled || cfg.Auth.DevBypass.User != "dev.admin@hospital.local" {
		t.Fatalf("unexpected dev_bypass config: %+v", cfg.Auth.DevBypass)
	}
	role, err := cfg.Auth.DevBypass.PrimaryRole()
	if err != nil || role != "admin" {
		t.Fatalf("expected PrimaryRole=admin, got role=%q err=%v", role, err)
	}

	// Env override replaces roles with technician.
	t.Setenv("TIER2_AUTH_DEV_BYPASS_ROLES", "technician,custom")
	t.Setenv("TIER2_AUTH_DEV_BYPASS_USER", "override@local")
	cfgOverride, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig with env override failed: %v", err)
	}
	role2, err := cfgOverride.Auth.DevBypass.PrimaryRole()
	if err != nil || role2 != "technician" || cfgOverride.Auth.DevBypass.User != "override@local" {
		t.Fatalf("expected technician override, got user=%q role=%q err=%v", cfgOverride.Auth.DevBypass.User, role2, err)
	}

	// Invalid roles when enabled must fail validation.
	t.Setenv("TIER2_AUTH_DEV_BYPASS_ROLES", "unknown-only")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error when enabled dev_bypass has no valid Tier2 role")
	}
}

func TestLoadDotEnvAndResolveConfigPath(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := `
# comment line
TIER2_TEST_CONSOLE_CFG="./configs/console.toml"
export TIER2_TEST_AGENT_CFG='./configs/agent.toml' # trailing comment
TIER2_TEST_EXISTING=from-dotenv
TIER2_TEST_PLAIN=hello # inline comment
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	t.Setenv("TIER2_TEST_EXISTING", "from-process")
	t.Setenv("TIER2_TEST_CONSOLE_CFG", "")
	t.Setenv("TIER2_TEST_AGENT_CFG", "")
	t.Setenv("TIER2_TEST_PLAIN", "")
	_ = os.Unsetenv("TIER2_TEST_CONSOLE_CFG")
	_ = os.Unsetenv("TIER2_TEST_AGENT_CFG")
	_ = os.Unsetenv("TIER2_TEST_PLAIN")

	// Missing file is a silent no-op; valid file populates unset vars without overwriting existing ones.
	LoadDotEnv(filepath.Join(dir, "missing.env"), envPath)

	if got := os.Getenv("TIER2_TEST_CONSOLE_CFG"); got != "./configs/console.toml" {
		t.Fatalf("expected ./configs/console.toml, got %q", got)
	}
	if got := os.Getenv("TIER2_TEST_AGENT_CFG"); got != "./configs/agent.toml" {
		t.Fatalf("expected ./configs/agent.toml, got %q", got)
	}
	if got := os.Getenv("TIER2_TEST_PLAIN"); got != "hello" {
		t.Fatalf("expected stripped inline comment value 'hello', got %q", got)
	}
	if got := os.Getenv("TIER2_TEST_EXISTING"); got != "from-process" {
		t.Fatalf("expected existing env var preserved, got %q", got)
	}

	// ResolveConfigPath precedence: flag > first env > second env > empty.
	if got := ResolveConfigPath("./flag.toml", "TIER2_TEST_CONSOLE_CFG"); got != "./flag.toml" {
		t.Fatalf("expected flag to win, got %q", got)
	}
	if got := ResolveConfigPath("", "TIER2_TEST_UNSET", "TIER2_TEST_CONSOLE_CFG", "TIER2_TEST_AGENT_CFG"); got != "./configs/console.toml" {
		t.Fatalf("expected first set env var to win, got %q", got)
	}
	if got := ResolveConfigPath("", "TIER2_TEST_UNSET"); got != "" {
		t.Fatalf("expected empty string when unset, got %q", got)
	}
}

func TestAgentConfigUILanguage(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(cfgPath, []byte("[ui]\nlanguage = \"fr-BE\"\n"), 0o600); err != nil {
		t.Fatalf("write agent.toml: %v", err)
	}

	cfg, err := LoadAgentConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig failed: %v", err)
	}
	if cfg.UI.Language != "fr" {
		t.Fatalf("expected normalized ui.language 'fr', got %q", cfg.UI.Language)
	}

	t.Setenv("TIER2_AGENT_UI_LANGUAGE", "en-US")
	cfgEnv, err := LoadAgentConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig env override failed: %v", err)
	}
	if cfgEnv.UI.Language != "en" {
		t.Fatalf("expected env override ui.language 'en', got %q", cfgEnv.UI.Language)
	}

	t.Setenv("TIER2_AGENT_UI_LANGUAGE", "de")
	if _, err := LoadAgentConfig(cfgPath); err == nil {
		t.Fatal("expected validation error for unsupported ui.language 'de'")
	}
}

func TestBrandingTOMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	agentToml := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(agentToml, []byte(`
[ui]
language = "en"
organization_name = "Acme Hospital"
logo_path = "./custom-logo.png"

[ui.texts]
consent_heading = "Custom Help Request"
btn_allow = "Accept Now"
banner_attended_fmt = "Active: {tech} / {ref}"
`), 0o600); err != nil {
		t.Fatalf("write agent.toml: %v", err)
	}

	agCfg, err := LoadAgentConfig(agentToml)
	if err != nil {
		t.Fatalf("LoadAgentConfig failed: %v", err)
	}
	if agCfg.UI.OrganizationName != "Acme Hospital" || agCfg.UI.LogoPath != "./custom-logo.png" {
		t.Fatalf("unexpected UI branding fields: %+v", agCfg.UI)
	}
	if agCfg.UI.Texts.ConsentHeading != "Custom Help Request" || agCfg.UI.Texts.BtnAllow != "Accept Now" {
		t.Fatalf("unexpected UI texts: %+v", agCfg.UI.Texts)
	}

	t.Setenv("TIER2_AGENT_UI_ORGANIZATION_NAME", "Env Hospital")
	agEnv, err := LoadAgentConfig(agentToml)
	if err != nil {
		t.Fatalf("LoadAgentConfig env failed: %v", err)
	}
	if agEnv.UI.OrganizationName != "Env Hospital" {
		t.Fatalf("expected env organization_name Env Hospital, got %q", agEnv.UI.OrganizationName)
	}

	consoleToml := filepath.Join(dir, "console.toml")
	if err := os.WriteFile(consoleToml, []byte(`
[branding]
organization_name = "My Org"
console_title = "IT Helpdesk Portal"
console_subtitle = "Remote Support"
language = "fr-BE"
logo_path = "./org-logo.png"

[branding.texts]
consent_heading = "Demande personnalisée"
`), 0o600); err != nil {
		t.Fatalf("write console.toml: %v", err)
	}

	t.Setenv("TIER2_BRANDING_CONSOLE_TITLE", "Override Portal")
	cCfg, err := LoadConsoleConfig(consoleToml)
	if err != nil {
		t.Fatalf("LoadConsoleConfig failed: %v", err)
	}
	if cCfg.Branding.ConsoleTitle != "Override Portal" || cCfg.Branding.Language != "fr" || cCfg.Branding.LogoPath != "./org-logo.png" {
		t.Fatalf("unexpected console branding: %+v", cCfg.Branding)
	}
	if cCfg.Branding.Texts.ConsentHeading != "Demande personnalisée" {
		t.Fatalf("unexpected console branding texts: %+v", cCfg.Branding.Texts)
	}
}

func TestExampleTOMLFilesValid(t *testing.T) {
	for _, entry := range os.Environ() {
		if k, _, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(k, "TIER2_") {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}

	consoleCfg, err := LoadConsoleConfig(filepath.Join("..", "..", "configs", "console.example.toml"))
	if err != nil {
		t.Fatalf("LoadConsoleConfig(console.example.toml) failed: %v", err)
	}
	if consoleCfg.Auth.DevBypass.Enabled {
		t.Fatal("console.example.toml must keep auth.dev_bypass.enabled = false")
	}

	agentCfg, err := LoadAgentConfig(filepath.Join("..", "..", "configs", "agent.example.toml"))
	if err != nil {
		t.Fatalf("LoadAgentConfig(agent.example.toml) failed: %v", err)
	}
	if agentCfg.UI.Language == "" {
		t.Fatal("agent.example.toml expected non-empty ui.language")
	}
}

func TestLoggingVerboseTOMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()

	consolePath := filepath.Join(dir, "console.toml")
	if err := os.WriteFile(consolePath, []byte("[logging]\nverbose = true\n"), 0o600); err != nil {
		t.Fatalf("write console.toml: %v", err)
	}
	if def := DefaultConsoleConfig(); def.Logging.Verbose {
		t.Fatal("expected DefaultConsoleConfig().Logging.Verbose = false")
	}
	cCfg, err := LoadConsoleConfig(consolePath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig failed: %v", err)
	}
	if !cCfg.Logging.Verbose {
		t.Fatal("expected console.toml [logging].verbose = true")
	}
	t.Setenv("TIER2_LOGGING_VERBOSE", "false")
	cEnv, err := LoadConsoleConfig(consolePath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig env override failed: %v", err)
	}
	if cEnv.Logging.Verbose {
		t.Fatal("expected TIER2_LOGGING_VERBOSE=false to override TOML")
	}

	agentPath := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(agentPath, []byte("[logging]\nverbose = true\n"), 0o600); err != nil {
		t.Fatalf("write agent.toml: %v", err)
	}
	if def := DefaultAgentConfig(); def.Logging.Verbose {
		t.Fatal("expected DefaultAgentConfig().Logging.Verbose = false")
	}
	aCfg, err := LoadAgentConfig(agentPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig failed: %v", err)
	}
	if !aCfg.Logging.Verbose {
		t.Fatal("expected agent.toml [logging].verbose = true")
	}
	t.Setenv("TIER2_AGENT_LOGGING_VERBOSE", "false")
	aEnv, err := LoadAgentConfig(agentPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig env override failed: %v", err)
	}
	if aEnv.Logging.Verbose {
		t.Fatal("expected TIER2_AGENT_LOGGING_VERBOSE=false to override TOML")
	}
}

func TestPAMConfigTOMLEnvOverridesAndValidation(t *testing.T) {
	def := DefaultConsoleConfig()
	if def.PAM.Provider != PAMProviderSystem {
		t.Fatalf("expected default PAM.Provider=%q, got %q", PAMProviderSystem, def.PAM.Provider)
	}
	if def.PAM.UsernameTemplate != "t2-{{username}}" {
		t.Fatalf("unexpected default UsernameTemplate: %q", def.PAM.UsernameTemplate)
	}
	if !def.PAM.Manual.LockUsername || def.PAM.Manual.CacheTTLMinutes != 0 {
		t.Fatalf("unexpected default Manual config: %+v", def.PAM.Manual)
	}

	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "console.toml")
	content := `
[pam]
provider = "openbao"
domain = "CORP"
username_template = "adm-{{username}}"

[pam.openbao]
url = "https://openbao.corp.lan:8200"
mount_path = "ldap-ad"
auth_method = "approle"
role_id = "role-123"
secret_id_env = "TIER2_OPENBAO_SECRET_ID"
rotate_on_session_end = true
rotate_cooldown_seconds = 45
timeout_seconds = 15
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write console.toml: %v", err)
	}

	cfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig(openbao) failed: %v", err)
	}
	if cfg.PAM.Provider != PAMProviderOpenBao || cfg.PAM.Domain != "CORP" || cfg.PAM.OpenBao.MountPath != "ldap-ad" {
		t.Fatalf("unexpected OpenBao PAM config: %+v", cfg.PAM)
	}

	// Reject plaintext http:// for OpenBao.
	t.Setenv("TIER2_PAM_OPENBAO_URL", "http://openbao.corp.lan:8200")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error rejecting plaintext http:// for pam.openbao.url")
	}

	// Reject unsupported auth_method.
	t.Setenv("TIER2_PAM_OPENBAO_URL", "https://openbao.corp.lan:8200")
	t.Setenv("TIER2_PAM_OPENBAO_AUTH_METHOD", "kerberos")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error rejecting unsupported pam.openbao.auth_method")
	}

	// Valid manual override and bounds check.
	t.Setenv("TIER2_PAM_PROVIDER", "manual")
	t.Setenv("TIER2_PAM_MANUAL_LOCK_USERNAME", "false")
	t.Setenv("TIER2_PAM_MANUAL_CACHE_TTL_MINUTES", "15")
	manualCfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig(manual) failed: %v", err)
	}
	if manualCfg.PAM.Provider != PAMProviderManual || manualCfg.PAM.Manual.LockUsername || manualCfg.PAM.Manual.CacheTTLMinutes != 15 {
		t.Fatalf("unexpected manual PAM config: %+v", manualCfg.PAM)
	}

	t.Setenv("TIER2_PAM_MANUAL_CACHE_TTL_MINUTES", "61")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error when pam.manual.cache_ttl_minutes > 60")
	}

	t.Setenv("TIER2_PAM_PROVIDER", "bogus")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error rejecting unknown pam.provider")
	}
}

func TestPAMConfigPerUserOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "console.toml")
	content := `
[pam]
provider = "openbao"
domain = "AZO"
username_template = "t2-{{username}}"

[pam.user_overrides]
"pieterjan@azo.lan" = "AZO\\adm-pj"
"alice" = "adm-alice"

[pam.openbao]
url = "https://openbao.azo.lan:8200"
mount_path = "ldap"
auth_method = "token"
token = "tok"

[pam.openbao.role_overrides]
"pieterjan@azo.lan" = "bao-pj-role"
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write console.toml: %v", err)
	}

	cfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig failed: %v", err)
	}
	if cfg.PAM.UserOverrides["pieterjan@azo.lan"] != `AZO\adm-pj` || cfg.PAM.UserOverrides["alice"] != "adm-alice" {
		t.Fatalf("unexpected user_overrides: %+v", cfg.PAM.UserOverrides)
	}
	if cfg.PAM.OpenBao.RoleOverrides["pieterjan@azo.lan"] != "bao-pj-role" {
		t.Fatalf("unexpected role_overrides: %+v", cfg.PAM.OpenBao.RoleOverrides)
	}

	// Env override replaces maps cleanly.
	t.Setenv("TIER2_PAM_USER_OVERRIDES", "bob=CORP\\adm-bob")
	t.Setenv("TIER2_PAM_OPENBAO_ROLE_OVERRIDES", "bob=bao-bob")
	envCfg, err := LoadConsoleConfig(tomlPath)
	if err != nil {
		t.Fatalf("LoadConsoleConfig with env overrides failed: %v", err)
	}
	if envCfg.PAM.UserOverrides["bob"] != `CORP\adm-bob` || envCfg.PAM.OpenBao.RoleOverrides["bob"] != "bao-bob" {
		t.Fatalf("unexpected env override maps: user=%+v role=%+v", envCfg.PAM.UserOverrides, envCfg.PAM.OpenBao.RoleOverrides)
	}

	// Path traversal in user_overrides rejected.
	t.Setenv("TIER2_PAM_USER_OVERRIDES", "bob=../evil")
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error rejecting path traversal in pam.user_overrides")
	}
	t.Setenv("TIER2_PAM_USER_OVERRIDES", "bob=adm-bob")

	// Backslash in OpenBao role_overrides rejected.
	t.Setenv("TIER2_PAM_OPENBAO_ROLE_OVERRIDES", `bob=AZO\role`)
	if _, err := LoadConsoleConfig(tomlPath); err == nil {
		t.Fatal("expected error rejecting backslash in pam.openbao.role_overrides")
	}
}

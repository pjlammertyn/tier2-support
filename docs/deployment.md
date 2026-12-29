# Configuration & Deployment Guide

## Configuration

Both binaries accept an optional `--config` TOML file and apply environment variable overrides on top (env vars always win for rootless Podman and secret injection).

### Central Console (`configs/console.example.toml`)

Key environment overrides:
- **Server:** `TIER2_SERVER_LISTEN_HTTPS` (`0.0.0.0:443`), `TIER2_SERVER_LISTEN_UDP` (`0.0.0.0:3478`), `TIER2_SERVER_PUBLIC_HOST`, `TIER2_SERVER_PUBLIC_UDP_IP`, `TIER2_SERVER_TLS_CERT_PATH`, `TIER2_SERVER_TLS_KEY_PATH`, `TIER2_SERVER_AGENT_CA_CERT_PATH`, `TIER2_SERVER_AGENT_CA_KEY_PATH`, `TIER2_ENROLLMENT_TOKENS` (CSV).
- **Storage & Backup:** `TIER2_STORAGE_DB_PATH`, `TIER2_STORAGE_RELEASES_DIR`, `TIER2_STORAGE_BACKUP_DIR`, `TIER2_STORAGE_BACKUP_INTERVAL_HOURS`, `TIER2_STORAGE_BACKUP_RETENTION_DAYS`, `TIER2_BACKUP_KEY` (32-byte hex AES-256-GCM key).
- **Auth & RBAC:** `TIER2_AUTH_PROVIDERS` (`oidc,ad`), `TIER2_AUTH_SESSION_TTL_MINUTES`, `TIER2_AUTH_REQUIRE_MFA`, `TIER2_AUTH_OIDC_*`, `TIER2_AUTH_AD_*`, `TIER2_RBAC_ADMIN_GROUPS`, `TIER2_RBAC_TECHNICIAN_GROUPS`, `TIER2_RBAC_AUDITOR_GROUPS`, `TIER2_RBAC_*_CLAIMS`, `TIER2_SESSION_SECRET`.
- **SIEM & Unattended:** `TIER2_SIEM_ENABLED`, `TIER2_SIEM_PROTOCOL` (`syslog-tls` | `webhook-json`), `TIER2_SIEM_ENDPOINT`, `TIER2_UNATTENDED_MAX_USER_WINDOW_HOURS` (`24`), `TIER2_UNATTENDED_APPROVAL_TIMEOUT_SECONDS` (`120`), `TIER2_UNATTENDED_POST_SESSION_COOLDOWN_SECONDS` (`30`).
- **PAM (`[pam]`):** `TIER2_PAM_PROVIDER` (`openbao` | `manual` | `system`), `TIER2_PAM_DOMAIN`, `TIER2_PAM_USERNAME_TEMPLATE`, `TIER2_PAM_USER_OVERRIDES`, `TIER2_PAM_OPENBAO_URL` (`https://` required), `TIER2_PAM_OPENBAO_CA_CERT_PATH`, `TIER2_PAM_OPENBAO_NAMESPACE`, `TIER2_PAM_OPENBAO_MOUNT_PATH`, `TIER2_PAM_OPENBAO_ROLE_TEMPLATE`, `TIER2_PAM_OPENBAO_ROLE_OVERRIDES`, `TIER2_PAM_OPENBAO_AUTH_METHOD` (`approle` | `token`), `TIER2_PAM_OPENBAO_TOKEN_ENV`, `TIER2_PAM_OPENBAO_TOKEN`, `TIER2_PAM_OPENBAO_APPROLE_MOUNT`, `TIER2_PAM_OPENBAO_ROLE_ID`, `TIER2_PAM_OPENBAO_SECRET_ID_ENV`, `TIER2_PAM_OPENBAO_SECRET_ID`, `TIER2_PAM_OPENBAO_ROTATE_ON_SESSION_END`, `TIER2_PAM_OPENBAO_ROTATE_COOLDOWN_SECONDS`, `TIER2_PAM_OPENBAO_TIMEOUT_SECONDS`, `TIER2_PAM_MANUAL_LOCK_USERNAME`, `TIER2_PAM_MANUAL_CACHE_TTL_MINUTES` (`0..60`).

### Endpoint Agent (`configs/agent.example.toml`)

Protected on Windows by ACLs restricting access exclusively to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`. Overrides use the `TIER2_AGENT_*` prefix (`TIER2_AGENT_CONSOLE_BASE_URL`, `TIER2_AGENT_CONSOLE_WS_URL`, `TIER2_AGENT_CONSOLE_UDP_RELAY`, `TIER2_AGENT_MACHINE_ID`, `TIER2_AGENT_TAILREMOTE_*`, `TIER2_AGENT_POLICY_*`).

## Privileged Access Management (PAM) & UAC Injection

Tier2 Support supports three `[pam]` elevation providers in `console.toml` (for Managed Terminal, Audited File Transfer, Elevated GUI Apps, and Windows UAC prompt injection):

| `pam.provider` | Behavior |
| :--- | :--- |
| `"openbao"` | Fetches an operator's Tier2 AD admin password from OpenBao's LDAP Secrets Engine (`static-cred`) without ever showing it in the browser, holds reference-counted leases across concurrent PCs, and auto-rotates on session end. |
| `"manual"` | Prompts the operator in the Console UI (or TailRemote viewer popover) for their Tier2 AD admin password when needed, with optional per-session RAM caching. |
| `"system"` *(legacy default)* | Runs elevated tools as `NT AUTHORITY\SYSTEM`. Never prompts for a password and cannot authenticate Windows UAC prompts. |

> **Important:** After switching `[pam]` in `console.toml`, restart `tier2-console` for the new mode to take effect.

### Manual PAM Mode (`provider = "manual"`)

```toml
[pam]
provider = "manual"
domain = "AZO"                      # NetBIOS or DNS domain
username_template = "{{username}}"  # e.g. "{{username}}" or "t2-{{username}}"

[pam.manual]
lock_username = true                # true = derive username from Console login; false = allow typing another AD username
cache_ttl_minutes = 15              # 0 = prompt every time; 1..60 = RAM cache per Console session (wiped on sign-out)
```

- **Where you enter the password:** Launching an Elevated App, starting a Managed Terminal, or browsing/transferring files automatically opens the Console's **Tier2 Admin Password** prompt modal (and reuses the RAM cache if `cache_ttl_minutes > 0`). Inside the TailRemote viewer, clicking **Inject Password** opens a small inline popover if the password is not yet cached.
- **`[auth.dev_bypass]` note:** When testing locally with `[auth.dev_bypass]` enabled (`user = "dev.admin@azo.lan"`), `lock_username = true` forces the AD logon user to `AZO\dev.admin`. Either set `lock_username = false` to type your real AD admin account or change `[auth.dev_bypass] user` to match your Tier2 admin account.

### OpenBao LDAP Secrets Engine (`provider = "openbao"`)

```toml
[pam]
provider = "openbao"
domain = "AZO"
username_template = "t2-{{username}}"

[pam.openbao]
url = "https://openbao.corp.lan:8200"
ca_cert_path = "/etc/tier2-support/certs/openbao-ca.crt"
mount_path = "ldap"
role_template = "t2-{{username}}"   # Defaults to pam.username_template when empty
auth_method = "approle"             # "approle" (recommended) | "token"
approle_mount = "approle"
role_id = "<approle-role-id>"
secret_id_env = "TIER2_OPENBAO_SECRET_ID"
rotate_on_session_end = true        # Triggers POST /v1/<mount>/rotate-role/<role> once active leases reach 0
rotate_cooldown_seconds = 30
timeout_seconds = 10
```

#### How Console Users Map to OpenBao & AD Admin Accounts

1. **Extract base username from Console login (`subject`):** Tier2 strips any `DOMAIN\` prefix and `@domain` suffix (`AZO\pieterjan` or `pieterjan@azo.lan` → `pieterjan`).
2. **Resolve the OpenBao static-role name:** Tier2 expands `pam.openbao.role_template` (or falls back to `pam.username_template`), replacing `{{username}}` with that base username (e.g., `t2-pieterjan`).
3. **Read OpenBao `static-cred`:** Tier2 queries `GET /v1/<mount_path>/static-cred/<role>` and **uses the `data.username` + `data.password` returned by OpenBao** (only falling back to `username_template` if OpenBao omits `data.username`).

Because OpenBao static roles store the binding between `<role>` and the target AD account, create one static role per Tier2 support engineer in OpenBao:

```sh
# Example: Console user "pieterjan" -> OpenBao role "t2-pieterjan" -> AD account "AZO\adm-pieterjan" (or "t2-pieterjan")
bao write ldap/static-role/t2-pieterjan \
  dn="CN=adm-pieterjan,OU=Tier2Admins,DC=azo,DC=lan" \
  username="adm-pieterjan" \
  rotation_period="24h"
```

- **Uniform naming convention (recommended):** If all Tier2 AD accounts follow `t2-<console_user>` (e.g. `t2-pieterjan`), use `role_template = "t2-{{username}}"` and create matching OpenBao roles.
- **Custom 1:1 AD account names:** Set `role_template = "{{username}}"` (or `t2-{{username}}`) and point each OpenBao static role's `dn` and `username` to whatever AD admin account that engineer uses — Tier2 automatically honors `data.username` from OpenBao.
- **Multiple simultaneous PCs:** Tier2 tracks an active reference count per OpenBao static role across all concurrent terminals, file transfers, elevated GUI apps, and 30s UAC approval windows. Password rotation (`rotate-role`) only fires after the last lease is released and `rotate_cooldown_seconds` elapses, so connecting to several endpoints at once never invalidates your active session.

#### Per-User Overrides (`[pam.user_overrides]` & `[pam.openbao.role_overrides]`)

When a template such as `t2-{{username}}` does not fit every engineer, define explicit per-user overrides in `console.toml` (keys are matched case-insensitively — full Console login first, e.g. `pieterjan@azo.lan`, then base username `pieterjan`):

```toml
[pam.user_overrides]
# Applies to both manual mode (locked account) and OpenBao fallback role/account
"pieterjan@azo.lan" = "AZO\\adm-pj"
"dev.admin@azo.lan" = "t2-pieterjan"

[pam.openbao.role_overrides]
# Highest precedence for OpenBao static-cred / rotate-role path names
"pieterjan@azo.lan" = "bao-ldap-pj-admin"
"alice" = "t2-alice-sec"
```

Precedence order:
- **OpenBao role name:** `pam.openbao.role_overrides` → `pam.user_overrides` (username portion) → `pam.openbao.role_template` → `pam.username_template`.
- **Windows / Manual locked account:** `pam.user_overrides` → `pam.username_template` (plus OpenBao `role_overrides` for status badge display when no `user_overrides` entry is set).
- **Environment variable overrides:** `TIER2_PAM_USER_OVERRIDES` and `TIER2_PAM_OPENBAO_ROLE_OVERRIDES` accept comma-separated `user=value` pairs.

### Injecting PAM Passwords into Windows UAC Prompts (TailRemote Viewer)

When `pam.provider` is `"openbao"` or `"manual"`, authenticated `admin` operators see a floating **PAM toolbar** in the top-right corner of the TailRemote browser viewer (`/viewer/{session_id}/...`) without needing `Tier2CredProvider.dll`:

1. Ensure the target machine's effective policy enables **Allow Remote UAC Prompt Control** (`allow_remote_uac_control`) and **Allow Elevated Admin Operations** (`allow_elevated_terminal`).
2. Trigger UAC on the remote PC, click inside the **Password** (or **Username**) field, and click **Inject Password** (or **User + Pass**) in the viewer's top-right toolbar (`POST /api/sessions/{id}/uac/type`).
3. In `openbao` mode, the password never touches the browser — `tier2-console` relays it over `T2UA` to `tier2-agent.exe --uac-type` in the active console session, verifies the active desktop foreground window belongs strictly to `%SystemRoot%\System32\consent.exe` (or `CredentialUIBroker.exe` on `Winlogon`, plus `LogonUI.exe` on `Winlogon` during active unattended sessions), types via layout-independent Win32 `SendInput` (`KEYEVENTF_UNICODE`), and holds OpenBao rotation for 30s while you click **Yes**.
4. During active sessions, operators can also click **Ctrl+Alt+Del** (`POST /api/sessions/{id}/sas`) in the viewer toolbar. On locked unattended maintenance windows where a group/global policy explicitly enables `allow_unattended_user_unlock` (disabled by default) and the endpoint user optionally provides their password at window approval time, **Unlock User** injects that RAM-only credential strictly into `LogonUI.exe` on `WinSta0\Winlogon` (`logon_ui_only = true`).

## Production PKI & Certificate Authority Design

Tier2 Support separates **Console server TLS** from **Endpoint mTLS client authentication** using two distinct CAs:

1. **Console Server TLS (`console.crt` / `console.key` + `ca.crt`):**
   - Presented by `tier2-console` on `TCP 443` and verified by technicians' browsers and endpoint agents (`ca_cert_path`).
   - **Recommended Production CA:** Your internal Enterprise PKI (**Active Directory Certificate Services / AD CS**, **Smallstep `step-ca`**, or **HashiCorp Vault PKI**) whose Root CA is already distributed to domain workstations via GPO, or an internal/public ACME issuer (e.g., Let's Encrypt) if the Console FQDN uses public DNS.
2. **Agent mTLS CA (`agent-ca.crt` / `agent-ca.key`):**
   - Dedicated CA held by `tier2-console` to sign single-purpose endpoint client certificates during `POST /api/enroll` and verify them on `/ws/agent` and `/api/releases/{id}/binary` (`ClientCAs`).
   - **Recommended Production CA:** A **dedicated, Tier2-Support-scoped private CA or intermediate CA** (e.g., an isolated subordinate CA from Vault PKI / `step-ca` / AD CS, or a dedicated offline-rooted ECDSA P-256 CA). **Never** use a public WebPKI CA for `agent-ca.crt` (any public cert could pass TLS verification), and do **not** put your top-level corporate Root CA private key directly on the Console container.

## Rootless Podman Deployment (`Containerfile`)

[Containerfile](file:///c:/git/tier2-support/Containerfile) pins every stage by immutable `@sha256:` digest (with exact image versions documented above each `FROM`), builds the Vite frontend, compiles a static `tier2-console` binary (`CGO_ENABLED=0`), and packages it into `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`) exposing `443/tcp` and `3478/udp`.

```sh
podman build -f Containerfile -t tier2-console:latest .

podman run -d --name tier2-console \
  -p 443:443/tcp -p 3478:3478/udp \
  -v /srv/tier2/certs:/etc/tier2-support/certs:ro,Z \
  -v /srv/tier2/data:/var/lib/tier2-support:Z \
  -v /srv/tier2/backups:/var/backups/tier2-support:Z \
  -e TIER2_BACKUP_KEY="<64-hex-chars>" \
  -e TIER2_SESSION_SECRET="<64-hex-chars>" \
  tier2-console:latest --config /etc/tier2-support/console.toml
```

## Windows Endpoint Rollout (`scripts/deploy-endpoint.ps1`)

1. Place the verified, Authenticode-signed `tailremote-windows-amd64.exe` at `cmd/tier2-agent/assets/tailremote.exe` (via [fetch-tailremote.ps1](file:///c:/git/tier2-support/scripts/fetch-tailremote.ps1)) before building `tier2-agent.exe` so it is embedded via `//go:embed assets`.
2. Obtain the signer thumbprint and a single-use enrollment token:
   - Thumbprint: run [get-signer-thumbprint.ps1](file:///c:/git/tier2-support/scripts/get-signer-thumbprint.ps1) (`$tp = .\scripts\get-signer-thumbprint.ps1`).
   - Enrollment token: call `POST /api/enrollment-tokens` as an `admin`, or run [new-enrollment-token.ps1](file:///c:/git/tier2-support/scripts/new-enrollment-token.ps1) (`$tok = .\scripts\new-enrollment-token.ps1`).
3. Run [deploy-endpoint.ps1](file:///c:/git/tier2-support/scripts/deploy-endpoint.ps1) as Administrator on target Windows endpoints:

```powershell
.\scripts\deploy-endpoint.ps1 `
  -ConsoleBaseUrl "https://tier2.internal.lan" `
  -ConsoleUdpRelay "tier2.internal.lan:3478" `
  -EnrollmentToken "<single-use-token>" `
  -ExpectedSignerThumbprint "<authenticode-sha1-thumbprint>"
```

The script installs `tier2-agent.exe`, extracts & verifies `tailremote.exe`, registers TailRemote's `Remote Unlock` service, removes TailRemote's inbound allow rules and creates the explicit `Tier2Support-Block-TailRemote-Inbound` Windows Firewall block rule, disables launch-at-startup entries, sets `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration` (`DWORD = 1` if missing/0) so `Tier2SupportAgent` can trigger `Ctrl+Alt+Del` (`SendSAS`) on locked screens, generates an ECDSA P-256 keypair & enrolls an mTLS client certificate via `/api/enroll`, locks ACLs on `C:\ProgramData\Tier2Support`, writes `agent.toml`, and registers `Tier2SupportAgent` with 2-second SCM failure recovery.

To push and execute the rollout remotely over WinRM against one or more endpoints (automatically fetching `tailremote.exe`, extracting its signer thumbprint, building `tier2-agent` if needed, and minting/generating an enrollment token), use [deploy-endpoint-remotely.ps1](file:///c:/git/tier2-support/scripts/deploy-endpoint-remotely.ps1):

```powershell
.\scripts\deploy-endpoint-remotely.ps1 `
  -ComputerName "cwict1" `
  -UserName "pieterjan" `
  -ConsoleBaseUrl "https://tier2.internal.lan" `
  -ConsoleUdpRelay "tier2.internal.lan:3478" `
  -RootCaCertSource ".\certs\ca.crt" `
  -ConsoleSessionCookie "tier2_session=<admin-cookie>"
```

You can also pass `-EnrollmentToken` or `-ConsoleSqliteDbPath`, plus `-FetchTailRemote` / `-BuildAgent` to refresh the embedded binary before deploying.

### Windows Endpoint Firewall Rules (Inbound & Outbound)

To enforce a zero-inbound attack surface on managed Windows endpoints (`CyFun PR.PS`), `tier2-agent.exe` and `scripts/deploy-endpoint.ps1` manage Windows Firewall rules automatically as follows:

#### Inbound Rules Managed Automatically

| Action | Rule Name / DisplayName | Direction | Action | Program / Scope | Profiles & Protocol |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Created & Self-Healed** | `Tier2Support-Block-TailRemote-Inbound` (PowerShell DisplayName: `Tier2 Support - Block TailRemote Inbound`) | Inbound (`In`) | **Block** | Configured `tailremote.exe` path (default `C:\Program Files\TailRemote\tailremote.exe`) | **All profiles** (`Any`: Domain, Private, Public), **All protocols & ports** (`Any` TCP/UDP, IPv4/IPv6), `EdgeTraversal=False`, `Enabled=True` |
| **Removed Automatically** | `TailRemote (TCP)`, `TailRemote (UDP)` (and any inbound `*TailRemote*` rule during `deploy-endpoint.ps1`) | Inbound (`In`) | Allow *(deleted)* | `tailremote.exe` | Deleted before recreating the Block rule so TailRemote cannot accept external inbound connections |
| **None for `tier2-agent.exe`** | *(None)* | Inbound (`In`) | — | `tier2-agent.exe` | `tier2-agent.exe` opens no external listening ports and creates no inbound Allow rules |

#### Outbound Rules

Neither `tier2-agent.exe` nor `scripts/deploy-endpoint.ps1` creates **any outbound Windows Firewall rules** (standard Windows Defender Firewall permits outbound connections by default). If your endpoints apply a **default-deny outbound** Windows Firewall GPO or perimeter policy, allow only these outbound flows for `tier2-agent.exe`:

| Program | Direction | Destination | Protocol & Ports | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `tier2-agent.exe` (`Tier2SupportAgent`) | Outbound (`Out`) | `tier2-console` | `TCP 443` *(or configured `listen_https` port)* | Outbound mTLS + `yamux` control, terminal (`T2TR`), file transfer (`T2FS`), elevated apps (`T2EA`), UAC (`T2UA`), binary updates, and `/viewer/{id}/*` HTTP proxy streams |
| `tier2-agent.exe` (`Tier2SupportAgent`) | Outbound (`Out`) | `tier2-console` | `UDP 3478` *(or configured `relay_udp_port`)* | HMAC-framed `T2SP` WebRTC media relay |
| `tailremote.exe` | Outbound *(none external)* | `127.0.0.1` loopback only | Loopback TCP/UDP | Communicates only over `127.0.0.1` with `tier2-agent.exe`; no external internet or VLAN outbound rule is needed |

#### Self-Healing Enforcement & Listener Behavior

- **When enforced (`EnsureInboundFirewallBlockRule`):** Checked and repaired at `tier2-agent` startup, right before and after every support session, and continuously every **15 seconds** by the integrity watchdog ([integrity_windows.go](file:///c:/git/tier2-support/internal/agent/integrity_windows.go), [firewall_rule.go](file:///c:/git/tier2-support/internal/agent/firewall_rule.go)).
- **Local + GPO verification:** Checks both local rules (`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`) and Group Policy rules (`HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`). If missing, disabled, scoped to fewer than all three profiles, or accompanied by an active TailRemote inbound Allow rule, the agent deletes TailRemote Allow rules and recreates `Tier2Support-Block-TailRemote-Inbound` via `netsh advfirewall`.
- **Expected `netstat` / Process Explorer view during sessions:** TailRemote v2 binds `0.0.0.0:7444` (TCP) and ephemeral WebRTC UDP ports while a session is active. `Tier2Support-Block-TailRemote-Inbound` blocks **all** external inbound packets to `tailremote.exe` across every protocol and port, while `127.0.0.1` loopback traffic between `tier2-agent.exe` and `tailremote.exe` passes normally. If no valid inbound Block rule is present and cannot be repaired while a non-loopback TCP listener exists, the watchdog kills `tailremote.exe` and raises `ROGUE_NON_LOOPBACK_LISTENER`.

### Windows Credential Provider DLL (Optional COM UAC Integration)

As an alternative to the built-in TailRemote viewer **Inject Password / User + Pass** toolbar (`POST /api/sessions/{id}/uac/type`, which requires no client-side DLL), you can optionally build and register the native COM Credential Provider DLL ([native/cred-provider](file:///c:/git/tier2-support/native/cred-provider/README.md)) to display an automatic one-click tile on `WinSta0\Winlogon` (`POST /api/machines/{id}/uac/inject`) using Visual Studio Build Tools or MinGW-w64:

```powershell
.\native\cred-provider\build.ps1
tier2-agent.exe install-cred-provider --dll .\native\cred-provider\build\Tier2CredProvider.dll
```

This copies `Tier2CredProvider.dll` into `System32` and registers CLSID `{8E6D2F94-4C3B-4A1E-9B7D-2F6C5E8A1D30}` (scoped to `CPUS_CREDUI`). Run `tier2-agent.exe uninstall-cred-provider` to unregister and remove it.

## GitLab CI/CD Pipeline (`.gitlab-ci.yml`)

[.gitlab-ci.yml](file:///c:/git/tier2-support/.gitlab-ci.yml) automates five stages plus automated GitLab issue notifications:
- `security-supply-chain` (`go-vuln-and-sast`, `web-supply-chain-audit`, `secret_detection`): `go vet`, `go test`, `govulncheck` JSON + fail gate, `gosec` SARIF, `npm audit`, and CycloneDX SBOM generation.
- `build` (`build-console-podman`, `build-windows-agent`): rootless Podman build (`--pull-always --no-cache`) and Windows agent cross-compilation fetching `LewisOrton/tailremote` `v2.1.0` (`TailRemote-windows-x64.zip`) with both zip (`TAILREMOTE_PINNED_ZIP_SHA256`) and extracted `TailRemote/TailRemote.exe` (`TAILREMOTE_PINNED_SHA256`) verification. All pipeline container images are pinned by `@sha256:` digest with version comments.
- `container-scan` (`trivy-cve-scan`): Trivy lockfile (`go.mod`/`go.sum`, `web/package-lock.json`), OS container package, and `dist/` scans emitting JSON + JUnit test reports (`junit-deps.xml`, `junit-container.xml`) and container SBOM.
- `upstream-watch` (`check-upstream-tailremote`): scheduled check for new upstream TailRemote releases.
- `report-security` (`create-security-issues` via [.gitlab/create-cve-issues.mjs](file:///c:/git/tier2-support/.gitlab/create-cve-issues.mjs)): uses `GITLAB_API_TOKEN` to create confidential `[Security] [go]` / `[Security] [web]` issues (mentioning recent human committers), auto-close resolved vulnerability issues, notify on new upstream TailRemote releases (`[Upstream]`), and trigger a container rebuild pipeline (`REBUILD_FROM_CVE_SCAN=true`) when scheduled scans detect fixable OS or Go stdlib CVEs.

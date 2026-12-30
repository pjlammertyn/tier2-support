# Security & Compliance

Tier2 Support implements defense-in-depth security controls for self-hosted, multi-VLAN remote support across identity, transport, endpoint isolation, auditing, and incident containment.

## Security Control Matrix

| Function & Category | Implemented Control | Primary Files |
| :--- | :--- | :--- |
| **Governance & Roles** | RBAC (`admin`, `technician`, `auditor`) via OIDC claims or AD security groups; separation of duties (`admin`-only predefined unattended policy & release publishing); mandatory `ticket_ref` on attended, grant-request, and unattended sessions. | [rbac.go](file:///c:/git/tier2-support/internal/console/rbac.go), [unattended.go](file:///c:/git/tier2-support/internal/console/unattended.go) |
| **Asset Inventory** | Continuous endpoint inventory (`hardware_uuid`, `hostname`, `lan_ip`, `os_version`, `agent_version`, `tailremote_version`, `comments`, `unattended_predefined`). | [db.go](file:///c:/git/tier2-support/internal/console/db.go), [client.go](file:///c:/git/tier2-support/internal/agent/client.go) |
| **Identity & Access Control** | OIDC PKCE `S256` + MFA `amr` enforcement; LDAPS + RFC 6238 TOTP step-up; X.509 mTLS client certificates for agents; TTL-bounded single-use enrollment tokens with admin list/revoke API; viewer `Sec-Fetch-Site` + `Origin` checks on all HTTP methods; dev auth bypass compiled out unless built with `-tags devauth`; server-side ephemeral token injection; HMAC-SHA256 `T2SP` UDP frames; interactive consent dialog & banner; dual anti-self-approval guards. | [auth_oidc.go](file:///c:/git/tier2-support/internal/console/auth_oidc.go), [auth_ad.go](file:///c:/git/tier2-support/internal/console/auth_ad.go), [consent_windows.go](file:///c:/git/tier2-support/internal/agent/consent_windows.go) |
| **Data & Transport Security** | TLS 1.3 control plane + E2E WebRTC DTLS-SRTP media; secrets (`ephemeral_token`, `relay_hmac_key`) excluded from JSON & purged on stop/kill; SHA-256 + `WinVerifyTrust` Authenticode verification; AES-256-GCM online SQLite backups. | [relay.go](file:///c:/git/tier2-support/internal/console/relay.go), [integrity_windows.go](file:///c:/git/tier2-support/internal/agent/integrity_windows.go), [db.go](file:///c:/git/tier2-support/internal/console/db.go) |
| **Platform & Endpoint Security** | Loopback-only `127.0.0.1:7444` relay splicing + explicit `Tier2Support-Block-TailRemote-Inbound` Windows Firewall Block rule; zero inbound endpoint firewall ports; direct Win32 `CreateProcessAsUser` (no `cmd.exe`/`powershell.exe`); `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` DLL search hardening and explicit SCM service DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`; 15s watchdog verifying listener PID ownership & firewall block rule; ACL-hardened `agent.toml`; CI/CD `govulncheck`, `gosec`, `npm audit`, Trivy, and CycloneDX SBOMs. | [session_exec_windows.go](file:///c:/git/tier2-support/internal/agent/session_exec_windows.go), [acl_windows.go](file:///c:/git/tier2-support/internal/agent/acl_windows.go), [service_windows.go](file:///c:/git/tier2-support/internal/agent/service_windows.go), [integrity_windows.go](file:///c:/git/tier2-support/internal/agent/integrity_windows.go), [deploy-endpoint.ps1](file:///c:/git/tier2-support/scripts/deploy-endpoint.ps1), [.gitlab-ci.yml](file:///c:/git/tier2-support/.gitlab-ci.yml) |
| **Monitoring & Auditing** | SHA-256 hash-chained `audit_logs` protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` immutability triggers with `GET /api/audit/verify`; async RFC 5424 Syslog-TLS / JSON webhook SIEM export with delivery/drop telemetry in `GET /api/diagnostics` and periodic `AUDIT_CHAIN_ANCHOR` checkpoints; alerts for `INTEGRITY_VIOLATION`, `EMERGENCY_KILL`, `DEV_AUTH_BYPASS_ENABLED`, `AUTH_FAIL`, and `UNATTENDED_SELF_APPROVAL_BLOCKED`. | [db.go](file:///c:/git/tier2-support/internal/console/db.go), [siem.go](file:///c:/git/tier2-support/internal/console/siem.go) |
| **Incident Containment** | Global Emergency Kill-Switch (`POST /api/emergency/kill-all`) closing all Managed Terminal sessions, terminating Elevated GUI Apps, releasing/clearing PAM & UAC caches/leases, severing all HTTP/`yamux` streams and UDP routes, broadcasting `EMERGENCY_KILL`, cancelling pending unattended prompts, and purging DB secrets. | [handlers.go](file:///c:/git/tier2-support/internal/console/handlers.go), [relay.go](file:///c:/git/tier2-support/internal/console/relay.go), [terminal.go](file:///c:/git/tier2-support/internal/console/terminal.go) |
| **Recovery & Rollback** | Scheduled AES-256-GCM `VACUUM INTO` backups with retention pruning; automatic `.exe.old` rollback if updated `tier2-agent.exe` fails mTLS within 60 seconds. | [db.go](file:///c:/git/tier2-support/internal/console/db.go), [service_windows.go](file:///c:/git/tier2-support/internal/agent/service_windows.go) |

## Authentication & RBAC

- **OIDC (`internal/console/auth_oidc.go`):** Enforces PKCE `S256`, `state`, and `nonce`. When `auth.require_mfa = true`, the ID token's `amr` claim must intersect `auth.oidc.mfa_amr_values` (default `["mfa", "hwk", "otp", "swk"]`) or login fails with `AUTH_FAIL`.
- **Active Directory LDAPS (`internal/console/auth_ad.go`):** Plaintext `ldap://` URLs are rejected at config validation (`Validate()`). Uses service-account bind, escaped `sAMAccountName` filter (`ldap.EscapeFilter`), direct user bind, transitive group lookup (`member:1.2.840.113556.1.4.1941`), and optional RFC 6238 6-digit TOTP step-up.
- **Role Precedence (`internal/console/rbac.go`):** Evaluated strictly as `admin` > `technician` > `auditor` against `admin_groups`/`technician_groups`/`auditor_groups` (matching full DNs or CNs) and `*_claims` (`key=value`). Unmatched identities receive `403 Forbidden` and an `AUTH_FAIL` audit entry.
- **Dev-Auth Build Isolation (`cmd/tier2-console/devauth_*.go`):** `--dev-auth`, `--allow-remote-dev-auth`, and `--insecure-http` are compiled out unless built with `-tags devauth`. Default/production builds reject `[auth.dev_bypass] enabled = true` at startup. When built with `-tags devauth` and enabled, startup logs a warning and appends a critical `DEV_AUTH_BYPASS_ENABLED` audit/SIEM event.
- **Enrollment Token Lifecycle (`internal/console/db.go`, `internal/console/handlers.go`):** Admin-minted single-use tokens default to a 24-hour TTL (`5..43200` minutes), store only SHA-256 hashes, atomically reject expired/revoked/reused tokens, and can be listed (metadata only) via `GET /api/enrollment-tokens` or revoked via `DELETE /api/enrollment-tokens/{hash}`.
- **Agent Enrollment Approval Enforcement (`internal/console/hub.go`, `internal/console/releases.go`):** Both `/ws/agent` and automatic update dispatch (`CheckAutoUpdate`) fail closed unless `approval_status == "approved"`. Pending (`403 ERR_DEVICE_PENDING_APPROVAL`), revoked (`403 ERR_DEVICE_REVOKED`), and unknown states (`403 ERR_DEVICE_NOT_APPROVED`) are rejected and audited with `AUTH_FAIL`.
- **Viewer Relay Origin & Fetch Metadata (`internal/console/relay.go`):** `/viewer/{session_id}/*` rejects requests with `Sec-Fetch-Site` outside `same-origin`/`none` (`403 ERR_CROSS_SITE_VIEWER`) and rejects mismatched or non-HTTP(S) `Origin` headers across all HTTP methods (including `GET`/`HEAD` and WebSocket upgrades).

## Unattended Support & Anti-Self-Approval

Two unattended authorization models exist:
1. **Predefined Unattended Clients:** Configured exclusively by `admin` (`PUT /api/machines/{id}/unattended-policy`) with mandatory audit justification.
2. **User-Authorized Maintenance Windows:** Requested by `technician`/`admin` (`POST /api/machines/{id}/unattended/request`) and approved—with editable Start/End controls bounded by `max_user_window_hours`—by the interactive endpoint user.

### Dual-Layer Anti-Self-Approval Enforcement

- **Console Layer (`internal/console/unattended.go`):**
  - **Gate 1 (Request Time):** Rejects with `409 Conflict` (`ERR_ACTIVE_SESSION_EXISTS`) if the machine has any session in `requested`/`awaiting_consent`/`active` state, an active relay route, or a session that ended within `post_session_cooldown_seconds` (default `30s`).
  - **Attended Conflict Guard:** Starting an attended session immediately cancels any `pending_user_approval` prompt on that machine (`CANCEL_UNATTENDED_APPROVAL`) and marks the grant `blocked_conflict`.
  - **Gate 2 (Approval Result):** Re-queries SQLite for any session overlapping `[requested_at - post_session_cooldown_seconds, NOW()]`. Any overlap rejects the grant (`blocked_conflict`) and emits `UNATTENDED_SELF_APPROVAL_BLOCKED`.
  - **Expiry Enforcement:** Clamps `sessions.expires_at` to `approved_end` and runs a 5-second reaper terminating expired unattended sessions (`end_reason = "window_expired"`).
- **Endpoint Agent Layer (`internal/agent/client.go`):**
  - **Pre-Display Gate:** Verifies under mutex that no active/starting session exists, `tailremote.exe` is not running, no UDP relay is active, and cooldown has elapsed before spawning `--ui-unattended`.
  - **Live Lockout & Watchdog:** Blocks `START_SESSION` while the approval popup is open and polls every 500ms to abort the popup if `tailremote.exe` appears externally.
  - **Atomic Confirm Gate:** Re-verifies all Pre-Display checks under mutex before sending `UNATTENDED_APPROVAL_RESULT { granted: true }`.

### Hybrid Lock/Logon Screen Access & Approving-User Guard

When an endpoint locks or sits at the Windows logon screen during an approved unattended maintenance window, operators can reach the desktop safely without granting access to another signed-in user's session or persisting user passwords:

- **Approving-User Session Guard (Console + Endpoint Agent):** Both `UnattendedManager.AuthorizeUnattendedStart` ([unattended.go](file:///c:/git/tier2-support/internal/console/unattended.go)) and `Agent.handleStartSession` ([client.go](file:///c:/git/tier2-support/internal/agent/client.go)) permit a grant-backed unattended session only if the console is at the logon screen (`no_user`) or the active/locked/disconnected user matches `approved_by_user`. If a different user is signed in, Console rejects the start request with `409 Conflict` (`ERR_DIFFERENT_USER_LOGGED_IN`) + `UNATTENDED_SESSION_BLOCKED_USER_MISMATCH` audit, and the agent refuses launch with `different_user_logged_in`.
- **Ctrl+Alt+Del (`SendSAS`) Relay (`POST /api/sessions/{id}/sas`):** Active viewer operators can dispatch a Secure Attention Sequence over `T2UA` (`send_sas`) to the `LocalSystem` agent, which calls `sas.dll!SendSAS(0)` (requires `SoftwareSASGeneration >= 1`) and records a `SESSION_SAS_SENT` audit entry.
- **`LogonUI.exe` PAM Sign-In:** During active unattended sessions, `POST /api/sessions/{id}/uac/type` sets `allow_logon_ui = true` on `T2UA` `type` requests so admins can inject their PAM credentials at `WinSta0\Winlogon` (`LogonUI.exe`) as well as on UAC prompts (`consent.exe` / `CredentialUIBroker.exe`).
- **Policy-Gated Optional User Unlock Password (`allow_unattended_user_unlock`):** Disabled by default (`false` in `Global Default`; configurable globally or per group in [governance.go](file:///c:/git/tier2-support/internal/console/governance.go)). When enabled, the `--ui-unattended` dialog offers an optional masked password field validated locally against Windows `LogonUserW` (max 3 attempts before disabling input). The password is sent once over mTLS, held **RAM-only** in `grantUnlockVault` inside `tier2-console` (never persisted to SQLite, disk, audit logs, or browser responses), injected strictly into `LogonUI.exe` on `WinSta0\Winlogon` (`logon_ui_only = true`, never `consent.exe`) via `POST /api/sessions/{id}/unlock-user` (`UNATTENDED_USER_UNLOCK_INJECTED` audit), and scrubbed with `clear()` on expiry, revoke, Stop & Purge, client Disconnect, Emergency Kill-Switch, or Console restart.

## Emergency Kill-Switch

The Emergency Kill-Switch provides a single fleet-wide circuit breaker to immediately halt all remote support activity during a suspected compromise or incident containment event.

- **Trigger & Authorization:** `POST /api/emergency/kill-all` (`admin`-only; accessible in the Console topbar via the **Emergency Kill-Switch** confirmation modal). Accepts an optional `{ "reason": "..." }` JSON body (defaulting to `"emergency_kill_switch"`).

### Console-Side Containment (`handlers.go`, `relay.go`, `terminal.go`, `uac.go`, `pam.go`)

1. **Managed Terminals (`TerminalManager.CloseAll`):** Terminates every active or pending managed shell WebSocket and its underlying `T2TR` `yamux` stream.
2. **PAM, UAC & Unlock Vault Purge (`uacLeases.ReleaseAll`, `pam.ClearAllCaches`, `unattended.ClearAllUnlockCredentials`):** Releases all held OpenBao UAC leases and wipes every operator's cached manual PAM credential plus every in-memory unattended user unlock credential from RAM.
3. **Relay & Streams (`Relay.PurgeAll`):** Zeros out in-memory UDP relay HMAC keys and ephemeral TailRemote tokens, clears all relay routing tables, and closes every active tunneled HTTP/WebSocket stream.
4. **Fleet Broadcast:** Broadcasts `EMERGENCY_KILL` over `yamux` Stream 1 to every currently connected endpoint agent.
5. **Database Purge:** Marks all `requested`, `awaiting_consent`, and `active` sessions as `killed` and wipes `ephemeral_token` and `relay_hmac_key` from SQLite.
6. **Pending Grants:** Revokes all `pending_user_approval` unattended maintenance-window requests.
7. **Audit & Alerting:** Appends a hash-chained `EMERGENCY_KILL` audit entry (forwarded to SIEM at high severity via [siem.go](file:///c:/git/tier2-support/internal/console/siem.go) and counted as a 24h alarm on the Overview dashboard via [stats.go](file:///c:/git/tier2-support/internal/console/stats.go)) and broadcasts `EMERGENCY_KILL` over `/ws/ui` so all connected Console operators see an immediate alert toast.

### Endpoint Agent-Side Containment (`internal/agent/client.go`)

Upon receiving `EMERGENCY_KILL`, every connected endpoint agent immediately:

1. Cancels any open unattended maintenance-window approval dialog.
2. Terminates all active managed terminal shells (`killAllTerminals()`), closing their Windows Job Objects to kill child process trees.
3. Terminates all running Elevated GUI Apps (`killAllElevatedApps()`), closing their Windows Job Objects and killing parent and descendant child process trees.
4. Cancels and scrubs any staged Secure-Desktop UAC credential (`cancelStagedUAC()`).
5. Stops any active TailRemote session, tears down the local UDP relay, rotates the local TailRemote ephemeral token, closes the active-session desktop banner, and force-kills any remaining `tailremote.exe` processes.

### What Remains Intact (By Design)

- Endpoint agents keep their outbound mTLS + `yamux` control connection open so administrators can continue inspecting live logs, checking device posture, or revoking individual endpoints.
- Already-approved future unattended grants and existing device enrollment approvals remain intact unless explicitly revoked via `POST /api/unattended/grants/{grant_id}/revoke` or `POST /api/machines/{id}/revoke`.

## PAM, Elevated GUI Apps & Secure-Desktop UAC Injection

Tier2 Support supports replacing legacy `NT AUTHORITY\SYSTEM` execution with individual per-operator Tier2 Admin accounts (`[pam]`):

- **OpenBao LDAP Secrets Engine (`openbao`):** Console authenticates to OpenBao over HTTPS (`TIER2_PAM_OPENBAO_URL`, optional custom CA + namespace) via AppRole or token, fetches `ldap/static-cred/{role}` passwords ephemeral in RAM, and tracks active sessions/leases per Tier2 role with ref-counted cooldown rotation so concurrent sessions across multiple PCs never break each other.
- **Manual PAM Mode (`manual`):** Operators supply their Tier2 admin password per request (with optional `lock_username` derived from their authenticated identity and optional TTL-bounded RAM-only caching). Passwords are zeroed immediately after validation/transmission and never stored in SQLite, audit logs, SIEM events, or URL query strings.
- **Elevated Terminal & File Transfer Isolation:** Windows endpoints call `LogonUserW` (`LOGON32_LOGON_INTERACTIVE` with `LOGON32_LOGON_NEW_CREDENTIALS` fallback) + `TokenLinkedToken` split-token elevation to run ConPTY shells (`T2TR`) and `--file-worker` child processes (`T2FS`) strictly under the operator's Tier2 Admin identity and ACLs.
- **Elevated GUI App Launcher (`T2EA`):** Spawns curated admin tools or validated local-drive executables on `WinSta0\Default` under the Tier2 Admin token using temporary desktop/window-station SID ACE grants (`--grant-desktop-sid`) and kill-on-close Job Objects automatically reaped on screen lock, logoff, TTL expiry, or `EMERGENCY_KILL`.
- **Secure-Desktop UAC Injection (`T2UA` + `Tier2CredProvider.dll`):** When a local `consent.exe` UAC prompt still appears on Secure Desktop, admins can stage a single-use credential with a `10..60s` TTL. The endpoint exposes `\\.\pipe\Tier2SupportUACBroker` with `D:P(A;;GA;;;SY)` (`SYSTEM`-only DACL), `PIPE_REJECT_REMOTE_CLIENTS`, and caller image verification (`consent.exe` / `LogonUI.exe`), delivering UTF-16LE credentials once over `T2CP` before immediately scrubbing memory and releasing any held OpenBao lease.

## Endpoint Windows Firewall Enforcement

To guarantee zero inbound attack surface on managed endpoints ([deployment.md](file:///c:/git/tier2-support/docs/deployment.md#windows-endpoint-firewall-rules-inbound--outbound)):

- **Inbound Block Rule (`Tier2Support-Block-TailRemote-Inbound`):** Installed by [deploy-endpoint.ps1](file:///c:/git/tier2-support/scripts/deploy-endpoint.ps1) and continuously verified/repaired by `EnsureInboundFirewallBlockRule` ([integrity_windows.go](file:///c:/git/tier2-support/internal/agent/integrity_windows.go), [firewall_rule.go](file:///c:/git/tier2-support/internal/agent/firewall_rule.go)) at agent startup, before/after every session, and on every 15-second integrity watchdog tick. It blocks all inbound TCP/UDP/IPv4/IPv6 traffic across Domain, Private, and Public profiles for `tailremote.exe` (including its `0.0.0.0:7444` listener and WebRTC UDP sockets) and removes any self-created `TailRemote (TCP)` / `TailRemote (UDP)` inbound Allow rules.
- **Local + GPO Verification & Containment:** Checks both local (`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`) and GPO (`SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules`) registry stores. If `tailremote.exe` binds a non-loopback port without a verified all-profile inbound Block rule (and repair fails), the watchdog kills the process and reports `ROGUE_NON_LOOPBACK_LISTENER`.
- **Outbound Traffic:** The agent and installer create **no outbound firewall rules**. All external communication originates outbound from `tier2-agent.exe` (`TCP 443` + `UDP 3478` to `tier2-console`), while `tailremote.exe` communicates exclusively over `127.0.0.1` loopback via `tier2-agent.exe`.

## Tamper-Evident Audit Chain

Each row in `audit_logs` computes:

```text
entry_hash = SHA-256(json(["v2", id, timestamp, actor_id, actor_role, action, machine_id, ticket_ref, metadata_json, prev_hash]))
```

- Writes execute sequentially inside a mutex-serialized SQLite transaction, starting from a 64-zero genesis hash.
- SQLite `BEFORE DELETE` (`trg_audit_logs_no_delete`) and `BEFORE UPDATE` (`trg_audit_logs_no_update`) triggers enforce append-only immutability on `audit_logs`, permitting only the initial `'' -> entry_hash` finalization inside `AppendAudit`.
- `StartAuditAnchorWorker` periodically ships synthetic `AUDIT_CHAIN_ANCHOR` checkpoints (containing `head_id`, `head_hash`, and `verified_rows`) to the configured external SIEM without mutating `audit_logs`.
- `SIEMForwarder` counts delivered, failed, and queue-dropped events, logs warnings on delivery errors/drops, treats non-2xx webhook responses as failures, and surfaces health status (`ok`, `warn`, `error`) in `GET /api/diagnostics`.
- `GET /api/audit/verify` (`admin` / `auditor`) recomputes every row's link and digest, reporting `{ "valid": true, "verified_rows": N }` or the first broken row ID.

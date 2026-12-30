# API & Wire Protocol Reference

All Console HTTP handlers are wired in [handlers.go](file:///c:/git/tier2-support/internal/console/handlers.go) with security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security` over TLS).

## Authentication Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/auth/providers` | Public | Returns enabled providers (`oidc_enabled`, `ad_enabled`, `require_totp_stepup`). |
| `GET` | `/auth/me` | Session cookie | Returns the authenticated `Identity` (`subject`, `name`, `role`, `provider`, `expires_at`). |
| `POST` | `/auth/logout` | Optional cookie | Deletes the DB session, logs `AUTH_LOGOUT`, and clears the `tier2_session` cookie. |
| `GET` | `/auth/oidc/login` | Public | Initiates OIDC Authorization Code + PKCE (`S256`) redirect. |
| `GET` | `/auth/oidc/callback` | Public | Validates `state`/`nonce`/ID token/`amr` MFA claim, resolves RBAC, issues session cookie. |
| `POST` | `/auth/ad/login` | Public | Authenticates `{ username, password, totp_code? }` via LDAPS; with default `allow_self_enroll_totp = false`, returns `403 ERR_TOTP_ENROLLMENT_REQUIRED` until an admin provisions enrollment via `POST /api/access/totp/{username}/enroll`; otherwise returns `401 TOTP_ENROLL_REQUIRED` (`enrollment_uri`) or `401 TOTP_REQUIRED`. |
| `POST` | `/api/access/totp/{username}/enroll` | `admin` | Provisions or resets an unconfirmed encrypted TOTP secret for `username` and returns its `otpauth://` URI. |

## Agent mTLS & Enrollment Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/enrollment-tokens` | `admin` session cookie | Lists enrollment token metadata (`token_hash`, `created_by`, `created_at`, `expires_at`, `used_at`, `revoked_at`, `machine_id`, `status`; never plaintext tokens). |
| `POST` | `/api/enrollment-tokens` | `admin` session cookie | Mints a 256-bit single-use enrollment token with optional `{ ttl_minutes? }` (`5..43200`, default `1440` / 24h), returns `{ enrollment_token, token_hash, expires_at }`, stores only its SHA-256 hash in `enrollment_tokens`, and logs `ENROLLMENT_TOKEN_CREATED`. |
| `DELETE` | `/api/enrollment-tokens/{hash}` | `admin` session cookie | Revokes an unused enrollment token by 64-char lowercase hex SHA-256 hash and logs `ENROLLMENT_TOKEN_REVOKED`. |
| `POST` | `/api/enroll` | `X-Enrollment-Key` header | Validates single-use/static enrollment token and CSR (`{ hardware_uuid, hostname, lan_ip?, os_version?, csr_pem }`), signs X.509 client cert, returns `{ machine_id, client_cert_pem, fingerprint }`. |
| `GET` | `/ws/agent` | Agent mTLS cert | Verifies leaf cert SHA-256 fingerprint in `machines` and fails closed unless `approval_status == "approved"` (`403 ERR_DEVICE_PENDING_APPROVAL` / `ERR_DEVICE_REVOKED` / `ERR_DEVICE_NOT_APPROVED`), upgrades WebSocket to `yamux` session, and reads Stream 1 control frames. |
| `GET` | `/api/releases/{id}/binary` | Agent mTLS cert | Streams signed binary with `X-Checksum-Sha256` and `X-Signer-Thumbprint` headers. |

## Technician, Admin & Auditor REST/WS Endpoints

| Method | Path | Allowed Roles | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/ws/ui` | `admin`, `technician`, `auditor` | Streams role-filtered `SNAPSHOT` and real-time events (`MACHINE_UPDATED`, `SESSION_UPDATED`, `UNATTENDED_GRANT_UPDATED`, `UNATTENDED_POLICY_UPDATED`, `RELEASE_UPDATED`, `INTEGRITY_VIOLATION`, `EMERGENCY_KILL`). |
| `ANY` | `/viewer/{session_id}/*` | Session owner or `admin` | When `server.viewer_public_host` is configured, the main console host issues a single-use 30s `?t2v=` handoff redirect (`303`) to the isolated viewer origin, which sets a `tier2_viewer` cookie scoped strictly to `/viewer/{session_id}/` and rejects non-`/viewer/` paths (`403 ERR_VIEWER_HOST_ONLY`). Proxies HTTP/WebSocket traffic over `yamux` to `127.0.0.1:7444` with `form-action 'none'` CSP, `Sec-Fetch-Site` (`same-origin`/`none`) and `Origin` validation on all HTTP methods (including `GET`/`HEAD` and WebSocket upgrades), server-side `Cookie: tr_direct` / `Bearer` token injection (stripping `?token=` to avoid TailRemote's redirect loop), loopback `Origin`/`Referer` normalization, SDP Answer rewriting (`<public_udp_ip>:3478`), and root-relative HTML/JS/manifest/header rewriting under `/viewer/{session_id}/` ([Architecture](architecture.md#tailremote-root-relative-url-rewriting-viewer-relay)). |
| `GET` | `/api/machines` | All authenticated | Lists enrolled endpoints with live `connected` state. |
| `PUT` | `/api/machines/{id}/comments` | `admin`, `technician` | Updates persistent device comments (`{ comments }`, max 2000 chars), logs `MACHINE_COMMENTS_UPDATED`, and broadcasts `MACHINE_UPDATED`. |
| `GET` | `/api/sessions` | All authenticated | Lists active/pending sessions (`viewer_path` only; secrets omitted). |
| `POST` | `/api/machines/{id}/sessions/start` | `admin`, `technician` | Starts a session (`{ ticket_ref?, reason?, mode: "attended" \| "unattended" }`; at least one of `ticket_ref` or `reason` is required). Returns `202 Accepted`. Unattended requires `unattended_predefined = 1` or active approved grant (`expires_at` clamped to `approved_end`). |
| `POST` | `/api/machines/{id}/sessions/stop` | Session owner or `admin` | Closes UDP route and `yamux` streams, purges DB secrets, sends `STOP_SESSION`. |
| `PUT` | `/api/machines/{id}/unattended-policy` | `admin` | Updates `{ unattended_predefined, justification }` (`justification` required when enabling). |
| `POST` | `/api/machines/{id}/unattended/request` | `admin`, `technician` | Requests maintenance window (`{ ticket_ref?, reason?, proposed_start, proposed_end }`; at least one of `ticket_ref` or `reason` is required when `require_ticket_ref = true`). Returns `409 ERR_ACTIVE_SESSION_EXISTS` if a session or cooldown is active. |
| `POST` | `/api/unattended/grants/{grant_id}/revoke` | `admin` or requester | Revokes a pending or approved grant (`{ reason }`), cancels open dialog, and terminates linked unattended sessions. |
| `GET` | `/api/unattended/dashboard` | All authenticated | Returns `{ predefined_machines, grants, unattended_sessions, audit_logs }`. |
| `POST` | `/api/machines/{id}/update` | `admin`, `technician` | Dispatches `DEPLOY_UPDATE` for `{ release_id }`. |
| `GET` | `/api/releases` | `admin`, `technician` | Lists uploaded release artifacts. |
| `POST` | `/api/releases` | `admin` | Multipart upload (`component`, `version`, `channel`, `signer_thumbprint`, `is_target`, `binary`), computes SHA-256, logs `RELEASE_PUBLISHED`. |
| `POST` | `/api/releases/{id}/promote` | `admin` | Promotes release to `channel = 'stable'` and `is_target = 1`. |
| `POST` | `/api/emergency/kill-all` | `admin` | Accepts optional `{ reason? }` (defaults to `"emergency_kill_switch"`). Terminates all Managed Terminal sessions (`TerminalManager.CloseAll`), purges all TailRemote relay routes/streams & in-memory secrets (`Relay.PurgeAll`), broadcasts `EMERGENCY_KILL`, marks active/pending sessions `killed` and wipes DB tokens/keys, revokes `pending_user_approval` unattended grants, logs a high-severity `EMERGENCY_KILL` audit/SIEM event, broadcasts `EMERGENCY_KILL` to `/ws/ui`, and returns `{ killed, killed_sessions }`. See [Security & Compliance](security-compliance.md#emergency-kill-switch-rsmi). |
| `GET` | `/api/audit/logs` | `admin`, `auditor` | Lists audit rows. Without paging params returns a flat array (`[]AuditLogEntry`, up to 250, supporting `?unattended_only=true` and `?action=...`). With `?paged=true` (or any paging/sort/filter param: `page`, `page_size` (10–200), `sort_by=timestamp\|id\|actor\|action`, `sort_dir=asc\|desc`, `actor`, `action`, `q`, `from`, `to`, `unattended_only=true`) returns `{ items, total, page, page_size, total_pages, actions, actors }`. |
| `GET` | `/api/audit/verify` | `admin`, `auditor` | Verifies the SHA-256 hash chain across `audit_logs`. |
| `GET` | `/api/diagnostics` | `admin`, `auditor` | Returns Console TLS, Agent CA, relay, backup, authentication, PAM, and SIEM delivery health (`siem_delivered`, `siem_failed`, `siem_dropped`, `siem_last_error`, `siem_last_error_at`, `siem_last_anchor_at`). |
| `GET` | `/api/branding` | Public | Returns `{ effective, overrides, has_custom_logo, logo_version, defaults_by_language }` for Console UI & login screen. |
| `GET` | `/api/branding/logo` | Public | Serves the effective custom or default PNG/JPEG/WebP organization logo. |
| `PUT` | `/api/branding` | `admin` | Saves `{ organization_name?, console_title?, console_subtitle?, language?, logo_base64?, clear_logo?, texts? }` to SQLite, broadcasts `BRANDING_UPDATED`, and pushes `SYNC_BRANDING` to connected endpoints. |
| `DELETE` | `/api/branding` | `admin` | Clears GUI branding overrides back to `console.toml` / built-in defaults and syncs endpoints. |
| `GET` | `/api/pam/status` | Any authenticated | Returns current PAM provider mode (`openbao` \| `manual` \| `system`), resolved Tier2 account, `lock_username`, `cache_ttl_minutes`, and `cached` unlock state. |
| `POST` | `/api/pam/clear-cache` | Any authenticated | Wipes the caller's in-memory manual PAM password cache. |
| `POST` | `/api/machines/{id}/terminal/start` | `admin`, `technician` (elevated: `admin`) | Requires an active, consented, caller-owned support session (`409 ERR_ACTIVE_SESSION_REQUIRED`). Starts a Managed Terminal session over Yamux `T2TR`; accepts `{ privilege?, shell?, ticket_ref?, reason?, totp_code?, cols?, rows?, pam_domain?, pam_username?, pam_password? }` and returns `{ terminal_id, ws_path, pam_provider?, pam_account? }`. OIDC and AD admins both fail closed on step-up TOTP when `require_mfa` + `require_totp_stepup` are enabled. |
| `GET` (WS) | `/ws/terminal/{term_session_id}` | Creating operator session | Bidirectional WebSocket proxying interactive shell I/O and resize frames onto the agent's `T2TR` Yamux stream. |
| `POST` | `/api/machines/{id}/terminal/stop` | `admin` | Closes active Managed Terminal session(s) on the machine. |
| `POST` | `/api/machines/{id}/files/list` | `admin`, `technician` | Lists remote directory entries via `T2FS` (`--file-worker`); admin file transfer requires an active, consented, caller-owned support session (`409 ERR_ACTIVE_SESSION_REQUIRED`). JSON body `{ path?, pam_domain?, pam_username?, pam_password? }` keeps manual PAM credentials out of URLs. Legacy `GET` query form remains supported in `system` mode. |
| `POST` | `/api/machines/{id}/files/download` | `admin`, `technician` | Streams a remote file download via `T2FS` using a JSON body `{ path, pam_* }` (legacy `GET` supported in `system` mode). |
| `POST` | `/api/machines/{id}/files/upload` | `admin`, `technician` | Multipart upload (`path`, `file`, optional `pam_domain`/`pam_username`/`pam_password` form fields) to an endpoint over `T2FS`. |
| `GET` | `/api/elevated-apps/presets` | `admin`, `technician` | Lists built-in admin tool presets (`cmd`, `powershell`, `regedit`, `mmc`, `services`, `eventvwr`, `taskmgr`, `devmgmt`, `lusrmgr`). |
| `GET` | `/api/machines/{id}/apps` | `admin`, `technician` | Lists active elevated GUI processes launched via `T2EA` on the endpoint's interactive desktop. |
| `POST` | `/api/machines/{id}/apps/launch` | `admin` | Launches a preset or validated custom executable under the operator's Tier2 Admin token on `WinSta0\Default` (`T2EA`), requiring an active support session (`409 ERR_ACTIVE_SESSION_REQUIRED`), an unlocked desktop, justification, and optional TOTP/PAM credentials. |
| `POST` | `/api/machines/{id}/apps/stop` | `admin` | Terminates one or all elevated GUI Job Objects tracked by `T2EA` (`{ app_id?, reason? }`). |
| `GET` | `/api/machines/{id}/uac/status` | `admin`, `technician` | Reports whether `Tier2CredProvider.dll` is installed and whether a single-use UAC credential is currently staged (`{ provider_installed, staged, account?, actor?, ticket_ref?, expires_at?, ttl_remaining_seconds? }`). |
| `POST` | `/api/machines/{id}/uac/inject` | `admin` | Stages a single-use PAM credential (`openbao` lease held for TTL or `manual` password) into the agent's `T2UA` broker for Secure-Desktop UAC injection (`{ ttl_seconds?, ticket_ref, reason, totp_code?, pam_* }`). |
| `POST` | `/api/machines/{id}/uac/cancel` | `admin` | Cancels and memory-scrubs any staged UAC credential on the endpoint and releases held OpenBao leases. |
| `POST` | `/api/sessions/{id}/uac/type` | `admin` | Immediately types the session operator's PAM password (or `username_and_password`) into an active focused Windows `consent.exe` UAC prompt via `SendInput` (`KEYEVENTF_UNICODE`) in the active console session, holding OpenBao leases for 30s so password rotation does not fire before clicking Yes. |

## Agent Control Wire Protocol (`internal/protocol/messages.go`)

### Console -> Agent Commands
- `START_SESSION`: `{ session_id, session_mode, technician_id, technician_name, ticket_ref, reason?, relay_hmac_key, expires_at, idle_timeout_seconds, unattended_grant_id? }`
- `STOP_SESSION`: `{ session_id, reason }`
- `ROTATE_TOKEN`: `{ session_id }`
- `REQUEST_UNATTENDED_APPROVAL`: `{ grant_id, technician_name, ticket_ref, reason, proposed_start, proposed_end, max_window_hours, timeout_seconds }`
- `CANCEL_UNATTENDED_APPROVAL`: `{ grant_id, reason }`
- `DEPLOY_UPDATE`: `{ release_id, component, version, sha256, signer_thumbprint, download_path }`
- `EMERGENCY_KILL`: `{ reason }` — cancels open unattended approval dialogs, terminates all active managed terminal Job Objects (`killAllTerminals()`), stops TailRemote + local UDP relay, rotates ephemeral tokens, closes the desktop banner, and force-kills remaining `tailremote.exe` processes.
- `SYNC_BRANDING`: `{ organization_name?, language?, logo_base64?, has_custom_logo, texts? }`

### Agent -> Console Events
- `HEARTBEAT`: `{ machine_id, hostname, lan_ip, os_version, agent_version, tailremote_version, logged_in_user, session_state, tailremote_running, integrity_ok, active_session_id? }`
- `CONSENT_RESULT`: `{ session_id, granted, reason? }`
- `UNATTENDED_APPROVAL_RESULT`: `{ grant_id, granted, approved_by_user?, approved_start?, approved_end?, user_adjusted, reason? }`
- `SESSION_READY`: `{ session_id, ephemeral_token, tailrtc_port, ice_ufrag? }`
- `SESSION_STOPPED`: `{ session_id, reason }`
- `UPDATE_RESULT`: `{ release_id, component, version, status, error? }`
- `INTEGRITY_VIOLATION`: `{ code, details }`

### Yamux Sub-Stream & Broker Protocols
- `POST /api/machines/{id}/update`: `admin`-only release dispatch to an approved online endpoint.
- `T2TR` (`internal/agent/terminal_windows.go`): Managed Terminal stream carrying PAM credentials (mandatory for `elevated` on Windows), ConPTY dimensions, stdin/stdout frames, and resize events. Enforces an active consented session and closes child processes via kill-on-close Job Objects.
- `T2FS` (`internal/agent/files.go`): File Transfer stream requiring an active consented session on Windows (including PAM operations) and running inside an isolated `--file-worker` child process with reparse-point checks and atomic `FileRenameInfo` commits.
- `T2EA` (`internal/agent/apps_windows.go`): Elevated GUI App control stream spawning tools on `WinSta0\Default` with minimal GUI ACE grants strictly for the token's Logon SID (`--grant-desktop-sid`, revoked on exit via `--revoke-desktop-sid`) and kill-on-close Windows Job Objects.
- `T2UA` (`internal/agent/uac_protocol.go`): UAC Injection RPC (`stage`, `status`, `cancel`, `type`, `send_sas`) feeding the endpoint's single-instance `SYSTEM`-only Named Pipe broker (`\\.\pipe\Tier2SupportUACBroker`), consumed by `Tier2CredProvider.dll` over the `T2CP` binary UTF-16LE protocol with session-ID matching.
- `T2SP` (`internal/protocol/udp_frame.go`): HMAC-SHA256 UDP `:3478` media relay using `FrameTypeMedia (0x02)` for Agent -> Console and `FrameTypeMediaC2A (0x03)` for Console -> Agent.

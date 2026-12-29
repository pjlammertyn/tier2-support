# Architecture

**Tier2 Support** (`tier2-support`) is a self-hosted, multi-VLAN remote helpdesk orchestrator wrapping **TailRemote** (`tailremote.exe`) behind an authenticated Central Management Console (`tier2-console`) over two firewall ports: `TCP 443` and `UDP 3478`.

## System Overview

```mermaid
flowchart TB
    subgraph TechZone["Technician Workstation (Management VLAN)"]
        Browser["Lit + @lit-labs/signals UI (tier2-app)"]
        Viewer["Browser WebRTC Viewer (/viewer/{session_id}/)"]
    end

    subgraph ExternalServices["Identity, Directory & External Audit"]
        OIDC["OIDC Provider + MFA (Entra ID / Keycloak / ADFS)"]
        AD["Active Directory (LDAPS :636)"]
        SIEM["External SIEM (RFC 5424 Syslog-TLS / Webhook)"]
    end

    subgraph ConsoleZone["Central Management Console (tier2-console — Rootless Podman)"]
        API["HTTPS / WSS Server (TCP 443)"]
        Relay["HTTP + SDP Rewriter & Single-Port UDP 3478 Relay"]
        DB[("SQLite WAL (tier2.db)")]
        Repo["Signed Artifact Store"]
    end

    subgraph EndpointZone["Managed Windows Endpoint (Zero Inbound Ports)"]
        subgraph Session0["Windows Session 0 (NT AUTHORITY\\SYSTEM)"]
            AgentSvc["Tier2SupportAgent (tier2-agent.exe + Embedded tailremote.exe)"]
            Bridge["Session 0 -> Desktop Bridge (WTSQueryUserToken + CreateProcessAsUser)"]
            UnlockSvc["TailRemote Remote Unlock Service"]
        end

        subgraph UserSession["Interactive User Desktop (WinSta0\\Default)"]
            Consent["Consent / Unattended Window Dialog & Active Banner"]
            TailRemote["tailremote.exe (Loopback 127.0.0.1:7444)"]
        end
    end

    Browser <-->|"1a. OIDC + MFA"| OIDC
    API <-->|"1b. LDAPS Bind & Nested Groups"| AD
    Browser <-->|"2. HTTPS REST & WSS (TCP 443)"| API
    API <-->|"State & SHA-256 Hash Chain"| DB
    API <-->|"Verified Binaries"| Repo
    API -->|"Async Audit Stream"| SIEM

    AgentSvc <-->|"3a. Outbound mTLS + yamux (TCP 443)"| API
    AgentSvc <-->|"3b. Outbound T2SP Framed UDP (UDP 3478)"| Relay

    AgentSvc -->|"4. Spawn in Console Session"| Bridge
    Bridge -->|"5a. Consent / Banner"| Consent
    Bridge -->|"5b. Rotate Token & Start Loopback"| TailRemote
    UnlockSvc -.->|"UAC & Lock Screen Input"| TailRemote

    Viewer <-->|"6a. HTTPS /viewer/{id}/* (Token Injected)"| Relay
    Viewer <-->|"6b. E2E DTLS-SRTP (UDP 3478)"| Relay
    Relay --- API
    AgentSvc <-->|"7. Loopback HTTP :7444 & UDP TailRTC"| TailRemote
```

## Inter-VLAN 2-Port Firewall Matrix

Endpoints initiate every control, HTTP tunnel, binary download, and media flow outbound to `tier2-console`. `tier2-console` multiplexes concurrent WebRTC media sessions across a single `UDP 3478` socket.

| Rule | Source | Destination | Protocol & Ports | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Endpoint VLANs** | **Console IP** | `TCP 443`, `UDP 3478` outbound | Outbound mTLS + `yamux` (`TCP 443`) and HMAC-framed `T2SP` WebRTC media (`UDP 3478`) |
| **2** | **Technician VLAN** | **Console IP** | `TCP 443`, `UDP 3478` outbound | Dashboard UI, OIDC/AD auth, `/viewer/{id}/*` (`TCP 443`), and browser DTLS-SRTP media (`UDP 3478`) |
| **3** | **Technician VLAN** | **Endpoint VLANs** | **Blocked** | Direct technician-to-endpoint connections are prohibited |
| **4** | **Any Source** | **Endpoint VLANs** | **Blocked (Zero Inbound)** | Windows endpoints expose zero inbound firewall ports for Tier2 Support or TailRemote |

> **Firewall Note:** Disable STUN/TURN Application Layer Gateways (ALG) on `UDP 3478` for the Console IP so framed `T2SP` agent packets are not altered or dropped.

## Core Components

### 1. Central Management Console (`cmd/tier2-console`, `internal/console`)
- **HTTP/TLS + mTLS Multiplexer (`cmd/tier2-console/main.go`, `internal/console/handlers.go`):** Serves technician browser traffic, OIDC/AD auth, `/ws/ui`, `/viewer/{session_id}/*`, and agent mTLS endpoints (`/ws/agent`, `/api/releases/{id}/binary`) over a single TLS 1.3 listener (`ClientAuth: tls.VerifyClientCertIfGiven`), plus `/api/enroll` for CSR signing.
- **Relay Engine (`internal/console/relay.go`):**
  - Proxies `/viewer/{session_id}/*` over an agent `yamux` stream to `127.0.0.1:7444`, strips any client-supplied `token` query parameter (except explicit download tokens on `/api/files/download`), injects the server-only `ephemeral_token` via `Cookie: tr_direct=<ephemeral_token>` and `Authorization: Bearer`, and normalizes `Origin`/`Referer`/forwarded headers for loopback.
  - Rewrites TailRemote's root-relative HTML, manifest, runtime JS (`fetch` / `XHR` / `WebSocket` / `history`), `Location`, and `Set-Cookie` paths under `/viewer/{session_id}/` (see [TailRemote Root-Relative URL Rewriting](#tailremote-root-relative-url-rewriting-viewer-relay)).
  - Rewrites WebRTC SDP Answer candidates and `c=IN IP4` lines to `<public_udp_ip>:3478` (stripping TCP candidates) and extracts `a=ice-ufrag:`.
  - Demultiplexes `UDP 3478` between signed agent `T2SP` frames (`0x54325350`) and browser STUN Binding (`USERNAME = "<tailrtc_ufrag>:<browser_ufrag>"`) / DTLS-SRTP packets.
- **Agent & UI Hub (`internal/console/hub.go`):** Tracks connected mTLS+`yamux` agents, routes Stream 1 JSON envelopes, and streams role-filtered `SNAPSHOT` and delta events to `/ws/ui` without ever serializing `ephemeral_token` or `relay_hmac_key`.
- **SQLite WAL Store (`internal/console/db.go`):** Pure-Go `modernc.org/sqlite` database storing `machines`, `unattended_grants`, `sessions`, `releases`, `audit_logs`, `enrollment_tokens`, `user_totp`, and `user_sessions`, plus AES-256-GCM encrypted `VACUUM INTO` online backups.
- **Unattended Governance (`internal/console/unattended.go`):** Manages predefined unattended clients, maintenance-window grant requests, dual-layer anti-self-approval validation, Approving-User Session Guard enforcement, a 5-second background expiry reaper, and a strictly RAM-only temporary user unlock vault (`grantUnlockVault`, never persisted to SQLite).
- **Viewer Capabilities, SAS & UAC Type Injection (`internal/console/uac.go`, `internal/console/relay.go`):** Serves `/api/sessions/{id}/viewer-caps`, `/api/sessions/{id}/sas` (`Ctrl+Alt+Del` via `T2UA`), `/api/sessions/{id}/unlock-user` (`LogonUIOnly: true`), and `/api/sessions/{id}/uac/type` (`AllowLogonUI` enabled on unattended sessions), surfaced in the viewer's top-right toolbar.

### 2. Windows Endpoint Service Agent (`cmd/tier2-agent`, `internal/agent`)
- **Service Lifecycle (`internal/agent/service_windows.go`):** Runs in Session 0 (`LocalSystem`) as `Tier2SupportAgent`, handles `Stop`/`Shutdown`/`SessionChange` (`WTS_SESSION_LOCK` / `WTS_SESSION_LOGOFF` terminates active attended sessions), and rolls back failed `tier2-agent.exe` updates to `.exe.old` if mTLS fails within 60 seconds.
- **Embedded TailRemote (`cmd/tier2-agent/embedded_tailremote.go`):** Embeds `cmd/tier2-agent/assets/` at compile time and atomically extracts + verifies `tailremote.exe` (SHA-256 + `WinVerifyTrust` Authenticode) and registers the `Remote Unlock` service.
- **Session 0 -> Desktop Bridge (`internal/agent/session_exec_windows.go`):** Enforces the Binary Integrity Gate, then spawns processes into `WinSta0\Default` via `WTSGetActiveConsoleSessionId` -> `WTSQueryUserToken` -> `DuplicateTokenEx` -> `CreateEnvironmentBlock` -> `CreateProcessAsUser` (never via `cmd.exe` or `powershell.exe`). Attended sessions and unlocked unattended sessions strictly run `tailremote.exe` inside the logged-in user's context for least privilege; when an **unattended** session runs while the endpoint is locked or nobody is logged in, the agent falls back to a session-scoped `NT AUTHORITY\SYSTEM` primary token pinned via `SetTokenInformation(TokenSessionId)` to the active console session while still enforcing the Binary Integrity Gate, `127.0.0.1:7444` loopback-only binding, and immediate process teardown on session end.
- **Native Desktop UI (`internal/agent/consent_windows.go`):** Invokes `--ui-consent`, `--ui-unattended` (with editable `SysDateTimePick32` Start/End controls and, when policy enables `allow_unattended_user_unlock`, an optional masked unlock password box validated via `LogonUserW`), and `--ui-banner` in `WinSta0\Default`.
- **Software SAS & Winlogon Keystroke Worker (`internal/agent/uac_windows.go`, `uac_protocol.go`):** Handles `T2UA` `send_sas` via `sas.dll!SendSAS(0)` and `--uac-type` injection into `consent.exe` / `CredentialUIBroker.exe` or `LogonUI.exe` on `WinSta0\Winlogon` (with strict `LogonUIOnly` enforcement for temporary user unlock credentials).
- **Loopback Relay & Watchdog (`internal/agent/relay_client.go`, `tailremote.go`, `integrity_windows.go`):** Splices `yamux` streams exclusively to `127.0.0.1:7444`, keeps outbound `UDP 3478` registration alive every 15 seconds, and verifies every 15 seconds that `tailremote.exe` is neither running without an active session nor listening on a non-loopback address.

### 3. Frontend Dashboard (`web/`)
- Built with **Lit v3**, **`@lit-labs/signals`**, TypeScript, and Vite; compiled assets in `web/dist` are embedded into `tier2-console` via `internal/console/embed.go`.
- Separates **Fleet (Attended Support)** (`<machine-grid>`, `<machine-card>`, `<session-drawer>`), the dedicated **Unattended Support Dashboard** (`<unattended-dashboard>`, `<unattended-request-modal>`), **Audit Log** (`<audit-log-table>`), and **Releases** (`<release-drawer>`).

## TailRemote Root-Relative URL Rewriting (Viewer Relay)

### Why Rewriting Is Needed

TailRemote's embedded web viewer runs locally on `127.0.0.1:7444` and assumes it owns the HTTP origin root (`/`). Its HTML, Web App Manifest, HTTP responses, and client-side JavaScript emit root-relative paths and origin-rooted requests such as:

- HTML asset attributes: `<script src="/app.js">`, `<link rel="manifest" href="/viewer.webmanifest">`
- Manifest metadata: `id`, `start_url`, `scope`, and `icons[].src`
- Runtime browser APIs: `fetch("/offer")`, `XMLHttpRequest.open(..., "/api/...")`, `new WebSocket("/ws/...")` (or `ws(s)://<origin>/...`), and `history.pushState` / `history.replaceState`
- HTTP headers: `Location: /...` redirects and `Set-Cookie: ...; Path=/`

Because `tier2-console` hosts its own dashboard at `/` and multiplexes concurrent support sessions under `/viewer/{session_id}/`, unrewritten root-relative requests would hit the Console root (resulting in `404` responses on `/app.js`, malformed manifest syntax errors, and a black viewer screen) or leak cookies across sessions.

### How `Relay.ServeViewer` Circumvents It

`Relay.ServeViewer` ([internal/console/relay.go](../internal/console/relay.go)) transparently re-scopes all traffic between `/viewer/{session_id}/` and `127.0.0.1:7444`:

| Layer | Mechanism | Behavior |
| :--- | :--- | :--- |
| **Canonical Base Path** | Trailing-slash redirect | `GET /viewer/{session_id}` responds with `307 Temporary Redirect` to `/viewer/{session_id}/` (stripping any client-supplied `token` query param) so relative URL resolution always anchors under `/viewer/{session_id}/`. |
| **Upstream Request Normalization** | Path stripping, auth cookie & loopback headers | Strips the `/viewer/{session_id}` prefix to `subPath` (`/` for root), strips `?token=` from regular requests (which would otherwise trigger TailRemote's redirect loop to remove `?token=`, while preserving explicit download tokens on `/api/files/download`), injects `Cookie: tr_direct=<ephemeral_token>` + `Authorization: Bearer <ephemeral_token>`, strips `tier2_session` and client `tr_direct` cookies, removes `X-Forwarded-*` / `Forwarded` / `Tailscale-Funnel-Request` headers, normalizes `Origin`/`Referer` to `http://127.0.0.1:7444`, sets `Accept-Encoding: identity` so upstream bodies arrive uncompressed for rewriting, and sets `Connection: close` on non-`Upgrade` requests. |
| **HTML Attributes** | `rewriteViewerHTML` / `prefixViewerPath` | Rewrites root-relative `href`, `src`, and `action` attributes (`"/..."`, `'...'`) to `"/viewer/{session_id}/..."`, ignoring protocol-relative (`//...`) and already-prefixed paths. |
| **Runtime JS Shim** | Inline `<script>` injected in `<head>` | Injects an early bootstrap script immediately after `<head>` (before TailRemote scripts execute) that wraps `window.fetch`, `XMLHttpRequest.prototype.open`, `window.WebSocket` (covering both `/...` and `ws(s)://<origin>/...`), `history.replaceState`, and `history.pushState` to prefix root-relative and origin-rooted paths with `/viewer/{session_id}`. |
| **Web App Manifest** | `rewriteViewerManifest` | On `manifest+json` responses or `/viewer.webmanifest`, parses JSON and prefixes `id`, `start_url`, `scope`, and each `icons[].src` entry via `prefixViewerPath`. |
| **HTTP Response Headers** | `rewriteViewerLocation` & `rewriteViewerSetCookie` | Rewrites root-relative `Location` headers to `/viewer/{session_id}/...`, strips upstream `Set-Cookie` for `tr_direct` so `ephemeral_token` never leaks to the browser, removes `Path=` / `Domain=` on other `Set-Cookie` headers, and pins `Path=/viewer/{session_id}/`. |
| **WebSocket & Dev Proxy** | Stream hijack & Vite proxy | `101 Switching Protocols` responses are hijacked and spliced bidirectionally over the `yamux` stream. During local Vite development (`web/vite.config.ts`), `/viewer` is proxied with `ws: true` directly to `tier2-console` so the same rewriting path runs seamlessly. |

Behavior is covered by `TestViewerTokenInjection` and `TestViewerHTMLManifestAndHeaderRewriting` in `internal/console/relay_test.go`.

## Wire Protocol (`internal/protocol/`)

- **Control Channel (`yamux` Stream 1, `internal/protocol/messages.go`):** 4-byte big-endian length header (max 4 MiB) + JSON `Envelope { type, request_id, timestamp, payload }`.
- **UDP 3478 Media Framing (`internal/protocol/udp_frame.go`):**

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 4 bytes | `Magic` | `0x54325350` (`T2SP`) |
| `4` | 1 byte | `Version` | `0x01` |
| `5` | 1 byte | `Type` | `0x01` (`Register`: 8-byte UTC UnixNano timestamp, ±60s replay window) / `0x02` (`Media`: DTLS-SRTP/STUN payload) |
| `6` | 16 bytes | `SessionUUID` | Raw 16-byte session UUID |
| `22` | 32 bytes | `HMAC` | `HMAC-SHA256(key, header[0:22] \|\| payload)` |
| `54` | Variable | `Payload` | Registration timestamp or WebRTC datagram |

## End-to-End Sequence Flows

### Relayed Attended Support Session

```mermaid
sequenceDiagram
    actor Tech as Technician Browser
    participant Console as tier2-console
    participant Agent as Tier2SupportAgent (Session 0)
    participant Desktop as User Desktop & tailremote.exe

    Tech->>Console: POST /api/machines/{id}/sessions/start (ticket_ref, mode=attended)
    Console-->>Tech: 202 Accepted {session}
    Console->>Agent: yamux[1]: START_SESSION {relay_hmac_key}
    Agent->>Agent: Verify tailremote.exe SHA-256 & Authenticode
    Agent->>Desktop: CreateProcessAsUser -> Consent Dialog (45s)
    Desktop-->>Agent: Approve
    Agent->>Console: yamux[1]: CONSENT_RESULT {granted: true}
    Agent->>Desktop: Show Banner + tailremote direct on / rotate-token / start
    Agent->>Console: yamux[1]: SESSION_READY {ephemeral_token, tailrtc_port}
    Agent->>Console: UDP :3478 T2SP Register Frame (HMAC)
    Console-->>Tech: WS: SESSION_UPDATED {viewer_path: /viewer/{id}/}
    Tech->>Console: GET /viewer/{id}/ & POST /viewer/{id}/offer
    Console->>Desktop: yamux HTTP + Injected Token -> 127.0.0.1:7444
    Console-->>Tech: Rewritten SDP Answer (<public_udp_ip>:3478)
    Tech<-->>Console: E2E DTLS-SRTP Media (UDP 3478)
    Console<-->>Agent: T2SP Framed UDP Media (UDP 3478)
    Agent<-->>Desktop: Loopback UDP (127.0.0.1:<tailrtc_port>)
    Tech->>Console: POST /api/machines/{id}/sessions/stop
    Console->>Console: Close UDP Route, Close Streams & Purge Secrets
    Console->>Agent: yamux[1]: STOP_SESSION
    Agent->>Desktop: tailremote stop + rotate-token + Hide Banner
    Agent->>Console: yamux[1]: SESSION_STOPPED
```

### Verified Binary Rollout

```mermaid
sequenceDiagram
    actor Admin as Admin UI
    participant Console as tier2-console
    participant Agent as Tier2SupportAgent (Session 0)

    Admin->>Console: POST /api/releases (Upload signed binary)
    Admin->>Console: POST /api/releases/{id}/promote (is_target=1)
    Agent->>Console: yamux[1]: HEARTBEAT (older version)
    Console->>Agent: yamux[1]: DEPLOY_UPDATE {sha256, signer_thumbprint}
    Agent->>Console: GET /api/releases/{id}/binary (mTLS)
    Agent->>Agent: Verify SHA-256 & Authenticode Thumbprint
    Agent->>Agent: Atomic Swap (.exe.old -> .exe) & Non-Zero Exit (SCM 2s restart)
    Agent->>Console: Reconnect mTLS + Delete .exe.old
```

### Unattended Maintenance Window & Anti-Self-Approval

```mermaid
sequenceDiagram
    actor Tech as Technician Browser
    participant Console as tier2-console
    participant Agent as Tier2SupportAgent (Session 0)
    participant User as Client User Desktop

    Tech->>Console: POST /api/machines/{id}/unattended/request
    Console->>Console: Gate 1: Verify 0 active sessions & cooldown elapsed
    alt Active session or cooldown
        Console-->>Tech: 409 Conflict (ERR_ACTIVE_SESSION_EXISTS)
    else Endpoint idle
        Console->>Agent: yamux[1]: REQUEST_UNATTENDED_APPROVAL
        Agent->>Agent: Local Pre-Display Gate (no session, no tailremote.exe, cooldown elapsed)
        Agent->>User: Show Editable Maintenance Window Dialog
        User-->>Agent: Adjust window (optional) & Click Approve
        Agent->>Agent: Atomic Confirm Gate (re-verify no session / tailremote.exe)
        Agent->>Console: yamux[1]: UNATTENDED_APPROVAL_RESULT {granted: true, approved_start, approved_end}
        Console->>Console: Gate 2: Re-verify 0 overlapping sessions in [requested_at - cooldown, NOW()]
        Console-->>Tech: WS: UNATTENDED_GRANT_UPDATED
    end
```

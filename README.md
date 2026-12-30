# Tier2 Support (`tier2-support`)

**A security-focused, self-hosted remote helpdesk console and relay for [TailRemote](https://github.com/LewisOrton/tailremote) — built like [CortenDesk](https://github.com/marcpope/cortendesk), hardened for multi-VLAN enterprise networks and aligned with CyFun® 2025.**

[Website (GitHub Pages)](https://pjlammertyn.github.io/tier2-support/) · [Architecture](docs/architecture.md) · [Security & CyFun® 2025](docs/security-compliance.md) · [API Reference](docs/api-reference.md) · [Deployment](docs/deployment.md)

<img width="100%" alt="Tier2 Support Central Management Console overview showing KPIs, 14-day support sessions chart, platform distribution, and recent fleet sessions" src="site/assets/screenshots/overview.png" />

### Tier2 Support is a single-binary, self-hosted management console, mTLS control hub, and WebRTC relay wrapping `tailremote.exe` over just two firewall ports (`TCP 443` and `UDP 3478`).

Where [CortenDesk](https://github.com/marcpope/cortendesk) provides a sleek web console for **RustDesk** (`hbbs`/`hbbr`), **Tier2 Support** uses **TailRemote** as its remote desktop engine and puts **security governance first**: zero inbound endpoint ports, self-healing Windows Firewall block rules, dual-CA mTLS, OIDC PKCE + MFA / AD LDAPS + TOTP, OpenBao PAM credential isolation, dual anti-self-approval guards for unattended maintenance windows, tamper-evident SHA-256 hash-chained auditing, and a global Emergency Kill-Switch.

## Screenshots

<table>
  <tr>
    <td width="50%">
      <a href="site/assets/screenshots/devices.png"><img src="site/assets/screenshots/devices.png" alt="Device Fleet table and active sessions drawer" /></a>
      <br /><sub><strong>Device Fleet &amp; Active Sessions</strong> — live presence, version posture, and one-click viewer launch.</sub>
    </td>
    <td width="50%">
      <a href="site/assets/screenshots/unattended.png"><img src="site/assets/screenshots/unattended.png" alt="Unattended Support dashboard with predefined clients and maintenance windows" /></a>
      <br /><sub><strong>Unattended Support</strong> — predefined clients and user-approved editable maintenance windows.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <a href="site/assets/screenshots/policies.png"><img src="site/assets/screenshots/policies.png" alt="CyFun Policies and Strategies configuration" /></a>
      <br /><sub><strong>Policies &amp; Strategies</strong> — consent timeouts, ticket regex gates, PAM shells, and file transfer caps.</sub>
    </td>
    <td width="50%">
      <a href="site/assets/screenshots/audit.png"><img src="site/assets/screenshots/audit.png" alt="Tamper-Evident Audit Log with verified SHA-256 chain" /></a>
      <br /><sub><strong>Tamper-Evident Audit Log</strong> — searchable SQLite WAL ledger with live SHA-256 chain verification.</sub>
    </td>
  </tr>
</table>

## Features

**Central Management Console**
- **Overview & Live Fleet** — KPI tiles (devices, online rate, active sessions, unattended grants, 24h alarms), 14/30/90-day session charts, OS and agent version breakdowns, table/card views, groups, tags, and an enrollment approval gate for new endpoints.
- **Device Detail Workbench** — per-device session history, metadata, **Managed ConPTY Terminal** (`T2TR`), **Audited File Transfer** (`T2FS`), and **Elevated GUI App Launcher** (`T2EA`) inside kill-on-close Windows Job Objects.
- **Multi-Language Custom Branding** — customize organization logo, console title, subtitle, and dialog/banner templates (`nl`, `fr`, `en`). Dark and light themes included.
- **Single Static Binary** — built with Go (`CGO_ENABLED=0`) and an embedded Lit v3 + `@lit-labs/signals` + TypeScript SPA backed by pure-Go SQLite WAL (`modernc.org/sqlite`).

**Remote Desktop & In-Browser WebRTC Viewer**
- **Loopback-Only TailRemote Engine** — `tailremote.exe` is embedded in `tier2-agent.exe`, extracted and verified at runtime, and spliced exclusively over `127.0.0.1:7444` inside the active session.
- **Transparent Viewer Relay (`/viewer/{session_id}/`)** — strips client-supplied tokens, injects the server-only `ephemeral_token` via cookie/header, rewrites root-relative HTML, manifest, runtime JS (`fetch`/`XHR`/`WebSocket`/`history`), `Location`, and `Set-Cookie` headers, and hides credentials from the browser.
- **Single-Port `UDP 3478` Media Relay (`T2SP`)** — multiplexes concurrent E2E DTLS-SRTP WebRTC streams using HMAC-SHA256-authenticated agent frames (`0x54325350`, ±60s replay window) and SDP rewriting to `<public_udp_ip>:3478`.
- **Viewer Operator Toolbar** — in-viewer **Ctrl+Alt+Del** (`SendSAS`), **Inject Password / User + Pass** PAM toolbar, and **Unlock User** for policy-enabled locked unattended sessions.

**Security, Identity & PAM**
- **Dual Identity & MFA** — **OIDC** (Authorization Code + PKCE `S256`, `state`/`nonce`, and `amr` MFA enforcement) and **Active Directory LDAPS** (rejects plaintext `ldap://`, transitive nested group lookup, optional RFC 6238 TOTP step-up).
- **Strict RBAC** — `admin` > `technician` > `auditor` precedence mapped from OIDC claims or AD security groups; unmatched identities receive `403 Forbidden` and an `AUTH_FAIL` audit entry.
- **Dual-CA PKI & mTLS** — separates Console server TLS (`console.crt`) from a dedicated Agent mTLS CA (`agent-ca.crt`) used to sign single-purpose ECDSA P-256 endpoint certificates during enrollment.
- **Privileged Access Management (`[pam]`)** — supports **OpenBao LDAP Secrets Engine** (`static-cred` with reference-counted cooldown rotation across concurrent PCs), **Manual PAM** (RAM-only per-session cache wiped on sign-out), or legacy `SYSTEM` mode.
- **Secure-Desktop UAC Injection (`T2UA`)** — types credentials into `consent.exe` / `CredentialUIBroker.exe` (and `LogonUI.exe` on active unattended sessions) via layout-independent Win32 `SendInput`, with optional native COM `Tier2CredProvider.dll` support.

**Governed Unattended Access & Anti-Self-Approval**
- **Two Authorization Models** — `admin`-only predefined unattended clients (with mandatory audit justification) and technician-requested maintenance windows approved with editable Start/End controls by the interactive endpoint user.
- **Dual Anti-Self-Approval Guards** — both Console (Gate 1 & Gate 2 SQLite overlap checks) and Endpoint Agent (mutex pre-display gate, 500ms live lockout watchdog, atomic confirm gate) enforce post-session cooldowns and emit `UNATTENDED_SELF_APPROVAL_BLOCKED` on conflict.
- **Approving-User Session Guard** — permits grant-backed unattended starts only when the console is at the logon screen (`no_user`) or the signed-in/locked user matches `approved_by_user`.
- **Policy-Gated User Unlock Vault** — disabled by default (`allow_unattended_user_unlock = false`). When enabled, optional user-supplied unlock passwords are validated via `LogonUserW`, held **RAM-only** in `tier2-console`, injected strictly into `LogonUI.exe`, and scrubbed on expiry, revoke, disconnect, or kill-switch.

**Endpoint Integrity, Auditing & Incident Containment**
- **Binary Integrity Gate** — pinned SHA-256 and `WinVerifyTrust` Authenticode signer thumbprint checks on `tailremote.exe` downloads and every launch.
- **Self-Healing Windows Firewall Rule** — `deploy-endpoint.ps1` and the 15s watchdog maintain `Tier2Support-Block-TailRemote-Inbound` (all profiles, all TCP/UDP/IPv4/IPv6) and remove TailRemote inbound Allow rules; rogue non-loopback listeners are terminated (`ROGUE_NON_LOOPBACK_LISTENER`).
- **Signed Binary Rollouts** — canary/stable agent release promotion over mTLS with automatic `.exe.old` rollback if mTLS fails within 60 seconds.
- **Tamper-Evident Audit Chain & SIEM** — SHA-256 hash-chained `audit_logs` verified via `GET /api/audit/verify`, async RFC 5424 Syslog-TLS / JSON webhook export, and AES-256-GCM encrypted online SQLite backups (`VACUUM INTO`).
- **Global Emergency Kill-Switch** — `POST /api/emergency/kill-all` closes all managed terminals, terminates elevated GUI apps, releases OpenBao leases, wipes PAM and unlock vaults from RAM, severs relays/`yamux` streams, broadcasts `EMERGENCY_KILL`, cancels pending grants, and purges DB session secrets.

## How It Compares to CortenDesk / RustDesk Consoles

| Aspect | Typical / RustDesk-style Console (e.g. CortenDesk) | Tier2 Support |
| :--- | :--- | :--- |
| **Remote engine** | RustDesk (`hbbs` / `hbbr` + stock client) | **TailRemote** (`tailremote.exe`, bound to `127.0.0.1:7444`) |
| **Network footprint** | Multiple ports (`21115–21119` TCP/UDP + optional WS) | **2 Console ports only** (`TCP 443`, `UDP 3478`); **zero inbound** on endpoints |
| **Endpoint firewall** | Relies on external firewall rules | Self-healing `Tier2Support-Block-TailRemote-Inbound` + 15s watchdog |
| **Identity & MFA** | Local accounts, optional OIDC / TOTP | OIDC PKCE `S256` + `amr` MFA, AD LDAPS + TOTP, dual-CA mTLS |
| **Unattended governance** | Persistent password or approval toggle | Dual Console + Agent anti-self-approval, editable windows, Approving-User Guard |
| **PAM & UAC elevation** | Service / local admin execution | OpenBao LDAP `static-cred` or Manual PAM + `T2UA` Winlogon injection |
| **Audit & containment** | Database audit log + CSV/JSON | SHA-256 hash-chained ledger, Syslog-TLS SIEM, global Emergency Kill-Switch |
| **Compliance alignment** | General self-hosted operations | Aligned with **CCB CyFun® 2025** (Basic / Important / Essential) |
| **Runtime footprint** | PHP/Laravel + nginx + php-fpm + ID/relay server | Single static Go binary + embedded Lit v3 SPA + SQLite WAL (distroless) |

## Inter-VLAN 2-Port Firewall Matrix

| Rule | Source | Destination | Protocol & Ports | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Endpoint VLANs** | **Console IP** | `TCP 443`, `UDP 3478` outbound | Outbound mTLS + `yamux` (`TCP 443`) and HMAC-framed `T2SP` WebRTC media (`UDP 3478`) |
| **2** | **Technician VLAN** | **Console IP** | `TCP 443`, `UDP 3478` outbound | Dashboard UI, OIDC/AD auth, `/viewer/{id}/*`, and browser DTLS-SRTP media |
| **3** | **Technician VLAN** | **Endpoint VLANs** | **Blocked** | Direct technician-to-endpoint connections are prohibited |
| **4** | **Any Source** | **Endpoint VLANs** | **Blocked (Zero Inbound)** | Managed Windows endpoints expose zero inbound firewall ports |

> Disable STUN/TURN Application Layer Gateways (ALG) on `UDP 3478` for the Console IP so `T2SP` frames are not altered or dropped.

## Quick Start

### Rootless Container (Podman / Docker)

`Containerfile` compiles the Vite frontend and a static `tier2-console` binary into `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`).

```sh
podman build -f Containerfile -t tier2-console:latest .

# /srv/tier2/console.env (chmod 0600):
#   TIER2_BACKUP_KEY=<64-hex-chars>
#   TIER2_SESSION_SECRET=<64-hex-chars>
podman run -d --name tier2-console \
  -p 443:443/tcp -p 3478:3478/udp \
  -v /srv/tier2/certs:/etc/tier2-support/certs:ro,Z \
  -v /srv/tier2/data:/var/lib/tier2-support:Z \
  -v /srv/tier2/backups:/var/backups/tier2-support:Z \
  --env-file /srv/tier2/console.env \
  tier2-console:latest --config /etc/tier2-support/console.toml
```

### Build from Source

```sh
# 1. Build frontend and embed into Console
npm --prefix web ci --ignore-scripts
npm --prefix web run typecheck && npm --prefix web run build
node -e "const fs=require('fs'); fs.rmSync('internal/console/web/dist',{recursive:true,force:true}); fs.cpSync('web/dist','internal/console/web/dist',{recursive:true});"

# 2. Vet & test Go packages
CGO_ENABLED=0 go vet -mod=readonly ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet -mod=readonly ./...
CGO_ENABLED=0 go test -mod=readonly -count=1 ./...

# 3. Build static Console (Linux) & Agent (Windows)
CGO_ENABLED=0 go build -mod=readonly -trimpath -o dist/tier2-console ./cmd/tier2-console
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly -trimpath -o dist/tier2-agent.exe ./cmd/tier2-agent
```

### Windows Endpoint Rollout

Place the verified, Authenticode-signed `tailremote.exe` at `cmd/tier2-agent/assets/tailremote.exe` (via `scripts/fetch-tailremote.ps1`) before building `tier2-agent.exe`, then run as Administrator on target Windows endpoints:

```powershell
.\scripts\deploy-endpoint.ps1 `
  -ConsoleBaseUrl "https://tier2.internal.lan" `
  -ConsoleUdpRelay "tier2.internal.lan:3478" `
  -EnrollmentToken "<single-use-token>" `
  -ExpectedSignerThumbprint "<authenticode-sha1-thumbprint>"
```

See [Deployment Guide](docs/deployment.md) for remote WinRM rollout (`deploy-endpoint-remotely.ps1`), production dual-CA PKI design, OpenBao PAM configuration, and optional `Tier2CredProvider.dll` setup.

## Documentation & Website

| Resource | Scope |
| :--- | :--- |
| [Project Website (`site/`)](https://pjlammertyn.github.io/tier2-support/) | GitHub Pages site with features, screenshot gallery, comparison, and quick-start |
| [Architecture](docs/architecture.md) | System topology, 2-port firewall matrix, URL rewriting, `T2SP` wire protocol, and sequence diagrams |
| [Security & CyFun® 2025](docs/security-compliance.md) | Control mapping, OIDC/AD RBAC, anti-self-approval, PAM/UAC, kill-switch, and audit chain |
| [API & Wire Reference](docs/api-reference.md) | REST, Auth, WebSocket, `/viewer/{session_id}/*` proxy, and `yamux` Stream 1 reference |
| [Development & Debugging](docs/development.md) | Local Go/Vite build & test workflow, Varlock/`fnox` secrets, and `.vscode/` debug configs |
| [Configuration & Deployment](docs/deployment.md) | TOML/`TIER2_*` env vars, PAM/OpenBao, rootless Podman, and Windows endpoint rollout |

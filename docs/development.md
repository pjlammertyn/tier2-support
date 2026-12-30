# Development & Debugging Guide

## Prerequisites

- **Go:** `1.23+` (tested on Go 1.27.3 Windows/amd64; `CGO_ENABLED=0` static builds supported)
- **Node.js:** `22+` and `npm`
- **Windows Host (optional):** Required only to run/debug native Win32 desktop dialogs, `WinVerifyTrust`, and Windows SCM (`Tier2SupportAgent`). Cross-compiling `tier2-agent.exe` works from Linux/macOS as well.

## Repository Layout

```text
tier2-support/
├── cmd/
│   ├── tier2-agent/           # Windows Service & Win32 desktop UI helper flags
│   └── tier2-console/         # Central Console HTTPS/mTLS + UDP :3478 entrypoint
├── configs/                   # TOML templates (console.example.toml, agent.example.toml)
├── docs/                      # Architecture, Security, API, Development & Deployment guides
├── internal/
│   ├── agent/                 # Session 0 bridge, Win32 UIs, integrity gate, relay client, state machine
│   ├── config/                # TOML + TIER2_* / TIER2_AGENT_* env config loaders
│   ├── console/               # SQLite WAL store, OIDC/AD auth, RBAC, relay, hub, unattended, SIEM
│   └── protocol/              # JSON control envelopes & T2SP UDP 3478 framing
├── scripts/                   # deploy-endpoint.ps1 Windows rollout script
├── web/                       # Lit v3 + @lit-labs/signals + TypeScript + Vite dashboard
├── .vscode/                   # VS Code launch.json, tasks.json & extensions.json
├── .gitlab-ci.yml             # Supply-chain, Podman, Windows build, Trivy & upstream-watch CI
└── Containerfile              # Multi-stage rootless Podman build for tier2-console
```

## Build & Test Commands

### Frontend (`web/`)
```sh
cd web
npm install
npm run typecheck
npm run build
```

To embed the compiled frontend into local `tier2-console` builds (outside `Containerfile`):
```powershell
New-Item -ItemType Directory -Path internal\console\web\dist -Force | Out-Null
Copy-Item -Path web\dist\* -Destination internal\console\web\dist\ -Recurse -Force
```

### Fetching TailRemote for Local Agent Builds

Unit tests and `go build ./cmd/tier2-agent` compile without `tailremote.exe` (falling back to `ErrEmbeddedTailRemoteMissing` if absent). To embed or debug a real verified `TailRemote.exe` locally, run [fetch-tailremote.ps1](file:///c:/git/tier2-support/scripts/fetch-tailremote.ps1) (or the **`tailremote: fetch`** VS Code task):

```powershell
.\scripts\fetch-tailremote.ps1
```

This reads the pinned release and SHA-256 digests from [.gitlab-ci.yml](file:///c:/git/tier2-support/.gitlab-ci.yml), verifies both the zip and extracted binary, and writes `cmd/tier2-agent/assets/tailremote.exe` (gitignored). Pass `-ExtractFullDir C:\Tools\TailRemote` to also unpack the sibling `Web/` viewer assets locally.

### Go Backend & Agent
```powershell
# Static analysis (Windows & Linux targets)
go vet ./...
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go vet ./...

# Run unit & integration tests
go test -v ./...

# Build binaries
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go build -o dist\tier2-console-linux ./cmd/tier2-console
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go build -o dist\tier2-console.exe ./cmd/tier2-console
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go build -o dist\tier2-agent.exe ./cmd/tier2-agent
```

> **Note on `-race`:** Enabling `-race` requires CGO and `gcc` in `PATH`. Pure-Go `CGO_ENABLED=0` builds and `go test ./...` work without a C compiler.

## Debugging in VS Code

The repository ships preconfigured [launch.json](file:///c:/git/tier2-support/.vscode/launch.json), [tasks.json](file:///c:/git/tier2-support/.vscode/tasks.json), and [extensions.json](file:///c:/git/tier2-support/.vscode/extensions.json).

### Recommended Extensions
Install the workspace recommendations prompted by VS Code (Go `golang.go`, Lit `runem.lit-plugin`, TOML `tamasfe.even-better-toml`, Varlock `@env-spec` `varlock.env-spec-language`, PowerShell `ms-vscode.powershell`, YAML `redhat.vscode-yaml`, Markdownlint `davidanson.vscode-markdownlint`, Containers `ms-azuretools.vscode-containers`).

### First-Time Local Config Setup (`.env`, `.env.schema` / `fnox.toml` & TOML)
Every VS Code Console, Agent, Agent UI, and Vite Dev Server profile reads configuration from the gitignored workspace `.env` and the TOML files it points to. You can create `.env` manually from [.env.example](file:///c:/git/tier2-support/.env.example) or resolve it securely via **Varlock** ([.env.schema](file:///c:/git/tier2-support/.env.schema) + gitignored `.env.local`) or **fnox** ([fnox.toml](file:///c:/git/tier2-support/fnox.toml) + gitignored `fnox.local.toml`):

1. **Create `.env` (or configure Varlock / fnox):**
   - **Varlock (used by `launch.json` `preLaunchTask`s):** Put local overrides/secrets in gitignored `.env.local`, run `varlock encrypt --file .env.local` (task **`varlock: encrypt local`**), and validate with `varlock load` (task **`varlock: check`**). The **`varlock: resolve .env`** task writes `.env` atomically with restricted permissions (`0600` on Unix / restricted NTFS ACL on Windows).
   - **fnox alternative:** Configure your `age` recipient and encrypted secrets in gitignored `fnox.local.toml`, then run **`fnox: check`** / **`fnox: resolve .env`**.
   - **Manual fallback:** Copy [.env.example](file:///c:/git/tier2-support/.env.example) to `.env`:
   - `TIER2_CONSOLE_CONFIG=./configs/console.toml`
   - `TIER2_AGENT_CONFIG=./configs/agent.toml`
   - Optional `TIER2_DEV_BACKEND=https://127.0.0.1:8443` when running Vite (`web: dev`) against a TLS-enabled `console.toml` (defaults to `http://127.0.0.1:8443` when unset).
2. **Create `configs/console.toml`:** Copy [console.example.toml](file:///c:/git/tier2-support/configs/console.example.toml) to `configs/console.toml` (gitignored) and set local dev values:
   - `[server]`: `listen_https = "0.0.0.0:8443"` (or `"127.0.0.1:8443"`), `listen_udp = "0.0.0.0:3478"` (or `"127.0.0.1:13478"`), `public_host`, `public_udp_ip`, `dist/dev-certs/...` paths (or `""` for HTTP loopback fallback), and `enrollment_tokens = ["dev-enroll-token"]`.
   - `[storage]`: `db_path = "dist/dev-tier2.db"`, `releases_dir = "dist/dev-releases"`, `backup_dir = "dist/dev-backups"`.
   - `[auth]`: `require_mfa = false`, `[auth.dev_bypass] enabled = true` (local dev only — compiled out of default/production builds; requires building/running with `-tags devauth` and emits a critical `DEV_AUTH_BYPASS_ENABLED` audit event), and set `[auth.oidc]`, `[auth.ad]`, and `[siem]` `enabled = false` unless testing them locally. `--dev-auth`, `--allow-remote-dev-auth`, and `--insecure-http` are likewise gated behind `//go:build devauth`.
   - `[branding]`: optional local `organization_name`, `language`, `logo_path`, and `[branding.texts]`.
3. **Create `configs/agent.toml`:** Copy [agent.example.toml](file:///c:/git/tier2-support/configs/agent.example.toml) to `configs/agent.toml` (gitignored), point `[console]` / `[identity].ca_cert_path` / `[tailremote]` to your local dev Console and `tailremote.exe`, and set `[ui]` branding (`language`, `organization_name`, `logo_path`, `[ui.texts]`).

Explicit CLI `--config` flags and process environment variables always take precedence over `.env` and TOML values.

### VS Code Tasks (`.vscode/tasks.json`)
- **Environment & secrets:** `dev: prepare data dir` (`0700` / restricted NTFS ACL `.devdata/`), `varlock: resolve .env`, `varlock: check`, `varlock: encrypt local`, `varlock: clean .env`, `fnox: resolve .env`, `fnox: check`, `fnox: list`.
- **Composite prep:** `dev: prepare console`, `dev: prepare console (embedded)`, `dev: prepare console (mTLS)`.
- **Web (`web/`):** `web: install` (`npm ci --ignore-scripts`), `web: typecheck`, `web: build`, `web: build & embed`, `web: dev`, `web: dev (HTTPS)`.
- **Go & helpers:** `go: build all` (default build), `go: build console`, `go: build agent`, `go: test all` (default test), `go: test race`, `go: vet`, `go: vet windows`, `go: check-deps`, `go: security` (`govulncheck` + `gosec`), `tailremote: fetch`, `pki: init-dev`.

### Debug Configurations (`F5`)
- **Console: Serve (Dev):** Runs `dev: prepare console`, loads `${workspaceFolder}/.env` (`TIER2_CONSOLE_CONFIG`), and starts `cmd/tier2-console` with `-tags=devauth` using `configs/console.toml`.
- **Console: Serve (Embedded Web):** Runs `dev: prepare console (embedded)` (`dev: prepare data dir` + `web: build & embed` + `varlock: resolve .env`), then launches `tier2-console` with `-tags=devauth` serving the embedded SPA directly.
- **Console: Serve (LAN mTLS Dev):** Runs `dev: prepare console (mTLS)` (`dev: prepare data dir` + `pki: init-dev` + `varlock: resolve .env`), then launches `tier2-console` with `-tags=devauth` using `configs/console.toml`.
- **Agent: Run (tier2-agent):** Runs `varlock: resolve .env`, loads `.env` (`TIER2_AGENT_CONFIG`), and launches `cmd/tier2-agent run`.
- **Agent UI: Consent Dialog / Unattended Window Dialog / Active Banner:** Invokes `--ui-consent`, `--ui-unattended`, or `--ui-banner` directly to step through the native Win32 dialogs without needing Session 0 SCM. Each runs `varlock: resolve .env` and loads `${workspaceFolder}/.env` (`TIER2_AGENT_CONFIG`) so `[ui]` branding (`language`, `organization_name`, `logo_path`, `[ui.texts]`) is read from that `agent.toml`.
- **Go: Debug Current Package Tests:** Debugs tests in the currently open file's package (`mode: "test"`), without loading `.env` so tests stay isolated.
- **Web: Vite Dev Server / Web: Frontend (Chrome) / Web: Frontend (Chrome - HTTPS Backend) / Web: Frontend (Edge):** Launches the Vite dev server under the Node debugger or attaches Chrome/Edge against `http://localhost:5173`.
- **Compound configs:** **Full Stack (Console + Web Dev)**, **Full Stack (Console + Chrome)**, and **Full Stack (LAN mTLS Dev + Chrome)**. When `TIER2_DEV_BACKEND` is unset, [vite.config.ts](file:///c:/git/tier2-support/web/vite.config.ts) automatically derives the proxy scheme (`https://` when `console.toml` configures valid TLS cert/key files, otherwise `http://`) and port from `TIER2_CONSOLE_CONFIG` in `.env`.

### Dev Container (`.devcontainer/`)
The repository includes a hardened rootless Go + Node Dev Container (`.devcontainer/devcontainer.json` + `.devcontainer/Containerfile`) with `--userns=keep-id`, `--security-opt=no-new-privileges:true`, `--cap-drop=ALL`, and an unprivileged `dev` user. It installs digest-pinned Go/Node toolchains, SHA-256-verified `rtk`, `gortex`, and `varlock` binaries, plus pinned Go tools (`dlv`, `gosec`, `gopls`, `staticcheck`, `govulncheck`), and forwards ports `8443` (Tier2 Console) and `5173` (Vite dev server). Host `~/.gemini` and `~/.config/varlock` (`0700`) are bind-mounted so AI config and `varlock-local-encrypt` keys persist across rebuilds.

## Testing Agent Popups & Branding (Windows)

You can preview and test the native Win32 endpoint UIs locally without enrolling a machine or running Session 0 SCM:

1. **Via VS Code (`F5`):** Run **`Agent UI: Consent Dialog`**, **`Agent UI: Unattended Window Dialog`**, or **`Agent UI: Active Banner`** in [launch.json](file:///c:/git/tier2-support/.vscode/launch.json).
2. **Via PowerShell (`dist\tier2-agent.exe` or `go run ./cmd/tier2-agent`):**
   ```powershell
   # Attended consent dialog (ticket reference or reason text)
   .\dist\tier2-agent.exe --ui-consent --tech "Pieterjan" --ticket "INC-1042" --lang nl --timeout 45
   .\dist\tier2-agent.exe --ui-consent --tech "Pieterjan" --reason "Printer vastgelopen" --lang nl

   # Preview custom branding/texts from agent.toml or explicit flags
   .\dist\tier2-agent.exe --ui-consent --tech "Pieterjan" --ticket "INC-1042" `
     --config .\configs\agent.toml --org "Mijn Organisatie" --logo .\pad\naar\logo.png

   # Unattended maintenance-window approval dialog
   .\dist\tier2-agent.exe --ui-unattended --tech "Pieterjan" --ticket "INC-1042" `
     --reason "Nachtelijke updates" --lang nl --max-hours 24 --timeout 120

   # Active-session top banner (press Ctrl+C in terminal to close)
   .\dist\tier2-agent.exe --ui-banner --tech "Pieterjan" --ticket "INC-1042" --mode attended --lang nl
   ```
   - When `--config` is omitted, `--ui-*` automatically reads `[ui]` (`language`, `organization_name`, `logo_path`, `[ui.texts]`) from `TIER2_AGENT_CONFIG`, `C:\ProgramData\Tier2Support\agent.toml`, or `configs\agent.toml`, with CLI flags (`--lang`, `--org`, `--logo`) taking precedence.
   - Consent and unattended dialogs print their JSON decision (`granted`, `reason`, and adjusted timestamps) to stdout when clicked or timed out.
3. **End-to-end with live Console sync:** Start **`Full Stack (LAN mTLS Dev + Chrome)`**, connect/deploy `tier2-agent.exe`, configure logo or popup strings in `console.toml` (`[branding]`) or the Console Admin **Branding** tab (pushes `SYNC_BRANDING` live), and start an attended or unattended session.

### Logo Formats & Dimensions
- **Allowed formats:** `PNG`, `JPEG`, and static (non-animated) `WebP`. Transparent `PNG` and `WebP` backgrounds are preserved cleanly. `SVG` and animated `WebP` are rejected.
- **Hard limits:** max `512 KB` file size, max `4096 × 4096 px`.
- **Rendered bounding boxes** (scaled smoothly while keeping aspect ratio):
  - **Consent & Unattended dialogs:** `155 × 52` logical px (DPI-scaled, composited onto white `#FFFFFF`)
  - **Active Session top banner:** `86 × 28` logical px (DPI-scaled, composited onto dark slate `#1E3A52`)
  - **Web Console UI:** max height `28 px` (navbar), `48 px` (login card), `34 × 140 px` (Branding preview strips)
- **Recommended image:** ~`3:1` landscape transparent PNG or WebP around **`360 × 110 px`** (matches the built-in default [logo.png](file:///c:/git/tier2-support/internal/branding/assets/logo.png) and stays sharp up to `200%` Windows DPI scaling). Note that transparent logos need enough contrast against both `#FFFFFF` (dialog headers) and `#1E3A52` (top banner / dark preview strip).

## Testing & Debugging Remote Endpoint Deployment (`deploy-endpoint-remotely.ps1`)

1. **Generate dev certificates:** Run [init-dev-pki.ps1](file:///c:/git/tier2-support/scripts/init-dev-pki.ps1) (or VS Code task `pki: init-dev`) to create `dist/dev-certs/{ca.crt,ca.key,console.crt,console.key,agent-ca.crt,agent-ca.key}` with SANs covering `localhost`, `127.0.0.1`, your hostname, and local IPv4 addresses (pass `-San "<extra-host-or-ip>"` if needed):
   ```powershell
   .\scripts\init-dev-pki.ps1
   ```
2. **Start Console & allow dev firewall ports:** Launch **`Console: Serve (LAN mTLS Dev)`** in VS Code (update `TIER2_SERVER_PUBLIC_UDP_IP` to your dev PC's LAN IP when testing WebRTC media), and allow inbound `TCP 8443` and `UDP 3478` on your dev PC firewall.
3. **Trust the dev Root CA & enable WinRM on the test endpoint (e.g. `cwict1`):**
   - On `cwict1`, ensure WinRM is enabled (`Enable-PSRemoting -Force`), and install `dist\dev-certs\ca.crt` into `Cert:\LocalMachine\Root` so `Invoke-RestMethod` trusts the dev HTTPS server certificate during enrollment.
   - If not domain-joined, add `cwict1` to `TrustedHosts` on your dev PC: `Set-Item WSMan:\localhost\Client\TrustedHosts -Value "cwict1" -Concatenate`.
4. **Run [deploy-endpoint-remotely.ps1](file:///c:/git/tier2-support/scripts/deploy-endpoint-remotely.ps1):**
   ```powershell
   .\scripts\deploy-endpoint-remotely.ps1 `
     -ComputerName "cwict1" `
     -UserName "pieterjan" `
     -ConsoleBaseUrl "https://<dev-pc-ip-or-hostname>:8443" `
     -ConsoleUdpRelay "<dev-pc-ip-or-hostname>:3478" `
     -EnrollmentToken "dev-enroll-token" `
     -RootCaCertSource ".\dist\dev-certs\ca.crt" `
     -BuildAgent `
     -Verbose
   ```
   This automatically fetches `tailremote.exe` (if missing), extracts its Authenticode thumbprint, compiles `dist\tier2-agent-windows-amd64.exe`, pushes everything to `cwict1`, enrolls `cwict1`'s mTLS certificate, and starts `Tier2SupportAgent`.
5. **Debug both sides:** Set breakpoints in `handleEnroll` / `HandleAgentWS` in VS Code, or on `cwict1` run the agent in the foreground for live JSON logs:
   ```powershell
   Stop-Service Tier2SupportAgent
   & "C:\Program Files\Tier2Support\tier2-agent.exe" run --config "C:\ProgramData\Tier2Support\agent.toml"
   ```

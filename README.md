# Tier2 Support (`tier2-support`)

Self-hosted, multi-VLAN remote helpdesk orchestrator wrapping **TailRemote** (`tailremote.exe`) behind an authenticated Central Management Console (`tier2-console`) over just two firewall ports (`TCP 443` and `UDP 3478`), aligned with **CyFun® 2025**.

## Key Capabilities
- **Zero Inbound Endpoint Ports:** Windows endpoints (`Tier2SupportAgent` in Session 0) initiate all mTLS + `yamux` (`TCP 443`) and HMAC-framed `T2SP` WebRTC media (`UDP 3478`) outbound; `tailremote.exe` binds strictly to `127.0.0.1:7444`.
- **Dual Identity & RBAC:** OIDC (PKCE `S256` + MFA `amr`) and Active Directory LDAPS (nested groups + RFC 6238 TOTP step-up) mapped to `admin`, `technician`, and `auditor`.
- **Governed Unattended Support & Anti-Self-Approval:** Admin-predefined clients and user-adjustable maintenance windows protected by dual Console + Agent anti-self-approval guards and post-session cooldowns.
- **Tamper-Evident Auditing & Kill-Switch:** SHA-256 hash-chained SQLite WAL `audit_logs`, async RFC 5424 Syslog-TLS / JSON webhook SIEM export, AES-256-GCM online backups, and `POST /api/emergency/kill-all`.

## Documentation

| Document | Scope |
| :--- | :--- |
| [Architecture](docs/architecture.md) | System topology, 2-port firewall matrix, component breakdown, `T2SP` wire protocol, and end-to-end sequence flows |
| [Security & CyFun® 2025](docs/security-compliance.md) | CyFun control mapping, OIDC/AD RBAC, anti-self-approval gates, binary integrity, and hash-chained auditing |
| [API & Wire Reference](docs/api-reference.md) | REST, Auth, WebSocket, `/viewer/{session_id}/*` proxy, and `yamux` Stream 1 protocol reference |
| [Development & Debugging](docs/development.md) | Local Go/Vite build & test workflow and VS Code debugging configurations (`.vscode/`) |
| [Configuration & Deployment](docs/deployment.md) | TOML/`TIER2_*` env vars, rootless Podman `Containerfile`, `deploy-endpoint.ps1`, and `.gitlab-ci.yml` |

## Quick Start

```sh
# 1. Build frontend and embed into Console
cd web && npm install && npm run build && cd ..

# 2. Run Go vet & test suite
go vet ./...
go test ./...

# 3. Build Console (Linux) & Agent (Windows)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/tier2-console ./cmd/tier2-console
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o dist/tier2-agent.exe ./cmd/tier2-agent
```

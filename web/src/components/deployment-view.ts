import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  deploymentInfo,
  mintEnrollmentToken,
  refreshDeploymentInfo,
  setNotice,
} from '../state/store.js';

@customElement('deployment-view')
export class DeploymentView extends SignalWatcher(LitElement) {
  @state() private loading = false;
  @state() private minting = false;
  @state() private mintedToken = '';
  @state() private targetHost = 'endpoint.example.com';
  @state() private adminUser = 'DOMAIN\\admin';

  static styles = css`
    :host {
      display: block;
    }
    .hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 1rem;
    }
    h1 {
      margin: 0;
      font-size: 1.25rem;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 1rem;
      margin-bottom: 1rem;
    }
    @media (max-width: 960px) {
      .grid {
        grid-template-columns: 1fr;
      }
    }
    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1rem 1.15rem;
      box-shadow: var(--shadow-sm);
      margin-bottom: 1rem;
    }
    .card h2 {
      margin: 0 0 0.75rem 0;
      font-size: 0.98rem;
    }
    .form-row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.65rem;
      margin-bottom: 0.85rem;
    }
    label {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.8rem;
      color: var(--text-muted);
      flex: 1 1 200px;
    }
    input {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.44rem 0.65rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    pre {
      margin: 0.65rem 0;
      padding: 0.85rem;
      border-radius: var(--radius-md);
      background: var(--bg-canvas);
      border: 1px solid var(--border-color);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.79rem;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-all;
    }
    button,
    a.btn {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.42rem 0.75rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    .token-box {
      padding: 0.7rem 0.85rem;
      border-radius: var(--radius-md);
      background: var(--ok-soft);
      border: 1px solid color-mix(in srgb, var(--ok) 45%, transparent);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
      word-break: break-all;
      margin-bottom: 0.75rem;
    }
    .kv {
      display: flex;
      justify-content: space-between;
      gap: 0.75rem;
      padding: 0.48rem 0;
      border-bottom: 1px solid var(--border-color);
      font-size: 0.83rem;
    }
    .kv:last-child {
      border-bottom: none;
    }
    .kv-label {
      color: var(--text-muted);
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.78rem;
      word-break: break-all;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.reload();
  }

  private async reload(): Promise<void> {
    this.loading = true;
    try {
      await refreshDeploymentInfo();
    } finally {
      this.loading = false;
    }
  }

  private async onMintToken(): Promise<void> {
    this.minting = true;
    try {
      const res = await mintEnrollmentToken();
      this.mintedToken = res.enrollment_token;
      setNotice('ok', 'Single-use enrollment token minted (copy it now; it is only stored hashed in SQLite).');
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed minting token');
    } finally {
      this.minting = false;
    }
  }

  private async copyText(val: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(val);
      setNotice('ok', `Copied ${label} to clipboard.`);
    } catch {
      setNotice('error', 'Clipboard copy failed.');
    }
  }

  render() {
    const info = deploymentInfo.get();
    const psQuote = (val: string) => `'${val.replace(/'/g, "''")}'`;
    const tokenPlaceholder = this.mintedToken || '<SINGLE_USE_ENROLLMENT_TOKEN>';
    const cmdText = info
      ? `$env:TIER2_ENROLLMENT_TOKEN = ${psQuote(tokenPlaceholder)}\n.\\scripts\\deploy-endpoint-remotely.ps1 \`\n    -ComputerName ${psQuote(this.targetHost || 'endpoint.example.com')} \`\n    -UserName ${psQuote(this.adminUser || 'DOMAIN\\admin')} \`\n    -ConsoleBaseUrl ${psQuote(info.console_base_url)} \`\n    -ConsoleUdpRelay ${psQuote(info.console_udp_relay)} \`\n    -RootCaCertSource '.\\tier2-agent-ca.crt' \`\n    -BuildAgent\nRemove-Item Env:TIER2_ENROLLMENT_TOKEN`
      : '';

    return html`
      <div class="hdr">
        <h1>Endpoint Deployment &amp; Enrollment</h1>
        <button type="button" ?disabled=${this.loading} @click=${() => this.reload()}>
          ${this.loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      ${!info
        ? html`<div class="card">Loading deployment metadata…</div>`
        : html`
            <div class="grid">
              <section class="card">
                <h2>Single-Use Enrollment Token</h2>
                <p style="font-size:0.83rem;color:var(--text-muted);margin-top:0;">
                  Unused single-use tokens in SQLite: <strong>${info.unused_enrollment_tokens}</strong> ·
                  New enrollments: <strong>${info.require_enrollment_approval ? 'Held Pending Admin Approval' : 'Auto-Approved'}</strong>
                </p>

                ${this.mintedToken
                  ? html`
                      <div class="token-box">${this.mintedToken}</div>
                      <button type="button" @click=${() => this.copyText(this.mintedToken, 'enrollment token')} style="margin-right:0.5rem;">
                        Copy Token
                      </button>
                    `
                  : nothing}

                <button type="button" class="primary" ?disabled=${this.minting} @click=${() => this.onMintToken()}>
                  ${this.minting ? 'Minting…' : 'Mint Single-Use Token'}
                </button>
              </section>

              <section class="card">
                <h2>Agent CA &amp; Pinned Target Binaries</h2>
                <div class="kv">
                  <span class="kv-label">Agent CA Certificate</span>
                  ${info.agent_ca_configured
                    ? html`<a class="btn" href="/api/deployment/ca.crt" download="tier2-agent-ca.crt">Download CA (.crt)</a>`
                    : html`<span>Not configured</span>`}
                </div>
                <div class="kv">
                  <span class="kv-label">Target tier2-agent</span>
                  <span class="mono">
                    ${info.target_agent_release
                      ? `${info.target_agent_release.version} (${info.target_agent_release.sha256.slice(0, 12)}…)`
                      : 'Embedded / local build'}
                  </span>
                </div>
                <div class="kv">
                  <span class="kv-label">Target tailremote.exe</span>
                  <span class="mono">
                    ${info.target_tailremote_release
                      ? `${info.target_tailremote_release.version} (${info.target_tailremote_release.sha256.slice(0, 12)}…)`
                      : '4BFCE817B1D68568547280D5BC3A9E9E6AABFA69'}
                  </span>
                </div>
              </section>
            </div>

            <section class="card">
              <h2>Remote Deployment Command Generator</h2>
              <div class="form-row">
                <label>
                  Target Endpoint Hostname
                  <input
                    .value=${this.targetHost}
                    @input=${(e: Event) => (this.targetHost = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <label>
                  Endpoint Admin User
                  <input
                    .value=${this.adminUser}
                    @input=${(e: Event) => (this.adminUser = (e.target as HTMLInputElement).value)}
                  />
                </label>
              </div>
              <pre>${cmdText}</pre>
              <button type="button" class="primary" @click=${() => this.copyText(cmdText, 'PowerShell command')}>
                Copy Deployment Command
              </button>
            </section>
          `}
    `;
  }
}

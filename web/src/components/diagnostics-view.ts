import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  auditVerify,
  diagnosticsReport,
  refreshDiagnostics,
  verifyAuditChain,
} from '../state/store.js';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

@customElement('diagnostics-view')
export class DiagnosticsView extends SignalWatcher(LitElement) {
  @state() private loading = false;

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
      grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
      gap: 1rem;
      margin-bottom: 1rem;
    }
    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1rem 1.15rem;
      box-shadow: var(--shadow-sm);
    }
    .card h2 {
      margin: 0 0 0.75rem 0;
      font-size: 0.98rem;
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
    }
    button {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    .pill {
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      padding: 0.14rem 0.48rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
    }
    .pill.ok {
      color: var(--ok);
      background: var(--ok-soft);
      border-color: color-mix(in srgb, var(--ok) 45%, transparent);
    }
    .pill.warn {
      color: var(--warn);
      background: var(--warn-soft);
      border-color: color-mix(in srgb, var(--warn) 45%, transparent);
    }
    .pill.error {
      color: var(--danger);
      background: var(--danger-soft);
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
    }
    .check-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      padding: 0.58rem 0;
      border-bottom: 1px solid var(--border-color);
      font-size: 0.84rem;
    }
    .check-row:last-child {
      border-bottom: none;
    }
    .empty {
      padding: 1.25rem;
      text-align: center;
      color: var(--text-muted);
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.reload();
  }

  private async reload(): Promise<void> {
    this.loading = true;
    try {
      await refreshDiagnostics();
    } finally {
      this.loading = false;
    }
  }

  render() {
    const d = diagnosticsReport.get();
    const verify = auditVerify.get();

    return html`
      <div class="hdr">
        <h1>System Diagnostics</h1>
        <div style="display:flex;gap:0.5rem;">
          <button type="button" class="primary" @click=${() => verifyAuditChain()}>Verify Audit Chain</button>
          <button type="button" ?disabled=${this.loading} @click=${() => this.reload()}>
            ${this.loading ? 'Checking…' : 'Refresh'}
          </button>
        </div>
      </div>

      ${!d
        ? html`<div class="card empty">${this.loading ? 'Running system diagnostics…' : 'Diagnostics unavailable.'}</div>`
        : html`
            <section class="card" style="margin-bottom:1rem;">
              <h2>Health Checklist</h2>
              ${d.checks.map((c) => html`
                <div class="check-row">
                  <div>
                    <strong>${c.name}</strong>
                    <div style="font-size:0.78rem;color:var(--text-muted);margin-top:0.12rem;">${c.detail}</div>
                  </div>
                  <span class="pill ${c.status}">${c.status}</span>
                </div>
              `)}
              ${verify
                ? html`
                    <div class="check-row">
                      <div>
                        <strong>Audit SHA-256 Chain</strong>
                        <div style="font-size:0.78rem;color:var(--text-muted);margin-top:0.12rem;">
                          ${verify.valid
                            ? `Verified ${verify.verified_rows} hash-chained rows intact`
                            : `Chain break detected at audit row #${verify.first_broken_id}`}
                        </div>
                      </div>
                      <span class="pill ${verify.valid ? 'ok' : 'error'}">${verify.valid ? 'valid' : 'tampered'}</span>
                    </div>
                  `
                : nothing}
            </section>

            <div class="grid">
              <section class="card">
                <h2>Network &amp; Relay</h2>
                <div class="kv"><span class="kv-label">Console Uptime</span><span>${formatUptime(d.uptime_seconds)}</span></div>
                <div class="kv"><span class="kv-label">HTTPS Listener</span><span class="mono">${d.listen_https}</span></div>
                <div class="kv"><span class="kv-label">UDP Relay Listener</span><span class="mono">${d.listen_udp}</span></div>
                <div class="kv"><span class="kv-label">Public UDP IP</span><span class="mono">${d.public_udp_ip || '—'}</span></div>
                <div class="kv"><span class="kv-label">Connected Agents</span><strong>${d.connected_agents}</strong></div>
                <div class="kv"><span class="kv-label">Connected UI Browsers</span><strong>${d.connected_ui_clients}</strong></div>
                <div class="kv"><span class="kv-label">Active Relay Routes</span><strong>${d.active_relay_sessions}</strong></div>
              </section>

              <section class="card">
                <h2>Storage &amp; Encrypted Backups</h2>
                <div class="kv"><span class="kv-label">SQLite Path</span><span class="mono">${d.db_path}</span></div>
                <div class="kv"><span class="kv-label">SQLite File Size</span><span>${formatBytes(d.db_size_bytes)}</span></div>
                <div class="kv"><span class="kv-label">Backup Directory</span><span class="mono">${d.backup_dir || '—'}</span></div>
                <div class="kv">
                  <span class="kv-label">Encryption Key Env</span>
                  <span class="pill ${d.backup_key_configured ? 'ok' : 'warn'}">${d.backup_key_configured ? 'set' : 'unset'}</span>
                </div>
                <div class="kv"><span class="kv-label">Backup Schedule</span><span>Every ${d.backup_interval_hours}h · ${d.backup_retention_days}d retention</span></div>
                <div class="kv"><span class="kv-label">Latest Snapshot</span><span class="mono">${d.latest_backup_file || 'none'}</span></div>
                ${d.latest_backup_at
                  ? html`<div class="kv"><span class="kv-label">Latest Backup Time</span><span>${new Date(d.latest_backup_at).toLocaleString()} (${formatBytes(d.latest_backup_bytes ?? 0)})</span></div>`
                  : nothing}
              </section>

              <section class="card">
                <h2>PKI &amp; Security Telemetry</h2>
                <div class="kv">
                  <span class="kv-label">Agent CA Loaded</span>
                  <span class="pill ${d.agent_ca_configured ? 'ok' : 'error'}">${d.agent_ca_configured ? 'ready' : 'missing'}</span>
                </div>
                <div class="kv"><span class="kv-label">Agent CA CN</span><span>${d.agent_ca_subject || '—'}</span></div>
                <div class="kv">
                  <span class="kv-label">Agent CA Expires</span>
                  <span>${d.agent_ca_expires_at ? new Date(d.agent_ca_expires_at).toLocaleDateString() : '—'}</span>
                </div>
                <div class="kv">
                  <span class="kv-label">SIEM Forwarding</span>
                  <span class="pill ${d.siem_enabled ? 'ok' : 'warn'}">${d.siem_enabled ? `${d.siem_protocol} → ${d.siem_target}` : 'disabled'}</span>
                </div>
              </section>
            </div>
          `}
    `;
  }
}

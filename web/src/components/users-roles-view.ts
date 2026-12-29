import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  accessOverview,
  refreshAccessOverview,
  resetUserTOTP,
  revokeUserSession,
  setNotice,
} from '../state/store.js';

@customElement('users-roles-view')
export class UsersRolesView extends SignalWatcher(LitElement) {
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
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }
    th,
    td {
      text-align: left;
      padding: 0.55rem 0.65rem;
      border-bottom: 1px solid var(--border-color);
    }
    th {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
    }
    tr:last-child td {
      border-bottom: none;
    }
    button {
      font: inherit;
      font-size: 0.8rem;
      padding: 0.35rem 0.65rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.danger {
      background: transparent;
      border-color: var(--danger);
      color: var(--danger);
    }
    .pill {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.12rem 0.48rem;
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
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.78rem;
    }
    .empty {
      padding: 1rem;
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
      await refreshAccessOverview();
    } finally {
      this.loading = false;
    }
  }

  private async onRevokeSession(id: string): Promise<void> {
    try {
      await revokeUserSession(id);
      setNotice('info', `Revoked operator session ${id}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed revoking session');
    }
  }

  private async onResetTOTP(username: string): Promise<void> {
    try {
      await resetUserTOTP(username);
      setNotice('info', `Reset TOTP enrollment for ${username}. They will re-enroll on next login.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed resetting TOTP');
    }
  }

  render() {
    const data = accessOverview.get();

    return html`
      <div class="hdr">
        <h1>Users, Sessions &amp; RBAC</h1>
        <button type="button" ?disabled=${this.loading} @click=${() => this.reload()}>
          ${this.loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      ${!data
        ? html`<div class="card empty">${this.loading ? 'Loading access overview…' : 'Access overview unavailable.'}</div>`
        : html`
            <div class="grid">
              <section class="card" style="margin-bottom:0;">
                <h2>Authentication Posture</h2>
                <table>
                  <tbody>
                    <tr><td>OIDC SSO</td><td><span class="pill ${data.oidc_enabled ? 'ok' : ''}">${data.oidc_enabled ? 'Enabled' : 'Disabled'}</span></td></tr>
                    <tr><td>Active Directory (LDAPS)</td><td><span class="pill ${data.ad_enabled ? 'ok' : ''}">${data.ad_enabled ? 'Enabled' : 'Disabled'}</span></td></tr>
                    <tr><td>MFA / TOTP Step-Up</td><td><span class="pill ${data.require_mfa ? 'ok' : 'warn'}">${data.require_mfa ? 'Required' : 'Optional'}</span></td></tr>
                    <tr><td>Dev Auth Bypass</td><td><span class="pill ${data.dev_bypass ? 'warn' : 'ok'}">${data.dev_bypass ? 'ENABLED (Dev only)' : 'Disabled'}</span></td></tr>
                  </tbody>
                </table>
              </section>

              <section class="card" style="margin-bottom:0;">
                <h2>RBAC Mapping (from console.toml)</h2>
                <table>
                  <thead>
                    <tr><th>Role</th><th>AD Groups</th><th>OIDC Claims</th></tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td><strong>Admin</strong></td>
                      <td class="mono">${data.admin_groups?.join(', ') || '—'}</td>
                      <td class="mono">${data.admin_claims?.join(', ') || '—'}</td>
                    </tr>
                    <tr>
                      <td><strong>Technician</strong></td>
                      <td class="mono">${data.tech_groups?.join(', ') || '—'}</td>
                      <td class="mono">${data.tech_claims?.join(', ') || '—'}</td>
                    </tr>
                    <tr>
                      <td><strong>Auditor</strong></td>
                      <td class="mono">${data.auditor_groups?.join(', ') || '—'}</td>
                      <td class="mono">${data.auditor_claims?.join(', ') || '—'}</td>
                    </tr>
                  </tbody>
                </table>
              </section>
            </div>

            <section class="card">
              <h2>Active Console Sessions (${data.active_sessions.length})</h2>
              ${data.active_sessions.length === 0
                ? html`<div class="empty">No active persistent cookie sessions.</div>`
                : html`
                    <table>
                      <thead>
                        <tr><th>User</th><th>Subject</th><th>Role</th><th>Provider</th><th>Expires</th><th style="text-align:right">Action</th></tr>
                      </thead>
                      <tbody>
                        ${data.active_sessions.map((s) => html`
                          <tr>
                            <td><strong>${s.name}</strong></td>
                            <td class="mono">${s.subject}</td>
                            <td><span class="pill">${s.role}</span></td>
                            <td>${s.provider}</td>
                            <td>${new Date(s.expires_at).toLocaleString()}</td>
                            <td style="text-align:right">
                              <button type="button" class="danger" @click=${() => this.onRevokeSession(s.id)}>Force Logout</button>
                            </td>
                          </tr>
                        `)}
                      </tbody>
                    </table>
                  `}
            </section>

            <section class="card">
              <h2>AD TOTP Enrollments (${data.totp_enrollments.length})</h2>
              ${data.totp_enrollments.length === 0
                ? html`<div class="empty">No AD users have enrolled TOTP secrets yet.</div>`
                : html`
                    <table>
                      <thead>
                        <tr><th>Username</th><th>Status</th><th>Enrolled</th><th style="text-align:right">Action</th></tr>
                      </thead>
                      <tbody>
                        ${data.totp_enrollments.map((u) => html`
                          <tr>
                            <td class="mono">${u.username}</td>
                            <td><span class="pill ${u.confirmed ? 'ok' : 'warn'}">${u.confirmed ? 'Confirmed' : 'Pending'}</span></td>
                            <td>${new Date(u.created_at).toLocaleString()}</td>
                            <td style="text-align:right">
                              <button type="button" class="danger" @click=${() => this.onResetTOTP(u.username)}>Reset TOTP</button>
                            </td>
                          </tr>
                        `)}
                      </tbody>
                    </table>
                  `}
            </section>
          `}
    `;
  }
}

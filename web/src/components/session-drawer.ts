import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeSessionByMachine,
  approvedNotConnectedSessions,
  connectedSessions,
  connectUnattendedGrant,
  currentUser,
  formatRemainingDuration,
  formatUntilTime,
  isUnattendedGrantActive,
  isUnattendedGrantUpcomingOrActive,
  machines,
  openDeviceDetails,
  requestStopSession,
  revokeUnattendedGrant,
  setNotice,
  unattendedGrants,
  type SupportSession,
  type UnattendedGrant,
} from '../state/store.js';

@customElement('session-drawer')
export class SessionDrawer extends SignalWatcher(LitElement) {
  @state() private nowMs = Date.now();
  @state() private connectingGrantId: string | null = null;
  private timerId: number | null = null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    section {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1rem;
    }
    h2 {
      margin: 0 0 0.75rem 0;
      font-size: 1rem;
    }
    .list {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .item {
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0.75rem;
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
      background: var(--bg-muted);
    }
    .row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .host-link {
      background: none;
      border: none;
      padding: 0;
      font: inherit;
      font-weight: 700;
      color: var(--text-main);
      cursor: pointer;
      text-align: left;
    }
    .host-link:hover {
      color: var(--accent);
      text-decoration: underline;
    }
    .pill {
      font-size: 0.74rem;
      font-weight: 600;
      padding: 0.14rem 0.5rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
      color: var(--text-muted);
      white-space: nowrap;
    }
    .pill.ok {
      border-color: color-mix(in srgb, var(--ok) 45%, transparent);
      background: var(--ok-soft);
      color: var(--ok);
    }
    .pill.warn {
      border-color: color-mix(in srgb, var(--warn) 45%, transparent);
      background: var(--warn-soft);
      color: var(--warn);
    }
    .pill.accent {
      border-color: color-mix(in srgb, var(--accent) 45%, transparent);
      background: var(--accent-soft);
      color: var(--accent);
    }
    .meta {
      font-size: 0.8rem;
      color: var(--text-muted);
    }
    .actions {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
      margin-top: 0.25rem;
    }
    a.btn,
    .actions button {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.35rem 0.65rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      text-decoration: none;
      cursor: pointer;
    }
    a.btn,
    button.btn {
      background: var(--accent);
      color: Canvas;
      border-color: var(--accent);
      font-weight: 600;
    }
    button.btn:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    button.danger {
      background: transparent;
      color: var(--danger);
      border-color: var(--danger);
    }
    button.danger:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    .empty {
      color: var(--text-muted);
      font-size: 0.88rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    this.timerId = window.setInterval(() => {
      this.nowMs = Date.now();
    }, 1000);
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.timerId !== null) {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
  }

  private formatReference(ticketRef?: string, reasonText?: string): string {
    const ticket = (ticketRef ?? '').trim();
    const reason = (reasonText ?? '').trim();
    if (ticket && reason) return `Ticket: ${ticket} (${reason})`;
    if (ticket) return `Ticket: ${ticket}`;
    if (reason) return `Reason: ${reason}`;
    return 'Ticket: —';
  }

  private async onStop(s: SupportSession): Promise<void> {
    try {
      await requestStopSession(s, { hostname: s.hostname || s.machine_id });
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed stopping session');
    }
  }

  private async onConnectGrant(g: UnattendedGrant, hostname: string): Promise<void> {
    this.connectingGrantId = g.id;
    try {
      await connectUnattendedGrant(g, hostname);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed connecting unattended session');
    } finally {
      this.connectingGrantId = null;
    }
  }

  private async onRevokeGrant(g: UnattendedGrant): Promise<void> {
    try {
      await revokeUnattendedGrant(g.id, 'revoked_from_drawer');
      setNotice('info', `Revoked unattended window for ${g.hostname || g.machine_id}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed revoking unattended window');
    }
  }

  render() {
    const connected = connectedSessions.get();
    const approvedSessions = approvedNotConnectedSessions.get();
    const activeByMachine = activeSessionByMachine.get();
    const machineMap = new Map(machines.get().map((m) => [m.id, m]));
    const approvedGrants = unattendedGrants
      .get()
      .filter((g) => isUnattendedGrantUpcomingOrActive(g, this.nowMs) && !activeByMachine.has(g.machine_id))
      .sort((a, b) => Date.parse(a.approved_end || '') - Date.parse(b.approved_end || ''));
    const approvedTotal = approvedSessions.length + approvedGrants.length;

    const role = currentUser.get()?.role ?? 'auditor';
    const canOperate = role === 'admin' || role === 'technician';

    return html`
      <section aria-labelledby="active-sessions-heading">
        <h2 id="active-sessions-heading">Active Sessions (${connected.length})</h2>
        ${connected.length === 0
          ? html`<div class="empty">No active connected sessions.</div>`
          : html`
              <div class="list">
                ${connected.map((s) => {
                  const host = machineMap.get(s.machine_id)?.hostname || s.hostname || s.machine_id;
                  const modeLabel = s.session_mode === 'unattended' ? 'unattended' : 'normal';
                  return html`
                    <div class="item">
                      <div class="row">
                        <button type="button" class="host-link" @click=${() => openDeviceDetails(s.machine_id)}>
                          ${host}
                        </button>
                        <span class="pill ok">${modeLabel} • connected</span>
                      </div>
                      <div class="meta">
                        ${this.formatReference(s.ticket_ref, s.reason)} • Tech: ${s.technician_name}
                      </div>
                      <div class="meta">
                        Until ${formatUntilTime(s.expires_at, this.nowMs)} (${formatRemainingDuration(s.expires_at, this.nowMs)} left)
                      </div>
                      ${canOperate
                        ? html`
                            <div class="actions">
                              ${s.viewer_path
                                ? html`<a class="btn" href=${s.viewer_path} target="_blank" rel="noopener">Open Viewer</a>`
                                : nothing}
                              <button type="button" class="danger" @click=${() => this.onStop(s)}>
                                Stop & Purge
                              </button>
                            </div>
                          `
                        : nothing}
                    </div>
                  `;
                })}
              </div>
            `}
      </section>

      <section aria-labelledby="approved-sessions-heading">
        <h2 id="approved-sessions-heading">Approved Maintenance Sessions (${approvedTotal})</h2>
        ${approvedTotal === 0
          ? html`<div class="empty">No approved maintenance sessions.</div>`
          : html`
              <div class="list">
                ${approvedSessions.map((s) => {
                  const host = machineMap.get(s.machine_id)?.hostname || s.hostname || s.machine_id;
                  const modeLabel = s.session_mode === 'unattended' ? 'unattended' : 'normal';
                  const isStarting =
                    s.status !== 'active' &&
                    (s.consent_status === 'granted' || s.consent_status === 'unattended_authorized');
                  const statusLabel = isStarting
                    ? 'starting…'
                    : s.status === 'active'
                      ? 'approved'
                      : 'awaiting consent';
                  const badgeCls = s.status === 'active' ? 'ok' : 'warn';
                  return html`
                    <div class="item">
                      <div class="row">
                        <button type="button" class="host-link" @click=${() => openDeviceDetails(s.machine_id)}>
                          ${host}
                        </button>
                        <span class="pill ${badgeCls}">${modeLabel} • ${statusLabel}</span>
                      </div>
                      <div class="meta">
                        ${this.formatReference(s.ticket_ref, s.reason)} • Tech: ${s.technician_name}
                      </div>
                      <div class="meta">
                        Until ${formatUntilTime(s.expires_at, this.nowMs)} (${formatRemainingDuration(s.expires_at, this.nowMs)} left)
                      </div>
                      ${canOperate
                        ? html`
                            <div class="actions">
                              ${s.status === 'active' && s.viewer_path
                                ? html`<a class="btn" href=${s.viewer_path} target="_blank" rel="noopener">Connect</a>`
                                : isStarting
                                  ? html`<button type="button" class="btn" disabled>Starting…</button>`
                                  : html`<button type="button" class="btn" disabled>Awaiting Consent…</button>`}
                              <button type="button" class="danger" @click=${() => this.onStop(s)}>
                                Stop & Purge
                              </button>
                            </div>
                          `
                        : nothing}
                    </div>
                  `;
                })}
                ${approvedGrants.map((g) => {
                  const machine = machineMap.get(g.machine_id);
                  const host = machine?.hostname || g.hostname || g.machine_id;
                  const windowActive = isUnattendedGrantActive(g, this.nowMs);
                  const machineOnline = machine ? machine.connected : true;
                  const machineApproved = machine ? (machine.approval_status || 'approved') === 'approved' : true;
                  const isConnecting = this.connectingGrantId === g.id;
                  const disabledReason = !windowActive
                    ? `Maintenance window starts at ${formatUntilTime(g.approved_start, this.nowMs)}`
                    : !machineOnline
                      ? 'Endpoint is offline'
                      : !machineApproved
                        ? 'Endpoint is not approved'
                        : '';
                  return html`
                    <div class="item">
                      <div class="row">
                        <button type="button" class="host-link" @click=${() => openDeviceDetails(g.machine_id)}>
                          ${host}
                        </button>
                        <span style="display:inline-flex;gap:0.35rem;flex-wrap:wrap;align-items:center">
                          <span class="pill ${windowActive ? 'ok' : 'warn'}">
                            unattended • ${windowActive ? 'approved' : 'scheduled'}
                          </span>
                          ${g.has_unlock_credential ? html`<span class="pill accent">Unlock ready</span>` : nothing}
                        </span>
                      </div>
                      <div class="meta">
                        ${this.formatReference(g.ticket_ref, g.reason)} • By: ${g.requested_by_name}${g.approved_by_user
                          ? ` • Approved: ${g.approved_by_user}`
                          : ''}
                      </div>
                      <div class="meta">
                        ${windowActive
                          ? `Until ${formatUntilTime(g.approved_end, this.nowMs)} (${formatRemainingDuration(g.approved_end, this.nowMs)} left)`
                          : `Starts ${formatUntilTime(g.approved_start, this.nowMs)} · Until ${formatUntilTime(g.approved_end, this.nowMs)}`}
                      </div>
                      ${canOperate
                        ? html`
                            <div class="actions">
                              <button
                                type="button"
                                class="btn"
                                ?disabled=${!windowActive || !machineOnline || !machineApproved || isConnecting}
                                title=${disabledReason}
                                @click=${() => this.onConnectGrant(g, host)}
                              >
                                ${isConnecting ? 'Connecting…' : 'Connect'}
                              </button>
                              <button
                                type="button"
                                class="danger"
                                ?disabled=${isConnecting}
                                @click=${() => this.onRevokeGrant(g)}
                              >
                                Revoke
                              </button>
                            </div>
                          `
                        : nothing}
                    </div>
                  `;
                })}
              </div>
            `}
      </section>
    `;
  }
}

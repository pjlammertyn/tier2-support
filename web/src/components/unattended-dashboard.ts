import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeSessionByMachine,
  apiFetch,
  auditVerify,
  connectUnattendedGrant,
  currentUser,
  getOpenUnattendedGrant,
  machines,
  predefinedUnattendedMachines,
  refreshUnattendedDashboard,
  revokeUnattendedGrant,
  sessionStartTarget,
  setNotice,
  unattendedAuditLogs,
  unattendedGrants,
  unattendedRequestTarget,
  upsertMachine,
  verifyAuditChain,
  type Machine,
  type UnattendedGrant,
} from '../state/store.js';

@customElement('unattended-dashboard')
export class UnattendedDashboard extends SignalWatcher(LitElement) {
  @state() private nowMs = Date.now();
  @state() private selectedMachineId = '';
  @state() private justification = '';
  private timerId: number | null = null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: 1.25rem;
    }
    section {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1rem;
    }
    .hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 0.75rem;
    }
    h2 {
      margin: 0;
      font-size: 1.05rem;
    }
    .policy-form {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.9rem;
      align-items: center;
    }
    select,
    input {
      font: inherit;
      font-size: 0.86rem;
      padding: 0.4rem 0.65rem;
      border: 1px solid var(--border-color);
      border-radius: 6px;
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    input.grow {
      flex: 1 1 240px;
    }
    button {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.38rem 0.7rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
    }
    button.danger {
      color: var(--danger);
      border-color: var(--danger);
      background: transparent;
    }
    button:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(440px, 65vh);
      container-type: inline-size;
      border: 1px solid var(--border-color);
      border-radius: 8px;
    }
    table {
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.85rem;
    }
    thead {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--bg-muted);
    }
    th,
    td {
      text-align: left;
      padding: 0.55rem 0.7rem;
      border-bottom: 1px solid var(--border-color);
      vertical-align: top;
    }
    tbody th {
      position: sticky;
      inset-inline-start: 0;
      background: var(--bg-surface);
      font-weight: 600;
    }
    .pill {
      display: inline-block;
      font-size: 0.74rem;
      padding: 0.12rem 0.45rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
    }
    .pill.ok {
      color: var(--ok);
      border-color: var(--ok);
    }
    .pill.warn {
      color: var(--warn);
      border-color: var(--warn);
    }
    .pill.danger {
      color: var(--danger);
      border-color: var(--danger);
      font-weight: 600;
    }
    .sub {
      color: var(--text-muted);
      font-size: 0.78rem;
    }
    @container (width < 600px) {
      table,
      thead,
      tbody,
      tr,
      th,
      td {
        display: block;
      }
      thead {
        display: none;
      }
      tr {
        margin-block-end: 0.75rem;
        border-bottom: 2px solid var(--border-color);
      }
      tbody th {
        position: sticky;
        inset-block-start: 0;
        z-index: 2;
        background: var(--bg-muted);
      }
      td[data-label]::before {
        content: attr(data-label) ': ';
        font-weight: 600;
        color: var(--text-muted);
      }
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void refreshUnattendedDashboard();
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

  private async togglePredefinedPolicy(machineId: string, enable: boolean, justification: string): Promise<void> {
    try {
      const updated = await apiFetch<Machine>(`/api/machines/${machineId}/unattended-policy`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ unattended_predefined: enable, justification }),
      });
      upsertMachine(updated);
      setNotice('ok', `${updated.hostname} predefined unattended policy ${enable ? 'enabled' : 'disabled'}.`);
      this.justification = '';
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed updating policy');
    }
  }

  private onConnectUnattended(machineId: string, hostname: string, defaultTicket = '', defaultReason = ''): void {
    sessionStartTarget.set({
      machineId,
      hostname,
      mode: 'unattended',
      defaultTicket,
      defaultReason,
    });
  }

  private async onConnectGrant(g: UnattendedGrant): Promise<void> {
    try {
      await connectUnattendedGrant(g, g.hostname || g.machine_id);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed connecting unattended session');
    }
  }

  private async onRevokeGrant(g: UnattendedGrant): Promise<void> {
    try {
      await revokeUnattendedGrant(g.id, 'revoked_from_dashboard');
      setNotice('info', `Revoked grant ${g.id}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed revoking grant');
    }
  }

  private isGrantWindowActive(g: UnattendedGrant): boolean {
    if (g.status !== 'approved' || !g.approved_start || !g.approved_end) return false;
    const s = new Date(g.approved_start).getTime();
    const e = new Date(g.approved_end).getTime();
    return this.nowMs >= s && this.nowMs < e;
  }

  private grantCountdown(g: UnattendedGrant): string {
    if (g.status !== 'approved' || !g.approved_start || !g.approved_end) return '—';
    const s = new Date(g.approved_start).getTime();
    const e = new Date(g.approved_end).getTime();
    if (this.nowMs < s) {
      const mins = Math.ceil((s - this.nowMs) / 60000);
      return `Starts in ${mins}m`;
    }
    if (this.nowMs >= e) return 'Ended';
    const remSec = Math.floor((e - this.nowMs) / 1000);
    return `${Math.floor(remSec / 60)}m ${String(remSec % 60).padStart(2, '0')}s left`;
  }

  render() {
    const role = currentUser.get()?.role ?? 'auditor';
    const isAdmin = role === 'admin';
    const canOperate = role === 'admin' || role === 'technician';
    const allMachines = machines.get();
    const predefined = predefinedUnattendedMachines.get();
    const grants = unattendedGrants.get();
    const logs = unattendedAuditLogs.get();
    const verify = auditVerify.get();
    const activeByMachine = activeSessionByMachine.get();

    return html`
      <section aria-labelledby="predefined-heading">
        <div class="hdr">
          <h2 id="predefined-heading">Predefined Unattended Clients (${predefined.length})</h2>
          <button type="button" @click=${() => refreshUnattendedDashboard()}>Refresh</button>
        </div>

        ${isAdmin
          ? html`
              <form
                class="policy-form"
                @submit=${(e: Event) => {
                  e.preventDefault();
                  if (this.selectedMachineId) {
                    void this.togglePredefinedPolicy(this.selectedMachineId, true, this.justification);
                  }
                }}
              >
                <select
                  aria-label="Select machine to authorize for predefined unattended access"
                  .value=${this.selectedMachineId}
                  @change=${(e: Event) => (this.selectedMachineId = (e.target as HTMLSelectElement).value)}
                >
                  <option value="">Select endpoint...</option>
                  ${allMachines.map((m) => html`<option value=${m.id}>${m.hostname} (${m.lan_ip})</option>`)}
                </select>
                <input
                  class="grow"
                  required
                  placeholder="Mandatory CyFun justification (e.g. Unattended kiosk server)"
                  .value=${this.justification}
                  @input=${(e: Event) => (this.justification = (e.target as HTMLInputElement).value)}
                />
                <button type="submit" class="primary" ?disabled=${!this.selectedMachineId}>
                  Add Predefined Client
                </button>
              </form>
            `
          : nothing}

        <div tabindex="0" role="region" aria-labelledby="predefined-heading" class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Justification</th>
                <th>Configured By</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${predefined.length === 0
                ? html`<tr><td colspan="5">No predefined unattended clients configured.</td></tr>`
                : predefined.map(
                    (m) => html`
                      <tr>
                        <th>${m.hostname}</th>
                        <td data-label="Justification">${m.unattended_justification || '—'}</td>
                        <td data-label="Configured By">${m.unattended_configured_by || '—'}</td>
                        <td data-label="Status">
                          <span class="pill ${m.connected ? 'ok' : ''}">${m.connected ? 'Online' : 'Offline'}</span>
                        </td>
                        <td data-label="Actions">
                          ${canOperate
                            ? html`<button
                                type="button"
                                class="primary"
                                ?disabled=${!m.connected || activeByMachine.has(m.id)}
                                title=${activeByMachine.has(m.id) ? 'Session already active on this device' : ''}
                                @click=${() => this.onConnectUnattended(m.id, m.hostname)}
                              >
                                Connect Unattended
                              </button>`
                            : nothing}
                          ${isAdmin
                            ? html`<button
                                type="button"
                                class="danger"
                                @click=${() => this.togglePredefinedPolicy(m.id, false, 'Removed by admin')}
                              >
                                Remove
                              </button>`
                            : nothing}
                        </td>
                      </tr>
                    `
                  )}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="grants-heading">
        <div class="hdr">
          <h2 id="grants-heading">Maintenance Window Grants (${grants.length})</h2>
          ${canOperate && allMachines.length > 0
            ? html`
                <button
                  type="button"
                  class="primary"
                  @click=${() => {
                    const target = allMachines.find(
                      (m) => m.connected && !activeByMachine.has(m.id) && !getOpenUnattendedGrant(m.id, this.nowMs)
                    );
                    if (target) {
                      unattendedRequestTarget.set(target);
                    } else {
                      setNotice('error', 'No connected idle endpoint without an active or pending unattended window is available.');
                    }
                  }}
                >
                  New Maintenance Window Request
                </button>
              `
            : nothing}
        </div>

        <div tabindex="0" role="region" aria-labelledby="grants-heading" class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Ticket / Reason</th>
                <th>Proposed vs Approved Window</th>
                <th>Approver & Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${grants.length === 0
                ? html`<tr><td colspan="5">No unattended maintenance window grants recorded.</td></tr>`
                : grants.map((g) => {
                    const active = this.isGrantWindowActive(g);
                    const machine = allMachines.find((m) => m.id === g.machine_id);
                    const machineOnline = machine ? machine.connected : true;
                    const pillCls =
                      g.status === 'approved'
                        ? 'ok'
                        : g.status === 'blocked_conflict' || g.status === 'denied'
                        ? 'danger'
                        : 'warn';
                    return html`
                      <tr>
                        <th>${g.hostname || g.machine_id}</th>
                        <td data-label="Ticket / Reason">
                          <strong>${g.ticket_ref || g.reason || '—'}</strong>
                          ${g.ticket_ref && g.reason ? html`<div class="sub">${g.reason}</div>` : nothing}
                          <div class="sub">${g.requested_by_name}</div>
                        </td>
                        <td data-label="Window">
                          <div class="sub">Proposed: ${new Date(g.proposed_start).toLocaleString()} → ${new Date(g.proposed_end).toLocaleString()}</div>
                          ${g.approved_start && g.approved_end
                            ? html`<div>
                                Approved: ${new Date(g.approved_start).toLocaleString()} → ${new Date(g.approved_end).toLocaleString()}
                                ${g.user_adjusted ? html`<span class="pill warn">User Adjusted</span>` : nothing}
                              </div>`
                            : nothing}
                          <div class="sub">${this.grantCountdown(g)}</div>
                        </td>
                        <td data-label="Status">
                          <span class="pill ${pillCls}">${g.status}</span>
                          <div class="sub">${g.approved_by_user || g.revoke_reason || ''}</div>
                        </td>
                        <td data-label="Actions">
                          ${canOperate && g.status === 'approved'
                            ? html`<button
                                type="button"
                                class="primary"
                                ?disabled=${!active || !machineOnline || activeByMachine.has(g.machine_id)}
                                title=${activeByMachine.has(g.machine_id)
                                  ? 'Session already active on this device'
                                  : !machineOnline
                                    ? 'Endpoint is offline'
                                    : !active
                                      ? 'Maintenance window is not currently active'
                                      : ''}
                                @click=${() => this.onConnectGrant(g)}
                              >
                                Connect Unattended
                              </button>`
                            : nothing}
                          ${canOperate && (g.status === 'pending_user_approval' || g.status === 'approved')
                            ? html`<button type="button" class="danger" @click=${() => this.onRevokeGrant(g)}>Revoke</button>`
                            : nothing}
                        </td>
                      </tr>
                    `;
                  })}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="unatt-audit-heading">
        <div class="hdr">
          <h2 id="unatt-audit-heading">Unattended Activity & Audit Log (${logs.length})</h2>
          ${role === 'admin' || role === 'auditor'
            ? html`
                <div>
                  ${verify
                    ? html`<span class="pill ${verify.valid ? 'ok' : 'danger'}">
                        Chain ${verify.valid ? 'Verified' : `Broken @ #${verify.first_broken_id}`} (${verify.verified_rows} rows)
                      </span>`
                    : nothing}
                  <button type="button" @click=${() => verifyAuditChain()}>Verify SHA-256 Chain</button>
                </div>
              `
            : nothing}
        </div>

        <div tabindex="0" role="region" aria-labelledby="unatt-audit-heading" class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Timestamp</th>
                <th>Action</th>
                <th>Actor</th>
                <th>Ticket</th>
                <th>Metadata</th>
              </tr>
            </thead>
            <tbody>
              ${logs.length === 0
                ? html`<tr><td colspan="6">No unattended audit events logged yet.</td></tr>`
                : logs.map(
                    (row) => html`
                      <tr>
                        <th>#${row.id}</th>
                        <td data-label="Timestamp">${new Date(row.timestamp).toLocaleString()}</td>
                        <td data-label="Action">
                          <span class="pill ${row.action === 'UNATTENDED_SELF_APPROVAL_BLOCKED' ? 'danger' : ''}">
                            ${row.action}
                          </span>
                        </td>
                        <td data-label="Actor">${row.actor_id} (${row.actor_role})</td>
                        <td data-label="Ticket">${row.ticket_ref || '—'}</td>
                        <td data-label="Metadata" class="sub">${row.metadata_json}</td>
                      </tr>
                    `
                  )}
            </tbody>
          </table>
        </div>
      </section>
    `;
  }
}

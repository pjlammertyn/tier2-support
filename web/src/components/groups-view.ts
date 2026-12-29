import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeView,
  currentUser,
  deviceGroupFilter,
  deviceGroups,
  machines,
  refreshGroups,
  renameGroup,
  setNotice,
  updateMachineMetadata,
} from '../state/store.js';

@customElement('groups-view')
export class GroupsView extends SignalWatcher(LitElement) {
  @state() private loading = false;
  @state() private renamingFrom: string | null = null;
  @state() private renameDraft = '';
  @state() private assignMachineId = '';
  @state() private assignGroup = '';
  @state() private assignTags = '';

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
    button,
    input,
    select {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.42rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
      color: var(--text-main);
    }
    button {
      cursor: pointer;
      background: var(--bg-muted);
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1rem 1.1rem;
      box-shadow: var(--shadow-sm);
      margin-bottom: 1rem;
    }
    .card h2 {
      margin: 0 0 0.75rem 0;
      font-size: 0.98rem;
    }
    .assign-row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.6rem;
      align-items: end;
    }
    .assign-row label {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.78rem;
      color: var(--text-muted);
      flex: 1 1 180px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.84rem;
    }
    th,
    td {
      text-align: left;
      padding: 0.65rem 0.75rem;
      border-bottom: 1px solid var(--border-color);
    }
    th {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      background: var(--bg-muted);
    }
    tr:last-child td {
      border-bottom: none;
    }
    .link-btn {
      font: inherit;
      font-weight: 600;
      color: var(--accent);
      background: transparent;
      border: none;
      padding: 0;
      cursor: pointer;
    }
    .link-btn:hover {
      text-decoration: underline;
    }
    .pill {
      font-size: 0.73rem;
      font-weight: 600;
      padding: 0.14rem 0.5rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
    }
    .pill.ok {
      color: var(--ok);
      border-color: color-mix(in srgb, var(--ok) 45%, transparent);
      background: var(--ok-soft);
    }
    .pill.warn {
      color: var(--warn);
      border-color: color-mix(in srgb, var(--warn) 45%, transparent);
      background: var(--warn-soft);
    }
    .pill.danger {
      color: var(--danger);
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
      background: var(--danger-soft);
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
      await refreshGroups();
    } finally {
      this.loading = false;
    }
  }

  private openGroupDevices(groupName: string): void {
    deviceGroupFilter.set(groupName);
    activeView.set('fleet');
  }

  private async onConfirmRename(e: Event, oldName: string): Promise<void> {
    e.preventDefault();
    const next = this.renameDraft.trim();
    if (!next) return;
    try {
      await renameGroup(oldName, next);
      this.renamingFrom = null;
      setNotice('ok', `Renamed group "${oldName}" to "${next}".`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Rename failed');
    }
  }

  private async onAssignDevice(e: Event): Promise<void> {
    e.preventDefault();
    const target = machines.get().find((m) => m.id === this.assignMachineId);
    if (!target) return;
    try {
      await updateMachineMetadata(
        target.id,
        this.assignGroup.trim(),
        this.assignTags.trim() || (target.tags ?? ''),
        target.comments ?? ''
      );
      this.assignGroup = '';
      this.assignTags = '';
      await this.reload();
      setNotice('ok', `Updated group assignment for ${target.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed updating device group');
    }
  }

  render() {
    const groups = deviceGroups.get();
    const allMachines = machines.get();
    const role = currentUser.get()?.role ?? 'auditor';
    const canEdit = role === 'admin' || role === 'technician';

    if (!this.assignMachineId && allMachines.length > 0) {
      this.assignMachineId = allMachines[0].id;
    }

    return html`
      <div class="hdr">
        <h1>Device Groups</h1>
        <button type="button" ?disabled=${this.loading} @click=${() => this.reload()}>
          ${this.loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      ${canEdit && allMachines.length > 0
        ? html`
            <section class="card">
              <h2>Assign Device to Group</h2>
              <form class="assign-row" @submit=${this.onAssignDevice}>
                <label>
                  Device
                  <select
                    .value=${this.assignMachineId}
                    @change=${(e: Event) => {
                      const id = (e.target as HTMLSelectElement).value;
                      this.assignMachineId = id;
                      const m = allMachines.find((item) => item.id === id);
                      if (m) {
                        this.assignGroup = m.group_name ?? '';
                        this.assignTags = m.tags ?? '';
                      }
                    }}
                  >
                    ${allMachines.map(
                      (m) => html`<option value=${m.id}>${m.hostname} (${m.group_name || 'Ungrouped'})</option>`
                    )}
                  </select>
                </label>
                <label>
                  Group Name
                  <input
                    placeholder="e.g. Clinical COWs, Lab, Kiosk"
                    .value=${this.assignGroup}
                    @input=${(e: Event) => (this.assignGroup = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <label>
                  Tags (comma-separated)
                  <input
                    placeholder="e.g. ward-3, critical"
                    .value=${this.assignTags}
                    @input=${(e: Event) => (this.assignTags = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <button type="submit" class="primary">Assign</button>
              </form>
            </section>
          `
        : nothing}

      <section class="card" style="padding:0; overflow:hidden;">
        ${groups.length === 0
          ? html`<div class="empty">No device groups found yet.</div>`
          : html`
              <table>
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Devices</th>
                    <th>Online</th>
                    <th>Pending Approval</th>
                    <th>Predefined Unattended</th>
                    <th>Alerts</th>
                    <th>Policy</th>
                    <th style="text-align:right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  ${groups.map((g) => html`
                    <tr>
                      <td>
                        ${this.renamingFrom === g.name
                          ? html`
                              <form style="display:flex;gap:0.4rem;" @submit=${(e: Event) => this.onConfirmRename(e, g.name)}>
                                <input
                                  .value=${this.renameDraft}
                                  @input=${(e: Event) => (this.renameDraft = (e.target as HTMLInputElement).value)}
                                />
                                <button type="submit" class="primary">Save</button>
                                <button type="button" @click=${() => (this.renamingFrom = null)}>Cancel</button>
                              </form>
                            `
                          : html`
                              <button type="button" class="link-btn" @click=${() => this.openGroupDevices(g.name)}>
                                ${g.name}
                              </button>
                            `}
                      </td>
                      <td><strong>${g.total_devices}</strong></td>
                      <td><span class="pill ${g.online_devices > 0 ? 'ok' : ''}">${g.online_devices}</span></td>
                      <td>${g.pending_devices > 0 ? html`<span class="pill warn">${g.pending_devices}</span>` : '0'}</td>
                      <td>${g.predefined_unattended}</td>
                      <td>${g.integrity_alerts > 0 ? html`<span class="pill danger">${g.integrity_alerts}</span>` : '0'}</td>
                      <td>
                        ${g.has_policy_override
                          ? html`<span class="pill ok">Custom Override</span>`
                          : html`<span class="pill">Global Default</span>`}
                      </td>
                      <td style="text-align:right;">
                        <button type="button" @click=${() => this.openGroupDevices(g.name)}>View Devices</button>
                        ${canEdit && g.name !== 'Ungrouped' && this.renamingFrom !== g.name
                          ? html`
                              <button
                                type="button"
                                @click=${() => {
                                  this.renamingFrom = g.name;
                                  this.renameDraft = g.name;
                                }}
                              >
                                Rename
                              </button>
                            `
                          : nothing}
                      </td>
                    </tr>
                  `)}
                </tbody>
              </table>
            `}
      </section>
    `;
  }
}

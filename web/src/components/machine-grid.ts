import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeSessionByMachine,
  approveMachine,
  currentUser,
  deviceGroupFilter,
  deviceStatusFilter,
  deviceViewMode,
  filteredMachines,
  formatUntilTime,
  getOpenUnattendedGrant,
  isUnattendedGrantActive,
  machines,
  openDeviceDetails,
  searchQuery,
  sessionStartTarget,
  setDeviceViewMode,
  setNotice,
  unattendedRequestTarget,
  type DeviceStatusFilter,
  type Machine,
} from '../state/store.js';

type SortKey = 'hostname' | 'group_name' | 'logged_in_user' | 'agent_version' | 'last_seen_at' | 'connected';

function formatRelativeTime(iso: string): string {
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso || '—';
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const days = Math.floor(hr / 24);
  return `${days}d ago`;
}

function csvEscape(v: string): string {
  let s = v ?? '';
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

@customElement('machine-grid')
export class MachineGrid extends SignalWatcher(LitElement) {
  @state() private sortKey: SortKey = 'hostname';
  @state() private sortDir: 'asc' | 'desc' = 'asc';
  @state() private nowMs = Date.now();
  private timerId: number | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.timerId = window.setInterval(() => {
      this.nowMs = Date.now();
    }, 10000);
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.timerId !== null) {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
  }

  static styles = css`
    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    :host {
      display: block;
      min-width: 0;
    }
    .status-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.9rem;
    }
    .stat-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      font: inherit;
      font-size: 0.83rem;
      font-weight: 500;
      padding: 0.42rem 0.78rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
      color: var(--text-muted);
      cursor: pointer;
    }
    .stat-pill strong {
      color: var(--text-main);
      font-weight: 700;
    }
    .stat-pill.active {
      border-color: var(--accent);
      background: var(--accent-soft);
      color: var(--text-main);
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 999px;
      background: var(--text-muted);
    }
    .dot.ok {
      background: var(--ok);
    }
    .dot.accent {
      background: var(--accent);
    }
    .dot.danger {
      background: var(--danger);
    }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 0.6rem;
      margin-bottom: 0.85rem;
      align-items: center;
      padding: 0.65rem 0.75rem;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
    }
    input[type='search'] {
      font: inherit;
      font-size: 0.86rem;
      padding: 0.46rem 0.75rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
      flex: 1 1 240px;
    }
    .toolbar-actions {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      flex-wrap: wrap;
    }
    .segmented {
      display: inline-flex;
      border: 1px solid var(--border-color);
      border-radius: var(--radius-md);
      overflow: hidden;
      background: var(--bg-muted);
    }
    .segmented button {
      border: none;
      border-radius: 0;
      padding: 0.4rem 0.7rem;
      background: transparent;
      color: var(--text-muted);
      font: inherit;
      font-size: 0.82rem;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }
    .segmented button.active {
      background: var(--bg-surface);
      color: var(--text-main);
      font-weight: 600;
    }
    select.btn,
    button.btn {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.42rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.btn:hover {
      background: var(--bg-hover);
    }

    .table-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }
    .table-scroll {
      overflow-x: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border-color) transparent;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }
    thead th {
      text-align: left;
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      padding: 0.6rem 0.55rem;
      border-bottom: 1px solid var(--border-color);
      background: var(--bg-muted);
      white-space: nowrap;
    }
    .sort-btn {
      font: inherit;
      font-size: inherit;
      text-transform: inherit;
      letter-spacing: inherit;
      color: inherit;
      background: none;
      border: none;
      padding: 0;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
    }
    .sort-btn.active {
      color: var(--accent);
    }
    tbody tr {
      border-bottom: 1px solid var(--border-color);
      transition: background 100ms ease;
    }
    tbody tr:last-child {
      border-bottom: none;
    }
    tbody tr:hover {
      background: var(--bg-hover);
    }
    tbody td {
      padding: 0.58rem 0.55rem;
      vertical-align: middle;
    }

    .device-cell {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      min-width: 140px;
    }
    .os-icon {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: var(--accent-soft);
      color: var(--accent);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .os-icon svg {
      width: 15px;
      height: 15px;
      fill: currentColor;
    }
    .host-link {
      font: inherit;
      font-weight: 600;
      font-size: 0.88rem;
      color: var(--text-main);
      background: none;
      border: none;
      padding: 0;
      cursor: pointer;
      text-align: left;
    }
    .host-link:hover {
      color: var(--accent);
      text-decoration: underline;
    }
    .sub-line {
      font-size: 0.75rem;
      color: var(--text-muted);
      margin-top: 0.1rem;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      white-space: nowrap;
    }
    .ver-stack {
      display: flex;
      flex-wrap: wrap;
      gap: 0.25rem;
    }
    .chip {
      font-size: 0.72rem;
      padding: 0.1rem 0.45rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      white-space: nowrap;
    }
    .chip.ok {
      border-color: color-mix(in srgb, var(--ok) 45%, transparent);
      background: var(--ok-soft);
      color: var(--ok);
      font-weight: 600;
    }
    .chip.warn {
      border-color: color-mix(in srgb, var(--warn) 45%, transparent);
      background: var(--warn-soft);
      color: var(--warn);
      font-weight: 600;
    }
    .chip.danger {
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
      background: var(--danger-soft);
      color: var(--danger);
      font-weight: 600;
    }
    .chip.accent {
      border-color: color-mix(in srgb, var(--accent) 45%, transparent);
      background: var(--accent-soft);
      color: var(--accent);
      font-weight: 600;
    }
    .comment-cell {
      max-width: 120px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--text-muted);
    }
    .row-actions {
      display: flex;
      gap: 0.25rem;
      flex-wrap: nowrap;
      justify-content: flex-end;
    }
    .row-actions button {
      font: inherit;
      font-size: 0.75rem;
      padding: 0.26rem 0.5rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
      white-space: nowrap;
    }
    .row-actions button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    .row-actions button:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
      gap: 1rem;
    }
    .empty {
      padding: 2.25rem 1rem;
      text-align: center;
      color: var(--text-muted);
      border: 1px dashed var(--border-color);
      border-radius: var(--radius-lg);
      background: var(--bg-surface);
    }
  `;

  private setSort(key: SortKey): void {
    if (this.sortKey === key) {
      this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      this.sortKey = key;
      this.sortDir = key === 'last_seen_at' || key === 'connected' ? 'desc' : 'asc';
    }
  }

  private sortItems(items: Machine[]): Machine[] {
    const dir = this.sortDir === 'asc' ? 1 : -1;
    return [...items].sort((a, b) => {
      switch (this.sortKey) {
        case 'connected':
          return (Number(a.connected) - Number(b.connected)) * dir || a.hostname.localeCompare(b.hostname);
        case 'group_name':
          return (a.group_name || 'Ungrouped').localeCompare(b.group_name || 'Ungrouped') * dir;
        case 'last_seen_at':
          return (new Date(a.last_seen_at).getTime() - new Date(b.last_seen_at).getTime()) * dir;
        case 'agent_version':
          return (a.agent_version || '').localeCompare(b.agent_version || '') * dir;
        case 'logged_in_user':
          return (a.logged_in_user || '').localeCompare(b.logged_in_user || '') * dir;
        default:
          return a.hostname.localeCompare(b.hostname) * dir;
      }
    });
  }

  private formatUser(m: Machine): string {
    if (!m.connected) {
      return m.logged_in_user ? `${m.logged_in_user} (last seen)` : '—';
    }
    if (!m.logged_in_user || m.session_state === 'no_user') {
      return 'No user signed in';
    }
    if (m.session_state === 'locked') {
      return `${m.logged_in_user} (locked)`;
    }
    return `${m.logged_in_user} (active)`;
  }

  private exportCSV(items: Machine[]): void {
    const headers = [
      'id',
      'hostname',
      'lan_ip',
      'os_version',
      'connected',
      'logged_in_user',
      'session_state',
      'agent_version',
      'tailremote_version',
      'unattended_predefined',
      'integrity_ok',
      'comments',
      'last_seen_at',
    ];
    const lines = [headers.join(',')];
    for (const m of items) {
      lines.push(
        [
          m.id,
          m.hostname,
          m.lan_ip,
          m.os_version,
          String(m.connected),
          m.logged_in_user,
          m.session_state,
          m.agent_version,
          m.tailremote_version,
          String(m.unattended_predefined),
          String(m.integrity_ok),
          m.comments ?? '',
          m.last_seen_at,
        ]
          .map(csvEscape)
          .join(',')
      );
    }
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tier2-devices-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  private resetFilters(): void {
    searchQuery.set('');
    deviceStatusFilter.set('all');
    deviceGroupFilter.set('all');
  }

  private async onApprove(m: Machine): Promise<void> {
    try {
      await approveMachine(m.id);
      setNotice('ok', `Approved device ${m.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed approving device');
    }
  }

  private renderSortHeader(key: SortKey, label: string) {
    const active = this.sortKey === key;
    const arrow = active ? (this.sortDir === 'asc' ? '↑' : '↓') : '';
    return html`
      <th aria-sort=${active ? (this.sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
        <button type="button" class="sort-btn ${active ? 'active' : ''}" @click=${() => this.setSort(key)}>
          <span>${label}</span>
          ${arrow ? html`<span>${arrow}</span>` : nothing}
        </button>
      </th>
    `;
  }

  render() {
    const all = machines.get();
    const activeMap = activeSessionByMachine.get();
    const onlineCount = all.filter((m) => m.connected).length;
    const offlineCount = all.length - onlineCount;
    const activeSessCount = all.filter((m) => activeMap.has(m.id)).length;
    const alertCount = all.filter((m) => !m.integrity_ok).length;
    const pendingCount = all.filter((m) => m.approval_status === 'pending').length;
    const revokedCount = all.filter((m) => m.approval_status === 'revoked').length;

    const groupSet = new Set<string>();
    let hasUngrouped = false;
    for (const m of all) {
      const g = (m.group_name ?? '').trim();
      if (g) groupSet.add(g);
      else hasUngrouped = true;
    }
    const groups = Array.from(groupSet).sort((a, b) => a.localeCompare(b));
    if (hasUngrouped) groups.push('Ungrouped');

    const statusFilter = deviceStatusFilter.get();
    const groupFilter = deviceGroupFilter.get();
    const viewMode = deviceViewMode.get();
    const q = searchQuery.get();
    const items = this.sortItems(filteredMachines.get());

    const role = currentUser.get()?.role ?? 'auditor';
    const canOperate = role === 'admin' || role === 'technician';
    const isAdmin = role === 'admin';

    const setStatus = (f: DeviceStatusFilter) => deviceStatusFilter.set(f);

    return html`
      <div class="status-pills" role="group" aria-label="Filter devices by status">
        <button type="button" class="stat-pill ${statusFilter === 'all' ? 'active' : ''}" @click=${() => setStatus('all')}>
          <strong>${all.length}</strong> Devices
        </button>
        <button type="button" class="stat-pill ${statusFilter === 'online' ? 'active' : ''}" @click=${() => setStatus('online')}>
          <span class="dot ok"></span><strong>${onlineCount}</strong> Online
        </button>
        <button type="button" class="stat-pill ${statusFilter === 'offline' ? 'active' : ''}" @click=${() => setStatus('offline')}>
          <span class="dot"></span><strong>${offlineCount}</strong> Offline
        </button>
        <button
          type="button"
          class="stat-pill ${statusFilter === 'active_session' ? 'active' : ''}"
          @click=${() => setStatus('active_session')}
        >
          <span class="dot accent"></span><strong>${activeSessCount}</strong> In Session
        </button>
        ${pendingCount > 0
          ? html`
              <button
                type="button"
                class="stat-pill ${statusFilter === 'pending' ? 'active' : ''}"
                @click=${() => setStatus('pending')}
              >
                <span class="dot" style="background:var(--warn)"></span><strong>${pendingCount}</strong> Pending
              </button>
            `
          : nothing}
        ${revokedCount > 0
          ? html`
              <button
                type="button"
                class="stat-pill ${statusFilter === 'revoked' ? 'active' : ''}"
                @click=${() => setStatus('revoked')}
              >
                <span class="dot danger"></span><strong>${revokedCount}</strong> Revoked
              </button>
            `
          : nothing}
        ${alertCount > 0
          ? html`
              <button
                type="button"
                class="stat-pill ${statusFilter === 'alert' ? 'active' : ''}"
                @click=${() => setStatus('alert')}
              >
                <span class="dot danger"></span><strong>${alertCount}</strong> Alerts
              </button>
            `
          : nothing}
      </div>

      <div class="toolbar">
        <input
          type="search"
          aria-label="Filter endpoints"
          placeholder="Search hostname, LAN IP, group, tag, user, comment..."
          .value=${q}
          @input=${(e: Event) => searchQuery.set((e.target as HTMLInputElement).value)}
        />
        <div class="toolbar-actions">
          <select
            class="btn"
            aria-label="Filter by group"
            .value=${groupFilter}
            @change=${(e: Event) => deviceGroupFilter.set((e.target as HTMLSelectElement).value)}
          >
            <option value="all">All groups</option>
            ${groups.map((g) => html`<option value=${g}>${g}</option>`)}
          </select>
          ${q || statusFilter !== 'all' || groupFilter !== 'all'
            ? html`<button type="button" class="btn" @click=${() => this.resetFilters()}>Reset</button>`
            : nothing}
          <button type="button" class="btn" @click=${() => this.exportCSV(items)} ?disabled=${items.length === 0}>
            Export CSV
          </button>
          <div class="segmented" role="group" aria-label="Device layout mode">
            <button
              type="button"
              class=${viewMode === 'table' ? 'active' : ''}
              @click=${() => setDeviceViewMode('table')}
            >
              Table
            </button>
            <button
              type="button"
              class=${viewMode === 'cards' ? 'active' : ''}
              @click=${() => setDeviceViewMode('cards')}
            >
              Cards
            </button>
          </div>
        </div>
      </div>

      ${items.length === 0
        ? html`<div class="empty">No managed endpoints match the current filter.</div>`
        : viewMode === 'cards'
          ? html`
              <div class="grid">
                ${items.map((m) => html`<machine-card .machine=${m}></machine-card>`)}
              </div>
            `
          : html`
              <div class="table-card">
                <div class="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        ${this.renderSortHeader('hostname', 'Device')}
                        ${this.renderSortHeader('group_name', 'Group')}
                        <th>LAN IP</th>
                        ${this.renderSortHeader('logged_in_user', 'User')}
                        ${this.renderSortHeader('agent_version', 'Versions')}
                        <th>Comment</th>
                        ${this.renderSortHeader('last_seen_at', 'Last Seen')}
                        ${this.renderSortHeader('connected', 'Status')}
                        <th style="text-align:right">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${items.map((m) => {
                        const hasActive = activeMap.has(m.id);
                        const isApproved = (m.approval_status || 'approved') === 'approved';
                        const openGrant = getOpenUnattendedGrant(m.id, this.nowMs);
                        const activeGrant = openGrant && isUnattendedGrantActive(openGrant, this.nowMs) ? openGrant : undefined;
                        return html`
                          <tr>
                            <td>
                              <div class="device-cell">
                                <span class="os-icon" aria-hidden="true">
                                  <svg viewBox="0 0 24 24">
                                    <path d="M3 5.5 10.5 4.4v7.1H3V5.5Zm8.5-1.3L21 2.8v8.7h-9.5V4.2ZM3 12.5h7.5v7.1L3 18.5v-6Zm8.5 0H21v8.7l-9.5-1.4v-7.3Z" />
                                  </svg>
                                </span>
                                <div>
                                  <button type="button" class="host-link" @click=${() => openDeviceDetails(m.id)}>
                                    ${m.hostname}
                                  </button>
                                  <div class="sub-line">
                                    ${m.os_version || 'Windows'}
                                    ${m.unattended_predefined ? html` • <span style="color:var(--warn)">Unattended</span>` : nothing}
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td>
                              ${m.group_name
                                ? html`<span class="chip">${m.group_name}</span>`
                                : html`<span style="color:var(--text-muted)">—</span>`}
                            </td>
                            <td class="mono">${m.lan_ip || '—'}</td>
                            <td>${this.formatUser(m)}</td>
                            <td>
                              <div class="ver-stack">
                                <span class="chip">Agent ${m.agent_version || 'n/a'}</span>
                                <span class="chip">TR ${m.tailremote_version || 'n/a'}</span>
                              </div>
                            </td>
                            <td class="comment-cell" title=${m.comments || ''}>${m.comments || '—'}</td>
                            <td class="mono" title=${m.last_seen_at}>${formatRelativeTime(m.last_seen_at)}</td>
                            <td>
                              <div class="ver-stack">
                                <span class="chip ${m.connected ? 'ok' : ''}">
                                  ● ${m.connected ? 'Online' : 'Offline'}
                                </span>
                                ${m.approval_status === 'pending' ? html`<span class="chip warn">Pending</span>` : nothing}
                                ${m.approval_status === 'revoked' ? html`<span class="chip danger">Revoked</span>` : nothing}
                                ${hasActive ? html`<span class="chip accent">In Session</span>` : nothing}
                                ${activeGrant && !hasActive
                                  ? html`<span class="chip ok" title="Approved unattended maintenance window">
                                      Window until ${formatUntilTime(activeGrant.approved_end, this.nowMs)}
                                    </span>`
                                  : openGrant?.status === 'approved' && !activeGrant && !hasActive
                                    ? html`<span class="chip warn" title="Scheduled unattended maintenance window">
                                        Window ${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)}
                                      </span>`
                                    : openGrant?.status === 'pending_user_approval' && !hasActive
                                      ? html`<span class="chip warn" title="Unattended maintenance window awaiting user approval">
                                          Window Pending
                                        </span>`
                                      : nothing}
                                ${!m.integrity_ok ? html`<span class="chip danger">Alert</span>` : nothing}
                              </div>
                            </td>
                            <td>
                              <div class="row-actions">
                                ${isAdmin && m.approval_status === 'pending'
                                  ? html`
                                      <button type="button" class="primary" @click=${() => this.onApprove(m)}>
                                        Approve
                                      </button>
                                    `
                                  : canOperate
                                    ? html`
                                        <button
                                          type="button"
                                          class="primary"
                                          ?disabled=${!m.connected || !isApproved || hasActive}
                                          title=${hasActive ? 'Session already active on this device' : ''}
                                          @click=${() =>
                                            sessionStartTarget.set({
                                              machineId: m.id,
                                              hostname: m.hostname,
                                              mode: 'attended',
                                            })}
                                        >
                                          Connect
                                        </button>
                                        ${m.unattended_predefined
                                          ? html`
                                              <button
                                                type="button"
                                                ?disabled=${!m.connected || !isApproved || hasActive}
                                                title=${hasActive ? 'Session already active on this device' : ''}
                                                @click=${() =>
                                                  sessionStartTarget.set({
                                                    machineId: m.id,
                                                    hostname: m.hostname,
                                                    mode: 'unattended',
                                                  })}
                                              >
                                                Unattended
                                              </button>
                                            `
                                          : html`
                                              <button
                                                type="button"
                                                ?disabled=${!m.connected || !isApproved || hasActive || Boolean(openGrant)}
                                                title=${hasActive
                                                  ? 'Session already active on this device'
                                                  : activeGrant
                                                    ? `Unattended window already active until ${formatUntilTime(activeGrant.approved_end, this.nowMs)} (connect from Approved Maintenance Sessions)`
                                                    : openGrant?.status === 'approved'
                                                      ? `Unattended window already scheduled (${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)})`
                                                      : openGrant?.status === 'pending_user_approval'
                                                        ? 'Unattended maintenance window request already pending user approval'
                                                        : 'Request a temporary user-approved unattended window'}
                                                @click=${() => unattendedRequestTarget.set(m)}
                                              >
                                                Window
                                              </button>
                                            `}
                                      `
                                    : nothing}
                                <button type="button" @click=${() => openDeviceDetails(m.id)}>Details</button>
                              </div>
                            </td>
                          </tr>
                        `;
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            `}
    `;
  }
}

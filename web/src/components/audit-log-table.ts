import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  auditVerify,
  queryAuditLogs,
  setNotice,
  verifyAuditChain,
  type AuditLogEntry,
  type AuditSortBy,
  type AuditSortDir,
} from '../state/store.js';

type TimePreset = 'all' | '1h' | '24h' | '7d' | '30d' | 'custom';

function actionBadgeTone(action: string): 'danger' | 'warn' | 'ok' | 'neutral' {
  const a = action.toUpperCase();
  if (
    a === 'EMERGENCY_KILL' ||
    a === 'INTEGRITY_VIOLATION' ||
    a === 'AUTH_FAIL' ||
    a.endsWith('_FAILED') ||
    a.endsWith('_REVOKED') ||
    a.endsWith('_BLOCKED') ||
    a.endsWith('_DENIED') ||
    a.includes('KILL')
  ) {
    return 'danger';
  }
  if (a.startsWith('TERMINAL_') || a.startsWith('UNATTENDED_') || a.startsWith('POLICY_')) {
    return 'warn';
  }
  if (
    a.startsWith('FILE_') ||
    a.endsWith('_APPROVED') ||
    a.endsWith('_GRANTED') ||
    a.endsWith('_STARTED') ||
    a.endsWith('_PROMOTED') ||
    a.endsWith('_ENROLLED') ||
    a.endsWith('_CREATED')
  ) {
    return 'ok';
  }
  return 'neutral';
}

function parseMetaSummary(raw: string): Array<[string, string]> {
  if (!raw || raw === '{}') return [];
  try {
    const obj = JSON.parse(raw) as unknown;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return [];
    const out: Array<[string, string]> = [];
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (v === null || v === undefined || v === '') continue;
      const str = typeof v === 'string' ? v : JSON.stringify(v);
      out.push([k, str.length > 48 ? `${str.slice(0, 45)}…` : str]);
      if (out.length >= 4) break;
    }
    return out;
  } catch {
    return [];
  }
}

function prettyJSON(raw: string): string {
  if (!raw) return '{}';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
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

function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso || '—';
  return d.toLocaleString();
}

function computePageWindow(current: number, totalPages: number): Array<number | 'ellipsis'> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages: Array<number | 'ellipsis'> = [1];
  const left = Math.max(2, current - 1);
  const right = Math.min(totalPages - 1, current + 1);
  if (left > 2) pages.push('ellipsis');
  for (let p = left; p <= right; p++) {
    pages.push(p);
  }
  if (right < totalPages - 1) pages.push('ellipsis');
  pages.push(totalPages);
  return pages;
}

@customElement('audit-log-table')
export class AuditLogTable extends SignalWatcher(LitElement) {
  @state() private items: AuditLogEntry[] = [];
  @state() private total = 0;
  @state() private page = 1;
  @state() private pageSize = 25;
  @state() private totalPages = 0;
  @state() private availableActions: string[] = [];
  @state() private availableActors: string[] = [];
  @state() private loading = false;
  @state() private verifying = false;

  @state() private actionFilter = '';
  @state() private actorFilter = '';
  @state() private timePreset: TimePreset = 'all';
  @state() private customFrom = '';
  @state() private customTo = '';
  @state() private searchText = '';
  @state() private unattendedOnly = false;
  @state() private sortBy: AuditSortBy = 'timestamp';
  @state() private sortDir: AuditSortDir = 'desc';
  @state() private expandedIds = new Set<number>();

  private searchTimer: number | undefined;
  private loadSeq = 0;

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

    section.card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }

    .hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      padding: 0.9rem 1rem;
      border-bottom: 1px solid var(--border-color);
    }
    .title-row {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      flex-wrap: wrap;
    }
    h2 {
      margin: 0;
      font-size: 1.05rem;
    }
    .hdr-actions {
      display: flex;
      gap: 0.45rem;
      flex-wrap: wrap;
      align-items: center;
    }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 0.65rem;
      align-items: flex-end;
      padding: 0.75rem 1rem;
      background: var(--bg-muted);
      border-bottom: 1px solid var(--border-color);
    }
    label.filter-field {
      display: flex;
      flex-direction: column;
      gap: 0.22rem;
      font-size: 0.72rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
    }
    label.check-field {
      display: inline-flex;
      align-items: center;
      gap: 0.38rem;
      font-size: 0.82rem;
      color: var(--text-main);
      padding: 0.42rem 0.2rem;
      cursor: pointer;
    }

    select,
    input[type='search'],
    input[type='datetime-local'],
    button {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.62rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    input[type='search'] {
      min-inline-size: 200px;
    }
    button {
      background: var(--bg-surface);
      cursor: pointer;
    }
    button:hover:not(:disabled) {
      background: var(--bg-hover);
    }
    button:disabled {
      opacity: 0.48;
      cursor: not-allowed;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    button.primary:hover:not(:disabled) {
      filter: brightness(1.06);
    }
    button.mini-btn {
      font-size: 0.74rem;
      padding: 0.22rem 0.5rem;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.16rem 0.55rem;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 600;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-muted);
      white-space: nowrap;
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
    .pill.danger {
      color: var(--danger);
      background: var(--danger-soft);
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
    }
    .pill.neutral {
      color: var(--text-main);
    }

    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(560px, 64vh);
      scrollbar-width: thin;
      scrollbar-color: var(--border-color) transparent;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.82rem;
    }
    thead th {
      position: sticky;
      top: 0;
      z-index: 1;
      text-align: left;
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      padding: 0.58rem 0.6rem;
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
      display: inline-flex;
      align-items: center;
      gap: 0.28rem;
      cursor: pointer;
    }
    .sort-btn:hover {
      background: none;
      color: var(--text-main);
    }
    .sort-btn.active {
      color: var(--accent);
    }

    tbody tr {
      border-bottom: 1px solid var(--border-color);
      transition: background 100ms ease;
    }
    tbody tr:hover:not(.detail-row) {
      background: var(--bg-hover);
    }
    tbody tr.detail-row {
      background: var(--bg-canvas);
    }
    tbody td {
      padding: 0.54rem 0.6rem;
      vertical-align: top;
    }

    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.77rem;
      white-space: nowrap;
    }
    .actor-name {
      font-weight: 600;
      color: var(--text-main);
      word-break: break-word;
    }
    .actor-role {
      font-size: 0.73rem;
      color: var(--text-muted);
      text-transform: capitalize;
    }
    .meta-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.28rem;
    }
    .meta-chip {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.72rem;
      padding: 0.1rem 0.4rem;
      border-radius: 4px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      max-width: 240px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .meta-chip .k {
      color: var(--text-muted);
    }
    .hash-cell {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }

    .detail-box {
      padding: 0.75rem 0.85rem;
      display: flex;
      flex-direction: column;
      gap: 0.55rem;
    }
    .detail-hashes {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      font-size: 0.76rem;
      color: var(--text-muted);
    }
    .detail-hashes code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: var(--text-main);
      word-break: break-all;
    }
    pre.json-pre {
      margin: 0;
      padding: 0.65rem 0.75rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.76rem;
      line-height: 1.45;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }

    .footer-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      padding: 0.72rem 1rem;
      border-top: 1px solid var(--border-color);
      background: var(--bg-surface);
      font-size: 0.81rem;
      color: var(--text-muted);
    }
    .pagination-group {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      flex-wrap: wrap;
    }
    .page-btn {
      min-width: 30px;
      padding: 0.28rem 0.52rem;
      font-size: 0.79rem;
      text-align: center;
    }
    .page-btn.active {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 700;
    }
    .empty {
      padding: 2rem 1rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.86rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.fetchPage();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.searchTimer !== undefined) {
      window.clearTimeout(this.searchTimer);
      this.searchTimer = undefined;
    }
  }

  private resolveTimeBounds(): { from?: string; to?: string } {
    const now = Date.now();
    switch (this.timePreset) {
      case '1h':
        return { from: new Date(now - 3600_000).toISOString() };
      case '24h':
        return { from: new Date(now - 24 * 3600_000).toISOString() };
      case '7d':
        return { from: new Date(now - 7 * 24 * 3600_000).toISOString() };
      case '30d':
        return { from: new Date(now - 30 * 24 * 3600_000).toISOString() };
      case 'custom': {
        const out: { from?: string; to?: string } = {};
        if (this.customFrom) {
          const d = new Date(this.customFrom);
          if (!Number.isNaN(d.getTime())) out.from = d.toISOString();
        }
        if (this.customTo) {
          const d = new Date(this.customTo);
          if (!Number.isNaN(d.getTime())) out.to = d.toISOString();
        }
        return out;
      }
      default:
        return {};
    }
  }

  private async fetchPage(): Promise<void> {
    const seq = ++this.loadSeq;
    this.loading = true;
    const { from, to } = this.resolveTimeBounds();
    try {
      const res = await queryAuditLogs({
        action: this.actionFilter || undefined,
        actor: this.actorFilter || undefined,
        q: this.searchText.trim() || undefined,
        unattended_only: this.unattendedOnly || undefined,
        from,
        to,
        sort_by: this.sortBy,
        sort_dir: this.sortDir,
        page: this.page,
        page_size: this.pageSize,
      });
      if (seq !== this.loadSeq) return;
      this.items = res.items ?? [];
      this.total = res.total ?? 0;
      this.page = res.page ?? 1;
      this.pageSize = res.page_size ?? this.pageSize;
      this.totalPages = res.total_pages ?? 0;
      this.availableActions = res.actions ?? [];
      this.availableActors = res.actors ?? [];
    } catch (err) {
      if (seq !== this.loadSeq) return;
      setNotice('error', err instanceof Error ? err.message : 'Failed loading audit logs');
    } finally {
      if (seq === this.loadSeq) {
        this.loading = false;
      }
    }
  }

  private onFilterChanged(): void {
    this.page = 1;
    void this.fetchPage();
  }

  private onSearchInput(val: string): void {
    this.searchText = val;
    if (this.searchTimer !== undefined) {
      window.clearTimeout(this.searchTimer);
    }
    this.searchTimer = window.setTimeout(() => {
      this.searchTimer = undefined;
      this.page = 1;
      void this.fetchPage();
    }, 250);
  }

  private onSort(col: AuditSortBy): void {
    if (this.sortBy === col) {
      this.sortDir = this.sortDir === 'desc' ? 'asc' : 'desc';
    } else {
      this.sortBy = col;
      this.sortDir = col === 'actor' || col === 'action' ? 'asc' : 'desc';
    }
    this.page = 1;
    void this.fetchPage();
  }

  private onResetFilters(): void {
    if (this.searchTimer !== undefined) {
      window.clearTimeout(this.searchTimer);
      this.searchTimer = undefined;
    }
    this.actionFilter = '';
    this.actorFilter = '';
    this.timePreset = 'all';
    this.customFrom = '';
    this.customTo = '';
    this.searchText = '';
    this.unattendedOnly = false;
    this.sortBy = 'timestamp';
    this.sortDir = 'desc';
    this.page = 1;
    void this.fetchPage();
  }

  private toggleExpand(id: number): void {
    const next = new Set(this.expandedIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    this.expandedIds = next;
  }

  private async copyText(label: string, val: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(val);
      setNotice('ok', `Copied ${label} to clipboard.`);
    } catch {
      setNotice('error', `Failed copying ${label}.`);
    }
  }

  private async onVerifyChain(): Promise<void> {
    this.verifying = true;
    try {
      await verifyAuditChain();
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Audit chain verification failed');
    } finally {
      this.verifying = false;
    }
  }

  private exportCSV(): void {
    if (this.items.length === 0) return;
    const headers = [
      'id',
      'timestamp',
      'actor_id',
      'actor_role',
      'action',
      'machine_id',
      'ticket_ref',
      'metadata_json',
      'prev_hash',
      'entry_hash',
    ];
    const lines = [headers.join(',')];
    for (const r of this.items) {
      lines.push(
        [
          String(r.id),
          r.timestamp,
          r.actor_id,
          r.actor_role,
          r.action,
          r.machine_id ?? '',
          r.ticket_ref ?? '',
          r.metadata_json,
          r.prev_hash,
          r.entry_hash,
        ]
          .map(csvEscape)
          .join(',')
      );
    }
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tier2-audit-page${this.page}-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  private renderSortHeader(col: AuditSortBy, label: string) {
    const active = this.sortBy === col;
    const arrow = active ? (this.sortDir === 'asc' ? '↑' : '↓') : '';
    return html`
      <th aria-sort=${active ? (this.sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
        <button type="button" class="sort-btn ${active ? 'active' : ''}" @click=${() => this.onSort(col)}>
          <span>${label}</span>
          ${arrow ? html`<span>${arrow}</span>` : nothing}
        </button>
      </th>
    `;
  }

  render() {
    const verify = auditVerify.get();
    const hasActiveFilter = Boolean(
      this.actionFilter ||
        this.actorFilter ||
        this.timePreset !== 'all' ||
        this.searchText.trim() ||
        this.unattendedOnly ||
        this.sortBy !== 'timestamp' ||
        this.sortDir !== 'desc'
    );

    const actionOptions =
      this.actionFilter && !this.availableActions.includes(this.actionFilter)
        ? [this.actionFilter, ...this.availableActions]
        : this.availableActions;
    const actorOptions =
      this.actorFilter && !this.availableActors.includes(this.actorFilter)
        ? [this.actorFilter, ...this.availableActors]
        : this.availableActors;

    const startIdx = this.total === 0 ? 0 : (this.page - 1) * this.pageSize + 1;
    const endIdx = Math.min(this.total, (this.page - 1) * this.pageSize + this.items.length);
    const pageWindow = computePageWindow(this.page, this.totalPages);

    return html`
      <section class="card" aria-labelledby="audit-heading">
        <div class="hdr">
          <div class="title-row">
            <h2 id="audit-heading">Tamper-Evident Audit Log</h2>
            <span class="pill neutral">${this.total} event${this.total === 1 ? '' : 's'}</span>
            ${verify
              ? html`
                  <span class="pill ${verify.valid ? 'ok' : 'danger'}">
                    ${verify.valid ? `Chain Valid (${verify.verified_rows} rows)` : `Tampered at row #${verify.first_broken_id}`}
                  </span>
                `
              : nothing}
          </div>
          <div class="hdr-actions">
            <button type="button" ?disabled=${this.items.length === 0} @click=${() => this.exportCSV()}>
              Export CSV
            </button>
            <button type="button" ?disabled=${this.loading} @click=${() => void this.fetchPage()}>
              ${this.loading ? 'Loading…' : 'Refresh'}
            </button>
            <button type="button" class="primary" ?disabled=${this.verifying} @click=${() => void this.onVerifyChain()}>
              ${this.verifying ? 'Verifying…' : 'Verify SHA-256 Chain'}
            </button>
          </div>
        </div>

        <div class="toolbar">
          <label class="filter-field" style="min-width: 170px;">
            Action
            <select
              aria-label="Filter by action"
              .value=${this.actionFilter}
              @change=${(e: Event) => {
                this.actionFilter = (e.target as HTMLSelectElement).value;
                this.onFilterChanged();
              }}
            >
              <option value="">All actions</option>
              ${actionOptions.map((a) => html`<option value=${a}>${a}</option>`)}
            </select>
          </label>

          <label class="filter-field" style="min-width: 165px;">
            Actor
            <select
              aria-label="Filter by actor"
              .value=${this.actorFilter}
              @change=${(e: Event) => {
                this.actorFilter = (e.target as HTMLSelectElement).value;
                this.onFilterChanged();
              }}
            >
              <option value="">All actors</option>
              ${actorOptions.map((a) => html`<option value=${a}>${a}</option>`)}
            </select>
          </label>

          <label class="filter-field" style="min-width: 145px;">
            Time Range
            <select
              aria-label="Filter by time range"
              .value=${this.timePreset}
              @change=${(e: Event) => {
                this.timePreset = (e.target as HTMLSelectElement).value as TimePreset;
                this.onFilterChanged();
              }}
            >
              <option value="all">All time</option>
              <option value="1h">Last 1 hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
              <option value="custom">Custom range…</option>
            </select>
          </label>

          ${this.timePreset === 'custom'
            ? html`
                <label class="filter-field">
                  From
                  <input
                    type="datetime-local"
                    aria-label="From timestamp"
                    .value=${this.customFrom}
                    @change=${(e: Event) => {
                      this.customFrom = (e.target as HTMLInputElement).value;
                      this.onFilterChanged();
                    }}
                  />
                </label>
                <label class="filter-field">
                  To
                  <input
                    type="datetime-local"
                    aria-label="To timestamp"
                    .value=${this.customTo}
                    @change=${(e: Event) => {
                      this.customTo = (e.target as HTMLInputElement).value;
                      this.onFilterChanged();
                    }}
                  />
                </label>
              `
            : nothing}

          <label class="filter-field" style="flex: 1 1 200px;">
            Search
            <input
              type="search"
              aria-label="Search audit events"
              placeholder="Search ticket, host, device ID, metadata…"
              .value=${this.searchText}
              @input=${(e: Event) => this.onSearchInput((e.target as HTMLInputElement).value)}
            />
          </label>

          <label class="check-field">
            <input
              type="checkbox"
              .checked=${this.unattendedOnly}
              @change=${(e: Event) => {
                this.unattendedOnly = (e.target as HTMLInputElement).checked;
                this.onFilterChanged();
              }}
            />
            Unattended only
          </label>

          ${hasActiveFilter
            ? html`<button type="button" @click=${() => this.onResetFilters()}>Reset</button>`
            : nothing}
        </div>

        <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
          ${this.items.length === 0
            ? html`<div class="empty">${this.loading ? 'Loading audit events…' : 'No audit records match the current filters.'}</div>`
            : html`
                <table>
                  <thead>
                    <tr>
                      ${this.renderSortHeader('id', 'ID')}
                      ${this.renderSortHeader('timestamp', 'Timestamp')}
                      ${this.renderSortHeader('actor', 'Actor')}
                      ${this.renderSortHeader('action', 'Action')}
                      <th>Ticket</th>
                      <th>Metadata</th>
                      <th>Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${this.items.map((row) => {
                      const expanded = this.expandedIds.has(row.id);
                      const summary = parseMetaSummary(row.metadata_json);
                      const tone = actionBadgeTone(row.action);
                      return html`
                        <tr>
                          <td class="mono">#${row.id}</td>
                          <td class="mono" title=${row.timestamp}>${formatDateTime(row.timestamp)}</td>
                          <td>
                            <div class="actor-name">${row.actor_id || '—'}</div>
                            <div class="actor-role">${row.actor_role || 'system'}</div>
                          </td>
                          <td>
                            <span class="pill ${tone}">${row.action}</span>
                          </td>
                          <td class="mono">${row.ticket_ref || '—'}</td>
                          <td>
                            <div class="meta-row">
                              ${summary.map(
                                ([k, v]) => html`
                                  <span class="meta-chip" title=${`${k}=${v}`}>
                                    <span class="k">${k}=</span>${v}
                                  </span>
                                `
                              )}
                              <button
                                type="button"
                                class="mini-btn"
                                aria-expanded=${expanded ? 'true' : 'false'}
                                @click=${() => this.toggleExpand(row.id)}
                              >
                                ${expanded ? 'Hide JSON' : 'JSON'}
                              </button>
                            </div>
                          </td>
                          <td>
                            <div class="hash-cell">
                              <code class="mono" title=${row.entry_hash}>${row.entry_hash.slice(0, 12)}…</code>
                              <button
                                type="button"
                                class="mini-btn"
                                @click=${() => void this.copyText('entry hash', row.entry_hash)}
                              >
                                Copy
                              </button>
                            </div>
                          </td>
                        </tr>
                        ${expanded
                          ? html`
                              <tr class="detail-row">
                                <td colspan="7">
                                  <div class="detail-box">
                                    <div class="detail-hashes">
                                      ${row.machine_id ? html`<span>Device: <code>${row.machine_id}</code></span>` : nothing}
                                      <span>Prev Hash: <code>${row.prev_hash}</code></span>
                                      <span>Entry Hash: <code>${row.entry_hash}</code></span>
                                    </div>
                                    <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
                                      <strong style="font-size:0.76rem;color:var(--text-muted);">Metadata JSON</strong>
                                      <button
                                        type="button"
                                        class="mini-btn"
                                        @click=${() => void this.copyText('metadata JSON', prettyJSON(row.metadata_json))}
                                      >
                                        Copy JSON
                                      </button>
                                    </div>
                                    <pre class="json-pre">${prettyJSON(row.metadata_json)}</pre>
                                  </div>
                                </td>
                              </tr>
                            `
                          : nothing}
                      `;
                    })}
                  </tbody>
                </table>
              `}
        </div>

        <div class="footer-bar">
          <div>
            ${this.total === 0
              ? 'No matching events'
              : `Showing ${startIdx}–${endIdx} of ${this.total} event${this.total === 1 ? '' : 's'}`}
          </div>
          <div class="pagination-group">
            <label style="display:inline-flex;align-items:center;gap:0.35rem;">
              Per page
              <select
                aria-label="Rows per page"
                .value=${String(this.pageSize)}
                @change=${(e: Event) => {
                  this.pageSize = Number((e.target as HTMLSelectElement).value) || 25;
                  this.page = 1;
                  void this.fetchPage();
                }}
              >
                <option value="25">25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
              </select>
            </label>

            <button
              type="button"
              class="page-btn"
              title="First page"
              ?disabled=${this.loading || this.page <= 1}
              @click=${() => {
                this.page = 1;
                void this.fetchPage();
              }}
            >
              «
            </button>
            <button
              type="button"
              class="page-btn"
              title="Previous page"
              ?disabled=${this.loading || this.page <= 1}
              @click=${() => {
                this.page = Math.max(1, this.page - 1);
                void this.fetchPage();
              }}
            >
              ‹
            </button>

            ${pageWindow.map((entry) =>
              entry === 'ellipsis'
                ? html`<span style="padding:0 0.25rem;">…</span>`
                : html`
                    <button
                      type="button"
                      class="page-btn ${entry === this.page ? 'active' : ''}"
                      ?disabled=${this.loading}
                      @click=${() => {
                        if (entry !== this.page) {
                          this.page = entry;
                          void this.fetchPage();
                        }
                      }}
                    >
                      ${entry}
                    </button>
                  `
            )}

            <button
              type="button"
              class="page-btn"
              title="Next page"
              ?disabled=${this.loading || this.totalPages === 0 || this.page >= this.totalPages}
              @click=${() => {
                this.page = Math.min(this.totalPages, this.page + 1);
                void this.fetchPage();
              }}
            >
              ›
            </button>
            <button
              type="button"
              class="page-btn"
              title="Last page"
              ?disabled=${this.loading || this.totalPages === 0 || this.page >= this.totalPages}
              @click=${() => {
                this.page = this.totalPages;
                void this.fetchPage();
              }}
            >
              »
            </button>
          </div>
        </div>
      </section>
    `;
  }
}

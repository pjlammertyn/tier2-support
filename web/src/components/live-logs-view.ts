import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  clearLiveLogs,
  liveLogs,
  machines,
  refreshLiveLogs,
  wsConnected,
  type LogEntry,
} from '../state/store.js';

type OriginFilter = 'all' | 'console' | 'agent';
type MinLevelFilter = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR';

const LEVEL_RANK: Record<string, number> = {
  DEBUG: 10,
  INFO: 20,
  WARN: 30,
  ERROR: 40,
};

function levelRank(level: string): number {
  return LEVEL_RANK[level.toUpperCase()] ?? 20;
}

function formatLogTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

function formatAttrValue(val: unknown): string {
  if (val === null || val === undefined) return String(val);
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

@customElement('live-logs-view')
export class LiveLogsView extends SignalWatcher(LitElement) {
  @state() private originFilter: OriginFilter = 'all';
  @state() private hostFilter = 'all';
  @state() private minLevel: MinLevelFilter = 'DEBUG';
  @state() private searchText = '';
  @state() private pausedEntries: LogEntry[] | null = null;
  @state() private loading = false;

  static styles = css`
    :host {
      display: block;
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
    .title-group {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      flex-wrap: wrap;
    }
    h2 {
      margin: 0;
      font-size: 1.05rem;
    }
    .controls {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
      align-items: center;
    }
    select,
    input,
    button {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.38rem 0.65rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
    }
    input[type='search'] {
      min-inline-size: 210px;
    }
    button {
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
    }
    .pill {
      padding: 0.14rem 0.52rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      border: 1px solid var(--border-color);
      color: var(--text-muted);
    }
    .pill.live {
      color: var(--ok);
      border-color: var(--ok);
    }
    .pill.paused {
      color: #d97706;
      border-color: #d97706;
    }
    .pill.offline {
      color: var(--danger);
      border-color: var(--danger);
    }
    .count {
      font-size: 0.8rem;
      color: var(--text-muted);
    }
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(640px, 72vh);
      border: 1px solid var(--border-color);
      border-radius: 8px;
    }
    table {
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.82rem;
    }
    thead {
      position: sticky;
      inset-block-start: 0;
      background: var(--bg-muted);
      z-index: 1;
    }
    th,
    td {
      text-align: left;
      padding: 0.45rem 0.65rem;
      border-bottom: 1px solid var(--border-color);
      vertical-align: top;
    }
    td.mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      white-space: nowrap;
      font-size: 0.78rem;
      color: var(--text-muted);
    }
    .origin-badge {
      display: inline-block;
      padding: 0.12rem 0.48rem;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 600;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      white-space: nowrap;
    }
    .origin-badge.console {
      border-color: var(--accent);
      color: var(--accent);
    }
    .origin-badge.agent {
      border-color: var(--ok);
      color: var(--ok);
    }
    .lvl {
      display: inline-block;
      min-inline-size: 50px;
      text-align: center;
      padding: 0.12rem 0.42rem;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      border: 1px solid var(--border-color);
    }
    .lvl.DEBUG {
      color: var(--text-muted);
    }
    .lvl.INFO {
      color: var(--accent);
      border-color: var(--accent);
    }
    .lvl.WARN {
      color: #d97706;
      border-color: #d97706;
    }
    .lvl.ERROR {
      color: var(--danger);
      border-color: var(--danger);
    }
    .msg-line {
      display: flex;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 0.45rem;
    }
    .msg-text {
      font-weight: 500;
      word-break: break-word;
    }
    .src-tag {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.72rem;
      color: var(--text-muted);
    }
    .attrs {
      display: flex;
      flex-wrap: wrap;
      gap: 0.3rem;
      margin-top: 0.28rem;
    }
    .attr-chip {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.73rem;
      padding: 0.08rem 0.4rem;
      border-radius: 4px;
      background: var(--bg-muted);
      border: 1px solid var(--border-color);
      word-break: break-all;
    }
    .attr-key {
      color: var(--text-muted);
    }
    .empty {
      padding: 2rem 1rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.88rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    if (liveLogs.get().length === 0) {
      void this.onRefresh();
    }
  }

  private async onRefresh(): Promise<void> {
    this.loading = true;
    try {
      await refreshLiveLogs();
      if (this.pausedEntries !== null) {
        this.pausedEntries = [...liveLogs.get()];
      }
    } finally {
      this.loading = false;
    }
  }

  private togglePause(): void {
    if (this.pausedEntries === null) {
      this.pausedEntries = [...liveLogs.get()];
    } else {
      this.pausedEntries = null;
    }
  }

  private onClear(): void {
    clearLiveLogs();
    if (this.pausedEntries !== null) {
      this.pausedEntries = [];
    }
  }

  render() {
    const stream = liveLogs.get();
    const isPaused = this.pausedEntries !== null;
    const baseEntries = isPaused ? this.pausedEntries! : stream;

    let pausedBufferedCount = 0;
    if (isPaused) {
      const topPausedId = this.pausedEntries!.length > 0 ? this.pausedEntries![0].id : 0;
      pausedBufferedCount = stream.filter((e) => e.id > topPausedId).length;
    }

    const hostSet = new Set<string>();
    for (const m of machines.get()) {
      if (m.hostname) hostSet.add(m.hostname);
    }
    for (const entry of baseEntries) {
      if (entry.origin === 'agent') {
        const label = entry.hostname || entry.machine_id;
        if (label) hostSet.add(label);
      }
    }
    const hosts = Array.from(hostSet).sort((a, b) => a.localeCompare(b));

    const minRank = levelRank(this.minLevel);
    const q = this.searchText.trim().toLowerCase();

    const filtered = baseEntries.filter((entry) => {
      if (this.originFilter !== 'all' && entry.origin !== this.originFilter) {
        return false;
      }
      if (this.hostFilter !== 'all') {
        if (entry.origin !== 'agent') return false;
        const label = entry.hostname || entry.machine_id || '';
        if (label !== this.hostFilter) return false;
      }
      if (levelRank(entry.level) < minRank) {
        return false;
      }
      if (!q) return true;
      const attrsStr = entry.attrs ? JSON.stringify(entry.attrs).toLowerCase() : '';
      return (
        entry.message.toLowerCase().includes(q) ||
        (entry.hostname ?? '').toLowerCase().includes(q) ||
        (entry.machine_id ?? '').toLowerCase().includes(q) ||
        (entry.source ?? '').toLowerCase().includes(q) ||
        entry.level.toLowerCase().includes(q) ||
        attrsStr.includes(q)
      );
    });

    const connected = wsConnected.get();

    return html`
      <section aria-labelledby="live-logs-heading">
        <div class="hdr">
          <div class="title-group">
            <h2 id="live-logs-heading">Live Console &amp; Agent Logs</h2>
            ${isPaused
              ? html`<span class="pill paused">Paused${pausedBufferedCount > 0 ? ` (+${pausedBufferedCount} new)` : ''}</span>`
              : connected
                ? html`<span class="pill live">Streaming</span>`
                : html`<span class="pill offline">Reconnecting</span>`}
            <span class="count">Showing ${filtered.length} of ${baseEntries.length} (newest on top)</span>
          </div>

          <div class="controls">
            <select
              aria-label="Filter log origin"
              .value=${this.originFilter}
              @change=${(e: Event) => (this.originFilter = (e.target as HTMLSelectElement).value as OriginFilter)}
            >
              <option value="all">All sources</option>
              <option value="console">Console only</option>
              <option value="agent">Agents only</option>
            </select>

            <select
              aria-label="Filter endpoint host"
              .value=${this.hostFilter}
              @change=${(e: Event) => (this.hostFilter = (e.target as HTMLSelectElement).value)}
            >
              <option value="all">All hosts</option>
              ${hosts.map((h) => html`<option value=${h}>${h}</option>`)}
            </select>

            <select
              aria-label="Minimum log level"
              .value=${this.minLevel}
              @change=${(e: Event) => (this.minLevel = (e.target as HTMLSelectElement).value as MinLevelFilter)}
            >
              <option value="DEBUG">DEBUG+</option>
              <option value="INFO">INFO+</option>
              <option value="WARN">WARN+</option>
              <option value="ERROR">ERROR only</option>
            </select>

            <input
              type="search"
              aria-label="Search logs"
              placeholder="Search message, attrs, source..."
              .value=${this.searchText}
              @input=${(e: Event) => (this.searchText = (e.target as HTMLInputElement).value)}
            />

            <button
              type="button"
              class=${isPaused ? 'primary' : ''}
              @click=${() => this.togglePause()}
            >
              ${isPaused ? `Resume${pausedBufferedCount > 0 ? ` (+${pausedBufferedCount})` : ''}` : 'Pause'}
            </button>

            <button type="button" ?disabled=${this.loading} @click=${() => this.onRefresh()}>
              ${this.loading ? 'Loading...' : 'Reload'}
            </button>

            <button type="button" @click=${() => this.onClear()}>Clear</button>
          </div>
        </div>

        <div tabindex="0" role="region" aria-labelledby="live-logs-heading" class="table-wrapper">
          ${filtered.length === 0
            ? html`
                <div class="empty">
                  No log entries match the current filters. Live Console and connected Agent logs stream automatically
                  here (enable <code>[logging] verbose = true</code> in TOML config for <code>DEBUG</code> traces).
                </div>
              `
            : html`
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source</th>
                      <th>Level</th>
                      <th>Message &amp; Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filtered.map((entry) => {
                      const originLabel =
                        entry.origin === 'agent'
                          ? `Agent · ${entry.hostname || entry.machine_id || 'unknown'}`
                          : 'Console';
                      const attrEntries = entry.attrs ? Object.entries(entry.attrs) : [];
                      const lvlClass = (entry.level || 'INFO').toUpperCase();
                      return html`
                        <tr>
                          <td class="mono" title=${entry.timestamp}>${formatLogTime(entry.timestamp)}</td>
                          <td>
                            <span class="origin-badge ${entry.origin === 'agent' ? 'agent' : 'console'}">
                              ${originLabel}
                            </span>
                          </td>
                          <td>
                            <span class="lvl ${lvlClass}">${lvlClass}</span>
                          </td>
                          <td>
                            <div class="msg-line">
                              <span class="msg-text">${entry.message}</span>
                              ${entry.source ? html`<span class="src-tag">${entry.source}</span>` : nothing}
                            </div>
                            ${attrEntries.length > 0
                              ? html`
                                  <div class="attrs">
                                    ${attrEntries.map(
                                      ([k, v]) => html`
                                        <span class="attr-chip">
                                          <span class="attr-key">${k}=</span>${formatAttrValue(v)}
                                        </span>
                                      `
                                    )}
                                  </div>
                                `
                              : nothing}
                          </td>
                        </tr>
                      `;
                    })}
                  </tbody>
                </table>
              `}
        </div>
      </section>
    `;
  }
}

import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeView,
  dashboardStats,
  openDeviceDetails,
  refreshDashboardStats,
  statsDays,
  type DailySessionStat,
  type DistributionBucket,
} from '../state/store.js';

const DONUT_COLORS = ['#3b82f6', '#f97316', '#10b981', '#8b5cf6', '#eab308', '#64748b'];
const OUTCOME_COLORS: Record<string, string> = {
  active: '#22c55e',
  ended: '#3b82f6',
  killed: '#ef4444',
  failed: '#f97316',
  awaiting_consent: '#eab308',
  requested: '#8b5cf6',
};

function shortDayLabel(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const m = Number(parts[1]) - 1;
  return `${monthNames[m] ?? parts[1]} ${Number(parts[2])}`;
}

@customElement('stats-overview')
export class StatsOverview extends SignalWatcher(LitElement) {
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
    .hdr h1 {
      margin: 0;
      font-size: 1.3rem;
    }
    .hdr-controls {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .segmented {
      display: inline-flex;
      border: 1px solid var(--border-color);
      border-radius: var(--radius-md);
      background: var(--bg-surface);
      overflow: hidden;
    }
    .segmented button {
      border: none;
      background: transparent;
      color: var(--text-muted);
      font: inherit;
      font-size: 0.8rem;
      padding: 0.36rem 0.65rem;
      cursor: pointer;
    }
    .segmented button.active {
      background: var(--accent-soft);
      color: var(--accent);
      font-weight: 700;
    }
    button.btn {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.38rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
      color: var(--text-main);
      cursor: pointer;
    }
    button.btn:hover {
      background: var(--bg-hover);
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 0.85rem;
      margin-bottom: 1.15rem;
    }
    @media (max-width: 1200px) {
      .kpi-grid {
        grid-template-columns: repeat(3, minmax(0, 1fr));
      }
    }
    @media (max-width: 680px) {
      .kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    .kpi-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 0.9rem 1rem;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
    }
    .kpi-label {
      font-size: 0.78rem;
      color: var(--text-muted);
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .kpi-value {
      font-size: 1.65rem;
      font-weight: 700;
      line-height: 1.1;
    }
    .kpi-sub {
      font-size: 0.76rem;
      color: var(--text-muted);
    }
    .kpi-sub.ok {
      color: var(--ok);
    }
    .kpi-sub.warn {
      color: var(--warn);
    }
    .kpi-sub.danger {
      color: var(--danger);
    }

    .charts-grid {
      display: grid;
      grid-template-columns: 1.85fr 1fr;
      gap: 1rem;
      margin-bottom: 1.15rem;
      align-items: stretch;
    }
    @media (max-width: 1020px) {
      .charts-grid {
        grid-template-columns: 1fr;
      }
    }

    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1rem 1.1rem;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 0.85rem;
    }
    .card-hdr {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 0.5rem;
    }
    .card-hdr h2 {
      margin: 0;
      font-size: 0.98rem;
    }
    .card-sub {
      font-size: 0.78rem;
      color: var(--text-muted);
      margin-top: 0.15rem;
    }
    .link-btn {
      font: inherit;
      font-size: 0.8rem;
      color: var(--accent);
      background: transparent;
      border: none;
      padding: 0;
      cursor: pointer;
    }
    .link-btn:hover {
      text-decoration: underline;
    }

    svg.bar-chart {
      width: 100%;
      height: 220px;
      display: block;
    }
    .chart-legend {
      display: flex;
      flex-wrap: wrap;
      gap: 0.9rem;
      font-size: 0.78rem;
      color: var(--text-muted);
    }
    .legend-item {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }
    .swatch {
      width: 10px;
      height: 10px;
      border-radius: 2px;
      display: inline-block;
    }

    .outcome-bar {
      display: flex;
      height: 8px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--bg-muted);
    }
    .outcome-row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem 1.15rem;
      font-size: 0.78rem;
    }

    .donut-wrap {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 0.9rem;
    }
    .dist-list {
      width: 100%;
      display: flex;
      flex-direction: column;
      gap: 0.42rem;
      font-size: 0.81rem;
    }
    .dist-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
    }
    .dist-left {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      min-width: 0;
    }
    .dist-right {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }
    .dist-right strong {
      color: var(--text-main);
    }

    .ver-section {
      border-top: 1px solid var(--border-color);
      padding-top: 0.75rem;
    }
    .ver-section h3 {
      margin: 0 0 0.5rem 0;
      font-size: 0.82rem;
      color: var(--text-muted);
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
    .pill {
      font-size: 0.73rem;
      font-weight: 600;
      padding: 0.14rem 0.48rem;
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
      font-size: 0.84rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.load(statsDays.get());
  }

  private async load(days: 14 | 30 | 90): Promise<void> {
    this.loading = true;
    try {
      await refreshDashboardStats(days);
    } finally {
      this.loading = false;
    }
  }

  private renderBarChart(daily: DailySessionStat[]) {
    const w = 700;
    const h = 210;
    const padL = 32;
    const padR = 12;
    const padT = 14;
    const padB = 28;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const maxVal = Math.max(4, ...daily.map((d) => d.total));
    const step = innerW / Math.max(1, daily.length);
    const barW = Math.max(4, Math.min(26, step * 0.62));
    const labelEvery = daily.length > 30 ? 10 : daily.length > 14 ? 5 : 2;

    const yTicks = [0, Math.ceil(maxVal / 2), maxVal];

    return html`
      <svg class="bar-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Sessions per day">
        ${yTicks.map((tv) => {
          const y = padT + innerH - (tv / maxVal) * innerH;
          return html`
            <line x1=${padL} y1=${y} x2=${w - padR} y2=${y} stroke="var(--border-color)" stroke-dasharray="3 3" />
            <text x=${padL - 6} y=${y + 4} text-anchor="end" font-size="10" fill="var(--text-muted)">${tv}</text>
          `;
        })}

        ${daily.map((d, idx) => {
          const x = padL + idx * step + (step - barW) / 2;
          const attH = (d.attended / maxVal) * innerH;
          const unattH = (d.unattended / maxVal) * innerH;
          const yAtt = padT + innerH - attH;
          const yUnatt = yAtt - unattH;
          const showLabel = idx === 0 || idx === daily.length - 1 || idx % labelEvery === 0;
          return html`
            <g>
              <title>${d.date}: ${d.total} total (${d.attended} attended, ${d.unattended} unattended)</title>
              ${d.attended > 0
                ? html`<rect x=${x} y=${yAtt} width=${barW} height=${attH} rx="2" fill="#3b82f6" />`
                : nothing}
              ${d.unattended > 0
                ? html`<rect x=${x} y=${yUnatt} width=${barW} height=${unattH} rx="2" fill="#f97316" />`
                : nothing}
              ${showLabel
                ? html`<text x=${x + barW / 2} y=${h - 8} text-anchor="middle" font-size="10" fill="var(--text-muted)">
                    ${shortDayLabel(d.date)}
                  </text>`
                : nothing}
            </g>
          `;
        })}
      </svg>
    `;
  }

  private renderDonut(buckets: DistributionBucket[], totalDevices: number) {
    const size = 160;
    const stroke = 18;
    const r = (size - stroke) / 2;
    const c = 2 * Math.PI * r;
    const total = buckets.reduce((acc, b) => acc + b.count, 0);
    let offset = 0;

    return html`
      <svg width=${size} height=${size} viewBox="0 0 ${size} ${size}" role="img" aria-label="OS distribution">
        <circle cx=${size / 2} cy=${size / 2} r=${r} fill="none" stroke="var(--bg-muted)" stroke-width=${stroke} />
        ${total > 0
          ? buckets.map((b, idx) => {
              const frac = b.count / total;
              const dash = frac * c;
              const segOffset = offset;
              offset += dash;
              const color = DONUT_COLORS[idx % DONUT_COLORS.length];
              return html`
                <circle
                  cx=${size / 2}
                  cy=${size / 2}
                  r=${r}
                  fill="none"
                  stroke=${color}
                  stroke-width=${stroke}
                  stroke-dasharray="${dash} ${c}"
                  stroke-dashoffset=${-segOffset}
                  transform="rotate(-90 ${size / 2} ${size / 2})"
                >
                  <title>${b.label}: ${b.count}</title>
                </circle>
              `;
            })
          : nothing}
        <text x=${size / 2} y=${size / 2 - 2} text-anchor="middle" font-size="22" font-weight="700" fill="var(--text-main)">
          ${totalDevices}
        </text>
        <text x=${size / 2} y=${size / 2 + 16} text-anchor="middle" font-size="11" fill="var(--text-muted)">
          Devices
        </text>
      </svg>
    `;
  }

  render() {
    const s = dashboardStats.get();
    const days = statsDays.get();

    if (!s) {
      return html`<div class="card empty">${this.loading ? 'Loading fleet statistics…' : 'Statistics unavailable.'}</div>`;
    }

    const onlinePct = s.total_devices > 0 ? Math.round((s.online_devices / s.total_devices) * 100) : 0;
    const todayDelta = s.sessions_today - s.sessions_yesterday;
    const outcomeTotal = s.session_outcomes.reduce((acc, o) => acc + o.count, 0);

    return html`
      <div class="hdr">
        <h1>Overview</h1>
        <div class="hdr-controls">
          <div class="segmented" role="group" aria-label="Statistics timeframe">
            ${([14, 30, 90] as const).map(
              (d) => html`
                <button type="button" class=${days === d ? 'active' : ''} @click=${() => this.load(d)}>
                  ${d}D
                </button>
              `
            )}
          </div>
          <button type="button" class="btn" ?disabled=${this.loading} @click=${() => this.load(days)}>
            ${this.loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      <section class="kpi-grid" aria-label="Key fleet metrics">
        <div class="kpi-card">
          <div class="kpi-label">Devices</div>
          <div class="kpi-value">${s.total_devices}</div>
          <div class="kpi-sub">${s.predefined_unattended} unattended predefined</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Online Now</div>
          <div class="kpi-value">${s.online_devices}</div>
          <div class="kpi-sub ok">${onlinePct}% of fleet</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Active Sessions</div>
          <div class="kpi-value">${s.active_sessions}</div>
          <div class="kpi-sub ${s.active_sessions > 0 ? 'ok' : ''}">
            ${s.active_sessions > 0 ? 'Live now' : 'Idle'}
          </div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Sessions (${s.days}d)</div>
          <div class="kpi-value">${s.sessions_in_range}</div>
          <div class="kpi-sub">
            ${s.sessions_today} today (${todayDelta >= 0 ? `+${todayDelta}` : todayDelta} vs yesterday)
          </div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Unattended Grants</div>
          <div class="kpi-value">${s.active_grants}</div>
          <div class="kpi-sub ${s.pending_grants > 0 ? 'warn' : ''}">
            ${s.pending_grants} pending approval
          </div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Alarms (24h)</div>
          <div class="kpi-value">${s.alarms_24h}</div>
          <div class="kpi-sub ${s.alarms_24h > 0 || s.integrity_violations > 0 ? 'danger' : 'ok'}">
            ${s.alarms_24h === 0 && s.integrity_violations === 0
              ? 'All clear'
              : `${s.integrity_violations} integrity alert(s)`}
          </div>
        </div>
      </section>

      <section class="charts-grid">
        <div class="card">
          <div class="card-hdr">
            <div>
              <h2>Support Sessions</h2>
              <div class="card-sub">Sessions per day by mode · last ${s.days} days (${s.unique_technicians_in_range} active technician(s))</div>
            </div>
            <button type="button" class="link-btn" @click=${() => activeView.set('logs')}>View Live Logs →</button>
          </div>

          ${this.renderBarChart(s.daily_sessions)}

          <div class="chart-legend">
            <span class="legend-item"><span class="swatch" style="background:#3b82f6"></span> Attended</span>
            <span class="legend-item"><span class="swatch" style="background:#f97316"></span> Unattended</span>
          </div>

          <div>
            <div class="card-sub" style="margin-bottom:0.4rem;">Session outcomes (${s.days}d)</div>
            <div class="outcome-bar">
              ${outcomeTotal > 0
                ? s.session_outcomes.map((o) => {
                    const pct = (o.count / outcomeTotal) * 100;
                    const color = OUTCOME_COLORS[o.label] ?? '#64748b';
                    return html`<div style="width:${pct}%;background:${color};" title="${o.label}: ${o.count}"></div>`;
                  })
                : nothing}
            </div>
            <div class="outcome-row" style="margin-top:0.5rem;">
              ${s.session_outcomes.map((o) => {
                const pct = outcomeTotal > 0 ? Math.round((o.count / outcomeTotal) * 100) : 0;
                const color = OUTCOME_COLORS[o.label] ?? '#64748b';
                return html`
                  <span class="legend-item">
                    <span class="swatch" style="background:${color}"></span>
                    <strong>${o.label}</strong> ${o.count} (${pct}%)
                  </span>
                `;
              })}
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-hdr">
            <div>
              <h2>Fleet Platforms</h2>
              <div class="card-sub">Share of ${s.total_devices} enrolled device(s)</div>
            </div>
          </div>

          <div class="donut-wrap">
            ${this.renderDonut(s.os_distribution, s.total_devices)}
            <div class="dist-list">
              ${s.os_distribution.map((b, idx) => {
                const pct = s.total_devices > 0 ? Math.round((b.count / s.total_devices) * 100) : 0;
                const color = DONUT_COLORS[idx % DONUT_COLORS.length];
                return html`
                  <div class="dist-row">
                    <span class="dist-left">
                      <span class="swatch" style="background:${color}"></span>
                      <span>${b.label}</span>
                    </span>
                    <span class="dist-right"><strong>${b.count}</strong><span>${pct}%</span></span>
                  </div>
                `;
              })}
            </div>
          </div>

          <div class="ver-section">
            <h3>Agent Versions</h3>
            <div class="dist-list">
              ${s.agent_versions.slice(0, 5).map((v) => html`
                <div class="dist-row">
                  <span>${v.label}</span>
                  <span class="dist-right"><strong>${v.count}</strong></span>
                </div>
              `)}
            </div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-hdr">
          <div>
            <h2>Recent Fleet Sessions</h2>
            <div class="card-sub">Latest support activity across endpoints</div>
          </div>
          <button type="button" class="link-btn" @click=${() => activeView.set('fleet')}>Browse Devices →</button>
        </div>

        ${s.recent_sessions.length === 0
          ? html`<div class="empty">No support sessions recorded yet.</div>`
          : html`
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Technician</th>
                    <th>Ticket / Reason</th>
                    <th>Mode</th>
                    <th>Status</th>
                    <th>Started</th>
                  </tr>
                </thead>
                <tbody>
                  ${s.recent_sessions.map((sess) => html`
                    <tr>
                      <td>
                        <button type="button" class="link-btn" @click=${() => openDeviceDetails(sess.machine_id)}>
                          ${sess.hostname || sess.machine_id}
                        </button>
                      </td>
                      <td>${sess.technician_name || sess.technician_id}</td>
                      <td>${sess.ticket_ref || sess.reason || '—'}</td>
                      <td><span class="pill ${sess.session_mode === 'unattended' ? 'warn' : ''}">${sess.session_mode}</span></td>
                      <td>
                        <span class="pill ${sess.status === 'active' ? 'ok' : sess.status === 'killed' || sess.status === 'failed' ? 'danger' : ''}">
                          ${sess.status}
                        </span>
                      </td>
                      <td>${new Date(sess.started_at).toLocaleString()}</td>
                    </tr>
                  `)}
                </tbody>
              </table>
            `}
      </section>
    `;
  }
}

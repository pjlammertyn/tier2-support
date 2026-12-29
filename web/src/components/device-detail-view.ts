import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  activeSessionByMachine,
  activeView,
  approveMachine,
  connectUnattendedGrant,
  currentUser,
  deleteMachine,
  formatUntilTime,
  getActiveUnattendedGrant,
  getOpenUnattendedGrant,
  isUnattendedGrantActive,
  isUnattendedGrantUpcomingOrActive,
  machineDetails,
  machines,
  refreshMachineDetails,
  requestStopSession,
  revokeMachine,
  revokeUnattendedGrant,
  selectedMachineId,
  sessionStartTarget,
  setNotice,
  unattendedGrants,
  unattendedRequestTarget,
  updateMachineMetadata,
  type Machine,
  type SupportSession,
  type UnattendedGrant,
} from '../state/store.js';

function formatRelativeTime(iso: string | undefined): string {
  if (!iso) return '—';
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return `${Math.floor(hr / 24)}d ago`;
}

function formatDuration(startIso: string, endIso?: string): string {
  const s = new Date(startIso).getTime();
  const e = endIso ? new Date(endIso).getTime() : Date.now();
  if (Number.isNaN(s) || Number.isNaN(e) || e < s) return '—';
  const totalSec = Math.floor((e - s) / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

@customElement('device-detail-view')
export class DeviceDetailView extends SignalWatcher(LitElement) {
  @state() private loading = false;
  @state() private editingMeta = false;
  @state() private draftGroup = '';
  @state() private draftTags = '';
  @state() private draftComments = '';
  @state() private savingMeta = false;
  @state() private detailTab: 'overview' | 'terminal' | 'files' | 'apps' = 'overview';
  @state() private nowMs = Date.now();
  private lastLoadedId = '';
  private timerId: number | null = null;

  static styles = css`
    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    :host {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-height: 0;
      min-width: 0;
      height: 100%;
      overflow: hidden;
    }
    .back-row {
      flex-shrink: 0;
      margin-bottom: 0.55rem;
    }
    .back-btn {
      font: inherit;
      font-size: 0.84rem;
      color: var(--text-muted);
      background: transparent;
      border: none;
      padding: 0.25rem 0;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
    }
    .back-btn:hover {
      color: var(--text-main);
    }

    .hero {
      flex-shrink: 0;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 0.9rem 1.15rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.85rem;
      margin-bottom: 0.9rem;
      box-shadow: var(--shadow-sm);
    }
    .hero-left {
      display: flex;
      align-items: center;
      gap: 0.9rem;
    }
    .hero-icon {
      width: 44px;
      height: 44px;
      border-radius: 10px;
      background: var(--accent-soft);
      color: var(--accent);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .hero-icon svg {
      width: 24px;
      height: 24px;
      fill: currentColor;
    }
    .hero h1 {
      margin: 0;
      font-size: 1.2rem;
    }
    .hero-id {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.78rem;
      color: var(--text-muted);
      margin-top: 0.15rem;
    }
    .hero-actions {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .pill {
      font-size: 0.76rem;
      font-weight: 600;
      padding: 0.22rem 0.6rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-muted);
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
    .pill.danger {
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
      background: var(--danger-soft);
      color: var(--danger);
    }
    .pill.accent {
      border-color: color-mix(in srgb, var(--accent) 45%, transparent);
      background: var(--accent-soft);
      color: var(--accent);
    }

    button,
    a.btn {
      font: inherit;
      font-size: 0.83rem;
      padding: 0.44rem 0.78rem;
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
    button.primary,
    a.btn.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    button.danger {
      background: transparent;
      border-color: var(--danger);
      color: var(--danger);
    }
    button:disabled {
      opacity: 0.48;
      cursor: not-allowed;
    }

    .detail-grid {
      flex: 1 1 auto;
      min-height: 0;
      min-width: 0;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr);
      gap: 1rem;
      align-items: stretch;
      overflow: hidden;
    }

    .card {
      display: flex;
      flex-direction: column;
      min-height: 0;
      min-width: 0;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }
    .card-hdr {
      flex-shrink: 0;
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 0.72rem 1rem;
      border-bottom: 1px solid var(--border-color);
    }
    .card-hdr h2 {
      margin: 0;
      font-size: 0.94rem;
    }
    .kv-list {
      flex: 1 1 auto;
      min-height: 0;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
      overscroll-behavior: contain;
    }
    .kv-row {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      padding: 0.52rem 1rem;
      border-bottom: 1px solid var(--border-color);
      font-size: 0.83rem;
    }
    .kv-row:last-child {
      border-bottom: none;
    }
    .kv-label {
      color: var(--text-muted);
      flex-shrink: 0;
    }
    .kv-val {
      text-align: right;
      overflow-wrap: anywhere;
      font-weight: 500;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.78rem;
    }
    .copy-wrap {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      justify-content: flex-end;
    }
    .mini-btn {
      font-size: 0.73rem;
      padding: 0.16rem 0.45rem;
    }

    textarea,
    input {
      width: 100%;
      font: inherit;
      font-size: 0.83rem;
      padding: 0.45rem 0.6rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
      resize: vertical;
    }

    .stack {
      display: flex;
      flex-direction: column;
      gap: 0.9rem;
      min-height: 0;
      min-width: 0;
      overflow: hidden;
    }
    .scroll-card {
      flex: 1 1 0;
      min-height: 0;
    }
    .compact-card {
      flex: 0 1 auto;
      max-height: 24%;
      min-height: 0;
    }
    .conn-list {
      flex: 1 1 auto;
      min-height: 0;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
      overscroll-behavior: contain;
    }
    .conn-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.45rem 0.75rem;
      padding: 0.62rem 1rem;
      border-bottom: 1px solid var(--border-color);
      font-size: 0.83rem;
    }
    .conn-row:last-child {
      border-bottom: none;
    }
    .conn-main {
      display: flex;
      flex-direction: column;
      gap: 0.15rem;
      flex: 1 1 150px;
      min-width: 0;
    }
    .conn-meta {
      color: var(--text-muted);
      font-size: 0.76rem;
      overflow-wrap: anywhere;
    }
    .conn-right {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      justify-content: flex-end;
      gap: 0.4rem;
      flex-shrink: 0;
      max-width: 100%;
    }
    .tab-bar {
      flex-shrink: 0;
      display: flex;
      align-items: center;
      gap: 0.4rem;
      margin-bottom: 0.75rem;
      border-bottom: 1px solid var(--border-color);
      padding-bottom: 0.45rem;
    }
    .tab-btn {
      font: inherit;
      font-size: 0.83rem;
      font-weight: 500;
      padding: 0.36rem 0.78rem;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-muted);
      cursor: pointer;
    }
    .tab-btn:hover:not(:disabled) {
      background: var(--bg-hover);
      color: var(--text-main);
    }
    .tab-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .tab-btn.active {
      background: var(--accent-soft);
      border-color: color-mix(in srgb, var(--accent) 40%, transparent);
      color: var(--accent);
      font-weight: 600;
    }
    .tab-panel {
      flex: 1 1 auto;
      min-height: 0;
      min-width: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .empty {
      padding: 1.1rem;
      color: var(--text-muted);
      font-size: 0.84rem;
      text-align: center;
    }
    @media (max-width: 1020px) {
      :host {
        height: auto;
        overflow: visible;
      }
      .detail-grid {
        grid-template-columns: 1fr;
        overflow: visible;
      }
      .stack {
        overflow: visible;
      }
      .scroll-card .conn-list {
        max-height: 300px;
      }
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    this.timerId = window.setInterval(() => {
      this.nowMs = Date.now();
    }, 10000);
    void this.ensureLoaded();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.timerId !== null) {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
  }

  updated(): void {
    void this.ensureLoaded();
  }

  private async ensureLoaded(): Promise<void> {
    const id = selectedMachineId.get();
    if (!id || id === this.lastLoadedId) return;
    this.lastLoadedId = id;
    this.detailTab = 'overview';
    await this.reload(id);
  }

  private async reload(id: string): Promise<void> {
    this.loading = true;
    try {
      await refreshMachineDetails(id);
    } finally {
      this.loading = false;
    }
  }

  private formatUser(m: Machine): string {
    if (!m.connected) {
      return m.logged_in_user ? `${m.logged_in_user} (last seen)` : '—';
    }
    if (!m.logged_in_user || m.session_state === 'no_user') return 'No user signed in';
    return `${m.logged_in_user} (${m.session_state || 'active'})`;
  }

  private async copyText(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setNotice('ok', 'Copied to clipboard.');
    } catch {
      setNotice('error', 'Clipboard copy failed.');
    }
  }

  private async onStopSession(s: SupportSession): Promise<void> {
    try {
      const details = machineDetails.get();
      await requestStopSession(s, {
        hostname: details?.machine.hostname || s.hostname,
        onCompleted: () => this.reload(s.machine_id),
      });
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed stopping session');
    }
  }

  private async onConnectGrant(g: UnattendedGrant, hostname: string): Promise<void> {
    try {
      await connectUnattendedGrant(g, hostname);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed connecting unattended session');
    }
  }

  private async onRevokeGrant(g: UnattendedGrant, machineId: string): Promise<void> {
    try {
      await revokeUnattendedGrant(g.id, 'revoked_from_device_detail');
      await this.reload(machineId);
      setNotice('info', `Revoked unattended window for ${g.hostname || machineId}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed revoking unattended window');
    }
  }

  private async onSaveMetadata(m: Machine): Promise<void> {
    this.savingMeta = true;
    try {
      await updateMachineMetadata(m.id, this.draftGroup.trim(), this.draftTags.trim(), this.draftComments.trim());
      this.editingMeta = false;
      await this.reload(m.id);
      setNotice('ok', `Saved device metadata for ${m.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed saving device metadata');
    } finally {
      this.savingMeta = false;
    }
  }

  private async onApprove(m: Machine): Promise<void> {
    try {
      await approveMachine(m.id);
      await this.reload(m.id);
      setNotice('ok', `Approved device ${m.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed approving device');
    }
  }

  private async onRevoke(m: Machine): Promise<void> {
    try {
      await revokeMachine(m.id);
      await this.reload(m.id);
      setNotice('info', `Revoked/quarantined device ${m.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed revoking device');
    }
  }

  private async onDelete(m: Machine): Promise<void> {
    if (!window.confirm(`Delete device ${m.hostname} (${m.id}) from inventory? Audit logs will remain preserved.`)) {
      return;
    }
    try {
      await deleteMachine(m.id);
      setNotice('info', `Deleted device ${m.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed deleting device');
    }
  }

  render() {
    const id = selectedMachineId.get();
    const details = machineDetails.get();
    const role = currentUser.get()?.role ?? 'auditor';
    const canOperate = role === 'admin' || role === 'technician';
    const isAdmin = role === 'admin';

    if (!id) {
      return html`
        <div class="card empty">
          No device selected.
          <button type="button" @click=${() => activeView.set('fleet')}>Back to Devices</button>
        </div>
      `;
    }

    if (!details || details.machine.id !== id) {
      return html`
        <div class="back-row">
          <button type="button" class="back-btn" @click=${() => activeView.set('fleet')}>← Back to Devices</button>
        </div>
        <div class="card empty">${this.loading ? 'Loading device details…' : 'Device details unavailable.'}</div>
      `;
    }

    const liveMachine = machines.get().find((x) => x.id === id);
    const m = liveMachine ? { ...details.machine, ...liveMachine } : details.machine;
    const liveSess = activeSessionByMachine.get().get(m.id) ?? null;
    const activeSess = liveSess ?? details.active_session ?? null;
    const isApproved = (m.approval_status || 'approved') === 'approved';
    const hasConnectedSession = Boolean(activeSess && activeSess.status === 'active' && activeSess.viewer_connected);

    const grantMap = new Map<string, UnattendedGrant>();
    for (const g of details.unattended_grants) {
      grantMap.set(g.id, g);
    }
    for (const g of unattendedGrants.get()) {
      if (g.machine_id === m.id) {
        grantMap.set(g.id, g);
      }
    }
    const liveGrants = Array.from(grantMap.values()).sort(
      (a, b) => Date.parse(b.requested_at) - Date.parse(a.requested_at)
    );
    const activeGrant =
      getActiveUnattendedGrant(m.id, this.nowMs) ??
      liveGrants.find((g) => isUnattendedGrantActive(g, this.nowMs));
    const openGrant =
      getOpenUnattendedGrant(m.id, this.nowMs) ??
      liveGrants.find((g) => isUnattendedGrantUpcomingOrActive(g, this.nowMs) || g.status === 'pending_user_approval');

    return html`
      <div class="back-row">
        <button type="button" class="back-btn" @click=${() => activeView.set('fleet')}>← Back to Devices</button>
      </div>

      <section class="hero">
        <div class="hero-left">
          <span class="hero-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24">
              <path d="M3 5.5 10.5 4.4v7.1H3V5.5Zm8.5-1.3L21 2.8v8.7h-9.5V4.2ZM3 12.5h7.5v7.1L3 18.5v-6Zm8.5 0H21v8.7l-9.5-1.4v-7.3Z" />
            </svg>
          </span>
          <div>
            <h1>${m.hostname}</h1>
            <div class="hero-id">${m.id}</div>
          </div>
        </div>

        <div class="hero-actions">
          <span class="pill ${m.connected ? 'ok' : ''}">● ${m.connected ? 'Online' : 'Offline'}</span>
          <span class="pill ${m.approval_status === 'revoked' ? 'danger' : m.approval_status === 'pending' ? 'warn' : 'ok'}">
            ${m.approval_status === 'revoked' ? 'Revoked' : m.approval_status === 'pending' ? 'Pending Approval' : 'Approved'}
          </span>
          <span class="pill ${m.integrity_ok ? 'ok' : 'danger'}">
            ${m.integrity_ok ? 'Integrity OK' : 'Integrity Violation'}
          </span>
          ${m.unattended_predefined ? html`<span class="pill warn">Predefined Unattended</span>` : nothing}
          ${activeGrant
            ? html`<span class="pill ok">Unattended until ${formatUntilTime(activeGrant.approved_end, this.nowMs)}</span>`
            : openGrant?.status === 'approved'
              ? html`<span class="pill warn">Window ${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)}</span>`
              : openGrant?.status === 'pending_user_approval'
                ? html`<span class="pill warn">Window Pending</span>`
                : nothing}

          ${canOperate && activeSess
            ? html`
                ${activeSess.status === 'active' && activeSess.viewer_path
                  ? html`<a class="btn primary" href=${activeSess.viewer_path} target="_blank" rel="noopener">Open Viewer</a>`
                  : html`<button type="button" class="primary" disabled>Awaiting Consent…</button>`}
                <button type="button" class="danger" @click=${() => this.onStopSession(activeSess)}>Stop &amp; Purge</button>
              `
            : canOperate
              ? html`
                  <button
                    type="button"
                    class="primary"
                    ?disabled=${!m.connected || !isApproved}
                    @click=${() => sessionStartTarget.set({ machineId: m.id, hostname: m.hostname, mode: 'attended' })}
                  >
                    Connect (Attended)
                  </button>
                  ${activeGrant
                    ? html`
                        <button
                          type="button"
                          class="primary"
                          ?disabled=${!m.connected || !isApproved}
                          title=${`Connect within approved unattended window (until ${formatUntilTime(activeGrant.approved_end, this.nowMs)})`}
                          @click=${() => this.onConnectGrant(activeGrant, m.hostname)}
                        >
                          Connect Unattended
                        </button>
                      `
                    : m.unattended_predefined
                      ? html`
                          <button
                            type="button"
                            ?disabled=${!m.connected || !isApproved}
                            @click=${() => sessionStartTarget.set({ machineId: m.id, hostname: m.hostname, mode: 'unattended' })}
                          >
                            Connect Unattended
                          </button>
                        `
                      : html`
                          <button
                            type="button"
                            ?disabled=${!m.connected || !isApproved || Boolean(openGrant)}
                            title=${openGrant?.status === 'approved'
                              ? `Unattended window already scheduled (${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)})`
                              : openGrant?.status === 'pending_user_approval'
                                ? 'Unattended maintenance window request already pending user approval'
                                : 'Request a temporary user-approved unattended window'}
                            @click=${() => unattendedRequestTarget.set(m)}
                          >
                            Request Unattended Window
                          </button>
                        `}
                `
              : nothing}

          ${isAdmin
            ? html`
                ${m.approval_status !== 'approved'
                  ? html`<button type="button" class="primary" @click=${() => this.onApprove(m)}>Approve Device</button>`
                  : html`<button type="button" class="danger" @click=${() => this.onRevoke(m)}>Revoke / Quarantine</button>`}
                <button type="button" class="danger" @click=${() => this.onDelete(m)}>Delete</button>
              `
            : nothing}

          <button type="button" ?disabled=${this.loading} @click=${() => this.reload(m.id)}>
            ${this.loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </section>

      ${canOperate
        ? html`
            <div class="tab-bar" role="tablist" aria-label="Device workspaces">
              <button
                type="button"
                role="tab"
                aria-selected=${this.detailTab === 'overview'}
                class="tab-btn ${this.detailTab === 'overview' ? 'active' : ''}"
                @click=${() => (this.detailTab = 'overview')}
              >
                Overview
              </button>
              <button
                type="button"
                role="tab"
                aria-selected=${this.detailTab === 'terminal'}
                class="tab-btn ${this.detailTab === 'terminal' ? 'active' : ''}"
                @click=${() => (this.detailTab = 'terminal')}
              >
                Managed Terminal
              </button>
              <button
                type="button"
                role="tab"
                aria-selected=${this.detailTab === 'files'}
                class="tab-btn ${this.detailTab === 'files' ? 'active' : ''}"
                @click=${() => (this.detailTab = 'files')}
              >
                File Transfer (Audited)
              </button>
              <button
                type="button"
                role="tab"
                aria-selected=${this.detailTab === 'apps' && hasConnectedSession}
                class="tab-btn ${this.detailTab === 'apps' && hasConnectedSession ? 'active' : ''}"
                ?disabled=${!hasConnectedSession}
                title=${!hasConnectedSession ? 'Requires an approved and connected support session (open the viewer first)' : ''}
                @click=${() => {
                  if (hasConnectedSession) {
                    this.detailTab = 'apps';
                  }
                }}
              >
                Elevated Apps
              </button>
            </div>
          `
        : nothing}

      ${this.detailTab === 'terminal' && canOperate
        ? html`<div class="tab-panel"><device-terminal-tab .machine=${m}></device-terminal-tab></div>`
        : this.detailTab === 'files' && canOperate
          ? html`<div class="tab-panel"><device-files-tab .machine=${m}></device-files-tab></div>`
          : this.detailTab === 'apps' && canOperate && hasConnectedSession
            ? html`<div class="tab-panel"><device-apps-tab .machine=${m}></device-apps-tab></div>`
            : html`<div class="detail-grid">
        <section class="card" aria-labelledby="device-meta-heading">
          <div class="card-hdr">
            <h2 id="device-meta-heading">Device</h2>
            ${canOperate && !this.editingMeta
              ? html`
                  <button
                    type="button"
                    class="mini-btn"
                    @click=${() => {
                      this.draftGroup = m.group_name ?? '';
                      this.draftTags = m.tags ?? '';
                      this.draftComments = m.comments ?? '';
                      this.editingMeta = true;
                    }}
                  >
                    Edit Group / Notes
                  </button>
                `
              : nothing}
          </div>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-label">OS</span><span class="kv-val">${m.os_version || 'Windows'}</span></div>
            <div class="kv-row"><span class="kv-label">Group</span><span class="kv-val">${m.group_name || 'Ungrouped'}</span></div>
            <div class="kv-row"><span class="kv-label">Tags</span><span class="kv-val">${m.tags || '—'}</span></div>
            <div class="kv-row"><span class="kv-label">LAN IP</span><span class="kv-val mono">${m.lan_ip || '—'}</span></div>
            <div class="kv-row"><span class="kv-label">Logged-in User</span><span class="kv-val">${this.formatUser(m)}</span></div>
            <div class="kv-row"><span class="kv-label">Agent Version</span><span class="kv-val mono">${m.agent_version || 'n/a'}</span></div>
            <div class="kv-row"><span class="kv-label">TailRemote Version</span><span class="kv-val mono">${m.tailremote_version || 'n/a'}</span></div>
            <div class="kv-row"><span class="kv-label">Update Channel</span><span class="kv-val">${m.update_channel} (auto: ${m.auto_update ? 'on' : 'off'})</span></div>
            <div class="kv-row">
              <span class="kv-label">Unattended Policy</span>
              <span class="kv-val">
                ${m.unattended_predefined
                  ? `Predefined (${m.unattended_justification || 'No justification'})`
                  : 'User-approved window only'}
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">Hardware UUID</span>
              <span class="kv-val mono">${m.hardware_uuid}</span>
            </div>
            <div class="kv-row">
              <span class="kv-label">mTLS Fingerprint</span>
              <span class="kv-val copy-wrap">
                <span class="mono" title=${m.cert_fingerprint}>${m.cert_fingerprint.slice(0, 16)}…</span>
                <button type="button" class="mini-btn" @click=${() => this.copyText(m.cert_fingerprint)}>Copy</button>
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">First Seen</span>
              <span class="kv-val" title=${m.created_at}>${formatRelativeTime(m.created_at)}</span>
            </div>
            <div class="kv-row">
              <span class="kv-label">Last Seen</span>
              <span class="kv-val" title=${m.last_seen_at}>${formatRelativeTime(m.last_seen_at)}</span>
            </div>
            <div class="kv-row" style="flex-direction:column; align-items:stretch; gap:0.55rem;">
              <span class="kv-label">Comments</span>
              ${this.editingMeta
                ? html`
                    <label style="font-size:0.78rem;color:var(--text-muted);display:flex;flex-direction:column;gap:0.2rem;">
                      Group
                      <input
                        maxlength="80"
                        placeholder="e.g. Clinical COWs"
                        .value=${this.draftGroup}
                        ?disabled=${this.savingMeta}
                        @input=${(e: Event) => (this.draftGroup = (e.target as HTMLInputElement).value)}
                      />
                    </label>
                    <label style="font-size:0.78rem;color:var(--text-muted);display:flex;flex-direction:column;gap:0.2rem;">
                      Tags
                      <input
                        maxlength="250"
                        placeholder="e.g. ward-3, imaging"
                        .value=${this.draftTags}
                        ?disabled=${this.savingMeta}
                        @input=${(e: Event) => (this.draftTags = (e.target as HTMLInputElement).value)}
                      />
                    </label>
                    <label style="font-size:0.78rem;color:var(--text-muted);display:flex;flex-direction:column;gap:0.2rem;">
                      Comments
                      <textarea
                        rows="3"
                        maxlength="2000"
                        .value=${this.draftComments}
                        ?disabled=${this.savingMeta}
                        @input=${(e: Event) => (this.draftComments = (e.target as HTMLTextAreaElement).value)}
                      ></textarea>
                    </label>
                    <div style="display:flex; gap:0.45rem;">
                      <button type="button" class="primary mini-btn" ?disabled=${this.savingMeta} @click=${() => this.onSaveMetadata(m)}>
                        Save
                      </button>
                      <button type="button" class="mini-btn" ?disabled=${this.savingMeta} @click=${() => (this.editingMeta = false)}>
                        Cancel
                      </button>
                    </div>
                  `
                : html`<div style="white-space:pre-wrap; color:${m.comments ? 'var(--text-main)' : 'var(--text-muted)'};">${m.comments || '—'}</div>`}
            </div>
          </div>
        </section>

        <div class="stack">
          <section class="card scroll-card" aria-labelledby="recent-sessions-heading">
            <div class="card-hdr">
              <h2 id="recent-sessions-heading">Recent Connections (${details.recent_sessions.length})</h2>
            </div>
            ${details.recent_sessions.length === 0
              ? html`<div class="empty">No remote support sessions recorded for this device yet.</div>`
              : html`
                  <div class="conn-list">
                    ${details.recent_sessions.map((s) => {
                      const viewerPath = s.viewer_path || (activeSess?.id === s.id ? activeSess.viewer_path : '');
                      return html`
                        <div class="conn-row">
                          <div class="conn-main">
                            <strong>${s.technician_name || s.technician_id}</strong>
                            <div class="conn-meta">
                              ${s.ticket_ref ? `Ticket ${s.ticket_ref}` : ''}${s.ticket_ref && s.reason ? ' • ' : ''}${s.reason ?? ''}
                            </div>
                          </div>
                          <div class="conn-right">
                            ${canOperate && s.status === 'active' && viewerPath
                              ? html`<a class="btn primary mini-btn" href=${viewerPath} target="_blank" rel="noopener">Open Viewer</a>`
                              : nothing}
                            <span class="pill ${s.session_mode === 'unattended' ? 'warn' : 'accent'}">
                              ${s.session_mode}
                            </span>
                            <span class="pill ${s.status === 'active' ? 'ok' : s.status === 'killed' || s.status === 'failed' ? 'danger' : ''}">
                              ${s.status}
                            </span>
                            <span class="conn-meta mono" title=${s.started_at}>
                              ${formatRelativeTime(s.started_at)} · ${formatDuration(s.started_at, s.ended_at)}
                            </span>
                          </div>
                        </div>
                      `;
                    })}
                  </div>
                `}
          </section>

          <section class="card compact-card" aria-labelledby="device-grants-heading">
            <div class="card-hdr">
              <h2 id="device-grants-heading">Unattended Maintenance Windows (${liveGrants.length})</h2>
            </div>
            ${liveGrants.length === 0
              ? html`<div class="empty">No unattended maintenance window grants on this device.</div>`
              : html`
                  <div class="conn-list">
                    ${liveGrants.map((g) => {
                      const windowActive = isUnattendedGrantActive(g, this.nowMs);
                      const futureApproved =
                        g.status === 'approved' &&
                        Boolean(g.approved_start) &&
                        this.nowMs < Date.parse(g.approved_start!);
                      return html`
                        <div class="conn-row">
                          <div class="conn-main">
                            <strong>${g.ticket_ref || g.reason || 'Maintenance window'} — ${g.requested_by_name}</strong>
                            <div class="conn-meta">
                              ${g.ticket_ref && g.reason ? `${g.reason} • ` : ''}${g.status === 'approved' && g.approved_end
                                ? futureApproved
                                  ? `Starts ${formatUntilTime(g.approved_start, this.nowMs)} · Until ${formatUntilTime(g.approved_end, this.nowMs)}`
                                  : `Until ${formatUntilTime(g.approved_end, this.nowMs)}`
                                : formatRelativeTime(g.requested_at)}
                            </div>
                          </div>
                          <div class="conn-right">
                            <span class="pill ${g.status === 'approved' ? 'ok' : g.status === 'pending_user_approval' ? 'warn' : ''}">
                              ${g.status}
                            </span>
                            ${canOperate && g.status === 'approved'
                              ? html`
                                  <button
                                    type="button"
                                    class="primary mini-btn"
                                    ?disabled=${!windowActive || !m.connected || !isApproved || Boolean(activeSess)}
                                    title=${activeSess
                                      ? 'Session already active on this device'
                                      : !m.connected
                                        ? 'Endpoint is offline'
                                        : !windowActive
                                          ? 'Maintenance window is not currently active'
                                          : 'Connect unattended session'}
                                    @click=${() => this.onConnectGrant(g, m.hostname)}
                                  >
                                    Connect
                                  </button>
                                `
                              : nothing}
                            ${canOperate && (g.status === 'approved' || g.status === 'pending_user_approval')
                              ? html`
                                  <button
                                    type="button"
                                    class="danger mini-btn"
                                    @click=${() => this.onRevokeGrant(g, m.id)}
                                  >
                                    Revoke
                                  </button>
                                `
                              : nothing}
                          </div>
                        </div>
                      `;
                    })}
                  </div>
                `}
          </section>

          ${details.audit_logs
            ? html`
                <section class="card scroll-card" aria-labelledby="device-audit-heading">
                  <div class="card-hdr">
                    <h2 id="device-audit-heading">Recent Audit Events (${details.audit_logs.length})</h2>
                  </div>
                  ${details.audit_logs.length === 0
                    ? html`<div class="empty">No audit log events recorded for this device.</div>`
                    : html`
                        <div class="conn-list">
                          ${details.audit_logs.map((a) => html`
                            <div class="conn-row">
                              <div class="conn-main">
                                <strong class="mono">${a.action}</strong>
                                <div class="conn-meta">${a.actor_id} (${a.actor_role}) ${a.ticket_ref ? `• ${a.ticket_ref}` : ''}</div>
                              </div>
                              <span class="conn-meta mono" title=${a.timestamp}>${formatRelativeTime(a.timestamp)}</span>
                            </div>
                          `)}
                        </div>
                      `}
                </section>
              `
            : nothing}
        </div>
      </div>`}
    `;
  }
}

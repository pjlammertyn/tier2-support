import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
  cancelMachineUAC,
  clearPAMCache,
  currentUser,
  getMachineUACStatus,
  injectMachineUAC,
  launchMachineElevatedApp,
  listElevatedAppPresets,
  listMachineElevatedApps,
  pamStatus,
  refreshPAMStatus,
  sessions,
  setNotice,
  stopMachineElevatedApp,
  type ElevatedAppInfo,
  type ElevatedAppPreset,
  type Machine,
  type SupportSession,
  type UACInjectionStatus,
} from '../state/store.js';

@customElement('device-apps-tab')
export class DeviceAppsTab extends SignalWatcher(LitElement) {
  @property({ attribute: false }) machine!: Machine;

  @state() private presets: ElevatedAppPreset[] = [];
  @state() private runningApps: ElevatedAppInfo[] = [];
  @state() private loadingApps = false;
  @state() private launching = false;

  @state() private ticketRef = '';
  @state() private reason = '';
  @state() private totpCode = '';
  @state() private pamUsername = '';
  @state() private pamPassword = '';

  @state() private customExe = '';
  @state() private customArgs = '';
  @state() private customWorkDir = '';

  @state() private uacStatus: UACInjectionStatus | null = null;
  @state() private uacBusy = false;
  @state() private uacTTL = 30;
  @state() private uacCountdownSec = 0;

  private lastMachineId = '';
  private uacTimer: number | null = null;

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
      overflow-y: auto;
      gap: 0.9rem;
      scrollbar-width: thin;
    }

    .card {
      display: flex;
      flex-direction: column;
      min-width: 0;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
      flex-shrink: 0;
    }

    .card-hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      padding: 0.65rem 1rem;
      border-bottom: 1px solid var(--border-color);
    }
    .card-hdr h2 {
      margin: 0;
      font-size: 0.92rem;
    }

    .controls {
      padding: 0.75rem 1rem;
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem;
      align-items: flex-end;
    }

    label.field {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      font-size: 0.74rem;
      color: var(--text-muted);
      min-width: 120px;
    }

    input {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.58rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.77rem;
    }

    button {
      font: inherit;
      font-size: 0.8rem;
      padding: 0.42rem 0.78rem;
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
    button.danger {
      background: transparent;
      border-color: var(--danger);
      color: var(--danger);
      font-weight: 600;
    }
    button:disabled {
      opacity: 0.48;
      cursor: not-allowed;
    }
    .mini-btn {
      font-size: 0.74rem;
      padding: 0.24rem 0.52rem;
    }

    .pill {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.14rem 0.52rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-muted);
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

    .preset-grid {
      padding: 0.85rem 1rem;
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 0.65rem;
    }

    .preset-btn {
      text-align: left;
      display: flex;
      flex-direction: column;
      gap: 0.24rem;
      padding: 0.62rem 0.78rem;
      background: var(--bg-canvas);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-md);
    }
    .preset-btn:hover:not(:disabled) {
      border-color: var(--accent);
      background: var(--accent-soft);
    }
    .preset-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.4rem;
      width: 100%;
    }
    .preset-desc {
      font-size: 0.74rem;
      color: var(--text-muted);
      line-height: 1.3;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.81rem;
    }
    th,
    td {
      text-align: left;
      padding: 0.48rem 0.9rem;
      border-bottom: 1px solid var(--border-color);
      vertical-align: middle;
    }
    th {
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
    }
    tr:last-child td {
      border-bottom: none;
    }
    .empty {
      padding: 1rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.82rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.initData();
  }

  disconnectedCallback(): void {
    this.clearUACTimer();
    super.disconnectedCallback();
  }

  updated(): void {
    if (this.machine && this.lastMachineId !== this.machine.id) {
      void this.initData();
    }
  }

  private clearUACTimer(): void {
    if (this.uacTimer !== null) {
      window.clearInterval(this.uacTimer);
      this.uacTimer = null;
    }
  }

  private applyUACStatus(status: UACInjectionStatus | null): void {
    this.uacStatus = status;
    this.clearUACTimer();
    if (!status?.staged) {
      this.uacCountdownSec = 0;
      return;
    }
    const initial = Math.max(0, status.ttl_remaining_seconds ?? 0);
    this.uacCountdownSec = initial;
    if (initial <= 0) return;
    this.uacTimer = window.setInterval(() => {
      if (this.uacCountdownSec <= 1) {
        this.clearUACTimer();
        this.uacCountdownSec = 0;
        if (this.uacStatus) {
          this.uacStatus = { ...this.uacStatus, staged: false, ttl_remaining_seconds: 0 };
        }
        return;
      }
      this.uacCountdownSec -= 1;
    }, 1000);
  }

  private async initData(): Promise<void> {
    if (!this.machine) return;
    this.lastMachineId = this.machine.id;
    if (this.presets.length === 0) {
      this.presets = await listElevatedAppPresets().catch(() => []);
    }
    if (this.machine.connected) {
      await this.refreshRunning();
    } else {
      this.runningApps = [];
      this.applyUACStatus(null);
    }
  }

  private async refreshRunning(): Promise<void> {
    if (!this.machine || !this.machine.connected) return;
    this.loadingApps = true;
    try {
      const [apps, uac] = await Promise.all([
        listMachineElevatedApps(this.machine.id),
        getMachineUACStatus(this.machine.id).catch(() => null),
      ]);
      this.runningApps = apps;
      this.applyUACStatus(uac);
    } catch {
      // ignore transient refresh failure
    } finally {
      this.loadingApps = false;
    }
  }

  private getActiveSupportSession(): SupportSession | null {
    if (!this.machine) return null;
    return sessions.get().find((s) => s.machine_id === this.machine.id && s.status === 'active') ?? null;
  }

  private async onInjectUAC(): Promise<void> {
    if (!this.machine) return;
    const activeSess = this.getActiveSupportSession();
    const effectiveTicketRef = this.ticketRef.trim() || activeSess?.ticket_ref?.trim() || '';
    const effectiveReason = this.reason.trim() || activeSess?.reason?.trim() || '';
    if (!activeSess && !effectiveTicketRef && !effectiveReason) {
      setNotice('error', 'Enter a Ticket Reference or Audit Reason first.');
      return;
    }
    const pam = pamStatus.get();
    if (pam?.provider === 'manual' && !pam.cached && !this.pamPassword) {
      setNotice('error', 'Enter your Tier2 administrator password first.');
      return;
    }
    const submittedPassword = this.pamPassword;
    const submittedUser = this.pamUsername.trim();
    this.uacBusy = true;
    try {
      const res = await injectMachineUAC(this.machine.id, {
        ttl_seconds: this.uacTTL,
        ticket_ref: effectiveTicketRef,
        reason: effectiveReason,
        totp_code: this.totpCode.trim() || undefined,
        pam_username: pam?.provider === 'manual' && !pam.lock_username && submittedUser ? submittedUser : undefined,
        pam_password: pam?.provider === 'manual' && submittedPassword ? submittedPassword : undefined,
      });
      if (pam?.provider === 'manual' && pam.cache_ttl_minutes > 0) {
        void refreshPAMStatus();
      }
      this.applyUACStatus(res.status);
      setNotice(
        'ok',
        `Staged single-use UAC credential (${res.pam_account ?? res.status.account ?? 'Tier2 Admin'}) for ${res.status.ttl_remaining_seconds ?? this.uacTTL}s.`
      );
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === 'ERR_PAM_INVALID_CREDENTIALS' || code === 'ERR_PAM_ACCOUNT_LOCKED') {
        void refreshPAMStatus();
      }
      setNotice('error', err instanceof Error ? err.message : 'Failed staging UAC credential');
    } finally {
      this.pamPassword = '';
      this.uacBusy = false;
    }
  }

  private async onCancelUAC(): Promise<void> {
    if (!this.machine) return;
    this.uacBusy = true;
    try {
      const res = await cancelMachineUAC(this.machine.id);
      this.applyUACStatus(res.status);
      setNotice('info', 'Canceled and scrubbed staged UAC credential.');
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed canceling UAC credential');
    } finally {
      this.uacBusy = false;
    }
  }

  private async launch(opts: { preset?: string; executable?: string }): Promise<void> {
    if (!this.machine) return;
    const activeSess = this.getActiveSupportSession();
    const effectiveTicketRef = this.ticketRef.trim() || activeSess?.ticket_ref?.trim() || '';
    const effectiveReason = this.reason.trim() || activeSess?.reason?.trim() || '';
    if (!activeSess && !effectiveTicketRef && !effectiveReason) {
      setNotice('error', 'Enter a Ticket Reference or Audit Reason first.');
      return;
    }
    const pam = pamStatus.get();
    if (pam?.provider === 'manual' && !pam.cached && !this.pamPassword) {
      setNotice('error', 'Enter your Tier2 administrator password first.');
      return;
    }
    const submittedPassword = this.pamPassword;
    const submittedUser = this.pamUsername.trim();
    this.launching = true;
    try {
      const res = await launchMachineElevatedApp(this.machine.id, {
        preset: opts.preset,
        executable: opts.executable,
        args_line: opts.executable ? this.customArgs.trim() : undefined,
        working_dir: opts.executable ? this.customWorkDir.trim() : undefined,
        ticket_ref: effectiveTicketRef,
        reason: effectiveReason,
        totp_code: this.totpCode.trim() || undefined,
        pam_username: pam?.provider === 'manual' && !pam.lock_username && submittedUser ? submittedUser : undefined,
        pam_password: pam?.provider === 'manual' && submittedPassword ? submittedPassword : undefined,
      });
      if (pam?.provider === 'manual' && pam.cache_ttl_minutes > 0) {
        void refreshPAMStatus();
      }
      setNotice(
        'ok',
        `Launched ${res.app.executable} (PID ${res.app.pid}) as ${res.app.username} on user desktop.`
      );
      await this.refreshRunning();
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === 'ERR_PAM_INVALID_CREDENTIALS' || code === 'ERR_PAM_ACCOUNT_LOCKED') {
        void refreshPAMStatus();
      }
      setNotice('error', err instanceof Error ? err.message : 'Failed launching elevated app');
    } finally {
      this.pamPassword = '';
      this.launching = false;
    }
  }

  private async onStop(appId = ''): Promise<void> {
    if (!this.machine) return;
    try {
      const res = await stopMachineElevatedApp(this.machine.id, appId, 'operator_stopped');
      setNotice('info', `Terminated ${res.stopped} elevated process(es).`);
      await this.refreshRunning();
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed terminating elevated process');
    }
  }

  render() {
    const m = this.machine;
    const user = currentUser.get();
    const pam = pamStatus.get();
    const isAdmin = user?.role === 'admin';
    const isApproved = (m.approval_status || 'approved') === 'approved';
    const activeSess = this.getActiveSupportSession();
    const hasActiveSupportSession = Boolean(activeSess);
    const hasConnectedSupportSession = Boolean(activeSess && activeSess.viewer_connected);
    const hasJustification = hasActiveSupportSession || Boolean(this.ticketRef.trim() || this.reason.trim());
    const needsManualPassword = pam?.provider === 'manual' && !pam.cached;
    const desktopUnlocked = m.connected && m.session_state === 'active' && Boolean(m.logged_in_user);
    const canLaunch =
      isAdmin &&
      m.connected &&
      isApproved &&
      hasConnectedSupportSession &&
      desktopUnlocked &&
      hasJustification &&
      !this.launching &&
      (!needsManualPassword || Boolean(this.pamPassword));

    const disabledReason = !isAdmin
      ? 'Admin role required for elevated GUI apps'
      : !m.connected
        ? 'Endpoint agent is offline'
        : !isApproved
          ? 'Device must be approved first'
          : !hasActiveSupportSession
            ? 'Start and connect an active support session on this device first'
            : !hasConnectedSupportSession
              ? 'Open the TailRemote viewer on the active session first'
              : !desktopUnlocked
                ? 'Requires an active unlocked user desktop session'
                : !hasJustification
                  ? 'Enter a Ticket Reference or Audit Reason first'
                  : needsManualPassword && !this.pamPassword
                    ? 'Enter your Tier2 admin password first'
                    : '';

    return html`
      <section class="card" aria-label="Elevation Governance & PAM">
        <div class="card-hdr">
          <h2>Launch Elevated GUI App on User Desktop (WinSta0\\Default)</h2>
          <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
            <span class="pill ${hasConnectedSupportSession ? 'ok' : 'warn'}">
              ${hasConnectedSupportSession
                ? `Session: Connected${activeSess?.ticket_ref || activeSess?.reason ? ` (${activeSess.ticket_ref || activeSess.reason})` : ''}`
                : hasActiveSupportSession
                  ? 'Session: Approved (Viewer not connected)'
                  : 'No Active Session'}
            </span>
            <span class="pill ${desktopUnlocked ? 'ok' : 'warn'}">
              ${desktopUnlocked ? `Desktop: ${m.logged_in_user}` : `Desktop: ${m.session_state || 'unavailable'}`}
            </span>
            ${pam?.provider === 'openbao'
              ? html`<span class="pill ok">PAM: OpenBao (${pam.account})</span>`
              : pam?.provider === 'manual'
                ? pam.cached
                  ? html`
                      <span class="pill ok">PAM: ${pam.account} (Unlocked)</span>
                      <button type="button" class="mini-btn" @click=${() => void clearPAMCache()}>Lock</button>
                    `
                  : html`<span class="pill warn">PAM: Manual (${pam.account || 'Admin'})</span>`
                : html`<span class="pill warn">Elevation: SYSTEM (Legacy)</span>`}
          </div>
        </div>
        ${!hasConnectedSupportSession
          ? html`
              <div
                style="padding:0.5rem 1rem;background:var(--warn-soft);color:var(--warn);border-bottom:1px solid var(--border-color);font-size:0.78rem;font-weight:500;"
              >
                An approved and connected support session (open viewer) is required on this device before launching elevated apps.
              </div>
            `
          : nothing}
        <div class="controls">
          ${!hasActiveSupportSession
            ? html`
                <label class="field" style="flex:1 1 130px;">
                  Ticket Reference (or Reason)
                  <input
                    placeholder="e.g. INC-10428"
                    .value=${this.ticketRef}
                    @input=${(e: Event) => (this.ticketRef = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <label class="field" style="flex:1 1 170px;">
                  Audit Reason (or Ticket)
                  <input
                    placeholder="Why elevation is needed"
                    .value=${this.reason}
                    @input=${(e: Event) => (this.reason = (e.target as HTMLInputElement).value)}
                  />
                </label>
              `
            : nothing}
          <label class="field" style="width:130px;">
            Step-Up TOTP (if enrolled)
            <input
              inputmode="numeric"
              maxlength="6"
              placeholder="6-digit code"
              .value=${this.totpCode}
              @input=${(e: Event) => (this.totpCode = (e.target as HTMLInputElement).value)}
            />
          </label>
          ${pam?.provider === 'manual' && !pam.cached
            ? html`
                <label class="field" style="width:160px;">
                  Admin Account
                  <input
                    .value=${pam.lock_username ? pam.account : this.pamUsername || pam.account}
                    ?readonly=${pam.lock_username}
                    placeholder="CORP\\t2-admin"
                    @input=${(e: Event) => (this.pamUsername = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <label class="field" style="width:175px;">
                  Admin Password
                  <input
                    type="password"
                    autocomplete="off"
                    placeholder="Tier2 admin password"
                    .value=${this.pamPassword}
                    @input=${(e: Event) => (this.pamPassword = (e.target as HTMLInputElement).value)}
                  />
                </label>
              `
            : nothing}
        </div>
      </section>

      <section class="card" aria-label="UAC Prompt Credential Injection">
        <div class="card-hdr">
          <h2>UAC Prompt Credential Injection (Secure Desktop)</h2>
          <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
            <span class="pill ${this.uacStatus?.provider_installed ? 'ok' : 'warn'}">
              ${this.uacStatus?.provider_installed ? 'CredProvider DLL Ready' : 'CredProvider DLL Missing'}
            </span>
            ${this.uacStatus?.staged
              ? html`<span class="pill ok">Staged: ${this.uacStatus.account || 'Tier2 Admin'} (${this.uacCountdownSec}s)</span>`
              : html`<span class="pill">Not staged</span>`}
          </div>
        </div>
        <div class="controls">
          <label class="field" style="width:140px;">
            Injection TTL
            <select
              .value=${String(this.uacTTL)}
              @change=${(e: Event) => {
                this.uacTTL = Number((e.target as HTMLSelectElement).value) || 30;
              }}
            >
              <option value="15">15 seconds</option>
              <option value="30">30 seconds</option>
              <option value="45">45 seconds</option>
              <option value="60">60 seconds</option>
            </select>
          </label>
          <button
            type="button"
            class="primary"
            ?disabled=${!isAdmin ||
            !m.connected ||
            !isApproved ||
            !hasJustification ||
            pam?.provider === 'system' ||
            !this.uacStatus?.provider_installed ||
            this.uacBusy ||
            (needsManualPassword && !this.pamPassword)}
            title=${pam?.provider === 'system'
              ? 'UAC injection requires PAM (openbao or manual)'
              : !this.uacStatus?.provider_installed
                ? 'Install Tier2CredProvider.dll via tier2-agent.exe install-cred-provider first'
                : disabledReason}
            @click=${() => void this.onInjectUAC()}
          >
            ${this.uacBusy ? 'Staging…' : 'Stage Credential for UAC'}
          </button>
          <button
            type="button"
            class="danger"
            ?disabled=${!this.uacStatus?.staged || this.uacBusy}
            @click=${() => void this.onCancelUAC()}
          >
            Cancel &amp; Scrub
          </button>
          <span style="font-size:0.75rem;color:var(--text-muted);flex:1 1 260px;">
            Single-use credential delivered only to <span class="mono">consent.exe</span> over <span class="mono">SYSTEM</span>-only Named Pipe; zeroed immediately on consume, timeout, or screen lock.
          </span>
        </div>
      </section>

      <section class="card" aria-label="Quick-Launch Admin Tools">
        <div class="card-hdr">
          <h2>Built-in Windows Admin Tools</h2>
          <span style="font-size:0.75rem;color:var(--text-muted);">
            Avoids UAC Secure Desktop prompts by spawning directly under your Tier2 Admin token
          </span>
        </div>
        <div class="preset-grid">
          ${this.presets.map(
            (p) => html`
              <button
                type="button"
                class="preset-btn"
                ?disabled=${!canLaunch}
                title=${disabledReason || `${p.executable} ${(p.args ?? []).join(' ')}`}
                @click=${() => void this.launch({ preset: p.id })}
              >
                <div class="preset-top">
                  <strong>${p.name}</strong>
                  <span class="pill">${p.category}</span>
                </div>
                <span class="preset-desc">${p.description}</span>
              </button>
            `
          )}
        </div>
      </section>

      <section class="card" aria-label="Custom Elevated Executable">
        <div class="card-hdr">
          <h2>Custom Executable / Installer</h2>
        </div>
        <form
          class="controls"
          @submit=${(e: Event) => {
            e.preventDefault();
            void this.launch({ executable: this.customExe.trim() });
          }}
        >
          <label class="field" style="flex:2 1 260px;">
            Executable Path (Local Drive Only)
            <input
              class="mono"
              placeholder="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
              .value=${this.customExe}
              @input=${(e: Event) => (this.customExe = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label class="field" style="flex:1.5 1 200px;">
            Arguments (optional)
            <input
              class="mono"
              placeholder="/quiet /norestart"
              .value=${this.customArgs}
              @input=${(e: Event) => (this.customArgs = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label class="field" style="flex:1 1 160px;">
            Working Directory (optional)
            <input
              class="mono"
              placeholder="C:\\Temp"
              .value=${this.customWorkDir}
              @input=${(e: Event) => (this.customWorkDir = (e.target as HTMLInputElement).value)}
            />
          </label>
          <button
            type="submit"
            class="primary"
            ?disabled=${!canLaunch || !this.customExe.trim()}
            title=${disabledReason}
          >
            ${this.launching ? 'Launching…' : 'Launch Elevated'}
          </button>
        </form>
      </section>

      <section class="card" aria-label="Running Elevated Apps">
        <div class="card-hdr">
          <h2>Active Elevated Processes (${this.runningApps.length})</h2>
          <div style="display:flex;gap:0.45rem;">
            <button type="button" class="mini-btn" ?disabled=${!m.connected || this.loadingApps} @click=${() => void this.refreshRunning()}>
              ${this.loadingApps ? 'Refreshing…' : 'Refresh'}
            </button>
            ${isAdmin && this.runningApps.length > 0
              ? html`<button type="button" class="danger mini-btn" @click=${() => void this.onStop('')}>Terminate All</button>`
              : nothing}
          </div>
        </div>
        ${this.runningApps.length === 0
          ? html`<div class="empty">No elevated GUI apps currently running via Tier2 Support on this device.</div>`
          : html`
              <table>
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>Executable</th>
                    <th>Account</th>
                    <th>Actor / Ticket</th>
                    <th>Expires</th>
                    <th style="text-align:right;">Action</th>
                  </tr>
                </thead>
                <tbody>
                  ${this.runningApps.map(
                    (app) => html`
                      <tr>
                        <td class="mono">${app.pid}</td>
                        <td class="mono" title=${(app.args ?? []).join(' ')}>
                          ${app.executable}${app.args?.length ? ` ${app.args.join(' ')}` : ''}
                        </td>
                        <td class="mono">${app.username}</td>
                        <td>${app.actor || '—'}${app.ticket_ref ? ` · ${app.ticket_ref}` : ''}</td>
                        <td class="mono">${app.expires_at ? new Date(app.expires_at).toLocaleTimeString() : '—'}</td>
                        <td style="text-align:right;">
                          <button type="button" class="danger mini-btn" ?disabled=${!isAdmin} @click=${() => void this.onStop(app.app_id)}>
                            Terminate
                          </button>
                        </td>
                      </tr>
                    `
                  )}
                </tbody>
              </table>
            `}
      </section>
    `;
  }
}

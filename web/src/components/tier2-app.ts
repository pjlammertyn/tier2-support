import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, query, state } from 'lit/decorators.js';
import {
  activeSessions,
  activeView,
  apiFetch,
  authLoading,
  authProviders,
  brandingState,
  currentUser,
  pamStatus,
  dismissToast,
  loadSessionAndProviders,
  machines,
  refreshDashboardStats,
  refreshFleet,
  refreshMachineDetails,
  selectedMachineId,
  sessionStartTarget,
  sessionStopPromptTarget,
  setNotice,
  startSession,
  stopSession,
  themeMode,
  toasts,
  toggleTheme,
  unattendedGrants,
  wsConnected,
  type ActiveView,
  type Identity,
  type ToastNotice,
} from '../state/store.js';
import { wsClient } from '../state/ws-client.js';

@customElement('tier2-app')
export class Tier2App extends SignalWatcher(LitElement) {
  @query('#kill-dialog') private killDialog?: HTMLDialogElement;
  @query('#ticket-dialog') private ticketDialog?: HTMLDialogElement;
  @query('#stop-session-dialog') private stopSessionDialog?: HTMLDialogElement;

  @state() private sidebarCollapsed = false;
  @state() private adUsername = '';
  @state() private adPassword = '';
  @state() private adTotp = '';
  @state() private totpRequired = false;
  @state() private enrollmentUri = '';
  @state() private loginError = '';

  @state() private ticketRef = '';
  @state() private sessionReason = '';
  @state() private sessionError = '';
  @state() private killReason = '';
  @state() private stoppingSession = false;
  private lastStartTargetKey = '';
  private lastStopPromptKey = '';

  static styles = css`
    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    :host {
      display: block;
      height: 100dvh;
      overflow: hidden;
    }

    .app-shell {
      display: grid;
      grid-template-columns: 244px minmax(0, 1fr);
      height: 100dvh;
      overflow: hidden;
      transition: grid-template-columns 150ms ease;
    }
    .app-shell.collapsed {
      grid-template-columns: 68px minmax(0, 1fr);
    }

    aside.sidebar {
      background: var(--bg-sidebar);
      border-right: 1px solid var(--border-color);
      display: flex;
      flex-direction: column;
      padding: 0.9rem 0.75rem;
      gap: 1rem;
      height: 100%;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.65rem;
      padding: 0.2rem 0.35rem 0.65rem;
      border-bottom: 1px solid var(--border-color);
      font-weight: 700;
      font-size: 0.98rem;
      min-height: 44px;
    }
    .brand-logo {
      max-height: 28px;
      max-width: 34px;
      object-fit: contain;
      flex-shrink: 0;
    }
    .brand-title {
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .nav-scroll {
      display: flex;
      flex-direction: column;
      gap: 1rem;
      flex: 1 1 auto;
    }
    .nav-group {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
    }
    .nav-heading {
      font-size: 0.69rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--text-muted);
      padding: 0.25rem 0.65rem;
    }
    .app-shell.collapsed .nav-heading,
    .app-shell.collapsed .brand-title,
    .app-shell.collapsed .nav-label,
    .app-shell.collapsed .nav-badge,
    .app-shell.collapsed .sidebar-footer-text {
      display: none;
    }

    .nav-btn {
      display: flex;
      align-items: center;
      gap: 0.65rem;
      width: 100%;
      font: inherit;
      font-size: 0.87rem;
      font-weight: 500;
      padding: 0.52rem 0.68rem;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-muted);
      cursor: pointer;
      text-align: left;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }
    .app-shell.collapsed .nav-btn {
      justify-content: center;
      padding: 0.56rem;
    }
    .nav-btn svg {
      width: 17px;
      height: 17px;
      flex-shrink: 0;
      stroke: currentColor;
      fill: none;
      stroke-width: 1.8;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .nav-btn:hover {
      background: var(--bg-hover);
      color: var(--text-main);
    }
    .nav-btn.active {
      background: var(--accent-soft);
      border-color: color-mix(in srgb, var(--accent) 35%, transparent);
      color: var(--accent);
      font-weight: 600;
    }
    .nav-label {
      flex: 1 1 auto;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .nav-badge {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.08rem 0.45rem;
      border-radius: 999px;
      background: var(--bg-muted);
      color: var(--text-main);
      border: 1px solid var(--border-color);
    }
    .nav-badge.warn {
      background: var(--warn-soft);
      color: var(--warn);
      border-color: color-mix(in srgb, var(--warn) 35%, transparent);
    }

    .sidebar-footer {
      border-top: 1px solid var(--border-color);
      padding: 0.65rem 0.4rem 0.15rem;
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.78rem;
      color: var(--text-muted);
    }
    .live-row {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      color: var(--text-main);
      font-weight: 600;
    }
    .app-shell.collapsed .live-row {
      justify-content: center;
    }
    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: var(--warn);
      flex-shrink: 0;
    }
    .status-dot.live {
      background: var(--ok);
      box-shadow: 0 0 0 3px var(--ok-soft);
    }

    .main-shell {
      display: flex;
      flex-direction: column;
      min-width: 0;
      height: 100%;
      overflow: hidden;
    }

    header.topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      padding: 0.7rem 1.35rem;
      background: var(--bg-surface);
      border-bottom: 1px solid var(--border-color);
      flex-shrink: 0;
      z-index: 10;
    }
    .topbar-left {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }
    .icon-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 34px;
      height: 34px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
      padding: 0;
    }
    .icon-btn svg {
      width: 16px;
      height: 16px;
      stroke: currentColor;
      fill: none;
      stroke-width: 1.9;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .icon-btn:hover {
      background: var(--bg-hover);
    }
    .breadcrumb {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      font-size: 0.85rem;
      color: var(--text-muted);
    }
    .breadcrumb strong {
      color: var(--text-main);
      font-weight: 600;
    }

    .user-bar {
      display: flex;
      align-items: center;
      gap: 0.55rem;
      flex-wrap: wrap;
      font-size: 0.84rem;
    }
    .user-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.25rem 0.65rem 0.25rem 0.3rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
    }
    .avatar {
      width: 24px;
      height: 24px;
      border-radius: 999px;
      background: var(--accent);
      color: Canvas;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 0.74rem;
      font-weight: 700;
    }
    .user-role {
      font-size: 0.74rem;
      color: var(--text-muted);
      text-transform: capitalize;
    }

    button.kill {
      font: inherit;
      font-weight: 600;
      font-size: 0.8rem;
      padding: 0.4rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--danger);
      background: var(--danger);
      color: Canvas;
      cursor: pointer;
    }
    button.secondary {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.secondary:hover {
      background: var(--bg-hover);
    }

    main.content {
      flex: 1 1 auto;
      min-height: 0;
      padding: 1.15rem 1.35rem 1.5rem;
      max-inline-size: 1600px;
      inline-size: 100%;
      margin: 0 auto;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: thin;
    }
    @media (min-width: 1021px) {
      main.content.fit-viewport {
        display: flex;
        flex-direction: column;
        overflow: hidden;
        padding: 0.9rem 1.25rem 1rem;
      }
    }

    .fleet-layout {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 290px;
      gap: 1rem;
      align-items: start;
    }
    @media (max-width: 1360px) {
      .fleet-layout {
        grid-template-columns: 1fr;
      }
    }
    @media (max-width: 780px) {
      .app-shell {
        grid-template-columns: 64px minmax(0, 1fr);
      }
      .app-shell .nav-heading,
      .app-shell .brand-title,
      .app-shell .nav-label,
      .app-shell .nav-badge,
      .app-shell .sidebar-footer-text {
        display: none;
      }
      .app-shell .nav-btn {
        justify-content: center;
        padding: 0.56rem;
      }
    }

    .toast-region {
      position: fixed;
      right: 1.25rem;
      bottom: 1.25rem;
      z-index: 1000;
      display: flex;
      flex-direction: column;
      gap: 0.6rem;
      width: min(440px, calc(100vw - 2rem));
      pointer-events: none;
    }
    .toast {
      pointer-events: auto;
      position: relative;
      overflow: hidden;
      padding: 0.72rem 0.95rem 0.85rem;
      border-radius: var(--radius-md);
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 0.75rem;
      border: 1px solid var(--border-color);
      border-left: 4px solid var(--accent);
      background: var(--bg-surface);
      color: var(--text-main);
      box-shadow: 0 10px 28px rgba(15, 23, 42, 0.2);
      font-size: 0.84rem;
      line-height: 1.4;
      animation: toast-in 180ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .toast-text {
      overflow-wrap: anywhere;
      padding-top: 0.1rem;
    }
    .toast.error {
      border-color: color-mix(in srgb, var(--danger) 45%, var(--border-color));
      border-left-color: var(--danger);
      background: color-mix(in srgb, var(--danger-soft) 65%, var(--bg-surface));
      color: var(--danger);
    }
    .toast.ok {
      border-color: color-mix(in srgb, var(--ok) 45%, var(--border-color));
      border-left-color: var(--ok);
      background: color-mix(in srgb, var(--ok-soft) 65%, var(--bg-surface));
      color: var(--ok);
    }
    .toast.info {
      border-color: color-mix(in srgb, var(--accent) 45%, var(--border-color));
      border-left-color: var(--accent);
    }
    .toast-progress {
      position: absolute;
      left: 0;
      right: 0;
      bottom: 0;
      height: 3px;
      background: currentColor;
      opacity: 0.45;
      transform-origin: left center;
      animation: toast-countdown var(--toast-ttl, 30000ms) linear forwards;
    }
    @keyframes toast-in {
      from {
        opacity: 0;
        transform: translateY(10px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }
    @keyframes toast-countdown {
      from {
        transform: scaleX(1);
      }
      to {
        transform: scaleX(0);
      }
    }

    .login-card {
      max-inline-size: 440px;
      margin: 4rem auto;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1.5rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
      box-shadow: var(--shadow-sm);
    }
    .login-logo {
      max-height: 48px;
      max-width: 180px;
      object-fit: contain;
      align-self: flex-start;
    }
    .login-card label {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.85rem;
      margin-bottom: 0.65rem;
    }
    .login-card input,
    dialog input,
    dialog textarea {
      font: inherit;
      padding: 0.48rem 0.65rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    dialog label {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      margin-bottom: 0.75rem;
      font-size: 0.86rem;
    }
    dialog .hint {
      margin: 0 0 0.85rem 0;
      font-size: 0.82rem;
      color: var(--text-muted);
    }
    dialog .err {
      color: var(--danger);
      font-size: 0.85rem;
      margin-bottom: 0.75rem;
    }
    .oidc-btn {
      display: block;
      text-align: center;
      text-decoration: none;
      padding: 0.6rem 1rem;
      border-radius: 8px;
      background: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    dialog {
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      background: var(--bg-surface);
      color: var(--text-main);
      max-inline-size: min(440px, 92vw);
      padding: 1.25rem;
    }
    dialog:modal {
      overscroll-behavior: contain;
    }
    dialog::backdrop {
      overflow: hidden;
      overscroll-behavior: contain;
      background: rgba(0, 0, 0, 0.55);
    }
    dialog h1 {
      margin: 0 0 0.5rem 0;
      font-size: 1.1rem;
    }
    .dialog-actions {
      display: flex;
      justify-content: flex-end;
      gap: 0.5rem;
      margin-top: 1rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void loadSessionAndProviders().then(() => {
      if (currentUser.get()) {
        void refreshFleet();
        void refreshDashboardStats();
        wsClient.connect();
      }
    });
  }

  updated(): void {
    const target = sessionStartTarget.get();
    const targetKey = target
      ? `${target.machineId}:${target.mode}:${target.defaultTicket ?? ''}:${target.defaultReason ?? ''}`
      : '';
    if (target && targetKey !== this.lastStartTargetKey) {
      this.lastStartTargetKey = targetKey;
      this.ticketRef = target.defaultTicket ?? '';
      this.sessionReason = target.defaultReason ?? '';
      this.sessionError = '';
      if (this.ticketDialog && !this.ticketDialog.open) {
        this.ticketDialog.showModal();
      }
    } else if (!target && this.ticketDialog?.open) {
      this.lastStartTargetKey = '';
      this.ticketDialog.close();
    }

    const stopTarget = sessionStopPromptTarget.get();
    const stopKey = stopTarget ? `${stopTarget.session.id}:${stopTarget.elevatedApps.length}` : '';
    if (stopTarget && stopKey !== this.lastStopPromptKey) {
      this.lastStopPromptKey = stopKey;
      if (this.stopSessionDialog && !this.stopSessionDialog.open) {
        this.stopSessionDialog.showModal();
      }
    } else if (!stopTarget && this.stopSessionDialog?.open) {
      this.lastStopPromptKey = '';
      this.stopSessionDialog.close();
    }
  }

  private async onADLogin(e: Event): Promise<void> {
    e.preventDefault();
    this.loginError = '';
    try {
      const ident = await apiFetch<Identity>('/auth/ad/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: this.adUsername,
          password: this.adPassword,
          totp_code: this.adTotp,
        }),
      });
      this.adPassword = '';
      this.adTotp = '';
      this.enrollmentUri = '';
      this.totpRequired = false;
      this.loginError = '';
      currentUser.set(ident);
      void refreshFleet();
      void refreshDashboardStats();
      wsClient.connect();
    } catch (err) {
      const eObj = err as Error & { code?: string; payload?: { enrollment_uri?: string } };
      if (eObj.code === 'TOTP_ENROLL_REQUIRED' || eObj.code === 'TOTP_REQUIRED') {
        this.totpRequired = true;
        this.enrollmentUri = eObj.payload?.enrollment_uri ?? '';
      }
      this.loginError = eObj.message;
    }
  }

  private async onLogout(): Promise<void> {
    this.adUsername = '';
    this.adPassword = '';
    this.adTotp = '';
    this.enrollmentUri = '';
    this.totpRequired = false;
    this.loginError = '';
    await apiFetch('/auth/logout', { method: 'POST' }).catch(() => undefined);
    wsClient.disconnect();
    currentUser.set(null);
    pamStatus.set(null);
  }

  private async onConfirmSessionStart(e: Event): Promise<void> {
    e.preventDefault();
    const target = sessionStartTarget.get();
    if (!target) return;
    const ticket = this.ticketRef.trim();
    const reason = this.sessionReason.trim();
    if (!ticket && !reason) {
      this.sessionError = 'Please enter a ticket reference or a reason.';
      return;
    }
    this.sessionError = '';
    try {
      const sess = await startSession(target.machineId, ticket, target.mode, reason);
      if (target.mode === 'unattended') {
        setNotice('ok', `Unattended session ${sess.id} requested for ${target.hostname}.`);
      } else {
        setNotice('ok', `Attended consent prompt dispatched to ${target.hostname} (session ${sess.id}).`);
      }
      sessionStartTarget.set(null);
    } catch (err) {
      this.sessionError = err instanceof Error ? err.message : 'Failed starting session';
    }
  }

  private async onConfirmKillAll(e: Event): Promise<void> {
    e.preventDefault();
    try {
      const res = await apiFetch<{ killed_sessions: number }>('/api/emergency/kill-all', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: this.killReason.trim() || 'emergency_kill_switch' }),
      });
      setNotice('info', `Emergency Kill-Switch executed (${res.killed_sessions} active sessions terminated).`);
      void refreshFleet().catch(() => {});
      const sel = selectedMachineId.get();
      if (sel) {
        void refreshMachineDetails(sel).catch(() => {});
      }
      this.killDialog?.close();
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Kill-Switch failed');
    }
  }

  private async confirmStopSession(closeElevatedApps: boolean): Promise<void> {
    const target = sessionStopPromptTarget.get();
    if (!target || this.stoppingSession) return;
    this.stoppingSession = true;
    try {
      const res = await stopSession(target.session.machine_id, target.session.id, closeElevatedApps);
      if (closeElevatedApps) {
        const closed = res.closed_elevated_apps ?? target.elevatedApps.length;
        setNotice(
          'info',
          `Stopped and purged session ${target.session.id} and closed ${closed} elevated app(s).`
        );
      } else {
        setNotice('info', `Stopped and purged session ${target.session.id} (elevated apps kept running).`);
      }
      await target.onCompleted?.();
      sessionStopPromptTarget.set(null);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed stopping session');
    } finally {
      this.stoppingSession = false;
    }
  }

  private renderBreadcrumb(view: ActiveView, consoleTitle: string) {
    const selectedId = selectedMachineId.get();
    const selectedMachine = selectedId ? machines.get().find((m) => m.id === selectedId) : undefined;
    switch (view) {
      case 'overview':
        return html`<span>${consoleTitle}</span><span>›</span><strong>Overview</strong>`;
      case 'fleet':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><strong>Devices</strong>`;
      case 'device-detail':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><span>Devices</span><span>›</span><strong>${selectedMachine?.hostname || selectedId || 'Details'}</strong>`;
      case 'groups':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><strong>Groups</strong>`;
      case 'unattended':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><strong>Unattended Support</strong>`;
      case 'policies':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><strong>Policies</strong>`;
      case 'users':
        return html`<span>${consoleTitle}</span><span>›</span><span>Manage</span><span>›</span><strong>Users &amp; Roles</strong>`;
      case 'logs':
        return html`<span>${consoleTitle}</span><span>›</span><span>Monitor</span><span>›</span><strong>Live Logs</strong>`;
      case 'audit':
        return html`<span>${consoleTitle}</span><span>›</span><span>Monitor</span><span>›</span><strong>Audit Log</strong>`;
      case 'diagnostics':
        return html`<span>${consoleTitle}</span><span>›</span><span>System</span><span>›</span><strong>Diagnostics</strong>`;
      case 'deployment':
        return html`<span>${consoleTitle}</span><span>›</span><span>System</span><span>›</span><strong>Deployment</strong>`;
      case 'releases':
        return html`<span>${consoleTitle}</span><span>›</span><span>System</span><span>›</span><strong>Releases</strong>`;
      case 'branding':
        return html`<span>${consoleTitle}</span><span>›</span><span>System</span><span>›</span><strong>Branding</strong>`;
    }
  }

  private userInitials(name: string): string {
    const parts = name.trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return name.slice(0, 2).toUpperCase() || 'U';
  }

  render() {
    if (authLoading.get()) {
      return html`<main class="content"><p>Loading Tier2 Support Console...</p></main>`;
    }

    const user = currentUser.get();
    const branding = brandingState.get();
    const consoleTitle = branding?.effective.console_title || 'Tier2 Support';
    const consoleSubtitle = branding?.effective.console_subtitle || 'Remote Helpdesk Orchestrator';
    const orgName = branding?.effective.organization_name || 'My Org';
    const logoSrc = `/api/branding/logo?v=${branding?.logo_version ?? 'default'}`;

    const toastList = toasts.get();
    const renderToastRegion = () =>
      toastList.length > 0
        ? html`
            <div class="toast-region" aria-live="polite" aria-label="Notifications">
              ${toastList.map(
                (t: ToastNotice) => html`
                  <div
                    class="toast ${t.kind}"
                    role=${t.kind === 'error' ? 'alert' : 'status'}
                    style=${`--toast-ttl: ${t.ttlMs}ms`}
                  >
                    <span class="toast-text">${t.text}</span>
                    <button type="button" class="secondary" @click=${() => dismissToast(t.id)}>Dismiss</button>
                    <div class="toast-progress" aria-hidden="true"></div>
                  </div>
                `
              )}
            </div>
          `
        : nothing;

    if (!user) {
      const providers = authProviders.get();
      return html`
        <main class="content">
          <section class="login-card" aria-labelledby="login-heading">
            <img class="login-logo" src=${logoSrc} alt=${orgName} />
            <h1 id="login-heading">${consoleTitle}</h1>
            <p>${consoleSubtitle}</p>

            ${providers.oidc_enabled
              ? html`<a class="oidc-btn" href="/auth/oidc/login">Sign in with SSO (OIDC)</a>`
              : nothing}

            <form @submit=${this.onADLogin}>
              <label>
                Active Directory Username
                <input
                  required
                  autocomplete="username"
                  .value=${this.adUsername}
                  @input=${(e: Event) => (this.adUsername = (e.target as HTMLInputElement).value)}
                />
              </label>
              <label>
                Password
                <input
                  type="password"
                  required
                  autocomplete="current-password"
                  .value=${this.adPassword}
                  @input=${(e: Event) => (this.adPassword = (e.target as HTMLInputElement).value)}
                />
              </label>
              ${this.totpRequired || providers.require_totp_stepup
                ? html`
                    <label>
                      TOTP 6-digit Code
                      <input
                        inputmode="numeric"
                        maxlength="6"
                        autocomplete="one-time-code"
                        .value=${this.adTotp}
                        @input=${(e: Event) => (this.adTotp = (e.target as HTMLInputElement).value)}
                      />
                    </label>
                  `
                : nothing}
              ${this.enrollmentUri
                ? html`<p style="font-size:0.78rem;word-break:break-all;">TOTP Setup URI: <code>${this.enrollmentUri}</code></p>`
                : nothing}
              ${this.loginError ? html`<p style="color:var(--danger);font-size:0.86rem;" role="alert">${this.loginError}</p>` : nothing}
              <button type="submit" class="secondary">Sign in with Active Directory</button>
            </form>
          </section>
        </main>
        ${renderToastRegion()}
      `;
    }

    const view = activeView.get();
    const startTarget = sessionStartTarget.get();
    const machineList = machines.get();
    const onlineCount = machineList.filter((m) => m.connected).length;
    const pendingDeviceCount = machineList.filter((m) => m.approval_status === 'pending').length;
    const pendingGrantCount = unattendedGrants.get().filter((g) => g.status === 'pending_user_approval').length;
    const liveSessionsCount = activeSessions.get().length;
    const live = wsConnected.get();
    const isDark = themeMode.get() === 'dark';

    return html`
      <div class="app-shell ${this.sidebarCollapsed ? 'collapsed' : ''}">
        <aside class="sidebar" aria-label="Console navigation">
          <div class="brand" title=${consoleTitle}>
            <img class="brand-logo" src=${logoSrc} alt=${orgName} />
            <span class="brand-title">${consoleTitle}</span>
          </div>

          <div class="nav-scroll">
            <div class="nav-group">
              <button
                type="button"
                class="nav-btn ${view === 'overview' ? 'active' : ''}"
                title="Overview"
                @click=${() => activeView.set('overview')}
              >
                <svg viewBox="0 0 24 24"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z" /></svg>
                <span class="nav-label">Overview</span>
              </button>
            </div>

            <div class="nav-group">
              <div class="nav-heading">Manage</div>
              <button
                type="button"
                class="nav-btn ${view === 'fleet' || view === 'device-detail' ? 'active' : ''}"
                title="Devices"
                @click=${() => activeView.set('fleet')}
              >
                <svg viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="14" rx="2" /><path d="M8 21h8M12 18v3" /></svg>
                <span class="nav-label">Devices</span>
                ${pendingDeviceCount > 0
                  ? html`<span class="nav-badge warn" title="Pending approval">${pendingDeviceCount}</span>`
                  : html`<span class="nav-badge">${onlineCount}/${machineList.length}</span>`}
              </button>

              <button
                type="button"
                class="nav-btn ${view === 'groups' ? 'active' : ''}"
                title="Groups"
                @click=${() => activeView.set('groups')}
              >
                <svg viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><path d="M23 21v-2a4 4 0 0 0-3-3.87" /><path d="M16 3.13a4 4 0 0 1 0 7.75" /></svg>
                <span class="nav-label">Groups</span>
              </button>

              <button
                type="button"
                class="nav-btn ${view === 'unattended' ? 'active' : ''}"
                title="Unattended Support"
                @click=${() => activeView.set('unattended')}
              >
                <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg>
                <span class="nav-label">Unattended</span>
                ${pendingGrantCount > 0 ? html`<span class="nav-badge warn">${pendingGrantCount}</span>` : nothing}
              </button>

              ${user.role === 'admin'
                ? html`
                    <button
                      type="button"
                      class="nav-btn ${view === 'policies' ? 'active' : ''}"
                      title="Policies"
                      @click=${() => activeView.set('policies')}
                    >
                      <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 12 2 2 4-4" /></svg>
                      <span class="nav-label">Policies</span>
                    </button>

                    <button
                      type="button"
                      class="nav-btn ${view === 'users' ? 'active' : ''}"
                      title="Users & Roles"
                      @click=${() => activeView.set('users')}
                    >
                      <svg viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><path d="M19 8v6M22 11h-6" /></svg>
                      <span class="nav-label">Users &amp; Roles</span>
                    </button>
                  `
                : nothing}
            </div>

            <div class="nav-group">
              <div class="nav-heading">Monitor</div>
              <button
                type="button"
                class="nav-btn ${view === 'logs' ? 'active' : ''}"
                title="Live Logs"
                @click=${() => activeView.set('logs')}
              >
                <svg viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h10" /></svg>
                <span class="nav-label">Live Logs</span>
              </button>

              ${user.role === 'admin' || user.role === 'auditor'
                ? html`
                    <button
                      type="button"
                      class="nav-btn ${view === 'audit' ? 'active' : ''}"
                      title="Audit Log"
                      @click=${() => activeView.set('audit')}
                    >
                      <svg viewBox="0 0 24 24"><path d="M12 3l7 4v5c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V7l7-4z" /></svg>
                      <span class="nav-label">Audit Log</span>
                    </button>
                  `
                : nothing}
            </div>

            ${user.role === 'admin' || user.role === 'auditor'
              ? html`
                  <div class="nav-group">
                    <div class="nav-heading">System</div>
                    <button
                      type="button"
                      class="nav-btn ${view === 'diagnostics' ? 'active' : ''}"
                      title="Diagnostics"
                      @click=${() => activeView.set('diagnostics')}
                    >
                      <svg viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12" /></svg>
                      <span class="nav-label">Diagnostics</span>
                    </button>

                    ${user.role === 'admin'
                      ? html`
                          <button
                            type="button"
                            class="nav-btn ${view === 'deployment' ? 'active' : ''}"
                            title="Deployment"
                            @click=${() => activeView.set('deployment')}
                          >
                            <svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="7 10 12 15 17 10" /><line x1="12" y1="15" x2="12" y2="3" /></svg>
                            <span class="nav-label">Deployment</span>
                          </button>

                          <button
                            type="button"
                            class="nav-btn ${view === 'releases' ? 'active' : ''}"
                            title="Releases"
                            @click=${() => activeView.set('releases')}
                          >
                            <svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" /></svg>
                            <span class="nav-label">Releases</span>
                          </button>

                          <button
                            type="button"
                            class="nav-btn ${view === 'branding' ? 'active' : ''}"
                            title="Branding"
                            @click=${() => activeView.set('branding')}
                          >
                            <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" /></svg>
                            <span class="nav-label">Branding</span>
                          </button>
                        `
                      : nothing}
                  </div>
                `
              : nothing}
          </div>

          <div class="sidebar-footer" title=${live ? 'WebSocket Live' : 'WebSocket Reconnecting'}>
            <div class="live-row">
              <span class="status-dot ${live ? 'live' : ''}"></span>
              <span class="sidebar-footer-text">${live ? 'Stream Connected' : 'Reconnecting…'}</span>
            </div>
            <div class="sidebar-footer-text">${liveSessionsCount} active session${liveSessionsCount === 1 ? '' : 's'}</div>
          </div>
        </aside>

        <div class="main-shell">
          <header class="topbar">
            <div class="topbar-left">
              <button
                type="button"
                class="icon-btn"
                title=${this.sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                aria-label="Toggle sidebar"
                @click=${() => (this.sidebarCollapsed = !this.sidebarCollapsed)}
              >
                <svg viewBox="0 0 24 24"><path d="M3 6h18M3 12h18M3 18h18" /></svg>
              </button>
              <nav class="breadcrumb" aria-label="Breadcrumb">
                ${this.renderBreadcrumb(view, consoleTitle)}
              </nav>
            </div>

            <div class="user-bar">
              <button
                type="button"
                class="icon-btn"
                title=${isDark ? 'Switch to light theme' : 'Switch to dark theme'}
                aria-label="Toggle color theme"
                @click=${() => toggleTheme()}
              >
                ${isDark
                  ? html`<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" /></svg>`
                  : html`<svg viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" /></svg>`}
              </button>

              ${user.role === 'admin'
                ? html`<button type="button" class="kill" @click=${() => this.killDialog?.showModal()}>
                    Emergency Kill-Switch
                  </button>`
                : nothing}

              <div class="user-pill">
                <span class="avatar">${this.userInitials(user.name)}</span>
                <span>${user.name}</span>
                <span class="user-role">(${user.role})</span>
              </div>

              <button type="button" class="secondary" @click=${this.onLogout}>Sign out</button>
            </div>
          </header>

          <main class="content ${view === 'device-detail' ? 'fit-viewport' : ''}">
            ${view === 'overview' ? html`<stats-overview></stats-overview>` : nothing}
            ${view === 'fleet'
              ? html`
                  <div class="fleet-layout">
                    <machine-grid></machine-grid>
                    <session-drawer></session-drawer>
                  </div>
                `
              : nothing}
            ${view === 'device-detail' ? html`<device-detail-view></device-detail-view>` : nothing}
            ${view === 'groups' ? html`<groups-view></groups-view>` : nothing}
            ${view === 'unattended' ? html`<unattended-dashboard></unattended-dashboard>` : nothing}
            ${view === 'policies' && user.role === 'admin' ? html`<policies-view></policies-view>` : nothing}
            ${view === 'users' && user.role === 'admin' ? html`<users-roles-view></users-roles-view>` : nothing}
            ${view === 'logs' ? html`<live-logs-view></live-logs-view>` : nothing}
            ${view === 'audit' ? html`<audit-log-table></audit-log-table>` : nothing}
            ${view === 'diagnostics' && (user.role === 'admin' || user.role === 'auditor')
              ? html`<diagnostics-view></diagnostics-view>`
              : nothing}
            ${view === 'deployment' && user.role === 'admin' ? html`<deployment-view></deployment-view>` : nothing}
            ${view === 'releases' ? html`<release-drawer></release-drawer>` : nothing}
            ${view === 'branding' && user.role === 'admin' ? html`<branding-settings></branding-settings>` : nothing}
          </main>
        </div>
      </div>

      <unattended-request-modal></unattended-request-modal>

      <dialog
        id="ticket-dialog"
        aria-labelledby="ticket-title"
        @close=${() => {
          if (this.ticketDialog) this.ticketDialog.returnValue = '';
          this.lastStartTargetKey = '';
          sessionStartTarget.set(null);
        }}
      >
        <h1 id="ticket-title">
          ${startTarget?.mode === 'unattended' ? 'Start Unattended Support Session' : 'Start Attended Support Session'}
        </h1>
        <p>Target endpoint: <strong>${startTarget?.hostname ?? ''}</strong></p>
        <p class="hint">Provide a ticket reference, a reason, or both (at least one is required).</p>
        ${this.sessionError ? html`<div class="err" role="alert">${this.sessionError}</div>` : nothing}
        <form @submit=${this.onConfirmSessionStart}>
          <label>
            Ticket Reference
            <input
              autofocus
              placeholder="e.g. INC-10428"
              .value=${this.ticketRef}
              @input=${(e: Event) => (this.ticketRef = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label>
            Reason
            <textarea
              rows="2"
              placeholder="e.g. Printer spooler stuck or urgent user assistance"
              .value=${this.sessionReason}
              @input=${(e: Event) => (this.sessionReason = (e.target as HTMLTextAreaElement).value)}
            ></textarea>
          </label>
          <div class="dialog-actions">
            <button type="button" class="secondary" @click=${() => sessionStartTarget.set(null)}>Cancel</button>
            <button type="submit" class="secondary">
              ${startTarget?.mode === 'unattended' ? 'Start Unattended Session' : 'Send User Consent Prompt'}
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        id="kill-dialog"
        aria-labelledby="kill-title"
        @close=${() => {
          if (this.killDialog) this.killDialog.returnValue = '';
        }}
      >
        <h1 id="kill-title">Activate Emergency Kill-Switch?</h1>
        <p>
          This immediately severs every active HTTP/UDP relay stream, terminates all endpoint TailRemote processes,
          and cancels pending unattended prompts across the fleet.
        </p>
        <form @submit=${this.onConfirmKillAll}>
          <label>
            Incident Reason
            <input
              placeholder="Security incident containment"
              .value=${this.killReason}
              @input=${(e: Event) => (this.killReason = (e.target as HTMLInputElement).value)}
            />
          </label>
          <div class="dialog-actions">
            <button type="button" class="secondary" autofocus @click=${() => this.killDialog?.close()}>Cancel</button>
            <button type="submit" class="kill">Confirm Kill-All</button>
          </div>
        </form>
      </dialog>

      ${(() => {
        const stopTarget = sessionStopPromptTarget.get();
        return html`
          <dialog
            id="stop-session-dialog"
            aria-labelledby="stop-session-title"
            @close=${() => {
              if (this.stopSessionDialog) this.stopSessionDialog.returnValue = '';
              this.lastStopPromptKey = '';
              sessionStopPromptTarget.set(null);
            }}
          >
            <h1 id="stop-session-title">Close Elevated Apps on ${stopTarget?.hostname ?? 'Endpoint'}?</h1>
            <p>
              This session has <strong>${stopTarget?.elevatedApps.length ?? 0}</strong> elevated app(s) still running.
              Do you also want to close all elevated app processes and their child processes?
            </p>
            ${stopTarget && stopTarget.elevatedApps.length > 0
              ? html`
                  <ul style="margin:0 0 0.85rem 1.1rem;padding:0;font-size:0.82rem;color:var(--text-muted);display:flex;flex-direction:column;gap:0.28rem;">
                    ${stopTarget.elevatedApps.map(
                      (app) => html`
                        <li>
                          <code>${app.executable}</code> (PID ${app.pid} · ${app.username})
                        </li>
                      `
                    )}
                  </ul>
                `
              : nothing}
            <div class="dialog-actions" style="flex-wrap:wrap;">
              <button
                type="button"
                class="secondary"
                ?disabled=${this.stoppingSession}
                @click=${() => sessionStopPromptTarget.set(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                class="secondary"
                ?disabled=${this.stoppingSession}
                @click=${() => void this.confirmStopSession(false)}
              >
                No, Keep Open
              </button>
              <button
                type="button"
                class="kill"
                ?disabled=${this.stoppingSession}
                @click=${() => void this.confirmStopSession(true)}
              >
                ${this.stoppingSession ? 'Stopping…' : 'Yes, Close Apps'}
              </button>
            </div>
          </dialog>
        `;
      })()}

      ${renderToastRegion()}
    `;
  }
}

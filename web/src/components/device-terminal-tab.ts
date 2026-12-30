import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, property, query, state } from 'lit/decorators.js';
import {
  clearPAMCache,
  currentUser,
  pamStatus,
  refreshPAMStatus,
  sessions,
  setNotice,
  startManagedTerminal,
  stopManagedTerminal,
  type Machine,
  type SupportSession,
} from '../state/store.js';

function stripANSI(text: string): string {
  // Strip CSI/OSC ANSI escape sequences so readable terminal output displays cleanly in monospace buffer.
  return text
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');
}

@customElement('device-terminal-tab')
export class DeviceTerminalTab extends SignalWatcher(LitElement) {
  @property({ attribute: false }) machine!: Machine;

  @query('#term-scroll') private termScrollEl?: HTMLElement;

  @state() private privilege: 'user' | 'elevated' = 'user';
  @state() private shell: 'powershell' | 'cmd' = 'powershell';
  @state() private ticketRef = '';
  @state() private reason = '';
  @state() private totpCode = '';
  @state() private pamUsername = '';
  @state() private pamDomain = '';
  @state() private pamPassword = '';
  @state() private cmdLine = '';
  @state() private cmdHistory: string[] = [];
  @state() private historyIndex = -1;

  @state() private starting = false;
  @state() private terminalId = '';
  @state() private expiresAt = '';
  @state() private activeUser = '';
  @state() private activeConpty = false;
  @state() private activePid = 0;
  @state() private statusText = 'Disconnected';
  @state() private outputText = '';
  @state() private connected = false;

  private ws: WebSocket | null = null;
  private forMachineId = '';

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

    .card {
      flex: 1 1 auto;
      min-height: 0;
      display: flex;
      flex-direction: column;
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }

    .controls {
      flex-shrink: 0;
      padding: 0.75rem 1rem;
      border-bottom: 1px solid var(--border-color);
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem;
      align-items: flex-end;
      background: var(--bg-surface);
    }

    label.field {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      font-size: 0.74rem;
      color: var(--text-muted);
      min-width: 115px;
    }

    select,
    input {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.58rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }

    button {
      font: inherit;
      font-size: 0.82rem;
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

    .meta-bar {
      flex-shrink: 0;
      padding: 0.42rem 1rem;
      background: var(--bg-muted);
      border-bottom: 1px solid var(--border-color);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      font-size: 0.76rem;
      color: var(--text-muted);
    }

    .pill {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.14rem 0.52rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-surface);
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

    .screen {
      flex: 1 1 auto;
      min-height: 0;
      background: #0b1020;
      color: #e2e8f0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.81rem;
      line-height: 1.45;
      padding: 0.85rem 1rem;
      overflow-y: auto;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      scrollbar-width: thin;
      overscroll-behavior: contain;
    }

    .input-bar {
      flex-shrink: 0;
      display: flex;
      gap: 0.5rem;
      align-items: center;
      padding: 0.6rem 0.9rem;
      border-top: 1px solid var(--border-color);
      background: var(--bg-surface);
    }
    .prompt-tag {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      color: var(--accent);
      font-weight: 700;
      flex-shrink: 0;
    }
    .cmd-input {
      flex: 1 1 auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.83rem;
    }
  `;

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.cleanupWS();
  }

  updated(): void {
    if (this.machine && this.forMachineId && this.forMachineId !== this.machine.id) {
      this.cleanupWS();
      this.resetSessionState();
    }
    this.forMachineId = this.machine?.id ?? '';
  }

  private resetSessionState(): void {
    this.terminalId = '';
    this.expiresAt = '';
    this.activeUser = '';
    this.activePid = 0;
    this.activeConpty = false;
    this.connected = false;
    this.statusText = 'Disconnected';
    this.outputText = '';
  }

  private cleanupWS(): void {
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore close errors
      }
      this.ws = null;
    }
  }

  private appendOutput(chunk: string): void {
    const clean = stripANSI(chunk);
    const next = this.outputText + clean;
    this.outputText = next.length > 160_000 ? next.slice(next.length - 160_000) : next;
    void this.updateComplete.then(() => {
      if (this.termScrollEl) {
        this.termScrollEl.scrollTop = this.termScrollEl.scrollHeight;
      }
    });
  }

  private getActiveSupportSession(): SupportSession | null {
    if (!this.machine) return null;
    return sessions.get().find((s) => s.machine_id === this.machine.id && s.status === 'active') ?? null;
  }

  private async onStart(e: Event): Promise<void> {
    e.preventDefault();
    if (!this.machine) return;
    const activeSess = this.getActiveSupportSession();
    const effectiveTicketRef = this.ticketRef.trim() || activeSess?.ticket_ref?.trim() || '';
    const effectiveReason = this.reason.trim() || activeSess?.reason?.trim() || '';
    if (!activeSess && !effectiveTicketRef && !effectiveReason) {
      setNotice('error', 'Enter a Ticket Reference or Reason before starting a shell.');
      return;
    }
    const pam = pamStatus.get();
    const needsManualPassword =
      this.privilege === 'elevated' && pam?.provider === 'manual' && !pam.cached;
    if (needsManualPassword && !this.pamPassword) {
      setNotice('error', 'Enter your Tier2 administrator password to open an elevated shell.');
      return;
    }
    const submittedPassword = this.pamPassword;
    const submittedUser = this.pamUsername.trim();
    const submittedDomain = this.pamDomain.trim();
    this.starting = true;
    try {
      const started = await startManagedTerminal(this.machine.id, {
        privilege: this.privilege,
        shell: this.shell,
        ticket_ref: effectiveTicketRef,
        reason: effectiveReason,
        totp_code: this.privilege === 'elevated' ? this.totpCode.trim() : undefined,
        pam_domain: this.privilege === 'elevated' && pam?.provider === 'manual' && !pam.lock_username && submittedDomain ? submittedDomain : undefined,
        pam_username: this.privilege === 'elevated' && pam?.provider === 'manual' && !pam.lock_username && submittedUser ? submittedUser : undefined,
        pam_password: this.privilege === 'elevated' && pam?.provider === 'manual' && submittedPassword ? submittedPassword : undefined,
      });
      if (this.privilege === 'elevated' && pam?.provider === 'manual' && pam.cache_ttl_minutes > 0) {
        void refreshPAMStatus();
      }
      this.cleanupWS();
      this.terminalId = started.terminal_id;
      this.expiresAt = started.expires_at;
      this.statusText = 'Connecting…';
      this.outputText = `[tier2-console] Opening ${started.privilege.toUpperCase()} ${started.shell} shell on ${this.machine.hostname}...\n`;

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}${started.ws_path}`);
      this.ws = ws;
      let opened = false;
      let errorReported = false;

      ws.addEventListener('open', () => {
        opened = true;
        this.connected = true;
        this.statusText = 'Connected';
        ws.send(JSON.stringify({ type: 'resize', cols: 120, rows: 32 }));
      });

      ws.addEventListener('message', (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as {
            type: string;
            data?: string;
            username?: string;
            pid?: number;
            conpty?: boolean;
            code?: string;
            message?: string;
            reason?: string;
            exit_code?: number;
          };
          switch (msg.type) {
            case 'ready':
              this.activeUser = msg.username ?? '';
              this.activePid = msg.pid ?? 0;
              this.activeConpty = Boolean(msg.conpty);
              this.statusText = `Active (${this.activeUser}${this.activePid ? ` · PID ${this.activePid}` : ''})`;
              this.appendOutput(
                `[tier2-console] Shell ready: ${this.activeUser || 'endpoint'}${this.activePid ? ` (PID ${this.activePid})` : ''}${this.activeConpty ? ' · ConPTY' : ' · pipe'}\n`
              );
              break;
            case 'output':
              if (msg.data) this.appendOutput(msg.data);
              break;
            case 'error':
              this.appendOutput(`\n[error ${msg.code ?? ''}] ${msg.message ?? 'terminal error'}\n`);
              setNotice('error', msg.message || 'Managed terminal error.');
              if (
                msg.code === 'ERR_PAM_INVALID_CREDENTIALS' ||
                msg.code === 'ERR_PAM_ACCOUNT_LOCKED'
              ) {
                void refreshPAMStatus();
              }
              break;
            case 'close':
              this.connected = false;
              this.statusText = `Closed (${msg.reason ?? 'ended'})`;
              this.appendOutput(`\n[session ended: ${msg.reason ?? 'closed'}${typeof msg.exit_code === 'number' ? `, exit ${msg.exit_code}` : ''}]\n`);
              break;
          }
        } catch {
          // Ignore malformed frame
        }
      });

      ws.addEventListener('error', () => {
        if (!errorReported) {
          errorReported = true;
          this.appendOutput('\n[tier2-console] WebSocket error while communicating with terminal endpoint.\n');
        }
      });

      ws.addEventListener('close', (ev) => {
        this.connected = false;
        if (!opened) {
          this.statusText = 'Connection failed';
          this.appendOutput(`\n[tier2-console] Terminal WebSocket closed before connecting (code ${ev.code}).\n`);
          setNotice('error', 'Terminal WebSocket failed to connect. Verify Console/Vite proxy and check Live Logs.');
        } else if (
          this.statusText === 'Connected' ||
          this.statusText.startsWith('Active') ||
          this.statusText === 'Connecting…'
        ) {
          this.statusText = 'Disconnected';
        }
        this.ws = null;
      });
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed starting managed terminal');
    } finally {
      this.pamPassword = '';
      this.starting = false;
    }
  }

  private async onTerminate(): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'stop' }));
    }
    if (this.terminalId) {
      await stopManagedTerminal(this.terminalId).catch(() => undefined);
    }
    this.cleanupWS();
    this.connected = false;
    this.statusText = 'Terminated';
  }

  private sendRawInput(data: string): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'input', data }));
  }

  private onSendCommand(e: Event): void {
    e.preventDefault();
    if (!this.connected) return;
    const line = this.cmdLine;
    if (line.trim()) {
      this.cmdHistory = [line, ...this.cmdHistory.slice(0, 49)];
    }
    this.historyIndex = -1;
    this.cmdLine = '';
    // Always append CRLF so ConPTY / piped shell processes submit the line immediately.
    this.sendRawInput(line + '\r\n');
  }

  private onCmdKeyDown(e: KeyboardEvent): void {
    if (e.key === 'ArrowUp' && this.cmdHistory.length > 0) {
      e.preventDefault();
      const nextIdx = Math.min(this.historyIndex + 1, this.cmdHistory.length - 1);
      this.historyIndex = nextIdx;
      this.cmdLine = this.cmdHistory[nextIdx] ?? '';
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = this.historyIndex - 1;
      if (nextIdx < 0) {
        this.historyIndex = -1;
        this.cmdLine = '';
      } else {
        this.historyIndex = nextIdx;
        this.cmdLine = this.cmdHistory[nextIdx] ?? '';
      }
    }
  }

  render() {
    const m = this.machine;
    const user = currentUser.get();
    const pam = pamStatus.get();
    const activeSess = this.getActiveSupportSession();
    const isAdmin = user?.role === 'admin';
    const isApproved = (m.approval_status || 'approved') === 'approved';
    const hasJustification = Boolean(activeSess) || Boolean(this.ticketRef.trim() || this.reason.trim());
    const needsManualPassword =
      this.privilege === 'elevated' && pam?.provider === 'manual' && !pam.cached;
    const disabledStart =
      this.starting ||
      !m.connected ||
      !isApproved ||
      this.connected ||
      !hasJustification ||
      (needsManualPassword && !this.pamPassword);

    const elevatedLabel =
      pam?.provider === 'openbao'
        ? `Elevated (PAM OpenBao: ${pam.account || 'Tier2 Admin'} — Admin only)`
        : pam?.provider === 'manual'
          ? `Elevated (PAM Manual: ${pam.account || 'Tier2 Admin'} — Admin only)`
          : 'Elevated (SYSTEM — Admin only)';

    return html`
      <section class="card" aria-label="Managed Terminal">
        <form class="controls" @submit=${this.onStart}>
          <label class="field">
            Privilege Tier
            <select
              .value=${this.privilege}
              ?disabled=${this.connected}
              @change=${(e: Event) => {
                const v = (e.target as HTMLSelectElement).value as 'user' | 'elevated';
                this.privilege = v;
              }}
            >
              <option value="user">Standard (User Context)</option>
              <option value="elevated" ?disabled=${!isAdmin}>
                ${elevatedLabel}
              </option>
            </select>
          </label>

          <label class="field">
            Shell
            <select
              .value=${this.shell}
              ?disabled=${this.connected}
              @change=${(e: Event) => (this.shell = (e.target as HTMLSelectElement).value as 'powershell' | 'cmd')}
            >
              <option value="powershell">PowerShell</option>
              <option value="cmd">Command Prompt (cmd)</option>
            </select>
          </label>

          ${!activeSess
            ? html`
                <label class="field" style="flex:1 1 130px;">
                  Ticket Reference (or Reason)
                  <input
                    placeholder="e.g. INC-10428"
                    .value=${this.ticketRef}
                    ?disabled=${this.connected}
                    @input=${(e: Event) => (this.ticketRef = (e.target as HTMLInputElement).value)}
                  />
                </label>

                <label class="field" style="flex:1 1 160px;">
                  Reason (or Ticket)
                  <input
                    placeholder="Diagnostic reason"
                    .value=${this.reason}
                    ?disabled=${this.connected}
                    @input=${(e: Event) => (this.reason = (e.target as HTMLInputElement).value)}
                  />
                </label>
              `
            : nothing}

          ${this.privilege === 'elevated'
            ? html`
                <label class="field" style="width:130px;">
                  Step-Up TOTP (if enrolled)
                  <input
                    inputmode="numeric"
                    maxlength="6"
                    placeholder="6-digit code"
                    .value=${this.totpCode}
                    ?disabled=${this.connected}
                    @input=${(e: Event) => (this.totpCode = (e.target as HTMLInputElement).value)}
                  />
                </label>
                ${pam?.provider === 'manual'
                  ? pam.cached
                    ? html`
                        <div style="display:flex;align-items:center;gap:0.4rem;padding-bottom:0.2rem;">
                          <span class="pill ok">PAM Unlocked (${pam.account})</span>
                          <button
                            type="button"
                            style="padding:0.25rem 0.55rem;font-size:0.75rem;"
                            @click=${() => void clearPAMCache()}
                          >
                            Lock
                          </button>
                        </div>
                      `
                    : html`
                        <label class="field" style="width:155px;">
                          Admin Account
                          <input
                            .value=${pam.lock_username ? pam.account : this.pamUsername || pam.account}
                            ?readonly=${pam.lock_username}
                            ?disabled=${this.connected}
                            placeholder="CORP\\t2-admin"
                            @input=${(e: Event) => (this.pamUsername = (e.target as HTMLInputElement).value)}
                          />
                        </label>
                        <label class="field" style="width:165px;">
                          Admin Password
                          <input
                            type="password"
                            autocomplete="off"
                            placeholder="Tier2 admin password"
                            .value=${this.pamPassword}
                            ?disabled=${this.connected}
                            @input=${(e: Event) => (this.pamPassword = (e.target as HTMLInputElement).value)}
                          />
                        </label>
                      `
                  : nothing}
              `
            : nothing}

          ${!this.connected
            ? html`
                <button
                  type="submit"
                  class="primary"
                  ?disabled=${disabledStart}
                  title=${!hasJustification ? 'Enter a Ticket Reference or Reason first' : ''}
                >
                  ${this.starting ? 'Opening…' : 'Start Terminal'}
                </button>
              `
            : html`
                <button type="button" class="danger" @click=${() => this.onTerminate()}>Terminate Shell</button>
              `}
        </form>

        <div class="meta-bar">
          <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <span class="pill ${this.connected ? 'ok' : ''}">${this.statusText}</span>
            ${activeSess
              ? html`<span class="pill ok">Session audit: ${activeSess.ticket_ref || activeSess.reason || 'Approved session'}</span>`
              : nothing}
            ${this.connected
              ? html`<span class="pill ${this.privilege === 'elevated' ? 'warn' : ''}">
                  ${this.privilege === 'elevated'
                    ? pam?.provider && pam.provider !== 'system'
                      ? 'ELEVATED PAM'
                      : 'ELEVATED SYSTEM'
                    : 'User Scope'}${this.activeConpty ? ' · ConPTY' : ''}
                </span>`
              : nothing}
            ${this.expiresAt ? html`<span>Expires: ${new Date(this.expiresAt).toLocaleTimeString()}</span>` : nothing}
          </div>
          <div style="display:flex;align-items:center;gap:0.5rem;">
            <span>Audit: All executed commands are redacted and hash-chained in Audit Log</span>
            <button type="button" style="padding:0.2rem 0.5rem;font-size:0.74rem;" @click=${() => (this.outputText = '')}>
              Clear
            </button>
          </div>
        </div>

        <div id="term-scroll" class="screen" tabindex="0">${this.outputText || (activeSess ? 'Ready. Select privilege tier and click Start Terminal.' : 'Ready. Select privilege tier, enter Ticket/Reason, and click Start Terminal.')}</div>

        <form class="input-bar" @submit=${this.onSendCommand}>
          <span class="prompt-tag">${this.shell === 'cmd' ? 'CMD>' : 'PS>'}</span>
          <input
            class="cmd-input"
            placeholder=${this.connected ? 'Type command and press Enter (Up/Down for history)…' : 'Start terminal to execute commands'}
            .value=${this.cmdLine}
            ?disabled=${!this.connected}
            @keydown=${this.onCmdKeyDown}
            @input=${(e: Event) => (this.cmdLine = (e.target as HTMLInputElement).value)}
          />
          <button type="submit" class="primary" ?disabled=${!this.connected}>Run</button>
          <button type="button" ?disabled=${!this.connected} @click=${() => this.sendRawInput('\x03')}>Ctrl+C</button>
        </form>
      </section>
    `;
  }
}

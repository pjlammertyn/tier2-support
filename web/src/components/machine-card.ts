import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
  activeSessionByMachine,
  connectUnattendedGrant,
  currentUser,
  formatUntilTime,
  getOpenUnattendedGrant,
  isUnattendedGrantActive,
  openDeviceDetails,
  sessionStartTarget,
  setNotice,
  unattendedRequestTarget,
  updateMachineComments,
  type Machine,
  type UnattendedGrant,
} from '../state/store.js';

@customElement('machine-card')
export class MachineCard extends SignalWatcher(LitElement) {
  @property({ type: Object }) machine!: Machine;
  @state() private editingComments = false;
  @state() private draftComments = '';
  @state() private savingComments = false;
  @state() private nowMs = Date.now();
  private timerId: number | null = null;

  static styles = css`
    :host {
      display: block;
    }
    article {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1rem;
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    article.alert {
      border-color: var(--danger);
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 0.5rem;
    }
    h3 {
      margin: 0;
      font-size: 1rem;
    }
    button.host-link {
      font: inherit;
      font-size: 1rem;
      font-weight: 700;
      padding: 0;
      border: none;
      background: transparent;
      color: var(--text-main);
      cursor: pointer;
      text-align: left;
    }
    button.host-link:hover {
      color: var(--accent);
      text-decoration: underline;
    }
    .sub {
      color: var(--text-muted);
      font-size: 0.82rem;
    }
    .badges {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .badge {
      font-size: 0.72rem;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
    }
    .badge.online {
      border-color: var(--ok);
      color: var(--ok);
    }
    .badge.danger {
      border-color: var(--danger);
      color: var(--danger);
      font-weight: 600;
    }
    .badge.warn {
      border-color: var(--warn);
      color: var(--warn);
    }
    dl {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 0.25rem 0.75rem;
      margin: 0;
      font-size: 0.84rem;
    }
    dt {
      color: var(--text-muted);
    }
    dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
    .comment-view {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 0.5rem;
    }
    .comment-text {
      white-space: pre-wrap;
      color: var(--text-main);
    }
    .comment-empty {
      color: var(--text-muted);
    }
    .comment-editor {
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
    }
    textarea {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.4rem 0.55rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
      resize: vertical;
      min-height: 2.8rem;
    }
    .comment-actions {
      display: flex;
      gap: 0.4rem;
    }
    button.link-btn {
      font-size: 0.76rem;
      padding: 0.15rem 0.45rem;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-top: 0.25rem;
    }
    button {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.45rem 0.75rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      color: Canvas;
      border-color: var(--accent);
    }
    button:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
  `;

  private onStartAttended(): void {
    sessionStartTarget.set({
      machineId: this.machine.id,
      hostname: this.machine.hostname,
      mode: 'attended',
    });
  }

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

  private onStartUnattended(): void {
    sessionStartTarget.set({
      machineId: this.machine.id,
      hostname: this.machine.hostname,
      mode: 'unattended',
    });
  }

  private async onConnectGrant(g: UnattendedGrant, hostname: string): Promise<void> {
    try {
      await connectUnattendedGrant(g, hostname);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed connecting unattended session');
    }
  }

  private onRequestUnattendedWindow(): void {
    unattendedRequestTarget.set(this.machine);
  }

  private onStartEditComments(): void {
    this.draftComments = this.machine.comments ?? '';
    this.editingComments = true;
  }

  private formatUserDisplay(m: Machine): string {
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

  private onCancelComments(): void {
    this.editingComments = false;
    this.draftComments = '';
  }

  private async onSaveComments(): Promise<void> {
    this.savingComments = true;
    try {
      await updateMachineComments(this.machine.id, this.draftComments.trim());
      this.editingComments = false;
      setNotice('ok', `Saved comment for ${this.machine.hostname}.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed saving device comment');
    } finally {
      this.savingComments = false;
    }
  }

  render() {
    const m = this.machine;
    const role = currentUser.get()?.role ?? 'auditor';
    const canOperate = role === 'admin' || role === 'technician';
    const isApproved = (m.approval_status || 'approved') === 'approved';
    const hasActiveSession = activeSessionByMachine.get().has(m.id);
    const openGrant = getOpenUnattendedGrant(m.id, this.nowMs);
    const activeGrant = openGrant && isUnattendedGrantActive(openGrant, this.nowMs) ? openGrant : undefined;

    return html`
      <article class=${!m.integrity_ok ? 'alert' : ''}>
        <header>
          <div>
            <button type="button" class="host-link" @click=${() => openDeviceDetails(m.id)}>
              ${m.hostname}
            </button>
            <div class="sub">${m.lan_ip} • ${m.os_version || 'Windows'}</div>
          </div>
          <span class="badge ${m.connected ? 'online' : ''}">
            ${m.connected ? 'Online' : 'Offline'}
          </span>
        </header>

        <div class="badges">
          <span class="badge">Agent ${m.agent_version || 'n/a'}</span>
          <span class="badge">TailRemote ${m.tailremote_version || 'n/a'}</span>
          ${m.group_name ? html`<span class="badge">${m.group_name}</span>` : nothing}
          ${m.approval_status === 'pending' ? html`<span class="badge warn">Pending Approval</span>` : nothing}
          ${m.approval_status === 'revoked' ? html`<span class="badge danger">Revoked</span>` : nothing}
          ${m.unattended_predefined ? html`<span class="badge warn">Predefined Unattended</span>` : nothing}
          ${activeGrant
            ? html`<span class="badge online">Window until ${formatUntilTime(activeGrant.approved_end, this.nowMs)}</span>`
            : openGrant?.status === 'approved'
              ? html`<span class="badge warn">Window ${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)}</span>`
              : openGrant?.status === 'pending_user_approval'
                ? html`<span class="badge warn">Window Pending</span>`
                : nothing}
          ${!m.integrity_ok ? html`<span class="badge danger">Integrity Violation</span>` : nothing}
        </div>

        <dl>
          <dt>User</dt>
          <dd>${this.formatUserDisplay(m)}</dd>
          <dt>Channel</dt>
          <dd>${m.update_channel}</dd>
          <dt>Comment</dt>
          <dd>
            ${this.editingComments
              ? html`
                  <div class="comment-editor">
                    <textarea
                      rows="2"
                      maxlength="2000"
                      aria-label="Device comment"
                      placeholder="Add device notes, location, or department..."
                      .value=${this.draftComments}
                      ?disabled=${this.savingComments}
                      @input=${(e: Event) => (this.draftComments = (e.target as HTMLTextAreaElement).value)}
                    ></textarea>
                    <div class="comment-actions">
                      <button
                        type="button"
                        class="primary link-btn"
                        ?disabled=${this.savingComments}
                        @click=${this.onSaveComments}
                      >
                        ${this.savingComments ? 'Saving...' : 'Save'}
                      </button>
                      <button
                        type="button"
                        class="link-btn"
                        ?disabled=${this.savingComments}
                        @click=${this.onCancelComments}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                `
              : html`
                  <div class="comment-view">
                    ${m.comments
                      ? html`<span class="comment-text">${m.comments}</span>`
                      : html`<span class="comment-empty">—</span>`}
                    ${canOperate
                      ? html`
                          <button type="button" class="link-btn" @click=${this.onStartEditComments}>
                            ${m.comments ? 'Edit' : 'Add comment'}
                          </button>
                        `
                      : nothing}
                  </div>
                `}
          </dd>
        </dl>

        <div class="actions">
          ${canOperate
            ? html`
                <button
                  type="button"
                  class="primary"
                  ?disabled=${!m.connected || !isApproved || hasActiveSession}
                  title=${hasActiveSession ? 'Session already active on this device' : ''}
                  @click=${this.onStartAttended}
                >
                  Start Attended
                </button>
                ${m.unattended_predefined || activeGrant
                  ? html`
                      <button
                        type="button"
                        ?disabled=${!m.connected || !isApproved || hasActiveSession}
                        title=${hasActiveSession
                          ? 'Session already active on this device'
                          : activeGrant
                            ? `Connect within approved unattended window (until ${formatUntilTime(activeGrant.approved_end, this.nowMs)})`
                            : ''}
                        @click=${() =>
                          activeGrant ? this.onConnectGrant(activeGrant, m.hostname) : this.onStartUnattended()}
                      >
                        Connect Unattended
                      </button>
                    `
                  : nothing}
                <button
                  type="button"
                  ?disabled=${!m.connected || !isApproved || hasActiveSession || Boolean(openGrant)}
                  title=${hasActiveSession
                    ? 'Unattended approval requires no technician to be connected'
                    : activeGrant
                      ? `Unattended window already active until ${formatUntilTime(activeGrant.approved_end, this.nowMs)}`
                      : openGrant?.status === 'approved'
                        ? `Unattended window already scheduled (${formatUntilTime(openGrant.approved_start, this.nowMs)}–${formatUntilTime(openGrant.approved_end, this.nowMs)})`
                        : openGrant?.status === 'pending_user_approval'
                          ? 'Unattended maintenance window request already pending user approval'
                          : 'Request a user-authorized unattended maintenance window'}
                  @click=${this.onRequestUnattendedWindow}
                >
                  Request Unattended Window
                </button>
              `
            : nothing}
          <button type="button" @click=${() => openDeviceDetails(m.id)}>Details</button>
        </div>
      </article>
    `;
  }
}

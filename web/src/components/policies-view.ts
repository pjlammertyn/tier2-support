import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  deletePolicy,
  pamStatus,
  policies,
  refreshPolicies,
  savePolicy,
  setNotice,
  type Policy,
} from '../state/store.js';

@customElement('policies-view')
export class PoliciesView extends SignalWatcher(LitElement) {
  @state() private loading = false;
  @state() private saving = false;
  @state() private editId = '';
  @state() private editName = '';
  @state() private editGroup = '';
  @state() private editConsentTimeout = 45;
  @state() private editMaxSession = 60;
  @state() private editSystemFallback = true;
  @state() private editAllowRemoteUACControl = true;
  @state() private editTicketRegex = '';
  @state() private editRequireEnrollApproval = false;
  @state() private editAllowTerminal = true;
  @state() private editAllowElevatedTerminal = false;
  @state() private editMaxTerminalMinutes = 15;
  @state() private editFileTransferMode: 'both' | 'upload_only' | 'download_only' | 'disabled' = 'both';
  @state() private editMaxFileTransferMB = 50;
  @state() private editAllowUnattendedUserUnlock = false;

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
    .layout {
      display: grid;
      grid-template-columns: 1.4fr 1fr;
      gap: 1rem;
      align-items: start;
    }
    @media (max-width: 1020px) {
      .layout {
        grid-template-columns: 1fr;
      }
    }
    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 1rem 1.15rem;
      box-shadow: var(--shadow-sm);
    }
    .card h2 {
      margin: 0 0 0.75rem 0;
      font-size: 1rem;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }
    th,
    td {
      text-align: left;
      padding: 0.6rem 0.65rem;
      border-bottom: 1px solid var(--border-color);
      vertical-align: top;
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
    form {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    label {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.82rem;
      color: var(--text-muted);
    }
    label.check {
      flex-direction: row;
      align-items: center;
      gap: 0.5rem;
      color: var(--text-main);
    }
    input[type='text'],
    input[type='number'],
    input:not([type]),
    select {
      font: inherit;
      padding: 0.44rem 0.65rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    button {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.4rem 0.72rem;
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
    }
    .pill {
      font-size: 0.72rem;
      font-weight: 600;
      padding: 0.12rem 0.46rem;
      border-radius: 999px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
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
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.78rem;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void this.reload().then(() => {
      const global = policies.get().find((p) => p.id === 'global');
      if (global && !this.editId) {
        this.loadIntoEditor(global);
      }
    });
  }

  private async reload(): Promise<void> {
    this.loading = true;
    try {
      await refreshPolicies();
    } finally {
      this.loading = false;
    }
  }

  private loadIntoEditor(p: Policy): void {
    this.editId = p.id;
    this.editName = p.name;
    this.editGroup = p.group_name;
    this.editConsentTimeout = p.consent_timeout_seconds;
    this.editMaxSession = p.max_session_minutes;
    this.editSystemFallback = p.allow_unattended_system_fallback;
    this.editAllowUnattendedUserUnlock = Boolean(p.allow_unattended_user_unlock);
    this.editAllowRemoteUACControl = p.allow_remote_uac_control ?? true;
    this.editTicketRegex = p.require_ticket_regex;
    this.editRequireEnrollApproval = p.require_enrollment_approval;
    this.editAllowTerminal = p.allow_terminal ?? true;
    this.editAllowElevatedTerminal = p.allow_elevated_terminal ?? false;
    this.editMaxTerminalMinutes = p.max_terminal_minutes || 15;
    this.editFileTransferMode = (p.file_transfer_mode as 'both' | 'upload_only' | 'download_only' | 'disabled') || 'both';
    this.editMaxFileTransferMB = p.max_file_transfer_mb || 50;
  }

  private startNewGroupPolicy(): void {
    this.editId = '';
    this.editName = '';
    this.editGroup = 'Clinical COWs';
    this.editConsentTimeout = 45;
    this.editMaxSession = 60;
    this.editSystemFallback = true;
    this.editAllowUnattendedUserUnlock = false;
    this.editAllowRemoteUACControl = true;
    this.editTicketRegex = '';
    this.editRequireEnrollApproval = false;
    this.editAllowTerminal = true;
    this.editAllowElevatedTerminal = false;
    this.editMaxTerminalMinutes = 15;
    this.editFileTransferMode = 'both';
    this.editMaxFileTransferMB = 50;
  }

  private async onSubmit(e: Event): Promise<void> {
    e.preventDefault();
    this.saving = true;
    try {
      await savePolicy({
        id: this.editId,
        name: this.editName.trim(),
        group_name: this.editGroup.trim(),
        consent_timeout_seconds: Number(this.editConsentTimeout),
        max_session_minutes: Number(this.editMaxSession),
        allow_unattended_system_fallback: this.editSystemFallback,
        allow_unattended_user_unlock: this.editAllowUnattendedUserUnlock,
        allow_remote_uac_control: this.editAllowRemoteUACControl,
        require_ticket_regex: this.editTicketRegex.trim(),
        require_enrollment_approval: this.editRequireEnrollApproval,
        allow_terminal: this.editAllowTerminal,
        allow_elevated_terminal: this.editAllowElevatedTerminal,
        max_terminal_minutes: Number(this.editMaxTerminalMinutes),
        file_transfer_mode: this.editFileTransferMode,
        max_file_transfer_mb: Number(this.editMaxFileTransferMB),
      });
      setNotice('ok', 'Policy saved and enforced.');
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed saving policy');
    } finally {
      this.saving = false;
    }
  }

  private async onDelete(p: Policy): Promise<void> {
    try {
      await deletePolicy(p.id);
      if (this.editId === p.id) {
        const g = policies.get().find((item) => item.id === 'global');
        if (g) this.loadIntoEditor(g);
      }
      setNotice('info', `Deleted policy override "${p.name}".`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed deleting policy');
    }
  }

  render() {
    const list = policies.get();
    const pam = pamStatus.get();
    const isLegacySystem = !pam || pam.provider === 'system';

    return html`
      <div class="hdr">
        <h1>CyFun Policies &amp; Strategies</h1>
        <div style="display:flex;gap:0.5rem;">
          <button type="button" class="primary" @click=${() => this.startNewGroupPolicy()}>+ Add Group Policy</button>
          <button type="button" ?disabled=${this.loading} @click=${() => this.reload()}>
            ${this.loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      <div class="layout">
        <section class="card">
          <h2>Configured Policies (${list.length})</h2>
          <table>
            <thead>
              <tr>
                <th>Policy / Scope</th>
                <th>Consent Timeout</th>
                <th>Max Session</th>
                <th>Ticket Regex</th>
                <th>Controls</th>
                <th style="text-align:right">Actions</th>
              </tr>
            </thead>
            <tbody>
              ${list.map((p) => html`
                <tr>
                  <td>
                    <strong>${p.name}</strong>
                    <div style="font-size:0.76rem;color:var(--text-muted);">
                      ${p.group_name ? `Group: ${p.group_name}` : 'Global Default'}
                    </div>
                  </td>
                  <td>${p.consent_timeout_seconds}s</td>
                  <td>${p.max_session_minutes}m</td>
                  <td class="mono">${p.require_ticket_regex || '—'}</td>
                  <td>
                    <div style="display:flex;flex-direction:column;gap:0.25rem;align-items:flex-start;">
                      <span class="pill ${p.allow_unattended_system_fallback ? 'ok' : 'warn'}">
                        ${p.allow_unattended_system_fallback ? 'SYSTEM fallback allowed' : 'User context only'}
                      </span>
                      ${p.allow_unattended_user_unlock
                        ? html`<span class="pill ok">User Unlock</span>`
                        : nothing}
                      <span class="pill ${p.allow_remote_uac_control ? 'ok' : ''}">
                        ${p.allow_remote_uac_control ? 'UAC capture/input enabled' : 'UAC user-context only'}
                      </span>
                      <span class="pill ${p.allow_elevated_terminal ? 'warn' : p.allow_terminal ? 'ok' : ''}">
                        ${!p.allow_terminal
                          ? 'Terminal disabled'
                          : p.allow_elevated_terminal
                            ? `Shell + ${isLegacySystem ? 'Elevated' : 'PAM Elevated'} (${p.max_terminal_minutes}m)`
                            : `User shell only (${p.max_terminal_minutes}m)`}
                      </span>
                      <span class="pill ${p.file_transfer_mode === 'disabled' ? 'warn' : 'ok'}">
                        Files: ${p.file_transfer_mode || 'both'} (${p.max_file_transfer_mb || 50} MB)
                      </span>
                      ${p.id === 'global' && p.require_enrollment_approval
                        ? html`<span class="pill warn">Enrollment approval required</span>`
                        : nothing}
                    </div>
                  </td>
                  <td style="text-align:right;white-space:nowrap;">
                    <button type="button" @click=${() => this.loadIntoEditor(p)}>Edit</button>
                    ${p.id !== 'global'
                      ? html`<button type="button" class="danger" @click=${() => this.onDelete(p)}>Delete</button>`
                      : nothing}
                  </td>
                </tr>
              `)}
            </tbody>
          </table>
        </section>

        <section class="card">
          <h2>${this.editId === 'global' ? 'Edit Global Default Policy' : this.editId ? 'Edit Group Policy' : 'New Group Policy'}</h2>
          <form @submit=${this.onSubmit}>
            <label>
              Policy Name
              <input
                required
                placeholder="e.g. Clinical Workstations"
                .value=${this.editName}
                @input=${(e: Event) => (this.editName = (e.target as HTMLInputElement).value)}
              />
            </label>

            <label>
              Target Group Name (empty = Global Default)
              <input
                ?disabled=${this.editId === 'global'}
                placeholder="Leave blank for global"
                .value=${this.editGroup}
                @input=${(e: Event) => (this.editGroup = (e.target as HTMLInputElement).value)}
              />
            </label>

            <label>
              Attended Consent Prompt Timeout (10–300 seconds)
              <input
                type="number"
                min="10"
                max="300"
                required
                .value=${String(this.editConsentTimeout)}
                @input=${(e: Event) => (this.editConsentTimeout = Number((e.target as HTMLInputElement).value))}
              />
            </label>

            <label>
              Maximum Support Session Duration (5–480 minutes)
              <input
                type="number"
                min="5"
                max="480"
                required
                .value=${String(this.editMaxSession)}
                @input=${(e: Event) => (this.editMaxSession = Number((e.target as HTMLInputElement).value))}
              />
            </label>

            <label>
              Required Ticket Regex (optional, e.g. ^INC-[0-9]+$)
              <input
                placeholder="Leave blank to allow any ticket/reason"
                .value=${this.editTicketRegex}
                @input=${(e: Event) => (this.editTicketRegex = (e.target as HTMLInputElement).value)}
              />
            </label>

            <label class="check">
              <input
                type="checkbox"
                .checked=${this.editSystemFallback}
                @change=${(e: Event) => (this.editSystemFallback = (e.target as HTMLInputElement).checked)}
              />
              Allow unattended SYSTEM fallback when locked/logged out
            </label>

            <label class="check">
              <input
                type="checkbox"
                .checked=${this.editAllowUnattendedUserUnlock}
                @change=${(e: Event) => (this.editAllowUnattendedUserUnlock = (e.target as HTMLInputElement).checked)}
              />
              Allow optional user unlock password in unattended approval dialog (Console RAM-only, never persisted)
            </label>

            <label class="check">
              <input
                type="checkbox"
                .checked=${this.editAllowRemoteUACControl}
                @change=${(e: Event) => (this.editAllowRemoteUACControl = (e.target as HTMLInputElement).checked)}
              />
              Allow Secure-Desktop UAC viewing &amp; input in TailRemote (on-demand console SYSTEM capture)
            </label>

            <label class="check">
              <input
                type="checkbox"
                .checked=${this.editAllowTerminal}
                @change=${(e: Event) => (this.editAllowTerminal = (e.target as HTMLInputElement).checked)}
              />
              Allow Managed Console Terminal (User Context)
            </label>

            <label class="check">
              <input
                type="checkbox"
                .checked=${this.editAllowElevatedTerminal}
                @change=${(e: Event) => (this.editAllowElevatedTerminal = (e.target as HTMLInputElement).checked)}
              />
              ${isLegacySystem
                ? 'Allow Elevated Legacy SYSTEM Shell & GUI Apps (Admins + Step-up TOTP only)'
                : 'Allow Elevated PAM Shell, GUI Apps & UAC Injection (Admins + Step-up TOTP only)'}
            </label>

            <label>
              Max Managed Terminal Duration (5–120 minutes)
              <input
                type="number"
                min="5"
                max="120"
                required
                .value=${String(this.editMaxTerminalMinutes)}
                @input=${(e: Event) => (this.editMaxTerminalMinutes = Number((e.target as HTMLInputElement).value))}
              />
            </label>

            <label>
              In-Console Audited File Transfer Mode
              <select
                .value=${this.editFileTransferMode}
                @change=${(e: Event) =>
                  (this.editFileTransferMode = (e.target as HTMLSelectElement).value as
                    | 'both'
                    | 'upload_only'
                    | 'download_only'
                    | 'disabled')}
              >
                <option value="both">Upload &amp; Download (both)</option>
                <option value="upload_only">Upload Only (push fixes/installers)</option>
                <option value="download_only">Download Only (collect logs/diagnostics)</option>
                <option value="disabled">Disabled</option>
              </select>
            </label>

            <label>
              Max File Transfer Size (1–500 MB)
              <input
                type="number"
                min="1"
                max="500"
                required
                .value=${String(this.editMaxFileTransferMB)}
                @input=${(e: Event) => (this.editMaxFileTransferMB = Number((e.target as HTMLInputElement).value))}
              />
            </label>

            ${this.editId === 'global'
              ? html`
                  <label class="check">
                    <input
                      type="checkbox"
                      .checked=${this.editRequireEnrollApproval}
                      @change=${(e: Event) => (this.editRequireEnrollApproval = (e.target as HTMLInputElement).checked)}
                    />
                    Hold newly enrolled devices as Pending until admin approval
                  </label>
                `
              : nothing}

            <button type="submit" class="primary" ?disabled=${this.saving}>
              ${this.saving ? 'Saving…' : 'Save Policy'}
            </button>
          </form>
        </section>
      </div>
    `;
  }
}

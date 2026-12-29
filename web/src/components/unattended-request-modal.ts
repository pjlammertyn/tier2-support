import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, query, state } from 'lit/decorators.js';
import { apiFetch, setNotice, unattendedRequestTarget, upsertGrant, type UnattendedGrant } from '../state/store.js';

function toLocalInputValue(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

@customElement('unattended-request-modal')
export class UnattendedRequestModal extends SignalWatcher(LitElement) {
  @query('dialog') private dialogEl?: HTMLDialogElement;
  @state() private ticketRef = '';
  @state() private reason = '';
  @state() private proposedStart = '';
  @state() private proposedEnd = '';
  @state() private submitting = false;
  @state() private errorMsg = '';
  private lastOpenedId = '';

  static styles = css`
    dialog {
      border: 1px solid var(--border-color);
      border-radius: 12px;
      background: var(--bg-surface);
      color: var(--text-main);
      max-inline-size: min(480px, 92vw);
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
    h1 {
      margin: 0 0 0.5rem 0;
      font-size: 1.1rem;
    }
    p {
      margin: 0 0 1rem 0;
      font-size: 0.86rem;
      color: var(--text-muted);
    }
    label {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      margin-bottom: 0.75rem;
      font-size: 0.86rem;
    }
    input,
    textarea {
      font: inherit;
      padding: 0.45rem 0.6rem;
      border: 1px solid var(--border-color);
      border-radius: 6px;
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    .hint {
      margin: 0 0 0.85rem 0;
      font-size: 0.82rem;
      color: var(--text-muted);
    }
    .err {
      color: var(--danger);
      font-size: 0.85rem;
      margin-bottom: 0.75rem;
    }
    .row {
      display: flex;
      justify-content: flex-end;
      gap: 0.5rem;
      margin-top: 1rem;
    }
    button {
      font: inherit;
      padding: 0.45rem 0.85rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
    }
  `;

  updated(): void {
    const target = unattendedRequestTarget.get();
    if (target && target.id !== this.lastOpenedId) {
      this.lastOpenedId = target.id;
      const now = new Date();
      const end = new Date(now.getTime() + 2 * 60 * 60 * 1000);
      this.ticketRef = '';
      this.reason = '';
      this.errorMsg = '';
      this.proposedStart = toLocalInputValue(now);
      this.proposedEnd = toLocalInputValue(end);
      if (this.dialogEl && !this.dialogEl.open) {
        this.dialogEl.showModal();
      }
    } else if (!target && this.dialogEl?.open) {
      this.lastOpenedId = '';
      this.dialogEl.close();
    }
  }

  private onDialogClose(): void {
    if (this.dialogEl) {
      this.dialogEl.returnValue = '';
    }
    this.lastOpenedId = '';
    unattendedRequestTarget.set(null);
  }

  private async onSubmit(e: Event): Promise<void> {
    e.preventDefault();
    const target = unattendedRequestTarget.get();
    if (!target) return;
    const ticket = this.ticketRef.trim();
    const reason = this.reason.trim();
    if (!ticket && !reason) {
      this.errorMsg = 'Please enter a ticket reference or a reason.';
      return;
    }
    this.submitting = true;
    this.errorMsg = '';
    try {
      const grant = await apiFetch<UnattendedGrant>(`/api/machines/${target.id}/unattended/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket_ref: ticket,
          reason,
          proposed_start: new Date(this.proposedStart).toISOString(),
          proposed_end: new Date(this.proposedEnd).toISOString(),
        }),
      });
      upsertGrant(grant);
      setNotice('ok', `Unattended approval prompt dispatched to ${target.hostname}.`);
      unattendedRequestTarget.set(null);
    } catch (err) {
      this.errorMsg = err instanceof Error ? err.message : 'Request failed';
    } finally {
      this.submitting = false;
    }
  }

  render() {
    const target = unattendedRequestTarget.get();
    return html`
      <dialog aria-labelledby="unatt-req-title" @close=${this.onDialogClose}>
        <h1 id="unatt-req-title">Request Unattended Maintenance Window</h1>
        <p>
          Target: <strong>${target?.hostname ?? ''}</strong>. The endpoint user can adjust and approve or deny this window.
          Requests are blocked whenever any technician session or cooldown is active.
        </p>

        <p class="hint">Provide a ticket reference, a reason, or both (at least one is required).</p>

        ${this.errorMsg ? html`<div class="err" role="alert">${this.errorMsg}</div>` : nothing}

        <form @submit=${this.onSubmit}>
          <label>
            Ticket Reference
            <input
              autofocus
              placeholder="e.g. INC-40219"
              .value=${this.ticketRef}
              @input=${(e: Event) => (this.ticketRef = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label>
            Reason / Justification
            <textarea
              rows="2"
              placeholder="After-hours patching or reboot"
              .value=${this.reason}
              @input=${(e: Event) => (this.reason = (e.target as HTMLTextAreaElement).value)}
            ></textarea>
          </label>
          <label>
            Proposed Window Start
            <input
              type="datetime-local"
              required
              .value=${this.proposedStart}
              @input=${(e: Event) => (this.proposedStart = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label>
            Proposed Window End
            <input
              type="datetime-local"
              required
              .value=${this.proposedEnd}
              @input=${(e: Event) => (this.proposedEnd = (e.target as HTMLInputElement).value)}
            />
          </label>
          <div class="row">
            <button type="button" @click=${() => unattendedRequestTarget.set(null)}>Cancel</button>
            <button type="submit" class="primary" ?disabled=${this.submitting}>
              ${this.submitting ? 'Dispatching...' : 'Send User Approval Prompt'}
            </button>
          </div>
        </form>
      </dialog>
    `;
  }
}

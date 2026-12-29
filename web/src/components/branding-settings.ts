import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  brandingState,
  loadBranding,
  resetBranding,
  saveBranding,
  setNotice,
  type BrandingState,
  type BrandingTextKey,
  type BrandingTexts,
} from '../state/store.js';

interface TextFieldSpec {
  key: BrandingTextKey;
  label: string;
}

const ATTENDED_FIELDS: TextFieldSpec[] = [
  { key: 'consent_window_title', label: 'Window Title (supports {org})' },
  { key: 'badge_support', label: 'Header Badge' },
  { key: 'consent_heading', label: 'Heading' },
  { key: 'consent_subtitle', label: 'Subtitle (supports {org})' },
  { key: 'label_technician', label: 'Technician Row Label' },
  { key: 'label_ticket_ref', label: 'Ticket Reference Label' },
  { key: 'fallback_tech', label: 'Fallback Technician Name' },
  { key: 'countdown_fmt', label: 'Countdown Text (%d or {n})' },
  { key: 'btn_decline', label: 'Decline Button' },
  { key: 'btn_allow', label: 'Allow Button' },
];

const UNATTENDED_FIELDS: TextFieldSpec[] = [
  { key: 'unattended_window_title', label: 'Window Title (supports {org})' },
  { key: 'badge_maintenance', label: 'Header Badge' },
  { key: 'unattended_heading', label: 'Heading' },
  { key: 'unattended_subtitle', label: 'Subtitle' },
  { key: 'label_reason', label: 'Reason Label' },
  { key: 'fallback_reason', label: 'Fallback Reason Text' },
  { key: 'label_ticket_prefix', label: 'Ticket Badge Prefix' },
  { key: 'schedule_heading', label: 'Schedule Card Heading' },
  { key: 'max_window_fmt', label: 'Max Window Label (%d or {n})' },
  { key: 'label_window_start', label: 'Window Start Label' },
  { key: 'label_window_end', label: 'Window End Label' },
  { key: 'btn_approve_window', label: 'Approve Button' },
  { key: 'invalid_window_title', label: 'Invalid Window Alert Title' },
  { key: 'invalid_window_fmt', label: 'Invalid Window Alert Text (%d or {n})' },
];

const BANNER_FIELDS: TextFieldSpec[] = [
  { key: 'banner_window_title', label: 'Banner Window Title (supports {org})' },
  { key: 'banner_attended_fmt', label: 'Attended Banner Text (2x %s or {tech}/{ref})' },
  { key: 'banner_unattended_fmt', label: 'Unattended Banner Text (2x %s or {tech}/{ref})' },
  { key: 'banner_status_approved', label: 'Banner Status Badge (Approved / Waiting)' },
  { key: 'banner_status_connected', label: 'Banner Status Badge (Connected)' },
  { key: 'btn_banner_disconnect', label: 'Banner Disconnect Button' },
];

@customElement('branding-settings')
export class BrandingSettings extends SignalWatcher(LitElement) {
  @state() private orgName = '';
  @state() private consoleTitle = '';
  @state() private consoleSubtitle = '';
  @state() private language = '';
  @state() private texts: Partial<BrandingTexts> = {};
  @state() private pendingLogoDataUrl = '';
  @state() private clearLogo = false;
  @state() private saving = false;
  @state() private initializedVersion = '';

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: 1.25rem;
    }
    section {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1.15rem;
    }
    .hdr {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 0.9rem;
    }
    h2 {
      margin: 0;
      font-size: 1.05rem;
    }
    h3 {
      margin: 0 0 0.75rem 0;
      font-size: 0.95rem;
    }
    .sub {
      color: var(--text-muted);
      font-size: 0.84rem;
      margin: 0.25rem 0 0 0;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 0.85rem;
    }
    label {
      display: flex;
      flex-direction: column;
      gap: 0.28rem;
      font-size: 0.84rem;
    }
    input,
    select {
      font: inherit;
      font-size: 0.86rem;
      padding: 0.45rem 0.6rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    .logo-panel {
      display: flex;
      flex-wrap: wrap;
      gap: 1rem;
      align-items: center;
      margin-bottom: 1rem;
      padding: 0.85rem;
      border: 1px solid var(--border-color);
      border-radius: 8px;
      background: var(--bg-muted);
    }
    .preview-box {
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }
    .preview-strip {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      padding: 0.5rem 0.8rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: #ffffff;
      color: #0f172a;
      font-size: 0.82rem;
      font-weight: 600;
    }
    .preview-strip.dark {
      background: #1e3a52;
      color: #ffffff;
      border-color: #3b5972;
    }
    .preview-strip img {
      max-height: 34px;
      max-width: 140px;
      object-fit: contain;
    }
    .logo-controls {
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.6rem;
      justify-content: flex-end;
      margin-top: 1rem;
    }
    button {
      font: inherit;
      font-size: 0.85rem;
      padding: 0.48rem 0.85rem;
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
      font-weight: 600;
    }
    button.danger {
      color: var(--danger);
      border-color: var(--danger);
      background: transparent;
    }
    button:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void loadBranding();
  }

  updated(): void {
    const state = brandingState.get();
    if (!state) return;
    const versionKey = `${state.logo_version}:${JSON.stringify(state.overrides)}`;
    if (this.initializedVersion !== versionKey) {
      this.syncFromState(state);
    }
  }

  private syncFromState(state: BrandingState): void {
    this.initializedVersion = `${state.logo_version}:${JSON.stringify(state.overrides)}`;
    this.orgName = state.overrides.organization_name ?? '';
    this.consoleTitle = state.overrides.console_title ?? '';
    this.consoleSubtitle = state.overrides.console_subtitle ?? '';
    this.language = state.overrides.language ?? '';
    this.texts = { ...(state.overrides.texts ?? {}) };
    this.pendingLogoDataUrl = '';
    this.clearLogo = false;
  }

  private onFileChange(e: Event): void {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setNotice('error', 'Logo image must be 512 KB or smaller (PNG, JPEG, or WebP).');
      input.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        this.pendingLogoDataUrl = reader.result;
        this.clearLogo = false;
      }
    };
    reader.readAsDataURL(file);
  }

  private async onSave(e: Event): Promise<void> {
    e.preventDefault();
    this.saving = true;
    try {
      const next = await saveBranding({
        organization_name: this.orgName.trim(),
        console_title: this.consoleTitle.trim(),
        console_subtitle: this.consoleSubtitle.trim(),
        language: this.language.trim(),
        logo_base64: this.pendingLogoDataUrl || undefined,
        clear_logo: this.clearLogo,
        texts: this.texts,
      });
      this.syncFromState(next);
      setNotice('ok', 'Branding saved and pushed live to connected endpoints.');
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed saving branding settings');
    } finally {
      this.saving = false;
    }
  }

  private async onReset(): Promise<void> {
    this.saving = true;
    try {
      const next = await resetBranding();
      this.syncFromState(next);
      setNotice('info', 'GUI branding overrides cleared; reverted to console.toml / built-in defaults.');
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Failed resetting branding settings');
    } finally {
      this.saving = false;
    }
  }

  private renderFieldGrid(fields: TextFieldSpec[], defaults: Partial<BrandingTexts>) {
    return html`
      <div class="grid">
        ${fields.map(
          (f) => html`
            <label>
              ${f.label}
              <input
                placeholder=${defaults[f.key] ?? ''}
                .value=${this.texts[f.key] ?? ''}
                @input=${(e: Event) => {
                  const val = (e.target as HTMLInputElement).value;
                  this.texts = { ...this.texts, [f.key]: val };
                }}
              />
            </label>
          `
        )}
      </div>
    `;
  }

  render() {
    const state = brandingState.get();
    const effective = state?.effective;
    const activeLang = (this.language || effective?.language || 'nl').toLowerCase();
    const defaults = state?.defaults_by_language?.[activeLang] ?? state?.defaults_by_language?.nl ?? {};
    const previewLogoSrc = this.clearLogo
      ? '/api/branding/logo?default=1'
      : this.pendingLogoDataUrl || `/api/branding/logo?v=${state?.logo_version ?? 'default'}`;

    return html`
      <form @submit=${this.onSave}>
        <section aria-labelledby="branding-identity-heading">
          <div class="hdr">
            <div>
              <h2 id="branding-identity-heading">Console & Endpoint Branding</h2>
              <p class="sub">
                Leave fields blank to inherit values from <code>console.toml</code>, <code>agent.toml</code>, or built-in defaults.
              </p>
            </div>
            <button type="button" class="danger" ?disabled=${this.saving} @click=${this.onReset}>
              Reset GUI Overrides
            </button>
          </div>

          <div class="logo-panel">
            <div class="preview-box">
              <div class="preview-strip">
                <img src=${previewLogoSrc} alt="Light header logo preview" />
                <span>${this.consoleTitle || effective?.console_title || 'Tier2 Support'}</span>
              </div>
              <div class="preview-strip dark">
                <img src=${previewLogoSrc} alt="Dark banner logo preview" />
                <span>${this.orgName || effective?.organization_name || 'My Org'}</span>
              </div>
            </div>
            <div class="logo-controls">
              <label>
                Upload Custom Logo (PNG, JPEG, or WebP, max 512 KB)
                <input type="file" accept="image/png,image/jpeg,image/webp" @change=${this.onFileChange} />
              </label>
              <div>
                <button
                  type="button"
                  ?disabled=${this.saving || (!state?.has_custom_logo && !this.pendingLogoDataUrl)}
                  @click=${() => {
                    this.pendingLogoDataUrl = '';
                    this.clearLogo = true;
                  }}
                >
                  Revert to Default Logo
                </button>
              </div>
            </div>
          </div>

          <div class="grid">
            <label>
              Organization Name
              <input
                placeholder=${effective?.organization_name || 'My Org'}
                .value=${this.orgName}
                @input=${(e: Event) => (this.orgName = (e.target as HTMLInputElement).value)}
              />
            </label>
            <label>
              Console Title
              <input
                placeholder=${effective?.console_title || 'Tier2 Support'}
                .value=${this.consoleTitle}
                @input=${(e: Event) => (this.consoleTitle = (e.target as HTMLInputElement).value)}
              />
            </label>
            <label>
              Console Subtitle
              <input
                placeholder=${effective?.console_subtitle || 'Remote Helpdesk Orchestrator'}
                .value=${this.consoleSubtitle}
                @input=${(e: Event) => (this.consoleSubtitle = (e.target as HTMLInputElement).value)}
              />
            </label>
            <label>
              Endpoint Popup Language
              <select
                .value=${this.language}
                @change=${(e: Event) => (this.language = (e.target as HTMLSelectElement).value)}
              >
                <option value="">Inherit (${effective?.language || 'nl'})</option>
                <option value="nl">Nederlands (nl)</option>
                <option value="fr">Français (fr)</option>
                <option value="en">English (en)</option>
              </select>
            </label>
          </div>
        </section>

        <section aria-labelledby="branding-attended-heading" style="margin-top:1.25rem;">
          <h3 id="branding-attended-heading">Attended Consent Popup Texts</h3>
          ${this.renderFieldGrid(ATTENDED_FIELDS, defaults)}
        </section>

        <section aria-labelledby="branding-unattended-heading" style="margin-top:1.25rem;">
          <h3 id="branding-unattended-heading">Unattended Maintenance Window Popup Texts</h3>
          ${this.renderFieldGrid(UNATTENDED_FIELDS, defaults)}
        </section>

        <section aria-labelledby="branding-banner-heading" style="margin-top:1.25rem;">
          <h3 id="branding-banner-heading">Active Session Top Banner Texts</h3>
          ${this.renderFieldGrid(BANNER_FIELDS, defaults)}

          <div class="actions">
            <button type="submit" class="primary" ?disabled=${this.saving}>
              ${this.saving ? 'Saving & Syncing...' : 'Save & Push to Endpoints'}
            </button>
          </div>
        </section>
      </form>
    `;
  }
}

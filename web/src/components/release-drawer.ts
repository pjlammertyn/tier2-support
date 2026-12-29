import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { apiFetch, refreshReleases, releases, setNotice, upsertRelease, type ReleaseArtifact } from '../state/store.js';

@customElement('release-drawer')
export class ReleaseDrawer extends SignalWatcher(LitElement) {
  @state() private component: 'tier2-agent' | 'tailremote' = 'tailremote';
  @state() private version = '';
  @state() private channel: 'canary' | 'stable' = 'canary';
  @state() private signerThumbprint = '';
  @state() private isTarget = false;
  @state() private uploading = false;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    section {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1rem;
    }
    h2 {
      margin: 0 0 0.75rem 0;
      font-size: 1.05rem;
    }
    form {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 0.75rem;
      align-items: end;
    }
    label {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      font-size: 0.84rem;
    }
    label.inline {
      flex-direction: row;
      align-items: center;
      gap: 0.5rem;
    }
    input,
    select {
      font: inherit;
      padding: 0.42rem 0.6rem;
      border-radius: 6px;
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }
    button {
      font: inherit;
      font-size: 0.84rem;
      padding: 0.45rem 0.8rem;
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
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      container-type: inline-size;
      border: 1px solid var(--border-color);
      border-radius: 8px;
    }
    table {
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: 0.84rem;
    }
    thead {
      position: sticky;
      inset-block-start: 0;
      background: var(--bg-muted);
    }
    th,
    td {
      text-align: left;
      padding: 0.55rem 0.7rem;
      border-bottom: 1px solid var(--border-color);
    }
    code {
      font-size: 0.78rem;
      word-break: break-all;
    }
  `;

  connectedCallback(): void {
    super.connectedCallback();
    void refreshReleases();
  }

  private async onUpload(e: Event): Promise<void> {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const fileInput = form.querySelector('input[type="file"]') as HTMLInputElement | null;
    const file = fileInput?.files?.[0];
    if (!file) {
      setNotice('error', 'Select a signed Windows binary file to upload.');
      return;
    }
    const fd = new FormData();
    fd.append('component', this.component);
    fd.append('version', this.version.trim());
    fd.append('channel', this.channel);
    fd.append('signer_thumbprint', this.signerThumbprint.trim());
    fd.append('is_target', String(this.isTarget));
    fd.append('binary', file);

    this.uploading = true;
    try {
      const rel = await apiFetch<ReleaseArtifact>('/api/releases', {
        method: 'POST',
        body: fd,
      });
      upsertRelease(rel);
      setNotice('ok', `Uploaded ${rel.component} v${rel.version} (${rel.sha256.slice(0, 12)}...).`);
      this.version = '';
      form.reset();
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Upload failed');
    } finally {
      this.uploading = false;
    }
  }

  private async onPromote(id: string): Promise<void> {
    try {
      const rel = await apiFetch<ReleaseArtifact>(`/api/releases/${id}/promote`, {
        method: 'POST',
      });
      upsertRelease(rel);
      setNotice('ok', `Promoted ${rel.component} v${rel.version} to stable target.`);
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'Promotion failed');
    }
  }

  render() {
    const items = releases.get();
    return html`
      <section aria-labelledby="upload-rel-heading">
        <h2 id="upload-rel-heading">Publish Signed Release Artifact</h2>
        <form @submit=${this.onUpload}>
          <label>
            Component
            <select
              .value=${this.component}
              @change=${(e: Event) => (this.component = (e.target as HTMLSelectElement).value as 'tier2-agent' | 'tailremote')}
            >
              <option value="tailremote">tailremote.exe</option>
              <option value="tier2-agent">tier2-agent.exe</option>
            </select>
          </label>
          <label>
            Version
            <input
              required
              placeholder="0.9.5"
              .value=${this.version}
              @input=${(e: Event) => (this.version = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label>
            Channel
            <select
              .value=${this.channel}
              @change=${(e: Event) => (this.channel = (e.target as HTMLSelectElement).value as 'canary' | 'stable')}
            >
              <option value="canary">canary</option>
              <option value="stable">stable</option>
            </select>
          </label>
          <label>
            Authenticode Signer Thumbprint
            <input
              required
              placeholder="SHA1 thumbprint"
              .value=${this.signerThumbprint}
              @input=${(e: Event) => (this.signerThumbprint = (e.target as HTMLInputElement).value)}
            />
          </label>
          <label>
            Signed Binary (.exe)
            <input type="file" accept=".exe" required />
          </label>
          <label class="inline">
            <input
              type="checkbox"
              .checked=${this.isTarget}
              @change=${(e: Event) => (this.isTarget = (e.target as HTMLInputElement).checked)}
            />
            Mark as channel target
          </label>
          <button type="submit" class="primary" ?disabled=${this.uploading}>
            ${this.uploading ? 'Uploading...' : 'Upload & Hash'}
          </button>
        </form>
      </section>

      <section aria-labelledby="rel-list-heading">
        <h2 id="rel-list-heading">Signed Releases (${items.length})</h2>
        <div tabindex="0" role="region" aria-labelledby="rel-list-heading" class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Component</th>
                <th>Version</th>
                <th>Channel</th>
                <th>SHA-256</th>
                <th>Thumbprint</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${items.length === 0
                ? html`<tr><td colspan="6">No releases uploaded yet.</td></tr>`
                : items.map(
                    (r) => html`
                      <tr>
                        <th>${r.component}</th>
                        <td>${r.version} ${r.is_target ? '★ Target' : ''}</td>
                        <td>${r.channel}</td>
                        <td><code>${r.sha256.slice(0, 16)}…</code></td>
                        <td><code>${r.signer_thumbprint}</code></td>
                        <td>
                          ${!r.is_target || r.channel !== 'stable'
                            ? html`<button type="button" @click=${() => this.onPromote(r.id)}>Promote to Stable</button>`
                            : 'Active Stable'}
                        </td>
                      </tr>
                    `
                  )}
            </tbody>
          </table>
        </div>
      </section>
    `;
  }
}

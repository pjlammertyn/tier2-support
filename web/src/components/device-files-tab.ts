import { SignalWatcher } from '@lit-labs/signals';
import { css, html, LitElement, nothing } from 'lit';
import { customElement, property, query, state } from 'lit/decorators.js';
import {
  clearFileTransferProgress,
  clearPAMCache,
  createMachineDir,
  downloadMachineFile,
  fileTransferProgress,
  listMachineFiles,
  listMachineFileTransfers,
  pamStatus,
  refreshPAMStatus,
  sessions,
  setNotice,
  unlockPAM,
  uploadMachineFile,
  type FileEntry,
  type FileTransferProgress,
  type FileTransferRecord,
  type Machine,
  type PAMInput,
  type SupportSession,
} from '../state/store.js';

function formatBytes(bytes: number): string {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(2)} MB`;
}

function formatSpeed(bytesPerSec: number): string {
  if (!bytesPerSec || bytesPerSec <= 0) return '—';
  return `${formatBytes(bytesPerSec)}/s`;
}

function formatETA(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '—';
  const s = Math.ceil(seconds);
  if (s < 60) return `${s}s`;
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${mins}m ${rem}s`;
}

function generateTransferId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `up-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

interface ActiveUploadState {
  transferId: string;
  filename: string;
  fileIndex: number;
  fileCount: number;
  totalBytes: number;
  browserLoaded: number;
  browserTotal: number;
  browserDone: boolean;
  startedAt: number;
  elapsedSec: number;
  lastSampleTime: number;
  lastSampleBytes: number;
  lastSamplePhase: 'browser' | 'relay';
  bytesPerSec: number;
}

@customElement('device-files-tab')
export class DeviceFilesTab extends SignalWatcher(LitElement) {
  @property({ attribute: false }) machine!: Machine;

  @query('#file-picker') private fileInput?: HTMLInputElement;

  @state() private currentPath = '';
  @state() private parentPath = '';
  @state() private pathDraft = '';
  @state() private entries: FileEntry[] = [];
  @state() private transfers: FileTransferRecord[] = [];
  @state() private loadingDir = false;
  @state() private loadingHistory = false;
  @state() private uploading = false;
  @state() private dragOver = false;

  @state() private ticketRef = '';
  @state() private reason = '';
  @state() private overwrite = false;
  @state() private newFolderName = '';
  @state() private showNewFolder = false;
  @state() private policyMode = 'both';
  @state() private maxFileTransferMB = 50;

  @state() private showPamPrompt = false;
  @state() private pamPromptMessage = '';
  @state() private pamUsername = '';
  @state() private pamPassword = '';
  @state() private pamSubmitting = false;
  @state() private uploadState: ActiveUploadState | null = null;

  private lastMachineId = '';
  private pendingPamAction: ((pam?: PAMInput) => Promise<void>) | null = null;
  private uploadAbort: AbortController | null = null;
  private uploadTimer: number | null = null;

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
      gap: 0.9rem;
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

    .browser-card {
      flex: 1.3 1 0;
      min-height: 0;
    }

    .history-card {
      flex: 0.9 1 0;
      min-height: 0;
    }

    .toolbar {
      flex-shrink: 0;
      padding: 0.68rem 0.95rem;
      border-bottom: 1px solid var(--border-color);
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: flex-end;
    }

    label.field {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      font-size: 0.74rem;
      color: var(--text-muted);
    }

    input[type='text'],
    input[type='password'],
    input:not([type]) {
      font: inherit;
      font-size: 0.82rem;
      padding: 0.38rem 0.56rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-canvas);
      color: var(--text-main);
    }

    button,
    a.btn {
      font: inherit;
      font-size: 0.8rem;
      padding: 0.38rem 0.72rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--border-color);
      background: var(--bg-muted);
      color: var(--text-main);
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: Canvas;
      font-weight: 600;
    }
    button:disabled {
      opacity: 0.48;
      cursor: not-allowed;
    }
    .mini-btn {
      font-size: 0.74rem;
      padding: 0.2rem 0.48rem;
    }

    .quick-bar {
      flex-shrink: 0;
      padding: 0.42rem 0.95rem;
      background: var(--bg-muted);
      border-bottom: 1px solid var(--border-color);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      font-size: 0.75rem;
    }
    .quick-links {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.35rem;
    }

    .scroll-area {
      flex: 1 1 auto;
      min-height: 0;
      overflow-y: auto;
      overflow-x: auto;
      scrollbar-width: thin;
      overscroll-behavior: contain;
    }
    .scroll-area.drag-over {
      outline: 2px dashed var(--accent);
      outline-offset: -4px;
      background: var(--accent-soft);
    }
    .drop-hint {
      flex-shrink: 0;
      padding: 0.4rem 0.95rem;
      background: var(--accent-soft);
      color: var(--accent);
      border-bottom: 1px solid color-mix(in srgb, var(--accent) 40%, transparent);
      font-size: 0.78rem;
      font-weight: 600;
    }
    .upload-panel {
      flex-shrink: 0;
      padding: 0.68rem 0.95rem;
      background: var(--bg-canvas);
      border-bottom: 1px solid var(--border-color);
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }
    .upload-panel-hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.6rem;
      flex-wrap: wrap;
      font-size: 0.78rem;
    }
    .upload-panel-meta {
      display: flex;
      align-items: center;
      gap: 0.55rem;
      flex-wrap: wrap;
      color: var(--text-muted);
      font-size: 0.74rem;
    }
    .progress-track {
      width: 100%;
      height: 8px;
      border-radius: 999px;
      background: var(--bg-muted);
      border: 1px solid var(--border-color);
      overflow: hidden;
    }
    .progress-fill {
      height: 100%;
      background: var(--accent);
      transition: width 0.2s ease;
    }
    .progress-fill.indeterminate {
      width: 100% !important;
      background: linear-gradient(90deg, var(--accent-soft) 0%, var(--accent) 50%, var(--accent-soft) 100%);
      background-size: 200% 100%;
      animation: tier2-upload-shimmer 1.3s linear infinite;
    }
    @keyframes tier2-upload-shimmer {
      0% {
        background-position: 200% 0;
      }
      100% {
        background-position: -200% 0;
      }
    }
    .upload-steps {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
      font-size: 0.73rem;
    }
    .upload-step-list {
      display: flex;
      align-items: center;
      gap: 0.7rem;
      flex-wrap: wrap;
    }
    .step-tag {
      color: var(--text-muted);
      font-weight: 500;
    }
    .step-tag.active {
      color: var(--accent);
      font-weight: 600;
    }
    .step-tag.done {
      color: var(--ok);
      font-weight: 600;
    }
    button.danger {
      background: transparent;
      border-color: var(--danger);
      color: var(--danger);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.81rem;
    }
    th,
    td {
      text-align: left;
      padding: 0.48rem 0.85rem;
      border-bottom: 1px solid var(--border-color);
      vertical-align: middle;
    }
    th {
      position: sticky;
      top: 0;
      background: var(--bg-surface);
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      z-index: 1;
    }
    tr:last-child td {
      border-bottom: none;
    }
    tr.dir-row:hover {
      background: var(--bg-hover);
      cursor: pointer;
    }

    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.76rem;
    }
    .pill {
      font-size: 0.71rem;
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
    .pill.accent {
      color: var(--accent);
      background: var(--accent-soft);
      border-color: color-mix(in srgb, var(--accent) 45%, transparent);
    }
    .pill.danger {
      color: var(--danger);
      background: var(--danger-soft);
      border-color: color-mix(in srgb, var(--danger) 45%, transparent);
    }

    .card-hdr {
      flex-shrink: 0;
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 0.62rem 0.95rem;
      border-bottom: 1px solid var(--border-color);
    }
    .card-hdr h2 {
      margin: 0;
      font-size: 0.9rem;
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
    void this.initForMachine();
  }

  disconnectedCallback(): void {
    this.stopUploadTimer();
    this.uploadAbort?.abort();
    super.disconnectedCallback();
  }

  private stopUploadTimer(): void {
    if (this.uploadTimer !== null) {
      window.clearInterval(this.uploadTimer);
      this.uploadTimer = null;
    }
  }

  private getActiveSupportSession(): SupportSession | null {
    if (!this.machine) return null;
    return sessions.get().find((s) => s.machine_id === this.machine.id && s.status === 'active') ?? null;
  }

  private getEffectiveJustification(): { ticketRef: string; reason: string; activeSess: SupportSession | null } {
    const activeSess = this.getActiveSupportSession();
    const ticketRef = this.ticketRef.trim() || activeSess?.ticket_ref?.trim() || '';
    const reason = this.reason.trim() || activeSess?.reason?.trim() || '';
    return { ticketRef, reason, activeSess };
  }

  updated(): void {
    if (this.machine && this.lastMachineId !== this.machine.id) {
      void this.initForMachine();
    }
  }

  private isPAMAuthError(err: unknown): boolean {
    const code = (err as { code?: string } | null)?.code;
    return (
      code === 'ERR_PAM_CREDENTIALS_REQUIRED' ||
      code === 'ERR_PAM_INVALID_CREDENTIALS' ||
      code === 'ERR_PAM_ACCOUNT_LOCKED'
    );
  }

  private promptForPAM(message: string, retryAction: (pam?: PAMInput) => Promise<void>): void {
    this.pendingPamAction = retryAction;
    this.pamPromptMessage = message;
    this.showPamPrompt = true;
  }

  private async onSubmitPamPrompt(e: Event): Promise<void> {
    e.preventDefault();
    if (!this.pamPassword) {
      setNotice('error', 'Enter your Tier2 administrator password.');
      return;
    }
    const pam = pamStatus.get();
    const creds: PAMInput = {
      username: pam && !pam.lock_username && this.pamUsername.trim() ? this.pamUsername.trim() : undefined,
      password: this.pamPassword,
    };
    this.pamPassword = '';
    this.pamSubmitting = true;
    const action = this.pendingPamAction;
    try {
      if (pam?.provider === 'manual' && pam.cache_ttl_minutes > 0) {
        await unlockPAM(creds);
        this.showPamPrompt = false;
        this.pendingPamAction = null;
        if (action) {
          await action();
        } else {
          await this.browse(this.currentPath);
        }
      } else {
        this.showPamPrompt = false;
        this.pendingPamAction = null;
        if (action) {
          await action(creds);
        } else {
          await this.browse(this.currentPath, creds);
        }
      }
    } catch (err) {
      setNotice('error', err instanceof Error ? err.message : 'PAM authentication failed');
    } finally {
      this.pamSubmitting = false;
    }
  }

  private async initForMachine(): Promise<void> {
    if (!this.machine) return;
    this.lastMachineId = this.machine.id;
    const pam = pamStatus.get();
    if (pam?.provider === 'manual' && !pam.cached) {
      this.entries = [];
      this.currentPath = '';
      this.parentPath = '';
      this.pathDraft = '';
      await this.loadHistory();
      if (this.machine.connected) {
        this.promptForPAM(
          `Enter Tier2 administrator password (${pam.account || 'Admin'}) to browse files.`,
          (creds) => this.browse('', creds)
        );
      }
      return;
    }
    await Promise.all([this.loadHistory(), this.machine.connected ? this.browse('') : Promise.resolve()]);
  }

  private async browse(path: string, pam?: PAMInput): Promise<void> {
    if (!this.machine) return;
    this.loadingDir = true;
    try {
      const res = await listMachineFiles(this.machine.id, path, pam);
      this.currentPath = res.path ?? '';
      this.parentPath = res.parent ?? '';
      this.pathDraft = this.currentPath;
      this.entries = res.entries ?? [];
      if (res.policy_mode) this.policyMode = res.policy_mode;
      if (res.max_file_transfer_mb && res.max_file_transfer_mb > 0) {
        this.maxFileTransferMB = res.max_file_transfer_mb;
      }
    } catch (err) {
      if (this.isPAMAuthError(err)) {
        void refreshPAMStatus();
        this.promptForPAM(
          err instanceof Error ? err.message : 'Administrator password required to browse files.',
          (creds) => this.browse(path, creds)
        );
      } else {
        setNotice('error', err instanceof Error ? err.message : 'Failed browsing remote directory');
      }
    } finally {
      this.loadingDir = false;
    }
  }

  private async loadHistory(): Promise<void> {
    if (!this.machine) return;
    this.loadingHistory = true;
    try {
      this.transfers = await listMachineFileTransfers(this.machine.id);
    } catch {
      // Ignore transient load error
    } finally {
      this.loadingHistory = false;
    }
  }

  private hasJustification(): boolean {
    if (this.getActiveSupportSession()) {
      return true;
    }
    if (!this.ticketRef.trim() && !this.reason.trim()) {
      setNotice('error', 'Ticket Reference or Reason is required before transferring or modifying files.');
      return false;
    }
    return true;
  }

  private onGoPath(e: Event): void {
    e.preventDefault();
    void this.browse(this.pathDraft.trim());
  }

  private async onCreateFolder(e: Event, pam?: PAMInput): Promise<void> {
    e.preventDefault();
    if (!this.machine || !this.currentPath) {
      setNotice('error', 'Navigate inside a drive or folder first.');
      return;
    }
    const name = this.newFolderName.trim();
    if (!name || !this.hasJustification()) return;
    await this.execCreateFolder(name, pam);
  }

  private async execCreateFolder(name: string, pam?: PAMInput): Promise<void> {
    if (!this.machine || !this.currentPath) return;
    const sep = this.currentPath.endsWith('\\') || this.currentPath.endsWith('/') ? '' : '\\';
    const { ticketRef, reason } = this.getEffectiveJustification();
    try {
      await createMachineDir(
        this.machine.id,
        `${this.currentPath}${sep}${name}`,
        ticketRef,
        reason,
        pam
      );
      this.newFolderName = '';
      this.showNewFolder = false;
      setNotice('ok', `Created directory ${name}.`);
      await this.browse(this.currentPath, pam);
    } catch (err) {
      if (this.isPAMAuthError(err)) {
        void refreshPAMStatus();
        this.promptForPAM(
          err instanceof Error ? err.message : 'Administrator password required to create directory.',
          (creds) => this.execCreateFolder(name, creds)
        );
      } else {
        setNotice('error', err instanceof Error ? err.message : 'Failed creating directory');
      }
    }
  }

  private async handleFilesSelected(files: FileList | null): Promise<void> {
    if (!files || files.length === 0 || !this.machine) return;
    if (!this.currentPath) {
      setNotice('error', 'Open a destination folder on the endpoint before uploading.');
      return;
    }
    if (!this.hasJustification()) return;

    const maxBytes = this.maxFileTransferMB * 1024 * 1024;
    const selected = Array.from(files);
    const oversized = selected.find((f) => f.size > maxBytes);
    if (oversized) {
      setNotice(
        'error',
        `${oversized.name} (${formatBytes(oversized.size)}) exceeds the policy limit of ${this.maxFileTransferMB} MB.`
      );
      if (this.fileInput) this.fileInput.value = '';
      return;
    }

    await this.execUploadFiles(selected);
  }

  private cancelUpload(): void {
    this.uploadAbort?.abort();
  }

  private sampleUploadSpeed(loaded: number, phase: 'browser' | 'relay'): void {
    const st = this.uploadState;
    if (!st) return;
    const now = Date.now();
    if (st.lastSamplePhase !== phase) {
      this.uploadState = {
        ...st,
        lastSamplePhase: phase,
        lastSampleTime: now,
        lastSampleBytes: loaded,
        bytesPerSec: 0,
      };
      return;
    }
    const dt = (now - st.lastSampleTime) / 1000;
    if (dt >= 0.4) {
      const delta = Math.max(0, loaded - st.lastSampleBytes);
      const inst = delta / dt;
      const smoothed = st.bytesPerSec > 0 ? inst * 0.4 + st.bytesPerSec * 0.6 : inst;
      this.uploadState = {
        ...st,
        lastSampleTime: now,
        lastSampleBytes: loaded,
        bytesPerSec: smoothed,
      };
    }
  }

  private async execUploadFiles(selected: File[], pam?: PAMInput): Promise<void> {
    if (!this.machine || !this.currentPath) return;
    const { ticketRef, reason } = this.getEffectiveJustification();
    this.uploading = true;
    this.stopUploadTimer();
    this.uploadTimer = window.setInterval(() => {
      if (!this.uploadState) return;
      const st = this.uploadState;
      const srv = fileTransferProgress.get()[st.transferId];
      if (srv?.stage === 'relaying') {
        this.sampleUploadSpeed(srv.bytes_sent, 'relay');
      }
      if (this.uploadState) {
        this.uploadState = {
          ...this.uploadState,
          elapsedSec: Math.max(0, Math.floor((Date.now() - this.uploadState.startedAt) / 1000)),
        };
      }
    }, 1000);

    let currentFileName = '';
    try {
      for (let idx = 0; idx < selected.length; idx++) {
        const f = selected[idx];
        currentFileName = f.name;
        const transferId = generateTransferId();
        const controller = new AbortController();
        this.uploadAbort = controller;
        const now = Date.now();
        this.uploadState = {
          transferId,
          filename: f.name,
          fileIndex: idx + 1,
          fileCount: selected.length,
          totalBytes: f.size,
          browserLoaded: 0,
          browserTotal: f.size,
          browserDone: false,
          startedAt: now,
          elapsedSec: 0,
          lastSampleTime: now,
          lastSampleBytes: 0,
          lastSamplePhase: 'browser',
          bytesPerSec: 0,
        };
        try {
          const rec = await uploadMachineFile(
            this.machine.id,
            this.currentPath,
            f,
            ticketRef,
            reason,
            this.overwrite,
            pam,
            {
              transferId,
              signal: controller.signal,
              onUploadProgress: (loaded, total) => {
                this.sampleUploadSpeed(loaded, 'browser');
                if (!this.uploadState || this.uploadState.transferId !== transferId) return;
                const effectiveTotal = total > 0 ? total : f.size;
                this.uploadState = {
                  ...this.uploadState,
                  browserLoaded: loaded,
                  browserTotal: effectiveTotal,
                  browserDone: effectiveTotal > 0 ? loaded >= effectiveTotal : true,
                };
              },
            }
          );
          setNotice('ok', `Uploaded ${rec.filename} (${formatBytes(rec.size_bytes)}) · SHA-256 ${rec.sha256.slice(0, 12)}…`);
        } finally {
          clearFileTransferProgress(transferId);
        }
      }
      await Promise.all([this.browse(this.currentPath, pam), this.loadHistory()]);
    } catch (err) {
      const errCode = (err as { code?: string } | null)?.code;
      if (errCode === 'ERR_ABORTED') {
        setNotice('info', `Upload canceled (${currentFileName || 'file'}).`);
      } else if (this.isPAMAuthError(err)) {
        void refreshPAMStatus();
        this.promptForPAM(
          err instanceof Error ? err.message : 'Administrator password required to upload files.',
          (creds) => this.execUploadFiles(selected, creds)
        );
      } else {
        const isNetworkErr =
          err instanceof TypeError || (err instanceof Error && /failed to fetch/i.test(err.message));
        if (isNetworkErr) {
          setNotice(
            'error',
            `Upload failed for ${currentFileName || 'file'}: network/proxy connection interrupted (check file size limit ${this.maxFileTransferMB} MB and Console Live Logs).`
          );
        } else {
          setNotice('error', err instanceof Error ? err.message : 'Upload failed');
        }
      }
      await this.loadHistory();
    } finally {
      this.stopUploadTimer();
      this.uploadAbort = null;
      this.uploadState = null;
      this.uploading = false;
      if (this.fileInput) this.fileInput.value = '';
    }
  }

  private async onDownload(entry: FileEntry, pam?: PAMInput): Promise<void> {
    if (!this.machine || entry.is_dir) return;
    if (!this.hasJustification()) return;
    const { ticketRef, reason } = this.getEffectiveJustification();
    try {
      const { sha256 } = await downloadMachineFile(
        this.machine.id,
        entry.path,
        ticketRef,
        reason,
        entry.name,
        pam
      );
      setNotice(
        'ok',
        `Downloaded ${entry.name}${sha256 ? ` · SHA-256 ${sha256.slice(0, 12)}…` : ' (audited with SHA-256)'}.`
      );
      await this.loadHistory();
    } catch (err) {
      if (this.isPAMAuthError(err)) {
        void refreshPAMStatus();
        this.promptForPAM(
          err instanceof Error ? err.message : 'Administrator password required to download files.',
          (creds) => this.onDownload(entry, creds)
        );
      } else {
        setNotice('error', err instanceof Error ? err.message : 'Download failed');
      }
    }
  }

  private async copyText(val: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(val);
      setNotice('ok', 'Copied SHA-256 hash to clipboard.');
    } catch {
      setNotice('error', 'Clipboard copy failed.');
    }
  }

  render() {
    const m = this.machine;
    const isApproved = (m.approval_status || 'approved') === 'approved';
    const canBrowse = m.connected && isApproved;
    const activeSess = this.getActiveSupportSession();
    const hasJustification = Boolean(activeSess) || Boolean(this.ticketRef.trim() || this.reason.trim());
    const uploadAllowed = this.policyMode !== 'disabled' && this.policyMode !== 'download_only';
    const downloadAllowed = this.policyMode !== 'disabled' && this.policyMode !== 'upload_only';
    const canUpload = canBrowse && Boolean(this.currentPath) && !this.uploading && hasJustification && uploadAllowed;
    const canMkdir = canBrowse && Boolean(this.currentPath) && hasJustification && uploadAllowed;
    const canDownload = canBrowse && hasJustification && downloadAllowed;
    const uploadDisabledTitle = !hasJustification
      ? 'Enter a Ticket Reference or Audit Reason first'
      : !this.currentPath
        ? 'Open a destination folder first'
        : !uploadAllowed
          ? `Uploads are disabled by policy (${this.policyMode})`
          : '';
    const downloadDisabledTitle = !hasJustification
      ? 'Enter a Ticket Reference or Audit Reason first'
      : !downloadAllowed
        ? `Downloads are disabled by policy (${this.policyMode})`
        : '';

    const up = this.uploadState;
    const serverEv: FileTransferProgress | undefined = up ? fileTransferProgress.get()[up.transferId] : undefined;
    let uploadBtnLabel = 'Upload File';
    let uploadView: {
      filename: string;
      fileIndex: number;
      fileCount: number;
      stageLabel: string;
      pct: number | null;
      indeterminate: boolean;
      bytesSent: number;
      totalBytes: number;
      speedText: string;
      etaText: string;
      elapsedSec: number;
      step1: 'active' | 'done';
      step2: 'pending' | 'active' | 'done';
      step3: 'pending' | 'active' | 'done';
    } | null = null;

    if (up) {
      const speed = up.bytesPerSec;
      const elapsedSec = up.elapsedSec;
      if (serverEv?.stage === 'verifying' || serverEv?.stage === 'completed') {
        const done = serverEv.stage === 'completed';
        uploadBtnLabel = done ? 'Uploaded' : 'Verifying…';
        uploadView = {
          filename: up.filename,
          fileIndex: up.fileIndex,
          fileCount: up.fileCount,
          stageLabel: done ? 'Verified & committed' : 'Verifying SHA-256 on endpoint…',
          pct: done ? 100 : null,
          indeterminate: !done,
          bytesSent: up.totalBytes,
          totalBytes: up.totalBytes,
          speedText: '—',
          etaText: '—',
          elapsedSec,
          step1: 'done',
          step2: 'done',
          step3: done ? 'done' : 'active',
        };
      } else if (serverEv?.stage === 'relaying') {
        const total = serverEv.total_bytes || up.totalBytes;
        const sent = Math.min(total, serverEv.bytes_sent);
        const pct = total > 0 ? Math.min(100, Math.round((sent / total) * 100)) : 0;
        const remaining = Math.max(0, total - sent);
        uploadBtnLabel = `Streaming (${pct}%)…`;
        uploadView = {
          filename: up.filename,
          fileIndex: up.fileIndex,
          fileCount: up.fileCount,
          stageLabel: `Streaming to endpoint (${pct}%)`,
          pct,
          indeterminate: false,
          bytesSent: sent,
          totalBytes: total,
          speedText: formatSpeed(speed),
          etaText: speed > 0 ? formatETA(remaining / speed) : '—',
          elapsedSec,
          step1: 'done',
          step2: 'active',
          step3: 'pending',
        };
      } else if (serverEv?.stage === 'hashing' || serverEv?.stage === 'authenticating' || up.browserDone) {
        const stageLabel =
          serverEv?.stage === 'authenticating'
            ? 'Authenticating PAM & opening tunnel…'
            : 'Calculating SHA-256 on console…';
        uploadBtnLabel = serverEv?.stage === 'authenticating' ? 'Connecting…' : 'Hashing…';
        uploadView = {
          filename: up.filename,
          fileIndex: up.fileIndex,
          fileCount: up.fileCount,
          stageLabel,
          pct: null,
          indeterminate: true,
          bytesSent: up.totalBytes,
          totalBytes: up.totalBytes,
          speedText: '—',
          etaText: '—',
          elapsedSec,
          step1: 'done',
          step2: 'active',
          step3: 'pending',
        };
      } else {
        const total = up.browserTotal || up.totalBytes;
        const loaded = Math.min(total, up.browserLoaded);
        const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 0;
        const remaining = Math.max(0, total - loaded);
        uploadBtnLabel = `Uploading (${pct}%)…`;
        uploadView = {
          filename: up.filename,
          fileIndex: up.fileIndex,
          fileCount: up.fileCount,
          stageLabel: `Uploading to console (${pct}%)`,
          pct,
          indeterminate: false,
          bytesSent: loaded,
          totalBytes: total,
          speedText: formatSpeed(speed),
          etaText: speed > 0 ? formatETA(remaining / speed) : '—',
          elapsedSec,
          step1: 'active',
          step2: 'pending',
          step3: 'pending',
        };
      }
    }

    return html`
      <section class="card browser-card" aria-label="Remote File Browser">
        <div class="toolbar">
          ${!activeSess
            ? html`
                <label class="field" style="width:165px;">
                  Ticket Reference (or Reason)
                  <input
                    placeholder="e.g. INC-10428"
                    .value=${this.ticketRef}
                    @input=${(e: Event) => (this.ticketRef = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <label class="field" style="flex:1 1 160px;">
                  Audit Reason (or Ticket)
                  <input
                    placeholder="Why files are accessed"
                    .value=${this.reason}
                    @input=${(e: Event) => (this.reason = (e.target as HTMLInputElement).value)}
                  />
                </label>
              `
            : nothing}
          <form style="display:flex;flex:2 1 280px;gap:0.4rem;align-items:flex-end;" @submit=${this.onGoPath}>
            <label class="field" style="flex:1 1 auto;">
              Remote Path
              <input
                class="mono"
                placeholder="Empty = Drives"
                .value=${this.pathDraft}
                ?disabled=${!canBrowse}
                @input=${(e: Event) => (this.pathDraft = (e.target as HTMLInputElement).value)}
              />
            </label>
            <button type="submit" ?disabled=${!canBrowse || this.loadingDir}>Go</button>
            <button type="button" ?disabled=${!canBrowse || !this.currentPath} @click=${() => this.browse(this.parentPath)}>
              Up
            </button>
            <button type="button" ?disabled=${!canBrowse || this.loadingDir} @click=${() => this.browse(this.currentPath)}>
              ${this.loadingDir ? 'Loading…' : 'Refresh'}
            </button>
          </form>
        </div>

        <div class="quick-bar">
          <div class="quick-links">
            <span style="color:var(--text-muted);">Quick jump:</span>
            <button type="button" class="mini-btn" ?disabled=${!canBrowse} @click=${() => this.browse('')}>Drives</button>
            <button type="button" class="mini-btn" ?disabled=${!canBrowse} @click=${() => this.browse('C:\\Users')}>C:\\Users</button>
            <button type="button" class="mini-btn" ?disabled=${!canBrowse} @click=${() => this.browse('C:\\ProgramData\\Tier2Support')}>
              Tier2Support
            </button>
            <button type="button" class="mini-btn" ?disabled=${!canBrowse} @click=${() => this.browse('C:\\Windows\\Temp')}>
              Windows\\Temp
            </button>
          </div>
          <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            ${activeSess
              ? html`<span class="pill ok">Session audit: ${activeSess.ticket_ref || activeSess.reason || 'Approved session'}</span>`
              : nothing}
            ${(() => {
              const pam = pamStatus.get();
              if (!pam || pam.provider === 'system') return nothing;
              if (pam.provider === 'openbao') {
                return html`<span class="pill ok">PAM: OpenBao (${pam.account})</span>`;
              }
              if (pam.cached) {
                return html`
                  <span class="pill ok">PAM: ${pam.account} (Unlocked)</span>
                  <button type="button" class="mini-btn" @click=${() => void clearPAMCache()}>Lock</button>
                `;
              }
              return html`
                <span class="pill">PAM: ${pam.account || 'Manual'} (Locked)</span>
                <button
                  type="button"
                  class="mini-btn"
                  @click=${() =>
                    this.promptForPAM(
                      `Enter Tier2 administrator password (${pam.account || 'Admin'}) for file operations.`,
                      (creds) => this.browse(this.currentPath, creds)
                    )}
                >
                  Unlock
                </button>
              `;
            })()}
            <span style="color:var(--text-muted);">Max ${this.maxFileTransferMB} MB</span>
            <label style="display:inline-flex;align-items:center;gap:0.25rem;cursor:pointer;">
              <input
                type="checkbox"
                .checked=${this.overwrite}
                @change=${(e: Event) => (this.overwrite = (e.target as HTMLInputElement).checked)}
              />
              Overwrite
            </label>
            <button
              type="button"
              class="mini-btn"
              ?disabled=${!canMkdir}
              title=${uploadDisabledTitle}
              @click=${() => (this.showNewFolder = !this.showNewFolder)}
            >
              + New Folder
            </button>
            <button
              type="button"
              class="primary mini-btn"
              ?disabled=${!canUpload}
              title=${uploadDisabledTitle}
              @click=${() => this.fileInput?.click()}
            >
              ${uploadBtnLabel}
            </button>
            <input
              id="file-picker"
              type="file"
              multiple
              hidden
              @change=${(e: Event) => this.handleFilesSelected((e.target as HTMLInputElement).files)}
            />
          </div>
        </div>

        ${uploadView
          ? html`
              <div class="upload-panel" aria-live="polite">
                <div class="upload-panel-hdr">
                  <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
                    <strong>
                      Uploading${uploadView.fileCount > 1 ? ` ${uploadView.fileIndex}/${uploadView.fileCount}` : ''}:
                      <span class="mono">${uploadView.filename}</span>
                    </strong>
                    <span style="color:var(--text-muted);">(${formatBytes(uploadView.totalBytes)})</span>
                    <span class="pill accent">${uploadView.stageLabel}</span>
                  </div>
                  <div class="upload-panel-meta">
                    <span>${uploadView.elapsedSec}s elapsed</span>
                    <span>Speed: ${uploadView.speedText}</span>
                    <span>ETA: ${uploadView.etaText}</span>
                    <button type="button" class="danger mini-btn" @click=${() => this.cancelUpload()}>Cancel</button>
                  </div>
                </div>
                <div
                  class="progress-track"
                  role="progressbar"
                  aria-label="File upload progress"
                  aria-valuemin="0"
                  aria-valuemax="100"
                  aria-valuenow=${uploadView.pct ?? 0}
                >
                  <div
                    class="progress-fill ${uploadView.indeterminate ? 'indeterminate' : ''}"
                    style="width:${uploadView.pct ?? 100}%;"
                  ></div>
                </div>
                <div class="upload-steps">
                  <div class="upload-step-list">
                    <span class="step-tag ${uploadView.step1}">
                      ${uploadView.step1 === 'done' ? '✓' : '●'} 1. Browser → Console
                    </span>
                    <span class="step-tag ${uploadView.step2}">
                      ${uploadView.step2 === 'done' ? '✓' : uploadView.step2 === 'active' ? '●' : '○'} 2. Console → Endpoint
                    </span>
                    <span class="step-tag ${uploadView.step3}">
                      ${uploadView.step3 === 'done' ? '✓' : uploadView.step3 === 'active' ? '●' : '○'} 3. Verify SHA-256
                    </span>
                  </div>
                  <span class="mono" style="color:var(--text-muted);">
                    ${formatBytes(uploadView.bytesSent)} / ${formatBytes(uploadView.totalBytes)}
                  </span>
                </div>
              </div>
            `
          : nothing}

        ${this.dragOver
          ? html`
              <div class="drop-hint">
                Drop file(s) to upload to <span class="mono">${this.currentPath || '(open a folder first)'}</span>
              </div>
            `
          : nothing}

        ${this.showPamPrompt
          ? html`
              <form
                style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:flex-end;padding:0.55rem 0.95rem;border-bottom:1px solid var(--border-color);background:var(--bg-surface);"
                @submit=${this.onSubmitPamPrompt}
              >
                <span style="font-size:0.78rem;color:var(--text-muted);flex:1 1 100%;">
                  ${this.pamPromptMessage || 'Enter Tier2 administrator password for elevated file access.'}
                </span>
                ${(() => {
                  const pam = pamStatus.get();
                  return html`
                    <label class="field" style="width:170px;">
                      Admin Account
                      <input
                        type="text"
                        .value=${pam?.lock_username ? pam.account : this.pamUsername || pam?.account || ''}
                        ?readonly=${Boolean(pam?.lock_username)}
                        placeholder="CORP\\t2-admin"
                        @input=${(e: Event) => (this.pamUsername = (e.target as HTMLInputElement).value)}
                      />
                    </label>
                  `;
                })()}
                <label class="field" style="width:190px;">
                  Admin Password
                  <input
                    type="password"
                    autocomplete="off"
                    placeholder="Tier2 admin password"
                    .value=${this.pamPassword}
                    @input=${(e: Event) => (this.pamPassword = (e.target as HTMLInputElement).value)}
                  />
                </label>
                <button type="submit" class="primary mini-btn" ?disabled=${this.pamSubmitting || !this.pamPassword}>
                  ${this.pamSubmitting ? 'Authenticating…' : 'Continue'}
                </button>
                <button
                  type="button"
                  class="mini-btn"
                  @click=${() => {
                    this.showPamPrompt = false;
                    this.pamPassword = '';
                    this.pendingPamAction = null;
                  }}
                >
                  Cancel
                </button>
              </form>
            `
          : nothing}

        ${this.showNewFolder
          ? html`
              <form
                style="display:flex;gap:0.45rem;padding:0.45rem 0.95rem;border-bottom:1px solid var(--border-color);background:var(--bg-surface);"
                @submit=${this.onCreateFolder}
              >
                <input
                  placeholder="New folder name"
                  .value=${this.newFolderName}
                  @input=${(e: Event) => (this.newFolderName = (e.target as HTMLInputElement).value)}
                />
                <button type="submit" class="primary mini-btn">Create</button>
                <button type="button" class="mini-btn" @click=${() => (this.showNewFolder = false)}>Cancel</button>
              </form>
            `
          : nothing}

        <div
          class="scroll-area ${this.dragOver ? 'drag-over' : ''}"
          @dragover=${(e: DragEvent) => {
            if (!canUpload) return;
            e.preventDefault();
            this.dragOver = true;
          }}
          @dragleave=${() => (this.dragOver = false)}
          @drop=${(e: DragEvent) => {
            e.preventDefault();
            this.dragOver = false;
            if (!canUpload) {
              if (!hasJustification) this.hasJustification();
              return;
            }
            void this.handleFilesSelected(e.dataTransfer?.files ?? null);
          }}
        >
          ${!canBrowse
            ? html`<div class="empty">Device must be online and approved to browse files.</div>`
            : this.entries.length === 0
              ? html`<div class="empty">${this.loadingDir ? 'Loading folder…' : 'Empty directory (drop files here to upload).'}</div>`
              : html`
                  <table>
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Size</th>
                        <th>Modified</th>
                        <th style="text-align:right;">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${this.entries.map((entry) =>
                        entry.is_dir
                          ? html`
                              <tr class="dir-row" @click=${() => this.browse(entry.path)}>
                                <td><strong>📁 ${entry.name}</strong></td>
                                <td style="color:var(--text-muted);">Folder</td>
                                <td class="mono" style="color:var(--text-muted);">
                                  ${entry.mod_time ? new Date(entry.mod_time).toLocaleString() : '—'}
                                </td>
                                <td style="text-align:right;">
                                  <button type="button" class="mini-btn" @click=${(e: Event) => { e.stopPropagation(); void this.browse(entry.path); }}>
                                    Open
                                  </button>
                                </td>
                              </tr>
                            `
                          : html`
                              <tr>
                                <td class="mono">📄 ${entry.name}</td>
                                <td>${formatBytes(entry.size)}</td>
                                <td class="mono" style="color:var(--text-muted);">
                                  ${entry.mod_time ? new Date(entry.mod_time).toLocaleString() : '—'}
                                </td>
                                <td style="text-align:right;">
                                  <button
                                    type="button"
                                    class="mini-btn"
                                    ?disabled=${!canDownload}
                                    title=${downloadDisabledTitle}
                                    @click=${() => this.onDownload(entry)}
                                  >
                                    Download
                                  </button>
                                </td>
                              </tr>
                            `
                      )}
                    </tbody>
                  </table>
                `}
        </div>
      </section>

      <section class="card history-card" aria-label="Audited File Transfers">
        <div class="card-hdr">
          <h2>Audited File Transfers (${this.transfers.length})</h2>
          <button type="button" class="mini-btn" ?disabled=${this.loadingHistory} @click=${() => this.loadHistory()}>
            ${this.loadingHistory ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
        <div class="scroll-area">
          ${this.transfers.length === 0
            ? html`<div class="empty">No console file transfers logged on this device yet.</div>`
            : html`
                <table>
                  <thead>
                    <tr>
                      <th>Dir</th>
                      <th>From</th>
                      <th>To</th>
                      <th>Size</th>
                      <th>SHA-256</th>
                      <th>Ticket</th>
                      <th>Actor</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${this.transfers.map(
                      (tr) => html`
                        <tr>
                          <td>
                            <span class="pill ${tr.direction === 'upload' ? 'accent' : 'ok'}">${tr.direction}</span>
                          </td>
                          <td class="mono" title=${tr.source_path}>${tr.source_path}</td>
                          <td class="mono" title=${tr.destination_path}>${tr.destination_path}</td>
                          <td>${formatBytes(tr.size_bytes)}</td>
                          <td class="mono">
                            ${tr.sha256
                              ? html`
                                  <span title=${tr.sha256}>${tr.sha256.slice(0, 12)}…</span>
                                  <button type="button" class="mini-btn" @click=${() => this.copyText(tr.sha256)}>Copy</button>
                                `
                              : '—'}
                          </td>
                          <td>${tr.ticket_ref || tr.reason || '—'}</td>
                          <td>${tr.actor_id}</td>
                          <td>
                            <span class="pill ${tr.status === 'completed' ? 'ok' : 'danger'}" title=${tr.error_message || ''}>
                              ${tr.status}
                            </span>
                          </td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              `}
        </div>
      </section>
    `;
  }
}

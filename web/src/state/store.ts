import { computed, signal } from '@lit-labs/signals';

export type UserRole = 'admin' | 'technician' | 'auditor';
export type ActiveView =
  | 'overview'
  | 'fleet'
  | 'device-detail'
  | 'groups'
  | 'unattended'
  | 'policies'
  | 'users'
  | 'logs'
  | 'audit'
  | 'diagnostics'
  | 'deployment'
  | 'releases'
  | 'branding';
export type DeviceViewMode = 'table' | 'cards';
export type DeviceStatusFilter = 'all' | 'online' | 'offline' | 'active_session' | 'alert' | 'pending' | 'revoked';
export type ThemeMode = 'dark' | 'light';

export interface BrandingTexts {
  consent_window_title?: string;
  badge_support?: string;
  consent_heading?: string;
  consent_subtitle?: string;
  label_technician?: string;
  label_ticket_ref?: string;
  fallback_tech?: string;
  countdown_fmt?: string;
  btn_decline?: string;
  btn_allow?: string;
  unattended_window_title?: string;
  badge_maintenance?: string;
  unattended_heading?: string;
  unattended_subtitle?: string;
  label_reason?: string;
  fallback_reason?: string;
  label_ticket_prefix?: string;
  schedule_heading?: string;
  max_window_fmt?: string;
  label_window_start?: string;
  label_window_end?: string;
  btn_approve_window?: string;
  invalid_window_title?: string;
  invalid_window_fmt?: string;
  banner_window_title?: string;
  banner_attended_fmt?: string;
  banner_unattended_fmt?: string;
  banner_status_approved?: string;
  banner_status_connected?: string;
  btn_banner_disconnect?: string;
}

export type BrandingTextKey = keyof BrandingTexts;

export interface BrandingSettings {
  organization_name?: string;
  console_title?: string;
  console_subtitle?: string;
  language?: string;
  texts?: BrandingTexts;
}

export interface BrandingState {
  effective: BrandingSettings;
  overrides: BrandingSettings;
  has_custom_logo: boolean;
  logo_version: string;
  defaults_by_language: Record<string, BrandingTexts>;
}

export interface Identity {
  session_id?: string;
  subject: string;
  name: string;
  role: UserRole;
  provider: string;
  expires_at?: string;
}

export interface AuthProvidersInfo {
  providers: string[];
  oidc_enabled: boolean;
  ad_enabled: boolean;
  require_totp_stepup: boolean;
}

export interface Machine {
  id: string;
  hardware_uuid: string;
  hostname: string;
  lan_ip: string;
  os_version: string;
  agent_version: string;
  tailremote_version: string;
  comments: string;
  group_name: string;
  tags: string;
  approval_status: 'pending' | 'approved' | 'revoked';
  update_channel: 'canary' | 'stable';
  auto_update: boolean;
  unattended_predefined: boolean;
  unattended_configured_by: string;
  unattended_configured_at?: string;
  unattended_justification: string;
  logged_in_user: string;
  session_state: string;
  cert_fingerprint: string;
  tailremote_running: boolean;
  integrity_ok: boolean;
  last_seen_at: string;
  created_at: string;
  connected: boolean;
}

export interface UnattendedGrant {
  id: string;
  machine_id: string;
  hostname?: string;
  requested_by_id: string;
  requested_by_name: string;
  ticket_ref: string;
  reason: string;
  proposed_start: string;
  proposed_end: string;
  approved_start?: string;
  approved_end?: string;
  user_adjusted: boolean;
  approved_by_user: string;
  has_unlock_credential?: boolean;
  status: 'pending_user_approval' | 'approved' | 'denied' | 'expired' | 'revoked' | 'blocked_conflict';
  revoked_by?: string;
  revoked_at?: string;
  revoke_reason?: string;
  requested_at: string;
  responded_at?: string;
}

export interface SupportSession {
  id: string;
  machine_id: string;
  hostname?: string;
  technician_id: string;
  technician_name: string;
  auth_provider: string;
  ticket_ref: string;
  reason?: string;
  session_mode: 'attended' | 'unattended';
  unattended_grant_id?: string;
  consent_status: string;
  status: 'requested' | 'awaiting_consent' | 'active' | 'ended' | 'failed' | 'killed';
  viewer_connected?: boolean;
  viewer_path?: string;
  started_at: string;
  expires_at: string;
  ended_at?: string;
  end_reason?: string;
}

export interface ReleaseArtifact {
  id: string;
  component: 'tier2-agent' | 'tailremote';
  version: string;
  channel: 'canary' | 'stable';
  sha256: string;
  signer_thumbprint: string;
  file_size_bytes: number;
  is_target: boolean;
  uploaded_by: string;
  created_at: string;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  actor_id: string;
  actor_role: string;
  action: string;
  machine_id?: string;
  ticket_ref?: string;
  metadata_json: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  verified_rows: number;
  first_broken_id?: number;
}

export interface LogEntry {
  id: number;
  timestamp: string;
  origin: 'console' | 'agent';
  machine_id?: string;
  hostname?: string;
  level: string;
  message: string;
  source?: string;
  attrs?: Record<string, unknown>;
}

export interface DailySessionStat {
  date: string;
  attended: number;
  unattended: number;
  total: number;
}

export interface DistributionBucket {
  label: string;
  count: number;
}

export interface DashboardStats {
  days: number;
  total_devices: number;
  online_devices: number;
  offline_devices: number;
  predefined_unattended: number;
  integrity_violations: number;
  active_sessions: number;
  sessions_in_range: number;
  sessions_today: number;
  sessions_yesterday: number;
  active_grants: number;
  pending_grants: number;
  alarms_24h: number;
  unique_technicians_in_range: number;
  active_technicians_today: number;
  daily_sessions: DailySessionStat[];
  os_distribution: DistributionBucket[];
  agent_versions: DistributionBucket[];
  session_outcomes: DistributionBucket[];
  recent_sessions: SupportSession[];
}

export interface MachineDetails {
  machine: Machine;
  active_session?: SupportSession | null;
  recent_sessions: SupportSession[];
  unattended_grants: UnattendedGrant[];
  audit_logs?: AuditLogEntry[];
}

export interface DeviceGroupSummary {
  name: string;
  total_devices: number;
  online_devices: number;
  pending_devices: number;
  predefined_unattended: number;
  integrity_alerts: number;
  has_policy_override: boolean;
}

export interface Policy {
  id: string;
  name: string;
  group_name: string;
  consent_timeout_seconds: number;
  max_session_minutes: number;
  allow_unattended_system_fallback: boolean;
  allow_unattended_user_unlock?: boolean;
  allow_remote_uac_control: boolean;
  require_ticket_regex: string;
  require_enrollment_approval: boolean;
  allow_terminal: boolean;
  allow_elevated_terminal: boolean;
  max_terminal_minutes: number;
  file_transfer_mode: 'both' | 'upload_only' | 'download_only' | 'disabled' | string;
  max_file_transfer_mb: number;
  updated_by?: string;
  updated_at?: string;
}

export interface PAMStatus {
  provider: 'openbao' | 'manual' | 'system';
  domain?: string;
  account: string;
  lock_username: boolean;
  cache_ttl_minutes: number;
  cached: boolean;
  cache_expires_at?: string;
}

export interface PAMInput {
  domain?: string;
  username?: string;
  password: string;
}

export interface ElevatedAppPreset {
  id: string;
  name: string;
  description: string;
  category: string;
  executable: string;
  args?: string[];
}

export interface ElevatedAppInfo {
  app_id: string;
  preset?: string;
  executable: string;
  args?: string[];
  username: string;
  actor?: string;
  ticket_ref?: string;
  pid: number;
  started_at: string;
  expires_at?: string;
}

export interface UACInjectionStatus {
  provider_installed: boolean;
  staged: boolean;
  account?: string;
  actor?: string;
  ticket_ref?: string;
  expires_at?: string;
  ttl_remaining_seconds?: number;
}

export interface TerminalStartResponse {
  terminal_id: string;
  machine_id: string;
  privilege: 'user' | 'elevated';
  shell: 'powershell' | 'cmd';
  pam_provider?: string;
  pam_account?: string;
  ws_path: string;
  expires_at: string;
}

export interface FileEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  mod_time?: string;
}

export interface FileListResponse {
  ok: boolean;
  path: string;
  parent: string;
  entries: FileEntry[];
  policy_mode?: string;
  max_file_transfer_mb?: number;
}

export interface FileTransferRecord {
  id: string;
  machine_id: string;
  hostname: string;
  actor_id: string;
  actor_role: string;
  direction: 'upload' | 'download';
  source_path: string;
  destination_path: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  ticket_ref?: string;
  reason?: string;
  status: string;
  error_message?: string;
  created_at: string;
}

export interface ActiveUserSession {
  id: string;
  subject: string;
  name: string;
  role: string;
  provider: string;
  expires_at: string;
  created_at: string;
}

export interface TOTPEnrollmentRow {
  username: string;
  confirmed: boolean;
  created_at: string;
}

export interface AccessOverview {
  active_sessions: ActiveUserSession[];
  totp_enrollments: TOTPEnrollmentRow[];
  oidc_enabled: boolean;
  ad_enabled: boolean;
  require_mfa: boolean;
  dev_bypass: boolean;
  admin_groups: string[];
  tech_groups: string[];
  auditor_groups: string[];
  admin_claims: string[];
  tech_claims: string[];
  auditor_claims: string[];
}

export interface DiagnosticCheck {
  name: string;
  status: 'ok' | 'warn' | 'error';
  detail: string;
}

export interface DiagnosticsReport {
  generated_at: string;
  uptime_seconds: number;
  listen_https: string;
  listen_udp: string;
  public_udp_ip: string;
  tls_enabled: boolean;
  connected_agents: number;
  connected_ui_clients: number;
  active_relay_sessions: number;
  db_path: string;
  db_size_bytes: number;
  backup_dir: string;
  backup_key_configured: boolean;
  backup_interval_hours: number;
  backup_retention_days: number;
  latest_backup_file?: string;
  latest_backup_at?: string;
  latest_backup_bytes?: number;
  agent_ca_configured: boolean;
  agent_ca_subject?: string;
  agent_ca_expires_at?: string;
  siem_enabled: boolean;
  siem_protocol?: string;
  siem_target?: string;
  oidc_configured: boolean;
  ad_configured: boolean;
  dev_bypass_enabled: boolean;
  checks: DiagnosticCheck[];
}

export interface DeploymentInfo {
  console_base_url: string;
  console_udp_relay: string;
  agent_ca_configured: boolean;
  agent_ca_subject?: string;
  agent_ca_expires_at?: string;
  unused_enrollment_tokens: number;
  require_enrollment_approval: boolean;
  target_agent_release?: ReleaseArtifact | null;
  target_tailremote_release?: ReleaseArtifact | null;
}

const MAX_LIVE_LOGS = 1000;

function detectInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem('tier2_theme');
    if (saved === 'dark' || saved === 'light') return saved;
  } catch {
    // ignore storage errors
  }
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
    return 'dark';
  }
  return 'light';
}

function detectInitialDeviceView(): DeviceViewMode {
  try {
    const saved = localStorage.getItem('tier2_device_view');
    if (saved === 'cards' || saved === 'table') return saved;
  } catch {
    // ignore storage errors
  }
  return 'table';
}

export const currentUser = signal<Identity | null>(null);
export const pamStatus = signal<PAMStatus | null>(null);
export const authLoading = signal<boolean>(true);
export const authProviders = signal<AuthProvidersInfo>({
  providers: ['oidc', 'ad'],
  oidc_enabled: false,
  ad_enabled: true,
  require_totp_stepup: true,
});

export const activeView = signal<ActiveView>('overview');
export const selectedMachineId = signal<string | null>(null);
export const deviceViewMode = signal<DeviceViewMode>(detectInitialDeviceView());
export const deviceStatusFilter = signal<DeviceStatusFilter>('all');
export const deviceGroupFilter = signal<string>('all');
export const themeMode = signal<ThemeMode>(detectInitialTheme());

export const wsConnected = signal<boolean>(false);
export const machines = signal<Machine[]>([]);
export const sessions = signal<SupportSession[]>([]);
export const unattendedGrants = signal<UnattendedGrant[]>([]);
export const releases = signal<ReleaseArtifact[]>([]);
export const auditLogs = signal<AuditLogEntry[]>([]);
export const auditVerify = signal<AuditVerifyResult | null>(null);
export const liveLogs = signal<LogEntry[]>([]);
export const brandingState = signal<BrandingState | null>(null);
export type FileTransferStage =
  | 'uploading'
  | 'hashing'
  | 'authenticating'
  | 'relaying'
  | 'verifying'
  | 'completed'
  | 'failed';

export interface FileTransferProgress {
  transfer_id: string;
  machine_id: string;
  direction: 'upload' | 'download';
  filename: string;
  stage: FileTransferStage;
  bytes_sent: number;
  total_bytes: number;
  message?: string;
  error?: string;
  updated_at: string;
}

export interface UploadFileOptions {
  transferId?: string;
  signal?: AbortSignal;
  onUploadProgress?: (loaded: number, total: number) => void;
}

export const fileTransferProgress = signal<Record<string, FileTransferProgress>>({});

export function upsertFileTransferProgress(ev: FileTransferProgress): void {
  if (!ev?.transfer_id) return;
  fileTransferProgress.set({
    ...fileTransferProgress.get(),
    [ev.transfer_id]: ev,
  });
}

export function clearFileTransferProgress(transferId: string): void {
  if (!transferId) return;
  const cur = fileTransferProgress.get();
  if (!(transferId in cur)) return;
  const next = { ...cur };
  delete next[transferId];
  fileTransferProgress.set(next);
}
export const dashboardStats = signal<DashboardStats | null>(null);
export const statsDays = signal<14 | 30 | 90>(14);
export const machineDetails = signal<MachineDetails | null>(null);
export const deviceGroups = signal<DeviceGroupSummary[]>([]);
export const policies = signal<Policy[]>([]);
export const accessOverview = signal<AccessOverview | null>(null);
export const diagnosticsReport = signal<DiagnosticsReport | null>(null);
export const deploymentInfo = signal<DeploymentInfo | null>(null);

export interface ToastNotice {
  id: number;
  kind: 'info' | 'error' | 'ok';
  text: string;
  ttlMs: number;
}

export const searchQuery = signal<string>('');
export const bannerNotice = signal<{ kind: 'info' | 'error' | 'ok'; text: string } | null>(null);
export const toasts = signal<ToastNotice[]>([]);

const DEFAULT_TOAST_TTL_MS = 30_000;
const MAX_VISIBLE_TOASTS = 5;
let nextToastId = 1;
const toastTimers = new Map<number, number>();

export interface SessionStartTarget {
  machineId: string;
  hostname: string;
  mode: 'attended' | 'unattended';
  defaultTicket?: string;
  defaultReason?: string;
}

export interface SessionStopPromptTarget {
  session: SupportSession;
  hostname: string;
  elevatedApps: ElevatedAppInfo[];
  onCompleted?: () => Promise<void> | void;
}

export const unattendedRequestTarget = signal<Machine | null>(null);
export const sessionStartTarget = signal<SessionStartTarget | null>(null);
export const sessionStopPromptTarget = signal<SessionStopPromptTarget | null>(null);

export const activeSessions = computed(() =>
  sessions.get().filter((s) => s.status === 'requested' || s.status === 'awaiting_consent' || s.status === 'active')
);

export const activeSessionByMachine = computed(() => {
  const map = new Map<string, SupportSession>();
  for (const s of activeSessions.get()) {
    map.set(s.machine_id, s);
  }
  return map;
});

export const connectedSessions = computed(() =>
  activeSessions.get().filter((s) => s.status === 'active' && Boolean(s.viewer_connected))
);

export const approvedNotConnectedSessions = computed(() =>
  activeSessions.get().filter((s) => !(s.status === 'active' && Boolean(s.viewer_connected)))
);

export function isUnattendedGrantActive(g: UnattendedGrant, nowMs = Date.now()): boolean {
  if (g.status !== 'approved' || !g.approved_start || !g.approved_end) return false;
  const start = Date.parse(g.approved_start);
  const end = Date.parse(g.approved_end);
  if (Number.isNaN(start) || Number.isNaN(end)) return false;
  return nowMs >= start && nowMs < end;
}

export function isUnattendedGrantUpcomingOrActive(g: UnattendedGrant, nowMs = Date.now()): boolean {
  if (g.status !== 'approved' || !g.approved_end) return false;
  const end = Date.parse(g.approved_end);
  if (Number.isNaN(end)) return false;
  return nowMs < end;
}

export function getActiveUnattendedGrant(machineId: string, nowMs = Date.now()): UnattendedGrant | undefined {
  let best: UnattendedGrant | undefined;
  let bestEnd = -Infinity;
  for (const g of unattendedGrants.get()) {
    if (g.machine_id !== machineId || !isUnattendedGrantActive(g, nowMs)) continue;
    const end = Date.parse(g.approved_end!);
    if (end > bestEnd) {
      bestEnd = end;
      best = g;
    }
  }
  return best;
}

export function getOpenUnattendedGrant(machineId: string, nowMs = Date.now()): UnattendedGrant | undefined {
  let best: UnattendedGrant | undefined;
  let bestRank = 0;
  let bestEnd = -Infinity;
  for (const g of unattendedGrants.get()) {
    if (g.machine_id !== machineId) continue;
    let rank = 0;
    let end = -Infinity;
    if (isUnattendedGrantActive(g, nowMs)) {
      rank = 3;
      end = Date.parse(g.approved_end || '') || 0;
    } else if (isUnattendedGrantUpcomingOrActive(g, nowMs)) {
      rank = 2;
      end = Date.parse(g.approved_end || '') || 0;
    } else if (g.status === 'pending_user_approval') {
      rank = 1;
      end = Date.parse(g.proposed_end || '') || 0;
    }
    if (rank > bestRank || (rank === bestRank && rank > 0 && end > bestEnd)) {
      best = g;
      bestRank = rank;
      bestEnd = end;
    }
  }
  return best;
}

export function formatUntilTime(iso?: string, nowMs = Date.now()): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const now = new Date(nowMs);
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function formatRemainingDuration(iso?: string, nowMs = Date.now()): string {
  if (!iso) return '0m 00s';
  const target = Date.parse(iso);
  if (Number.isNaN(target)) return '0m 00s';
  const diff = Math.max(0, Math.floor((target - nowMs) / 1000));
  if (diff >= 3600) {
    const h = Math.floor(diff / 3600);
    const m = Math.floor((diff % 3600) / 60);
    return `${h}h ${m}m`;
  }
  const m = Math.floor(diff / 60);
  const s = diff % 60;
  return `${m}m ${String(s).padStart(2, '0')}s`;
}

export async function revokeUnattendedGrant(
  grantId: string,
  reason = 'revoked_from_console'
): Promise<UnattendedGrant> {
  const updated = await apiFetch<UnattendedGrant>(`/api/unattended/grants/${encodeURIComponent(grantId)}/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason }),
  });
  upsertGrant(updated);
  return updated;
}

const pendingViewerWindows = new Map<string, { win: Window; timer: number }>();

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function openPendingViewerTab(hostname: string): Window | null {
  const win = window.open('about:blank', '_blank');
  if (!win) return null;
  const safeHost = escapeHtml(hostname);
  try {
    win.document.open();
    win.document.write(
      `<!doctype html><html><head><title>Connecting to ${safeHost}</title></head>` +
        `<body style="font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">` +
        `<div style="text-align:center;"><h2>Connecting to ${safeHost}…</h2><p style="color:#94a3b8;">Starting unattended support session…</p></div>` +
        `</body></html>`
    );
    win.document.close();
  } catch {
    // Ignore cross-window document write failures.
  }
  return win;
}

export async function connectUnattendedGrant(
  grant: UnattendedGrant,
  hostname?: string
): Promise<SupportSession | null> {
  const host =
    hostname ||
    grant.hostname ||
    machines.get().find((m) => m.id === grant.machine_id)?.hostname ||
    grant.machine_id;
  const ticket = (grant.ticket_ref ?? '').trim();
  const reason = (grant.reason ?? '').trim();
  if (!ticket && !reason) {
    sessionStartTarget.set({
      machineId: grant.machine_id,
      hostname: host,
      mode: 'unattended',
      defaultTicket: ticket,
      defaultReason: reason,
    });
    return null;
  }

  const win = openPendingViewerTab(host);
  try {
    const sess = await startSession(grant.machine_id, ticket, 'unattended', reason);
    if (win && !win.closed) {
      if (sess.status === 'active' && sess.viewer_path) {
        win.location.href = sess.viewer_path;
        win.focus();
      } else {
        const timer = window.setTimeout(() => {
          pendingViewerWindows.delete(sess.id);
          if (!win.closed) win.close();
        }, 60_000);
        pendingViewerWindows.set(sess.id, { win, timer });
      }
    }
    setNotice('ok', `Connecting unattended maintenance session for ${host}...`);
    return sess;
  } catch (err) {
    if (win && !win.closed) {
      win.close();
    }
    throw err;
  }
}

export const filteredMachines = computed(() => {
  const q = searchQuery.get().trim().toLowerCase();
  const statusFilter = deviceStatusFilter.get();
  const groupFilter = deviceGroupFilter.get();
  const activeByMachine = activeSessionByMachine.get();
  return machines.get().filter((m) => {
    if (statusFilter === 'online' && !m.connected) return false;
    if (statusFilter === 'offline' && m.connected) return false;
    if (statusFilter === 'active_session' && !activeByMachine.has(m.id)) return false;
    if (statusFilter === 'alert' && m.integrity_ok) return false;
    if (statusFilter === 'pending' && m.approval_status !== 'pending') return false;
    if (statusFilter === 'revoked' && m.approval_status !== 'revoked') return false;
    if (groupFilter !== 'all') {
      const g = (m.group_name ?? '').trim() || 'Ungrouped';
      if (g !== groupFilter) return false;
    }
    if (!q) return true;
    return (
      m.hostname.toLowerCase().includes(q) ||
      m.lan_ip.toLowerCase().includes(q) ||
      m.logged_in_user.toLowerCase().includes(q) ||
      (m.comments ?? '').toLowerCase().includes(q) ||
      (m.group_name ?? '').toLowerCase().includes(q) ||
      (m.tags ?? '').toLowerCase().includes(q) ||
      m.id.toLowerCase().includes(q)
    );
  });
});

export const predefinedUnattendedMachines = computed(() =>
  machines.get().filter((m) => m.unattended_predefined)
);

export const unattendedAuditLogs = computed(() =>
  auditLogs.get().filter((a) => a.action.startsWith('UNATTENDED_'))
);

export function dismissToast(id: number): void {
  const timer = toastTimers.get(id);
  if (timer !== undefined) {
    window.clearTimeout(timer);
    toastTimers.delete(id);
  }
  toasts.set(toasts.get().filter((t) => t.id !== id));
}

export function setNotice(kind: 'info' | 'error' | 'ok', text: string, ttlMs = DEFAULT_TOAST_TTL_MS): void {
  bannerNotice.set({ kind, text });
  const id = nextToastId++;
  const next = [...toasts.get(), { id, kind, text, ttlMs }];
  while (next.length > MAX_VISIBLE_TOASTS) {
    const dropped = next.shift();
    if (dropped) {
      const droppedTimer = toastTimers.get(dropped.id);
      if (droppedTimer !== undefined) {
        window.clearTimeout(droppedTimer);
        toastTimers.delete(dropped.id);
      }
    }
  }
  toasts.set(next);
  if (typeof window !== 'undefined' && ttlMs > 0) {
    const timer = window.setTimeout(() => dismissToast(id), ttlMs);
    toastTimers.set(id, timer);
  }
}

export async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...init,
  });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { message: text };
    }
  }
  if (!res.ok) {
    const errObj = data as { error?: string; message?: string } | null;
    const msg = errObj?.message || `Request failed (${res.status})`;
    const err = new Error(msg) as Error & { code?: string; status?: number; payload?: unknown };
    err.code = errObj?.error;
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data as T;
}

const RETRYABLE_PROXY_STATUSES = new Set([500, 502, 503, 504]);

function isAuthRejectedError(err: unknown): boolean {
  const status = (err as { status?: number } | null)?.status;
  return status === 401 || status === 403;
}

function isTransientStartupError(err: unknown): boolean {
  const status = (err as { status?: number } | null)?.status;
  return status === undefined || RETRYABLE_PROXY_STATUSES.has(status);
}

export async function loadSessionAndProviders(): Promise<void> {
  authLoading.set(true);
  void loadBranding();
  try {
    const maxAttempts = 30;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const me = await apiFetch<Identity>('/auth/me');
        const providers = await apiFetch<AuthProvidersInfo>('/auth/providers').catch(() => null);
        if (providers) {
          authProviders.set(providers);
        }
        currentUser.set(me);
        void refreshPAMStatus();
        return;
      } catch (err) {
        if (isAuthRejectedError(err) || !isTransientStartupError(err) || attempt === maxAttempts - 1) {
          if (isAuthRejectedError(err)) {
            const providers = await apiFetch<AuthProvidersInfo>('/auth/providers').catch(() => null);
            if (providers) {
              authProviders.set(providers);
            }
          }
          currentUser.set(null);
          pamStatus.set(null);
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
  } finally {
    authLoading.set(false);
  }
}

export async function refreshFleet(): Promise<void> {
  const [machineList, sessionList, unattended] = await Promise.all([
    apiFetch<Machine[]>('/api/machines').catch(() => null),
    apiFetch<SupportSession[]>('/api/sessions').catch(() => null),
    apiFetch<{ grants?: UnattendedGrant[] }>('/api/unattended/dashboard').catch(() => null),
  ]);
  if (machineList) machines.set(machineList);
  if (sessionList) sessions.set(sessionList);
  if (unattended?.grants) unattendedGrants.set(unattended.grants);
}

export async function refreshUnattendedDashboard(): Promise<void> {
  const data = await apiFetch<{
    predefined_machines: Machine[];
    grants: UnattendedGrant[];
    unattended_sessions: SupportSession[];
    audit_logs: AuditLogEntry[];
  }>('/api/unattended/dashboard');
  unattendedGrants.set(data.grants ?? []);
  if (data.audit_logs) {
    const existing = new Map(auditLogs.get().map((e) => [e.id, e]));
    for (const row of data.audit_logs) {
      existing.set(row.id, row);
    }
    auditLogs.set(Array.from(existing.values()).sort((a, b) => b.id - a.id));
  }
}

export type AuditSortBy = 'timestamp' | 'id' | 'actor' | 'action';
export type AuditSortDir = 'asc' | 'desc';

export interface AuditLogQueryParams {
  action?: string;
  actor?: string;
  q?: string;
  unattended_only?: boolean;
  from?: string;
  to?: string;
  sort_by?: AuditSortBy;
  sort_dir?: AuditSortDir;
  page?: number;
  page_size?: number;
}

export interface AuditLogPage {
  items: AuditLogEntry[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  actions: string[];
  actors: string[];
}

export async function refreshAuditLogs(unattendedOnly = false): Promise<void> {
  const logs = await apiFetch<AuditLogEntry[]>(
    `/api/audit/logs${unattendedOnly ? '?unattended_only=true' : ''}`
  );
  auditLogs.set(logs ?? []);
}

export async function queryAuditLogs(params: AuditLogQueryParams): Promise<AuditLogPage> {
  const q = new URLSearchParams();
  q.set('paged', 'true');
  if (params.action) q.set('action', params.action);
  if (params.actor) q.set('actor', params.actor);
  if (params.q) q.set('q', params.q);
  if (params.unattended_only) q.set('unattended_only', 'true');
  if (params.from) q.set('from', params.from);
  if (params.to) q.set('to', params.to);
  if (params.sort_by) q.set('sort_by', params.sort_by);
  if (params.sort_dir) q.set('sort_dir', params.sort_dir);
  if (params.page && params.page > 0) q.set('page', String(params.page));
  if (params.page_size && params.page_size > 0) q.set('page_size', String(params.page_size));
  return apiFetch<AuditLogPage>(`/api/audit/logs?${q.toString()}`);
}

export async function verifyAuditChain(): Promise<void> {
  const res = await apiFetch<AuditVerifyResult>('/api/audit/verify');
  auditVerify.set(res);
}

export async function refreshLiveLogs(): Promise<void> {
  const list = await apiFetch<LogEntry[]>('/api/logs');
  setLiveLogsSnapshot(list ?? []);
}

export function setLiveLogsSnapshot(entries: LogEntry[]): void {
  const byId = new Map<number, LogEntry>();
  for (const e of entries) {
    byId.set(e.id, e);
  }
  const sorted = Array.from(byId.values())
    .sort((a, b) => b.id - a.id)
    .slice(0, MAX_LIVE_LOGS);
  liveLogs.set(sorted);
}

export function prependLiveLog(entry: LogEntry): void {
  const cur = liveLogs.get();
  if (cur.length === 0 || entry.id > cur[0].id) {
    liveLogs.set([entry, ...cur].slice(0, MAX_LIVE_LOGS));
    return;
  }
  const idx = cur.findIndex((item) => item.id === entry.id);
  if (idx >= 0) {
    const next = [...cur];
    next[idx] = entry;
    liveLogs.set(next);
    return;
  }
  const next = [...cur, entry].sort((a, b) => b.id - a.id).slice(0, MAX_LIVE_LOGS);
  liveLogs.set(next);
}

export function clearLiveLogs(): void {
  liveLogs.set([]);
}

export function toggleTheme(): void {
  const next: ThemeMode = themeMode.get() === 'dark' ? 'light' : 'dark';
  themeMode.set(next);
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem('tier2_theme', next);
  } catch {
    // ignore storage errors
  }
}

export function setDeviceViewMode(mode: DeviceViewMode): void {
  deviceViewMode.set(mode);
  try {
    localStorage.setItem('tier2_device_view', mode);
  } catch {
    // ignore storage errors
  }
}

export async function refreshDashboardStats(days?: 14 | 30 | 90): Promise<void> {
  const targetDays = days ?? statsDays.get();
  if (days) statsDays.set(days);
  const res = await apiFetch<DashboardStats>(`/api/stats?days=${targetDays}`);
  dashboardStats.set(res);
}

export async function refreshMachineDetails(machineId: string): Promise<void> {
  const res = await apiFetch<MachineDetails>(`/api/machines/${machineId}/details`);
  machineDetails.set(res);
}

export function openDeviceDetails(machineId: string): void {
  selectedMachineId.set(machineId);
  machineDetails.set(null);
  activeView.set('device-detail');
  void refreshMachineDetails(machineId).catch((err) => {
    setNotice('error', err instanceof Error ? err.message : 'Failed loading device details');
  });
}

export async function refreshReleases(): Promise<void> {
  const list = await apiFetch<ReleaseArtifact[]>('/api/releases');
  releases.set(list ?? []);
}

export async function startSession(
  machineId: string,
  ticketRef: string,
  mode: 'attended' | 'unattended',
  reason = ''
): Promise<SupportSession> {
  const sess = await apiFetch<SupportSession>(`/api/machines/${machineId}/sessions/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ticket_ref: ticketRef, reason, mode }),
  });
  upsertSession(sess);
  return sess;
}

export async function stopSession(
  machineId: string,
  sessionId: string,
  closeElevatedApps = false
): Promise<{ stopped: number; closed_elevated_apps?: number }> {
  return apiFetch<{ stopped: number; closed_elevated_apps?: number }>(
    `/api/machines/${encodeURIComponent(machineId)}/sessions/stop`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        session_id: sessionId,
        close_elevated_apps: closeElevatedApps,
      }),
    }
  );
}

export async function requestStopSession(
  session: SupportSession,
  opts?: { hostname?: string; onCompleted?: () => Promise<void> | void }
): Promise<void> {
  const hostname = opts?.hostname || session.hostname || session.machine_id;
  const elevatedApps = await listMachineElevatedApps(session.machine_id).catch(() => []);
  if (elevatedApps.length > 0) {
    sessionStopPromptTarget.set({
      session,
      hostname,
      elevatedApps,
      onCompleted: opts?.onCompleted,
    });
    return;
  }
  await stopSession(session.machine_id, session.id, false);
  setNotice('info', `Stopped and purged session ${session.id}.`);
  await opts?.onCompleted?.();
}

export async function updateMachineComments(machineId: string, comments: string): Promise<Machine> {
  const updated = await apiFetch<Machine>(`/api/machines/${machineId}/comments`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ comments }),
  });
  upsertMachine(updated);
  return updated;
}

export async function updateMachineMetadata(
  machineId: string,
  groupName: string,
  tags: string,
  comments: string
): Promise<Machine> {
  const updated = await apiFetch<Machine>(`/api/machines/${machineId}/metadata`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ group_name: groupName, tags, comments }),
  });
  upsertMachine(updated);
  return updated;
}

export async function approveMachine(machineId: string): Promise<Machine> {
  const updated = await apiFetch<Machine>(`/api/machines/${machineId}/approve`, { method: 'POST' });
  upsertMachine(updated);
  return updated;
}

export async function revokeMachine(machineId: string): Promise<Machine> {
  const updated = await apiFetch<Machine>(`/api/machines/${machineId}/revoke`, { method: 'POST' });
  upsertMachine(updated);
  return updated;
}

export async function deleteMachine(machineId: string): Promise<void> {
  await apiFetch(`/api/machines/${machineId}`, { method: 'DELETE' });
  removeMachine(machineId);
}

export async function refreshGroups(): Promise<void> {
  const list = await apiFetch<DeviceGroupSummary[]>('/api/groups');
  deviceGroups.set(list ?? []);
}

export async function renameGroup(oldName: string, newName: string): Promise<void> {
  const list = await apiFetch<DeviceGroupSummary[]>('/api/groups/rename', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ old_name: oldName, new_name: newName }),
  });
  deviceGroups.set(list ?? []);
  await refreshFleet();
}

export async function refreshPolicies(): Promise<void> {
  const list = await apiFetch<Policy[]>('/api/policies');
  policies.set(list ?? []);
}

export async function savePolicy(p: Partial<Policy>): Promise<Policy> {
  const saved = await apiFetch<Policy>('/api/policies', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(p),
  });
  await refreshPolicies();
  return saved;
}

export async function deletePolicy(id: string): Promise<void> {
  await apiFetch(`/api/policies/${id}`, { method: 'DELETE' });
  await refreshPolicies();
}

export async function refreshAccessOverview(): Promise<void> {
  const data = await apiFetch<AccessOverview>('/api/access/overview');
  accessOverview.set(data);
}

export async function revokeUserSession(sessionId: string): Promise<void> {
  await apiFetch(`/api/access/sessions/${sessionId}`, { method: 'DELETE' });
  await refreshAccessOverview();
}

export async function resetUserTOTP(username: string): Promise<void> {
  await apiFetch(`/api/access/totp/${encodeURIComponent(username)}`, { method: 'DELETE' });
  await refreshAccessOverview();
}

export async function refreshDiagnostics(): Promise<void> {
  const data = await apiFetch<DiagnosticsReport>('/api/diagnostics');
  diagnosticsReport.set(data);
}

export async function refreshDeploymentInfo(): Promise<void> {
  const data = await apiFetch<DeploymentInfo>('/api/deployment/info');
  deploymentInfo.set(data);
}

export async function mintEnrollmentToken(): Promise<{ enrollment_token: string; token_hash: string }> {
  const data = await apiFetch<{ enrollment_token: string; token_hash: string }>('/api/enrollment-tokens', {
    method: 'POST',
  });
  await refreshDeploymentInfo().catch(() => undefined);
  return data;
}

export async function loadBranding(): Promise<void> {
  try {
    const b = await apiFetch<BrandingState>('/api/branding');
    brandingState.set(b);
    if (b.effective.console_title) {
      document.title = b.effective.console_title;
    }
  } catch {
    // Keep built-in defaults if branding endpoint is temporarily unavailable.
  }
}

export async function saveBranding(payload: {
  organization_name: string;
  console_title: string;
  console_subtitle: string;
  language: string;
  logo_base64?: string;
  clear_logo?: boolean;
  texts: BrandingTexts;
}): Promise<BrandingState> {
  const b = await apiFetch<BrandingState>('/api/branding', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  brandingState.set(b);
  if (b.effective.console_title) {
    document.title = b.effective.console_title;
  }
  return b;
}

export async function resetBranding(): Promise<BrandingState> {
  const b = await apiFetch<BrandingState>('/api/branding', {
    method: 'DELETE',
  });
  brandingState.set(b);
  if (b.effective.console_title) {
    document.title = b.effective.console_title;
  }
  return b;
}

export function upsertMachine(m: Machine): void {
  const list = machines.get();
  const idx = list.findIndex((item) => item.id === m.id);
  if (idx >= 0) {
    const next = [...list];
    next[idx] = m;
    machines.set(next);
  } else {
    machines.set([...list, m].sort((a, b) => a.hostname.localeCompare(b.hostname)));
  }
}

export function removeMachine(machineId: string): void {
  machines.set(machines.get().filter((m) => m.id !== machineId));
  if (selectedMachineId.get() === machineId) {
    selectedMachineId.set(null);
    machineDetails.set(null);
    if (activeView.get() === 'device-detail') {
      activeView.set('fleet');
    }
  }
}

export function upsertSession(s: SupportSession): void {
  const list = sessions.get();
  const idx = list.findIndex((item) => item.id === s.id);
  if (idx >= 0) {
    const next = [...list];
    next[idx] = s;
    sessions.set(next);
  } else {
    sessions.set([s, ...list]);
  }

  const pending = pendingViewerWindows.get(s.id);
  if (pending) {
    if (s.status === 'active' && s.viewer_path) {
      window.clearTimeout(pending.timer);
      pendingViewerWindows.delete(s.id);
      if (!pending.win.closed) {
        pending.win.location.href = s.viewer_path;
        pending.win.focus();
      }
    } else if (s.status === 'ended' || s.status === 'failed' || s.status === 'killed') {
      window.clearTimeout(pending.timer);
      pendingViewerWindows.delete(s.id);
      if (!pending.win.closed) {
        pending.win.close();
      }
    }
  }

  const cur = machineDetails.get();
  if (cur && cur.machine.id === s.machine_id) {
    const isLive = s.status === 'requested' || s.status === 'awaiting_consent' || s.status === 'active';
    const nextActive = isLive ? s : cur.active_session?.id === s.id ? null : cur.active_session ?? null;
    const recentIdx = cur.recent_sessions.findIndex((item) => item.id === s.id);
    const nextRecent = [...cur.recent_sessions];
    if (recentIdx >= 0) {
      nextRecent[recentIdx] = s;
    } else {
      nextRecent.unshift(s);
    }
    machineDetails.set({
      ...cur,
      active_session: nextActive,
      recent_sessions: nextRecent,
    });
    if (
      activeView.get() === 'device-detail' &&
      selectedMachineId.get() === s.machine_id &&
      (s.status === 'active' || s.status === 'ended' || s.status === 'killed' || s.status === 'failed')
    ) {
      void refreshMachineDetails(s.machine_id);
    }
  }
}

export async function refreshPAMStatus(): Promise<PAMStatus | null> {
  try {
    const st = await apiFetch<PAMStatus>('/api/pam/status');
    pamStatus.set(st);
    return st;
  } catch {
    return null;
  }
}

export async function unlockPAM(input: PAMInput): Promise<PAMStatus> {
  const st = await apiFetch<PAMStatus>('/api/pam/unlock', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      domain: input.domain || '',
      username: input.username || '',
      password: input.password,
    }),
  });
  pamStatus.set(st);
  return st;
}

export async function clearPAMCache(): Promise<void> {
  await apiFetch('/api/pam/clear', { method: 'POST' });
  await refreshPAMStatus();
}

export async function startManagedTerminal(
  machineId: string,
  payload: {
    privilege: 'user' | 'elevated';
    shell: 'powershell' | 'cmd';
    ticket_ref: string;
    reason: string;
    totp_code?: string;
    pam_domain?: string;
    pam_username?: string;
    pam_password?: string;
  }
): Promise<TerminalStartResponse> {
  return apiFetch<TerminalStartResponse>(`/api/machines/${encodeURIComponent(machineId)}/terminal/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function stopManagedTerminal(terminalId: string): Promise<void> {
  await apiFetch(`/api/terminal/${encodeURIComponent(terminalId)}/stop`, { method: 'POST' });
}

export async function listElevatedAppPresets(): Promise<ElevatedAppPreset[]> {
  return apiFetch<ElevatedAppPreset[]>('/api/elevated-apps/presets');
}

export async function listMachineElevatedApps(machineId: string): Promise<ElevatedAppInfo[]> {
  const res = await apiFetch<{ ok: boolean; apps: ElevatedAppInfo[] }>(
    `/api/machines/${encodeURIComponent(machineId)}/apps`
  );
  return res.apps ?? [];
}

export async function launchMachineElevatedApp(
  machineId: string,
  payload: {
    preset?: string;
    executable?: string;
    args_line?: string;
    working_dir?: string;
    ticket_ref: string;
    reason: string;
    totp_code?: string;
    pam_domain?: string;
    pam_username?: string;
    pam_password?: string;
  }
): Promise<{ ok: boolean; app: ElevatedAppInfo; pam_provider?: string; pam_account?: string }> {
  return apiFetch<{ ok: boolean; app: ElevatedAppInfo; pam_provider?: string; pam_account?: string }>(
    `/api/machines/${encodeURIComponent(machineId)}/apps/launch`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }
  );
}

export async function stopMachineElevatedApp(
  machineId: string,
  appId = '',
  reason = ''
): Promise<{ ok: boolean; stopped: number }> {
  return apiFetch<{ ok: boolean; stopped: number }>(
    `/api/machines/${encodeURIComponent(machineId)}/apps/stop`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ app_id: appId, reason }),
    }
  );
}

export async function getMachineUACStatus(machineId: string): Promise<UACInjectionStatus> {
  return apiFetch<UACInjectionStatus>(
    `/api/machines/${encodeURIComponent(machineId)}/uac/status`
  );
}

export async function injectMachineUAC(
  machineId: string,
  payload: {
    ttl_seconds?: number;
    ticket_ref: string;
    reason: string;
    totp_code?: string;
    pam_domain?: string;
    pam_username?: string;
    pam_password?: string;
  }
): Promise<{ ok: boolean; status: UACInjectionStatus; pam_provider?: string; pam_account?: string }> {
  return apiFetch<{ ok: boolean; status: UACInjectionStatus; pam_provider?: string; pam_account?: string }>(
    `/api/machines/${encodeURIComponent(machineId)}/uac/inject`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }
  );
}

export async function cancelMachineUAC(
  machineId: string
): Promise<{ ok: boolean; status: UACInjectionStatus }> {
  return apiFetch<{ ok: boolean; status: UACInjectionStatus }>(
    `/api/machines/${encodeURIComponent(machineId)}/uac/cancel`,
    {
      method: 'POST',
    }
  );
}

export async function listMachineFiles(machineId: string, path = '', pam?: PAMInput): Promise<FileListResponse> {
  if (pam?.password) {
    return apiFetch<FileListResponse>(`/api/machines/${encodeURIComponent(machineId)}/files/list`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path,
        pam_domain: pam.domain || '',
        pam_username: pam.username || '',
        pam_password: pam.password,
      }),
    });
  }
  const q = path ? `?path=${encodeURIComponent(path)}` : '';
  return apiFetch<FileListResponse>(`/api/machines/${encodeURIComponent(machineId)}/files${q}`);
}

export async function createMachineDir(
  machineId: string,
  path: string,
  ticketRef: string,
  reason: string,
  pam?: PAMInput
): Promise<void> {
  await apiFetch(`/api/machines/${encodeURIComponent(machineId)}/files/mkdir`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      path,
      ticket_ref: ticketRef,
      reason,
      pam_domain: pam?.domain || undefined,
      pam_username: pam?.username || undefined,
      pam_password: pam?.password || undefined,
    }),
  });
}

export async function uploadMachineFile(
  machineId: string,
  destDir: string,
  file: File,
  ticketRef: string,
  reason: string,
  overwrite: boolean,
  pam?: PAMInput,
  opts?: UploadFileOptions
): Promise<FileTransferRecord> {
  const form = new FormData();
  form.append('dest_dir', destDir);
  form.append('ticket_ref', ticketRef);
  form.append('reason', reason);
  form.append('overwrite', overwrite ? 'true' : 'false');
  if (opts?.transferId) form.append('transfer_id', opts.transferId);
  if (pam?.domain) form.append('pam_domain', pam.domain);
  if (pam?.username) form.append('pam_username', pam.username);
  if (pam?.password) form.append('pam_password', pam.password);
  form.append('file', file);

  const url = `/api/machines/${encodeURIComponent(machineId)}/files/upload`;
  return new Promise<FileTransferRecord>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.withCredentials = true;

    const cleanup = () => {
      opts?.signal?.removeEventListener('abort', onAbort);
    };
    const onAbort = () => {
      xhr.abort();
    };
    if (opts?.signal) {
      if (opts.signal.aborted) {
        const err = new Error('Upload canceled') as Error & { code?: string };
        err.code = 'ERR_ABORTED';
        reject(err);
        return;
      }
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    xhr.upload.onprogress = (ev: ProgressEvent<EventTarget>) => {
      const total = ev.lengthComputable && ev.total > 0 ? ev.total : file.size;
      opts?.onUploadProgress?.(ev.loaded, total);
    };

    xhr.onload = () => {
      cleanup();
      const text = xhr.responseText || '';
      let data: unknown = null;
      if (text) {
        try {
          data = JSON.parse(text);
        } catch {
          data = { message: text };
        }
      }
      if (xhr.status < 200 || xhr.status >= 300) {
        const errObj = data as { error?: string; message?: string } | null;
        const msg = errObj?.message || `Request failed (${xhr.status})`;
        const err = new Error(msg) as Error & { code?: string; status?: number; payload?: unknown };
        err.code = errObj?.error;
        err.status = xhr.status;
        err.payload = data;
        reject(err);
        return;
      }
      resolve(data as FileTransferRecord);
    };

    xhr.onerror = () => {
      cleanup();
      reject(new TypeError('Failed to fetch: network connection interrupted during upload'));
    };

    xhr.onabort = () => {
      cleanup();
      const err = new Error('Upload canceled') as Error & { code?: string };
      err.code = 'ERR_ABORTED';
      reject(err);
    };

    xhr.send(form);
  });
}

export async function downloadMachineFile(
  machineId: string,
  path: string,
  ticketRef: string,
  reason: string,
  fallbackName: string,
  pam?: PAMInput
): Promise<{ sha256: string }> {
  const res = await fetch(`/api/machines/${encodeURIComponent(machineId)}/files/download`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      path,
      ticket_ref: ticketRef,
      reason,
      pam_domain: pam?.domain || undefined,
      pam_username: pam?.username || undefined,
      pam_password: pam?.password || undefined,
    }),
  });
  if (!res.ok) {
    const text = await res.text();
    let errObj: { error?: string; message?: string } | null = null;
    try {
      errObj = JSON.parse(text) as { error?: string; message?: string };
    } catch {
      errObj = { message: text };
    }
    const err = new Error(errObj?.message || `Download failed (${res.status})`) as Error & {
      code?: string;
      status?: number;
    };
    err.code = errObj?.error;
    err.status = res.status;
    throw err;
  }

  const blob = await res.blob();
  const sha256 = res.headers.get('X-File-SHA256') ?? '';
  let filename = fallbackName || 'download.bin';
  const disp = res.headers.get('Content-Disposition') ?? '';
  const m = /filename="([^"]+)"/i.exec(disp);
  if (m && m[1]) {
    filename = m[1];
  }
  const blobUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }
  return { sha256 };
}

export async function listMachineFileTransfers(machineId: string): Promise<FileTransferRecord[]> {
  return apiFetch<FileTransferRecord[]>(`/api/machines/${encodeURIComponent(machineId)}/files/history`);
}

export function upsertGrant(g: UnattendedGrant): void {
  const list = unattendedGrants.get();
  const idx = list.findIndex((item) => item.id === g.id);
  if (idx >= 0) {
    const next = [...list];
    next[idx] = g;
    unattendedGrants.set(next);
  } else {
    unattendedGrants.set([g, ...list]);
  }
}

export function upsertRelease(r: ReleaseArtifact): void {
  const list = releases.get();
  const idx = list.findIndex((item) => item.id === r.id);
  if (idx >= 0) {
    const next = [...list];
    next[idx] = r;
    releases.set(next);
  } else {
    releases.set([r, ...list]);
  }
}

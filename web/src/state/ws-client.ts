import {
  auditLogs,
  brandingState,
  machines,
  prependLiveLog,
  refreshFleet,
  refreshMachineDetails,
  releases,
  removeMachine,
  selectedMachineId,
  sessions,
  setLiveLogsSnapshot,
  setNotice,
  unattendedGrants,
  upsertFileTransferProgress,
  upsertGrant,
  upsertMachine,
  upsertRelease,
  upsertSession,
  wsConnected,
  type AuditLogEntry,
  type BrandingState,
  type FileTransferProgress,
  type LogEntry,
  type Machine,
  type ReleaseArtifact,
  type SupportSession,
  type UnattendedGrant,
} from './store.js';

interface WSMessage {
  type: string;
  payload: unknown;
}

class ConsoleWSClient {
  private ws: WebSocket | null = null;
  private reconnectTimer: number | null = null;
  private closedManually = false;

  connect(): void {
    this.closedManually = false;
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws/ui`;
    const ws = new WebSocket(url);
    this.ws = ws;

    ws.addEventListener('open', () => {
      wsConnected.set(true);
    });

    ws.addEventListener('message', (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as WSMessage;
        this.handleMessage(msg);
      } catch {
        // Ignore malformed frames.
      }
    });

    ws.addEventListener('close', () => {
      wsConnected.set(false);
      this.ws = null;
      if (!this.closedManually) {
        this.scheduleReconnect();
      }
    });

    ws.addEventListener('error', () => {
      wsConnected.set(false);
    });
  }

  disconnect(): void {
    this.closedManually = true;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.ws?.close();
    this.ws = null;
    wsConnected.set(false);
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer !== null) return;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, 3000);
  }

  private handleMessage(msg: WSMessage): void {
    switch (msg.type) {
      case 'SNAPSHOT': {
        const snap = msg.payload as {
          machines?: Machine[];
          sessions?: SupportSession[];
          unattended_grants?: UnattendedGrant[];
          releases?: ReleaseArtifact[];
          audit_logs?: AuditLogEntry[];
          logs?: LogEntry[];
        };
        if (snap.machines) machines.set(snap.machines);
        if (snap.sessions) sessions.set(snap.sessions);
        if (snap.unattended_grants) unattendedGrants.set(snap.unattended_grants);
        if (snap.releases) releases.set(snap.releases);
        if (snap.audit_logs) auditLogs.set(snap.audit_logs);
        if (snap.logs) setLiveLogsSnapshot(snap.logs);
        break;
      }
      case 'LOG_ENTRY':
        prependLiveLog(msg.payload as LogEntry);
        break;
      case 'MACHINE_UPDATED':
      case 'UNATTENDED_POLICY_UPDATED':
        upsertMachine(msg.payload as Machine);
        break;
      case 'MACHINE_DELETED': {
        const p = msg.payload as { id?: string };
        if (p?.id) removeMachine(p.id);
        break;
      }
      case 'SESSION_UPDATED':
        upsertSession(msg.payload as SupportSession);
        break;
      case 'UNATTENDED_GRANT_UPDATED':
        upsertGrant(msg.payload as UnattendedGrant);
        break;
      case 'RELEASE_UPDATED':
        upsertRelease(msg.payload as ReleaseArtifact);
        break;
      case 'INTEGRITY_VIOLATION': {
        const p = msg.payload as { machine_id: string; code: string; details: string };
        setNotice('error', `Integrity alert on ${p.machine_id}: ${p.code} — ${p.details}`);
        break;
      }
      case 'EMERGENCY_KILL': {
        const p = msg.payload as { actor: string; reason: string; killed_sessions: number };
        sessions.set(
          sessions.get().map((s) =>
            s.status === 'requested' || s.status === 'awaiting_consent' || s.status === 'active'
              ? { ...s, status: 'killed', viewer_connected: false, end_reason: p.reason }
              : s
          )
        );
        unattendedGrants.set(
          unattendedGrants.get().map((g) =>
            g.status === 'pending_user_approval'
              ? { ...g, status: 'revoked', revoke_reason: p.reason }
              : g
          )
        );
        void refreshFleet().catch(() => {});
        const sel = selectedMachineId.get();
        if (sel) {
          void refreshMachineDetails(sel).catch(() => {});
        }
        setNotice('error', `Emergency Kill-Switch activated by ${p.actor} (${p.killed_sessions} sessions terminated): ${p.reason}`);
        break;
      }
      case 'BRANDING_UPDATED': {
        const b = msg.payload as BrandingState;
        brandingState.set(b);
        if (b.effective?.console_title) {
          document.title = b.effective.console_title;
        }
        break;
      }
      case 'FILE_TRANSFER_PROGRESS': {
        upsertFileTransferProgress(msg.payload as FileTransferProgress);
        break;
      }
    }
  }
}

export const wsClient = new ConsoleWSClient();

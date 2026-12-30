package console

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const genesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ErrMachineAlreadyEnrolled indicates an enrollment attempt collided with an existing active/pending hardware_uuid.
var ErrMachineAlreadyEnrolled = errors.New("machine hardware_uuid is already enrolled")

// Machine mirrors a managed Windows endpoint in the machines table.
type Machine struct {
	ID                      string     `json:"id"`
	HardwareUUID            string     `json:"hardware_uuid"`
	Hostname                string     `json:"hostname"`
	LANIP                   string     `json:"lan_ip"`
	OSVersion               string     `json:"os_version"`
	AgentVersion            string     `json:"agent_version"`
	TailRemoteVersion       string     `json:"tailremote_version"`
	Comments                string     `json:"comments"`
	GroupName               string     `json:"group_name"`
	Tags                    string     `json:"tags"`
	ApprovalStatus          string     `json:"approval_status"`
	UpdateChannel           string     `json:"update_channel"`
	AutoUpdate              bool       `json:"auto_update"`
	UnattendedPredefined    bool       `json:"unattended_predefined"`
	UnattendedConfiguredBy  string     `json:"unattended_configured_by"`
	UnattendedConfiguredAt  *time.Time `json:"unattended_configured_at,omitempty"`
	UnattendedJustification string     `json:"unattended_justification"`
	LoggedInUser            string     `json:"logged_in_user"`
	SessionState            string     `json:"session_state"`
	CertFingerprint         string     `json:"cert_fingerprint"`
	TailRemoteRunning       bool       `json:"tailremote_running"`
	IntegrityOK             bool       `json:"integrity_ok"`
	LastSeenAt              time.Time  `json:"last_seen_at"`
	CreatedAt               time.Time  `json:"created_at"`
	Connected               bool       `json:"connected"`
}

// UnattendedGrant represents a user-authorized maintenance window grant.
type UnattendedGrant struct {
	ID              string     `json:"id"`
	MachineID       string     `json:"machine_id"`
	Hostname        string     `json:"hostname,omitempty"`
	RequestedByID   string     `json:"requested_by_id"`
	RequestedByName string     `json:"requested_by_name"`
	TicketRef       string     `json:"ticket_ref"`
	Reason          string     `json:"reason"`
	ProposedStart   time.Time  `json:"proposed_start"`
	ProposedEnd     time.Time  `json:"proposed_end"`
	ApprovedStart   *time.Time `json:"approved_start,omitempty"`
	ApprovedEnd     *time.Time `json:"approved_end,omitempty"`
	UserAdjusted    bool       `json:"user_adjusted"`
	ApprovedByUser  string     `json:"approved_by_user"`
	Status              string     `json:"status"`
	HasUnlockCredential bool       `json:"has_unlock_credential,omitempty"`
	RevokedBy           string     `json:"revoked_by,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	RevokeReason        string     `json:"revoke_reason,omitempty"`
	RequestedAt         time.Time  `json:"requested_at"`
	RespondedAt         *time.Time `json:"responded_at,omitempty"`
}

// Session represents an attended or unattended remote support session.
// EphemeralToken and RelayHMACKey are intentionally excluded from JSON serialization.
type Session struct {
	ID                string     `json:"id"`
	MachineID         string     `json:"machine_id"`
	Hostname          string     `json:"hostname,omitempty"`
	TechnicianID      string     `json:"technician_id"`
	TechnicianName    string     `json:"technician_name"`
	AuthProvider      string     `json:"auth_provider"`
	TicketRef         string     `json:"ticket_ref"`
	Reason            string     `json:"reason,omitempty"`
	SessionMode       string     `json:"session_mode"`
	UnattendedGrantID string     `json:"unattended_grant_id,omitempty"`
	ConsentStatus     string     `json:"consent_status"`
	Status            string     `json:"status"`
	ViewerConnected   bool       `json:"viewer_connected"`
	ViewerPath        string     `json:"viewer_path,omitempty"`
	EphemeralToken    string     `json:"-"`
	RelayHMACKey      string     `json:"-"`
	ICEUfrag          string     `json:"-"`
	StartedAt         time.Time  `json:"started_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	EndedAt           *time.Time `json:"ended_at,omitempty"`
	EndReason         string     `json:"end_reason,omitempty"`
}

// Release represents a signed binary release for tier2-agent or tailremote.
type Release struct {
	ID               string    `json:"id"`
	Component        string    `json:"component"`
	Version          string    `json:"version"`
	Channel          string    `json:"channel"`
	SHA256           string    `json:"sha256"`
	SignerThumbprint string    `json:"signer_thumbprint"`
	FilePath         string    `json:"-"`
	FileSizeBytes    int64     `json:"file_size_bytes"`
	IsTarget         bool      `json:"is_target"`
	UploadedBy       string    `json:"uploaded_by"`
	CreatedAt        time.Time `json:"created_at"`
}

// AuditLogEntry represents a row in the tamper-evident hash-chained audit_logs table.
type AuditLogEntry struct {
	ID           int64  `json:"id"`
	Timestamp    string `json:"timestamp"`
	ActorID      string `json:"actor_id"`
	ActorRole    string `json:"actor_role"`
	Action       string `json:"action"`
	MachineID    string `json:"machine_id,omitempty"`
	TicketRef    string `json:"ticket_ref,omitempty"`
	MetadataJSON string `json:"metadata_json"`
	PrevHash     string `json:"prev_hash"`
	EntryHash    string `json:"entry_hash"`
}

// AuditVerifyResult summarizes SHA-256 hash chain verification across audit_logs.
type AuditVerifyResult struct {
	Valid         bool  `json:"valid"`
	VerifiedRows  int64 `json:"verified_rows"`
	FirstBrokenID int64 `json:"first_broken_id,omitempty"`
}

// Store wraps SQLite persistence, hash-chained auditing, and encrypted online backups.
type Store struct {
	db      *sql.DB
	auditMu sync.Mutex
	siem    *SIEMForwarder
}

// OpenStore opens SQLite in WAL mode, configures pooling, and runs idempotent schema creation.
func OpenStore(dbPath string, siem *SIEMForwarder) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(filepath.Clean(dbPath))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("creating db directory %q: %w", dir, err)
		}
	}

	dsn := dbPath
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite db %q: %w", dbPath, err)
	}
	// Single open writer prevents SQLITE_BUSY across concurrent audit/session writes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pinging sqlite db: %w", err)
	}
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("applying %s: %w", pragma, err)
		}
	}

	s := &Store{db: db, siem: siem}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS machines (
			id TEXT PRIMARY KEY,
			hardware_uuid TEXT UNIQUE NOT NULL,
			hostname TEXT NOT NULL,
			lan_ip TEXT NOT NULL,
			os_version TEXT NOT NULL DEFAULT '',
			agent_version TEXT NOT NULL DEFAULT '',
			tailremote_version TEXT NOT NULL DEFAULT '',
			comments TEXT NOT NULL DEFAULT '',
			update_channel TEXT NOT NULL DEFAULT 'stable',
			auto_update INTEGER NOT NULL DEFAULT 1,
			unattended_predefined INTEGER NOT NULL DEFAULT 0,
			unattended_configured_by TEXT NOT NULL DEFAULT '',
			unattended_configured_at DATETIME,
			unattended_justification TEXT NOT NULL DEFAULT '',
			logged_in_user TEXT NOT NULL DEFAULT '',
			session_state TEXT NOT NULL DEFAULT 'offline',
			cert_fingerprint TEXT NOT NULL,
			tailremote_running INTEGER NOT NULL DEFAULT 0,
			integrity_ok INTEGER NOT NULL DEFAULT 1,
			last_seen_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS unattended_grants (
			id TEXT PRIMARY KEY,
			machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
			requested_by_id TEXT NOT NULL,
			requested_by_name TEXT NOT NULL,
			ticket_ref TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			proposed_start DATETIME NOT NULL,
			proposed_end DATETIME NOT NULL,
			approved_start DATETIME,
			approved_end DATETIME,
			user_adjusted INTEGER NOT NULL DEFAULT 0,
			approved_by_user TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			revoked_by TEXT,
			revoked_at DATETIME,
			revoke_reason TEXT,
			requested_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			responded_at DATETIME
		);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
			technician_id TEXT NOT NULL,
			technician_name TEXT NOT NULL,
			auth_provider TEXT NOT NULL,
			ticket_ref TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			session_mode TEXT NOT NULL DEFAULT 'attended',
			unattended_grant_id TEXT REFERENCES unattended_grants(id),
			consent_status TEXT NOT NULL DEFAULT 'pending',
			status TEXT NOT NULL,
			ephemeral_token TEXT,
			relay_hmac_key TEXT,
			ice_ufrag TEXT,
			started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME NOT NULL,
			ended_at DATETIME,
			end_reason TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS releases (
			id TEXT PRIMARY KEY,
			component TEXT NOT NULL,
			version TEXT NOT NULL,
			channel TEXT NOT NULL DEFAULT 'stable',
			sha256 TEXT NOT NULL,
			signer_thumbprint TEXT NOT NULL,
			file_path TEXT NOT NULL,
			file_size_bytes INTEGER NOT NULL,
			is_target INTEGER NOT NULL DEFAULT 0,
			uploaded_by TEXT NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(component, version)
		);`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			actor_id TEXT NOT NULL,
			actor_role TEXT NOT NULL,
			action TEXT NOT NULL,
			machine_id TEXT,
			ticket_ref TEXT,
			metadata_json TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			entry_hash TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS enrollment_tokens (
			token_hash TEXT PRIMARY KEY,
			used_at DATETIME,
			machine_id TEXT,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS user_totp (
			username TEXT PRIMARY KEY COLLATE NOCASE,
			secret_b32 TEXT NOT NULL,
			confirmed INTEGER NOT NULL DEFAULT 0,
			last_used_step INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS user_sessions (
			id TEXT PRIMARY KEY,
			subject TEXT NOT NULL,
			name TEXT NOT NULL,
			role TEXT NOT NULL,
			provider TEXT NOT NULL,
			expires_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS app_settings (
			key TEXT PRIMARY KEY,
			value_json TEXT NOT NULL,
			updated_by TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS policies (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			group_name TEXT UNIQUE NOT NULL,
			consent_timeout_seconds INTEGER NOT NULL DEFAULT 45,
			max_session_minutes INTEGER NOT NULL DEFAULT 60,
			allow_unattended_system_fallback INTEGER NOT NULL DEFAULT 1,
			require_ticket_regex TEXT NOT NULL DEFAULT '',
			require_enrollment_approval INTEGER NOT NULL DEFAULT 1,
			updated_by TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`INSERT OR IGNORE INTO policies (id, name, group_name) VALUES ('global', 'Global Default', '');`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_machine_status ON sessions(machine_id, status);`,
		`CREATE INDEX IF NOT EXISTS idx_grants_machine_status ON unattended_grants(machine_id, status);`,
		`CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, id);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrating schema: %w", err)
		}
	}
	if err := s.ensureColumn(ctx, "sessions", "reason", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "sessions", "viewer_connected", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "machines", "comments", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "machines", "group_name", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "machines", "tags", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "machines", "approval_status", "TEXT NOT NULL DEFAULT 'approved'"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "allow_terminal", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "allow_elevated_terminal", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "max_terminal_minutes", "INTEGER NOT NULL DEFAULT 15"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "file_transfer_mode", "TEXT NOT NULL DEFAULT 'both'"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "max_file_transfer_mb", "INTEGER NOT NULL DEFAULT 50"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "allow_remote_uac_control", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "policies", "allow_unattended_user_unlock", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "user_totp", "last_used_step", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "enrollment_tokens", "expires_at", "DATETIME"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "enrollment_tokens", "revoked_at", "DATETIME"); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "enrollment_tokens", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// Enforce append-only immutability on audit_logs (allows only the initial '' -> hash finalization in AppendAudit).
	auditTriggers := []string{
		`CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
		BEFORE DELETE ON audit_logs
		BEGIN
			SELECT RAISE(ABORT, 'audit_logs rows are immutable and cannot be deleted');
		END;`,
		`CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
		BEFORE UPDATE ON audit_logs
		WHEN OLD.entry_hash != ''
			OR NEW.entry_hash = ''
			OR NEW.id != OLD.id
			OR NEW.timestamp != OLD.timestamp
			OR NEW.actor_id != OLD.actor_id
			OR NEW.actor_role != OLD.actor_role
			OR NEW.action != OLD.action
			OR COALESCE(NEW.machine_id, '') != COALESCE(OLD.machine_id, '')
			OR COALESCE(NEW.ticket_ref, '') != COALESCE(OLD.ticket_ref, '')
			OR NEW.metadata_json != OLD.metadata_json
			OR NEW.prev_hash != OLD.prev_hash
		BEGIN
			SELECT RAISE(ABORT, 'audit_logs rows are immutable and cannot be updated');
		END;`,
	}
	for _, trg := range auditTriggers {
		if _, err := s.db.ExecContext(ctx, trg); err != nil {
			return fmt.Errorf("creating audit immutability trigger: %w", err)
		}
	}
	// Normalize existing TOTP usernames to lowercase and prevent duplicate case variants.
	if err := s.normalizeTOTPUsernames(ctx); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_policies_group_lower ON policies(LOWER(group_name))`)
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS file_transfers (
			id TEXT PRIMARY KEY,
			machine_id TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			actor_id TEXT NOT NULL,
			actor_role TEXT NOT NULL,
			direction TEXT NOT NULL,
			source_path TEXT NOT NULL,
			destination_path TEXT NOT NULL,
			filename TEXT NOT NULL,
			size_bytes INTEGER NOT NULL DEFAULT 0,
			sha256 TEXT NOT NULL DEFAULT '',
			ticket_ref TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'completed',
			error_message TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
		CREATE INDEX IF NOT EXISTS idx_file_transfers_machine ON file_transfers(machine_id, created_at DESC);
	`); err != nil {
		return fmt.Errorf("creating file_transfers table: %w", err)
	}
	return nil
}

func (s *Store) ensureColumn(ctx context.Context, table, column, definition string) error {
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return fmt.Errorf("inspecting table %s: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dfltVal sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltVal, &pk); err != nil {
			return fmt.Errorf("scanning table_info(%s): %w", table, err)
		}
		if strings.EqualFold(name, column) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating table_info(%s): %w", table, err)
	}
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)); err != nil {
		return fmt.Errorf("adding column %s.%s: %w", table, column, err)
	}
	return nil
}

// GetSetting fetches a JSON setting blob from app_settings by key.
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, "SELECT value_json FROM app_settings WHERE key = ?", key).Scan(&val)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("reading setting %q: %w", key, err)
	}
	return val, true, nil
}

// SetSetting upserts a JSON setting blob into app_settings.
func (s *Store) SetSetting(ctx context.Context, key, valueJSON, updatedBy string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO app_settings (key, value_json, updated_by, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value_json = excluded.value_json,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		key, valueJSON, updatedBy, time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("saving setting %q: %w", key, err)
	}
	return nil
}

// DeleteSetting removes a setting entry from app_settings.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM app_settings WHERE key = ?", key); err != nil {
		return fmt.Errorf("deleting setting %q: %w", key, err)
	}
	return nil
}

func (s *Store) normalizeTOTPUsernames(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT username, secret_b32, confirmed, COALESCE(last_used_step, 0) FROM user_totp ORDER BY confirmed DESC, created_at ASC`)
	if err != nil {
		return err
	}
	type totpRow struct {
		username     string
		secret       string
		confirmed    int
		lastUsedStep int64
	}
	var all []totpRow
	for rows.Next() {
		var r totpRow
		if err := rows.Scan(&r.username, &r.secret, &r.confirmed, &r.lastUsedStep); err != nil {
			_ = rows.Close()
			return err
		}
		all = append(all, r)
	}
	_ = rows.Close()

	seen := make(map[string]bool, len(all))
	for _, r := range all {
		lower := strings.ToLower(strings.TrimSpace(r.username))
		if seen[lower] {
			_, _ = s.db.ExecContext(ctx, "DELETE FROM user_totp WHERE username = ?", r.username)
			continue
		}
		seen[lower] = true
		if r.username != lower {
			_, _ = s.db.ExecContext(ctx, "UPDATE user_totp SET username = ? WHERE username = ?", lower, r.username)
		}
	}
	return nil
}

func computeAuditEntryHash(id int64, ts, actorID, actorRole, action, machineID, ticketRef, metadataJSON, prevHash string) string {
	// Canonical JSON array prevents delimiter-collision tampering and binds actor_role + ticket_ref.
	payload, _ := json.Marshal([]any{"v2", id, ts, actorID, actorRole, action, machineID, ticketRef, metadataJSON, prevHash})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// AppendAudit writes a tamper-evident SHA-256 hash-chained row into audit_logs and forwards to SIEM.
func (s *Store) AppendAudit(ctx context.Context, actorID, actorRole, action, machineID, ticketRef string, metadata any) (AuditLogEntry, error) {
	metaBytes, err := json.Marshal(metadata)
	if err != nil || metadata == nil {
		metaBytes = []byte("{}")
	}
	metaJSON := string(metaBytes)
	ts := time.Now().UTC().Format(time.RFC3339Nano)

	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuditLogEntry{}, fmt.Errorf("begin audit tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	prevHash := genesisAuditHash
	err = tx.QueryRowContext(ctx, "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").Scan(&prevHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AuditLogEntry{}, fmt.Errorf("reading previous audit hash: %w", err)
	}

	var nullableMachine, nullableTicket sql.NullString
	if machineID != "" {
		nullableMachine = sql.NullString{String: machineID, Valid: true}
	}
	if ticketRef != "" {
		nullableTicket = sql.NullString{String: ticketRef, Valid: true}
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (timestamp, actor_id, actor_role, action, machine_id, ticket_ref, metadata_json, prev_hash, entry_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, '')`,
		ts, actorID, actorRole, action, nullableMachine, nullableTicket, metaJSON, prevHash,
	)
	if err != nil {
		return AuditLogEntry{}, fmt.Errorf("inserting audit log: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AuditLogEntry{}, fmt.Errorf("fetching audit row id: %w", err)
	}

	entryHash := computeAuditEntryHash(id, ts, actorID, actorRole, action, machineID, ticketRef, metaJSON, prevHash)
	if _, err := tx.ExecContext(ctx, "UPDATE audit_logs SET entry_hash = ? WHERE id = ?", entryHash, id); err != nil {
		return AuditLogEntry{}, fmt.Errorf("updating audit entry_hash: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AuditLogEntry{}, fmt.Errorf("committing audit tx: %w", err)
	}

	entry := AuditLogEntry{
		ID:           id,
		Timestamp:    ts,
		ActorID:      actorID,
		ActorRole:    actorRole,
		Action:       action,
		MachineID:    machineID,
		TicketRef:    ticketRef,
		MetadataJSON: metaJSON,
		PrevHash:     prevHash,
		EntryHash:    entryHash,
	}
	if s.siem != nil {
		s.siem.Emit(entry)
	}
	return entry, nil
}

// LatestAuditHead returns the highest row id, its entry_hash (or genesisAuditHash when empty), and total row count.
func (s *Store) LatestAuditHead(ctx context.Context) (headID int64, headHash string, totalRows int64, err error) {
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs").Scan(&totalRows); err != nil {
		return 0, "", 0, fmt.Errorf("counting audit_logs: %w", err)
	}
	if totalRows == 0 {
		return 0, genesisAuditHash, 0, nil
	}
	if err := s.db.QueryRowContext(ctx, "SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").Scan(&headID, &headHash); err != nil {
		return 0, "", 0, fmt.Errorf("reading latest audit head: %w", err)
	}
	return headID, headHash, totalRows, nil
}

// EmitAuditAnchor ships a synthetic AUDIT_CHAIN_ANCHOR checkpoint of the current audit head to SIEM without mutating audit_logs.
func (s *Store) EmitAuditAnchor(ctx context.Context) error {
	if s == nil || s.siem == nil {
		return nil
	}
	headID, headHash, totalRows, err := s.LatestAuditHead(ctx)
	if err != nil {
		return err
	}
	metaBytes, _ := json.Marshal(map[string]any{
		"head_id":       headID,
		"head_hash":     headHash,
		"verified_rows": totalRows,
	})
	s.siem.Emit(AuditLogEntry{
		ID:           headID,
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		ActorID:      "system",
		ActorRole:    "system",
		Action:       "AUDIT_CHAIN_ANCHOR",
		MetadataJSON: string(metaBytes),
		PrevHash:     headHash,
		EntryHash:    headHash,
	})
	return nil
}

// StartAuditAnchorWorker periodically emits AUDIT_CHAIN_ANCHOR checkpoints to SIEM until ctx is cancelled.
func (s *Store) StartAuditAnchorWorker(ctx context.Context, interval time.Duration) {
	if s == nil || s.siem == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	go func() {
		initCtx, initCancel := context.WithTimeout(ctx, 10*time.Second)
		_ = s.EmitAuditAnchor(initCtx)
		initCancel()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				aCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = s.EmitAuditAnchor(aCtx)
				cancel()
			}
		}
	}()
}

// SIEMStats returns a snapshot of SIEM forwarder delivery and anchor telemetry.
func (s *Store) SIEMStats() SIEMStats {
	if s == nil || s.siem == nil {
		return SIEMStats{}
	}
	return s.siem.Stats()
}

// VerifyAuditChain walks every audit_logs row and verifies prev_hash continuity and SHA-256 digests.
func (s *Store) VerifyAuditChain(ctx context.Context) (AuditVerifyResult, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, timestamp, actor_id, actor_role, action, COALESCE(machine_id, ''), COALESCE(ticket_ref, ''), metadata_json, prev_hash, entry_hash
		FROM audit_logs ORDER BY id ASC`)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("querying audit_logs: %w", err)
	}
	defer rows.Close()

	expectedPrev := genesisAuditHash
	var count int64
	for rows.Next() {
		var id int64
		var ts, actorID, actorRole, action, machineID, ticketRef, metaJSON, prevHash, entryHash string
		if err := rows.Scan(&id, &ts, &actorID, &actorRole, &action, &machineID, &ticketRef, &metaJSON, &prevHash, &entryHash); err != nil {
			return AuditVerifyResult{}, fmt.Errorf("scanning audit row: %w", err)
		}
		if prevHash != expectedPrev {
			return AuditVerifyResult{Valid: false, VerifiedRows: count, FirstBrokenID: id}, nil
		}
		computed := computeAuditEntryHash(id, ts, actorID, actorRole, action, machineID, ticketRef, metaJSON, prevHash)
		if entryHash != computed {
			return AuditVerifyResult{Valid: false, VerifiedRows: count, FirstBrokenID: id}, nil
		}
		expectedPrev = entryHash
		count++
	}
	if err := rows.Err(); err != nil {
		return AuditVerifyResult{}, fmt.Errorf("iterating audit_logs: %w", err)
	}
	return AuditVerifyResult{Valid: true, VerifiedRows: count}, nil
}

// AuditLogQuery specifies server-side filtering, sorting, and pagination for audit_logs.
type AuditLogQuery struct {
	Action         string
	Actor          string
	Search         string
	UnattendedOnly bool
	From           string
	To             string
	SortBy         string // "timestamp" | "id" | "actor" | "action"
	SortDir        string // "desc" | "asc"
	Page           int    // 1-based
	PageSize       int    // 10..200, default 25
}

// AuditLogPage holds a paginated slice of audit_logs along with total counts and distinct filter facets.
type AuditLogPage struct {
	Items      []AuditLogEntry `json:"items"`
	Total      int64           `json:"total"`
	Page       int             `json:"page"`
	PageSize   int             `json:"page_size"`
	TotalPages int             `json:"total_pages"`
	Actions    []string        `json:"actions"`
	Actors     []string        `json:"actors"`
}

func parseAuditTimeBound(raw string, isUpper bool) (string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC().Format(time.RFC3339Nano), true
		}
	}
	if t, err := time.Parse("2006-01-02T15:04:05", v); err == nil {
		if isUpper {
			t = t.Add(time.Second - time.Nanosecond)
		}
		return t.UTC().Format(time.RFC3339Nano), true
	}
	if t, err := time.Parse("2006-01-02T15:04", v); err == nil {
		if isUpper {
			t = t.Add(time.Minute - time.Nanosecond)
		}
		return t.UTC().Format(time.RFC3339Nano), true
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		if isUpper {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t.UTC().Format(time.RFC3339Nano), true
	}
	return "", false
}

// QueryAuditLogs returns filtered, sorted, and paginated audit_logs rows along with distinct facet values.
func (s *Store) QueryAuditLogs(ctx context.Context, q AuditLogQuery) (AuditLogPage, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize <= 0 {
		pageSize = 25
	} else if pageSize < 10 {
		pageSize = 10
	} else if pageSize > 200 {
		pageSize = 200
	}

	where := "WHERE 1=1"
	var args []any
	if q.UnattendedOnly {
		where += " AND action LIKE 'UNATTENDED_%'"
	}
	if act := strings.TrimSpace(q.Action); act != "" {
		where += " AND action = ?"
		args = append(args, act)
	}
	if actor := strings.TrimSpace(q.Actor); actor != "" {
		where += " AND actor_id = ?"
		args = append(args, actor)
	}
	if fromTS, ok := parseAuditTimeBound(q.From, false); ok {
		where += " AND julianday(timestamp) >= julianday(?)"
		args = append(args, fromTS)
	}
	if toTS, ok := parseAuditTimeBound(q.To, true); ok {
		where += " AND julianday(timestamp) <= julianday(?)"
		args = append(args, toTS)
	}
	if search := strings.TrimSpace(q.Search); search != "" {
		like := "%" + strings.ToLower(search) + "%"
		where += ` AND (
			LOWER(actor_id) LIKE ? OR
			LOWER(actor_role) LIKE ? OR
			LOWER(action) LIKE ? OR
			LOWER(COALESCE(machine_id, '')) LIKE ? OR
			LOWER(COALESCE(ticket_ref, '')) LIKE ? OR
			LOWER(metadata_json) LIKE ?
		)`
		args = append(args, like, like, like, like, like, like)
	}

	var total int64
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs "+where, args...).Scan(&total); err != nil {
		return AuditLogPage{}, fmt.Errorf("counting audit logs: %w", err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(pageSize) - 1) / int64(pageSize))
		if page > totalPages {
			page = totalPages
		}
	} else {
		page = 1
	}

	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(q.SortDir), "asc") {
		dir = "ASC"
	}
	var orderBy string
	switch strings.ToLower(strings.TrimSpace(q.SortBy)) {
	case "id":
		orderBy = fmt.Sprintf("id %s", dir)
	case "actor":
		orderBy = fmt.Sprintf("LOWER(actor_id) %s, id DESC", dir)
	case "action":
		orderBy = fmt.Sprintf("LOWER(action) %s, id DESC", dir)
	default:
		orderBy = fmt.Sprintf("julianday(timestamp) %s, id %s", dir, dir)
	}

	offset := (page - 1) * pageSize
	rowQuery := fmt.Sprintf(`
		SELECT id, timestamp, actor_id, actor_role, action, COALESCE(machine_id, ''), COALESCE(ticket_ref, ''), metadata_json, prev_hash, entry_hash
		FROM audit_logs %s ORDER BY %s LIMIT ? OFFSET ?`, where, orderBy)
	rowArgs := append(append([]any(nil), args...), pageSize, offset)

	rows, err := s.db.QueryContext(ctx, rowQuery, rowArgs...)
	if err != nil {
		return AuditLogPage{}, fmt.Errorf("querying audit logs: %w", err)
	}
	defer rows.Close()

	items := make([]AuditLogEntry, 0)
	for rows.Next() {
		var e AuditLogEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.ActorID, &e.ActorRole, &e.Action, &e.MachineID, &e.TicketRef, &e.MetadataJSON, &e.PrevHash, &e.EntryHash); err != nil {
			return AuditLogPage{}, fmt.Errorf("scanning audit log: %w", err)
		}
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return AuditLogPage{}, fmt.Errorf("iterating audit logs: %w", err)
	}

	actions, err := s.listDistinctAuditColumn(ctx, "SELECT DISTINCT action FROM audit_logs WHERE action != '' ORDER BY action ASC")
	if err != nil {
		return AuditLogPage{}, err
	}
	actors, err := s.listDistinctAuditColumn(ctx, "SELECT DISTINCT actor_id FROM audit_logs WHERE actor_id != '' ORDER BY LOWER(actor_id) ASC")
	if err != nil {
		return AuditLogPage{}, err
	}

	return AuditLogPage{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
		Actions:    actions,
		Actors:     actors,
	}, nil
}

func (s *Store) listDistinctAuditColumn(ctx context.Context, query string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing audit facets: %w", err)
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return nil, fmt.Errorf("scanning audit facet: %w", err)
		}
		out = append(out, val)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating audit facets: %w", err)
	}
	return out, nil
}

// ListAuditLogs returns recent audit rows, optionally filtered to unattended-only events or a specific action.
func (s *Store) ListAuditLogs(ctx context.Context, limit int, unattendedOnly bool, actionFilter string) ([]AuditLogEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `
		SELECT id, timestamp, actor_id, actor_role, action, COALESCE(machine_id, ''), COALESCE(ticket_ref, ''), metadata_json, prev_hash, entry_hash
		FROM audit_logs WHERE 1=1`
	var args []any
	if unattendedOnly {
		query += " AND action LIKE 'UNATTENDED_%'"
	}
	if actionFilter != "" {
		query += " AND action = ?"
		args = append(args, actionFilter)
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing audit logs: %w", err)
	}
	defer rows.Close()

	out := make([]AuditLogEntry, 0)
	for rows.Next() {
		var e AuditLogEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.ActorID, &e.ActorRole, &e.Action, &e.MachineID, &e.TicketRef, &e.MetadataJSON, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, fmt.Errorf("scanning audit log: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating audit logs: %w", err)
	}
	return out, nil
}

// UpsertEnrolledMachine creates a new enrolled machine record by hardware_uuid.
// Existing non-revoked machines are rejected with ErrMachineAlreadyEnrolled to prevent
// certificate takeover and approval/unattended bypass via hardware_uuid collision.
func (s *Store) UpsertEnrolledMachine(ctx context.Context, m Machine) (Machine, error) {
	now := time.Now().UTC()
	var existingID, existingStatus string
	err := s.db.QueryRowContext(ctx, "SELECT id, approval_status FROM machines WHERE hardware_uuid = ?", m.HardwareUUID).Scan(&existingID, &existingStatus)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("checking existing machine: %w", err)
	}
	if existingID != "" {
		return Machine{}, ErrMachineAlreadyEnrolled
	}

	if m.UpdateChannel == "" {
		m.UpdateChannel = "stable"
	}
	if m.SessionState == "" {
		m.SessionState = "offline"
	}
	if m.ApprovalStatus == "" {
		m.ApprovalStatus = "approved"
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO machines (
			id, hardware_uuid, hostname, lan_ip, os_version, comments, group_name, tags, approval_status,
			update_channel, auto_update, session_state, cert_fingerprint, integrity_ok, last_seen_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?)`,
		m.ID, m.HardwareUUID, m.Hostname, m.LANIP, m.OSVersion, m.Comments, m.GroupName, m.Tags, m.ApprovalStatus,
		m.UpdateChannel, m.SessionState, m.CertFingerprint, now, now,
	)
	if err != nil {
		return Machine{}, fmt.Errorf("inserting enrolled machine: %w", err)
	}
	return s.GetMachine(ctx, m.ID)
}

const machineSelectCols = `id, hardware_uuid, hostname, lan_ip, os_version, agent_version, tailremote_version,
			comments, group_name, tags, approval_status, update_channel, auto_update, unattended_predefined, unattended_configured_by,
			unattended_configured_at, unattended_justification, logged_in_user, session_state,
			cert_fingerprint, tailremote_running, integrity_ok, last_seen_at, created_at`

// GetMachine fetches a single machine by ID.
func (s *Store) GetMachine(ctx context.Context, id string) (Machine, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+machineSelectCols+` FROM machines WHERE id = ?`, id)
	return scanMachine(row)
}

// GetMachineByCertFingerprint resolves a machine from its mTLS client certificate SHA-256 fingerprint.
func (s *Store) GetMachineByCertFingerprint(ctx context.Context, fp string) (Machine, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+machineSelectCols+` FROM machines WHERE LOWER(cert_fingerprint) = LOWER(?)`, fp)
	return scanMachine(row)
}

// ListMachines returns all enrolled endpoints ordered by hostname.
func (s *Store) ListMachines(ctx context.Context) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+machineSelectCols+` FROM machines ORDER BY hostname ASC`)
	if err != nil {
		return nil, fmt.Errorf("listing machines: %w", err)
	}
	defer rows.Close()

	out := make([]Machine, 0)
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning machine: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating machines: %w", err)
	}
	return out, nil
}

// UpdateMachineHeartbeat persists endpoint telemetry from an agent HEARTBEAT event.
func (s *Store) UpdateMachineHeartbeat(ctx context.Context, id, hostname, lanIP, osVer, agentVer, trVer, loggedUser, sessState string, trRunning, integrityOK bool) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE machines
		SET hostname = COALESCE(NULLIF(?, ''), hostname),
			lan_ip = COALESCE(NULLIF(?, ''), lan_ip),
			os_version = COALESCE(NULLIF(?, ''), os_version),
			agent_version = ?,
			tailremote_version = ?,
			logged_in_user = ?,
			session_state = ?,
			tailremote_running = ?,
			integrity_ok = ?,
			last_seen_at = ?
		WHERE id = ?`,
		hostname, lanIP, osVer, agentVer, trVer, loggedUser, sessState, boolToInt(trRunning), boolToInt(integrityOK), time.Now().UTC(), id,
	)
	if err != nil {
		return fmt.Errorf("updating machine heartbeat: %w", err)
	}
	return nil
}

// UpdateMachineComments persists operator notes for an enrolled machine.
func (s *Store) UpdateMachineComments(ctx context.Context, machineID, comments string) (Machine, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE machines SET comments = ? WHERE id = ?", comments, machineID)
	if err != nil {
		return Machine{}, fmt.Errorf("updating machine comments: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Machine{}, sql.ErrNoRows
	}
	return s.GetMachine(ctx, machineID)
}

// MarkMachineOffline marks an endpoint as offline when its mTLS yamux tunnel disconnects.
func (s *Store) MarkMachineOffline(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE machines SET session_state = 'offline', tailremote_running = 0 WHERE id = ?", id)
	return err
}

const (
	// DefaultEnrollmentTokenTTL is the default validity window for admin-minted single-use enrollment tokens.
	DefaultEnrollmentTokenTTL = 24 * time.Hour
	// MinEnrollmentTokenTTL is the shortest allowed TTL for admin-minted enrollment tokens.
	MinEnrollmentTokenTTL = 5 * time.Minute
	// MaxEnrollmentTokenTTL is the longest allowed TTL for admin-minted enrollment tokens.
	MaxEnrollmentTokenTTL = 30 * 24 * time.Hour
)

// EnrollmentTokenRecord exposes non-secret enrollment token metadata to admin audit/management views.
type EnrollmentTokenRecord struct {
	TokenHash string     `json:"token_hash"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	MachineID string     `json:"machine_id,omitempty"`
	Status    string     `json:"status"`
}

// CreateEnrollmentToken generates a 256-bit URL-safe single-use enrollment token with the default TTL.
func (s *Store) CreateEnrollmentToken(ctx context.Context) (token, tokenHash string, err error) {
	token, tokenHash, _, err = s.CreateEnrollmentTokenWithOptions(ctx, "", DefaultEnrollmentTokenTTL)
	return token, tokenHash, err
}

// CreateEnrollmentTokenWithOptions generates a 256-bit URL-safe single-use enrollment token with explicit creator and TTL.
func (s *Store) CreateEnrollmentTokenWithOptions(ctx context.Context, createdBy string, ttl time.Duration) (token, tokenHash string, expiresAt time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultEnrollmentTokenTTL
	} else if ttl < MinEnrollmentTokenTTL {
		ttl = MinEnrollmentTokenTTL
	} else if ttl > MaxEnrollmentTokenTTL {
		ttl = MaxEnrollmentTokenTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", time.Time{}, fmt.Errorf("generating enrollment token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	tokenHash = hex.EncodeToString(sum[:])
	expiresAt = time.Now().UTC().Add(ttl)

	if _, err := s.db.ExecContext(ctx,
		"INSERT INTO enrollment_tokens (token_hash, created_by, expires_at) VALUES (?, ?, ?)",
		tokenHash, createdBy, expiresAt,
	); err != nil {
		return "", "", time.Time{}, fmt.Errorf("storing enrollment token: %w", err)
	}
	return token, tokenHash, expiresAt, nil
}

// ListEnrollmentTokens returns non-secret metadata for all enrollment tokens ordered newest first.
func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentTokenRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT token_hash, COALESCE(created_by, ''), created_at, expires_at, used_at, revoked_at, COALESCE(machine_id, '')
		FROM enrollment_tokens
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("listing enrollment tokens: %w", err)
	}
	defer rows.Close()

	now := time.Now().UTC()
	out := make([]EnrollmentTokenRecord, 0)
	for rows.Next() {
		var rec EnrollmentTokenRecord
		var expiresAt, usedAt, revokedAt sql.NullTime
		if err := rows.Scan(&rec.TokenHash, &rec.CreatedBy, &rec.CreatedAt, &expiresAt, &usedAt, &revokedAt, &rec.MachineID); err != nil {
			return nil, fmt.Errorf("scanning enrollment token: %w", err)
		}
		rec.CreatedAt = rec.CreatedAt.UTC()
		if expiresAt.Valid {
			t := expiresAt.Time.UTC()
			rec.ExpiresAt = &t
		}
		if usedAt.Valid {
			t := usedAt.Time.UTC()
			rec.UsedAt = &t
		}
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			rec.RevokedAt = &t
		}
		switch {
		case rec.UsedAt != nil:
			rec.Status = "used"
		case rec.RevokedAt != nil:
			rec.Status = "revoked"
		case rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt):
			rec.Status = "expired"
		default:
			rec.Status = "active"
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RevokeEnrollmentToken revokes an unused enrollment token identified by its SHA-256 hex hash.
func (s *Store) RevokeEnrollmentToken(ctx context.Context, tokenHash string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE enrollment_tokens SET revoked_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL",
		time.Now().UTC(), strings.ToLower(strings.TrimSpace(tokenHash)),
	)
	if err != nil {
		return false, fmt.Errorf("revoking enrollment token: %w", err)
	}
	affected, _ := res.RowsAffected()
	return affected == 1, nil
}

// ConsumeEnrollmentToken atomically validates and marks a single-use enrollment token consumed if stored in DB.
// Static config enrollment tokens are also accepted in constant time when DB has no matching token.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, token, machineID string, staticTokens []string) (bool, error) {
	sum := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()

	res, err := s.db.ExecContext(ctx,
		"UPDATE enrollment_tokens SET used_at = ?, machine_id = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
		now, machineID, tokenHash, now,
	)
	if err != nil {
		return false, err
	}
	if affected, _ := res.RowsAffected(); affected == 1 {
		return true, nil
	}
	// If the token exists in DB (already used, revoked, or expired), reject without falling back to static tokens.
	var exists int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM enrollment_tokens WHERE token_hash = ?", tokenHash).Scan(&exists); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	matched := 0
	for _, candidate := range staticTokens {
		if candidate == "" {
			continue
		}
		candSum := sha256.Sum256([]byte(candidate))
		if subtle.ConstantTimeCompare(sum[:], candSum[:]) == 1 {
			matched = 1
		}
	}
	return matched == 1, nil
}

// RunBackup executes an online SQLite VACUUM INTO snapshot, encrypts with AES-256-GCM when keyEnvVar is configured, and prunes old backups.
func (s *Store) RunBackup(ctx context.Context, backupDir, keyEnvVar string, retentionDays int) (string, error) {
	if backupDir == "" {
		return "", fmt.Errorf("backup_dir is empty")
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("creating backup_dir: %w", err)
	}

	var key []byte
	if keyEnvVar != "" {
		hexKey := strings.TrimSpace(os.Getenv(keyEnvVar))
		if hexKey == "" {
			return "", fmt.Errorf("backup encryption key env %s is not set; refusing to write plaintext backup", keyEnvVar)
		}
		decoded, err := hex.DecodeString(hexKey)
		if err != nil || len(decoded) != 32 {
			clear(decoded)
			return "", fmt.Errorf("invalid 32-byte hex backup key in %s", keyEnvVar)
		}
		key = decoded
		defer clear(key)
	}

	stamp := time.Now().UTC().Format("20060102T150405Z")
	plainPath := filepath.Join(backupDir, fmt.Sprintf("tier2-%s.db", stamp))
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", plainPath); err != nil {
		return "", fmt.Errorf("VACUUM INTO %q: %w", plainPath, err)
	}
	_ = os.Chmod(plainPath, 0o600)

	finalPath := plainPath
	if len(key) == 32 {
		encPath := plainPath + ".enc"
		if err := encryptFileAESGCM(plainPath, encPath, key); err != nil {
			_ = os.Remove(plainPath)
			return "", err
		}
		_ = os.Remove(plainPath)
		finalPath = encPath
	}

	if retentionDays > 0 {
		cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
		entries, err := os.ReadDir(backupDir)
		if err == nil {
			for _, ent := range entries {
				name := ent.Name()
				if ent.IsDir() || !strings.HasPrefix(name, "tier2-") || (!strings.HasSuffix(name, ".db") && !strings.HasSuffix(name, ".db.enc")) {
					continue
				}
				info, err := ent.Info()
				if err == nil && info.ModTime().Before(cutoff) {
					_ = os.Remove(filepath.Join(backupDir, name))
				}
			}
		}
	}
	return finalPath, nil
}

// StartBackupWorker runs scheduled online backups until ctx is cancelled.
func (s *Store) StartBackupWorker(ctx context.Context, backupDir, keyEnvVar string, intervalHours, retentionDays int) {
	if intervalHours <= 0 {
		intervalHours = 6
	}
	ticker := time.NewTicker(time.Duration(intervalHours) * time.Hour)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				bCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				_, _ = s.RunBackup(bCtx, backupDir, keyEnvVar, retentionDays)
				cancel()
			}
		}
	}()
}

func encryptFileAESGCM(srcPath, dstPath string, key []byte) error {
	plaintext, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("reading backup snapshot: %w", err)
	}
	defer clear(plaintext)
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("creating AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("creating GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generating nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	if err := os.WriteFile(dstPath, ciphertext, 0o600); err != nil {
		return fmt.Errorf("writing encrypted backup: %w", err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanMachine(r rowScanner) (Machine, error) {
	var m Machine
	var autoUpd, unattPre, trRun, integOK int
	var unattAt sql.NullTime
	err := r.Scan(
		&m.ID, &m.HardwareUUID, &m.Hostname, &m.LANIP, &m.OSVersion, &m.AgentVersion, &m.TailRemoteVersion,
		&m.Comments, &m.GroupName, &m.Tags, &m.ApprovalStatus, &m.UpdateChannel, &autoUpd, &unattPre, &m.UnattendedConfiguredBy,
		&unattAt, &m.UnattendedJustification, &m.LoggedInUser, &m.SessionState,
		&m.CertFingerprint, &trRun, &integOK, &m.LastSeenAt, &m.CreatedAt,
	)
	if err != nil {
		return Machine{}, err
	}
	m.AutoUpdate = autoUpd != 0
	m.UnattendedPredefined = unattPre != 0
	m.TailRemoteRunning = trRun != 0
	m.IntegrityOK = integOK != 0
	if unattAt.Valid {
		t := unattAt.Time.UTC()
		m.UnattendedConfiguredAt = &t
	}
	return m, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

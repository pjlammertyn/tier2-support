package console

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"tier2-support/internal/protocol"
)

// Policy defines session, consent, ticket, enrollment, terminal, and file transfer controls.
type Policy struct {
	ID                            string    `json:"id"`
	Name                          string    `json:"name"`
	GroupName                     string    `json:"group_name"`
	ConsentTimeoutSeconds         int       `json:"consent_timeout_seconds"`
	MaxSessionMinutes             int       `json:"max_session_minutes"`
	AllowUnattendedSystemFallback bool      `json:"allow_unattended_system_fallback"`
	AllowRemoteUACControl         bool      `json:"allow_remote_uac_control"`
	AllowUnattendedUserUnlock     bool      `json:"allow_unattended_user_unlock"`
	RequireTicketRegex            string    `json:"require_ticket_regex"`
	RequireEnrollmentApproval     bool      `json:"require_enrollment_approval"`
	AllowTerminal                 bool      `json:"allow_terminal"`
	AllowElevatedTerminal         bool      `json:"allow_elevated_terminal"`
	MaxTerminalMinutes            int       `json:"max_terminal_minutes"`
	FileTransferMode              string    `json:"file_transfer_mode"` // "both" | "upload_only" | "download_only" | "disabled"
	MaxFileTransferMB             int       `json:"max_file_transfer_mb"`
	UpdatedBy                     string    `json:"updated_by,omitempty"`
	UpdatedAt                     time.Time `json:"updated_at"`
}

// FileTransferRecord tracks an audited console-brokered upload or download with SHA-256 verification.
type FileTransferRecord struct {
	ID              string    `json:"id"`
	MachineID       string    `json:"machine_id"`
	Hostname        string    `json:"hostname"`
	ActorID         string    `json:"actor_id"`
	ActorRole       string    `json:"actor_role"`
	Direction       string    `json:"direction"` // "upload" | "download"
	SourcePath      string    `json:"source_path"`
	DestinationPath string    `json:"destination_path"`
	Filename        string    `json:"filename"`
	SizeBytes       int64     `json:"size_bytes"`
	SHA256          string    `json:"sha256"`
	TicketRef       string    `json:"ticket_ref,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	Status          string    `json:"status"` // "completed" | "failed"
	ErrorMessage    string    `json:"error_message,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// DeviceGroupSummary aggregates fleet health counts for a named device group.
type DeviceGroupSummary struct {
	Name                 string `json:"name"`
	TotalDevices         int    `json:"total_devices"`
	OnlineDevices        int    `json:"online_devices"`
	PendingDevices       int    `json:"pending_devices"`
	PredefinedUnattended int    `json:"predefined_unattended"`
	IntegrityAlerts      int    `json:"integrity_alerts"`
	HasPolicyOverride    bool   `json:"has_policy_override"`
}

// ActiveUserSession represents an operator Console session without exposing any cookie secret.
type ActiveUserSession struct {
	ID        string    `json:"id"`
	Subject   string    `json:"subject"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Provider  string    `json:"provider"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// TOTPEnrollmentRow exposes TOTP enrollment status without exposing secret_b32.
type TOTPEnrollmentRow struct {
	Username  string    `json:"username"`
	Confirmed bool      `json:"confirmed"`
	CreatedAt time.Time `json:"created_at"`
}

// AccessOverview summarizes active operator sessions, TOTP enrollments, and RBAC group/claim mappings.
type AccessOverview struct {
	ActiveSessions  []ActiveUserSession `json:"active_sessions"`
	TOTPEnrollments []TOTPEnrollmentRow `json:"totp_enrollments"`
	OIDCEnabled     bool                `json:"oidc_enabled"`
	ADEnabled       bool                `json:"ad_enabled"`
	RequireMFA      bool                `json:"require_mfa"`
	DevBypass       bool                `json:"dev_bypass"`
	AdminGroups     []string            `json:"admin_groups"`
	TechGroups      []string            `json:"tech_groups"`
	AuditorGroups   []string            `json:"auditor_groups"`
	AdminClaims     []string            `json:"admin_claims"`
	TechClaims      []string            `json:"tech_claims"`
	AuditorClaims   []string            `json:"auditor_claims"`
}

// DiagnosticCheck reports a single automated health check result.
type DiagnosticCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "warn" | "error"
	Detail string `json:"detail"`
}

// DiagnosticsReport exposes Console infrastructure, relay, PKI, backup, SIEM, and audit chain health.
type DiagnosticsReport struct {
	GeneratedAt         time.Time         `json:"generated_at"`
	UptimeSeconds       int64             `json:"uptime_seconds"`
	ListenHTTPS         string            `json:"listen_https"`
	ListenUDP           string            `json:"listen_udp"`
	PublicUDPIP         string            `json:"public_udp_ip"`
	TLSEnabled          bool              `json:"tls_enabled"`
	ConnectedAgents     int               `json:"connected_agents"`
	ConnectedUIClients  int               `json:"connected_ui_clients"`
	ActiveRelaySessions int               `json:"active_relay_sessions"`
	DBPath              string            `json:"db_path"`
	DBSizeBytes         int64             `json:"db_size_bytes"`
	BackupDir           string            `json:"backup_dir"`
	BackupKeyConfigured bool              `json:"backup_key_configured"`
	BackupIntervalHours int               `json:"backup_interval_hours"`
	BackupRetentionDays int               `json:"backup_retention_days"`
	LatestBackupFile    string            `json:"latest_backup_file,omitempty"`
	LatestBackupAt      *time.Time        `json:"latest_backup_at,omitempty"`
	LatestBackupBytes   int64             `json:"latest_backup_bytes,omitempty"`
	AgentCAConfigured   bool              `json:"agent_ca_configured"`
	AgentCASubject      string            `json:"agent_ca_subject,omitempty"`
	AgentCAExpiresAt    *time.Time        `json:"agent_ca_expires_at,omitempty"`
	SIEMEnabled         bool              `json:"siem_enabled"`
	SIEMProtocol        string            `json:"siem_protocol,omitempty"`
	SIEMTarget          string            `json:"siem_target,omitempty"`
	SIEMDelivered       uint64            `json:"siem_delivered,omitempty"`
	SIEMFailed          uint64            `json:"siem_failed,omitempty"`
	SIEMDropped         uint64            `json:"siem_dropped,omitempty"`
	SIEMLastError       string            `json:"siem_last_error,omitempty"`
	SIEMLastErrorAt     *time.Time        `json:"siem_last_error_at,omitempty"`
	SIEMLastAnchorAt    *time.Time        `json:"siem_last_anchor_at,omitempty"`
	OIDCConfigured      bool              `json:"oidc_configured"`
	ADConfigured        bool              `json:"ad_configured"`
	DevBypassEnabled    bool              `json:"dev_bypass_enabled"`
	Checks              []DiagnosticCheck `json:"checks"`
}

// DeploymentInfo provides non-secret metadata to generate deploy-endpoint-remotely commands cleanly.
type DeploymentInfo struct {
	ConsoleBaseURL           string     `json:"console_base_url"`
	ConsoleUDPRelay          string     `json:"console_udp_relay"`
	AgentCAConfigured        bool       `json:"agent_ca_configured"`
	AgentCASubject           string     `json:"agent_ca_subject,omitempty"`
	AgentCAExpiresAt         *time.Time `json:"agent_ca_expires_at,omitempty"`
	UnusedEnrollmentTokens   int        `json:"unused_enrollment_tokens"`
	RequireEnrollmentApprove bool       `json:"require_enrollment_approval"`
	TargetAgentRelease       *Release   `json:"target_agent_release,omitempty"`
	TargetTailRemoteRelease  *Release   `json:"target_tailremote_release,omitempty"`
}

// UpdateMachineMetadata updates a machine's group, comma-separated tags, and comments.
func (s *Store) UpdateMachineMetadata(ctx context.Context, machineID, groupName, tags, comments string) (Machine, error) {
	groupName = strings.TrimSpace(groupName)
	tags = strings.TrimSpace(tags)
	res, err := s.db.ExecContext(ctx, `
		UPDATE machines SET group_name = ?, tags = ?, comments = ? WHERE id = ?`,
		groupName, tags, comments, machineID,
	)
	if err != nil {
		return Machine{}, fmt.Errorf("updating machine metadata: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Machine{}, sql.ErrNoRows
	}
	return s.GetMachine(ctx, machineID)
}

// UpdateMachineApprovalStatus sets approval_status ("pending", "approved", or "revoked").
func (s *Store) UpdateMachineApprovalStatus(ctx context.Context, machineID, status string) (Machine, error) {
	switch status {
	case "pending", "approved", "revoked":
	default:
		return Machine{}, fmt.Errorf("invalid approval status %q", status)
	}
	res, err := s.db.ExecContext(ctx, "UPDATE machines SET approval_status = ? WHERE id = ?", status, machineID)
	if err != nil {
		return Machine{}, fmt.Errorf("updating approval status: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Machine{}, sql.ErrNoRows
	}
	return s.GetMachine(ctx, machineID)
}

// DeleteMachine removes a machine record (cascading sessions/grants while preserving audit_logs).
func (s *Store) DeleteMachine(ctx context.Context, machineID string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM machines WHERE id = ?", machineID)
	if err != nil {
		return fmt.Errorf("deleting machine: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListGroups aggregates machine counts and policy override presence by group_name.
func (s *Store) ListGroups(ctx context.Context, hub *Hub) ([]DeviceGroupSummary, error) {
	machines, err := s.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	policies, err := s.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	policySet := make(map[string]struct{}, len(policies))
	for _, p := range policies {
		if p.GroupName != "" {
			policySet[strings.ToLower(p.GroupName)] = struct{}{}
		}
	}

	byName := make(map[string]*DeviceGroupSummary)
	ensure := func(name string) *DeviceGroupSummary {
		key := strings.ToLower(name)
		g, ok := byName[key]
		if !ok {
			_, hasPol := policySet[key]
			g = &DeviceGroupSummary{Name: name, HasPolicyOverride: hasPol}
			byName[key] = g
		}
		return g
	}
	for _, p := range policies {
		if p.GroupName != "" {
			ensure(p.GroupName)
		}
	}
	for _, m := range machines {
		name := strings.TrimSpace(m.GroupName)
		if name == "" {
			name = "Ungrouped"
		}
		g := ensure(name)
		g.TotalDevices++
		if hub != nil && hub.IsConnected(m.ID) {
			g.OnlineDevices++
		}
		if m.ApprovalStatus == "pending" {
			g.PendingDevices++
		}
		if m.UnattendedPredefined {
			g.PredefinedUnattended++
		}
		if !m.IntegrityOK {
			g.IntegrityAlerts++
		}
	}

	out := make([]DeviceGroupSummary, 0, len(byName))
	for _, g := range byName {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == "Ungrouped" {
			return false
		}
		if out[j].Name == "Ungrouped" {
			return true
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// RenameGroup moves all devices and policy overrides from oldName to newName atomically.
func (s *Store) RenameGroup(ctx context.Context, oldName, newName string) (int64, error) {
	oldName = strings.TrimSpace(oldName)
	newName = strings.TrimSpace(newName)
	if oldName == "" || newName == "" || strings.EqualFold(oldName, "Ungrouped") || strings.EqualFold(newName, "Ungrouped") || utf8.RuneCountInString(newName) > 80 {
		return 0, fmt.Errorf("valid source and target group names are required")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, "UPDATE machines SET group_name = ? WHERE LOWER(group_name) = LOWER(?)", newName, oldName)
	if err != nil {
		return 0, fmt.Errorf("renaming group on machines: %w", err)
	}
	affected, _ := res.RowsAffected()

	if _, err := tx.ExecContext(ctx, "UPDATE policies SET group_name = ? WHERE LOWER(group_name) = LOWER(?)", newName, oldName); err != nil {
		return 0, fmt.Errorf("renaming group on policy: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return affected, nil
}

const policySelectCols = `
	id, name, group_name, consent_timeout_seconds, max_session_minutes,
	allow_unattended_system_fallback, allow_remote_uac_control, allow_unattended_user_unlock, require_ticket_regex, require_enrollment_approval,
	allow_terminal, allow_elevated_terminal, max_terminal_minutes,
	file_transfer_mode, max_file_transfer_mb,
	updated_by, updated_at`

func defaultGlobalPolicy() Policy {
	return Policy{
		ID:                            "global",
		Name:                          "Global Default",
		GroupName:                     "",
		ConsentTimeoutSeconds:         45,
		MaxSessionMinutes:             60,
		AllowUnattendedSystemFallback: true,
		AllowRemoteUACControl:         true,
		AllowUnattendedUserUnlock:     false,
		RequireTicketRegex:            "",
		RequireEnrollmentApproval:     false,
		AllowTerminal:                 true,
		AllowElevatedTerminal:         false,
		MaxTerminalMinutes:            15,
		FileTransferMode:              "both",
		MaxFileTransferMB:             50,
		UpdatedAt:                     time.Now().UTC(),
	}
}

// ListPolicies returns all configured policies with the Global Default listed first.
func (s *Store) ListPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+policySelectCols+`
		FROM policies
		ORDER BY CASE WHEN id = 'global' THEN 0 ELSE 1 END, group_name ASC`)
	if err != nil {
		return nil, fmt.Errorf("listing policies: %w", err)
	}
	defer rows.Close()

	out := make([]Policy, 0)
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning policy: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating policies: %w", err)
	}
	if len(out) == 0 {
		out = append(out, defaultGlobalPolicy())
	}
	return out, nil
}

// GetGlobalPolicy returns the global fallback policy, failing closed on DB errors.
func (s *Store) GetGlobalPolicy(ctx context.Context) (Policy, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+policySelectCols+` FROM policies WHERE id = 'global'`)
	p, err := scanPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultGlobalPolicy(), nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("reading global policy: %w", err)
	}
	return p, nil
}

// GetEffectivePolicy returns the policy for groupName if present, otherwise falling back to Global Default.
// Returns an error on unexpected database errors so callers fail closed.
func (s *Store) GetEffectivePolicy(ctx context.Context, groupName string) (Policy, error) {
	global, err := s.GetGlobalPolicy(ctx)
	if err != nil {
		return Policy{}, err
	}
	g := strings.TrimSpace(groupName)
	if g == "" {
		return global, nil
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+policySelectCols+` FROM policies WHERE LOWER(group_name) = LOWER(?) LIMIT 1`, g)
	p, err := scanPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return global, nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("reading group policy %q: %w", g, err)
	}
	return p, nil
}

// UpsertPolicy validates and stores a global or group policy override.
func (s *Store) UpsertPolicy(ctx context.Context, p Policy, actor string) (Policy, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.GroupName = strings.TrimSpace(p.GroupName)
	if utf8.RuneCountInString(p.GroupName) > 80 {
		return Policy{}, fmt.Errorf("group_name must not exceed 80 characters")
	}
	if strings.EqualFold(p.GroupName, "Ungrouped") {
		return Policy{}, fmt.Errorf("group_name %q is reserved", p.GroupName)
	}
	p.RequireTicketRegex = strings.TrimSpace(p.RequireTicketRegex)
	p.FileTransferMode = strings.TrimSpace(strings.ToLower(p.FileTransferMode))
	if p.FileTransferMode == "" {
		p.FileTransferMode = "both"
	}
	if p.MaxTerminalMinutes == 0 {
		p.MaxTerminalMinutes = 15
	}
	if p.MaxFileTransferMB == 0 {
		p.MaxFileTransferMB = 50
	}

	if p.GroupName == "" {
		p.ID = "global"
		if p.Name == "" {
			p.Name = "Global Default"
		}
	} else {
		// Look up existing policy by case-insensitive group_name to avoid deterministic ID collisions
		// (e.g. "IT Ops" vs "IT-Ops") and ignore untrusted client-supplied IDs targeting other groups.
		var existingID string
		err := s.db.QueryRowContext(ctx, "SELECT id FROM policies WHERE LOWER(group_name) = LOWER(?) LIMIT 1", p.GroupName).Scan(&existingID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Policy{}, fmt.Errorf("checking existing policy: %w", err)
		}
		if existingID != "" && existingID != "global" {
			p.ID = existingID
		} else {
			p.ID = "group-" + protocol.NewUUID()
		}
		if p.Name == "" {
			p.Name = p.GroupName + " Policy"
		}
	}

	if p.ConsentTimeoutSeconds < 10 || p.ConsentTimeoutSeconds > 300 {
		return Policy{}, fmt.Errorf("consent_timeout_seconds must be between 10 and 300")
	}
	if p.MaxSessionMinutes < 5 || p.MaxSessionMinutes > 480 {
		return Policy{}, fmt.Errorf("max_session_minutes must be between 5 and 480")
	}
	if p.MaxTerminalMinutes < 5 || p.MaxTerminalMinutes > 120 {
		return Policy{}, fmt.Errorf("max_terminal_minutes must be between 5 and 120")
	}
	if p.MaxFileTransferMB < 1 || p.MaxFileTransferMB > 500 {
		return Policy{}, fmt.Errorf("max_file_transfer_mb must be between 1 and 500")
	}
	switch p.FileTransferMode {
	case "both", "upload_only", "download_only", "disabled":
	default:
		return Policy{}, fmt.Errorf("file_transfer_mode must be both, upload_only, download_only, or disabled")
	}
	if p.RequireTicketRegex != "" {
		if _, err := regexp.Compile(p.RequireTicketRegex); err != nil {
			return Policy{}, fmt.Errorf("invalid require_ticket_regex: %w", err)
		}
	}

	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO policies (
			id, name, group_name, consent_timeout_seconds, max_session_minutes,
			allow_unattended_system_fallback, allow_remote_uac_control, allow_unattended_user_unlock, require_ticket_regex, require_enrollment_approval,
			allow_terminal, allow_elevated_terminal, max_terminal_minutes,
			file_transfer_mode, max_file_transfer_mb,
			updated_by, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			group_name = excluded.group_name,
			consent_timeout_seconds = excluded.consent_timeout_seconds,
			max_session_minutes = excluded.max_session_minutes,
			allow_unattended_system_fallback = excluded.allow_unattended_system_fallback,
			allow_remote_uac_control = excluded.allow_remote_uac_control,
			allow_unattended_user_unlock = excluded.allow_unattended_user_unlock,
			require_ticket_regex = excluded.require_ticket_regex,
			require_enrollment_approval = excluded.require_enrollment_approval,
			allow_terminal = excluded.allow_terminal,
			allow_elevated_terminal = excluded.allow_elevated_terminal,
			max_terminal_minutes = excluded.max_terminal_minutes,
			file_transfer_mode = excluded.file_transfer_mode,
			max_file_transfer_mb = excluded.max_file_transfer_mb,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		p.ID, p.Name, p.GroupName, p.ConsentTimeoutSeconds, p.MaxSessionMinutes,
		boolToInt(p.AllowUnattendedSystemFallback), boolToInt(p.AllowRemoteUACControl), boolToInt(p.AllowUnattendedUserUnlock), p.RequireTicketRegex, boolToInt(p.RequireEnrollmentApproval),
		boolToInt(p.AllowTerminal), boolToInt(p.AllowElevatedTerminal), p.MaxTerminalMinutes,
		p.FileTransferMode, p.MaxFileTransferMB,
		actor, now,
	)
	if err != nil {
		return Policy{}, fmt.Errorf("saving policy: %w", err)
	}
	p.UpdatedBy = actor
	p.UpdatedAt = now
	return p, nil
}

// DeletePolicy deletes a group policy override (refusing deletion of "global").
func (s *Store) DeletePolicy(ctx context.Context, id string) error {
	if id == "global" {
		return fmt.Errorf("cannot delete the global default policy")
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM policies WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("deleting policy: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func scanPolicy(r rowScanner) (Policy, error) {
	var p Policy
	var sysFallback, allowRemoteUAC, allowUserUnlock, enrollApprove, allowTerm, allowElev int
	err := r.Scan(
		&p.ID, &p.Name, &p.GroupName, &p.ConsentTimeoutSeconds, &p.MaxSessionMinutes,
		&sysFallback, &allowRemoteUAC, &allowUserUnlock, &p.RequireTicketRegex, &enrollApprove,
		&allowTerm, &allowElev, &p.MaxTerminalMinutes,
		&p.FileTransferMode, &p.MaxFileTransferMB,
		&p.UpdatedBy, &p.UpdatedAt,
	)
	if err != nil {
		return Policy{}, err
	}
	p.AllowUnattendedSystemFallback = sysFallback != 0
	p.AllowRemoteUACControl = allowRemoteUAC != 0
	p.AllowUnattendedUserUnlock = allowUserUnlock != 0
	p.RequireEnrollmentApproval = enrollApprove != 0
	p.AllowTerminal = allowTerm != 0
	p.AllowElevatedTerminal = allowElev != 0
	if p.FileTransferMode == "" {
		p.FileTransferMode = "both"
	}
	if p.MaxTerminalMinutes <= 0 {
		p.MaxTerminalMinutes = 15
	}
	if p.MaxFileTransferMB <= 0 {
		p.MaxFileTransferMB = 50
	}
	return p, nil
}

// RecordFileTransfer inserts an immutable audit record of a file upload or download.
func (s *Store) RecordFileTransfer(ctx context.Context, rec FileTransferRecord) (FileTransferRecord, error) {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = "completed"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO file_transfers (
			id, machine_id, hostname, actor_id, actor_role, direction,
			source_path, destination_path, filename, size_bytes, sha256,
			ticket_ref, reason, status, error_message, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.MachineID, rec.Hostname, rec.ActorID, rec.ActorRole, rec.Direction,
		rec.SourcePath, rec.DestinationPath, rec.Filename, rec.SizeBytes, rec.SHA256,
		rec.TicketRef, rec.Reason, rec.Status, rec.ErrorMessage, rec.CreatedAt,
	)
	if err != nil {
		return FileTransferRecord{}, fmt.Errorf("recording file transfer: %w", err)
	}
	return rec, nil
}

// ListMachineFileTransfers returns the most recent file transfer records for a device.
func (s *Store) ListMachineFileTransfers(ctx context.Context, machineID string, limit int) ([]FileTransferRecord, error) {
	if limit <= 0 || limit > 250 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, machine_id, hostname, actor_id, actor_role, direction,
			source_path, destination_path, filename, size_bytes, sha256,
			ticket_ref, reason, status, error_message, created_at
		FROM file_transfers
		WHERE machine_id = ?
		ORDER BY created_at DESC
		LIMIT ?`, machineID, limit)
	if err != nil {
		return nil, fmt.Errorf("listing file transfers: %w", err)
	}
	defer rows.Close()

	out := make([]FileTransferRecord, 0)
	for rows.Next() {
		var r FileTransferRecord
		if err := rows.Scan(
			&r.ID, &r.MachineID, &r.Hostname, &r.ActorID, &r.ActorRole, &r.Direction,
			&r.SourcePath, &r.DestinationPath, &r.Filename, &r.SizeBytes, &r.SHA256,
			&r.TicketRef, &r.Reason, &r.Status, &r.ErrorMessage, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning file transfer: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListActiveUserSessions returns non-expired operator login sessions without exposing cookie HMAC secrets.
func (s *Store) ListActiveUserSessions(ctx context.Context) ([]ActiveUserSession, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, subject, name, role, provider, expires_at, created_at
		FROM user_sessions
		WHERE expires_at > ?
		ORDER BY created_at DESC`, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("listing user_sessions: %w", err)
	}
	defer rows.Close()

	out := make([]ActiveUserSession, 0)
	for rows.Next() {
		var u ActiveUserSession
		if err := rows.Scan(&u.ID, &u.Subject, &u.Name, &u.Role, &u.Provider, &u.ExpiresAt, &u.CreatedAt); err != nil {
			return nil, fmt.Errorf("scanning user_session: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RevokeUserSession deletes an active operator session from SQLite.
func (s *Store) RevokeUserSession(ctx context.Context, sessionID string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM user_sessions WHERE id = ?", sessionID)
	if err != nil {
		return fmt.Errorf("revoking user session: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListTOTPEnrollments lists AD TOTP enrollments without returning secret_b32.
func (s *Store) ListTOTPEnrollments(ctx context.Context) ([]TOTPEnrollmentRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT username, confirmed, created_at
		FROM user_totp
		ORDER BY username ASC`)
	if err != nil {
		return nil, fmt.Errorf("listing user_totp: %w", err)
	}
	defer rows.Close()

	out := make([]TOTPEnrollmentRow, 0)
	for rows.Next() {
		var row TOTPEnrollmentRow
		var conf int
		if err := rows.Scan(&row.Username, &conf, &row.CreatedAt); err != nil {
			return nil, fmt.Errorf("scanning user_totp: %w", err)
		}
		row.Confirmed = conf != 0
		out = append(out, row)
	}
	return out, rows.Err()
}

// ResetUserTOTP removes a user's enrolled TOTP secret and revokes their active sessions
// so they must re-authenticate and re-enroll TOTP on next AD login.
func (s *Store) ResetUserTOTP(ctx context.Context, username string) ([]string, error) {
	norm := strings.ToLower(strings.TrimSpace(username))
	res, err := s.db.ExecContext(ctx, "DELETE FROM user_totp WHERE LOWER(username) = LOWER(?)", norm)
	if err != nil {
		return nil, fmt.Errorf("deleting user_totp: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return nil, sql.ErrNoRows
	}
	var revokedSessionIDs []string
	if rows, qErr := s.db.QueryContext(ctx, "SELECT id FROM user_sessions WHERE LOWER(subject) = LOWER(?)", norm); qErr == nil {
		for rows.Next() {
			var sid string
			if rows.Scan(&sid) == nil && sid != "" {
				revokedSessionIDs = append(revokedSessionIDs, sid)
			}
		}
		_ = rows.Close()
	}
	_, _ = s.db.ExecContext(ctx, "DELETE FROM user_sessions WHERE LOWER(subject) = LOWER(?)", norm)
	return revokedSessionIDs, nil
}

// CountUnusedEnrollmentTokens returns how many active single-use enrollment tokens remain unconsumed.
func (s *Store) CountUnusedEnrollmentTokens(ctx context.Context) int {
	var n int
	_ = s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM enrollment_tokens WHERE used_at IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
		time.Now().UTC(),
	).Scan(&n)
	return n
}

func inspectLatestBackup(backupDir string) (name string, modTime *time.Time, sizeBytes int64) {
	if strings.TrimSpace(backupDir) == "" {
		return "", nil, 0
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return "", nil, 0
	}
	var latestMod time.Time
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "tier2-") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if latestMod.IsZero() || info.ModTime().After(latestMod) {
			latestMod = info.ModTime().UTC()
			name = entry.Name()
			sizeBytes = info.Size()
		}
	}
	if !latestMod.IsZero() {
		t := latestMod
		modTime = &t
	}
	return name, modTime, sizeBytes
}

func inspectDBSize(dbPath string) int64 {
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
		return 0
	}
	info, err := os.Stat(filepath.Clean(dbPath))
	if err != nil {
		return 0
	}
	return info.Size()
}

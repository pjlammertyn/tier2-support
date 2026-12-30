package console

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var (
	// ErrActiveSessionConflict indicates an attended/pending session or cooldown blocks unattended approval.
	ErrActiveSessionConflict = errors.New("active session or cooldown blocks unattended approval")
	// ErrUnattendedNotAuthorized indicates neither predefined policy nor an active approved grant exists.
	ErrUnattendedNotAuthorized = errors.New("unattended access is not authorized for this machine")
	// ErrDifferentUserLoggedIn indicates another user owns the active or locked endpoint session.
	ErrDifferentUserLoggedIn = errors.New("a different user is currently signed in on this endpoint")
)

type grantUnlockEntry struct {
	machineID string
	domain    string
	username  string
	password  []byte
	expiresAt time.Time
}

func (e *grantUnlockEntry) wipe() {
	if e == nil {
		return
	}
	clear(e.password)
	e.password = nil
	e.machineID = ""
	e.domain = ""
	e.username = ""
}

// grantUnlockVault holds optional user unlock credentials strictly in Console RAM for the
// lifetime of an approved maintenance window (never written to SQLite, logs, or endpoints).
type grantUnlockVault struct {
	mu      sync.Mutex
	entries map[string]*grantUnlockEntry
}

func newGrantUnlockVault() *grantUnlockVault {
	return &grantUnlockVault{
		entries: make(map[string]*grantUnlockEntry),
	}
}

func splitWindowsUser(account string) (domain, username string) {
	acct := strings.TrimSpace(account)
	if idx := strings.Index(acct, `\`); idx >= 0 {
		return strings.TrimSpace(acct[:idx]), strings.TrimSpace(acct[idx+1:])
	}
	if idx := strings.Index(acct, "@"); idx > 0 {
		return strings.TrimSpace(acct[idx+1:]), strings.TrimSpace(acct[:idx])
	}
	return "", acct
}

func windowsUsersMatch(a, b string) bool {
	da, ua := splitWindowsUser(a)
	db, ub := splitWindowsUser(b)
	if ua == "" || ub == "" {
		return false
	}
	if !strings.EqualFold(ua, ub) {
		return false
	}
	if da != "" || db != "" {
		return strings.EqualFold(da, db)
	}
	return true
}

func isUserSessionAllowedForGrant(approvedByUser, loggedInUser, sessionState string) bool {
	if strings.TrimSpace(approvedByUser) == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(sessionState), "no_user") || strings.TrimSpace(loggedInUser) == "" {
		return true
	}
	return windowsUsersMatch(approvedByUser, loggedInUser)
}

func (v *grantUnlockVault) Store(grantID, machineID, approvedByUser, password string, expiresAt time.Time) {
	if v == nil || strings.TrimSpace(grantID) == "" || password == "" {
		return
	}
	dom, usr := splitWindowsUser(approvedByUser)
	pwdBytes := []byte(password)

	v.mu.Lock()
	if prev, ok := v.entries[grantID]; ok {
		prev.wipe()
	}
	v.entries[grantID] = &grantUnlockEntry{
		machineID: strings.TrimSpace(machineID),
		domain:    dom,
		username:  usr,
		password:  pwdBytes,
		expiresAt: expiresAt.UTC(),
	}
	v.mu.Unlock()
}

func (v *grantUnlockVault) Get(grantID string, now time.Time) (domain, username string, password []byte, ok bool) {
	if v == nil || strings.TrimSpace(grantID) == "" {
		return "", "", nil, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ent, exists := v.entries[grantID]
	if !exists || ent == nil || len(ent.password) == 0 {
		return "", "", nil, false
	}
	if !now.UTC().Before(ent.expiresAt) {
		ent.wipe()
		delete(v.entries, grantID)
		return "", "", nil, false
	}
	pwdCopy := make([]byte, len(ent.password))
	copy(pwdCopy, ent.password)
	return ent.domain, ent.username, pwdCopy, true
}

func (v *grantUnlockVault) Has(grantID string, now time.Time) bool {
	if v == nil || strings.TrimSpace(grantID) == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ent, exists := v.entries[grantID]
	if !exists || ent == nil || len(ent.password) == 0 {
		return false
	}
	if !now.UTC().Before(ent.expiresAt) {
		ent.wipe()
		delete(v.entries, grantID)
		return false
	}
	return true
}

func (v *grantUnlockVault) Clear(grantID string) {
	if v == nil || strings.TrimSpace(grantID) == "" {
		return
	}
	v.mu.Lock()
	if ent, ok := v.entries[grantID]; ok {
		ent.wipe()
		delete(v.entries, grantID)
	}
	v.mu.Unlock()
}

func (v *grantUnlockVault) ClearForMachine(machineID string) {
	if v == nil || strings.TrimSpace(machineID) == "" {
		return
	}
	v.mu.Lock()
	for id, ent := range v.entries {
		if ent != nil && ent.machineID == machineID {
			ent.wipe()
			delete(v.entries, id)
		}
	}
	v.mu.Unlock()
}

func (v *grantUnlockVault) ClearAll() {
	if v == nil {
		return
	}
	v.mu.Lock()
	for id, ent := range v.entries {
		ent.wipe()
		delete(v.entries, id)
	}
	v.mu.Unlock()
}

func (v *grantUnlockVault) SweepExpired(now time.Time) {
	if v == nil {
		return
	}
	nowUTC := now.UTC()
	v.mu.Lock()
	for id, ent := range v.entries {
		if ent == nil || len(ent.password) == 0 || !nowUTC.Before(ent.expiresAt) {
			ent.wipe()
			delete(v.entries, id)
		}
	}
	v.mu.Unlock()
}

// UnattendedDashboardData aggregates predefined clients, maintenance window grants, sessions, and audit rows.
type UnattendedDashboardData struct {
	PredefinedMachines []Machine         `json:"predefined_machines"`
	Grants             []UnattendedGrant `json:"grants"`
	UnattendedSessions []Session         `json:"unattended_sessions"`
	AuditLogs          []AuditLogEntry   `json:"audit_logs"`
}

// UnattendedManager enforces unattended policy, maintenance-window lifecycle, and anti-self-approval controls.
type UnattendedManager struct {
	cfg        config.UnattendedConfig
	store      *Store
	hub        *Hub
	relay      *Relay
	unlocks    *grantUnlockVault
	machineMus sync.Map
}

func (m *UnattendedManager) lockMachine(machineID string) func() {
	if m == nil || machineID == "" {
		return func() {}
	}
	actual, _ := m.machineMus.LoadOrStore(machineID, &sync.Mutex{})
	mu := actual.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// NewUnattendedManager constructs an UnattendedManager.
func NewUnattendedManager(cfg config.UnattendedConfig, store *Store, hub *Hub, relay *Relay) *UnattendedManager {
	return &UnattendedManager{
		cfg:     cfg,
		store:   store,
		hub:     hub,
		relay:   relay,
		unlocks: newGrantUnlockVault(),
	}
}

// StoreUnlockCredential saves an optional end-user unlock password in Console RAM until expiresAt.
func (m *UnattendedManager) StoreUnlockCredential(grantID, machineID, approvedByUser, password string, expiresAt time.Time) {
	m.unlocks.Store(grantID, machineID, approvedByUser, password, expiresAt)
}

// GetUnlockCredential retrieves a copied unexpired unlock credential from Console RAM; caller must clear(password).
func (m *UnattendedManager) GetUnlockCredential(grantID string) (domain, username string, password []byte, ok bool) {
	return m.unlocks.Get(grantID, time.Now().UTC())
}

// HasUnlockCredential reports whether a valid RAM-only unlock credential is cached for grantID.
func (m *UnattendedManager) HasUnlockCredential(grantID string) bool {
	return m.unlocks.Has(grantID, time.Now().UTC())
}

// ClearUnlockCredential scrubs any cached unlock credential for grantID from Console RAM.
func (m *UnattendedManager) ClearUnlockCredential(grantID string) {
	m.unlocks.Clear(grantID)
}

// ClearUnlockCredentialsForMachine scrubs all cached unlock credentials tied to machineID from Console RAM.
func (m *UnattendedManager) ClearUnlockCredentialsForMachine(machineID string) {
	m.unlocks.ClearForMachine(machineID)
}

// ClearAllUnlockCredentials scrubs all cached unlock credentials from Console RAM.
func (m *UnattendedManager) ClearAllUnlockCredentials() {
	m.unlocks.ClearAll()
}

// UpdatePredefinedPolicy configures admin-predefined unattended access for machineID.
func (m *UnattendedManager) UpdatePredefinedPolicy(ctx context.Context, machineID string, predefined bool, justification string, actor *Identity) (Machine, error) {
	justification = strings.TrimSpace(justification)
	if predefined && justification == "" {
		return Machine{}, fmt.Errorf("justification is required when enabling predefined unattended support")
	}

	var configuredAt any
	configuredBy := ""
	if predefined {
		configuredAt = time.Now().UTC()
		configuredBy = actor.Subject
	}

	res, err := m.store.db.ExecContext(ctx, `
		UPDATE machines
		SET unattended_predefined = ?,
			unattended_configured_by = ?,
			unattended_configured_at = ?,
			unattended_justification = ?
		WHERE id = ?`,
		boolToInt(predefined), configuredBy, configuredAt, justification, machineID,
	)
	if err != nil {
		return Machine{}, fmt.Errorf("updating unattended policy: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return Machine{}, sql.ErrNoRows
	}

	_, _ = m.store.AppendAudit(ctx, actor.Subject, actor.Role, "UNATTENDED_POLICY_UPDATED", machineID, "", map[string]any{
		"unattended_predefined": predefined,
		"justification":         justification,
	})

	machine, err := m.store.GetMachine(ctx, machineID)
	if err != nil {
		return Machine{}, err
	}
	machine.Connected = m.hub.IsConnected(machineID)
	m.hub.BroadcastUI("UNATTENDED_POLICY_UPDATED", machine)
	m.hub.BroadcastUI("MACHINE_UPDATED", machine)
	return machine, nil
}

// RequestMaintenanceWindow validates anti-self-approval Gate 1 and sends REQUEST_UNATTENDED_APPROVAL to the endpoint.
func (m *UnattendedManager) RequestMaintenanceWindow(ctx context.Context, machineID, ticketRef, reason string, proposedStart, proposedEnd time.Time, actor *Identity) (UnattendedGrant, error) {
	unlock := m.lockMachine(machineID)
	defer unlock()

	ticketRef = strings.TrimSpace(ticketRef)
	reason = strings.TrimSpace(reason)
	if m.cfg.RequireTicketRef && ticketRef == "" {
		return UnattendedGrant{}, fmt.Errorf("ticket_ref is required")
	}
	proposedStart = proposedStart.UTC()
	proposedEnd = proposedEnd.UTC()
	if !proposedEnd.After(proposedStart) {
		return UnattendedGrant{}, fmt.Errorf("proposed_end must be after proposed_start")
	}
	maxDur := time.Duration(m.cfg.MaxUserWindowHours) * time.Hour
	if proposedEnd.Sub(proposedStart) > maxDur {
		return UnattendedGrant{}, fmt.Errorf("proposed window exceeds max_user_window_hours (%d)", m.cfg.MaxUserWindowHours)
	}

	machine, err := m.store.GetMachine(ctx, machineID)
	if err != nil {
		return UnattendedGrant{}, err
	}
	if machine.ApprovalStatus != "approved" {
		return UnattendedGrant{}, fmt.Errorf("endpoint is not approved")
	}
	if !m.hub.IsConnected(machineID) {
		return UnattendedGrant{}, fmt.Errorf("endpoint is offline")
	}

	pol, err := m.store.GetEffectivePolicy(ctx, machine.GroupName)
	if err != nil {
		return UnattendedGrant{}, fmt.Errorf("loading effective policy: %w", err)
	}
	if pat := strings.TrimSpace(pol.RequireTicketRegex); pat != "" {
		re, reErr := regexp.Compile(pat)
		if reErr != nil {
			return UnattendedGrant{}, fmt.Errorf("invalid policy ticket regex: %w", reErr)
		}
		if !re.MatchString(ticketRef) {
			return UnattendedGrant{}, fmt.Errorf("ticket_ref does not match required policy format")
		}
	}

	// Anti-Self-Approval Gate 1 + insert inside a single transaction.
	grantID := protocol.NewUUID()
	now := time.Now().UTC()
	tx, err := m.store.db.BeginTx(ctx, nil)
	if err != nil {
		return UnattendedGrant{}, fmt.Errorf("starting transaction: %w", err)
	}
	if err := m.checkNoActiveSessionOrCooldownTx(ctx, tx, machineID); err != nil {
		_ = tx.Rollback()
		return UnattendedGrant{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO unattended_grants (
			id, machine_id, requested_by_id, requested_by_name, ticket_ref, reason,
			proposed_start, proposed_end, status, requested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_user_approval', ?)`,
		grantID, machineID, actor.Subject, actor.Name, ticketRef, reason,
		proposedStart, proposedEnd, now,
	)
	if err != nil {
		_ = tx.Rollback()
		return UnattendedGrant{}, fmt.Errorf("creating unattended grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return UnattendedGrant{}, fmt.Errorf("committing unattended grant: %w", err)
	}

	cmd := protocol.RequestUnattendedApprovalCommand{
		GrantID:         grantID,
		TechnicianName:  actor.Name,
		TicketRef:       ticketRef,
		Reason:          reason,
		ProposedStart:   proposedStart,
		ProposedEnd:     proposedEnd,
		MaxWindowHours:  m.cfg.MaxUserWindowHours,
		TimeoutSeconds:  m.cfg.ApprovalTimeoutSeconds,
		AllowUserUnlock: pol.AllowUnattendedUserUnlock,
	}
	if err := m.hub.SendCommand(machineID, protocol.MsgRequestUnattendedApproval, grantID, cmd); err != nil {
		_, _ = m.store.db.ExecContext(ctx, "DELETE FROM unattended_grants WHERE id = ?", grantID)
		return UnattendedGrant{}, fmt.Errorf("dispatching approval prompt: %w", err)
	}

	_, _ = m.store.AppendAudit(ctx, actor.Subject, actor.Role, "UNATTENDED_GRANT_REQUESTED", machineID, ticketRef, map[string]any{
		"grant_id":       grantID,
		"proposed_start": proposedStart.Format(time.RFC3339),
		"proposed_end":   proposedEnd.Format(time.RFC3339),
		"reason":         reason,
	})

	grant, err := m.GetGrant(ctx, grantID)
	if err == nil {
		m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", grant)
	}
	return grant, err
}

func (m *UnattendedManager) checkNoActiveSessionOrCooldownTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, machineID string) error {
	var activeCount int
	err := q.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sessions
		WHERE machine_id = ? AND status IN ('requested', 'awaiting_consent', 'active')`,
		machineID).Scan(&activeCount)
	if err != nil {
		return fmt.Errorf("checking active sessions: %w", err)
	}
	if activeCount > 0 {
		return ErrActiveSessionConflict
	}
	if m.relay != nil && m.relay.HasActiveMachineRoute(machineID) {
		return ErrActiveSessionConflict
	}

	if m.cfg.PostSessionCooldownSeconds > 0 {
		cooldownCutoff := time.Now().UTC().Add(-time.Duration(m.cfg.PostSessionCooldownSeconds) * time.Second)
		var recentCount int
		err = q.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM sessions
			WHERE machine_id = ? AND ended_at IS NOT NULL AND ended_at > ?`,
			machineID, cooldownCutoff).Scan(&recentCount)
		if err != nil {
			return fmt.Errorf("checking post-session cooldown: %w", err)
		}
		if recentCount > 0 {
			return ErrActiveSessionConflict
		}
	}
	return nil
}

// HandleApprovalResult validates Gate 2 overlap and window bounds when UNATTENDED_APPROVAL_RESULT arrives.
func (m *UnattendedManager) HandleApprovalResult(ctx context.Context, machineID string, ev protocol.UnattendedApprovalResultEvent) error {
	unlock := m.lockMachine(machineID)
	defer unlock()
	defer func() {
		ev.UnlockPassword = ""
	}()
	grant, err := m.GetGrant(ctx, ev.GrantID)
	if err != nil {
		return err
	}
	if grant.MachineID != machineID || grant.Status != "pending_user_approval" {
		return nil
	}

	now := time.Now().UTC()
	if !ev.Granted || strings.TrimSpace(ev.ApprovedByUser) == "" {
		reason := ev.Reason
		if ev.Granted && strings.TrimSpace(ev.ApprovedByUser) == "" {
			reason = "missing_approving_user"
		}
		res, err := m.store.db.ExecContext(ctx, `
			UPDATE unattended_grants
			SET status = 'denied', approved_by_user = ?, responded_at = ?, revoke_reason = ?
			WHERE id = ? AND status = 'pending_user_approval'`,
			ev.ApprovedByUser, now, reason, ev.GrantID,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		_, _ = m.store.AppendAudit(ctx, defaultString(ev.ApprovedByUser, "endpoint-user"), "endpoint", "UNATTENDED_GRANT_DENIED", machineID, grant.TicketRef, map[string]any{
			"grant_id": ev.GrantID,
			"reason":   reason,
		})
		if updated, err := m.GetGrant(ctx, ev.GrantID); err == nil {
			m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
		}
		if ev.Granted {
			return fmt.Errorf("approved_by_user is required")
		}
		return nil
	}

	// Anti-Self-Approval Gate 2 + status transition inside a single transaction.
	tx, err := m.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	windowStart := grant.RequestedAt.UTC().Add(-time.Duration(m.cfg.PostSessionCooldownSeconds) * time.Second)
	var overlapCount int
	err = tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sessions
		WHERE machine_id = ?
			AND (
				status IN ('requested', 'awaiting_consent', 'active')
				OR started_at >= ?
				OR (ended_at IS NOT NULL AND ended_at >= ?)
			)`,
		machineID, windowStart, windowStart).Scan(&overlapCount)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("verifying session overlap: %w", err)
	}
	if overlapCount > 0 || (m.relay != nil && m.relay.HasActiveMachineRoute(machineID)) {
		res, _ := tx.ExecContext(ctx, `
			UPDATE unattended_grants
			SET status = 'blocked_conflict', responded_at = ?, revoke_reason = 'self_approval_overlap_detected'
			WHERE id = ? AND status = 'pending_user_approval'`,
			now, ev.GrantID,
		)
		_ = tx.Commit()
		if res != nil {
			if n, _ := res.RowsAffected(); n != 1 {
				return nil
			}
		}
		_, _ = m.store.AppendAudit(ctx, grant.RequestedByID, "system", "UNATTENDED_SELF_APPROVAL_BLOCKED", machineID, grant.TicketRef, map[string]any{
			"grant_id":         ev.GrantID,
			"approved_by_user": ev.ApprovedByUser,
			"reason":           "overlapping_session_detected",
		})
		if updated, err := m.GetGrant(ctx, ev.GrantID); err == nil {
			m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
		}
		return ErrActiveSessionConflict
	}

	appStart := grant.ProposedStart
	appEnd := grant.ProposedEnd
	if ev.ApprovedStart != nil {
		appStart = ev.ApprovedStart.UTC()
	}
	if ev.ApprovedEnd != nil {
		appEnd = ev.ApprovedEnd.UTC()
	}

	maxDur := time.Duration(m.cfg.MaxUserWindowHours) * time.Hour
	if !appEnd.After(appStart) || appEnd.Sub(appStart) > maxDur {
		res, _ := tx.ExecContext(ctx, `
			UPDATE unattended_grants
			SET status = 'denied', responded_at = ?, revoke_reason = 'invalid_window_bounds'
			WHERE id = ? AND status = 'pending_user_approval'`,
			now, ev.GrantID,
		)
		_ = tx.Commit()
		if res != nil {
			if n, _ := res.RowsAffected(); n != 1 {
				return nil
			}
		}
		_, _ = m.store.AppendAudit(ctx, "system", "system", "UNATTENDED_GRANT_DENIED", machineID, grant.TicketRef, map[string]any{
			"grant_id": ev.GrantID,
			"reason":   "invalid_window_bounds",
		})
		if updated, err := m.GetGrant(ctx, ev.GrantID); err == nil {
			m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
		}
		return fmt.Errorf("approved window bounds violate policy")
	}

	userAdjusted := ev.UserAdjusted || !appStart.Equal(grant.ProposedStart) || !appEnd.Equal(grant.ProposedEnd)
	res, err := tx.ExecContext(ctx, `
		UPDATE unattended_grants
		SET status = 'approved',
			approved_start = ?,
			approved_end = ?,
			user_adjusted = ?,
			approved_by_user = ?,
			responded_at = ?
		WHERE id = ? AND status = 'pending_user_approval'`,
		appStart, appEnd, boolToInt(userAdjusted), ev.ApprovedByUser, now, ev.GrantID,
	)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("persisting approved unattended grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}

	unlockStored := false
	if ev.UnlockPassword != "" {
		if machine, mErr := m.store.GetMachine(ctx, machineID); mErr == nil {
			if pol, pErr := m.store.GetEffectivePolicy(ctx, machine.GroupName); pErr == nil && pol.AllowUnattendedUserUnlock {
				m.StoreUnlockCredential(ev.GrantID, machineID, ev.ApprovedByUser, ev.UnlockPassword, appEnd)
				unlockStored = true
			}
		}
		ev.UnlockPassword = ""
	}

	_, _ = m.store.AppendAudit(ctx, defaultString(ev.ApprovedByUser, "endpoint-user"), "endpoint", "UNATTENDED_GRANT_APPROVED", machineID, grant.TicketRef, map[string]any{
		"grant_id":                ev.GrantID,
		"proposed_start":          grant.ProposedStart.Format(time.RFC3339),
		"proposed_end":            grant.ProposedEnd.Format(time.RFC3339),
		"approved_start":          appStart.Format(time.RFC3339),
		"approved_end":            appEnd.Format(time.RFC3339),
		"user_adjusted":           userAdjusted,
		"approved_by_user":        ev.ApprovedByUser,
		"unlock_credential_stored": unlockStored,
	})
	if updated, err := m.GetGrant(ctx, ev.GrantID); err == nil {
		m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
	}
	return nil
}

// BlockPendingGrantsOnAttendedStart cancels any open unattended approval prompt when an attended session starts.
func (m *UnattendedManager) BlockPendingGrantsOnAttendedStart(ctx context.Context, machineID string) {
	unlock := m.lockMachine(machineID)
	defer unlock()

	rows, err := m.store.db.QueryContext(ctx, `
		SELECT id, ticket_ref FROM unattended_grants
		WHERE machine_id = ? AND status = 'pending_user_approval'`, machineID)
	if err != nil {
		return
	}
	type pending struct {
		id, ticketRef string
	}
	var items []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.ticketRef); err == nil {
			items = append(items, p)
		}
	}
	_ = rows.Close()

	now := time.Now().UTC()
	for _, p := range items {
		res, err := m.store.db.ExecContext(ctx, `
			UPDATE unattended_grants
			SET status = 'blocked_conflict', responded_at = ?, revoke_reason = 'attended_session_started'
			WHERE id = ? AND status = 'pending_user_approval'`, now, p.id)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		_ = m.hub.SendCommand(machineID, protocol.MsgCancelUnattendedApproval, p.id, protocol.CancelUnattendedApprovalCommand{
			GrantID: p.id,
			Reason:  "attended_session_started",
		})
		_, _ = m.store.AppendAudit(ctx, "system", "system", "UNATTENDED_SELF_APPROVAL_BLOCKED", machineID, p.ticketRef, map[string]any{
			"grant_id": p.id,
			"reason":   "attended_session_started",
		})
		if updated, err := m.GetGrant(ctx, p.id); err == nil {
			m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
		}
	}
}

// AuthorizeUnattendedStart verifies predefined policy or an active approved maintenance window grant,
// enforces the approving-user session guard, and returns the effective grant ID, grant source,
// approving user, and clamped expiresAt.
func (m *UnattendedManager) AuthorizeUnattendedStart(ctx context.Context, machine Machine, defaultExpires time.Time) (grantID, grantSource, approvedByUser string, clampedExpires time.Time, err error) {
	now := time.Now().UTC()
	if machine.UnattendedPredefined {
		return "", "predefined", "", defaultExpires, nil
	}

	var id, approver, ticketRef string
	var appStart, appEnd time.Time
	err = m.store.db.QueryRowContext(ctx, `
		SELECT id, approved_start, approved_end, approved_by_user, ticket_ref
		FROM unattended_grants
		WHERE machine_id = ? AND status = 'approved'
			AND approved_start <= ? AND approved_end > ?
		ORDER BY approved_end DESC LIMIT 1`,
		machine.ID, now, now,
	).Scan(&id, &appStart, &appEnd, &approver, &ticketRef)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", "", time.Time{}, ErrUnattendedNotAuthorized
		}
		return "", "", "", time.Time{}, err
	}

	if !isUserSessionAllowedForGrant(approver, machine.LoggedInUser, machine.SessionState) {
		_, _ = m.store.AppendAudit(ctx, "system", "system", "UNATTENDED_SESSION_BLOCKED_USER_MISMATCH", machine.ID, ticketRef, map[string]any{
			"grant_id":         id,
			"approved_by_user": approver,
			"logged_in_user":   machine.LoggedInUser,
			"session_state":    machine.SessionState,
		})
		return "", "", "", time.Time{}, ErrDifferentUserLoggedIn
	}

	clamped := defaultExpires
	if appEnd.Before(clamped) {
		clamped = appEnd.UTC()
	}
	return id, "maintenance_window", approver, clamped, nil
}

// RevokeGrant cancels a pending or active maintenance window grant and terminates any linked unattended session.
func (m *UnattendedManager) RevokeGrant(ctx context.Context, grantID, reason string, actor *Identity) (UnattendedGrant, error) {
	grant, err := m.GetGrant(ctx, grantID)
	if err != nil {
		return UnattendedGrant{}, err
	}
	if actor.Role != RoleAdmin && grant.RequestedByID != actor.Subject {
		return UnattendedGrant{}, ErrAccessDenied
	}
	if grant.Status != "pending_user_approval" && grant.Status != "approved" {
		return grant, nil
	}
	unlock := m.lockMachine(grant.MachineID)
	defer unlock()

	now := time.Now().UTC()
	res, err := m.store.db.ExecContext(ctx, `
		UPDATE unattended_grants
		SET status = 'revoked', revoked_by = ?, revoked_at = ?, revoke_reason = ?
		WHERE id = ? AND status IN ('pending_user_approval', 'approved')`,
		actor.Subject, now, strings.TrimSpace(reason), grantID,
	)
	if err != nil {
		return UnattendedGrant{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return m.GetGrant(ctx, grantID)
	}
	m.ClearUnlockCredential(grantID)

	if grant.Status == "pending_user_approval" {
		_ = m.hub.SendCommand(grant.MachineID, protocol.MsgCancelUnattendedApproval, grantID, protocol.CancelUnattendedApprovalCommand{
			GrantID: grantID,
			Reason:  "grant_revoked",
		})
	}

	// Terminate any active unattended sessions tied to this grant.
	rows, err := m.store.db.QueryContext(ctx, `
		SELECT id FROM sessions
		WHERE unattended_grant_id = ? AND status IN ('requested', 'awaiting_consent', 'active')`, grantID)
	if err == nil {
		var sessionIDs []string
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err == nil {
				sessionIDs = append(sessionIDs, sid)
			}
		}
		_ = rows.Close()
		for _, sid := range sessionIDs {
			_ = m.hub.SendCommand(grant.MachineID, protocol.MsgStopSession, "", protocol.StopSessionCommand{
				SessionID: sid,
				Reason:    "grant_revoked",
			})
			m.hub.finalizeSession(ctx, sid, "grant_revoked")
		}
	}

	_, _ = m.store.AppendAudit(ctx, actor.Subject, actor.Role, "UNATTENDED_GRANT_REVOKED", grant.MachineID, grant.TicketRef, map[string]any{
		"grant_id": grantID,
		"reason":   strings.TrimSpace(reason),
	})

	updated, err := m.GetGrant(ctx, grantID)
	if err == nil {
		m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
	}
	return updated, err
}

// RevokeGrantForStoppedSession marks an approved maintenance window grant as revoked when its
// active/approved unattended session is explicitly stopped by the endpoint user or console operator.
func (m *UnattendedManager) RevokeGrantForStoppedSession(ctx context.Context, grantID, actorID, actorRole, reason string) {
	if strings.TrimSpace(grantID) == "" {
		return
	}
	grant, err := m.GetGrant(ctx, grantID)
	if err != nil || grant.Status != "approved" {
		return
	}
	now := time.Now().UTC()
	res, err := m.store.db.ExecContext(ctx, `
		UPDATE unattended_grants
		SET status = 'revoked', revoked_by = ?, revoked_at = ?, revoke_reason = ?
		WHERE id = ? AND status = 'approved'`,
		actorID, now, strings.TrimSpace(reason), grantID,
	)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return
	}
	m.ClearUnlockCredential(grantID)
	_, _ = m.store.AppendAudit(ctx, actorID, actorRole, "UNATTENDED_GRANT_REVOKED", grant.MachineID, grant.TicketRef, map[string]any{
		"grant_id": grantID,
		"reason":   strings.TrimSpace(reason),
	})
	if updated, err := m.GetGrant(ctx, grantID); err == nil {
		m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
	}
}

// ReapExpired expires stale pending/approved grants and terminates sessions whose expires_at has passed.
func (m *UnattendedManager) ReapExpired(ctx context.Context) {
	now := time.Now().UTC()
	m.unlocks.SweepExpired(now)

	// 1. Expire approved grants whose approved_end has elapsed.
	rows, err := m.store.db.QueryContext(ctx, `
		SELECT id, machine_id, ticket_ref FROM unattended_grants
		WHERE status = 'approved' AND approved_end <= ?`, now)
	if err == nil {
		type expGrant struct {
			id, machineID, ticketRef string
		}
		var expired []expGrant
		for rows.Next() {
			var g expGrant
			if err := rows.Scan(&g.id, &g.machineID, &g.ticketRef); err == nil {
				expired = append(expired, g)
			}
		}
		_ = rows.Close()
		for _, g := range expired {
			unlock := m.lockMachine(g.machineID)
			res, err := m.store.db.ExecContext(ctx, "UPDATE unattended_grants SET status = 'expired' WHERE id = ? AND status = 'approved'", g.id)
			unlock()
			if err != nil {
				continue
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			m.ClearUnlockCredential(g.id)
			_, _ = m.store.AppendAudit(ctx, "system", "system", "UNATTENDED_GRANT_EXPIRED", g.machineID, g.ticketRef, map[string]string{
				"grant_id": g.id,
			})
			if updated, err := m.GetGrant(ctx, g.id); err == nil {
				m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
			}
		}
	}

	// 2. Expire timed-out pending_user_approval grants.
	pendingCutoff := now.Add(-time.Duration(m.cfg.ApprovalTimeoutSeconds+15) * time.Second)
	pRows, err := m.store.db.QueryContext(ctx, `
		SELECT id, machine_id, ticket_ref FROM unattended_grants
		WHERE status = 'pending_user_approval' AND requested_at <= ?`, pendingCutoff)
	if err == nil {
		var ids [][3]string
		for pRows.Next() {
			var id, mid, tref string
			if err := pRows.Scan(&id, &mid, &tref); err == nil {
				ids = append(ids, [3]string{id, mid, tref})
			}
		}
		_ = pRows.Close()
		for _, item := range ids {
			unlock := m.lockMachine(item[1])
			res, err := m.store.db.ExecContext(ctx, "UPDATE unattended_grants SET status = 'expired', responded_at = ? WHERE id = ? AND status = 'pending_user_approval'", now, item[0])
			unlock()
			if err != nil {
				continue
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			_, _ = m.store.AppendAudit(ctx, "system", "system", "UNATTENDED_GRANT_EXPIRED", item[1], item[2], map[string]string{
				"grant_id": item[0],
				"reason":   "approval_timeout",
			})
			if updated, err := m.GetGrant(ctx, item[0]); err == nil {
				m.hub.BroadcastUI("UNATTENDED_GRANT_UPDATED", updated)
			}
		}
	}

	// 3. Terminate any active/awaiting sessions past expires_at (including window_expired).
	sRows, err := m.store.db.QueryContext(ctx, `
		SELECT id, machine_id, COALESCE(unattended_grant_id, '')
		FROM sessions
		WHERE status IN ('requested', 'awaiting_consent', 'active') AND expires_at <= ?`, now)
	if err == nil {
		var sessList [][3]string
		for sRows.Next() {
			var sid, mid, gid string
			if err := sRows.Scan(&sid, &mid, &gid); err == nil {
				sessList = append(sessList, [3]string{sid, mid, gid})
			}
		}
		_ = sRows.Close()
		for _, item := range sessList {
			reason := "session_expired"
			if item[2] != "" {
				reason = "window_expired"
			}
			_ = m.hub.SendCommand(item[1], protocol.MsgStopSession, "", protocol.StopSessionCommand{
				SessionID: item[0],
				Reason:    reason,
			})
			m.hub.finalizeSession(ctx, item[0], reason)
		}
	}
}

// StartExpiryReaper runs ReapExpired on a 5-second background ticker until ctx is cancelled.
func (m *UnattendedManager) StartExpiryReaper(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				m.ReapExpired(rCtx)
				cancel()
			}
		}
	}()
}

// GetGrant fetches a single unattended_grants row joined with machine hostname.
func (m *UnattendedManager) GetGrant(ctx context.Context, grantID string) (UnattendedGrant, error) {
	row := m.store.db.QueryRowContext(ctx, `
		SELECT g.id, g.machine_id, COALESCE(m.hostname, ''), g.requested_by_id, g.requested_by_name,
			g.ticket_ref, g.reason, g.proposed_start, g.proposed_end, g.approved_start, g.approved_end,
			g.user_adjusted, g.approved_by_user, g.status, COALESCE(g.revoked_by, ''), g.revoked_at,
			COALESCE(g.revoke_reason, ''), g.requested_at, g.responded_at
		FROM unattended_grants g
		LEFT JOIN machines m ON m.id = g.machine_id
		WHERE g.id = ?`, grantID)
	g, err := scanUnattendedGrant(row)
	if err != nil {
		return UnattendedGrant{}, err
	}
	if g.Status == "approved" {
		g.HasUnlockCredential = m.HasUnlockCredential(g.ID)
	}
	return g, nil
}

// ListGrants returns maintenance window grants ordered newest first.
func (m *UnattendedManager) ListGrants(ctx context.Context) ([]UnattendedGrant, error) {
	rows, err := m.store.db.QueryContext(ctx, `
		SELECT g.id, g.machine_id, COALESCE(m.hostname, ''), g.requested_by_id, g.requested_by_name,
			g.ticket_ref, g.reason, g.proposed_start, g.proposed_end, g.approved_start, g.approved_end,
			g.user_adjusted, g.approved_by_user, g.status, COALESCE(g.revoked_by, ''), g.revoked_at,
			COALESCE(g.revoke_reason, ''), g.requested_at, g.responded_at
		FROM unattended_grants g
		LEFT JOIN machines m ON m.id = g.machine_id
		ORDER BY g.requested_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]UnattendedGrant, 0)
	for rows.Next() {
		g, err := scanUnattendedGrant(rows)
		if err != nil {
			return nil, err
		}
		if g.Status == "approved" {
			g.HasUnlockCredential = m.HasUnlockCredential(g.ID)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetDashboardData builds the full payload for GET /api/unattended/dashboard.
func (m *UnattendedManager) GetDashboardData(ctx context.Context) (UnattendedDashboardData, error) {
	machines, err := m.store.ListMachines(ctx)
	if err != nil {
		return UnattendedDashboardData{}, err
	}
	predefined := make([]Machine, 0)
	for _, mc := range machines {
		if mc.UnattendedPredefined {
			mc.Connected = m.hub.IsConnected(mc.ID)
			predefined = append(predefined, mc)
		}
	}

	grants, err := m.ListGrants(ctx)
	if err != nil {
		return UnattendedDashboardData{}, err
	}

	sRows, err := m.store.db.QueryContext(ctx, `
		SELECT s.id, s.machine_id, COALESCE(m.hostname, ''), s.technician_id, s.technician_name,
			s.auth_provider, s.ticket_ref, COALESCE(s.reason, ''), s.session_mode, COALESCE(s.unattended_grant_id, ''),
			s.consent_status, s.status, s.started_at, s.expires_at, s.ended_at, COALESCE(s.end_reason, '')
		FROM sessions s
		LEFT JOIN machines m ON m.id = s.machine_id
		WHERE s.session_mode = 'unattended'
		ORDER BY s.started_at DESC LIMIT 100`)
	if err != nil {
		return UnattendedDashboardData{}, err
	}
	defer sRows.Close()

	sessions := make([]Session, 0)
	for sRows.Next() {
		var s Session
		var endedAt sql.NullTime
		if err := sRows.Scan(&s.ID, &s.MachineID, &s.Hostname, &s.TechnicianID, &s.TechnicianName,
			&s.AuthProvider, &s.TicketRef, &s.Reason, &s.SessionMode, &s.UnattendedGrantID,
			&s.ConsentStatus, &s.Status, &s.StartedAt, &s.ExpiresAt, &endedAt, &s.EndReason); err != nil {
			return UnattendedDashboardData{}, err
		}
		if endedAt.Valid {
			t := endedAt.Time.UTC()
			s.EndedAt = &t
		}
		if s.Status == "active" || s.Status == "requested" || s.Status == "awaiting_consent" {
			s.ViewerPath = "/viewer/" + s.ID + "/"
		}
		sessions = append(sessions, s)
	}
	if err := sRows.Err(); err != nil {
		return UnattendedDashboardData{}, err
	}

	logs, err := m.store.ListAuditLogs(ctx, 200, true, "")
	if err != nil {
		return UnattendedDashboardData{}, err
	}

	return UnattendedDashboardData{
		PredefinedMachines: predefined,
		Grants:             grants,
		UnattendedSessions: sessions,
		AuditLogs:          logs,
	}, nil
}

func scanUnattendedGrant(r rowScanner) (UnattendedGrant, error) {
	var g UnattendedGrant
	var appStart, appEnd, revokedAt, respondedAt sql.NullTime
	var userAdj int
	err := r.Scan(
		&g.ID, &g.MachineID, &g.Hostname, &g.RequestedByID, &g.RequestedByName,
		&g.TicketRef, &g.Reason, &g.ProposedStart, &g.ProposedEnd, &appStart, &appEnd,
		&userAdj, &g.ApprovedByUser, &g.Status, &g.RevokedBy, &revokedAt,
		&g.RevokeReason, &g.RequestedAt, &respondedAt,
	)
	if err != nil {
		return UnattendedGrant{}, err
	}
	g.UserAdjusted = userAdj != 0
	if appStart.Valid {
		t := appStart.Time.UTC()
		g.ApprovedStart = &t
	}
	if appEnd.Valid {
		t := appEnd.Time.UTC()
		g.ApprovedEnd = &t
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		g.RevokedAt = &t
	}
	if respondedAt.Valid {
		t := respondedAt.Time.UTC()
		g.RespondedAt = &t
	}
	return g, nil
}

package console

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// DailySessionStat summarizes attended and unattended sessions on a UTC calendar day (YYYY-MM-DD).
type DailySessionStat struct {
	Date       string `json:"date"`
	Attended   int    `json:"attended"`
	Unattended int    `json:"unattended"`
	Total      int    `json:"total"`
}

// DistributionBucket represents a labeled count slice for overview breakdown charts.
type DistributionBucket struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// DashboardStats holds fleet-wide KPIs, daily time series, distributions, and recent sessions for Overview.
type DashboardStats struct {
	Days                     int                  `json:"days"`
	TotalDevices             int                  `json:"total_devices"`
	OnlineDevices            int                  `json:"online_devices"`
	OfflineDevices           int                  `json:"offline_devices"`
	PredefinedUnattended     int                  `json:"predefined_unattended"`
	IntegrityViolations      int                  `json:"integrity_violations"`
	ActiveSessions           int                  `json:"active_sessions"`
	SessionsInRange          int                  `json:"sessions_in_range"`
	SessionsToday            int                  `json:"sessions_today"`
	SessionsYesterday        int                  `json:"sessions_yesterday"`
	ActiveGrants             int                  `json:"active_grants"`
	PendingGrants            int                  `json:"pending_grants"`
	Alarms24h                int                  `json:"alarms_24h"`
	UniqueTechniciansInRange int                  `json:"unique_technicians_in_range"`
	ActiveTechniciansToday   int                  `json:"active_technicians_today"`
	DailySessions            []DailySessionStat   `json:"daily_sessions"`
	OSDistribution           []DistributionBucket `json:"os_distribution"`
	AgentVersions            []DistributionBucket `json:"agent_versions"`
	SessionOutcomes          []DistributionBucket `json:"session_outcomes"`
	RecentSessions           []Session            `json:"recent_sessions"`
}

// MachineDetails aggregates a machine's metadata, active/recent sessions, unattended grants, and (RBAC-filtered) audit history.
type MachineDetails struct {
	Machine          Machine           `json:"machine"`
	ActiveSession    *Session          `json:"active_session,omitempty"`
	RecentSessions   []Session         `json:"recent_sessions"`
	UnattendedGrants []UnattendedGrant `json:"unattended_grants"`
	AuditLogs        []AuditLogEntry   `json:"audit_logs,omitempty"`
}

// NormalizeStatsDays clamps requested statistics windows to supported day spans (14, 30, or 90).
func NormalizeStatsDays(days int) int {
	switch days {
	case 30, 90:
		return days
	default:
		return 14
	}
}

// GetDashboardStats computes fleet KPIs, time-series charts, distributions, and recent sessions without exposing secrets.
func (s *Store) GetDashboardStats(ctx context.Context, hub *Hub, days int) (DashboardStats, error) {
	days = NormalizeStatsDays(days)
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	yesterday := today.AddDate(0, 0, -1)
	rangeStart := today.AddDate(0, 0, -(days - 1))

	out := DashboardStats{
		Days:            days,
		DailySessions:   make([]DailySessionStat, days),
		OSDistribution:  make([]DistributionBucket, 0),
		AgentVersions:   make([]DistributionBucket, 0),
		SessionOutcomes: make([]DistributionBucket, 0),
		RecentSessions:  make([]Session, 0),
	}

	dailyByKey := make(map[string]*DailySessionStat, days)
	for i := 0; i < days; i++ {
		d := rangeStart.AddDate(0, 0, i).Format("2006-01-02")
		out.DailySessions[i] = DailySessionStat{Date: d}
		dailyByKey[d] = &out.DailySessions[i]
	}

	machines, err := s.ListMachines(ctx)
	if err != nil {
		return out, fmt.Errorf("listing machines for stats: %w", err)
	}

	osCounts := make(map[string]int)
	agentVerCounts := make(map[string]int)
	for _, m := range machines {
		out.TotalDevices++
		if hub != nil && hub.IsConnected(m.ID) {
			out.OnlineDevices++
		} else {
			out.OfflineDevices++
		}
		if m.UnattendedPredefined {
			out.PredefinedUnattended++
		}
		if !m.IntegrityOK {
			out.IntegrityViolations++
		}
		osCounts[normalizeOSLabel(m.OSVersion)]++
		ver := strings.TrimSpace(m.AgentVersion)
		if ver == "" {
			ver = "unknown"
		}
		agentVerCounts[ver]++
	}
	out.OSDistribution = sortedBuckets(osCounts)
	out.AgentVersions = sortedBuckets(agentVerCounts)

	// Query active sessions count across all time.
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sessions
		WHERE status IN ('requested', 'awaiting_consent', 'active')`).Scan(&out.ActiveSessions); err != nil {
		return out, fmt.Errorf("counting active sessions: %w", err)
	}

	// Query sessions in the selected day window (never selecting ephemeral_token or relay_hmac_key).
	rows, err := s.db.QueryContext(ctx, `
		SELECT session_mode, status, technician_id, started_at
		FROM sessions
		WHERE started_at >= ?`, rangeStart)
	if err != nil {
		return out, fmt.Errorf("querying session stats: %w", err)
	}
	defer rows.Close()

	todayStr := today.Format("2006-01-02")
	yesterdayStr := yesterday.Format("2006-01-02")
	techInRange := make(map[string]struct{})
	techToday := make(map[string]struct{})
	outcomeCounts := make(map[string]int)

	for rows.Next() {
		var mode, status, techID string
		var startedAt time.Time
		if err := rows.Scan(&mode, &status, &techID, &startedAt); err != nil {
			return out, fmt.Errorf("scanning session stat: %w", err)
		}
		out.SessionsInRange++
		if techID != "" {
			techInRange[techID] = struct{}{}
		}
		if status != "" {
			outcomeCounts[status]++
		}
		dayKey := startedAt.UTC().Format("2006-01-02")
		if bucket, ok := dailyByKey[dayKey]; ok {
			if mode == "unattended" {
				bucket.Unattended++
			} else {
				bucket.Attended++
			}
			bucket.Total++
		}
		if dayKey == todayStr {
			out.SessionsToday++
			if techID != "" {
				techToday[techID] = struct{}{}
			}
		} else if dayKey == yesterdayStr {
			out.SessionsYesterday++
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("iterating session stats: %w", err)
	}
	out.UniqueTechniciansInRange = len(techInRange)
	out.ActiveTechniciansToday = len(techToday)
	out.SessionOutcomes = sortedBuckets(outcomeCounts)

	// Query last 10 sessions globally without secrets.
	recentRows, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.machine_id, COALESCE(m.hostname, ''), s.technician_id, s.technician_name,
			s.auth_provider, s.ticket_ref, COALESCE(s.reason, ''), s.session_mode, COALESCE(s.unattended_grant_id, ''),
			s.consent_status, s.status, COALESCE(s.viewer_connected, 0), s.started_at, s.expires_at, s.ended_at, COALESCE(s.end_reason, '')
		FROM sessions s
		LEFT JOIN machines m ON m.id = s.machine_id
		ORDER BY s.started_at DESC
		LIMIT 10`)
	if err != nil {
		return out, fmt.Errorf("querying recent sessions: %w", err)
	}
	defer recentRows.Close()
	for recentRows.Next() {
		sess, err := scanSessionSummary(recentRows)
		if err != nil {
			return out, fmt.Errorf("scanning recent session: %w", err)
		}
		out.RecentSessions = append(out.RecentSessions, sess)
	}
	if err := recentRows.Err(); err != nil {
		return out, fmt.Errorf("iterating recent sessions: %w", err)
	}

	// Active & pending unattended grants.
	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM unattended_grants
		WHERE status = 'approved' AND COALESCE(approved_end, proposed_end) > ?`, now).Scan(&out.ActiveGrants)
	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM unattended_grants
		WHERE status = 'pending_user_approval'`).Scan(&out.PendingGrants)

	// Security alarms in last 24 hours (audit_logs.timestamp is stored as RFC3339Nano text).
	alarmCutoff := now.Add(-24 * time.Hour)
	if aRows, aErr := s.db.QueryContext(ctx, `
		SELECT timestamp FROM audit_logs
		WHERE action IN ('INTEGRITY_VIOLATION', 'AUTH_FAIL', 'EMERGENCY_KILL')
		ORDER BY id DESC LIMIT 500`); aErr == nil {
		defer aRows.Close()
		for aRows.Next() {
			var rawTS string
			if err := aRows.Scan(&rawTS); err == nil {
				if parsed, ok := parseFlexibleTime(rawTS); ok && !parsed.Before(alarmCutoff) {
					out.Alarms24h++
				}
			}
		}
	}

	return out, nil
}

func parseFlexibleTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// GetMachineDetails returns machine telemetry, session history, unattended grants, and (if includeAudit) audit logs.
func (s *Store) GetMachineDetails(ctx context.Context, hub *Hub, machineID string, includeAudit bool) (MachineDetails, error) {
	var out MachineDetails
	m, err := s.GetMachine(ctx, machineID)
	if err != nil {
		return out, err
	}
	if hub != nil {
		m.Connected = hub.IsConnected(m.ID)
	}
	out.Machine = m
	out.RecentSessions = make([]Session, 0)
	out.UnattendedGrants = make([]UnattendedGrant, 0)

	sRows, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.machine_id, COALESCE(m.hostname, ''), s.technician_id, s.technician_name,
			s.auth_provider, s.ticket_ref, COALESCE(s.reason, ''), s.session_mode, COALESCE(s.unattended_grant_id, ''),
			s.consent_status, s.status, COALESCE(s.viewer_connected, 0), s.started_at, s.expires_at, s.ended_at, COALESCE(s.end_reason, '')
		FROM sessions s
		LEFT JOIN machines m ON m.id = s.machine_id
		WHERE s.machine_id = ?
		ORDER BY s.started_at DESC
		LIMIT 50`, machineID)
	if err != nil {
		return out, fmt.Errorf("listing machine sessions: %w", err)
	}
	defer sRows.Close()

	for sRows.Next() {
		sess, err := scanSessionSummary(sRows)
		if err != nil {
			return out, fmt.Errorf("scanning machine session: %w", err)
		}
		if out.ActiveSession == nil && (sess.Status == "requested" || sess.Status == "awaiting_consent" || sess.Status == "active") {
			copySess := sess
			out.ActiveSession = &copySess
		}
		out.RecentSessions = append(out.RecentSessions, sess)
	}
	if err := sRows.Err(); err != nil {
		return out, fmt.Errorf("iterating machine sessions: %w", err)
	}

	gRows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.machine_id, COALESCE(m.hostname, ''), g.requested_by_id, g.requested_by_name,
			g.ticket_ref, g.reason, g.proposed_start, g.proposed_end, g.approved_start, g.approved_end,
			g.user_adjusted, g.approved_by_user, g.status, COALESCE(g.revoked_by, ''), g.revoked_at,
			COALESCE(g.revoke_reason, ''), g.requested_at, g.responded_at
		FROM unattended_grants g
		LEFT JOIN machines m ON m.id = g.machine_id
		WHERE g.machine_id = ?
		ORDER BY g.requested_at DESC
		LIMIT 20`, machineID)
	if err != nil {
		return out, fmt.Errorf("listing machine unattended grants: %w", err)
	}
	defer gRows.Close()

	for gRows.Next() {
		g, err := scanUnattendedGrant(gRows)
		if err != nil {
			return out, fmt.Errorf("scanning machine unattended grant: %w", err)
		}
		out.UnattendedGrants = append(out.UnattendedGrants, g)
	}
	if err := gRows.Err(); err != nil {
		return out, fmt.Errorf("iterating machine unattended grants: %w", err)
	}

	if includeAudit {
		aRows, err := s.db.QueryContext(ctx, `
			SELECT id, timestamp, actor_id, actor_role, action, COALESCE(machine_id, ''), COALESCE(ticket_ref, ''), metadata_json, prev_hash, entry_hash
			FROM audit_logs
			WHERE machine_id = ?
			ORDER BY id DESC
			LIMIT 30`, machineID)
		if err != nil {
			return out, fmt.Errorf("listing machine audit logs: %w", err)
		}
		defer aRows.Close()
		out.AuditLogs = make([]AuditLogEntry, 0)
		for aRows.Next() {
			var e AuditLogEntry
			if err := aRows.Scan(&e.ID, &e.Timestamp, &e.ActorID, &e.ActorRole, &e.Action, &e.MachineID, &e.TicketRef, &e.MetadataJSON, &e.PrevHash, &e.EntryHash); err != nil {
				return out, fmt.Errorf("scanning machine audit log: %w", err)
			}
			out.AuditLogs = append(out.AuditLogs, e)
		}
		if err := aRows.Err(); err != nil {
			return out, fmt.Errorf("iterating machine audit logs: %w", err)
		}
	}

	return out, nil
}

func scanSessionSummary(sc interface {
	Scan(dest ...any) error
}) (Session, error) {
	var sess Session
	var viewerConnInt int
	var endedAt sql.NullTime
	if err := sc.Scan(
		&sess.ID, &sess.MachineID, &sess.Hostname, &sess.TechnicianID, &sess.TechnicianName,
		&sess.AuthProvider, &sess.TicketRef, &sess.Reason, &sess.SessionMode, &sess.UnattendedGrantID,
		&sess.ConsentStatus, &sess.Status, &viewerConnInt, &sess.StartedAt, &sess.ExpiresAt, &endedAt, &sess.EndReason,
	); err != nil {
		return Session{}, err
	}
	sess.ViewerConnected = viewerConnInt != 0
	if endedAt.Valid {
		t := endedAt.Time.UTC()
		sess.EndedAt = &t
	}
	if sess.Status == "requested" || sess.Status == "awaiting_consent" || sess.Status == "active" {
		sess.ViewerPath = "/viewer/" + sess.ID + "/"
	}
	return sess, nil
}

func normalizeOSLabel(osVer string) string {
	v := strings.TrimSpace(osVer)
	if v == "" {
		return "Unknown"
	}
	lower := strings.ToLower(v)
	switch {
	case strings.Contains(lower, "windows 11"):
		return "Windows 11"
	case strings.Contains(lower, "windows 10"):
		return "Windows 10"
	case strings.Contains(lower, "windows server"):
		return "Windows Server"
	case strings.Contains(lower, "windows"):
		return "Windows (Other)"
	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") || strings.Contains(lower, "debian"):
		return "Linux"
	case strings.Contains(lower, "mac") || strings.Contains(lower, "darwin"):
		return "macOS"
	default:
		return v
	}
}

func sortedBuckets(counts map[string]int) []DistributionBucket {
	out := make([]DistributionBucket, 0, len(counts))
	for label, count := range counts {
		out = append(out, DistributionBucket{Label: label, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	return out
}

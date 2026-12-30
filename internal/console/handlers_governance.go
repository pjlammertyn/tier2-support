package console

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func (s *Server) handleUpdateMachineMetadata(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	var req struct {
		GroupName string `json:"group_name"`
		Tags      string `json:"tags"`
		Comments  string `json:"comments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	if utf8.RuneCountInString(req.GroupName) > 80 {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "group_name must not exceed 80 characters")
		return
	}
	if utf8.RuneCountInString(req.Tags) > 250 {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "tags must not exceed 250 characters")
		return
	}
	if utf8.RuneCountInString(req.Comments) > 2000 {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "comments must not exceed 2000 characters")
		return
	}
	existing, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed reading machine")
		return
	}
	// Group reassignment changes the effective security policy; restrict it strictly to administrators.
	reqGroup := strings.TrimSpace(req.GroupName)
	if id.Role != RoleAdmin && !strings.EqualFold(reqGroup, strings.TrimSpace(existing.GroupName)) {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "only administrators may change a device's policy group")
		return
	}
	if id.Role != RoleAdmin {
		reqGroup = existing.GroupName
	}

	m, err := s.store.UpdateMachineMetadata(r.Context(), machineID, reqGroup, req.Tags, strings.TrimSpace(req.Comments))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed saving device metadata")
		return
	}
	m.Connected = s.hub != nil && s.hub.IsConnected(machineID)
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "MACHINE_METADATA_UPDATED", machineID, "", map[string]any{
		"group_name":     m.GroupName,
		"tags":           m.Tags,
		"comments_bytes": len(m.Comments),
	})
	if s.hub != nil {
		s.hub.BroadcastUI("MACHINE_UPDATED", m)
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleApproveMachine(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	m, err := s.store.UpdateMachineApprovalStatus(r.Context(), machineID, "approved")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed approving device")
		return
	}
	m.Connected = s.hub != nil && s.hub.IsConnected(machineID)
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "DEVICE_APPROVED", machineID, "", map[string]string{
		"hostname": m.Hostname,
	})
	if s.hub != nil {
		s.hub.BroadcastUI("MACHINE_UPDATED", m)
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleRevokeMachine(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	m, err := s.store.UpdateMachineApprovalStatus(r.Context(), machineID, "revoked")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed revoking device")
		return
	}

	if s.terminals != nil {
		s.terminals.CloseForMachine(machineID, "device_revoked")
	}
	if s.uacLeases != nil {
		s.uacLeases.Release(machineID)
	}
	if s.unattended != nil {
		s.unattended.ClearUnlockCredentialsForMachine(machineID)
	}
	if s.hub != nil {
		_ = s.hub.SendCommand(machineID, protocol.MsgEmergencyKill, "", protocol.EmergencyKillCommand{Reason: "device_revoked"})
		s.hub.DisconnectAgent(machineID)
	}
	now := time.Now().UTC()
	_, _ = s.store.db.ExecContext(r.Context(), `
		UPDATE sessions
		SET status = 'killed', ended_at = ?, end_reason = 'device_revoked', ephemeral_token = NULL, relay_hmac_key = NULL
		WHERE machine_id = ? AND status IN ('requested', 'awaiting_consent', 'active')`, now, machineID)
	_, _ = s.store.db.ExecContext(r.Context(), `
		UPDATE unattended_grants
		SET status = 'revoked', revoked_by = ?, revoked_at = ?, revoke_reason = 'device_revoked'
		WHERE machine_id = ? AND status IN ('pending_user_approval', 'approved')`, id.Subject, now, machineID)

	m.Connected = false
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "DEVICE_REVOKED", machineID, "", map[string]string{
		"hostname": m.Hostname,
	})
	if s.hub != nil {
		s.hub.BroadcastUI("MACHINE_UPDATED", m)
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleDeleteMachine(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	existing, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading machine")
		return
	}

	if s.terminals != nil {
		s.terminals.CloseForMachine(machineID, "device_deleted")
	}
	if s.uacLeases != nil {
		s.uacLeases.Release(machineID)
	}
	if s.unattended != nil {
		s.unattended.ClearUnlockCredentialsForMachine(machineID)
	}
	if s.hub != nil {
		_ = s.hub.SendCommand(machineID, protocol.MsgEmergencyKill, "", protocol.EmergencyKillCommand{Reason: "device_deleted"})
		s.hub.DisconnectAgent(machineID)
	}
	if err := s.store.DeleteMachine(r.Context(), machineID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed deleting machine")
		return
	}
	// Audit chain rows do NOT foreign-key to machines, preserving immutable audit history.
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "DEVICE_DELETED", machineID, "", map[string]string{
		"hostname":      existing.Hostname,
		"hardware_uuid": existing.HardwareUUID,
	})
	if s.hub != nil {
		s.hub.BroadcastUI("MACHINE_DELETED", map[string]string{"id": machineID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": machineID})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListGroups(r.Context(), s.hub)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing device groups")
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleRenameGroup(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	var req struct {
		OldName string `json:"old_name"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	affected, err := s.store.RenameGroup(r.Context(), req.OldName, req.NewName)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_GROUP", err.Error())
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "GROUP_RENAMED", "", "", map[string]any{
		"old_name":         req.OldName,
		"new_name":         req.NewName,
		"updated_machines": affected,
	})
	groups, _ := s.store.ListGroups(r.Context(), s.hub)
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.store.ListPolicies(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing policies")
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

func (s *Server) handleUpsertPolicy(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	var req Policy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	saved, err := s.store.UpsertPolicy(r.Context(), req, id.Subject)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_POLICY", err.Error())
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "POLICY_UPDATED", "", "", map[string]any{
		"policy_id":                        saved.ID,
		"group_name":                       saved.GroupName,
		"consent_timeout_seconds":          saved.ConsentTimeoutSeconds,
		"max_session_minutes":              saved.MaxSessionMinutes,
		"allow_unattended_system_fallback": saved.AllowUnattendedSystemFallback,
		"allow_remote_uac_control":         saved.AllowRemoteUACControl,
		"allow_unattended_user_unlock":     saved.AllowUnattendedUserUnlock,
		"require_ticket_regex":             saved.RequireTicketRegex,
		"require_enrollment_approval":      saved.RequireEnrollmentApproval,
		"allow_terminal":                   saved.AllowTerminal,
		"allow_elevated_terminal":          saved.AllowElevatedTerminal,
		"max_terminal_minutes":             saved.MaxTerminalMinutes,
		"file_transfer_mode":               saved.FileTransferMode,
		"max_file_transfer_mb":             saved.MaxFileTransferMB,
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	policyID := r.PathValue("id")
	if err := s.store.DeletePolicy(r.Context(), policyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "policy not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "ERR_DELETE_POLICY", err.Error())
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "POLICY_DELETED", "", "", map[string]string{
		"policy_id": policyID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": policyID})
}

func (s *Server) handleAccessOverview(w http.ResponseWriter, r *http.Request) {
	activeSess, err := s.store.ListActiveUserSessions(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing active sessions")
		return
	}
	totps, err := s.store.ListTOTPEnrollments(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing TOTP enrollments")
		return
	}

	writeJSON(w, http.StatusOK, AccessOverview{
		ActiveSessions:  activeSess,
		TOTPEnrollments: totps,
		OIDCEnabled:     s.cfg.Auth.OIDC.Enabled && s.oidc != nil && s.oidc.provider != nil,
		ADEnabled:       s.cfg.Auth.AD.Enabled && s.ad != nil && s.ad.client != nil,
		RequireMFA:      s.cfg.Auth.RequireMFA,
		DevBypass:       s.sessions != nil && s.sessions.devFallbackIdentity() != nil,
		AdminGroups:     append([]string(nil), s.cfg.RBAC.AdminGroups...),
		TechGroups:      append([]string(nil), s.cfg.RBAC.TechnicianGroups...),
		AuditorGroups:   append([]string(nil), s.cfg.RBAC.AuditorGroups...),
		AdminClaims:     append([]string(nil), s.cfg.RBAC.AdminClaims...),
		TechClaims:      append([]string(nil), s.cfg.RBAC.TechnicianClaims...),
		AuditorClaims:   append([]string(nil), s.cfg.RBAC.AuditorClaims...),
	})
}

func (s *Server) handleRevokeUserSession(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	sessID := r.PathValue("id")
	if err := s.store.RevokeUserSession(r.Context(), sessID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "user session not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed revoking session")
		return
	}
	s.disconnectOperatorSession(sessID, "session_revoked")
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "USER_SESSION_REVOKED", "", "", map[string]string{
		"user_session_id": sessID,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleEnrollUserTOTP(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	if s.ad == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_AD_UNAVAILABLE", "TOTP enrollment manager unavailable")
		return
	}
	username := r.PathValue("username")
	uri, err := s.ad.AdminEnrollTOTP(r.Context(), username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed provisioning TOTP enrollment")
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "USER_TOTP_ENROLLMENT_CREATED", "", "", map[string]string{
		"target_username": strings.ToLower(strings.TrimSpace(username)),
	})
	writeJSON(w, http.StatusCreated, map[string]string{
		"username":       strings.ToLower(strings.TrimSpace(username)),
		"enrollment_uri": uri,
	})
}

func (s *Server) handleResetUserTOTP(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	username := r.PathValue("username")
	revokedSessIDs, err := s.store.ResetUserTOTP(r.Context(), username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "TOTP enrollment not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed resetting TOTP")
		return
	}
	for _, sid := range revokedSessIDs {
		s.disconnectOperatorSession(sid, "totp_reset")
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "USER_TOTP_RESET", "", "", map[string]any{
		"target_username":  username,
		"revoked_sessions": len(revokedSessIDs),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"reset": true})
}

func (s *Server) disconnectOperatorSession(sessID, reason string) {
	if sessID == "" {
		return
	}
	if s.pam != nil {
		s.pam.ClearSessionCache(sessID)
	}
	if s.terminals != nil {
		s.terminals.CloseForSession(sessID, reason)
	}
	if s.hub != nil {
		s.hub.DisconnectUISession(sessID)
	}
	if s.relay != nil {
		s.relay.CloseViewerForSession(sessID)
	}
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	var agents, uiClients, activeRelays int
	if s.hub != nil {
		agents, uiClients = s.hub.Metrics()
	}
	if s.relay != nil {
		activeRelays = s.relay.ActiveSessionCount()
	}

	backupFile, backupAt, backupBytes := inspectLatestBackup(s.cfg.Storage.BackupDir)
	backupKeySet := strings.TrimSpace(s.cfg.Storage.BackupEncryptionKeyEnv) != "" &&
		strings.TrimSpace(os.Getenv(s.cfg.Storage.BackupEncryptionKeyEnv)) != ""

	var caSubject string
	var caExpires *time.Time
	caConfigured := s.caCert != nil && s.caSigner != nil
	if s.caCert != nil {
		caSubject = s.caCert.Subject.CommonName
		exp := s.caCert.NotAfter.UTC()
		caExpires = &exp
	}

	tlsEnabled := strings.TrimSpace(s.cfg.Server.TLSCertPath) != "" && strings.TrimSpace(s.cfg.Server.TLSKeyPath) != ""
	devBypass := s.sessions != nil && s.sessions.devFallbackIdentity() != nil
	oidcReady := s.cfg.Auth.OIDC.Enabled && s.oidc != nil && s.oidc.provider != nil
	adReady := s.cfg.Auth.AD.Enabled && s.ad != nil && s.ad.client != nil
	siemTarget := ""
	if s.cfg.SIEM.Enabled {
		siemTarget = s.cfg.SIEM.Endpoint
	}

	checks := make([]DiagnosticCheck, 0, 7)
	if tlsEnabled {
		checks = append(checks, DiagnosticCheck{Name: "Console TLS", Status: "ok", Detail: "HTTPS listener configured with TLS 1.3"})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "Console TLS", Status: "warn", Detail: "TLS cert/key missing; HTTP fallback active"})
	}
	if caConfigured {
		status := "ok"
		detail := fmt.Sprintf("Agent CA %q valid until %s", caSubject, caExpires.Format("2006-01-02"))
		if time.Until(*caExpires) < 30*24*time.Hour {
			status = "warn"
			detail += " (expires within 30 days)"
		}
		checks = append(checks, DiagnosticCheck{Name: "Agent mTLS CA", Status: status, Detail: detail})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "Agent mTLS CA", Status: "error", Detail: "Agent CA not loaded; endpoint enrollment disabled"})
	}
	if devBypass {
		checks = append(checks, DiagnosticCheck{Name: "Authentication Posture", Status: "warn", Detail: "Development auth bypass is ENABLED (disable in production)"})
	} else if !oidcReady && !adReady {
		checks = append(checks, DiagnosticCheck{Name: "Authentication Posture", Status: "warn", Detail: "No OIDC or AD provider connected"})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "Authentication Posture", Status: "ok", Detail: "SSO / Active Directory authentication active"})
	}
	if strings.TrimSpace(s.cfg.Server.PublicUDPIP) != "" {
		checks = append(checks, DiagnosticCheck{Name: "UDP 3478 Media Relay", Status: "ok", Detail: fmt.Sprintf("Listening on %s (public %s:3478)", s.cfg.Server.ListenUDP, s.cfg.Server.PublicUDPIP)})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "UDP 3478 Media Relay", Status: "warn", Detail: "server.public_udp_ip is empty; WebRTC relay candidates cannot be rewritten"})
	}
	vh := strings.TrimSpace(s.cfg.Server.ViewerPublicHost)
	if vh != "" && normalizeHost(vh) != normalizeHost(s.cfg.Server.PublicHost) {
		checks = append(checks, DiagnosticCheck{Name: "Viewer Origin Isolation", Status: "ok", Detail: fmt.Sprintf("Viewer isolated on dedicated host %s", vh)})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "Viewer Origin Isolation", Status: "warn", Detail: "server.viewer_public_host is not set to a separate host; viewer shares the Console origin"})
	}
	if backupFile != "" && backupKeySet {
		checks = append(checks, DiagnosticCheck{Name: "Encrypted Backups", Status: "ok", Detail: fmt.Sprintf("Latest encrypted backup %s (%d bytes)", backupFile, backupBytes)})
	} else if backupFile != "" {
		checks = append(checks, DiagnosticCheck{Name: "Encrypted Backups", Status: "warn", Detail: fmt.Sprintf("Backup %s found but backup encryption key env var is unset", backupFile)})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "Encrypted Backups", Status: "warn", Detail: "No backup snapshot observed yet in backup_dir"})
	}
	var siemStats SIEMStats
	if s.store != nil {
		siemStats = s.store.SIEMStats()
	}
	if s.cfg.SIEM.Enabled {
		siemStatus := "ok"
		siemDetail := fmt.Sprintf("Forwarding audit events via %s to %s (delivered=%d, failed=%d, dropped=%d)",
			s.cfg.SIEM.Protocol, s.cfg.SIEM.Endpoint, siemStats.Delivered, siemStats.Failed, siemStats.Dropped)
		recentFailure := siemStats.Failed > 0 && siemStats.LastErrorAt != nil &&
			(siemStats.LastSuccessAt == nil || siemStats.LastErrorAt.After(*siemStats.LastSuccessAt))
		if recentFailure || siemStats.Dropped > 0 {
			siemStatus = "error"
			if siemStats.LastError != "" {
				siemDetail += "; last_error=" + siemStats.LastError
			}
		} else if siemStats.Failed > 0 {
			siemStatus = "warn"
			if siemStats.LastError != "" {
				siemDetail += "; last_error=" + siemStats.LastError
			}
		}
		checks = append(checks, DiagnosticCheck{Name: "SIEM Forwarding", Status: siemStatus, Detail: siemDetail})
	} else {
		checks = append(checks, DiagnosticCheck{Name: "SIEM Forwarding", Status: "warn", Detail: "SIEM forwarding disabled in console.toml"})
	}
	pamProv := config.PAMProviderSystem
	if s.pam != nil {
		pamProv = s.pam.Provider()
	}
	switch pamProv {
	case config.PAMProviderOpenBao:
		checks = append(checks, DiagnosticCheck{Name: "PAM Elevation", Status: "ok", Detail: fmt.Sprintf("OpenBao LDAP PAM active (%s, mount %q)", s.cfg.PAM.OpenBao.URL, defaultString(s.cfg.PAM.OpenBao.MountPath, "ldap"))})
	case config.PAMProviderManual:
		checks = append(checks, DiagnosticCheck{Name: "PAM Elevation", Status: "ok", Detail: fmt.Sprintf("Manual PAM credential prompting active (lock_username=%t, cache_ttl=%dm)", s.cfg.PAM.Manual.LockUsername, s.cfg.PAM.Manual.CacheTTLMinutes)})
	default:
		checks = append(checks, DiagnosticCheck{Name: "PAM Elevation", Status: "warn", Detail: "Legacy SYSTEM elevation active; configure pam.provider = \"openbao\" or \"manual\""})
	}

	writeJSON(w, http.StatusOK, DiagnosticsReport{
		GeneratedAt:         now,
		UptimeSeconds:       int64(now.Sub(s.startedAt).Seconds()),
		ListenHTTPS:         s.cfg.Server.ListenHTTPS,
		ListenUDP:           s.cfg.Server.ListenUDP,
		PublicUDPIP:         s.cfg.Server.PublicUDPIP,
		TLSEnabled:          tlsEnabled,
		ConnectedAgents:     agents,
		ConnectedUIClients:  uiClients,
		ActiveRelaySessions: activeRelays,
		DBPath:              s.cfg.Storage.DBPath,
		DBSizeBytes:         inspectDBSize(s.cfg.Storage.DBPath),
		BackupDir:           s.cfg.Storage.BackupDir,
		BackupKeyConfigured: backupKeySet,
		BackupIntervalHours: s.cfg.Storage.BackupIntervalHours,
		BackupRetentionDays: s.cfg.Storage.BackupRetentionDays,
		LatestBackupFile:    backupFile,
		LatestBackupAt:      backupAt,
		LatestBackupBytes:   backupBytes,
		AgentCAConfigured:   caConfigured,
		AgentCASubject:      caSubject,
		AgentCAExpiresAt:    caExpires,
		SIEMEnabled:         s.cfg.SIEM.Enabled,
		SIEMProtocol:        s.cfg.SIEM.Protocol,
		SIEMTarget:          siemTarget,
		SIEMDelivered:       siemStats.Delivered,
		SIEMFailed:          siemStats.Failed,
		SIEMDropped:         siemStats.Dropped,
		SIEMLastError:       siemStats.LastError,
		SIEMLastErrorAt:     siemStats.LastErrorAt,
		SIEMLastAnchorAt:    siemStats.LastAnchorAt,
		OIDCConfigured:      oidcReady,
		ADConfigured:        adReady,
		DevBypassEnabled:    devBypass,
		Checks:              checks,
	})
}

func (s *Server) handleDeploymentInfo(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil && strings.TrimSpace(s.cfg.Server.TLSCertPath) == "" {
		scheme = "http"
	}
	// Prefer configured public_host over untrusted Host header to prevent command-snippet spoofing.
	host := strings.TrimSpace(s.cfg.Server.PublicHost)
	if host == "" {
		host = "console.example.local"
	}
	udpHost := strings.TrimSpace(s.cfg.Server.PublicUDPIP)
	if udpHost == "" {
		udpHost = strings.Split(host, ":")[0]
	}

	pol, err := s.store.GetGlobalPolicy(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_DB", "failed loading global policy")
		return
	}
	info := DeploymentInfo{
		ConsoleBaseURL:           fmt.Sprintf("%s://%s", scheme, host),
		ConsoleUDPRelay:          fmt.Sprintf("%s:3478", udpHost),
		AgentCAConfigured:        s.caCert != nil,
		UnusedEnrollmentTokens:   s.store.CountUnusedEnrollmentTokens(r.Context()),
		RequireEnrollmentApprove: pol.RequireEnrollmentApproval,
	}
	if s.caCert != nil {
		info.AgentCASubject = s.caCert.Subject.CommonName
		exp := s.caCert.NotAfter.UTC()
		info.AgentCAExpiresAt = &exp
	}
	if s.releases != nil {
		if rels, err := s.releases.ListReleases(r.Context()); err == nil {
			for i := range rels {
				rel := rels[i]
				if !rel.IsTarget {
					continue
				}
				if rel.Component == "tier2-agent" && info.TargetAgentRelease == nil {
					cp := rel
					info.TargetAgentRelease = &cp
				} else if rel.Component == "tailremote" && info.TargetTailRemoteRelease == nil {
					cp := rel
					info.TargetTailRemoteRelease = &cp
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleDeploymentCACert(w http.ResponseWriter, _ *http.Request) {
	if s.caCert == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_CA_UNCONFIGURED", "agent CA certificate is not loaded")
		return
	}
	// Never return private key material; encode only the public x509 certificate.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.caCert.Raw})
	if len(certPEM) == 0 || func() bool { _, err := x509.ParseCertificate(s.caCert.Raw); return err != nil }() {
		writeJSONError(w, http.StatusInternalServerError, "ERR_CA_INVALID", "invalid CA certificate")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="tier2-agent-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certPEM)
}

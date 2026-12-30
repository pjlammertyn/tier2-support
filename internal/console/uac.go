package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

type stagedUACLeaseEntry struct {
	lease *PAMLease
	timer *time.Timer
}

// uacLeaseRegistry holds per-machine PAM leases while a UAC credential is staged on an endpoint,
// preventing OpenBao password rotation before the operator clicks Elevate on the Secure Desktop.
type uacLeaseRegistry struct {
	mu      sync.Mutex
	entries map[string]*stagedUACLeaseEntry
}

func newUACLeaseRegistry() *uacLeaseRegistry {
	return &uacLeaseRegistry{
		entries: make(map[string]*stagedUACLeaseEntry),
	}
}

func (r *uacLeaseRegistry) Hold(machineID string, lease *PAMLease, ttl time.Duration) {
	if r == nil || machineID == "" || lease == nil {
		return
	}
	lease.Scrub()

	r.mu.Lock()
	if prev, ok := r.entries[machineID]; ok {
		if prev.timer != nil {
			prev.timer.Stop()
		}
		if prev.lease != nil {
			prev.lease.Release()
		}
	}
	entry := &stagedUACLeaseEntry{lease: lease}
	entry.timer = time.AfterFunc(ttl, func() {
		r.mu.Lock()
		if r.entries[machineID] == entry {
			delete(r.entries, machineID)
			r.mu.Unlock()
			lease.Release()
			return
		}
		r.mu.Unlock()
	})
	r.entries[machineID] = entry
	r.mu.Unlock()
}

func (r *uacLeaseRegistry) Release(machineID string) {
	if r == nil || machineID == "" {
		return
	}
	r.mu.Lock()
	entry, ok := r.entries[machineID]
	if ok {
		delete(r.entries, machineID)
	}
	r.mu.Unlock()
	if ok && entry != nil {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		if entry.lease != nil {
			entry.lease.Release()
		}
	}
}

func (r *uacLeaseRegistry) ReleaseAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	items := make([]*stagedUACLeaseEntry, 0, len(r.entries))
	for _, entry := range r.entries {
		items = append(items, entry)
	}
	r.entries = make(map[string]*stagedUACLeaseEntry)
	r.mu.Unlock()

	for _, entry := range items {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		if entry.lease != nil {
			entry.lease.Release()
		}
	}
}

func callAgentUACRPC(stream io.ReadWriteCloser, req protocol.UACInjectionRequest) (protocol.UACInjectionResponse, error) {
	env, err := protocol.NewEnvelope("UAC_REQ", "", req)
	if err != nil {
		return protocol.UACInjectionResponse{}, err
	}
	if err := protocol.WriteFrame(stream, env); err != nil {
		return protocol.UACInjectionResponse{}, err
	}
	respEnv, err := protocol.ReadFrame(stream)
	if err != nil {
		return protocol.UACInjectionResponse{}, err
	}
	var resp protocol.UACInjectionResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		return protocol.UACInjectionResponse{}, err
	}
	return resp, nil
}

func (s *Server) handleGetMachineUACStatus(w http.ResponseWriter, r *http.Request) {
	machineID := r.PathValue("id")
	if _, _, ok := s.checkElevatedAppTarget(w, r, machineID); !ok {
		return
	}
	stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicUAC)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", fmt.Sprintf("failed opening agent UAC stream: %v", err))
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op: protocol.UACOpStatus,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", err.Error())
		return
	}
	if !resp.OK || resp.Status == nil {
		writeJSONError(w, http.StatusBadRequest, defaultString(resp.Code, "ERR_UAC_STATUS"), resp.Error)
		return
	}
	writeJSON(w, http.StatusOK, resp.Status)
}

func (s *Server) handleInjectMachineUAC(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		TTLSeconds  int    `json:"ttl_seconds"`
		TicketRef   string `json:"ticket_ref"`
		Reason      string `json:"reason"`
		TOTPCode    string `json:"totp_code"`
		PAMDomain   string `json:"pam_domain"`
		PAMUsername string `json:"pam_username"`
		PAMPassword string `json:"pam_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	defer func() { req.PAMPassword = "" }()

	if id.Role != RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "UAC credential injection requires the admin role")
		return
	}
	if s.pam == nil || s.pam.Provider() == config.PAMProviderSystem {
		writeJSONError(w, http.StatusBadRequest, protocol.ErrCodeUACRequiresPAM, "UAC injection requires pam.provider = \"openbao\" or \"manual\" (SYSTEM accounts cannot authenticate UAC prompts)")
		return
	}

	m, pol, ok := s.checkElevatedAppTarget(w, r, machineID)
	if !ok {
		return
	}
	if !pol.AllowElevatedTerminal || !pol.AllowRemoteUACControl {
		writeJSONError(w, http.StatusForbidden, "ERR_UAC_INJECTION_DISABLED", "remote UAC credential injection is disabled by policy")
		return
	}
	hasSess, sessErr := s.hasConnectedSupportSessionForOperator(r.Context(), m.ID, id.Subject)
	if sessErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
		return
	}
	if !hasSess {
		writeJSONError(w, http.StatusConflict, protocol.ErrCodeActiveSupportSessionRequired, "an active connected support session owned by you is required before injecting UAC credentials")
		return
	}
	var justOK bool
	req.TicketRef, req.Reason, justOK = s.resolveOperationJustification(w, r, pol, m.ID, req.TicketRef, req.Reason, "either ticket_ref or reason is required")
	if !justOK {
		return
	}

	if status, code, msg, ok := s.verifyStepUpTOTP(r.Context(), id, req.TOTPCode); !ok {
		if code == "ERR_INVALID_TOTP" {
			_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UAC_STEPUP_FAILED", m.ID, req.TicketRef, map[string]string{
				"hostname": m.Hostname,
			})
		}
		writeJSONError(w, status, code, msg)
		return
	}

	ttlSecs := req.TTLSeconds
	if ttlSecs <= 0 {
		ttlSecs = 30
	}
	if ttlSecs < 10 {
		ttlSecs = 10
	}
	if ttlSecs > 60 {
		ttlSecs = 60
	}

	lease, ok := s.acquireAdminPAM(w, r, id, req.PAMDomain, req.PAMUsername, req.PAMPassword)
	if !ok {
		return
	}
	pamProv := lease.Source
	pamAcct := lease.Account

	var credsCopy *protocol.PAMCredentials
	if lease.Cred != nil {
		cp := *lease.Cred
		credsCopy = &cp
	}

	stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicUAC)
	if err != nil {
		if credsCopy != nil {
			credsCopy.Password = ""
		}
		lease.Release()
		slog.Warn("failed opening agent UAC stream", "machine_id", machineID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint UAC stream")
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op:          protocol.UACOpStage,
		TTLSeconds:  ttlSecs,
		TicketRef:   req.TicketRef,
		Actor:       id.Subject,
		Credentials: credsCopy,
	})
	if credsCopy != nil {
		credsCopy.Password = ""
	}
	if err != nil {
		lease.Release()
		slog.Warn("agent UAC stage RPC failed", "machine_id", machineID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", "endpoint UAC operation failed")
		return
	}
	if !resp.OK || resp.Status == nil {
		lease.Release()
		writeJSONError(w, http.StatusBadRequest, defaultString(resp.Code, "ERR_UAC_STAGE_FAILED"), resp.Error)
		return
	}

	// Hold the OpenBao lease across the staged TTL so password rotation does not fire while consent.exe awaits click.
	if s.uacLeases != nil {
		s.uacLeases.Hold(machineID, lease, time.Duration(ttlSecs)*time.Second)
	} else {
		lease.Release()
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UAC_CREDENTIAL_STAGED", m.ID, req.TicketRef, map[string]any{
		"hostname":           m.Hostname,
		"reason":             req.Reason,
		"pam_provider":       pamProv,
		"pam_account":        pamAcct,
		"ttl_seconds":        ttlSecs,
		"expires_at":         resp.Status.ExpiresAt.Format(time.RFC3339),
		"provider_installed": resp.Status.ProviderInstalled,
		"client_ip":          clientIPFromRequest(r),
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":           true,
		"status":       resp.Status,
		"pam_provider": pamProv,
		"pam_account":  pamAcct,
	})
}

func (s *Server) handleCancelMachineUAC(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	if id.Role != RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "canceling staged UAC credentials requires the admin role")
		return
	}

	m, _, ok := s.checkElevatedAppTarget(w, r, machineID)
	if !ok {
		return
	}
	stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicUAC)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", err.Error())
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op: protocol.UACOpCancel,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", err.Error())
		return
	}
	if s.uacLeases != nil {
		s.uacLeases.Release(machineID)
	}
	if !resp.OK || resp.Status == nil {
		writeJSONError(w, http.StatusBadRequest, defaultString(resp.Code, "ERR_UAC_CANCEL"), resp.Error)
		return
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UAC_CREDENTIAL_CANCELED", m.ID, "", map[string]any{
		"hostname":  m.Hostname,
		"client_ip": clientIPFromRequest(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": resp.Status,
	})
}

func (s *Server) handleTypeSessionUAC(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	sessionID := r.PathValue("id")

	var req struct {
		Mode        string `json:"mode"`
		TOTPCode    string `json:"totp_code"`
		PAMDomain   string `json:"pam_domain"`
		PAMUsername string `json:"pam_username"`
		PAMPassword string `json:"pam_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	defer func() { req.PAMPassword = "" }()

	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = protocol.UACTypeModePasswordOnly
	}
	if mode != protocol.UACTypeModePasswordOnly && mode != protocol.UACTypeModeUserAndPassword {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", fmt.Sprintf("unsupported UAC mode %q", mode))
		return
	}

	if id.Role != RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "UAC credential injection requires the admin role")
		return
	}
	if s.pam == nil || s.pam.Provider() == config.PAMProviderSystem {
		writeJSONError(w, http.StatusBadRequest, protocol.ErrCodeUACRequiresPAM, `UAC injection requires pam.provider = "openbao" or "manual" (SYSTEM accounts cannot authenticate UAC prompts)`)
		return
	}
	if s.relay == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_NO_RELAY", "session relay unavailable")
		return
	}

	sess, err := s.relay.lookupViewerSession(r.Context(), sessionID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "session not found")
		return
	}
	if sess.Status != "active" {
		writeJSONError(w, http.StatusConflict, "ERR_SESSION_INACTIVE", "session is not active")
		return
	}
	if sess.TechnicianID != id.Subject {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "UAC typing is restricted to the session owner")
		return
	}
	if !sess.ViewerConnected {
		writeJSONError(w, http.StatusConflict, protocol.ErrCodeActiveSupportSessionRequired, "viewer must be connected before typing UAC credentials")
		return
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		writeJSONError(w, http.StatusGone, "ERR_SESSION_EXPIRED", "session has expired")
		return
	}

	m, pol, ok := s.checkElevatedAppTarget(w, r, sess.MachineID)
	if !ok {
		return
	}
	if !pol.AllowElevatedTerminal || !pol.AllowRemoteUACControl {
		writeJSONError(w, http.StatusForbidden, "ERR_UAC_INJECTION_DISABLED", "remote UAC credential injection is disabled by policy")
		return
	}

	if status, code, msg, ok := s.verifyStepUpTOTP(r.Context(), id, req.TOTPCode); !ok {
		if code == "ERR_INVALID_TOTP" {
			_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UAC_STEPUP_FAILED", m.ID, sess.TicketRef, map[string]string{
				"hostname":   m.Hostname,
				"session_id": sessionID,
			})
		}
		writeJSONError(w, status, code, msg)
		return
	}

	lease, ok := s.acquireAdminPAM(w, r, id, req.PAMDomain, req.PAMUsername, req.PAMPassword)
	if !ok {
		return
	}
	pamProv := lease.Source
	pamAcct := lease.Account

	var credsCopy *protocol.PAMCredentials
	if lease.Cred != nil {
		cp := *lease.Cred
		credsCopy = &cp
	}

	stream, err := s.hub.OpenSubStream(m.ID, protocol.StreamMagicUAC)
	if err != nil {
		if credsCopy != nil {
			credsCopy.Password = ""
		}
		lease.Release()
		slog.Warn("failed opening agent UAC stream", "machine_id", m.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint UAC stream")
		return
	}
	defer func() { _ = stream.Close() }()

	allowLogonUI := sess.SessionMode == protocol.SessionModeUnattended
	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op:           protocol.UACOpType,
		TypeMode:     mode,
		AllowLogonUI: allowLogonUI,
		TicketRef:    sess.TicketRef,
		Actor:        id.Subject,
		Credentials:  credsCopy,
	})
	if credsCopy != nil {
		credsCopy.Password = ""
	}
	if err != nil {
		lease.Release()
		slog.Warn("agent UAC type RPC failed", "machine_id", m.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", "endpoint UAC operation failed")
		return
	}
	if !resp.OK {
		lease.Release()
		httpStatus := http.StatusBadRequest
		if resp.Code == protocol.ErrCodeUACNotActive {
			httpStatus = http.StatusConflict
		}
		writeJSONError(w, httpStatus, defaultString(resp.Code, "ERR_UAC_TYPE_FAILED"), resp.Error)
		return
	}

	// Hold the OpenBao lease across a 30s approval window so password rotation does not fire before the operator clicks Yes.
	if s.uacLeases != nil {
		s.uacLeases.Hold(m.ID, lease, 30*time.Second)
	} else {
		lease.Release()
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UAC_CREDENTIAL_TYPED", m.ID, sess.TicketRef, map[string]any{
		"session_id":     sessionID,
		"hostname":       m.Hostname,
		"mode":           mode,
		"allow_logon_ui": allowLogonUI,
		"pam_provider":   pamProv,
		"pam_account":    pamAcct,
		"client_ip":      clientIPFromRequest(r),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"mode":         mode,
		"pam_provider": pamProv,
		"pam_account":  pamAcct,
	})
}

func (s *Server) lookupActiveViewerSessionForOperator(w http.ResponseWriter, r *http.Request, sessionID string, id *Identity) (Session, bool) {
	if s.relay == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_NO_RELAY", "session relay unavailable")
		return Session{}, false
	}
	sess, err := s.relay.lookupViewerSession(r.Context(), sessionID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "session not found")
		return Session{}, false
	}
	if id != nil && id.Role != RoleAdmin && sess.TechnicianID != id.Subject {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "cannot operate on another technician's session")
		return Session{}, false
	}
	if sess.Status != "active" {
		writeJSONError(w, http.StatusConflict, "ERR_SESSION_INACTIVE", "session is not active")
		return Session{}, false
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		writeJSONError(w, http.StatusGone, "ERR_SESSION_EXPIRED", "session has expired")
		return Session{}, false
	}
	return sess, true
}

func (s *Server) handleGetSessionViewerCaps(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	sessionID := r.PathValue("id")
	sess, ok := s.lookupActiveViewerSessionForOperator(w, r, sessionID, id)
	if !ok {
		return
	}

	m, err := s.store.GetMachine(r.Context(), sess.MachineID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
		return
	}
	pol, err := s.store.GetEffectivePolicy(r.Context(), m.GroupName)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading effective policy")
		return
	}

	canInjectPAM := id.Role == RoleAdmin && s.pam != nil && s.pam.Provider() != config.PAMProviderSystem && pol.AllowElevatedTerminal
	pamProvider := ""
	pamAccount := ""
	if canInjectPAM {
		st := s.pam.Status(id.SessionID, id.Subject)
		pamProvider = st.Provider
		pamAccount = st.Account
	}

	canUnlockUser := false
	unlockUser := ""
	if pol.AllowUnattendedUserUnlock && sess.SessionMode == protocol.SessionModeUnattended && sess.UnattendedGrantID != "" && s.unattended != nil && s.unattended.HasUnlockCredential(sess.UnattendedGrantID) {
		if grant, gErr := s.unattended.GetGrant(r.Context(), sess.UnattendedGrantID); gErr == nil && grant.Status == "approved" {
			canUnlockUser = true
			unlockUser = grant.ApprovedByUser
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"session_mode":    sess.SessionMode,
		"can_send_sas":    true,
		"can_inject_pam":  canInjectPAM,
		"pam_provider":    pamProvider,
		"pam_account":     pamAccount,
		"can_unlock_user": canUnlockUser,
		"unlock_user":     unlockUser,
	})
}

func (s *Server) handleSendSessionSAS(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	sessionID := r.PathValue("id")
	sess, ok := s.lookupActiveViewerSessionForOperator(w, r, sessionID, id)
	if !ok {
		return
	}

	m, _, ok := s.checkElevatedAppTarget(w, r, sess.MachineID)
	if !ok {
		return
	}

	stream, err := s.hub.OpenSubStream(m.ID, protocol.StreamMagicUAC)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", fmt.Sprintf("failed opening agent control stream: %v", err))
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op:        protocol.UACOpSendSAS,
		TicketRef: sess.TicketRef,
		Actor:     id.Subject,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", err.Error())
		return
	}
	if !resp.OK {
		writeJSONError(w, http.StatusBadRequest, defaultString(resp.Code, "ERR_SAS_FAILED"), resp.Error)
		return
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "SESSION_SAS_SENT", m.ID, sess.TicketRef, map[string]any{
		"session_id": sessionID,
		"hostname":   m.Hostname,
		"client_ip":  clientIPFromRequest(r),
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUnlockSessionUser(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	sessionID := r.PathValue("id")

	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}

	sess, ok := s.lookupActiveViewerSessionForOperator(w, r, sessionID, id)
	if !ok {
		return
	}
	if sess.SessionMode != protocol.SessionModeUnattended || sess.UnattendedGrantID == "" || s.unattended == nil {
		writeJSONError(w, http.StatusNotFound, protocol.ErrCodeNoUnlockCredential, "unlock credential is only available for approved unattended maintenance windows")
		return
	}

	m, pol, ok := s.checkElevatedAppTarget(w, r, sess.MachineID)
	if !ok {
		return
	}
	if !pol.AllowUnattendedUserUnlock {
		writeJSONError(w, http.StatusForbidden, "ERR_USER_UNLOCK_DISABLED", "user unlock credential is disabled by policy")
		return
	}

	grant, err := s.unattended.GetGrant(r.Context(), sess.UnattendedGrantID)
	if err != nil || grant.Status != "approved" {
		writeJSONError(w, http.StatusNotFound, protocol.ErrCodeNoUnlockCredential, "unattended maintenance window is no longer active")
		return
	}

	if !isUserSessionAllowedForGrant(grant.ApprovedByUser, m.LoggedInUser, m.SessionState) {
		writeJSONError(w, http.StatusConflict, protocol.ErrCodeDifferentUserLoggedIn, ErrDifferentUserLoggedIn.Error())
		return
	}

	dom, usr, pwd, ok := s.unattended.GetUnlockCredential(sess.UnattendedGrantID)
	if !ok || len(pwd) == 0 {
		writeJSONError(w, http.StatusNotFound, protocol.ErrCodeNoUnlockCredential, "no temporary user unlock password is available for this maintenance window")
		return
	}
	defer clear(pwd)

	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		if strings.EqualFold(strings.TrimSpace(m.SessionState), "no_user") || strings.TrimSpace(m.LoggedInUser) == "" {
			mode = protocol.UACTypeModeUserAndPassword
		} else {
			mode = protocol.UACTypeModePasswordOnly
		}
	}
	if mode != protocol.UACTypeModePasswordOnly && mode != protocol.UACTypeModeUserAndPassword {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", fmt.Sprintf("unsupported unlock mode %q", mode))
		return
	}

	credsCopy := &protocol.PAMCredentials{
		Domain:   dom,
		Username: usr,
		Password: string(pwd),
	}
	defer func() {
		credsCopy.Password = ""
	}()

	stream, err := s.hub.OpenSubStream(m.ID, protocol.StreamMagicUAC)
	if err != nil {
		slog.Warn("failed opening agent unlock stream", "machine_id", m.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint UAC stream")
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentUACRPC(stream, protocol.UACInjectionRequest{
		Op:           protocol.UACOpType,
		TypeMode:     mode,
		AllowLogonUI: true,
		LogonUIOnly:  true,
		ExpectedUser: grant.ApprovedByUser,
		TicketRef:    sess.TicketRef,
		Actor:        id.Subject,
		Credentials:  credsCopy,
	})
	credsCopy.Password = ""
	clear(pwd)

	if err != nil {
		slog.Warn("agent unlock RPC failed", "machine_id", m.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_UAC_RPC", "endpoint UAC operation failed")
		return
	}
	if !resp.OK {
		httpStatus := http.StatusBadRequest
		if resp.Code == protocol.ErrCodeUACNotActive {
			httpStatus = http.StatusConflict
		}
		writeJSONError(w, httpStatus, defaultString(resp.Code, "ERR_UNLOCK_FAILED"), resp.Error)
		return
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "UNATTENDED_USER_UNLOCK_INJECTED", m.ID, sess.TicketRef, map[string]any{
		"session_id":       sessionID,
		"grant_id":         sess.UnattendedGrantID,
		"approved_by_user": grant.ApprovedByUser,
		"mode":             mode,
		"client_ip":        clientIPFromRequest(r),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"mode":    mode,
		"account": grant.ApprovedByUser,
	})
}

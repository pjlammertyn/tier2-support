package console

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

// Server wires all Console REST, WebSocket, auth, relay, unattended, and static UI handlers.
type Server struct {
	cfg        *config.ConsoleConfig
	store      *Store
	hub        *Hub
	relay      *Relay
	unattended *UnattendedManager
	releases   *ReleaseManager
	branding   *BrandingManager
	terminals  *TerminalManager
	pam        *PAMManager
	uacLeases  *uacLeaseRegistry
	sessions   *SessionManager
	oidc       *OIDCAuthenticator
	ad         *ADAuthenticator
	caCert       *x509.Certificate
	caSigner     crypto.Signer
	startedAt    time.Time
	enrollLimits *authRateLimiter
}

// NewServer builds the complete Console HTTP handler graph.
func NewServer(
	cfg *config.ConsoleConfig,
	store *Store,
	hub *Hub,
	relay *Relay,
	unattended *UnattendedManager,
	releases *ReleaseManager,
	sessions *SessionManager,
	oidcAuth *OIDCAuthenticator,
	adAuth *ADAuthenticator,
) (*Server, error) {
	bm := NewBrandingManager(cfg.Branding, store, hub)
	if hub != nil {
		hub.SetBranding(bm)
	}
	pm, err := NewPAMManager(cfg.PAM)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:        cfg,
		store:      store,
		hub:        hub,
		relay:      relay,
		unattended: unattended,
		releases:   releases,
		branding:   bm,
		terminals:  NewTerminalManager(store, hub),
		pam:        pm,
		uacLeases:  newUACLeaseRegistry(),
		sessions:   sessions,
		oidc:         oidcAuth,
		ad:           adAuth,
		startedAt:    time.Now().UTC(),
		enrollLimits: newAuthRateLimiter(10, 5*time.Minute, 5*time.Minute),
	}
	if cfg.Server.AgentCACertPath != "" && cfg.Server.AgentCAKeyPath != "" {
		if err := s.loadAgentCA(cfg.Server.AgentCACertPath, cfg.Server.AgentCAKeyPath); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Close stops background Console goroutines and scrubs in-memory caches.
func (s *Server) Close() {
	if s.pam != nil {
		s.pam.Close()
	}
	if s.relay != nil {
		s.relay.Close()
	}
}

// SetAgentCA injects an in-memory or test Agent CA certificate and signer.
func (s *Server) SetAgentCA(cert *x509.Certificate, signer crypto.Signer) {
	s.caCert = cert
	s.caSigner = signer
}

// SetPAMManager replaces the Server's PAMManager (used in tests).
func (s *Server) SetPAMManager(pm *PAMManager) {
	if s.pam != nil && s.pam != pm {
		s.pam.Close()
	}
	s.pam = pm
}

func (s *Server) loadAgentCA(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading agent CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading agent CA key: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("invalid PEM in agent CA cert")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parsing agent CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("invalid PEM in agent CA key")
	}
	var signer crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		if ks, ok := k.(crypto.Signer); ok {
			signer = ks
		}
	} else if k, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		signer = k
	} else if k, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		signer = k
	}
	if signer == nil {
		return fmt.Errorf("unsupported agent CA private key format")
	}
	s.caCert = cert
	s.caSigner = signer
	return nil
}

// Handler returns the root HTTP handler with security headers and RBAC middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("GET /auth/providers", s.handleAuthProviders)
	mux.Handle("GET /auth/me", s.sessions.RequireAuth(http.HandlerFunc(s.handleAuthMe)))
	mux.HandleFunc("POST /auth/logout", s.handleLogout)
	mux.HandleFunc("GET /auth/oidc/login", s.oidc.HandleLogin)
	mux.HandleFunc("GET /auth/oidc/callback", s.oidc.HandleCallback)
	mux.HandleFunc("POST /auth/ad/login", s.ad.HandleLogin)

	// Branding endpoints (GET is public so login screen renders configured logo and title)
	mux.HandleFunc("GET /api/branding", s.handleGetBranding)
	mux.HandleFunc("GET /api/branding/logo", s.handleGetBrandingLogo)

	// Agent enrollment & mTLS endpoints
	mux.HandleFunc("POST /api/enroll", s.handleEnroll)
	mux.HandleFunc("GET /ws/agent", s.hub.HandleAgentWS)
	mux.HandleFunc("GET /api/releases/{id}/binary", func(w http.ResponseWriter, r *http.Request) {
		s.releases.HandleAgentDownload(w, r, r.PathValue("id"))
	})

	// Fleet & Support Session endpoints
	allRoles := RequireRoles(RoleAdmin, RoleTechnician, RoleAuditor)
	techRoles := RequireRoles(RoleAdmin, RoleTechnician)
	adminOnly := RequireRoles(RoleAdmin)
	auditRoles := RequireRoles(RoleAdmin, RoleAuditor)

	// UI WebSocket & Viewer reverse proxy
	if s.relay != nil && strings.TrimSpace(s.cfg.Server.ViewerPublicHost) != "" && s.sessions != nil {
		s.relay.ConfigureViewerHost(s.cfg.Server.ViewerPublicHost, s.sessions.secret)
	}
	mux.Handle("GET /ws/ui", s.sessions.RequireAuth(http.HandlerFunc(s.hub.HandleUIWS)))
	mux.Handle("/viewer/", s.viewerEntryHandler(techRoles))

	mux.Handle("GET /api/machines", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListMachines))))
	mux.Handle("GET /api/machines/{id}/details", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleGetMachineDetails))))
	mux.Handle("PUT /api/machines/{id}/comments", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleUpdateMachineComments))))
	mux.Handle("PUT /api/machines/{id}/metadata", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleUpdateMachineMetadata))))
	mux.Handle("POST /api/machines/{id}/approve", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleApproveMachine))))
	mux.Handle("POST /api/machines/{id}/revoke", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleRevokeMachine))))
	mux.Handle("DELETE /api/machines/{id}", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleDeleteMachine))))
	mux.Handle("GET /api/groups", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListGroups))))
	mux.Handle("POST /api/groups/rename", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleRenameGroup))))
	mux.Handle("GET /api/stats", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleGetStats))))
	mux.Handle("GET /api/sessions", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListSessions))))
	mux.Handle("POST /api/machines/{id}/sessions/start", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleStartSession))))
	mux.Handle("POST /api/machines/{id}/sessions/stop", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleStopSession))))
	mux.Handle("GET /api/pam/status", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handlePAMStatus))))
	mux.Handle("POST /api/pam/unlock", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handlePAMUnlock))))
	mux.Handle("POST /api/pam/clear", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handlePAMClear))))

	mux.Handle("GET /api/elevated-apps/presets", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleListElevatedAppPresets))))
	mux.Handle("GET /api/machines/{id}/apps", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleListMachineElevatedApps))))
	mux.Handle("POST /api/machines/{id}/apps/launch", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleLaunchMachineElevatedApp))))
	mux.Handle("POST /api/machines/{id}/apps/stop", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleStopMachineElevatedApp))))
	mux.Handle("GET /api/machines/{id}/uac/status", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleGetMachineUACStatus))))
	mux.Handle("POST /api/machines/{id}/uac/inject", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleInjectMachineUAC))))
	mux.Handle("POST /api/machines/{id}/uac/cancel", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleCancelMachineUAC))))
	mux.Handle("POST /api/sessions/{id}/uac/type", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleTypeSessionUAC))))
	mux.Handle("GET /api/sessions/{id}/viewer-caps", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleGetSessionViewerCaps))))
	mux.Handle("POST /api/sessions/{id}/sas", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleSendSessionSAS))))
	mux.Handle("POST /api/sessions/{id}/unlock-user", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleUnlockSessionUser))))

	mux.Handle("POST /api/machines/{id}/terminal/start", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleStartTerminal))))
	mux.Handle("GET /api/terminal/{terminal_id}/ws", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleTerminalWS))))
	mux.Handle("POST /api/terminal/{terminal_id}/stop", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleStopTerminal))))
	mux.Handle("GET /api/machines/{id}/files", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleListMachineFiles))))
	mux.Handle("POST /api/machines/{id}/files/list", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleListMachineFilesPost))))
	mux.Handle("GET /api/machines/{id}/files/history", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListMachineFileTransfers))))
	mux.Handle("POST /api/machines/{id}/files/mkdir", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleCreateMachineDir))))
	mux.Handle("POST /api/machines/{id}/files/upload", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleUploadMachineFile))))
	mux.Handle("POST /api/machines/{id}/files/download", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleDownloadMachineFilePost))))
	mux.Handle("POST /api/machines/{id}/update", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleDispatchUpdate))))

	// Unattended Support Governance endpoints
	mux.Handle("PUT /api/machines/{id}/unattended-policy", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleUpdateUnattendedPolicy))))
	mux.Handle("POST /api/machines/{id}/unattended/request", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleRequestUnattended))))
	mux.Handle("POST /api/unattended/grants/{grant_id}/revoke", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleRevokeGrant))))
	mux.Handle("GET /api/unattended/dashboard", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleUnattendedDashboard))))

	// Releases & Emergency Kill-Switch & Enrollment Token Minting
	mux.Handle("GET /api/enrollment-tokens", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleListEnrollmentTokens))))
	mux.Handle("POST /api/enrollment-tokens", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleCreateEnrollmentToken))))
	mux.Handle("DELETE /api/enrollment-tokens/{hash}", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleRevokeEnrollmentToken))))
	mux.Handle("GET /api/releases", s.sessions.RequireAuth(techRoles(http.HandlerFunc(s.handleListReleases))))
	mux.Handle("POST /api/releases", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.releases.HandleUpload))))
	mux.Handle("POST /api/releases/{id}/promote", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handlePromoteRelease))))
	mux.Handle("POST /api/emergency/kill-all", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleEmergencyKillAll))))

	// Audit Log & Chain Verification
	mux.Handle("GET /api/audit/logs", s.sessions.RequireAuth(auditRoles(http.HandlerFunc(s.handleListAuditLogs))))
	mux.Handle("GET /api/audit/verify", s.sessions.RequireAuth(auditRoles(http.HandlerFunc(s.handleVerifyAudit))))

	// Real-time Console + Agent Logs
	mux.Handle("GET /api/logs", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListLogs))))

	// Policies, Access Overview, Diagnostics & Deployment
	mux.Handle("GET /api/policies", s.sessions.RequireAuth(allRoles(http.HandlerFunc(s.handleListPolicies))))
	mux.Handle("PUT /api/policies", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleUpsertPolicy))))
	mux.Handle("DELETE /api/policies/{id}", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleDeletePolicy))))
	mux.Handle("GET /api/access/overview", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleAccessOverview))))
	mux.Handle("DELETE /api/access/sessions/{id}", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleRevokeUserSession))))
	mux.Handle("POST /api/access/totp/{username}/enroll", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleEnrollUserTOTP))))
	mux.Handle("DELETE /api/access/totp/{username}", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleResetUserTOTP))))
	mux.Handle("GET /api/diagnostics", s.sessions.RequireAuth(auditRoles(http.HandlerFunc(s.handleDiagnostics))))
	mux.Handle("GET /api/deployment/info", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleDeploymentInfo))))
	mux.Handle("GET /api/deployment/ca.crt", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleDeploymentCACert))))

	// Admin Branding Configuration
	mux.Handle("PUT /api/branding", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleUpdateBranding))))
	mux.Handle("DELETE /api/branding", s.sessions.RequireAuth(adminOnly(http.HandlerFunc(s.handleResetBranding))))

	// Embedded SPA Frontend
	mux.Handle("/", StaticHandler())

	allowDev := s.sessions != nil && s.sessions.devFallbackIdentity() != nil
	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.relay != nil {
			if vh := s.relay.viewerHostAddr(); vh != "" && normalizeHost(r.Host) == normalizeHost(vh) && !strings.HasPrefix(r.URL.Path, "/viewer/") {
				writeJSONError(w, http.StatusForbidden, "ERR_VIEWER_HOST_ONLY", "this hostname serves isolated viewer traffic only")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	return SecurityHeaders(CSRFProtection(allowDev)(rootHandler))
}

func (s *Server) viewerEntryHandler(techRoles func(http.Handler) http.Handler) http.Handler {
	mainHostHandler := s.sessions.RequireAuth(techRoles(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		vh := s.relay.viewerHostAddr()
		if vh == "" {
			s.relay.ServeViewer(w, r, id)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusForbidden, "ERR_VIEWER_HOST_REQUIRED", "viewer requests must use the configured viewer_public_host")
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/viewer/")
		parts := strings.SplitN(trimmed, "/", 2)
		if len(parts) == 0 || parts[0] == "" {
			writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "missing session_id")
			return
		}
		sessionID := parts[0]
		sess, err := s.relay.lookupViewerSession(r.Context(), sessionID)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "session not found")
			return
		}
		if id.Role != RoleAdmin && sess.TechnicianID != id.Subject {
			writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "session belongs to another technician")
			return
		}
		if (sess.Status != "active" && sess.Status != "awaiting_consent") || time.Now().UTC().After(sess.ExpiresAt) {
			writeJSONError(w, http.StatusGone, "ERR_SESSION_INACTIVE", "session is not active")
			return
		}
		tok, err := s.relay.MintViewerLaunchToken(sessionID, id.Subject, id.Role, id.SessionID, sess.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_VIEWER_TOKEN", "failed minting viewer launch token")
			return
		}
		scheme := "http"
		if isHTTPSRequest(r) {
			scheme = "https"
		}
		subPath := "/"
		if len(parts) == 2 && parts[1] != "" {
			subPath = "/" + parts[1]
		}
		q := r.URL.Query()
		q.Del("token")
		q.Set("t2v", tok)
		http.Redirect(w, r, scheme+"://"+vh+"/viewer/"+sessionID+subPath+"?"+q.Encode(), http.StatusSeeOther)
	})))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.relay == nil || !s.relay.isIsolatedViewerHost(r.Host) {
			mainHostHandler.ServeHTTP(w, r)
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/viewer/")
		parts := strings.SplitN(trimmed, "/", 2)
		if len(parts) == 0 || parts[0] == "" {
			writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "missing session_id")
			return
		}
		sessionID := parts[0]
		if t2v := r.URL.Query().Get("t2v"); t2v != "" {
			id, exp, ok := s.relay.ConsumeViewerLaunchToken(t2v, sessionID)
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "ERR_INVALID_VIEWER_TOKEN", "invalid or expired viewer launch token")
				return
			}
			if err := s.relay.issueViewerCookie(w, r, sessionID, id, exp); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "ERR_VIEWER_COOKIE", "failed issuing viewer cookie")
				return
			}
			q := r.URL.Query()
			q.Del("t2v")
			q.Del("token")
			dest := r.URL.Path
			if enc := q.Encode(); enc != "" {
				dest += "?" + enc
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		id, ok := s.relay.authenticateViewerCookie(r, sessionID)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "ERR_VIEWER_AUTH_REQUIRED", "isolated viewer authentication required")
			return
		}
		s.relay.ServeViewer(w, r, id)
	})
}

func (s *Server) handleAuthProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers":           s.cfg.Auth.Providers,
		"oidc_enabled":        s.cfg.Auth.OIDC.Enabled && s.oidc.provider != nil,
		"ad_enabled":          s.cfg.Auth.AD.Enabled && s.ad.client != nil,
		"require_totp_stepup": s.cfg.Auth.RequireMFA && s.cfg.Auth.AD.RequireTOTPStepUp,
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	writeJSON(w, http.StatusOK, id)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if id, err := s.sessions.Authenticate(r); err == nil {
		s.disconnectOperatorSession(id.SessionID, "logout")
		_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "AUTH_LOGOUT", "", "", nil)
	}
	s.sessions.ClearCookie(r.Context(), w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePAMStatus(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	if s.pam == nil {
		writeJSON(w, http.StatusOK, PAMStatusResponse{
			Provider: config.PAMProviderSystem,
			Account:  `NT AUTHORITY\SYSTEM`,
		})
		return
	}
	writeJSON(w, http.StatusOK, s.pam.Status(id.SessionID, id.Subject))
}

func (s *Server) handlePAMUnlock(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	if s.pam == nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_PAM_UNAVAILABLE", "PAM manager is not initialized")
		return
	}
	var req struct {
		Domain   string `json:"domain"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	st, err := s.pam.UnlockManual(id.SessionID, id.Subject, req.Domain, req.Username, req.Password)
	req.Password = ""
	if err != nil {
		code := "ERR_PAM_UNLOCK_FAILED"
		status := http.StatusBadRequest
		if errors.Is(err, ErrPAMCredentialsRequired) {
			code = protocol.ErrCodePAMCredentialsRequired
		} else if errors.Is(err, ErrPAMInvalidTarget) {
			code = "ERR_PAM_INVALID_TARGET"
		}
		writeJSONError(w, status, code, err.Error())
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "PAM_MANUAL_UNLOCKED", "", "", map[string]any{
		"pam_provider": st.Provider,
		"pam_account":  st.Account,
		"expires_at":   st.CacheExpiresAt,
		"client_ip":    clientIPFromRequest(r),
	})
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePAMClear(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	if s.pam != nil {
		s.pam.ClearSessionCache(id.SessionID)
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "PAM_MANUAL_CLEARED", "", "", map[string]any{
		"client_ip": clientIPFromRequest(r),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
}

type enrollRequest struct {
	HardwareUUID string `json:"hardware_uuid"`
	Hostname     string `json:"hostname"`
	LANIP        string `json:"lan_ip"`
	OSVersion    string `json:"os_version"`
	CSRPEM       string `json:"csr_pem"`
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if s.caCert == nil || s.caSigner == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_CA_UNCONFIGURED", "agent CA is not initialized")
		return
	}
	enrollIPKey := "enroll:" + clientIPFromRequest(r)
	now := time.Now().UTC()
	if s.enrollLimits.isLocked(enrollIPKey, now) {
		writeJSONError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many failed enrollment attempts; try again later")
		return
	}
	enrollKey := strings.TrimSpace(r.Header.Get("X-Enrollment-Key"))
	if enrollKey == "" {
		writeJSONError(w, http.StatusUnauthorized, "ERR_MISSING_ENROLL_KEY", "X-Enrollment-Key header is required")
		return
	}

	var req enrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid enrollment JSON")
		return
	}
	req.HardwareUUID = strings.TrimSpace(req.HardwareUUID)
	req.Hostname = strings.TrimSpace(req.Hostname)
	if req.HardwareUUID == "" || req.Hostname == "" || req.CSRPEM == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_ENROLLMENT", "hardware_uuid, hostname, and csr_pem are required")
		return
	}

	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_CSR", "invalid CSR PEM")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_CSR", "failed to parse CSR")
		return
	}
	if err := csr.CheckSignature(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_CSR_SIG", "CSR signature verification failed")
		return
	}
	// Reject weak public keys and omit KeyUsageKeyEncipherment for non-RSA keys.
	keyUsage := x509.KeyUsageDigitalSignature
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			writeJSONError(w, http.StatusBadRequest, "ERR_WEAK_KEY", "ECDSA key must be at least P-256")
			return
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			writeJSONError(w, http.StatusBadRequest, "ERR_WEAK_KEY", "RSA key must be at least 2048 bits")
			return
		}
		keyUsage |= x509.KeyUsageKeyEncipherment
	case ed25519.PublicKey:
	default:
		writeJSONError(w, http.StatusBadRequest, "ERR_UNSUPPORTED_KEY", "unsupported CSR public key type")
		return
	}

	// Check hardware_uuid uniqueness BEFORE consuming a single-use token.
	var existingID string
	if err := s.store.db.QueryRowContext(r.Context(), "SELECT id FROM machines WHERE hardware_uuid = ?", req.HardwareUUID).Scan(&existingID); err == nil && existingID != "" {
		writeJSONError(w, http.StatusConflict, "ERR_ALREADY_ENROLLED", "machine hardware_uuid is already enrolled; admin re-enrollment required")
		return
	}

	machineID := protocol.NewUUID()
	ok, err := s.store.ConsumeEnrollmentToken(r.Context(), enrollKey, machineID, s.cfg.Server.EnrollmentTokens)
	if err != nil || !ok {
		s.enrollLimits.recordFailure(enrollIPKey, now)
		_, _ = s.store.AppendAudit(r.Context(), req.Hostname, "agent", "AUTH_FAIL", "", "", map[string]string{
			"reason":    "invalid_enrollment_token",
			"client_ip": clientIPFromRequest(r),
		})
		writeJSONError(w, http.StatusForbidden, "ERR_INVALID_ENROLL_KEY", "invalid or already used enrollment key")
		return
	}
	s.enrollLimits.reset(enrollIPKey)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_CERT_SIGN", "failed generating serial")
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: machineID},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, csr.PublicKey, s.caSigner)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_CERT_SIGN", "failed signing agent certificate")
		return
	}
	sum := sha256.Sum256(derBytes)
	fp := hex.EncodeToString(sum[:])

	lanIP := req.LANIP
	if lanIP == "" {
		lanIP = strings.Split(r.RemoteAddr, ":")[0]
	}

	globalPol, polErr := s.store.GetGlobalPolicy(r.Context())
	if polErr != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_DB", "failed reading global policy")
		return
	}
	approvalStatus := "approved"
	if globalPol.RequireEnrollmentApproval {
		approvalStatus = "pending"
	}

	machine, err := s.store.UpsertEnrolledMachine(r.Context(), Machine{
		ID:              machineID,
		HardwareUUID:    req.HardwareUUID,
		Hostname:        req.Hostname,
		LANIP:           lanIP,
		OSVersion:       req.OSVersion,
		CertFingerprint: fp,
		ApprovalStatus:  approvalStatus,
		SessionState:    "offline",
	})
	if err != nil {
		if errors.Is(err, ErrMachineAlreadyEnrolled) {
			writeJSONError(w, http.StatusConflict, "ERR_ALREADY_ENROLLED", "machine hardware_uuid is already enrolled")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed storing enrolled machine")
		return
	}

	_, _ = s.store.AppendAudit(r.Context(), req.Hostname, "agent", "MACHINE_ENROLLED", machine.ID, "", map[string]string{
		"hardware_uuid":    machine.HardwareUUID,
		"cert_fingerprint": fp,
	})
	s.hub.BroadcastUI("MACHINE_UPDATED", machine)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	writeJSON(w, http.StatusCreated, map[string]string{
		"machine_id":      machine.ID,
		"client_cert_pem": string(certPEM),
		"fingerprint":     fp,
	})
}

var hexSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

type createEnrollmentTokenRequest struct {
	TTLMinutes int `json:"ttl_minutes"`
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	ttl := DefaultEnrollmentTokenTTL
	if r.Body != nil {
		var req createEnrollmentTokenRequest
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON payload")
			return
		}
		if req.TTLMinutes != 0 {
			minMins := int(MinEnrollmentTokenTTL / time.Minute)
			maxMins := int(MaxEnrollmentTokenTTL / time.Minute)
			if req.TTLMinutes < minMins || req.TTLMinutes > maxMins {
				writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_TTL", fmt.Sprintf("ttl_minutes must be between %d and %d", minMins, maxMins))
				return
			}
			ttl = time.Duration(req.TTLMinutes) * time.Minute
		}
	}

	token, tokenHash, expiresAt, err := s.store.CreateEnrollmentTokenWithOptions(r.Context(), id.Subject, ttl)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed generating enrollment token")
		return
	}
	expiresStr := expiresAt.Format(time.RFC3339)
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ENROLLMENT_TOKEN_CREATED", "", "", map[string]string{
		"token_hash": tokenHash,
		"expires_at": expiresStr,
	})
	writeJSON(w, http.StatusCreated, map[string]string{
		"enrollment_token": token,
		"token_hash":       tokenHash,
		"expires_at":       expiresStr,
	})
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListEnrollmentTokens(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing enrollment tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	tokenHash := strings.ToLower(strings.TrimSpace(r.PathValue("hash")))
	if !hexSHA256Re.MatchString(tokenHash) {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_TOKEN_HASH", "token hash must be 64 lowercase hex characters")
		return
	}
	revoked, err := s.store.RevokeEnrollmentToken(r.Context(), tokenHash)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed revoking enrollment token")
		return
	}
	if !revoked {
		writeJSONError(w, http.StatusNotFound, "ERR_TOKEN_NOT_FOUND", "active enrollment token not found")
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ENROLLMENT_TOKEN_REVOKED", "", "", map[string]string{
		"token_hash": tokenHash,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":    true,
		"token_hash": tokenHash,
	})
}

func (s *Server) handleListMachines(w http.ResponseWriter, r *http.Request) {
	machines, err := s.store.ListMachines(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing machines")
		return
	}
	for i := range machines {
		machines[i].Connected = s.hub.IsConnected(machines[i].ID)
	}
	writeJSON(w, http.StatusOK, machines)
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.hub.ListActiveSessions(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing sessions")
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

type startSessionRequest struct {
	TicketRef string `json:"ticket_ref"`
	Reason    string `json:"reason"`
	Mode      string `json:"mode"` // "attended" | "unattended"
}

func (s *Server) handleStartSession(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req startSessionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	req.TicketRef = strings.TrimSpace(req.TicketRef)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.TicketRef == "" && req.Reason == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_MISSING_TICKET_OR_REASON", "either ticket_ref or reason is required")
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = protocol.SessionModeAttended
	}
	if mode != protocol.SessionModeAttended && mode != protocol.SessionModeUnattended {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_MODE", "mode must be attended or unattended")
		return
	}

	machine, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed reading machine")
		return
	}
	if machine.ApprovalStatus == "pending" {
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device enrollment is pending administrator approval")
		return
	}
	if machine.ApprovalStatus == "revoked" {
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device access has been revoked")
		return
	}

	pol, err := s.store.GetEffectivePolicy(r.Context(), machine.GroupName)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_DB", "failed reading effective policy")
		return
	}
	if pol.RequireTicketRegex != "" {
		re, rxErr := regexp.Compile(pol.RequireTicketRegex)
		if rxErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_INVALID_POLICY", "invalid ticket policy regex")
			return
		}
		if !re.MatchString(req.TicketRef) {
			writeJSONError(w, http.StatusBadRequest, "ERR_TICKET_FORMAT", fmt.Sprintf("ticket reference must match policy regex %q", pol.RequireTicketRegex))
			return
		}
	}

	if !s.hub.IsConnected(machineID) {
		writeJSONError(w, http.StatusConflict, "ERR_AGENT_OFFLINE", "endpoint agent is offline")
		return
	}

	maxMins := pol.MaxSessionMinutes
	if maxMins <= 0 {
		maxMins = 60
	}
	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(maxMins) * time.Minute)
	var grantID string
	var grantSource string
	var approvedByUser string

	if mode == protocol.SessionModeUnattended {
		var authErr error
		grantID, grantSource, approvedByUser, expiresAt, authErr = s.unattended.AuthorizeUnattendedStart(r.Context(), machine, expiresAt)
		if authErr != nil {
			if errors.Is(authErr, ErrDifferentUserLoggedIn) {
				writeJSONError(w, http.StatusConflict, protocol.ErrCodeDifferentUserLoggedIn, authErr.Error())
				return
			}
			writeJSONError(w, http.StatusForbidden, "ERR_UNATTENDED_NOT_AUTHORIZED", authErr.Error())
			return
		}
	} else {
		// Anti-Self-Approval: if any pending unattended request exists, cancel and mark blocked_conflict.
		s.unattended.BlockPendingGrantsOnAttendedStart(r.Context(), machineID)
	}

	sessionID := protocol.NewUUID()
	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	hmacHex := hex.EncodeToString(hmacKey)

	consentStatus := "pending"
	initialStatus := "awaiting_consent"
	if mode == protocol.SessionModeUnattended {
		consentStatus = "unattended_authorized"
		initialStatus = "requested"
	}

	var nullableGrant sql.NullString
	if grantID != "" {
		nullableGrant = sql.NullString{String: grantID, Valid: true}
	}

	_, err = s.store.db.ExecContext(r.Context(), `
		INSERT INTO sessions (
			id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason,
			session_mode, unattended_grant_id, consent_status, status, relay_hmac_key, started_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, machineID, id.Subject, id.Name, id.Provider, req.TicketRef, req.Reason,
		mode, nullableGrant, consentStatus, initialStatus, hmacHex, now, expiresAt,
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed creating session")
		return
	}

	sess, err := s.hub.getSession(r.Context(), sessionID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed reading created session")
		return
	}
	_ = s.relay.RegisterSession(sess)

	cmd := protocol.StartSessionCommand{
		SessionID:              sessionID,
		SessionMode:            mode,
		TechnicianID:           id.Subject,
		TechnicianName:         id.Name,
		TicketRef:              req.TicketRef,
		Reason:                 req.Reason,
		RelayHMACKey:           hmacHex,
		ExpiresAt:              expiresAt,
		IdleTimeoutSecs:        900,
		ConsentTimeoutSecs:     pol.ConsentTimeoutSeconds,
		DisallowSystemFallback: !pol.AllowUnattendedSystemFallback,
		AllowRemoteUACControl:  pol.AllowRemoteUACControl,
		UnattendedGrantID:      grantID,
		ApprovedByUser:         approvedByUser,
	}
	if err := s.hub.SendCommand(machineID, protocol.MsgStartSession, sessionID, cmd); err != nil {
		s.relay.RemoveSession(sessionID)
		_, _ = s.store.db.ExecContext(r.Context(), "UPDATE sessions SET status = 'failed', end_reason = 'dispatch_failed', ended_at = ?, relay_hmac_key = NULL WHERE id = ?", time.Now().UTC(), sessionID)
		writeJSONError(w, http.StatusBadGateway, "ERR_DISPATCH_FAILED", "failed sending START_SESSION to agent")
		return
	}

	action := "SESSION_STARTED"
	if mode == protocol.SessionModeUnattended {
		action = "UNATTENDED_SESSION_STARTED"
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, action, machineID, req.TicketRef, map[string]any{
		"session_id":          sessionID,
		"session_mode":        mode,
		"reason":              req.Reason,
		"unattended_grant_id": grantID,
		"grant_source":        grantSource,
		"expires_at":          expiresAt.Format(time.RFC3339),
	})

	s.hub.BroadcastUI("SESSION_UPDATED", sess)
	writeJSON(w, http.StatusAccepted, sess)
}

func (s *Server) handleStopSession(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var body struct {
		SessionID         string `json:"session_id"`
		Reason            string `json:"reason"`
		CloseElevatedApps bool   `json:"close_elevated_apps"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body)

	query := "SELECT id FROM sessions WHERE machine_id = ? AND status IN ('requested', 'awaiting_consent', 'active')"
	args := []any{machineID}
	if body.SessionID != "" {
		query += " AND id = ?"
		args = append(args, body.SessionID)
	}
	rows, err := s.store.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed querying active sessions")
		return
	}
	var ids []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err == nil {
			ids = append(ids, sid)
		}
	}
	_ = rows.Close()

	reason := defaultString(strings.TrimSpace(body.Reason), "technician_stopped")
	for _, sid := range ids {
		if id.Role != RoleAdmin {
			if sess, err := s.hub.getSession(r.Context(), sid); err == nil && sess.TechnicianID != id.Subject {
				writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "cannot stop another technician's session")
				return
			}
		}
		_ = s.hub.SendCommand(machineID, protocol.MsgStopSession, "", protocol.StopSessionCommand{
			SessionID:         sid,
			Reason:            reason,
			CloseElevatedApps: body.CloseElevatedApps,
		})
		s.hub.finalizeSessionWithGrantRevoke(r.Context(), sid, reason, id.Subject, id.Role)
	}

	closedApps := 0
	if body.CloseElevatedApps && len(ids) > 0 && s.hub.IsConnected(machineID) {
		if stream, sErr := s.hub.OpenSubStream(machineID, protocol.StreamMagicElevatedApp); sErr == nil {
			resp, rpcErr := callAgentElevatedAppRPC(stream, protocol.ElevatedAppRequest{
				Op: protocol.ElevatedAppOpStop,
			})
			_ = stream.Close()
			if rpcErr == nil && resp.OK {
				closedApps = resp.Stopped
				if closedApps > 0 {
					_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ELEVATED_APP_STOPPED", machineID, "", map[string]any{
						"reason":    "session_stopped_by_operator",
						"stopped":   closedApps,
						"client_ip": clientIPFromRequest(r),
					})
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stopped":              len(ids),
		"closed_elevated_apps": closedApps,
	})
}

func (s *Server) handleUpdateUnattendedPolicy(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		UnattendedPredefined bool   `json:"unattended_predefined"`
		Justification        string `json:"justification"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	updated, err := s.unattended.UpdatePredefinedPolicy(r.Context(), machineID, req.UnattendedPredefined, req.Justification, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_POLICY", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleUpdateMachineComments(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		Comments string `json:"comments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	comments := strings.TrimSpace(req.Comments)
	if utf8.RuneCountInString(comments) > 2000 {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_COMMENTS", "comments must be 2000 characters or fewer")
		return
	}

	updated, err := s.store.UpdateMachineComments(r.Context(), machineID, comments)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed updating machine comments")
		return
	}
	if s.hub != nil {
		updated.Connected = s.hub.IsConnected(machineID)
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "MACHINE_COMMENTS_UPDATED", machineID, "", map[string]any{
		"comments": updated.Comments,
	})
	if s.hub != nil {
		s.hub.BroadcastUI("MACHINE_UPDATED", updated)
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRequestUnattended(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		TicketRef     string    `json:"ticket_ref"`
		Reason        string    `json:"reason"`
		ProposedStart time.Time `json:"proposed_start"`
		ProposedEnd   time.Time `json:"proposed_end"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}

	grant, err := s.unattended.RequestMaintenanceWindow(r.Context(), machineID, req.TicketRef, req.Reason, req.ProposedStart, req.ProposedEnd, id)
	if err != nil {
		if errors.Is(err, ErrActiveSessionConflict) {
			writeJSONError(w, http.StatusConflict, "ERR_ACTIVE_SESSION_EXISTS", err.Error())
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "ERR_UNATTENDED_REQUEST", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, grant)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	grantID := r.PathValue("grant_id")
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)

	grant, err := s.unattended.RevokeGrant(r.Context(), grantID, req.Reason, id)
	if err != nil {
		if errors.Is(err, ErrAccessDenied) {
			writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "not permitted to revoke this grant")
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "grant not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_REVOKE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (s *Server) handleUnattendedDashboard(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	data, err := s.unattended.GetDashboardData(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading unattended dashboard")
		return
	}
	// Restrict audit log records to admin/auditor roles.
	if id == nil || (id.Role != RoleAdmin && id.Role != RoleAuditor) {
		data.AuditLogs = nil
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) handleDispatchUpdate(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	var req struct {
		ReleaseID string `json:"release_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil || req.ReleaseID == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "release_id is required")
		return
	}
	if err := s.releases.DispatchUpdate(r.Context(), machineID, req.ReleaseID, id); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_UPDATE_DISPATCH", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"dispatched": true})
}

func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	rels, err := s.releases.ListReleases(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing releases")
		return
	}
	writeJSON(w, http.StatusOK, rels)
}

func (s *Server) handlePromoteRelease(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	rel, err := s.releases.Promote(r.Context(), r.PathValue("id"), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "release not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_PROMOTE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rel)
}

func (s *Server) handleEmergencyKillAll(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)
	reason := defaultString(strings.TrimSpace(req.Reason), "emergency_kill_switch")

	if s.terminals != nil {
		s.terminals.CloseAll(reason)
	}
	if s.uacLeases != nil {
		s.uacLeases.ReleaseAll()
	}
	if s.unattended != nil {
		s.unattended.ClearAllUnlockCredentials()
	}
	if s.pam != nil {
		s.pam.ClearAllCaches()
	}
	s.relay.PurgeAll()
	s.hub.BroadcastCommand(protocol.MsgEmergencyKill, protocol.EmergencyKillCommand{Reason: reason})

	now := time.Now().UTC()
	var killedIDs []string
	var killedGrantIDs []string
	seenGrants := map[string]bool{}
	if idRows, qErr := s.store.db.QueryContext(r.Context(), `
		SELECT id, COALESCE(unattended_grant_id, '') FROM sessions WHERE status IN ('requested', 'awaiting_consent', 'active')`); qErr == nil {
		for idRows.Next() {
			var sid, gid string
			if idRows.Scan(&sid, &gid) == nil && sid != "" {
				killedIDs = append(killedIDs, sid)
				if gid != "" && !seenGrants[gid] {
					seenGrants[gid] = true
					killedGrantIDs = append(killedGrantIDs, gid)
				}
			}
		}
		_ = idRows.Close()
	}

	res, _ := s.store.db.ExecContext(r.Context(), `
		UPDATE sessions
		SET status = 'killed', ended_at = ?, end_reason = ?, ephemeral_token = NULL, relay_hmac_key = NULL, viewer_connected = 0
		WHERE status IN ('requested', 'awaiting_consent', 'active')`, now, reason)
	killedSessions, _ := res.RowsAffected()

	_, _ = s.store.db.ExecContext(r.Context(), `
		UPDATE unattended_grants
		SET status = 'revoked', revoked_by = ?, revoked_at = ?, revoke_reason = ?
		WHERE status = 'pending_user_approval'`, id.Subject, now, reason)

	if s.unattended != nil {
		for _, gid := range killedGrantIDs {
			s.unattended.RevokeGrantForStoppedSession(r.Context(), gid, id.Subject, id.Role, reason)
		}
	}

	for _, sid := range killedIDs {
		s.hub.broadcastSessionByID(r.Context(), sid)
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "EMERGENCY_KILL", "", "", map[string]any{
		"reason":          reason,
		"killed_sessions": killedSessions,
	})
	s.hub.BroadcastUI("EMERGENCY_KILL", map[string]any{
		"actor":           id.Subject,
		"reason":          reason,
		"killed_sessions": killedSessions,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"killed":          true,
		"killed_sessions": killedSessions,
	})
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	unattendedOnly := q.Get("unattended_only") == "true"
	actionFilter := strings.TrimSpace(q.Get("action"))

	isPaged := q.Get("paged") == "true" ||
		q.Get("page") != "" ||
		q.Get("page_size") != "" ||
		q.Get("sort_by") != "" ||
		q.Get("sort_dir") != "" ||
		q.Get("actor") != "" ||
		q.Get("from") != "" ||
		q.Get("to") != "" ||
		q.Get("q") != ""

	if isPaged {
		page, _ := strconv.Atoi(strings.TrimSpace(q.Get("page")))
		pageSize, _ := strconv.Atoi(strings.TrimSpace(q.Get("page_size")))
		res, err := s.store.QueryAuditLogs(r.Context(), AuditLogQuery{
			Action:         actionFilter,
			Actor:          strings.TrimSpace(q.Get("actor")),
			Search:         strings.TrimSpace(q.Get("q")),
			UnattendedOnly: unattendedOnly,
			From:           strings.TrimSpace(q.Get("from")),
			To:             strings.TrimSpace(q.Get("to")),
			SortBy:         strings.TrimSpace(q.Get("sort_by")),
			SortDir:        strings.TrimSpace(q.Get("sort_dir")),
			Page:           page,
			PageSize:       pageSize,
		})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed querying audit logs")
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	logs, err := s.store.ListAuditLogs(r.Context(), 250, unattendedOnly, actionFilter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing audit logs")
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.VerifyAuditChain(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_AUDIT_VERIFY", "failed verifying audit chain")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListLogs(w http.ResponseWriter, _ *http.Request) {
	if s.hub == nil || s.hub.LogBroker() == nil {
		writeJSON(w, http.StatusOK, []LogRecord{})
		return
	}
	writeJSON(w, http.StatusOK, s.hub.LogBroker().Snapshot())
}

func (s *Server) handleGetBranding(w http.ResponseWriter, r *http.Request) {
	resp, err := s.branding.GetResponse(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_BRANDING_LOAD", "failed loading branding settings")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetBrandingLogo(w http.ResponseWriter, r *http.Request) {
	logo, mime, err := s.branding.GetLogo(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_BRANDING_LOGO", "failed loading logo")
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logo)
}

func (s *Server) handleUpdateBranding(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	var req BrandingUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid branding JSON payload")
		return
	}
	resp, err := s.branding.Update(r.Context(), req, id)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BRANDING_INVALID", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleResetBranding(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	resp, err := s.branding.Reset(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_BRANDING_RESET", "failed resetting branding settings")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	days := 14
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			days = parsed
		}
	}
	stats, err := s.store.GetDashboardStats(r.Context(), s.hub, days)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_STATS", "failed computing console statistics")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGetMachineDetails(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	includeAudit := id.Role == RoleAdmin || id.Role == RoleAuditor

	details, err := s.store.GetMachineDetails(r.Context(), s.hub, machineID, includeAudit)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading machine details")
		return
	}
	writeJSON(w, http.StatusOK, details)
}

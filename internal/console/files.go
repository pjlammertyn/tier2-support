package console

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var windowsDrivePathRe = regexp.MustCompile(`^[A-Za-z]:([\\/].*)?$`)

func validateEndpointLocalPath(raw string, allowEmpty bool) error {
	p := strings.TrimSpace(raw)
	if p == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("path is required")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("path contains invalid control characters")
		}
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
		return fmt.Errorf("UNC and device paths are not allowed")
	}
	if !windowsDrivePathRe.MatchString(p) {
		return fmt.Errorf("path must be an absolute local drive path (e.g. C:\\Folder)")
	}
	rest := p[2:]
	if strings.Contains(rest, ":") {
		return fmt.Errorf("alternate data streams are not allowed")
	}
	for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("parent directory traversal ('..') is not allowed")
		}
	}
	return nil
}

func (s *Server) openFileStreamAndCheck(
	w http.ResponseWriter,
	r *http.Request,
	machineID string,
	needDirection string, // "" | "upload" | "download" | "mkdir"
) (Machine, Policy, bool) {
	m, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return Machine{}, Policy{}, false
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed reading device")
		return Machine{}, Policy{}, false
	}
	if m.ApprovalStatus != "approved" {
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device is not approved for file transfer")
		return Machine{}, Policy{}, false
	}
	pol, err := s.store.GetEffectivePolicy(r.Context(), m.GroupName)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading effective policy")
		return Machine{}, Policy{}, false
	}
	mode := pol.FileTransferMode
	if mode == "" {
		mode = "both"
	}
	if mode == "disabled" {
		writeJSONError(w, http.StatusForbidden, "ERR_FILE_TRANSFER_DISABLED", "file transfer is disabled by CyFun policy")
		return Machine{}, Policy{}, false
	}
	switch needDirection {
	case "upload":
		if mode == "download_only" {
			writeJSONError(w, http.StatusForbidden, "ERR_FILE_DIRECTION_DISABLED", "uploads to this device are disabled by policy (download_only)")
			return Machine{}, Policy{}, false
		}
	case "download":
		if mode == "upload_only" {
			writeJSONError(w, http.StatusForbidden, "ERR_FILE_DIRECTION_DISABLED", "downloads from this device are disabled by policy (upload_only)")
			return Machine{}, Policy{}, false
		}
	case "mkdir":
		if mode == "download_only" {
			writeJSONError(w, http.StatusForbidden, "ERR_FILE_DIRECTION_DISABLED", "directory creation is disabled under download_only policy")
			return Machine{}, Policy{}, false
		}
	}
	if !s.hub.IsConnected(machineID) {
		writeJSONError(w, http.StatusConflict, "ERR_AGENT_OFFLINE", "endpoint agent is offline")
		return Machine{}, Policy{}, false
	}
	return m, pol, true
}

// FileTransferProgressEvent carries real-time file transfer stage and byte progress for /ws/ui clients.
type FileTransferProgressEvent struct {
	TransferID string    `json:"transfer_id"`
	MachineID  string    `json:"machine_id"`
	Direction  string    `json:"direction"`
	Filename   string    `json:"filename"`
	Stage      string    `json:"stage"` // hashing | authenticating | relaying | verifying | completed | failed
	BytesSent  int64     `json:"bytes_sent"`
	TotalBytes int64     `json:"total_bytes"`
	Message    string    `json:"message,omitempty"`
	Error      string    `json:"error,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func sanitizeTransferID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 64 {
		return protocol.NewUUID()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return protocol.NewUUID()
		}
	}
	return s
}

func (s *Server) emitUploadProgress(ev FileTransferProgressEvent) {
	if s == nil || s.hub == nil || ev.TransferID == "" {
		return
	}
	ev.UpdatedAt = time.Now().UTC()
	s.hub.BroadcastUI("FILE_TRANSFER_PROGRESS", ev)
}

type uploadProgressReader struct {
	r          io.Reader
	sent       int64
	total      int64
	lastEmit   time.Time
	onProgress func(sent int64)
}

func (u *uploadProgressReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if n > 0 {
		u.sent += int64(n)
		now := time.Now()
		if u.onProgress != nil && (u.lastEmit.IsZero() || now.Sub(u.lastEmit) >= 200*time.Millisecond || u.sent >= u.total) {
			u.lastEmit = now
			u.onProgress(u.sent)
		}
	}
	return n, err
}

func (s *Server) acquireAdminPAM(
	w http.ResponseWriter,
	r *http.Request,
	id *Identity,
	domain, username, password string,
) (*PAMLease, bool) {
	if s.pam == nil {
		return &PAMLease{Account: `NT AUTHORITY\SYSTEM`, Source: config.PAMProviderSystem}, true
	}
	var sessID, subj string
	if id != nil {
		sessID = id.SessionID
		subj = id.Subject
	}
	lease, err := s.pam.Acquire(r.Context(), PAMAcquireInput{
		SessionID: sessID,
		Subject:   subj,
		Domain:    domain,
		Username:  username,
		Password:  password,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrPAMCredentialsRequired):
			writeJSONError(w, http.StatusForbidden, protocol.ErrCodePAMCredentialsRequired, err.Error())
		case errors.Is(err, ErrPAMInvalidTarget):
			writeJSONError(w, http.StatusBadRequest, "ERR_PAM_INVALID_TARGET", err.Error())
		default:
			slog.Warn("PAM credential acquisition failed", "actor", subj, "error", err)
			writeJSONError(w, http.StatusBadGateway, "ERR_PAM_UNAVAILABLE", "PAM credential provider unavailable")
		}
		return nil, false
	}
	return lease, true
}

func (s *Server) acquireFilePAM(
	w http.ResponseWriter,
	r *http.Request,
	id *Identity,
	pol Policy,
	machineID, totpCode, domain, username, password string,
) (*PAMLease, bool, bool) {
	if id == nil {
		writeJSONError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
		return nil, false, false
	}
	if id.Role != RoleAdmin {
		_, hasActive, err := s.activeSupportSessionForMachine(r.Context(), machineID, id.Subject)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
			return nil, false, false
		}
		if !hasActive {
			writeJSONError(w, http.StatusConflict, protocol.ErrCodeActiveSupportSessionRequired, "an active support session owned by you is required for technician file transfer")
			return nil, false, false
		}
		return &PAMLease{Account: "interactive-user", Source: "user"}, true, true
	}
	if !pol.AllowElevatedTerminal {
		_, hasActive, err := s.activeSupportSessionForMachine(r.Context(), machineID, id.Subject)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
			return nil, false, false
		}
		if !hasActive {
			writeJSONError(w, http.StatusForbidden, "ERR_ELEVATED_FILE_TRANSFER_DISABLED", "elevated file transfer is disabled by policy; start an active support session to use user context")
			return nil, false, false
		}
		return &PAMLease{Account: "interactive-user", Source: "user"}, true, true
	}
	if status, code, msg, ok := s.verifyStepUpTOTP(r.Context(), id, totpCode); !ok {
		writeJSONError(w, status, code, msg)
		return nil, false, false
	}
	lease, ok := s.acquireAdminPAM(w, r, id, domain, username, password)
	return lease, false, ok
}

func (s *Server) handleManualPAMFailure(id *Identity, code string) {
	if s.pam == nil || id == nil || s.pam.Provider() != config.PAMProviderManual {
		return
	}
	if code == protocol.ErrCodePAMInvalidCredentials || code == protocol.ErrCodePAMAccountLocked {
		s.pam.ClearSessionCache(id.SessionID)
	}
}

func pamHTTPStatusForCode(code string, fallback int) int {
	switch code {
	case protocol.ErrCodePAMInvalidCredentials:
		return http.StatusUnauthorized
	case protocol.ErrCodePAMAccountLocked, protocol.ErrCodePAMCredentialsRequired:
		return http.StatusForbidden
	case protocol.ErrCodePAMDCUnreachable:
		return http.StatusServiceUnavailable
	case protocol.ErrCodePAMLogonFailed:
		return http.StatusBadGateway
	default:
		return fallback
	}
}

func callAgentFileRPC(stream io.ReadWriteCloser, req protocol.FileTransferRequest) (protocol.FileTransferResponse, error) {
	env, err := protocol.NewEnvelope("FILE_REQ", "", req)
	if err != nil {
		return protocol.FileTransferResponse{}, err
	}
	if err := protocol.WriteFrame(stream, env); err != nil {
		return protocol.FileTransferResponse{}, err
	}
	respEnv, err := protocol.ReadFrame(stream)
	if err != nil {
		return protocol.FileTransferResponse{}, err
	}
	var resp protocol.FileTransferResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		return protocol.FileTransferResponse{}, err
	}
	return resp, nil
}

func (s *Server) executeFileRPCWithPAM(
	w http.ResponseWriter,
	r *http.Request,
	id *Identity,
	machineID string,
	pol Policy,
	totpCode, domain, username, password string,
	baseReq protocol.FileTransferRequest,
) (protocol.FileTransferResponse, string, string, bool) {
	for attempt := 0; attempt < 2; attempt++ {
		lease, userOnly, ok := s.acquireFilePAM(w, r, id, pol, machineID, totpCode, domain, username, password)
		if !ok {
			return protocol.FileTransferResponse{}, "", "", false
		}
		reqCopy := baseReq
		reqCopy.UserContextOnly = userOnly
		if !userOnly && lease.Cred != nil {
			cp := *lease.Cred
			reqCopy.Credentials = &cp
		}
		pamProv := lease.Source
		pamAcct := lease.Account

		stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicFileTransfer)
		if err != nil {
			if reqCopy.Credentials != nil {
				reqCopy.Credentials.Password = ""
			}
			lease.Release()
			slog.Warn("failed opening agent file stream", "machine_id", machineID, "error", err)
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint file stream")
			return protocol.FileTransferResponse{}, "", "", false
		}
		resp, err := callAgentFileRPC(stream, reqCopy)
		if reqCopy.Credentials != nil {
			reqCopy.Credentials.Password = ""
		}
		_ = stream.Close()
		lease.Release()
		if err != nil {
			slog.Warn("agent file RPC failed", "machine_id", machineID, "op", baseReq.Op, "error", err)
			writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_FILE_RPC", "endpoint file operation failed")
			return protocol.FileTransferResponse{}, "", "", false
		}

		if !resp.OK && attempt == 0 &&
			resp.Code == protocol.ErrCodePAMInvalidCredentials &&
			s.pam != nil && s.pam.CanRetryAuthFailure() {
			slog.Warn("OpenBao file RPC logon failed; retrying once after brief AD replication backoff", "machine_id", machineID, "op", baseReq.Op)
			select {
			case <-r.Context().Done():
				writeJSONError(w, http.StatusRequestTimeout, "ERR_CANCELED", "request canceled")
				return protocol.FileTransferResponse{}, "", "", false
			case <-time.After(1500 * time.Millisecond):
			}
			continue
		}
		if !resp.OK {
			s.handleManualPAMFailure(id, resp.Code)
		}
		return resp, pamProv, pamAcct, true
	}
	return protocol.FileTransferResponse{}, "", "", false
}

func (s *Server) handleListMachineFiles(w http.ResponseWriter, r *http.Request) {
	s.doListMachineFiles(w, r, strings.TrimSpace(r.URL.Query().Get("path")), "", "", "", "")
}

func (s *Server) handleListMachineFilesPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path        string `json:"path"`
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
	s.doListMachineFiles(w, r, strings.TrimSpace(req.Path), req.TOTPCode, req.PAMDomain, req.PAMUsername, req.PAMPassword)
}

func (s *Server) doListMachineFiles(w http.ResponseWriter, r *http.Request, reqPath, totpCode, pamDomain, pamUsername, pamPassword string) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	if err := validateEndpointLocalPath(reqPath, true); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PATH", err.Error())
		return
	}
	_, pol, ok := s.openFileStreamAndCheck(w, r, machineID, "")
	if !ok {
		return
	}
	resp, _, _, ok := s.executeFileRPCWithPAM(w, r, id, machineID, pol, totpCode, pamDomain, pamUsername, pamPassword, protocol.FileTransferRequest{
		Op:   protocol.FileOpList,
		Path: reqPath,
	})
	if !ok {
		return
	}
	if !resp.OK {
		writeJSONError(w, pamHTTPStatusForCode(resp.Code, http.StatusBadRequest), defaultString(resp.Code, "ERR_FILE_LIST"), resp.Error)
		return
	}
	mode := pol.FileTransferMode
	if mode == "" {
		mode = "both"
	}
	maxMB := pol.MaxFileTransferMB
	if maxMB <= 0 {
		maxMB = 50
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   resp.OK,
		"path":                 resp.Path,
		"parent":               resp.Parent,
		"entries":              resp.Entries,
		"policy_mode":          mode,
		"max_file_transfer_mb": maxMB,
	})
}

func (s *Server) handleCreateMachineDir(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	m, pol, ok := s.openFileStreamAndCheck(w, r, machineID, "mkdir")
	if !ok {
		return
	}
	var req struct {
		Path        string `json:"path"`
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

	req.Path = strings.TrimSpace(req.Path)
	if err := validateEndpointLocalPath(req.Path, false); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PATH", err.Error())
		return
	}
	ticketRef, reason, valid := s.resolveOperationJustification(w, r, pol, m.ID, req.TicketRef, req.Reason, "either ticket_ref or reason is required for audited file transfers")
	if !valid {
		return
	}

	resp, pamProv, pamAcct, ok := s.executeFileRPCWithPAM(w, r, id, machineID, pol, req.TOTPCode, req.PAMDomain, req.PAMUsername, req.PAMPassword, protocol.FileTransferRequest{
		Op:   protocol.FileOpMkdir,
		Path: req.Path,
	})
	if !ok {
		return
	}
	if !resp.OK {
		writeJSONError(w, pamHTTPStatusForCode(resp.Code, http.StatusBadRequest), defaultString(resp.Code, "ERR_MKDIR"), resp.Error)
		return
	}

	auditMeta := map[string]any{
		"hostname":  m.Hostname,
		"path":      resp.Path,
		"reason":    reason,
		"client_ip": clientIPFromRequest(r),
	}
	if pamProv != "" {
		auditMeta["pam_provider"] = pamProv
		auditMeta["pam_account"] = pamAcct
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "FILE_MKDIR", m.ID, ticketRef, auditMeta)
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleListMachineFileTransfers(w http.ResponseWriter, r *http.Request) {
	machineID := r.PathValue("id")
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	rows, err := s.store.ListMachineFileTransfers(r.Context(), machineID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed listing file transfers")
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleUploadMachineFile(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	m, pol, ok := s.openFileStreamAndCheck(w, r, machineID, "upload")
	if !ok {
		return
	}

	maxMB := pol.MaxFileTransferMB
	if maxMB <= 0 {
		maxMB = 50
	}
	maxBytes := int64(maxMB) << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+(4<<20))

	if err := r.ParseMultipartForm(4 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			slog.Warn("file upload exceeded policy size limit", "machine_id", machineID, "max_mb", maxMB, "error", err)
			writeJSONError(w, http.StatusRequestEntityTooLarge, "ERR_FILE_TOO_LARGE", fmt.Sprintf("upload exceeds policy limit of %d MB", maxMB))
			return
		}
		slog.Warn("file upload multipart parse failed", "machine_id", machineID, "error", err)
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_MULTIPART", fmt.Sprintf("invalid multipart upload: %v", err))
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	destDir := strings.TrimSpace(r.FormValue("dest_dir"))
	if err := validateEndpointLocalPath(destDir, false); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PATH", err.Error())
		return
	}
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))
	ticketRef, reason, valid := s.resolveOperationJustification(w, r, pol, m.ID, r.FormValue("ticket_ref"), r.FormValue("reason"), "either ticket_ref or reason is required for audited file transfers")
	if !valid {
		return
	}
	overwrite := strings.EqualFold(strings.TrimSpace(r.FormValue("overwrite")), "true")
	pamDomain := strings.TrimSpace(r.FormValue("pam_domain"))
	pamUsername := strings.TrimSpace(r.FormValue("pam_username"))
	pamPassword := r.FormValue("pam_password")
	defer func() { pamPassword = "" }()

	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_MISSING_FILE", "form field 'file' is required")
		return
	}
	defer func() { _ = file.Close() }()

	filename := cleanBaseFilename(hdr.Filename)
	if filename == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_FILENAME", "invalid filename")
		return
	}

	transferID := sanitizeTransferID(r.FormValue("transfer_id"))
	emit := func(stage string, sent, total int64, msg, errMsg string) {
		s.emitUploadProgress(FileTransferProgressEvent{
			TransferID: transferID,
			MachineID:  m.ID,
			Direction:  "upload",
			Filename:   filename,
			Stage:      stage,
			BytesSent:  sent,
			TotalBytes: total,
			Message:    msg,
			Error:      errMsg,
		})
	}

	// Spool uploaded bytes to a temporary file while calculating SHA-256 and enforcing exact size limit.
	tmp, err := os.CreateTemp("", "tier2-up-*")
	if err != nil {
		emit("failed", 0, hdr.Size, "", "failed buffering upload")
		writeJSONError(w, http.StatusInternalServerError, "ERR_TEMP_FILE", "failed buffering upload")
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	spoolTotal := hdr.Size
	if spoolTotal < 0 {
		spoolTotal = 0
	}
	emit("hashing", 0, spoolTotal, "Calculating SHA-256 checksum…", "")

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(file, maxBytes+1))
	if err != nil {
		emit("failed", 0, spoolTotal, "", err.Error())
		writeJSONError(w, http.StatusBadRequest, "ERR_UPLOAD_READ", err.Error())
		return
	}
	if written > maxBytes {
		msg := fmt.Sprintf("file exceeds policy limit of %d MB", maxMB)
		emit("failed", written, maxBytes, "", msg)
		writeJSONError(w, http.StatusRequestEntityTooLarge, "ERR_FILE_TOO_LARGE", msg)
		return
	}
	sumHex := hex.EncodeToString(hasher.Sum(nil))

	var resp protocol.FileTransferResponse
	var pamProv, pamAcct string
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			emit("failed", 0, written, "", err.Error())
			writeJSONError(w, http.StatusInternalServerError, "ERR_TEMP_FILE", err.Error())
			return
		}
		emit("authenticating", 0, written, "Acquiring PAM credentials and opening endpoint tunnel…", "")
		lease, userOnly, ok := s.acquireFilePAM(w, r, id, pol, machineID, totpCode, pamDomain, pamUsername, pamPassword)
		if !ok {
			emit("failed", 0, written, "", "PAM credential acquisition failed")
			return
		}
		pamProv = lease.Source
		pamAcct = lease.Account

		stream, sErr := s.hub.OpenSubStream(machineID, protocol.StreamMagicFileTransfer)
		if sErr != nil {
			lease.Release()
			slog.Warn("failed opening upload tunnel", "machine_id", machineID, "error", sErr)
			emit("failed", 0, written, "", "failed opening endpoint tunnel")
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint file stream")
			return
		}

		var credsCopy *protocol.PAMCredentials
		if !userOnly && lease.Cred != nil {
			cp := *lease.Cred
			credsCopy = &cp
		}
		reqEnv, mErr := protocol.NewEnvelope("FILE_REQ", "", protocol.FileTransferRequest{
			Op:              protocol.FileOpUpload,
			DestDir:         destDir,
			Filename:        filename,
			Size:            written,
			ExpectedSHA256:  sumHex,
			MaxBytes:        maxBytes,
			Overwrite:       overwrite,
			UserContextOnly: userOnly,
			Credentials:     credsCopy,
		})
		if credsCopy != nil {
			credsCopy.Password = ""
		}
		if mErr != nil || protocol.WriteFrame(stream, reqEnv) != nil {
			_ = stream.Close()
			lease.Release()
			slog.Warn("file upload failed writing header to endpoint", "machine_id", machineID, "filename", filename, "error", mErr)
			emit("failed", 0, written, "", "failed writing upload header to endpoint")
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_WRITE", "failed writing upload header to endpoint")
			return
		}

		emit("relaying", 0, written, "Streaming to endpoint…", "")

		// Read the agent's FILE_RESP concurrently while streaming upload bytes.
		type respResult struct {
			env protocol.Envelope
			err error
		}
		respCh := make(chan respResult, 1)
		go func() {
			env, rErr := protocol.ReadFrame(stream)
			respCh <- respResult{env: env, err: rErr}
		}()

		copyDone := make(chan error, 1)
		go func() {
			pr := &uploadProgressReader{
				r:     io.LimitReader(tmp, written),
				total: written,
				onProgress: func(sent int64) {
					emit("relaying", sent, written, "Streaming to endpoint…", "")
				},
			}
			n, cErr := io.CopyBuffer(stream, pr, make([]byte, 128<<10))
			if cErr == nil && n != written {
				cErr = io.ErrUnexpectedEOF
			}
			copyDone <- cErr
		}()

		var copyErr error
		var respRes respResult
		select {
		case respRes = <-respCh:
			_ = stream.Close()
			copyErr = <-copyDone
		case copyErr = <-copyDone:
			if copyErr != nil {
				slog.Warn("file upload stream copy interrupted; checking agent response", "machine_id", machineID, "filename", filename, "size_bytes", written, "error", copyErr)
			} else {
				emit("verifying", written, written, "Verifying SHA-256 on endpoint…", "")
			}
			respRes = <-respCh
			_ = stream.Close()
		}
		lease.Release()

		if respRes.err != nil {
			if copyErr != nil {
				slog.Warn("file upload stream write failed", "machine_id", machineID, "filename", filename, "error", copyErr)
				msg := fmt.Sprintf("failed streaming upload bytes: %v", copyErr)
				emit("failed", 0, written, "", msg)
				writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_WRITE", msg)
				return
			}
			slog.Warn("file upload confirmation read failed", "machine_id", machineID, "filename", filename, "error", respRes.err)
			msg := fmt.Sprintf("failed reading upload confirmation: %v", respRes.err)
			emit("failed", written, written, "", msg)
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_READ", msg)
			return
		}
		var parsed protocol.FileTransferResponse
		if err := respRes.env.DecodePayload(&parsed); err != nil {
			slog.Warn("file upload invalid response payload", "machine_id", machineID, "filename", filename, "error", err)
			emit("failed", written, written, "", "invalid upload response")
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_READ", "invalid upload response")
			return
		}
		resp = parsed

		if !resp.OK && attempt == 0 &&
			resp.Code == protocol.ErrCodePAMInvalidCredentials &&
			s.pam != nil && s.pam.CanRetryAuthFailure() {
			slog.Warn("OpenBao file upload logon failed; retrying once after brief AD replication backoff", "machine_id", machineID, "filename", filename)
			select {
			case <-r.Context().Done():
				emit("failed", 0, written, "", "request canceled")
				writeJSONError(w, http.StatusRequestTimeout, "ERR_CANCELED", "request canceled")
				return
			case <-time.After(1500 * time.Millisecond):
			}
			continue
		}
		if !resp.OK {
			s.handleManualPAMFailure(id, resp.Code)
		}
		break
	}

	sourceDesc := fmt.Sprintf("console:%s/%s", id.Subject, filename)
	destDesc := fmt.Sprintf("%s:%s", m.Hostname, strings.TrimRight(destDir, `/\`)+`\`+filename)
	if resp.Path != "" {
		destDesc = fmt.Sprintf("%s:%s", m.Hostname, resp.Path)
	}

	rec := FileTransferRecord{
		ID:              transferID,
		MachineID:       m.ID,
		Hostname:        m.Hostname,
		ActorID:         id.Subject,
		ActorRole:       id.Role,
		Direction:       "upload",
		SourcePath:      sourceDesc,
		DestinationPath: destDesc,
		Filename:        filename,
		SizeBytes:       written,
		SHA256:          sumHex,
		TicketRef:       ticketRef,
		Reason:          reason,
		Status:          "completed",
		CreatedAt:       time.Now().UTC(),
	}
	if !resp.OK {
		rec.Status = "failed"
		rec.ErrorMessage = resp.Error
	}
	_, _ = s.store.RecordFileTransfer(r.Context(), rec)
	auditMeta := map[string]any{
		"transfer_id": rec.ID,
		"hostname":    m.Hostname,
		"direction":   "upload",
		"from":        rec.SourcePath,
		"to":          rec.DestinationPath,
		"filename":    rec.Filename,
		"size_bytes":  rec.SizeBytes,
		"sha256":      rec.SHA256,
		"reason":      reason,
		"status":      rec.Status,
		"error":       rec.ErrorMessage,
		"client_ip":   clientIPFromRequest(r),
	}
	if pamProv != "" {
		auditMeta["pam_provider"] = pamProv
		auditMeta["pam_account"] = pamAcct
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "FILE_UPLOAD", m.ID, ticketRef, auditMeta)

	if !resp.OK {
		slog.Warn("file upload rejected by endpoint", "machine_id", machineID, "filename", filename, "code", resp.Code, "error", resp.Error)
		emit("failed", written, written, "", resp.Error)
		status := pamHTTPStatusForCode(resp.Code, http.StatusBadRequest)
		if resp.Code == "ERR_ALREADY_EXISTS" {
			status = http.StatusConflict
		}
		writeJSONError(w, status, defaultString(resp.Code, "ERR_UPLOAD_FAILED"), resp.Error)
		return
	}

	emit("completed", written, written, "Verified & committed", "")
	slog.Info("file upload completed", "machine_id", machineID, "hostname", m.Hostname, "filename", filename, "size_bytes", written, "sha256", sumHex, "actor", id.Subject)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleDownloadMachineFilePost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path        string `json:"path"`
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
	s.doDownloadMachineFile(w, r, strings.TrimSpace(req.Path), req.TicketRef, req.Reason, req.TOTPCode, req.PAMDomain, req.PAMUsername, req.PAMPassword)
}

func (s *Server) doDownloadMachineFile(
	w http.ResponseWriter,
	r *http.Request,
	remotePath, rawTicketRef, rawReason, totpCode, pamDomain, pamUsername, pamPassword string,
) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	m, pol, ok := s.openFileStreamAndCheck(w, r, machineID, "download")
	if !ok {
		return
	}

	if err := validateEndpointLocalPath(remotePath, false); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PATH", err.Error())
		return
	}
	ticketRef, reason, valid := s.resolveOperationJustification(w, r, pol, m.ID, rawTicketRef, rawReason, "either ticket_ref or reason is required for audited file transfers")
	if !valid {
		return
	}

	maxMB := pol.MaxFileTransferMB
	if maxMB <= 0 {
		maxMB = 50
	}
	maxBytes := int64(maxMB) << 20

	var (
		stream  io.ReadWriteCloser
		lease   *PAMLease
		resp    protocol.FileTransferResponse
		pamProv string
		pamAcct string
	)
	for attempt := 0; attempt < 2; attempt++ {
		var lOk, userOnly bool
		lease, userOnly, lOk = s.acquireFilePAM(w, r, id, pol, machineID, totpCode, pamDomain, pamUsername, pamPassword)
		if !lOk {
			return
		}
		pamProv = lease.Source
		pamAcct = lease.Account

		var sErr error
		stream, sErr = s.hub.OpenSubStream(machineID, protocol.StreamMagicFileTransfer)
		if sErr != nil {
			lease.Release()
			slog.Warn("failed opening download tunnel", "machine_id", machineID, "error", sErr)
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed opening endpoint file stream")
			return
		}

		var credsCopy *protocol.PAMCredentials
		if !userOnly && lease.Cred != nil {
			cp := *lease.Cred
			credsCopy = &cp
		}
		var rErr error
		resp, rErr = callAgentFileRPC(stream, protocol.FileTransferRequest{
			Op:              protocol.FileOpDownload,
			Path:            remotePath,
			MaxBytes:        maxBytes,
			UserContextOnly: userOnly,
			Credentials:     credsCopy,
		})
		if credsCopy != nil {
			credsCopy.Password = ""
		}
		if rErr != nil {
			_ = stream.Close()
			lease.Release()
			slog.Warn("agent file download RPC failed", "machine_id", machineID, "error", rErr)
			writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_FILE_RPC", "endpoint file operation failed")
			return
		}

		if !resp.OK && attempt == 0 &&
			resp.Code == protocol.ErrCodePAMInvalidCredentials &&
			s.pam != nil && s.pam.CanRetryAuthFailure() {
			_ = stream.Close()
			lease.Release()
			slog.Warn("OpenBao file download logon failed; retrying once after brief AD replication backoff", "machine_id", machineID)
			select {
			case <-r.Context().Done():
				writeJSONError(w, http.StatusRequestTimeout, "ERR_CANCELED", "request canceled")
				return
			case <-time.After(1500 * time.Millisecond):
			}
			continue
		}
		break
	}
	defer func() {
		if stream != nil {
			_ = stream.Close()
		}
		if lease != nil {
			lease.Release()
		}
	}()

	if !resp.OK {
		s.handleManualPAMFailure(id, resp.Code)
		status := pamHTTPStatusForCode(resp.Code, http.StatusBadRequest)
		switch resp.Code {
		case "ERR_NOT_FOUND":
			status = http.StatusNotFound
		case "ERR_FILE_TOO_LARGE":
			status = http.StatusRequestEntityTooLarge
		}
		writeJSONError(w, status, defaultString(resp.Code, "ERR_DOWNLOAD_FAILED"), resp.Error)
		return
	}
	if resp.Size > maxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "ERR_FILE_TOO_LARGE", fmt.Sprintf("file exceeds policy limit of %d MB", maxMB))
		return
	}

	filename := cleanBaseFilename(resp.Path)
	if filename == "" {
		filename = cleanBaseFilename(remotePath)
	}
	if filename == "" {
		filename = "download.bin"
	}

	// Spool downloaded payload locally to verify SHA-256 integrity before sending bytes or recording completion.
	tmp, err := os.CreateTemp("", "tier2-dn-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_TEMP_FILE", "failed buffering download")
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	received, err := io.CopyN(io.MultiWriter(tmp, hasher), stream, resp.Size)
	if err != nil {
		slog.Warn("incomplete download stream", "machine_id", machineID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_READ", "incomplete download stream from endpoint")
		return
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if resp.SHA256 != "" && !strings.EqualFold(actualSHA, resp.SHA256) {
		writeJSONError(w, http.StatusBadGateway, "ERR_HASH_MISMATCH", "download SHA-256 integrity verification failed")
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_TEMP_FILE", err.Error())
		return
	}

	resolvedRemote := resp.Path
	if resolvedRemote == "" {
		resolvedRemote = remotePath
	}
	rec := FileTransferRecord{
		ID:              protocol.NewUUID(),
		MachineID:       m.ID,
		Hostname:        m.Hostname,
		ActorID:         id.Subject,
		ActorRole:       id.Role,
		Direction:       "download",
		SourcePath:      fmt.Sprintf("%s:%s", m.Hostname, resolvedRemote),
		DestinationPath: fmt.Sprintf("console:%s/%s", id.Subject, filename),
		Filename:        filename,
		SizeBytes:       received,
		SHA256:          actualSHA,
		TicketRef:       ticketRef,
		Reason:          reason,
		Status:          "completed",
		CreatedAt:       time.Now().UTC(),
	}
	_, _ = s.store.RecordFileTransfer(r.Context(), rec)
	auditMeta := map[string]any{
		"transfer_id": rec.ID,
		"hostname":    m.Hostname,
		"direction":   "download",
		"from":        rec.SourcePath,
		"to":          rec.DestinationPath,
		"filename":    rec.Filename,
		"size_bytes":  rec.SizeBytes,
		"sha256":      rec.SHA256,
		"reason":      reason,
		"status":      rec.Status,
		"client_ip":   clientIPFromRequest(r),
	}
	if pamProv != "" {
		auditMeta["pam_provider"] = pamProv
		auditMeta["pam_account"] = pamAcct
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "FILE_DOWNLOAD", m.ID, ticketRef, auditMeta)

	w.Header().Set("Content-Type", "application/octet-stream")
	if disp := mime.FormatMediaType("attachment", map[string]string{"filename": filename}); disp != "" {
		w.Header().Set("Content-Disposition", disp)
	} else {
		w.Header().Set("Content-Disposition", "attachment")
	}
	w.Header().Set("Content-Length", strconv.FormatInt(received, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-File-SHA256", actualSHA)
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, tmp, received)
}

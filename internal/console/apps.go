package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"tier2-support/internal/protocol"
)

// ElevatedAppPreset describes a curated administrative GUI tool offered in the Web Console.
type ElevatedAppPreset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Executable  string   `json:"executable"`
	Args        []string `json:"args,omitempty"`
}

var builtInElevatedAppPresets = []ElevatedAppPreset{
	{
		ID:          "devmgmt",
		Name:        "Device Manager",
		Description: "Inspect hardware devices, drivers, and COM/USB ports.",
		Category:    "System",
		Executable:  `C:\Windows\System32\mmc.exe`,
		Args:        []string{"devmgmt.msc"},
	},
	{
		ID:          "services",
		Name:        "Services",
		Description: "Start, stop, and configure Windows services.",
		Category:    "System",
		Executable:  `C:\Windows\System32\mmc.exe`,
		Args:        []string{"services.msc"},
	},
	{
		ID:          "eventvwr",
		Name:        "Event Viewer",
		Description: "Inspect Application, Security, and System event logs.",
		Category:    "Diagnostics",
		Executable:  `C:\Windows\System32\mmc.exe`,
		Args:        []string{"eventvwr.msc"},
	},
	{
		ID:          "compmgmt",
		Name:        "Computer Management",
		Description: "Local users/groups, disk management, and scheduled tasks.",
		Category:    "System",
		Executable:  `C:\Windows\System32\mmc.exe`,
		Args:        []string{"compmgmt.msc"},
	},
	{
		ID:          "regedit",
		Name:        "Registry Editor",
		Description: "View and modify Windows registry keys with Tier2 admin rights.",
		Category:    "System",
		Executable:  `C:\Windows\regedit.exe`,
	},
	{
		ID:          "taskmgr",
		Name:        "Task Manager",
		Description: "Monitor processes, startup items, and resource usage.",
		Category:    "Diagnostics",
		Executable:  `C:\Windows\System32\Taskmgr.exe`,
	},
	{
		ID:          "control",
		Name:        "Control Panel",
		Description: "Classic Windows Control Panel applets.",
		Category:    "Configuration",
		Executable:  `C:\Windows\System32\control.exe`,
	},
	{
		ID:          "ncpa",
		Name:        "Network Connections",
		Description: "Configure network adapters, DNS, and VPN interfaces.",
		Category:    "Network",
		Executable:  `C:\Windows\System32\control.exe`,
		Args:        []string{"ncpa.cpl"},
	},
	{
		ID:          "appwiz",
		Name:        "Programs & Features",
		Description: "Inspect, repair, or uninstall installed software.",
		Category:    "Software",
		Executable:  `C:\Windows\System32\control.exe`,
		Args:        []string{"appwiz.cpl"},
	},
	{
		ID:          "cmd",
		Name:        "Command Prompt",
		Description: "Interactive elevated cmd.exe window on the user desktop.",
		Category:    "Shell",
		Executable:  `C:\Windows\System32\cmd.exe`,
	},
	{
		ID:          "powershell",
		Name:        "PowerShell",
		Description: "Interactive elevated Windows PowerShell window on the user desktop.",
		Category:    "Shell",
		Executable:  `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	},
}

// BuiltInElevatedAppPresets returns a copy of the curated elevated admin GUI presets.
func BuiltInElevatedAppPresets() []ElevatedAppPreset {
	out := make([]ElevatedAppPreset, len(builtInElevatedAppPresets))
	for i, p := range builtInElevatedAppPresets {
		cp := p
		if len(p.Args) > 0 {
			cp.Args = append([]string(nil), p.Args...)
		}
		out[i] = cp
	}
	return out
}

func findElevatedAppPreset(id string) (ElevatedAppPreset, bool) {
	target := strings.ToLower(strings.TrimSpace(id))
	if target == "" {
		return ElevatedAppPreset{}, false
	}
	for _, p := range builtInElevatedAppPresets {
		if p.ID == target {
			cp := p
			if len(p.Args) > 0 {
				cp.Args = append([]string(nil), p.Args...)
			}
			return cp, true
		}
	}
	return ElevatedAppPreset{}, false
}

func redactCommandArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	redactNext := false
	for i, a := range args {
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		out[i] = RedactTerminalCommand(a)
		lower := strings.ToLower(strings.TrimLeft(strings.TrimSpace(a), "-/"))
		switch lower {
		case "password", "passwd", "pwd", "pass", "token", "secret", "apikey", "api_key", "key":
			redactNext = true
		}
	}
	return out
}

func splitCommandArgs(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune

	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if quote != 0 {
			if r == '\\' && quote == '"' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\') {
				cur.WriteRune(runes[i+1])
				i++
				continue
			}
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
			continue
		}

		if unicode.IsSpace(r) {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			inToken = true
			continue
		}
		inToken = true
		cur.WriteRune(r)
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote in arguments", quote)
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func validateCustomExecutablePath(exe string) (string, error) {
	trimmed := strings.TrimSpace(exe)
	if trimmed == "" {
		return "", fmt.Errorf("executable path or preset is required")
	}
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) {
		return "", fmt.Errorf("UNC network executable paths are prohibited")
	}
	if len(trimmed) < 3 || !((trimmed[0] >= 'A' && trimmed[0] <= 'Z') || (trimmed[0] >= 'a' && trimmed[0] <= 'z')) || trimmed[1] != ':' || (trimmed[2] != '\\' && trimmed[2] != '/') {
		return "", fmt.Errorf("executable must be an absolute Windows drive path (e.g. C:\\Windows\\System32\\mmc.exe)")
	}
	normSlash := strings.ReplaceAll(trimmed, "/", `\`)
	for _, seg := range strings.Split(normSlash, `\`) {
		if seg == ".." {
			return "", fmt.Errorf("executable path must not contain '..' traversal segments")
		}
	}
	return normSlash, nil
}

func callAgentElevatedAppRPC(stream io.ReadWriteCloser, req protocol.ElevatedAppRequest) (protocol.ElevatedAppResponse, error) {
	env, err := protocol.NewEnvelope("APP_REQ", "", req)
	if err != nil {
		return protocol.ElevatedAppResponse{}, err
	}
	if err := protocol.WriteFrame(stream, env); err != nil {
		return protocol.ElevatedAppResponse{}, err
	}
	respEnv, err := protocol.ReadFrame(stream)
	if err != nil {
		return protocol.ElevatedAppResponse{}, err
	}
	var resp protocol.ElevatedAppResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		return protocol.ElevatedAppResponse{}, err
	}
	return resp, nil
}

func (s *Server) checkElevatedAppTarget(w http.ResponseWriter, r *http.Request, machineID string) (Machine, Policy, bool) {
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
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device is not approved for elevated app execution")
		return Machine{}, Policy{}, false
	}
	pol, err := s.store.GetEffectivePolicy(r.Context(), m.GroupName)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading effective policy")
		return Machine{}, Policy{}, false
	}
	if !s.hub.IsConnected(machineID) {
		writeJSONError(w, http.StatusConflict, "ERR_AGENT_OFFLINE", "endpoint agent is offline")
		return Machine{}, Policy{}, false
	}
	return m, pol, true
}

type activeSessionJustification struct {
	SessionID       string
	TicketRef       string
	Reason          string
	ViewerConnected bool
}

func (s *Server) activeSupportSessionForMachine(ctx context.Context, machineID, technicianID string) (activeSessionJustification, bool, error) {
	var out activeSessionJustification
	var viewerConnInt int
	query := `
		SELECT id, COALESCE(ticket_ref, ''), COALESCE(reason, ''), COALESCE(viewer_connected, 0)
		FROM sessions
		WHERE machine_id = ? AND status = 'active' AND expires_at > ?`
	args := []any{machineID, time.Now().UTC()}
	if strings.TrimSpace(technicianID) != "" {
		query += " AND technician_id = ?"
		args = append(args, technicianID)
	}
	query += " ORDER BY started_at DESC LIMIT 1"
	err := s.store.db.QueryRowContext(ctx, query, args...).Scan(&out.SessionID, &out.TicketRef, &out.Reason, &viewerConnInt)
	if errors.Is(err, sql.ErrNoRows) {
		return activeSessionJustification{}, false, nil
	}
	if err != nil {
		return activeSessionJustification{}, false, err
	}
	out.ViewerConnected = viewerConnInt != 0
	return out, true, nil
}

func (s *Server) hasActiveSupportSession(ctx context.Context, machineID string) (bool, error) {
	_, ok, err := s.activeSupportSessionForMachine(ctx, machineID, "")
	return ok, err
}

func (s *Server) hasConnectedSupportSession(ctx context.Context, machineID string) (bool, error) {
	return s.hasConnectedSupportSessionForOperator(ctx, machineID, "")
}

func (s *Server) hasConnectedSupportSessionForOperator(ctx context.Context, machineID, technicianID string) (bool, error) {
	sess, ok, err := s.activeSupportSessionForMachine(ctx, machineID, technicianID)
	if err != nil || !ok {
		return false, err
	}
	return sess.ViewerConnected, nil
}

func (s *Server) resolveOperationJustification(
	w http.ResponseWriter,
	r *http.Request,
	pol Policy,
	machineID, rawTicketRef, rawReason, missingMsg string,
) (string, string, bool) {
	ticketRef := strings.TrimSpace(rawTicketRef)
	reason := strings.TrimSpace(rawReason)

	activeSess, hasActive, err := s.activeSupportSessionForMachine(r.Context(), machineID, "")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
		return "", "", false
	}

	if hasActive {
		if ticketRef == "" {
			ticketRef = strings.TrimSpace(activeSess.TicketRef)
		}
		if reason == "" {
			reason = strings.TrimSpace(activeSess.Reason)
		}
		if ticketRef == "" && reason == "" {
			reason = fmt.Sprintf("Active support session %s", activeSess.SessionID)
		}
	} else if ticketRef == "" && reason == "" {
		if missingMsg == "" {
			missingMsg = "either ticket_ref or reason is required"
		}
		writeJSONError(w, http.StatusBadRequest, "ERR_MISSING_TICKET_OR_REASON", missingMsg)
		return "", "", false
	}

	if pat := strings.TrimSpace(pol.RequireTicketRegex); pat != "" {
		re, rxErr := regexp.Compile(pat)
		if rxErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_INVALID_POLICY", "configured ticket regex policy is invalid")
			return "", "", false
		}
		if !re.MatchString(ticketRef) {
			writeJSONError(w, http.StatusBadRequest, "ERR_TICKET_FORMAT", fmt.Sprintf("ticket reference must match policy regex %q", pat))
			return "", "", false
		}
	}
	return ticketRef, reason, true
}

func (s *Server) handleListElevatedAppPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, BuiltInElevatedAppPresets())
}

func (s *Server) handleListMachineElevatedApps(w http.ResponseWriter, r *http.Request) {
	machineID := r.PathValue("id")
	if _, _, ok := s.checkElevatedAppTarget(w, r, machineID); !ok {
		return
	}
	stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicElevatedApp)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", fmt.Sprintf("failed opening agent elevated app stream: %v", err))
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentElevatedAppRPC(stream, protocol.ElevatedAppRequest{
		Op: protocol.ElevatedAppOpList,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_APP_RPC", err.Error())
		return
	}
	if !resp.OK {
		writeJSONError(w, http.StatusBadRequest, defaultString(resp.Code, "ERR_APP_LIST"), resp.Error)
		return
	}
	apps := resp.Apps
	if apps == nil {
		apps = []protocol.ElevatedAppInfo{}
	}
	for i := range apps {
		apps[i].Args = redactCommandArgs(apps[i].Args)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"apps": apps,
	})
}

func (s *Server) handleLaunchMachineElevatedApp(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		Preset      string   `json:"preset"`
		Executable  string   `json:"executable"`
		Args        []string `json:"args"`
		ArgsLine    string   `json:"args_line"`
		WorkingDir  string   `json:"working_dir"`
		TicketRef   string   `json:"ticket_ref"`
		Reason      string   `json:"reason"`
		TOTPCode    string   `json:"totp_code"`
		PAMDomain   string   `json:"pam_domain"`
		PAMUsername string   `json:"pam_username"`
		PAMPassword string   `json:"pam_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}
	defer func() { req.PAMPassword = "" }()

	if id.Role != RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "elevated GUI app launch requires the admin role")
		return
	}

	m, pol, ok := s.checkElevatedAppTarget(w, r, machineID)
	if !ok {
		return
	}
	if !pol.AllowElevatedTerminal {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATED_APP_DISABLED", "elevated admin execution is disabled by policy")
		return
	}
	hasSess, sessErr := s.hasConnectedSupportSession(r.Context(), m.ID)
	if sessErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
		return
	}
	if !hasSess {
		writeJSONError(w, http.StatusConflict, protocol.ErrCodeActiveSupportSessionRequired, "an approved and connected support session (open viewer) is required on this device before launching elevated apps")
		return
	}
	var justOK bool
	req.TicketRef, req.Reason, justOK = s.resolveOperationJustification(w, r, pol, m.ID, req.TicketRef, req.Reason, "either ticket_ref or reason is required")
	if !justOK {
		return
	}

	if status, code, msg, ok := s.verifyStepUpTOTP(r.Context(), id, req.TOTPCode); !ok {
		if code == "ERR_INVALID_TOTP" {
			_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ELEVATED_APP_STEPUP_FAILED", m.ID, req.TicketRef, map[string]string{
				"hostname": m.Hostname,
			})
		}
		writeJSONError(w, status, code, msg)
		return
	}

	workingDir := strings.TrimSpace(req.WorkingDir)
	if err := validateEndpointLocalPath(workingDir, true); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PATH", fmt.Sprintf("invalid working_dir: %v", err))
		return
	}

	var presetID, executable string
	var args []string
	if strings.TrimSpace(req.Preset) != "" {
		preset, found := findElevatedAppPreset(req.Preset)
		if !found {
			writeJSONError(w, http.StatusBadRequest, "ERR_UNKNOWN_PRESET", fmt.Sprintf("unknown elevated app preset %q", req.Preset))
			return
		}
		presetID = preset.ID
		executable = preset.Executable
		args = preset.Args
	} else {
		validExe, err := validateCustomExecutablePath(req.Executable)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, protocol.ErrCodeInvalidExecutable, err.Error())
			return
		}
		executable = validExe
		if len(req.Args) > 0 {
			args = append([]string(nil), req.Args...)
		} else if strings.TrimSpace(req.ArgsLine) != "" {
			parsedArgs, aErr := splitCommandArgs(req.ArgsLine)
			if aErr != nil {
				writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_ARGS", aErr.Error())
				return
			}
			args = parsedArgs
		}
	}

	maxMins := pol.MaxTerminalMinutes
	if maxMins <= 0 {
		maxMins = 15
	}
	expiresAt := time.Now().UTC().Add(time.Duration(maxMins) * time.Minute)
	appID := protocol.NewUUID()

	var (
		resp    protocol.ElevatedAppResponse
		pamProv string
		pamAcct string
	)
	for attempt := 0; attempt < 2; attempt++ {
		lease, ok := s.acquireAdminPAM(w, r, id, req.PAMDomain, req.PAMUsername, req.PAMPassword)
		if !ok {
			return
		}
		pamProv = lease.Source
		pamAcct = lease.Account

		var credsCopy *protocol.PAMCredentials
		if lease.Cred != nil {
			cp := *lease.Cred
			credsCopy = &cp
		}

		stream, sErr := s.hub.OpenSubStream(machineID, protocol.StreamMagicElevatedApp)
		if sErr != nil {
			if credsCopy != nil {
				credsCopy.Password = ""
			}
			lease.Release()
			writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", fmt.Sprintf("failed opening agent elevated app stream: %v", sErr))
			return
		}

		rpcResp, rErr := callAgentElevatedAppRPC(stream, protocol.ElevatedAppRequest{
			Op:          protocol.ElevatedAppOpLaunch,
			AppID:       appID,
			Preset:      presetID,
			Executable:  executable,
			Args:        args,
			WorkingDir:  workingDir,
			TicketRef:   req.TicketRef,
			Actor:       id.Subject,
			ExpiresAt:   expiresAt,
			Credentials: credsCopy,
		})
		if credsCopy != nil {
			credsCopy.Password = ""
		}
		_ = stream.Close()
		lease.Release()
		if rErr != nil {
			writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_APP_RPC", rErr.Error())
			return
		}
		resp = rpcResp

		if !resp.OK && attempt == 0 &&
			resp.Code == protocol.ErrCodePAMInvalidCredentials &&
			s.pam != nil && s.pam.CanRetryAuthFailure() {
			slog.Warn("OpenBao elevated app logon failed; retrying once after brief AD replication backoff", "machine_id", machineID, "executable", executable)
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

	if !resp.OK {
		s.handleManualPAMFailure(id, resp.Code)
		status := pamHTTPStatusForCode(resp.Code, http.StatusBadRequest)
		if resp.Code == protocol.ErrCodeNoActiveSession || resp.Code == protocol.ErrCodeSessionLocked || resp.Code == protocol.ErrCodeActiveSupportSessionRequired {
			status = http.StatusConflict
		}
		writeJSONError(w, status, defaultString(resp.Code, "ERR_APP_LAUNCH"), resp.Error)
		return
	}

	redactedArgs := redactCommandArgs(args)
	pid := 0
	if resp.App != nil {
		pid = resp.App.PID
		resp.App.Args = redactCommandArgs(resp.App.Args)
	}
	auditMeta := map[string]any{
		"app_id":       appID,
		"hostname":     m.Hostname,
		"preset":       presetID,
		"executable":   executable,
		"args":         redactedArgs,
		"working_dir":  workingDir,
		"reason":       req.Reason,
		"pid":          pid,
		"pam_provider": pamProv,
		"pam_account":  pamAcct,
		"expires_at":   expiresAt.Format(time.RFC3339),
		"client_ip":    clientIPFromRequest(r),
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ELEVATED_APP_LAUNCHED", m.ID, req.TicketRef, auditMeta)

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":           true,
		"app":          resp.App,
		"pam_provider": pamProv,
		"pam_account":  pamAcct,
	})
}

func (s *Server) handleStopMachineElevatedApp(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")
	if id.Role != RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "stopping elevated GUI apps requires the admin role")
		return
	}
	var req struct {
		AppID  string `json:"app_id"`
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)

	m, _, ok := s.checkElevatedAppTarget(w, r, machineID)
	if !ok {
		return
	}
	stream, err := s.hub.OpenSubStream(machineID, protocol.StreamMagicElevatedApp)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", err.Error())
		return
	}
	defer func() { _ = stream.Close() }()

	resp, err := callAgentElevatedAppRPC(stream, protocol.ElevatedAppRequest{
		Op:    protocol.ElevatedAppOpStop,
		AppID: strings.TrimSpace(req.AppID),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_AGENT_APP_RPC", err.Error())
		return
	}
	if !resp.OK {
		status := http.StatusBadRequest
		if resp.Code == "ERR_NOT_FOUND" {
			status = http.StatusNotFound
		}
		writeJSONError(w, status, defaultString(resp.Code, "ERR_APP_STOP"), resp.Error)
		return
	}

	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "ELEVATED_APP_STOPPED", m.ID, "", map[string]any{
		"hostname":  m.Hostname,
		"app_id":    strings.TrimSpace(req.AppID),
		"stopped":   resp.Stopped,
		"reason":    defaultString(strings.TrimSpace(req.Reason), "operator_stopped"),
		"client_ip": clientIPFromRequest(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stopped": resp.Stopped,
	})
}

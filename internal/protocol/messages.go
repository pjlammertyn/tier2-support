package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"tier2-support/internal/branding"
)

const (
	// MaxControlFrameBytes bounds length-prefixed JSON control frames on yamux Stream 1.
	MaxControlFrameBytes = 4 << 20 // 4 MiB

	// Session modes.
	SessionModeAttended   = "attended"
	SessionModeUnattended = "unattended"

	// Console -> Agent command types.
	MsgStartSession              = "START_SESSION"
	MsgStopSession               = "STOP_SESSION"
	MsgRotateToken               = "ROTATE_TOKEN"
	MsgUpdateRelayTarget         = "UPDATE_RELAY_TARGET"
	MsgRequestUnattendedApproval = "REQUEST_UNATTENDED_APPROVAL"
	MsgCancelUnattendedApproval  = "CANCEL_UNATTENDED_APPROVAL"
	MsgDeployUpdate              = "DEPLOY_UPDATE"
	MsgEmergencyKill             = "EMERGENCY_KILL"
	MsgSyncBranding              = "SYNC_BRANDING"

	// Agent -> Console event types.
	MsgHeartbeat                = "HEARTBEAT"
	MsgConsentResult            = "CONSENT_RESULT"
	MsgUnattendedApprovalResult = "UNATTENDED_APPROVAL_RESULT"
	MsgSessionReady             = "SESSION_READY"
	MsgSessionStopped           = "SESSION_STOPPED"
	MsgSessionViewerState       = "SESSION_VIEWER_STATE"
	MsgUpdateResult             = "UPDATE_RESULT"
	MsgIntegrityViolation       = "INTEGRITY_VIOLATION"
	MsgLogEntry                 = "LOG_ENTRY"

	// Multiplexed Yamux sub-stream 4-byte prefixes (streams without these headers route to TailRemote HTTP).
	StreamMagicTerminal     = "T2TR"
	StreamMagicFileTransfer = "T2FS"
	StreamMagicElevatedApp  = "T2EA"
	StreamMagicUAC          = "T2UA"

	// Managed terminal privilege tiers & shells.
	TerminalPrivilegeUser     = "user"
	TerminalPrivilegeElevated = "elevated"
	TerminalShellPowerShell   = "powershell"
	TerminalShellCMD          = "cmd"

	// Managed terminal stream frame types (carried as length-prefixed JSON envelopes on T2TR streams).
	MsgTermOpen   = "TERM_OPEN"
	MsgTermReady  = "TERM_READY"
	MsgTermInput  = "TERM_INPUT"
	MsgTermOutput = "TERM_OUTPUT"
	MsgTermResize = "TERM_RESIZE"
	MsgTermClose  = "TERM_CLOSE"
	MsgTermError  = "TERM_ERROR"

	// File transfer RPC operations (carried on T2FS streams).
	FileOpList     = "list"
	FileOpMkdir    = "mkdir"
	FileOpDownload = "download"
	FileOpUpload   = "upload"

	// PAM elevation / logon error codes shared across Agent and Console.
	ErrCodePAMCredentialsRequired = "ERR_PAM_CREDENTIALS_REQUIRED"
	ErrCodePAMInvalidCredentials  = "ERR_PAM_INVALID_CREDENTIALS"
	ErrCodePAMAccountLocked       = "ERR_PAM_ACCOUNT_LOCKED"
	ErrCodePAMDCUnreachable       = "ERR_PAM_DC_UNREACHABLE"
	ErrCodePAMLogonFailed         = "ERR_PAM_LOGON_FAILED"

	// Elevated GUI app launcher operations (carried on T2EA streams).
	ElevatedAppOpLaunch = "launch"
	ElevatedAppOpList   = "list"
	ElevatedAppOpStop   = "stop"

	// Elevated GUI app error codes shared across Agent and Console.
	ErrCodeNoActiveSession              = "ERR_NO_ACTIVE_SESSION"
	ErrCodeSessionLocked                = "ERR_SESSION_LOCKED"
	ErrCodeInvalidExecutable            = "ERR_INVALID_EXECUTABLE"
	ErrCodeActiveSupportSessionRequired = "ERR_ACTIVE_SESSION_REQUIRED"

	// Secure-Desktop UAC and Lock/Logon screen operations (carried on T2UA streams).
	UACOpStage   = "stage"
	UACOpStatus  = "status"
	UACOpCancel  = "cancel"
	UACOpType    = "type"
	UACOpSendSAS = "send_sas"

	// UAC keystroke injection modes for UACOpType.
	UACTypeModePasswordOnly    = "password_only"
	UACTypeModeUserAndPassword = "username_and_password"

	// UAC and unattended lock/logon error codes shared across Agent and Console.
	ErrCodeUACRequiresPAM        = "ERR_UAC_REQUIRES_PAM"
	ErrCodeUACProviderMissing    = "ERR_UAC_PROVIDER_NOT_INSTALLED"
	ErrCodeUACNotActive          = "ERR_UAC_NOT_ACTIVE"
	ErrCodeDifferentUserLoggedIn = "ERR_DIFFERENT_USER_LOGGED_IN"
	ErrCodeNoUnlockCredential    = "ERR_NO_UNLOCK_CREDENTIAL"
)

// Envelope wraps every control command or event exchanged on yamux Stream 1.
type Envelope struct {
	Type      string          `json:"type"`
	RequestID string          `json:"request_id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

// NewEnvelope marshals payload into a typed Envelope with a fresh request ID when empty.
func NewEnvelope(msgType, requestID string, payload any) (Envelope, error) {
	if requestID == "" {
		requestID = NewUUID()
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshaling payload for %s: %w", msgType, err)
	}
	return Envelope{
		Type:      msgType,
		RequestID: requestID,
		Timestamp: time.Now().UTC(),
		Payload:   raw,
	}, nil
}

// DecodePayload unmarshals the envelope's JSON payload into dst.
func (e Envelope) DecodePayload(dst any) error {
	if len(e.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(e.Payload, dst)
}

// WriteFrame writes a 4-byte big-endian length-prefixed JSON Envelope to w.
func WriteFrame(w io.Writer, env Envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshaling control envelope: %w", err)
	}
	if len(data) > MaxControlFrameBytes {
		return fmt.Errorf("control frame size %d exceeds maximum %d", len(data), MaxControlFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("writing control frame header: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("writing control frame payload: %w", err)
	}
	return nil
}

// ReadFrame reads a 4-byte big-endian length-prefixed JSON Envelope from r.
func ReadFrame(r io.Reader) (Envelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Envelope{}, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 || length > MaxControlFrameBytes {
		return Envelope{}, fmt.Errorf("invalid control frame length: %d", length)
	}
	buf := make([]byte, length)
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Envelope{}, fmt.Errorf("reading control frame payload: %w", err)
	}
	var env Envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return Envelope{}, fmt.Errorf("unmarshaling control envelope: %w", err)
	}
	return env, nil
}

// StartSessionCommand directs the agent to start an attended or unattended TailRemote session.
type StartSessionCommand struct {
	SessionID              string    `json:"session_id"`
	SessionMode            string    `json:"session_mode"`
	TechnicianID           string    `json:"technician_id"`
	TechnicianName         string    `json:"technician_name"`
	TicketRef              string    `json:"ticket_ref"`
	Reason                 string    `json:"reason,omitempty"`
	RelayHMACKey           string    `json:"relay_hmac_key"`
	ExpiresAt              time.Time `json:"expires_at"`
	IdleTimeoutSecs        int       `json:"idle_timeout_seconds"`
	ConsentTimeoutSecs     int       `json:"consent_timeout_seconds,omitempty"`
	DisallowSystemFallback bool      `json:"disallow_system_fallback,omitempty"`
	AllowRemoteUACControl  bool      `json:"allow_remote_uac_control,omitempty"`
	UnattendedGrantID      string    `json:"unattended_grant_id,omitempty"`
	ApprovedByUser         string    `json:"approved_by_user,omitempty"`
}

// StopSessionCommand terminates an active or pending session on the endpoint.
type StopSessionCommand struct {
	SessionID         string `json:"session_id"`
	Reason            string `json:"reason"`
	CloseElevatedApps bool   `json:"close_elevated_apps,omitempty"`
}

// SessionViewerStateEvent reports whether a TailRemote browser viewer is actively connected to a session.
type SessionViewerStateEvent struct {
	SessionID       string `json:"session_id"`
	ViewerConnected bool   `json:"viewer_connected"`
}

// RotateTokenCommand requests immediate rotation of the local TailRemote ephemeral token.
type RotateTokenCommand struct {
	SessionID string `json:"session_id"`
}

// UpdateRelayTargetCommand directs the endpoint agent to forward relayed UDP 3478 media
// to the actual local TailRTC UDP port learned from TailRemote's SDP Answer.
type UpdateRelayTargetCommand struct {
	SessionID   string `json:"session_id"`
	TailRTCIP   string `json:"tailrtc_ip,omitempty"`
	TailRTCPort int    `json:"tailrtc_port"`
}

// RequestUnattendedApprovalCommand prompts the interactive desktop user to approve a maintenance window.
type RequestUnattendedApprovalCommand struct {
	GrantID         string    `json:"grant_id"`
	TechnicianName  string    `json:"technician_name"`
	TicketRef       string    `json:"ticket_ref"`
	Reason          string    `json:"reason"`
	ProposedStart   time.Time `json:"proposed_start"`
	ProposedEnd     time.Time `json:"proposed_end"`
	MaxWindowHours  int       `json:"max_window_hours"`
	TimeoutSeconds  int       `json:"timeout_seconds"`
	AllowUserUnlock bool      `json:"allow_user_unlock,omitempty"`
}

// CancelUnattendedApprovalCommand closes any pending unattended approval dialog for grant_id.
type CancelUnattendedApprovalCommand struct {
	GrantID string `json:"grant_id"`
	Reason  string `json:"reason"`
}

// DeployUpdateCommand triggers a verified download and installation of tier2-agent or tailremote.
type DeployUpdateCommand struct {
	ReleaseID        string `json:"release_id"`
	Component        string `json:"component"` // "tier2-agent" | "tailremote"
	Version          string `json:"version"`
	SHA256           string `json:"sha256"`
	SignerThumbprint string `json:"signer_thumbprint"`
	DownloadPath     string `json:"download_path"`
}

// EmergencyKillCommand instructs the agent to sever all sessions and rotate credentials immediately.
type EmergencyKillCommand struct {
	Reason string `json:"reason"`
}

// SyncBrandingCommand pushes Console branding, custom logo, and visible popup texts to an endpoint agent.
type SyncBrandingCommand struct {
	OrganizationName string         `json:"organization_name,omitempty"`
	Language         string         `json:"language,omitempty"`
	LogoBase64       string         `json:"logo_base64,omitempty"`
	HasCustomLogo    bool           `json:"has_custom_logo"`
	Texts            branding.Texts `json:"texts,omitempty"`
}

// HeartbeatEvent reports endpoint inventory, session state, and integrity posture.
type HeartbeatEvent struct {
	MachineID         string `json:"machine_id"`
	Hostname          string `json:"hostname"`
	LANIP             string `json:"lan_ip"`
	OSVersion         string `json:"os_version"`
	AgentVersion      string `json:"agent_version"`
	TailRemoteVersion string `json:"tailremote_version"`
	LoggedInUser      string `json:"logged_in_user"`
	SessionState      string `json:"session_state"` // offline | no_user | locked | active
	TailRemoteRunning bool   `json:"tailremote_running"`
	IntegrityOK       bool   `json:"integrity_ok"`
	ActiveSessionID   string `json:"active_session_id,omitempty"`
}

// ConsentResultEvent reports the end-user response to an attended consent prompt.
type ConsentResultEvent struct {
	SessionID string `json:"session_id"`
	Granted   bool   `json:"granted"`
	Reason    string `json:"reason,omitempty"`
}

// UnattendedApprovalResultEvent reports the outcome of a maintenance-window approval dialog.
type UnattendedApprovalResultEvent struct {
	GrantID        string     `json:"grant_id"`
	Granted        bool       `json:"granted"`
	ApprovedByUser string     `json:"approved_by_user,omitempty"`
	ApprovedStart  *time.Time `json:"approved_start,omitempty"`
	ApprovedEnd    *time.Time `json:"approved_end,omitempty"`
	UserAdjusted   bool       `json:"user_adjusted"`
	UnlockPassword string     `json:"unlock_password,omitempty"`
	Reason         string     `json:"reason,omitempty"`
}

// SessionReadyEvent notifies the Console that TailRemote is listening on loopback and UDP relay is registered.
type SessionReadyEvent struct {
	SessionID      string `json:"session_id"`
	EphemeralToken string `json:"ephemeral_token"`
	TailRTCPort    int    `json:"tailrtc_port"`
	ICEUfrag       string `json:"ice_ufrag,omitempty"`
}

// SessionStoppedEvent notifies the Console that an endpoint session has terminated.
type SessionStoppedEvent struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason"`
}

// UpdateResultEvent reports the outcome of a binary update deployment.
type UpdateResultEvent struct {
	ReleaseID string `json:"release_id"`
	Component string `json:"component"`
	Version   string `json:"version"`
	Status    string `json:"status"` // "succeeded" | "failed" | "rolled_back"
	Error     string `json:"error,omitempty"`
}

// IntegrityViolationEvent alerts the Console to unauthorized processes, rogue listeners, or hash mismatches.
type IntegrityViolationEvent struct {
	Code    string `json:"code"`
	Details string `json:"details"`
}

// LogEntryEvent streams a structured slog record from an endpoint agent to the console live log view.
type LogEntryEvent struct {
	Timestamp time.Time      `json:"timestamp"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Source    string         `json:"source,omitempty"`
	Attrs     map[string]any `json:"attrs,omitempty"`
}

// PAMCredentials carries ephemeral Windows administrative credentials over mTLS for a single operation.
// String() and LogValue() redact Password to prevent accidental exposure in logs.
type PAMCredentials struct {
	Domain   string `json:"domain,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// String implements fmt.Stringer with Password redacted.
func (c PAMCredentials) String() string {
	if c.Domain != "" {
		return fmt.Sprintf("%s\\%s (password=[REDACTED])", c.Domain, c.Username)
	}
	return fmt.Sprintf("%s (password=[REDACTED])", c.Username)
}

// LogValue implements slog.LogValuer with Password redacted.
func (c PAMCredentials) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("domain", c.Domain),
		slog.String("username", c.Username),
		slog.String("password", "[REDACTED]"),
	)
}

// TerminalOpenRequest opens a managed terminal session over a T2TR yamux stream.
type TerminalOpenRequest struct {
	TerminalID  string          `json:"terminal_id"`
	Privilege   string          `json:"privilege"` // "user" | "elevated"
	Shell       string          `json:"shell"`     // "powershell" | "cmd"
	Cols        int             `json:"cols"`
	Rows        int             `json:"rows"`
	TicketRef   string          `json:"ticket_ref,omitempty"`
	Actor       string          `json:"actor,omitempty"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Credentials *PAMCredentials `json:"credentials,omitempty"`
}

// TerminalReadyEvent reports the active OS shell context once started on the endpoint.
type TerminalReadyEvent struct {
	TerminalID string `json:"terminal_id"`
	Privilege  string `json:"privilege"`
	Shell      string `json:"shell"`
	Username   string `json:"username"`
	PID        int    `json:"pid"`
	ConPTY     bool   `json:"conpty"`
}

// TerminalDataFrame carries base64 or UTF-8 terminal I/O on a T2TR stream.
type TerminalDataFrame struct {
	Data string `json:"data"`
}

// TerminalResizeFrame resizes the agent pseudo-console (ConPTY).
type TerminalResizeFrame struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// TerminalCloseFrame reports controlled termination of a terminal session.
type TerminalCloseFrame struct {
	Reason   string `json:"reason"`
	ExitCode int    `json:"exit_code,omitempty"`
}

// TerminalErrorFrame reports a structured error while opening or running a managed shell.
type TerminalErrorFrame struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FileEntry describes a file or directory on a managed endpoint.
type FileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time,omitempty"`
}

// FileTransferRequest is sent on a T2FS yamux stream before any raw binary payload.
type FileTransferRequest struct {
	Op              string          `json:"op"` // list | mkdir | download | upload
	Path            string          `json:"path,omitempty"`
	DestDir         string          `json:"dest_dir,omitempty"`
	Filename        string          `json:"filename,omitempty"`
	Size            int64           `json:"size,omitempty"`
	ExpectedSHA256  string          `json:"expected_sha256,omitempty"`
	MaxBytes        int64           `json:"max_bytes,omitempty"`
	Overwrite       bool            `json:"overwrite,omitempty"`
	UserContextOnly bool            `json:"user_context_only,omitempty"`
	Credentials     *PAMCredentials `json:"credentials,omitempty"`
}

// FileTransferResponse is returned on a T2FS yamux stream prior to any downloaded file bytes.
type FileTransferResponse struct {
	OK      bool        `json:"ok"`
	Error   string      `json:"error,omitempty"`
	Code    string      `json:"code,omitempty"`
	Path    string      `json:"path,omitempty"`
	Parent  string      `json:"parent,omitempty"`
	Size    int64       `json:"size,omitempty"`
	SHA256  string      `json:"sha256,omitempty"`
	Entries []FileEntry `json:"entries,omitempty"`
}

// ElevatedAppRequest is sent on a T2EA yamux stream to launch, list, or stop elevated GUI apps.
type ElevatedAppRequest struct {
	Op          string          `json:"op"` // launch | list | stop
	AppID       string          `json:"app_id,omitempty"`
	Preset      string          `json:"preset,omitempty"`
	Executable  string          `json:"executable,omitempty"`
	Args        []string        `json:"args,omitempty"`
	WorkingDir  string          `json:"working_dir,omitempty"`
	TicketRef   string          `json:"ticket_ref,omitempty"`
	Actor       string          `json:"actor,omitempty"`
	ExpiresAt   time.Time       `json:"expires_at,omitempty"`
	Credentials *PAMCredentials `json:"credentials,omitempty"`
}

// ElevatedAppInfo describes a currently running elevated GUI process tracked by the endpoint agent.
type ElevatedAppInfo struct {
	AppID      string    `json:"app_id"`
	Preset     string    `json:"preset,omitempty"`
	Executable string    `json:"executable"`
	Args       []string  `json:"args,omitempty"`
	Username   string    `json:"username"`
	Actor      string    `json:"actor,omitempty"`
	TicketRef  string    `json:"ticket_ref,omitempty"`
	PID        int       `json:"pid"`
	StartedAt  time.Time `json:"started_at"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
}

// ElevatedAppResponse is returned on a T2EA yamux stream.
type ElevatedAppResponse struct {
	OK      bool              `json:"ok"`
	Code    string            `json:"code,omitempty"`
	Error   string            `json:"error,omitempty"`
	App     *ElevatedAppInfo  `json:"app,omitempty"`
	Apps    []ElevatedAppInfo `json:"apps,omitempty"`
	Stopped int               `json:"stopped,omitempty"`
}

// UACInjectionRequest is sent on a T2UA yamux stream to stage, query, cancel, type a credential, or send SAS.
type UACInjectionRequest struct {
	Op           string          `json:"op"` // stage | status | cancel | type | send_sas
	TypeMode     string          `json:"type_mode,omitempty"`
	AllowLogonUI bool            `json:"allow_logon_ui,omitempty"`
	LogonUIOnly  bool            `json:"logon_ui_only,omitempty"`
	ExpectedUser string          `json:"expected_user,omitempty"`
	TTLSeconds   int             `json:"ttl_seconds,omitempty"`
	TicketRef    string          `json:"ticket_ref,omitempty"`
	Actor        string          `json:"actor,omitempty"`
	Credentials  *PAMCredentials `json:"credentials,omitempty"`
}

// UACInjectionStatus reports Credential Provider readiness and any currently staged UAC credential (never secrets).
type UACInjectionStatus struct {
	ProviderInstalled   bool      `json:"provider_installed"`
	Staged              bool      `json:"staged"`
	Account             string    `json:"account,omitempty"`
	Actor               string    `json:"actor,omitempty"`
	TicketRef           string    `json:"ticket_ref,omitempty"`
	ExpiresAt           time.Time `json:"expires_at,omitempty"`
	TTLRemainingSeconds int       `json:"ttl_remaining_seconds,omitempty"`
}

// UACInjectionResponse is returned on a T2UA yamux stream.
type UACInjectionResponse struct {
	OK     bool                `json:"ok"`
	Code   string              `json:"code,omitempty"`
	Error  string              `json:"error,omitempty"`
	Status *UACInjectionStatus `json:"status,omitempty"`
}

// NewUUID generates a lowercase RFC 4122 version 4 UUID using crypto/rand.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return FormatUUIDBytes(b)
}

// ParseUUIDBytes parses a canonical 36-char or 32-hex-char UUID into 16 raw bytes.
func ParseUUIDBytes(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, fmt.Errorf("invalid UUID %q", s)
	}
	decoded, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, fmt.Errorf("invalid UUID hex %q: %w", s, err)
	}
	copy(out[:], decoded)
	return out, nil
}

// FormatUUIDBytes formats 16 raw bytes as a lowercase hyphenated UUID string.
func FormatUUIDBytes(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

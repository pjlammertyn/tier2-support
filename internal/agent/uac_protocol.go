package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"tier2-support/internal/protocol"
)

const (
	// UACPipeName is the local SYSTEM-only Named Pipe consumed by Tier2CredProvider.dll inside consent.exe.
	UACPipeName = `\\.\pipe\Tier2SupportUACBroker`
	// UACCredProviderCLSID is the COM CLSID registered for Tier2CredProvider.dll (CPUS_CREDUI).
	UACCredProviderCLSID = `{8E6D2F94-4C3B-4A1E-9B7D-2F6C5E8A1D30}`

	// T2CP binary wire header constants shared byte-for-byte with native/cred-provider/Tier2CredProvider.h.
	t2cpVersion uint16 = 1

	T2CPOpPollStatus  uint16 = 1
	T2CPOpConsumeCred uint16 = 2

	T2CPStatusNone     uint16 = 0
	T2CPStatusReady    uint16 = 1
	T2CPStatusConsumed uint16 = 2
	T2CPStatusDenied   uint16 = 3

	defaultUACTLSeconds = 30
	minUACTLSeconds     = 10
	maxUACTLSeconds     = 60
	maxT2CPStringChars  = 1024
)

var t2cpMagic = [4]byte{'T', '2', 'C', 'P'}

type stagedUACCredential struct {
	domain      string
	username    string
	password    []byte
	actor       string
	ticketRef   string
	expiresAt   time.Time
	expiryTimer *time.Timer
}

func (s *stagedUACCredential) scrub() {
	if s == nil {
		return
	}
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	clear(s.password)
	s.password = nil
	s.domain = ""
	s.username = ""
}

// UACBroker holds at most one single-use, auto-expiring PAM credential staged for Windows Secure Desktop UAC injection.
type UACBroker struct {
	mu     sync.Mutex
	staged *stagedUACCredential
}

// NewUACBroker creates a thread-safe single-use UAC credential broker.
func NewUACBroker() *UACBroker {
	return &UACBroker{}
}

// Stage stores creds for at most ttl (clamped to 10s..60s) and scrubs creds.Password immediately.
func (b *UACBroker) Stage(creds *protocol.PAMCredentials, ttl time.Duration, actor, ticketRef string) (protocol.UACInjectionStatus, error) {
	if creds == nil {
		return protocol.UACInjectionStatus{}, errors.New("PAM credentials are required for UAC injection")
	}
	domain := strings.TrimSpace(creds.Domain)
	username := strings.TrimSpace(creds.Username)
	password := creds.Password
	creds.Password = ""

	if username == "" || password == "" {
		return protocol.UACInjectionStatus{}, errors.New("PAM username and password must be non-empty")
	}

	if ttl <= 0 {
		ttl = defaultUACTLSeconds * time.Second
	}
	if ttl < minUACTLSeconds*time.Second {
		ttl = minUACTLSeconds * time.Second
	}
	if ttl > maxUACTLSeconds*time.Second {
		ttl = maxUACTLSeconds * time.Second
	}

	pwBytes := make([]byte, len(password))
	copy(pwBytes, password)

	expiresAt := time.Now().UTC().Add(ttl)
	entry := &stagedUACCredential{
		domain:    domain,
		username:  username,
		password:  pwBytes,
		actor:     strings.TrimSpace(actor),
		ticketRef: strings.TrimSpace(ticketRef),
		expiresAt: expiresAt,
	}

	b.mu.Lock()
	if b.staged != nil {
		b.staged.scrub()
	}
	entry.expiryTimer = time.AfterFunc(ttl, func() {
		b.mu.Lock()
		if b.staged == entry {
			entry.scrub()
			b.staged = nil
			slog.Info("staged UAC credential expired and scrubbed")
		}
		b.mu.Unlock()
	})
	b.staged = entry
	status := b.statusLocked(false)
	b.mu.Unlock()

	return status, nil
}

// Cancel immediately stops the expiry timer and zeroes any staged credential.
func (b *UACBroker) Cancel() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.staged != nil {
		b.staged.scrub()
		b.staged = nil
	}
	b.mu.Unlock()
}

// Status returns non-secret staged UAC state, purging any expired entry.
func (b *UACBroker) Status(providerInstalled bool) protocol.UACInjectionStatus {
	if b == nil {
		return protocol.UACInjectionStatus{ProviderInstalled: providerInstalled}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statusLocked(providerInstalled)
}

func (b *UACBroker) statusLocked(providerInstalled bool) protocol.UACInjectionStatus {
	out := protocol.UACInjectionStatus{
		ProviderInstalled: providerInstalled,
	}
	if b.staged == nil {
		return out
	}
	now := time.Now().UTC()
	if !now.Before(b.staged.expiresAt) {
		b.staged.scrub()
		b.staged = nil
		return out
	}
	rem := int(time.Until(b.staged.expiresAt).Seconds())
	if rem < 1 {
		rem = 1
	}
	acct := b.staged.username
	if b.staged.domain != "" && !strings.Contains(acct, `\`) && !strings.Contains(acct, "@") {
		acct = b.staged.domain + `\` + acct
	}
	out.Staged = true
	out.Account = acct
	out.Actor = b.staged.actor
	out.TicketRef = b.staged.ticketRef
	out.ExpiresAt = b.staged.expiresAt
	out.TTLRemainingSeconds = rem
	return out
}

func (b *UACBroker) consumeLocked() (domain, username string, password []byte, ttlRem uint32, ok bool) {
	if b.staged == nil {
		return "", "", nil, 0, false
	}
	now := time.Now().UTC()
	if !now.Before(b.staged.expiresAt) {
		b.staged.scrub()
		b.staged = nil
		return "", "", nil, 0, false
	}
	rem := int(time.Until(b.staged.expiresAt).Seconds())
	if rem < 1 {
		rem = 1
	}
	domain = b.staged.domain
	username = b.staged.username
	password = make([]byte, len(b.staged.password))
	copy(password, b.staged.password)
	b.staged.scrub()
	b.staged = nil
	return domain, username, password, uint32(rem), true
}

// T2CPRequest represents a 12-byte binary request from Tier2CredProvider.dll.
type T2CPRequest struct {
	Op        uint16
	SessionID uint32
}

// ReadT2CPRequest reads and validates a 12-byte T2CP binary request from r.
func ReadT2CPRequest(r io.Reader) (T2CPRequest, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return T2CPRequest{}, err
	}
	if hdr[0] != t2cpMagic[0] || hdr[1] != t2cpMagic[1] || hdr[2] != t2cpMagic[2] || hdr[3] != t2cpMagic[3] {
		return T2CPRequest{}, fmt.Errorf("invalid T2CP magic")
	}
	ver := binary.LittleEndian.Uint16(hdr[4:6])
	if ver != t2cpVersion {
		return T2CPRequest{}, fmt.Errorf("unsupported T2CP version %d", ver)
	}
	return T2CPRequest{
		Op:        binary.LittleEndian.Uint16(hdr[6:8]),
		SessionID: binary.LittleEndian.Uint32(hdr[8:12]),
	}, nil
}

// WriteT2CPResponse serializes a T2CP response header + 3 length-prefixed UTF-16LE strings and wipes the buffer.
func WriteT2CPResponse(w io.Writer, status uint16, ttlRemaining uint32, domain, username, password string) error {
	pw := []byte(password)
	defer clear(pw)
	return writeT2CPResponseBytes(w, status, ttlRemaining, domain, username, pw)
}

func writeT2CPResponseBytes(w io.Writer, status uint16, ttlRemaining uint32, domain, username string, password []byte) error {
	domU16 := encodeUTF16StringBounded(domain)
	usrU16 := encodeUTF16StringBounded(username)
	pwdU16 := encodeUTF16BytesBounded(password)
	defer clear(pwdU16)

	totalLen := 12 + (4 + len(domU16)*2) + (4 + len(usrU16)*2) + (4 + len(pwdU16)*2)
	buf := make([]byte, totalLen)
	defer clear(buf)

	copy(buf[0:4], t2cpMagic[:])
	binary.LittleEndian.PutUint16(buf[4:6], t2cpVersion)
	binary.LittleEndian.PutUint16(buf[6:8], status)
	binary.LittleEndian.PutUint32(buf[8:12], ttlRemaining)

	off := 12
	off = writeUTF16Bytes(buf, off, domU16)
	off = writeUTF16Bytes(buf, off, usrU16)
	_ = writeUTF16Bytes(buf, off, pwdU16)

	_, err := w.Write(buf)
	return err
}

func encodeUTF16BytesBounded(b []byte) []uint16 {
	if len(b) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(b))
	for i := 0; i < len(b) && len(out) < maxT2CPStringChars; {
		r, size := utf8.DecodeRune(b[i:])
		i += size
		r1, r2 := utf16.EncodeRune(r)
		if r1 == 0xFFFD && r2 == 0xFFFD {
			out = append(out, uint16(r))
			continue
		}
		if len(out)+2 > maxT2CPStringChars {
			break
		}
		out = append(out, uint16(r1), uint16(r2))
	}
	return out
}

func encodeUTF16StringBounded(s string) []uint16 {
	if s == "" {
		return nil
	}
	u := utf16.Encode([]rune(s))
	if len(u) > maxT2CPStringChars {
		u = u[:maxT2CPStringChars]
	}
	return u
}

func writeUTF16Bytes(dst []byte, off int, u []uint16) int {
	binary.LittleEndian.PutUint32(dst[off:off+4], uint32(len(u)))
	off += 4
	for _, ch := range u {
		binary.LittleEndian.PutUint16(dst[off:off+2], ch)
		off += 2
	}
	return off
}

// HandleT2CPConnection services one request from the Windows Credential Provider over the pipe.
func (b *UACBroker) HandleT2CPConnection(rw io.ReadWriter, callerTrusted bool) {
	b.HandleT2CPConnectionWithSession(rw, callerTrusted, 0, true)
}

// HandleT2CPConnectionWithSession services one request from the Windows Credential Provider,
// enforcing client session matching and active-session gating before releasing staged credentials.
func (b *UACBroker) HandleT2CPConnectionWithSession(rw io.ReadWriter, callerTrusted bool, clientSessionID uint32, sessionActive bool) {
	if !callerTrusted {
		_ = WriteT2CPResponse(rw, T2CPStatusDenied, 0, "", "", "")
		return
	}
	req, err := ReadT2CPRequest(rw)
	if err != nil {
		return
	}
	if clientSessionID != 0 && req.SessionID != clientSessionID {
		slog.Warn("rejected T2CP request with mismatched session_id", "req_session_id", req.SessionID, "client_session_id", clientSessionID)
		_ = WriteT2CPResponse(rw, T2CPStatusDenied, 0, "", "", "")
		return
	}

	switch req.Op {
	case T2CPOpPollStatus:
		if !sessionActive {
			_ = WriteT2CPResponse(rw, T2CPStatusNone, 0, "", "", "")
			return
		}
		b.mu.Lock()
		st := b.statusLocked(true)
		var dom, usr string
		if st.Staged && b.staged != nil {
			dom = b.staged.domain
			usr = b.staged.username
		}
		b.mu.Unlock()
		if !st.Staged {
			_ = WriteT2CPResponse(rw, T2CPStatusNone, 0, "", "", "")
			return
		}
		_ = WriteT2CPResponse(rw, T2CPStatusReady, uint32(st.TTLRemainingSeconds), dom, usr, "")

	case T2CPOpConsumeCred:
		if !sessionActive {
			_ = WriteT2CPResponse(rw, T2CPStatusDenied, 0, "", "", "")
			return
		}
		b.mu.Lock()
		dom, usr, pwd, ttlRem, ok := b.consumeLocked()
		b.mu.Unlock()
		defer clear(pwd)
		if !ok {
			_ = WriteT2CPResponse(rw, T2CPStatusNone, 0, "", "", "")
			return
		}
		slog.Info("staged UAC credential consumed by consent.exe", "username", usr, "domain", dom, "session_id", req.SessionID)
		_ = writeT2CPResponseBytes(rw, T2CPStatusReady, ttlRem, dom, usr, pwd)

	default:
		_ = WriteT2CPResponse(rw, T2CPStatusNone, 0, "", "", "")
	}
}

func (a *Agent) getUACBroker() *UACBroker {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.uacBroker == nil {
		a.uacBroker = NewUACBroker()
	}
	return a.uacBroker
}

func (a *Agent) cancelStagedUAC() {
	a.mu.Lock()
	b := a.uacBroker
	a.mu.Unlock()
	if b != nil {
		b.Cancel()
	}
}

type uacTypeWorkerInput struct {
	Domain       string `json:"domain,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password"`
	Mode         string `json:"mode"`
	AllowLogonUI bool   `json:"allow_logon_ui,omitempty"`
	LogonUIOnly  bool   `json:"logon_ui_only,omitempty"`
}

type uacTypeWorkerOutput struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

func formatUACAccount(domain, username string) string {
	d := strings.TrimSpace(domain)
	u := strings.TrimSpace(username)
	if u == "" {
		return ""
	}
	if d != "" && !strings.Contains(u, `\`) && !strings.Contains(u, "@") {
		return d + `\` + u
	}
	return u
}

func normalizeWinPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)
	if s == "" {
		return ""
	}
	return strings.ToLower(path.Clean(s))
}

func isAllowedUACForegroundPath(exePath, systemRoot, desktopName string, allowLogonUI, logonUIOnly bool) bool {
	normExe := normalizeWinPath(exePath)
	if normExe == "" {
		return false
	}
	sysRoot := strings.TrimSpace(systemRoot)
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	normSysRoot := strings.TrimSuffix(normalizeWinPath(sysRoot), "/")
	isWinlogon := strings.EqualFold(strings.TrimSpace(desktopName), "Winlogon")
	logonUIExe := normSysRoot + "/system32/logonui.exe"
	if logonUIOnly {
		return isWinlogon && normExe == logonUIExe
	}
	consentExe := normSysRoot + "/system32/consent.exe"
	if normExe == consentExe && isWinlogon {
		return true
	}
	credUIExe := normSysRoot + "/system32/credentialuibroker.exe"
	if normExe == credUIExe && isWinlogon {
		return true
	}
	if allowLogonUI && isWinlogon && normExe == logonUIExe {
		return true
	}
	return false
}

func writeUACResp(w net.Conn, resp protocol.UACInjectionResponse) {
	env, err := protocol.NewEnvelope("UAC_RESP", "", resp)
	if err != nil {
		return
	}
	_ = protocol.WriteFrame(w, env)
}

func (a *Agent) handleUACStream(_ context.Context, stream net.Conn) {
	defer func() { _ = stream.Close() }()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	env, err := protocol.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	defer clear(env.Payload)
	if err != nil {
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "failed reading UAC request header",
		})
		return
	}

	var req protocol.UACInjectionRequest
	err = env.DecodePayload(&req)
	clear(env.Payload)
	if err != nil {
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:    false,
			Code:  "ERR_BAD_REQUEST",
			Error: "invalid UAC request payload",
		})
		return
	}
	defer func() {
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
	}()

	a.mu.Lock()
	hasActiveSession := a.activeSession != nil && !a.unattendedPromptOpen
	sessMode := ""
	if a.activeSession != nil {
		sessMode = a.activeSession.mode
	}
	a.mu.Unlock()
	if !hasActiveSession && req.Op != protocol.UACOpStatus && req.Op != protocol.UACOpCancel {
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:    false,
			Code:  protocol.ErrCodeActiveSupportSessionRequired,
			Error: "an active consented support session is required for UAC operations",
		})
		return
	}

	broker := a.getUACBroker()
	installed := isUACCredProviderInstalled()

	switch req.Op {
	case protocol.UACOpStatus:
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		st := broker.Status(installed)
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:     true,
			Status: &st,
		})

	case protocol.UACOpCancel:
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		broker.Cancel()
		st := broker.Status(installed)
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:     true,
			Status: &st,
		})

	case protocol.UACOpStage:
		st, stageErr := broker.Stage(req.Credentials, time.Duration(req.TTLSeconds)*time.Second, req.Actor, req.TicketRef)
		if stageErr != nil {
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  "ERR_UAC_STAGE_FAILED",
				Error: stageErr.Error(),
			})
			return
		}
		st.ProviderInstalled = installed
		slog.Info("agent staged one-time UAC credential",
			"account", st.Account,
			"actor", st.Actor,
			"ticket", st.TicketRef,
			"ttl_seconds", st.TTLRemainingSeconds,
			"provider_installed", installed,
		)
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:     true,
			Status: &st,
		})

	case protocol.UACOpType:
		defer func() {
			if req.Credentials != nil {
				req.Credentials.Password = ""
			}
		}()
		if req.Credentials == nil || req.Credentials.Password == "" {
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  "ERR_BAD_REQUEST",
				Error: "PAM credentials with non-empty password are required",
			})
			return
		}
		mode := strings.TrimSpace(req.TypeMode)
		if mode == "" {
			mode = protocol.UACTypeModePasswordOnly
		}
		if mode != protocol.UACTypeModePasswordOnly && mode != protocol.UACTypeModeUserAndPassword {
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  "ERR_BAD_REQUEST",
				Error: fmt.Sprintf("unsupported UAC type_mode %q", mode),
			})
			return
		}
		if mode == protocol.UACTypeModeUserAndPassword && strings.TrimSpace(req.Credentials.Username) == "" {
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  "ERR_BAD_REQUEST",
				Error: "PAM username is required for username_and_password mode",
			})
			return
		}
		if (req.AllowLogonUI || req.LogonUIOnly) && sessMode != protocol.SessionModeUnattended {
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  protocol.ErrCodeUACNotActive,
				Error: "LogonUI credential typing is only permitted during an unattended maintenance session",
			})
			return
		}
		if req.LogonUIOnly {
			if strings.TrimSpace(req.ExpectedUser) == "" {
				writeUACResp(stream, protocol.UACInjectionResponse{
					OK:    false,
					Code:  protocol.ErrCodeDifferentUserLoggedIn,
					Error: "LogonUI unlock requires an explicit expected_user",
				})
				return
			}
			activeUser, activeState := a.platform.GetActiveConsoleUser()
			if !isUserSessionAllowedForGrant(req.ExpectedUser, activeUser, activeState) {
				writeUACResp(stream, protocol.UACInjectionResponse{
					OK:    false,
					Code:  protocol.ErrCodeDifferentUserLoggedIn,
					Error: "active console user does not match maintenance window approver",
				})
				return
			}
		}

		a.mu.Lock()
		hook := a.uacTypeHook
		a.mu.Unlock()

		var code string
		var typeErr error
		if hook != nil {
			code, typeErr = hook(req.Credentials, mode)
		} else {
			code, typeErr = typeUACCredentialsOS(req.Credentials, mode, req.AllowLogonUI, req.LogonUIOnly)
		}
		req.Credentials.Password = ""

		if typeErr != nil {
			if code == "" {
				code = "ERR_UAC_TYPE_FAILED"
			}
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  code,
				Error: typeErr.Error(),
			})
			return
		}

		slog.Info("agent injected PAM keystrokes into active UAC prompt",
			"mode", mode,
			"allow_logon_ui", req.AllowLogonUI,
			"logon_ui_only", req.LogonUIOnly,
			"actor", req.Actor,
			"ticket", req.TicketRef,
		)
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK: true,
		})

	case protocol.UACOpSendSAS:
		a.mu.Lock()
		sasHook := a.uacSASHook
		a.mu.Unlock()

		var code string
		var sasErr error
		if sasHook != nil {
			code, sasErr = sasHook()
		} else {
			code, sasErr = sendSASOS()
		}
		if sasErr != nil {
			if code == "" {
				code = "ERR_SAS_FAILED"
			}
			writeUACResp(stream, protocol.UACInjectionResponse{
				OK:    false,
				Code:  code,
				Error: sasErr.Error(),
			})
			return
		}
		slog.Info("agent dispatched Software SAS (Ctrl+Alt+Del)",
			"actor", req.Actor,
			"ticket", req.TicketRef,
		)
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK: true,
		})

	default:
		if req.Credentials != nil {
			req.Credentials.Password = ""
		}
		writeUACResp(stream, protocol.UACInjectionResponse{
			OK:    false,
			Code:  "ERR_UNSUPPORTED_OP",
			Error: fmt.Sprintf("unknown UAC operation %q", req.Op),
		})
	}
}

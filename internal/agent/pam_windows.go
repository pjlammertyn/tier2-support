//go:build windows

package agent

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"tier2-support/internal/protocol"
)

var (
	pamAdvapi32   = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUser = pamAdvapi32.NewProc("LogonUserW")
)

const (
	logon32LogonInteractive = 2
	logon32LogonNetwork     = 3
	logon32LogonBatch       = 4
	logon32ProviderDefault  = 0

	tokenElevationTypeClass   uint32 = 18
	tokenLinkedTokenClass     uint32 = 19
	tokenIsElevatedClass      uint32 = 20
	tokenElevationTypeLimited uint32 = 3

	winErrInvalidPassword     syscall.Errno = 86
	winErrNoLogonServers      syscall.Errno = 1311
	winErrLogonFailure        syscall.Errno = 1326
	winErrInvalidLogonHours   syscall.Errno = 1328
	winErrInvalidWorkstation  syscall.Errno = 1329
	winErrPasswordExpired     syscall.Errno = 1330
	winErrAccountDisabled     syscall.Errno = 1331
	winErrNoSuchDomain        syscall.Errno = 1355
	winErrLogonTypeNotGranted syscall.Errno = 1385
	winErrNetlogonNotStarted  syscall.Errno = 1792
	winErrPasswordMustChange  syscall.Errno = 1907
	winErrDCNotFound          syscall.Errno = 1908
	winErrAccountLockedOut    syscall.Errno = 1909
)

// PAMLogonError wraps a Windows LogonUserW failure with a structured Tier2 protocol error code.
type PAMLogonError struct {
	Code    string
	Message string
	WinErr  error
}

func (e *PAMLogonError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *PAMLogonError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.WinErr
}

func mapWindowsLogonError(err error) *PAMLogonError {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case winErrLogonFailure, winErrInvalidPassword:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMInvalidCredentials,
				Message: "Windows rejected the PAM username or password (ERROR_LOGON_FAILURE)",
				WinErr:  err,
			}
		case winErrAccountLockedOut:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMAccountLocked,
				Message: "PAM account is locked out in Active Directory (ERROR_ACCOUNT_LOCKED_OUT)",
				WinErr:  err,
			}
		case winErrAccountDisabled:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMAccountLocked,
				Message: "PAM account is disabled (ERROR_ACCOUNT_DISABLED)",
				WinErr:  err,
			}
		case winErrPasswordExpired, winErrPasswordMustChange:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMAccountLocked,
				Message: "PAM account password is expired or must be changed before logon",
				WinErr:  err,
			}
		case winErrInvalidLogonHours, winErrInvalidWorkstation:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMAccountLocked,
				Message: fmt.Sprintf("PAM account logon restricted by policy: %v", err),
				WinErr:  err,
			}
		case winErrNoLogonServers, winErrNoSuchDomain, winErrNetlogonNotStarted, winErrDCNotFound:
			return &PAMLogonError{
				Code:    protocol.ErrCodePAMDCUnreachable,
				Message: "Domain Controller is unreachable from this endpoint to validate PAM credentials",
				WinErr:  err,
			}
		}
	}
	return &PAMLogonError{
		Code:    protocol.ErrCodePAMLogonFailed,
		Message: fmt.Sprintf("Windows PAM logon failed: %v", err),
		WinErr:  err,
	}
}

func zeroUTF16(buf []uint16) {
	clear(buf)
}

func logonUserWithType(userPtr, domainPtr, passPtr *uint16, logonType uint32) (windows.Token, error) {
	var tok windows.Token
	r1, _, callErr := procLogonUser.Call(
		uintptr(unsafe.Pointer(userPtr)),
		uintptr(unsafe.Pointer(domainPtr)),
		uintptr(unsafe.Pointer(passPtr)),
		uintptr(logonType),
		uintptr(logon32ProviderDefault),
		uintptr(unsafe.Pointer(&tok)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	return tok, nil
}

// logonElevatedPrimaryToken authenticates creds via LogonUserW, unwraps any UAC filtered token via
// TokenLinkedToken, and returns a TokenPrimary handle ready for CreateProcessAsUser.
// The password is scrubbed from memory immediately after LogonUserW returns.
func logonElevatedPrimaryToken(creds *protocol.PAMCredentials) (windows.Token, string, error) {
	if creds == nil {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMCredentialsRequired,
			Message: "PAM credentials are required",
		}
	}
	username := strings.TrimSpace(creds.Username)
	domain := strings.TrimSpace(creds.Domain)
	password := creds.Password
	creds.Password = ""

	if username == "" || password == "" {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMCredentialsRequired,
			Message: "PAM username and password must be non-empty",
		}
	}

	userUTF16, err := windows.UTF16FromString(username)
	if err != nil {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMLogonFailed,
			Message: fmt.Sprintf("invalid PAM username encoding: %v", err),
			WinErr:  err,
		}
	}
	var domainPtr *uint16
	if domain != "" {
		domainUTF16, dErr := windows.UTF16FromString(domain)
		if dErr != nil {
			return 0, "", &PAMLogonError{
				Code:    protocol.ErrCodePAMLogonFailed,
				Message: fmt.Sprintf("invalid PAM domain encoding: %v", dErr),
				WinErr:  dErr,
			}
		}
		domainPtr = &domainUTF16[0]
	}
	passUTF16, err := windows.UTF16FromString(password)
	if err != nil {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMLogonFailed,
			Message: fmt.Sprintf("invalid PAM password encoding: %v", err),
			WinErr:  err,
		}
	}
	defer zeroUTF16(passUTF16)

	rawToken, err := logonUserWithType(&userUTF16[0], domainPtr, &passUTF16[0], logon32LogonInteractive)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == winErrLogonTypeNotGranted {
			rawToken, err = logonUserWithType(&userUTF16[0], domainPtr, &passUTF16[0], logon32LogonBatch)
		}
	}
	zeroUTF16(passUTF16)
	if err != nil {
		return 0, "", mapWindowsLogonError(err)
	}

	srcToken := rawToken
	// With UAC enabled (EnableLUA=1), LogonUserW returns a filtered (Limited) token for local administrators.
	// Retrieve the linked unfiltered elevated token when TokenElevationType == TokenElevationTypeLimited (3).
	var elevType uint32
	var retLen uint32
	if infoErr := windows.GetTokenInformation(
		rawToken,
		tokenElevationTypeClass,
		(*byte)(unsafe.Pointer(&elevType)),
		uint32(unsafe.Sizeof(elevType)),
		&retLen,
	); infoErr != nil {
		_ = rawToken.Close()
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMLogonFailed,
			Message: fmt.Sprintf("GetTokenInformation(TokenElevationType): %v", infoErr),
			WinErr:  infoErr,
		}
	}
	if elevType == tokenElevationTypeLimited {
		var linked struct {
			LinkedToken windows.Token
		}
		var linkedLen uint32
		if linkErr := windows.GetTokenInformation(
			rawToken,
			tokenLinkedTokenClass,
			(*byte)(unsafe.Pointer(&linked)),
			uint32(unsafe.Sizeof(linked)),
			&linkedLen,
		); linkErr != nil || linked.LinkedToken == 0 {
			_ = rawToken.Close()
			return 0, "", &PAMLogonError{
				Code:    protocol.ErrCodePAMLogonFailed,
				Message: fmt.Sprintf("failed unwrapping elevated linked token for PAM account: %v", linkErr),
				WinErr:  linkErr,
			}
		}
		_ = rawToken.Close()
		srcToken = linked.LinkedToken
	}
	defer func() { _ = srcToken.Close() }()

	var isElevated uint32
	var elevLen uint32
	if elevErr := windows.GetTokenInformation(
		srcToken,
		tokenIsElevatedClass,
		(*byte)(unsafe.Pointer(&isElevated)),
		uint32(unsafe.Sizeof(isElevated)),
		&elevLen,
	); elevErr != nil || isElevated == 0 {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMLogonFailed,
			Message: "PAM account logon token is not elevated",
			WinErr:  elevErr,
		}
	}

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		srcToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return 0, "", &PAMLogonError{
			Code:    protocol.ErrCodePAMLogonFailed,
			Message: fmt.Sprintf("DuplicateTokenEx(PAM): %v", err),
			WinErr:  err,
		}
	}

	displayUser := username
	if domain != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
		displayUser = domain + `\` + username
	}
	return primaryToken, displayUser, nil
}

// VerifyWindowsUserPassword checks whether domainUser + password is valid on Windows using LogonUserW,
// scrubbing UTF-16 password buffers before returning and closing any obtained logon token immediately.
func VerifyWindowsUserPassword(domainUser, password string) error {
	rawUser := strings.TrimSpace(domainUser)
	if rawUser == "" || password == "" {
		return &PAMLogonError{
			Code:    protocol.ErrCodePAMInvalidCredentials,
			Message: "username and password are required",
		}
	}
	domain := ""
	username := rawUser
	if d, u, ok := strings.Cut(rawUser, `\`); ok {
		domain = strings.TrimSpace(d)
		username = strings.TrimSpace(u)
	}
	if username == "" {
		return &PAMLogonError{
			Code:    protocol.ErrCodePAMInvalidCredentials,
			Message: "username is required",
		}
	}

	userUTF16, err := windows.UTF16FromString(username)
	if err != nil {
		return mapWindowsLogonError(err)
	}
	var domainPtr *uint16
	if domain == "" && !strings.Contains(username, "@") {
		domain = "."
	}
	if domain != "" {
		domainUTF16, dErr := windows.UTF16FromString(domain)
		if dErr != nil {
			return mapWindowsLogonError(dErr)
		}
		domainPtr = &domainUTF16[0]
	}
	passUTF16, err := windows.UTF16FromString(password)
	if err != nil {
		return mapWindowsLogonError(err)
	}
	defer zeroUTF16(passUTF16)

	tok, err := logonUserWithType(&userUTF16[0], domainPtr, &passUTF16[0], logon32LogonNetwork)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == winErrLogonTypeNotGranted {
			tok, err = logonUserWithType(&userUTF16[0], domainPtr, &passUTF16[0], logon32LogonInteractive)
		}
	}
	zeroUTF16(passUTF16)
	if err != nil {
		return mapWindowsLogonError(err)
	}
	_ = tok.Close()
	return nil
}

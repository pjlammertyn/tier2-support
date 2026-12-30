package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

var (
	// ErrPAMCredentialsRequired indicates manual PAM credentials must be supplied by the operator.
	ErrPAMCredentialsRequired = errors.New("administrator password required by PAM policy")
	// ErrPAMProviderUnavailable indicates OpenBao or the configured PAM backend failed.
	ErrPAMProviderUnavailable = errors.New("PAM credential provider unavailable")
	// ErrPAMInvalidTarget indicates the requested PAM target account or template is invalid.
	ErrPAMInvalidTarget = errors.New("invalid PAM target account")
)

// PAMAcquireInput holds caller identity and optional manual credentials for acquiring a PAM lease.
type PAMAcquireInput struct {
	SessionID string
	Subject   string
	Username  string
	Domain    string
	Password  string
}

// PAMLease represents an active credential lease held for a terminal or file transfer operation.
type PAMLease struct {
	Cred        *protocol.PAMCredentials
	Account     string
	Source      string
	RoleName    string
	releaseOnce sync.Once
	releaseFn   func()
}

// Release releases any backend lease/ref-count and scrubs the password from the lease.
func (l *PAMLease) Release() {
	if l == nil {
		return
	}
	l.releaseOnce.Do(func() {
		l.Scrub()
		if l.releaseFn != nil {
			l.releaseFn()
		}
	})
}

// Scrub clears the secret password reference on this lease.
func (l *PAMLease) Scrub() {
	if l == nil {
		return
	}
	if l.Cred != nil {
		l.Cred.Password = ""
		l.Cred = nil
	}
}

// PAMStatusResponse describes the non-secret PAM configuration and cache state for the UI.
type PAMStatusResponse struct {
	Provider        string `json:"provider"`
	Domain          string `json:"domain,omitempty"`
	Account         string `json:"account"`
	LockUsername    bool   `json:"lock_username"`
	CacheTTLMinutes int    `json:"cache_ttl_minutes"`
	Cached          bool   `json:"cached"`
	CacheExpiresAt  string `json:"cache_expires_at,omitempty"`
}

type manualCacheEntry struct {
	domain    string
	username  string
	password  []byte
	expiresAt time.Time
}

func (e *manualCacheEntry) zero() {
	if e == nil {
		return
	}
	clear(e.password)
	e.password = nil
}

// PAMManager resolves elevated Windows credentials via OpenBao LDAP, manual Console entry, or legacy SYSTEM.
type PAMManager struct {
	cfg        config.PAMConfig
	httpClient *http.Client

	mu           sync.Mutex
	closed       bool
	baoToken     string
	baoTokenExp  time.Time
	activeRefs   map[string]int
	rotateTimers map[string]*time.Timer
	roleMus      sync.Map
	manualCache  map[string]*manualCacheEntry
	sweepStarted bool
	sweepStop    chan struct{}
	sweepDone    chan struct{}
}

func (pm *PAMManager) lockRole(roleName string) func() {
	actual, _ := pm.roleMus.LoadOrStore(roleName, &sync.Mutex{})
	mu := actual.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func validateOpenBaoMount(name, val string) (string, error) {
	cleaned := strings.Trim(strings.TrimSpace(val), "/")
	if cleaned == "" {
		return "", nil
	}
	if strings.Contains(cleaned, "..") || strings.ContainsAny(cleaned, "?#\\ \t\r\n") {
		return "", fmt.Errorf("invalid OpenBao %s %q", name, val)
	}
	return cleaned, nil
}

// NewPAMManager constructs a PAMManager from Console PAM configuration.
func NewPAMManager(cfg config.PAMConfig) (*PAMManager, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Provider == "" {
		cfg.Provider = config.PAMProviderSystem
	}
	if strings.TrimSpace(cfg.UsernameTemplate) == "" {
		cfg.UsernameTemplate = "t2-{{username}}"
	}

	pm := &PAMManager{
		cfg:          cfg,
		activeRefs:   make(map[string]int),
		rotateTimers: make(map[string]*time.Timer),
		manualCache:  make(map[string]*manualCacheEntry),
		sweepStop:    make(chan struct{}),
		sweepDone:    make(chan struct{}),
	}

	if cfg.Provider == config.PAMProviderOpenBao {
		if _, err := validateOpenBaoMount("mount_path", cfg.OpenBao.MountPath); err != nil {
			return nil, err
		}
		if _, err := validateOpenBaoMount("approle_mount", cfg.OpenBao.AppRoleMount); err != nil {
			return nil, err
		}
		timeout := time.Duration(cfg.OpenBao.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		if caPath := strings.TrimSpace(cfg.OpenBao.CACertPath); caPath != "" {
			caPEM, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("reading pam.openbao.ca_cert_path %q: %w", caPath, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, fmt.Errorf("parsing CA certificates from %q", caPath)
			}
			tlsCfg.RootCAs = pool
		}
		pm.httpClient = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return pm, nil
}

// SetHTTPClient overrides the HTTP client used for OpenBao API requests (for tests).
func (pm *PAMManager) SetHTTPClient(c *http.Client) {
	if pm == nil || c == nil {
		return
	}
	pm.mu.Lock()
	pm.httpClient = c
	pm.mu.Unlock()
}

// Provider returns the configured PAM provider name ("system", "openbao", or "manual").
func (pm *PAMManager) Provider() string {
	if pm == nil || pm.cfg.Provider == "" {
		return config.PAMProviderSystem
	}
	return pm.cfg.Provider
}

// CanRetryAuthFailure returns true only for OpenBao, where an AD replication lag may cause a transient logon failure.
func (pm *PAMManager) CanRetryAuthFailure() bool {
	return pm != nil && pm.Provider() == config.PAMProviderOpenBao
}

// Status returns non-secret PAM status and manual cache state for the authenticated session/subject.
func (pm *PAMManager) Status(sessionID, subject string) PAMStatusResponse {
	if pm == nil {
		return PAMStatusResponse{
			Provider: config.PAMProviderSystem,
			Account:  `NT AUTHORITY\SYSTEM`,
		}
	}
	provider := pm.Provider()
	if provider == config.PAMProviderSystem {
		return PAMStatusResponse{
			Provider: config.PAMProviderSystem,
			Account:  `NT AUTHORITY\SYSTEM`,
		}
	}

	domain, username, err := pm.resolveConfiguredAccount(subject)
	if err != nil {
		domain = strings.TrimSpace(pm.cfg.Domain)
		username = ""
	}
	if provider == config.PAMProviderOpenBao {
		if _, hasUserOverride := lookupPAMOverride(pm.cfg.UserOverrides, subject); !hasUserOverride {
			if roleOverride, hasRoleOverride := lookupPAMOverride(pm.cfg.OpenBao.RoleOverrides, subject); hasRoleOverride {
				if vErr := validatePAMToken(roleOverride); vErr == nil {
					username = roleOverride
				}
			}
		}
	}
	account := formatWindowsAccount(domain, username)

	resp := PAMStatusResponse{
		Provider:        provider,
		Domain:          domain,
		Account:         account,
		LockUsername:    pm.cfg.Manual.LockUsername,
		CacheTTLMinutes: pm.cfg.Manual.CacheTTLMinutes,
	}

	if provider == config.PAMProviderManual && pm.cfg.Manual.CacheTTLMinutes > 0 && sessionID != "" {
		now := time.Now().UTC()
		pm.mu.Lock()
		if entry, ok := pm.manualCache[sessionID]; ok {
			if now.After(entry.expiresAt) {
				entry.zero()
				delete(pm.manualCache, sessionID)
			} else {
				resp.Cached = true
				resp.CacheExpiresAt = entry.expiresAt.Format(time.RFC3339)
				if entry.username != "" {
					resp.Account = formatWindowsAccount(entry.domain, entry.username)
				}
			}
		}
		pm.mu.Unlock()
	}

	return resp
}

// Acquire resolves credentials for an elevated terminal or file transfer operation.
func (pm *PAMManager) Acquire(ctx context.Context, in PAMAcquireInput) (*PAMLease, error) {
	if pm == nil || pm.Provider() == config.PAMProviderSystem {
		return &PAMLease{
			Account: `NT AUTHORITY\SYSTEM`,
			Source:  config.PAMProviderSystem,
		}, nil
	}

	switch pm.Provider() {
	case config.PAMProviderManual:
		return pm.acquireManual(in)
	case config.PAMProviderOpenBao:
		return pm.acquireOpenBao(ctx, in)
	default:
		return nil, fmt.Errorf("%w: unsupported provider %q", ErrPAMProviderUnavailable, pm.Provider())
	}
}

func (pm *PAMManager) resolveManualTarget(in PAMAcquireInput) (string, string, error) {
	domain, lockedUser, err := pm.resolveConfiguredAccount(in.Subject)
	if err != nil {
		return "", "", err
	}

	if pm.cfg.Manual.LockUsername {
		return domain, lockedUser, nil
	}

	rawUser := strings.TrimSpace(in.Username)
	rawDom := strings.TrimSpace(in.Domain)
	if rawUser == "" {
		return defaultString(rawDom, domain), lockedUser, nil
	}
	if d, u, ok := strings.Cut(rawUser, `\`); ok {
		if rawDom == "" {
			rawDom = strings.TrimSpace(d)
		}
		rawUser = strings.TrimSpace(u)
	}
	if err := validatePAMToken(rawUser); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPAMInvalidTarget, err)
	}
	if rawDom != "" {
		if err := validatePAMToken(rawDom); err != nil {
			return "", "", fmt.Errorf("%w: invalid domain: %v", ErrPAMInvalidTarget, err)
		}
	} else {
		rawDom = domain
	}
	return rawDom, rawUser, nil
}

func (pm *PAMManager) acquireManual(in PAMAcquireInput) (*PAMLease, error) {
	domain, username, err := pm.resolveManualTarget(in)
	if err != nil {
		return nil, err
	}
	account := formatWindowsAccount(domain, username)

	if in.Password != "" {
		if pm.cfg.Manual.CacheTTLMinutes > 0 && in.SessionID != "" {
			pm.storeManualCache(in.SessionID, domain, username, in.Password)
		}
		return &PAMLease{
			Cred: &protocol.PAMCredentials{
				Domain:   domain,
				Username: username,
				Password: in.Password,
			},
			Account: account,
			Source:  config.PAMProviderManual,
		}, nil
	}

	if pm.cfg.Manual.CacheTTLMinutes > 0 && in.SessionID != "" {
		now := time.Now().UTC()
		pm.mu.Lock()
		entry, ok := pm.manualCache[in.SessionID]
		if ok {
			if now.After(entry.expiresAt) {
				entry.zero()
				delete(pm.manualCache, in.SessionID)
				ok = false
			} else if !strings.EqualFold(entry.domain, domain) || !strings.EqualFold(entry.username, username) {
				ok = false
			}
		}
		var cachedPass string
		if ok && len(entry.password) > 0 {
			cachedPass = string(entry.password)
		}
		pm.mu.Unlock()
		if cachedPass != "" {
			return &PAMLease{
				Cred: &protocol.PAMCredentials{
					Domain:   domain,
					Username: username,
					Password: cachedPass,
				},
				Account: account,
				Source:  config.PAMProviderManual,
			}, nil
		}
	}

	return nil, ErrPAMCredentialsRequired
}

func (pm *PAMManager) storeManualCache(sessionID, domain, username, password string) {
	ttl := time.Duration(pm.cfg.Manual.CacheTTLMinutes) * time.Minute
	if ttl <= 0 || sessionID == "" || password == "" {
		return
	}
	buf := make([]byte, len(password))
	copy(buf, password)

	pm.mu.Lock()
	if prev, ok := pm.manualCache[sessionID]; ok {
		prev.zero()
	}
	pm.manualCache[sessionID] = &manualCacheEntry{
		domain:    domain,
		username:  username,
		password:  buf,
		expiresAt: time.Now().UTC().Add(ttl),
	}
	startSweeper := !pm.sweepStarted && !pm.closed
	if startSweeper {
		pm.sweepStarted = true
	}
	pm.mu.Unlock()
	if startSweeper {
		go pm.runManualCacheSweeper()
	}
}

func (pm *PAMManager) runManualCacheSweeper() {
	defer close(pm.sweepDone)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-pm.sweepStop:
			return
		case now := <-ticker.C:
			nowUTC := now.UTC()
			pm.mu.Lock()
			for id, entry := range pm.manualCache {
				if entry == nil || !nowUTC.Before(entry.expiresAt) {
					entry.zero()
					delete(pm.manualCache, id)
				}
			}
			pm.mu.Unlock()
		}
	}
}

// UnlockManual caches a technician's manually entered Tier2 admin password in memory for the configured TTL.
func (pm *PAMManager) UnlockManual(sessionID, subject, domain, username, password string) (PAMStatusResponse, error) {
	if pm == nil || pm.Provider() != config.PAMProviderManual {
		return PAMStatusResponse{}, fmt.Errorf("manual PAM unlock is only available when pam.provider = %q", config.PAMProviderManual)
	}
	if pm.cfg.Manual.CacheTTLMinutes <= 0 {
		return PAMStatusResponse{}, fmt.Errorf("manual PAM caching is disabled (pam.manual.cache_ttl_minutes = 0)")
	}
	if strings.TrimSpace(sessionID) == "" {
		return PAMStatusResponse{}, fmt.Errorf("authenticated session_id is required")
	}
	if password == "" {
		return PAMStatusResponse{}, ErrPAMCredentialsRequired
	}
	resDom, resUser, err := pm.resolveManualTarget(PAMAcquireInput{
		SessionID: sessionID,
		Subject:   subject,
		Domain:    domain,
		Username:  username,
	})
	if err != nil {
		return PAMStatusResponse{}, err
	}
	pm.storeManualCache(sessionID, resDom, resUser, password)
	return pm.Status(sessionID, subject), nil
}

// ClearSessionCache zeroes and removes any cached manual PAM credentials for sessionID.
func (pm *PAMManager) ClearSessionCache(sessionID string) {
	if pm == nil || sessionID == "" {
		return
	}
	pm.mu.Lock()
	if entry, ok := pm.manualCache[sessionID]; ok {
		entry.zero()
		delete(pm.manualCache, sessionID)
	}
	pm.mu.Unlock()
}

// ClearAllCaches zeroes and removes all cached manual PAM credentials across all sessions.
func (pm *PAMManager) ClearAllCaches() {
	if pm == nil {
		return
	}
	pm.mu.Lock()
	for id, entry := range pm.manualCache {
		entry.zero()
		delete(pm.manualCache, id)
	}
	pm.mu.Unlock()
}

// Close cancels pending OpenBao rotation timers and zeroes all in-memory credential caches.
func (pm *PAMManager) Close() {
	if pm == nil {
		return
	}
	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return
	}
	pm.closed = true
	close(pm.sweepStop)
	sweepStarted := pm.sweepStarted
	for role, tm := range pm.rotateTimers {
		tm.Stop()
		delete(pm.rotateTimers, role)
	}
	for id, entry := range pm.manualCache {
		entry.zero()
		delete(pm.manualCache, id)
	}
	pm.baoToken = ""
	pm.mu.Unlock()
	if sweepStarted {
		<-pm.sweepDone
	}
}

func (pm *PAMManager) acquireOpenBao(ctx context.Context, in PAMAcquireInput) (*PAMLease, error) {
	domain, defaultUser, err := pm.resolveConfiguredAccount(in.Subject)
	if err != nil {
		return nil, err
	}
	roleName, err := pm.resolveOpenBaoRole(in.Subject)
	if err != nil {
		return nil, err
	}

	unlockRole := pm.lockRole(roleName)
	defer unlockRole()

	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return nil, fmt.Errorf("%w: PAM manager closed", ErrPAMProviderUnavailable)
	}
	pm.mu.Unlock()

	credUser, credPass, err := pm.fetchOpenBaoStaticCred(ctx, roleName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPAMProviderUnavailable, err)
	}
	if credPass == "" {
		return nil, fmt.Errorf("%w: OpenBao returned empty password for role %q", ErrPAMProviderUnavailable, roleName)
	}

	username := defaultUser
	if strings.TrimSpace(credUser) != "" {
		cu := strings.TrimSpace(credUser)
		if d, u, ok := strings.Cut(cu, `\`); ok {
			if domain == "" {
				domain = strings.TrimSpace(d)
			}
			username = strings.TrimSpace(u)
		} else {
			username = cu
		}
	}

	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return nil, fmt.Errorf("%w: PAM manager closed", ErrPAMProviderUnavailable)
	}
	if tm, ok := pm.rotateTimers[roleName]; ok {
		tm.Stop()
		delete(pm.rotateTimers, roleName)
	}
	pm.activeRefs[roleName]++
	pm.mu.Unlock()

	return &PAMLease{
		Cred: &protocol.PAMCredentials{
			Domain:   domain,
			Username: username,
			Password: credPass,
		},
		Account:  formatWindowsAccount(domain, username),
		Source:   config.PAMProviderOpenBao,
		RoleName: roleName,
		releaseFn: func() {
			pm.releaseOpenBaoRole(roleName)
		},
	}, nil
}

func (pm *PAMManager) releaseOpenBaoRole(roleName string) {
	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return
	}
	cnt := pm.activeRefs[roleName] - 1
	if cnt > 0 {
		pm.activeRefs[roleName] = cnt
		pm.mu.Unlock()
		return
	}
	delete(pm.activeRefs, roleName)
	if !pm.cfg.OpenBao.RotateOnSessionEnd {
		pm.mu.Unlock()
		return
	}
	if prev, ok := pm.rotateTimers[roleName]; ok {
		prev.Stop()
	}
	cooldown := time.Duration(pm.cfg.OpenBao.RotateCooldownSeconds) * time.Second
	if cooldown < 0 {
		cooldown = 0
	}
	var timer *time.Timer
	timer = time.AfterFunc(cooldown, func() {
		unlockRole := pm.lockRole(roleName)
		defer unlockRole()
		pm.mu.Lock()
		if pm.rotateTimers[roleName] == timer {
			delete(pm.rotateTimers, roleName)
		}
		if pm.closed || pm.activeRefs[roleName] > 0 {
			pm.mu.Unlock()
			return
		}
		pm.mu.Unlock()

		timeout := time.Duration(pm.cfg.OpenBao.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := pm.rotateOpenBaoRole(ctx, roleName); err != nil {
			slog.Warn("openbao role rotation failed after session end", "role", roleName, "error", err)
		} else {
			slog.Info("openbao role rotated after session end", "role", roleName)
		}
	})
	pm.rotateTimers[roleName] = timer
	pm.mu.Unlock()
}

func (pm *PAMManager) fetchOpenBaoStaticCred(ctx context.Context, roleName string) (string, string, error) {
	tok, err := pm.ensureOpenBaoToken(ctx, false)
	if err != nil {
		return "", "", err
	}

	mount, err := validateOpenBaoMount("mount_path", pm.cfg.OpenBao.MountPath)
	if err != nil {
		return "", "", err
	}
	if mount == "" {
		mount = "ldap"
	}
	endpoint := strings.TrimRight(strings.TrimSpace(pm.cfg.OpenBao.URL), "/") + "/v1/" + mount + "/static-cred/" + url.PathEscape(roleName)

	status, body, err := pm.doOpenBaoRequest(ctx, http.MethodGet, endpoint, tok, nil)
	if err != nil {
		return "", "", err
	}
	defer func() { clear(body) }()
	if status == http.StatusForbidden && strings.EqualFold(pm.cfg.OpenBao.AuthMethod, "approle") {
		tok, err = pm.ensureOpenBaoToken(ctx, true)
		if err != nil {
			return "", "", err
		}
		clear(body)
		status, body, err = pm.doOpenBaoRequest(ctx, http.MethodGet, endpoint, tok, nil)
		if err != nil {
			return "", "", err
		}
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("static-cred returned HTTP %d", status)
	}

	var parsed struct {
		Data struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", "", fmt.Errorf("decoding OpenBao static-cred response: %w", err)
	}
	return parsed.Data.Username, parsed.Data.Password, nil
}

func (pm *PAMManager) rotateOpenBaoRole(ctx context.Context, roleName string) error {
	tok, err := pm.ensureOpenBaoToken(ctx, false)
	if err != nil {
		return err
	}
	mount, err := validateOpenBaoMount("mount_path", pm.cfg.OpenBao.MountPath)
	if err != nil {
		return err
	}
	if mount == "" {
		mount = "ldap"
	}
	endpoint := strings.TrimRight(strings.TrimSpace(pm.cfg.OpenBao.URL), "/") + "/v1/" + mount + "/rotate-role/" + url.PathEscape(roleName)

	status, _, err := pm.doOpenBaoRequest(ctx, http.MethodPost, endpoint, tok, []byte("{}"))
	if err != nil {
		return err
	}
	if status == http.StatusForbidden && strings.EqualFold(pm.cfg.OpenBao.AuthMethod, "approle") {
		tok, err = pm.ensureOpenBaoToken(ctx, true)
		if err != nil {
			return err
		}
		status, _, err = pm.doOpenBaoRequest(ctx, http.MethodPost, endpoint, tok, []byte("{}"))
		if err != nil {
			return err
		}
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("rotate-role returned HTTP %d", status)
	}
	return nil
}

func (pm *PAMManager) ensureOpenBaoToken(ctx context.Context, forceRefresh bool) (string, error) {
	if !strings.EqualFold(pm.cfg.OpenBao.AuthMethod, "approle") {
		tok := strings.TrimSpace(pm.cfg.OpenBao.Token)
		if tok == "" && strings.TrimSpace(pm.cfg.OpenBao.TokenEnv) != "" {
			tok = strings.TrimSpace(os.Getenv(pm.cfg.OpenBao.TokenEnv))
		}
		if tok == "" {
			return "", fmt.Errorf("OpenBao token is empty")
		}
		return tok, nil
	}

	now := time.Now().UTC()
	pm.mu.Lock()
	if !forceRefresh && pm.baoToken != "" && (pm.baoTokenExp.IsZero() || now.Before(pm.baoTokenExp.Add(-15*time.Second))) {
		tok := pm.baoToken
		pm.mu.Unlock()
		return tok, nil
	}
	pm.mu.Unlock()

	secretID := strings.TrimSpace(pm.cfg.OpenBao.SecretID)
	if secretID == "" && strings.TrimSpace(pm.cfg.OpenBao.SecretIDEnv) != "" {
		secretID = strings.TrimSpace(os.Getenv(pm.cfg.OpenBao.SecretIDEnv))
	}
	if strings.TrimSpace(pm.cfg.OpenBao.RoleID) == "" || secretID == "" {
		return "", fmt.Errorf("OpenBao AppRole role_id or secret_id is empty")
	}

	appMount, err := validateOpenBaoMount("approle_mount", pm.cfg.OpenBao.AppRoleMount)
	if err != nil {
		return "", err
	}
	if appMount == "" {
		appMount = "approle"
	}
	endpoint := strings.TrimRight(strings.TrimSpace(pm.cfg.OpenBao.URL), "/") + "/v1/auth/" + appMount + "/login"
	payload, err := json.Marshal(map[string]string{
		"role_id":   strings.TrimSpace(pm.cfg.OpenBao.RoleID),
		"secret_id": secretID,
	})
	if err != nil {
		return "", err
	}
	defer clear(payload)

	status, body, err := pm.doOpenBaoRequest(ctx, http.MethodPost, endpoint, "", payload)
	if err != nil {
		return "", fmt.Errorf("OpenBao AppRole login failed: %w", err)
	}
	defer clear(body)
	if status != http.StatusOK {
		return "", fmt.Errorf("OpenBao AppRole login returned HTTP %d", status)
	}

	var parsed struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decoding OpenBao AppRole response: %w", err)
	}
	if parsed.Auth.ClientToken == "" {
		return "", fmt.Errorf("OpenBao AppRole login returned empty client_token")
	}

	var exp time.Time
	if parsed.Auth.LeaseDuration > 0 {
		exp = time.Now().UTC().Add(time.Duration(parsed.Auth.LeaseDuration) * time.Second)
	}
	pm.mu.Lock()
	pm.baoToken = parsed.Auth.ClientToken
	pm.baoTokenExp = exp
	pm.mu.Unlock()
	return parsed.Auth.ClientToken, nil
}

func (pm *PAMManager) doOpenBaoRequest(ctx context.Context, method, endpoint, token string, body []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if ns := strings.TrimSpace(pm.cfg.OpenBao.Namespace); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}

	pm.mu.Lock()
	client := pm.httpClient
	pm.mu.Unlock()
	if client == nil {
		return 0, nil, fmt.Errorf("OpenBao HTTP client not initialized")
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func extractBaseUsername(subject string) string {
	s := strings.TrimSpace(subject)
	if idx := strings.LastIndex(s, `\`); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.Index(s, "@"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func expandPAMTemplate(tmpl, baseUser string) (string, error) {
	t := strings.TrimSpace(tmpl)
	if t == "" {
		t = "t2-{{username}}"
	}
	if strings.Contains(t, "{{username}}") {
		if err := validatePAMToken(baseUser); err != nil {
			return "", fmt.Errorf("invalid base username %q: %w", baseUser, err)
		}
	}
	out := strings.ReplaceAll(t, "{{username}}", baseUser)
	out = strings.TrimSpace(out)
	if err := validatePAMToken(out); err != nil {
		return "", err
	}
	return out, nil
}

func validatePAMToken(val string) error {
	if val == "" {
		return errors.New("empty account identifier")
	}
	if strings.Contains(val, "..") || strings.ContainsAny(val, `/\`) {
		return errors.New("unsafe path separator or traversal in account identifier")
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return errors.New("control character in account identifier")
		}
	}
	return nil
}

func lookupPAMOverride(overrides map[string]string, subject string) (string, bool) {
	if len(overrides) == 0 {
		return "", false
	}
	full := strings.TrimSpace(subject)
	base := extractBaseUsername(subject)
	if full != "" {
		for k, v := range overrides {
			if strings.EqualFold(strings.TrimSpace(k), full) {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					return trimmed, true
				}
			}
		}
	}
	if base != "" {
		for k, v := range overrides {
			if strings.EqualFold(strings.TrimSpace(k), base) {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					return trimmed, true
				}
			}
		}
	}
	return "", false
}

func splitDomainUser(raw, defaultDomain string) (domain, username string) {
	trimmed := strings.TrimSpace(raw)
	if d, u, ok := strings.Cut(trimmed, `\`); ok {
		return strings.TrimSpace(d), strings.TrimSpace(u)
	}
	return strings.TrimSpace(defaultDomain), trimmed
}

func (pm *PAMManager) resolveConfiguredAccount(subject string) (string, string, error) {
	defaultDomain := strings.TrimSpace(pm.cfg.Domain)
	if val, ok := lookupPAMOverride(pm.cfg.UserOverrides, subject); ok {
		d, u := splitDomainUser(val, defaultDomain)
		if err := validatePAMToken(u); err != nil {
			return "", "", fmt.Errorf("%w: user_overrides: %v", ErrPAMInvalidTarget, err)
		}
		if d != "" {
			if err := validatePAMToken(d); err != nil {
				return "", "", fmt.Errorf("%w: user_overrides domain: %v", ErrPAMInvalidTarget, err)
			}
		}
		return d, u, nil
	}
	base := extractBaseUsername(subject)
	username, err := expandPAMTemplate(pm.cfg.UsernameTemplate, base)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPAMInvalidTarget, err)
	}
	return defaultDomain, username, nil
}

func (pm *PAMManager) resolveOpenBaoRole(subject string) (string, error) {
	if val, ok := lookupPAMOverride(pm.cfg.OpenBao.RoleOverrides, subject); ok {
		if err := validatePAMToken(val); err != nil {
			return "", fmt.Errorf("%w: openbao role_overrides: %v", ErrPAMInvalidTarget, err)
		}
		return val, nil
	}
	if val, ok := lookupPAMOverride(pm.cfg.UserOverrides, subject); ok {
		_, u := splitDomainUser(val, "")
		if err := validatePAMToken(u); err != nil {
			return "", fmt.Errorf("%w: user_overrides role fallback: %v", ErrPAMInvalidTarget, err)
		}
		return u, nil
	}
	roleTmpl := strings.TrimSpace(pm.cfg.OpenBao.RoleTemplate)
	if roleTmpl == "" {
		roleTmpl = pm.cfg.UsernameTemplate
	}
	roleName, err := expandPAMTemplate(roleTmpl, extractBaseUsername(subject))
	if err != nil {
		return "", fmt.Errorf("%w: role template: %v", ErrPAMInvalidTarget, err)
	}
	return roleName, nil
}

func formatWindowsAccount(domain, username string) string {
	d := strings.TrimSpace(domain)
	u := strings.TrimSpace(username)
	if d != "" && u != "" && !strings.Contains(u, `\`) && !strings.Contains(u, "@") {
		return d + `\` + u
	}
	return u
}

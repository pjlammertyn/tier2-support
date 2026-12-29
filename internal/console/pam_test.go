package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tier2-support/internal/config"
)

func TestPAMManager_SystemMode(t *testing.T) {
	pm, err := NewPAMManager(config.PAMConfig{Provider: config.PAMProviderSystem})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	defer pm.Close()

	if pm.CanRetryAuthFailure() {
		t.Fatal("system mode must not retry auth failure")
	}
	st := pm.Status("sess-1", "alice@corp.lan")
	if st.Provider != config.PAMProviderSystem || st.Account != `NT AUTHORITY\SYSTEM` {
		t.Fatalf("unexpected system status: %+v", st)
	}
	lease, err := pm.Acquire(t.Context(), PAMAcquireInput{SessionID: "sess-1", Subject: "alice@corp.lan"})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer lease.Release()
	if lease.Cred != nil || lease.Account != `NT AUTHORITY\SYSTEM` {
		t.Fatalf("unexpected system lease: %+v", lease)
	}
}

func TestPAMManager_ManualModeLockedUnlockedAndCache(t *testing.T) {
	// 1. Locked username, cache disabled (TTL=0).
	pmNoCache, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual: config.PAMManualConfig{
			LockUsername:    true,
			CacheTTLMinutes: 0,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	defer pmNoCache.Close()

	if pmNoCache.CanRetryAuthFailure() {
		t.Fatal("manual mode must never auto-retry auth failures")
	}
	if _, err := pmNoCache.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "sess-1",
		Subject:   `CORP\alice`,
	}); !errors.Is(err, ErrPAMCredentialsRequired) {
		t.Fatalf("expected ErrPAMCredentialsRequired, got %v", err)
	}
	if _, err := pmNoCache.UnlockManual("sess-1", "alice", "", "", "pw1"); err == nil {
		t.Fatal("expected UnlockManual error when cache_ttl_minutes = 0")
	}

	// Supplied username/domain ignored when LockUsername=true.
	lease, err := pmNoCache.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "sess-1",
		Subject:   "alice@corp.lan",
		Domain:    "EVIL",
		Username:  "t2-bob",
		Password:  "ManualSecret1!",
	})
	if err != nil {
		t.Fatalf("Acquire with password: %v", err)
	}
	if lease.Cred == nil || lease.Cred.Domain != "CORP" || lease.Cred.Username != "t2-alice" || lease.Cred.Password != "ManualSecret1!" {
		t.Fatalf("unexpected locked manual credentials: %+v", lease.Cred)
	}
	lease.Release()
	if lease.Cred != nil {
		t.Fatal("expected Release() to scrub Cred")
	}
	// Must not have cached when TTL=0.
	if _, err := pmNoCache.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "sess-1",
		Subject:   "alice@corp.lan",
	}); !errors.Is(err, ErrPAMCredentialsRequired) {
		t.Fatalf("expected no cache when TTL=0, got %v", err)
	}

	// 2. Cached manual mode with LockUsername=false.
	pmCached, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual: config.PAMManualConfig{
			LockUsername:    false,
			CacheTTLMinutes: 10,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager cached: %v", err)
	}
	defer pmCached.Close()

	st, err := pmCached.UnlockManual("sess-2", "alice", "", `OTHER\adm-alice`, "CachedSecret2!")
	if err != nil {
		t.Fatalf("UnlockManual: %v", err)
	}
	if !st.Cached || st.Account != `OTHER\adm-alice` || st.CacheExpiresAt == "" {
		t.Fatalf("unexpected cached status: %+v", st)
	}

	lease2, err := pmCached.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "sess-2",
		Subject:   "alice",
		Domain:    "OTHER",
		Username:  "adm-alice",
	})
	if err != nil {
		t.Fatalf("Acquire from cache: %v", err)
	}
	if lease2.Cred == nil || lease2.Cred.Password != "CachedSecret2!" || lease2.Cred.Domain != "OTHER" || lease2.Cred.Username != "adm-alice" {
		t.Fatalf("unexpected cached lease: %+v", lease2.Cred)
	}
	lease2.Release()

	pmCached.ClearSessionCache("sess-2")
	if stAfter := pmCached.Status("sess-2", "alice"); stAfter.Cached {
		t.Fatalf("expected cache cleared, got %+v", stAfter)
	}
	if _, err := pmCached.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "sess-2",
		Subject:   "alice",
	}); !errors.Is(err, ErrPAMCredentialsRequired) {
		t.Fatalf("expected ErrPAMCredentialsRequired after ClearSessionCache, got %v", err)
	}
}

func TestPAMManager_OpenBaoConcurrentRefCountAndRotation(t *testing.T) {
	var (
		mu             sync.Mutex
		loginCalls     atomic.Int32
		credCalls      atomic.Int32
		rotateCalls    atomic.Int32
		forceReauth    atomic.Bool
		currentPass    = "BaoPass-v1"
		lastNamespace  string
		rotatedSignal  = make(chan struct{}, 4)
	)

	mockHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastNamespace = r.Header.Get("X-Vault-Namespace")
		mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle-custom/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["role_id"] != "rid-1" || body["secret_id"] != "sid-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			n := loginCalls.Add(1)
			tok := "tok-initial"
			if n > 1 {
				tok = "tok-refreshed"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   tok,
					"lease_duration": 3600,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ldap-ad/static-cred/t2-alice":
			if forceReauth.Swap(false) && r.Header.Get("X-Vault-Token") == "tok-initial" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !strings.HasPrefix(r.Header.Get("X-Vault-Token"), "tok-") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			credCalls.Add(1)
			mu.Lock()
			pw := currentPass
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"username": "t2-alice",
					"password": pw,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ldap-ad/rotate-role/t2-alice":
			if !strings.HasPrefix(r.Header.Get("X-Vault-Token"), "tok-") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			rotateCalls.Add(1)
			mu.Lock()
			currentPass = "BaoPass-v2"
			mu.Unlock()
			rotatedSignal <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	pm, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderOpenBao,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		OpenBao: config.PAMOpenBaoConfig{
			URL:                   "https://openbao.test.local:8200",
			Namespace:             "admin/it",
			MountPath:             "ldap-ad",
			RoleTemplate:          "t2-{{username}}",
			AuthMethod:            "approle",
			AppRoleMount:          "approle-custom",
			RoleID:                "rid-1",
			SecretID:              "sid-1",
			RotateOnSessionEnd:    true,
			RotateCooldownSeconds: 0,
			TimeoutSeconds:        5,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	defer pm.Close()
	pm.SetHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: mockHandler}})

	if !pm.CanRetryAuthFailure() {
		t.Fatal("openbao mode must allow single auth-failure retry")
	}

	// Acquire two concurrent leases for different PCs.
	lease1, err := pm.Acquire(t.Context(), PAMAcquireInput{Subject: "alice@corp.lan"})
	if err != nil {
		t.Fatalf("Acquire 1: %v", err)
	}
	if lease1.Cred == nil || lease1.Cred.Domain != "CORP" || lease1.Cred.Username != "t2-alice" || lease1.Cred.Password != "BaoPass-v1" {
		t.Fatalf("unexpected lease1 cred: %+v", lease1.Cred)
	}

	// Simulate token expiration on 2nd acquire to exercise 403 -> AppRole re-login.
	forceReauth.Store(true)
	lease2, err := pm.Acquire(t.Context(), PAMAcquireInput{Subject: `CORP\alice`})
	if err != nil {
		t.Fatalf("Acquire 2: %v", err)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("expected AppRole re-login after 403, got loginCalls=%d", loginCalls.Load())
	}

	// Releasing lease1 while lease2 is active must NOT trigger rotation.
	lease1.Release()
	time.Sleep(60 * time.Millisecond)
	if rotateCalls.Load() != 0 {
		t.Fatalf("expected 0 rotations while lease2 is active, got %d", rotateCalls.Load())
	}

	// Releasing lease2 drops ref-count to 0 and triggers rotation.
	lease2.Release()
	select {
	case <-rotatedSignal:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OpenBao role rotation after last lease release")
	}
	if rotateCalls.Load() != 1 {
		t.Fatalf("expected 1 rotation, got %d", rotateCalls.Load())
	}
	mu.Lock()
	ns := lastNamespace
	mu.Unlock()
	if ns != "admin/it" {
		t.Fatalf("expected X-Vault-Namespace admin/it, got %q", ns)
	}

	// Next Acquire receives rotated password.
	lease3, err := pm.Acquire(t.Context(), PAMAcquireInput{Subject: "alice"})
	if err != nil {
		t.Fatalf("Acquire 3: %v", err)
	}
	if lease3.Cred.Password != "BaoPass-v2" {
		t.Fatalf("expected rotated password BaoPass-v2, got %q", lease3.Cred.Password)
	}
	lease3.Release()
}

func TestPAMManager_PerUserOverridesOpenBaoAndManual(t *testing.T) {
	// 1. OpenBao precedence: role_overrides (full > base) > user_overrides > role_template.
	var requestedRoles []string
	var rotatedRoles []string
	var mu sync.Mutex

	mockHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/ldap/static-cred/"):
			role := strings.TrimPrefix(r.URL.Path, "/v1/ldap/static-cred/")
			mu.Lock()
			requestedRoles = append(requestedRoles, role)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"username": role + "-ad",
					"password": "Pass-" + role,
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/ldap/rotate-role/"):
			role := strings.TrimPrefix(r.URL.Path, "/v1/ldap/rotate-role/")
			mu.Lock()
			rotatedRoles = append(rotatedRoles, role)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	baoPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderOpenBao,
		Domain:           "AZO",
		UsernameTemplate: "t2-{{username}}",
		UserOverrides: map[string]string{
			"bob":               `OTHER\adm-bob`,
			"carol@other.local": "carol-user-override",
		},
		OpenBao: config.PAMOpenBaoConfig{
			URL:          "https://openbao.test.local:8200",
			MountPath:    "ldap",
			RoleTemplate: "t2-{{username}}",
			RoleOverrides: map[string]string{
				"pieterjan":         "role-base-pj",
				"PieterJan@azo.lan": "role-full-pj",
			},
			AuthMethod:            "token",
			Token:                 "tok",
			RotateOnSessionEnd:    true,
			RotateCooldownSeconds: 0,
			TimeoutSeconds:        5,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(openbao): %v", err)
	}
	defer baoPM.Close()
	baoPM.SetHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: mockHandler}})

	// Full login override wins case-insensitively over base override and Status reflects it.
	if st := baoPM.Status("s1", "pieterjan@azo.lan"); st.Account != `AZO\role-full-pj` {
		t.Fatalf("Status(full override) = %q, want AZO\\role-full-pj", st.Account)
	}
	lFull, err := baoPM.Acquire(t.Context(), PAMAcquireInput{Subject: "pieterjan@azo.lan"})
	if err != nil {
		t.Fatalf("Acquire full override: %v", err)
	}
	if lFull.RoleName != "role-full-pj" || lFull.Cred.Password != "Pass-role-full-pj" {
		t.Fatalf("unexpected full override lease: %+v", lFull)
	}
	lFull.Release()

	// Base match applies when domain differs from full-subject key.
	lBase, err := baoPM.Acquire(t.Context(), PAMAcquireInput{Subject: "PIETERJAN@other.lan"})
	if err != nil {
		t.Fatalf("Acquire base override: %v", err)
	}
	if lBase.RoleName != "role-base-pj" {
		t.Fatalf("expected role-base-pj, got %q", lBase.RoleName)
	}
	lBase.Release()

	// Fallback to user_overrides when role_overrides has no match (strips DOMAIN\ prefix for role name, keeps DOMAIN for cred).
	if stBob := baoPM.Status("s1", "bob@azo.lan"); stBob.Account != `OTHER\adm-bob` {
		t.Fatalf("Status(bob) = %q, want OTHER\\adm-bob", stBob.Account)
	}
	lBob, err := baoPM.Acquire(t.Context(), PAMAcquireInput{Subject: "bob@azo.lan"})
	if err != nil {
		t.Fatalf("Acquire bob: %v", err)
	}
	if lBob.RoleName != "adm-bob" || lBob.Cred.Domain != "OTHER" || lBob.Cred.Username != "adm-bob-ad" {
		t.Fatalf("unexpected bob override lease: role=%q cred=%+v", lBob.RoleName, lBob.Cred)
	}
	lBob.Release()

	// No override -> template t2-{{username}}.
	lDave, err := baoPM.Acquire(t.Context(), PAMAcquireInput{Subject: `AZO\dave`})
	if err != nil {
		t.Fatalf("Acquire dave: %v", err)
	}
	if lDave.RoleName != "t2-dave" {
		t.Fatalf("expected t2-dave template role, got %q", lDave.RoleName)
	}
	lDave.Release()

	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	gotRoles := append([]string(nil), requestedRoles...)
	gotRot := append([]string(nil), rotatedRoles...)
	mu.Unlock()
	wantRoles := []string{"role-full-pj", "role-base-pj", "adm-bob", "t2-dave"}
	if strings.Join(gotRoles, ",") != strings.Join(wantRoles, ",") {
		t.Fatalf("requested roles = %v, want %v", gotRoles, wantRoles)
	}
	if len(gotRot) != 4 {
		t.Fatalf("expected 4 role rotations after leases released, got %v", gotRot)
	}

	// 2. Manual mode with lock_username = true honors user_overrides + DOMAIN\.
	manPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "AZO",
		UsernameTemplate: "t2-{{username}}",
		UserOverrides: map[string]string{
			"dev.admin@azo.lan": `SUB\pj-manual`,
		},
		Manual: config.PAMManualConfig{
			LockUsername:    true,
			CacheTTLMinutes: 0,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(manual): %v", err)
	}
	defer manPM.Close()

	if st := manPM.Status("m1", "dev.admin@azo.lan"); st.Account != `SUB\pj-manual` {
		t.Fatalf("manual Status(override) = %q, want SUB\\pj-manual", st.Account)
	}
	manLease, err := manPM.Acquire(t.Context(), PAMAcquireInput{
		SessionID: "m1",
		Subject:   "dev.admin@azo.lan",
		Domain:    "IGNORED",
		Username:  "ignored",
		Password:  "ManualPass!1",
	})
	if err != nil {
		t.Fatalf("manual Acquire(override): %v", err)
	}
	if manLease.Cred.Domain != "SUB" || manLease.Cred.Username != "pj-manual" {
		t.Fatalf("unexpected locked manual override cred: %+v", manLease.Cred)
	}
	manLease.Release()
}

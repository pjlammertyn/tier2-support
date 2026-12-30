package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tier2-support/internal/config"
)

func TestSIEMDeliveryFailureTelemetryAndDiagnostics(t *testing.T) {
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream down", http.StatusInternalServerError)
	}))
	defer wh.Close()

	siemCfg := config.SIEMConfig{
		Enabled:  true,
		Protocol: "webhook-json",
		Endpoint: wh.URL,
	}
	siem, err := NewSIEMForwarder(siemCfg)
	if err != nil {
		t.Fatalf("NewSIEMForwarder: %v", err)
	}
	defer siem.Close()

	store, err := OpenStore(filepath.Join(t.TempDir(), "siem-fail.db"), siem)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.AppendAudit(context.Background(), "admin1", RoleAdmin, "POLICY_UPDATED", "", "", map[string]string{"k": "v"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := store.SIEMStats(); st.Failed > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := store.SIEMStats()
	if st.Failed == 0 || !strings.Contains(st.LastError, "500") || st.LastErrorAt == nil {
		t.Fatalf("expected recorded HTTP 500 SIEM failure, got %+v", st)
	}

	cfg := &config.ConsoleConfig{SIEM: siemCfg}
	sessions, err := NewSessionManager(store, "TIER2_TEST_SIEM_SECRET", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	srv, err := NewServer(cfg, store, NewHub(store, NewRelay(store, "127.0.0.1", 3478)), NewRelay(store, "127.0.0.1", 3478), nil, nil, sessions, nil, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil)
	req.AddCookie(issueCookieForTest(t, srv, "aud1", RoleAuditor))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 diagnostics, got %d: %s", rec.Code, rec.Body.String())
	}

	var report DiagnosticsReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if report.SIEMFailed == 0 {
		t.Fatalf("expected siem_failed > 0 in diagnostics report, got %+v", report)
	}
	foundErr := false
	for _, c := range report.Checks {
		if c.Name == "SIEM Forwarding" && c.Status == "error" && strings.Contains(c.Detail, "500") {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("expected SIEM Forwarding check with status=error in %+v", report.Checks)
	}
}

func TestSIEMAuditAnchorDelivery(t *testing.T) {
	var mu sync.Mutex
	var received []AuditLogEntry
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entry AuditLogEntry
		if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, entry)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer wh.Close()

	siem, err := NewSIEMForwarder(config.SIEMConfig{
		Enabled:  true,
		Protocol: "webhook-json",
		Endpoint: wh.URL,
	})
	if err != nil {
		t.Fatalf("NewSIEMForwarder: %v", err)
	}
	defer siem.Close()

	store, err := OpenStore(filepath.Join(t.TempDir(), "siem-ok.db"), siem)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	entry, err := store.AppendAudit(context.Background(), "admin1", RoleAdmin, "SESSION_STARTED", "m1", "INC-1", nil)
	if err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if err := store.EmitAuditAnchor(context.Background()); err != nil {
		t.Fatalf("EmitAuditAnchor: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := store.SIEMStats(); st.Delivered >= 2 && st.LastAnchorHash != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := store.SIEMStats()
	if st.Delivered < 2 || st.Failed != 0 || st.LastAnchorHash != entry.EntryHash || st.LastAnchorAt == nil {
		t.Fatalf("unexpected SIEM stats after anchor: got %+v want hash=%s", st, entry.EntryHash)
	}

	mu.Lock()
	defer mu.Unlock()
	foundAnchor := false
	for _, r := range received {
		if r.Action == "AUDIT_CHAIN_ANCHOR" && r.EntryHash == entry.EntryHash {
			foundAnchor = true
		}
	}
	if !foundAnchor {
		t.Fatalf("expected AUDIT_CHAIN_ANCHOR webhook event matching %s, got %+v", entry.EntryHash, received)
	}
}

func TestSIEMQueueFullDropsNonBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &SIEMForwarder{
		cfg:    config.SIEMConfig{Enabled: true, Protocol: "webhook-json", Endpoint: "https://example.invalid"},
		ch:     make(chan AuditLogEntry, 1),
		cancel: cancel,
	}
	_ = ctx
	s.Emit(AuditLogEntry{Action: "A1"})
	s.Emit(AuditLogEntry{Action: "A2"})
	st := s.Stats()
	if st.Dropped != 1 {
		t.Fatalf("expected 1 dropped entry when queue full, got %+v", st)
	}
}

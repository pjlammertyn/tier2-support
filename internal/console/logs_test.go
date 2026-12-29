package console

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tier2-support/internal/protocol"
)

func TestLogBroker_RingBufferAndOrdering(t *testing.T) {
	broker := NewLogBroker(3)
	var seenIDs []uint64
	broker.SetOnEntry(func(rec LogRecord) {
		seenIDs = append(seenIDs, rec.ID)
	})

	for i := 1; i <= 5; i++ {
		broker.Append(LogRecord{
			Origin:  "console",
			Level:   "info",
			Message: "entry",
			Attrs:   map[string]any{"seq": i},
		})
	}

	if len(seenIDs) != 5 {
		t.Fatalf("expected 5 callback invocations, got %d", len(seenIDs))
	}

	snap := broker.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("expected 3 buffered entries after cap wrap, got %d", len(snap))
	}
	wantIDs := []uint64{5, 4, 3}
	for i, want := range wantIDs {
		if snap[i].ID != want {
			t.Fatalf("snap[%d].ID = %d, want %d (newest-first ordering)", i, snap[i].ID, want)
		}
		if snap[i].Level != "INFO" {
			t.Fatalf("snap[%d].Level = %q, want INFO", i, snap[i].Level)
		}
	}
}

func TestConsoleLogHandler_GroupsAttrsAndRedaction(t *testing.T) {
	var stdoutBuf bytes.Buffer
	broker := NewLogBroker(10)
	h := NewConsoleLogHandler(
		slog.NewJSONHandler(&stdoutBuf, &slog.HandlerOptions{
			Level:     slog.LevelDebug,
			AddSource: true,
		}),
		broker,
	)
	logger := slog.New(h).WithGroup("relay").With("ephemeral_token", "secret-ephemeral", "port", 3478)
	logger.Debug("relay opened",
		"session_id", "sess-1",
		"password", "hunter2",
		"relay_hmac_key", "hmac-secret",
		"cookie", "tr_direct=abc",
	)

	if stdoutBuf.Len() == 0 {
		t.Fatal("expected underlying stdout handler to receive JSON output")
	}

	snap := broker.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 log entry, got %d", len(snap))
	}
	rec := snap[0]
	if rec.Origin != "console" {
		t.Fatalf("Origin = %q, want console", rec.Origin)
	}
	if rec.Level != "DEBUG" {
		t.Fatalf("Level = %q, want DEBUG", rec.Level)
	}
	if rec.Message != "relay opened" {
		t.Fatalf("Message = %q, want %q", rec.Message, "relay opened")
	}
	if rec.Source == "" {
		t.Fatal("expected Source to be populated")
	}
	if got := rec.Attrs["relay.ephemeral_token"]; got != "[REDACTED]" {
		t.Fatalf("relay.ephemeral_token = %v, want [REDACTED]", got)
	}
	if got := rec.Attrs["relay.port"]; got != int64(3478) {
		t.Fatalf("relay.port = %v (%T), want int64(3478)", got, got)
	}
	if got := rec.Attrs["relay.password"]; got != "[REDACTED]" {
		t.Fatalf("relay.password = %v, want [REDACTED]", got)
	}
	if got := rec.Attrs["relay.relay_hmac_key"]; got != "[REDACTED]" {
		t.Fatalf("relay.relay_hmac_key = %v, want [REDACTED]", got)
	}
	if got := rec.Attrs["relay.cookie"]; got != "[REDACTED]" {
		t.Fatalf("relay.cookie = %v, want [REDACTED]", got)
	}
	if got := rec.Attrs["relay.session_id"]; got != "sess-1" {
		t.Fatalf("relay.session_id = %v, want sess-1", got)
	}
}

func TestHub_DispatchAgentLogEntry_NoRecursionAndAPI(t *testing.T) {
	srv, store, hub := newTestServer(t)

	// Wire slog default to the hub's LogBroker at LevelDebug to prove LOG_ENTRY dispatch causes zero recursion.
	prevDefault := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevDefault)
	})
	slog.SetDefault(slog.New(NewConsoleLogHandler(
		slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}),
		hub.LogBroker(),
	)))

	m, err := store.UpsertEnrolledMachine(t.Context(), Machine{
		ID:              "mach-logs-1",
		HardwareUUID:    "hw-uuid-logs",
		Hostname:        "CWICT1",
		LANIP:           "10.0.0.42",
		OSVersion:       "Windows 11",
		CertFingerprint: "fp-logs-1",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}

	env, err := protocol.NewEnvelope(protocol.MsgLogEntry, "", protocol.LogEntryEvent{
		Timestamp: time.Now().UTC(),
		Level:     "INFO",
		Message:   "agent connected to console",
		Source:    "client.go:220",
		Attrs: map[string]any{
			"ws_url":          "wss://console:8443/ws/agent",
			"ephemeral_token": "should-be-redacted",
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}

	hub.dispatchAgentEvent(t.Context(), m.ID, env)

	snap := hub.LogBroker().Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected exactly 1 log record (no recursive debug log), got %d: %+v", len(snap), snap)
	}
	if snap[0].Origin != "agent" {
		t.Fatalf("Origin = %q, want agent", snap[0].Origin)
	}
	if snap[0].MachineID != m.ID {
		t.Fatalf("MachineID = %q, want %q", snap[0].MachineID, m.ID)
	}
	if snap[0].Hostname != "CWICT1" {
		t.Fatalf("Hostname = %q, want CWICT1", snap[0].Hostname)
	}
	if got := snap[0].Attrs["ephemeral_token"]; got != "[REDACTED]" {
		t.Fatalf("ephemeral_token = %v, want [REDACTED]", got)
	}

	uiSnap := hub.buildSnapshot(t.Context(), RoleTechnician)
	logsVal, ok := uiSnap["logs"].([]LogRecord)
	if !ok || len(logsVal) != 1 {
		t.Fatalf("expected buildSnapshot logs slice with 1 entry, got %#v", uiSnap["logs"])
	}

	req := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	req.AddCookie(issueCookieForTest(t, srv, "tech@azo.lan", RoleTechnician))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var apiLogs []LogRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &apiLogs); err != nil {
		t.Fatalf("Unmarshal /api/logs: %v", err)
	}
	if len(apiLogs) != 1 || apiLogs[0].Message != "agent connected to console" {
		t.Fatalf("unexpected /api/logs response: %+v", apiLogs)
	}
}

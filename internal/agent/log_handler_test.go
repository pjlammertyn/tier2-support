package agent

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"
)

func TestAgentLogForwarder_CapturesAndRedacts(t *testing.T) {
	fwd := NewLogForwarder(16)
	var out bytes.Buffer
	logger := slog.New(fwd.WrapHandler(slog.NewJSONHandler(&out, &slog.HandlerOptions{
		Level:     slog.LevelDebug,
		AddSource: true,
	}))).WithGroup("ice").With("token", "secret-token", "udp_port", 3478)

	logger.Error("relay handshake failed", "password", "super-secret", "session_id", "s-99")

	if out.Len() == 0 {
		t.Fatal("expected underlying stdout handler to receive JSON log line")
	}

	select {
	case ev := <-fwd.Events():
		if ev.Level != "ERROR" {
			t.Fatalf("Level = %q, want ERROR", ev.Level)
		}
		if ev.Message != "relay handshake failed" {
			t.Fatalf("Message = %q, want %q", ev.Message, "relay handshake failed")
		}
		if ev.Source == "" {
			t.Fatal("expected non-empty Source")
		}
		if got := ev.Attrs["ice.token"]; got != "[REDACTED]" {
			t.Fatalf("ice.token = %v, want [REDACTED]", got)
		}
		if got := ev.Attrs["ice.udp_port"]; got != int64(3478) {
			t.Fatalf("ice.udp_port = %v, want int64(3478)", got)
		}
		if got := ev.Attrs["ice.password"]; got != "[REDACTED]" {
			t.Fatalf("ice.password = %v, want [REDACTED]", got)
		}
		if got := ev.Attrs["ice.session_id"]; got != "s-99" {
			t.Fatalf("ice.session_id = %v, want s-99", got)
		}
	default:
		t.Fatal("expected queued log event on forwarder channel")
	}
}

func TestAgentLogForwarder_NonBlockingOverflowRetainsNewest(t *testing.T) {
	fwd := NewLogForwarder(3)
	var out bytes.Buffer
	logger := slog.New(fwd.WrapHandler(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))

	for i := 1; i <= 6; i++ {
		logger.Info(fmt.Sprintf("msg-%d", i))
	}

	var got []string
	for {
		select {
		case ev := <-fwd.Events():
			got = append(got, ev.Message)
		default:
			goto done
		}
	}
done:
	if len(got) != 3 {
		t.Fatalf("expected 3 retained messages in bounded queue, got %d (%v)", len(got), got)
	}
	want := []string{"msg-4", "msg-5", "msg-6"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}

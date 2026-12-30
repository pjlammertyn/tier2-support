package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"tier2-support/internal/config"
)

// SIEMStats exposes delivery, failure, queue-drop, and anchor checkpoint telemetry for diagnostics.
type SIEMStats struct {
	Delivered      uint64     `json:"delivered"`
	Failed         uint64     `json:"failed"`
	Dropped        uint64     `json:"dropped"`
	LastError      string     `json:"last_error,omitempty"`
	LastErrorAt    *time.Time `json:"last_error_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastAnchorAt   *time.Time `json:"last_anchor_at,omitempty"`
	LastAnchorHash string     `json:"last_anchor_hash,omitempty"`
}

// SIEMForwarder asynchronously ships tamper-evident audit entries to RFC 5424 Syslog-TLS or JSON webhook endpoints.
type SIEMForwarder struct {
	cfg       config.SIEMConfig
	tlsConfig *tls.Config
	client    *http.Client
	ch        chan AuditLogEntry
	wg        sync.WaitGroup
	cancel    context.CancelFunc
	mu        sync.Mutex
	stats     SIEMStats
}

// NewSIEMForwarder constructs and starts an async SIEM forwarder. When disabled, Emit is a no-op.
func NewSIEMForwarder(cfg config.SIEMConfig) (*SIEMForwarder, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			if cfg.Enabled {
				return nil, fmt.Errorf("reading SIEM CA cert %q: %w", cfg.CACertPath, err)
			}
		} else {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				if cfg.Enabled {
					return nil, fmt.Errorf("SIEM CA cert %q contains no valid PEM certificates", cfg.CACertPath)
				}
			} else {
				tlsCfg.RootCAs = pool
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &SIEMForwarder{
		cfg:       cfg,
		tlsConfig: tlsCfg,
		client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ch:     make(chan AuditLogEntry, 1024),
		cancel: cancel,
	}
	if cfg.Enabled && cfg.Endpoint != "" {
		s.wg.Add(1)
		go s.run(ctx)
	}
	return s, nil
}

// Stats returns a point-in-time copy of SIEM delivery telemetry.
func (s *SIEMForwarder) Stats() SIEMStats {
	if s == nil {
		return SIEMStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	if s.stats.LastErrorAt != nil {
		t := *s.stats.LastErrorAt
		out.LastErrorAt = &t
	}
	if s.stats.LastSuccessAt != nil {
		t := *s.stats.LastSuccessAt
		out.LastSuccessAt = &t
	}
	if s.stats.LastAnchorAt != nil {
		t := *s.stats.LastAnchorAt
		out.LastAnchorAt = &t
	}
	return out
}

// Emit queues an audit entry for non-blocking delivery to the external SIEM.
func (s *SIEMForwarder) Emit(entry AuditLogEntry) {
	if s == nil || !s.cfg.Enabled || s.cfg.Endpoint == "" {
		return
	}
	select {
	case s.ch <- entry:
	default:
		// Drop rather than stall critical console transactions if SIEM is unreachable, but record and warn.
		s.mu.Lock()
		s.stats.Dropped++
		dropped := s.stats.Dropped
		s.mu.Unlock()
		slog.Warn("SIEM audit queue full; dropping entry", "action", entry.Action, "dropped_total", dropped)
	}
}

// Close stops the SIEM forwarder and drains queued messages up to 2 seconds.
func (s *SIEMForwarder) Close() {
	if s == nil {
		return
	}
	s.cancel()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (s *SIEMForwarder) run(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case entry := <-s.ch:
			if err := s.deliver(ctx, entry); err != nil {
				now := time.Now().UTC()
				s.mu.Lock()
				s.stats.Failed++
				s.stats.LastError = err.Error()
				s.stats.LastErrorAt = &now
				failed := s.stats.Failed
				s.mu.Unlock()
				slog.Warn("SIEM audit delivery failed",
					"protocol", s.cfg.Protocol,
					"action", entry.Action,
					"failed_total", failed,
					"error", err,
				)
				continue
			}
			now := time.Now().UTC()
			s.mu.Lock()
			s.stats.Delivered++
			s.stats.LastSuccessAt = &now
			if entry.Action == "AUDIT_CHAIN_ANCHOR" {
				s.stats.LastAnchorAt = &now
				s.stats.LastAnchorHash = entry.EntryHash
			}
			s.mu.Unlock()
		}
	}
}

func (s *SIEMForwarder) deliver(ctx context.Context, entry AuditLogEntry) error {
	switch s.cfg.Protocol {
	case "webhook-json":
		return s.deliverWebhook(ctx, entry)
	default:
		return s.deliverSyslogTLS(ctx, entry)
	}
}

func (s *SIEMForwarder) deliverWebhook(ctx context.Context, entry AuditLogEntry) error {
	u, err := url.Parse(strings.TrimSpace(s.cfg.Endpoint))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid SIEM webhook endpoint")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		host := strings.ToLower(u.Hostname())
		if !strings.EqualFold(u.Scheme, "http") || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
			return fmt.Errorf("SIEM webhook endpoint must use https://")
		}
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("SIEM webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *SIEMForwarder) deliverSyslogTLS(ctx context.Context, entry AuditLogEntry) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    s.tlsConfig,
	}
	conn, err := dialer.DialContext(ctx, "tcp", s.cfg.Endpoint)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	sev := syslogSeverity(entry.Action)
	pri := 13*8 + sev // facility=log-audit(13)
	payloadBytes, _ := json.Marshal(entry)
	payload := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, string(payloadBytes))
	msgID := sanitizeSyslogMsgID(entry.Action)
	msg := fmt.Sprintf("<%d>1 %s tier2-console tier2-support - %s - %s", pri, entry.Timestamp, msgID, payload)
	framed := fmt.Sprintf("%d %s", len(msg), msg)
	_, err = conn.Write([]byte(framed))
	return err
}

func sanitizeSyslogMsgID(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "AUDIT"
	}
	return b.String()
}

func syslogSeverity(action string) int {
	switch action {
	case "INTEGRITY_VIOLATION", "EMERGENCY_KILL", "UNATTENDED_SELF_APPROVAL_BLOCKED", "DEV_AUTH_BYPASS_ENABLED":
		return 2 // Critical
	case "AUTH_FAIL", "UNATTENDED_GRANT_DENIED":
		return 4 // Warning
	default:
		return 6 // Informational
	}
}

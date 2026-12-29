package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"tier2-support/internal/config"
)

// SIEMForwarder asynchronously ships tamper-evident audit entries to RFC 5424 Syslog-TLS or JSON webhook endpoints.
type SIEMForwarder struct {
	cfg       config.SIEMConfig
	tlsConfig *tls.Config
	client    *http.Client
	ch        chan AuditLogEntry
	wg        sync.WaitGroup
	cancel    context.CancelFunc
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
			if pool.AppendCertsFromPEM(pemBytes) {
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

// Emit queues an audit entry for non-blocking delivery to the external SIEM.
func (s *SIEMForwarder) Emit(entry AuditLogEntry) {
	if s == nil || !s.cfg.Enabled || s.cfg.Endpoint == "" {
		return
	}
	select {
	case s.ch <- entry:
	default:
		// Drop rather than stall critical console transactions if SIEM is unreachable.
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
			_ = s.deliver(ctx, entry)
		}
	}
}

func (s *SIEMForwarder) deliver(ctx context.Context, entry AuditLogEntry) error {
	switch s.cfg.Protocol {
	case "webhook-json":
		return s.deliverWebhook(ctx, entry)
	default:
		return s.deliverSyslogTLS(entry)
	}
}

func (s *SIEMForwarder) deliverWebhook(ctx context.Context, entry AuditLogEntry) error {
	body, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	endpoint := s.cfg.Endpoint
	if !strings.HasPrefix(endpoint, "https://") && !strings.HasPrefix(endpoint, "http://") {
		endpoint = "https://" + endpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (s *SIEMForwarder) deliverSyslogTLS(entry AuditLogEntry) error {
	conn, err := tls.Dial("tcp", s.cfg.Endpoint, s.tlsConfig)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	sev := syslogSeverity(entry.Action)
	pri := 13*8 + sev // facility=log-audit(13)
	payload, _ := json.Marshal(entry)
	msg := fmt.Sprintf("<%d>1 %s tier2-console tier2-support - %s - %s", pri, entry.Timestamp, entry.Action, string(payload))
	framed := fmt.Sprintf("%d %s", len(msg), msg)
	_, err = conn.Write([]byte(framed))
	return err
}

func syslogSeverity(action string) int {
	switch action {
	case "INTEGRITY_VIOLATION", "EMERGENCY_KILL", "UNATTENDED_SELF_APPROVAL_BLOCKED":
		return 2 // Critical
	case "AUTH_FAIL", "UNATTENDED_GRANT_DENIED":
		return 4 // Warning
	default:
		return 6 // Informational
	}
}

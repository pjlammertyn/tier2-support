package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EnrollOptions defines the inputs needed to enroll an endpoint with tier2-console.
type EnrollOptions struct {
	BaseURL      string
	Token        string
	CACertPath   string
	CertOutPath  string
	KeyOutPath   string
	HardwareUUID string
	Hostname     string
	OSVersion    string
	LANIP        string
	AllowHTTP    bool
	dialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
}

// EnrollResult holds the machine ID and certificate fingerprint returned by /api/enroll.
type EnrollResult struct {
	MachineID   string `json:"machine_id"`
	Fingerprint string `json:"fingerprint"`
}

type enrollRequestPayload struct {
	HardwareUUID string `json:"hardware_uuid"`
	Hostname     string `json:"hostname"`
	LANIP        string `json:"lan_ip,omitempty"`
	OSVersion    string `json:"os_version,omitempty"`
	CSRPEM       string `json:"csr_pem"`
}

type enrollResponsePayload struct {
	MachineID     string `json:"machine_id"`
	ClientCertPEM string `json:"client_cert_pem"`
	Fingerprint   string `json:"fingerprint"`
}

// EnrollEndpoint generates an ECDSA P-256 keypair and CSR, submits it over TLS 1.3
// trusted against CACertPath to POST /api/enroll, and atomically writes key and cert PEMs.
func EnrollEndpoint(ctx context.Context, opts EnrollOptions) (*EnrollResult, error) {
	if err := validateEnrollOptions(&opts); err != nil {
		return nil, err
	}

	caPEM, err := os.ReadFile(filepath.Clean(opts.CACertPath))
	if err != nil {
		return nil, fmt.Errorf("reading CA cert %q: %w", opts.CACertPath, err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no valid CA certificates found in %q", opts.CACertPath)
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ECDSA P-256 key: %w", err)
	}

	csrTemplate := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   opts.Hostname,
			Organization: []string{"Tier2Support"},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, privKey)
	if err != nil {
		return nil, fmt.Errorf("creating CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling PKCS#8 private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})

	payloadBytes, err := json.Marshal(enrollRequestPayload{
		HardwareUUID: opts.HardwareUUID,
		Hostname:     opts.Hostname,
		LANIP:        opts.LANIP,
		OSVersion:    opts.OSVersion,
		CSRPEM:       string(csrPEM),
	})
	if err != nil {
		return nil, fmt.Errorf("encoding enrollment payload: %w", err)
	}

	enrollURL := strings.TrimRight(opts.BaseURL, "/") + "/api/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, fmt.Errorf("building enrollment request: %w", err)
	}
	req.Header.Set("X-Enrollment-Key", opts.Token)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				MinVersion: tls.VersionTLS13,
			},
			DialContext: opts.dialContext,
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending enrollment request to %s: %w", enrollURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading enrollment response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("enrollment failed with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var decoded enrollResponsePayload
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decoding enrollment response: %w", err)
	}
	decoded.MachineID = strings.TrimSpace(decoded.MachineID)
	if decoded.MachineID == "" || strings.TrimSpace(decoded.ClientCertPEM) == "" {
		return nil, errors.New("enrollment response missing machine_id or client_cert_pem")
	}

	if err := writeFileAtomic(opts.KeyOutPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("writing private key: %w", err)
	}
	_ = applyStrictAdminFileACL(opts.KeyOutPath)
	if err := writeFileAtomic(opts.CertOutPath, []byte(decoded.ClientCertPEM), 0o644); err != nil {
		return nil, fmt.Errorf("writing client certificate: %w", err)
	}
	_ = applyStrictAdminFileACL(opts.CertOutPath)

	return &EnrollResult{
		MachineID:   decoded.MachineID,
		Fingerprint: strings.TrimSpace(decoded.Fingerprint),
	}, nil
}

func validateEnrollOptions(opts *EnrollOptions) error {
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	opts.Token = strings.TrimSpace(opts.Token)
	opts.CACertPath = strings.TrimSpace(opts.CACertPath)
	opts.CertOutPath = strings.TrimSpace(opts.CertOutPath)
	opts.KeyOutPath = strings.TrimSpace(opts.KeyOutPath)
	opts.HardwareUUID = strings.TrimSpace(opts.HardwareUUID)
	opts.Hostname = strings.TrimSpace(opts.Hostname)
	opts.OSVersion = strings.TrimSpace(opts.OSVersion)
	opts.LANIP = strings.TrimSpace(opts.LANIP)

	switch {
	case opts.BaseURL == "":
		return errors.New("base-url is required")
	case opts.Token == "":
		return errors.New("token is required")
	case opts.CACertPath == "":
		return errors.New("ca-cert is required")
	case opts.CertOutPath == "":
		return errors.New("cert-out is required")
	case opts.KeyOutPath == "":
		return errors.New("key-out is required")
	case opts.HardwareUUID == "":
		return errors.New("hardware-uuid is required")
	case opts.Hostname == "":
		return errors.New("hostname is required")
	}
	u, err := url.Parse(opts.BaseURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid base-url %q", opts.BaseURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		host := strings.ToLower(u.Hostname())
		if !opts.AllowHTTP || !strings.EqualFold(u.Scheme, "http") || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
			return fmt.Errorf("base-url must use https:// (got %q)", opts.BaseURL)
		}
	}
	return nil
}

func writeFileAtomic(destPath string, data []byte, perm os.FileMode) error {
	cleanDest := filepath.Clean(destPath)
	dir := filepath.Dir(cleanDest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating directory %q: %w", dir, err)
	}
	tmpPath := cleanDest + ".tmp"
	if err := os.WriteFile(tmpPath, data, perm); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("writing %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, cleanDest); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming %q to %q: %w", tmpPath, cleanDest, err)
	}
	return nil
}

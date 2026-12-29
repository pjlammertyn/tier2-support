package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// DevPKIResult describes the generated or existing development PKI artifacts.
type DevPKIResult struct {
	OutDir      string
	CACert      string
	ConsoleCert string
	ConsoleKey  string
	AgentCACert string
	AgentCAKey  string
	DNSNames    []string
	IPAddresses []string
	Reused      bool
}

// GenerateDevPKI generates a self-signed Dev Root CA, a Console TLS server cert/key, and a dedicated Agent mTLS CA
// inside outDir using ECDSA P-256. Existing files are preserved unless force is true.
func GenerateDevPKI(outDir string, extraSANs []string, force bool) (DevPKIResult, error) {
	if strings.TrimSpace(outDir) == "" {
		return DevPKIResult{}, fmt.Errorf("outDir is required")
	}
	cleanDir := filepath.Clean(outDir)
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		return DevPKIResult{}, fmt.Errorf("creating PKI dir %q: %w", cleanDir, err)
	}

	res := DevPKIResult{
		OutDir:      cleanDir,
		CACert:      filepath.Join(cleanDir, "ca.crt"),
		ConsoleCert: filepath.Join(cleanDir, "console.crt"),
		ConsoleKey:  filepath.Join(cleanDir, "console.key"),
		AgentCACert: filepath.Join(cleanDir, "agent-ca.crt"),
		AgentCAKey:  filepath.Join(cleanDir, "agent-ca.key"),
	}
	caKeyPath := filepath.Join(cleanDir, "ca.key")

	allPaths := []string{res.CACert, caKeyPath, res.ConsoleCert, res.ConsoleKey, res.AgentCACert, res.AgentCAKey}
	if !force && allFilesExist(allPaths) {
		res.Reused = true
		return res, nil
	}

	dnsNames, ipAddrs := collectDevSANs(extraSANs)
	res.DNSNames = dnsNames
	for _, ip := range ipAddrs {
		res.IPAddresses = append(res.IPAddresses, ip.String())
	}

	// 1. Dev Root CA (signs console.crt)
	caCert, caKey, caCertPEM, caKeyPEM, err := createCA("Tier2 Support Dev Root CA", 10*365*24*time.Hour)
	if err != nil {
		return DevPKIResult{}, fmt.Errorf("creating dev root CA: %w", err)
	}
	if err := writePEMFile(res.CACert, caCertPEM, 0o644); err != nil {
		return DevPKIResult{}, err
	}
	if err := writePEMFile(caKeyPath, caKeyPEM, 0o600); err != nil {
		return DevPKIResult{}, err
	}

	// 2. Console TLS Server Cert signed by Dev Root CA
	srvCertPEM, srvKeyPEM, err := createServerCert(caCert, caKey, dnsNames, ipAddrs, 365*24*time.Hour)
	if err != nil {
		return DevPKIResult{}, fmt.Errorf("creating console TLS cert: %w", err)
	}
	if err := writePEMFile(res.ConsoleCert, srvCertPEM, 0o644); err != nil {
		return DevPKIResult{}, err
	}
	if err := writePEMFile(res.ConsoleKey, srvKeyPEM, 0o600); err != nil {
		return DevPKIResult{}, err
	}

	// 3. Dedicated Agent mTLS CA (signs/verifies endpoint client certs via /api/enroll & /ws/agent)
	_, _, agentCACertPEM, agentCAKeyPEM, err := createCA("Tier2 Support Dev Agent mTLS CA", 5*365*24*time.Hour)
	if err != nil {
		return DevPKIResult{}, fmt.Errorf("creating dev agent CA: %w", err)
	}
	if err := writePEMFile(res.AgentCACert, agentCACertPEM, 0o644); err != nil {
		return DevPKIResult{}, err
	}
	if err := writePEMFile(res.AgentCAKey, agentCAKeyPEM, 0o600); err != nil {
		return DevPKIResult{}, err
	}

	return res, nil
}

func collectDevSANs(extra []string) ([]string, []net.IP) {
	dnsSet := map[string]struct{}{
		"localhost": {},
	}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
		dnsSet[strings.TrimSpace(hn)] = struct{}{}
	}

	ipMap := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				if v4 := ipNet.IP.To4(); v4 != nil {
					ipMap[v4.String()] = v4
				}
			}
		}
	}

	for _, raw := range extra {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if ip := net.ParseIP(item); ip != nil {
			ipMap[ip.String()] = ip
		} else {
			dnsSet[item] = struct{}{}
		}
	}

	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	slices.Sort(dnsNames)

	ipKeys := make([]string, 0, len(ipMap))
	for k := range ipMap {
		ipKeys = append(ipKeys, k)
	}
	slices.Sort(ipKeys)
	ipAddrs := make([]net.IP, 0, len(ipKeys))
	for _, k := range ipKeys {
		ipAddrs = append(ipAddrs, ipMap[k])
	}
	return dnsNames, ipAddrs
}

func createCA(commonName string, validFor time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Tier2Support Dev"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM, nil
}

func createServerCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, dnsNames []string, ipAddrs []net.IP, validFor time.Duration) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Tier2Support Dev"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func allFilesExist(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

func writePEMFile(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("writing %q: %w", path, err)
	}
	return nil
}

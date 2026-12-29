package console

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

func TestGenerateDevPKI(t *testing.T) {
	dir := t.TempDir()
	res, err := GenerateDevPKI(dir, []string{"tier2-dev.internal.lan", "10.0.50.99"}, false)
	if err != nil {
		t.Fatalf("GenerateDevPKI: %v", err)
	}
	if res.Reused {
		t.Fatal("expected newly generated certs on empty dir")
	}

	caBytes, err := os.ReadFile(res.CACert)
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		t.Fatal("failed parsing ca.crt")
	}

	srvBytes, err := os.ReadFile(res.ConsoleCert)
	if err != nil {
		t.Fatalf("read console.crt: %v", err)
	}
	block, _ := pem.Decode(srvBytes)
	srvCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse console.crt: %v", err)
	}

	for _, name := range []string{"localhost", "127.0.0.1", "tier2-dev.internal.lan", "10.0.50.99"} {
		if _, err := srvCert.Verify(x509.VerifyOptions{
			DNSName:   name,
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("console.crt failed verification for %s: %v", name, err)
		}
	}

	agentCABytes, err := os.ReadFile(res.AgentCACert)
	if err != nil {
		t.Fatalf("read agent-ca.crt: %v", err)
	}
	ab, _ := pem.Decode(agentCABytes)
	agentCA, err := x509.ParseCertificate(ab.Bytes)
	if err != nil || !agentCA.IsCA {
		t.Fatalf("expected valid CA certificate for agent-ca.crt, err=%v", err)
	}

	// Second call without force must reuse existing files.
	res2, err := GenerateDevPKI(dir, nil, false)
	if err != nil || !res2.Reused {
		t.Fatalf("expected Reused=true on second call, got %+v err=%v", res2, err)
	}
}

package main

import (
	"context"
	"testing"

	"tier2-support/internal/config"
)

func TestBuildServerTLSConfigRejectsMissingTLSWithoutDevFlag(t *testing.T) {
	cfg := &config.ConsoleConfig{}
	if _, err := buildServerTLSConfig(cfg, false); err == nil {
		t.Fatal("expected error when TLS cert/key paths are empty and allowInsecureHTTP is false")
	}
	cfg.Server.TLSCertPath = "/nonexistent/console.crt"
	cfg.Server.TLSKeyPath = "/nonexistent/console.key"
	if _, err := buildServerTLSConfig(cfg, false); err == nil {
		t.Fatal("expected error when TLS cert file does not exist and allowInsecureHTTP is false")
	}
}

func TestDevAuthDisabledInProdBuild(t *testing.T) {
	if devAuthCompiledIn() {
		t.Skip("built with -tags devauth")
	}
	if !requirePersistentSessionSecret() {
		t.Fatal("expected production build to require persistent session secret")
	}
	if err := configureDevAuth(context.Background(), nil, nil, nil, nil, "127.0.0.1:8443", config.DevBypassConfig{Enabled: false}, nil, registerDevAuthFlagsTest()); err != nil {
		t.Fatalf("expected disabled dev_bypass to succeed: %v", err)
	}
	if err := configureDevAuth(context.Background(), nil, nil, nil, nil, "127.0.0.1:8443", config.DevBypassConfig{Enabled: true}, nil, registerDevAuthFlagsTest()); err == nil {
		t.Fatal("expected enabled dev_bypass to be rejected in production build")
	}
}

func registerDevAuthFlagsTest() *devAuthFlags { return &devAuthFlags{} }

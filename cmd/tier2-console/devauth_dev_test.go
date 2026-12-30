//go:build devauth

package main

import (
	"context"
	"path/filepath"
	"testing"

	"tier2-support/internal/config"
	"tier2-support/internal/console"
)

func devAuthCompiledIn() bool { return true }

func TestDevAuthLoopbackAndAudit(t *testing.T) {
	ctx := context.Background()
	store, err := console.OpenStore(filepath.Join(t.TempDir(), "devauth.db"), nil)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	sm, err := console.NewSessionManager(store, "TIER2_TEST_DEVAUTH_SECRET", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	devCfg := config.DevBypassConfig{
		Enabled: true,
		User:    "dev.tester@local",
		Roles:   []string{console.RoleAdmin},
	}

	allowRemote := false
	flags := &devAuthFlags{allowRemote: &allowRemote}
	if err := configureDevAuth(ctx, store, sm, nil, nil, "0.0.0.0:8443", devCfg, nil, flags); err == nil {
		t.Fatal("expected loopback guard to reject 0.0.0.0:8443 without allowRemote")
	}

	if err := configureDevAuth(ctx, store, sm, nil, nil, "127.0.0.1:8443", devCfg, nil, flags); err != nil {
		t.Fatalf("expected loopback dev_bypass to succeed: %v", err)
	}

	logs, err := store.ListAuditLogs(ctx, 10, false, "DEV_AUTH_BYPASS_ENABLED")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(logs) != 1 || logs[0].ActorID != "dev.tester@local" || logs[0].ActorRole != console.RoleAdmin {
		t.Fatalf("expected DEV_AUTH_BYPASS_ENABLED audit entry, got %+v", logs)
	}
}

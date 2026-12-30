//go:build devauth

package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"strings"

	"tier2-support/internal/config"
	"tier2-support/internal/console"
)

type devAuthFlags struct {
	enabled     *bool
	user        *string
	role        *string
	allowRemote *bool
	insecure    *bool
}

func registerDevAuthFlags() *devAuthFlags {
	return &devAuthFlags{
		enabled:     flag.Bool("dev-auth", false, "DEVELOPMENT ONLY: skip login by authenticating requests as a synthetic dev user"),
		user:        flag.String("dev-auth-user", "dev.admin@local", "Subject/username used with --dev-auth"),
		role:        flag.String("dev-auth-role", console.RoleAdmin, "RBAC role used with --dev-auth (admin, technician, auditor)"),
		allowRemote: flag.Bool("allow-remote-dev-auth", false, "DEVELOPMENT ONLY: allow --dev-auth on non-loopback listen_https"),
		insecure:    flag.Bool("insecure-http", false, "DEVELOPMENT ONLY: allow plaintext HTTP when TLS cert/key files are missing"),
	}
}

func (f *devAuthFlags) insecureHTTP() bool {
	return f != nil && f.insecure != nil && *f.insecure
}

func requirePersistentSessionSecret() bool { return false }

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func configureDevAuth(
	ctx context.Context,
	store *console.Store,
	sessions *console.SessionManager,
	hub *console.Hub,
	logger *slog.Logger,
	listenAddr string,
	devCfg config.DevBypassConfig,
	explicitFlags map[string]bool,
	flags *devAuthFlags,
) error {
	allowRemote := false
	if flags != nil {
		if flags.allowRemote != nil {
			allowRemote = *flags.allowRemote
		}
		if explicitFlags["dev-auth"] && flags.enabled != nil {
			devCfg.Enabled = *flags.enabled
		}
		if explicitFlags["dev-auth-user"] && flags.user != nil {
			devCfg.User = *flags.user
		}
		if explicitFlags["dev-auth-role"] && flags.role != nil {
			devCfg.Roles = []string{*flags.role}
		}
	}
	if !devCfg.Enabled {
		return nil
	}
	if !allowRemote && !isLoopbackListenAddr(listenAddr) {
		return errors.New("refusing to enable dev_bypass on non-loopback listen_https; bind to 127.0.0.1 or pass --allow-remote-dev-auth")
	}
	role, err := devCfg.PrimaryRole()
	if err != nil {
		return err
	}
	user := strings.TrimSpace(devCfg.User)
	if user == "" {
		user = "dev.admin@local"
	}
	devName := "Dev " + strings.ToUpper(role[:1]) + role[1:]
	if err := sessions.SetDevIdentity(&console.Identity{
		Subject:  user,
		Name:     devName,
		Role:     role,
		Provider: "dev",
	}); err != nil {
		return err
	}
	if hub != nil {
		hub.SetUIOriginPatterns([]string{"localhost:*", "127.0.0.1:*"})
	}
	if logger != nil {
		logger.Warn("DEVELOPMENT AUTH BYPASS ENABLED ([auth.dev_bypass] / --dev-auth); DO NOT USE IN PRODUCTION",
			"user", user,
			"role", role,
			"roles", devCfg.Roles,
		)
	}
	if store != nil {
		_, _ = store.AppendAudit(ctx, user, role, "DEV_AUTH_BYPASS_ENABLED", "", "", map[string]any{
			"listen_https": listenAddr,
			"allow_remote": allowRemote,
			"roles":        devCfg.Roles,
		})
	}
	return nil
}

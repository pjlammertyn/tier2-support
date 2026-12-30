//go:build !devauth

package main

import (
	"context"
	"errors"
	"log/slog"

	"tier2-support/internal/config"
	"tier2-support/internal/console"
)

type devAuthFlags struct{}

func registerDevAuthFlags() *devAuthFlags { return &devAuthFlags{} }

func (f *devAuthFlags) insecureHTTP() bool { return false }

func requirePersistentSessionSecret() bool { return true }

func configureDevAuth(
	_ context.Context,
	_ *console.Store,
	_ *console.SessionManager,
	_ *console.Hub,
	_ *slog.Logger,
	_ string,
	devCfg config.DevBypassConfig,
	_ map[string]bool,
	_ *devAuthFlags,
) error {
	if devCfg.Enabled {
		return errors.New("auth.dev_bypass is disabled in production builds; rebuild with -tags devauth for local development")
	}
	return nil
}

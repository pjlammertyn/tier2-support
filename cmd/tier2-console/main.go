package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/console"
)

func main() {
	configPath := flag.String("config", "", "Path to console.toml configuration file")
	initDevPKI := flag.Bool("init-dev-pki", false, "Generate self-signed development CA, server TLS, and Agent mTLS CA certificates and exit")
	pkiDir := flag.String("pki-dir", "dist/dev-certs", "Output directory for --init-dev-pki")
	pkiSAN := flag.String("pki-san", "", "Comma-separated extra DNS names or IPs for --init-dev-pki")
	pkiForce := flag.Bool("pki-force", false, "Overwrite existing certificates when running --init-dev-pki")
	devAuth := flag.Bool("dev-auth", false, "DEVELOPMENT ONLY: skip login by authenticating requests as a synthetic dev user")
	devAuthUser := flag.String("dev-auth-user", "dev.admin@local", "Subject/username used with --dev-auth")
	devAuthRole := flag.String("dev-auth-role", console.RoleAdmin, "RBAC role used with --dev-auth (admin, technician, auditor)")
	allowRemoteDevAuth := flag.Bool("allow-remote-dev-auth", false, "DEVELOPMENT ONLY: allow --dev-auth on non-loopback listen_https")
	insecureHTTP := flag.Bool("insecure-http", false, "DEVELOPMENT ONLY: allow plaintext HTTP when TLS cert/key files are missing")
	verbose := flag.Bool("verbose", false, "Enable verbose debug logging (overrides [logging].verbose)")
	flag.Parse()

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	config.LoadDotEnv(".env")

	logBroker := console.NewLogBroker(0)
	logger := slog.New(console.NewConsoleLogHandler(
		slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}),
		logBroker,
	))
	slog.SetDefault(logger)

	if *initDevPKI {
		var extra []string
		if strings.TrimSpace(*pkiSAN) != "" {
			extra = strings.Split(*pkiSAN, ",")
		}
		res, err := console.GenerateDevPKI(*pkiDir, extra, *pkiForce)
		if err != nil {
			logger.Error("failed generating development PKI", "error", err)
			os.Exit(1)
		}
		logger.Info("development PKI ready",
			"dir", res.OutDir,
			"reused", res.Reused,
			"ca_cert", res.CACert,
			"console_cert", res.ConsoleCert,
			"agent_ca_cert", res.AgentCACert,
			"dns_sans", res.DNSNames,
			"ip_sans", res.IPAddresses,
		)
		return
	}

	resolvedConfigPath := config.ResolveConfigPath(*configPath, "TIER2_CONSOLE_CONFIG", "TIER2_CONFIG")
	cfg, err := config.LoadConsoleConfig(resolvedConfigPath)
	if err != nil {
		logger.Error("failed loading console configuration", "error", err)
		os.Exit(1)
	}
	if explicitFlags["verbose"] {
		cfg.Logging.Verbose = *verbose
	}
	if cfg.Logging.Verbose {
		logger = slog.New(console.NewConsoleLogHandler(
			slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
				Level:     slog.LevelDebug,
				AddSource: true,
			}),
			logBroker,
		))
		slog.SetDefault(logger)
		logger.Debug("verbose logging enabled", "config", resolvedConfigPath)
	}

	siem, err := console.NewSIEMForwarder(cfg.SIEM)
	if err != nil {
		logger.Error("failed initializing SIEM forwarder", "error", err)
		os.Exit(1)
	}
	defer siem.Close()

	store, err := console.OpenStore(cfg.Storage.DBPath, siem)
	if err != nil {
		logger.Error("failed opening SQLite store", "error", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store.StartBackupWorker(ctx, cfg.Storage.BackupDir, cfg.Storage.BackupEncryptionKeyEnv, cfg.Storage.BackupIntervalHours, cfg.Storage.BackupRetentionDays)

	relay := console.NewRelay(store, cfg.Server.PublicUDPIP, 3478)
	hub := console.NewHub(store, relay)
	hub.SetLogBroker(logBroker)
	unattended := console.NewUnattendedManager(cfg.Unattended, store, hub, relay)
	releases, err := console.NewReleaseManager(cfg.Storage.ReleasesDir, store, hub)
	if err != nil {
		logger.Error("failed initializing release manager", "error", err)
		os.Exit(1)
	}
	hub.SetManagers(unattended, releases)
	unattended.StartExpiryReaper(ctx)

	rbac := console.NewRBACResolver(cfg.RBAC)
	sessions, err := console.NewSessionManager(store, cfg.Server.SessionSecretEnv, cfg.Auth.SessionTTLMinutes)
	if err != nil {
		logger.Error("failed initializing session manager", "error", err)
		os.Exit(1)
	}
	if err := configureDevAuth(sessions, hub, logger, cfg.Server.ListenHTTPS, *allowRemoteDevAuth, cfg.Auth.DevBypass, explicitFlags, *devAuth, *devAuthUser, *devAuthRole); err != nil {
		logger.Error("failed configuring [auth.dev_bypass] / --dev-auth", "error", err)
		os.Exit(1)
	}

	oidcAuth, err := console.NewOIDCAuthenticator(ctx, cfg.Auth, rbac, sessions, store)
	if err != nil {
		logger.Warn("OIDC discovery failed at startup; OIDC login unavailable", "error", err)
		oidcAuth, _ = console.NewOIDCAuthenticator(ctx, config.AuthConfig{}, rbac, sessions, store)
	}
	adAuth, err := console.NewADAuthenticator(cfg.Auth, rbac, sessions, store)
	if err != nil {
		logger.Error("failed initializing AD authenticator", "error", err)
		os.Exit(1)
	}

	srv, err := console.NewServer(cfg, store, hub, relay, unattended, releases, sessions, oidcAuth, adAuth)
	if err != nil {
		logger.Error("failed initializing console server", "error", err)
		os.Exit(1)
	}
	defer srv.Close()

	udpAddr, err := relay.StartUDPServer(ctx, cfg.Server.ListenUDP)
	if err != nil {
		logger.Error("failed binding UDP relay socket", "error", err)
		os.Exit(1)
	}
	logger.Info("UDP 3478 relay listening", "addr", udpAddr.String())

	tlsCfg, err := buildServerTLSConfig(cfg, *insecureHTTP)
	if err != nil {
		logger.Error("failed configuring TLS", "error", err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr:              cfg.Server.ListenHTTPS,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("HTTPS console listening", "addr", cfg.Server.ListenHTTPS)
		var serveErr error
		if tlsCfg != nil {
			serveErr = httpServer.ListenAndServeTLS("", "")
		} else {
			logger.Warn("TLS cert/key not present; starting HTTP fallback listener")
			serveErr = httpServer.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("HTTP server failed", "error", serveErr)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down tier2-console")
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shCtx)
}

func buildServerTLSConfig(cfg *config.ConsoleConfig, allowInsecureHTTP bool) (*tls.Config, error) {
	if cfg.Server.TLSCertPath == "" || cfg.Server.TLSKeyPath == "" {
		if !allowInsecureHTTP {
			return nil, errors.New("TLS cert/key paths are empty; pass --insecure-http only for local development")
		}
		return nil, nil
	}
	if _, err := os.Stat(cfg.Server.TLSCertPath); os.IsNotExist(err) {
		if !allowInsecureHTTP {
			return nil, errors.New("configured TLS certificate file does not exist; pass --insecure-http only for local development")
		}
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if cfg.Server.AgentCACertPath != "" {
		caPEM, err := os.ReadFile(cfg.Server.AgentCACertPath)
		if err != nil {
			return nil, errors.New("failed reading configured agent_ca_cert_path")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("failed parsing PEM certificates from agent_ca_cert_path")
		}
		tlsCfg.ClientCAs = pool
		// Allows browsers on TCP 443 without client certs while verifying agent mTLS certs on /ws/agent and /api/releases/*/binary.
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return tlsCfg, nil
}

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
	sessions *console.SessionManager,
	hub *console.Hub,
	logger *slog.Logger,
	listenAddr string,
	allowRemote bool,
	devCfg config.DevBypassConfig,
	explicitFlags map[string]bool,
	flagEnabled bool,
	flagUser, flagRole string,
) error {
	if explicitFlags["dev-auth"] {
		devCfg.Enabled = flagEnabled
	}
	if explicitFlags["dev-auth-user"] {
		devCfg.User = flagUser
	}
	if explicitFlags["dev-auth-role"] {
		devCfg.Roles = []string{flagRole}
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
	logger.Warn("DEVELOPMENT AUTH BYPASS ENABLED ([auth.dev_bypass] / --dev-auth); DO NOT USE IN PRODUCTION",
		"user", user,
		"role", role,
		"roles", devCfg.Roles,
	)
	return nil
}

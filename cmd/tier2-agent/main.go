package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tier2-support/internal/agent"
	"tier2-support/internal/branding"
	"tier2-support/internal/config"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	_ = agent.HardenProcessSearchPath()
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	// Only load a .env file when explicitly passed via TIER2_AGENT_ENV_FILE.
	if envFile := strings.TrimSpace(os.Getenv("TIER2_AGENT_ENV_FILE")); envFile != "" {
		config.LoadDotEnv(envFile)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println(Version)

	case "extract-tailremote":
		fs := flag.NewFlagSet("extract-tailremote", flag.ExitOnError)
		dest := fs.String("dest", `C:\Program Files\TailRemote\tailremote.exe`, "Destination path for tailremote.exe")
		expectedSHA := fs.String("sha256", "", "Expected SHA-256 hex digest")
		thumb := fs.String("thumbprint", "", "Expected Authenticode signer thumbprint")
		installSvc := fs.Bool("install-service", false, "Register TailRemote Remote Unlock service")
		_ = fs.Parse(os.Args[2:])

		sha, err := ExtractEmbeddedTailRemote(*dest, *expectedSHA, *thumb, *installSvc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "extract-tailremote failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Extracted verified tailremote.exe (sha256=%s) to %s\n", sha, *dest)

	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		baseURL := fs.String("base-url", "", "Console base URL (https://...)")
		token := fs.String("token", "", "Enrollment token (prefer --token-stdin or TIER2_ENROLLMENT_TOKEN)")
		tokenStdin := fs.Bool("token-stdin", false, "Read enrollment token from stdin")
		allowHTTP := fs.Bool("allow-http-dev", false, "Allow loopback http:// Console URL for local development")
		caCert := fs.String("ca-cert", "", "Path to Root CA certificate PEM")
		certOut := fs.String("cert-out", `C:\ProgramData\Tier2Support\agent.crt`, "Output path for signed client certificate PEM")
		keyOut := fs.String("key-out", `C:\ProgramData\Tier2Support\agent.key`, "Output path for private key PEM")
		hwUUID := fs.String("hardware-uuid", "", "Endpoint hardware UUID")
		hostname := fs.String("hostname", "", "Endpoint hostname")
		osVersion := fs.String("os-version", "", "Endpoint OS version")
		lanIP := fs.String("lan-ip", "", "Endpoint LAN IP (optional)")
		_ = fs.Parse(os.Args[2:])

		tok := strings.TrimSpace(*token)
		if *tokenStdin {
			raw, rErr := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			if rErr != nil {
				fmt.Fprintf(os.Stderr, "reading token from stdin failed: %v\n", rErr)
				os.Exit(1)
			}
			tok = strings.TrimSpace(string(raw))
		} else if tok == "" {
			tok = strings.TrimSpace(os.Getenv("TIER2_ENROLLMENT_TOKEN"))
		}

		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		res, err := agent.EnrollEndpoint(ctx, agent.EnrollOptions{
			BaseURL:      *baseURL,
			Token:        tok,
			CACertPath:   *caCert,
			CertOutPath:  *certOut,
			KeyOutPath:   *keyOut,
			HardwareUUID: *hwUUID,
			Hostname:     *hostname,
			OSVersion:    *osVersion,
			LANIP:        *lanIP,
			AllowHTTP:    *allowHTTP,
		})
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(res.MachineID)

	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		cfgPath := fs.String("config", `C:\ProgramData\Tier2Support\agent.toml`, "Path to agent.toml")
		_ = fs.Parse(os.Args[2:])
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolving executable: %v\n", err)
			os.Exit(1)
		}
		resolvedCfg := resolveAgentConfigFlag(fs, *cfgPath)
		if err := agent.InstallService(filepath.Clean(exe), filepath.Clean(resolvedCfg)); err != nil {
			fmt.Fprintf(os.Stderr, "service install failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Tier2SupportAgent service installed.")

	case "uninstall":
		if err := agent.UninstallService(); err != nil {
			fmt.Fprintf(os.Stderr, "service uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Tier2SupportAgent service uninstalled.")

	case "install-cred-provider":
		fs := flag.NewFlagSet("install-cred-provider", flag.ExitOnError)
		dllPath := fs.String("dll", `C:\Program Files\Tier2Support\Tier2CredProvider.dll`, "Path to signed Tier2CredProvider.dll")
		_ = fs.Parse(os.Args[2:])
		if err := agent.InstallUACCredProvider(*dllPath); err != nil {
			fmt.Fprintf(os.Stderr, "install-cred-provider failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Registered Tier2 UAC Credential Provider (%s).\n", *dllPath)

	case "uninstall-cred-provider":
		if err := agent.UninstallUACCredProvider(); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall-cred-provider failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Unregistered Tier2 UAC Credential Provider.")

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("config", `C:\ProgramData\Tier2Support\agent.toml`, "Path to agent.toml")
		verbose := fs.Bool("verbose", false, "Enable verbose debug logging (overrides [logging].verbose)")
		_ = fs.Parse(os.Args[2:])
		verboseExplicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "verbose" {
				verboseExplicit = true
			}
		})
		runAgent(resolveAgentConfigFlag(fs, *cfgPath), verboseExplicit, *verbose)

	case "--ui-consent":
		fs := flag.NewFlagSet("--ui-consent", flag.ExitOnError)
		tech := fs.String("tech", "", "Technician name")
		ticket := fs.String("ticket", "", "Ticket ref")
		reason := fs.String("reason", "", "Support reason")
		lang := fs.String("lang", "", "UI language (nl, fr, en)")
		org := fs.String("org", "", "Organization display name override")
		logoPath := fs.String("logo", "", "Logo file path override")
		cfgPath := fs.String("config", "", "Path to agent.toml")
		brandingStdin := fs.Bool("branding-stdin", false, "Read JSON UIOptions from stdin")
		timeout := fs.Int("timeout", 45, "Timeout seconds")
		_ = fs.Parse(os.Args[2:])
		uiOpts := loadPreviewUIOptions(*brandingStdin, *cfgPath, *lang, *org, *logoPath)
		os.Exit(agent.RunConsentUI(*tech, *ticket, *reason, uiOpts, *timeout))

	case "--ui-unattended":
		fs := flag.NewFlagSet("--ui-unattended", flag.ExitOnError)
		tech := fs.String("tech", "", "Technician name")
		ticket := fs.String("ticket", "", "Ticket ref")
		reason := fs.String("reason", "", "Maintenance reason")
		startStr := fs.String("start", "", "Proposed start RFC3339")
		endStr := fs.String("end", "", "Proposed end RFC3339")
		lang := fs.String("lang", "", "UI language (nl, fr, en)")
		org := fs.String("org", "", "Organization display name override")
		logoPath := fs.String("logo", "", "Logo file path override")
		cfgPath := fs.String("config", "", "Path to agent.toml")
		brandingStdin := fs.Bool("branding-stdin", false, "Read JSON UIOptions from stdin")
		maxHours := fs.Int("max-hours", 24, "Max hours")
		timeout := fs.Int("timeout", 120, "Timeout seconds")
		allowUserUnlock := fs.Bool("allow-user-unlock", false, "Allow optional temporary user unlock password entry")
		_ = fs.Parse(os.Args[2:])
		pStart, _ := time.Parse(time.RFC3339, *startStr)
		pEnd, _ := time.Parse(time.RFC3339, *endStr)
		uiOpts := loadPreviewUIOptions(*brandingStdin, *cfgPath, *lang, *org, *logoPath)
		os.Exit(agent.RunUnattendedUI(*tech, *ticket, *reason, pStart, pEnd, *maxHours, *timeout, *allowUserUnlock, uiOpts))

	case "--file-worker":
		os.Exit(agent.RunFileWorker(os.Stdin, os.Stdout))

	case "--uac-type":
		os.Exit(agent.RunUACTypeWorker(os.Stdin, os.Stdout))

	case "--grant-desktop-sid":
		os.Exit(agent.RunGrantDesktopSID(os.Args[2:]))

	case "--revoke-desktop-sid":
		os.Exit(agent.RunRevokeDesktopSID(os.Args[2:]))

	case "--ui-banner":
		fs := flag.NewFlagSet("--ui-banner", flag.ExitOnError)
		tech := fs.String("tech", "", "Technician name")
		ticket := fs.String("ticket", "", "Ticket ref")
		mode := fs.String("mode", "attended", "Session mode")
		lang := fs.String("lang", "", "UI language (nl, fr, en)")
		org := fs.String("org", "", "Organization display name override")
		logoPath := fs.String("logo", "", "Logo file path override")
		cfgPath := fs.String("config", "", "Path to agent.toml")
		brandingStdin := fs.Bool("branding-stdin", false, "Read JSON UIOptions from stdin")
		stopEvent := fs.String("stop-event", "", "Windows named event to trigger graceful banner exit")
		connectedEvent := fs.String("connected-event", "", "Windows named event indicating an active viewer connection")
		_ = fs.Parse(os.Args[2:])
		uiOpts := loadPreviewUIOptions(*brandingStdin, *cfgPath, *lang, *org, *logoPath)
		os.Exit(agent.RunBannerUI(*tech, *ticket, *mode == "unattended", uiOpts, *stopEvent, *connectedEvent))

	case "--ui-notice":
		fs := flag.NewFlagSet("--ui-notice", flag.ExitOnError)
		title := fs.String("title", "", "Notice window title")
		heading := fs.String("heading", "", "Notice heading")
		message := fs.String("message", "", "Notice body message")
		lang := fs.String("lang", "", "UI language (nl, fr, en)")
		org := fs.String("org", "", "Organization display name override")
		logoPath := fs.String("logo", "", "Logo file path override")
		cfgPath := fs.String("config", "", "Path to agent.toml")
		brandingStdin := fs.Bool("branding-stdin", false, "Read JSON UIOptions from stdin")
		timeout := fs.Int("timeout", 0, "Optional auto-close timeout seconds")
		_ = fs.Parse(os.Args[2:])
		uiOpts := loadPreviewUIOptions(*brandingStdin, *cfgPath, *lang, *org, *logoPath)
		os.Exit(agent.RunNoticeUI(*title, *heading, *message, uiOpts, *timeout))

	default:
		printUsage()
		os.Exit(2)
	}
}

func runAgent(cfgPath string, verboseExplicit, verboseFlag bool) {
	logForwarder := agent.NewLogForwarder(0)
	logger := slog.New(logForwarder.WrapHandler(
		slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}),
	))
	slog.SetDefault(logger)

	cfg, err := config.LoadAgentConfig(cfgPath)
	if err != nil {
		logger.Error("failed loading agent.toml", "error", err)
		os.Exit(1)
	}
	if verboseExplicit {
		cfg.Logging.Verbose = verboseFlag
	}
	if cfg.Logging.Verbose {
		logger = slog.New(logForwarder.WrapHandler(
			slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
				Level:     slog.LevelDebug,
				AddSource: true,
			}),
		))
		slog.SetDefault(logger)
		logger.Debug("verbose logging enabled", "config", cfgPath)
	}

	if cfg.TailRemote.ExtractEmbeddedIfMissing {
		trDir := filepath.Dir(cfg.TailRemote.BinPath)
		_, binErr := os.Stat(cfg.TailRemote.BinPath)
		_, webUpperErr := os.Stat(filepath.Join(trDir, "Web"))
		_, webLowerErr := os.Stat(filepath.Join(trDir, "web"))
		if os.IsNotExist(binErr) || (os.IsNotExist(webUpperErr) && os.IsNotExist(webLowerErr)) {
			if _, extErr := ExtractEmbeddedTailRemote(
				cfg.TailRemote.BinPath,
				cfg.TailRemote.ExpectedSHA256,
				cfg.TailRemote.ExpectedSignerThumbprint,
				true,
			); extErr != nil && extErr != ErrEmbeddedTailRemoteMissing {
				logger.Warn("embedded tailremote extraction skipped/failed", "error", extErr)
			}
		}
	}

	ag := agent.NewAgent(cfg, cfgPath, Version, nil)
	ag.SetLogForwarder(logForwarder)
	if err := agent.RunWindowsService(ag); err != nil {
		logger.Error("agent exited with error", "error", err)
		os.Exit(1)
	}
}

func resolveAgentConfigFlag(fs *flag.FlagSet, flagVal string) string {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})
	if explicit {
		return flagVal
	}
	if envPath := config.ResolveConfigPath("", "TIER2_AGENT_CONFIG"); envPath != "" {
		return envPath
	}
	return flagVal
}

func loadPreviewUIOptions(brandingStdin bool, cfgPath, langFlag, orgFlag, logoFlag string) agent.UIOptions {
	if brandingStdin {
		if data, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20)); err == nil && len(data) > 0 {
			var opts agent.UIOptions
			if err := json.Unmarshal(data, &opts); err == nil {
				return opts
			}
		}
	}

	var opts agent.UIOptions
	var loadedConfigPath string
	var logoCandidate string

	explicitCfg := config.ResolveConfigPath(cfgPath, "TIER2_AGENT_CONFIG")
	candidates := []string{
		explicitCfg,
		`C:\ProgramData\Tier2Support\agent.toml`,
		filepath.Join("configs", "agent.toml"),
	}
	for i, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err != nil {
			if i == 0 && explicitCfg != "" {
				fmt.Fprintf(os.Stderr, "tier2-agent UI preview: config %q unavailable: %v\n", candidate, err)
			}
			continue
		}
		cfg, err := config.LoadAgentConfig(candidate)
		if err != nil {
			if i == 0 && explicitCfg != "" {
				fmt.Fprintf(os.Stderr, "tier2-agent UI preview: failed loading config %q: %v\n", candidate, err)
			}
			continue
		}
		loadedConfigPath = candidate
		opts.Language = cfg.UI.Language
		opts.OrganizationName = cfg.UI.OrganizationName
		opts.Texts = cfg.UI.Texts
		logoCandidate = cfg.UI.LogoPath
		break
	}

	if v := config.ResolveConfigPath(langFlag, "TIER2_AGENT_UI_LANGUAGE"); v != "" {
		opts.Language = v
	}
	if v := config.ResolveConfigPath(orgFlag, "TIER2_AGENT_UI_ORGANIZATION_NAME"); v != "" {
		opts.OrganizationName = v
	}
	if v := config.ResolveConfigPath(logoFlag, "TIER2_AGENT_UI_LOGO_PATH"); v != "" {
		logoCandidate = v
	}

	if logoCandidate = strings.TrimSpace(logoCandidate); logoCandidate != "" {
		paths := []string{filepath.Clean(logoCandidate)}
		if !filepath.IsAbs(logoCandidate) && loadedConfigPath != "" {
			paths = append([]string{filepath.Join(filepath.Dir(loadedConfigPath), logoCandidate)}, paths...)
		}
		var lastLogoErr error
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				lastLogoErr = err
				continue
			}
			if _, valErr := branding.ValidateLogo(raw); valErr != nil {
				lastLogoErr = fmt.Errorf("%s: %w", p, valErr)
				continue
			}
			opts.LogoBase64 = base64.StdEncoding.EncodeToString(raw)
			lastLogoErr = nil
			break
		}
		if lastLogoErr != nil {
			fmt.Fprintf(os.Stderr, "tier2-agent UI preview: ignoring logo_path %q: %v\n", logoCandidate, lastLogoErr)
		}
	}

	if opts.Language == "" {
		opts.Language = branding.DefaultLanguage
	}
	return opts
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: tier2-agent <run|enroll|extract-tailremote|install|uninstall|version> [flags]")
}

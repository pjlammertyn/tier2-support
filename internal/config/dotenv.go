package config

import (
	"bufio"
	"os"
	"strings"
)

// LoadDotEnv loads KEY=VALUE pairs from one or more dotenv files if present.
// Existing environment variables are never overwritten so process/CLI/container
// settings always take precedence. Missing or unreadable files are ignored.
func LoadDotEnv(paths ...string) {
	if len(paths) == 0 {
		paths = []string{".env"}
	}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		loadDotEnvFile(p)
	}
}

func loadDotEnvFile(path string) {
	f, err := os.Open(path) // #nosec G304 -- explicit developer-configured dotenv path
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, val, ok := parseDotEnvLine(scanner.Text())
		if !ok {
			continue
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
}

func parseDotEnvLine(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "\ufeff"))
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	if strings.HasPrefix(trimmed, "export ") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
	}
	idx := strings.IndexByte(trimmed, '=')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(trimmed[:idx])
	if key == "" {
		return "", "", false
	}
	val := strings.TrimSpace(trimmed[idx+1:])
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
		quote := val[0]
		if end := strings.IndexByte(val[1:], quote); end >= 0 {
			after := strings.TrimSpace(val[end+2:])
			if after == "" || strings.HasPrefix(after, "#") {
				val = val[1 : end+1]
			}
		}
	} else if cIdx := strings.Index(val, " #"); cIdx >= 0 {
		val = strings.TrimSpace(val[:cIdx])
	}
	return key, val, true
}

// ResolveConfigPath returns flagValue if non-empty, otherwise the first non-empty
// environment variable listed in envVars, or empty string if none is set.
func ResolveConfigPath(flagValue string, envVars ...string) string {
	if trimmed := strings.TrimSpace(flagValue); trimmed != "" {
		return trimmed
	}
	for _, name := range envVars {
		if val := strings.TrimSpace(os.Getenv(name)); val != "" {
			return val
		}
	}
	return ""
}

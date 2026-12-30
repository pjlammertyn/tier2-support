package agent

import (
	"os"
	"strings"
)

// TailRemoteBlockFirewallRuleName is the Windows Firewall rule installed by deploy-endpoint.ps1.
const TailRemoteBlockFirewallRuleName = "Tier2Support-Block-TailRemote-Inbound"

// matchesInboundBlockRule parses a Windows Firewall registry rule value (e.g.
// "v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\Program Files\TailRemote\tailremote.exe|...")
// and returns true only when it is an enabled, unconditional inbound Block rule across all profiles for targetApp.
func matchesInboundBlockRule(ruleValue, targetApp string) bool {
	normTarget := normalizeWinAppPath(targetApp)
	if normTarget == "" {
		return false
	}

	var action, active, dir, app string
	var profiles []string
	for _, token := range strings.Split(ruleValue, "|") {
		k, v, ok := strings.Cut(token, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "action":
			action = strings.ToLower(val)
		case "active":
			active = strings.ToLower(val)
		case "dir":
			dir = strings.ToLower(val)
		case "app":
			app = val
		case "profile":
			for _, p := range strings.Split(val, ",") {
				if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
					profiles = append(profiles, trimmed)
				}
			}
		case "edge":
			// Windows Firewall omits Edge= or writes Edge=FALSE when edge traversal is disabled.
			if strings.ToLower(val) != "false" {
				return false
			}
		case "protocol", "lport", "rport", "ra4", "ra6", "la4", "la6", "iftype":
			// Any non-"Any" port/protocol/subnet/interface filter means it does not block all inbound traffic.
			if strings.ToLower(val) != "any" {
				return false
			}
		case "name", "desc", "embedctxt", "platform", "platform2", "rtprofile":
			// Descriptive/non-restrictive rule metadata keys allowed.
		case "svc", "if", "luid", "ruid", "lauth", "rauth", "security", "apppkgid", "ra42", "la42":
			// Any scoping qualifier weakens an unconditional all-traffic inbound Block rule.
			return false
		default:
			if strings.HasPrefix(key, "v") && len(key) >= 4 {
				// Version header token (v2.33) has no '=' and is skipped above; reject unknown key=value qualifiers.
				return false
			}
			return false
		}
	}

	if action != "block" || active != "true" || dir != "in" {
		return false
	}
	if normalizeWinAppPath(app) != normTarget {
		return false
	}
	return coversAllFirewallProfiles(profiles)
}

func coversAllFirewallProfiles(profiles []string) bool {
	// Windows omits Profile= when New-NetFirewallRule uses `-Profile Any`.
	if len(profiles) == 0 {
		return true
	}
	var hasDomain, hasPrivate, hasPublic bool
	for _, p := range profiles {
		switch p {
		case "any":
			return true
		case "domain":
			hasDomain = true
		case "private":
			hasPrivate = true
		case "public":
			hasPublic = true
		}
	}
	return hasDomain && hasPrivate && hasPublic
}

var winFirewallEnvPrefixes = []struct {
	prefix   string
	envVar   string
	fallback string
}{
	{`%systemdrive%`, "SystemDrive", `C:`},
	{`%programfiles%`, "ProgramFiles", `C:\Program Files`},
	{`%programfiles(x86)%`, "ProgramFiles(x86)", `C:\Program Files (x86)`},
	{`%programdata%`, "ProgramData", `C:\ProgramData`},
	{`%systemroot%`, "SystemRoot", `C:\Windows`},
	{`%windir%`, "windir", `C:\Windows`},
}

func normalizeWinAppPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(p, `\\`) && !strings.HasPrefix(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	for _, entry := range winFirewallEnvPrefixes {
		if len(p) >= len(entry.prefix) && strings.EqualFold(p[:len(entry.prefix)], entry.prefix) {
			resolved := strings.TrimSpace(os.Getenv(entry.envVar))
			if resolved == "" {
				resolved = entry.fallback
			}
			resolved = strings.TrimRight(strings.ReplaceAll(resolved, "/", `\`), `\`)
			p = resolved + p[len(entry.prefix):]
			break
		}
	}
	p = strings.TrimRight(p, `\`)
	return strings.ToLower(p)
}

func isTailRemoteStartupEntry(valueName, valueData string) bool {
	if strings.EqualFold(strings.TrimSpace(valueName), "TailRemote") {
		return true
	}
	return strings.Contains(strings.ToLower(valueData), "tailremote.exe")
}

func matchesInboundAllowRule(ruleValue, targetApp string) bool {
	normTarget := normalizeWinAppPath(targetApp)
	if normTarget == "" {
		return false
	}
	var action, active, dir, app string
	for _, token := range strings.Split(ruleValue, "|") {
		k, v, ok := strings.Cut(token, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "action":
			action = strings.ToLower(val)
		case "active":
			active = strings.ToLower(val)
		case "dir":
			dir = strings.ToLower(val)
		case "app":
			app = val
		}
	}
	return action == "allow" && active == "true" && dir == "in" && normalizeWinAppPath(app) == normTarget
}

func sanitizeNetshArg(v string) string {
	v = strings.ReplaceAll(v, `"`, "")
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	v = strings.TrimSpace(v)
	return strings.TrimRight(v, `\`)
}

// buildNetshDeleteRuleCmdLine constructs a netsh advfirewall command line with value-only quoting
// (e.g. name="Rule Name"), because Windows netsh rejects whole-token Go quoting ("name=Rule Name").
func buildNetshDeleteRuleCmdLine(netshPath, ruleName string) string {
	return `"` + sanitizeNetshArg(netshPath) + `" advfirewall firewall delete rule name="` + sanitizeNetshArg(ruleName) + `"`
}

func buildNetshAddBlockRuleCmdLine(netshPath, ruleName, absBinPath string) string {
	return `"` + sanitizeNetshArg(netshPath) + `" advfirewall firewall add rule name="` + sanitizeNetshArg(ruleName) +
		`" dir=in action=block program="` + sanitizeNetshArg(absBinPath) + `" profile=any enable=yes`
}

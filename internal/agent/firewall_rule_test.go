package agent

import "testing"

func TestMatchesInboundBlockRule(t *testing.T) {
	target := `C:\Program Files\TailRemote\tailremote.exe`

	cases := []struct {
		name string
		rule string
		want bool
	}{
		{
			name: "valid -Profile Any (omitted Profile=)",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\Program Files\TailRemote\tailremote.exe|Name=Tier2 Support - Block TailRemote Inbound|`,
			want: true,
		},
		{
			name: "valid explicit Domain Private Public profiles",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|Profile=Public|App=C:\Program Files\TailRemote\tailremote.exe|Name=Block|`,
			want: true,
		},
		{
			name: "valid comma-separated all profiles and %ProgramFiles%",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Profile=Domain,Private,Public|App=%ProgramFiles%\TailRemote\tailremote.exe|`,
			want: true,
		},
		{
			name: "valid forward slashes and mixed case",
			rule: `v2.33|action=block|active=true|dir=in|App=c:/program files/tailremote/TAILREMOTE.EXE|`,
			want: true,
		},
		{
			name: "valid %SystemDrive% env prefix",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|App=%SystemDrive%\Program Files\TailRemote\tailremote.exe|`,
			want: true,
		},
		{
			name: "valid Edge=FALSE and Protocol=Any",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=Any|Edge=FALSE|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: true,
		},
		{
			name: "reject Edge=TRUE",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Edge=TRUE|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject Public-only profile (Domain/Private uncovered)",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Profile=Public|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject Action=Allow",
			rule: `v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject Active=FALSE",
			rule: `v2.33|Action=Block|Active=FALSE|Dir=In|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject Dir=Out",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=Out|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject port-narrowed LPort=7444",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=7444|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject protocol-narrowed Protocol=6",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|App=C:\Program Files\TailRemote\tailremote.exe|`,
			want: false,
		},
		{
			name: "reject different App path",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\Windows\System32\notepad.exe|`,
			want: false,
		},
		{
			name: "reject missing App",
			rule: `v2.33|Action=Block|Active=TRUE|Dir=In|`,
			want: false,
		},
	}

	t.Setenv("ProgramFiles", `C:\Program Files`)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesInboundBlockRule(tc.rule, target); got != tc.want {
				t.Fatalf("matchesInboundBlockRule() = %v, want %v (rule=%q)", got, tc.want, tc.rule)
			}
		})
	}
}

func TestIsTailRemoteStartupEntry(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want bool
	}{
		{"TailRemote", `"C:\Program Files\TailRemote\TailRemote.exe" --tray`, true},
		{"tailremote", "", true},
		{"CustomName", `"C:\Program Files\TailRemote\TailRemote.exe" --tray`, true},
		{"OneDrive", `"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background`, false},
		{"SecurityHealth", `%windir%\system32\SecurityHealthSystray.exe`, false},
	}
	for _, tc := range cases {
		if got := isTailRemoteStartupEntry(tc.name, tc.val); got != tc.want {
			t.Fatalf("isTailRemoteStartupEntry(%q, %q) = %v, want %v", tc.name, tc.val, got, tc.want)
		}
	}
}

func TestMatchesInboundAllowRuleAndNetshCmdLine(t *testing.T) {
	target := `C:\Program Files\TailRemote\tailremote.exe`
	if !matchesInboundAllowRule(`v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Program Files\TailRemote\TailRemote.exe|Name=TailRemote (TCP)|`, target) {
		t.Fatal("expected TailRemote (TCP) allow rule to match")
	}
	if matchesInboundAllowRule(`v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\Program Files\TailRemote\tailremote.exe|`, target) {
		t.Fatal("did not expect Action=Block to match allow rule")
	}
	if matchesInboundAllowRule(`v2.33|Action=Allow|Active=FALSE|Dir=In|App=C:\Program Files\TailRemote\TailRemote.exe|`, target) {
		t.Fatal("did not expect Active=FALSE allow rule to match")
	}

	delCmd := buildNetshDeleteRuleCmdLine(`C:\Windows\System32\netsh.exe`, `TailRemote (TCP)`)
	if delCmd != `"C:\Windows\System32\netsh.exe" advfirewall firewall delete rule name="TailRemote (TCP)"` {
		t.Fatalf("unexpected delete cmdLine: %s", delCmd)
	}

	addCmd := buildNetshAddBlockRuleCmdLine(`C:\Windows\System32\netsh.exe`, TailRemoteBlockFirewallRuleName, target)
	wantAdd := `"C:\Windows\System32\netsh.exe" advfirewall firewall add rule name="Tier2Support-Block-TailRemote-Inbound" dir=in action=block program="C:\Program Files\TailRemote\tailremote.exe" profile=any enable=yes`
	if addCmd != wantAdd {
		t.Fatalf("unexpected add cmdLine:\ngot:  %s\nwant: %s", addCmd, wantAdd)
	}
}

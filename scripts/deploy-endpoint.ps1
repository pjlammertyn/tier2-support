<#
.SYNOPSIS
    Deploys the CyFun-conformant Tier2 Support Windows Service (Tier2SupportAgent) with embedded TailRemote.
.DESCRIPTION
    1. Installs tier2-agent.exe (containing embedded tailremote.exe) to C:\Program Files\Tier2Support\
    2. Extracts and verifies embedded tailremote.exe (SHA-256 + Authenticode signature)
    3. Enables TailRemote Remote Unlock Windows Service (for UAC & lock screens)
    4. Blocks all inbound Windows Firewall traffic for tailremote.exe (Zero Inbound Surface)
    5. Generates device keypair & enrolls mTLS client certificate with tier2-console
    6. Writes ACL-protected agent.toml and registers Tier2SupportAgent with SCM failure recovery
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConsoleBaseUrl,          # e.g., "https://tier2.internal.lan"

    [Parameter(Mandatory = $true)]
    [string]$ConsoleUdpRelay,         # e.g., "tier2.internal.lan:3478"

    [Parameter(Mandatory = $true)]
    [string]$EnrollmentToken,         # Single-use or time-bounded enrollment secret

    [Parameter(Mandatory = $true)]
    [string]$ExpectedSignerThumbprint,# Authenticode certificate thumbprint for tailremote.exe

    [Parameter(Mandatory = $false)]
    [string]$ExpectedTailRemoteSha256 = "",

    [Parameter(Mandatory = $false)]
    [string]$AgentBinarySource = "",

    [Parameter(Mandatory = $false)]
    [string]$RootCaCertSource = "",

    [Parameter(Mandatory = $false)]
    [int]$MaxSessionMinutes = 60,

    [Parameter(Mandatory = $false)]
    [int]$IdleTimeoutMinutes = 15
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not $AgentBinarySource) {
    $AgentBinarySource = Join-Path $PSScriptRoot "tier2-agent-windows-amd64.exe"
}
if (-not $RootCaCertSource) {
    $RootCaCertSource = Join-Path $PSScriptRoot "ca.crt"
}

# Ensure running as Administrator / SYSTEM
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must be executed with Administrator privileges."
}

$ServiceName      = "Tier2SupportAgent"
$InstallDir       = "C:\Program Files\Tier2Support"
$TailRemoteDir    = "C:\Program Files\TailRemote"
$DataDir          = "C:\ProgramData\Tier2Support"
$AgentExePath     = Join-Path $InstallDir "tier2-agent.exe"
$TailRemoteExe    = Join-Path $TailRemoteDir "tailremote.exe"
$ConfigTomlPath   = Join-Path $DataDir "agent.toml"
$CaCertDest       = Join-Path $DataDir "ca.crt"
$ClientCertDest   = Join-Path $DataDir "agent.crt"
$ClientKeyDest    = Join-Path $DataDir "agent.key"

if (-not ($ConsoleBaseUrl -match '^https://')) {
    throw "ConsoleBaseUrl must use https:// (got '$ConsoleBaseUrl')."
}

function Escape-TomlString {
    param([string]$Value)
    return $Value.Replace('\', '\\').Replace('"', '\"').Replace("`r", '').Replace("`n", '')
}

function Set-StrictAdminAcl {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to set ACL on reparse point: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false) # Disable inheritance, remove inherited rules
    $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }

    if ($item.PSIsContainer) {
        $inheritFlags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        $inheritFlags = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $propFlags = [System.Security.AccessControl.PropagationFlags]::None

    # Use well-known SIDs so ACL resolution succeeds regardless of Windows UI language.
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $rights    = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow     = [System.Security.AccessControl.AccessControlType]::Allow

    $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, $rights, $inheritFlags, $propFlags, $allow)
    $adminRule  = New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, $rights, $inheritFlags, $propFlags, $allow)

    $acl.SetOwner($adminsSid)
    $acl.AddAccessRule($systemRule)
    $acl.AddAccessRule($adminRule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

Write-Host "[1/7] Preparing Tier2Support directories and hardening ACLs..." -ForegroundColor Cyan
$StagingDir = Join-Path $DataDir "staging"
foreach ($dir in @($InstallDir, $TailRemoteDir, $DataDir, $StagingDir)) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}
Set-StrictAdminAcl -Path $DataDir
Set-StrictAdminAcl -Path $StagingDir

function Stop-Tier2Processes {
    $prevErrAction = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    try {
        foreach ($procName in @("tier2-agent", "tailremote")) {
            Get-Process -Name $procName -ErrorAction SilentlyContinue |
                Stop-Process -Force -ErrorAction SilentlyContinue
        }

        $targetPaths = @($AgentExePath, $TailRemoteExe)
        Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and ($targetPaths -contains $_.ExecutablePath) } |
            ForEach-Object {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }

        foreach ($exeName in @("tier2-agent.exe", "tailremote.exe")) {
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($exeName)
            if (Get-Process -Name $baseName -ErrorAction SilentlyContinue) {
                & taskkill.exe /F /T /IM $exeName 2>$null | Out-Null
            }
        }
    } finally {
        $ErrorActionPreference = $prevErrAction
    }

    # Wait briefly for Windows to release executable image handles before overwriting binaries.
    for ($i = 0; $i -lt 20; $i++) {
        $remaining = @(Get-Process -Name "tier2-agent", "tailremote" -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
}

# Stop existing service if upgrading (bounded wait + force-kill if hung)
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Write-Host "      Stopping existing $ServiceName service..."
    # Temporarily clear failure recovery so killing a hung process won't respawn it mid-upgrade.
    sc.exe failure $ServiceName reset= 0 actions= "" | Out-Null

    if ($existingSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        sc.exe stop $ServiceName | Out-Null
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 500
            $svcNow = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if (-not $svcNow -or $svcNow.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                break
            }
        }
    }

    $svcAfter = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svcAfter -and $svcAfter.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "      Service stop timed out; force-killing $ServiceName and child processes..." -ForegroundColor Yellow
        $svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        if ($null -ne $svcCim -and $svcCim.ProcessId -gt 0) {
            Stop-Process -Id $svcCim.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Stop-Tier2Processes

        for ($i = 0; $i -lt 10; $i++) {
            Start-Sleep -Milliseconds 500
            $svcNow = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if (-not $svcNow -or $svcNow.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                break
            }
        }
    }
}

Write-Host "      Ensuring no running tier2-agent or tailremote processes remain..."
Stop-Tier2Processes

Write-Host "[2/7] Installing tier2-agent.exe (with embedded TailRemote)..." -ForegroundColor Cyan
if (-not (Test-Path $AgentBinarySource)) {
    throw "Agent binary not found at: $AgentBinarySource"
}
for ($attempt = 1; $attempt -le 6; $attempt++) {
    try {
        Copy-Item -Path $AgentBinarySource -Destination $AgentExePath -Force
        break
    } catch {
        if ($attempt -eq 6) {
            throw
        }
        Stop-Tier2Processes
        Start-Sleep -Milliseconds 500
    }
}
Copy-Item -Path $RootCaCertSource -Destination $CaCertDest -Force

Write-Host "[3/7] Extracting and verifying embedded tailremote.exe..." -ForegroundColor Cyan
$extractArgs = @("extract-tailremote", "--dest", $TailRemoteExe, "--thumbprint", $ExpectedSignerThumbprint)
if ($ExpectedTailRemoteSha256) {
    $extractArgs += @("--sha256", $ExpectedTailRemoteSha256.Trim().ToLower())
}
& $AgentExePath @extractArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to extract embedded tailremote.exe (exit code $LASTEXITCODE)."
}

# Verify Authenticode signature & thumbprint (CyFun PR.DS-06)
$sig = Get-AuthenticodeSignature -FilePath $TailRemoteExe
if ($sig.Status -ne "Valid") {
    Remove-Item -Path $TailRemoteExe -Force
    throw "Authenticode validation failed for tailremote.exe: $($sig.Status)"
}
if ($sig.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint.Replace(":", "").ToUpper()) {
    Remove-Item -Path $TailRemoteExe -Force
    throw "Signer thumbprint mismatch! Expected $ExpectedSignerThumbprint, got $($sig.SignerCertificate.Thumbprint)"
}
$TailRemoteSha256 = (Get-FileHash -Path $TailRemoteExe -Algorithm SHA256).Hash.ToLower()
Write-Host "      Verified tailremote.exe SHA-256: $TailRemoteSha256"

Write-Host "[4/7] Blocking inbound Windows Firewall traffic for $TailRemoteExe..." -ForegroundColor Cyan
$FirewallRuleName = "Tier2Support-Block-TailRemote-Inbound"
Get-NetFirewallRule -DisplayName "*TailRemote*" -ErrorAction SilentlyContinue |
    Where-Object { $_.Direction -eq "Inbound" } |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-NetFirewallRule -Name $FirewallRuleName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -Name $FirewallRuleName `
    -DisplayName "Tier2 Support - Block TailRemote Inbound" `
    -Description "Blocks all inbound network connections to tailremote.exe (CyFun PR.PS zero inbound surface; loopback relay via Tier2SupportAgent only)." `
    -Direction Inbound `
    -Action Block `
    -Program $TailRemoteExe `
    -Profile Any `
    -Enabled True | Out-Null

Write-Host "      Disabling TailRemote launch-at-startup entries..." -ForegroundColor Cyan
foreach ($runPath in @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)) {
    if (Test-Path $runPath) {
        Remove-ItemProperty -Path $runPath -Name "TailRemote" -ErrorAction SilentlyContinue
    }
}
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run") {
    Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" -Name "TailRemote" -ErrorAction SilentlyContinue
}
Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | ForEach-Object {
    $sidName = $_.PSChildName
    if ($sidName -and -not $sidName.EndsWith("_Classes", [System.StringComparison]::OrdinalIgnoreCase)) {
        $trKey = "Registry::HKEY_USERS\$sidName\Software\TailRemote"
        if (-not (Test-Path $trKey)) {
            New-Item -Path $trKey -Force -ErrorAction SilentlyContinue | Out-Null
        }
        Set-ItemProperty -Path $trKey -Name "ConfiguredLoginItem" -Value 1 -Type DWord -Force -ErrorAction SilentlyContinue
        foreach ($userSub in @(
            "Software\Microsoft\Windows\CurrentVersion\Run",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        )) {
            $uPath = "Registry::HKEY_USERS\$sidName\$userSub"
            if (Test-Path $uPath) {
                Remove-ItemProperty -Path $uPath -Name "TailRemote" -ErrorAction SilentlyContinue
            }
        }
    }
}
$commonStartupLink = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup\TailRemote.lnk"
if (Test-Path $commonStartupLink) {
    Remove-Item -Path $commonStartupLink -Force -ErrorAction SilentlyContinue
}

# Enable Windows Software SAS generation so the LocalSystem Tier2 agent can trigger Ctrl+Alt+Del (SendSAS) on the lock screen
$sasPolicyPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if (-not (Test-Path $sasPolicyPath)) {
    New-Item -Path $sasPolicyPath -Force | Out-Null
}
$curSasProp = Get-ItemProperty -Path $sasPolicyPath -Name "SoftwareSASGeneration" -ErrorAction SilentlyContinue
if ($null -eq $curSasProp -or [int]$curSasProp.SoftwareSASGeneration -lt 1) {
    New-ItemProperty -Path $sasPolicyPath -Name "SoftwareSASGeneration" -Value 1 -PropertyType DWord -Force | Out-Null
}

Write-Host "[5/7] Enrolling endpoint mTLS identity with tier2-console..." -ForegroundColor Cyan
$HardwareUuid = (Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID
$Hostname     = $env:COMPUTERNAME
$OsVersion    = (Get-CimInstance -ClassName Win32_OperatingSystem).Caption

# Generate ECDSA P-256 keypair + CSR and enroll via tier2-agent.exe (TLS 1.3 + custom ca.crt, token over stdin)
$enrollOut = @($EnrollmentToken | & $AgentExePath enroll `
    --base-url $ConsoleBaseUrl `
    --token-stdin `
    --ca-cert $CaCertDest `
    --cert-out $ClientCertDest `
    --key-out $ClientKeyDest `
    --hardware-uuid $HardwareUuid `
    --hostname $Hostname `
    --os-version $OsVersion)
if ($LASTEXITCODE -ne 0) {
    throw "tier2-agent enroll failed (exit code $LASTEXITCODE)."
}
$MachineId = ($enrollOut | Select-Object -Last 1).ToString().Trim()
if (-not ($MachineId -match '^[0-9a-fA-F-]{36}$')) {
    throw "tier2-agent enroll returned an invalid machine_id: '$MachineId'."
}

Set-StrictAdminAcl -Path $DataDir
Set-StrictAdminAcl -Path $ClientKeyDest

Write-Host "[6/7] Writing ACL-hardened agent.toml configuration..." -ForegroundColor Cyan
$ConsoleBaseUrlTrimmed = $ConsoleBaseUrl.TrimEnd('/')
$ConsoleWsUrl = ($ConsoleBaseUrlTrimmed -replace "^https://", "wss://") + "/ws/agent"
$configToml = @"
[console]
base_url = "$(Escape-TomlString $ConsoleBaseUrlTrimmed)"
ws_url = "$(Escape-TomlString $ConsoleWsUrl)"
udp_relay = "$(Escape-TomlString $ConsoleUdpRelay)"

[identity]
machine_id = "$(Escape-TomlString $MachineId)"
client_cert_path = "$(Escape-TomlString $ClientCertDest)"
client_key_path = "$(Escape-TomlString $ClientKeyDest)"
ca_cert_path = "$(Escape-TomlString $CaCertDest)"

[tailremote]
bin_path = "$(Escape-TomlString $TailRemoteExe)"
expected_sha256 = "$(Escape-TomlString $TailRemoteSha256)"
expected_signer_thumbprint = "$(Escape-TomlString ($ExpectedSignerThumbprint.Replace(':', '').ToUpper()))"
extract_embedded_if_missing = true

[policy]
max_session_minutes = $MaxSessionMinutes
idle_timeout_minutes = $IdleTimeoutMinutes
unattended_approval_timeout_seconds = 120
unattended_post_session_cooldown_seconds = 30
"@
[System.IO.File]::WriteAllText($ConfigTomlPath, $configToml, (New-Object System.Text.UTF8Encoding($false)))
Set-StrictAdminAcl -Path $ConfigTomlPath

Write-Host "[7/7] Registering and starting Windows Service ($ServiceName)..." -ForegroundColor Cyan
if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    New-Service `
        -Name $ServiceName `
        -BinaryPathName "`"$AgentExePath`" run --config `"$ConfigTomlPath`"" `
        -DisplayName "Tier2 Support Remote Orchestrator" `
        -Description "CyFun-conformant on-demand remote support orchestration service." `
        -StartupType Automatic | Out-Null
}

# Configure SCM failure recovery (2-second restart for atomic self-updates & resilience)
sc.exe failure $ServiceName reset= 86400 actions= restart/2000/restart/2000/restart/5000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Start-Service -Name $ServiceName
Write-Host "Tier2 Support deployment complete. Machine ID: $MachineId" -ForegroundColor Green

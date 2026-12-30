<#
.SYNOPSIS
    Prepares TailRemote/agent artifacts, resolves thumbprint & enrollment token, and deploys Tier2SupportAgent remotely over WinRM.
.DESCRIPTION
    Orchestrates the full endpoint rollout from an admin workstation:
      1. Ensures verified tailremote.exe is present (via fetch-tailremote.ps1 if missing or -FetchTailRemote is set).
      2. Resolves -ExpectedSignerThumbprint automatically (via get-signer-thumbprint.ps1) if omitted.
      3. Builds tier2-agent-windows-amd64.exe automatically if missing or -BuildAgent is set.
      4. Uses -EnrollmentToken, mints a single-use token via -ConsoleSessionCookie (POST /api/enrollment-tokens),
         inserts via -ConsoleSqliteDbPath (new-enrollment-token.ps1), or generates one interactively.
      5. Stages deploy-endpoint.ps1, the agent binary, and ca.crt onto each target over New-PSSession + Copy-Item,
         executes deployment, and cleans up remote staging directories.
.EXAMPLE
    .\scripts\deploy-endpoint-remotely.ps1 `
        -ComputerName "endpoint.example.com" `
        -UserName "DOMAIN\admin" `
        -ConsoleBaseUrl "https://tier2.internal.lan" `
        -ConsoleUdpRelay "tier2.internal.lan:3478" `
        -ExpectedTailRemoteSha256 "<64-hex-sha256>" `
        -RootCaCertSource ".\certs\ca.crt"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $false)]
    [string]$UserName = "",

    [Parameter(Mandatory = $false)]
    [System.Management.Automation.PSCredential]$Credential = $null,

    [Parameter(Mandatory = $true)]
    [string]$ConsoleBaseUrl,

    [Parameter(Mandatory = $true)]
    [string]$ConsoleUdpRelay,

    [Parameter(Mandatory = $false)]
    [string]$EnrollmentToken = "",

    [Parameter(Mandatory = $false)]
    [string]$ExpectedTailRemoteSha256 = "",

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerThumbprint = "",

    [Parameter(Mandatory = $false)]
    [string]$AgentBinarySource = "",

    [Parameter(Mandatory = $false)]
    [string]$RootCaCertSource = "",

    [Parameter(Mandatory = $false)]
    [string]$DeployScriptPath = "",

    [Parameter(Mandatory = $false)]
    [string]$TailRemotePath = "",

    [Parameter(Mandatory = $false)]
    [string]$ConsoleSqliteDbPath = "",

    [Parameter(Mandatory = $false)]
    [string]$ConsoleSessionCookie = "",

    [Parameter(Mandatory = $false)]
    [int]$MaxSessionMinutes = 60,

    [Parameter(Mandatory = $false)]
    [int]$IdleTimeoutMinutes = 15,

    [Parameter(Mandatory = $false)]
    [switch]$FetchTailRemote,

    [Parameter(Mandatory = $false)]
    [switch]$BuildAgent,

    [Parameter(Mandatory = $false)]
    [switch]$AllowInsecureWinRM
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not ($ConsoleBaseUrl -match '^https://')) {
    throw "ConsoleBaseUrl must use https:// (got '$ConsoleBaseUrl')."
}
if (-not $EnrollmentToken -and $env:TIER2_ENROLLMENT_TOKEN) {
    $EnrollmentToken = $env:TIER2_ENROLLMENT_TOKEN
}
if ($EnrollmentToken -and $ComputerName.Count -gt 1) {
    throw "Refusing to reuse a single -EnrollmentToken across multiple target hosts. Use -ConsoleSessionCookie or -ConsoleSqliteDbPath."
}

$RepoRoot            = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$FetchScriptPath     = Join-Path $PSScriptRoot "fetch-tailremote.ps1"
$ThumbprintScript    = Join-Path $PSScriptRoot "get-signer-thumbprint.ps1"
$TokenScriptPath     = Join-Path $PSScriptRoot "new-enrollment-token.ps1"

if (-not $DeployScriptPath) {
    $DeployScriptPath = Join-Path $PSScriptRoot "deploy-endpoint.ps1"
}
if (-not $TailRemotePath) {
    $TailRemotePath = Join-Path $RepoRoot "cmd\tier2-agent\assets\tailremote.exe"
}
if (-not $AgentBinarySource) {
    $candidateAmd64   = Join-Path $RepoRoot "dist\tier2-agent-windows-amd64.exe"
    $candidateDefault = Join-Path $RepoRoot "dist\tier2-agent.exe"
    if ((Test-Path $candidateDefault) -and -not (Test-Path $candidateAmd64)) {
        $AgentBinarySource = $candidateDefault
    } else {
        $AgentBinarySource = $candidateAmd64
    }
}
if (-not $RootCaCertSource) {
    $RootCaCertSource = Join-Path $PSScriptRoot "ca.crt"
}

# 1. Ensure verified TailRemote.exe and sibling Web assets are available if forced, or needed for thumbprint / agent build
$tailRemoteDir    = Split-Path -Parent $TailRemotePath
$hasTailRemoteWeb = (Test-Path (Join-Path $tailRemoteDir "Web")) -or (Test-Path (Join-Path $tailRemoteDir "web"))
$needsTailRemote  = $FetchTailRemote -or (-not $ExpectedSignerThumbprint) -or $BuildAgent -or (-not (Test-Path $AgentBinarySource))
if ($needsTailRemote -and ($FetchTailRemote -or -not (Test-Path $TailRemotePath) -or -not $hasTailRemoteWeb)) {
    Write-Host "[Prep 1/3] Fetching and verifying pinned TailRemote.exe and Web assets..." -ForegroundColor Cyan
    & $FetchScriptPath -OutputPath $TailRemotePath
}

# 2. Resolve ExpectedSignerThumbprint from TailRemote.exe if not supplied
if (-not $ExpectedSignerThumbprint) {
    Write-Host "[Prep 2/3] Extracting Authenticode signer thumbprint from $TailRemotePath..." -ForegroundColor Cyan
    $ExpectedSignerThumbprint = [string](@(& $ThumbprintScript -BinaryPath $TailRemotePath)[-1])
    if (-not $ExpectedSignerThumbprint) {
        throw "Failed to determine ExpectedSignerThumbprint."
    }
}

# 3. Build Windows agent binary (embedding tailremote.exe) if requested or missing
if ($BuildAgent -or -not (Test-Path $AgentBinarySource)) {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        throw "Agent binary not found at '$AgentBinarySource' and 'go' is not installed in PATH."
    }
    Write-Host "[Prep 3/3] Building tier2-agent executable ($AgentBinarySource)..." -ForegroundColor Cyan
    $outDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($AgentBinarySource))
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $prevGOOS = $env:GOOS; $prevGOARCH = $env:GOARCH; $prevCGO = $env:CGO_ENABLED
    Push-Location $RepoRoot
    try {
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"
        go build -mod=readonly -trimpath -ldflags="-s -w" -o $AgentBinarySource ./cmd/tier2-agent
        if ($LASTEXITCODE -ne 0) {
            throw "go build ./cmd/tier2-agent failed (exit code $LASTEXITCODE)."
        }
    } finally {
        Pop-Location
        $env:GOOS = $prevGOOS; $env:GOARCH = $prevGOARCH; $env:CGO_ENABLED = $prevCGO
    }
} else {
    Write-Host "[Prep 3/3] Using existing agent binary: $AgentBinarySource" -ForegroundColor DarkGray
}

if ($ExpectedTailRemoteSha256 -and (Test-Path $TailRemotePath)) {
    $actualTrHash = (Get-FileHash -Path $TailRemotePath -Algorithm SHA256).Hash.ToLower()
    if ($actualTrHash -ne $ExpectedTailRemoteSha256.Trim().ToLower()) {
        throw "Local tailremote.exe SHA-256 mismatch! Expected $ExpectedTailRemoteSha256, got $actualTrHash"
    }
}

foreach ($required in @($DeployScriptPath, $AgentBinarySource, $RootCaCertSource)) {
    if (-not (Test-Path $required)) {
        throw "Required file not found: $required"
    }
}

$DeployScriptResolved = (Resolve-Path $DeployScriptPath).Path
$AgentBinaryResolved  = (Resolve-Path $AgentBinarySource).Path
$RootCaResolved       = (Resolve-Path $RootCaCertSource).Path
$AgentFileName        = Split-Path -Leaf $AgentBinaryResolved
$CaFileName           = Split-Path -Leaf $RootCaResolved
$DeployFileName       = Split-Path -Leaf $DeployScriptResolved

if (-not $Credential) {
    if ($UserName) {
        $Credential = Get-Credential -UserName $UserName -Message "Administrator credentials for target endpoint(s)"
    } else {
        $Credential = Get-Credential -Message "Administrator credentials for target endpoint(s)"
    }
}

function Resolve-TargetEnrollmentToken {
    param([string]$TargetHost)

    if ($EnrollmentToken) {
        return $EnrollmentToken
    }

    if ($ConsoleSessionCookie) {
        $base = $ConsoleBaseUrl.TrimEnd('/')
        Write-Host "Minting single-use enrollment token via $base/api/enrollment-tokens for $TargetHost..." -ForegroundColor Cyan
        $resp = Invoke-RestMethod `
            -Uri "$base/api/enrollment-tokens" `
            -Method Post `
            -Headers @{ Cookie = $ConsoleSessionCookie }
        return [string]$resp.enrollment_token
    }

    if ($ConsoleSqliteDbPath) {
        return [string](@(& $TokenScriptPath -SqliteDbPath $ConsoleSqliteDbPath)[-1])
    }

    $generated = [string](@(& $TokenScriptPath)[-1])
    Write-Host ""
    Write-Host "No -EnrollmentToken, -ConsoleSessionCookie, or -ConsoleSqliteDbPath was provided." -ForegroundColor Yellow
    Write-Host "Register the SQL or TIER2_ENROLLMENT_TOKENS value above on tier2-console for '$TargetHost'," -ForegroundColor Yellow
    [void](Read-Host "then press Enter to continue deploying to $TargetHost (Ctrl+C to abort)")
    return $generated
}

foreach ($target in $ComputerName) {
    $targetToken = Resolve-TargetEnrollmentToken -TargetHost $target

    Write-Host "==> Deploying Tier2SupportAgent to $target..." -ForegroundColor Cyan
    $sessionParams = @{
        ComputerName = $target
        Credential   = $Credential
        UseSSL       = (-not $AllowInsecureWinRM)
    }

    $session = New-PSSession @sessionParams
    $remoteStage = "C:\Windows\SystemTemp\tier2-deploy-" + ([guid]::NewGuid().ToString("N"))

    try {
        Invoke-Command -Session $session -ScriptBlock {
            New-Item -ItemType Directory -Path $using:remoteStage -Force | Out-Null
            $acl = Get-Acl -LiteralPath $using:remoteStage
            $acl.SetAccessRuleProtection($true, $false)
            $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }
            $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
            $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
            $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $acl.SetOwner($admSid)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
            Set-Acl -LiteralPath $using:remoteStage -AclObject $acl
        }

        Copy-Item -ToSession $session -Destination $remoteStage -Path @(
            $DeployScriptResolved,
            $AgentBinaryResolved,
            $RootCaResolved
        )

        Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference = "Stop"
            $deployParams = @{
                ConsoleBaseUrl           = $using:ConsoleBaseUrl
                ConsoleUdpRelay          = $using:ConsoleUdpRelay
                EnrollmentToken          = $using:targetToken
                ExpectedSignerThumbprint = $using:ExpectedSignerThumbprint
                AgentBinarySource        = (Join-Path $using:remoteStage $using:AgentFileName)
                RootCaCertSource         = (Join-Path $using:remoteStage $using:CaFileName)
                MaxSessionMinutes        = $using:MaxSessionMinutes
                IdleTimeoutMinutes       = $using:IdleTimeoutMinutes
            }
            if ($using:ExpectedTailRemoteSha256) {
                $deployParams.ExpectedTailRemoteSha256 = $using:ExpectedTailRemoteSha256
            }
            & (Join-Path $using:remoteStage $using:DeployFileName) @deployParams
        }

        Write-Host "==> Completed deployment to $target." -ForegroundColor Green
    } finally {
        Invoke-Command -Session $session -ScriptBlock {
            Remove-Item -Path $using:remoteStage -Recurse -Force -ErrorAction SilentlyContinue
        } -ErrorAction SilentlyContinue
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
}

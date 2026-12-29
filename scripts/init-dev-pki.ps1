<#
.SYNOPSIS
    Generates self-signed development certificates (Root CA, Console TLS cert, and Agent mTLS CA) into dist\dev-certs.
.EXAMPLE
    .\scripts\init-dev-pki.ps1 -San "tier2-dev.corp.lan","10.0.50.10"
#>

[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string[]]$San = @(),
    [switch]$Force
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "dist\dev-certs"
}

if (-not $Force -and $San.Count -eq 0) {
    $expectedCerts = @("ca.crt", "ca.key", "console.crt", "console.key", "agent-ca.crt", "agent-ca.key")
    $allPresent = @($expectedCerts | Where-Object { -not (Test-Path (Join-Path $OutDir $_)) }).Count -eq 0
    if ($allPresent) {
        Write-Host "Dev PKI already present in $OutDir (skipping regeneration; pass -Force to overwrite)." -ForegroundColor DarkGray
        exit 0
    }
}

$argsList = @("run", "./cmd/tier2-console", "--init-dev-pki", "--pki-dir", $OutDir)
if ($San.Count -gt 0) {
    $argsList += @("--pki-san", ($San -join ","))
}
if ($Force) {
    $argsList += "--pki-force"
}

Push-Location $RepoRoot
try {
    & go @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "tier2-console --init-dev-pki failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host "Dev PKI ready in $OutDir" -ForegroundColor Green

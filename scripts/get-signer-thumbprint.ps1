<#
.SYNOPSIS
    Inspects a signed binary (default: cmd\tier2-agent\assets\tailremote.exe) and prints its Authenticode signer thumbprint.
.EXAMPLE
    $tp = .\scripts\get-signer-thumbprint.ps1
#>

[CmdletBinding()]
param(
    [string]$BinaryPath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not $BinaryPath) {
    $BinaryPath = Join-Path $PSScriptRoot "..\cmd\tier2-agent\assets\tailremote.exe"
}

if (-not (Test-Path $BinaryPath)) {
    throw "Binary not found at '$BinaryPath'. Run .\scripts\fetch-tailremote.ps1 first."
}

$sig = Get-AuthenticodeSignature -FilePath $BinaryPath
if ($sig.Status -ne "Valid") {
    throw "Authenticode signature is not valid: $($sig.Status) ($($sig.StatusMessage))"
}

$thumbprint = $sig.SignerCertificate.Thumbprint.Replace(":", "").ToUpperInvariant()
Write-Host "Subject:    $($sig.SignerCertificate.Subject)" -ForegroundColor Cyan
Write-Host "Issuer:     $($sig.SignerCertificate.Issuer)" -ForegroundColor Cyan
Write-Host "NotAfter:   $($sig.SignerCertificate.NotAfter)" -ForegroundColor Cyan
Write-Host "Thumbprint: $thumbprint" -ForegroundColor Green

$thumbprint

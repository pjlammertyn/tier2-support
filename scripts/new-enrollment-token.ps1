<#
.SYNOPSIS
    Generates a cryptographically random EnrollmentToken and its SHA-256 hash for single-use DB or static config enrollment.
.EXAMPLE
    $token = .\scripts\new-enrollment-token.ps1
#>

[CmdletBinding()]
param(
    [int]$ByteLength = 32,
    [string]$SqliteDbPath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ($ByteLength -lt 16) {
    throw "ByteLength must be at least 16 bytes."
}

$bytes = New-Object byte[] $ByteLength
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($bytes)
} finally {
    $rng.Dispose()
}

# URL-safe base64 token (no +, /, or =)
$token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

# Compute lowercase SHA-256 hex matching Store.ConsumeEnrollmentToken
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($token))
    $tokenHash = ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
} finally {
    $sha.Dispose()
}

$sql = "INSERT INTO enrollment_tokens (token_hash) VALUES ('$tokenHash');"

if ($SqliteDbPath) {
    if (-not (Get-Command sqlite3 -ErrorAction SilentlyContinue)) {
        throw "sqlite3 CLI not found in PATH. Run the SQL statement manually against $SqliteDbPath."
    }
    sqlite3 $SqliteDbPath $sql
    if ($LASTEXITCODE -ne 0) { throw "Failed to insert token hash into $SqliteDbPath" }
    Write-Host "Inserted single-use token hash into $SqliteDbPath" -ForegroundColor Green
}

Write-Host "EnrollmentToken:   $token" -ForegroundColor Green
Write-Host "Token SHA-256:     $tokenHash" -ForegroundColor Cyan
Write-Host "Single-use SQL:    $sql" -ForegroundColor Yellow
Write-Host "Static Env Option: TIER2_ENROLLMENT_TOKENS=`"$token`"" -ForegroundColor DarkGray

$token

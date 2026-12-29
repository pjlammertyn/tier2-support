<#
.SYNOPSIS
    Downloads and verifies the pinned TailRemote release for local development and embedded agent builds.
.DESCRIPTION
    Reads TAILREMOTE_REPO, TAILREMOTE_PINNED_VERSION, TAILREMOTE_PINNED_ZIP_SHA256, and
    TAILREMOTE_PINNED_SHA256 from .gitlab-ci.yml by default, downloads TailRemote-windows-x64.zip,
    verifies both the zip and extracted TailRemote.exe SHA-256 digests, and installs the verified
    executable to cmd/tier2-agent/assets/tailremote.exe (plus optional full folder extraction).
#>

[CmdletBinding()]
param(
    [string]$Repo = "",
    [string]$Version = "", # if not defined it reads the version from the TAILREMOTE_PINNED_VERSION variable in .gitlab-ci.yml
    [string]$ExpectedZipSha256 = "",
    [string]$ExpectedExeSha256 = "",
    [string]$OutputPath = "",
    [string]$ExtractFullDir = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not $OutputPath) {
    $OutputPath = Join-Path $PSScriptRoot "..\cmd\tier2-agent\assets\tailremote.exe"
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CiFile = Join-Path $RepoRoot ".gitlab-ci.yml"

function Get-CiPinnedValue {
    param([string]$Key)
    if (-not (Test-Path $CiFile)) { return "" }
    $match = Select-String -Path $CiFile -Pattern "^\s*${Key}:\s*`"([^`"]+)`"" | Select-Object -First 1
    if ($match) { return $match.Matches[0].Groups[1].Value.Trim() }
    return ""
}

if (-not $Repo) { $Repo = Get-CiPinnedValue "TAILREMOTE_REPO" }
if (-not $Version) { $Version = Get-CiPinnedValue "TAILREMOTE_PINNED_VERSION" }
if (-not $ExpectedZipSha256) { $ExpectedZipSha256 = Get-CiPinnedValue "TAILREMOTE_PINNED_ZIP_SHA256" }
if (-not $ExpectedExeSha256) { $ExpectedExeSha256 = Get-CiPinnedValue "TAILREMOTE_PINNED_SHA256" }

if (-not $Repo -or -not $Version -or -not $ExpectedZipSha256 -or -not $ExpectedExeSha256) {
    throw "Missing TailRemote pinning metadata. Pass -Repo/-Version/-ExpectedZipSha256/-ExpectedExeSha256 or define them in .gitlab-ci.yml."
}

$DownloadUrl = "https://github.com/$Repo/releases/download/v$Version/TailRemote-windows-x64.zip"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tier2-fetch-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
$TempZip = Join-Path $TempDir "TailRemote-windows-x64.zip"

try {
    Write-Host "Downloading TailRemote v$Version from $DownloadUrl..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempZip -UseBasicParsing

    $ActualZipSha = (Get-FileHash -Path $TempZip -Algorithm SHA256).Hash.ToLower()
    if ($ActualZipSha -ne $ExpectedZipSha256.ToLower()) {
        throw "Zip SHA-256 mismatch! Expected $ExpectedZipSha256, got $ActualZipSha"
    }
    Write-Host "Verified zip SHA-256: $ActualZipSha" -ForegroundColor Green

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [System.IO.Compression.ZipFile]::OpenRead($TempZip)
    try {
        $Entry = $Zip.GetEntry("TailRemote/TailRemote.exe")
        if (-not $Entry) {
            throw "Entry TailRemote/TailRemote.exe not found inside zip archive."
        }

        $ResolvedOut = [System.IO.Path]::GetFullPath($OutputPath)
        $OutDir = Split-Path -Parent $ResolvedOut
        if (-not (Test-Path $OutDir)) {
            New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
        }

        $TempExe = "$ResolvedOut.tmp"
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($Entry, $TempExe, $true)
        $ActualExeSha = (Get-FileHash -Path $TempExe -Algorithm SHA256).Hash.ToLower()
        if ($ActualExeSha -ne $ExpectedExeSha256.ToLower()) {
            Remove-Item -Path $TempExe -Force -ErrorAction SilentlyContinue
            throw "TailRemote.exe SHA-256 mismatch! Expected $ExpectedExeSha256, got $ActualExeSha"
        }

        Move-Item -Path $TempExe -Destination $ResolvedOut -Force
        Write-Host "Installed verified TailRemote.exe (sha256=$ActualExeSha) -> $ResolvedOut" -ForegroundColor Green

        # Clean stale sibling web assets before extracting fresh archive entries
        foreach ($staleDir in @("Web", "web")) {
            $stalePath = Join-Path $OutDir $staleDir
            if (Test-Path $stalePath) {
                Remove-Item -Path $stalePath -Recurse -Force
            }
        }

        $outDirRoot = $OutDir.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        $webFileCount = 0
        foreach ($zipEntry in $Zip.Entries) {
            if ($zipEntry.FullName.EndsWith("/")) { continue }
            if ($zipEntry.FullName -match '^(?i)TailRemote/(web/.+)$') {
                $relPath = $Matches[1].Replace('/', [System.IO.Path]::DirectorySeparatorChar)
                $destFile = [System.IO.Path]::GetFullPath((Join-Path $OutDir $relPath))
                if (-not $destFile.StartsWith($outDirRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "Refusing zip entry outside target directory: $($zipEntry.FullName)"
                }
                $parentDir = Split-Path -Parent $destFile
                if (-not (Test-Path $parentDir)) {
                    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($zipEntry, $destFile, $true)
                $webFileCount++
            }
        }
        if ($webFileCount -eq 0) {
            throw "No TailRemote/Web/ assets found inside TailRemote zip archive."
        }
        Write-Host "Installed $webFileCount TailRemote web asset file(s) -> $OutDir" -ForegroundColor Green

        if ($ExtractFullDir) {
            $FullDest = [System.IO.Path]::GetFullPath($ExtractFullDir)
            if (-not (Test-Path $FullDest)) {
                New-Item -ItemType Directory -Path $FullDest -Force | Out-Null
            }
            [System.IO.Compression.ZipFileExtensions]::ExtractToDirectory($Zip, $FullDest, $true)
            Write-Host "Extracted full TailRemote distribution -> $FullDest" -ForegroundColor Green
        }
    } finally {
        $Zip.Dispose()
    }
} finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}

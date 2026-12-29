param(
    [string]$OutDir = "$PSScriptRoot\..\..\dist\windows",
    [string]$CertThumbprint = ""
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$outDll = Join-Path $OutDir "Tier2CredProvider.dll"

$src = @(
    (Join-Path $PSScriptRoot "DllMain.cpp"),
    (Join-Path $PSScriptRoot "PipeClient.cpp"),
    (Join-Path $PSScriptRoot "Tier2Provider.cpp")
)
$def = Join-Path $PSScriptRoot "Tier2CredProvider.def"

if (Get-Command cl -ErrorAction SilentlyContinue) {
    Write-Host "Building Tier2CredProvider.dll with MSVC cl.exe..."
    & cl /nologo /LD /std:c++17 /O2 /EHsc /DUNICODE /D_UNICODE $src /Fe:$outDll /link /DEF:$def credui.lib secur32.lib ole32.lib advapi32.lib
    if ($LASTEXITCODE -ne 0) { throw "MSVC build failed with exit code $LASTEXITCODE" }
} elseif (Get-Command x86_64-w64-mingw32-g++ -ErrorAction SilentlyContinue) {
    Write-Host "Building Tier2CredProvider.dll with MinGW x86_64-w64-mingw32-g++..."
    & x86_64-w64-mingw32-g++ -shared -std=c++17 -O2 -DUNICODE -D_UNICODE $src $def -o $outDll -lcredui -lsecur32 -lole32 -luuid -ladvapi32 -static-libgcc -static-libstdc++
    if ($LASTEXITCODE -ne 0) { throw "MinGW build failed with exit code $LASTEXITCODE" }
} else {
    throw "Neither MSVC (cl.exe from VS x64 Native Tools Prompt) nor MinGW (x86_64-w64-mingw32-g++) was found in PATH."
}

if ($CertThumbprint) {
    Write-Host "Signing $outDll with Authenticode certificate $CertThumbprint..."
    & signtool sign /fd SHA256 /sha1 $CertThumbprint /tr http://timestamp.digicert.com /td SHA256 $outDll
    if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit code $LASTEXITCODE" }
}

Write-Host "Built $outDll"

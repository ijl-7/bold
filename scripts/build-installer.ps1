# Builds dist\BoldSetup.exe from target\release\bold-browser.exe using Inno Setup 6.
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1 [-UpdateRepo "owner/repo"]
param(
    [string]$UpdateRepo = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($UpdateRepo) {
    $env:BOLD_UPDATE_REPO = $UpdateRepo
    Write-Host "Embedding default auto-update repo: $UpdateRepo"
    cargo build --release -p bold-app
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

$exe = Join-Path $root "target\release\bold-browser.exe"
if (-not (Test-Path $exe)) {
    Write-Host "target\release\bold-browser.exe not found. Building release binary..."
    cargo build --release -p bold-app
}

$candidates = @(
    $env:ISCC_EXE,
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
    (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
) | Where-Object { $_ -and (Test-Path $_) }

if (-not $candidates) {
    throw "Inno Setup 6 (ISCC.exe) was not found. Install it with: winget install JRSoftware.InnoSetup"
}
$iscc = @($candidates)[0]
Write-Host "Using ISCC: $iscc"
& $iscc (Join-Path $root "installer\bold.iss")
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }
Write-Host "Installer built: $(Join-Path $root 'dist\BoldSetup.exe')"

<#
.SYNOPSIS
    Builds CustomActions.dll then produces ClientL3Setup.msi
.NOTES
    Run from: WixServiceInstaller\  (project root)
    Requires: VS 2022 Build Tools (x64), CMake, WiX v4 CLI
#>

param(
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot | Split-Path   # project root

Write-Host ""
Write-Host "=== Step 1: Building CustomActions.dll ===" -ForegroundColor Cyan

Push-Location $Root
cmake -S . -B build -A x64 -DCMAKE_BUILD_TYPE=$Configuration | Out-Host
cmake --build build --config $Configuration | Out-Host
Pop-Location

$dll = Join-Path $Root "bin\CustomActions.dll"
if (-not (Test-Path $dll)) {
    Write-Error 'CustomActions.dll not found at $dll - build failed.'
    exit 1
}
Write-Host "CustomActions.dll built OK." -ForegroundColor Green

# Verify required files
Write-Host ""
Write-Host "=== Step 2: Checking bin\ contents ===" -ForegroundColor Cyan
$required = @(
    "Client_L3.exe",
    "concrt140.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "schtasks.exe",
    "CustomActions.dll"
)
$missing = @()
foreach ($f in $required) {
    $path = Join-Path $Root "bin\$f"
    if (Test-Path $path) {
        Write-Host "  [OK] $f" -ForegroundColor Green
    } else {
        Write-Host "  [MISSING] $f" -ForegroundColor Red
        $missing += $f
    }
}

if ($missing.Count -gt 0) {
    Write-Error "Missing files in bin\: $($missing -join ', '). Please add them and re-run."
    exit 1
}

Write-Host ""
Write-Host "=== Step 3: Building MSI ===" -ForegroundColor Cyan

$srcDir = Join-Path $Root "src"
$outMsi = Join-Path $Root "ClientL3Setup.msi"

Push-Location $srcDir
wix build `
    Product.wxs `
    Components.wxs `
    CustomActions.wxs `
    UI.wxs `
    -arch x64 `
    -d "CustomActionsDll=..\bin\CustomActions.dll" `
    -ext WixToolset.UI.wixext `
    -o $outMsi | Out-Host
Pop-Location

if ($LASTEXITCODE -ne 0) {
    Write-Error "wix build failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

if (Test-Path $outMsi) {
    Write-Host ""
    Write-Host "=== SUCCESS ===" -ForegroundColor Green
    Write-Host "MSI: $outMsi" -ForegroundColor Yellow
} else {
    Write-Error 'MSI not produced. Check wix build output above.'
    exit 1
}
# Clader Sandbox — Master Reproducible Build Script
# Builds:
#   1. C++20 (/W4 /WX /permissive-) Monitor DLLs for x64 and x86 (WoW64)
#   2. React + TypeScript + Tailwind + WebGL2/GLSL Frontend Bundle (ui/dist)
#   3. Standalone Single-EXE CladerSandbox.exe (GUI + --cli + --mcp + embedded DLLs & YARA-X rules)
#   4. Companion clader-cli.exe
#   5. Safe Synthetic Test Suite binaries (optional with -WithTests)

param(
    [switch]$WithTests,
    [switch]$SkipFrontend,
    [switch]$SkipNative
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "=== [1/4] Checking Toolchain Versions ===" -ForegroundColor Cyan
rustc -V
cargo -V
node -v
cmake --version | Select-Object -First 1

if (-not $SkipNative) {
    Write-Host "`n=== [2/4] Compiling C++20 Monitor DLLs (x64 & x86 WoW64) ===" -ForegroundColor Cyan
    $NativeSrc = Join-Path $Root "native\monitor_dll"
    $AssetsBin = Join-Path $Root "assets\bin"
    New-Item -ItemType Directory -Force -Path $AssetsBin | Out-Null

    cmake -S $NativeSrc -B (Join-Path $NativeSrc "build_x64") -G "Visual Studio 17 2022" -A x64
    cmake --build (Join-Path $NativeSrc "build_x64") --config Release
    Copy-Item (Join-Path $NativeSrc "build_x64\Release\clader_monitor_x64.dll") (Join-Path $AssetsBin "clader_monitor_x64.dll") -Force

    cmake -S $NativeSrc -B (Join-Path $NativeSrc "build_x86") -G "Visual Studio 17 2022" -A Win32
    cmake --build (Join-Path $NativeSrc "build_x86") --config Release
    Copy-Item (Join-Path $NativeSrc "build_x86\Release\clader_monitor_x86.dll") (Join-Path $AssetsBin "clader_monitor_x86.dll") -Force
}

if (-not $SkipFrontend) {
    Write-Host "`n=== [3/4] Building WebGL2 Blackhole Frontend (ui/dist) ===" -ForegroundColor Cyan
    Push-Location (Join-Path $Root "ui")
    try {
        pnpm install --frozen-lockfile 2>$null
        if ($LASTEXITCODE -ne 0) { pnpm install }
        pnpm run build
    } finally {
        Pop-Location
    }
}

Write-Host "`n=== [4/4] Compiling Standalone CladerSandbox.exe & clader-cli.exe (Release) ===" -ForegroundColor Cyan
Push-Location $Root
try {
    # Link binaries sequentially (-j 1) so thin-LTO never spikes RAM on 8GB machines
    cargo build --release --bin clader-cli -j 1
    if ($LASTEXITCODE -ne 0) { throw "clader-cli release build failed" }
    cargo build --release --bin CladerSandbox -j 1
    if ($LASTEXITCODE -ne 0) { throw "CladerSandbox release build failed" }
    Copy-Item (Join-Path $Root "target\release\CladerSandbox.exe") (Join-Path $DistDir "CladerSandbox.exe") -Force
    Copy-Item (Join-Path $Root "target\release\clader-cli.exe") (Join-Path $DistDir "clader-cli.exe") -Force
} finally {
    Pop-Location
}

if ($WithTests) {
    Write-Host "`n=== Building Safe Synthetic Verification Suite ===" -ForegroundColor Cyan
    $SynSrc = Join-Path $Root "tests\synthetic"
    cmake -S $SynSrc -B (Join-Path $SynSrc "build") -G "Visual Studio 17 2022" -A x64
    cmake --build (Join-Path $SynSrc "build") --config Release
}

Write-Host "`n=== Build Artifacts ===" -ForegroundColor Green
Get-Item (Join-Path $DistDir "*.exe") | Select-Object Name, @{N='SizeMB';E={[math]::Round($_.Length/1MB,2)}}, FullName

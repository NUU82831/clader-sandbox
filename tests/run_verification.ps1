# Clader Sandbox — Automated Safety, Containment, Detection, Benchmark & MCP Verification Suite
param(
    [string]$ExePath = "",
    [string]$CliPath = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $ExePath) { $ExePath = Join-Path $Root "dist\CladerSandbox.exe" }
if (-not $CliPath) { $CliPath = Join-Path $Root "dist\clader-cli.exe" }
$SynDir = Join-Path $Root "tests\synthetic"
$SynBin = Join-Path $SynDir "build\Release"
$WorkCase = Join-Path $SynDir "cases"

New-Item -ItemType Directory -Force -Path $WorkCase | Out-Null

# Build synthetic test binaries if needed
if (-not (Test-Path (Join-Path $SynBin "synthetic_stealer_canary.exe"))) {
    cmake -S $SynDir -B (Join-Path $SynDir "build") -G "Visual Studio 17 2022" -A x64
    cmake --build (Join-Path $SynDir "build") --config Release
}

# Prepare synthetic test scripts & multi-file folder case
# (a) Base64 UTF-16LE PowerShell payload (harmless echo + synthetic malicious indicators)
$rawPs = 'Write-Output "Synthetic PS"; $url = "https://discord.com/api/webhooks/99999/synthetic"; $null = "Add-MpPreference -ExclusionPath C:\"; $null = "Login Data"'
$b64Ps = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($rawPs))
$psFile = Join-Path $WorkCase "synthetic_ps_b64.ps1"
Set-Content -Path $psFile -Value "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $b64Ps`n# FromBase64String Invoke-Expression"

# (b) Multi-file nested folder case (benign decoys + DLL side-load + obfuscated PS1 + spoofed extension)
$folderCase = Join-Path $WorkCase "folder_drop_case"
if (Test-Path $folderCase) { Remove-Item -Recurse -Force $folderCase }
New-Item -ItemType Directory -Force -Path "$folderCase\bin", "$folderCase\scripts", "$folderCase\assets", "$folderCase\docs" | Out-Null
Set-Content -Path "$folderCase\readme.txt" -Value "Benign application readme."
Set-Content -Path "$folderCase\assets\config.json" -Value '{"version":"1.0","theme":"dark"}'
Copy-Item (Join-Path $SynBin "launcher.exe") "$folderCase\bin\launcher.exe" -Force
Copy-Item (Join-Path $SynBin "updater.dll") "$folderCase\bin\updater.dll" -Force
Copy-Item $psFile "$folderCase\scripts\stage2.ps1" -Force
Copy-Item (Join-Path $SynBin "synthetic_clean.exe") "$folderCase\docs\invoice.pdf.exe" -Force

$Passed = 0
$Failed = 0

function Assert-Check($Name, [bool]$Condition, $Detail = "") {
    if ($Condition) {
        Write-Host "[PASS] $Name $Detail" -ForegroundColor Green
        $script:Passed++
    } else {
        Write-Host "[FAIL] $Name $Detail" -ForegroundColor Red
        $script:Failed++
    }
}

Write-Host "`n=== 1. YARA-X Rules Validation ===" -ForegroundColor Cyan
$rulesJson = & $CliPath rules test | ConvertFrom-Json
Assert-Check "Embedded YARA-X rules compile" ($rulesJson.status -eq "ok" -and $rulesJson.rules_compiled -ge 10) "(rules=$($rulesJson.rules_compiled))"

Write-Host "`n=== 2. Clean Benign Binary Baseline ===" -ForegroundColor Cyan
$cleanOut = & $CliPath scan (Join-Path $SynBin "synthetic_clean.exe") --timeout 10 --format json --shred
$cleanExit = $LASTEXITCODE
$cleanRep = $cleanOut | ConvertFrom-Json
Assert-Check "Clean binary verdict CLEAN (<20) & exit code 0" ($cleanExit -eq 0 -and $cleanRep.score -lt 20 -and $cleanRep.verdict -eq "CLEAN") "(score=$($cleanRep.score), spinup=$($cleanRep.metrics.spinup_ms)ms)"

Write-Host "`n=== 3. Zero Host Leakage + Infostealer Canary + FakeNet Verification ===" -ForegroundColor Cyan
$desktopProbe = Join-Path $env:USERPROFILE "Desktop\clader_host_leak_probe.txt"
if (Test-Path $desktopProbe) { Remove-Item -Force $desktopProbe }
$runKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$hadRunVal = $null -ne (Get-ItemProperty -Path $runKeyPath -Name "CladerLeakTest" -ErrorAction SilentlyContinue)

$stealerOut = & $CliPath scan (Join-Path $SynBin "synthetic_stealer_canary.exe") --timeout 12 --format json --shred
$stealerExit = $LASTEXITCODE
$stealerRep = $stealerOut | ConvertFrom-Json

$desktopLeaked = Test-Path $desktopProbe
$runKeyLeaked = (-not $hadRunVal) -and ($null -ne (Get-ItemProperty -Path $runKeyPath -Name "CladerLeakTest" -ErrorAction SilentlyContinue))

Assert-Check "Zero Desktop file leakage on real host" (-not $desktopLeaked)
Assert-Check "Zero HKCU\Run registry leakage on real host" (-not $runKeyLeaked)
Assert-Check "Stealer canary + FakeNet scored >= 80 & exit 20" ($stealerExit -eq 20 -and $stealerRep.score -ge 80) "(score=$($stealerRep.score), events=$($stealerRep.events.Count), spinup=$($stealerRep.metrics.spinup_ms)ms)"

Write-Host "`n=== 4. Deep Detection Matrix (All 6 Synthetic Threat Classes >= 80) ===" -ForegroundColor Cyan
$cases = @(
    @{ Name = "(a) Base64 PowerShell Execution"; Path = $psFile },
    @{ Name = "(b) RWX Allocation + Shellcode Pattern"; Path = (Join-Path $SynBin "synthetic_rwx_shellcode.exe") },
    @{ Name = "(c) Process Hollowing API Sequence"; Path = (Join-Path $SynBin "synthetic_hollow_sim.exe") },
    @{ Name = "(d) Canary Browser Password Read"; Path = (Join-Path $SynBin "synthetic_stealer_canary.exe") },
    @{ Name = "(e) Clipboard Crypto-Clipper Trap"; Path = (Join-Path $SynBin "synthetic_clipper_canary.exe") },
    @{ Name = "(f) Rootkit / BYOVD Driver Load Block"; Path = (Join-Path $SynBin "synthetic_rootkit_sim.exe") }
)

foreach ($c in $cases) {
    $raw = & $CliPath scan $c.Path --timeout 12 --format json --shred
    $code = $LASTEXITCODE
    $rep = $raw | ConvertFrom-Json
    Assert-Check "$($c.Name)" ($code -eq 20 -and $rep.score -ge 80) "(score=$($rep.score), verdict=$($rep.verdict), categories=$($rep.categories -join ','))"
}

Write-Host "`n=== 5. Nested Folder Coverage (DLL Side-Load + Obfuscated PS1 + Spoofed Ext) ===" -ForegroundColor Cyan
$folderOut = & $CliPath scan $folderCase --recursive --entrypoint "bin/launcher.exe" --timeout 12 --format json --shred
$folderExit = $LASTEXITCODE
$folderRep = $folderOut | ConvertFrom-Json
$detectedRelPaths = ($folderRep.files | Where-Object { $_.file_score -ge 20 }).relative_path
Assert-Check "Folder scanned all nested files & detected threats" ($folderExit -eq 20 -and $folderRep.score -ge 80 -and $folderRep.total_files_scanned -ge 6) "(files=$($folderRep.total_files_scanned), score=$($folderRep.score), flagged=$($detectedRelPaths -join ', '))"

Write-Host "`n=== 6. Low-Resource & Spin-Up Benchmark ===" -ForegroundColor Cyan
Assert-Check "Engine Working Set < 80 MB" ($stealerRep.metrics.working_set_mb -lt 80.0) "(ram=$($stealerRep.metrics.working_set_mb) MB)"
Assert-Check "Zero-VM Sandbox Spin-Up < 800 ms" ($stealerRep.metrics.spinup_ms -lt 800) "(spinup=$($stealerRep.metrics.spinup_ms) ms)"

Write-Host "`n=== 7. Standalone Single-EXE --cli & --mcp Protocol Verification ===" -ForegroundColor Cyan
$mcpScript = @"
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_static_analyze","arguments":{"target_path":"$($psFile -replace '\\','\\')","recursive":true}}}
"@
$mcpResp = $mcpScript | & $CliPath mcp
$mcpLines = $mcpResp -split "`n" | Where-Object { $_.Trim().Length -gt 0 }
$initObj = $mcpLines[0] | ConvertFrom-Json
$toolsObj = $mcpLines[1] | ConvertFrom-Json
$callObj = $mcpLines[2] | ConvertFrom-Json
Assert-Check "MCP initialize & tools/list (8 tools)" ($initObj.result.serverInfo.name -eq "clader-sandbox" -and $toolsObj.result.tools.Count -eq 8) "(tools=$($toolsObj.result.tools.Count))"
Assert-Check "MCP tools/call sandbox_static_analyze succeeded" ($callObj.result.isError -eq $false)

Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "VERIFICATION SUMMARY: $Passed PASSED, $Failed FAILED" -ForegroundColor $(if ($Failed -eq 0) { "Green" } else { "Red" })
if ($Failed -gt 0) { exit 1 }

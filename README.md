# Clader Sandbox

Ultra-lightweight, zero-VM Windows x64 malware containment and behavioral analysis desktop application, CLI, and MCP automation server delivered as a standalone `CladerSandbox.exe`.

## Architecture

- **Rust Core Workspace (`crates/`)** — `stable` `x86_64-pc-windows-msvc`
  - `clader-common`: Shared telemetry, scan report, MITRE ATT&CK, and verdict schemas.
  - `clader-static`: Streaming `mmap` file/folder/archive walker, SHA-256 deduplication, magic-byte extension-spoof detection, NTFS ADS enumeration, PE/PE32+ entropy/ImpHash/RichHeader/Authenticode parser, YARA-X ruleset scanner, CAPA capability mapper, multi-pass script deobfuscator, and folder entry-point ranker.
  - `clader-isolation`: Win32 Restricted Token (Untrusted IL `S-1-16-0`), Job Object (CPU `<=35%`, RAM/process caps, UI restrictions, `KILL_ON_JOB_CLOSE`), isolated Win32 desktop (`CreateDesktopW`), cohesive CoW folder mount, decoy credential/wallet/clipboard canary generator, local FakeNet sinkhole (HTTP/HTTPS TLS SNI/TCP/SMTP/IRC + PCAP), and atomic 1-click shredder.
  - `clader-telemetry`: Multi-client async Named Pipe telemetry server, live unbacked RWX memory dumper + YARA-X scanner, descendant process tracker, host RAM/battery telemetry, and 0–100 deterministic Threat Scorer + Plain-English Explainer.
  - `clader-engine`: 6-stage detonation orchestrator + JSON / JSONL / SARIF v2.1.0 / Markdown exporters.
  - `clader-cli`: Headless CLI (`scan`, `live`, `inspect`, `rules`) + JSON-RPC 2.0 MCP stdio server (`mcp`).
  - `clader-app`: Standalone Tauri v2 (`CladerSandbox.exe`) combining WebView2 GUI + `--cli` + `--mcp` + embedded `x64`/`x86` monitor DLLs and YARA-X rules.
- **Native Instrumentation DLLs (`native/monitor_dll/`)** — C++20 (`/W4 /WX /permissive-`, compiled for both `x64` and `x86` WoW64)
  - Dual IAT + ntdll inline syscall trampoline hook engine with `LdrRegisterDllNotification` dynamic DLL hooking.
  - CoW filesystem & private ephemeral registry virtualization, raw disk/BYOVD/kernel-driver hard blocking, FakeNet network redirection, AMSI/DPAPI/keylogger/clipboard/screen-capture instrumentation, and anti-evasion (PEB concealment + sleep acceleration).
- **WebGL2 Blackhole UI (`ui/`)** — React + TypeScript + Tailwind CSS + raw WebGL2/GLSL gravitational-lensing blackhole with automatic `0 fps` pause when unfocused/minimized, 1-click Eco Mode 2D Canvas fallback, Simple & Analyst modes, clickable orbiting threat nodes, and ring-buffered live activity feed.

## Build

```powershell
.\build.ps1 -WithTests
```

Outputs standalone binaries to `dist\CladerSandbox.exe` and `dist\clader-cli.exe`.

## Usage

### Desktop GUI
Launch `dist\CladerSandbox.exe` and drag-and-drop any file, multiple files, or an entire folder into the blackhole.

### Headless CLI
```powershell
# Scan any file or folder (exit codes: 0=Clean, 10=Suspicious, 20=Malicious)
.\dist\CladerSandbox.exe --cli scan C:\path\to\folder --recursive --timeout 30 --format json --out report.json

# Stream live JSONL telemetry events
.\dist\CladerSandbox.exe --cli live C:\path\to\sample.exe --format jsonl

# Inspect persisted session artifacts
.\dist\CladerSandbox.exe --cli inspect <session-id> --memory
.\dist\CladerSandbox.exe --cli inspect <session-id> --dropped
.\dist\CladerSandbox.exe --cli inspect <session-id> --pcap

# Validate embedded YARA-X ruleset
.\dist\CladerSandbox.exe --cli rules test
```

### MCP Server (AI Agent Automation)
```powershell
.\dist\CladerSandbox.exe --mcp
```
Exposes `sandbox_detonate`, `sandbox_static_analyze`, `sandbox_get_events`, `sandbox_get_scripts`, `sandbox_get_network`, `sandbox_dump_memory_iocs`, `sandbox_export_report`, and `sandbox_shred_session`.

## Safety & Verification Suite
```powershell
.\tests\run_verification.ps1
```

pub mod mcp;

use anyhow::Result;
use clader_common::{NetworkMode, SandboxConfig, ScanReport, CLI_ASCII_LOGO};
use clader_engine::exporters::{export_json, export_jsonl, export_markdown, export_sarif};
use clader_engine::CladerEngine;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Json,
    Jsonl,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NetModeArg {
    Sinkhole,
    Block,
}

#[derive(Parser, Debug)]
#[command(
    name = "clader",
    version = "1.0.0",
    about = "Clader Sandbox — Zero-VM Windows Malware Containment & Behavioral Analysis"
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Scan and/or detonate any file or entire folder inside Clader Sandbox
    Scan {
        /// File or folder path to analyze
        target: PathBuf,
        /// Walk dropped folders recursively (default: true)
        #[arg(long, default_value_t = true)]
        recursive: bool,
        /// Specific relative entry point inside a dropped folder
        #[arg(long)]
        entrypoint: Option<String>,
        /// Dynamic detonation timeout in seconds
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Skip dynamic execution and perform static + YARA + deobfuscation only
        #[arg(long)]
        static_only: bool,
        /// Network mode: sinkhole (default FakeNet) or block
        #[arg(long, value_enum, default_value_t = NetModeArg::Sinkhole)]
        net: NetModeArg,
        /// Report output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        /// Write output report to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Automatically shred ephemeral sandbox overlay after scan completes
        #[arg(long, default_value_t = false)]
        shred: bool,
    },
    /// Detonate target and stream live JSONL telemetry events to stdout in real time
    Live {
        target: PathBuf,
        #[arg(long)]
        entrypoint: Option<String>,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(long, value_enum, default_value_t = OutputFormat::Jsonl)]
        format: OutputFormat,
    },
    /// Inspect persisted artifacts from a completed sandbox session
    Inspect {
        session_id: String,
        #[arg(long)]
        memory: bool,
        #[arg(long)]
        dropped: bool,
        #[arg(long)]
        pcap: bool,
    },
    /// Validate or update embedded YARA-X detection rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Run built-in MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio
    Mcp,
}

#[derive(Subcommand, Debug)]
pub enum RulesAction {
    /// Compile and validate embedded default YARA-X ruleset
    Test,
    /// Load and validate an external .yar rules file
    Update { path: PathBuf },
}

fn session_store_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("CladerSandbox").join("reports");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn persist_report(report: &ScanReport) {
    let path = session_store_dir().join(format!("{}.json", report.session_id));
    if let Ok(json) = serde_json::to_string_pretty(report) {
        let _ = std::fs::write(path, json);
    }
}

pub fn load_persisted_report(session_id: &str) -> Option<ScanReport> {
    let path = session_store_dir().join(format!("{}.json", session_id));
    let data = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

/// Entrypoint invoked by both `clader-cli.exe` and `CladerSandbox.exe --cli ...`.
/// Returns deterministic process exit code (0=Clean, 10=Suspicious, 20=Malicious, 2=Invalid, 1=Error).
pub async fn run_cli_from_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let parsed = match CliArgs::try_parse_from(args) {
        Ok(p) => p,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };

    let engine = match CladerEngine::new() {
        Ok(e) => Arc::new(e),
        Err(err) => {
            eprintln!("clader: engine initialization failed: {}", err);
            return 1;
        }
    };

    match parsed.command {
        Commands::Mcp => {
            if let Err(err) = mcp::run_mcp_stdio(engine).await {
                eprintln!("clader-mcp error: {}", err);
                return 1;
            }
            0
        }
        Commands::Rules { action } => match action {
            RulesAction::Test => match engine.validate_default_rules() {
                Ok(count) => {
                    eprint!("{}", CLI_ASCII_LOGO);
                    println!(
                        "{}",
                        serde_json::json!({ "status": "ok", "rules_compiled": count, "engine": "yara-x" })
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Rule validation failed: {}", e);
                    1
                }
            },
            RulesAction::Update { path } => match std::fs::read_to_string(&path) {
                Ok(src) => match clader_static::StaticEngine::validate_rules(&src) {
                    Ok(count) => {
                        println!(
                            "{}",
                            serde_json::json!({ "status": "validated", "path": path, "rules_compiled": count })
                        );
                        0
                    }
                    Err(e) => {
                        eprintln!("Invalid YARA rules in {}: {}", path.display(), e);
                        2
                    }
                },
                Err(e) => {
                    eprintln!("Failed to read {}: {}", path.display(), e);
                    2
                }
            },
        },
        Commands::Inspect {
            session_id,
            memory,
            dropped,
            pcap,
        } => {
            let Some(rep) = engine
                .get_session(&session_id)
                .or_else(|| load_persisted_report(&session_id))
            else {
                eprintln!("Session not found: {}", session_id);
                return 2;
            };
            let out = if memory {
                serde_json::to_string_pretty(&rep.memory_findings).unwrap_or_default()
            } else if dropped {
                serde_json::to_string_pretty(&rep.vfs_changes).unwrap_or_default()
            } else if pcap {
                serde_json::to_string_pretty(&serde_json::json!({
                    "session_id": rep.session_id,
                    "pcap_path": rep.pcap_path,
                    "network_count": rep.network.len(),
                    "network": rep.network
                }))
                .unwrap_or_default()
            } else {
                export_json(&rep).unwrap_or_default()
            };
            println!("{}", out);
            rep.verdict.exit_code()
        }
        Commands::Live {
            target,
            entrypoint,
            timeout,
            ..
        } => {
            if !target.exists() {
                eprintln!("Invalid target path: {}", target.display());
                return 2;
            }
            let cfg = SandboxConfig {
                target_path: target.to_string_lossy().to_string(),
                entrypoint,
                timeout_sec: timeout,
                ..SandboxConfig::default()
            };
            match engine
                .detonate(&cfg, |ev| {
                    if let Ok(line) = serde_json::to_string(ev) {
                        println!("{}", line);
                    }
                })
                .await
            {
                Ok(rep) => {
                    persist_report(&rep);
                    println!(
                        "{}",
                        serde_json::json!({
                            "type": "verdict",
                            "session_id": rep.session_id,
                            "verdict": rep.verdict,
                            "score": rep.score,
                            "categories": rep.categories,
                            "plain_english_summary": rep.plain_english_summary
                        })
                    );
                    rep.verdict.exit_code()
                }
                Err(e) => {
                    eprintln!("Detonation error: {}", e);
                    1
                }
            }
        }
        Commands::Scan {
            target,
            recursive,
            entrypoint,
            timeout,
            static_only,
            net,
            format,
            out,
            shred,
        } => {
            if !target.exists() {
                eprintln!("Invalid target path: {}", target.display());
                return 2;
            }
            let cfg = SandboxConfig {
                target_path: target.to_string_lossy().to_string(),
                recursive,
                entrypoint,
                timeout_sec: timeout,
                static_only,
                network_mode: match net {
                    NetModeArg::Sinkhole => NetworkMode::Sinkhole,
                    NetModeArg::Block => NetworkMode::Block,
                },
                ..SandboxConfig::default()
            };

            let report = match engine.detonate(&cfg, |_| {}).await {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Scan failed: {}", e);
                    return 1;
                }
            };
            persist_report(&report);
            if shred {
                let _ = engine.shred_session(&report.session_id);
            }

            let rendered: Result<String> = match format {
                OutputFormat::Json => export_json(&report),
                OutputFormat::Jsonl => export_jsonl(&report),
                OutputFormat::Sarif => export_sarif(&report),
                OutputFormat::Markdown => Ok(export_markdown(&report)),
            };

            match rendered {
                Ok(body) => {
                    if let Some(out_path) = out {
                        if let Err(e) = write_output(&out_path, &body) {
                            eprintln!("Failed to write report to {}: {}", out_path.display(), e);
                            return 1;
                        }
                    } else {
                        println!("{}", body);
                    }
                    report.verdict.exit_code()
                }
                Err(e) => {
                    eprintln!("Failed to format report: {}", e);
                    1
                }
            }
        }
    }
}

fn write_output(path: &Path, content: &str) -> Result<()> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            std::fs::create_dir_all(p)?;
        }
    }
    std::fs::write(path, content)?;
    Ok(())
}

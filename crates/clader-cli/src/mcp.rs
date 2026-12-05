use anyhow::Result;
use clader_common::{SandboxConfig, Severity};
use clader_engine::exporters::{export_json, export_markdown, export_sarif};
use clader_engine::CladerEngine;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{load_persisted_report, persist_report};

pub const MCP_TOOLS_SCHEMA_JSON: &str = include_str!("../../../schemas/mcp-tools.schema.json");

/// Built-in MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.
pub async fn run_mcp_stdio(engine: Arc<CladerEngine>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    while reader.read_line(&mut line).await? > 0 {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            line.clear();
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                write_json_line(&mut stdout, &err).await?;
                line.clear();
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id and require no response
        if id.is_none() && method.starts_with("notifications/") {
            line.clear();
            continue;
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "clader-sandbox",
                        "version": "1.0.0"
                    }
                }
            }),
            "tools/list" => {
                let schema: Value = serde_json::from_str(MCP_TOOLS_SCHEMA_JSON).unwrap_or_else(|_| json!({"tools": []}));
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": schema.get("tools").cloned().unwrap_or_else(|| json!([])) }
                })
            }
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match dispatch_tool(&engine, name, &args).await {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    }),
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("Tool '{}' error: {}", name, err)
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {}", method) }
            }),
        };

        write_json_line(&mut stdout, &resp).await?;
        line.clear();
    }
    Ok(())
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, val: &Value) -> Result<()> {
    let mut s = serde_json::to_string(val)?;
    s.push('\n');
    stdout.write_all(s.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

async fn dispatch_tool(engine: &CladerEngine, name: &str, args: &Value) -> Result<Value> {
    match name {
        "sandbox_detonate" => {
            let target_path = args
                .get("target_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required parameter 'target_path'"))?
                .to_string();
            let entrypoint = args.get("entrypoint").and_then(|v| v.as_str()).map(|s| s.to_string());
            let timeout_sec = args.get("timeout_sec").and_then(|v| v.as_u64()).unwrap_or(30);
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("full");

            let cfg = SandboxConfig {
                target_path,
                entrypoint,
                timeout_sec,
                static_only: mode == "static_only",
                ..SandboxConfig::default()
            };
            let report = engine.detonate(&cfg, |_| {}).await?;
            persist_report(&report);

            let file_highlights: Vec<Value> = report
                .files
                .iter()
                .filter(|f| f.file_score >= 20 || !f.highlights.is_empty())
                .take(25)
                .map(|f| {
                    json!({
                        "relative_path": f.relative_path,
                        "score": f.file_score,
                        "risk_badge": f.risk_badge,
                        "highlights": f.highlights
                    })
                })
                .collect();

            Ok(json!({
                "session_id": report.session_id,
                "verdict": report.verdict,
                "score": report.score,
                "categories": report.categories,
                "plain_english_summary": report.plain_english_summary,
                "total_files_scanned": report.total_files_scanned,
                "malicious_file_count": report.malicious_file_count,
                "file_highlights": file_highlights,
                "mitre_techniques": report.mitre_techniques,
                "top_iocs": report.iocs,
                "metrics": report.metrics
            }))
        }
        "sandbox_static_analyze" => {
            let target_path = args
                .get("target_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required parameter 'target_path'"))?
                .to_string();
            let recursive = args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(true);
            let cfg = SandboxConfig {
                target_path,
                recursive,
                static_only: true,
                ..SandboxConfig::default()
            };
            let report = engine.analyze_static(&cfg)?;
            persist_report(&report);
            Ok(serde_json::to_value(report)?)
        }
        "sandbox_get_events" => {
            let sid = require_session_id(args)?;
            let rep = find_report(engine, &sid)?;
            let cat_filter = args.get("category").and_then(|v| v.as_str()).map(|s| s.to_ascii_uppercase());
            let min_sev = parse_severity(args.get("min_severity").and_then(|v| v.as_str()));
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;

            let filtered: Vec<_> = rep
                .events
                .into_iter()
                .filter(|ev| {
                    let cat_ok = cat_filter.as_ref().map_or(true, |c| format!("{:?}", ev.category).to_ascii_uppercase() == *c);
                    let sev_ok = min_sev.map_or(true, |ms| ev.severity >= ms);
                    cat_ok && sev_ok
                })
                .take(limit)
                .collect();
            Ok(json!({ "session_id": sid, "count": filtered.len(), "events": filtered }))
        }
        "sandbox_get_scripts" => {
            let sid = require_session_id(args)?;
            let rep = find_report(engine, &sid)?;
            Ok(json!({ "session_id": sid, "scripts": rep.scripts }))
        }
        "sandbox_get_network" => {
            let sid = require_session_id(args)?;
            let rep = find_report(engine, &sid)?;
            Ok(json!({
                "session_id": sid,
                "pcap_path": rep.pcap_path,
                "network": rep.network,
                "domains": rep.iocs.domains,
                "webhooks": rep.iocs.webhooks
            }))
        }
        "sandbox_dump_memory_iocs" => {
            let sid = require_session_id(args)?;
            let rep = find_report(engine, &sid)?;
            Ok(json!({ "session_id": sid, "memory_findings": rep.memory_findings }))
        }
        "sandbox_export_report" => {
            let sid = require_session_id(args)?;
            let rep = find_report(engine, &sid)?;
            let fmt = args.get("format").and_then(|v| v.as_str()).unwrap_or("json");
            let content = match fmt {
                "markdown" => export_markdown(&rep),
                "sarif" => export_sarif(&rep)?,
                _ => export_json(&rep)?,
            };
            Ok(json!({ "session_id": sid, "format": fmt, "content": content }))
        }
        "sandbox_shred_session" => {
            let sid = require_session_id(args)?;
            let ok = engine.shred_session(&sid)?;
            Ok(json!({ "session_id": sid, "shredded": ok }))
        }
        _ => anyhow::bail!("Unknown MCP tool '{}'", name),
    }
}

fn require_session_id(args: &Value) -> Result<String> {
    args.get("session_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("missing required parameter 'session_id'"))
}

fn find_report(engine: &CladerEngine, sid: &str) -> Result<clader_common::ScanReport> {
    engine
        .get_session(sid)
        .or_else(|| load_persisted_report(sid))
        .ok_or_else(|| anyhow::anyhow!("session '{}' not found", sid))
}

fn parse_severity(s: Option<&str>) -> Option<Severity> {
    match s?.to_ascii_uppercase().as_str() {
        "INFO" => Some(Severity::Info),
        "LOW" => Some(Severity::Low),
        "MEDIUM" => Some(Severity::Medium),
        "HIGH" => Some(Severity::High),
        "CRITICAL" => Some(Severity::Critical),
        _ => None,
    }
}

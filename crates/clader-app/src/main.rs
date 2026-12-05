// Only hide console window in pure GUI launch; CLI/MCP attach to parent console cleanly.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clader_common::{NetworkMode, ResourceMetrics, SandboxConfig, ScanReport, TelemetryEvent};
use clader_engine::exporters::{export_json, export_markdown, export_sarif};
use clader_engine::CladerEngine;
use clader_telemetry::proc_watch::query_host_metrics;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

struct AppState {
    engine: Arc<CladerEngine>,
}

#[derive(Debug, Deserialize)]
struct DetonateRequest {
    target_path: String,
    additional_paths: Option<Vec<String>>,
    entrypoint: Option<String>,
    static_only: Option<bool>,
    timeout_sec: Option<u64>,
    network_mode: Option<String>,
    eco_mode: Option<bool>,
}

#[tauri::command]
async fn detonate_target(
    app: AppHandle,
    state: State<'_, AppState>,
    req: DetonateRequest,
) -> Result<ScanReport, String> {
    let cfg = SandboxConfig {
        target_path: req.target_path,
        additional_paths: req.additional_paths.unwrap_or_default(),
        entrypoint: req.entrypoint,
        static_only: req.static_only.unwrap_or(false),
        timeout_sec: req.timeout_sec.unwrap_or(20),
        network_mode: if req.network_mode.as_deref() == Some("block") {
            NetworkMode::Block
        } else {
            NetworkMode::Sinkhole
        },
        eco_mode: req.eco_mode.unwrap_or(false),
        ..SandboxConfig::default()
    };

    // Ring-buffered IPC batching (40ms ticks) so 1,000+ events/sec never stalls WebView2
    let batch: Arc<Mutex<Vec<TelemetryEvent>>> = Arc::new(Mutex::new(Vec::with_capacity(64)));
    let batch_flusher = Arc::clone(&batch);
    let app_flusher = app.clone();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let flush_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(40));
        loop {
            tokio::select! {
                _ = &mut stop_rx => {
                    let drained: Vec<TelemetryEvent> = batch_flusher
                        .lock()
                        .map(|mut b| std::mem::take(&mut *b))
                        .unwrap_or_default();
                    if !drained.is_empty() {
                        let _ = app_flusher.emit("clader://telemetry-batch", drained);
                    }
                    break;
                }
                _ = interval.tick() => {
                    let drained: Vec<TelemetryEvent> = batch_flusher
                        .lock()
                        .map(|mut b| std::mem::take(&mut *b))
                        .unwrap_or_default();
                    if !drained.is_empty() {
                        let _ = app_flusher.emit("clader://telemetry-batch", drained);
                    }
                }
            }
        }
    });

    let batch_cb = Arc::clone(&batch);
    let result = state
        .engine
        .detonate(&cfg, move |ev| {
            if let Ok(mut b) = batch_cb.lock() {
                if b.len() < 4096 {
                    b.push(ev.clone());
                }
            }
        })
        .await;

    let _ = stop_tx.send(());
    let _ = flush_task.await;

    match result {
        Ok(report) => {
            clader_cli::persist_report(&report);
            let _ = app.emit("clader://scan-complete", &report);
            Ok(report)
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn shred_session(state: State<'_, AppState>, session_id: String) -> Result<bool, String> {
    state
        .engine
        .shred_session(&session_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_session_report(
    state: State<'_, AppState>,
    session_id: String,
    format: String,
    dest_path: String,
) -> Result<String, String> {
    let rep = state
        .engine
        .get_session(&session_id)
        .or_else(|| clader_cli::load_persisted_report(&session_id))
        .ok_or_else(|| format!("Session {} not found", session_id))?;

    let content = match format.as_str() {
        "markdown" => export_markdown(&rep),
        "sarif" => export_sarif(&rep).map_err(|e| e.to_string())?,
        _ => export_json(&rep).map_err(|e| e.to_string())?,
    };
    std::fs::write(&dest_path, content).map_err(|e| e.to_string())?;
    Ok(dest_path)
}

#[tauri::command]
fn get_host_metrics(eco_mode: bool) -> ResourceMetrics {
    query_host_metrics(0, 0, 0, eco_mode)
}

#[tauri::command]
fn inspect_drop_paths(paths: Vec<String>) -> serde_json::Value {
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut is_folder = false;
    for p in &paths {
        let path = std::path::Path::new(p);
        if path.is_dir() {
            is_folder = true;
            for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
                if let Ok(m) = entry.metadata() {
                    file_count += 1;
                    total_bytes += m.len();
                }
            }
        } else if let Ok(m) = std::fs::metadata(path) {
            file_count += 1;
            total_bytes += m.len();
        }
    }
    serde_json::json!({
        "is_folder": is_folder,
        "file_count": file_count,
        "total_bytes": total_bytes
    })
}

fn attach_parent_console_if_needed() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();

    // Standalone single-EXE dispatch: `--cli ...` or `--mcp` run headlessly without booting WebView2
    if raw_args.len() >= 2 && (raw_args[1] == "--cli" || raw_args[1] == "--mcp") {
        attach_parent_console_if_needed();
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let exit_code = if raw_args[1] == "--mcp" {
            rt.block_on(clader_cli::run_cli_from_args(["clader", "mcp"]))
        } else {
            let mut forwarded = vec!["clader".to_string()];
            forwarded.extend_from_slice(&raw_args[2..]);
            rt.block_on(clader_cli::run_cli_from_args(forwarded))
        };
        std::process::exit(exit_code);
    }

    let engine = Arc::new(CladerEngine::new().expect("CladerEngine init failed"));

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState { engine })
        .invoke_handler(tauri::generate_handler![
            detonate_target,
            shred_session,
            export_session_report,
            get_host_metrics,
            inspect_drop_paths
        ])
        .run(tauri::generate_context!())
        .expect("error while running Clader Sandbox");
}

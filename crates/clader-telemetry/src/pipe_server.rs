use anyhow::Result;
use clader_common::{EventCategory, Severity, TelemetryEvent};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{mpsc, watch};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

fn create_low_il_pipe(pipe_name: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    // Allow Low & Untrusted Integrity sandboxed processes to write telemetry lines to the pipe
    let sddl: Vec<u16> = "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0;
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first)
            .in_buffer_size(65536)
            .out_buffer_size(4096);
        let res = if ok && !sd.is_null() {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut _)
        } else {
            opts.create(pipe_name)
        };
        if ok && !sd.is_null() {
            LocalFree(sd as *mut _);
        }
        res
    }
}

pub struct TelemetryPipeServer {
    pub pipe_name: String,
    shutdown_tx: watch::Sender<bool>,
}

impl TelemetryPipeServer {
    pub fn start(
        session_id: String,
        event_tx: mpsc::UnboundedSender<TelemetryEvent>,
        id_counter: Arc<AtomicU64>,
    ) -> Result<Self> {
        let pipe_name = format!(r"\\.\pipe\clader_telemetry_{}", session_id);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pipe_clone = pipe_name.clone();

        // Create initial pipe instance synchronously with Low-IL SACL BEFORE target launches!
        let first_server = create_low_il_pipe(&pipe_name, true)?;

        tokio::spawn(async move {
            let mut current_server = first_server;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    res = current_server.connect() => {
                        if res.is_err() {
                            break;
                        }
                        let connected = current_server;
                        // Immediately prepare next instance for child processes
                        match create_low_il_pipe(&pipe_clone, false) {
                            Ok(next) => current_server = next,
                            Err(_) => {
                                spawn_reader(connected, session_id.clone(), event_tx.clone(), Arc::clone(&id_counter));
                                break;
                            }
                        }
                        spawn_reader(connected, session_id.clone(), event_tx.clone(), Arc::clone(&id_counter));
                    }
                }
            }
        });

        Ok(Self {
            pipe_name,
            shutdown_tx,
        })
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for TelemetryPipeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_reader(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    session_id: String,
    event_tx: mpsc::UnboundedSender<TelemetryEvent>,
    id_counter: Arc<AtomicU64>,
) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if let Some(ev) = parse_monitor_jsonl(&line, &session_id, &id_counter) {
                let _ = event_tx.send(ev);
            }
            line.clear();
        }
    });
}

fn parse_monitor_jsonl(
    line: &str,
    session_id: &str,
    id_counter: &AtomicU64,
) -> Option<TelemetryEvent> {
    let val: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    let obj = val.as_object()?;

    let ts = obj.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
    let pid = obj.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let ppid = obj.get("ppid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let proc_name = obj
        .get("proc")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let api = obj
        .get("api")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let summary = obj
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mitre_id = obj
        .get("mitre")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let blocked = obj.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false);

    let category = match obj.get("cat").and_then(|v| v.as_str()).unwrap_or("SYSTEM") {
        "PROCESS" => EventCategory::Process,
        "FILE" => EventCategory::File,
        "REGISTRY" => EventCategory::Registry,
        "NETWORK" => EventCategory::Network,
        "POWERSHELL" => EventCategory::Powershell,
        "MEMORY" => EventCategory::Memory,
        "CANARY" => EventCategory::Canary,
        "INJECTION" => EventCategory::Injection,
        "ROOTKIT" => EventCategory::Rootkit,
        "SURVEILLANCE" => EventCategory::Surveillance,
        "STATIC" => EventCategory::Static,
        _ => EventCategory::System,
    };

    let severity = match obj.get("sev").and_then(|v| v.as_str()).unwrap_or("INFO") {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Info,
    };

    let mut details = BTreeMap::new();
    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "ts" | "pid" | "ppid" | "proc" | "cat" | "sev" | "api" | "summary" | "mitre" | "blocked"
        ) {
            details.insert(k.clone(), v.clone());
        }
    }

    Some(TelemetryEvent {
        id: id_counter.fetch_add(1, Ordering::Relaxed),
        session_id: session_id.to_string(),
        timestamp_ms: ts,
        pid,
        ppid,
        process_name: proc_name,
        category,
        severity,
        api,
        summary,
        mitre_id,
        relative_file: None,
        blocked,
        details,
    })
}

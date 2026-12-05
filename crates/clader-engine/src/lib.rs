pub mod exporters;

use anyhow::{bail, Result};
use chrono::Utc;
use uuid::Uuid;
use clader_common::{
    DeobfuscatedScript, EventCategory, MemoryFinding, NetworkActivity, ProcessNode,
    RegistryChange, SandboxConfig, ScanReport, Severity, TargetKind, TelemetryEvent, VfsChange,
    SCHEMA_VERSION,
};
use clader_isolation::desktop::IsolatedDesktop;
use clader_isolation::fakenet::FakeNetHandle;
use clader_isolation::job::SandboxJob;
use clader_isolation::launcher::launch_contained;
use clader_isolation::vfs::SessionOverlay;
use clader_static::deobfuscator::deobfuscate_script;
use clader_static::StaticEngine;
use clader_telemetry::memory_forensics::scan_process_memory;
use clader_telemetry::pipe_server::TelemetryPipeServer;
use clader_telemetry::proc_watch::{query_host_metrics, snapshot_descendants};
use clader_telemetry::scorer::compute_verdict;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct CladerEngine {
    static_engine: Arc<StaticEngine>,
    sessions: Arc<Mutex<HashMap<String, ScanReport>>>,
    overlays: Arc<Mutex<HashMap<String, PathBuf>>>,
}

impl CladerEngine {
    pub fn new() -> Result<Self> {
        let static_engine = Arc::new(StaticEngine::new(None)?);
        Ok(Self {
            static_engine,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            overlays: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn validate_default_rules(&self) -> Result<usize> {
        StaticEngine::validate_rules(clader_static::DEFAULT_YARA_RULES)
    }

    pub fn get_session(&self, session_id: &str) -> Option<ScanReport> {
        self.sessions.lock().ok()?.get(session_id).cloned()
    }

    pub fn list_sessions(&self) -> Vec<ScanReport> {
        self.sessions
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn shred_session(&self, session_id: &str) -> Result<bool> {
        let overlay_path = self.overlays.lock().ok().and_then(|mut m| m.remove(session_id));
        if let Some(root) = overlay_path {
            if root.exists() {
                let _ = std::fs::remove_dir_all(&root);
            }
        }
        // Also ensure ephemeral HKCU registry tree is wiped
        let reg_path = format!("Software\\CladerSandbox\\Sessions\\{}", session_id);
        let wide: Vec<u16> = reg_path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = windows_sys::Win32::System::Registry::RegDeleteTreeW(
                windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
                wide.as_ptr(),
            );
        }
        if let Ok(mut map) = self.sessions.lock() {
            if let Some(rep) = map.get_mut(session_id) {
                rep.shredded = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Runs instant static analysis across any single file, multi-file list, or entire folder.
    pub fn analyze_static(&self, config: &SandboxConfig) -> Result<ScanReport> {
        let started_at = Utc::now();
        let t0 = std::time::Instant::now();
        let session_id = Uuid::new_v4().to_string();
        let target = Path::new(&config.target_path);
        if !target.exists() {
            bail!("Target path does not exist: {}", config.target_path);
        }

        let target_kind = if target.is_dir() {
            TargetKind::Folder
        } else if !config.additional_paths.is_empty() {
            TargetKind::Multi
        } else {
            TargetKind::File
        };
        let extras: Vec<PathBuf> = config.additional_paths.iter().map(PathBuf::from).collect();
        let files = self.static_engine.analyze_target(target, &extras, config)?;

        let mut scripts = Vec::new();
        let mut events = Vec::new();
        let mut next_id = 1u64;

        for f in &files {
            scripts.extend(f.scripts.clone());
            for hit in &f.yara_hits {
                events.push(TelemetryEvent {
                    id: next_id,
                    session_id: session_id.clone(),
                    timestamp_ms: t0.elapsed().as_millis() as u64,
                    pid: 0,
                    ppid: 0,
                    process_name: "static-yara".to_string(),
                    category: EventCategory::Static,
                    severity: hit.severity,
                    api: format!("YARA::{}", hit.rule),
                    summary: format!("{} -> {}", f.relative_path, hit.description),
                    mitre_id: hit.mitre_id.clone(),
                    relative_file: Some(f.relative_path.clone()),
                    blocked: false,
                    details: BTreeMap::new(),
                });
                next_id += 1;
            }
        }

        let verdict_out = compute_verdict(target_kind, &files, &events, &scripts, &[], &[], &[], &[]);
        let duration_ms = t0.elapsed().as_millis() as u64;
        let metrics = query_host_metrics(0, events.len() as u64, duration_ms, config.eco_mode);

        let report = ScanReport {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: session_id.clone(),
            target_path: config.target_path.clone(),
            target_kind,
            entrypoint: config.entrypoint.clone(),
            started_at,
            duration_ms,
            verdict: verdict_out.verdict,
            score: verdict_out.score,
            categories: verdict_out.categories,
            plain_english_summary: verdict_out.plain_english_summary,
            total_files_scanned: files.len(),
            malicious_file_count: verdict_out.malicious_file_count,
            files,
            processes: Vec::new(),
            scripts,
            network: Vec::new(),
            vfs_changes: Vec::new(),
            registry_changes: Vec::new(),
            memory_findings: Vec::new(),
            events,
            mitre_techniques: verdict_out.mitre_techniques,
            iocs: verdict_out.iocs,
            metrics,
            pcap_path: None,
            overlay_dir: None,
            shredded: true,
        };

        if let Ok(mut map) = self.sessions.lock() {
            map.insert(session_id, report.clone());
        }
        Ok(report)
    }

    /// Executes full 6-stage zero-VM detonation with live streaming telemetry callback.
    pub async fn detonate<F>(
        &self,
        config: &SandboxConfig,
        on_event: F,
    ) -> Result<ScanReport>
    where
        F: Fn(&TelemetryEvent) + Send + Sync + 'static,
    {
        if config.static_only {
            let rep = self.analyze_static(config)?;
            for ev in &rep.events {
                on_event(ev);
            }
            return Ok(rep);
        }

        let started_at = Utc::now();
        let t0 = std::time::Instant::now();
        let session_id = Uuid::new_v4().to_string();
        let target = Path::new(&config.target_path);
        if !target.exists() {
            bail!("Target path does not exist: {}", config.target_path);
        }

        let target_kind = if target.is_dir() {
            TargetKind::Folder
        } else if !config.additional_paths.is_empty() {
            TargetKind::Multi
        } else {
            TargetKind::File
        };
        let extras: Vec<PathBuf> = config.additional_paths.iter().map(PathBuf::from).collect();

        // Stage 1: Static & Multi-Format Pre-Execution Analysis
        let files = self.static_engine.analyze_target(target, &extras, config)?;
        let id_counter = Arc::new(AtomicU64::new(1));
        let mut events: Vec<TelemetryEvent> = Vec::new();
        let mut scripts: Vec<DeobfuscatedScript> = Vec::new();

        for f in &files {
            scripts.extend(f.scripts.clone());
            for hit in &f.yara_hits {
                let ev = TelemetryEvent {
                    id: id_counter.fetch_add(1, Ordering::Relaxed),
                    session_id: session_id.clone(),
                    timestamp_ms: t0.elapsed().as_millis() as u64,
                    pid: 0,
                    ppid: 0,
                    process_name: "static-yara".to_string(),
                    category: EventCategory::Static,
                    severity: hit.severity,
                    api: format!("YARA::{}", hit.rule),
                    summary: format!("{} -> {}", f.relative_path, hit.description),
                    mitre_id: hit.mitre_id.clone(),
                    relative_file: Some(f.relative_path.clone()),
                    blocked: false,
                    details: BTreeMap::new(),
                };
                on_event(&ev);
                events.push(ev);
            }
        }

        // Resolve executable entry point (single file or best ranked entry inside dropped folder)
        let chosen_rel = if let Some(ref explicit) = config.entrypoint {
            Some(explicit.replace('\\', "/"))
        } else {
            files
                .iter()
                .filter(|f| f.is_entrypoint_candidate)
                .max_by_key(|f| f.entrypoint_rank)
                .map(|f| f.relative_path.clone())
        };

        // Stage 2-3: Zero-VM Isolation Chamber Spin-Up (< 800ms)
        let spinup_t0 = std::time::Instant::now();
        let mut overlay = SessionOverlay::create(&session_id, config.enable_canaries)?;
        let mounted_root = overlay.mount_target(target, &extras, 256 * 1024 * 1024)?;

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<TelemetryEvent>();
        let pipe_server = TelemetryPipeServer::start(
            session_id.clone(),
            ev_tx.clone(),
            Arc::clone(&id_counter),
        )?;
        let fakenet = FakeNetHandle::start(
            session_id.clone(),
            overlay.pcap_path.clone(),
            config.network_mode,
            ev_tx.clone(),
        )
        .await?;

        let job = SandboxJob::create(
            config.max_cpu_percent,
            config.max_memory_mb,
            config.max_processes,
        )?;
        let desktop = if config.enable_hidden_desktop {
            IsolatedDesktop::create(&session_id).ok()
        } else {
            None
        };

        let mut processes: Vec<ProcessNode> = Vec::new();
        let mut memory_findings: Vec<MemoryFinding> = Vec::new();
        let mut vfs_changes: Vec<VfsChange> = Vec::new();
        let mut reg_changes: Vec<RegistryChange> = Vec::new();
        let mut spinup_ms = spinup_t0.elapsed().as_millis() as u64;

        // Determine mounted executable path + working directory
        let exec_pair: Option<(PathBuf, PathBuf)> = if target.is_dir() {
            chosen_rel.as_ref().map(|rel| {
                let p = mounted_root.join(rel.replace('/', "\\"));
                let wd = p.parent().unwrap_or(&mounted_root).to_path_buf();
                (p, wd)
            })
        } else {
            let wd = mounted_root.parent().unwrap_or(&overlay.work_dir).to_path_buf();
            Some((mounted_root.clone(), wd))
        };

        if let Some((exec_path, work_dir)) = exec_pair {
            if exec_path.exists() {
                match launch_contained(
                    &exec_path,
                    &work_dir,
                    &overlay,
                    &job,
                    desktop.as_ref(),
                    &pipe_server.pipe_name,
                    fakenet.listen_port,
                    config,
                ) {
                    Ok(proc_handle) => {
                        spinup_ms = spinup_t0.elapsed().as_millis() as u64;
                        let root_pid = proc_handle.pid;
                        let img = exec_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "target".to_string());

                        processes.push(ProcessNode {
                            pid: root_pid,
                            ppid: std::process::id(),
                            image_name: img.clone(),
                            command_line: proc_handle.command_line.clone(),
                            integrity_level: proc_handle.integrity_level.clone(),
                            started_ms: t0.elapsed().as_millis() as u64,
                            exited_ms: None,
                            exit_code: None,
                            flags: if proc_handle.injected {
                                vec!["MONITOR_INJECTED".to_string()]
                            } else {
                                vec!["JOB_CONTAINED".to_string()]
                            },
                        });

                        let start_ev = TelemetryEvent {
                            id: id_counter.fetch_add(1, Ordering::Relaxed),
                            session_id: session_id.clone(),
                            timestamp_ms: t0.elapsed().as_millis() as u64,
                            pid: root_pid,
                            ppid: std::process::id(),
                            process_name: img.clone(),
                            category: EventCategory::Process,
                            severity: Severity::Info,
                            api: "LaunchContained".to_string(),
                            summary: format!(
                                "Detonated '{}' inside sandbox (PID {}, {}, spin-up {}ms)",
                                chosen_rel.as_deref().unwrap_or(&img),
                                root_pid,
                                proc_handle.integrity_level,
                                spinup_ms
                            ),
                            mitre_id: None,
                            relative_file: chosen_rel.clone(),
                            blocked: false,
                            details: BTreeMap::new(),
                        };
                        on_event(&start_ev);
                        events.push(start_ev);

                        // Stage 4-5: Live telemetry collection loop with 40ms ring-buffered ticks
                        let deadline = std::time::Instant::now()
                            + std::time::Duration::from_secs(config.timeout_sec.clamp(2, 180));
                        let mut mem_scanned_rwx = false;

                        loop {
                            // Drain all currently queued events (40ms batch window)
                            while let Ok(mut ev) = ev_rx.try_recv() {
                                if ev.id == 0 {
                                    ev.id = id_counter.fetch_add(1, Ordering::Relaxed);
                                }
                                if ev.relative_file.is_none() {
                                    ev.relative_file = chosen_rel.clone();
                                }
                                // Trigger live memory forensics on RWX allocation / VirtualProtect
                                if ev.category == EventCategory::Memory
                                    && !mem_scanned_rwx
                                    && ev.pid != 0
                                {
                                    mem_scanned_rwx = true;
                                    let mfs = scan_process_memory(
                                        ev.pid,
                                        &ev.process_name,
                                        "RWX_TRANSITION",
                                        ev.timestamp_ms,
                                        &overlay.dump_dir,
                                        &self.static_engine,
                                    );
                                    memory_findings.extend(mfs);
                                }
                                ingest_event_into_collections(
                                    &ev,
                                    &mut scripts,
                                    &mut vfs_changes,
                                    &mut reg_changes,
                                    &mut processes,
                                );
                                on_event(&ev);
                                events.push(ev);
                            }

                            // Discover spawned child processes
                            for child in snapshot_descendants(root_pid) {
                                if !processes.iter().any(|p| p.pid == child.pid) {
                                    processes.push(ProcessNode {
                                        pid: child.pid,
                                        ppid: child.ppid,
                                        image_name: child.image_name.clone(),
                                        command_line: child.image_name.clone(),
                                        integrity_level: "Inherited-Sandbox".to_string(),
                                        started_ms: t0.elapsed().as_millis() as u64,
                                        exited_ms: None,
                                        exit_code: None,
                                        flags: vec!["CHILD_PROCESS".to_string()],
                                    });
                                }
                            }

                            if proc_handle.wait_timeout_ms(40) || std::time::Instant::now() >= deadline {
                                // Final pre-exit live memory snapshot if still alive
                                if !mem_scanned_rwx {
                                    let mfs = scan_process_memory(
                                        root_pid,
                                        &img,
                                        "PRE_EXIT_SNAPSHOT",
                                        t0.elapsed().as_millis() as u64,
                                        &overlay.dump_dir,
                                        &self.static_engine,
                                    );
                                    memory_findings.extend(mfs);
                                }
                                if let Some(p0) = processes.first_mut() {
                                    p0.exited_ms = Some(t0.elapsed().as_millis() as u64);
                                    p0.exit_code = proc_handle.exit_code();
                                }
                                break;
                            }
                        }

                        // Atomic teardown of entire process tree via Job Object
                        job.terminate_all();
                        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                        while let Ok(mut ev) = ev_rx.try_recv() {
                            if ev.id == 0 {
                                ev.id = id_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            ingest_event_into_collections(
                                &ev,
                                &mut scripts,
                                &mut vfs_changes,
                                &mut reg_changes,
                                &mut processes,
                            );
                            on_event(&ev);
                            events.push(ev);
                        }
                    }
                    Err(err) => {
                        let err_ev = TelemetryEvent {
                            id: id_counter.fetch_add(1, Ordering::Relaxed),
                            session_id: session_id.clone(),
                            timestamp_ms: t0.elapsed().as_millis() as u64,
                            pid: 0,
                            ppid: 0,
                            process_name: "sandbox".to_string(),
                            category: EventCategory::System,
                            severity: Severity::Low,
                            api: "LaunchContained".to_string(),
                            summary: format!("Static-only fallback (target not directly executable): {}", err),
                            mitre_id: None,
                            relative_file: chosen_rel.clone(),
                            blocked: false,
                            details: BTreeMap::new(),
                        };
                        on_event(&err_ev);
                        events.push(err_ev);
                    }
                }
            }
        }

        // Collect all files dropped into CoW VFS overlay & FakeNet traffic
        let overlay_drops = overlay.collect_overlay_drops();
        vfs_changes.extend(overlay_drops);
        let mut network: Vec<NetworkActivity> = fakenet.snapshot_activities();
        // Also collect DNS/socket telemetry events into network list
        for ev in &events {
            if ev.category == EventCategory::Network && ev.process_name != "fakenet" {
                network.push(NetworkActivity {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    process_name: ev.process_name.clone(),
                    protocol: ev
                        .details
                        .get("proto")
                        .and_then(|v| v.as_str())
                        .unwrap_or("TCP")
                        .to_string(),
                    domain: ev.details.get("domain").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    dst_ip: ev
                        .details
                        .get("dst_ip")
                        .and_then(|v| v.as_str())
                        .unwrap_or("127.0.0.1")
                        .to_string(),
                    dst_port: ev.details.get("dst_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                    method: None,
                    uri: None,
                    tls_sni: None,
                    ja3_hint: None,
                    payload_preview: Some(ev.summary.clone()),
                    exfil_tag: ev
                        .details
                        .get("exfil_tag")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string()),
                    sinkholed: true,
                });
            }
        }

        fakenet.stop();
        pipe_server.stop();

        // Stage 6: Deterministic Scoring, Verdict & Plain-English Explainer
        let verdict_out = compute_verdict(
            target_kind,
            &files,
            &events,
            &scripts,
            &network,
            &vfs_changes,
            &reg_changes,
            &memory_findings,
        );

        let duration_ms = t0.elapsed().as_millis() as u64;
        let metrics = query_host_metrics(spinup_ms, events.len() as u64, duration_ms, config.eco_mode);

        let pcap_path = if overlay.pcap_path.exists() {
            Some(overlay.pcap_path.to_string_lossy().to_string())
        } else {
            None
        };
        let overlay_dir_str = overlay.root_dir.to_string_lossy().to_string();

        if let Ok(mut ov) = self.overlays.lock() {
            ov.insert(session_id.clone(), overlay.root_dir.clone());
        }

        let report = ScanReport {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: session_id.clone(),
            target_path: config.target_path.clone(),
            target_kind,
            entrypoint: chosen_rel,
            started_at,
            duration_ms,
            verdict: verdict_out.verdict,
            score: verdict_out.score,
            categories: verdict_out.categories,
            plain_english_summary: verdict_out.plain_english_summary,
            total_files_scanned: files.len(),
            malicious_file_count: verdict_out.malicious_file_count,
            files,
            processes,
            scripts,
            network,
            vfs_changes,
            registry_changes: reg_changes,
            memory_findings,
            events,
            mitre_techniques: verdict_out.mitre_techniques,
            iocs: verdict_out.iocs,
            metrics,
            pcap_path,
            overlay_dir: Some(overlay_dir_str),
            shredded: false,
        };

        if let Ok(mut map) = self.sessions.lock() {
            map.insert(session_id, report.clone());
        }

        Ok(report)
    }
}

fn ingest_event_into_collections(
    ev: &TelemetryEvent,
    scripts: &mut Vec<DeobfuscatedScript>,
    vfs_changes: &mut Vec<VfsChange>,
    reg_changes: &mut Vec<RegistryChange>,
    processes: &mut Vec<ProcessNode>,
) {
    match ev.category {
        EventCategory::Powershell => {
            let text = ev
                .details
                .get("script_text")
                .or_else(|| ev.details.get("cmdline"))
                .and_then(|v| v.as_str())
                .unwrap_or(&ev.summary);
            scripts.push(deobfuscate_script(text, "runtime-powershell", ev.relative_file.clone(), Some(ev.pid)));
        }
        EventCategory::File | EventCategory::Canary => {
            if let Some(vp) = ev.details.get("virtual_path").and_then(|v| v.as_str()) {
                vfs_changes.push(VfsChange {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    operation: ev
                        .details
                        .get("op")
                        .and_then(|v| v.as_str())
                        .unwrap_or("ACCESS")
                        .to_string(),
                    virtual_path: vp.to_string(),
                    overlay_path: ev
                        .details
                        .get("overlay_path")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    sha256: None,
                    size_bytes: None,
                    blocked: ev.blocked,
                    is_canary: ev.category == EventCategory::Canary,
                });
            }
        }
        EventCategory::Registry => {
            reg_changes.push(RegistryChange {
                timestamp_ms: ev.timestamp_ms,
                pid: ev.pid,
                operation: ev
                    .details
                    .get("op")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&ev.api)
                    .to_string(),
                key_path: ev
                    .details
                    .get("key_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&ev.summary)
                    .to_string(),
                value_name: ev.details.get("value_name").and_then(|v| v.as_str()).map(|s| s.to_string()),
                value_preview: ev.details.get("value_preview").and_then(|v| v.as_str()).map(|s| s.to_string()),
                persistence_tag: ev
                    .details
                    .get("persistence_tag")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
            });
        }
        EventCategory::Process => {
            if let Some(child_pid) = ev.details.get("child_pid").and_then(|v| v.as_u64()) {
                if child_pid > 0 && !processes.iter().any(|p| p.pid == child_pid as u32) {
                    let cmd = ev
                        .details
                        .get("cmdline")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    processes.push(ProcessNode {
                        pid: child_pid as u32,
                        ppid: ev.pid,
                        image_name: cmd.split_whitespace().next().unwrap_or("child").to_string(),
                        command_line: cmd,
                        integrity_level: "Sandbox-Child".to_string(),
                        started_ms: ev.timestamp_ms,
                        exited_ms: None,
                        exit_code: None,
                        flags: vec!["SPAWNED".to_string()],
                    });
                }
            }
        }
        EventCategory::Injection => {
            if let Some(target_pid) = ev.details.get("target_pid").and_then(|v| v.as_u64()) {
                if let Some(p) = processes.iter_mut().find(|p| p.pid == target_pid as u32) {
                    if !p.flags.iter().any(|f| f == "HOLLOWED/INJECTED") {
                        p.flags.push("HOLLOWED/INJECTED".to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

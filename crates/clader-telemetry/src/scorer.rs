use clader_common::{
    mitre_lookup, DeobfuscatedScript, EventCategory, ExtractedIocs, FileAnalysis, MemoryFinding,
    MitreTechnique, NetworkActivity, RegistryChange, Severity, TargetKind, TelemetryEvent,
    Verdict, VfsChange,
};
use std::collections::{BTreeMap, BTreeSet};

pub struct VerdictOutput {
    pub score: u32,
    pub verdict: Verdict,
    pub categories: Vec<String>,
    pub plain_english_summary: String,
    pub malicious_file_count: usize,
    pub mitre_techniques: Vec<MitreTechnique>,
    pub iocs: ExtractedIocs,
}

/// Deterministic 0-100 scoring, MITRE ATT&CK rollup, IOC aggregation, and plain-English explainer.
pub fn compute_verdict(
    target_kind: TargetKind,
    files: &[FileAnalysis],
    events: &[TelemetryEvent],
    scripts: &[DeobfuscatedScript],
    network: &[NetworkActivity],
    vfs_changes: &[VfsChange],
    reg_changes: &[RegistryChange],
    memory_findings: &[MemoryFinding],
) -> VerdictOutput {
    let mut score: u32 = 0;
    let mut cat_set: BTreeSet<String> = BTreeSet::new();
    let mut mitre_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut iocs = ExtractedIocs::default();
    let mut reasons: Vec<String> = Vec::new();

    // 1. Static signals across all files
    let mut max_file_score = 0u32;
    let mut malicious_files: Vec<&FileAnalysis> = Vec::new();
    for f in files {
        if !f.sha256.is_empty() && iocs.sha256_hashes.len() < 64 {
            iocs.sha256_hashes.push(f.sha256.clone());
        }
        if f.file_score > max_file_score {
            max_file_score = f.file_score;
        }
        if f.file_score >= 50 {
            malicious_files.push(f);
        }
        for hit in &f.yara_hits {
            iocs.yara_rules.push(hit.rule.clone());
            if let Some(ref m) = hit.mitre_id {
                *mitre_counts.entry(m.clone()).or_insert(0) += 1;
            }
            tag_category_from_str(&hit.category, &mut cat_set);
        }
        for cap in &f.capa_matches {
            if let Some(ref m) = cap.mitre_id {
                *mitre_counts.entry(m.clone()).or_insert(0) += 1;
            }
        }
        if f.extension_spoofed {
            reasons.push(format!("`{}` hides an executable behind a spoofed extension", f.relative_path));
        }
    }
    // Static score contributes up to 65 points on its own (or 85+ with critical YARA hits)
    score = score.saturating_add(max_file_score);

    // 2. Dynamic behavioral telemetry signals (high precision)
    let mut canary_triggered = false;
    let mut rootkit_triggered = false;
    let mut injection_triggered = false;
    let mut keylogger_triggered = false;
    let mut powershell_triggered = false;
    let mut persistence_triggered = false;
    let mut network_beacon_triggered = false;
    let mut rwx_memory_triggered = false;

    for ev in events {
        if let Some(ref m) = ev.mitre_id {
            *mitre_counts.entry(m.clone()).or_insert(0) += 1;
        }
        match ev.category {
            EventCategory::Canary => {
                canary_triggered = true;
                cat_set.insert("InfoStealer".to_string());
                if ev.summary.to_ascii_lowercase().contains("clipboard") {
                    cat_set.insert("Clipper".to_string());
                }
                iocs.canary_hits.push(ev.summary.clone());
            }
            EventCategory::Rootkit => {
                rootkit_triggered = true;
                cat_set.insert("Rootkit Attempt".to_string());
            }
            EventCategory::Injection => {
                injection_triggered = true;
                cat_set.insert("RAT / Process Injection".to_string());
            }
            EventCategory::Surveillance => {
                keylogger_triggered = true;
                cat_set.insert("Keylogger / Spyware".to_string());
            }
            EventCategory::Powershell => {
                if ev.severity >= Severity::High {
                    powershell_triggered = true;
                    cat_set.insert("Obfuscated PowerShell".to_string());
                }
            }
            EventCategory::Registry => {
                if ev.severity >= Severity::High {
                    persistence_triggered = true;
                    if let Some(kp) = ev.details.get("key_path").and_then(|v| v.as_str()) {
                        iocs.persistence_keys.push(kp.to_string());
                    }
                }
            }
            EventCategory::Network => {
                if ev.severity >= Severity::High {
                    network_beacon_triggered = true;
                    if let Some(d) = ev.details.get("domain").and_then(|v| v.as_str()) {
                        if !d.is_empty() {
                            iocs.domains.push(d.to_string());
                        }
                    }
                    if let Some(ip) = ev.details.get("dst_ip").and_then(|v| v.as_str()) {
                        if ip != "127.0.0.1" {
                            iocs.ips.push(ip.to_string());
                        }
                    }
                }
            }
            EventCategory::Memory => {
                if ev.severity >= Severity::High {
                    rwx_memory_triggered = true;
                }
            }
            EventCategory::Process => {
                if ev.blocked && ev.summary.to_ascii_lowercase().contains("shadow") {
                    cat_set.insert("Ransomware".to_string());
                    score = score.saturating_add(85);
                }
                if ev.api == "LdrLoadDll" && ev.severity >= Severity::Medium {
                    cat_set.insert("DLL Side-Loading".to_string());
                    score = score.saturating_add(25);
                }
            }
            _ => {}
        }
    }

    // Apply strong deterministic behavioral weights so every confirmed threat >= 80
    if canary_triggered {
        score = score.max(88).saturating_add(12);
        reasons.push("attempted to read decoy browser passwords, wallets, or clipboard data".to_string());
    }
    if rootkit_triggered {
        score = score.max(92).saturating_add(8);
        reasons.push("attempted to load a kernel driver or access raw disk/BYOVD devices".to_string());
    }
    if injection_triggered {
        score = score.max(86).saturating_add(14);
        reasons.push("executed process hollowing or cross-process memory injection APIs".to_string());
    }
    if keylogger_triggered {
        score = score.max(85).saturating_add(10);
        reasons.push("attempted global keylogging or desktop screen capture".to_string());
    }
    if powershell_triggered {
        score = score.saturating_add(45).max(80);
        reasons.push("executed obfuscated or encoded PowerShell payloads".to_string());
    }
    if persistence_triggered {
        score = score.saturating_add(35);
        reasons.push("attempted to install Windows Registry startup persistence".to_string());
    }
    if network_beacon_triggered {
        score = score.saturating_add(30);
        reasons.push("attempted to beacon or exfiltrate data to an external server".to_string());
    }
    if rwx_memory_triggered {
        score = score.saturating_add(40);
        reasons.push("allocated writable+executable (RWX) memory typical of unpacked shellcode".to_string());
    }

    // 3. Live unpacked memory YARA hits push score >= 85 immediately
    for mf in memory_findings {
        if !mf.yara_hits.is_empty() {
            score = score.max(85).saturating_add(10);
            for h in &mf.yara_hits {
                iocs.yara_rules.push(h.rule.clone());
                tag_category_from_str(&h.category, &mut cat_set);
            }
            reasons.push(format!(
                "unpacked live shellcode/malware signatures in RAM ({} region at {})",
                mf.protection, mf.base_address
            ));
        }
    }

    // 4. Collect IOCs from scripts, network, VFS, registry
    for s in scripts {
        for u in &s.extracted_urls {
            iocs.urls.push(u.clone());
            if u.contains("discord.com/api/webhooks") || u.contains("api.telegram.org/bot") {
                iocs.webhooks.push(u.clone());
                cat_set.insert("InfoStealer".to_string());
                score = score.max(82);
            }
        }
    }
    for n in network {
        if let Some(ref d) = n.domain {
            iocs.domains.push(d.clone());
        }
        if n.dst_ip != "127.0.0.1" {
            iocs.ips.push(n.dst_ip.clone());
        }
        if let Some(ref tag) = n.exfil_tag {
            if tag.contains("WEBHOOK") || tag.contains("TELEGRAM") || tag.contains("CANARY") {
                score = score.max(88);
                cat_set.insert("InfoStealer".to_string());
                if let Some(ref u) = n.uri {
                    iocs.webhooks.push(format!("{}{}", n.domain.as_deref().unwrap_or(""), u));
                }
            }
        }
    }
    for v in vfs_changes {
        if !v.virtual_path.is_empty() {
            iocs.dropped_files.push(v.virtual_path.clone());
        }
    }
    for r in reg_changes {
        if !r.key_path.is_empty() {
            iocs.persistence_keys.push(r.key_path.clone());
        }
    }

    score = score.min(100);
    let verdict = Verdict::from_score(score);

    // Deduplicate IOC lists
    dedup_vec(&mut iocs.sha256_hashes);
    dedup_vec(&mut iocs.domains);
    dedup_vec(&mut iocs.ips);
    dedup_vec(&mut iocs.urls);
    dedup_vec(&mut iocs.webhooks);
    dedup_vec(&mut iocs.persistence_keys);
    dedup_vec(&mut iocs.dropped_files);
    dedup_vec(&mut iocs.canary_hits);
    dedup_vec(&mut iocs.yara_rules);
    dedup_vec(&mut reasons);

    let mitre_techniques: Vec<MitreTechnique> = mitre_counts
        .into_iter()
        .map(|(id, count)| {
            let (tactic, name) = mitre_lookup(&id);
            MitreTechnique {
                id,
                tactic: tactic.to_string(),
                name: name.to_string(),
                evidence_count: count,
            }
        })
        .collect();

    let categories: Vec<String> = cat_set.into_iter().collect();
    let malicious_file_count = malicious_files.len();

    // Plain-English Summary for non-technical users
    let plain_english_summary = build_plain_english_summary(
        target_kind,
        verdict,
        files.len(),
        malicious_file_count,
        &malicious_files,
        &reasons,
    );

    VerdictOutput {
        score,
        verdict,
        categories,
        plain_english_summary,
        malicious_file_count,
        mitre_techniques,
        iocs,
    }
}

fn build_plain_english_summary(
    target_kind: TargetKind,
    verdict: Verdict,
    total_files: usize,
    malicious_count: usize,
    malicious_files: &[&FileAnalysis],
    reasons: &[String],
) -> String {
    let noun = match target_kind {
        TargetKind::Folder => "this folder",
        TargetKind::Multi => "these files",
        TargetKind::File => "this file",
    };

    let top_reasons = if reasons.is_empty() {
        String::new()
    } else {
        reasons
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", and ")
    };

    match verdict {
        Verdict::Clean => format!(
            "Safe to open. Clader Sandbox analyzed {} ({} file{}) and detected no malicious behavior, hidden payloads, credential theft, or persistence attempts.",
            noun,
            total_files,
            if total_files == 1 { "" } else { "s" }
        ),
        Verdict::Suspicious => format!(
            "Proceed with caution on {}. Some unusual indicators were observed ({}). Review the technical evidence before running outside the sandbox.",
            noun,
            if top_reasons.is_empty() {
                "packed sections or suspicious heuristics"
            } else {
                &top_reasons
            }
        ),
        Verdict::LikelyMalicious | Verdict::ConfirmedMalicious => {
            if target_kind == TargetKind::Folder && total_files > 1 {
                let culprits: Vec<String> = malicious_files
                    .iter()
                    .take(3)
                    .map(|f| format!("`{}`", f.relative_path))
                    .collect();
                let culprit_str = if culprits.is_empty() {
                    "contained payload".to_string()
                } else {
                    culprits.join(", ")
                };
                format!(
                    "Do not run this folder. {} of {} files are malicious ({}). Inside the isolated sandbox, it {}. All actions were safely contained with zero changes to your PC.",
                    malicious_count.max(1),
                    total_files,
                    culprit_str,
                    if top_reasons.is_empty() {
                        "triggered high-confidence malware signatures".to_string()
                    } else {
                        top_reasons
                    }
                )
            } else {
                format!(
                    "Do not run {}. Inside the isolated sandbox, it {}. All actions were blocked or virtualized with zero changes to your PC.",
                    noun,
                    if top_reasons.is_empty() {
                        "matched high-confidence malware detection rules".to_string()
                    } else {
                        top_reasons
                    }
                )
            }
        }
    }
}

fn tag_category_from_str(cat: &str, set: &mut BTreeSet<String>) {
    match cat.to_ascii_lowercase().as_str() {
        "rat" => {
            set.insert("RAT".to_string());
        }
        "infostealer" => {
            set.insert("InfoStealer".to_string());
        }
        "rootkit" => {
            set.insert("Rootkit Attempt".to_string());
        }
        "dropper" => {
            set.insert("Dropper".to_string());
        }
        "ransomware" => {
            set.insert("Ransomware".to_string());
        }
        "clipper" => {
            set.insert("Clipper".to_string());
        }
        "powershell" => {
            set.insert("Obfuscated PowerShell".to_string());
        }
        "injection" | "shellcode" => {
            set.insert("Process Injection / Shellcode".to_string());
        }
        "packer" => {
            set.insert("Packed Binary".to_string());
        }
        _ => {}
    }
}

fn dedup_vec(v: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    v.retain(|item| !item.is_empty() && seen.insert(item.clone()));
}

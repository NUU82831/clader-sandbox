pub mod archives;
pub mod deobfuscator;
pub mod pe;

use anyhow::Result;
use clader_common::{
    CapaMatch, DeobfuscatedScript, FileAnalysis, SandboxConfig, Severity, YaraHit,
};
use memmap2::Mmap;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use walkdir::WalkDir;

pub const DEFAULT_YARA_RULES: &str = include_str!("../../../assets/rules/default_rules.yar");

const KNOWN_SIDELOAD_DLLS: &[&str] = &[
    "version.dll",
    "dinput8.dll",
    "winmm.dll",
    "dbghelp.dll",
    "cryptbase.dll",
    "dxgi.dll",
    "dwmapi.dll",
    "uxtheme.dll",
    "profapi.dll",
    "propsys.dll",
    "wtsapi32.dll",
    "updater.dll",
    "patch.dll",
];

const LARGE_MEDIA_EXTS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "webm", "mp3", "wav", "flac", "ogg", "png", "jpg", "jpeg",
    "bmp", "webp", "tif", "tiff", "pak", "vpk", "iso",
];

pub struct StaticEngine {
    rules: yara_x::Rules,
    worker_threads: usize,
}

impl StaticEngine {
    pub fn new(extra_yara_source: Option<&str>) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        compiler.add_source(DEFAULT_YARA_RULES)?;
        if let Some(extra) = extra_yara_source {
            compiler.add_source(extra)?;
        }
        let rules = compiler.build();
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        // Host-protecting cap: min(4, max(1, physical_cores / 2))
        let worker_threads = (cores / 2).clamp(1, 4);
        Ok(Self {
            rules,
            worker_threads,
        })
    }

    pub fn validate_rules(source: &str) -> Result<usize> {
        let mut compiler = yara_x::Compiler::new();
        compiler.add_source(source)?;
        let compiled = compiler.build();
        Ok(compiled.iter().count())
    }

    pub fn scan_bytes_yara(&self, data: &[u8]) -> Vec<YaraHit> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let Ok(results) = scanner.scan(data) else {
            return Vec::new();
        };
        let mut hits = Vec::new();
        for rule in results.matching_rules() {
            let mut category = "suspicious".to_string();
            let mut severity = Severity::Medium;
            let mut description = rule.identifier().to_string();
            let mut mitre_id = None;

            for (k, v) in rule.metadata() {
                match (k, v) {
                    ("category", yara_x::MetaValue::String(s)) => category = s.to_string(),
                    ("description", yara_x::MetaValue::String(s)) => description = s.to_string(),
                    ("mitre", yara_x::MetaValue::String(s)) => mitre_id = Some(s.to_string()),
                    ("severity", yara_x::MetaValue::String(s)) => {
                        severity = match s.to_ascii_lowercase().as_str() {
                            "critical" => Severity::Critical,
                            "high" => Severity::High,
                            "medium" => Severity::Medium,
                            "low" => Severity::Low,
                            _ => Severity::Info,
                        };
                    }
                    _ => {}
                }
            }
            let matched_strings: Vec<String> = rule
                .patterns()
                .map(|p| p.identifier().to_string())
                .take(8)
                .collect();

            hits.push(YaraHit {
                rule: rule.identifier().to_string(),
                category,
                severity,
                description,
                mitre_id,
                matched_strings,
            });
        }
        hits
    }

    /// Recursively scans any single file, multi-file set, or entire directory tree using
    /// memory-mapped I/O, SHA-256 deduplication, magic-byte spoof checks, and capped worker threads.
    pub fn analyze_target(
        &self,
        target: &Path,
        additional: &[PathBuf],
        config: &SandboxConfig,
    ) -> Result<Vec<FileAnalysis>> {
        let mut file_entries: Vec<(String, PathBuf)> = Vec::new();
        if target.is_dir() {
            let walker = if config.recursive {
                WalkDir::new(target).follow_links(false)
            } else {
                WalkDir::new(target).max_depth(1).follow_links(false)
            };
            for entry in walker.into_iter().flatten() {
                if entry.file_type().is_file() {
                    let abs = entry.path().to_path_buf();
                    let rel = abs
                        .strip_prefix(target)
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| abs.to_string_lossy().to_string());
                    file_entries.push((rel, abs));
                }
            }
        } else if target.is_file() {
            let name = target
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| target.to_string_lossy().to_string());
            file_entries.push((name, target.to_path_buf()));
            for extra in additional {
                if extra.is_file() {
                    let ename = extra
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| extra.to_string_lossy().to_string());
                    file_entries.push((ename, extra.clone()));
                }
            }
        }

        let seen_hashes: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let max_bytes = config.max_static_file_mb.max(4) * 1024 * 1024;
        let has_exe_in_folder = file_entries
            .iter()
            .any(|(r, _)| r.to_ascii_lowercase().ends_with(".exe"));

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(self.worker_threads)
            .start_handler(|_| {
                unsafe {
                    windows_sys::Win32::System::Threading::SetThreadPriority(
                        windows_sys::Win32::System::Threading::GetCurrentThread(),
                        -1, // THREAD_PRIORITY_BELOW_NORMAL
                    );
                }
            })
            .build()?;

        let mut analyses: Vec<FileAnalysis> = pool.install(|| {
            file_entries
                .par_iter()
                .filter_map(|(rel, abs)| {
                    self.analyze_single_file(rel, abs, max_bytes, has_exe_in_folder, &seen_hashes)
                        .ok()
                })
                .collect()
        });

        // Sort highest risk + entrypoint priority first
        analyses.sort_by(|a, b| {
            b.file_score
                .cmp(&a.file_score)
                .then_with(|| b.entrypoint_rank.cmp(&a.entrypoint_rank))
                .then_with(|| a.relative_path.cmp(&b.relative_path))
        });

        Ok(analyses)
    }

    fn analyze_single_file(
        &self,
        rel: &str,
        abs: &Path,
        max_scan_bytes: u64,
        has_exe_in_folder: bool,
        seen_hashes: &Arc<Mutex<HashMap<String, String>>>,
    ) -> Result<FileAnalysis> {
        let meta = std::fs::metadata(abs)?;
        let size_bytes = meta.len();
        let ext = abs
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let fname_lower = abs
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Read header bytes first for magic-byte verification
        let mut header = [0u8; 64];
        let header_len = {
            let mut f = File::open(abs)?;
            f.read(&mut header).unwrap_or(0)
        };
        let detected_magic = detect_magic(&header[..header_len], &ext);
        let extension_spoofed = is_extension_spoofed(&fname_lower, &ext, &detected_magic);

        // Skip benign massive media blobs AFTER verifying magic bytes do NOT conceal an executable
        let is_large_media = size_bytes > max_scan_bytes
            && LARGE_MEDIA_EXTS.contains(&ext.as_str())
            && !extension_spoofed
            && !detected_magic.starts_with("PE");

        // Chunked SHA-256 hashing (bounded 64KB buffer -> tiny RAM even on multi-GB files)
        let sha256 = chunked_sha256(abs)?;
        let deduplicated_from = {
            let mut guard = seen_hashes.lock().unwrap();
            if let Some(orig) = guard.get(&sha256) {
                Some(orig.clone())
            } else {
                guard.insert(sha256.clone(), rel.to_string());
                None
            }
        };

        let ads_streams = archives::enumerate_ntfs_ads(abs);

        if is_large_media || deduplicated_from.is_some() {
            return Ok(FileAnalysis {
                relative_path: rel.to_string(),
                absolute_path: abs.to_string_lossy().to_string(),
                size_bytes,
                sha256,
                detected_magic,
                extension_spoofed,
                entropy: 0.0,
                is_entrypoint_candidate: false,
                entrypoint_rank: 0,
                deduplicated_from,
                skipped_large_media: is_large_media,
                ads_streams,
                archive_members: Vec::new(),
                pe: None,
                yara_hits: Vec::new(),
                capa_matches: Vec::new(),
                scripts: Vec::new(),
                file_score: 0,
                risk_badge: "CLEAN".to_string(),
                highlights: Vec::new(),
            });
        }

        // Memory-map file for zero-copy streaming static inspection
        let file = File::open(abs)?;
        let mmap_opt = if size_bytes > 0 && size_bytes <= max_scan_bytes {
            unsafe { Mmap::map(&file).ok() }
        } else {
            None
        };
        let data: &[u8] = mmap_opt.as_deref().unwrap_or(&header[..header_len]);

        let entropy = pe::shannon_entropy(&data[..data.len().min(2 * 1024 * 1024)]);
        let mut yara_hits = self.scan_bytes_yara(data);
        let mut capa_matches: Vec<CapaMatch> = Vec::new();
        let mut scripts: Vec<DeobfuscatedScript> = Vec::new();
        let mut archive_members = Vec::new();
        let mut highlights = Vec::new();

        if extension_spoofed {
            highlights.push(format!(
                "Spoofed file extension: '{}' has actual magic '{}'",
                rel, detected_magic
            ));
            capa_matches.push(CapaMatch {
                name: "Masqueraded File Extension / Double Extension".to_string(),
                namespace: "defense-evasion/masquerading".to_string(),
                mitre_id: Some("T1036.007".to_string()),
                severity: Severity::High,
            });
        }

        if !ads_streams.is_empty() {
            highlights.push(format!("Hidden NTFS Alternate Data Streams: {:?}", ads_streams));
        }

        // PE Analysis
        let pe_meta = if detected_magic.starts_with("PE") {
            if let Some((meta, caps)) = pe::analyze_pe(abs, data) {
                capa_matches.extend(caps);
                if meta.is_dll && has_exe_in_folder && KNOWN_SIDELOAD_DLLS.contains(&fname_lower.as_str()) {
                    highlights.push(format!(
                        "Potential DLL Side-Loading payload '{}' alongside executable",
                        rel
                    ));
                    capa_matches.push(CapaMatch {
                        name: "DLL Side-Loading Candidate".to_string(),
                        namespace: "persistence/dll-sideload".to_string(),
                        mitre_id: Some("T1574.002".to_string()),
                        severity: Severity::High,
                    });
                }
                Some(meta)
            } else {
                None
            }
        } else {
            None
        };

        // ZIP / MSIX / Office OOXML in-memory inspection
        if detected_magic == "ZIP/Archive" || matches!(ext.as_str(), "zip" | "msix" | "docx" | "xlsx" | "xlsm" | "docm") {
            let (members, z_hi, z_scripts) = archives::inspect_zip_in_memory(data);
            archive_members = members;
            highlights.extend(z_hi);
            for (sname, stext) in z_scripts {
                let deob = deobfuscator::deobfuscate_script(&stext, "archive-script", Some(format!("{}!{}", rel, sname)), None);
                let inner_hits = self.scan_bytes_yara(deob.decoded_content.as_bytes());
                yara_hits.extend(inner_hits);
                scripts.push(deob);
            }
        }

        // LNK inspection
        if detected_magic == "Windows Shortcut (LNK)" || ext == "lnk" {
            if let Some(lnk_text) = archives::inspect_lnk(data) {
                let deob = deobfuscator::deobfuscate_script(&lnk_text, "lnk", Some(rel.to_string()), None);
                let inner_hits = self.scan_bytes_yara(deob.decoded_content.as_bytes());
                yara_hits.extend(inner_hits);
                if !deob.extracted_commands.is_empty() || !deob.extracted_urls.is_empty() {
                    highlights.push(format!("Shortcut invokes suspicious command chain: {}", deob.extracted_commands.join(", ")));
                }
                scripts.push(deob);
            }
        }

        // Script inspection & multi-pass deobfuscation
        if matches!(
            ext.as_str(),
            "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "py"
        ) && data.len() <= 2 * 1024 * 1024
        {
            let text = String::from_utf8_lossy(data);
            let deob = deobfuscator::deobfuscate_script(&text, &ext, Some(rel.to_string()), None);
            // Re-scan decoded text with YARA-X to catch hidden encoded payloads!
            if deob.passes > 0 {
                let decoded_hits = self.scan_bytes_yara(deob.decoded_content.as_bytes());
                for h in decoded_hits {
                    if !yara_hits.iter().any(|existing| existing.rule == h.rule) {
                        yara_hits.push(h);
                    }
                }
                highlights.push(format!(
                    "Obfuscated {} script decoded ({} passes: {})",
                    ext.to_uppercase(),
                    deob.passes,
                    deob.techniques.join(", ")
                ));
            }
            if !deob.extracted_commands.is_empty() {
                highlights.push(format!(
                    "Script contains high-risk commands: {}",
                    deob.extracted_commands.join(", ")
                ));
            }
            scripts.push(deob);
        }

        for h in &yara_hits {
            highlights.push(format!("YARA [{}]: {}", h.rule, h.description));
        }

        // Compute per-file static score (0..100)
        let mut score: u32 = 0;
        for h in &yara_hits {
            score = score.saturating_add(h.severity.weight());
        }
        for c in &capa_matches {
            score = score.saturating_add(c.severity.weight() / 2);
        }
        for s in &scripts {
            if s.passes > 0 {
                score = score.saturating_add(20);
            }
            if !s.extracted_commands.is_empty() {
                score = score.saturating_add((s.extracted_commands.len() as u32 * 12).min(36));
            }
        }
        if extension_spoofed {
            score = score.saturating_add(35);
        }
        if entropy > 7.35 && detected_magic.starts_with("PE") {
            score = score.saturating_add(15);
        }
        score = score.min(100);

        let risk_badge = match score {
            0..=19 => "CLEAN",
            20..=49 => "SUSPICIOUS",
            50..=79 => "HIGH_RISK",
            _ => "MALICIOUS",
        }
        .to_string();

        let (is_ep, ep_rank) = rank_entrypoint(&ext, &fname_lower, &detected_magic, score, pe_meta.as_ref());

        Ok(FileAnalysis {
            relative_path: rel.to_string(),
            absolute_path: abs.to_string_lossy().to_string(),
            size_bytes,
            sha256,
            detected_magic,
            extension_spoofed,
            entropy,
            is_entrypoint_candidate: is_ep,
            entrypoint_rank: ep_rank,
            deduplicated_from,
            skipped_large_media: false,
            ads_streams,
            archive_members,
            pe: pe_meta,
            yara_hits,
            capa_matches,
            scripts,
            file_score: score,
            risk_badge,
            highlights,
        })
    }
}

fn rank_entrypoint(
    ext: &str,
    fname_lower: &str,
    magic: &str,
    score: u32,
    pe: Option<&clader_common::PeMetadata>,
) -> (bool, u32) {
    let base = match ext {
        "exe" | "scr" | "com" => 90,
        "ps1" => 85,
        "bat" | "cmd" => 80,
        "hta" | "vbs" | "js" | "jse" | "wsf" => 78,
        "msi" => 75,
        "lnk" => 70,
        "dll" => {
            if KNOWN_SIDELOAD_DLLS.contains(&fname_lower) {
                65
            } else {
                40
            }
        }
        "py" => 60,
        _ => {
            if magic.starts_with("PE") && pe.map(|p| !p.is_dll).unwrap_or(false) {
                88
            } else {
                0
            }
        }
    };
    if base == 0 {
        (false, 0)
    } else {
        (true, base + score)
    }
}

fn detect_magic(hdr: &[u8], ext: &str) -> String {
    if hdr.len() >= 2 && &hdr[0..2] == b"MZ" {
        return "PE/COFF Executable".to_string();
    }
    if hdr.len() >= 4 && &hdr[0..4] == b"\x7fELF" {
        return "ELF Binary".to_string();
    }
    if hdr.len() >= 4 && (&hdr[0..4] == b"PK\x03\x04" || &hdr[0..4] == b"PK\x05\x06") {
        return "ZIP/Archive".to_string();
    }
    if hdr.len() >= 6 && &hdr[0..6] == b"7z\xbc\xaf\x27\x1c" {
        return "7z Archive".to_string();
    }
    if hdr.len() >= 7 && &hdr[0..7] == b"Rar!\x1a\x07\x00" {
        return "RAR Archive".to_string();
    }
    if hdr.len() >= 8 && &hdr[0..8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" {
        return "OLE2/MSI/Office".to_string();
    }
    if hdr.len() >= 4 && hdr[0..4] == [0x4c, 0x00, 0x00, 0x00] {
        return "Windows Shortcut (LNK)".to_string();
    }
    if hdr.len() >= 4 && &hdr[0..4] == b"%PDF" {
        return "PDF Document".to_string();
    }
    if hdr.len() >= 8 && &hdr[0..8] == b"\x89PNG\r\n\x1a\n" {
        return "PNG Image".to_string();
    }
    if hdr.len() >= 3 && hdr[0..3] == [0xff, 0xd8, 0xff] {
        return "JPEG Image".to_string();
    }
    match ext {
        "ps1" | "psm1" => "PowerShell Script".to_string(),
        "bat" | "cmd" => "Batch Script".to_string(),
        "vbs" | "vbe" => "VBScript".to_string(),
        "js" | "jse" => "JavaScript".to_string(),
        "hta" => "HTML Application (HTA)".to_string(),
        "py" => "Python Script".to_string(),
        _ => "Data/Text".to_string(),
    }
}

fn is_extension_spoofed(fname_lower: &str, ext: &str, magic: &str) -> bool {
    // Classic double-extension masquerading (e.g. invoice.pdf.exe, photo.png.scr)
    let double_ext_decoys = [".pdf.", ".png.", ".jpg.", ".docx.", ".xlsx.", ".txt.", ".mp4."];
    if matches!(ext, "exe" | "scr" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "hta")
        && double_ext_decoys.iter().any(|d| fname_lower.contains(d))
    {
        return true;
    }
    // Real executable disguised under non-executable extension
    if magic.starts_with("PE")
        && !matches!(ext, "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "drv" | "efi" | "bin" | "mui" | "")
    {
        return true;
    }
    false
}

fn chunked_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

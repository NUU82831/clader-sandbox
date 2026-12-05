use clader_common::{CapaMatch, PeMetadata, PeSectionInfo, Severity};
use goblin::pe::PE;
use md5::{Digest as Md5Digest, Md5};
use std::path::Path;
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

const SUSPICIOUS_APIS: &[(&str, &str, &str, Severity)] = &[
    ("ntunmapviewofsection", "Process Hollowing Primitive", "T1055.012", Severity::Critical),
    ("createremotethread", "Remote Thread Injection", "T1055", Severity::Critical),
    ("ntcreatethreadex", "NT Remote Thread Injection", "T1055", Severity::Critical),
    ("queueuserapc", "APC Code Injection", "T1055.004", Severity::High),
    ("writeprocessmemory", "Cross-Process Memory Write", "T1055", Severity::High),
    ("virtualallocex", "Remote Memory Allocation", "T1055", Severity::High),
    ("setthreadcontext", "Thread Context Hijack", "T1055.012", Severity::High),
    ("cryptunprotectdata", "DPAPI Credential Decryption", "T1555.003", Severity::Critical),
    ("setwindowshookexw", "Global Keylogger Hook", "T1056.001", Severity::Critical),
    ("setwindowshookexa", "Global Keylogger Hook", "T1056.001", Severity::Critical),
    ("getasynckeystate", "Keystroke Polling", "T1056.001", Severity::Medium),
    ("ntloaddriver", "Kernel Driver Load / Rootkit", "T1014", Severity::Critical),
    ("zwloaddriver", "Kernel Driver Load / Rootkit", "T1014", Severity::Critical),
    ("createservicew", "Service / Driver Persistence", "T1543.003", Severity::High),
    ("amsiscanbuffer", "AMSI Inspection / Bypass Target", "T1562.001", Severity::High),
    ("getclipboarddata", "Clipboard Monitoring", "T1115", Severity::Medium),
    ("isdebuggerpresent", "Anti-Debug Check", "T1497", Severity::Low),
    ("checkremotedebuggerpresent", "Remote Anti-Debug Check", "T1497", Severity::Low),
    ("bitblt", "Screen Capture Capability", "T1113", Severity::Medium),
    ("urldownloadtofilew", "Payload Download Staging", "T1105", Severity::High),
    ("winhttpopen", "HTTP C2 Communication", "T1071.001", Severity::Low),
    ("internetopenw", "WinINet C2 Communication", "T1071.001", Severity::Low),
];

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn analyze_pe(path: &Path, bytes: &[u8]) -> Option<(PeMetadata, Vec<CapaMatch>)> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe = PE::parse(bytes).ok()?;
    let mut sections = Vec::new();
    let mut max_entropy = 0.0f64;
    let mut max_raw_end = 0u64;
    let mut packer_hints = Vec::new();

    for sec in &pe.sections {
        let name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let start = sec.pointer_to_raw_data as usize;
        let size = sec.size_of_raw_data as usize;
        let end = start.saturating_add(size).min(bytes.len());
        let ent = if start < end {
            shannon_entropy(&bytes[start..end])
        } else {
            0.0
        };
        if ent > max_entropy {
            max_entropy = ent;
        }
        max_raw_end = max_raw_end.max(end as u64);

        let chars = sec.characteristics;
        let is_rwx = (chars & 0x2000_0000 != 0) && (chars & 0x8000_0000 != 0);

        let lname = name.to_ascii_lowercase();
        if lname.starts_with("upx") {
            packer_hints.push("UPX".to_string());
        } else if lname.contains("vmp") {
            packer_hints.push("VMProtect".to_string());
        } else if lname.contains("themida") || lname.contains("winlic") {
            packer_hints.push("Themida/WinLicense".to_string());
        } else if lname.contains("aspack") {
            packer_hints.push("ASPack".to_string());
        } else if lname.contains("enigma") {
            packer_hints.push("EnigmaProtector".to_string());
        }

        sections.push(PeSectionInfo {
            name,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy: ent,
            characteristics: chars,
            is_rwx,
        });
    }

    // Check overlay/appended data & PyInstaller / ConfuserEx / .NET markers
    let overlay_size = (bytes.len() as u64).saturating_sub(max_raw_end);
    if overlay_size > 1024 {
        let tail = &bytes[max_raw_end as usize..];
        if tail.windows(8).any(|w| w == b"MEI\x0c\x0b\x0a\x0b\x0e") {
            packer_hints.push("PyInstaller".to_string());
        }
    }
    if bytes.windows(10).any(|w| w == b"ConfuserEx") {
        packer_hints.push("ConfuserEx".to_string());
    }
    if bytes.windows(12).any(|w| w == b".NET Reactor") {
        packer_hints.push(".NET Reactor".to_string());
    }
    if bytes.windows(8).any(|w| w == b"Go build") {
        packer_hints.push("Go Binary".to_string());
    }
    packer_hints.sort();
    packer_hints.dedup();

    // ImpHash + Suspicious Imports + CAPA Capability Matching
    let mut imp_entries = Vec::new();
    let mut suspicious_imports = Vec::new();
    let mut capa_matches = Vec::new();

    for imp in &pe.imports {
        let dll = imp
            .dll
            .to_ascii_lowercase()
            .trim_end_matches(".dll")
            .trim_end_matches(".ocx")
            .trim_end_matches(".sys")
            .to_string();
        let func = imp.name.to_ascii_lowercase();
        imp_entries.push(format!("{}.{}", dll, func));

        for &(api, cap_name, mitre, sev) in SUSPICIOUS_APIS {
            if func == api {
                suspicious_imports.push(format!("{}!{}", imp.dll, imp.name));
                capa_matches.push(CapaMatch {
                    name: cap_name.to_string(),
                    namespace: "host-interaction/api".to_string(),
                    mitre_id: Some(mitre.to_string()),
                    severity: sev,
                });
            }
        }
    }

    let imphash = if !imp_entries.is_empty() {
        let joined = imp_entries.join(",");
        let mut h = Md5::new();
        h.update(joined.as_bytes());
        Some(hex::encode(h.finalize()))
    } else {
        None
    };

    // Rich header hash (between DOS stub 0x80 and PE header offset if 'Rich' marker exists)
    let rich_header_hash = extract_rich_header_hash(bytes);

    // Check .NET CLR directory (index 14) & TLS directory (index 9)
    let (is_dotnet, tls_callbacks) = if let Some(opt) = pe.header.optional_header {
        let dd = opt.data_directories;
        let dotnet = dd.get_clr_runtime_header().map(|d| d.virtual_address != 0).unwrap_or(false);
        let tls = dd.get_tls_table().map(|d| if d.virtual_address != 0 { 1 } else { 0 }).unwrap_or(0);
        (dotnet, tls)
    } else {
        (false, 0)
    };

    if max_entropy > 7.2 {
        capa_matches.push(CapaMatch {
            name: format!("High-Entropy Packed/Encrypted Section ({:.2})", max_entropy),
            namespace: "anti-analysis/packer".to_string(),
            mitre_id: Some("T1027.002".to_string()),
            severity: Severity::Medium,
        });
    }
    if sections.iter().any(|s| s.is_rwx) {
        capa_matches.push(CapaMatch {
            name: "Writable + Executable (RWX) PE Section".to_string(),
            namespace: "anti-analysis/obfuscation".to_string(),
            mitre_id: Some("T1027.002".to_string()),
            severity: Severity::High,
        });
    }

    let authenticode_status = verify_authenticode(path);

    Some((
        PeMetadata {
            is_64bit: pe.is_64,
            is_dll: pe.is_lib,
            is_dotnet,
            imphash,
            rich_header_hash,
            tls_callbacks,
            overlay_size,
            max_entropy,
            packer_hints,
            authenticode_status,
            publisher: None,
            suspicious_imports,
            sections,
        },
        capa_matches,
    ))
}

fn extract_rich_header_hash(bytes: &[u8]) -> Option<String> {
    let search_end = bytes.len().min(4096);
    let rich_pos = bytes[..search_end].windows(4).position(|w| w == b"Rich")?;
    if rich_pos <= 0x80 || rich_pos + 8 > bytes.len() {
        return None;
    }
    let slice = &bytes[0x80..rich_pos + 8];
    let mut h = Md5::new();
    h.update(slice);
    Some(hex::encode(h.finalize()))
}

fn verify_authenticode(path: &Path) -> String {
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut wt_data: WINTRUST_DATA = std::mem::zeroed();
        wt_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        wt_data.dwUIChoice = WTD_UI_NONE;
        wt_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        wt_data.dwUnionChoice = WTD_CHOICE_FILE;
        wt_data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        wt_data.dwStateAction = WTD_STATEACTION_VERIFY;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut wt_data as *mut _ as *mut _,
        );
        wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut wt_data as *mut _ as *mut _,
        );

        match status {
            0 => "Valid Signed".to_string(),
            -2146762496 => "Unsigned".to_string(),            // TRUST_E_NOSIGNATURE
            -2146762487 => "Untrusted / Self-Signed".to_string(), // CERT_E_UNTRUSTEDROOT
            -2146869232 => "Tampered / Invalid Digest".to_string(), // TRUST_E_BAD_DIGEST
            -2146762484 => "Revoked Certificate".to_string(), // CERT_E_REVOKED
            _ => format!("Unverified (0x{:08X})", status as u32),
        }
    }
}

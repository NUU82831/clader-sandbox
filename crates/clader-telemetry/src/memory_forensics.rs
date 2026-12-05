use clader_common::MemoryFinding;
use clader_static::StaticEngine;
use std::fs;
use std::mem::{size_of, zeroed};
use std::path::Path;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

/// Scans a live sandboxed process for unbacked private executable memory regions (RWX / RX),
/// dumps matching regions to `dump_dir`, runs YARA-X across the live RAM buffer, and extracts
/// IOC strings (URLs, webhooks, RAT markers) to catch fileless & unpacked payloads.
pub fn scan_process_memory(
    pid: u32,
    process_name: &str,
    trigger: &str,
    timestamp_ms: u64,
    dump_dir: &Path,
    static_engine: &StaticEngine,
) -> Vec<MemoryFinding> {
    let mut findings = Vec::new();
    if pid == 0 {
        return findings;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            return findings;
        }

        let mut addr: usize = 0;
        let mut mbi: MEMORY_BASIC_INFORMATION = zeroed();
        let mut regions_checked = 0usize;

        while regions_checked < 4096
            && VirtualQueryEx(
                handle,
                addr as *const _,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == size_of::<MEMORY_BASIC_INFORMATION>()
        {
            regions_checked += 1;
            let region_size = mbi.RegionSize;
            let next_addr = (mbi.BaseAddress as usize).saturating_add(region_size);
            if next_addr <= addr {
                break;
            }
            addr = next_addr;

            let is_exec_priv = mbi.State == MEM_COMMIT
                && mbi.Type == MEM_PRIVATE
                && matches!(
                    mbi.Protect,
                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY
                );

            if !is_exec_priv || region_size == 0 || region_size > 16 * 1024 * 1024 {
                continue;
            }

            let read_len = region_size.min(2 * 1024 * 1024);
            let mut buf = vec![0u8; read_len];
            let mut bytes_read = 0usize;
            if ReadProcessMemory(
                handle,
                mbi.BaseAddress,
                buf.as_mut_ptr() as *mut _,
                read_len,
                &mut bytes_read,
            ) == 0
                || bytes_read == 0
            {
                continue;
            }
            buf.truncate(bytes_read);

            let yara_hits = static_engine.scan_bytes_yara(&buf);
            let extracted_strings = extract_interesting_strings(&buf);

            if mbi.Protect == PAGE_EXECUTE_READWRITE
                || !yara_hits.is_empty()
                || !extracted_strings.is_empty()
            {
                let prot = match mbi.Protect {
                    PAGE_EXECUTE_READWRITE => "RWX",
                    PAGE_EXECUTE_READ => "RX",
                    _ => "WCX",
                }
                .to_string();

                let base_hex = format!("0x{:X}", mbi.BaseAddress as usize);
                let dump_path = if !yara_hits.is_empty() || mbi.Protect == PAGE_EXECUTE_READWRITE {
                    let fname = format!("pid{}_{}.bin", pid, base_hex);
                    let out = dump_dir.join(fname);
                    if fs::write(&out, &buf).is_ok() {
                        Some(out.to_string_lossy().to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };

                findings.push(MemoryFinding {
                    timestamp_ms,
                    pid,
                    process_name: process_name.to_string(),
                    base_address: base_hex,
                    region_size: bytes_read as u64,
                    protection: prot,
                    trigger: trigger.to_string(),
                    yara_hits,
                    extracted_strings,
                    dump_path,
                });

                if findings.len() >= 16 {
                    break;
                }
            }
        }

        CloseHandle(handle);
    }

    findings
}

fn extract_interesting_strings(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    for &b in buf {
        if (0x20..=0x7e).contains(&b) {
            run.push(b as char);
        } else {
            maybe_push_ioc(&run, &mut out);
            run.clear();
        }
    }
    maybe_push_ioc(&run, &mut out);
    out.sort();
    out.dedup();
    out.truncate(20);
    out
}

fn maybe_push_ioc(s: &str, out: &mut Vec<String>) {
    if s.len() < 8 || s.len() > 240 {
        return;
    }
    let l = s.to_ascii_lowercase();
    if l.contains("http://")
        || l.contains("https://")
        || l.contains("discord.com/api/webhooks")
        || l.contains("api.telegram.org")
        || l.contains("login data")
        || l.contains("cryptunprotectdata")
        || l.contains("powershell")
        || l.contains("asyncclient")
        || l.contains("bc1q")
    {
        out.push(s.to_string());
    }
}

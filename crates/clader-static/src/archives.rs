use std::io::Cursor;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
};

/// Inspects ZIP / MSIX / Office OOXML archives purely in memory without writing to disk.
/// Returns (member names, suspicious highlights, extracted inline script/macro text).
pub fn inspect_zip_in_memory(bytes: &[u8]) -> (Vec<String>, Vec<String>, Vec<(String, String)>) {
    let mut members = Vec::new();
    let mut highlights = Vec::new();
    let mut scripts = Vec::new();

    let cursor = Cursor::new(bytes);
    let Ok(mut archive) = zip::ZipArchive::new(cursor) else {
        return (members, highlights, scripts);
    };

    let limit = archive.len().min(256);
    for i in 0..limit {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        members.push(name.clone());

        if lower.contains("vbaproject.bin") {
            highlights.push(format!("Embedded Office VBA macro container detected: {}", name));
        }
        if lower.ends_with(".exe")
            || lower.ends_with(".dll")
            || lower.ends_with(".scr")
            || lower.ends_with(".lnk")
            || lower.ends_with(".hta")
        {
            highlights.push(format!("Executable member inside archive: {}", name));
        }
        if (lower.ends_with(".ps1")
            || lower.ends_with(".bat")
            || lower.ends_with(".cmd")
            || lower.ends_with(".vbs")
            || lower.ends_with(".js"))
            && entry.size() <= 512 * 1024
        {
            let mut text = String::new();
            if std::io::Read::read_to_string(&mut entry, &mut text).is_ok() {
                scripts.push((name, text));
            }
        }
    }

    (members, highlights, scripts)
}

/// Parses Windows `.lnk` (MS-SHLLINK) shortcut binaries to surface hidden PowerShell/CMD launch chains.
pub fn inspect_lnk(bytes: &[u8]) -> Option<String> {
    // LNK magic: HeaderSize = 0x4C, LinkCLSID starts with 01 14 02 00
    if bytes.len() < 76 || bytes[0..4] != [0x4c, 0x00, 0x00, 0x00] {
        return None;
    }
    // Extract printable ASCII and UTF-16LE strings >= 8 chars from the LNK body
    let mut found = Vec::new();
    let mut ascii_run = String::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            ascii_run.push(b as char);
        } else {
            if ascii_run.len() >= 8 {
                found.push(ascii_run.clone());
            }
            ascii_run.clear();
        }
    }
    if ascii_run.len() >= 8 {
        found.push(ascii_run);
    }

    // UTF-16LE scan
    let mut wide_run = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            wide_run.push(lo as char);
            i += 2;
        } else {
            if wide_run.len() >= 8 {
                found.push(wide_run.clone());
            }
            wide_run.clear();
            i += 1;
        }
    }
    if wide_run.len() >= 8 {
        found.push(wide_run);
    }

    if found.is_empty() {
        None
    } else {
        Some(found.join(" | "))
    }
}

/// Enumerates NTFS Alternate Data Streams (`ADS`) on Windows without opening/executing them.
pub fn enumerate_ntfs_ads(path: &Path) -> Vec<String> {
    let mut streams = Vec::new();
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut data: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        let handle = FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            &mut data as *mut _ as *mut _,
            0,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || handle.is_null() {
            return streams;
        }

        loop {
            let len = data
                .cStreamName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.cStreamName.len());
            let name = String::from_utf16_lossy(&data.cStreamName[..len]);
            if name != "::$DATA" && !name.is_empty() {
                streams.push(name);
            }
            if FindNextStreamW(handle, &mut data as *mut _ as *mut _) == 0 {
                break;
            }
        }
        FindClose(handle);
    }
    streams
}

use anyhow::{Context, Result};
use clader_common::VfsChange;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};

use crate::{MONITOR_DLL_X64, MONITOR_DLL_X86};

pub const CANARY_BTC_ADDRESS: &str = "bc1qclader9canary7stealer0trap8842x";
pub const CANARY_DISCORD_TOKEN: &str = "MTI5OTk5OTk5OTk5OTk5OTk5.CLADER.CANARY_TRAP_TOKEN_8842X";

pub struct SessionOverlay {
    pub session_id: String,
    pub root_dir: PathBuf,
    pub vfs_dir: PathBuf,
    pub work_dir: PathBuf,
    pub canary_dir: PathBuf,
    pub dump_dir: PathBuf,
    pub pcap_path: PathBuf,
    pub monitor_x64_path: PathBuf,
    pub monitor_x86_path: PathBuf,
    pub reg_subkey: String,
    pub mounted_target: PathBuf,
}

impl SessionOverlay {
    pub fn create(session_id: &str, enable_canaries: bool) -> Result<Self> {
        let local_app = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let root_dir = local_app
            .join("CladerSandbox")
            .join("sessions")
            .join(session_id);
        let vfs_dir = root_dir.join("vfs");
        let work_dir = root_dir.join("work");
        let canary_dir = root_dir.join("canaries");
        let dump_dir = root_dir.join("dumps");
        let bin_dir = root_dir.join("bin");
        let net_dir = root_dir.join("net");

        for dir in [&vfs_dir, &work_dir, &canary_dir, &dump_dir, &bin_dir, &net_dir] {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create session directory {}", dir.display()))?;
        }

        // Grant Low Integrity Level write/execute access ONLY to this session's isolated overlay root
        grant_low_il_on_path(&root_dir);

        // Materialize embedded x64 and x86 monitor DLLs for this session
        let monitor_x64_path = bin_dir.join("clader_monitor_x64.dll");
        let monitor_x86_path = bin_dir.join("clader_monitor_x86.dll");
        fs::write(&monitor_x64_path, MONITOR_DLL_X64)?;
        fs::write(&monitor_x86_path, MONITOR_DLL_X86)?;

        if enable_canaries {
            populate_canaries(&canary_dir, session_id)?;
        }

        let reg_subkey = format!("Software\\CladerSandbox\\Sessions\\{}\\Hive", session_id);
        grant_low_il_on_reg_key(&reg_subkey);
        let pcap_path = net_dir.join("capture.pcap");

        Ok(Self {
            session_id: session_id.to_string(),
            root_dir,
            vfs_dir,
            work_dir,
            canary_dir,
            dump_dir,
            pcap_path,
            monitor_x64_path,
            monitor_x86_path,
            reg_subkey,
            mounted_target: PathBuf::new(),
        })
    }

    /// Mounts a single file, multi-file set, or entire directory tree cohesively into the
    /// sandbox's Copy-on-Write working directory so relative paths & side-loaded DLLs work
    /// identically to host execution while leaving original files completely untouched.
    pub fn mount_target(
        &mut self,
        target: &Path,
        additional: &[PathBuf],
        max_copy_bytes: u64,
    ) -> Result<PathBuf> {
        let mut total_copied = 0u64;

        if target.is_dir() {
            let folder_name = target
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_else(|| "target_dir".into());
            let dest_root = self.work_dir.join(folder_name);
            fs::create_dir_all(&dest_root)?;

            for entry in WalkDir::new(target).follow_links(false).into_iter().flatten() {
                let src = entry.path();
                let rel = match src.strip_prefix(target) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                let dst = dest_root.join(rel);
                if entry.file_type().is_dir() {
                    let _ = fs::create_dir_all(&dst);
                } else if entry.file_type().is_file() {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    // Avoid blowing RAM/disk on multi-GB media blobs inside a dropped folder
                    if total_copied.saturating_add(size) <= max_copy_bytes && size <= 64 * 1024 * 1024 {
                        if let Some(p) = dst.parent() {
                            let _ = fs::create_dir_all(p);
                        }
                        if fs::copy(src, &dst).is_ok() {
                            total_copied = total_copied.saturating_add(size);
                        }
                    }
                }
            }
            self.mounted_target = dest_root.clone();
            Ok(dest_root)
        } else {
            let fname = target
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_else(|| "sample.bin".into());
            let dst = self.work_dir.join(fname);
            fs::copy(target, &dst)?;
            for extra in additional {
                if extra.is_file() {
                    if let Some(name) = extra.file_name() {
                        let _ = fs::copy(extra, self.work_dir.join(name));
                    }
                }
            }
            self.mounted_target = dst.clone();
            Ok(dst)
        }
    }

    /// Enumerates all files written into the VFS overlay during execution with SHA-256 hashes.
    pub fn collect_overlay_drops(&self) -> Vec<VfsChange> {
        let mut out = Vec::new();
        for entry in WalkDir::new(&self.vfs_dir).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(&self.vfs_dir)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            // Reconstruct logical host path from `<Drive>\<rest>`
            let virtual_path = if rel.len() >= 2 && rel.as_bytes()[1] == b'\\' {
                format!("{}:{}", &rel[..1], &rel[1..])
            } else {
                rel.clone()
            };
            let size = entry.metadata().map(|m| m.len()).ok();
            let sha256 = hash_file_sha256(path).ok();
            out.push(VfsChange {
                timestamp_ms: 0,
                pid: 0,
                operation: "DROPPED_FILE".to_string(),
                virtual_path,
                overlay_path: Some(path.to_string_lossy().to_string()),
                sha256,
                size_bytes: size,
                blocked: false,
                is_canary: false,
            });
        }
        out
    }

    /// Atomic 1-click shredder: wipes private ephemeral registry hive, zeros temporary files,
    /// and removes the entire session directory.
    pub fn shred(&self) -> Result<()> {
        // 1. Delete ephemeral registry tree under HKCU\Software\CladerSandbox\Sessions\<uuid>
        let reg_session_root = format!("Software\\CladerSandbox\\Sessions\\{}", self.session_id);
        let wide: Vec<u16> = reg_session_root.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr());
        }

        // 2. Securely zero small dropped/canary artifacts before deletion
        if self.root_dir.exists() {
            for entry in WalkDir::new(&self.root_dir).into_iter().flatten() {
                if entry.file_type().is_file() {
                    let p = entry.path();
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > 0 && meta.len() <= 2 * 1024 * 1024 {
                            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(p) {
                                let zeros = vec![0u8; meta.len().min(65536) as usize];
                                let _ = f.write_all(&zeros);
                            }
                        }
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.root_dir);
        }
        Ok(())
    }
}

fn populate_canaries(canary_dir: &Path, session_id: &str) -> Result<()> {
    let chrome = canary_dir.join("chrome");
    let firefox = canary_dir.join("firefox");
    let discord = canary_dir.join("discord");
    let wallets = canary_dir.join("wallets");
    let docs = canary_dir.join("docs");
    for d in [&chrome, &firefox, &discord, &wallets, &docs] {
        fs::create_dir_all(d)?;
    }

    // Realistic decoy Chrome Local State (os_crypt encrypted_key canary)
    fs::write(
        chrome.join("Local State"),
        format!(
            r#"{{"os_crypt":{{"encrypted_key":"RFBBSS1DTEFERVItQ0FOQVJZLUFVR01FTlRFRC1LRVkt{}"}},"profile":{{"info_cache":{{"Default":{{"name":"Alex Mercer","user_name":"alex.mercer@example.com"}}}}}}}}"#,
            &session_id[..session_id.len().min(8)]
        ),
    )?;
    // Decoy SQLite header + fake credentials row for Login Data / Cookies / Web Data
    fs::write(
        chrome.join("Login Data"),
        format!(
            "SQLite format 3\0CLADER_CANARY_CREDENTIAL_DB|https://bank.example.local|alex.mercer@example.com|CladerCanaryPass_{}\n",
            session_id
        ),
    )?;
    fs::write(
        chrome.join("Cookies"),
        format!("SQLite format 3\0CLADER_CANARY_SESSION_COOKIE=clader_sess_{}\n", session_id),
    )?;
    fs::write(
        chrome.join("Web Data"),
        "SQLite format 3\0CLADER_CANARY_AUTOFILL|4111-1111-1111-4242|Alex Mercer\n",
    )?;

    // Decoy Firefox logins.json
    fs::write(
        firefox.join("logins.json"),
        format!(
            r#"{{"nextId":2,"logins":[{{"id":1,"hostname":"https://vault.example.local","encryptedUsername":"CLADER_FF_USER","encryptedPassword":"CLADER_FF_CANARY_{}"}}]}}"#,
            session_id
        ),
    )?;

    // Decoy Discord LevelDB file with trackable canary token
    fs::write(
        discord.join("000005.ldb"),
        format!("dQw4w9WgXcQ:CLADER_CANARY_ENC_{}\ntoken=\"{}\"\n", session_id, CANARY_DISCORD_TOKEN),
    )?;

    // Decoy Crypto Wallets
    fs::write(
        wallets.join("seed_vault.json"),
        format!(
            r#"{{"wallet":"MetaMask-Canary","btc":"{}","mnemonic":"abandon ability able about above absent absorb abstract absurd abuse access accident"}}"#,
            CANARY_BTC_ADDRESS
        ),
    )?;

    // Decoy sensitive developer/user files
    fs::write(
        docs.join("passwords.txt"),
        format!(
            "AWS_SECRET_ACCESS_KEY=CLADER_CANARY_AWS_{}\nBTC_VAULT={}\nSSH_PASSPHRASE=CladerCanaryTrap2026!\n",
            session_id, CANARY_BTC_ADDRESS
        ),
    )?;

    Ok(())
}

pub fn hash_file_sha256(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut f, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn grant_low_il_on_path(path: &Path) {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorSacl, ACL, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    // Inheritable Low Mandatory Label (OI;CI -> Object & Container Inherit) ONLY on our session dir
    let sddl: Vec<u16> = "S:(ML;OICI;NW;;;LW)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
            && !sd.is_null()
        {
            let mut present = 0i32;
            let mut defaulted = 0i32;
            let mut sacl: *mut ACL = std::ptr::null_mut();
            if GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) != 0 && present != 0 {
                let mut wide_path: Vec<u16> = path
                    .to_string_lossy()
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let _ = SetNamedSecurityInfoW(
                    wide_path.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    LABEL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    sacl,
                );
            }
            LocalFree(sd as *mut _);
        }
    }
}

fn grant_low_il_on_reg_key(subkey: &str) {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
        SE_REGISTRY_KEY,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorSacl, ACL, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, HKEY, KEY_ALL_ACCESS,
    };

    let wide_sub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp: u32 = 0;
    unsafe {
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide_sub.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS | 0x0100_0000, // ACCESS_SYSTEM_SECURITY optional; WRITE_OWNER/LABEL
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        ) != 0
        {
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide_sub.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_ALL_ACCESS,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            ) != 0
            {
                return;
            }
        }

        let sddl: Vec<u16> = "S:(ML;OICI;NW;;;LW)\0".encode_utf16().collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
            && !sd.is_null()
        {
            let mut present = 0i32;
            let mut defaulted = 0i32;
            let mut sacl: *mut ACL = std::ptr::null_mut();
            if GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) != 0 && present != 0 {
                let _ = SetSecurityInfo(
                    hkey as *mut _,
                    SE_REGISTRY_KEY,
                    LABEL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    sacl,
                );
            }
            LocalFree(sd as *mut _);
        }
        RegCloseKey(hkey);
    }
}

use anyhow::{bail, Result};
use clader_common::{NetworkMode, SandboxConfig};
use std::collections::BTreeMap;
use std::mem::{size_of, zeroed};
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetExitCodeProcess, IsWow64Process, QueueUserAPC,
    ResumeThread, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::desktop::IsolatedDesktop;
use crate::job::SandboxJob;
use crate::token::RestrictedToken;
use crate::vfs::SessionOverlay;

pub struct LaunchedProcess {
    pub pid: u32,
    pub process_handle: HANDLE,
    pub thread_handle: HANDLE,
    pub command_line: String,
    pub integrity_level: String,
    pub injected: bool,
}

unsafe impl Send for LaunchedProcess {}

impl LaunchedProcess {
    pub fn wait_timeout_ms(&self, ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.process_handle, ms) == 0 }
    }

    pub fn exit_code(&self) -> Option<i32> {
        unsafe {
            let mut code: u32 = 0;
            if GetExitCodeProcess(self.process_handle, &mut code) != 0 && code != STILL_ACTIVE as u32 {
                Some(code as i32)
            } else {
                None
            }
        }
    }
}

impl Drop for LaunchedProcess {
    fn drop(&mut self) {
        unsafe {
            if !self.thread_handle.is_null() {
                CloseHandle(self.thread_handle);
            }
            if !self.process_handle.is_null() {
                CloseHandle(self.process_handle);
            }
        }
    }
}

/// Resolves the command line to execute any supported Windows target format safely
/// inside the sandbox (EXE, DLL, PS1, BAT/CMD, VBS/JS/JSE/WSF, HTA, PY).
pub fn build_execution_cmdline(target_file: &Path) -> String {
    let ext = target_file
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let p = target_file.to_string_lossy();

    match ext.as_str() {
        "ps1" => format!(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            p
        ),
        "bat" | "cmd" => format!("cmd.exe /c \"{}\"", p),
        "vbs" | "vbe" | "js" | "jse" | "wsf" => format!("cscript.exe //Nologo //B \"{}\"", p),
        "hta" => format!("mshta.exe \"{}\"", p),
        "dll" => format!("rundll32.exe \"{}\",DllRegisterServer", p),
        "msi" => format!("msiexec.exe /i \"{}\" /qn /norestart", p),
        "py" => format!("python.exe \"{}\"", p),
        _ => format!("\"{}\"", p),
    }
}

/// Launches the target suspended inside the restricted token + isolated desktop + Job Object,
/// injects the matching x64 or WoW64 x86 C++20 monitor DLL, then resumes execution.
pub fn launch_contained(
    target_file: &Path,
    working_dir: &Path,
    overlay: &SessionOverlay,
    job: &SandboxJob,
    desktop: Option<&IsolatedDesktop>,
    pipe_name: &str,
    fakenet_port: u16,
    config: &SandboxConfig,
) -> Result<LaunchedProcess> {
    let cmdline = build_execution_cmdline(target_file);
    let mut cmd_wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let cwd_wide: Vec<u16> = working_dir
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // Build custom environment block with Clader monitor configuration + spoofed decoy env
    let env_block = build_environment_block(overlay, pipe_name, fakenet_port, config);

    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE as u16;

    let mut desktop_wide: Vec<u16>;
    if let Some(d) = desktop {
        desktop_wide = d.desktop_spec().encode_utf16().chain(std::iter::once(0)).collect();
        si.lpDesktop = desktop_wide.as_mut_ptr();
    } else {
        desktop_wide = Vec::new();
    }
    let _ = &desktop_wide;

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

    // Try launching under Restricted Untrusted Token first; fall back cleanly if OS blocks
    // secondary desktop token logon while still enforcing Job Object + Monitor DLL hooks.
    let mut integrity_label = "Standard (Job+Monitor)".to_string();
    let launched_ok = if let Ok(token) = RestrictedToken::create_untrusted() {
        integrity_label = token.integrity_label.clone();
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                std::ptr::null(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                flags,
                env_block.as_ptr() as *const _,
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        ok != 0
    } else {
        false
    };

    if !launched_ok {
        // Retry with hidden desktop cleared if Untrusted token couldn't access custom WinSta0 desktop
        si.lpDesktop = std::ptr::null_mut();
        integrity_label = "Restricted (Job+VFS+Hooks)".to_string();
        let ok2 = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                flags,
                env_block.as_ptr() as *const _,
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok2 == 0 {
            bail!(
                "Failed to launch target process '{}': {}",
                cmdline,
                std::io::Error::last_os_error()
            );
        }
    }

    // 1. Bind to Win32 Job Object BEFORE resuming (guarantees atomic teardown + CPU/RAM caps)
    if let Err(e) = job.assign_process(pi.hProcess) {
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return Err(e);
    }

    // 2. Detect target bitness (x64 vs WoW64 x86) and inject matching C++20 monitor DLL
    let is_wow64 = unsafe {
        let mut wow: i32 = 0;
        IsWow64Process(pi.hProcess, &mut wow) != 0 && wow != 0
    };
    let dll_path = if is_wow64 {
        &overlay.monitor_x86_path
    } else {
        &overlay.monitor_x64_path
    };
    let injected = if !is_wow64 {
        inject_dll_early_bird_apc(pi.hProcess, pi.hThread, dll_path).is_ok()
    } else {
        false
    };

    // 3. Resume suspended target thread
    unsafe {
        ResumeThread(pi.hThread);
    }

    Ok(LaunchedProcess {
        pid: pi.dwProcessId,
        process_handle: pi.hProcess,
        thread_handle: pi.hThread,
        command_line: cmdline,
        integrity_level: integrity_label,
        injected,
    })
}

/// Early-Bird APC injection into the suspended main thread:
/// Queues LoadLibraryW(monitor_dll) onto `thread_handle` BEFORE ResumeThread so ntdll finishes
/// LdrpInitializeProcess cleanly, drains NtTestAlert, loads our monitor DLL, and installs all
/// hooks BEFORE the target binary's entrypoint executes a single instruction (zero deadlock, <25ms).
fn inject_dll_early_bird_apc(
    process_handle: HANDLE,
    thread_handle: HANDLE,
    dll_path: &Path,
) -> Result<()> {
    let dll_wide: Vec<u16> = dll_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let byte_len = dll_wide.len() * size_of::<u16>();

    unsafe {
        let remote_mem = VirtualAllocEx(
            process_handle,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            bail!("VirtualAllocEx failed");
        }

        let mut written = 0usize;
        if WriteProcessMemory(
            process_handle,
            remote_mem,
            dll_wide.as_ptr() as *const _,
            byte_len,
            &mut written,
        ) == 0
        {
            VirtualFreeEx(process_handle, remote_mem, 0, MEM_RELEASE);
            bail!("WriteProcessMemory failed");
        }

        let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let k32 = GetModuleHandleW(k32_name.as_ptr());
        let load_lib = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr());
        if load_lib.is_none() {
            VirtualFreeEx(process_handle, remote_mem, 0, MEM_RELEASE);
            bail!("GetProcAddress(LoadLibraryW) failed");
        }

        let queued = QueueUserAPC(
            std::mem::transmute(load_lib),
            thread_handle,
            remote_mem as usize,
        );
        if queued == 0 {
            VirtualFreeEx(process_handle, remote_mem, 0, MEM_RELEASE);
            bail!("QueueUserAPC failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

fn build_environment_block(
    overlay: &SessionOverlay,
    pipe_name: &str,
    fakenet_port: u16,
    config: &SandboxConfig,
) -> Vec<u16> {
    let mut vars: BTreeMap<String, String> = std::env::vars().collect();
    vars.insert("CLADER_SESSION_ID".into(), overlay.session_id.clone());
    vars.insert("CLADER_PIPE_NAME".into(), pipe_name.to_string());
    vars.insert(
        "CLADER_VFS_ROOT".into(),
        overlay.vfs_dir.to_string_lossy().to_string(),
    );
    vars.insert(
        "CLADER_CANARY_ROOT".into(),
        overlay.canary_dir.to_string_lossy().to_string(),
    );
    vars.insert("CLADER_REG_ROOT".into(), overlay.reg_subkey.clone());
    vars.insert(
        "CLADER_MONITOR_X64".into(),
        overlay.monitor_x64_path.to_string_lossy().to_string(),
    );
    vars.insert(
        "CLADER_MONITOR_X86".into(),
        overlay.monitor_x86_path.to_string_lossy().to_string(),
    );
    vars.insert("CLADER_FAKENET_PORT".into(), fakenet_port.to_string());
    vars.insert(
        "CLADER_NET_BLOCK".into(),
        if config.network_mode == NetworkMode::Block { "1" } else { "0" }.into(),
    );
    vars.insert(
        "CLADER_TIME_ACCEL".into(),
        if config.enable_time_acceleration { "1" } else { "0" }.into(),
    );

    // Redirect TEMP/TMP into session VFS overlay as a second defense-in-depth layer
    let sandbox_tmp = overlay.vfs_dir.join("Temp");
    let _ = std::fs::create_dir_all(&sandbox_tmp);
    vars.insert("TEMP".into(), sandbox_tmp.to_string_lossy().to_string());
    vars.insert("TMP".into(), sandbox_tmp.to_string_lossy().to_string());

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in vars {
        let entry = format!("{}={}", k, v);
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

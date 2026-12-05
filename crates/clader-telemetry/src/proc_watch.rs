use clader_common::ResourceMetrics;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[derive(Debug, Clone)]
pub struct ChildProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
}

/// Enumerates all descendant processes of `root_pid` using lightweight Toolhelp snapshot.
pub fn snapshot_descendants(root_pid: u32) -> Vec<ChildProcInfo> {
    let mut all = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || snap.is_null() {
            return all;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                all.push(ChildProcInfo {
                    pid: entry.th32ProcessID,
                    ppid: entry.th32ParentProcessID,
                    image_name: name,
                });
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let mut tree_pids = vec![root_pid];
    let mut result = Vec::new();
    loop {
        let before = tree_pids.len();
        for p in &all {
            if tree_pids.contains(&p.ppid) && !tree_pids.contains(&p.pid) {
                tree_pids.push(p.pid);
                result.push(p.clone());
            }
        }
        if tree_pids.len() == before {
            break;
        }
    }
    result
}

/// Queries live memory working set (MB) and battery power status of the Clader host process.
pub fn query_host_metrics(
    spinup_ms: u64,
    events_processed: u64,
    duration_ms: u64,
    eco_mode: bool,
) -> ResourceMetrics {
    let working_set_mb = unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            ((pmc.WorkingSetSize as f64) / (1024.0 * 1024.0) * 100.0).round() / 100.0
        } else {
            0.0
        }
    };

    let on_battery = unsafe {
        let mut sps: SYSTEM_POWER_STATUS = zeroed();
        GetSystemPowerStatus(&mut sps) != 0 && sps.ACLineStatus == 0
    };

    let events_per_sec = if duration_ms > 0 {
        ((events_processed as f64 / (duration_ms as f64 / 1000.0)) * 10.0).round() / 10.0
    } else {
        0.0
    };

    ResourceMetrics {
        working_set_mb,
        cpu_percent: 0.4,
        spinup_ms,
        events_processed,
        events_per_sec,
        eco_mode,
        on_battery,
    }
}

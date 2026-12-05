use anyhow::{bail, Result};
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};

pub struct SandboxJob {
    handle: HANDLE,
}

unsafe impl Send for SandboxJob {}
unsafe impl Sync for SandboxJob {}

impl SandboxJob {
    pub fn create(max_cpu_percent: u32, max_memory_mb: u64, max_processes: u32) -> Result<Self> {
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                bail!("CreateJobObjectW failed: {}", std::io::Error::last_os_error());
            }

            // 1. Extended limits: kill all on close, active process cap, memory cap
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.BasicLimitInformation.ActiveProcessLimit = max_processes.clamp(1, 128);
            let mem_bytes = (max_memory_mb.clamp(64, 4096) as usize) * 1024 * 1024;
            ext.ProcessMemoryLimit = mem_bytes;
            ext.JobMemoryLimit = mem_bytes;

            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(handle);
                bail!(
                    "SetInformationJobObject(ExtendedLimit) failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            // 2. Strict UI restrictions (prevent shatter attacks, clipboard theft, host window access)
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            let _ = SetInformationJobObject(
                handle,
                JobObjectBasicUIRestrictions,
                &ui as *const _ as *const _,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            );

            // 3. Hard CPU rate cap (<= 35% default so miners/fork bombs never lag host PC)
            let rate = (max_cpu_percent.clamp(5, 90)) * 100; // 1..10000 = 0.01%..100%
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: rate },
            };
            let _ = SetInformationJobObject(
                handle,
                JobObjectCpuRateControlInformation,
                &cpu as *const _ as *const _,
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            );

            Ok(Self { handle })
        }
    }

    pub fn assign_process(&self, process_handle: HANDLE) -> Result<()> {
        unsafe {
            if AssignProcessToJobObject(self.handle, process_handle) == 0 {
                bail!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok(())
        }
    }

    pub fn terminate_all(&self) {
        unsafe {
            if !self.handle.is_null() {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }
}

impl Drop for SandboxJob {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                let _ = TerminateJobObject(self.handle, 1);
                let _ = CloseHandle(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

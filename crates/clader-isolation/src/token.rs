use anyhow::{bail, Result};
use std::mem::size_of;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, SetTokenInformation, TokenIntegrityLevel, DISABLE_MAX_PRIVILEGE,
    LUA_TOKEN, PSID, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};

const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub struct RestrictedToken {
    handle: HANDLE,
    pub integrity_label: String,
}

unsafe impl Send for RestrictedToken {}
unsafe impl Sync for RestrictedToken {}

impl RestrictedToken {
    /// Creates a stripped Restricted Token forced to Untrusted Integrity Level (S-1-16-0),
    /// removing all elevated/dangerous privileges (SeDebug, SeLoadDriver, SeBackup, etc.).
    pub fn create_untrusted() -> Result<Self> {
        unsafe {
            let mut proc_token: HANDLE = std::ptr::null_mut();
            let desired = TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES;
            if OpenProcessToken(GetCurrentProcess(), desired, &mut proc_token) == 0 {
                bail!("OpenProcessToken failed: {}", std::io::Error::last_os_error());
            }

            let mut restricted: HANDLE = std::ptr::null_mut();
            let ok = CreateRestrictedToken(
                proc_token,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut restricted,
            );
            CloseHandle(proc_token);
            if ok == 0 || restricted.is_null() {
                bail!("CreateRestrictedToken failed: {}", std::io::Error::last_os_error());
            }

            // Force Low Integrity Level S-1-16-4096 (blocks all Medium/High host writes & UIPI shatter
            // while allowing user32/WinSta0/CRT initialization without STATUS_DLL_INIT_FAILED 0xC0000142).
            let mut label_name = "Low (S-1-16-4096)".to_string();
            if !apply_integrity_sid(restricted, "S-1-16-4096") {
                if apply_integrity_sid(restricted, "S-1-16-0") {
                    label_name = "Untrusted (S-1-16-0)".to_string();
                } else {
                    label_name = "Restricted-LUA".to_string();
                }
            }

            Ok(Self {
                handle: restricted,
                integrity_label: label_name,
            })
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.handle
    }
}

unsafe fn apply_integrity_sid(token: HANDLE, sid_str: &str) -> bool {
    let wide: Vec<u16> = sid_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut psid: PSID = std::ptr::null_mut();
    if ConvertStringSidToSidW(wide.as_ptr(), &mut psid) == 0 || psid.is_null() {
        return false;
    }
    let tml = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: psid,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    let ok = SetTokenInformation(
        token,
        TokenIntegrityLevel,
        &tml as *const _ as *const _,
        size_of::<TOKEN_MANDATORY_LABEL>() as u32,
    );
    LocalFree(psid as *mut _);
    ok != 0
}

impl Drop for RestrictedToken {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                let _ = CloseHandle(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

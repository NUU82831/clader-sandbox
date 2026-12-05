use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_ENUMERATE, DESKTOP_HOOKCONTROL,
    DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, DESKTOP_WRITEOBJECTS, HDESK,
};

pub struct IsolatedDesktop {
    handle: HDESK,
    pub name: String,
}

unsafe impl Send for IsolatedDesktop {}
unsafe impl Sync for IsolatedDesktop {}

impl IsolatedDesktop {
    pub fn create(session_id: &str) -> Result<Self> {
        let name = format!("CladerDesk_{}", &session_id[..session_id.len().min(12)]);
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let access = DESKTOP_CREATEWINDOW
            | DESKTOP_ENUMERATE
            | DESKTOP_HOOKCONTROL
            | DESKTOP_READOBJECTS
            | DESKTOP_WRITEOBJECTS
            | DESKTOP_SWITCHDESKTOP;

        // Grant Low-IL sandboxed processes access to this isolated hidden desktop only
        let sddl: Vec<u16> = "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)\0".encode_utf16().collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

        unsafe {
            let has_sd = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) != 0;

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: if has_sd { sd } else { std::ptr::null_mut() },
                bInheritHandle: 0,
            };

            let handle = CreateDesktopW(
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                access,
                if has_sd { &mut sa } else { std::ptr::null() },
            );
            if has_sd && !sd.is_null() {
                LocalFree(sd as *mut _);
            }
            if handle.is_null() {
                bail!("CreateDesktopW failed: {}", std::io::Error::last_os_error());
            }
            Ok(Self { handle, name })
        }
    }

    pub fn desktop_spec(&self) -> String {
        format!("WinSta0\\{}", self.name)
    }
}

impl Drop for IsolatedDesktop {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                let _ = CloseDesktop(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

pub mod desktop;
pub mod fakenet;
pub mod job;
pub mod launcher;
pub mod token;
pub mod vfs;

pub const MONITOR_DLL_X64: &[u8] = include_bytes!("../../../assets/bin/clader_monitor_x64.dll");
pub const MONITOR_DLL_X86: &[u8] = include_bytes!("../../../assets/bin/clader_monitor_x86.dll");

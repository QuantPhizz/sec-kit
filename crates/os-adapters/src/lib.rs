//! Standard-configuration host posture adapters.
//!
//! Platform modules contain both the command invocation and pure parser
//! functions. Parsers are public so Linux/Windows fixtures are exercised on
//! every development machine and CI runner.

pub mod command;
pub mod linux;
pub mod macos;
pub mod windows;

use sec_kit_core::{AuditRun, Profile};

/// Host posture provider for one operating system family.
pub trait OsAdapter: Send + Sync {
    fn platform(&self) -> &'static str;
    fn audit(&self, profile: Profile) -> AuditRun;
}

/// Adapter for the host the binary is running on.
pub fn current() -> Box<dyn OsAdapter> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsAdapter)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxAdapter)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsAdapter)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Box::new(UnsupportedAdapter)
    }
}

/// Fallback used on platforms outside the supported matrix.
pub struct UnsupportedAdapter;

impl OsAdapter for UnsupportedAdapter {
    fn platform(&self) -> &'static str {
        "unsupported"
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        let mut run = AuditRun::new();
        run.error("host audits support macOS, Linux, and Windows only");
        run
    }
}

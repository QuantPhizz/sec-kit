//! Standard-configuration host posture adapters.
//!
//! Platform modules implement [`OsAdapter`]; the pure parsers in [`host`] are
//! exercised on every OS so Linux/Windows fixtures run in CI on macOS.

pub mod audit;
pub mod command;
pub mod extensions;
pub mod guard;
pub mod guides;
pub mod host;
pub mod linux;
pub mod macos;
pub mod privacy;
pub mod windows;

#[cfg(windows)]
mod win_tcp;

use sec_kit_core::{AuditRun, Profile};

pub use audit::HostAuditSuite;
pub use guard::GuardStatus;
pub use host::{
    AI_DEV_PORTS, DiskEncryptionStatus, FirewallStatus, ListeningPort, PersistenceEntry,
    RemoteAccessTool, SshHygiene,
};
pub use privacy::{PrivacyGrant, SensorKind};

/// Host posture provider for one operating system family (Spec 02 §5).
pub trait OsAdapter: Send + Sync {
    fn platform(&self) -> &'static str;
    fn disk_encryption(&self) -> DiskEncryptionStatus;
    fn firewall_status(&self) -> Option<FirewallStatus>;
    fn list_persistence(&self) -> Vec<PersistenceEntry>;
    fn list_listening_ports(&self) -> Vec<ListeningPort>;
    fn inspect_ssh_hygiene(&self) -> SshHygiene;
    /// Active unattended remote-access services, when the platform exposes them.
    fn active_remote_access_services(&self) -> Vec<String> {
        Vec::new()
    }
    /// Browser extensions as `(browser, id, name, permissions)`.
    fn list_browser_extensions(&self) -> Vec<(String, String, String, Vec<String>)> {
        Vec::new()
    }
    /// `Some(true)` when encrypted DNS is enabled, `Some(false)` when disabled,
    /// `None` when the platform does not expose it.
    fn encrypted_dns(&self) -> Option<bool> {
        None
    }
    /// Full read-only audit for a profile tier.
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

    fn disk_encryption(&self) -> DiskEncryptionStatus {
        DiskEncryptionStatus::Unknown("unsupported platform".to_owned())
    }

    fn firewall_status(&self) -> Option<FirewallStatus> {
        None
    }

    fn list_persistence(&self) -> Vec<PersistenceEntry> {
        Vec::new()
    }

    fn list_listening_ports(&self) -> Vec<ListeningPort> {
        Vec::new()
    }

    fn inspect_ssh_hygiene(&self) -> SshHygiene {
        SshHygiene::default()
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        let mut run = AuditRun::new();
        run.error("host audits support macOS, Linux, and Windows only");
        run
    }
}

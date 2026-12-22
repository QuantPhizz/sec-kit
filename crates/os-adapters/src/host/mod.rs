//! Family Shield host checks shared across platforms.
//!
//! Discovery is platform-specific; every parser and rule evaluator here is pure
//! so fixtures execute on all development machines and CI runners.

mod findings;
mod parsers;

#[cfg(test)]
mod tests;

pub use findings::{
    AI_DEV_PORTS, SHIELD_DOMAIN, browser_extension_findings, dedupe_listeners,
    dns_integrity_findings, is_apple_system_daemon, is_remote_admin_port, local_port_findings,
    persistence_findings, remote_access_findings, shield_findings, ssh_findings,
    wildcard_listener_findings, worst,
};
pub use parsers::{
    discover_autostart, discover_launchd, discover_systemd, hosts_overrides_at, inspect_ssh,
    parse_chromium_extension, parse_desktop_entry, parse_hosts_overrides, parse_launchd_plist,
    parse_ssh_config, parse_systemd_unit, split_command,
};

/// Disk encryption state per volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskEncryptionStatus {
    Encrypted { mechanism: String },
    Unencrypted,
    Unknown(String),
}

/// Host firewall state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallStatus {
    pub enabled: bool,
    pub stealth: Option<bool>,
    pub block_all: Option<bool>,
    /// Frontend that produced the state (`ufw`, `firewalld`, `socketfilterfw`, ...).
    pub frontend: String,
}

/// One startup/persistence entry discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceEntry {
    /// Launchd label, systemd unit, registry value, or scheduled task name.
    pub name: String,
    /// Executable or command line.
    pub program: String,
    /// Arguments, already split.
    pub arguments: Vec<String>,
    /// Where the entry is defined.
    pub source: String,
    /// Code-signature state when it could be evaluated.
    pub signature: SignatureState,
    /// Unattended remote-access vendor, when detected.
    pub remote_access: Option<RemoteAccessTool>,
}

/// Code signature evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureState {
    Valid,
    Invalid,
    Unsigned,
    Unknown,
}

impl SignatureState {
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureState::Valid => "valid",
            SignatureState::Invalid => "invalid",
            SignatureState::Unsigned => "unsigned",
            SignatureState::Unknown => "unknown",
        }
    }
}

/// Unattended remote-access tooling that Family Shield flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAccessTool {
    AnyDesk,
    TeamViewer,
    RustDesk,
    ScreenConnect,
    Splashtop,
    LogMeIn,
}

impl RemoteAccessTool {
    pub const fn as_str(self) -> &'static str {
        match self {
            RemoteAccessTool::AnyDesk => "AnyDesk",
            RemoteAccessTool::TeamViewer => "TeamViewer",
            RemoteAccessTool::RustDesk => "RustDesk",
            RemoteAccessTool::ScreenConnect => "ScreenConnect",
            RemoteAccessTool::Splashtop => "Splashtop",
            RemoteAccessTool::LogMeIn => "LogMeIn",
        }
    }

    pub fn detect(haystack: &str) -> Option<Self> {
        let lower = haystack.to_ascii_lowercase();
        // LogMeIn owns GoToMeeting / GoToWebinar video-conferencing apps whose
        // updater LaunchAgents (`com.logmein.GoToMeeting.G2MUpdate`) are not
        // unattended remote-control daemons.
        let is_goto_meeting = lower.contains("gotomeeting")
            || lower.contains("g2mupdate")
            || lower.contains("gotowebinar")
            || lower.contains("gotoopener");
        const TABLE: &[(&str, RemoteAccessTool)] = &[
            ("anydesk", RemoteAccessTool::AnyDesk),
            ("teamviewer", RemoteAccessTool::TeamViewer),
            ("rustdesk", RemoteAccessTool::RustDesk),
            ("screenconnect", RemoteAccessTool::ScreenConnect),
            ("splashtop", RemoteAccessTool::Splashtop),
            ("logmein", RemoteAccessTool::LogMeIn),
        ];
        TABLE
            .iter()
            .find(|(needle, _)| {
                if *needle == "logmein" && is_goto_meeting {
                    return false;
                }
                lower.contains(needle)
            })
            .map(|(_, tool)| *tool)
    }
}

/// A TCP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPort {
    pub address: String,
    pub port: u16,
    pub process: String,
}

impl ListeningPort {
    pub fn all_interfaces(&self) -> bool {
        matches!(self.address.as_str(), "" | "*" | "0.0.0.0" | "::" | "[::]") // sec-kit:ignore
    }
}

/// SSH key and configuration hygiene.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshHygiene {
    /// `~/.ssh` exists.
    pub ssh_dir_present: bool,
    /// `~/.ssh` permissions are 0700 or stricter.
    pub dir_private: bool,
    /// Private key files with permissions wider than 0600.
    pub loose_keys: Vec<String>,
    /// `KexAlgorithms` lines found in `~/.ssh/config`.
    pub kex_algorithms: Vec<String>,
    /// Parsed `~/.ssh/config` block count.
    pub config_blocks: usize,
}

impl SshHygiene {
    /// True when a hybrid post-quantum KEX is configured.
    pub fn has_pq_kex(&self) -> bool {
        self.kex_algorithms.iter().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("mlkem768x25519-sha256") || lower.contains("sntrup761x25519-sha512")
        })
    }
}

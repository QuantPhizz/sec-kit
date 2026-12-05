//! `HostAuditSuite` — Spec 02 §5 suite entrypoint.

use sec_kit_core::{AuditRun, Finding, ScanConfig};

use crate::host::{self, DiskEncryptionStatus, FirewallStatus, ListeningPort};
use crate::{OsAdapter, current};

/// Aggregates the standardized host checks behind one suite.
pub struct HostAuditSuite;

impl HostAuditSuite {
    /// Run the host audit for the requested profile.
    pub async fn run(&self, config: &ScanConfig) -> Vec<Finding> {
        current().run_findings(config)
    }

    /// Synchronous variant used by the CLI where no async runtime is needed.
    pub fn run_sync(&self, config: &ScanConfig) -> AuditRun {
        current().audit(config.profile)
    }
}

/// Extension used by the suite to turn adapter facts into findings.
pub trait HostFacts {
    fn run_findings(&self, config: &ScanConfig) -> Vec<Finding>;
}

impl<T: OsAdapter + ?Sized> HostFacts for T {
    fn run_findings(&self, config: &ScanConfig) -> Vec<Finding> {
        let mut findings = Vec::new();

        if config.profile.includes(sec_kit_core::Profile::Family) {
            findings.extend(encryption_findings(&self.disk_encryption()));
            findings.extend(firewall_findings(self.firewall_status().as_ref()));

            let persistence = self.list_persistence();
            let listeners = self.list_listening_ports();
            let ssh = self.inspect_ssh_hygiene();
            findings.extend(host::shield_findings(
                &persistence,
                &self.active_remote_access_services(),
                &self.list_browser_extensions(),
                &listeners,
                &ssh,
                self.encrypted_dns(),
                &host::hosts_overrides_at(std::path::Path::new(hosts_path())),
            ));
        }

        findings
    }
}

/// Build findings for disk encryption state.
pub fn encryption_findings(status: &DiskEncryptionStatus) -> Vec<Finding> {
    match status {
        DiskEncryptionStatus::Encrypted { .. } => Vec::new(),
        DiskEncryptionStatus::Unknown(_) => Vec::new(),
        DiskEncryptionStatus::Unencrypted => vec![
            Finding::named(
                "OS-001",
                "Disk encryption is disabled",
                sec_kit_core::Severity::Critical,
            )
            .with_min_profile(sec_kit_core::Profile::Family)
            .with_plain_summary(
                "Your disk is not encrypted. Anyone who gets hold of the computer can read your files without needing your password.",
            )
            .with_technical_detail("the startup volume reports no active encryption".to_owned())
            .with_location("startup disk")
            .with_remediation(
                "Enable FileVault (macOS), LUKS (Linux), or BitLocker (Windows) and store the recovery key safely.",
            )
            .with_compliance_tag("SOC2-CC6.1"),
        ],
    }
}

/// Build findings for firewall state.
pub fn firewall_findings(status: Option<&FirewallStatus>) -> Vec<Finding> {
    let Some(status) = status else {
        return Vec::new();
    };
    let mut findings = Vec::new();

    if !status.enabled {
        findings.push(
            Finding::named(
                "OS-002",
                "Host firewall is disabled",
                sec_kit_core::Severity::High,
            )
            .with_min_profile(sec_kit_core::Profile::Family)
            .with_plain_summary(
                "The built-in firewall is turned off, so other devices on the network can try to connect to services on this computer.",
            )
            .with_technical_detail(format!("{} reports the firewall disabled", status.frontend))
            .with_remediation("Enable the host firewall with a default-deny inbound policy.")
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    if status.stealth == Some(false) {
        findings.push(
            Finding::named(
                "OS-002",
                "Firewall stealth mode is disabled",
                sec_kit_core::Severity::Low,
            )
            .with_min_profile(sec_kit_core::Profile::Family)
            .with_plain_summary(
                "This computer answers network probes instead of ignoring them, which makes it easier to find.",
            )
            .with_technical_detail(format!("{} reports stealth mode off", status.frontend))
            .with_remediation("Enable stealth mode in the firewall settings.")
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    if status.block_all == Some(false) {
        findings.push(
            Finding::named(
                "OS-002",
                "Firewall does not block non-essential inbound traffic",
                sec_kit_core::Severity::Low,
            )
            .with_min_profile(sec_kit_core::Profile::Family)
            .with_plain_summary("The firewall allows more inbound traffic than necessary.")
            .with_technical_detail(format!("{} reports block-all disabled", status.frontend))
            .with_remediation(
                "Enable block-all mode unless a specific inbound service is required.",
            )
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    findings
}

fn hosts_path() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        r"C:\Windows\System32\drivers\etc\hosts"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "/etc/hosts"
    }
}

/// Convert `lsof`-style listener text into core listener records.
pub fn listeners_from_lsof(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() || tokens[0] == "COMMAND" {
            continue;
        }
        let Some(index) = tokens.iter().position(|token| *token == "TCP") else {
            continue;
        };
        let Some(address) = tokens.get(index + 1) else {
            continue;
        };
        let Some((host, port)) = split_address(address) else {
            continue;
        };
        ports.push(ListeningPort {
            address: host,
            port,
            process: tokens[0].to_owned(),
        });
    }
    ports
}

/// Convert `netstat` listener text into core listener records.
pub fn listeners_from_netstat(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 || !tokens[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if !tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case("LISTENING"))
        {
            continue;
        }
        let Some((host, port)) = split_address(tokens[1]) else {
            continue;
        };
        ports.push(ListeningPort {
            address: host,
            port,
            process: String::new(),
        });
    }
    ports
}

fn split_address(address: &str) -> Option<(String, u16)> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return Some((host.to_owned(), tail.strip_prefix(':')?.parse().ok()?));
    }
    let (host, port) = address.rsplit_once(':')?;
    Some((host.to_owned(), port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::SignatureState;
    use sec_kit_core::Severity;

    #[test]
    fn unencrypted_disk_is_critical() {
        let findings = encryption_findings(&DiskEncryptionStatus::Unencrypted);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "OS-001");
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn encrypted_disk_is_clean() {
        assert!(
            encryption_findings(&DiskEncryptionStatus::Encrypted {
                mechanism: "FileVault".to_owned()
            })
            .is_empty()
        );
    }

    #[test]
    fn disabled_firewall_is_high() {
        let status = FirewallStatus {
            enabled: false,
            stealth: Some(false),
            block_all: Some(false),
            frontend: "socketfilterfw".to_owned(),
        };
        let findings = firewall_findings(Some(&status));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.severity == Severity::High));
    }

    #[test]
    fn parses_lsof_listeners() {
        let text = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nsshd 120 root 3u IPv4 0x1 0t0 TCP *:22 (LISTEN)\n";
        let ports = listeners_from_lsof(text);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 22);
        assert!(ports[0].all_interfaces());
    }

    #[test]
    fn parses_netstat_listeners() {
        let text = "  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING    4\n  TCP    127.0.0.1:5000 0.0.0.0:0    LISTENING    9\n"; // sec-kit:ignore
        let ports = listeners_from_netstat(text);
        assert_eq!(ports.len(), 2);
        assert!(ports[0].all_interfaces());
        assert!(!ports[1].all_interfaces());
    }

    #[test]
    fn persistence_entry_type_is_constructible() {
        let entry = crate::host::PersistenceEntry {
            name: "x".to_owned(),
            program: "/bin/x".to_owned(),
            arguments: Vec::new(),
            source: "/Library/LaunchAgents/x.plist".to_owned(),
            signature: SignatureState::Unsigned,
            remote_access: None,
        };
        assert_eq!(entry.name, "x");
    }
}

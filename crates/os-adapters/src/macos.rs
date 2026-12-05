//! Standard macOS host posture checks.
//!
//! Commands are invoked from absolute paths with fixed argument slices. Parsers
//! are pure and unit-tested so regressions surface on any OS.

use std::collections::BTreeMap;

use sec_kit_core::{AuditRun, Category, Finding, Profile, Severity};

use crate::OsAdapter;
use crate::command::{self, CommandOutput};

const FDESETUP: &str = "/usr/bin/fdesetup";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const SPCTL: &str = "/usr/sbin/spctl";
const DEFAULTS: &str = "/usr/bin/defaults";
const LAUNCHCTL: &str = "/bin/launchctl";
const LSOF: &str = "/usr/sbin/lsof";
const SW_VERS: &str = "/usr/bin/sw_vers";

/// Oldest macOS major release treated as supported by this baseline.
const MIN_SUPPORTED_MACOS_MAJOR: u32 = 13;

pub struct MacOsAdapter;

impl OsAdapter for MacOsAdapter {
    fn platform(&self) -> &'static str {
        "macos"
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        audit_host()
    }
}

pub fn audit_host() -> AuditRun {
    let mut run = AuditRun::new();
    check_filevault(&mut run);
    check_sip(&mut run);
    check_firewall(&mut run);
    check_gatekeeper(&mut run);
    check_automatic_updates(&mut run);
    check_auto_login(&mut run);
    check_guest_account(&mut run);
    check_remote_login(&mut run);
    check_screen_sharing(&mut run);
    check_listeners(&mut run);
    check_os_version(&mut run);
    run
}

fn check_filevault(run: &mut AuditRun) {
    let output = command::run(FDESETUP, &["status"]);
    let Some(enabled) = from_output(run, &output, parse_filevault) else {
        return;
    };
    if enabled {
        return;
    }
    run.findings.push(
        Finding::new(
            "OS-MAC-FILEVAULT-001",
            "FileVault disk encryption is disabled",
            Severity::Critical,
            Category::Cryptography,
        )
        .with_summary("The startup disk is not encrypted, so physical access exposes all local data.")
        .with_evidence("fdesetup status reports FileVault is Off")
        .with_remediation("Enable FileVault in System Settings > Privacy & Security > FileVault and escrow the recovery key.")
        .with_location("startup disk")
        .with_tag("at-rest"),
    );
}

fn check_sip(run: &mut AuditRun) {
    let output = command::run(CSRUTIL, &["status"]);
    let Some(enabled) = from_output(run, &output, parse_sip) else {
        return;
    };
    if enabled {
        return;
    }
    run.findings.push(
        Finding::new(
            "OS-MAC-SIP-001",
            "System Integrity Protection is disabled",
            Severity::High,
            Category::OsHardening,
        )
        .with_summary("SIP protects system binaries and configuration from modification by privileged processes.")
        .with_evidence("csrutil status reports disabled")
        .with_remediation("Boot into Recovery, run `csrutil enable`, and reboot.")
        .with_tag("platform-integrity"),
    );
}

fn check_firewall(run: &mut AuditRun) {
    let global = command::run(SOCKETFILTERFW, &["--getglobalstate"]);
    if let Some(false) = from_output(run, &global, parse_firewall_global) {
        run.findings.push(
            Finding::new(
                "OS-MAC-FW-001",
                "Application firewall is disabled",
                Severity::High,
                Category::Network,
            )
            .with_summary("Inbound connections are not filtered by the application firewall.")
            .with_evidence("socketfilterfw reports the firewall is disabled")
            .with_remediation("Enable the firewall in System Settings > Network > Firewall.")
            .with_tag("ingress"),
        );
    }

    let stealth = command::run(SOCKETFILTERFW, &["--getstealthmode"]);
    if let Some(enabled) = from_output(run, &stealth, parse_stealth_mode)
        && !enabled
    {
        run.findings.push(
            Finding::new(
                "OS-MAC-FW-002",
                "Firewall stealth mode is disabled",
                Severity::Low,
                Category::Network,
            )
            .with_summary("The host answers probe traffic instead of silently dropping it.")
            .with_remediation("Enable stealth mode in the firewall options.")
            .with_tag("ingress"),
        );
    }

    let block_all = command::run(SOCKETFILTERFW, &["--getblockall"]);
    if let Some(enabled) = from_output(run, &block_all, parse_block_all)
        && !enabled
    {
        run.findings.push(
            Finding::new(
                "OS-MAC-FW-003",
                "Firewall does not block all non-essential inbound traffic",
                Severity::Low,
                Category::Network,
            )
            .with_summary(
                "Block-all mode is off, so signed Apple services may accept inbound connections.",
            )
            .with_remediation(
                "Enable block-all mode unless a specific inbound service is required.",
            )
            .with_tag("ingress"),
        );
    }
}

fn check_gatekeeper(run: &mut AuditRun) {
    let output = command::run(SPCTL, &["--status"]);
    let Some(enabled) = from_output(run, &output, parse_gatekeeper) else {
        return;
    };
    if enabled {
        return;
    }
    run.findings.push(
        Finding::new(
            "OS-MAC-GATEKEEPER-001",
            "Gatekeeper assessments are disabled",
            Severity::Medium,
            Category::OsHardening,
        )
        .with_summary("Unsigned or unnotarised applications can launch without an assessment.")
        .with_evidence("spctl --status reports assessments disabled")
        .with_remediation("Re-enable Gatekeeper with `spctl --master-enable` (requires admin).")
        .with_tag("platform-integrity"),
    );
}

fn check_automatic_updates(run: &mut AuditRun) {
    let output = command::run(
        DEFAULTS,
        &["read", "/Library/Preferences/com.apple.SoftwareUpdate"],
    );
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;
    let text = output.combined();

    if parse_defaults_bool(&text, "AutomaticCheckEnabled") == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-MAC-UPDATES-001",
                "Automatic update checks are disabled",
                Severity::Medium,
                Category::OsHardening,
            )
            .with_summary("The host does not check for security updates automatically.")
            .with_remediation(
                "Enable automatic update checks in System Settings > General > Software Update.",
            )
            .with_tag("patching"),
        );
    }
    if parse_defaults_bool(&text, "CriticalUpdateInstall") == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-MAC-UPDATES-002",
                "Critical security updates are not installed automatically",
                Severity::High,
                Category::OsHardening,
            )
            .with_summary(
                "Critical fixes wait for manual installation, extending exposure windows.",
            )
            .with_remediation("Enable automatic security responses and critical updates.")
            .with_tag("patching"),
        );
    }
    if parse_defaults_bool(&text, "AutomaticDownload") == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-MAC-UPDATES-003",
                "Automatic update downloads are disabled",
                Severity::Low,
                Category::OsHardening,
            )
            .with_summary("Updates are not pre-staged, delaying installation.")
            .with_remediation("Enable automatic downloads for updates.")
            .with_tag("patching"),
        );
    }
}

fn check_auto_login(run: &mut AuditRun) {
    let output = command::run(
        DEFAULTS,
        &[
            "read",
            "/Library/Preferences/com.apple.loginwindow",
            "autoLoginUser",
        ],
    );
    if output.missing || !output.success {
        // Absence of the key means auto-login is disabled.
        run.checks_run += 1;
        return;
    }
    run.checks_run += 1;
    let user = output.stdout.trim();
    if user.is_empty() || user == "0" {
        return;
    }
    run.findings.push(
        Finding::new(
            "OS-MAC-LOGIN-001",
            "Automatic login is enabled",
            Severity::High,
            Category::AccessControl,
        )
        .with_summary("The host signs a user in without a password after boot, defeating disk encryption pre-boot protection.")
        .with_evidence("autoLoginUser is configured")
        .with_remediation("Disable automatic login in System Settings > Users & Groups.")
        .with_tag("authentication"),
    );
}

fn check_guest_account(run: &mut AuditRun) {
    let output = command::run(
        DEFAULTS,
        &[
            "read",
            "/Library/Preferences/com.apple.loginwindow",
            "GuestEnabled",
        ],
    );
    if output.missing || !output.success {
        run.checks_run += 1;
        return;
    }
    run.checks_run += 1;
    if parse_scalar_bool(output.stdout.trim()) == Some(true) {
        run.findings.push(
            Finding::new(
                "OS-MAC-GUEST-001",
                "Guest account is enabled",
                Severity::Medium,
                Category::AccessControl,
            )
            .with_summary("A passwordless guest session is available at the login window.")
            .with_remediation("Disable the guest account in System Settings > Users & Groups.")
            .with_tag("authentication"),
        );
    }
}

fn check_remote_login(run: &mut AuditRun) {
    let output = command::run(LAUNCHCTL, &["print", "system/com.openssh.sshd"]);
    if output.missing {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;
    if output.success {
        run.findings.push(
            Finding::new(
                "OS-MAC-SSH-001",
                "Remote Login (SSH) is enabled",
                Severity::High,
                Category::AccessControl,
            )
            .with_summary("The SSH daemon is loaded and accepts remote sessions.")
            .with_evidence("launchd service com.openssh.sshd is active")
            .with_remediation("Disable Remote Login in System Settings > General > Sharing.")
            .with_tag("remote-access"),
        );
    }
}

fn check_screen_sharing(run: &mut AuditRun) {
    let output = command::run(LAUNCHCTL, &["print", "system/com.apple.screensharing"]);
    if output.missing {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;
    if output.success {
        run.findings.push(
            Finding::new(
                "OS-MAC-VNC-001",
                "Screen Sharing is enabled",
                Severity::Medium,
                Category::AccessControl,
            )
            .with_summary("A remote screen-sharing service is listening on this host.")
            .with_evidence("launchd service com.apple.screensharing is active")
            .with_remediation("Disable Screen Sharing in System Settings > General > Sharing.")
            .with_tag("remote-access"),
        );
    }
}

fn check_listeners(run: &mut AuditRun) {
    let output = command::run(LSOF, &["-nP", "-iTCP", "-sTCP:LISTEN"]);
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;

    let listeners = parse_lsof_listeners(&output.stdout);
    let mut reported = 0usize;
    for listener in listeners.values() {
        if !listener.all_interfaces || reported >= 20 {
            continue;
        }
        reported += 1;
        let severity = if is_remote_admin_port(listener.port) {
            Severity::High
        } else {
            Severity::Medium
        };
        run.findings.push(
            Finding::new(
                "OS-MAC-LISTEN-001",
                "Service is listening on all network interfaces",
                severity,
                Category::Network,
            )
            .with_summary(
                "A local service accepts connections from adjacent networks, not just loopback.",
            )
            .with_evidence(format!(
                "{} listening on *:{}",
                listener.process, listener.port
            ))
            .with_location(format!("0.0.0.0:{}", listener.port)) // sec-kit:ignore
            .with_remediation("Bind the service to 127.0.0.1 or restrict it with the firewall.")
            .with_tag("exposure"),
        );
    }
}

fn check_os_version(run: &mut AuditRun) {
    let output = command::run(SW_VERS, &["-productVersion"]);
    let Some((major, minor, patch)) = from_output(run, &output, parse_os_version) else {
        return;
    };
    if major < MIN_SUPPORTED_MACOS_MAJOR {
        run.findings.push(
            Finding::new(
                "OS-MAC-EOL-001",
                "macOS release is outside the supported baseline",
                Severity::High,
                Category::OsHardening,
            )
            .with_summary(
                "The host runs a macOS major release that no longer receives security updates.",
            )
            .with_evidence(format!("macOS {major}.{minor}.{patch}"))
            .with_remediation("Upgrade to a supported macOS release.")
            .with_tag("patching"),
        );
    }
}

fn from_output<T>(
    run: &mut AuditRun,
    output: &CommandOutput,
    parser: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    if output.missing {
        run.checks_skipped += 1;
        run.error(format!("missing required binary: {}", output.program));
        return None;
    }
    let parsed = parser(&output.combined());
    if parsed.is_some() {
        run.checks_run += 1;
    } else {
        run.checks_skipped += 1;
        run.error(format!(
            "could not parse output from {}: {}",
            output.program,
            output
                .combined()
                .trim()
                .chars()
                .take(160)
                .collect::<String>()
        ));
    }
    parsed
}

/// `fdesetup status` output parser.
pub fn parse_filevault(text: &str) -> Option<bool> {
    if text.contains("FileVault is On") {
        Some(true)
    } else if text.contains("FileVault is Off") {
        Some(false)
    } else {
        None
    }
}

/// `csrutil status` output parser.
pub fn parse_sip(text: &str) -> Option<bool> {
    if text.contains("System Integrity Protection status: enabled") {
        Some(true)
    } else if text.contains("System Integrity Protection status: disabled") {
        Some(false)
    } else {
        None
    }
}

/// `socketfilterfw --getglobalstate` output parser.
pub fn parse_firewall_global(text: &str) -> Option<bool> {
    if text.contains("Firewall is enabled") || text.contains("State = 1") {
        Some(true)
    } else if text.contains("Firewall is disabled") || text.contains("State = 0") {
        Some(false)
    } else {
        None
    }
}

/// `socketfilterfw --getstealthmode` output parser.
pub fn parse_stealth_mode(text: &str) -> Option<bool> {
    if text.contains("stealth mode is on") {
        Some(true)
    } else if text.contains("stealth mode is off") {
        Some(false)
    } else {
        None
    }
}

/// `socketfilterfw --getblockall` output parser.
pub fn parse_block_all(text: &str) -> Option<bool> {
    if text.contains("block all is enabled") || text.contains("block all state set to enabled") {
        Some(true)
    } else if text.contains("block all is disabled")
        || text.contains("block all state set to disabled")
    {
        Some(false)
    } else {
        None
    }
}

/// `spctl --status` output parser.
pub fn parse_gatekeeper(text: &str) -> Option<bool> {
    if text.contains("assessments enabled") {
        Some(true)
    } else if text.contains("assessments disabled") {
        Some(false)
    } else {
        None
    }
}

/// Parse `defaults read` dictionary output for a boolean key.
pub fn parse_defaults_bool(text: &str, key: &str) -> Option<bool> {
    for line in text.lines() {
        let trimmed = line.trim().trim_end_matches(';');
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() == key {
            return parse_scalar_bool(value.trim());
        }
    }
    None
}

fn parse_scalar_bool(value: &str) -> Option<bool> {
    match value.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Parse `sw_vers -productVersion`.
pub fn parse_os_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let patch = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor, patch))
}

/// One listening socket from `lsof` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub process: String,
    pub port: u16,
    pub host: String,
    pub all_interfaces: bool,
}

/// Parse `lsof -nP -iTCP -sTCP:LISTEN` output, de-duplicating by port.
pub fn parse_lsof_listeners(text: &str) -> BTreeMap<u16, Listener> {
    let mut listeners: BTreeMap<u16, Listener> = BTreeMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() || tokens[0] == "COMMAND" {
            continue;
        }
        let Some(tcp_index) = tokens.iter().position(|token| *token == "TCP") else {
            continue;
        };
        let Some(address) = tokens.get(tcp_index + 1) else {
            continue;
        };
        let Some((host, port)) = split_address(address) else {
            continue;
        };
        let all_interfaces = matches!(host.as_str(), "" | "*" | "0.0.0.0" | "::" | "[::]"); // sec-kit:ignore
        let listener = Listener {
            process: tokens[0].to_owned(),
            port,
            host,
            all_interfaces,
        };
        match listeners.get(&port) {
            Some(existing) if existing.all_interfaces || !all_interfaces => {}
            _ => {
                listeners.insert(port, listener);
            }
        }
    }
    listeners
}

fn split_address(address: &str) -> Option<(String, u16)> {
    let address = address.trim();
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        (host.to_owned(), port)
    } else {
        let (host, port) = address.rsplit_once(':')?;
        (host.to_owned(), port)
    };
    Some((host, port.parse().ok()?))
}

/// Ports that expose remote administration or high-value data services.
pub fn is_remote_admin_port(port: u16) -> bool {
    matches!(
        port,
        21 | 22 | 23 | 445 | 548 | 3389 | 5900 | 5988 | 6379 | 9200 | 11211 | 27017
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filevault() {
        assert_eq!(parse_filevault("FileVault is On."), Some(true));
        assert_eq!(parse_filevault("FileVault is Off."), Some(false));
        assert_eq!(parse_filevault("Deferred enablement appears"), None);
    }

    #[test]
    fn parses_sip_and_gatekeeper() {
        assert_eq!(
            parse_sip("System Integrity Protection status: enabled."),
            Some(true)
        );
        assert_eq!(
            parse_sip("System Integrity Protection status: disabled."),
            Some(false)
        );
        assert_eq!(parse_gatekeeper("assessments enabled"), Some(true));
        assert_eq!(parse_gatekeeper("assessments disabled"), Some(false));
    }

    #[test]
    fn parses_firewall_states() {
        assert_eq!(
            parse_firewall_global("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            parse_firewall_global("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        assert_eq!(
            parse_stealth_mode("Firewall stealth mode is on"),
            Some(true)
        );
        assert_eq!(parse_block_all("Firewall block all is enabled"), Some(true));
    }

    #[test]
    fn parses_defaults_dictionary() {
        let text = "{\n    AutomaticCheckEnabled = 1;\n    AutomaticDownload = 0;\n    CriticalUpdateInstall = 1;\n}";
        assert_eq!(
            parse_defaults_bool(text, "AutomaticCheckEnabled"),
            Some(true)
        );
        assert_eq!(parse_defaults_bool(text, "AutomaticDownload"), Some(false));
        assert_eq!(parse_defaults_bool(text, "Missing"), None);
    }

    #[test]
    fn parses_version() {
        assert_eq!(parse_os_version("14.5.1\n"), Some((14, 5, 1)));
        assert_eq!(parse_os_version("13.6"), Some((13, 6, 0)));
        assert_eq!(parse_os_version("garbage"), None);
    }

    #[test]
    fn parses_lsof_listeners_and_dedupes() {
        let text = "\
COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
sshd      120 root    3u  IPv4 0x1234567890      0t0  TCP *:22 (LISTEN)
rapportd  345 alice   5u  IPv4 0x2234567890      0t0  TCP *:49152 (LISTEN)
node      456 alice  21u  IPv6 0x3234567890      0t0  TCP [::1]:3000 (LISTEN)
";
        let listeners = parse_lsof_listeners(text);
        assert_eq!(listeners.len(), 3);
        assert!(listeners[&22].all_interfaces);
        assert_eq!(listeners[&22].process, "sshd");
        assert!(!listeners[&3000].all_interfaces);
        assert_eq!(listeners[&3000].host, "::1");
    }

    #[test]
    fn sensitive_ports_are_high() {
        assert!(is_remote_admin_port(22));
        assert!(is_remote_admin_port(5900));
        assert!(!is_remote_admin_port(8080));
    }
}

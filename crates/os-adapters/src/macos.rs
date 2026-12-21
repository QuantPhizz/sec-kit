//! Standard macOS host posture checks.
//!
//! Commands are invoked from absolute paths with fixed argument slices. Parsers
//! are pure and unit-tested so regressions surface on any OS.

use std::collections::BTreeMap;

use sec_kit_core::{AuditRun, Domain, Finding, Profile, Severity};

use crate::OsAdapter;
use crate::audit;
use crate::command::{self, CommandOutput};
use crate::host::{
    self, DiskEncryptionStatus, FirewallStatus, ListeningPort, PersistenceEntry, SignatureState,
    SshHygiene,
};

const FDESETUP: &str = "/usr/bin/fdesetup";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const SPCTL: &str = "/usr/sbin/spctl";
const DEFAULTS: &str = "/usr/bin/defaults";
const LAUNCHCTL: &str = "/bin/launchctl";
const LSOF: &str = "/usr/sbin/lsof";
const SW_VERS: &str = "/usr/bin/sw_vers";
const CODESIGN: &str = "/usr/bin/codesign";
const NETWORKSETUP: &str = "/usr/sbin/networksetup";

/// Oldest macOS major release treated as supported by this baseline.
const MIN_SUPPORTED_MACOS_MAJOR: u32 = 13;

pub struct MacOsAdapter;

impl OsAdapter for MacOsAdapter {
    fn platform(&self) -> &'static str {
        "macos"
    }

    fn disk_encryption(&self) -> DiskEncryptionStatus {
        let output = command::run(FDESETUP, &["status"]);
        match parse_filevault(&output.combined()) {
            Some(true) => DiskEncryptionStatus::Encrypted {
                mechanism: "FileVault".to_owned(),
            },
            Some(false) => DiskEncryptionStatus::Unencrypted,
            None => DiskEncryptionStatus::Unknown("fdesetup status unavailable".to_owned()),
        }
    }

    fn firewall_status(&self) -> Option<FirewallStatus> {
        let global = command::run(SOCKETFILTERFW, &["--getglobalstate"]);
        let enabled = parse_firewall_global(&global.combined())?;
        Some(FirewallStatus {
            enabled,
            stealth: parse_stealth_mode(
                &command::run(SOCKETFILTERFW, &["--getstealthmode"]).combined(),
            ),
            block_all: parse_block_all(
                &command::run(SOCKETFILTERFW, &["--getblockall"]).combined(),
            ),
            frontend: "socketfilterfw".to_owned(),
        })
    }

    fn list_persistence(&self) -> Vec<PersistenceEntry> {
        let mut directories = vec![
            std::path::PathBuf::from("/Library/LaunchDaemons"),
            std::path::PathBuf::from("/Library/LaunchAgents"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            directories.push(std::path::Path::new(&home).join("Library/LaunchAgents"));
        }
        let mut entries = host::discover_launchd(&directories);
        for entry in &mut entries {
            entry.signature = signature_of(&entry.program);
        }
        entries
    }

    fn list_listening_ports(&self) -> Vec<ListeningPort> {
        let output = command::run(LSOF, &["-nP", "-iTCP", "-sTCP:LISTEN"]);
        audit::listeners_from_lsof(&output.stdout)
    }

    fn inspect_ssh_hygiene(&self) -> SshHygiene {
        match std::env::var_os("HOME") {
            Some(home) => host::inspect_ssh(std::path::Path::new(&home)),
            None => SshHygiene::default(),
        }
    }

    fn active_remote_access_services(&self) -> Vec<String> {
        let mut active = Vec::new();
        for (label, unit) in [
            ("AnyDesk", "com.anydesk.anydesk"),
            ("TeamViewer", "com.teamviewer.teamviewer_service"),
            ("RustDesk", "com.carriez.rustdesk"),
            ("ScreenConnect", "connectwisecontrol"),
        ] {
            let output = command::run(LAUNCHCTL, &["print", unit]);
            if output.success {
                active.push(format!("{label} ({unit})"));
            }
        }
        active
    }

    fn encrypted_dns(&self) -> Option<bool> {
        // macOS exposes DoH per network service; enumerate configured services.
        let output = command::run(NETWORKSETUP, &["-listallnetworkservices"]);
        if !output.success {
            return None;
        }
        let mut any = false;
        let mut saw_service = false;
        for service in output
            .stdout
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("An asterisk"))
        {
            saw_service = true;
            let doh = command::run(NETWORKSETUP, &["-getdnsservers", service]);
            if doh.combined().to_ascii_lowercase().contains("https://") {
                any = true;
            }
        }
        saw_service.then_some(any)
    }

    fn list_browser_extensions(&self) -> Vec<(String, String, String, Vec<String>)> {
        crate::extensions::discover_extensions_for_current_os()
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        audit_host(self)
    }
}

/// Evaluate a code signature with `codesign --verify`.
///
/// Nested helpers inside an `.app` bundle are covered by the bundle's signature,
/// so a direct verification failure falls back to the enclosing bundle.
fn signature_of(program: &str) -> SignatureState {
    let path = std::path::Path::new(program);
    if program.is_empty() || !path.is_file() {
        return SignatureState::Unknown;
    }
    if verifies(program) {
        return SignatureState::Valid;
    }
    if let Some(bundle) = enclosing_bundle(path)
        && verifies(&bundle)
    {
        return SignatureState::Valid;
    }
    SignatureState::Unsigned
}

fn verifies(target: &str) -> bool {
    command::run(CODESIGN, &["--verify", target]).success
}

/// Walk up to the nearest `.app` bundle containing `path`.
fn enclosing_bundle(path: &std::path::Path) -> Option<String> {
    path.ancestors()
        .find(|ancestor| {
            ancestor
                .extension()
                .is_some_and(|extension| extension == "app")
        })
        .map(|bundle| bundle.display().to_string())
}

pub fn audit_host(adapter: &MacOsAdapter) -> AuditRun {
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
    check_os_version(&mut run);

    // Family Shield: persistence, remote access, extensions, ports, SSH, DNS.
    let persistence = adapter.list_persistence();
    let listeners = adapter.list_listening_ports();
    let ssh = adapter.inspect_ssh_hygiene();
    run.findings.extend(host::shield_findings(
        &persistence,
        &adapter.active_remote_access_services(),
        &adapter.list_browser_extensions(),
        &listeners,
        &ssh,
        adapter.encrypted_dns(),
        &host::hosts_overrides_at(std::path::Path::new("/etc/hosts")),
    ));
    run.findings
        .extend(crate::extensions::native_messaging_findings(
            &crate::extensions::discover_native_messaging_for_current_os(),
            true,
        ));
    let privacy = crate::privacy::collect_macos_privacy_checked();
    run.findings
        .extend(crate::privacy::findings_from_grants(&privacy.grants));
    if privacy.tcc_restricted {
        run.checks_skipped += 1;
        run.findings
            .push(crate::privacy::macos_tcc_notice_finding());
    } else {
        run.checks_run += 1;
    }
    run.checks_run += 1;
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
            "OS-001",
            "FileVault disk encryption is disabled",
            Severity::Critical,
            Domain::CryptoAndPq,
        )
        .with_plain_summary("The startup disk is not encrypted, so physical access exposes all local data.")
        .with_technical_detail("fdesetup status reports FileVault is Off")
        .with_remediation("Enable FileVault in System Settings > Privacy & Security > FileVault and escrow the recovery key.")
        .with_location("startup disk")
        .with_compliance_tag("at-rest"),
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
            "OS-003",
            "System Integrity Protection is disabled",
            Severity::High,
            Domain::OsHygiene,
        )
        .with_plain_summary("SIP protects system binaries and configuration from modification by privileged processes.")
        .with_technical_detail("csrutil status reports disabled")
        .with_location("macOS SIP")
        .with_remediation("Boot into Recovery, run `csrutil enable`, and reboot.")
        .with_compliance_tag("platform-integrity"),
    );
}

fn check_firewall(run: &mut AuditRun) {
    let global = command::run(SOCKETFILTERFW, &["--getglobalstate"]);
    let global_enabled = from_output(run, &global, parse_firewall_global);
    if global_enabled == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-002",
                "Application firewall is disabled",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Inbound connections are not filtered by the application firewall.")
            .with_technical_detail("socketfilterfw: firewall=disabled")
            .with_location("macOS Firewall")
            .with_remediation("Enable the firewall in System Settings > Network > Firewall.")
            .with_compliance_tag("ingress"),
        );
    }

    let stealth = command::run(SOCKETFILTERFW, &["--getstealthmode"]);
    let stealth_enabled = from_output(run, &stealth, parse_stealth_mode);
    if stealth_enabled == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-002",
                "Firewall stealth mode is disabled",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("The host answers probe traffic instead of silently dropping it.")
            .with_technical_detail(format!(
                "socketfilterfw: firewall={}, stealth=disabled",
                if global_enabled == Some(true) {
                    "enabled"
                } else {
                    "disabled"
                }
            ))
            .with_remediation("Enable stealth mode in the firewall options.")
            .with_location("macOS Firewall")
            .with_compliance_tag("ingress"),
        );
    }

    let block_all = command::run(SOCKETFILTERFW, &["--getblockall"]);
    if let Some(enabled) = from_output(run, &block_all, parse_block_all)
        && !enabled
    {
        run.findings.push(
            Finding::new(
                "OS-002",
                "Firewall does not block all non-essential inbound traffic",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary(
                "Block-all mode is off, so signed Apple services may accept inbound connections.",
            )
            .with_technical_detail(format!(
                "socketfilterfw: firewall={}, stealth={}, block-all=disabled",
                if global_enabled == Some(true) {
                    "enabled"
                } else {
                    "disabled"
                },
                match stealth_enabled {
                    Some(true) => "enabled",
                    Some(false) => "disabled",
                    None => "unknown",
                }
            ))
            .with_remediation(
                "Enable block-all mode unless a specific inbound service is required.",
            )
            .with_location("macOS Firewall")
            .with_compliance_tag("ingress"),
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
            "OS-004",
            "Gatekeeper assessments are disabled",
            Severity::Medium,
            Domain::OsHygiene,
        )
        .with_plain_summary(
            "Unsigned or unnotarised applications can launch without an assessment.",
        )
        .with_technical_detail("spctl --status reports assessments disabled")
        .with_location("macOS Gatekeeper")
        .with_remediation("Re-enable Gatekeeper with `spctl --master-enable` (requires admin).")
        .with_compliance_tag("platform-integrity"),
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
                "OS-005",
                "Automatic update checks are disabled",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("The host does not check for security updates automatically.")
            .with_location("macOS Software Update")
            .with_remediation(
                "Enable automatic update checks in System Settings > General > Software Update.",
            )
            .with_compliance_tag("patching"),
        );
    }
    if parse_defaults_bool(&text, "CriticalUpdateInstall") == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-005",
                "Critical security updates are not installed automatically",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Critical fixes wait for manual installation, extending exposure windows.",
            )
            .with_location("macOS Software Update")
            .with_remediation("Enable automatic security responses and critical updates.")
            .with_compliance_tag("patching"),
        );
    }
    if parse_defaults_bool(&text, "AutomaticDownload") == Some(false) {
        run.findings.push(
            Finding::new(
                "OS-005",
                "Automatic update downloads are disabled",
                Severity::Low,
                Domain::OsHygiene,
            )
            .with_plain_summary("Updates are not pre-staged, delaying installation.")
            .with_location("macOS Software Update")
            .with_remediation("Enable automatic downloads for updates.")
            .with_compliance_tag("patching"),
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
            "OS-006",
            "Automatic login is enabled",
            Severity::High,
            Domain::OsHygiene,
        )
        .with_plain_summary("The host signs a user in without a password after boot, defeating disk encryption pre-boot protection.")
        .with_technical_detail("autoLoginUser is configured")
        .with_location("macOS Login Window")
        .with_remediation("Disable automatic login in System Settings > Users & Groups.")
        .with_compliance_tag("authentication"),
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
                "OS-006",
                "Guest account is enabled",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("A passwordless guest session is available at the login window.")
            .with_location("macOS Login Window")
            .with_remediation("Disable the guest account in System Settings > Users & Groups.")
            .with_compliance_tag("authentication"),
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
                "OS-007",
                "Remote Login (SSH) is enabled",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary("The SSH daemon is loaded and accepts remote sessions.")
            .with_technical_detail("launchd service com.openssh.sshd is active")
            .with_location("macOS Sharing (SSH)")
            .with_remediation("Disable Remote Login in System Settings > General > Sharing.")
            .with_compliance_tag("remote-access"),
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
                "OS-007",
                "Screen Sharing is enabled",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("A remote screen-sharing service is listening on this host.")
            .with_technical_detail("launchd service com.apple.screensharing is active")
            .with_location("macOS Screen Sharing")
            .with_remediation("Disable Screen Sharing in System Settings > General > Sharing.")
            .with_compliance_tag("remote-access"),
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
                "OS-009",
                "macOS release is outside the supported baseline",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "The host runs a macOS major release that no longer receives security updates.",
            )
            .with_technical_detail(format!("macOS {major}.{minor}.{patch}"))
            .with_location(format!("macOS {major}.{minor}.{patch}"))
            .with_remediation("Upgrade to a supported macOS release.")
            .with_compliance_tag("patching"),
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
}

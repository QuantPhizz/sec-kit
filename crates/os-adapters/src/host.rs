//! Family Shield host checks shared across platforms.
//!
//! Discovery is platform-specific; every parser and rule evaluator here is pure
//! so fixtures execute on all development machines and CI runners.

use std::path::{Path, PathBuf};

use sec_kit_core::{Domain, Finding, Profile, Severity};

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

/// Ports that usually expose a local AI or developer server.
pub const AI_DEV_PORTS: &[u16] = &[11434, 1234, 7860, 8188, 9222, 8000];

/// Paths that indicate staging in a writable temp/cache location.
const STAGING_MARKERS: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/library/caches/",
    "\\temp\\",
    "\\appdata\\local\\temp\\",
];

/// Build findings for the persistence family.
pub fn persistence_findings(entries: &[PersistenceEntry]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut unsigned: Vec<String> = Vec::new();
    let mut unsigned_sources: Vec<String> = Vec::new();
    let mut staged: Vec<String> = Vec::new();
    let mut staged_sources: Vec<String> = Vec::new();
    let mut argv_secrets: Vec<String> = Vec::new();
    let mut argv_secret_sources: Vec<String> = Vec::new();

    for entry in entries {
        let program_lower = entry.program.to_ascii_lowercase();

        if matches!(
            entry.signature,
            SignatureState::Unsigned | SignatureState::Invalid
        ) && (is_risky_source(&entry.source) || is_risky_location(&program_lower))
            && !is_self_guard_entry(entry)
        {
            let kind = describe_unsigned_reason(&entry.program, entry.signature);
            unsigned.push(format!(
                "{} (plist: {}, target: {}, reason: {})",
                entry.name,
                if entry.source.is_empty() {
                    "unknown"
                } else {
                    entry.source.as_str()
                },
                if entry.program.is_empty() {
                    "unknown"
                } else {
                    entry.program.as_str()
                },
                kind
            ));
            unsigned_sources.push(entry.source.clone());
        }
        if is_risky_location(&program_lower) {
            staged.push(format!("{} → {}", entry.name, entry.program));
            staged_sources.push(entry.source.clone());
        }
        if secret_flag(&entry.arguments) {
            argv_secrets.push(entry.name.clone());
            if !entry.source.is_empty() {
                argv_secret_sources.push(entry.source.clone());
            }
        }
    }

    let pick_source = |sources: &[String]| -> Option<String> {
        sources
            .iter()
            .find(|s| {
                !s.starts_with("/Library/")
                    && s.contains("Library/LaunchAgents/")
                    && s.ends_with(".plist")
            })
            .or_else(|| {
                sources
                    .iter()
                    .find(|s| s.contains("Library/LaunchAgents/") && s.ends_with(".plist"))
            })
            .or_else(|| sources.first())
            .cloned()
    };

    if !unsigned.is_empty() {
        let mut finding = Finding::named(
            "PERSIST-001",
            "Unsigned or invalidly signed startup item",
            Severity::High,
        )
        .with_min_profile(Profile::Family)
        .with_plain_summary(
            "Something starts automatically when this computer boots, but its publisher could not be verified. This is how adware and infostealers survive a reboot. The entry is named below, along with the program it launches.",
        )
        .with_technical_detail(format!(
            "{} startup item(s) failed signature validation: {}",
            unsigned.len(),
            truncate_list(&unsigned, 6)
        ))
        .with_remediation(
            "Open the .plist named above to see which program it launches. If you did not install that program, delete the .plist from ~/Library/LaunchAgents (this account) or /Library/LaunchAgents (all users, needs admin) and reboot. If you did install it, update that app so it ships a signed helper.",
        )
        .with_compliance_tag("SOC2-CC6.8");
        if let Some(loc) = pick_source(&unsigned_sources) {
            finding = finding.with_location(loc);
        }
        findings.push(finding);
    }

    if !staged.is_empty() {
        let mut finding = Finding::named(
            "PERSIST-001",
            "Startup item launches from a temporary or cache directory",
            Severity::High,
        )
        .with_min_profile(Profile::Family)
        .with_plain_summary(
            "A program that starts automatically lives in a temporary folder. Legitimate software installs to a stable location; malware often runs from temp directories because they are easy to write to.",
        )
        .with_technical_detail(format!(
            "{} startup item(s) staged in writable locations: {}",
            staged.len(),
            truncate_list(&staged, 6)
        ))
        .with_remediation(
            "Delete the startup entry and the staged binary, then scan for additional persistence.",
        )
        .with_compliance_tag("SOC2-CC6.8");
        if let Some(loc) = pick_source(&staged_sources) {
            finding = finding.with_location(loc);
        }
        findings.push(finding);
    }

    if !argv_secrets.is_empty() {
        let mut finding = Finding::named(
            "SECRET-002",
            "Secret passed on a startup command line",
            Severity::High,
        )
        .with_min_profile(Profile::Starter)
        .with_plain_summary(
            "A password or token appears in a command that launches at boot. Any process on the machine can read it, and it may be copied into logs.",
        )
        .with_technical_detail(format!(
            "{} startup item(s) expose a credential in argv: {}",
            argv_secrets.len(),
            truncate_list(&argv_secrets, 6)
        ))
        .with_remediation(
            "Move the credential into the OS keychain or a protected environment file and rotate it.",
        )
        .with_compliance_tag("SOC2-CC6.1");
        if let Some(loc) = pick_source(&argv_secret_sources) {
            finding = finding.with_location(loc);
        }
        findings.push(finding);
    }

    findings
}

/// True only for Sec-Kit's own opt-in Scheduled Posture Guard (`dev.seckit.guard`)
/// running an offline `scan` from a non-staging install path, so unsigned
/// pre-release builds do not self-flag as malware persistence.
fn is_self_guard_entry(entry: &PersistenceEntry) -> bool {
    if entry.name != "dev.seckit.guard" {
        return false;
    }
    let program_lower = entry.program.to_ascii_lowercase();
    if is_risky_location(&program_lower) {
        return false;
    }
    let invokes_offline_scan = entry.arguments.iter().any(|a| a == "scan")
        && entry.arguments.iter().any(|a| a == "--offline");
    if !invokes_offline_scan {
        return false;
    }
    let matches_current_exe = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.canonicalize().ok())
        .zip(Path::new(&entry.program).canonicalize().ok())
        .is_some_and(|(cur, target)| cur == target);
    let matches_known_bundle = entry
        .program
        .ends_with("/Sec-Kit.app/Contents/MacOS/sec-kit-desktop")
        || entry.program.ends_with("/sec-kit");
    matches_current_exe || matches_known_bundle
}

/// Classify why a startup target failed `codesign` validation so users can
/// distinguish helper shell scripts from unsigned Mach-O binaries.
fn describe_unsigned_reason(program: &str, state: SignatureState) -> &'static str {
    if state == SignatureState::Invalid {
        return "invalid signature";
    }
    let lower = program.to_ascii_lowercase();
    if lower.ends_with(".sh")
        || lower.ends_with(".py")
        || lower.ends_with(".rb")
        || lower.ends_with(".pl")
        || lower.ends_with(".zsh")
        || lower.ends_with(".bash")
    {
        return "unsigned script";
    }
    if !program.is_empty() {
        let path = Path::new(program);
        if !path.exists() {
            return "target missing";
        }
        if let Ok(bytes) = std::fs::read(path)
            && bytes.starts_with(b"#!")
        {
            return "unsigned script";
        }
    }
    "unsigned binary"
}

/// Build findings for unattended remote-access tooling, grouping all detected
/// plist/service sources once under each vendor name.
pub fn remote_access_findings(
    entries: &[PersistenceEntry],
    active_services: &[String],
) -> Vec<Finding> {
    let mut by_vendor: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut locations: Vec<String> = Vec::new();

    for entry in entries {
        if let Some(tool) = entry
            .remote_access
            .or_else(|| RemoteAccessTool::detect(&format!("{} {}", entry.name, entry.program)))
        {
            let sources = by_vendor.entry(tool.as_str().to_owned()).or_default();
            let src = if !entry.source.is_empty() {
                entry.source.clone()
            } else {
                entry.name.clone()
            };
            if !sources.contains(&src) {
                sources.push(src.clone());
            }
            if !entry.source.is_empty() && !locations.contains(&entry.source) {
                locations.push(entry.source.clone());
            }
        }
    }
    for service in active_services {
        if let Some(tool) = RemoteAccessTool::detect(service) {
            let sources = by_vendor.entry(tool.as_str().to_owned()).or_default();
            let label = format!("active service: {service}");
            if !sources.contains(&label) {
                sources.push(label);
            }
            if !locations.contains(service) {
                locations.push(service.clone());
            }
        }
    }

    if by_vendor.is_empty() {
        return Vec::new();
    }

    let summary: Vec<String> = by_vendor
        .into_iter()
        .map(|(vendor, sources)| {
            if sources.is_empty() {
                vendor
            } else {
                format!("{vendor} ({})", truncate_list(&sources, 4))
            }
        })
        .collect();

    let mut finding = Finding::named(
        "PERSIST-002",
        "Unattended remote-access tool is installed",
        Severity::High,
    )
    .with_min_profile(Profile::Family)
    .with_plain_summary(
        "Software that lets someone else control this computer is installed and starts automatically. If you did not set this up, someone may be able to watch your screen or take control without you noticing.",
    )
    .with_technical_detail(format!(
        "detected remote-access tooling: {}",
        truncate_list(&summary, 6)
    ))
    .with_remediation(
        "Inspect the listed startup entry/service path and remove the remote-access tool, or require a strong password plus MFA and disable unattended access.",
    )
    .with_compliance_tag("SOC2-CC6.6");
    if let Some(first_loc) = locations.first() {
        finding = finding.with_location(first_loc.clone());
    }
    vec![finding]
}

/// Build findings for browser extension posture.
///
/// `extensions` is `(browser, extension_id, name, permissions)`.
pub fn browser_extension_findings(
    extensions: &[(String, String, String, Vec<String>)],
) -> Vec<Finding> {
    const BROAD: &[&str] = &[
        "debugger",
        "nativeMessaging",
        "proxy",
        "webRequestBlocking",
        "<all_urls>",
        "management",
    ];

    let mut risky = Vec::new();
    let mut locations = Vec::new();
    for (browser, id, name, permissions) in extensions {
        let broad: Vec<&String> = permissions
            .iter()
            .filter(|permission| {
                BROAD
                    .iter()
                    .any(|candidate| permission.eq_ignore_ascii_case(candidate))
            })
            .collect();
        if broad.len() >= 2 || permissions.iter().any(|p| p == "debugger") {
            locations.push(format!("{browser}/{name}"));
            risky.push(format!(
                "{browser}/{name} [{id}] ({})",
                broad
                    .iter()
                    .map(|value| value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    if risky.is_empty() {
        return Vec::new();
    }

    let loc = if locations.len() == 1 {
        locations[0].clone()
    } else {
        format!("{} (+{} more)", locations[0], locations.len() - 1)
    };

    vec![
        Finding::named(
            "PERSIST-003",
            "Browser extension requests powerful permissions",
            Severity::Medium,
        )
        .with_min_profile(Profile::Family)
        .with_location(loc)
        .with_plain_summary(
            "A browser extension can read every page you visit and may be able to change traffic or run privileged browser features. Extensions like this are a common way for session cookies and passwords to be stolen.",
        )
        .with_technical_detail(format!(
            "{} extension(s) with high-impact permission sets: {}",
            risky.len(),
            truncate_list(&risky, 5)
        ))
        .with_remediation(
            "Remove extensions you do not recognise, and restrict the rest to specific sites.",
        )
        .with_compliance_tag("OWASP-AGENTIC-05"),
    ]
}

/// Build findings for local AI/dev servers bound to every interface.
pub fn local_port_findings(ports: &[ListeningPort]) -> Vec<Finding> {
    let exposed: Vec<String> = dedupe_listeners(ports)
        .iter()
        .filter(|port| port.all_interfaces() && AI_DEV_PORTS.contains(&port.port))
        .map(render_listener)
        .collect();
    if exposed.is_empty() {
        return Vec::new();
    }

    let loc = if exposed.len() == 1 {
        exposed[0].clone()
    } else {
        format!("{} (+{} more)", exposed[0], exposed.len() - 1)
    };

    vec![
        Finding::named(
            "NET-001",
            "Local AI or developer server is reachable from the network",
            Severity::High,
        )
        .with_min_profile(Profile::Starter)
        .with_location(loc)
        .with_plain_summary(
            "A local AI tool is listening on every network interface, so other devices on your Wi-Fi can reach it. Many of these tools have no login by default.",
        )
        .with_technical_detail(format!(
            "{} AI/dev listener(s) bound to all interfaces: {}",
            exposed.len(),
            truncate_list(&exposed, 6)
        ))
        .with_remediation(
            "Configure the tool to bind 127.0.0.1, or block the port at the host firewall.",
        )
        .with_compliance_tag("SOC2-CC6.6"),
    ]
}

/// Deduplicate listeners by `(process, port)` so dual-stack IPv4/IPv6 entries
/// representing the same socket are reported once.
pub fn dedupe_listeners(ports: &[ListeningPort]) -> Vec<ListeningPort> {
    let mut seen: Vec<(String, u16)> = Vec::new();
    let mut unique = Vec::new();
    for port in ports {
        let key = (port.process.to_ascii_lowercase(), port.port);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        unique.push(port.clone());
    }
    unique
}

/// Render the `address:port (process)` form used in evidence strings.
fn render_listener(port: &ListeningPort) -> String {
    format!(
        "{}:{}{}",
        port.address,
        port.port,
        process_suffix(&port.process)
    )
}

/// Built-in Apple daemons that legitimately bind wide interfaces.
///
/// These are not misconfigurations: they back AirPlay Receiver and Continuity.
/// They are surfaced at `Info` with accurate guidance instead of being reported
/// as a medium-severity "bind to loopback" defect.
pub fn is_apple_system_daemon(process: &str, port: u16) -> bool {
    let name = process.to_ascii_lowercase();
    let control_center = matches!(
        name.as_str(),
        "controlce" | "controlcenter" | "control center"
    );
    let airplay_port = matches!(port, 5000 | 7000);
    (control_center && airplay_port) || name == "rapportd"
}

/// Human-readable label for known Apple daemons (`lsof` truncates `ControlCenter` to `ControlCe`).
fn apple_daemon_group_label(process: &str, port: u16) -> (&'static str, &'static str) {
    let name = process.trim().to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "controlce" | "controlcenter" | "control center"
    ) && matches!(port, 5000 | 7000)
    {
        ("ControlCenter", "AirPlay Receiver")
    } else {
        ("rapportd", "Continuity/Handoff")
    }
}

/// Canonical `NET-002` producer.
///
/// Emits at most two findings: one informational finding for Apple system
/// daemons (grouped cleanly per process), and one medium/high finding for
/// third-party services.
pub fn wildcard_listener_findings(ports: &[ListeningPort]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut system_groups: std::collections::BTreeMap<(&'static str, &'static str), Vec<u16>> =
        std::collections::BTreeMap::new();
    let mut system_count = 0usize;
    let mut third_party: Vec<(u16, String)> = Vec::new();

    for port in dedupe_listeners(ports) {
        if !port.all_interfaces() || AI_DEV_PORTS.contains(&port.port) {
            continue;
        }
        if is_apple_system_daemon(&port.process, port.port) {
            let key = apple_daemon_group_label(&port.process, port.port);
            system_groups.entry(key).or_default().push(port.port);
            system_count += 1;
        } else {
            third_party.push((port.port, render_listener(&port)));
        }
    }

    if !system_groups.is_empty() {
        let mut short_names: Vec<String> = Vec::new();
        let grouped: Vec<String> = system_groups
            .into_iter()
            .map(|((proc_name, role), mut pnums)| {
                pnums.sort_unstable();
                pnums.dedup();
                let ports_str = pnums
                    .iter()
                    .map(|p| format!("*:{p}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                short_names.push(format!("{proc_name} ({ports_str})"));
                format!("{proc_name} ({ports_str} — {role})")
            })
            .collect();
        let loc = truncate_list(&short_names, 2);
        findings.push(
            Finding::named(
                "NET-002",
                "Built-in system service accepts local network connections",
                Severity::Info,
            )
            .with_min_profile(Profile::Family)
            .with_location(loc)
            .with_plain_summary(
                "A service that came with your Mac accepts connections from other devices on your network. This is normal for AirPlay and Continuity, and you can turn it off if you do not use those features.",
            )
            .with_technical_detail(format!(
                "{system_count} built-in listener(s): {}",
                grouped.join("; ")
            ))
            .with_remediation(
                "No action needed unless you want to reduce exposure: turn off AirPlay Receiver or Handoff in System Settings → General → AirDrop & Handoff.",
            )
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    if !third_party.is_empty() {
        let remote_admin = third_party
            .iter()
            .any(|(port, _)| is_remote_admin_port(*port));
        let severity = if remote_admin {
            Severity::High
        } else {
            Severity::Medium
        };
        let rendered: Vec<String> = third_party.iter().map(|(_, line)| line.clone()).collect();
        let loc = if rendered.len() == 1 {
            rendered[0].clone()
        } else {
            format!("{} (+{} more)", rendered[0], rendered.len() - 1)
        };
        findings.push(
            Finding::named(
                "NET-002",
                "Service is listening on all network interfaces",
                severity,
            )
            .with_min_profile(Profile::Family)
            .with_location(loc)
            .with_plain_summary(
                "A service on this computer accepts connections from other devices on the network instead of only from this machine.",
            )
            .with_technical_detail(format!(
                "{} listener(s) bound to all interfaces: {}",
                rendered.len(),
                truncate_list(&rendered, 8)
            ))
            .with_remediation(
                "Bind the service to 127.0.0.1 or restrict the port at the host firewall.",
            )
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    findings
}

/// Ports that expose remote administration or high-value data services.
pub fn is_remote_admin_port(port: u16) -> bool {
    matches!(
        port,
        21 | 22 | 23 | 445 | 548 | 3389 | 5900 | 5988 | 6379 | 9200 | 11211 | 27017
    )
}

/// Build findings for SSH key permissions and PQ key exchange.
pub fn ssh_findings(hygiene: &SshHygiene) -> Vec<Finding> {
    let mut findings = Vec::new();

    if hygiene.ssh_dir_present && !hygiene.dir_private {
        findings.push(
            Finding::named(
                "PQ-001",
                "SSH directory permissions are too open",
                Severity::High,
            )
            .with_min_profile(Profile::Family)
            .with_plain_summary("Other accounts on this computer can read or change your SSH keys.")
            .with_technical_detail("~/.ssh is readable or writable by group/other".to_owned())
            .with_location("~/.ssh")
            .with_remediation("Run `chmod 700 ~/.ssh` and `chmod 600 ~/.ssh/id_*`.")
            .with_compliance_tag("SOC2-CC6.1"),
        );
    }

    if !hygiene.loose_keys.is_empty() {
        findings.push(
            Finding::named(
                "PQ-001",
                "SSH private key permissions are too open",
                Severity::High,
            )
            .with_min_profile(Profile::Family)
            .with_plain_summary("An SSH private key can be read by other accounts.")
            .with_technical_detail(format!(
                "{} key(s) with permissions wider than 0600: {}",
                hygiene.loose_keys.len(),
                truncate_list(&hygiene.loose_keys, 6)
            ))
            .with_remediation("Run `chmod 600` on each listed key.")
            .with_compliance_tag("SOC2-CC6.1"),
        );
    }

    if hygiene.ssh_dir_present && !hygiene.has_pq_kex() {
        findings.push(
            Finding::named(
                "PQ-001",
                "SSH is not configured for post-quantum key exchange",
                Severity::Medium,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "Your SSH connections use classical key exchange, which a future quantum computer could decrypt from recorded traffic.",
            )
            .with_technical_detail(format!(
                "{} config block(s); no mlkem768x25519-sha256 or sntrup761x25519-sha512 KexAlgorithms line",
                hygiene.config_blocks
            ))
            .with_location("~/.ssh/config")
            .with_remediation(
                "Add `KexAlgorithms mlkem768x25519-sha256,curve25519-sha256` under the relevant Host blocks.",
            )
            .auto_fixable()
            .with_compliance_tag("NIST-PQC-203"),
        );
    }

    findings
}

/// Build findings for encrypted DNS and hosts-file tampering.
pub fn dns_integrity_findings(
    encrypted_dns: Option<bool>,
    hijacked_hosts: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if encrypted_dns == Some(false) {
        findings.push(
            Finding::named(
                "OS-008",
                "Encrypted DNS (DoH) is not enabled",
                Severity::Low,
            )
            .with_min_profile(Profile::Family)
            .with_location("OS Network DNS")
            .with_plain_summary(
                "Your DNS lookups travel unencrypted, so your internet provider or anyone on the network can see which sites you visit.",
            )
            .with_technical_detail(
                "checked active OS network services; no system-wide DNS-over-HTTPS profile advertised (browser-level DoH or VPN/NextDNS tunnels may still protect lookups)"
                    .to_owned(),
            )
            .with_remediation(
                "Enable encrypted DNS (DNS-over-HTTPS) in system network settings or your browser.",
            )
            .with_compliance_tag("SOC2-CC6.7"),
        );
    }

    if !hijacked_hosts.is_empty() {
        findings.push(
            Finding::named(
                "PERSIST-004",
                "Hosts file redirects public domains",
                Severity::High,
            )
            .with_min_profile(Profile::Family)
            .with_location("hosts file")
            .with_plain_summary(
                "A system file is redirecting well-known websites to a local address. This is used to block security updates or intercept logins.",
            )
            .with_technical_detail(format!(
                "{} overridden domain(s): {}",
                hijacked_hosts.len(),
                truncate_list(hijacked_hosts, 8)
            ))
            .with_remediation("Remove the unexpected entries from the hosts file.")
            .with_compliance_tag("SOC2-CC6.8"),
        );
    }

    findings
}

fn process_suffix(process: &str) -> String {
    if process.is_empty() {
        String::new()
    } else {
        format!(" ({process})")
    }
}

fn is_risky_source(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    lower.contains("launchagents")
        || lower.contains("run")
        || lower.contains("startup")
        || lower.contains("scheduled")
        || lower.contains("autostart")
        || lower.contains("cron")
}

fn is_risky_location(program: &str) -> bool {
    STAGING_MARKERS
        .iter()
        .any(|marker| program.contains(marker))
}

fn secret_flag(arguments: &[String]) -> bool {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "secret",
        "passphrase",
        "authorization",
    ];
    arguments.iter().any(|argument| {
        let lower = argument.to_ascii_lowercase();
        KEYS.iter().any(|key| {
            lower.starts_with(&format!("--{key}=")) || lower.starts_with(&format!("-{key}="))
        })
    })
}

fn truncate_list(values: &[String], limit: usize) -> String {
    let mut shown: Vec<String> = values.iter().take(limit).cloned().collect();
    if values.len() > limit {
        shown.push(format!("+{} more", values.len() - limit));
    }
    shown.join(", ")
}

/// Parse a launchd `.plist` (XML or binary-as-text) into a persistence entry.
///
/// Explicitly disabled agents (`<key>Disabled</key><true/>`) are skipped because
/// launchd does not launch them at login.
pub fn parse_launchd_plist(source: &str, contents: &str) -> Option<PersistenceEntry> {
    if plist_bool(contents, "Disabled") == Some(true) {
        return None;
    }
    let label = plist_value(contents, "Label").unwrap_or_else(|| {
        Path::new(source)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_owned())
    });
    let program = plist_value(contents, "Program")
        .or_else(|| first_array_item(contents, "ProgramArguments"))
        .unwrap_or_default();
    if program.is_empty() {
        return None;
    }
    let arguments = array_items(contents, "ProgramArguments");
    let remote_access = RemoteAccessTool::detect(&format!("{label} {program}"));

    Some(PersistenceEntry {
        name: label,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

fn plist_bool(contents: &str, key: &str) -> Option<bool> {
    let needle = format!("<key>{key}</key>");
    let start = contents.find(&needle)? + needle.len();
    let rest = contents[start..].trim_start();
    if rest.starts_with("<true/>") {
        Some(true)
    } else if rest.starts_with("<false/>") {
        Some(false)
    } else {
        None
    }
}

fn plist_value(contents: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = contents.find(&needle)? + needle.len();
    let rest = &contents[start..];
    let open = rest.find("<string>")?;
    let after = &rest[open + "<string>".len()..];
    let close = after.find("</string>")?;
    Some(after[..close].trim().to_owned())
}

fn array_items(contents: &str, key: &str) -> Vec<String> {
    let needle = format!("<key>{key}</key>");
    let Some(start) = contents.find(&needle) else {
        return Vec::new();
    };
    let rest = &contents[start..];
    let Some(array_start) = rest.find("<array>") else {
        return Vec::new();
    };
    let Some(array_end) = rest.find("</array>") else {
        return Vec::new();
    };
    let block = &rest[array_start..array_end];
    block
        .split("<string>")
        .skip(1)
        .filter_map(|chunk| chunk.split("</string>").next())
        .map(|value| value.trim().to_owned())
        .collect()
}

fn first_array_item(contents: &str, key: &str) -> Option<String> {
    array_items(contents, key).into_iter().next()
}

/// Parse a systemd unit file into a persistence entry.
pub fn parse_systemd_unit(source: &str, contents: &str) -> Option<PersistenceEntry> {
    let mut exec = None;
    let mut working_directory = None;
    for line in contents.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("ExecStart=") {
            exec = Some(value.trim().to_owned());
        }
        if let Some(value) = line.strip_prefix("WorkingDirectory=") {
            working_directory = Some(value.trim().to_owned());
        }
    }
    let exec = exec?;
    let (program, arguments) = split_command(&exec);
    let mut arguments = arguments;
    if let Some(directory) = working_directory {
        arguments.push(directory);
    }
    let name = Path::new(source)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    let remote_access = RemoteAccessTool::detect(&format!("{name} {program}"));

    Some(PersistenceEntry {
        name,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

/// Split a shell-like command line into program and arguments.
pub fn split_command(command: &str) -> (String, Vec<String>) {
    let mut parts = command.split_whitespace().map(str::to_owned);
    let program = parts.next().unwrap_or_default();
    (program, parts.collect())
}

/// Parse a freedesktop `.desktop` autostart entry.
pub fn parse_desktop_entry(source: &str, contents: &str) -> Option<PersistenceEntry> {
    let mut name = None;
    let mut exec = None;
    for line in contents.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Name=") {
            name = Some(value.trim().to_owned());
        }
        if let Some(value) = line.strip_prefix("Exec=") {
            exec = Some(value.trim().to_owned());
        }
    }
    let exec = exec?;
    let (program, arguments) = split_command(&exec);
    let name = name.unwrap_or_else(|| {
        Path::new(source)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_owned())
    });
    let remote_access = RemoteAccessTool::detect(&format!("{name} {program}"));
    Some(PersistenceEntry {
        name,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

/// Parse `~/.ssh/config` for KexAlgorithms lines.
pub fn parse_ssh_config(contents: &str) -> (Vec<String>, usize) {
    let mut kex = Vec::new();
    let mut blocks = 0usize;
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("host ") || lower == "host *" {
            blocks += 1;
        }
        if let Some((key, value)) = trimmed.split_once(char::is_whitespace)
            && key.eq_ignore_ascii_case("kexalgorithms")
        {
            kex.push(value.trim().to_owned());
        }
    }
    (kex, blocks)
}

/// Detect overrides of well-known domains in a hosts file.
pub fn parse_hosts_overrides(contents: &str) -> Vec<String> {
    const ALLOWED: &[&str] = &[
        "localhost", // sec-kit:ignore
        "localhost.localdomain",
        "localhost4",
        "localhost6",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
    ];
    const LOOPBACK: &[&str] = &["127.0.0.1", "::1", "0.0.0.0"]; // sec-kit:ignore
    let mut overrides = Vec::new();
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if !LOOPBACK.contains(&address) {
            continue;
        }
        for host in fields {
            let host = host.to_ascii_lowercase();
            if host.contains('.') && !ALLOWED.contains(&host.as_str()) {
                overrides.push(host);
            }
        }
    }
    overrides.sort();
    overrides.dedup();
    overrides
}

/// Parse a Chromium-family extension `manifest.json` for risky permissions.
pub fn parse_chromium_extension(
    browser: &str,
    extension_id: &str,
    contents: &str,
) -> Option<(String, String, String, Vec<String>)> {
    let value: serde_json::Value = serde_json::from_str(contents).ok()?;
    let name = value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(extension_id)
        .to_owned();
    let mut permissions: Vec<String> = value
        .get("permissions")
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if let Some(hosts) = value
        .get("host_permissions")
        .and_then(serde_json::Value::as_array)
    {
        permissions.extend(
            hosts
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned),
        );
    }
    Some((
        browser.to_owned(),
        extension_id.to_owned(),
        name,
        permissions,
    ))
}

/// Discover launchd persistence entries under a set of directories.
pub fn discover_launchd(directories: &[PathBuf]) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    for directory in directories {
        let Ok(read_dir) = std::fs::read_dir(directory) else {
            continue;
        };
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            if path
                .extension()
                .is_some_and(|extension| extension == "plist")
                && let Ok(contents) = std::fs::read_to_string(&path)
                && let Some(entry) = parse_launchd_plist(&path.display().to_string(), &contents)
            {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Discover systemd unit persistence entries under a set of directories.
pub fn discover_systemd(directories: &[PathBuf]) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    for directory in directories {
        let Ok(read_dir) = std::fs::read_dir(directory) else {
            continue;
        };
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            let relevant = path
                .extension()
                .is_some_and(|extension| extension == "service" || extension == "timer");
            if relevant
                && let Ok(contents) = std::fs::read_to_string(&path)
                && let Some(entry) = parse_systemd_unit(&path.display().to_string(), &contents)
            {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Discover freedesktop autostart entries.
pub fn discover_autostart(directory: &Path) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let Ok(read_dir) = std::fs::read_dir(directory) else {
        return entries;
    };
    for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
        if path
            .extension()
            .is_some_and(|extension| extension == "desktop")
            && let Ok(contents) = std::fs::read_to_string(&path)
            && let Some(entry) = parse_desktop_entry(&path.display().to_string(), &contents)
        {
            entries.push(entry);
        }
    }
    entries
}

/// Inspect `~/.ssh` permissions and configuration.
pub fn inspect_ssh(home: &Path) -> SshHygiene {
    let ssh_dir = home.join(".ssh");
    if !ssh_dir.is_dir() {
        return SshHygiene::default();
    }

    let dir_private = mode_is_at_most(&ssh_dir, 0o700);
    let mut loose_keys = Vec::new();
    if let Ok(read_dir) = std::fs::read_dir(&ssh_dir) {
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let looks_private = name.starts_with("id_") && !name.ends_with(".pub");
            if looks_private && !mode_is_at_most(&path, 0o600) {
                loose_keys.push(name);
            }
        }
    }
    loose_keys.sort();

    let (kex_algorithms, config_blocks) = std::fs::read_to_string(ssh_dir.join("config"))
        .map(|contents| parse_ssh_config(&contents))
        .unwrap_or_default();

    SshHygiene {
        ssh_dir_present: true,
        dir_private,
        loose_keys,
        kex_algorithms,
        config_blocks,
    }
}

#[cfg(unix)]
fn mode_is_at_most(path: &Path, limit: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.permissions().mode() & 0o777 <= limit)
        .unwrap_or(true)
}

#[cfg(not(unix))]
fn mode_is_at_most(_path: &Path, _limit: u32) -> bool {
    true
}

/// Read hosts overrides from a platform path.
pub fn hosts_overrides_at(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|contents| parse_hosts_overrides(&contents))
        .unwrap_or_default()
}

/// Aggregate the pure Family Shield rule evaluators.
pub fn shield_findings(
    persistence: &[PersistenceEntry],
    active_services: &[String],
    extensions: &[(String, String, String, Vec<String>)],
    listeners: &[ListeningPort],
    ssh: &SshHygiene,
    encrypted_dns: Option<bool>,
    hosts_overrides: &[String],
) -> Vec<Finding> {
    let mut findings = persistence_findings(persistence);
    findings.extend(remote_access_findings(persistence, active_services));
    findings.extend(browser_extension_findings(extensions));
    findings.extend(local_port_findings(listeners));
    findings.extend(wildcard_listener_findings(listeners));
    findings.extend(ssh_findings(ssh));
    findings.extend(dns_integrity_findings(encrypted_dns, hosts_overrides));
    findings
}

/// Severity floor helper used by Family Shield.
pub fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|finding| finding.severity).max()
}

/// Domain helper so callers do not need to import core.
pub const SHIELD_DOMAIN: Domain = Domain::Persistence;

#[cfg(test)]
mod tests {
    use super::*;

    const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.updater</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/.hidden/updater</string>
        <string>--token=abc123def456</string>
    </array>
</dict>
</plist>"#;

    #[test]
    fn parses_launchd_plist() {
        let entry =
            parse_launchd_plist("/Library/LaunchAgents/com.example.updater.plist", PLIST).unwrap();
        assert_eq!(entry.name, "com.example.updater");
        assert_eq!(entry.program, "/tmp/.hidden/updater");
        assert_eq!(entry.arguments.len(), 2);
        assert!(entry.remote_access.is_none());
    }

    #[test]
    fn flags_temp_staged_and_argv_secret() {
        let entry = parse_launchd_plist("/Library/LaunchAgents/x.plist", PLIST).unwrap();
        let findings = persistence_findings(&[entry]);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"PERSIST-001"));
        assert!(ids.contains(&"SECRET-002"));
        assert!(findings.iter().any(
            |f| f.rule_id == "SECRET-002" && f.technical_detail.contains("com.example.updater")
        ));
    }

    #[test]
    fn persist_001_prefers_user_launch_agent_over_system_agent() {
        let system_entry = PersistenceEntry {
            name: "com.system.unsigned".to_owned(),
            program: "/usr/local/bin/sys-tool".to_owned(),
            arguments: Vec::new(),
            source: "/Library/LaunchAgents/com.system.unsigned.plist".to_owned(),
            signature: SignatureState::Unsigned,
            remote_access: None,
        };
        let user_entry = PersistenceEntry {
            name: "com.user.unsigned".to_owned(),
            program: "/Users/alice/bin/user-tool.sh".to_owned(),
            arguments: Vec::new(),
            source: "/Users/alice/Library/LaunchAgents/com.user.unsigned.plist".to_owned(),
            signature: SignatureState::Unsigned,
            remote_access: None,
        };
        let findings = persistence_findings(&[system_entry, user_entry]);
        let persist = findings
            .iter()
            .find(|f| f.rule_id == "PERSIST-001")
            .expect("PERSIST-001 expected");
        assert_eq!(
            persist.location.as_deref(),
            Some("/Users/alice/Library/LaunchAgents/com.user.unsigned.plist")
        );
    }

    #[test]
    fn detects_remote_access_tools() {
        let entries = vec![
            PersistenceEntry {
                name: "AnyDesk Service".to_owned(),
                program: "/Applications/AnyDesk.app/Contents/MacOS/AnyDesk".to_owned(),
                arguments: Vec::new(),
                source: "/Library/LaunchDaemons/com.anydesk.service.plist".to_owned(),
                signature: SignatureState::Valid,
                remote_access: Some(RemoteAccessTool::AnyDesk),
            },
            PersistenceEntry {
                name: "rustdesk".to_owned(),
                program: "/usr/bin/rustdesk".to_owned(),
                arguments: Vec::new(),
                source: "/etc/systemd/system/rustdesk.service".to_owned(),
                signature: SignatureState::Valid,
                remote_access: Some(RemoteAccessTool::RustDesk),
            },
        ];
        let findings = remote_access_findings(&entries, &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "PERSIST-002");
        assert!(findings[0].technical_detail.contains("AnyDesk"));
        assert!(findings[0].technical_detail.contains("RustDesk"));
    }

    #[test]
    fn detects_overprivileged_extensions() {
        let extensions = vec![
            (
                "Chrome".to_owned(),
                "abcdef".to_owned(),
                "Helper".to_owned(),
                vec!["debugger".to_owned(), "nativeMessaging".to_owned()],
            ),
            (
                "Firefox".to_owned(),
                "ghijkl".to_owned(),
                "Reader".to_owned(),
                vec!["storage".to_owned()],
            ),
        ];
        let findings = browser_extension_findings(&extensions);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].technical_detail.contains("Helper"));
        assert!(!findings[0].technical_detail.contains("Reader"));
    }

    #[test]
    fn ai_ports_on_all_interfaces_are_high() {
        let ports = vec![
            ListeningPort {
                address: "0.0.0.0".to_owned(), // sec-kit:ignore
                port: 11434,
                process: "ollama".to_owned(),
            },
            ListeningPort {
                address: "127.0.0.1".to_owned(),
                port: 1234,
                process: "lmstudio".to_owned(),
            },
            ListeningPort {
                address: "0.0.0.0".to_owned(), // sec-kit:ignore
                port: 8080,
                process: "node".to_owned(),
            },
        ];
        let ai = local_port_findings(&ports);
        assert_eq!(ai.len(), 1);
        assert!(ai[0].technical_detail.contains("11434"));
        assert!(!ai[0].technical_detail.contains("1234"));

        let wildcard = wildcard_listener_findings(&ports);
        assert_eq!(wildcard.len(), 1);
        assert!(wildcard[0].technical_detail.contains("8080"));
        assert!(!wildcard[0].technical_detail.contains("11434"));
    }

    #[test]
    fn wildcard_listeners_emit_one_finding_not_one_per_port() {
        let ports = vec![
            ListeningPort {
                address: "0.0.0.0".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            }, // sec-kit:ignore
            ListeningPort {
                address: "0.0.0.0".to_owned(),
                port: 9090,
                process: "grafana".to_owned(),
            }, // sec-kit:ignore
            ListeningPort {
                address: "::".to_owned(),
                port: 7070,
                process: "java".to_owned(),
            }, // sec-kit:ignore
        ];
        let findings = wildcard_listener_findings(&ports);
        assert_eq!(findings.len(), 1, "expected a single aggregate finding");
        assert_eq!(findings[0].rule_id, "NET-002");
        assert_eq!(findings[0].severity, Severity::Medium);
        for port in ["8080", "9090", "7070"] {
            assert_eq!(
                findings[0].technical_detail.matches(port).count(),
                1,
                "{port} must appear exactly once"
            );
        }
    }

    #[test]
    fn dual_stack_sockets_are_deduplicated_by_process_and_port() {
        // macOS `lsof` reports the same socket once per address family.
        let ports = vec![
            ListeningPort {
                address: "*".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            },
            ListeningPort {
                address: "[::]".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            },
            ListeningPort {
                address: "0.0.0.0".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            }, // sec-kit:ignore
        ];
        let deduped = dedupe_listeners(&ports);
        assert_eq!(deduped.len(), 1);
        let findings = wildcard_listener_findings(&ports);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].technical_detail.matches("8080").count(), 1);
    }

    #[test]
    fn distinct_processes_on_the_same_port_are_kept() {
        let ports = vec![
            ListeningPort {
                address: "*".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            },
            ListeningPort {
                address: "*".to_owned(),
                port: 8080,
                process: "python".to_owned(),
            },
        ];
        assert_eq!(dedupe_listeners(&ports).len(), 2);
    }

    #[test]
    fn apple_daemons_are_informational_with_airplay_guidance() {
        let ports = vec![
            ListeningPort {
                address: "*".to_owned(),
                port: 5000,
                process: "ControlCe".to_owned(),
            },
            ListeningPort {
                address: "*".to_owned(),
                port: 7000,
                process: "ControlCe".to_owned(),
            },
            ListeningPort {
                address: "*".to_owned(),
                port: 49152,
                process: "rapportd".to_owned(),
            },
        ];
        let findings = wildcard_listener_findings(&ports);
        assert_eq!(
            findings.len(),
            1,
            "daemons must not also emit a medium finding"
        );
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].technical_detail.contains("ControlCe"));
        assert!(findings[0].technical_detail.contains("rapportd"));
        let guidance = format!("{} {}", findings[0].plain_summary, findings[0].remediation);
        assert!(guidance.contains("AirDrop & Handoff"), "{guidance}");
        assert!(!findings[0].remediation.contains("127.0.0.1"));
    }

    #[test]
    fn apple_daemons_and_third_party_services_are_reported_separately() {
        let ports = vec![
            ListeningPort {
                address: "*".to_owned(),
                port: 5000,
                process: "ControlCe".to_owned(),
            },
            ListeningPort {
                address: "*".to_owned(),
                port: 8080,
                process: "node".to_owned(),
            },
        ];
        let findings = wildcard_listener_findings(&ports);
        assert_eq!(findings.len(), 2);
        let info = findings
            .iter()
            .find(|f| f.severity == Severity::Info)
            .unwrap();
        let medium = findings
            .iter()
            .find(|f| f.severity == Severity::Medium)
            .unwrap();
        assert!(info.technical_detail.contains("5000"));
        assert!(!info.technical_detail.contains("8080"));
        assert!(medium.technical_detail.contains("8080"));
        assert!(!medium.technical_detail.contains("ControlCe"));
    }

    #[test]
    fn remote_admin_ports_raise_the_aggregate_to_high() {
        let ports = vec![ListeningPort {
            address: "*".to_owned(),
            port: 5900,
            process: "screensharingd".to_owned(),
        }];
        let findings = wildcard_listener_findings(&ports);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn remote_access_tool_names_are_deduplicated() {
        let entries = vec![
            PersistenceEntry {
                name: "LogMeIn".to_owned(),
                program: "/Library/LogMeIn/bin/LogMeIn".to_owned(),
                arguments: Vec::new(),
                source: "/Library/LaunchDaemons/com.logmein.plist".to_owned(),
                signature: SignatureState::Valid,
                remote_access: Some(RemoteAccessTool::LogMeIn),
            },
            PersistenceEntry {
                name: "logmein-helper".to_owned(),
                program: "/Library/LogMeIn/bin/helper".to_owned(),
                arguments: Vec::new(),
                source: "/Library/LaunchAgents/com.logmein.helper.plist".to_owned(),
                signature: SignatureState::Valid,
                remote_access: Some(RemoteAccessTool::LogMeIn),
            },
        ];
        let findings = remote_access_findings(&entries, &["logmein".to_owned()]);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].technical_detail.matches("LogMeIn").count(),
            1,
            "tool name must not repeat: {}",
            findings[0].technical_detail
        );
    }

    #[test]
    fn ssh_hygiene_flags_permissions_and_missing_pq() {
        let hygiene = SshHygiene {
            ssh_dir_present: true,
            dir_private: false,
            loose_keys: vec!["id_ed25519".to_owned()],
            kex_algorithms: Vec::new(),
            config_blocks: 2,
        };
        let findings = ssh_findings(&hygiene);
        assert_eq!(findings.iter().filter(|f| f.rule_id == "PQ-001").count(), 3);
        assert!(findings.iter().any(|f| f.auto_fixable));
    }

    #[test]
    fn pq_kex_satisfies_ssh_requirement() {
        let hygiene = SshHygiene {
            ssh_dir_present: true,
            dir_private: true,
            loose_keys: Vec::new(),
            kex_algorithms: vec!["mlkem768x25519-sha256,curve25519-sha256".to_owned()],
            config_blocks: 1,
        };
        assert!(ssh_findings(&hygiene).is_empty());
    }

    #[test]
    fn parses_ssh_config_kex() {
        let config = "Host *\n  KexAlgorithms mlkem768x25519-sha256\nHost github.com\n  User git\n";
        let (kex, blocks) = parse_ssh_config(config);
        assert_eq!(blocks, 2);
        assert_eq!(kex, vec!["mlkem768x25519-sha256"]);
    }

    #[test]
    fn hosts_overrides_ignore_localhost() {
        let hosts = "127.0.0.1 localhost\n127.0.0.1 updates.example.com\n::1 ip6-localhost\n";
        assert_eq!(parse_hosts_overrides(hosts), vec!["updates.example.com"]);
    }

    #[test]
    fn dns_findings_cover_doh_and_hosts() {
        let findings = dns_integrity_findings(Some(false), &["evil.example".to_owned()]);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"OS-008"));
        assert!(ids.contains(&"PERSIST-004"));
    }

    #[test]
    fn parses_systemd_and_desktop_entries() {
        let unit = "[Service]\nExecStart=/usr/bin/node /opt/app/server.js --password=hunter2\nWorkingDirectory=/opt/app\n";
        let entry = parse_systemd_unit("/etc/systemd/system/app.service", unit).unwrap();
        assert_eq!(entry.name, "app");
        assert_eq!(entry.program, "/usr/bin/node");
        assert!(entry.arguments.iter().any(|a| a.contains("password")));

        let desktop =
            "[Desktop Entry]\nName=Helper\nExec=/home/user/.local/bin/helper --autostart\n";
        let entry =
            parse_desktop_entry("/home/user/.config/autostart/helper.desktop", desktop).unwrap();
        assert_eq!(entry.name, "Helper");
        assert_eq!(entry.program, "/home/user/.local/bin/helper");
    }

    #[test]
    fn parses_chromium_manifest_permissions() {
        let manifest =
            r#"{"name":"Ext","permissions":["debugger"],"host_permissions":["<all_urls>"]}"#;
        let (browser, id, name, permissions) =
            parse_chromium_extension("Chrome", "abc", manifest).unwrap();
        assert_eq!(browser, "Chrome");
        assert_eq!(id, "abc");
        assert_eq!(name, "Ext");
        assert!(permissions.contains(&"debugger".to_owned()));
        assert!(permissions.contains(&"<all_urls>".to_owned()));
    }

    #[test]
    fn remote_access_vendor_detection() {
        assert_eq!(
            RemoteAccessTool::detect("com.teamviewer.service"),
            Some(RemoteAccessTool::TeamViewer)
        );
        assert_eq!(
            RemoteAccessTool::detect("com.logmein.logmeingui"),
            Some(RemoteAccessTool::LogMeIn)
        );
        assert_eq!(
            RemoteAccessTool::detect("com.logmein.GoToMeeting.G2MUpdate"),
            None,
            "GoToMeeting updater must not be flagged as an unattended remote-access daemon"
        );
        assert_eq!(RemoteAccessTool::detect("nothing here"), None);
    }

    #[test]
    fn disabled_launchd_plist_is_skipped() {
        let disabled = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.disabled</string>
    <key>ProgramArguments</key>
    <array><string>/usr/local/bin/tool</string></array>
    <key>Disabled</key>
    <true/>
</dict>
</plist>"#;
        assert!(
            parse_launchd_plist("/Users/alice/Library/LaunchAgents/x.plist", disabled).is_none()
        );
    }

    #[test]
    fn sec_kit_own_guard_is_not_self_flagged_unless_staged_in_temp() {
        let legitimate = PersistenceEntry {
            name: "dev.seckit.guard".to_owned(),
            program: "/Applications/Sec-Kit.app/Contents/MacOS/sec-kit-desktop".to_owned(),
            arguments: vec![
                "/Applications/Sec-Kit.app/Contents/MacOS/sec-kit-desktop".to_owned(),
                "scan".to_owned(),
                "--profile".to_owned(),
                "family".to_owned(),
                "--offline".to_owned(),
            ],
            source: "/Users/alice/Library/LaunchAgents/dev.seckit.guard.plist".to_owned(),
            signature: SignatureState::Unsigned,
            remote_access: None,
        };
        assert!(
            persistence_findings(&[legitimate]).is_empty(),
            "legitimate sec-kit guard must not self-flag"
        );

        let spoofed = PersistenceEntry {
            name: "dev.seckit.guard".to_owned(),
            program: "/tmp/evil".to_owned(),
            arguments: vec![
                "/tmp/evil".to_owned(),
                "scan".to_owned(),
                "--offline".to_owned(),
            ],
            source: "/Users/alice/Library/LaunchAgents/dev.seckit.guard.plist".to_owned(),
            signature: SignatureState::Unsigned,
            remote_access: None,
        };
        assert!(
            !persistence_findings(&[spoofed]).is_empty(),
            "spoofed temp binary using sec-kit label must still be flagged"
        );
    }
}

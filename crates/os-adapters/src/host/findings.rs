use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity};

use super::{ListeningPort, PersistenceEntry, RemoteAccessTool, SignatureState, SshHygiene};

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

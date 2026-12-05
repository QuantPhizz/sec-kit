//! Standard Linux host posture checks (systemd, LUKS, firewall, SSH, /proc).
//!
//! Parsers are pure and public; command execution is limited to absolute paths
//! with fixed arguments.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use sec_kit_core::{AuditRun, Domain, Finding, Profile, Severity};
use serde_json::Value;

use crate::OsAdapter;
use crate::command;
use crate::host::{
    self, DiskEncryptionStatus, FirewallStatus, ListeningPort, PersistenceEntry, SshHygiene,
};

const UFW_CANDIDATES: &[&str] = &["/usr/sbin/ufw", "/usr/bin/ufw"];
const FIREWALLD_CANDIDATES: &[&str] = &["/usr/bin/firewall-cmd", "/usr/sbin/firewall-cmd"];
const NFT_CANDIDATES: &[&str] = &["/usr/sbin/nft", "/usr/bin/nft"];
const LSBLK_CANDIDATES: &[&str] = &["/usr/bin/lsblk", "/bin/lsblk"];
const SYSTEMCTL_CANDIDATES: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];

/// Sensitive inbound ports that should never listen on a public interface.
const SENSITIVE_PORTS: &[u16] = &[
    21, 22, 23, 445, 2049, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017,
];

pub struct LinuxAdapter;

impl OsAdapter for LinuxAdapter {
    fn platform(&self) -> &'static str {
        "linux"
    }

    fn disk_encryption(&self) -> DiskEncryptionStatus {
        let Some(lsblk) = first_existing(LSBLK_CANDIDATES) else {
            return DiskEncryptionStatus::Unknown("lsblk unavailable".to_owned());
        };
        let output = command::run(lsblk, &["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"]);
        if !output.success {
            return DiskEncryptionStatus::Unknown("lsblk failed".to_owned());
        }
        if parse_lsblk_has_crypt(&output.stdout) {
            DiskEncryptionStatus::Encrypted {
                mechanism: "LUKS/dm-crypt".to_owned(),
            }
        } else {
            DiskEncryptionStatus::Unencrypted
        }
    }

    fn firewall_status(&self) -> Option<FirewallStatus> {
        if let Some(ufw) = first_existing(UFW_CANDIDATES)
            && let Some(enabled) = parse_ufw_status(&command::run(ufw, &["status"]).combined())
        {
            return Some(FirewallStatus {
                enabled,
                stealth: None,
                block_all: None,
                frontend: "ufw".to_owned(),
            });
        }
        if let Some(firewalld) = first_existing(FIREWALLD_CANDIDATES) {
            let enabled = command::run(firewalld, &["--state"])
                .combined()
                .trim()
                .eq_ignore_ascii_case("running");
            return Some(FirewallStatus {
                enabled,
                stealth: None,
                block_all: None,
                frontend: "firewalld".to_owned(),
            });
        }
        if let Some(nft) = first_existing(NFT_CANDIDATES) {
            let output = command::run(nft, &["list", "ruleset"]);
            if output.success {
                return Some(FirewallStatus {
                    enabled: !parse_nft_ruleset(&output.stdout),
                    stealth: None,
                    block_all: None,
                    frontend: "nftables".to_owned(),
                });
            }
        }
        None
    }

    fn list_persistence(&self) -> Vec<PersistenceEntry> {
        let mut directories = vec![
            std::path::PathBuf::from("/etc/systemd/system"),
            std::path::PathBuf::from("/usr/lib/systemd/system"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            directories.push(std::path::Path::new(&home).join(".config/systemd/user"));
        }
        let mut entries = host::discover_systemd(&directories);
        if let Some(home) = std::env::var_os("HOME") {
            entries.extend(host::discover_autostart(
                &std::path::Path::new(&home).join(".config/autostart"),
            ));
        }
        entries.extend(discover_cron());
        entries
    }

    fn list_listening_ports(&self) -> Vec<ListeningPort> {
        let mut ports = Vec::new();
        for (path, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            if let Some(text) = command::read_text(path, 4_194_304) {
                ports.extend(parse_proc_net_tcp(&text, ipv6).into_iter().map(|listener| {
                    ListeningPort {
                        address: listener.address,
                        port: listener.port,
                        process: String::new(),
                    }
                }));
            }
        }
        ports
    }

    fn inspect_ssh_hygiene(&self) -> SshHygiene {
        match std::env::var_os("HOME") {
            Some(home) => host::inspect_ssh(std::path::Path::new(&home)),
            None => SshHygiene::default(),
        }
    }

    fn active_remote_access_services(&self) -> Vec<String> {
        let Some(systemctl) = first_existing(SYSTEMCTL_CANDIDATES) else {
            return Vec::new();
        };
        ["rustdesk", "teamviewer", "anydesk"]
            .into_iter()
            .filter(|unit| {
                let output = command::run(systemctl, &["is-active", unit]);
                output.success && output.combined().trim() == "active"
            })
            .map(str::to_owned)
            .collect()
    }

    fn encrypted_dns(&self) -> Option<bool> {
        let resolved = command::read_text("/etc/systemd/resolved.conf", 65_536).unwrap_or_default();
        let drop_in = std::fs::read_dir("/etc/systemd/resolved.conf.d")
            .ok()
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let combined = format!("{resolved}\n{drop_in}").to_ascii_lowercase();
        if combined.contains("dns_over_tls=false") || combined.contains("#dns") {
            // Explicitly disabled or entirely commented out.
            return Some(false);
        }
        Some(combined.contains("dns_over_tls=true") || combined.contains("dns="))
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        audit_host(self)
    }
}

/// Cron, at, and profile.d persistence outside systemd.
fn discover_cron() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let mut paths = vec![std::path::PathBuf::from("/etc/crontab")];
    for directory in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily"] {
        if let Ok(read_dir) = std::fs::read_dir(directory) {
            paths.extend(read_dir.filter_map(Result::ok).map(|entry| entry.path()));
        }
    }
    for path in paths {
        let Ok(contents) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in contents.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            let looks_like_job = fields.len() >= 6
                && fields[0]
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '*' || c == '/' || c == ',' || c == '-');
            if !looks_like_job {
                continue;
            }
            let command = fields[5..].join(" ");
            let (program, arguments) = host::split_command(&command);
            entries.push(PersistenceEntry {
                name: format!("{}:{}", path.display(), fields[0..5].join(" ")),
                program,
                arguments,
                source: path.display().to_string(),
                signature: crate::host::SignatureState::Unknown,
                remote_access: crate::host::RemoteAccessTool::detect(&command),
            });
        }
    }
    entries
}

pub fn audit_host(adapter: &LinuxAdapter) -> AuditRun {
    let mut run = AuditRun::new();
    check_firewall(&mut run);
    check_disk_encryption(&mut run);
    check_ssh_config(&mut run);
    check_enabled_services(&mut run);
    check_listeners(&mut run);
    check_world_writable_etc(&mut run);
    check_hosts_hijack(&mut run);
    check_automatic_updates(&mut run);
    check_authorized_keys_permissions(&mut run);

    run.findings.extend(host::shield_findings(
        &adapter.list_persistence(),
        &adapter.active_remote_access_services(),
        &adapter.list_browser_extensions(),
        &adapter.list_listening_ports(),
        &adapter.inspect_ssh_hygiene(),
        adapter.encrypted_dns(),
        &host::hosts_overrides_at(std::path::Path::new("/etc/hosts")),
    ));
    run.checks_run += 1;
    run
}

fn first_existing<'a>(candidates: &[&'a str]) -> Option<&'a str> {
    candidates
        .iter()
        .find(|candidate| Path::new(candidate).exists())
        .copied()
}

fn check_firewall(run: &mut AuditRun) {
    if let Some(ufw) = first_existing(UFW_CANDIDATES) {
        let output = command::run(ufw, &["status"]);
        if let Some(active) = parse_ufw_status(&output.combined()) {
            run.checks_run += 1;
            if !active {
                run.findings
                    .push(firewall_finding("ufw reports Status: inactive", "ufw"));
            }
            return;
        }
        run.checks_skipped += 1;
    }

    if let Some(firewalld) = first_existing(FIREWALLD_CANDIDATES) {
        let output = command::run(firewalld, &["--state"]);
        let active = output.combined().trim().eq_ignore_ascii_case("running");
        run.checks_run += 1;
        if !active {
            run.findings.push(firewall_finding(
                "firewalld is not running",
                "firewall-cmd --state",
            ));
        }
        return;
    }

    if let Some(nft) = first_existing(NFT_CANDIDATES) {
        let output = command::run(nft, &["list", "ruleset"]);
        if output.success {
            run.checks_run += 1;
            if parse_nft_ruleset(&output.stdout) {
                run.findings.push(firewall_finding(
                    "nftables has no base chains; an empty ruleset accepts all traffic",
                    "nft list ruleset",
                ));
            }
            return;
        }
    }

    run.checks_skipped += 1;
    run.error("no supported firewall frontend found (ufw, firewalld, nftables)");
}

fn firewall_finding(evidence: &str, tool: &str) -> Finding {
    Finding::new(
        "OS-002",
        "Host firewall is inactive",
        Severity::High,
        Domain::EdgeAndTls,
    )
    .with_plain_summary("Inbound traffic is unfiltered by the host firewall.")
    .with_technical_detail(format!("{tool}: {evidence}"))
    .with_remediation(
        "Enable ufw or firewalld with a default-deny inbound policy and explicit allow rules.",
    )
    .with_compliance_tag("ingress")
}

fn check_disk_encryption(run: &mut AuditRun) {
    let Some(lsblk) = first_existing(LSBLK_CANDIDATES) else {
        run.checks_skipped += 1;
        run.error("lsblk not found; cannot assess disk encryption");
        return;
    };
    let output = command::run(lsblk, &["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"]);
    if !output.success {
        run.checks_skipped += 1;
        run.error("lsblk failed; cannot assess disk encryption");
        return;
    }
    run.checks_run += 1;
    if !parse_lsblk_has_crypt(&output.stdout) {
        run.findings.push(
            Finding::new(
                "OS-001",
                "No LUKS/dm-crypt volume detected",
                Severity::Critical,
                Domain::CryptoAndPq,
            )
            .with_plain_summary("The host does not appear to encrypt block devices at rest.")
            .with_technical_detail("lsblk reported no device with type crypt")
            .with_remediation("Enable LUKS full-disk encryption on the root volume, or document an equivalent encrypted-volume control.")
            .with_compliance_tag("at-rest"),
        );
    }
}

fn check_ssh_config(run: &mut AuditRun) {
    let mut config_text = command::read_text("/etc/ssh/sshd_config", 1_048_576).unwrap_or_default();
    if config_text.is_empty() {
        run.checks_skipped += 1;
        return;
    }
    if let Ok(entries) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut drop_ins: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
            .collect();
        drop_ins.sort();
        for path in drop_ins {
            if let Ok(text) = std::fs::read_to_string(&path) {
                config_text.push('\n');
                config_text.push_str(&text);
            }
        }
    }
    run.checks_run += 1;
    let config = parse_sshd_config(&config_text);

    if config.permit_root_login == Some(true) {
        run.findings.push(
            Finding::new(
                "OS-007",
                "SSH allows direct root login",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Root can authenticate over SSH, removing the accountability of a named account.",
            )
            .with_technical_detail("sshd_config: PermitRootLogin yes")
            .with_remediation(
                "Set `PermitRootLogin no` (or `prohibit-password` with key-only access).",
            )
            .with_compliance_tag("remote-access"),
        );
    }
    if config.password_authentication == Some(true) {
        run.findings.push(
            Finding::new(
                "OS-007",
                "SSH password authentication is enabled",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("Password logins are exposed to online guessing and credential stuffing.")
            .with_technical_detail("sshd_config: PasswordAuthentication yes")
            .with_remediation("Set `PasswordAuthentication no` and require SSH keys or hardware-backed credentials.")
            .with_compliance_tag("remote-access"),
        );
    }
    if config.permit_empty_passwords == Some(true) {
        run.findings.push(
            Finding::new(
                "OS-007",
                "SSH permits empty passwords",
                Severity::Critical,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Accounts with empty passwords can authenticate remotely without any secret.",
            )
            .with_technical_detail("sshd_config: PermitEmptyPasswords yes")
            .with_remediation("Set `PermitEmptyPasswords no` and lock passwordless accounts.")
            .with_compliance_tag("remote-access"),
        );
    }
    if config.x11_forwarding == Some(true) {
        run.findings.push(
            Finding::new(
                "OS-007",
                "SSH X11 forwarding is enabled",
                Severity::Low,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "X11 forwarding exposes the local display server to remote clients.",
            )
            .with_technical_detail("sshd_config: X11Forwarding yes")
            .with_remediation("Set `X11Forwarding no` unless explicitly required.")
            .with_compliance_tag("remote-access"),
        );
    }
}

fn check_enabled_services(run: &mut AuditRun) {
    let Some(systemctl) = first_existing(SYSTEMCTL_CANDIDATES) else {
        run.checks_skipped += 1;
        return;
    };
    let services = [
        ("ssh", "SSH server", Severity::High),
        ("sshd", "SSH server", Severity::High),
        ("smbd", "SMB file sharing", Severity::High),
        ("rpcbind", "RPC portmapper", Severity::Medium),
        ("avahi-daemon", "mDNS advertisement", Severity::Low),
    ];
    for (unit, label, severity) in services {
        let output = command::run(systemctl, &["is-enabled", unit]);
        if output.missing {
            run.checks_skipped += 1;
            return;
        }
        if output.success && parse_systemctl_is_enabled(&output.combined()) {
            run.checks_run += 1;
            run.findings.push(
                Finding::new(
                    "PERSIST-002",
                    format!("{label} is enabled at boot"),
                    severity,
                    Domain::OsHygiene,
                )
                .with_plain_summary(
                    "A network service starts automatically and expands the attack surface.",
                )
                .with_technical_detail(format!("systemctl is-enabled {unit}"))
                .with_remediation(format!(
                    "Run `systemctl disable --now {unit}` if the service is not required."
                ))
                .with_compliance_tag("remote-access"),
            );
        }
    }
}

fn check_listeners(run: &mut AuditRun) {
    let mut listeners = Vec::new();
    if let Some(text) = command::read_text("/proc/net/tcp", 4_194_304) {
        listeners.extend(parse_proc_net_tcp(&text, false));
    }
    if let Some(text) = command::read_text("/proc/net/tcp6", 4_194_304) {
        listeners.extend(parse_proc_net_tcp(&text, true));
    }
    if listeners.is_empty() {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;

    let mut seen = BTreeMap::new();
    for listener in listeners {
        if listener.all_interfaces {
            seen.entry(listener.port).or_insert(listener);
        }
    }
    for (port, listener) in seen {
        let severity = if SENSITIVE_PORTS.contains(&port) {
            Severity::High
        } else {
            Severity::Medium
        };
        run.findings.push(
            Finding::new(
                "NET-002",
                "Service is listening on all network interfaces",
                severity,
                Domain::EdgeAndTls,
            )
            .with_plain_summary(
                "A local service accepts connections from adjacent networks, not just loopback.",
            )
            .with_technical_detail(format!("{} listening on port {port}", listener.address))
            .with_location(format!("{}:{port}", listener.address))
            .with_remediation(
                "Bind the service to 127.0.0.1 or restrict the port with the host firewall.",
            )
            .with_compliance_tag("exposure"),
        );
    }
}

fn check_world_writable_etc(run: &mut AuditRun) {
    let mut offenders = Vec::new();
    collect_world_writable(Path::new("/etc"), 0, &mut offenders);
    run.checks_run += 1;
    if offenders.is_empty() {
        return;
    }
    run.findings.push(
        Finding::new(
            "OS-010",
            "World-writable files exist under /etc",
            Severity::High,
            Domain::OsHygiene,
        )
        .with_plain_summary("Any local user can modify system configuration, enabling privilege escalation or persistence.")
        .with_technical_detail(offenders.join(", "))
        .with_remediation("Remove world-write permission (`chmod o-w`) and correct ownership.")
        .with_compliance_tag("permissions"),
    );
}

fn collect_world_writable(directory: &Path, depth: usize, offenders: &mut Vec<String>) {
    if depth > 2 || offenders.len() >= 10 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            collect_world_writable(&path, depth + 1, offenders);
        } else if metadata.is_file() && is_world_writable(&metadata) {
            offenders.push(path.display().to_string());
        }
    }
}

#[cfg(unix)]
fn is_world_writable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o002 != 0
}

#[cfg(not(unix))]
fn is_world_writable(_metadata: &std::fs::Metadata) -> bool {
    false
}

fn check_hosts_hijack(run: &mut AuditRun) {
    let Some(text) = command::read_text("/etc/hosts", 1_048_576) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    let hijacked = parse_hosts_hijack(&text);
    if hijacked.is_empty() {
        return;
    }
    run.findings.push(
        Finding::new(
            "PERSIST-004",
            "Hosts file redirects public domains to loopback",
            Severity::High,
            Domain::EdgeAndTls,
        )
        .with_plain_summary("Name resolution is being overridden locally, which can intercept or block security updates and authentication.")
        .with_technical_detail(hijacked.join(", "))
        .with_remediation("Remove unexpected /etc/hosts entries and verify DNS configuration.")
        .with_compliance_tag("tampering"),
    );
}

fn check_automatic_updates(run: &mut AuditRun) {
    let os_release = command::read_text("/etc/os-release", 65_536).unwrap_or_default();
    let os = parse_os_release(&os_release);
    let family = os.get("ID").map(String::as_str).unwrap_or("unknown");
    let debian_like = matches!(family, "debian" | "ubuntu" | "linuxmint" | "pop");

    if debian_like {
        let auto =
            command::read_text("/etc/apt/apt.conf.d/20auto-upgrades", 65_536).unwrap_or_default();
        let enabled = parse_unattended_upgrades(&auto);
        run.checks_run += 1;
        if !enabled {
            run.findings.push(
                Finding::new(
                    "OS-005",
                    "Unattended security upgrades are not configured",
                    Severity::Medium,
                    Domain::OsHygiene,
                )
                .with_plain_summary(
                    "Security patches require manual action, extending exposure windows.",
                )
                .with_technical_detail("20auto-upgrades does not enable Unattended-Upgrade")
                .with_remediation("Install and enable unattended-upgrades with security origins.")
                .with_compliance_tag("patching"),
            );
        }
        return;
    }

    if let Some(systemctl) = first_existing(SYSTEMCTL_CANDIDATES) {
        let output = command::run(systemctl, &["is-enabled", "dnf-automatic.timer"]);
        run.checks_run += 1;
        if !(output.success && parse_systemctl_is_enabled(&output.combined())) {
            run.findings.push(
                Finding::new(
                    "OS-005",
                    "Automatic update timer is not enabled",
                    Severity::Medium,
                    Domain::OsHygiene,
                )
                .with_plain_summary("The host does not apply updates on a schedule.")
                .with_technical_detail("dnf-automatic.timer is not enabled")
                .with_remediation("Enable dnf-automatic.timer or an equivalent patch automation.")
                .with_compliance_tag("patching"),
            );
        }
        return;
    }

    run.checks_skipped += 1;
}

fn check_authorized_keys_permissions(run: &mut AuditRun) {
    let Some(home) = std::env::var_os("HOME") else {
        run.checks_skipped += 1;
        return;
    };
    let path = Path::new(&home).join(".ssh/authorized_keys");
    let Ok(metadata) = std::fs::metadata(&path) else {
        run.checks_run += 1;
        return;
    };
    run.checks_run += 1;
    if permissions_too_open(&metadata) {
        run.findings.push(
            Finding::new(
                "PQ-001",
                "authorized_keys is group- or world-writable",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary("Another local account could add a key and obtain SSH access.")
            .with_technical_detail("~/.ssh/authorized_keys has permissions wider than 0600")
            .with_remediation("Run `chmod 600 ~/.ssh/authorized_keys` and `chmod 700 ~/.ssh`.")
            .with_compliance_tag("permissions"),
        );
    }
}

#[cfg(unix)]
fn permissions_too_open(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 != 0
}

#[cfg(not(unix))]
fn permissions_too_open(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Parse `/etc/os-release`.
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        values.insert(
            key.trim().to_owned(),
            value.trim().trim_matches('"').trim_matches('\'').to_owned(),
        );
    }
    values
}

/// Parse `ufw status`.
pub fn parse_ufw_status(text: &str) -> Option<bool> {
    if text.contains("Status: active") {
        Some(true)
    } else if text.contains("Status: inactive") {
        Some(false)
    } else {
        None
    }
}

/// True when an nftables ruleset contains no base chain (accept-all).
pub fn parse_nft_ruleset(text: &str) -> bool {
    if text.trim().is_empty() {
        return true;
    }
    let has_base_chain = ["hook input", "hook output", "hook forward"]
        .iter()
        .any(|needle| text.contains(needle));
    !has_base_chain
}

/// Parse `systemctl is-enabled` output.
pub fn parse_systemctl_is_enabled(text: &str) -> bool {
    matches!(text.trim(), "enabled" | "enabled-runtime")
}

/// SSH daemon settings relevant to the baseline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshdConfig {
    pub permit_root_login: Option<bool>,
    pub password_authentication: Option<bool>,
    pub permit_empty_passwords: Option<bool>,
    pub x11_forwarding: Option<bool>,
}

/// Parse `sshd_config` (first occurrence wins, matching OpenSSH semantics).
pub fn parse_sshd_config(text: &str) -> SshdConfig {
    let mut config = SshdConfig::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(key) = parts.next() else {
            continue;
        };
        let value = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let flag = matches!(value.as_str(), "yes" | "on" | "true");
        let disabled = matches!(value.as_str(), "no" | "off" | "false");
        if !flag && !disabled {
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "permitrootlogin" if config.permit_root_login.is_none() => {
                config.permit_root_login = Some(flag);
            }
            "passwordauthentication" if config.password_authentication.is_none() => {
                config.password_authentication = Some(flag);
            }
            "permitemptypasswords" if config.permit_empty_passwords.is_none() => {
                config.permit_empty_passwords = Some(flag);
            }
            "x11forwarding" if config.x11_forwarding.is_none() => {
                config.x11_forwarding = Some(flag);
            }
            _ => {}
        }
    }
    config
}

/// One listening socket decoded from `/proc/net/tcp*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcListener {
    pub address: String,
    pub port: u16,
    pub all_interfaces: bool,
}

/// Decode `/proc/net/tcp` (or `tcp6`) into listening sockets.
pub fn parse_proc_net_tcp(text: &str, ipv6: bool) -> Vec<ProcListener> {
    let mut listeners = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != "0A" {
            continue;
        }
        let Some((address_hex, port_hex)) = fields[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let (address, all_interfaces) = if ipv6 {
            decode_proc_ipv6(address_hex)
        } else {
            decode_proc_ipv4(address_hex)
        };
        listeners.push(ProcListener {
            address,
            port,
            all_interfaces,
        });
    }
    listeners
}

fn decode_proc_ipv4(hex: &str) -> (String, bool) {
    let Ok(value) = u32::from_str_radix(hex, 16) else {
        return ("0.0.0.0".to_owned(), true); // sec-kit:ignore
    };
    let address = Ipv4Addr::from(value.swap_bytes());
    (address.to_string(), address.is_unspecified())
}

fn decode_proc_ipv6(hex: &str) -> (String, bool) {
    if hex.len() != 32 {
        return ("::".to_owned(), true);
    }
    let mut bytes = [0u8; 16];
    for (index, chunk) in hex.as_bytes().chunks(8).enumerate() {
        let Ok(value) = u32::from_str_radix(std::str::from_utf8(chunk).unwrap_or("0"), 16) else {
            return ("::".to_owned(), true);
        };
        let be = value.swap_bytes();
        bytes[index * 4..index * 4 + 4].copy_from_slice(&be.to_be_bytes());
    }
    let address = Ipv6Addr::from(bytes);
    (address.to_string(), address.is_unspecified())
}

/// True when `lsblk -J` output contains a `crypt` device.
pub fn parse_lsblk_has_crypt(text: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    fn walk(value: &Value) -> bool {
        match value {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("crypt") {
                    return true;
                }
                map.values().any(walk)
            }
            Value::Array(values) => values.iter().any(walk),
            _ => false,
        }
    }
    walk(&value)
}

/// True when unattended-upgrades is enabled in apt configuration.
pub fn parse_unattended_upgrades(text: &str) -> bool {
    text.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains("APT::Periodic::Unattended-Upgrade\"1\"")
    })
}

/// Domains mapped to loopback in `/etc/hosts`.
pub fn parse_hosts_hijack(text: &str) -> Vec<String> {
    const ALLOWED: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "localhost4",
        "localhost6",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
    ];
    let mut hijacked = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if !matches!(address, "127.0.0.1" | "::1" | "0.0.0.0") {
            // sec-kit:ignore
            // sec-kit:ignore
            // sec-kit:ignore
            continue;
        }
        for host in fields {
            let host = host.to_ascii_lowercase();
            if host.contains('.') && !ALLOWED.contains(&host.as_str()) {
                hijacked.push(host);
            }
        }
    }
    hijacked.sort();
    hijacked.dedup();
    hijacked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release() {
        let os = parse_os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\n# comment\n");
        assert_eq!(os.get("ID").map(String::as_str), Some("ubuntu"));
        assert_eq!(os.get("VERSION_ID").map(String::as_str), Some("24.04"));
    }

    #[test]
    fn parses_firewall_frontends() {
        assert_eq!(parse_ufw_status("Status: active\n"), Some(true));
        assert_eq!(parse_ufw_status("Status: inactive\n"), Some(false));
        assert!(parse_nft_ruleset(""));
        assert!(!parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0;\n }\n}"
        ));
    }

    #[test]
    fn parses_sshd_config_first_wins() {
        let text = "\
# PermitRootLogin yes
PermitRootLogin no
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding yes
";
        let config = parse_sshd_config(text);
        assert_eq!(config.permit_root_login, Some(false));
        assert_eq!(config.password_authentication, Some(true));
        assert_eq!(config.permit_empty_passwords, Some(false));
        assert_eq!(config.x11_forwarding, Some(true));
    }

    #[test]
    fn decodes_proc_listeners() {
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346
   2: 0100007F:0016 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12347
";
        let listeners = parse_proc_net_tcp(text, false);
        assert_eq!(listeners.len(), 2);
        assert_eq!(listeners[0].port, 22);
        assert!(listeners[0].all_interfaces);
        assert_eq!(listeners[1].address, "127.0.0.1");
        assert!(!listeners[1].all_interfaces);
    }

    #[test]
    fn decodes_proc_ipv6_unspecified() {
        let text = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A
";
        let listeners = parse_proc_net_tcp(text, true);
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].address, "::");
        assert!(listeners[0].all_interfaces);
        assert_eq!(listeners[0].port, 80);
    }

    #[test]
    fn detects_luks_device() {
        let plain = r#"{"blockdevices":[{"name":"sda","type":"disk","children":[{"name":"sda1","type":"part","fstype":"ext4"}]}]}"#;
        let encrypted = r#"{"blockdevices":[{"name":"nvme0n1","type":"disk","children":[{"name":"nvme0n1p2","type":"crypt","fstype":"crypto_LUKS"}]}]}"#;
        assert!(!parse_lsblk_has_crypt(plain));
        assert!(parse_lsblk_has_crypt(encrypted));
    }

    #[test]
    fn parses_unattended_upgrades() {
        assert!(parse_unattended_upgrades(
            "APT::Periodic::Unattended-Upgrade \"1\";"
        ));
        assert!(!parse_unattended_upgrades(
            "APT::Periodic::Unattended-Upgrade \"0\";"
        ));
    }

    #[test]
    fn detects_hosts_hijack_but_allows_localhost() {
        let text = "\
127.0.0.1 localhost
127.0.0.1 updates.example.com
::1 ip6-localhost
";
        assert_eq!(parse_hosts_hijack(text), vec!["updates.example.com"]);
    }

    #[test]
    fn systemctl_enabled_values() {
        assert!(parse_systemctl_is_enabled("enabled\n"));
        assert!(!parse_systemctl_is_enabled("static\n"));
        assert!(!parse_systemctl_is_enabled("disabled\n"));
    }
}

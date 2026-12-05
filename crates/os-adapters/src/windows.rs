//! Standard Windows host posture checks.
//!
//! Uses fixed absolute binaries and constant argument slices. Registry reads go
//! through `reg.exe`; no user input is interpolated into a shell or script.

use std::collections::BTreeMap;

use sec_kit_core::{AuditRun, Domain, Finding, Profile, Severity};

use crate::OsAdapter;
use crate::audit;
use crate::command;
use crate::host::{
    self, DiskEncryptionStatus, FirewallStatus, ListeningPort, PersistenceEntry, SignatureState,
    SshHygiene,
};

const MANAGE_BDE: &str = r"C:\Windows\System32\manage-bde.exe";
const NETSH: &str = r"C:\Windows\System32\netsh.exe";
const REG: &str = r"C:\Windows\System32\reg.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const NETSTAT: &str = r"C:\Windows\System32\netstat.exe";
const NET: &str = r"C:\Windows\System32\net.exe";
const SCHTASKS: &str = r"C:\Windows\System32\schtasks.exe";

const SENSITIVE_PORTS: &[u16] = &[
    21, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986,
];

const DEFENDER_QUERY: &str = "$s=Get-MpComputerStatus; Write-Output (\"{0}|{1}|{2}\" -f $s.AntivirusEnabled,$s.RealTimeProtectionEnabled,$s.AntivirusSignatureAge)";
const SECURE_BOOT_QUERY: &str = "try { Confirm-SecureBootUEFI } catch { 'Unavailable' }";

pub struct WindowsAdapter;

impl OsAdapter for WindowsAdapter {
    fn platform(&self) -> &'static str {
        "windows"
    }

    fn disk_encryption(&self) -> DiskEncryptionStatus {
        let output = command::run(MANAGE_BDE, &["-status", "C:"]);
        match parse_bitlocker(&output.combined()) {
            Some(true) => DiskEncryptionStatus::Encrypted {
                mechanism: "BitLocker".to_owned(),
            },
            Some(false) => DiskEncryptionStatus::Unencrypted,
            None => DiskEncryptionStatus::Unknown("manage-bde unavailable".to_owned()),
        }
    }

    fn firewall_status(&self) -> Option<FirewallStatus> {
        let output = command::run(NETSH, &["advfirewall", "show", "allprofiles", "state"]);
        let states = parse_netsh_firewall(&output.combined())?;
        let enabled = states.values().all(|state| *state);
        Some(FirewallStatus {
            enabled,
            stealth: None,
            block_all: None,
            frontend: "netsh advfirewall".to_owned(),
        })
    }

    fn list_persistence(&self) -> Vec<PersistenceEntry> {
        let mut entries = Vec::new();

        for (hive, source) in [
            (
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "registry:HKLM Run",
            ),
            (
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "registry:HKCU Run",
            ),
            (
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "registry:HKLM RunOnce",
            ),
        ] {
            let output = command::run(REG, &["query", hive]);
            if !output.success {
                continue;
            }
            for (name, command_line) in parse_reg_run_values(&output.stdout) {
                let (program, arguments) = host::split_command(&command_line);
                entries.push(PersistenceEntry {
                    remote_access: crate::host::RemoteAccessTool::detect(&command_line),
                    name,
                    program,
                    arguments,
                    source: source.to_owned(),
                    signature: SignatureState::Unknown,
                });
            }
        }

        let tasks = command::run(SCHTASKS, &["/Query", "/FO", "CSV", "/NH"]);
        if tasks.success {
            for (name, command_line) in parse_schtasks_csv(&tasks.stdout) {
                let (program, arguments) = host::split_command(&command_line);
                entries.push(PersistenceEntry {
                    remote_access: crate::host::RemoteAccessTool::detect(&command_line),
                    name,
                    program,
                    arguments,
                    source: "scheduled task".to_owned(),
                    signature: SignatureState::Unknown,
                });
            }
        }

        entries
    }

    fn list_listening_ports(&self) -> Vec<ListeningPort> {
        // Native Win32 table first; `netstat` parsing is the tested fallback.
        #[cfg(windows)]
        {
            let native = crate::win_tcp::native_tcp_listeners();
            if !native.is_empty() {
                return native;
            }
        }
        let output = command::run(NETSTAT, &["-ano", "-p", "tcp"]);
        audit::listeners_from_netstat(&output.stdout)
    }

    fn inspect_ssh_hygiene(&self) -> SshHygiene {
        match std::env::var_os("USERPROFILE") {
            Some(home) => host::inspect_ssh(std::path::Path::new(&home)),
            None => SshHygiene::default(),
        }
    }

    fn active_remote_access_services(&self) -> Vec<String> {
        let output = command::run(
            POWERSHELL,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-Service | Where-Object { $_.Status -eq 'Running' -and $_.Name -match 'anydesk|teamviewer|rustdesk|screenconnect' } | Select-Object -ExpandProperty Name",
            ],
        );
        output
            .stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn encrypted_dns(&self) -> Option<bool> {
        let output = command::run(
            REG,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
                "/v",
                "EnableAutoDoh",
            ],
        );
        if !output.success {
            return Some(false);
        }
        parse_reg_dword(&output.combined(), "EnableAutoDoh").map(|value| value == 2)
    }

    fn audit(&self, _profile: Profile) -> AuditRun {
        audit_host(self)
    }
}

/// Parse `reg query ...\Run` output into `(name, command_line)` pairs.
pub fn parse_reg_run_values(text: &str) -> Vec<(String, String)> {
    let mut values = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("REG_")
            && !trimmed.contains("REG_SZ")
            && !trimmed.contains("REG_EXPAND_SZ")
        {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let name = tokens[0].to_owned();
        let command = tokens[2..].join(" ");
        if command.is_empty() {
            continue;
        }
        values.push((name, command));
    }
    values
}

/// Parse `schtasks /Query /FO CSV /NH` rows into `(task, command)` pairs.
pub fn parse_schtasks_csv(text: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let fields = split_csv(line);
        if fields.len() < 3 {
            continue;
        }
        let name = fields[0].clone();
        let command = fields[fields.len() - 1].clone();
        if name.is_empty() || command.is_empty() || command == "Task To Run" {
            continue;
        }
        if command.is_empty() {
            continue;
        }
        rows.push((name, command));
    }
    rows
}

fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
}

pub fn audit_host(adapter: &WindowsAdapter) -> AuditRun {
    let mut run = AuditRun::new();
    check_bitlocker(&mut run);
    check_defender(&mut run);
    check_firewall(&mut run);
    check_uac(&mut run);
    check_rdp(&mut run);
    check_smb1(&mut run);
    check_automatic_updates(&mut run);
    check_listeners(&mut run);
    check_password_policy(&mut run);
    check_secure_boot(&mut run);

    run.findings.extend(host::shield_findings(
        &adapter.list_persistence(),
        &adapter.active_remote_access_services(),
        &adapter.list_browser_extensions(),
        &adapter.list_listening_ports(),
        &adapter.inspect_ssh_hygiene(),
        adapter.encrypted_dns(),
        &host::hosts_overrides_at(std::path::Path::new(
            r"C:\Windows\System32\drivers\etc\hosts",
        )),
    ));
    run.checks_run += 1;
    run
}

fn check_bitlocker(run: &mut AuditRun) {
    let output = command::run(MANAGE_BDE, &["-status", "C:"]);
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(enabled) = parse_bitlocker(&output.combined()) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if !enabled {
        run.findings.push(
            Finding::new(
                "OS-001",
                "BitLocker is not protecting the system volume",
                Severity::Critical,
                Domain::CryptoAndPq,
            )
            .with_plain_summary(
                "The system volume is unencrypted, exposing data to offline access.",
            )
            .with_technical_detail("manage-bde reports Protection Off for C:")
            .with_remediation(
                "Enable BitLocker with TPM + PIN and escrow the recovery key in Entra ID or AD.",
            )
            .with_compliance_tag("at-rest"),
        );
    }
}

fn check_defender(run: &mut AuditRun) {
    let output = command::run(
        POWERSHELL,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            DEFENDER_QUERY,
        ],
    );
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(status) = parse_defender(&output.stdout) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if !status.antivirus {
        run.findings.push(
            Finding::new(
                "OS-011",
                "Microsoft Defender antivirus is disabled",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary("No active malware protection is reported for the host.")
            .with_technical_detail("Get-MpComputerStatus: AntivirusEnabled=False")
            .with_remediation(
                "Re-enable Defender or register an approved EDR with Defender for Endpoint.",
            )
            .with_compliance_tag("malware"),
        );
    }
    if !status.realtime {
        run.findings.push(
            Finding::new(
                "OS-011",
                "Defender real-time protection is disabled",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary("Malware can execute without on-access scanning.")
            .with_technical_detail("Get-MpComputerStatus: RealTimeProtectionEnabled=False")
            .with_remediation("Enable real-time protection and investigate GPO/registry overrides.")
            .with_compliance_tag("malware"),
        );
    }
    if status.signature_age_days > 3 {
        run.findings.push(
            Finding::new(
                "OS-011",
                "Defender signatures are stale",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("Signature definitions are more than three days old.")
            .with_technical_detail(format!(
                "signature age: {} day(s)",
                status.signature_age_days
            ))
            .with_remediation("Restore update connectivity and run `Update-MpSignature`.")
            .with_compliance_tag("malware"),
        );
    }
}

fn check_firewall(run: &mut AuditRun) {
    let output = command::run(NETSH, &["advfirewall", "show", "allprofiles", "state"]);
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(states) = parse_netsh_firewall(&output.combined()) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    for (profile, enabled) in states {
        if enabled {
            continue;
        }
        run.findings.push(
            Finding::new(
                "OS-002",
                format!("Windows Firewall is off for the {profile} profile"),
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Inbound traffic is unfiltered for this network profile.")
            .with_technical_detail(format!("netsh advfirewall: {profile} State OFF"))
            .with_remediation(format!(
                "Run `netsh advfirewall set {profile} state on` and enforce the profile via GPO."
            ))
            .with_compliance_tag("ingress"),
        );
    }
}

fn check_uac(run: &mut AuditRun) {
    let output = command::run(
        REG,
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "/v",
            "EnableLUA",
        ],
    );
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(value) = parse_reg_dword(&output.combined(), "EnableLUA") else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if value == 0 {
        run.findings.push(
            Finding::new(
                "OS-004",
                "User Account Control is disabled",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Elevation happens silently, removing the consent boundary for admin actions.",
            )
            .with_technical_detail("EnableLUA = 0")
            .with_remediation("Set EnableLUA=1 and require consent or credentials for elevation.")
            .with_compliance_tag("privilege"),
        );
    }
}

fn check_rdp(run: &mut AuditRun) {
    let output = command::run(
        REG,
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "/v",
            "fDenyTSConnections",
        ],
    );
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(value) = parse_reg_dword(&output.combined(), "fDenyTSConnections") else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if value == 0 {
        run.findings.push(
            Finding::new(
                "OS-007",
                "Remote Desktop is enabled",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary("RDP is reachable and commonly targeted by credential attacks.")
            .with_technical_detail("fDenyTSConnections = 0")
            .with_remediation("Disable RDP unless required, require NLA, and restrict it behind a VPN or bastion.")
            .with_compliance_tag("remote-access"),
        );
    }
}

fn check_smb1(run: &mut AuditRun) {
    let output = command::run(
        REG,
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "/v",
            "SMB1",
        ],
    );
    if output.missing || !output.success {
        // Missing value means the OS default (disabled on modern builds).
        run.checks_run += 1;
        return;
    }
    let Some(value) = parse_reg_dword(&output.combined(), "SMB1") else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if value == 1 {
        run.findings.push(
            Finding::new(
                "OS-012",
                "SMBv1 is enabled",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("SMBv1 lacks modern integrity protections and is exploited by ransomware worms.")
            .with_technical_detail("LanmanServer\\Parameters\\SMB1 = 1")
            .with_remediation("Disable SMBv1 (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`).")
            .with_compliance_tag("legacy-protocol"),
        );
    }
}

fn check_automatic_updates(run: &mut AuditRun) {
    let output = command::run(
        REG,
        &[
            "query",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "/v",
            "NoAutoUpdate",
        ],
    );
    if output.missing {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;
    let value = if output.success {
        parse_reg_dword(&output.combined(), "NoAutoUpdate")
    } else {
        None
    };
    if value == Some(1) {
        run.findings.push(
            Finding::new(
                "OS-005",
                "Automatic Windows updates are disabled by policy",
                Severity::High,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Security updates require manual installation, extending exposure windows.",
            )
            .with_technical_detail("WindowsUpdate\\AU\\NoAutoUpdate = 1")
            .with_remediation(
                "Remove the NoAutoUpdate policy and enforce update rings with deadlines.",
            )
            .with_compliance_tag("patching"),
        );
    }
}

fn check_listeners(run: &mut AuditRun) {
    let output = command::run(NETSTAT, &["-ano", "-p", "tcp"]);
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    run.checks_run += 1;
    let mut seen: BTreeMap<u16, Listener> = BTreeMap::new();
    for listener in parse_netstat_listeners(&output.stdout) {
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
            .with_plain_summary("A local service accepts connections from adjacent networks.")
            .with_technical_detail(format!("{} listening on port {port}", listener.address))
            .with_location(format!("{}:{port}", listener.address))
            .with_remediation(
                "Bind the service to 127.0.0.1 or block the port at the Windows Firewall.",
            )
            .with_compliance_tag("exposure"),
        );
    }
}

fn check_password_policy(run: &mut AuditRun) {
    let output = command::run(NET, &["accounts"]);
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(minimum) = parse_min_password_length(&output.combined()) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if minimum < 12 {
        run.findings.push(
            Finding::new(
                "OS-006",
                "Minimum password length is below 12 characters",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary("Short passwords are vulnerable to offline and online guessing.")
            .with_technical_detail(format!("Minimum password length: {minimum}"))
            .with_remediation(
                "Set a 14+ character minimum and pair it with MFA and lockout thresholds.",
            )
            .with_compliance_tag("authentication"),
        );
    }
}

fn check_secure_boot(run: &mut AuditRun) {
    let output = command::run(
        POWERSHELL,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            SECURE_BOOT_QUERY,
        ],
    );
    if output.missing || !output.success {
        run.checks_skipped += 1;
        return;
    }
    let Some(enabled) = parse_secure_boot(&output.stdout) else {
        run.checks_skipped += 1;
        return;
    };
    run.checks_run += 1;
    if !enabled {
        run.findings.push(
            Finding::new(
                "OS-003",
                "Secure Boot is disabled",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_plain_summary(
                "Boot-time integrity verification is off, permitting bootkit persistence.",
            )
            .with_technical_detail("Confirm-SecureBootUEFI returned False")
            .with_remediation("Enable Secure Boot in firmware and re-enable the standard key set.")
            .with_compliance_tag("platform-integrity"),
        );
    }
}

/// BitLocker protection state.
pub fn parse_bitlocker(text: &str) -> Option<bool> {
    if text.contains("Protection On") {
        Some(true)
    } else if text.contains("Protection Off") {
        Some(false)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefenderStatus {
    pub antivirus: bool,
    pub realtime: bool,
    pub signature_age_days: u32,
}

/// Parse the fixed Defender status query.
pub fn parse_defender(text: &str) -> Option<DefenderStatus> {
    let line = text.lines().rev().find(|line| line.contains('|'))?;
    let mut parts = line.trim().split('|');
    let antivirus = parse_bool(parts.next()?)?;
    let realtime = parse_bool(parts.next()?)?;
    let signature_age_days = parts.next()?.trim().parse().ok()?;
    Some(DefenderStatus {
        antivirus,
        realtime,
        signature_age_days,
    })
}

/// Parse `netsh advfirewall show allprofiles state`.
pub fn parse_netsh_firewall(text: &str) -> Option<BTreeMap<String, bool>> {
    let mut profile = None;
    let mut states = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(" Profile Settings:") {
            profile = Some(name.to_ascii_lowercase());
            continue;
        }
        if let Some(state) = trimmed.strip_prefix("State") {
            let value = state.trim();
            let enabled = if value.eq_ignore_ascii_case("ON") {
                true
            } else if value.eq_ignore_ascii_case("OFF") {
                false
            } else {
                continue;
            };
            if let Some(profile) = profile.clone() {
                states.insert(profile, enabled);
            }
        }
    }
    if states.is_empty() {
        None
    } else {
        Some(states)
    }
}

/// Read a REG_DWORD value from `reg query` output.
pub fn parse_reg_dword(text: &str, name: &str) -> Option<u32> {
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&name) {
            let hex = tokens.iter().find(|token| token.starts_with("0x"))?;
            return u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok();
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub address: String,
    pub port: u16,
    pub all_interfaces: bool,
}

/// Parse `netstat -ano -p tcp` listening sockets.
pub fn parse_netstat_listeners(text: &str) -> Vec<Listener> {
    let mut listeners = Vec::new();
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
        let all_interfaces = matches!(host.as_str(), "0.0.0.0" | "::" | "[::]"); // sec-kit:ignore
        listeners.push(Listener {
            address: host,
            port,
            all_interfaces,
        });
    }
    listeners
}

fn split_address(address: &str) -> Option<(String, u16)> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return Some((host.to_owned(), tail.strip_prefix(':')?.parse().ok()?));
    }
    let (host, port) = address.rsplit_once(':')?;
    Some((host.to_owned(), port.parse().ok()?))
}

/// Parse the minimum password length from `net accounts`.
pub fn parse_min_password_length(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed
            .to_ascii_lowercase()
            .starts_with("minimum password length")
        {
            return trimmed.split_whitespace().last()?.parse().ok();
        }
    }
    None
}

/// Parse the fixed Secure Boot query.
pub fn parse_secure_boot(text: &str) -> Option<bool> {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bitlocker_states() {
        assert_eq!(parse_bitlocker("Protection On"), Some(true));
        assert_eq!(parse_bitlocker("Protection Off"), Some(false));
        assert_eq!(parse_bitlocker("Conversion Status: Fully Decrypted"), None);
    }

    #[test]
    fn parses_defender_status() {
        let status = parse_defender("True|True|2\n").unwrap();
        assert!(status.antivirus);
        assert!(status.realtime);
        assert_eq!(status.signature_age_days, 2);
        assert_eq!(parse_defender("bogus"), None);
    }

    #[test]
    fn parses_firewall_profiles() {
        let text = "\
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
State                                 OFF

Public Profile Settings:
State                                 ON
";
        let states = parse_netsh_firewall(text).unwrap();
        assert_eq!(states.get("domain"), Some(&true));
        assert_eq!(states.get("private"), Some(&false));
        assert_eq!(states.get("public"), Some(&true));
    }

    #[test]
    fn parses_registry_dword() {
        let text = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\n    EnableLUA    REG_DWORD    0x1\n";
        assert_eq!(parse_reg_dword(text, "EnableLUA"), Some(1));
        assert_eq!(parse_reg_dword(text, "Missing"), None);
    }

    #[test]
    fn parses_netstat_listeners() {
        let text = "\
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4 // sec-kit:ignore
  TCP    127.0.0.1:49670        0.0.0.0:0              LISTENING       900 // sec-kit:ignore
  TCP    [::]:3389              [::]:0                 LISTENING       1200
  TCP    192.168.1.10:50000     93.184.216.34:443      ESTABLISHED     2000
";
        let listeners = parse_netstat_listeners(text);
        assert_eq!(listeners.len(), 3);
        assert!(listeners[0].all_interfaces);
        assert_eq!(listeners[0].port, 445);
        assert_eq!(listeners[1].address, "127.0.0.1");
        assert!(listeners[2].all_interfaces);
        assert_eq!(listeners[2].port, 3389);
    }

    #[test]
    fn parses_password_policy() {
        let text = "Minimum password length                 8\nMaximum password age                    42\n";
        assert_eq!(parse_min_password_length(text), Some(8));
    }

    #[test]
    fn parses_secure_boot() {
        assert_eq!(parse_secure_boot("True\n"), Some(true));
        assert_eq!(parse_secure_boot("False\n"), Some(false));
        assert_eq!(parse_secure_boot("Unavailable\n"), None);
    }
}

//! Standard Windows host posture checks.
//!
//! Uses fixed absolute binaries and constant argument slices. Registry reads go
//! through `reg.exe`; no user input is interpolated into a shell or script.

use std::collections::BTreeMap;

use sec_kit_core::{AuditRun, Category, Finding, Profile, Severity};

use crate::OsAdapter;
use crate::command;

const MANAGE_BDE: &str = r"C:\Windows\System32\manage-bde.exe";
const NETSH: &str = r"C:\Windows\System32\netsh.exe";
const REG: &str = r"C:\Windows\System32\reg.exe";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const NETSTAT: &str = r"C:\Windows\System32\netstat.exe";
const NET: &str = r"C:\Windows\System32\net.exe";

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

    fn audit(&self, _profile: Profile) -> AuditRun {
        audit_host()
    }
}

pub fn audit_host() -> AuditRun {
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
                "OS-WIN-BITLOCKER-001",
                "BitLocker is not protecting the system volume",
                Severity::Critical,
                Category::Cryptography,
            )
            .with_summary("The system volume is unencrypted, exposing data to offline access.")
            .with_evidence("manage-bde reports Protection Off for C:")
            .with_remediation(
                "Enable BitLocker with TPM + PIN and escrow the recovery key in Entra ID or AD.",
            )
            .with_tag("at-rest"),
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
                "OS-WIN-DEFENDER-001",
                "Microsoft Defender antivirus is disabled",
                Severity::High,
                Category::OsHardening,
            )
            .with_summary("No active malware protection is reported for the host.")
            .with_evidence("Get-MpComputerStatus: AntivirusEnabled=False")
            .with_remediation(
                "Re-enable Defender or register an approved EDR with Defender for Endpoint.",
            )
            .with_tag("malware"),
        );
    }
    if !status.realtime {
        run.findings.push(
            Finding::new(
                "OS-WIN-DEFENDER-002",
                "Defender real-time protection is disabled",
                Severity::High,
                Category::OsHardening,
            )
            .with_summary("Malware can execute without on-access scanning.")
            .with_evidence("Get-MpComputerStatus: RealTimeProtectionEnabled=False")
            .with_remediation("Enable real-time protection and investigate GPO/registry overrides.")
            .with_tag("malware"),
        );
    }
    if status.signature_age_days > 3 {
        run.findings.push(
            Finding::new(
                "OS-WIN-DEFENDER-003",
                "Defender signatures are stale",
                Severity::Medium,
                Category::OsHardening,
            )
            .with_summary("Signature definitions are more than three days old.")
            .with_evidence(format!(
                "signature age: {} day(s)",
                status.signature_age_days
            ))
            .with_remediation("Restore update connectivity and run `Update-MpSignature`.")
            .with_tag("malware"),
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
                "OS-WIN-FW-001",
                format!("Windows Firewall is off for the {profile} profile"),
                Severity::High,
                Category::Network,
            )
            .with_summary("Inbound traffic is unfiltered for this network profile.")
            .with_evidence(format!("netsh advfirewall: {profile} State OFF"))
            .with_remediation(format!(
                "Run `netsh advfirewall set {profile} state on` and enforce the profile via GPO."
            ))
            .with_tag("ingress"),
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
                "OS-WIN-UAC-001",
                "User Account Control is disabled",
                Severity::High,
                Category::AccessControl,
            )
            .with_summary(
                "Elevation happens silently, removing the consent boundary for admin actions.",
            )
            .with_evidence("EnableLUA = 0")
            .with_remediation("Set EnableLUA=1 and require consent or credentials for elevation.")
            .with_tag("privilege"),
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
                "OS-WIN-RDP-001",
                "Remote Desktop is enabled",
                Severity::High,
                Category::AccessControl,
            )
            .with_summary("RDP is reachable and commonly targeted by credential attacks.")
            .with_evidence("fDenyTSConnections = 0")
            .with_remediation("Disable RDP unless required, require NLA, and restrict it behind a VPN or bastion.")
            .with_tag("remote-access"),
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
                "OS-WIN-SMB-001",
                "SMBv1 is enabled",
                Severity::High,
                Category::Network,
            )
            .with_summary("SMBv1 lacks modern integrity protections and is exploited by ransomware worms.")
            .with_evidence("LanmanServer\\Parameters\\SMB1 = 1")
            .with_remediation("Disable SMBv1 (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`).")
            .with_tag("legacy-protocol"),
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
                "OS-WIN-UPDATES-001",
                "Automatic Windows updates are disabled by policy",
                Severity::High,
                Category::OsHardening,
            )
            .with_summary(
                "Security updates require manual installation, extending exposure windows.",
            )
            .with_evidence("WindowsUpdate\\AU\\NoAutoUpdate = 1")
            .with_remediation(
                "Remove the NoAutoUpdate policy and enforce update rings with deadlines.",
            )
            .with_tag("patching"),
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
                "OS-WIN-LISTEN-001",
                "Service is listening on all network interfaces",
                severity,
                Category::Network,
            )
            .with_summary("A local service accepts connections from adjacent networks.")
            .with_evidence(format!("{} listening on port {port}", listener.address))
            .with_location(format!("{}:{port}", listener.address))
            .with_remediation(
                "Bind the service to 127.0.0.1 or block the port at the Windows Firewall.",
            )
            .with_tag("exposure"),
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
                "OS-WIN-POLICY-001",
                "Minimum password length is below 12 characters",
                Severity::Medium,
                Category::AccessControl,
            )
            .with_summary("Short passwords are vulnerable to offline and online guessing.")
            .with_evidence(format!("Minimum password length: {minimum}"))
            .with_remediation(
                "Set a 14+ character minimum and pair it with MFA and lockout thresholds.",
            )
            .with_tag("authentication"),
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
                "OS-WIN-BOOT-001",
                "Secure Boot is disabled",
                Severity::Medium,
                Category::OsHardening,
            )
            .with_summary(
                "Boot-time integrity verification is off, permitting bootkit persistence.",
            )
            .with_evidence("Confirm-SecureBootUEFI returned False")
            .with_remediation("Enable Secure Boot in firmware and re-enable the standard key set.")
            .with_tag("platform-integrity"),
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

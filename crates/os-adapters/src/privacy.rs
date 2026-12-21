//! Cross-OS camera, microphone, screen-recording, and accessibility privacy scanner
//! (Spec 06 §2.1: `PRIV-001`..`PRIV-004`).
//!
//! Strictly read-only: never prompts for sudo, never requests Full Disk Access,
//! and never opens a camera or microphone device itself. Pure parsers run in CI
//! on every operating system.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity};
use serde::{Deserialize, Serialize};

use crate::command;

/// Hardware or privacy sensor surface inspected by `PRIV-001`..`PRIV-004`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SensorKind {
    Camera,
    ScreenRecording,
    Microphone,
    Accessibility,
}

impl SensorKind {
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Camera => "PRIV-001",
            Self::ScreenRecording => "PRIV-002",
            Self::Microphone => "PRIV-003",
            Self::Accessibility => "PRIV-004",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Camera => "camera",
            Self::ScreenRecording => "screen recording",
            Self::Microphone => "microphone",
            Self::Accessibility => "accessibility / input monitoring",
        }
    }
}

/// One discovered permission grant or active consumer of a privacy sensor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyGrant {
    pub sensor: SensorKind,
    /// App bundle ID, package family name, or executable basename (redacted of user paths).
    pub client: String,
    /// `true` when the OS reports the sensor is actively held right now.
    pub active_now: bool,
    /// Short provenance tag (e.g. `macos:tcc`, `windows:consent-store`, `linux:proc-video`).
    pub source: String,
}

/// OS-native clients that should not generate noise on a healthy machine.
fn is_os_native_client(client: &str) -> bool {
    let lower = client.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("com.apple.")
        || lower.starts_with("microsoft.windows")
        || lower.starts_with("microsoftwindows.")
        || matches!(
            lower.as_str(),
            "systemsettings.exe"
                | "lockapp.exe"
                | "searchhost.exe"
                | "shellexperiencehost.exe"
                | "vdcassistant"
                | "applecameraassistant"
                | "appleh13camin"
                | "avconferenced"
                | "pipewire"
                | "wireplumber"
                | "xdg-desktop-portal"
        )
}

/// Normalize raw client names (including Windows `#`-encoded NonPackaged paths)
/// so personal directory segments never leak into findings.
pub fn normalize_client_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }
    // Windows NonPackaged ConsentStore keys encode `\` as `#`
    // e.g. `C:#Users#alice#AppData#Local#obs64.exe` -> `obs64.exe`.
    if trimmed.contains('#') && (trimmed.contains(":#") || trimmed.contains("#Program")) {
        return trimmed
            .rsplit('#')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_owned();
    }
    // POSIX / Windows absolute binary path -> basename.
    if trimmed.contains('/') || trimmed.contains('\\') {
        return trimmed
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_owned();
    }
    trimmed.to_owned()
}

/// Evaluate discovered privacy grants into sanitized `PRIV-001`..`PRIV-004` findings.
pub fn findings_from_grants(grants: &[PrivacyGrant]) -> Vec<Finding> {
    let mut by_sensor: BTreeMap<SensorKind, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();

    for grant in grants {
        let client = normalize_client_name(&grant.client);
        if is_os_native_client(&client) {
            continue;
        }
        let entry = by_sensor.entry(grant.sensor).or_default();
        if grant.active_now {
            entry.0.insert(client.clone());
        }
        entry.1.insert(client);
    }

    let mut findings = Vec::new();

    for (sensor, (active, granted)) in by_sensor {
        if granted.is_empty() && active.is_empty() {
            continue;
        }

        let active_list: Vec<String> = active.into_iter().collect();
        let granted_list: Vec<String> = granted.into_iter().collect();
        let has_active = !active_list.is_empty();

        let (severity, title, plain_summary, remediation, controls): (
            Severity,
            String,
            &str,
            &str,
            &[&str],
        ) = match sensor {
            SensorKind::Camera if has_active => (
                Severity::High,
                format!(
                    "Camera is actively in use ({} app{})",
                    active_list.len(),
                    if active_list.len() == 1 { "" } else { "s" }
                ),
                "An application currently has your webcam open. If you are not on a video call, close the app and revoke its camera permission immediately.",
                "Open System Privacy > Camera settings and revoke access for any unfamiliar app.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
            SensorKind::Camera => (
                Severity::Medium,
                format!(
                    "{} third-party app{} allowed to access the camera",
                    granted_list.len(),
                    if granted_list.len() == 1 { "" } else { "s" }
                ),
                "Apps with camera permission can turn on your webcam whenever they run. Review this list and turn off access for apps you do not recognize or no longer use.",
                "Open System Privacy > Camera settings and disable camera access for unneeded apps.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
            SensorKind::ScreenRecording if has_active => (
                Severity::High,
                format!(
                    "Screen capture is actively running ({} app{})",
                    active_list.len(),
                    if active_list.len() == 1 { "" } else { "s" }
                ),
                "An application is actively capturing your screen right now. Screen capture can see passwords, bank pages, and private messages.",
                "Open System Privacy > Screen Recording settings and revoke access for any app you did not intentionally start.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
            SensorKind::ScreenRecording => (
                Severity::High,
                format!(
                    "{} third-party app{} allowed to record your screen",
                    granted_list.len(),
                    if granted_list.len() == 1 { "" } else { "s" }
                ),
                "Apps with Screen Recording permission can capture everything displayed on your monitor, including passwords and private messages.",
                "Open System Privacy > Screen Recording settings and remove permission from apps that do not need screen capture.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
            SensorKind::Microphone if has_active => (
                Severity::High,
                format!(
                    "Microphone is actively in use ({} app{})",
                    active_list.len(),
                    if active_list.len() == 1 { "" } else { "s" }
                ),
                "An application currently has your microphone open. If you are not on a call or recording audio, close the app and revoke microphone access.",
                "Open System Privacy > Microphone settings and revoke access for any unexpected app.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
            SensorKind::Microphone => (
                Severity::Low,
                format!(
                    "{} third-party app{} allowed to access the microphone",
                    granted_list.len(),
                    if granted_list.len() == 1 { "" } else { "s" }
                ),
                "These apps have permission to use your microphone. Periodically trim apps you no longer use.",
                "Review System Privacy > Microphone settings and turn off access for unneeded apps.",
                &["privacy-sensor"],
            ),
            SensorKind::Accessibility => (
                Severity::High,
                format!(
                    "{} app{} granted Accessibility or Input Monitoring control",
                    granted_list.len(),
                    if granted_list.len() == 1 { "" } else { "s" }
                ),
                "Apps with Accessibility or Input Monitoring permission can observe keystrokes and click buttons inside other applications.",
                "Open System Privacy > Accessibility & Input Monitoring settings and remove any unfamiliar apps.",
                &["privacy-sensor", "SOC2-CC6.1"],
            ),
        };

        let mut detail_parts = Vec::new();
        if has_active {
            detail_parts.push(format!("active now: {}", summarize_list(&active_list, 6)));
        }
        if !granted_list.is_empty() {
            detail_parts.push(format!(
                "granted ({}): {}",
                granted_list.len(),
                summarize_list(&granted_list, 10)
            ));
        }

        let mut finding = Finding::new(sensor.rule_id(), title, severity, Domain::OsHygiene)
            .with_min_profile(Profile::Family)
            .with_location(format!("privacy:{}", sensor.label()))
            .with_plain_summary(plain_summary)
            .with_technical_detail(detail_parts.join("; "))
            .with_remediation(remediation);

        for tag in controls {
            finding = finding.with_compliance_tag(*tag);
        }
        findings.push(finding);
    }

    findings
}

fn summarize_list(items: &[String], max_items: usize) -> String {
    if items.len() <= max_items {
        items.join(", ")
    } else {
        format!(
            "{} (+{} more)",
            items[..max_items].join(", "),
            items.len() - max_items
        )
    }
}

// --------------------------------------------------------------- macOS parser

/// Parse pipe-delimited `service|client|auth_value` lines from macOS TCC SQLite.
/// `auth_value == 2` means the user granted permission.
pub fn parse_macos_tcc_rows(output: &str, source: &str) -> Vec<PrivacyGrant> {
    let mut grants = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('|');
        let Some(service) = parts.next() else {
            continue;
        };
        let Some(client) = parts.next() else {
            continue;
        };
        let auth_val = parts.next().and_then(|v| v.trim().parse::<i32>().ok());
        if auth_val != Some(2) {
            continue;
        }
        let sensor = match service.trim() {
            "kTCCServiceCamera" => SensorKind::Camera,
            "kTCCServiceMicrophone" => SensorKind::Microphone,
            "kTCCServiceScreenCapture" => SensorKind::ScreenRecording,
            "kTCCServiceAccessibility" | "kTCCServiceListenEvent" => SensorKind::Accessibility,
            _ => continue,
        };
        let normalized = normalize_client_name(client);
        if !normalized.is_empty() {
            grants.push(PrivacyGrant {
                sensor,
                client: normalized,
                active_now: false,
                source: source.to_owned(),
            });
        }
    }
    grants
}

/// Result of macOS privacy inspection, including whether SIP/TCC blocked
/// reading `TCC.db` so callers never silently report a false green.
#[derive(Debug, Clone, Default)]
pub struct MacOsPrivacyCollection {
    pub grants: Vec<PrivacyGrant>,
    pub tcc_restricted: bool,
}

/// Informational finding emitted when macOS blocks `TCC.db` reads without Full Disk Access.
pub fn macos_tcc_notice_finding() -> Finding {
    Finding::new(
        "PRIV-001",
        "macOS restricts direct Camera & Screen Recording database inspection",
        Severity::Info,
        Domain::OsHygiene,
    )
    .with_min_profile(Profile::Family)
    .with_location("macOS TCC.db")
    .with_plain_summary(
        "macOS protects its privacy permission database (TCC.db) from apps without Full Disk Access, so Sec-Kit cannot automatically list apps granted Camera, Microphone, or Screen Recording access.",
    )
    .with_technical_detail(
        "TCC.db unreadable without Full Disk Access (~/Library/Application Support/com.apple.TCC/TCC.db and /Library/Application Support/com.apple.TCC/TCC.db)",
    )
    .with_remediation(
        "Use Review Privacy Settings / Screen Recording Settings to inspect granted apps directly in System Settings > Privacy & Security, or grant Full Disk Access to sec-kit for automated TCC inventory.",
    )
    .with_compliance_tag("privacy-sensor")
}

/// Collect macOS privacy grants without ever prompting for sudo or Full Disk Access,
/// reporting honestly when `TCC.db` is OS-protected.
pub fn collect_macos_privacy_checked() -> MacOsPrivacyCollection {
    const SQLITE3: &str = "/usr/bin/sqlite3";
    const QUERY: &str = "SELECT service, client, auth_value FROM access WHERE auth_value = 2 AND service IN ('kTCCServiceCamera','kTCCServiceMicrophone','kTCCServiceScreenCapture','kTCCServiceAccessibility','kTCCServiceListenEvent');";

    let mut grants = Vec::new();
    let mut readable_any = false;
    let mut db_paths: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        db_paths.push((
            Path::new(&home).join("Library/Application Support/com.apple.TCC/TCC.db"),
            "macos:user-tcc",
        ));
    }
    db_paths.push((
        std::path::PathBuf::from("/Library/Application Support/com.apple.TCC/TCC.db"),
        "macos:system-tcc",
    ));

    for (db, source) in db_paths {
        // Only query databases readable by the current process (avoids FDA prompts).
        if std::fs::File::open(&db).is_err() {
            continue;
        }
        readable_any = true;
        let uri = format!("file:{}?mode=ro&immutable=1", db.display());
        let output = command::run(SQLITE3, &["-readonly", &uri, QUERY]);
        if output.success {
            grants.extend(parse_macos_tcc_rows(&output.stdout, source));
        }
    }
    MacOsPrivacyCollection {
        grants,
        tcc_restricted: !readable_any,
    }
}

/// Collect macOS privacy grants without ever prompting for sudo or Full Disk Access.
pub fn collect_macos_privacy() -> Vec<PrivacyGrant> {
    collect_macos_privacy_checked().grants
}

// ------------------------------------------------------------- Windows parser

/// Parse `reg query ...\CapabilityAccessManager\ConsentStore\<sensor> /s` output.
///
/// Tracks per-subkey `Value == Allow` and `LastUsedTimeStart` / `LastUsedTimeStop`:
/// a non-zero start paired with a zero stop indicates the sensor is actively open right now.
pub fn parse_windows_consent_store(output: &str, sensor: SensorKind) -> Vec<PrivacyGrant> {
    let mut grants = Vec::new();
    let mut current_client: Option<String> = None;
    let mut allowed = false;
    let mut last_start: u64 = 0;
    let mut last_stop: u64 = 0;
    let mut saw_stop = false;

    let flush = |grants: &mut Vec<PrivacyGrant>,
                 client: Option<String>,
                 allowed: bool,
                 last_start: u64,
                 last_stop: u64,
                 saw_stop: bool| {
        let Some(name) = client else {
            return;
        };
        let active_now = last_start > 0 && saw_stop && last_stop == 0;
        if allowed || active_now {
            let normalized = normalize_client_name(&name);
            if !normalized.is_empty() {
                grants.push(PrivacyGrant {
                    sensor,
                    client: normalized,
                    active_now,
                    source: "windows:consent-store".to_owned(),
                });
            }
        }
    };

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("HKEY_") {
            flush(
                &mut grants,
                current_client.take(),
                allowed,
                last_start,
                last_stop,
                saw_stop,
            );
            allowed = false;
            last_start = 0;
            last_stop = 0;
            saw_stop = false;

            let leaf = line.rsplit('\\').next().unwrap_or("");
            // Skip the root sensor key and the `NonPackaged` container itself.
            let lower = leaf.to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "webcam"
                    | "microphone"
                    | "graphicscapturewithoutborder"
                    | "graphicscaptureprogrammatic"
                    | "nonpackaged"
                    | ""
            ) {
                current_client = Some(leaf.to_owned());
            }
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let key_name = parts[0];
        let value = parts[2];
        if key_name.eq_ignore_ascii_case("Value") && value.eq_ignore_ascii_case("Allow") {
            allowed = true;
        } else if key_name.eq_ignore_ascii_case("LastUsedTimeStart") {
            last_start = parse_reg_int(value).unwrap_or(0);
        } else if key_name.eq_ignore_ascii_case("LastUsedTimeStop") {
            saw_stop = true;
            last_stop = parse_reg_int(value).unwrap_or(0);
        }
    }

    flush(
        &mut grants,
        current_client.take(),
        allowed,
        last_start,
        last_stop,
        saw_stop,
    );
    grants
}

fn parse_reg_int(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Collect Windows privacy grants via standard `reg.exe` (no admin required).
pub fn collect_windows_privacy() -> Vec<PrivacyGrant> {
    const REG: &str = r"C:\Windows\System32\reg.exe";
    let queries = [
        (
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
            SensorKind::Camera,
        ),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
            SensorKind::Camera,
        ),
        (
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
            SensorKind::Microphone,
        ),
        (
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\graphicsCaptureWithoutBorder",
            SensorKind::ScreenRecording,
        ),
        (
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\graphicsCaptureProgrammatic",
            SensorKind::ScreenRecording,
        ),
    ];

    let mut grants = Vec::new();
    for (hive, sensor) in queries {
        let output = command::run(REG, &["query", hive, "/s"]);
        if output.success {
            grants.extend(parse_windows_consent_store(&output.stdout, sensor));
        }
    }
    grants
}

// --------------------------------------------------------------- Linux parser

/// Check whether `user` is listed as a member of `group_name` in `/etc/group`.
pub fn user_in_etc_group(group_file: &str, group_name: &str, user: &str) -> bool {
    if user.is_empty() {
        return false;
    }
    for line in group_file.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != group_name {
            continue;
        }
        let _pw = fields.next();
        let _gid = fields.next();
        if let Some(members) = fields.next()
            && members.split(',').any(|member| member.trim() == user)
        {
            return true;
        }
    }
    false
}

/// Collect live Linux camera/audio/input exposure from `/proc/*/fd` and `/etc/group`.
pub fn collect_linux_privacy() -> Vec<PrivacyGrant> {
    let mut grants = Vec::new();

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let pid = entry.file_name();
            let pid_str = pid.to_string_lossy();
            if !pid_str.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(fds) = std::fs::read_dir(proc_dir.join("fd")) else {
                continue;
            };
            let mut uses_video = false;
            let mut uses_audio_cap = false;
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    let text = target.to_string_lossy();
                    if text.starts_with("/dev/video") {
                        uses_video = true;
                    } else if text.starts_with("/dev/snd/pcm") && text.ends_with('c') {
                        uses_audio_cap = true;
                    }
                }
            }
            if !uses_video && !uses_audio_cap {
                continue;
            }
            let comm = std::fs::read_to_string(proc_dir.join("comm"))
                .unwrap_or_else(|_| format!("pid:{pid_str}"))
                .trim()
                .to_owned();
            if uses_video {
                grants.push(PrivacyGrant {
                    sensor: SensorKind::Camera,
                    client: comm.clone(),
                    active_now: true,
                    source: "linux:proc-video".to_owned(),
                });
            }
            if uses_audio_cap {
                grants.push(PrivacyGrant {
                    sensor: SensorKind::Microphone,
                    client: comm,
                    active_now: true,
                    source: "linux:proc-audio".to_owned(),
                });
            }
        }
    }

    if let (Ok(group_file), Ok(user)) =
        (std::fs::read_to_string("/etc/group"), std::env::var("USER"))
        && user_in_etc_group(&group_file, "input", &user)
    {
        grants.push(PrivacyGrant {
            sensor: SensorKind::Accessibility,
            client: "linux-input-group".to_owned(),
            active_now: false,
            source: "linux:etc-group".to_owned(),
        });
    }

    grants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_tcc_and_ignores_denied_and_apple_native() {
        let sample = "\
kTCCServiceCamera|com.apple.FaceTime|2
kTCCServiceCamera|us.zoom.xos|2
kTCCServiceCamera|com.example.denied|0
kTCCServiceScreenCapture|com.obsproject.obs-studio|2
kTCCServiceListenEvent|com.suspicious.keywatch|2
kTCCServiceMicrophone|com.tinyspeck.slackmacgap|2
";
        let grants = parse_macos_tcc_rows(sample, "macos:user-tcc");
        assert_eq!(grants.len(), 5);

        let findings = findings_from_grants(&grants);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["PRIV-001", "PRIV-002", "PRIV-003", "PRIV-004"]);

        let cam = findings.iter().find(|f| f.rule_id == "PRIV-001").unwrap();
        assert_eq!(cam.severity, Severity::Medium);
        assert!(cam.technical_detail.contains("us.zoom.xos"));
        assert!(!cam.technical_detail.contains("FaceTime"));
        assert!(!cam.technical_detail.contains("denied"));

        let screen = findings.iter().find(|f| f.rule_id == "PRIV-002").unwrap();
        assert_eq!(screen.severity, Severity::High);
        assert!(screen.technical_detail.contains("obs-studio"));
    }

    #[test]
    fn parses_windows_consent_store_including_live_active_camera() {
        let sample = r#"
HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam
    Value    REG_SZ    Allow

HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged
HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Users#alice#AppData#Local#Zoom#bin#Zoom.exe
    LastUsedTimeStart    REG_QWORD    0x1db4567890abcdef
    LastUsedTimeStop    REG_QWORD    0x0

HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\C:#Program Files#OBS#obs64.exe
    LastUsedTimeStart    REG_QWORD    0x1db4567890abcdef
    LastUsedTimeStop    REG_QWORD    0x1db4567890abcdff
"#;
        let grants = parse_windows_consent_store(sample, SensorKind::Camera);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].client, "Zoom.exe");
        assert!(grants[0].active_now);

        let findings = findings_from_grants(&grants);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "PRIV-001");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].title.contains("actively in use"));
        assert!(!findings[0].technical_detail.contains("alice"));
    }

    #[test]
    fn detects_linux_input_group_membership() {
        let group_file = "\
root:x:0:
video:x:44:alice,bob
input:x:104:alice
";
        assert!(user_in_etc_group(group_file, "input", "alice"));
        assert!(!user_in_etc_group(group_file, "input", "bob"));
        assert!(user_in_etc_group(group_file, "video", "bob"));
    }

    #[test]
    fn normalizes_paths_without_leaking_usernames() {
        assert_eq!(
            normalize_client_name("C:#Users#secretname#AppData#app.exe"),
            "app.exe"
        );
        assert_eq!(
            normalize_client_name("/Users/secretname/bin/recorder"),
            "recorder"
        );
        assert_eq!(normalize_client_name("us.zoom.xos"), "us.zoom.xos");
    }
}

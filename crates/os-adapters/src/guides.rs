//! Structured OS-specific remediation guides (Spec 09 §4 Add #4).
//!
//! Every OS, persistence, privacy, and browser-extension finding gets a
//! three-step guide written for the OS the user is actually on. The text is
//! rendered next to "Open Settings" and "Re-check Now" so a non-technical user
//! can act without reading a remediation paragraph.
//!
//! Guides are data, not shell: the optional `commands` list is copy-only and is
//! never executed by sec-kit. It is also hidden entirely on the `Family`
//! profile, matching the read-only contract.

use sec_kit_core::Profile;

/// One guided step.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GuideStep {
    /// Short imperative title.
    pub title: String,
    /// Where to click, or what to type.
    pub detail: String,
    /// Copy-only shell snippet (never executed). Hidden on `Family`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// The guide for one finding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OsGuide {
    pub rule_id: String,
    /// Which platform this guide is written for: `macos`, `windows`, `linux`.
    pub platform: String,
    pub steps: Vec<GuideStep>,
}

/// Families of finding this module writes guides for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuideKind {
    /// Screen lock, firewall, disk encryption, software update.
    OsHygiene,
    /// Login items, launch agents, background services.
    Persistence,
    /// Browser extension permissions.
    BrowserExtension,
    /// Camera/microphone/location style privacy controls.
    Privacy,
}

/// Classify a rule id into the guide family it needs, if any.
pub fn kind_for(rule_id: &str) -> Option<GuideKind> {
    match rule_id {
        // OS-001 screen lock, OS-002 firewall, OS-003 disk encryption,
        // OS-004 updates, OS-005 audit logging, OS-006 guest account...
        r if r.starts_with("OS-") => Some(GuideKind::OsHygiene),
        r if r.starts_with("PERSIST-") => Some(GuideKind::Persistence),
        r if r.starts_with("EXT-") => Some(GuideKind::BrowserExtension),
        r if r.starts_with("PRIV-") => Some(GuideKind::Privacy),
        _ => None,
    }
}

/// Current platform label used by [`guide_for`].
pub fn current_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    }
}

/// Build a three-step guide for `rule_id` on `platform`.
///
/// `profile` gates the copy-only command: `Family` never receives one.
pub fn guide_for(rule_id: &str, platform: &str, profile: Profile) -> Option<OsGuide> {
    let kind = kind_for(rule_id)?;
    let allow_commands = !matches!(profile, Profile::Family);
    let mut steps = steps_for_rule(rule_id, kind, platform);
    if !allow_commands {
        for step in &mut steps {
            step.command = None;
        }
    }
    Some(OsGuide {
        rule_id: rule_id.to_owned(),
        platform: platform.to_owned(),
        steps,
    })
}

fn step(title: &str, detail: &str, command: Option<&str>) -> GuideStep {
    GuideStep {
        title: title.to_owned(),
        detail: detail.to_owned(),
        command: command.map(str::to_owned),
    }
}

/// Rule-specific three-step guides so rules like `OS-008` (Encrypted DNS) or `PERSIST-002`
/// (Remote Access) never show mismatched FileVault/Login-Items boilerplate.
fn steps_for_rule(rule_id: &str, kind: GuideKind, platform: &str) -> Vec<GuideStep> {
    match (rule_id, platform) {
        // ---- OS-002: Firewall ---------------------------------------------
        ("OS-002", "macos") => vec![
            step(
                "Open Firewall settings",
                "System Settings → Network → Firewall.",
                Some("open \"x-apple.systempreferences:com.apple.preference.security?Firewall\""),
            ),
            step(
                "Turn on Firewall and Stealth Mode",
                "Switch Firewall ON, then open Options to enable Stealth Mode (and Block All Incoming Connections if you do not host local services).",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to verify the updated firewall state.",
                None,
            ),
        ],
        ("OS-002", "windows") => vec![
            step(
                "Open Windows Firewall",
                "Start → Settings → Privacy & security → Windows Security → Firewall & network protection.",
                Some("start windowsdefender://network"),
            ),
            step(
                "Enable every firewall profile",
                "Turn Windows Defender Firewall ON for Domain, Private, and Public networks.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to verify the updated firewall state.",
                None,
            ),
        ],

        // ---- OS-005 / OS-009: Automatic updates & OS baseline -------------
        ("OS-005" | "OS-009", "macos") => vec![
            step(
                "Open Software Update",
                "System Settings → General → Software Update.",
                Some(
                    "open \"x-apple.systempreferences:com.apple.Software-Update-Settings.extension\"",
                ),
            ),
            step(
                "Enable automatic security responses",
                "Click the info button next to Automatic Updates and turn on security responses, system files, and automatic downloads.",
                None,
            ),
            step(
                "Confirm",
                "Install any pending updates, then click \"Re-check this machine\".",
                None,
            ),
        ],
        ("OS-005" | "OS-009", "windows") => vec![
            step(
                "Open Windows Update",
                "Start → Settings → Windows Update.",
                Some("start ms-settings:windowsupdate"),
            ),
            step(
                "Resume automatic updates",
                "Check for updates and ensure automatic updates are not paused or disabled by policy.",
                None,
            ),
            step(
                "Confirm",
                "Reboot if required, then click \"Re-check this machine\".",
                None,
            ),
        ],

        // ---- OS-007: Remote Login / Screen Sharing / RDP / SSH ------------
        ("OS-007", "macos") => vec![
            step(
                "Open Sharing settings",
                "System Settings → General → Sharing.",
                Some("open \"x-apple.systempreferences:com.apple.Sharing-Settings.extension\""),
            ),
            step(
                "Disable unused remote access",
                "Turn off Remote Login (SSH) and Screen Sharing unless you actively need them.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to verify those daemons are unloaded.",
                None,
            ),
        ],
        ("OS-007", "windows") => vec![
            step(
                "Open Remote Desktop settings",
                "Start → Settings → System → Remote Desktop.",
                Some("start ms-settings:remotedesktop"),
            ),
            step(
                "Disable Remote Desktop",
                "Turn Remote Desktop OFF unless required (or restrict it behind a VPN and NLA).",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to verify Remote Desktop is disabled.",
                None,
            ),
        ],

        // ---- OS-008: Encrypted DNS (DoH) ----------------------------------
        ("OS-008", "macos") => vec![
            step(
                "Configure encrypted DNS",
                "Install a DNS-over-HTTPS profile (Cloudflare 1.1.1.1, Quad9, or NextDNS) or enable Secure DNS in your browser settings.",
                Some("open \"x-apple.systempreferences:com.apple.Network-Settings.extension\""),
            ),
            step(
                "Verify active profile",
                "Check System Settings → Privacy & Security → Profiles (or Network → DNS) to confirm encrypted DNS is active.",
                Some("scutil --dns | head -n 25"),
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to re-read active network DNS settings.",
                None,
            ),
        ],
        ("OS-008", "windows") => vec![
            step(
                "Open Network DNS settings",
                "Start → Settings → Network & internet → Wi-Fi / Ethernet → DNS server assignment.",
                Some("start ms-settings:network-status"),
            ),
            step(
                "Enable DNS over HTTPS",
                "Set DNS servers to 1.1.1.1 or 9.9.9.9 and switch DNS over HTTPS to On (automatic template).",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to confirm DoH is enabled.",
                None,
            ),
        ],
        ("OS-008", _) => vec![
            step(
                "Configure systemd-resolved DoT/DoH",
                "Enable DNSOverTLS=yes in /etc/systemd/resolved.conf with a DoT-capable resolver.",
                Some("resolvectl status | head -n 25"),
            ),
            step(
                "Restart resolver",
                "Reload systemd-resolved and verify DNS queries use encrypted transport.",
                Some("sudo systemctl restart systemd-resolved"),
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to confirm encrypted DNS.",
                None,
            ),
        ],

        // ---- PERSIST-002: Remote Access Software --------------------------
        ("PERSIST-002", "macos") => vec![
            step(
                "Identify the remote-access app",
                "Check the listed LaunchAgent/LaunchDaemon path to see which remote-access vendor is installed.",
                Some("ls -la ~/Library/LaunchAgents /Library/LaunchAgents"),
            ),
            step(
                "Uninstall or disable unattended access",
                "Run that vendor's uninstaller (macOS Sharing settings cannot remove third-party tools), or require MFA and disable unattended access.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to confirm the background agent is gone.",
                None,
            ),
        ],
        ("PERSIST-002", "windows") => vec![
            step(
                "Open Installed Apps",
                "Start → Settings → Apps → Installed apps.",
                Some("start ms-settings:appsfeatures"),
            ),
            step(
                "Uninstall or lock down the tool",
                "Uninstall any remote-access tool you do not use, or require MFA and disable unattended background access.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check this machine\" to confirm the service is removed.",
                None,
            ),
        ],

        // ---- PERSIST-003: Browser Extensions ------------------------------
        ("PERSIST-003", _) => steps_for(GuideKind::BrowserExtension, platform),

        // Fallback to platform family guide.
        _ => steps_for(kind, platform),
    }
}

fn steps_for(kind: GuideKind, platform: &str) -> Vec<GuideStep> {
    match (kind, platform) {
        (GuideKind::OsHygiene, "macos") => vec![
            step(
                "Open Privacy & Security",
                "System Settings → Privacy & Security.",
                Some(
                    "open -b com.apple.systempreferences /System/Library/PreferencePanes/Security.prefPane",
                ),
            ),
            step(
                "Enable the control",
                "Turn on FileVault, Firewall, and Require password after sleep.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" — Sec-Kit re-reads only this Mac's settings.",
                None,
            ),
        ],
        (GuideKind::OsHygiene, "windows") => vec![
            step(
                "Open Windows Security",
                "Start → Settings → Privacy & security → Windows Security.",
                Some("start windowsdefender://"),
            ),
            step(
                "Enable the control",
                "Turn on BitLocker, Firewall & network protection, and Require sign-in on wake.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" — Sec-Kit re-reads only this PC's settings.",
                None,
            ),
        ],
        (GuideKind::OsHygiene, _) => vec![
            step(
                "Check firewall status",
                "Install and enable ufw if it is not active.",
                Some("sudo ufw enable && sudo ufw status verbose"),
            ),
            step(
                "Check disk encryption",
                "Confirm the root volume is LUKS-encrypted.",
                Some("lsblk -o NAME,FSTYPE,MOUNTPOINT"),
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" — Sec-Kit re-reads only this machine.",
                None,
            ),
        ],
        (GuideKind::Persistence, "macos") => vec![
            step(
                "Open Login Items",
                "System Settings → General → Login Items & Extensions.",
                Some("open -b com.apple.systempreferences"),
            ),
            step(
                "Remove the entry",
                "Select the unknown item and press the − button. Launch agents live in ~/Library/LaunchAgents.",
                Some("ls -la ~/Library/LaunchAgents"),
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read startup items.",
                None,
            ),
        ],
        (GuideKind::Persistence, "windows") => vec![
            step(
                "Open Startup Apps",
                "Task Manager → Startup apps (Ctrl+Shift+Esc).",
                Some("taskmgr"),
            ),
            step(
                "Disable the entry",
                "Right-click the unknown item → Disable. Scheduled tasks live in Task Scheduler.",
                Some("Get-ScheduledTask | Where-Object State -eq Ready"),
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read startup items.",
                None,
            ),
        ],
        (GuideKind::Persistence, _) => vec![
            step(
                "List user services",
                "Inspect enabled user-level systemd units.",
                Some("systemctl --user list-unit-files --state=enabled"),
            ),
            step(
                "Disable the entry",
                "Disable anything you did not install deliberately.",
                Some("systemctl --user disable --now <unit>"),
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read startup items.",
                None,
            ),
        ],
        (GuideKind::BrowserExtension, _) => vec![
            step(
                "Open the extension manager",
                "Chrome: chrome://extensions · Edge: edge://extensions · Firefox: about:addons · Safari: Settings → Extensions.",
                None,
            ),
            step(
                "Review permissions",
                "Remove any extension that can read and change all sites but that you no longer use.",
                None,
            ),
            step("Confirm", "Click \"Re-check Now\" after removing it.", None),
        ],
        (GuideKind::Privacy, "macos") => vec![
            step(
                "Open Privacy settings",
                "System Settings → Privacy & Security → Camera / Microphone / Location Services.",
                Some("open -b com.apple.systempreferences"),
            ),
            step(
                "Revoke the app",
                "Switch off any app you do not recognise.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read the current grants.",
                None,
            ),
        ],
        (GuideKind::Privacy, "windows") => vec![
            step(
                "Open Privacy & security",
                "Settings → Privacy & security → Camera / Microphone / Location.",
                Some("start ms-settings:privacy"),
            ),
            step(
                "Revoke the app",
                "Switch off any app you do not recognise.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read the current grants.",
                None,
            ),
        ],
        (GuideKind::Privacy, _) => vec![
            step(
                "Review portal permissions",
                "Check Flatpak/Snap overrides and desktop portal grants.",
                Some("flatpak permissions"),
            ),
            step(
                "Revoke the app",
                "Remove access for any app you do not recognise.",
                None,
            ),
            step(
                "Confirm",
                "Click \"Re-check Now\" to re-read the current grants.",
                None,
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: &[(&str, GuideKind)] = &[
        ("OS-001", GuideKind::OsHygiene),
        ("OS-012", GuideKind::OsHygiene),
        ("PERSIST-001", GuideKind::Persistence),
        ("EXT-001", GuideKind::BrowserExtension),
        ("EXT-002", GuideKind::BrowserExtension),
        ("PRIV-001", GuideKind::Privacy),
    ];

    #[test]
    fn every_supported_rule_family_gets_a_guide_on_every_platform() {
        for (rule, _) in KINDS {
            for platform in ["macos", "windows", "linux"] {
                let guide = guide_for(rule, platform, Profile::Pro)
                    .unwrap_or_else(|| panic!("{rule} on {platform} must have a guide"));
                assert_eq!(guide.rule_id, *rule);
                assert_eq!(guide.platform, platform);
                assert_eq!(guide.steps.len(), 3, "{rule}/{platform} needs 3 steps");
                for step in &guide.steps {
                    assert!(!step.title.trim().is_empty());
                    assert!(!step.detail.trim().is_empty());
                }
            }
        }
    }

    #[test]
    fn findings_outside_the_guided_families_return_nothing() {
        for rule in ["SECRET-001", "MCP-012", "CODE-002", "PQ-008", "CI-001"] {
            assert!(guide_for(rule, "macos", Profile::Pro).is_none(), "{rule}");
        }
    }

    #[test]
    fn the_family_profile_never_receives_a_copy_only_command() {
        for (rule, _) in KINDS {
            let guide = guide_for(rule, "macos", Profile::Family).expect("guide");
            assert_eq!(guide.steps.len(), 3, "family still gets guidance");
            for step in &guide.steps {
                assert!(
                    step.command.is_none(),
                    "{rule} must not expose a shell snippet on family"
                );
            }
        }
    }

    #[test]
    fn starter_and_above_keep_their_commands() {
        let guide = guide_for("OS-001", "linux", Profile::Starter).expect("guide");
        assert!(
            guide.steps.iter().any(|step| step.command.is_some()),
            "a paid tier should still get the copy button"
        );
    }

    #[test]
    fn guides_are_platform_appropriate() {
        let macos = guide_for("OS-001", "macos", Profile::Pro).unwrap();
        assert!(macos.steps[0].detail.contains("System Settings"));

        let windows = guide_for("OS-001", "windows", Profile::Pro).unwrap();
        assert!(windows.steps[0].detail.contains("Windows Security"));

        let linux = guide_for("OS-001", "linux", Profile::Pro).unwrap();
        assert!(
            linux
                .steps
                .iter()
                .any(|s| s.detail.to_lowercase().contains("ufw"))
        );

        // The macOS guide must not leak Linux advice, and vice versa.
        assert!(!macos.steps.iter().any(|s| s.detail.contains("ufw")));
    }

    #[test]
    fn current_platform_is_one_of_the_supported_labels() {
        assert!(matches!(current_platform(), "macos" | "windows" | "linux"));
    }
}

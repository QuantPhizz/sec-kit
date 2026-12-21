//! Opt-in local Scheduled Posture Guard (Spec 06 Wave 5C).
//!
//! Strictly opt-in (off by default) and 100% local: installs a user-scoped
//! weekly schedule (`LaunchAgent` on macOS, `systemd --user` timer on Linux,
//! or `schtasks` on Windows) that runs `sec-kit scan --profile family --offline`.
//! Never requires admin/sudo and cleanly removes itself when disabled.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Current state of the local Scheduled Posture Guard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardStatus {
    pub enabled: bool,
    pub platform: String,
    pub schedule: String,
    pub config_path: Option<String>,
}

const MACOS_LABEL: &str = "dev.seckit.guard";
#[cfg(target_os = "windows")]
const WINDOWS_TASK: &str = "SecKitWeeklyGuard";

/// Render a macOS user LaunchAgent plist running weekly on Sunday at 10:00.
pub fn render_macos_plist(binary_path: &str, out_path: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary_path}</string>
        <string>scan</string>
        <string>--profile</string>
        <string>family</string>
        <string>--offline</string>
        <string>--format</string>
        <string>json</string>
        <string>--out</string>
        <string>{out_path}</string>
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Weekday</key>
        <integer>0</integer>
        <key>Hour</key>
        <integer>10</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>
    <key>RunAtLoad</key>
    <false/>
</dict>
</plist>
"#
    )
}

/// Render Linux `systemd --user` service and timer units.
pub fn render_linux_systemd_units(binary_path: &str, out_path: &str) -> (String, String) {
    let service = format!(
        "[Unit]\nDescription=Sec-Kit Quiet Weekly Posture Guard\n\n\
         [Service]\nType=oneshot\nExecStart={binary_path} scan --profile family --offline --format json --out {out_path}\n"
    );
    let timer = "[Unit]\nDescription=Run Sec-Kit Quiet Weekly Posture Guard\n\n\
                 [Timer]\nOnCalendar=Sun *-*-* 10:00:00\nPersistent=true\n\n\
                 [Install]\nWantedBy=timers.target\n"
        .to_owned();
    (service, timer)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn default_binary_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| "sec-kit".to_owned())
}

/// Inspect the local Scheduled Posture Guard state.
pub fn status() -> GuardStatus {
    let Some(home) = home_dir() else {
        return GuardStatus {
            enabled: false,
            platform: std::env::consts::OS.to_owned(),
            schedule: "Weekly (Sundays 10:00)".to_owned(),
            config_path: None,
        };
    };
    status_at(&home)
}

/// Inspect Scheduled Posture Guard state under an explicit home directory (testable).
pub fn status_at(home: &Path) -> GuardStatus {
    #[cfg(target_os = "macos")]
    {
        let plist = home.join(format!("Library/LaunchAgents/{MACOS_LABEL}.plist"));
        GuardStatus {
            enabled: plist.is_file(),
            platform: "macos".to_owned(),
            schedule: "Weekly (Sundays 10:00)".to_owned(),
            config_path: Some(format!("~/Library/LaunchAgents/{MACOS_LABEL}.plist")),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let timer = home.join(".config/systemd/user/sec-kit-guard.timer");
        GuardStatus {
            enabled: timer.is_file(),
            platform: "linux".to_owned(),
            schedule: "Weekly (Sundays 10:00)".to_owned(),
            config_path: Some("~/.config/systemd/user/sec-kit-guard.timer".to_owned()),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = home;
        let out = crate::command::run(
            r"C:\Windows\System32\schtasks.exe",
            &["/Query", "/TN", WINDOWS_TASK],
        );
        GuardStatus {
            enabled: out.success,
            platform: "windows".to_owned(),
            schedule: "Weekly (Sundays 10:00)".to_owned(),
            config_path: Some(format!("Task Scheduler\\{WINDOWS_TASK}")),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = home;
        GuardStatus {
            enabled: false,
            platform: std::env::consts::OS.to_owned(),
            schedule: "Unsupported".to_owned(),
            config_path: None,
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_gui_domain() -> Option<String> {
    let out = crate::command::run("/usr/bin/id", &["-u"]);
    let uid = out.stdout.trim();
    if out.success && !uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("gui/{uid}"))
    } else {
        None
    }
}

/// Enable the opt-in weekly local guard (and register with launchd on macOS).
pub fn enable_weekly() -> Result<GuardStatus> {
    let home = home_dir().context("cannot determine home directory")?;
    #[cfg(target_os = "macos")]
    {
        // Unload any prior registration BEFORE rewriting the plist so we never
        // stamp `<key>Disabled</key><true/>` onto the newly written file.
        let plist = home.join(format!("Library/LaunchAgents/{MACOS_LABEL}.plist"));
        let plist_str = plist.display().to_string();
        if let Some(domain) = macos_gui_domain() {
            let service = format!("{domain}/{MACOS_LABEL}");
            let _ = crate::command::run("/bin/launchctl", &["bootout", &service]);
        } else if plist.is_file() {
            let _ = crate::command::run("/bin/launchctl", &["unload", &plist_str]);
        }
    }
    let status = enable_weekly_at(&home, &default_binary_path())?;
    #[cfg(target_os = "macos")]
    {
        let plist = home.join(format!("Library/LaunchAgents/{MACOS_LABEL}.plist"));
        let plist_str = plist.display().to_string();
        if let Some(domain) = macos_gui_domain() {
            let service = format!("{domain}/{MACOS_LABEL}");
            let _ = crate::command::run("/bin/launchctl", &["enable", &service]);
            let _ = crate::command::run("/bin/launchctl", &["bootstrap", &domain, &plist_str]);
        } else {
            let _ = crate::command::run("/bin/launchctl", &["load", &plist_str]);
        }
    }
    Ok(status)
}

pub fn enable_weekly_at(home: &Path, binary_path: &str) -> Result<GuardStatus> {
    let out_dir = home.join(".local/state/sec-kit");
    fs::create_dir_all(&out_dir)?;
    let report_out = out_dir.join("guard-latest.json");

    #[cfg(target_os = "macos")]
    {
        let dir = home.join("Library/LaunchAgents");
        fs::create_dir_all(&dir)?;
        let plist = dir.join(format!("{MACOS_LABEL}.plist"));
        let content = render_macos_plist(binary_path, &report_out.display().to_string());
        fs::write(&plist, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&plist, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let dir = home.join(".config/systemd/user");
        fs::create_dir_all(&dir)?;
        let (service, timer) =
            render_linux_systemd_units(binary_path, &report_out.display().to_string());
        fs::write(dir.join("sec-kit-guard.service"), service)?;
        fs::write(dir.join("sec-kit-guard.timer"), timer)?;
    }
    #[cfg(target_os = "windows")]
    {
        let tr = format!(
            "\"{}\" scan --profile family --offline --format json --out \"{}\"",
            binary_path,
            report_out.display()
        );
        let _ = crate::command::run(
            r"C:\Windows\System32\schtasks.exe",
            &[
                "/Create",
                "/F",
                "/SC",
                "WEEKLY",
                "/D",
                "SUN",
                "/ST",
                "10:00",
                "/TN",
                WINDOWS_TASK,
                "/TR",
                &tr,
            ],
        );
    }

    Ok(status_at(home))
}

/// Disable and clean up the local weekly guard (unloading from launchd on macOS).
pub fn disable() -> Result<GuardStatus> {
    let home = home_dir().context("cannot determine home directory")?;
    #[cfg(target_os = "macos")]
    {
        let plist = home.join(format!("Library/LaunchAgents/{MACOS_LABEL}.plist"));
        if let Some(domain) = macos_gui_domain() {
            let service = format!("{domain}/{MACOS_LABEL}");
            let _ = crate::command::run("/bin/launchctl", &["bootout", &service]);
        } else if plist.is_file() {
            let plist_str = plist.display().to_string();
            let _ = crate::command::run("/bin/launchctl", &["unload", &plist_str]);
        }
    }
    disable_at(&home)
}

pub fn disable_at(home: &Path) -> Result<GuardStatus> {
    #[cfg(target_os = "macos")]
    {
        let plist = home.join(format!("Library/LaunchAgents/{MACOS_LABEL}.plist"));
        if plist.is_file() {
            let _ = fs::remove_file(&plist);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let dir = home.join(".config/systemd/user");
        let _ = fs::remove_file(dir.join("sec-kit-guard.timer"));
        let _ = fs::remove_file(dir.join("sec-kit-guard.service"));
    }
    #[cfg(target_os = "windows")]
    {
        let _ = home;
        let _ = crate::command::run(
            r"C:\Windows\System32\schtasks.exe",
            &["/Delete", "/F", "/TN", WINDOWS_TASK],
        );
    }

    Ok(status_at(home))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_macos_plist_and_linux_units() {
        let plist = render_macos_plist("/usr/local/bin/sec-kit", "/tmp/out.json");
        assert!(plist.contains("dev.seckit.guard"));
        assert!(plist.contains("--offline"));
        assert!(plist.contains("<false/>"));

        let (svc, tmr) = render_linux_systemd_units("/usr/local/bin/sec-kit", "/tmp/out.json");
        assert!(svc.contains("ExecStart=/usr/local/bin/sec-kit scan --profile family --offline"));
        assert!(tmr.contains("OnCalendar=Sun"));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn enable_and_disable_round_trip_in_temp_home() {
        let home = std::env::temp_dir().join(format!(
            "sec-kit-guard-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        assert!(!status_at(&home).enabled);
        let enabled = enable_weekly_at(&home, "/usr/local/bin/sec-kit").unwrap();
        assert!(enabled.enabled);
        let disabled = disable_at(&home).unwrap();
        assert!(!disabled.enabled);

        let _ = fs::remove_dir_all(&home);
    }
}

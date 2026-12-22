use std::path::Path;

use sec_kit_os_adapters::guard;
use sec_kit_remediate::solutions;
use sec_kit_report::{drift, grade_for, history};

use super::is_newer_semver;
use super::types::{
    DriftSummary, GuardAction, GuardActionResult, ManageGuardRequest, OpenSettingResult,
    OpenSystemSettingRequest, PostureInsights, PostureInsightsRequest, SystemSettingTarget,
    UiError, UpdateCheckResult,
};

/// Static allowlisted OS settings invocation for a closed [`SystemSettingTarget`].
/// Never invokes a shell and never interpolates user input.
#[cfg(target_os = "macos")]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (
            &["x-apple.systempreferences:com.apple.preference.security?FDE"],
            "System Settings > Privacy & Security > FileVault",
        ),
        SystemSettingTarget::Firewall => (
            &["x-apple.systempreferences:com.apple.preference.security?Firewall"],
            "System Settings > Network > Firewall",
        ),
        SystemSettingTarget::SystemUpdates => (
            &["x-apple.systempreferences:com.apple.Software-Update-Settings.extension"],
            "System Settings > General > Software Update",
        ),
        SystemSettingTarget::PrivacyCamera => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"],
            "System Settings > Privacy & Security > Camera",
        ),
        SystemSettingTarget::PrivacyMicrophone => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"],
            "System Settings > Privacy & Security > Microphone",
        ),
        SystemSettingTarget::PrivacyScreenRecording => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"],
            "System Settings > Privacy & Security > Screen & System Audio Recording",
        ),
        SystemSettingTarget::PrivacyAccessibility => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"],
            "System Settings > Privacy & Security > Accessibility",
        ),
        SystemSettingTarget::ScreenSharing => (
            &["x-apple.systempreferences:com.apple.Sharing-Settings.extension"],
            "System Settings > General > Sharing",
        ),
        SystemSettingTarget::NetworkDns => (
            &["x-apple.systempreferences:com.apple.Network-Settings.extension"],
            "System Settings > Network",
        ),
    };
    ("/usr/bin/open", args, hint)
}

#[cfg(target_os = "windows")]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (
            &["ms-settings:deviceencryption"],
            "Settings > Privacy & security > Device encryption",
        ),
        SystemSettingTarget::Firewall => (
            &["ms-settings:windowsdefender"],
            "Settings > Privacy & security > Windows Security > Firewall",
        ),
        SystemSettingTarget::SystemUpdates => {
            (&["ms-settings:windowsupdate"], "Settings > Windows Update")
        }
        SystemSettingTarget::PrivacyCamera => (
            &["ms-settings:privacy-webcam"],
            "Settings > Privacy & security > Camera",
        ),
        SystemSettingTarget::PrivacyMicrophone => (
            &["ms-settings:privacy-microphone"],
            "Settings > Privacy & security > Microphone",
        ),
        SystemSettingTarget::PrivacyScreenRecording => (
            &["ms-settings:privacy-graphicscaptureprogrammatic"],
            "Settings > Privacy & security > Screenshot borders & capture",
        ),
        SystemSettingTarget::PrivacyAccessibility => {
            (&["ms-settings:easeofaccess"], "Settings > Accessibility")
        }
        SystemSettingTarget::ScreenSharing => (
            &["ms-settings:remotedesktop"],
            "Settings > System > Remote Desktop",
        ),
        SystemSettingTarget::NetworkDns => (
            &["ms-settings:network-status"],
            "Settings > Network & internet",
        ),
    };
    (r"C:\Windows\explorer.exe", args, hint)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (&["privacy"], "Settings > Privacy & Security"),
        SystemSettingTarget::Firewall => (&["network"], "Settings > Network / Firewall (ufw)"),
        SystemSettingTarget::SystemUpdates => (&["system"], "Settings > System > Software Updates"),
        SystemSettingTarget::PrivacyCamera => (&["privacy"], "Settings > Privacy > Camera"),
        SystemSettingTarget::PrivacyMicrophone => (&["privacy"], "Settings > Privacy > Microphone"),
        SystemSettingTarget::PrivacyScreenRecording => {
            (&["privacy"], "Settings > Privacy > Screen Sharing")
        }
        SystemSettingTarget::PrivacyAccessibility => {
            (&["universal-access"], "Settings > Accessibility")
        }
        SystemSettingTarget::ScreenSharing => (&["sharing"], "Settings > Sharing > Remote Desktop"),
        SystemSettingTarget::NetworkDns => (&["network"], "Settings > Network > DNS"),
    };
    ("/usr/bin/gnome-control-center", args, hint)
}

/// Open a specific OS settings pane from the closed [`SystemSettingTarget`] enum.
pub fn open_system_setting(
    request: OpenSystemSettingRequest,
) -> Result<OpenSettingResult, UiError> {
    let (program, args, hint) = setting_launch_spec(request.target);
    if !Path::new(program).is_file() {
        return Ok(OpenSettingResult {
            target: request.target,
            launched: false,
            hint: hint.to_owned(),
        });
    }
    let spawned = std::process::Command::new(program).args(args).spawn();
    match spawned {
        Ok(_child) => Ok(OpenSettingResult {
            target: request.target,
            launched: true,
            hint: hint.to_owned(),
        }),
        Err(_) => Ok(OpenSettingResult {
            target: request.target,
            launched: false,
            hint: hint.to_owned(),
        }),
    }
}

/// Return local posture history, drift deltas, copy-paste Edge/DNS fixes,
/// GitHub Actions CI workflow template, and weekly guard status.
pub fn get_posture_insights(request: PostureInsightsRequest) -> Result<PostureInsights, UiError> {
    let history_points = history::load_points(request.profile).unwrap_or_default();
    let current = request.current_report.map(|r| r.sanitized());

    let drift_summary = if let Some(ref cur) = current {
        let cur_ts = cur.generated_at.to_string();
        let (prev, base) = history::load_previous_and_baseline_for_target(
            request.profile,
            &cur.target,
            Some(&cur_ts),
        )
        .unwrap_or((None, None));
        let explicit_baseline = request
            .baseline_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .and_then(|id| {
                history::load_report_by_id(request.profile, id)
                    .ok()
                    .flatten()
            });
        let compare_target = explicit_baseline.or(prev);
        compare_target.map(|previous| {
            let d = drift::drift(cur, &previous);
            let (new_count, resolved_count, unchanged_count) = d.counts();
            let unscanned_count = d.unscanned_findings.len();
            DriftSummary {
                previous_grade: grade_for(&previous.counts()).to_owned(),
                baseline_at: Some(
                    previous
                        .generated_at
                        .strftime("%Y-%m-%d %H:%M UTC")
                        .to_string(),
                ),
                new_count,
                resolved_count,
                unchanged_count,
                unscanned_count,
                has_baseline_for_proof: base.is_some() || request.baseline_id.is_some(),
                new_findings: d
                    .new_findings
                    .into_iter()
                    .take(50)
                    .map(|f| f.sanitized())
                    .collect(),
                resolved_findings: d
                    .resolved_findings
                    .into_iter()
                    .take(50)
                    .map(|f| f.sanitized())
                    .collect(),
            }
        })
    } else {
        None
    };

    let fix_snippets = current
        .as_ref()
        .map(solutions::generate_edge_dns_fixes)
        .unwrap_or_default();

    // One guide per distinct rule id that has one; a client can join by rule_id.
    let mut guides: Vec<sec_kit_os_adapters::guides::OsGuide> = Vec::new();
    if let Some(report) = current.as_ref() {
        let platform = sec_kit_os_adapters::guides::current_platform();
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for finding in &report.findings {
            if !seen.insert(finding.rule_id.clone()) {
                continue;
            }
            if let Some(guide) =
                sec_kit_os_adapters::guides::guide_for(&finding.rule_id, platform, request.profile)
            {
                guides.push(guide);
            }
        }
    }

    Ok(PostureInsights {
        history: history_points,
        drift: drift_summary,
        fix_snippets,
        ci_workflow: solutions::generate_github_actions_gate(request.profile),
        guard: guard::status(),
        guides,
    })
}

/// Manage the opt-in local Scheduled Posture Guard or perform a manual
/// Rust-only update check against GitHub Releases (never from WebView).
pub async fn manage_guard(request: ManageGuardRequest) -> Result<GuardActionResult, UiError> {
    match request.action {
        GuardAction::Status => Ok(GuardActionResult {
            guard: guard::status(),
            update: None,
        }),
        GuardAction::EnableWeekly => {
            let status = guard::enable_weekly().map_err(UiError::from)?;
            Ok(GuardActionResult {
                guard: status,
                update: None,
            })
        }
        GuardAction::Disable => {
            let status = guard::disable().map_err(UiError::from)?;
            Ok(GuardActionResult {
                guard: status,
                update: None,
            })
        }
        GuardAction::CheckUpdate => {
            let update = check_latest_release().await;
            Ok(GuardActionResult {
                guard: guard::status(),
                update: Some(update),
            })
        }
    }
}

async fn check_latest_release() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let default_url = format!(
        "https://github.com/{}/releases",
        sec_kit_net_probes::releases::DEFAULT_REPO
    );
    match sec_kit_net_probes::releases::fetch_latest_release(
        sec_kit_net_probes::releases::DEFAULT_REPO,
        false,
        10,
    )
    .await
    {
        Ok(Some(latest)) => {
            let update_available = is_newer_semver(&latest.tag, &current);
            let message = if update_available {
                format!(
                    "Version {} is available ({}). Verify SHA256SUMS.txt or run `brew upgrade sec-kit` / `winget upgrade QuantPhizz.SecKit`.",
                    latest.tag,
                    if latest.has_checksums {
                        "SHA256SUMS.txt attached"
                    } else {
                        "check release notes"
                    }
                )
            } else {
                format!("Up to date on v{current}.")
            };
            UpdateCheckResult {
                current_version: current,
                latest_version: if latest.tag.is_empty() {
                    None
                } else {
                    Some(latest.tag)
                },
                update_available,
                has_checksums: latest.has_checksums,
                release_url: latest.html_url,
                message,
            }
        }
        Ok(None) => UpdateCheckResult {
            current_version: current.clone(),
            latest_version: None,
            update_available: false,
            has_checksums: false,
            release_url: default_url,
            message: format!("Up to date on v{current} (no newer stable release published)."),
        },
        Err(message) => UpdateCheckResult {
            current_version: current,
            latest_version: None,
            update_available: false,
            has_checksums: false,
            release_url: default_url,
            message,
        },
    }
}

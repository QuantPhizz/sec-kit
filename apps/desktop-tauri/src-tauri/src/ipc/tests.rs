use super::remediate::{apply_remediation_with, preview_remediation_with, sanitize_manifest};
use super::*;
use sec_kit_core::{Domain, Finding, Profile, ScanReport, Severity};
use sec_kit_remediate::snapshot::{self, SnapshotManifest};
use std::path::PathBuf;

#[test]
fn semver_update_check_ignores_prereleases_and_same_version() {
    assert!(!is_newer_semver("0.3.0-rc.1", "0.3.0"));
    assert!(!is_newer_semver("0.3.0", "0.3.0"));
    assert!(!is_newer_semver("0.2.9", "0.3.0"));
    assert!(is_newer_semver("0.3.1", "0.3.0"));
    assert!(is_newer_semver("1.0.0", "0.3.0"));
}

#[cfg(feature = "pdf")]
#[test]
fn brand_input_preserves_hex_colors_and_special_characters() {
    let cfg = BrandInput {
        agency_name: "Acme \"Red\" #1 Security".to_owned(),
        client_name: "Northwind".to_owned(),
        engagement_id: "ENG-2026-01".to_owned(),
        primary_color: "#1e293b".to_owned(),
        accent_color: "#dc2626".to_owned(),
    }
    .into_brand_config();
    assert_eq!(cfg.agency_name, "Acme \"Red\" #1 Security");
    assert_eq!(cfg.primary_color, "#1E293B");
    assert_eq!(cfg.accent_color, "#DC2626");
}

fn temp_workspace(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "sec-kit-ipc-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn ui_error_scrubs_secrets() {
    let error = UiError::internal("failed with api_key=sk-proj-abcdefghijklmnopqrstuvwxyz");
    assert!(!error.message.contains("sk-proj-"));
}

#[test]
fn system_setting_specs_are_allowlisted_and_shell_free() {
    let targets = [
        SystemSettingTarget::DiskEncryption,
        SystemSettingTarget::Firewall,
        SystemSettingTarget::SystemUpdates,
        SystemSettingTarget::PrivacyCamera,
        SystemSettingTarget::PrivacyMicrophone,
        SystemSettingTarget::PrivacyScreenRecording,
        SystemSettingTarget::PrivacyAccessibility,
        SystemSettingTarget::ScreenSharing,
        SystemSettingTarget::NetworkDns,
    ];
    for target in targets {
        let (program, args, hint) = setting_launch_spec(target);
        assert!(!program.is_empty());
        assert!(!args.is_empty());
        assert!(!hint.is_empty());
        for forbidden in ["sh", "bash", "zsh", "cmd", "powershell"] {
            assert!(!program.to_ascii_lowercase().ends_with(forbidden));
        }
    }
}

#[test]
fn sanitize_manifest_scrubs_usernames() {
    let manifest = SnapshotManifest {
        snapshot_id: "20261206T000000Z-abc".to_owned(),
        created_at: "2026-12-06T00:00:00Z".to_owned(),
        actions_applied: vec!["migrate /Users/alice/.env".to_owned()],
        entries: vec![snapshot::SnapshotEntry {
            target_path: PathBuf::from("/Users/alice/app/.env"),
            backup_filename: "abc-.env".to_owned(),
            pre_sha256: "00".to_owned(),
            post_sha256: "11".to_owned(),
            posix_mode: Some(0o600),
            post_posix_mode: None,
            existed_before: true,
        }],
    };
    let scrubbed = sanitize_manifest(manifest);
    assert!(!scrubbed.actions_applied[0].contains("alice"));
    assert!(
        !scrubbed.entries[0]
            .target_path
            .display()
            .to_string()
            .contains("alice")
    );
}

#[test]
fn family_profile_cannot_preview_mutations() {
    let error = preview_remediation(PreviewRemediationRequest {
        profile: Profile::Family,
        finding_ids: Vec::new(),
        repo_path: None,
    })
    .unwrap_err();
    assert_eq!(error.code, "forbidden");
}

#[test]
fn apply_requires_explicit_confirmation() {
    let error = apply_remediation(ApplyRemediationRequest {
        action_ids: vec!["ssh-pq-hardener".to_owned()],
        user_confirmed: false,
        repo_path: None,
        profile: None,
        verify: None,
        waiver_draft: None,
    })
    .unwrap_err();
    assert_eq!(error.code, "forbidden");
    assert!(error.message.contains("user_confirmed"));
}

#[test]
fn apply_rejects_empty_action_list() {
    let error = apply_remediation(ApplyRemediationRequest {
        action_ids: Vec::new(),
        user_confirmed: true,
        repo_path: None,
        profile: None,
        verify: None,
        waiver_draft: None,
    })
    .unwrap_err();
    assert_eq!(error.code, "invalid_request");
}

#[test]
fn apply_rejects_unknown_actions() {
    let error = apply_remediation(ApplyRemediationRequest {
        action_ids: vec!["not-a-real-action".to_owned()],
        user_confirmed: true,
        repo_path: None,
        profile: None,
        verify: None,
        waiver_draft: None,
    })
    .unwrap_err();
    assert_eq!(error.code, "invalid_request");
}

#[test]
fn host_only_rescan_never_touches_the_repository() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let project = temp_workspace("host-only");
    // A file that would definitely produce a repository finding.
    std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();
    std::fs::write(project.join(".env"), "PUBLIC_URL=x\n").unwrap();

    let report = tauri_block_on(run_scan(RunScanRequest {
        profile: Profile::Pro,
        repo_path: Some(project.display().to_string()),
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: Some(true),
        history_depth: None,
        check_advisories: None,
    }))
    .expect("host-only scan should succeed");

    assert!(
        report.target.starts_with("host:"),
        "a host-only scan must report a host target, got {}",
        report.target
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.rule_id.as_str(), "PQ-008" | "SECRET-004" | "SECRET-003")),
        "host-only must never walk the repository: {:?}",
        report
            .findings
            .iter()
            .map(|f| &f.rule_id)
            .collect::<Vec<_>>()
    );

    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn posture_insights_carry_one_guide_per_guided_rule() {
    let mut report = ScanReport::new(Profile::Pro, "host:device");
    report.push(Finding::new(
        "OS-001",
        "Screen lock is disabled",
        Severity::High,
        Domain::OsHygiene,
    ));
    report.push(Finding::new(
        "PERSIST-001",
        "Unknown login item",
        Severity::Medium,
        Domain::Persistence,
    ));
    // Two findings of the same rule must not duplicate the guide.
    report.push(Finding::new(
        "OS-001",
        "Screen lock is disabled (second host)",
        Severity::High,
        Domain::OsHygiene,
    ));
    // An unguided rule contributes nothing.
    report.push(Finding::new(
        "SECRET-001",
        "literal secret",
        Severity::Critical,
        Domain::SecretsAtRest,
    ));

    let guides = guided_report(&report, Profile::Pro);
    assert_eq!(guides.len(), 4);
    let with_guides: Vec<&str> = guides
        .iter()
        .filter(|(_, guide)| guide.is_some())
        .map(|(finding, _)| finding.rule_id.as_str())
        .collect();
    assert_eq!(with_guides, vec!["OS-001", "PERSIST-001", "OS-001"]);
}

#[test]
fn family_guides_never_include_a_copy_only_command() {
    let mut report = ScanReport::new(Profile::Family, "host:device");
    report.push(Finding::new(
        "OS-002",
        "Firewall is off",
        Severity::High,
        Domain::OsHygiene,
    ));
    for (_, guide) in guided_report(&report, Profile::Family) {
        if let Some(guide) = guide {
            for step in guide.steps {
                assert!(step.command.is_none(), "family must not get a command");
            }
        }
    }
}

#[test]
fn apply_records_a_waiver_draft_through_the_snapshot_vault() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let project = temp_workspace("waiver-project");
    let home = temp_workspace("waiver-home");
    std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();

    let previous_home = std::env::var_os("HOME");
    // SAFETY: guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_STATE_HOME", home.join("state"));
    }

    let store = sec_kit_remediate::MemoryKeyStore::default();
    let result = apply_remediation_with(
        ApplyRemediationRequest {
            action_ids: vec!["waiver-manager".to_owned()],
            user_confirmed: true,
            repo_path: Some(project.display().to_string()),
            profile: Some(Profile::Pro),
            verify: None,
            waiver_draft: Some(sec_kit_remediate::code_fixes::WaiverDraft {
                rule_id: "PQ-008".to_owned(),
                location_glob: None,
                reason: "legacy partner only signs with SHA-1".to_owned(),
                owner: "platform".to_owned(),
                expires_on: "2099-01-01".to_owned(),
            }),
        },
        &store,
    )
    .expect("waiver apply should succeed");

    let written = std::fs::read_to_string(project.join(sec_kit_core::POLICY_FILENAME)).unwrap();
    let parsed = sec_kit_core::PolicyConfig::parse_toml(&written).expect("must parse");
    assert_eq!(parsed.waivers.len(), 1);
    assert_eq!(parsed.waivers[0].rule_id, "PQ-008");
    assert!(!result.manifest.entries.is_empty());

    // SAFETY: restore under ENV_LOCK.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_waiver_draft_with_a_past_expiry_is_rejected() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let project = temp_workspace("waiver-past");
    std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();

    let store = sec_kit_remediate::MemoryKeyStore::default();
    let error = apply_remediation_with(
        ApplyRemediationRequest {
            action_ids: vec!["waiver-manager".to_owned()],
            user_confirmed: true,
            repo_path: Some(project.display().to_string()),
            profile: Some(Profile::Pro),
            verify: None,
            waiver_draft: Some(sec_kit_remediate::code_fixes::WaiverDraft {
                rule_id: "PQ-008".to_owned(),
                location_glob: None,
                reason: "stale".to_owned(),
                owner: "platform".to_owned(),
                expires_on: "2000-01-01".to_owned(),
            }),
        },
        &store,
    )
    .unwrap_err();

    assert!(
        error.message.contains("expire in the future"),
        "unexpected: {}",
        error.message
    );
    assert!(!project.join(sec_kit_core::POLICY_FILENAME).exists());

    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn apply_rejects_the_read_only_family_profile() {
    let error = apply_remediation(ApplyRemediationRequest {
        action_ids: vec!["gitignore-env-hardener".to_owned()],
        user_confirmed: true,
        repo_path: None,
        profile: Some(Profile::Family),
        verify: None,
        waiver_draft: None,
    })
    .unwrap_err();
    assert_eq!(error.code, "forbidden");
    assert!(
        error.message.contains("family"),
        "unexpected message: {}",
        error.message
    );
}

#[test]
fn apply_verify_returns_a_sanitized_post_report_and_accurate_resolved_count() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let project = temp_workspace("apply-verify-project");
    let home = temp_workspace("apply-verify-home");
    std::fs::write(project.join(".env"), "PUBLIC_URL=https://example.com\n").unwrap();

    let previous_home = std::env::var_os("HOME");
    let previous_state = std::env::var_os("XDG_STATE_HOME");
    // SAFETY: guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_STATE_HOME", home.join("state"));
    }

    let store = sec_kit_remediate::MemoryKeyStore::default();
    let result = apply_remediation_with(
        ApplyRemediationRequest {
            action_ids: vec!["gitignore-env-hardener".to_owned()],
            user_confirmed: true,
            repo_path: Some(project.display().to_string()),
            profile: Some(Profile::Starter),
            verify: Some(true),
            waiver_draft: None,
        },
        &store,
    )
    .expect("apply with verify should succeed");

    let verification = result.verification.expect("verify: true needs a summary");
    assert!(
        verification.resolved_count >= 1,
        "resolved_count should reflect the fixed SECRET-004: {verification:?}"
    );
    // The host adapter contributes environment-dependent findings, so the
    // absolute grade is not deterministic here; assert the contract instead.
    for grade in [&verification.before_grade, &verification.after_grade] {
        assert!(
            matches!(grade.as_str(), "A" | "B" | "C" | "D" | "F"),
            "unexpected grade letter: {grade}"
        );
    }
    assert!(
        !verification
            .post_report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "SECRET-004"),
        "the hardened .gitignore should clear SECRET-004 from the post report"
    );

    // The post report crosses IPC, so it must already be scrubbed.
    let rendered = serde_json::to_string(&verification.post_report).unwrap();
    assert!(!rendered.contains(&home.display().to_string()));
    assert!(!rendered.contains("alice"));

    assert!(project.join(".gitignore").exists());

    // SAFETY: restore under ENV_LOCK.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        match previous_state {
            Some(value) => std::env::set_var("XDG_STATE_HOME", value),
            None => std::env::remove_var("XDG_STATE_HOME"),
        }
    }

    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn undo_requires_a_snapshot_id() {
    let error = undo_remediation(UndoRemediationRequest {
        snapshot_id: "   ".to_owned(),
        force: false,
    })
    .unwrap_err();
    assert_eq!(error.code, "invalid_request");
}

#[test]
fn undo_unknown_snapshot_is_reported_cleanly() {
    let error = undo_remediation(UndoRemediationRequest {
        snapshot_id: "19700101T000000Z-ffffff".to_owned(),
        force: false,
    })
    .unwrap_err();
    assert_eq!(error.code, "internal");
    assert!(error.message.contains("snapshot"), "{}", error.message);
}

#[test]
fn export_rejects_empty_and_directory_paths() {
    let report = ScanReport::new(Profile::Family, "host:test");
    let base = ExportReportRequest {
        report: report.clone(),
        format: ReportFormat::Json,
        dest_path: String::new(),
        brand: None,
        baseline_report: None,
        baseline_id: None,
    };
    assert_eq!(
        export_report(base.clone()).unwrap_err().code,
        "invalid_request"
    );

    let dir = std::env::temp_dir();
    let as_dir = ExportReportRequest {
        dest_path: dir.display().to_string(),
        ..base
    };
    assert_eq!(export_report(as_dir).unwrap_err().code, "invalid_request");
}

#[test]
fn export_json_resanitizes_the_payload() {
    let workspace = temp_workspace("export");
    let mut report = ScanReport::new(Profile::Starter, "repo:test");
    report.push(
        Finding::new(
            "SECRET-001",
            "Leak",
            Severity::Critical,
            Domain::SecretsAtRest,
        )
        .with_technical_detail("api_key=sk-proj-abcdefghijklmnopqrstuvwxyz")
        .with_location("/Users/alice/app/.env"),
    );
    let destination = workspace.join("report.json");
    let result = export_report(ExportReportRequest {
        report,
        format: ReportFormat::Json,
        dest_path: destination.display().to_string(),
        brand: None,
        baseline_report: None,
        baseline_id: None,
    })
    .unwrap();

    let written = std::fs::read_to_string(&destination).unwrap();
    assert!(!written.contains("sk-proj-"), "secret leaked into export");
    assert!(!written.contains("alice"), "username leaked into export");
    assert!(result.bytes > 0);
    let _ = std::fs::remove_dir_all(&workspace);
}

#[cfg(feature = "pdf")]
#[test]
fn export_pdf_produces_magic_bytes() {
    let workspace = temp_workspace("pdf");
    let mut report = ScanReport::new(Profile::Family, "host:test");
    report.push(
        Finding::named("OS-001", "Disk encryption disabled", Severity::Critical)
            .with_plain_summary("The disk is not encrypted."),
    );
    let destination = workspace.join("report.pdf");
    export_report(ExportReportRequest {
        report,
        format: ReportFormat::Pdf,
        dest_path: destination.display().to_string(),
        brand: None,
        baseline_report: None,
        baseline_id: None,
    })
    .unwrap();

    let bytes = std::fs::read(&destination).unwrap();
    assert!(bytes.starts_with(b"%PDF-"));
    let _ = std::fs::remove_dir_all(&workspace);
}

#[test]
fn run_scan_returns_a_sanitized_report() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let workspace = temp_workspace("scan");
    std::fs::write(
        workspace.join(".env"),
        "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234\n",
    )
    .unwrap();

    let request = RunScanRequest {
        profile: Profile::Pro,
        repo_path: Some(workspace.display().to_string()),
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    };
    let report = tauri_block_on(run_scan(request)).expect("scan should succeed");
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("sk-proj-"), "secret leaked from run_scan");
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        assert!(
            !json.contains(&format!("/Users/{user}/")) && !json.contains(&format!("/home/{user}/")),
            "raw home username leaked from run_scan"
        );
    }
    let _ = std::fs::remove_dir_all(&workspace);
}

/// Serialises tests that mutate `HOME`, which is process-global.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn starter_scan_audits_home_ai_configs() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

    let home = temp_workspace("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    // MCP-001: unpinned npx runner, visible at the starter tier.
    std::fs::write(
        home.join(".claude/settings.json"),
        r#"{"mcpServers":{"files":{"command":"npx","args":["-y","@scope/server"]}}}"#,
    )
    .unwrap();

    let previous = std::env::var_os("HOME");
    // SAFETY: guarded by ENV_LOCK so no other test reads HOME concurrently.
    unsafe { std::env::set_var("HOME", &home) };

    let starter = tauri_block_on(run_scan(RunScanRequest {
        profile: Profile::Starter,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    }));

    // SAFETY: restores the value captured under the same lock.
    unsafe {
        match previous {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }

    let report = starter.expect("starter scan should succeed");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "MCP-001"),
        "starter scan must surface home AI config findings, got {:?}",
        report
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        report.target.contains("ai-stack:global"),
        "host-only scan should record the global AI stack target, got {}",
        report.target
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn starter_scan_without_repo_does_not_scan_cwd() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

    let home = temp_workspace("cwd-home");
    let cwd = temp_workspace("cwd-project");
    // A project marker that would trip the secret rule if cwd were scanned.
    std::fs::write(
        cwd.join(".env"),
        "OPENAI_API_KEY=sk-proj-cwdmarkerabcdefghijklmnop\n",
    )
    .unwrap();

    let previous_home = std::env::var_os("HOME");
    let previous_cwd = std::env::current_dir().ok();
    // SAFETY: process-global env/cwd, guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
    }
    std::env::set_current_dir(&cwd).unwrap();

    let result = tauri_block_on(run_scan(RunScanRequest {
        profile: Profile::Starter,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    }));

    // SAFETY: restore process-global state under the same lock.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }
    if let Some(previous) = previous_cwd {
        let _ = std::env::set_current_dir(previous);
    }

    let report = result.expect("starter scan should succeed");
    assert!(
        !report.target.contains("repo:"),
        "cwd must never be scanned as a repo, got target {}",
        report.target
    );
    assert!(
        report.target.contains("host:"),
        "device scan must still run"
    );
    assert!(
        report.target.contains("ai-stack:global"),
        "global AI stack must still run, got {}",
        report.target
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.technical_detail.contains("cwdmarker")),
        "cwd contents leaked into the report"
    );

    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&cwd);
}

#[test]
fn project_selection_is_additive_to_the_device_scan() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

    let home = temp_workspace("additive-home");
    let project = temp_workspace("additive-project");
    std::fs::write(
        project.join(".env"),
        "OPENAI_API_KEY=sk-proj-projectmarkerabcdefghijkl\n",
    )
    .unwrap();

    let previous_home = std::env::var_os("HOME");
    // SAFETY: guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
    }

    let result = tauri_block_on(run_scan(RunScanRequest {
        profile: Profile::Starter,
        repo_path: Some(project.display().to_string()),
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    }));

    // SAFETY: restore under the same lock.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }

    let report = result.expect("scan should succeed");
    let target = &report.target;
    assert!(
        target.contains("host:"),
        "device scan must be present: {target}"
    );
    assert!(
        target.contains("repo:"),
        "project scan must be present: {target}"
    );
    assert!(
        target.contains("ai-stack:"),
        "AI stack must be present: {target}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.technical_detail.contains("projectmarker")
                || finding
                    .location
                    .as_deref()
                    .is_some_and(|loc| loc.contains(".env"))),
        "project .env finding missing"
    );

    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&project);
}

#[test]
fn preview_and_apply_target_the_selected_project_folder() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

    // Two folders: only the selected one may be touched.
    let home = temp_workspace("e2e-home");
    let project = temp_workspace("e2e-project");
    let other = temp_workspace("e2e-other");
    let secret = "OPENAI_API_KEY=sk-proj-e2esupersecret1234567890\n";
    std::fs::write(project.join(".env"), secret).unwrap();
    std::fs::write(other.join(".env"), secret).unwrap();

    let previous_home = std::env::var_os("HOME");
    let previous_state = std::env::var_os("XDG_STATE_HOME");
    // SAFETY: guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_STATE_HOME", home.join("state"));
    }

    let store = sec_kit_remediate::MemoryKeyStore::default();
    let repo_path = project.display().to_string();

    // 1. scan (starter, project selected)
    let scan = tauri_block_on(run_scan(RunScanRequest {
        profile: Profile::Starter,
        repo_path: Some(repo_path.clone()),
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    }))
    .expect("scan should succeed");
    assert!(
        scan.findings
            .iter()
            .any(|f| f.rule_id == "SECRET-001" || f.rule_id == "SECRET-003"),
        "project .env secret must be found"
    );

    // 2. preview — keychain action against the selected folder
    let actions = preview_remediation_with(
        PreviewRemediationRequest {
            profile: Profile::Starter,
            finding_ids: vec!["SECRET-003".to_owned()],
            repo_path: Some(repo_path.clone()),
        },
        &store,
    )
    .expect("preview should succeed");
    let action = actions
        .iter()
        .find(|action| action.action_id == "keychain-migrator")
        .expect("expected a keychain action");
    let target = action.target_path.as_ref().expect("action has a target");
    assert_eq!(
        target.canonicalize().unwrap(),
        project.join(".env").canonicalize().unwrap()
    );

    // The preview is a redacted unified diff: the raw secret must never be
    // displayed, while the replacement reference is visible for review.
    assert!(
        !action.unified_diff.contains("e2esupersecret"),
        "secret leaked into the preview diff:\n{}",
        action.unified_diff
    );
    assert!(
        action
            .unified_diff
            .contains("sec-kit://keychain/OPENAI_API_KEY"),
        "diff should show the replacement reference:\n{}",
        action.unified_diff
    );
    assert!(
        action.unified_diff.contains("--- a/") && action.unified_diff.contains("+++ b/"),
        "diff should be a unified diff:\n{}",
        action.unified_diff
    );

    // Capture the pre-image hash to prove the undo is byte-identical.
    let pre_image_sha =
        sec_kit_remediate::snapshot::sha256_hex(&std::fs::read(project.join(".env")).unwrap());

    // 3. apply
    let manifest = apply_remediation_with(
        ApplyRemediationRequest {
            action_ids: vec![action.action_id.clone()],
            user_confirmed: true,
            repo_path: Some(repo_path.clone()),
            profile: None,
            verify: None,
            waiver_draft: None,
        },
        &store,
    )
    .expect("apply should succeed");
    let migrated = std::fs::read_to_string(project.join(".env")).unwrap();
    assert!(migrated.contains("sec-kit://keychain/OPENAI_API_KEY"));
    assert!(!migrated.contains("e2esupersecret"));
    assert_eq!(store.entries().len(), 1, "secret must reach the key store");
    assert_eq!(
        std::fs::read_to_string(other.join(".env")).unwrap(),
        secret,
        "an unselected folder must never be modified"
    );

    // 4. undo — byte-identical restore
    let undo = undo_remediation(UndoRemediationRequest {
        snapshot_id: manifest.manifest.snapshot_id.clone(),
        force: false,
    })
    .expect("undo should succeed");
    assert_eq!(undo.restored.len(), 1);
    let restored = std::fs::read(project.join(".env")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&restored),
        secret,
        "undo must restore the exact pre-image"
    );
    assert_eq!(
        sec_kit_remediate::snapshot::sha256_hex(&restored),
        pre_image_sha,
        "undo must be byte-identical (SHA-256 mismatch)"
    );

    // SAFETY: restore under the same lock.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        match previous_state {
            Some(value) => std::env::set_var("XDG_STATE_HOME", value),
            None => std::env::remove_var("XDG_STATE_HOME"),
        }
    }

    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&other);
}

#[test]
fn remediation_rejects_a_repo_path_that_is_not_a_directory() {
    let error = preview_remediation_with(
        PreviewRemediationRequest {
            profile: Profile::Starter,
            finding_ids: Vec::new(),
            repo_path: Some("/definitely/not/here".to_owned()),
        },
        &sec_kit_remediate::MemoryKeyStore::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, "invalid_request");
}

#[test]
fn family_scan_does_not_audit_the_ai_stack() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let request = RunScanRequest {
        profile: Profile::Family,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    };
    let report = tauri_block_on(run_scan(request)).unwrap();
    assert!(!report.target.contains("ai-stack"));
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("MCP-"))
    );
}

#[test]
fn run_scan_rejects_a_missing_directory() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let request = RunScanRequest {
        profile: Profile::Starter,
        repo_path: Some("/definitely/not/here".to_owned()),
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: None,
    };
    let error = tauri_block_on(run_scan(request)).unwrap_err();
    assert_eq!(error.code, "invalid_request");
}

#[test]
fn run_scan_blocks_domains_for_family() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let request = RunScanRequest {
        profile: Profile::Family,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: vec!["example.com".to_owned()],
        host_only: None,
        history_depth: None,
        check_advisories: None,
    };
    let error = tauri_block_on(run_scan(request)).unwrap_err();
    assert_eq!(error.code, "forbidden");
}

#[test]
fn run_scan_enforces_tier_gates_for_history_and_advisories() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let starter_history = RunScanRequest {
        profile: Profile::Starter,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: Some(50),
        check_advisories: None,
    };
    assert_eq!(
        tauri_block_on(run_scan(starter_history)).unwrap_err().code,
        "forbidden"
    );

    let family_advisories = RunScanRequest {
        profile: Profile::Family,
        repo_path: None,
        repo_paths: Vec::new(),
        domains: Vec::new(),
        host_only: None,
        history_depth: None,
        check_advisories: Some(true),
    };
    assert_eq!(
        tauri_block_on(run_scan(family_advisories))
            .unwrap_err()
            .code,
        "forbidden"
    );
}

#[test]
fn export_report_rejects_path_traversal_in_baseline_id() {
    let workspace = temp_workspace("baseline-traversal");
    let dest = workspace.join("out.html");
    let report = ScanReport::new(Profile::Pro, "host:macos");
    let err = export_report(ExportReportRequest {
        report,
        format: ReportFormat::Html,
        dest_path: dest.display().to_string(),
        brand: None,
        baseline_report: None,
        baseline_id: Some("../secret".to_owned()),
    })
    .unwrap_err();
    assert_eq!(err.code, "invalid_request");
    let _ = std::fs::remove_dir_all(&workspace);
}

#[cfg(target_os = "macos")]
#[test]
fn desktop_remediation_quarantines_user_launch_agent_under_users_path() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let root = temp_workspace("launchagent-ipc");
    // Include `/Users/alice` so any accidental pre-plan scrubbing breaks matching.
    let home = root.join("Users/alice");
    let agents_dir = home.join("Library/LaunchAgents");
    let state_home = root.join("state");
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::create_dir_all(&state_home).unwrap();

    let plist_path = agents_dir.join("com.seckit.qa.unsigned.plist");
    let plist_body = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.seckit.qa.unsigned</string>
	<key>ProgramArguments</key>
	<array>
		<string>/tmp/seckit-nonexistent-unsigned-agent.sh</string>
	</array>
</dict>
</plist>
"#;
    std::fs::write(&plist_path, plist_body).unwrap();

    let previous_home = std::env::var_os("HOME");
    let previous_state = std::env::var_os("XDG_STATE_HOME");
    // SAFETY: guarded by ENV_LOCK.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_STATE_HOME", &state_home);
    }

    let store = sec_kit_remediate::MemoryKeyStore::default();
    let actions = preview_remediation_with(
        PreviewRemediationRequest {
            profile: Profile::Starter,
            finding_ids: vec!["PERSIST-001".to_owned()],
            repo_path: None,
        },
        &store,
    )
    .expect("preview should succeed");

    let quarantine = actions
        .iter()
        .find(|a| a.action_id == "startup-quarantine")
        .expect("expected startup-quarantine action for user LaunchAgent");
    assert_eq!(
        quarantine.target_path.as_deref(),
        Some(plist_path.as_path())
    );

    let manifest = apply_remediation_with(
        ApplyRemediationRequest {
            action_ids: vec!["startup-quarantine".to_owned()],
            user_confirmed: true,
            repo_path: None,
            profile: None,
            verify: None,
            waiver_draft: None,
        },
        &store,
    )
    .expect("apply should succeed");
    let disabled = std::fs::read_to_string(&plist_path).unwrap();
    assert!(disabled.contains("<key>Disabled</key>"));
    assert!(disabled.contains("<true/>"));
    // Manifest returned over IPC must scrub usernames.
    assert!(
        manifest.manifest.entries.iter().all(|e| !e
            .target_path
            .display()
            .to_string()
            .contains("alice"))
    );

    let undo = undo_remediation(UndoRemediationRequest {
        snapshot_id: manifest.manifest.snapshot_id,
        force: false,
    })
    .expect("undo should succeed");
    assert_eq!(undo.restored.len(), 1);
    assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), plist_body);

    // SAFETY: restore under ENV_LOCK.
    unsafe {
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        match previous_state {
            Some(value) => std::env::set_var("XDG_STATE_HOME", value),
            None => std::env::remove_var("XDG_STATE_HOME"),
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Minimal block-on for tests without pulling a Tauri runtime.
fn tauri_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut future = std::pin::pin!(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

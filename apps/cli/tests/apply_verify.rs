//! End-to-end coverage for `apply --verify --proof-out` and `sec-kit fix`
//! (Spec 09 §2 Add #3).
//!
//! Hermetic by construction: `HOME` and `XDG_STATE_HOME` point at a temp dir so
//! the history store and snapshot vault never touch the developer's real home,
//! and the only selected remediation is `gitignore-env-hardener`, which needs
//! no keychain and never requires elevation.

use std::path::{Path, PathBuf};
use std::process::Command;

fn sandbox(label: &str) -> (PathBuf, PathBuf) {
    let root =
        std::env::temp_dir().join(format!("sec-kit-cli-apply-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let workspace = root.join("workspace");
    let home = root.join("home");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    (workspace, home)
}

fn sec_kit(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sec-kit"));
    cmd.env("HOME", home)
        .env("XDG_STATE_HOME", home.join("state"))
        .env("SEC_KIT_TEST_HOME", home);
    cmd
}

/// A workspace whose only actionable finding is `SECRET-004` (unignored `.env`).
fn seed_workspace(workspace: &Path) {
    std::fs::write(workspace.join(".env"), "PUBLIC_URL=https://example.com\n").unwrap();
    assert!(!workspace.join(".gitignore").exists());
}

#[test]
fn apply_verify_writes_proof_pdf_and_reports_grade_delta() {
    let (workspace, home) = sandbox("verify");
    seed_workspace(&workspace);
    let proof = workspace.join("proof.pdf");

    let output = sec_kit(&home)
        .args(["apply", "--yes", "--verify", "--proof-out"])
        .arg(&proof)
        .arg("--path")
        .arg(&workspace)
        .output()
        .expect("run sec-kit apply");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "apply --verify failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(
        stdout.contains("Grade: ") && stdout.contains('→'),
        "expected a before → after grade delta:\n{stdout}"
    );
    assert!(
        stdout.contains("Resolved:"),
        "expected a resolved count:\n{stdout}"
    );

    // The fix must actually have landed.
    let gitignore = std::fs::read_to_string(workspace.join(".gitignore")).unwrap();
    assert!(gitignore.contains(".env"), "gitignore: {gitignore}");

    // And the proof must be a real PDF.
    let bytes = std::fs::read(&proof).expect("proof.pdf should exist");
    assert!(
        bytes.starts_with(b"%PDF-"),
        "proof output is not a PDF: {:?}",
        &bytes[..bytes.len().min(8)]
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn proof_out_without_verify_fails_closed() {
    let (workspace, home) = sandbox("no-verify");
    seed_workspace(&workspace);

    let output = sec_kit(&home)
        .args(["apply", "--yes", "--proof-out"])
        .arg(workspace.join("proof.pdf"))
        .arg("--path")
        .arg(&workspace)
        .output()
        .expect("run sec-kit apply");

    assert!(
        !output.status.success(),
        "--proof-out must require --verify"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--proof-out requires --verify"),
        "unexpected error: {stderr}"
    );
    // Fail-closed: nothing written.
    assert!(!workspace.join(".gitignore").exists());

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn fix_fails_closed_without_yes_in_a_non_interactive_shell() {
    let (workspace, home) = sandbox("fix-noninteractive");
    seed_workspace(&workspace);

    let output = sec_kit(&home)
        .args(["fix", "--path"])
        .arg(&workspace)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run sec-kit fix");

    assert!(
        !output.status.success(),
        "fix must not apply without --yes when stdin is not a TTY"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not interactive"),
        "unexpected error: {stderr}"
    );
    assert!(
        !workspace.join(".gitignore").exists(),
        "nothing may be written when consent is unavailable"
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn fix_yes_applies_and_undo_restores_pre_apply_state() {
    let (workspace, home) = sandbox("fix-undo");
    seed_workspace(&workspace);

    let output = sec_kit(&home)
        .args(["fix", "--yes", "--path"])
        .arg(&workspace)
        .output()
        .expect("run sec-kit fix --yes");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "fix --yes failed\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        workspace.join(".gitignore").exists(),
        "fix --yes should have hardened .gitignore\n{stdout}"
    );

    // Extract the snapshot id and roll back.
    let snapshot_id = stdout
        .split("Snapshot: ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("apply should print a snapshot id")
        .to_owned();

    let undo = sec_kit(&home)
        .args(["undo", &snapshot_id])
        .output()
        .expect("run sec-kit undo");
    assert!(
        undo.status.success(),
        "undo failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert!(
        !workspace.join(".gitignore").exists(),
        "undo must delete a file the transaction created"
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn waived_findings_are_never_patched_by_apply() {
    let (workspace, home) = sandbox("waiver");
    seed_workspace(&workspace);
    std::fs::write(
        workspace.join(".sec-kit.toml"),
        "[[waiver]]\nrule_id = \"SECRET-004\"\nreason = \"intentional local dev env\"\nowner = \"platform\"\nexpires_on = \"2099-01-01\"\n",
    )
    .unwrap();

    let output = sec_kit(&home)
        .args(["apply", "--yes", "--path"])
        .arg(&workspace)
        .output()
        .expect("run sec-kit apply");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("No applicable remediations"),
        "a waived rule must not be auto-patched:\n{stdout}"
    );
    assert!(!workspace.join(".gitignore").exists());

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn update_offline_refuses_network_access_before_any_check() {
    let (_workspace, home) = sandbox("update-offline");

    let output = sec_kit(&home)
        .args(["update", "--offline"])
        .output()
        .expect("run sec-kit update --offline");

    assert!(
        !output.status.success(),
        "--offline must not silently attempt a network check"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--offline refuses network access"),
        "unexpected error: {stderr}"
    );

    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn update_check_reports_without_writing_anything() {
    let (workspace, home) = sandbox("update-check");

    let output = sec_kit(&home)
        .args(["update", "--check"])
        .output()
        .expect("run sec-kit update --check");

    // Network availability varies in CI, so accept either a completed check or
    // a clean, non-panicking error - never a partial write.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "update --check must never panic: {stderr}"
    );
    assert!(
        std::fs::read_dir(&workspace).unwrap().next().is_none(),
        "update --check must not write into the workspace"
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

// ---------------------------------------------------------------- Add #5

#[test]
fn scan_with_advisory_db_maps_a_vulnerable_lockfile_to_supply_003() {
    let (workspace, home) = sandbox("advisory-db");
    std::fs::write(
        workspace.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"sec-kit-core\"\nversion = \"0.5.0\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.40\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();

    let db = workspace.join("osv");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("RUSTSEC-2020-0071.json"),
        r#"{"id":"RUSTSEC-2020-0071","summary":"Potential segfault in the time crate",
            "database_specific":{"severity":"MEDIUM"},
            "affected":[{"package":{"name":"time"},
              "ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0"},{"fixed":"0.2.23"}]}]}]}"#,
    )
    .unwrap();

    let output = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .arg("--advisory-db")
        .arg(&db)
        .args(["--format", "json"])
        .output()
        .expect("run sec-kit scan");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SUPPLY-003"),
        "expected a SUPPLY-003 finding\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("RUSTSEC-2020-0071"),
        "the advisory id must appear"
    );
    assert!(stdout.contains("0.2.23"), "the fixed version must appear");
    // Privacy: the workspace-local crate must never be queried or reported.
    assert!(
        !stdout.contains("sec-kit-core@0.5.0"),
        "a source-less workspace member must not be sent to an advisory source"
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn check_advisories_is_refused_with_offline_and_for_family() {
    let (workspace, home) = sandbox("advisory-guard");

    let offline = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--check-advisories", "--offline"])
        .output()
        .expect("run sec-kit scan");
    assert!(
        !offline.status.success(),
        "--offline must refuse the online path"
    );
    assert!(
        String::from_utf8_lossy(&offline.stderr)
            .contains("--check-advisories cannot be combined with --offline")
    );

    let family = sec_kit(&home)
        .args(["scan", "--profile", "family", "--path"])
        .arg(&workspace)
        .arg("--check-advisories")
        .output()
        .expect("run sec-kit scan");
    assert!(!family.status.success(), "family must never query OSV");

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn history_depth_requires_the_pro_profile() {
    let (workspace, home) = sandbox("history-profile");

    let output = sec_kit(&home)
        .args(["scan", "--profile", "starter", "--path"])
        .arg(&workspace)
        .arg("--history-depth")
        .output()
        .expect("run sec-kit scan");

    assert!(!output.status.success(), "starter must not scan history");
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires the pro profile"));

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

// ---------------------------------------------------------------- Add #8

#[test]
fn scan_html_output_is_a_self_contained_offline_report() {
    let (workspace, home) = sandbox("html-scan");
    std::fs::write(workspace.join("weak.js"), "const h = 'sha1';\n").unwrap();

    let output = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--format", "html"])
        .output()
        .expect("run sec-kit scan --format html");

    let html = String::from_utf8_lossy(&output.stdout);
    // Exit 1 is the CI gate (high findings present), not an error; 2 would be.
    assert_ne!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "the deliverable must not reference any remote host"
    );
    assert!(html.contains("PQ-008") || html.contains("findings"));
    assert!(!html.contains("innerHTML"));

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn report_html_honours_the_brand_config_file() {
    let (workspace, home) = sandbox("html-brand");
    let baseline = workspace.join("baseline.json");
    std::fs::write(
        &baseline,
        r#"{"schema_version":"1","tool":{"name":"sec-kit","version":"0.5.0"},"profile":"pro","target":"repo","generated_at":"2026-01-01T00:00:00Z","duration_ms":0,"checks_run":1,"checks_skipped":0,"findings":[],"errors":[]}"#,
    )
    .unwrap();
    let brand = workspace.join("brand.toml");
    std::fs::write(
        &brand,
        "agency_name = \"Sunset Security\"\nclient_name = \"Acme\"\nengagement_id = \"ENG-42\"\naccent_color = \"#DC2626\"\n",
    )
    .unwrap();

    let output = sec_kit(&home)
        .args(["report", "--format", "html", "--input"])
        .arg(&baseline)
        .arg("--brand-config")
        .arg(&brand)
        .output()
        .expect("run sec-kit report --format html");

    let html = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(html.contains("Sunset Security"));
    assert!(html.contains("Acme"));
    assert!(html.contains("ENG-42"));
    assert!(html.contains("--accent: #DC2626"));

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

// ---------------------------------------------------------------- Add #9

#[test]
fn policy_init_writes_a_parsable_preset_and_never_overwrites() {
    let (workspace, home) = sandbox("policy-init");

    let first = sec_kit(&home)
        .args(["policy", "init", "--preset", "soc2", "--path"])
        .arg(&workspace)
        .output()
        .expect("run policy init");
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let written = std::fs::read_to_string(workspace.join(".sec-kit.toml")).unwrap();
    assert!(written.contains("[policy]"));
    assert!(written.contains("fail_on"));
    assert!(
        !written.contains("REPLACE_ME"),
        "generated waivers must carry a concrete expiry"
    );

    // A second run refuses to clobber an existing policy.
    let second = sec_kit(&home)
        .args(["policy", "init", "--preset", "minimal", "--path"])
        .arg(&workspace)
        .output()
        .expect("run policy init");
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already exists"),
        "an existing policy must not be silently replaced"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join(".sec-kit.toml")).unwrap(),
        written
    );

    // --force replaces it.
    let forced = sec_kit(&home)
        .args(["policy", "init", "--preset", "minimal", "--force", "--path"])
        .arg(&workspace)
        .output()
        .expect("run policy init --force");
    assert!(forced.status.success());
    assert!(
        std::fs::read_to_string(workspace.join(".sec-kit.toml"))
            .unwrap()
            .contains("minimal")
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn policy_presets_lists_every_preset_and_rejects_an_unknown_id() {
    let (_workspace, home) = sandbox("policy-presets");

    let listing = sec_kit(&home)
        .args(["policy", "presets"])
        .output()
        .expect("run policy presets");
    let text = String::from_utf8_lossy(&listing.stdout);
    for id in ["soc2", "nist-pqc", "ai-agents", "minimal"] {
        assert!(text.contains(id), "listing should mention {id}: {text}");
    }

    let bad = sec_kit(&home)
        .args(["policy", "init", "--preset", "not-a-preset", "--stdout"])
        .output()
        .expect("run policy init");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown preset"));
}

#[test]
fn an_applied_preset_actually_waives_the_rule_it_names() {
    let (workspace, home) = sandbox("policy-applied");
    std::fs::write(workspace.join("weak.js"), "const h = 'sha1';\n").unwrap();

    // Baseline: PQ-008 is present and actionable.
    let before = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--format", "json"])
        .output()
        .expect("run scan");
    assert!(String::from_utf8_lossy(&before.stdout).contains("PQ-008"));

    // Write a policy that waives it.
    let expired = jiff_like_tomorrow();
    std::fs::write(
        workspace.join(".sec-kit.toml"),
        format!(
            "[[waiver]]\nrule_id = \"PQ-008\"\nreason = \"legacy partner\"\nowner = \"platform\"\nexpires_on = \"{expired}\"\n"
        ),
    )
    .unwrap();

    let after = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--format", "json"])
        .output()
        .expect("run scan");
    let json = String::from_utf8_lossy(&after.stdout);
    assert!(
        json.contains("\"waived\""),
        "the finding should move into the waived bucket:\n{json}"
    );

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

/// A date comfortably in the future, computed without adding a dependency.
fn jiff_like_tomorrow() -> String {
    // 2099 is safely beyond any test horizon.
    "2099-01-01".to_owned()
}

#[test]
fn github_step_summary_is_written_when_the_env_var_is_set() {
    let (workspace, home) = sandbox("gh-summary");
    std::fs::write(workspace.join("weak.js"), "const h = 'sha1';\n").unwrap();
    let summary = workspace.join("summary.md");

    let output = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--format", "text"])
        .env("GITHUB_STEP_SUMMARY", &summary)
        .output()
        .expect("run scan");

    // The gate exit code is unrelated to summary writing.
    assert_ne!(output.status.code(), Some(2));
    let text = std::fs::read_to_string(&summary).expect("summary should be written");
    assert!(text.contains("sec-kit posture"), "{text}");
    assert!(text.contains("| Grade |"), "{text}");
    assert!(text.contains("PQ-008"), "findings should be listed: {text}");

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

// ---------------------------------------------------------------- Add #10

#[test]
fn scan_json_carries_plain_english_impact_copy_for_every_finding() {
    let (workspace, home) = sandbox("blast-radius");
    std::fs::write(workspace.join("weak.js"), "const h = 'sha1';\n").unwrap();
    std::fs::write(workspace.join(".env"), "PUBLIC_URL=https://example.com\n").unwrap();

    let output = sec_kit(&home)
        .args(["scan", "--profile", "pro", "--path"])
        .arg(&workspace)
        .args(["--format", "json"])
        .output()
        .expect("run scan");

    let json = String::from_utf8_lossy(&output.stdout);
    assert!(
        json.contains("blast_radius"),
        "findings must carry impact copy:\n{json}"
    );
    // The copy is a plain sentence, not a rule id or a mechanism.
    assert!(json.contains("swap one file for another"), "{json}");

    // Every finding with a known rule must have non-empty copy; parse to check.
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    let findings = value["findings"].as_array().expect("findings array");
    assert!(!findings.is_empty());
    for finding in findings {
        let rule = finding["rule_id"].as_str().unwrap_or("");
        // Unknown/custom rules may legitimately have no copy.
        if rule.contains('-') && rule.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            let copy = finding["blast_radius"].as_str().unwrap_or("");
            assert!(
                !copy.trim().is_empty(),
                "rule {rule} is missing impact copy: {finding}"
            );
        }
        assert!(
            !finding["blast_radius"]
                .as_str()
                .unwrap_or("")
                .contains("/Users/"),
            "impact copy must never contain a home path"
        );
    }

    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

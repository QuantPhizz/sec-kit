//! Offline GitHub Actions workflow security scanner (Spec 08 Track 3).
//!
//! Covers (`Profile::Pro`+):
//! * `CI-001`: Unpinned third-party GitHub Actions (`uses: org/repo@v4` or `@main`
//!   instead of an immutable 40-char commit SHA).
//! * `CI-002`: `pull_request_target` + head-branch checkout or untrusted
//!   `${{ github.event.* }}` interpolation directly inside `run:` blocks.
//! * `CI-003`: Overly broad `permissions: write-all`.

use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity};

/// True when `relative` is a GitHub Actions workflow YAML file.
pub fn is_workflow_file(relative: &Path) -> bool {
    let normalized = relative.to_string_lossy().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    (lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

/// Audit a GitHub Actions workflow YAML file for supply-chain and injection risks.
pub fn scan_file(relative: &Path, contents: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut has_pr_target = false;
    let mut pr_target_line = 1usize;
    let mut checks_out_pr_head = false;
    let mut unpinned_count = 0usize;
    let mut unpinned_examples: Vec<String> = Vec::new();
    let mut first_unpinned_line = 1usize;

    const UNTRUSTED_EVENT_EXPRS: &[&str] = &[
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.head_commit.message",
    ];

    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if lower == "permissions: write-all" || lower.starts_with("permissions: write-all ") {
            findings.push(
                Finding::new(
                    "CI-003",
                    "GitHub Actions workflow grants `permissions: write-all`",
                    Severity::High,
                    Domain::CodeSecurity,
                )
                .with_min_profile(Profile::Pro)
                .with_plain_summary(
                    "Granting write-all to GITHUB_TOKEN lets any compromised step push code, modify releases, or publish packages.",
                )
                .with_technical_detail(format!("line {line_no}: {line}"))
                .with_location(format!("{}:{line_no}", relative.display()))
                .with_remediation(
                    "Set `permissions: contents: read` at the top level and grant write scopes only on the exact jobs that require them.",
                ),
            );
        }

        if lower.starts_with("pull_request_target:") || lower.contains("pull_request_target") {
            has_pr_target = true;
            pr_target_line = line_no;
        }
        if lower.contains("github.event.pull_request.head.sha")
            || lower.contains("github.event.pull_request.head.ref")
        {
            checks_out_pr_head = true;
        }

        // Script injection via untrusted GitHub event fields inside inline `run:` lines.
        if lower.contains("${{")
            && UNTRUSTED_EVENT_EXPRS
                .iter()
                .any(|expr| lower.contains(expr))
            && !lower.starts_with("if:")
            && !lower.contains("_env")
        {
            findings.push(
                Finding::new(
                    "CI-002",
                    "Untrusted GitHub event expression interpolated in workflow",
                    Severity::High,
                    Domain::CodeSecurity,
                )
                .with_min_profile(Profile::Pro)
                .with_plain_summary(
                    "Interpolating attacker-controlled PR/issue titles or bodies directly into shell scripts enables command injection.",
                )
                .with_technical_detail(format!("line {line_no}: untrusted `${{{{ github.event.* }}}}`"))
                .with_location(format!("{}:{line_no}", relative.display()))
                .with_remediation(
                    "Pass event fields through an intermediate `env:` variable and quote `\"$VAR\"` in shell commands.",
                ),
            );
        }

        // Unpinned third-party Action references (`uses: owner/repo@ref`).
        let uses_val = line
            .strip_prefix("- uses:")
            .or_else(|| line.strip_prefix("uses:"))
            .map(str::trim);
        if let Some(target) = uses_val {
            let target = target
                .split('#')
                .next()
                .unwrap_or(target)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !target.starts_with("./")
                && !target.starts_with("docker://")
                && let Some((repo, git_ref)) = target.split_once('@')
                && !is_full_commit_sha(git_ref)
            {
                if unpinned_count == 0 {
                    first_unpinned_line = line_no;
                }
                unpinned_count += 1;
                if unpinned_examples.len() < 4 {
                    unpinned_examples.push(format!("{repo}@{git_ref}"));
                }
            }
        }
    }

    if has_pr_target && checks_out_pr_head {
        findings.push(
            Finding::new(
                "CI-002",
                "Workflow combines `pull_request_target` with PR head checkout",
                Severity::Critical,
                Domain::CodeSecurity,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "Checking out untrusted fork code under `pull_request_target` executes attacker code with write tokens and repository secrets.",
            )
            .with_technical_detail(format!(
                "line {pr_target_line}: `pull_request_target` paired with PR head ref/sha"
            ))
            .with_location(format!("{}:{pr_target_line}", relative.display()))
            .with_remediation(
                "Use `pull_request` for untrusted code execution, or never check out/execute PR head commits inside `pull_request_target`.",
            ),
        );
    }

    if unpinned_count > 0 {
        findings.push(
            Finding::new(
                "CI-001",
                "GitHub Actions workflow uses mutable action tag instead of commit SHA",
                Severity::Medium,
                Domain::CodeSecurity,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "Mutable tags (`@v4`, `@main`) can be silently retargeted if an upstream action account is compromised.",
            )
            .with_technical_detail(format!(
                "{unpinned_count} unpinned action(s): {}",
                unpinned_examples.join(", ")
            ))
            .with_location(format!("{}:{first_unpinned_line}", relative.display()))
            .with_remediation(
                "Pin `uses:` references to an immutable 40-character commit SHA with a `# vX.Y.Z` version comment.",
            )
            // Deterministic for refs in the audited pin table; unknown refs are
            // still rewritten to manual pins by the remediator, never guessed.
            .auto_fixable(),
        );
    }

    findings
}

fn is_full_commit_sha(reference: &str) -> bool {
    reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unpinned_write_all_and_pwn_request() {
        let wf = r#"
name: PR Check
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
"#;
        let findings = scan_file(Path::new(".github/workflows/pr.yml"), wf);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"CI-001"), "{ids:?}");
        assert!(ids.contains(&"CI-002"), "{ids:?}");
        assert!(ids.contains(&"CI-003"), "{ids:?}");
    }

    #[test]
    fn sha_pinned_least_privilege_workflow_is_clean() {
        let wf = r#"
name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
      - run: cargo test
"#;
        let findings = scan_file(Path::new(".github/workflows/ci.yml"), wf);
        assert!(findings.is_empty(), "{findings:?}");
    }
}

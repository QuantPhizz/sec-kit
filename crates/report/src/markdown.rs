//! Deterministic, scrubbed executive Markdown summaries for `sec-kit`.
//!
//! Designed for PR comments, executive briefings, and consulting engagement
//! handoffs (`--format markdown`). Every externally visible string passes
//! through `ScanReport::sanitized()` before rendering.

use std::fmt::Write as _;

use sec_kit_core::{AssetScorecard, ScanReport, grade_for_counts};

use crate::crosswalk;

/// Render a standalone [`ScanReport`] as scrubbed executive Markdown.
pub fn to_markdown(report: &ScanReport) -> String {
    to_fleet_markdown(report, None, &[])
}

/// Render a [`ScanReport`] with optional fleet title and per-asset scorecards.
pub fn to_fleet_markdown(
    report: &ScanReport,
    title: Option<&str>,
    scorecards: &[AssetScorecard],
) -> String {
    let clean = report.sanitized();
    let counts = clean.counts();
    let grade = grade_for_counts(counts);
    let heading = title
        .map(|t| sec_kit_core::scrub(t).text)
        .unwrap_or_else(|| format!("Sec-Kit Security Summary ({})", clean.profile));

    let mut out = String::new();
    let _ = writeln!(out, "# {heading}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Posture Grade:** `{grade}`  |  **Profile:** `{}`  |  **Target:** `{}`",
        clean.profile, clean.target
    );
    let _ = writeln!(
        out,
        "- **Generated:** `{}`  |  **Tool:** `{} {}`  |  **Checks Run:** {}",
        clean.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        clean.tool.name,
        clean.tool.version,
        clean.checks_run
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Severity Breakdown");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Critical | High | Medium | Low | Info | Waived |");
    let _ = writeln!(out, "| :---: | :---: | :---: | :---: | :---: | :---: |");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} |",
        counts.critical,
        counts.high,
        counts.medium,
        counts.low,
        counts.info,
        clean.waived.len()
    );
    let _ = writeln!(out);

    if !scorecards.is_empty() {
        let _ = writeln!(out, "## Fleet Asset Scorecards");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Asset | Kind | Grade | Crit | High | Med | Low | Waived |"
        );
        let _ = writeln!(
            out,
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
        );
        for card in scorecards {
            let _ = writeln!(
                out,
                "| `{}` | {} | **{}** | {} | {} | {} | {} | {} |",
                escape_cell(&card.asset),
                escape_cell(&card.kind),
                card.grade,
                card.counts.critical,
                card.counts.high,
                card.counts.medium,
                card.counts.low,
                card.waived
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Active Findings ({})", clean.findings.len());
    let _ = writeln!(out);
    if clean.findings.is_empty() {
        let _ = writeln!(out, "No active findings for this profile.");
        let _ = writeln!(out);
    } else {
        let _ = writeln!(
            out,
            "| Severity | Rule | Title | Location | Controls | Remediation |"
        );
        let _ = writeln!(out, "| :---: | :--- | :--- | :--- | :--- | :--- |");
        for finding in &clean.findings {
            let controls =
                crosswalk::formal_tags(finding.compliance_tags.iter().map(String::as_str))
                    .join(", ");
            let loc = finding.location.as_deref().unwrap_or("—");
            let _ = writeln!(
                out,
                "| **{}** | `{}` | {} | `{}` | {} | {} |",
                finding.severity.as_str().to_uppercase(),
                escape_cell(&finding.rule_id),
                escape_cell(&finding.title),
                escape_cell(loc),
                if controls.is_empty() {
                    "—".to_owned()
                } else {
                    escape_cell(&controls)
                },
                escape_cell(&finding.remediation)
            );
        }
        let _ = writeln!(out);
    }

    if !clean.waived.is_empty() {
        let _ = writeln!(
            out,
            "## Waived / Risk-Accepted Findings ({})",
            clean.waived.len()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "| Rule | Title | Owner | Expires | Reason |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :---: | :--- |");
        for waived in &clean.waived {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | `{}` | {} |",
                escape_cell(&waived.finding.rule_id),
                escape_cell(&waived.finding.title),
                escape_cell(&waived.owner),
                escape_cell(&waived.expires_on),
                escape_cell(&waived.reason)
            );
        }
        let _ = writeln!(out);
    }

    if !clean.errors.is_empty() {
        let _ = writeln!(out, "## Warnings / Non-Fatal Errors");
        let _ = writeln!(out);
        for err in &clean.errors {
            let _ = writeln!(out, "- {}", err.replace('\n', " "));
        }
        let _ = writeln!(out);
    }

    out
}

fn escape_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Profile, Severity, SeverityCounts, WaivedFinding};

    #[test]
    fn renders_scrubbed_fleet_markdown_with_scorecards_and_waivers() {
        let mut report = ScanReport::new(Profile::Agency, "fleet:acme");
        report.checks_run = 12;
        report.push(
            Finding::new(
                "INFRA-001",
                "Dockerfile runs as root",
                Severity::High,
                Domain::CodeSecurity,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary("Container executes with root privileges.")
            .with_technical_detail(
                "Dockerfile:1 leaked token sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
            )
            .with_remediation("Add a non-root USER instruction.")
            .with_location("/Users/alice/acme/Dockerfile:1")
            .with_compliance_tag("SOC2-CC6.1"),
        );
        report.waived.push(WaivedFinding {
            finding: Finding::new(
                "NET-002",
                "Wildcard bind",
                Severity::Medium,
                Domain::OsHygiene,
            )
            .with_min_profile(Profile::Starter)
            .with_plain_summary("Bound to 0.0.0.0")
            .with_technical_detail("dev server")
            .with_remediation("Bind to 127.0.0.1"),
            reason: "Internal CI sandbox".to_owned(),
            owner: "sec-team".to_owned(),
            expires_on: "2027-06-01".to_owned(),
        });

        let cards = vec![AssetScorecard::from_counts(
            "core-api",
            "repo",
            SeverityCounts {
                high: 1,
                ..Default::default()
            },
            1,
        )];

        let md = to_fleet_markdown(&report, Some("Acme Q4 Fleet"), &cards);
        assert!(md.contains("# Acme Q4 Fleet"));
        assert!(md.contains("## Fleet Asset Scorecards"));
        assert!(md.contains("| `core-api` | repo | **D** |"));
        assert!(md.contains("## Waived / Risk-Accepted Findings (1)"));
        assert!(!md.contains("alice"), "username must be scrubbed: {md}");
        assert!(!md.contains("sk-proj-"), "token must be scrubbed: {md}");
    }
}

use std::path::Path;

use crate::finding::{Finding, Severity};
use crate::profile::Profile;

/// Inputs available to every check.
#[derive(Debug, Clone, Copy)]
pub struct CheckContext<'a> {
    pub profile: Profile,
    /// Repository root for repo checks; `None` for host checks.
    pub root: Option<&'a Path>,
}

impl<'a> CheckContext<'a> {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            root: None,
        }
    }

    pub fn with_root(profile: Profile, root: &'a Path) -> Self {
        Self {
            profile,
            root: Some(root),
        }
    }
}

/// Outcome of a single check.
#[derive(Debug, Clone, Default)]
pub struct CheckOutcome {
    pub findings: Vec<Finding>,
    /// Set when the check was intentionally not executed (missing prerequisite).
    pub skipped: Option<String>,
}

impl CheckOutcome {
    pub fn clean() -> Self {
        Self::default()
    }

    pub fn findings(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            skipped: None,
        }
    }

    pub fn finding(finding: Finding) -> Self {
        Self::findings(vec![finding])
    }

    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            findings: Vec::new(),
            skipped: Some(reason.into()),
        }
    }
}

/// A deterministic, synchronous audit unit.
///
/// Network probes are async and live in `sec-kit-net-probes`; they are wrapped
/// by the MCP server rather than implementing this trait.
pub trait AuditCheck: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> crate::finding::Category;
    fn title(&self) -> &'static str;
    /// Lowest profile tier at which this check runs.
    fn min_profile(&self) -> Profile {
        Profile::Family
    }
    fn run(&self, ctx: &CheckContext<'_>) -> CheckOutcome;
}

/// Aggregated result of running a suite of checks.
#[derive(Debug, Clone, Default)]
pub struct AuditRun {
    pub findings: Vec<Finding>,
    pub checks_run: usize,
    pub checks_skipped: usize,
    pub errors: Vec<String>,
}

impl AuditRun {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn merge(&mut self, other: AuditRun) {
        self.findings.extend(other.findings);
        self.checks_run += other.checks_run;
        self.checks_skipped += other.checks_skipped;
        self.errors.extend(other.errors);
    }

    pub fn error(&mut self, error: impl Into<String>) {
        self.errors.push(error.into());
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }
}

/// Run checks that are enabled at the requested profile tier.
pub fn run_checks(checks: &[Box<dyn AuditCheck>], ctx: &CheckContext<'_>) -> AuditRun {
    let mut run = AuditRun::new();
    for check in checks {
        if !ctx.profile.includes(check.min_profile()) {
            run.checks_skipped += 1;
            continue;
        }
        let outcome = check.run(ctx);
        if outcome.skipped.is_some() {
            run.checks_skipped += 1;
        } else {
            run.checks_run += 1;
        }
        run.findings.extend(outcome.findings);
    }
    run
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Category;

    struct AlwaysFinding;
    impl AuditCheck for AlwaysFinding {
        fn id(&self) -> &'static str {
            "TEST-001"
        }
        fn category(&self) -> Category {
            Category::OsHardening
        }
        fn title(&self) -> &'static str {
            "test"
        }
        fn run(&self, _ctx: &CheckContext<'_>) -> CheckOutcome {
            CheckOutcome::finding(Finding::new(
                "TEST-001",
                "test",
                Severity::Low,
                Category::OsHardening,
            ))
        }
    }

    #[test]
    fn run_checks_aggregates_results() {
        let checks: Vec<Box<dyn AuditCheck>> = vec![Box::new(AlwaysFinding)];
        let run = run_checks(&checks, &CheckContext::new(Profile::Family));
        assert_eq!(run.checks_run, 1);
        assert_eq!(run.findings.len(), 1);
        assert_eq!(run.max_severity(), Some(Severity::Low));
    }
}

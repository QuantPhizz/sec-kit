//! Repository audit: AI/MCP configuration, secrets, crypto, auth, sandbox.

pub mod advisories;
pub mod agentic;
pub mod ai_stack;
pub mod ci_workflows;
pub mod config;
pub mod finops;
pub mod history;
pub mod infra;
pub mod rules;
pub mod sbom;
pub mod scan;
pub mod supply_chain;

pub use scan::{RepoAuditOptions, audit_repo};

use sec_kit_core::{AuditRun, Profile};

/// Run a repository audit with default limits.
pub fn audit(root: &std::path::Path, profile: Profile) -> AuditRun {
    audit_repo(root, profile, &RepoAuditOptions::default())
}

/// Repository audit suite entrypoint (Spec 02 §6).
pub struct RepoAuditSuite;

impl RepoAuditSuite {
    /// Static repository scan across the configured target paths.
    pub async fn run(&self, config: &sec_kit_core::ScanConfig) -> Vec<sec_kit_core::Finding> {
        let mut findings = Vec::new();
        for path in &config.target_paths {
            findings
                .extend(audit_repo(path, config.profile, &RepoAuditOptions::default()).findings);
        }
        findings
    }
}

/// AI-stack suite entrypoint (Spec 02 §6.1).
pub struct AiStackSuite;

impl AiStackSuite {
    pub async fn run(&self, config: &sec_kit_core::ScanConfig) -> Vec<sec_kit_core::Finding> {
        ai_stack::scan_ai_configs(&config.target_paths, config.profile)
    }
}

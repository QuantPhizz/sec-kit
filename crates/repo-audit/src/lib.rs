//! Repository audit: AI/MCP configuration, secrets, crypto, auth, sandbox.

pub mod config;
pub mod rules;
pub mod scan;

pub use scan::{RepoAuditOptions, audit_repo};

use sec_kit_core::{AuditRun, Profile};

/// Run a repository audit with default limits.
pub fn audit(root: &std::path::Path, profile: Profile) -> AuditRun {
    audit_repo(root, profile, &RepoAuditOptions::default())
}

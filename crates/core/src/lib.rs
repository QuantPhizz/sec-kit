//! Core domain model for `sec-kit`.
//!
//! Every value that leaves the engine must pass through the redaction boundary
//! exposed here: [`Finding::sanitized`] and [`ScanReport::sanitized`].

pub mod catalog;
pub mod check;
pub mod config;
pub mod finding;
pub mod fleet;
pub mod policy;
pub mod presets;
pub mod profile;
pub mod redact;
pub mod report;
pub mod tls;

pub use catalog::{
    ALL_RULE_IDS, apply_all as apply_blast_radius_all, blast_radius_for, rule_ids_with_prefix,
    rule_range,
};
pub use check::{AuditCheck, AuditRun, CheckContext, CheckOutcome, run_checks};
pub use config::ScanConfig;
pub use finding::{Domain, Finding, Severity};
pub use fleet::{
    AssetScorecard, FLEET_FILENAME, FleetDomain, FleetManifest, FleetRepo, grade_for_counts,
};
pub use policy::{
    POLICY_FILENAME, PolicyApplyOutcome, PolicyConfig, PolicySettings, RuleOverride, WaivedFinding,
    Waiver,
};
pub use presets::{PRESETS, Preset};
pub use profile::Profile;
pub use redact::{
    Redaction, is_sensitive_key, looks_like_high_entropy_secret, match_secret_token_kind, scrub,
    scrub_sensitive, shannon_entropy_bits_per_char,
};
pub use report::{ScanReport, SeverityCounts, ToolInfo};
pub use tls::{TLS_VERIFICATION_FLIPS, flip_tls_verification, has_flippable_tls_literal};

/// Schema version emitted by JSON/SARIF/MCP surfaces.
pub const SCHEMA_VERSION: &str = "1.0";
/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

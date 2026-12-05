//! Core domain model for `sec-kit`.
//!
//! Every value that leaves the engine must pass through the redaction boundary
//! exposed here: [`Finding::sanitized`] and [`ScanReport::sanitized`].

pub mod check;
pub mod finding;
pub mod profile;
pub mod redact;
pub mod report;

pub use check::{AuditCheck, AuditRun, CheckContext, CheckOutcome, run_checks};
pub use finding::{Category, Finding, Severity};
pub use profile::Profile;
pub use redact::{Redaction, is_sensitive_key, scrub};
pub use report::{ScanReport, ToolInfo};

/// Schema version emitted by JSON/SARIF/MCP surfaces.
pub const SCHEMA_VERSION: &str = "1.0";
/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

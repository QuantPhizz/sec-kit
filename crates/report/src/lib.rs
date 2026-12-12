//! Reporting: JSON, SARIF 2.1.0, Markdown, baseline drift, crosswalks, Typst PDF.
pub mod crosswalk;
pub mod drift;
pub mod history;
pub mod markdown;
#[cfg(feature = "pdf")]
pub mod pdf;
pub mod sarif;

#[cfg(test)]
mod redaction_boundary;

pub use drift::{DriftReport, drift};
pub use history::HistoryPoint;
pub use markdown::{to_fleet_markdown, to_markdown};
#[cfg(feature = "pdf")]
pub use pdf::{render_pdf, render_proof_pdf};
pub use sarif::to_sarif;

/// Posture grade derived from severity distribution.
pub fn grade_for(counts: &sec_kit_core::SeverityCounts) -> &'static str {
    if counts.critical > 0 {
        "F"
    } else if counts.high >= 3 {
        "D"
    } else if counts.high > 0 {
        "C"
    } else if counts.medium > 0 {
        "B"
    } else {
        "A"
    }
}

//! Reporting: JSON, SARIF 2.1.0, Markdown, baseline drift, crosswalks, Typst PDF.
pub mod crosswalk;
pub mod drift;
pub mod history;
pub mod markdown;
pub mod pdf;
pub mod sarif;

pub use drift::{DriftReport, drift};
pub use history::HistoryPoint;
pub use markdown::{to_fleet_markdown, to_markdown};
pub use pdf::{render_pdf, render_proof_pdf};
pub use sarif::to_sarif;

//! Reporting: JSON, SARIF 2.1.0, baseline drift, crosswalks, Typst PDF.
pub mod crosswalk;
pub mod drift;
pub mod history;
pub mod pdf;
pub mod sarif;

pub use drift::{DriftReport, drift};
pub use history::HistoryPoint;
pub use pdf::{render_pdf, render_proof_pdf};
pub use sarif::to_sarif;

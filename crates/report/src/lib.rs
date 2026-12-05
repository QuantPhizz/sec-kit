//! Reporting: JSON, SARIF 2.1.0, baseline drift, crosswalks, Typst PDF.
pub mod crosswalk;
pub mod drift;
pub mod pdf;
pub mod sarif;

pub use drift::{DriftReport, drift};
pub use pdf::render_pdf;
pub use sarif::to_sarif;

use std::path::PathBuf;

use sec_kit_core::ScanReport;
use sec_kit_remediate::solutions;
#[cfg(feature = "pdf")]
use sec_kit_report::pdf;
use sec_kit_report::{drift, history};

use super::types::{BrandInput, ExportReportRequest, ExportResult, ReportFormat, UiError};

/// Write a scrubbed report to a user-selected path.
pub fn export_report(request: ExportReportRequest) -> Result<ExportResult, UiError> {
    if request.dest_path.trim().is_empty() {
        return Err(UiError::invalid("dest_path is required"));
    }
    let destination = PathBuf::from(&request.dest_path);
    if destination.is_dir() {
        return Err(UiError::invalid("dest_path must be a file path"));
    }
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(UiError::invalid(
            "dest_path parent directory does not exist",
        ));
    }

    // Defensive re-sanitization: the payload crossed a process boundary.
    let report = request.report.sanitized();
    let bytes = match request.format {
        ReportFormat::Json => serde_json::to_vec_pretty(&report)
            .map_err(|error| UiError::internal(format!("cannot serialize report: {error}")))?,
        #[cfg(feature = "pdf")]
        ReportFormat::Pdf => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            pdf::render_pdf(&report, &brand).map_err(UiError::from)?
        }
        ReportFormat::Html => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            let baseline = resolve_export_baseline(
                &report,
                request.baseline_report,
                request.baseline_id.as_deref(),
                false,
            )?;
            let drift = baseline.as_ref().map(|base| drift::drift(&report, base));
            sec_kit_report::to_html(&report, &brand, drift.as_ref()).into_bytes()
        }
        #[cfg(feature = "pdf")]
        ReportFormat::ProofPdf => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            let baseline = resolve_export_baseline(
                &report,
                request.baseline_report,
                request.baseline_id.as_deref(),
                true,
            )?
            .unwrap_or_else(|| report.clone());
            pdf::render_proof_pdf(&baseline, &report, &brand).map_err(UiError::from)?
        }
        #[cfg(not(feature = "pdf"))]
        ReportFormat::Pdf | ReportFormat::ProofPdf => {
            let _ = (&request.brand, &request.baseline_report);
            return Err(UiError::internal(
                "PDF export requires building sec-kit-desktop with the `pdf` feature",
            ));
        }
        ReportFormat::CiWorkflow => {
            solutions::generate_github_actions_gate(report.profile).into_bytes()
        }
    };

    std::fs::write(&destination, &bytes)
        .map_err(|error| UiError::internal(format!("cannot write report: {error}")))?;

    Ok(ExportResult {
        path: destination.display().to_string(),
        format: request.format,
        bytes: bytes.len() as u64,
    })
}

/// Resolve an export baseline in strict priority order:
/// 1. Explicit `baseline_report` passed by the caller (e.g. from `Apply & Verify`),
/// 2. Explicit `baseline_id` selected in the Baseline Picker (validated against traversal),
/// 3. Optional auto-fallback to earliest matching-target scan in local history.
fn resolve_export_baseline(
    report: &ScanReport,
    explicit: Option<ScanReport>,
    baseline_id: Option<&str>,
    fallback_to_history: bool,
) -> Result<Option<ScanReport>, UiError> {
    if let Some(base) = explicit {
        return Ok(Some(base.sanitized()));
    }
    if let Some(raw_id) = baseline_id.map(str::trim).filter(|s| !s.is_empty()) {
        if !history::is_valid_history_id(raw_id) {
            return Err(UiError::invalid("invalid baseline_id"));
        }
        let loaded = history::load_report_by_id(report.profile, raw_id)
            .map_err(UiError::from)?
            .ok_or_else(|| UiError::invalid("requested baseline_id was not found"))?;
        return Ok(Some(loaded.sanitized()));
    }
    if fallback_to_history {
        let cur_ts = report.generated_at.to_string();
        let (_, base) = history::load_previous_and_baseline_for_target(
            report.profile,
            &report.target,
            Some(&cur_ts),
        )
        .unwrap_or((None, None));
        return Ok(base);
    }
    Ok(None)
}

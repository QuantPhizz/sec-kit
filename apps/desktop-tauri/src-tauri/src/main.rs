//! Sec-Kit desktop entrypoint (Spec 05 + Spec 06 Wave 5C).
//!
//! Zero sidecar runtime: the six `sec-kit-*` library crates are linked directly
//! into this binary. There is no Node, Python, or headless-browser process.
//!
//! When invoked by the local Scheduled Posture Guard as
//! `sec-kit-desktop scan --profile family --offline --format json --out <PATH>`,
//! runs a silent headless audit and exits without opening a GUI window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("scan") {
        let code = run_headless_guard_scan(&args[2..]);
        std::process::exit(code);
    }
    sec_kit_desktop_lib::run();
}

fn run_headless_guard_scan(args: &[String]) -> i32 {
    let mut out_path: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        if (args[idx] == "--out" || args[idx] == "--output")
            && let Some(val) = args.get(idx + 1)
        {
            out_path = Some(val.clone());
            idx += 2;
            continue;
        }
        idx += 1;
    }

    let adapter = sec_kit_os_adapters::current();
    let platform = adapter.platform();
    let audit = adapter.audit(sec_kit_core::Profile::Family);

    let mut report =
        sec_kit_core::ScanReport::new(sec_kit_core::Profile::Family, format!("host:{platform}"));
    report.checks_run = audit.checks_run;
    report.checks_skipped = audit.checks_skipped;
    report.findings =
        sec_kit_core::catalog::apply_all(sec_kit_report::crosswalk::apply_all(audit.findings));
    report.errors = audit.errors;
    report.sort();
    let sanitized = report.sanitized();
    let _ = sec_kit_report::history::record_scan(&sanitized);

    let Ok(json) = serde_json::to_string_pretty(&sanitized) else {
        return 2;
    };
    if let Some(path) = out_path {
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&path, json).is_err() {
            return 2;
        }
    } else {
        println!("{json}");
    }
    0
}

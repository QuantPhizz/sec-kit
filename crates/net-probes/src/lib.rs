//! Network posture probes: PQ TLS, HTTPS headers, and DNS hygiene.
//!
//! All probes are read-only, bounded by a timeout, and return findings that
//! still need to pass through `Finding::sanitized()` before leaving the engine.

pub mod dns;
pub mod headers;
pub mod local_ai;
pub mod osv;
pub mod releases;
pub mod target;
pub mod tls;

use std::time::Duration;

use sec_kit_core::{AuditRun, Profile, Severity};

pub use local_ai::{
    AI_RUNTIMES, ProbeOutcome, local_ai_findings, probe_loopback, runtime_for_port,
};
pub use target::{TargetError, normalize_domain};

/// Timeout and port configuration shared by all probes.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub timeout: Duration,
    pub https_port: u16,
    pub http_port: u16,
    pub user_agent: String,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            https_port: 443,
            http_port: 80,
            user_agent: format!("sec-kit/{}", sec_kit_core::VERSION),
        }
    }
}

/// Run every network probe against a single hostname.
///
/// Individual probe failures are recorded in `AuditRun::errors` and never
/// abort the remaining probes.
pub async fn audit_domain(domain: &str, profile: Profile, options: &ProbeOptions) -> AuditRun {
    let mut run = AuditRun::new();

    let domain = match normalize_domain(domain) {
        Ok(domain) => domain,
        Err(error) => {
            run.error(error.to_string());
            return run;
        }
    };

    if !profile.allows_network_probes() {
        run.error("network probes require the starter profile or higher");
        return run;
    }

    match tls::probe(&domain, options).await {
        Ok(observation) => {
            run.checks_run += 1;
            run.findings.extend(tls::findings(&observation));
        }
        Err(error) => run.error(format!("tls probe failed: {error:#}")),
    }

    match headers::probe(&domain, options).await {
        Ok(observations) => {
            run.checks_run += 1;
            run.findings.extend(headers::findings(&observations));
        }
        Err(error) => run.error(format!("https header probe failed: {error:#}")),
    }

    match dns::probe(&domain, options).await {
        Ok(observations) => {
            run.checks_run += 1;
            run.findings.extend(dns::findings(&domain, &observations));
        }
        Err(error) => run.error(format!("dns probe failed: {error:#}")),
    }

    run
}

/// Convenience helper used by SARIF/report thresholds.
pub fn highest_severity(run: &AuditRun) -> Option<Severity> {
    run.findings.iter().map(|finding| finding.severity).max()
}

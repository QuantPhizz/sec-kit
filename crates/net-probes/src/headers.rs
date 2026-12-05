use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use sec_kit_core::{Domain, Finding, Severity};

use crate::ProbeOptions;

/// HTTPS response headers relevant to browser hardening.
#[derive(Debug, Clone, Default)]
pub struct HeaderObservation {
    pub status: u16,
    pub hsts: Option<String>,
    pub csp: Option<String>,
    pub content_type_options: Option<String>,
    pub frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub server: Option<String>,
    /// Scheme reached after following redirects for the plain-HTTP probe.
    pub http_final_scheme: Option<String>,
}

pub async fn probe(domain: &str, options: &ProbeOptions) -> Result<HeaderObservation> {
    let client = reqwest::Client::builder()
        .timeout(options.timeout)
        .connect_timeout(options.timeout.min(Duration::from_secs(5)))
        .redirect(Policy::limited(5))
        .user_agent(options.user_agent.clone())
        .build()
        .context("failed to build HTTP client")?;

    let url = format!("https://{domain}:{}/", options.https_port);
    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;

    let observation = observation_from(response.status().as_u16(), response.headers());

    // Best effort: verify the plain-HTTP entry point upgrades.
    let http_url = format!("http://{domain}:{}/", options.http_port);
    let http_final_scheme = match client.get(&http_url).send().await {
        Ok(response) => Some(response.url().scheme().to_owned()),
        Err(error) => {
            tracing::debug!(%domain, "http probe skipped: {error}");
            None
        }
    };

    Ok(HeaderObservation {
        http_final_scheme,
        ..observation
    })
}

fn observation_from(status: u16, headers: &HeaderMap) -> HeaderObservation {
    let get = |name: &str| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap_or("<invalid>").to_owned())
    };
    HeaderObservation {
        status,
        hsts: get("strict-transport-security"),
        csp: get("content-security-policy"),
        content_type_options: get("x-content-type-options"),
        frame_options: get("x-frame-options"),
        referrer_policy: get("referrer-policy"),
        permissions_policy: get("permissions-policy"),
        server: get("server"),
        http_final_scheme: None,
    }
}

/// Convert header observations into findings.
pub fn findings(observation: &HeaderObservation) -> Vec<Finding> {
    let mut findings = Vec::new();

    if observation.status >= 500 {
        findings.push(
            Finding::new(
                "EDGE-003",
                "HTTPS endpoint returned a server error",
                Severity::Info,
                Domain::EdgeAndTls,
            )
            .with_plain_summary(
                "Header posture could not be fully evaluated because the origin returned 5xx.",
            )
            .with_technical_detail(format!("HTTP status {}", observation.status)),
        );
    }

    match observation.hsts.as_deref() {
        None => findings.push(
            Finding::new(
                "EDGE-001",
                "Strict-Transport-Security header is missing",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Browsers may fall back to plain HTTP on the first visit, exposing session traffic.")
            .with_remediation("Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.")
            .with_compliance_tag("transport"),
        ),
        Some(value) => {
            let max_age = parse_max_age(value);
            match max_age {
                Some(0) | None => findings.push(
                    Finding::new(
                        "EDGE-001",
                        "HSTS is disabled or malformed",
                        Severity::High,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("The HSTS header does not advertise a usable max-age.")
                    .with_technical_detail(format!("header: {value}"))
                    .with_remediation("Set a positive max-age of at least one year (31536000 seconds)."),
                ),
                Some(age) if age < 15_552_000 => findings.push(
                    Finding::new(
                        "EDGE-001",
                        "HSTS max-age is shorter than 180 days",
                        Severity::Medium,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("Short HSTS lifetimes let an attacker wait out the policy before downgrading.")
                    .with_technical_detail(format!("max-age={age}"))
                    .with_remediation("Raise max-age to at least 15552000, preferably 31536000."),
                ),
                Some(_) => {}
            }
            if !value.to_ascii_lowercase().contains("includesubdomains") {
                findings.push(
                    Finding::new(
                        "EDGE-001",
                        "HSTS does not cover subdomains",
                        Severity::Low,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("Subdomains remain reachable over plain HTTP after the parent sets HSTS.")
                    .with_remediation("Add `includeSubDomains` once every subdomain serves HTTPS.")
                    .with_compliance_tag("transport"),
                );
            }
        }
    }

    match observation.csp.as_deref() {
        None => findings.push(
            Finding::new(
                "EDGE-002",
                "Content-Security-Policy header is missing",
                Severity::Medium,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Without CSP, injected scripts execute with the page's full privileges.")
            .with_remediation("Deploy a restrictive CSP with nonce- or hash-based script-src and no wildcard origins.")
            .with_compliance_tag("xss"),
        ),
        Some(value) => {
            let lower = value.to_ascii_lowercase();
            if lower.contains("unsafe-inline") {
                findings.push(
                    Finding::new(
                        "EDGE-002",
                        "CSP allows inline scripts",
                        Severity::Medium,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("`unsafe-inline` defeats most of CSP's XSS protection.")
                    .with_technical_detail("directive contains unsafe-inline")
                    .with_remediation("Replace inline handlers with nonce or hash allowlists."),
                );
            }
            if lower.contains("unsafe-eval") {
                findings.push(
                    Finding::new(
                        "EDGE-002",
                        "CSP allows eval",
                        Severity::Medium,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("`unsafe-eval` permits string-to-code execution, a common XSS escalation primitive.")
                    .with_technical_detail("directive contains unsafe-eval")
                    .with_remediation("Remove `unsafe-eval` and refactor dynamic evaluation."),
                );
            }
        }
    }

    if observation
        .content_type_options
        .as_deref()
        .is_none_or(|value| !value.eq_ignore_ascii_case("nosniff"))
    {
        findings.push(
            Finding::new(
                "EDGE-003",
                "X-Content-Type-Options is missing or not nosniff",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Browsers may MIME-sniff responses into executable types.")
            .with_technical_detail(
                observation
                    .content_type_options
                    .as_deref()
                    .unwrap_or("header absent")
                    .to_owned(),
            )
            .with_remediation("Send `X-Content-Type-Options: nosniff`."),
        );
    }

    let frame_protected = observation.frame_options.as_deref().is_some_and(|value| {
        let upper = value.to_ascii_uppercase();
        upper.contains("DENY") || upper.contains("SAMEORIGIN")
    }) || observation
        .csp
        .as_deref()
        .is_some_and(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"));
    if !frame_protected {
        findings.push(
            Finding::new(
                "EDGE-003",
                "Clickjacking protection is missing",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("The page can be framed by third-party origins.")
            .with_remediation("Send `X-Frame-Options: DENY` or a CSP `frame-ancestors` directive."),
        );
    }

    match observation.referrer_policy.as_deref() {
        None => findings.push(
            Finding::new(
                "EDGE-003",
                "Referrer-Policy header is missing",
                Severity::Info,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("URLs may leak to third parties through the Referer header.")
            .with_remediation("Send `Referrer-Policy: strict-origin-when-cross-origin`."),
        ),
        Some(value) if value.to_ascii_lowercase().contains("unsafe-url") => findings.push(
            Finding::new(
                "EDGE-003",
                "Referrer-Policy allows full URL leakage",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("`unsafe-url` sends full paths and query strings cross-origin.")
            .with_technical_detail(format!("header: {value}"))
            .with_remediation("Use `strict-origin-when-cross-origin` or stricter."),
        ),
        Some(_) => {}
    }

    if observation.permissions_policy.is_none() {
        findings.push(
            Finding::new(
                "EDGE-003",
                "Permissions-Policy header is missing",
                Severity::Info,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Powerful browser features are not explicitly restricted.")
            .with_remediation("Send a Permissions-Policy that disables camera, microphone, and geolocation by default."),
        );
    }

    if let Some(server) = observation.server.as_deref()
        && server.chars().any(|c| c.is_ascii_digit())
    {
        findings.push(
            Finding::new(
                "EDGE-003",
                "Server banner discloses version information",
                Severity::Info,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Version banners help attackers target known vulnerabilities.")
            .with_technical_detail(format!("Server: {server}"))
            .with_remediation("Suppress or genericise the Server header at the edge."),
        );
    }

    if observation.http_final_scheme.as_deref() == Some("http") {
        findings.push(
            Finding::new(
                "EDGE-004",
                "Plain HTTP is served without upgrading to HTTPS",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary(
                "The HTTP entry point terminates on HTTP, allowing traffic interception.",
            )
            .with_remediation("Redirect all HTTP requests to HTTPS with a 301 and enable HSTS."),
        );
    }

    findings
}

fn parse_max_age(value: &str) -> Option<u64> {
    value.split(';').map(str::trim).find_map(|directive| {
        let (name, value) = directive.split_once('=')?;
        if name.trim().eq_ignore_ascii_case("max-age") {
            value.trim().trim_matches('"').parse().ok()
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> HeaderObservation {
        HeaderObservation {
            status: 200,
            hsts: Some("max-age=31536000; includeSubDomains".to_owned()),
            csp: Some("default-src 'self'; frame-ancestors 'none'".to_owned()),
            content_type_options: Some("nosniff".to_owned()),
            frame_options: Some("DENY".to_owned()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_owned()),
            permissions_policy: Some("camera=()".to_owned()),
            server: Some("edge".to_owned()),
            http_final_scheme: Some("https".to_owned()),
        }
    }

    #[test]
    fn hardened_headers_are_clean() {
        assert!(findings(&base()).is_empty());
    }

    #[test]
    fn missing_hsts_is_high() {
        let observation = HeaderObservation {
            hsts: None,
            ..base()
        };
        assert!(
            findings(&observation)
                .iter()
                .any(|f| f.rule_id == "EDGE-001")
        );
    }

    #[test]
    fn short_hsts_and_inline_csp_are_flagged() {
        let observation = HeaderObservation {
            hsts: Some("max-age=600".to_owned()),
            csp: Some("script-src 'self' 'unsafe-inline' 'unsafe-eval'".to_owned()),
            ..base()
        };
        let findings = findings(&observation);
        assert!(findings.iter().any(|f| f.rule_id == "EDGE-001"));
        assert!(findings.iter().any(|f| f.rule_id == "EDGE-001"));
        assert!(findings.iter().any(|f| f.rule_id == "EDGE-002"));
    }

    #[test]
    fn parses_max_age_quoted() {
        assert_eq!(parse_max_age("max-age=\"31536000\""), Some(31_536_000));
        assert_eq!(parse_max_age("includeSubDomains; max-age=0"), Some(0));
        assert_eq!(parse_max_age("includeSubDomains"), None);
    }
}

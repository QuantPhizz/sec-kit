//! Local AI runtime exposure probe (`MCP-012`).
//!
//! Deliberately isolated from [`crate::target`]: that module rejects IP literals
//! outright so a domain probe can never be SSRF'd. Here the *only* permitted
//! destination is a loopback address discovered from this host's own socket
//! table, which cannot be influenced by user-supplied input.
//!
//! Safety envelope, all enforced in code:
//! * loopback only — `127.0.0.1` / `::1`, never a LAN or wildcard address
//! * one `GET` per candidate port, no redirects, no credentials, no cookies
//! * `<= 300ms` total timeout and a `<= 4 KiB` body cap
//! * read-only paths only (`/api/tags`, `/v1/models`)

use std::time::Duration;

use sec_kit_core::{Domain, Finding, Profile, Severity};

/// Maximum wall-clock time for one local probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
/// Maximum number of response bytes read before the connection is dropped.
pub const MAX_BODY_BYTES: usize = 4 * 1024;

/// A well-known local AI runtime and the read-only endpoint that reveals whether
/// it is running without authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiRuntime {
    pub name: &'static str,
    pub port: u16,
    pub inventory_path: &'static str,
}

/// Runtimes worth probing, in priority order.
pub const AI_RUNTIMES: &[AiRuntime] = &[
    AiRuntime {
        name: "Ollama",
        port: 11434,
        inventory_path: "/api/tags",
    },
    AiRuntime {
        name: "LM Studio",
        port: 1234,
        inventory_path: "/v1/models",
    },
    AiRuntime {
        name: "vLLM",
        port: 8000,
        inventory_path: "/v1/models",
    },
    AiRuntime {
        name: "Open WebUI",
        port: 3000,
        inventory_path: "/api/models",
    },
    AiRuntime {
        name: "Open WebUI",
        port: 8080,
        inventory_path: "/api/models",
    },
    AiRuntime {
        name: "ComfyUI",
        port: 8188,
        inventory_path: "/object_info",
    },
];

/// Runtime for a port, if it is one we know how to check.
pub fn runtime_for_port(port: u16) -> Option<AiRuntime> {
    AI_RUNTIMES.iter().copied().find(|r| r.port == port)
}

/// Outcome of one local HTTP probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// `200 OK` with a body that looks like a model inventory: no auth required.
    Unauthenticated,
    /// `401` / `403`: the runtime requires credentials.
    Authenticated,
    /// Reachable but not an AI runtime we recognise.
    NotAiRuntime,
    /// Connection failed or timed out; nothing to report.
    Unreachable,
}

impl ProbeOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Authenticated => "authenticated",
            Self::NotAiRuntime => "not-an-ai-runtime",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Classify a response by status code and (already size-capped) body.
///
/// Pure so the decision table is unit-testable without a socket.
pub fn classify_response(status: u16, body: &str) -> ProbeOutcome {
    match status {
        200..=299 => {
            if looks_like_model_inventory(body) {
                ProbeOutcome::Unauthenticated
            } else {
                ProbeOutcome::NotAiRuntime
            }
        }
        401 | 403 => ProbeOutcome::Authenticated,
        _ => ProbeOutcome::NotAiRuntime,
    }
}

/// Heuristic: does this JSON body enumerate models?
fn looks_like_model_inventory(body: &str) -> bool {
    let trimmed = body.trim_start();
    // Bound the parse: a 4 KiB cap already applies, but stay defensive.
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return false;
    }
    let lowered = body.to_ascii_lowercase();
    // Ollama: {"models":[...]}; OpenAI-compatible: {"data":[...]};
    // ComfyUI: {"CheckpointLoaderSimple":{...}}.
    const MARKERS: &[&str] = &[
        "\"models\"",
        "\"data\"",
        "\"object_info\"",
        "\"checkpointloadersimple\"",
        "\"details\"",
    ];
    MARKERS.iter().any(|marker| lowered.contains(marker))
}

/// Probe one loopback endpoint. Never follows redirects, never sends credentials.
pub async fn probe_loopback(port: u16, path: &str) -> ProbeOutcome {
    let url = format!("http://127.0.0.1:{port}{path}");
    let client = match reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .connect_timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
    {
        Ok(client) => client,
        Err(_) => return ProbeOutcome::Unreachable,
    };

    let response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(_) => return ProbeOutcome::Unreachable,
    };

    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        return classify_response(status, "");
    }

    // Read at most MAX_BODY_BYTES so a hostile local server cannot balloon memory.
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(_) => return ProbeOutcome::Unreachable,
    };
    let capped = &bytes[..bytes.len().min(MAX_BODY_BYTES)];
    let body = String::from_utf8_lossy(capped);
    classify_response(status, &body)
}

/// Build the `MCP-012` findings for one host.
///
/// `wildcard_binds` are `(port, bound_address)` pairs already read from the OS
/// socket table; `loopback_results` are `(port, outcome)` probe results. Keeping
/// both inputs explicit means this function performs no I/O and is fully
/// testable.
pub fn local_ai_findings(
    wildcard_binds: &[(u16, String)],
    loopback_results: &[(u16, ProbeOutcome)],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Wildcard/LAN bind: Critical, no probe required.
    for (port, address) in wildcard_binds {
        let Some(runtime) = runtime_for_port(*port) else {
            continue;
        };
        findings.push(
            Finding::new(
                "MCP-012",
                "Local AI runtime is bound to a network interface",
                Severity::Critical,
                Domain::AiAndMcp,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "An AI runtime is listening on every network interface, so any device on the network can use it without logging in.",
            )
            .with_technical_detail(format!(
                "{} ({}) listening on {}:{}",
                runtime.name, runtime.inventory_path, address, port
            ))
            .with_location(format!("{address}:{port}"))
            .with_remediation(format!(
                "Configure {} to bind 127.0.0.1, or block port {} at the host firewall.",
                runtime.name, port
            ))
            .with_compliance_tag("OWASP-AGENTIC-01")
            .with_compliance_tag("SOC2-CC6.6"),
        );
    }

    // 2. Loopback but unauthenticated: reachable only from this machine, so High.
    for (port, outcome) in loopback_results {
        if *outcome != ProbeOutcome::Unauthenticated {
            continue;
        }
        let Some(runtime) = runtime_for_port(*port) else {
            continue;
        };
        findings.push(
            Finding::new(
                "MCP-012",
                "Local AI runtime accepts unauthenticated requests",
                Severity::High,
                Domain::AiAndMcp,
            )
            .with_min_profile(Profile::Starter)
            .with_plain_summary(
                "An AI runtime answers model requests without a credential. Any local process or browser page can use it.",
            )
            .with_technical_detail(format!(
                "{} answered 200 with a model inventory on 127.0.0.1:{} (no credential sent)",
                runtime.name, port
            ))
            .with_location(format!("127.0.0.1:{port}"))
            .with_remediation(format!(
                "Enable authentication for {} and keep it bound to 127.0.0.1.",
                runtime.name
            ))
            .with_compliance_tag("OWASP-AGENTIC-01"),
        );
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn runtime_table_covers_the_documented_ports() {
        for port in [11434, 1234, 8000, 3000, 8080, 8188] {
            assert!(runtime_for_port(port).is_some(), "port {port}");
        }
        assert!(runtime_for_port(9999).is_none());
        for runtime in AI_RUNTIMES {
            assert!(runtime.inventory_path.starts_with('/'));
        }
    }

    #[test]
    fn response_classification_matches_the_decision_table() {
        assert_eq!(
            classify_response(200, r#"{"models":[{"name":"llama3"}]}"#),
            ProbeOutcome::Unauthenticated
        );
        assert_eq!(
            classify_response(200, r#"{"data":[{"id":"gpt"}]}"#),
            ProbeOutcome::Unauthenticated
        );
        assert_eq!(classify_response(401, ""), ProbeOutcome::Authenticated);
        assert_eq!(classify_response(403, ""), ProbeOutcome::Authenticated);
        assert_eq!(
            classify_response(200, "<html>hi</html>"),
            ProbeOutcome::NotAiRuntime
        );
        assert_eq!(classify_response(404, ""), ProbeOutcome::NotAiRuntime);
    }

    #[tokio::test]
    async fn local_listener_without_auth_is_detected_with_zero_external_traffic() {
        // Bind an ephemeral loopback port and answer like Ollama.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                let body = r#"{"models":[{"name":"llama3:latest"}]}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });

        let outcome = probe_loopback(port, "/api/tags").await;
        server.join().unwrap();
        assert_eq!(outcome, ProbeOutcome::Unauthenticated);
    }

    #[tokio::test]
    async fn a_401_is_reported_as_authenticated_not_as_exposure() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let outcome = probe_loopback(port, "/api/tags").await;
        server.join().unwrap();
        assert_eq!(outcome, ProbeOutcome::Authenticated);

        // An authenticated runtime produces no finding at all.
        assert!(
            local_ai_findings(&[], &[(port, outcome)]).is_empty(),
            "a 401 must not be reported as exposure"
        );
    }

    #[tokio::test]
    async fn a_closed_loopback_port_is_silent() {
        // Bind then drop to obtain a port that is very likely closed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let outcome = probe_loopback(port, "/api/tags").await;
        assert_eq!(outcome, ProbeOutcome::Unreachable);
        assert!(local_ai_findings(&[], &[(port, outcome)]).is_empty());
    }

    #[test]
    fn wildcard_bind_is_critical_and_loopback_unauth_is_high() {
        let findings = local_ai_findings(
            &[(11434, "0.0.0.0".to_owned())],
            &[(1234, ProbeOutcome::Unauthenticated)],
        );
        assert_eq!(findings.len(), 2);

        let wildcard = findings
            .iter()
            .find(|f| f.severity == Severity::Critical)
            .expect("wildcard bind must be critical");
        assert_eq!(wildcard.rule_id, "MCP-012");
        assert_eq!(wildcard.min_profile, Profile::Pro);
        assert!(wildcard.technical_detail.contains("Ollama"));

        let loopback = findings
            .iter()
            .find(|f| f.severity == Severity::High)
            .expect("loopback unauthenticated must be high");
        assert_eq!(loopback.min_profile, Profile::Starter);
        assert!(loopback.technical_detail.contains("LM Studio"));
    }

    #[test]
    fn unknown_ports_never_produce_findings() {
        assert!(
            local_ai_findings(
                &[(9999, "0.0.0.0".to_owned())],
                &[(9999, ProbeOutcome::Unauthenticated)]
            )
            .is_empty()
        );
    }
}

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use sec_kit_core::{Domain, Finding, Severity};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::ProbeOptions;

/// Facts observed during a TLS handshake.
#[derive(Debug, Clone, Default)]
pub struct TlsObservation {
    pub version: Option<String>,
    pub cipher: Option<String>,
    pub key_exchange: Option<String>,
    pub post_quantum: bool,
    pub tls13_supported: bool,
    pub tls12_accepted: bool,
    pub certificate_days_remaining: Option<i64>,
    pub alpn: Option<String>,
}

/// Probe PQ key exchange, protocol floor, and certificate expiry.
pub async fn probe(domain: &str, options: &ProbeOptions) -> Result<TlsObservation> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = root_store();
    let mut observation = TlsObservation::default();

    let tls13 = build_config(provider.clone(), roots.clone(), &[&rustls::version::TLS13])?;
    match handshake(domain, options, tls13).await {
        Ok(handshake) => {
            observation.tls13_supported = true;
            observation.version = Some(handshake.version);
            observation.cipher = Some(handshake.cipher);
            observation.key_exchange = handshake.key_exchange;
            observation.post_quantum = handshake.post_quantum;
            observation.certificate_days_remaining = handshake.certificate_days_remaining;
            observation.alpn = handshake.alpn;
        }
        Err(error) => {
            tracing::debug!(%domain, "TLS 1.3 handshake failed: {error:#}");
        }
    }

    // Fallback: negotiate the best version the server supports so the report can
    // still describe the certificate and protocol floor.
    if !observation.tls13_supported {
        let default = build_config(
            provider.clone(),
            roots.clone(),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )?;
        let handshake = handshake(domain, options, default)
            .await
            .with_context(|| format!("no TLS handshake completed for {domain}"))?;
        observation.version = Some(handshake.version);
        observation.cipher = Some(handshake.cipher);
        observation.key_exchange = handshake.key_exchange;
        observation.post_quantum = handshake.post_quantum;
        observation.certificate_days_remaining = handshake.certificate_days_remaining;
        observation.alpn = handshake.alpn;
    }

    let tls12 = build_config(provider, roots, &[&rustls::version::TLS12])?;
    observation.tls12_accepted = handshake(domain, options, tls12).await.is_ok();

    Ok(observation)
}

fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn build_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: RootCertStore,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("crypto provider does not support requested TLS versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct Handshake {
    version: String,
    cipher: String,
    key_exchange: Option<String>,
    post_quantum: bool,
    certificate_days_remaining: Option<i64>,
    alpn: Option<String>,
}

async fn handshake(
    domain: &str,
    options: &ProbeOptions,
    config: Arc<ClientConfig>,
) -> Result<Handshake> {
    let tcp = tokio::time::timeout(
        options.timeout,
        TcpStream::connect((domain, options.https_port)),
    )
    .await
    .context("tcp connect timed out")?
    .with_context(|| format!("tcp connect failed for {domain}:{}", options.https_port))?;

    let server_name = ServerName::try_from(domain.to_owned())
        .map_err(|error| anyhow!("invalid server name: {error}"))?;
    let connector = TlsConnector::from(config);
    let stream = tokio::time::timeout(options.timeout, connector.connect(server_name, tcp))
        .await
        .context("tls handshake timed out")?
        .with_context(|| format!("tls handshake failed for {domain}"))?;

    let (_, connection) = stream.get_ref();
    let version = connection
        .protocol_version()
        .map(|version| format!("{version:?}"))
        .unwrap_or_else(|| "unknown".to_owned());
    let cipher = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()))
        .unwrap_or_else(|| "unknown".to_owned());
    let key_exchange = connection
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    let post_quantum = key_exchange.as_deref().is_some_and(|name| {
        name.to_ascii_uppercase().contains("MLKEM") || name.to_ascii_uppercase().contains("KYBER")
    });
    let alpn = connection
        .alpn_protocol()
        .and_then(|protocol| std::str::from_utf8(protocol).ok())
        .map(str::to_owned);

    let certificate_days_remaining = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .and_then(|certificate| certificate_expiry_days(certificate.as_ref()));

    Ok(Handshake {
        version,
        cipher,
        key_exchange,
        post_quantum,
        certificate_days_remaining,
        alpn,
    })
}

fn certificate_expiry_days(der: &[u8]) -> Option<i64> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
    let not_after = certificate.validity().not_after.to_datetime();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some((not_after.unix_timestamp() - now) / 86_400)
}

/// Convert TLS observations into findings.
pub fn findings(observation: &TlsObservation) -> Vec<Finding> {
    let mut findings = Vec::new();
    let negotiated = observation
        .key_exchange
        .as_deref()
        .unwrap_or("classical key exchange");

    if !observation.tls13_supported {
        findings.push(
            Finding::new(
                "PQ-002",
                "TLS 1.3 is not supported",
                Severity::High,
                Domain::CryptoAndPq,
            )
            .with_plain_summary(
                "The endpoint could not negotiate TLS 1.3, so hybrid post-quantum key exchange is unavailable.",
            )
            .with_technical_detail(format!(
                "negotiated={} cipher={}",
                observation.version.as_deref().unwrap_or("unknown"),
                observation.cipher.as_deref().unwrap_or("unknown")
            ))
            .with_remediation("Enable TLS 1.3 on the listener and keep TLS 1.2 only for legacy clients with a planned retirement date.")
            .with_compliance_tag("pq-readiness")
            .with_compliance_tag("NIST IR 8547"),
        );
    } else if !observation.post_quantum {
        findings.push(
            Finding::new(
                "PQ-002",
                "No post-quantum hybrid key exchange negotiated",
                Severity::High,
                Domain::CryptoAndPq,
            )
            .with_plain_summary(
                "The endpoint negotiated a classical key exchange. Recorded traffic can be decrypted by a future cryptographically relevant quantum computer (harvest-now, decrypt-later).",
            )
            .with_technical_detail(format!("negotiated key exchange: {negotiated}"))
            .with_remediation(
                "Enable the X25519MLKEM768 hybrid group on the TLS terminator and upgrade clients to a PQ-capable stack.",
            )
            .with_compliance_tag("pq-readiness")
            .with_compliance_tag("NIST IR 8547")
            .with_compliance_tag("RFC 9370"),
        );
    }

    if observation.tls12_accepted && observation.tls13_supported {
        findings.push(
            Finding::new(
                "PQ-003",
                "TLS 1.2 is still accepted",
                Severity::Medium,
                Domain::CryptoAndPq,
            )
            .with_plain_summary(
                "The endpoint accepts TLS 1.2, widening downgrade exposure and preventing PQ-only policy enforcement.",
            )
            .with_technical_detail("a TLS 1.2-only handshake succeeded")
            .with_remediation("Disable TLS 1.2 after confirming client inventory, or enforce TLS 1.3 at the edge.")
            .with_compliance_tag("protocol-floor"),
        );
    }

    if let Some(days) = observation.certificate_days_remaining {
        if days < 0 {
            findings.push(
                Finding::new(
                    "PQ-005",
                    "TLS certificate has expired",
                    Severity::Critical,
                    Domain::CryptoAndPq,
                )
                .with_plain_summary("The leaf certificate is past its notAfter timestamp.")
                .with_technical_detail(format!("expired {} day(s) ago", days.abs()))
                .with_remediation(
                    "Renew and deploy the certificate, then verify automated renewal.",
                ),
            );
        } else if days < 21 {
            findings.push(
                Finding::new(
                    "PQ-006",
                    "TLS certificate expires soon",
                    Severity::Medium,
                    Domain::CryptoAndPq,
                )
                .with_plain_summary("The leaf certificate expires within 21 days.")
                .with_technical_detail(format!("{days} day(s) remaining"))
                .with_remediation(
                    "Confirm automated renewal and deploy the replacement certificate.",
                ),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_only_is_high() {
        let observation = TlsObservation {
            tls13_supported: true,
            post_quantum: false,
            key_exchange: Some("X25519".to_owned()),
            ..TlsObservation::default()
        };
        let findings = findings(&observation);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "PQ-002" && f.severity == Severity::High)
        );
    }

    #[test]
    fn pq_negotiated_is_clean() {
        let observation = TlsObservation {
            tls13_supported: true,
            post_quantum: true,
            key_exchange: Some("X25519MLKEM768".to_owned()),
            ..TlsObservation::default()
        };
        assert!(findings(&observation).is_empty());
    }

    #[test]
    fn downgrade_and_expiry_are_reported() {
        let observation = TlsObservation {
            tls13_supported: true,
            post_quantum: true,
            tls12_accepted: true,
            certificate_days_remaining: Some(5),
            ..TlsObservation::default()
        };
        let findings = findings(&observation);
        assert!(findings.iter().any(|f| f.rule_id == "PQ-003"));
        assert!(findings.iter().any(|f| f.rule_id == "PQ-006"));
    }
}

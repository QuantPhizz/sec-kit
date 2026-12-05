// sec-kit:ignore-file — this file defines the detection patterns and their fixtures.
use std::collections::BTreeMap;
use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity, is_sensitive_key};

/// A line-oriented static rule.
pub struct ContentRule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub domain: Domain,
    pub needles: &'static [&'static str],
    /// When true, every needle must be present on the same line.
    pub require_all: bool,
    pub remediation: &'static str,
    pub tag: &'static str,
}

pub const RULES: &[ContentRule] = &[
    ContentRule {
        id: "SECRET-001",
        title: "Private key material is committed",
        severity: Severity::Critical,
        domain: Domain::SecretsAtRest,
        needles: &["-----begin", "private key-----"],
        require_all: true,
        remediation: "Remove the key from history, rotate it, and store it in the OS keychain or a secrets manager.",
        tag: "secret-material",
    },
    ContentRule {
        id: "PQ-007",
        title: "MD5 is used",
        severity: Severity::High,
        domain: Domain::CryptoAndPq,
        needles: &["md5"],
        require_all: false,
        remediation: "Replace MD5 with SHA-256 or BLAKE3; use Argon2id for password hashing.",
        tag: "weak-hash",
    },
    ContentRule {
        id: "PQ-008",
        title: "SHA-1 is used",
        severity: Severity::High,
        domain: Domain::CryptoAndPq,
        needles: &["sha1", "sha-1"],
        require_all: false,
        remediation: "Replace SHA-1 with SHA-256 or SHA-3 and re-issue any signatures.",
        tag: "weak-hash",
    },
    ContentRule {
        id: "PQ-010",
        title: "Legacy symmetric cipher is used",
        severity: Severity::High,
        domain: Domain::CryptoAndPq,
        needles: &["des-cbc", "des-ede", "3des", "rc4"],
        require_all: false,
        remediation: "Use AES-256-GCM or ChaCha20-Poly1305.",
        tag: "weak-cipher",
    },
    ContentRule {
        id: "PQ-009",
        title: "TLS certificate validation is disabled",
        severity: Severity::Critical,
        domain: Domain::CryptoAndPq,
        needles: &[
            "rejectunauthorized: false",
            "rejectunauthorized:false",
            "node_tls_reject_unauthorized=0",
            "insecureskipverify",
            "verify=false",
            "verify_ssl = false",
            "cert_none",
            "ssl_verify_none",
            "trustall",
            "--insecure",
            "danger_accept_invalid_certs",
        ],
        require_all: false,
        remediation: "Enable certificate and hostname validation; pin a CA only when it is operationally justified.",
        tag: "transport",
    },
    ContentRule {
        id: "NET-002",
        title: "Service binds to all interfaces",
        severity: Severity::Medium,
        domain: Domain::EdgeAndTls,
        needles: &["0.0.0.0"],
        require_all: false,
        remediation: "Bind to 127.0.0.1 or a specific private interface and restrict the port with a firewall.",
        tag: "exposure",
    },
    ContentRule {
        id: "CODE-005",
        title: "CORS allows any origin",
        severity: Severity::Medium,
        domain: Domain::OsHygiene,
        needles: &["access-control-allow-origin", "*"],
        require_all: true,
        remediation: "Use an explicit origin allowlist and never combine a wildcard with credentials.",
        tag: "cors",
    },
    ContentRule {
        id: "CODE-007",
        title: "Container runs with privileged access",
        severity: Severity::Critical,
        domain: Domain::CodeSecurity,
        needles: &["--privileged", "privileged: true", "privileged:true"],
        require_all: false,
        remediation: "Remove `privileged` and grant only the specific capabilities or devices required.",
        tag: "container",
    },
    ContentRule {
        id: "CODE-008",
        title: "Docker socket is mounted",
        severity: Severity::Critical,
        domain: Domain::CodeSecurity,
        needles: &["/var/run/docker.sock", "docker.sock"],
        require_all: false,
        remediation: "Do not mount the Docker socket; use a scoped API proxy or rootless builder.",
        tag: "container",
    },
    ContentRule {
        id: "CODE-009",
        title: "Container shares a host namespace",
        severity: Severity::High,
        domain: Domain::CodeSecurity,
        needles: &["network_mode: host", "pid: host", "ipc: host"],
        require_all: false,
        remediation: "Remove host namespace sharing and publish only the required ports.",
        tag: "container",
    },
    ContentRule {
        id: "CODE-010",
        title: "Container adds a powerful capability",
        severity: Severity::High,
        domain: Domain::CodeSecurity,
        needles: &["sys_admin", "cap_add"],
        require_all: false,
        remediation: "Drop all capabilities and add back only the minimum set.",
        tag: "container",
    },
];

struct Hit {
    rule: &'static ContentRule,
    line: usize,
    snippet: String,
    count: usize,
}

/// Scan one text file for static rules and literal credentials.
pub fn scan_text(relative: &Path, text: &str) -> Vec<Finding> {
    if text
        .lines()
        .take(5)
        .any(|line| line.to_ascii_lowercase().contains("sec-kit:ignore-file"))
    {
        return Vec::new();
    }

    let mut hits: BTreeMap<&'static str, Hit> = BTreeMap::new();
    let mut credential: Option<Hit> = None;

    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let lower = line.to_ascii_lowercase();
        if lower.contains("sec-kit:ignore") {
            continue;
        }

        for rule in RULES {
            let matched = if rule.require_all {
                rule.needles.iter().all(|needle| lower.contains(needle))
            } else {
                rule.needles.iter().any(|needle| lower.contains(needle))
            };
            if !matched {
                continue;
            }
            let snippet = if rule.id == "SECRET-001" {
                "private key block detected".to_owned()
            } else {
                truncate(line.trim(), 160)
            };
            hits.entry(rule.id)
                .and_modify(|hit| hit.count += 1)
                .or_insert(Hit {
                    rule,
                    line: line_number,
                    snippet,
                    count: 1,
                });
        }

        if credential.is_none()
            && let Some(key) = literal_credential_key(line)
        {
            credential = Some(Hit {
                rule: &CREDENTIAL_RULE,
                line: line_number,
                snippet: format!("literal value assigned to `{key}`"),
                count: 1,
            });
        }
    }

    let mut findings: Vec<Finding> = hits
        .into_values()
        .chain(credential)
        .map(|hit| {
            let mut finding = Finding::new(
                hit.rule.id,
                hit.rule.title,
                hit.rule.severity,
                hit.rule.domain,
            )
            .with_plain_summary(hit.rule.remediation)
            .with_technical_detail(format!(
                "{}:{} {}{}",
                relative.display(),
                hit.line,
                hit.snippet,
                if hit.count > 1 {
                    format!(" (+{} more)", hit.count - 1)
                } else {
                    String::new()
                }
            ))
            .with_location(format!("{}:{}", relative.display(), hit.line))
            .with_remediation(hit.rule.remediation)
            .with_compliance_tag(hit.rule.tag);
            if hit.rule.id == "SECRET-001" {
                finding = finding.with_compliance_tag("rotate-immediately");
            }
            finding
        })
        .collect();

    for finding in &mut findings {
        finding.min_profile = min_profile_for(&finding.rule_id);
    }
    findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    findings
}

/// Minimum profile tier per static rule (Spec 02 §6.2).
pub fn min_profile_for(rule_id: &str) -> Profile {
    if rule_id.starts_with("CODE-") || rule_id.starts_with("PQ-") {
        Profile::Pro
    } else if rule_id.starts_with("FINOPS-") {
        Profile::Agency
    } else {
        Profile::Starter
    }
}

const CREDENTIAL_RULE: ContentRule = ContentRule {
    id: "SECRET-001",
    title: "Literal credential is hardcoded",
    severity: Severity::Critical,
    domain: Domain::SecretsAtRest,
    needles: &[],
    require_all: false,
    remediation: "Remove the literal, rotate the credential, and load it from the OS keychain or a secrets manager.",
    tag: "hardcoded-secret",
};

fn literal_credential_key(line: &str) -> Option<String> {
    // `=>` is a match arm or arrow body, not an assignment.
    if line.contains("=>") {
        return None;
    }
    let (key, value) = line.split_once(['=', ':'])?;
    let key = key
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == '-' || c == ' ');
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    if !is_sensitive_key(key) {
        return None;
    }
    let value = value
        .trim()
        .trim_start_matches(['"', '\''])
        .trim_end_matches(['"', '\'', ',', ';'])
        .trim();
    if value.len() < 8 || is_placeholder(value) {
        return None;
    }
    Some(key.to_owned())
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "$",
        "{",
        "<",
        "your",
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "redacted",
        "xxxx",
        "****",
        "...",
        "process.env",
        "env(",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn truncate(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_owned();
    }
    let mut truncated: String = value.chars().take(limit).collect();
    truncated.push('…');
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_weak_crypto_and_tls_bypass() {
        let text = "let digest = md5::compute(data);\nlet client = reqwest::Client::builder().danger_accept_invalid_certs(true);\n";
        let findings = scan_text(Path::new("src/net.rs"), text);
        assert!(findings.iter().any(|f| f.rule_id == "PQ-007"));
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "PQ-009" && f.severity == Severity::Critical)
        );
    }

    #[test]
    fn flags_private_key_without_leaking_body() {
        let text =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        let findings = scan_text(Path::new("keys/id_rsa"), text);
        let finding = findings.iter().find(|f| f.rule_id == "SECRET-001").unwrap();
        assert!(!format!("{finding:?}").contains("MIIEowIBAAKCAQEA"));
    }

    #[test]
    fn flags_literal_credentials_but_not_placeholders() {
        let text = "password = \"hunter2supersecret\"\napi_key: \"${OPENAI_API_KEY}\"\n";
        let findings = scan_text(Path::new("config.py"), text);
        let finding = findings.iter().find(|f| f.rule_id == "SECRET-001").unwrap();
        assert!(finding.technical_detail.as_str().contains("password"));
        assert!(!format!("{finding:?}").contains("hunter2"));
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "SECRET-001")
                .count(),
            1
        );
    }

    #[test]
    fn flags_container_escapes() {
        let text = "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n";
        let findings = scan_text(Path::new("docker-compose.yml"), text);
        assert!(findings.iter().any(|f| f.rule_id == "CODE-007"));
        assert!(findings.iter().any(|f| f.rule_id == "CODE-008"));
    }

    #[test]
    fn dedupes_per_rule_per_file() {
        let text = "md5(a)\nmd5(b)\nmd5(c)\n";
        let findings = scan_text(Path::new("a.rs"), text);
        let md5: Vec<_> = findings.iter().filter(|f| f.rule_id == "PQ-007").collect();
        assert_eq!(md5.len(), 1);
        assert!(md5[0].technical_detail.as_str().contains("+2 more"));
    }

    #[test]
    fn inline_suppression_skips_line_and_file() {
        let text = "let digest = md5(x); // sec-kit:ignore fixture\nlet other = sha1(y);\n";
        let findings = scan_text(Path::new("a.rs"), text);
        assert!(!findings.iter().any(|f| f.rule_id == "PQ-007"));
        assert!(findings.iter().any(|f| f.rule_id == "PQ-008"));

        let ignored = "// sec-kit:ignore-file\nlet digest = md5(x);\n";
        assert!(scan_text(Path::new("b.rs"), ignored).is_empty());
    }

    #[test]
    fn clean_file_has_no_findings() {
        let text = "fn main() { println!(\"hello\"); }\n";
        assert!(scan_text(Path::new("src/main.rs"), text).is_empty());
    }
}

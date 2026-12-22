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
    /// True when at least one matched line has a deterministic literal fix.
    auto_fixable: bool,
}

fn is_comment_line(relative: &Path, line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }

    let ext = relative
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let file_name = relative
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();

    let slash_lang = matches!(
        ext.as_str(),
        "rs" | "go"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "swift"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "php"
            | "tf"
            | "hcl"
    );
    let hash_lang = matches!(
        ext.as_str(),
        "py" | "rb"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "yml"
            | "yaml"
            | "toml"
            | "tf"
            | "hcl"
            | "conf"
            | "ini"
            | "env"
    ) || file_name == "dockerfile"
        || file_name.starts_with("dockerfile.")
        || file_name.ends_with(".dockerfile");

    let is_slash_comment = slash_lang
        && (trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with("* ")
            || trimmed == "*"
            || trimmed.starts_with("*/"));
    let is_hash_comment = hash_lang && trimmed.starts_with('#');
    let is_sql_comment = ext == "sql" && trimmed.starts_with("--");

    is_slash_comment || is_hash_comment || is_sql_comment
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
    let mut provider: Option<Hit> = None;

    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let lower = line.to_ascii_lowercase();
        if lower.contains("sec-kit:ignore") {
            continue;
        }

        let comment_line = is_comment_line(relative, line);
        let provider_detail = provider_secret_detail(line, line_number);
        if let Some(detail) = &provider_detail {
            match provider.as_mut() {
                Some(hit) => hit.count += 1,
                None => {
                    provider = Some(Hit {
                        rule: &PROVIDER_TOKEN_RULE,
                        line: line_number,
                        snippet: detail.clone(),
                        count: 1,
                        auto_fixable: false,
                    });
                }
            }
        }

        for rule in RULES {
            if comment_line && rule.domain != Domain::SecretsAtRest {
                continue;
            }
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
            let fixable = sec_kit_core::has_flippable_tls_literal(line);
            hits.entry(rule.id)
                .and_modify(|hit| {
                    hit.count += 1;
                    hit.auto_fixable |= fixable;
                })
                .or_insert(Hit {
                    rule,
                    line: line_number,
                    snippet,
                    count: 1,
                    auto_fixable: fixable,
                });
        }

        if provider_detail.is_none()
            && credential.is_none()
            && let Some(key) = literal_credential_key(line)
        {
            credential = Some(Hit {
                rule: &CREDENTIAL_RULE,
                line: line_number,
                snippet: format!("literal value assigned to `{key}`"),
                count: 1,
                auto_fixable: false,
            });
        }
    }

    let mut findings: Vec<Finding> = hits
        .into_values()
        .chain(credential)
        .chain(provider)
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
            if hit.rule.id == "SECRET-001" || hit.rule.id == "SECRET-003" {
                finding = finding.with_compliance_tag("rotate-immediately");
            }
            // Only `.env` findings have a deterministic keychain/gitignore fix;
            // a token embedded in source code needs a human edit.
            let env_secret =
                matches!(hit.rule.id, "SECRET-001" | "SECRET-003") && is_env_file(relative);
            if env_secret || (hit.rule.id == "PQ-009" && hit.auto_fixable) {
                finding = finding.auto_fixable();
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

const PROVIDER_TOKEN_RULE: ContentRule = ContentRule {
    id: "SECRET-003",
    title: "Provider API key or token is committed",
    severity: Severity::Critical,
    domain: Domain::SecretsAtRest,
    needles: &[],
    require_all: false,
    remediation: "Revoke and rotate the token with the provider, then load it from the OS keychain with `sec-kit apply --action keychain-migrator`.",
    tag: "provider-token",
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

/// `SECRET-003` detail for a single line: a recognized provider token, or a
/// high-entropy literal bound to a sensitive key name.
fn provider_secret_detail(line: &str, line_number: usize) -> Option<String> {
    // `sec-kit://keychain/<KEY>` references are the remediated form.
    if line.contains("sec-kit://keychain") {
        return None;
    }
    if let Some(kind) = provider_token_kind(line) {
        return Some(format!("{kind} token detected on line {line_number}"));
    }
    high_entropy_assignment(line)
}

fn is_env_file(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name == ".env" || name.starts_with(".env.")
}

fn provider_token_kind(line: &str) -> Option<&'static str> {
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let at_boundary = index == 0 || !is_token_byte(bytes[index - 1]);
        if at_boundary
            && let Some((kind, len)) = sec_kit_core::match_secret_token_kind(&bytes[index..])
        {
            let matched = &line[index..index + len];
            if !is_placeholder(matched) {
                return Some(kind);
            }
            index += len;
            continue;
        }
        index += 1;
    }
    None
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn high_entropy_assignment(line: &str) -> Option<String> {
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
        || !is_sensitive_key(key)
    {
        return None;
    }
    let value = value
        .trim()
        .trim_start_matches(['"', '\''])
        .trim_end_matches(['"', '\'', ',', ';'])
        .trim();
    if is_placeholder(value) || !sec_kit_core::looks_like_high_entropy_secret(value) {
        return None;
    }
    Some(format!("high-entropy value assigned to `{key}`"))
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

    #[test]
    fn secret_003_detects_provider_tokens_without_leaking_values() {
        let samples = [
            format!(
                "const A = \"sk-proj-{}\";\n",
                "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
            ),
            format!(
                "const B = \"sk-ant-{}\";\n",
                "api03_AbCdEfGhIjKlMnOpQrStUvWx"
            ),
            format!(
                "const C = \"ghp_{}\";\n",
                "AbCdEf1234567890GhIjKlMnOpQrStUv"
            ),
            format!(
                "const D = \"github_pat_{}\";\n",
                "11AAAAAA0_abcdefghijklmnopqrstuvwxyz1234"
            ),
            format!("const E = \"AKIA{}\";\n", "3X8K9P2M4Q7R5T1V"),
            format!(
                "const F = \"sk_live_{}\";\n",
                "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"
            ),
        ];
        for (idx, body) in samples.iter().enumerate() {
            let findings = scan_text(Path::new("src/config.ts"), body);
            let hit = findings
                .iter()
                .find(|f| f.rule_id == "SECRET-003")
                .unwrap_or_else(|| panic!("sample {idx} missed SECRET-003: {findings:?}"));
            assert_eq!(hit.severity, Severity::Critical);
            assert!(
                !hit.auto_fixable,
                "source file hit should not be auto-fixable"
            );
            let rendered = format!("{:?}", hit.sanitized());
            assert!(!rendered.contains("a1B2c3D4"), "{rendered}");
            assert!(!rendered.contains("3X8K9P2M4"), "{rendered}");
            assert!(!rendered.contains("51AbCdEf"), "{rendered}");
        }
    }

    #[test]
    fn pq_009_is_auto_fixable_only_for_rewritable_literals() {
        let flippable = scan_text(
            Path::new("client.rs"),
            "let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build();\n",
        );
        let hit = flippable
            .iter()
            .find(|f| f.rule_id == "PQ-009")
            .expect("PQ-009 should fire");
        assert!(
            hit.auto_fixable,
            "a literal flip has a deterministic remediator"
        );

        // Forms that need judgement must stay manual.
        for source in [
            "NODE_TLS_REJECT_UNAUTHORIZED=0\n",
            "ctx = ssl.create_default_context(); ctx.verify_mode = ssl.CERT_NONE\n",
        ] {
            let findings = scan_text(Path::new("client.py"), source);
            for finding in findings.iter().filter(|f| f.rule_id == "PQ-009") {
                assert!(
                    !finding.auto_fixable,
                    "`{source}` must not be marked auto-fixable"
                );
            }
        }
    }

    #[test]
    fn secret_003_in_source_code_is_not_auto_fixable() {
        let source = format!(
            "const K: &str = \"sk-proj-{}\";\n",
            "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
        );
        let findings = scan_text(Path::new("src/config.rs"), &source);
        let hit = findings
            .iter()
            .find(|f| f.rule_id == "SECRET-003")
            .expect("provider token should be found");
        assert!(
            !hit.auto_fixable,
            "an in-source token needs a human edit, not an automatic rewrite"
        );
    }

    #[test]
    fn secret_003_skips_placeholders_and_marks_env_auto_fixable() {
        let placeholder = "OPENAI_API_KEY=sk-proj-your-api-key-example-placeholder-value\n";
        let clean = scan_text(Path::new(".env"), placeholder);
        assert!(
            !clean.iter().any(|f| f.rule_id == "SECRET-003"),
            "{clean:?}"
        );

        let real_env = format!(
            "OPENAI_API_KEY=sk-proj-{}\n",
            "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1H"
        );
        let hits = scan_text(Path::new(".env"), &real_env);
        let hit = hits.iter().find(|f| f.rule_id == "SECRET-003").unwrap();
        assert!(hit.auto_fixable, ".env SECRET-003 should be auto_fixable");
        assert!(
            hit.compliance_tags
                .iter()
                .any(|t| t == "rotate-immediately")
        );
    }

    #[test]
    fn non_secret_rules_ignore_comment_lines() {
        let rust_comments = concat!(
            "//! privileged: true\n",
            "/// verify=False\n",
            "// sha1\n",
            "/* 0.0.0.0 */\n",
            " * 0.0.0.0\n",
            "*/\n",
        );
        assert!(scan_text(Path::new("src/lib.rs"), rust_comments).is_empty());

        let rust_code = concat!(
            "let a = \"privileged: true\";\n",
            "let b = \"verify=False\";\n",
            "let c = sha1(x);\n",
            "let d = \"0.0.0.0\";\n",
        );
        let rust_hits = scan_text(Path::new("src/lib.rs"), rust_code);
        for rule_id in ["CODE-007", "PQ-009", "PQ-008", "NET-002"] {
            assert!(
                rust_hits.iter().any(|f| f.rule_id == rule_id),
                "expected {rule_id} in uncommented rust code: {rust_hits:?}"
            );
        }

        assert!(scan_text(Path::new("docker-compose.yml"), "# privileged: true\n").is_empty());
        assert!(
            scan_text(Path::new("docker-compose.yml"), "privileged: true\n")
                .iter()
                .any(|f| f.rule_id == "CODE-007")
        );

        assert!(scan_text(Path::new("client.py"), "# verify=False\n").is_empty());
        assert!(
            scan_text(Path::new("client.py"), "requests.get(u, verify=False)\n")
                .iter()
                .any(|f| f.rule_id == "PQ-009")
        );

        assert!(scan_text(Path::new("init.sql"), "-- 0.0.0.0\n").is_empty());
        assert!(
            scan_text(Path::new("init.sql"), "GRANT ALL TO 'app'@'0.0.0.0';\n")
                .iter()
                .any(|f| f.rule_id == "NET-002")
        );
    }

    #[test]
    fn secret_rules_still_fire_inside_comments() {
        let rust_comment_secret =
            format!("// temp key: sk-proj-{}\n", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4");
        let rust_hits = scan_text(Path::new("src/config.rs"), &rust_comment_secret);
        let secret = rust_hits
            .iter()
            .find(|f| f.rule_id == "SECRET-003")
            .expect("SECRET-003 must still fire inside comments");
        assert_eq!(secret.severity, Severity::Critical);

        let py_comment_key = "# -----BEGIN RSA PRIVATE KEY-----\n";
        let py_hits = scan_text(Path::new("app.py"), py_comment_key);
        let pkey = py_hits
            .iter()
            .find(|f| f.rule_id == "SECRET-001")
            .expect("SECRET-001 must still fire inside comments");
        assert_eq!(pkey.severity, Severity::Critical);
    }
}

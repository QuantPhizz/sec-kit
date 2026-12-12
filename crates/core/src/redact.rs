// sec-kit:ignore-file — this file defines redaction patterns and adversarial fixtures.
//! Deterministic, dependency-free secret and PII scrubbing.
//!
//! This module is the last line of defence before evidence leaves the engine.
//! It intentionally over-redacts rather than risk emitting a credential.

/// Result of scrubbing a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    pub text: String,
    pub redactions: usize,
}

impl Redaction {
    pub fn changed(&self) -> bool {
        self.redactions > 0
    }
}

const MARKER: &str = "<redacted>";
const EMAIL_MARKER: &str = "<redacted:email>";
const IP_MARKER: &str = "<redacted:ip>";
const PEM_MARKER: &str = "<redacted:private-key>";

/// Keys whose values must never survive redaction.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "client_secret",
    "clientsecret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "accesskey",
    "private_key",
    "privatekey",
    "authorization",
    "auth_token",
    "authtoken",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "cookie",
    "set_cookie",
    "session_id",
    "sessionid",
    "credential",
    "credentials",
    "signing_key",
    "encryption_key",
    "master_key",
    "bearer",
    "secret_key",
    "secretkey",
    "aws_secret_access_key",
];

/// Spec 02 §3.3 name for the central redaction boundary.
pub fn scrub_sensitive(input: &str) -> Redaction {
    scrub(input)
}

/// Scrub credentials, private keys, emails, home-directory usernames and IPs.
pub fn scrub(input: &str) -> Redaction {
    if input.is_empty() {
        return Redaction {
            text: String::new(),
            redactions: 0,
        };
    }

    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut in_pem = false;

    for line in input.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };

        if in_pem {
            if body.contains("-----END") {
                in_pem = false;
            }
            out.push_str(PEM_MARKER);
            out.push_str(newline);
            continue;
        }

        if starts_private_key_block(body) {
            in_pem = true;
            count += 1;
            out.push_str(PEM_MARKER);
            out.push_str(newline);
            continue;
        }

        let (scrubbed, line_count) = scrub_line(body);
        count += line_count;
        out.push_str(&scrubbed);
        out.push_str(newline);
    }

    Redaction {
        text: out,
        redactions: count,
    }
}

fn starts_private_key_block(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----")
}

fn scrub_line(line: &str) -> (String, usize) {
    let (assigned, mut count) = scrub_assignments(line);
    let (tokens, token_count) = scrub_token_patterns(&assigned);
    count += token_count;
    let (emails, email_count) = scrub_emails(&tokens);
    count += email_count;
    let (paths, path_count) = scrub_home_paths(&emails);
    count += path_count;
    let (ips, ip_count) = scrub_ips(&paths);
    count += ip_count;
    (ips, count)
}

pub fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase()
        .replace('-', "_");
    if normalized.is_empty() {
        return false;
    }
    if SENSITIVE_KEYS
        .iter()
        .any(|candidate| *candidate == normalized)
    {
        return true;
    }
    // Common prefixed forms: `aws_secret_access_key`, `github_token`, `db_password`.
    const SUFFIXES: &[&str] = &[
        "_password",
        "_passwd",
        "_passphrase",
        "_secret",
        "_token",
        "_api_key",
        "_access_key",
        "_private_key",
        "_client_secret",
        "_auth_token",
        "_credential",
        "_credentials",
        "_signing_key",
        "_encryption_key",
        "_master_key",
        "_secret_key",
    ];
    SUFFIXES.iter().any(|suffix| normalized.ends_with(suffix))
}

fn scrub_assignments(line: &str) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut search_from = 0usize;

    while search_from < bytes.len() {
        let Some(offset) = line[search_from..].find([':', '=']) else {
            break;
        };
        let delimiter = search_from + offset;

        // Walk backwards over the key token, allowing whitespace before the delimiter.
        let mut key_end = delimiter;
        while key_end > 0 && (bytes[key_end - 1] == b' ' || bytes[key_end - 1] == b'\t') {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0 {
            let byte = bytes[key_start - 1];
            if byte.is_ascii_alphanumeric()
                || byte == b'_'
                || byte == b'-'
                || byte == b'"'
                || byte == b'\''
                || byte == b'.'
            {
                key_start -= 1;
            } else {
                break;
            }
        }
        let key = &line[key_start..key_end];

        if !is_sensitive_key(key) {
            search_from = delimiter + 1;
            continue;
        }

        let mut value_start = delimiter + 1;
        while value_start < bytes.len()
            && (bytes[value_start] == b' ' || bytes[value_start] == b'\t')
        {
            value_start += 1;
        }
        if value_start >= bytes.len() {
            search_from = delimiter + 1;
            continue;
        }

        // Keychain references are pointers, not secrets: never redact them.
        if line[value_start..].starts_with("sec-kit://keychain/")
            || line[value_start..].starts_with("\"sec-kit://keychain/")
            || line[value_start..].starts_with("'sec-kit://keychain/")
        {
            search_from = delimiter + 1;
            continue;
        }

        out.push_str(&line[cursor..delimiter]);
        out.push(bytes[delimiter] as char);

        let value_end;
        if bytes[value_start] == b'"' || bytes[value_start] == b'\'' {
            let quote = bytes[value_start];
            out.push(quote as char);
            let mut scan = value_start + 1;
            while scan < bytes.len() {
                if bytes[scan] == b'\\' && scan + 1 < bytes.len() {
                    scan += 2;
                    continue;
                }
                if bytes[scan] == quote {
                    break;
                }
                scan += 1;
            }
            out.push_str(MARKER);
            if scan < bytes.len() {
                out.push(quote as char);
                value_end = scan + 1;
            } else {
                value_end = scan;
            }
        } else {
            let mut scan = value_start;
            while scan < bytes.len()
                && !matches!(bytes[scan], b',' | b';' | b'}' | b']' | b')' | b'\r')
            {
                scan += 1;
            }
            out.push_str(MARKER);
            value_end = scan;
        }

        count += 1;
        cursor = value_end;
        search_from = value_end;
    }

    out.push_str(&line[cursor.min(line.len())..]);
    (out, count)
}

fn scrub_token_patterns(line: &str) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut index = 0usize;

    while index < bytes.len() {
        if let Some(length) = match_secret_token(&bytes[index..]) {
            out.push_str("<redacted:token>");
            count += 1;
            index += length;
            continue;
        }
        let ch_len = line[index..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&line[index..index + ch_len]);
        index += ch_len;
    }

    (out, count)
}

fn alnum(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn token_chars(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn consume(bytes: &[u8], start: usize, minimum: usize, allowed: fn(u8) -> bool) -> Option<usize> {
    let mut end = start;
    while end < bytes.len() && allowed(bytes[end]) {
        end += 1;
    }
    (end - start >= minimum).then_some(end)
}

fn match_secret_token(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 {
        return None;
    }

    // AWS access key IDs.
    for prefix in [b"AKIA".as_slice(), b"ASIA".as_slice()] {
        if bytes.starts_with(prefix) {
            let end = consume(bytes, prefix.len(), 16, |b| {
                b.is_ascii_uppercase() || b.is_ascii_digit()
            })?;
            if end == prefix.len() + 16 {
                return Some(end);
            }
        }
    }

    // GitHub tokens.
    for prefix in [
        b"ghp_".as_slice(),
        b"gho_".as_slice(),
        b"ghu_".as_slice(),
        b"ghs_".as_slice(),
        b"ghr_".as_slice(),
    ] {
        if bytes.starts_with(prefix) {
            return consume(bytes, prefix.len(), 20, alnum);
        }
    }
    if bytes.starts_with(b"github_pat_") {
        return consume(bytes, b"github_pat_".len(), 20, token_chars);
    }

    // Anthropic / OpenAI style keys.
    if bytes.starts_with(b"sk-ant-") {
        return consume(bytes, b"sk-ant-".len(), 16, token_chars);
    }
    if bytes.starts_with(b"sk-") {
        return consume(bytes, 3, 20, token_chars);
    }

    // Slack tokens.
    for prefix in [
        b"xoxb-".as_slice(),
        b"xoxp-".as_slice(),
        b"xoxa-".as_slice(),
        b"xoxr-".as_slice(),
        b"xoxs-".as_slice(),
    ] {
        if bytes.starts_with(prefix) {
            return consume(bytes, prefix.len(), 10, |b| {
                b.is_ascii_alphanumeric() || b == b'-'
            });
        }
    }

    // Google API keys.
    if bytes.starts_with(b"AIza") {
        let end = consume(bytes, 4, 35, |b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        })?;
        if end == 4 + 35 {
            return Some(end);
        }
    }

    // Stripe live secret/restricted keys.
    for prefix in [b"sk_live_".as_slice(), b"rk_live_".as_slice()] {
        if bytes.starts_with(prefix) {
            return consume(bytes, prefix.len(), 16, token_chars);
        }
    }

    // SendGrid API keys (`SG.<id>.<secret>`).
    if bytes.starts_with(b"SG.") {
        return consume(bytes, 3, 16, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
        });
    }

    // npm automation/access tokens.
    if bytes.starts_with(b"npm_") {
        return consume(bytes, 4, 20, alnum);
    }

    // Cloudflare scoped API tokens. These carry no distinctive prefix, so
    // require a long, digit-dense segment to avoid matching identifiers.
    if bytes.starts_with(b"cf_")
        && let Some(end) = consume(bytes, 3, 32, token_chars)
    {
        let digits = bytes[3..end]
            .iter()
            .filter(|byte| byte.is_ascii_digit())
            .count();
        if digits >= 6 {
            return Some(end);
        }
    }

    // JSON Web Tokens: three base64url segments.
    if bytes.starts_with(b"eyJ") {
        let first = consume(bytes, 0, 10, |b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        })?;
        if bytes.get(first) == Some(&b'.') {
            let second = consume(bytes, first + 1, 10, |b| {
                b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
            })?;
            if bytes.get(second) == Some(&b'.') {
                let third = consume(bytes, second + 1, 10, |b| {
                    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
                })?;
                return Some(third);
            }
        }
    }

    // Generic bearer credentials.
    if bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"Bearer ") {
        return consume(bytes, 7, 8, token_chars);
    }

    None
}

/// Identify a credential token at the start of `bytes`.
///
/// Returns a stable kind label plus the token length. Both redaction
/// (`scrub_token_patterns`) and `repo-audit` share this table so that every
/// token the audit reports is also guaranteed to be scrubbed.
pub fn match_secret_token_kind(bytes: &[u8]) -> Option<(&'static str, usize)> {
    let length = match_secret_token(bytes)?;
    Some((classify_token_kind(&bytes[..length]), length))
}

fn classify_token_kind(token: &[u8]) -> &'static str {
    if token.starts_with(b"AKIA") || token.starts_with(b"ASIA") {
        "aws-access-key-id"
    } else if token.starts_with(b"github_pat_") {
        "github-pat"
    } else if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|prefix| token.starts_with(prefix.as_bytes()))
    {
        "github-token"
    } else if token.starts_with(b"sk-ant-") {
        "anthropic-api-key"
    } else if token.starts_with(b"sk_live_") || token.starts_with(b"rk_live_") {
        "stripe-secret-key"
    } else if token.starts_with(b"sk-") {
        "openai-api-key"
    } else if token.starts_with(b"xox") {
        "slack-token"
    } else if token.starts_with(b"AIza") {
        "google-api-key"
    } else if token.starts_with(b"cf_") {
        "cloudflare-api-token"
    } else if token.starts_with(b"SG.") {
        "sendgrid-api-key"
    } else if token.starts_with(b"npm_") {
        "npm-token"
    } else if token.starts_with(b"eyJ") {
        "json-web-token"
    } else if token[..7.min(token.len())].eq_ignore_ascii_case(b"Bearer ") {
        "bearer-token"
    } else {
        "generic-token"
    }
}

/// Shannon entropy of `value` in bits per character.
pub fn shannon_entropy_bits_per_char(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in value.bytes() {
        counts[byte as usize] += 1;
    }
    let total = value.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = f64::from(*count) / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Conservative high-entropy secret heuristic used by `SECRET-003`.
///
/// Requires mixed case, digits, a random-looking alphabet, and at least
/// 3.8 bits of entropy per character.
pub fn looks_like_high_entropy_secret(value: &str) -> bool {
    if !(20..=512).contains(&value.len()) {
        return false;
    }
    let mut has_digit = false;
    let mut has_lower = false;
    let mut has_upper = false;
    for byte in value.bytes() {
        match byte {
            b'0'..=b'9' => has_digit = true,
            b'a'..=b'z' => has_lower = true,
            b'A'..=b'Z' => has_upper = true,
            b'_' | b'-' | b'+' | b'/' | b'=' | b'.' => {}
            _ => return false,
        }
    }
    if !(has_digit && has_lower && has_upper) {
        return false;
    }
    shannon_entropy_bits_per_char(value) >= 3.8
}

fn scrub_emails(line: &str) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut index = 0usize;
    let mut last = 0usize;

    while index < bytes.len() {
        if bytes[index] != b'@' {
            index += 1;
            continue;
        }

        let mut local_start = index;
        while local_start > 0 {
            let byte = bytes[local_start - 1];
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-') {
                local_start -= 1;
            } else {
                break;
            }
        }
        if local_start == index {
            index += 1;
            continue;
        }

        let mut domain_end = index + 1;
        while domain_end < bytes.len()
            && (bytes[domain_end].is_ascii_alphanumeric()
                || bytes[domain_end] == b'.'
                || bytes[domain_end] == b'-')
        {
            domain_end += 1;
        }
        let domain = &line[index + 1..domain_end];
        let valid_domain = domain.rsplit_once('.').is_some_and(|(host, tld)| {
            !host.is_empty() && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
        });

        if !valid_domain || local_start < last || is_algorithm_local(&line[local_start..index]) {
            index += 1;
            continue;
        }

        out.push_str(&line[last..local_start]);
        out.push_str(EMAIL_MARKER);
        count += 1;
        last = domain_end;
        index = domain_end;
    }

    out.push_str(&line[last..]);
    (out, count)
}

/// Algorithm identifiers such as `sntrup761x25519-sha512@openssh.com` are not
/// email addresses even though they contain `@`.
fn is_algorithm_local(local: &str) -> bool {
    const MARKERS: &[&str] = &[
        "sha1",
        "sha256",
        "sha384",
        "sha512",
        "mlkem",
        "x25519",
        "curve25519",
        "ed25519",
        "ecdsa",
        "rsa-sha",
        "sntrup",
        "kyber",
    ];
    let lower = local.to_ascii_lowercase();
    MARKERS.iter().any(|marker| lower.contains(marker))
}

fn scrub_home_paths(line: &str) -> (String, usize) {
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut index = 0usize;
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();

    while index < line.len() {
        if !line.is_char_boundary(index) {
            index += 1;
            continue;
        }
        let rest = &line[index..];

        let prefix_len = if rest.starts_with("/Users/") {
            Some(7)
        } else if rest.starts_with("/home/") {
            Some(6)
        } else if lower[index..].starts_with("c:\\users\\")
            || lower[index..].starts_with("c:/users/")
        {
            Some(9)
        } else {
            None
        };

        let Some(prefix_len) = prefix_len else {
            let ch_len = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..ch_len]);
            index += ch_len;
            continue;
        };

        let user_start = index + prefix_len;
        let mut user_end = user_start;
        while user_end < bytes.len()
            && !matches!(
                bytes[user_end],
                b'/' | b'\\' | b' ' | b'\t' | b'\r' | b'"' | b'\'' | b'\n'
            )
        {
            user_end += 1;
        }
        let user = &line[user_start..user_end];
        out.push_str(&line[index..user_start]);
        if user.is_empty() || user == "<user>" || user == "*" {
            out.push_str(user);
        } else {
            out.push_str("<user>");
            count += 1;
        }
        index = user_end;
    }

    (out, count)
}

fn scrub_ips(line: &str) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut index = 0usize;
    let mut last = 0usize;

    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        if index > 0 && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'.') {
            index += 1;
            continue;
        }

        let mut scan = index;
        let mut octets = [0u16; 4];
        let mut octet_count = 0usize;
        let mut valid = true;

        while octet_count < 4 {
            let start = scan;
            let mut value: u16 = 0;
            let mut digits = 0usize;
            while scan < bytes.len() && bytes[scan].is_ascii_digit() && digits < 3 {
                value = value * 10 + u16::from(bytes[scan] - b'0');
                scan += 1;
                digits += 1;
            }
            if digits == 0 || value > 255 || (digits > 1 && bytes[start] == b'0') {
                valid = false;
                break;
            }
            octets[octet_count] = value;
            octet_count += 1;
            if octet_count == 4 {
                break;
            }
            if scan < bytes.len() && bytes[scan] == b'.' {
                scan += 1;
            } else {
                valid = false;
                break;
            }
        }

        if !valid
            || octet_count != 4
            || scan < bytes.len() && (bytes[scan].is_ascii_digit() || bytes[scan] == b'.')
        {
            index = scan.max(index + 1);
            continue;
        }

        let address = &line[index..scan];
        let loopback = octets[0] == 127;
        let unspecified = octets == [0, 0, 0, 0];
        if loopback || unspecified {
            index = scan;
            continue;
        }

        out.push_str(&line[last..index]);
        out.push_str(IP_MARKER);
        count += 1;
        last = scan;
        index = scan;
        let _ = address;
    }

    out.push_str(&line[last..]);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_redacted(input: &str, forbidden: &str) {
        let result = scrub(input);
        assert!(result.changed(), "expected redaction for {input:?}");
        assert!(
            !result.text.contains(forbidden),
            "secret {forbidden:?} leaked: {}",
            result.text
        );
    }

    #[test]
    fn redacts_json_api_keys() {
        assert_redacted(
            r#"{"env": {"OPENAI_API_KEY": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"}}"#,
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
        );
    }

    #[test]
    fn redacts_assignments_without_quotes() {
        assert_redacted("password=hunter2supersecret", "hunter2supersecret");
        assert_redacted("DB_PASSWORD: correct horse battery staple", "correct horse");
    }

    #[test]
    fn redacts_authorization_headers() {
        assert_redacted(
            "authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
            "eyJhbGciOiJIUzI1NiJ9",
        );
    }

    #[test]
    fn redacts_private_key_blocks() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2E\nBBBCCCDDD\n-----END OPENSSH PRIVATE KEY-----";
        let result = scrub(pem);
        assert!(!result.text.contains("AAAAB3NzaC1yc2E"));
        assert!(result.text.contains(PEM_MARKER));
        assert_eq!(result.text.lines().count(), 4);
    }

    #[test]
    fn redacts_known_token_formats() {
        assert_redacted("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE");
        assert_redacted("ghp_abcdefghijklmnopqrstuvwxyz0123", "ghp_");
        assert_redacted("xoxb-123456789012-abcdefghij", "xoxb-");
        assert_redacted("AIzaSyA1234567890abcdefghijklmnopqrstuv", "AIza");
    }

    #[test]
    fn redacts_emails() {
        assert_redacted(
            "contact alice.ops@example.com for access",
            "alice.ops@example.com",
        );
        assert!(!scrub("package@1.2.3").changed());
    }

    #[test]
    fn redacts_home_usernames() {
        let result = scrub("found /Users/shugogeta/Library/key and C:\\Users\\Alice\\AppData");
        assert!(!result.text.contains("shugogeta"));
        assert!(!result.text.contains("Alice"));
        assert!(result.text.contains("/Users/<user>/Library/key"));
    }

    #[test]
    fn redacts_public_ips_but_keeps_loopback() {
        let result = scrub("listening on 0.0.0.0:22 and 192.168.1.44:5432 and 127.0.0.1:8080");
        assert!(!result.text.contains("192.168.1.44"));
        assert!(result.text.contains("127.0.0.1"));
        assert!(result.text.contains("0.0.0.0"));
    }

    #[test]
    fn preserves_ordinary_text() {
        let text = "TLS 1.3 negotiated with X25519MLKEM768; CSP missing frame-ancestors";
        let result = scrub(text);
        assert!(!result.changed());
        assert_eq!(result.text, text);
    }

    #[test]
    fn is_idempotent() {
        let once = scrub("api_key=sk-abcdefghijklmnopqrstuvwxyz and bob@example.com");
        let twice = scrub(&once.text);
        assert_eq!(once.text, twice.text);
    }

    #[test]
    fn key_detection_handles_prefixes() {
        assert!(is_sensitive_key("OPENAI_API_KEY"));
        assert!(is_sensitive_key("aws_secret_access_key"));
        assert!(is_sensitive_key("clientSecret"));
        assert!(!is_sensitive_key("max_tokens"));
        assert!(!is_sensitive_key("token_count"));
        assert!(!is_sensitive_key("public_key"));
    }

    #[test]
    fn redacts_bearer_without_assignment() {
        assert_redacted(
            "sent Bearer abcdef1234567890xyz to upstream",
            "abcdef1234567890xyz",
        );
    }

    #[test]
    fn does_not_treat_ssh_algorithms_as_emails() {
        let text = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";
        assert_eq!(scrub(text).text, text);
    }

    #[test]
    fn preserves_assignment_delimiter() {
        let result = scrub("password=hunter2supersecret");
        assert!(result.text.starts_with("password="), "{}", result.text);
    }

    #[test]
    fn preserves_keychain_references() {
        let text = "OPENAI_API_KEY=sec-kit://keychain/OPENAI_API_KEY";
        let result = scrub(text);
        assert_eq!(result.text, text);
        assert!(!result.changed());
    }

    #[test]
    fn does_not_redact_normal_version_strings() {
        assert!(!scrub("rust 1.88.0 and 2.0.0").changed());
    }
}

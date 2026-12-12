//! Literal TLS-verification opt-outs and their safe counterparts.
//!
//! Shared by `repo-audit` (to decide whether a `PQ-009` finding has a
//! deterministic fix) and `remediate` (to actually perform the flip), so the
//! detection and remediation tables can never drift apart.

/// Insecure literal and the equivalent secure literal.
///
/// Every pair is a whole-token substitution inside an existing expression, so
/// chained calls (`.verify(false).timeout(..)`, `requests.get(url, verify=False, cert=..)`)
/// keep compiling after the rewrite.
pub const TLS_VERIFICATION_FLIPS: &[(&str, &str)] = &[
    (
        ".danger_accept_invalid_certs(true)",
        ".danger_accept_invalid_certs(false)",
    ),
    ("rejectUnauthorized: false", "rejectUnauthorized: true"),
    ("verify=False", "verify=True"),
    ("InsecureSkipVerify: true", "InsecureSkipVerify: false"),
];

/// True when `line` contains at least one literal this project can flip safely.
///
/// `PQ-009` also fires on forms that need judgement rather than a literal swap
/// (`node_tls_reject_unauthorized=0`, `cert_none`, `ssl_verify_none`); those
/// deliberately return `false` so they stay manual.
pub fn has_flippable_tls_literal(line: &str) -> bool {
    TLS_VERIFICATION_FLIPS
        .iter()
        .any(|(insecure, _)| line.contains(insecure))
}

/// Apply every applicable flip to `contents`, returning the rewrite and a count.
pub fn flip_tls_verification(contents: &str) -> (String, usize) {
    let mut out = contents.to_owned();
    let mut count = 0usize;
    for (insecure, secure) in TLS_VERIFICATION_FLIPS {
        let hits = out.matches(insecure).count();
        if hits > 0 {
            out = out.replace(insecure, secure);
            count += hits;
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flippable_detection_covers_exactly_the_rewritable_forms() {
        assert!(has_flippable_tls_literal(
            "client.danger_accept_invalid_certs(true)"
        ));
        assert!(has_flippable_tls_literal("verify=False,"));
        assert!(has_flippable_tls_literal(
            "https.request({ rejectUnauthorized: false })"
        ));
        assert!(has_flippable_tls_literal("InsecureSkipVerify: true"));

        // Forms that need a human decision.
        assert!(!has_flippable_tls_literal("NODE_TLS_REJECT_UNAUTHORIZED=0"));
        assert!(!has_flippable_tls_literal("verify_mode: ssl.CERT_NONE"));
        assert!(!has_flippable_tls_literal("ssl_verify_none = true"));
        assert!(!has_flippable_tls_literal("let x = 1;"));
    }

    #[test]
    fn flipping_is_idempotent_and_preserves_surrounding_code() {
        let source = "let c = b.danger_accept_invalid_certs(true).build();\n";
        let (once, count) = flip_tls_verification(source);
        assert_eq!(count, 1);
        assert!(once.contains(".danger_accept_invalid_certs(false)"));
        assert!(once.contains("let c = b."));

        let (twice, again) = flip_tls_verification(&once);
        assert_eq!(again, 0);
        assert_eq!(twice, once);
    }
}

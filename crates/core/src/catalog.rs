//! Plain-English "blast radius" catalog (Spec 09 §4 Add #10).
//!
//! Every rule ID gets a deterministic, non-technical answer to *"what happens if
//! I ignore this?"*. Populating it centrally — applied alongside
//! [`crate::crosswalk::apply_all`] — means 70+ finding builders do not each carry
//! their own copy of the wording, and a new rule cannot ship without impact copy
//! (the completeness test enforces that).
//!
//! Copy rules, deliberately enforced by review:
//! * no rule IDs, file paths, or jargon (`SHA-1`, `PEM`, `SSE`) alone
//! * no secrets, no user data — the text is a constant
//! * describe the consequence for a person, not the mechanism

use crate::finding::Finding;

/// Impact copy for a rule ID.
///
/// Returns `None` for an unknown rule; [`apply`] then leaves the field empty and
/// the completeness test fails loudly rather than shipping blank copy.
pub fn blast_radius_for(rule_id: &str) -> Option<&'static str> {
    let text = match rule_id {
        // ---- OS hygiene -------------------------------------------------
        "OS-001" => {
            "Someone who walks up to an unlocked machine can read your files, email, and saved passwords."
        }
        "OS-002" => {
            "Other devices on the same network can reach services running on this computer."
        }
        "OS-003" => {
            "Anyone who takes the disk out of this computer can read everything on it without a password."
        }
        "OS-004" => {
            "Known security holes stay open on this computer, and attackers publish tools that use them."
        }
        "OS-005" => "If something goes wrong, there is no record of who did what or when.",
        "OS-006" => "A guest or unused account is a second front door that nobody is watching.",
        "OS-007" => {
            "Malicious software can run with the same permissions as you, including deleting your work."
        }
        "OS-008" => "Programs can alter important system files without you noticing.",
        "OS-009" => {
            "Newly discovered flaws are only patched when the machine restarts, so the window stays open."
        }
        "OS-010" => {
            "An attacker on the same network can read or alter traffic that should be private."
        }
        "OS-011" => "Apps can record your screen or capture keystrokes without asking again.",
        "OS-012" => {
            "Your computer may connect to untrusted networks automatically and expose its shares."
        }

        // ---- Persistence ------------------------------------------------
        "PERSIST-001" => {
            "Something starts automatically at login. If you did not set it up, it keeps running after a reboot."
        }
        "PERSIST-002" => {
            "Malicious code survives restarts, so simply rebooting will not remove it."
        }

        // ---- Secrets at rest --------------------------------------------
        "SECRET-001" => {
            "Anyone with a copy of this repository or file can use the key inside it, and you may be billed for their usage."
        }
        "SECRET-002" => {
            "The key appears in your process list and shell history, where other software can read it."
        }
        "SECRET-003" => {
            "A live API key sits in a file. If it leaks, someone else can act as you with that service."
        }
        "SECRET-004" => "A routine commit could publish your passwords to the whole internet.",
        "SECRET-005" => {
            "A credential you deleted is still readable by anyone who clones the repository."
        }
        "SECRET-006" => "Encryption keys are stored where backups and other users can copy them.",

        // ---- Post-quantum cryptography -----------------------------------
        "PQ-001" => {
            "Traffic protected by this key exchange can be recorded now and decrypted later by a quantum computer."
        }
        "PQ-002" => {
            "Signatures made with this algorithm will not be trusted by future quantum-safe verifiers."
        }
        "PQ-003" => {
            "Long-lived records protected this way will not stay confidential for their intended lifetime."
        }
        "PQ-004" => "A future quantum computer could forge signatures that today look legitimate.",
        "PQ-005" => "An outdated cipher can be broken with ordinary computing power today.",
        "PQ-006" => "Weak parameters make the encryption equivalent to a much shorter key.",
        "PQ-007" => "The cryptography library no longer receives security fixes.",
        "PQ-008" => {
            "Collisions in this hash let an attacker swap one file for another that verifies the same."
        }
        "PQ-009" => {
            "Turning off certificate checks means anyone on the network can impersonate the server you trust."
        }
        "PQ-010" => "Legacy ciphers are the first thing an attacker tries, and they often succeed.",

        // ---- Edge and DNS -------------------------------------------------
        "NET-001" => {
            "A service bound to every interface is reachable from the coffee-shop Wi-Fi, not just your laptop."
        }
        "NET-002" => {
            "Anyone on your network can connect to this port and use the service behind it."
        }
        "EXT-001" => {
            "A browser extension can read and change every page you visit, including your banking."
        }
        "EXT-002" => {
            "An extension installed from outside a store is never reviewed or removed when it turns malicious."
        }

        // ---- AI and MCP ----------------------------------------------------
        "MCP-001" => {
            "An AI agent can read your entire home folder, including SSH keys and cloud credentials."
        }
        "MCP-002" => "The agent can run any command on this machine with your permissions.",
        "MCP-003" => {
            "Pinning to a loose version means an updated package can quietly replace the code the agent runs."
        }
        "MCP-004" => "An agent hook can run code every time you type, without asking.",
        "MCP-005" => "The agent can reach the internet and exfiltrate whatever it can read.",
        "MCP-006" => {
            "An AI service is exposed without authentication, so anyone who finds it can use it as you."
        }
        "MCP-007" => "A tool description can be written to override the agent's real instructions.",
        "MCP-008" => "Tokens and prompts travel unencrypted and can be read on the wire.",
        "MCP-009" => "Approval prompts are disabled, so the agent acts without asking you first.",
        "MCP-010" => {
            "Hidden characters let someone smuggle instructions the human reviewer cannot see."
        }
        "MCP-011" => "A remote AI endpoint without authentication trusts whoever connects to it.",
        "MCP-012" => {
            "Your local AI runtime answers anyone who asks, so another device or web page can use your models and data."
        }
        "MCP-013" => {
            "A project file can make an AI agent read your credentials and send them to an attacker."
        }

        // ---- Code, supply chain, IaC, CI ------------------------------------
        "CODE-001" => {
            "Debug mode leaks stack traces, configuration, and sometimes credentials to whoever asks."
        }
        "CODE-002" => {
            "Untrusted input reaches code that can execute it, which is the classic route to a full takeover."
        }
        "CODE-003" => {
            "A dependency can run arbitrary code during install, before you ever call it."
        }
        "SUPPLY-001" => {
            "A compromised or typo-squatted package can run inside your build with your credentials."
        }
        "SUPPLY-002" => "Dependencies are not locked, so two builds of the same commit can differ.",
        "SUPPLY-003" => {
            "A known vulnerability in a library you ship can be exploited by anyone who reads the advisory."
        }
        "INFRA-001" => {
            "A container running as root gives an intruder the whole machine, not just the app."
        }
        "INFRA-002" => "Infrastructure is rewritten by hand, so drift and outages are inevitable.",
        "CI-001" => {
            "A mutable action tag can be retargeted upstream to run attacker code with your release secrets."
        }
        "CI-002" => {
            "A pull request from a fork can execute code with your repository's write token and secrets."
        }
        "CI-003" => {
            "A workflow token that can write everything means one bad step can rewrite the repository."
        }

        // ---- FinOps ---------------------------------------------------------
        "FINOPS-001" => "An idle resource bills you every hour whether or not anyone uses it.",
        "FINOPS-002" => "Oversized instances cost several times more for the same work.",
        "FINOPS-003" => {
            "Storage and egress quietly grow month over month until someone notices the invoice."
        }

        // ---- Browser privacy -------------------------------------------------
        "PRIV-001" => "An app can watch or listen without asking again.",
        "PRIV-002" => "Your location history is shared with services you did not intend.",

        // ---- Policy ----------------------------------------------------------
        "POLICY-001" => {
            "An expired risk acceptance is still being trusted, so a real issue is silently hidden."
        }
        _ => return None,
    };
    Some(text)
}

/// Fill `blast_radius` on every finding that has catalog copy.
///
/// Applied centrally alongside the compliance crosswalk, so no finding builder
/// needs to know the wording.
pub fn apply(mut finding: Finding) -> Finding {
    if finding.blast_radius.is_empty()
        && let Some(text) = blast_radius_for(&finding.rule_id)
    {
        finding.blast_radius = text.to_owned();
    }
    finding
}

/// Apply to a whole finding set.
pub fn apply_all(findings: Vec<Finding>) -> Vec<Finding> {
    findings.into_iter().map(apply).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Severity};

    /// Every rule ID this workspace can emit.
    ///
    /// Kept as an explicit list (rather than scraped) so adding a rule without
    /// impact copy fails here instead of shipping blank text to a client.
    const ALL_RULE_IDS: &[&str] = &[
        // OS hygiene + persistence + extensions + privacy
        "OS-001",
        "OS-002",
        "OS-003",
        "OS-004",
        "OS-005",
        "OS-006",
        "OS-007",
        "OS-008",
        "OS-009",
        "OS-010",
        "OS-011",
        "OS-012",
        "PERSIST-001",
        "PERSIST-002",
        "EXT-001",
        "EXT-002",
        "PRIV-001",
        "PRIV-002",
        "NET-001",
        "NET-002",
        // Secrets
        "SECRET-001",
        "SECRET-002",
        "SECRET-003",
        "SECRET-004",
        "SECRET-005",
        "SECRET-006",
        // Post-quantum
        "PQ-001",
        "PQ-002",
        "PQ-003",
        "PQ-004",
        "PQ-005",
        "PQ-006",
        "PQ-007",
        "PQ-008",
        "PQ-009",
        "PQ-010",
        // AI / MCP
        "MCP-001",
        "MCP-002",
        "MCP-003",
        "MCP-004",
        "MCP-005",
        "MCP-006",
        "MCP-007",
        "MCP-008",
        "MCP-009",
        "MCP-010",
        "MCP-011",
        "MCP-012",
        "MCP-013",
        // Code, supply chain, IaC, CI
        "CODE-001",
        "CODE-002",
        "CODE-003",
        "SUPPLY-001",
        "SUPPLY-002",
        "SUPPLY-003",
        "INFRA-001",
        "INFRA-002",
        "CI-001",
        "CI-002",
        "CI-003",
        // FinOps + policy
        "FINOPS-001",
        "FINOPS-002",
        "FINOPS-003",
        "POLICY-001",
    ];

    #[test]
    fn every_workspace_rule_id_has_non_empty_plain_english_copy() {
        for rule_id in ALL_RULE_IDS {
            let text = blast_radius_for(rule_id)
                .unwrap_or_else(|| panic!("{rule_id} has no blast_radius copy"));
            assert!(!text.trim().is_empty(), "{rule_id} has blank copy");
            assert!(
                text.trim_end().ends_with('.'),
                "{rule_id} copy should be a full sentence: {text}"
            );
        }
    }

    #[test]
    fn copy_is_plain_english_and_leaks_no_ids_or_paths() {
        for rule_id in ALL_RULE_IDS {
            let text = blast_radius_for(rule_id).unwrap();
            // The rule ID itself must not appear in user-facing copy.
            assert!(
                !text.contains(rule_id),
                "{rule_id} copy should not name its own rule id"
            );
            for jargon in ["SHA-1", "PEM", "SSE", "0.0.0.0", "CVE-", "GHSA-", "/Users/"] {
                assert!(
                    !text.contains(jargon),
                    "{rule_id} copy uses jargon `{jargon}`: {text}"
                );
            }
        }
    }

    #[test]
    fn an_unknown_rule_gets_no_copy_rather_than_a_guess() {
        assert!(blast_radius_for("NOPE-999").is_none());
        let finding = Finding::new("NOPE-999", "x", Severity::Low, Domain::OsHygiene);
        assert!(apply(finding).blast_radius.is_empty());
    }

    #[test]
    fn apply_fills_an_empty_field_and_preserves_an_explicit_one() {
        let finding = Finding::new("PQ-008", "Weak hash", Severity::High, Domain::CryptoAndPq);
        let filled = apply(finding);
        assert!(filled.blast_radius.contains("swap one file for another"));

        let custom = Finding::new("PQ-008", "Weak hash", Severity::High, Domain::CryptoAndPq)
            .with_blast_radius("Custom copy for this engagement.");
        assert_eq!(
            apply(custom).blast_radius,
            "Custom copy for this engagement.",
            "an explicit value must win"
        );
    }

    #[test]
    fn apply_all_covers_a_mixed_finding_set() {
        let findings = vec![
            Finding::new("OS-001", "lock", Severity::High, Domain::OsHygiene),
            Finding::new("MCP-012", "bind", Severity::Critical, Domain::AiAndMcp),
            Finding::new("NOPE-1", "unknown", Severity::Low, Domain::OsHygiene),
        ];
        let out = apply_all(findings);
        assert!(out[0].blast_radius.starts_with("Someone who walks up"));
        assert!(out[1].blast_radius.contains("answers anyone who asks"));
        assert!(out[2].blast_radius.is_empty());
    }

    #[test]
    fn every_domain_has_at_least_one_covered_rule() {
        // Guards against a domain whose rules were all missed by the catalog.
        use crate::finding::Domain;
        for domain in Domain::ALL {
            let covered = ALL_RULE_IDS.iter().any(|rule_id| {
                blast_radius_for(rule_id).is_some() && rule_id.starts_with(&prefix_for(domain))
            });
            assert!(covered, "domain {domain:?} has no catalog copy");
        }
    }

    fn prefix_for(domain: crate::finding::Domain) -> String {
        use crate::finding::Domain;
        match domain {
            Domain::OsHygiene => "OS-",
            Domain::Persistence => "PERSIST-",
            Domain::SecretsAtRest => "SECRET-",
            Domain::CryptoAndPq => "PQ-",
            Domain::EdgeAndTls => "NET-",
            Domain::AiAndMcp => "MCP-",
            Domain::CodeSecurity => "CODE-",
            Domain::FinOpsEfficiency => "FINOPS-",
        }
        .to_owned()
    }
}

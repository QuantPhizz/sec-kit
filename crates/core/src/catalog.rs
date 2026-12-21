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

/// Every rule ID this workspace can emit.
///
/// This is the canonical list: `sec-kit checks` derives its ranges from it, and
/// the completeness test below fails if a rule is added to the catalog without
/// impact copy. Keep it sorted by prefix then number.
pub const ALL_RULE_IDS: &[&str] = &[
    // OS hygiene, persistence, extensions, privacy, network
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
    "PERSIST-003",
    "PERSIST-004",
    "EXT-001",
    "EXT-002",
    "PRIV-001",
    "PRIV-002",
    "PRIV-003",
    "PRIV-004",
    "NET-001",
    "NET-002",
    // Secrets
    "SECRET-001",
    "SECRET-002",
    "SECRET-003",
    "SECRET-004",
    "SECRET-005",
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
    "CODE-005",
    "CODE-007",
    "CODE-008",
    "CODE-009",
    "CODE-010",
    "SUPPLY-001",
    "SUPPLY-002",
    "SUPPLY-003",
    "INFRA-001",
    "INFRA-002",
    "INFRA-003",
    "CI-001",
    "CI-002",
    "CI-003",
    // Edge and DNS
    "EDGE-001",
    "EDGE-002",
    "EDGE-003",
    "EDGE-004",
    "DNS-001",
    "DNS-002",
    "DNS-003",
    "DNS-004",
    // FinOps + policy
    "FINOPS-001",
    "FINOPS-002",
    "FINOPS-003",
    "FINOPS-004",
    "POLICY-001",
];
/// Rule IDs sharing `prefix`, in list order.
pub fn rule_ids_with_prefix(prefix: &str) -> Vec<&'static str> {
    ALL_RULE_IDS
        .iter()
        .copied()
        .filter(|id| id.starts_with(prefix))
        .collect()
}

/// Collapse rule IDs sharing `prefix` into a compact, truthful range string.
///
/// Non-contiguous runs are kept separate, so a gap (there is no `CODE-006`) is
/// visible rather than implied away: `CODE-001..005, 007..010, 12`.
pub fn rule_range(prefix: &str) -> String {
    let mut numbers: Vec<u32> = rule_ids_with_prefix(prefix)
        .iter()
        .filter_map(|id| id.rsplit('-').next()?.parse::<u32>().ok())
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    if numbers.is_empty() {
        return String::new();
    }

    let mut parts: Vec<String> = Vec::new();
    let mut start = numbers[0];
    let mut previous = numbers[0];
    for number in numbers.iter().copied().skip(1) {
        if number == previous + 1 {
            previous = number;
            continue;
        }
        parts.push(format!("{prefix}{start:03}..{previous:03}"));
        start = number;
        previous = number;
    }
    parts.push(format!("{prefix}{start:03}..{previous:03}"));
    parts
        .drain(..)
        .map(|part| {
            // A single-member run reads better as one ID than as `X..X`.
            match part.split_once("..") {
                Some((left, right)) if left == right => left.to_owned(),
                _ => part,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Impact copy for a rule ID.
///
/// Returns `None` for an unknown rule; [`apply`] then leaves the field empty and
/// the completeness test fails loudly rather than shipping blank copy.
pub fn blast_radius_for(rule_id: &str) -> Option<&'static str> {
    let text = match rule_id {
        // ---- OS hygiene -------------------------------------------------
        "OS-001" => {
            "Anyone who steals this computer or removes its drive can read all your files without your password."
        }
        "OS-002" => {
            "Other devices on the same network can reach services running on this computer."
        }
        "OS-003" => {
            "Tampering with core operating system or boot files can go undetected and persist beneath normal security tools."
        }
        "OS-004" => {
            "Unverified apps or silent privilege escalations can run without the operating system asking you first."
        }
        "OS-005" => {
            "Known security holes stay open on this computer while attackers publish tools that exploit them."
        }
        "OS-006" => {
            "Weak login settings, guest access, or automatic sign-in let someone get into your account with little effort."
        }
        "OS-007" => {
            "Remote login or screen-sharing access lets someone on the network sign into or control this computer."
        }
        "OS-008" => {
            "Your internet provider or anyone on the same Wi-Fi can see every website your device looks up."
        }
        "OS-009" => {
            "This operating system release no longer receives security patches, leaving newly discovered flaws permanently open."
        }
        "OS-010" => {
            "Any local user or low-privilege program can alter core system configuration and escalate to full control."
        }
        "OS-011" => {
            "Malware can download and run without real-time antivirus scanning or current threat definitions to stop it."
        }
        "OS-012" => {
            "An obsolete file-sharing protocol is enabled that ransomware worms routinely use to spread across a network."
        }

        // ---- Persistence ------------------------------------------------
        "PERSIST-001" => {
            "Something starts automatically at login without a verified publisher. If you did not set it up, it keeps running after every reboot."
        }
        "PERSIST-002" => {
            "Unattended remote-control software can let someone view or control your screen without a prompt whenever this computer is online."
        }
        "PERSIST-003" => {
            "A browser extension can read and change what you type and see on every site you visit."
        }
        "PERSIST-004" => {
            "Traffic meant for a real website is silently redirected to somewhere else."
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

        // ---- Post-quantum cryptography -----------------------------------
        "PQ-001" => {
            "Remote terminal sessions or private keys can be exposed today or recorded now and decrypted later by a quantum computer."
        }
        "PQ-002" => {
            "Encrypted web traffic negotiated without quantum-resistant key exchange can be recorded now and decrypted in the future."
        }
        "PQ-003" => {
            "Older transport protocols remain enabled, exposing connections to weaker ciphers and downgrade attacks."
        }
        "PQ-004" => {
            "Network observers can still see which hostnames visitors connect to during encrypted handshakes."
        }
        "PQ-005" => {
            "An expired security certificate causes browsers to warn visitors away and blocks trusted encrypted connections."
        }
        "PQ-006" => {
            "A certificate nearing expiration risks an unexpected outage that breaks encrypted access for visitors."
        }
        "PQ-007" => {
            "A broken hashing algorithm lets attackers forge matching fingerprints for tampered files or tokens."
        }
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
            "A browser bridge runs local programs outside the browser sandbox, giving a malicious page a path onto your computer."
        }

        // ---- AI and MCP ----------------------------------------------------
        "MCP-001" => {
            "Running an unpinned tool package means a compromised upstream update can quietly replace the code your AI agent executes."
        }
        "MCP-002" => {
            "An agent hook chains shell commands automatically, letting a single bad prompt run unintended actions with your permissions."
        }
        "MCP-003" => {
            "Approval prompts or sandbox protections are turned off, so the AI agent can modify files or run commands without asking you."
        }
        "MCP-004" => {
            "Broad filesystem or tool grants let the AI agent read sensitive directories such as keys, wallets, and cloud credentials."
        }
        "MCP-005" => {
            "A malformed AI configuration file cannot be audited reliably and may mask unsafe tool or credential entries."
        }
        "MCP-006" => {
            "Launching a tool server through a command shell widens the risk of argument injection turning prompts into arbitrary commands."
        }
        "MCP-007" => {
            "An AI tool running from a temporary or downloads folder can be silently swapped out by another program on the machine."
        }
        "MCP-008" => "Tokens and prompts travel unencrypted and can be read on the wire.",
        "MCP-009" => {
            "Auto-trusting every project's AI tools means simply opening an untrusted repository can run attacker-controlled code."
        }
        "MCP-010" => {
            "Hidden characters let someone smuggle instructions the human reviewer cannot see."
        }
        "MCP-011" => "A remote AI endpoint without authentication trusts whoever connects to it.",
        "MCP-012" => {
            "Your local AI runtime answers anyone who asks, so another device or web page can use your models and data."
        }
        "MCP-013" => {
            "A project file or untrusted package registry can steer an AI agent to steal credentials or install tampered packages."
        }

        // ---- Code, supply chain, IaC, CI ------------------------------------
        "CODE-001" => {
            "Debug mode leaks stack traces, configuration, and sometimes credentials to whoever asks."
        }
        "CODE-002" => {
            "Untrusted input reaches code that can execute it, which is the classic route to a full takeover."
        }
        "CODE-005" => {
            "Any website can read responses from your application on behalf of a signed-in visitor."
        }
        "CODE-007" => {
            "A container with elevated privileges gives an intruder control of the host machine."
        }
        "CODE-008" => {
            "Anything that can reach this container can start and stop every other container on the machine."
        }
        "CODE-009" => {
            "The container can see and change the host's network or processes as if it were the host."
        }
        "CODE-010" => {
            "A single extra kernel capability is often all it takes to escape a container."
        }
        "SUPPLY-001" => {
            "A compromised or typo-squatted package can run inside your build with your credentials."
        }
        "SUPPLY-002" => "Dependencies are not locked, so two builds of the same commit can differ.",
        "SUPPLY-003" => {
            "A known vulnerability in a library you ship can be exploited by anyone who reads the advisory."
        }
        "INFRA-001" => {
            "A container built from an unpinned image or running as root gives an intruder far wider control if compromised."
        }
        "INFRA-002" => {
            "Elevated container privileges let a compromised workload break out onto the underlying host."
        }
        "INFRA-003" => {
            "A wide-open security group or wildcard cloud permission means one mistake or leaked key exposes the entire account."
        }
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
        "FINOPS-001" => {
            "A job scheduled every minute without guardrails can rack up surprise compute and API bills overnight."
        }
        "FINOPS-002" => {
            "Calling expensive frontier AI models without caching repeats the same billable work on every request."
        }
        "FINOPS-003" => {
            "An unbounded real-time listener can pull excessive read traffic and inflate cloud bills under load."
        }
        "FINOPS-004" => {
            "A loop without a timeout keeps a connection open indefinitely and bills you for the wait."
        }

        // ---- Browser privacy -------------------------------------------------
        "PRIV-001" => "An app can watch or listen without asking again.",
        "PRIV-002" => {
            "Whatever appears on your screen can be captured, including passwords and private messages."
        }
        "PRIV-003" => "An app can listen through your microphone without asking again.",
        "PRIV-004" => "An app can control other apps and observe everything you type.",

        // ---- Edge and DNS -----------------------------------------------------
        "EDGE-001" => {
            "A browser will still connect over plaintext once, and that first request is the one an attacker intercepts."
        }
        "EDGE-002" => "Nothing stops an injected script from running in your visitors' browsers.",
        "EDGE-003" => {
            "Browsers get no instruction about what they may load, so a single bad link can run code."
        }
        "EDGE-004" => "Traffic can be quietly sent to an attacker instead of the real site.",
        "DNS-001" => {
            "DNS answers can be forged, so a visitor can be sent to an impostor site without any warning."
        }
        "DNS-002" => {
            "Anyone who can issue a certificate for your domain may be able to, and visitors cannot tell."
        }
        "DNS-003" => {
            "Email claiming to be from your domain can be sent by anyone, and your customers cannot tell."
        }
        "DNS-004" => {
            "Spammers can send email as your domain, damaging your reputation and deliverability."
        }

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
            Finding::new(
                "OS-001",
                "disk encryption",
                Severity::Critical,
                Domain::CryptoAndPq,
            ),
            Finding::new("MCP-012", "bind", Severity::Critical, Domain::AiAndMcp),
            Finding::new("NOPE-1", "unknown", Severity::Low, Domain::OsHygiene),
        ];
        let out = apply_all(findings);
        assert!(out[0].blast_radius.contains("drive"));
        assert!(out[1].blast_radius.contains("answers anyone who asks"));
        assert!(out[2].blast_radius.is_empty());
    }

    #[test]
    fn critical_rules_match_their_actual_producer_semantics() {
        assert!(blast_radius_for("OS-001").unwrap().contains("drive"));
        assert!(
            blast_radius_for("OS-005")
                .unwrap()
                .contains("security holes")
        );
        assert!(blast_radius_for("OS-008").unwrap().contains("website"));
        assert!(blast_radius_for("OS-011").unwrap().contains("antivirus"));
        assert!(blast_radius_for("OS-012").unwrap().contains("ransomware"));
        assert!(
            blast_radius_for("PERSIST-002")
                .unwrap()
                .contains("remote-control")
        );
        assert!(blast_radius_for("PQ-002").unwrap().contains("key exchange"));
        assert!(blast_radius_for("MCP-001").unwrap().contains("unpinned"));
        assert!(blast_radius_for("MCP-003").unwrap().contains("sandbox"));
        assert!(blast_radius_for("MCP-004").unwrap().contains("filesystem"));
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

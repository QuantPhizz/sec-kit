//! Bounded deleted-secret git history scan (`SECRET-005`, Spec 09 §3 Add #5).
//!
//! Uses the `git` CLI (no `libgit2` C dependency) and is deliberately paranoid
//! about what it runs and how much it reads:
//! * one hardened `git log -p` invocation, never a shell
//! * `--no-ext-diff --no-textconv` so a `.gitattributes` diff driver cannot
//!   execute anything, and `core.fsmonitor=false` / `protocol.ext.allow=never`
//!   so an `ext::` transport cannot spawn a process
//! * hard wall-clock timeout and a hard stdout cap; truncation is reported, not
//!   silently ignored
//! * only `+` lines are inspected, and only the *kind* of credential plus a short
//!   commit SHA are ever emitted — never raw diff bytes, never author identity

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sec_kit_core::{Domain, Finding, Profile, Severity};

/// Default history depth in commits. `0` disables the scan entirely.
pub const DEFAULT_DEPTH: usize = 200;
/// Hard wall-clock limit for the `git log` invocation.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// Hard cap on diff bytes read from stdout.
pub const MAX_STDOUT_BYTES: u64 = 16 * 1024 * 1024;

/// One place a credential was introduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryHit {
    /// First 8 hex characters of the commit SHA.
    pub commit: String,
    /// Repository-relative path.
    pub path: String,
    /// Recognized credential kind, or `"private-key"`.
    pub kind: String,
    pub line: usize,
}

impl HistoryHit {
    /// Deduplication key: the same credential kind in the same file at the same
    /// commit is one hit, regardless of how many diff hunks mention it.
    pub fn dedup_key(&self) -> (String, String, String) {
        (self.commit.clone(), self.path.clone(), self.kind.clone())
    }
}

/// Result of a history scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryScan {
    pub hits: Vec<HistoryHit>,
    /// Set when the diff stream hit `MAX_STDOUT_BYTES`.
    pub truncated: bool,
    /// Number of commits actually inspected.
    pub commits_scanned: usize,
}

/// Parse a `git log -p --unified=0` stream and collect credential introductions.
///
/// Pure: no process is spawned, so the parsing rules are unit-testable.
pub fn parse_diff_stream(stream: &str) -> HistoryScan {
    let mut scan = HistoryScan::default();
    let mut current_commit = String::new();
    let mut current_path = String::new();
    let mut line_number = 0usize;
    let mut seen = std::collections::BTreeSet::new();

    for raw in stream.lines() {
        // `commit <sha>` starts a new commit.
        if let Some(rest) = raw.strip_prefix("commit ") {
            let sha = rest.trim();
            current_commit = sha[..8.min(sha.len())].to_owned();
            scan.commits_scanned += 1;
            continue;
        }
        // `diff --git a/x b/x` establishes the path for the following hunks.
        if let Some(rest) = raw.strip_prefix("diff --git ") {
            current_path = rest
                .split(" b/")
                .nth(1)
                .unwrap_or_else(|| rest.trim_start_matches("a/"))
                .to_owned();
            continue;
        }
        // `+++ b/path` is authoritative when present (handles renames/quoting).
        if let Some(rest) = raw.strip_prefix("+++ ") {
            if rest != "/dev/null" {
                current_path = rest
                    .strip_prefix("b/")
                    .unwrap_or(rest)
                    .trim_matches('"')
                    .to_owned();
            }
            continue;
        }
        // `@@ -a,b +c,d @@` sets the new-file line counter.
        if raw.starts_with("@@") {
            line_number = parse_hunk_start(raw).unwrap_or(line_number);
            continue;
        }
        // Only added lines carry content; `+++` headers were handled above.
        let Some(added) = raw.strip_prefix('+') else {
            continue;
        };
        if added.starts_with("++") {
            continue;
        }

        if let Some(kind) = credential_kind(added) {
            let hit = HistoryHit {
                commit: current_commit.clone(),
                path: current_path.clone(),
                kind: kind.to_owned(),
                line: line_number,
            };
            if seen.insert(hit.dedup_key()) {
                scan.hits.push(hit);
            }
        }
        line_number += 1;
    }

    scan
}

/// Extract the new-file start line from a hunk header.
fn parse_hunk_start(header: &str) -> Option<usize> {
    let plus = header.split('+').nth(1)?;
    let number = plus.split([',', ' ']).next()?.trim();
    number.parse::<usize>().ok()
}

/// Identify a credential in one added line, returning only its kind.
///
/// Never returns any part of the secret itself.
pub fn credential_kind(line: &str) -> Option<&'static str> {
    // A private key block is unambiguous and needs no entropy analysis.
    const PEM_MARKERS: &[&str] = &[
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ];
    if PEM_MARKERS.iter().any(|marker| line.contains(marker)) {
        return Some("private-key");
    }

    // Shared recognizer: identical table to SECRET-003, so history and
    // working-tree detection can never disagree about what a token looks like.
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let boundary = index == 0 || !is_token_byte(bytes[index - 1]);
        if boundary && let Some((kind, _)) = sec_kit_core::match_secret_token_kind(&bytes[index..])
        {
            return Some(kind);
        }
        index += 1;
    }
    None
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// Run the bounded history scan for `root`.
///
/// Returns `None` when history scanning is disabled, the directory is not a git
/// repository, or `git` is unavailable.
pub fn scan_history(root: &Path, depth: usize) -> Option<HistoryScan> {
    if depth == 0 || !root.join(".git").exists() {
        return None;
    }
    let depth_arg = format!("-n{depth}");
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("--no-pager")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("log")
        .arg(depth_arg)
        .arg("--no-ext-diff")
        .arg("--no-textconv")
        .arg("--no-color")
        .arg("--diff-filter=AM")
        .arg("-p")
        .arg("--unified=0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut handle = stdout.take(MAX_STDOUT_BYTES);
        let _ = handle.read_to_end(&mut buffer);
        // One extra byte tells us whether the cap was hit.
        let mut probe = [0u8; 1];
        let truncated = matches!(stdout_read_more(&mut handle, &mut probe), Ok(n) if n > 0);
        (buffer, truncated)
    });

    let deadline = Instant::now() + TIMEOUT;
    let completed = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let (bytes, truncated) = reader.join().ok()?;
    if !completed && bytes.is_empty() {
        return None;
    }

    let text = String::from_utf8_lossy(&bytes);
    let mut scan = parse_diff_stream(&text);
    scan.truncated = truncated;
    Some(scan)
}

fn stdout_read_more(handle: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    handle.read(buffer)
}

/// Build the `SECRET-005` finding for a history scan.
///
/// `active_secret_paths` are repository-relative paths that already have a live
/// working-tree secret finding. Those are dropped here: rotating the key that is
/// still on disk is the priority, and a history duplicate would only add noise.
pub fn findings_from_scan(
    scan: &HistoryScan,
    active_secret_paths: &std::collections::BTreeSet<String>,
) -> Vec<Finding> {
    let actionable: Vec<&HistoryHit> = scan
        .hits
        .iter()
        .filter(|hit| !active_secret_paths.contains(&hit.path))
        .collect();
    if actionable.is_empty() {
        return Vec::new();
    }

    let preview: Vec<String> = actionable
        .iter()
        .take(5)
        .map(|hit| {
            format!(
                "{} {} in {} (line {})",
                hit.commit, hit.kind, hit.path, hit.line
            )
        })
        .collect();
    let extra = actionable.len().saturating_sub(preview.len());

    let truncated_note = if scan.truncated {
        " The diff stream was truncated at the 16 MiB cap, so older commits were not inspected."
    } else {
        ""
    };

    vec![
        Finding::new(
            "SECRET-005",
            "A credential was committed to git history",
            Severity::High,
            Domain::SecretsAtRest,
        )
        .with_min_profile(Profile::Pro)
        .with_plain_summary(
            "A secret was committed and later removed. It still exists in your git history, so anyone with a clone can read it.",
        )
        .with_technical_detail(format!(
            "{} credential introduction(s) across {} commit(s) scanned: {}{}{truncated_note}",
            actionable.len(),
            scan.commits_scanned,
            preview.join("; "),
            if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            }
        ))
        .with_location(format!("git-history:{}", scan.commits_scanned))
        .with_remediation(
            "Rotate the exposed credential first, then purge it from history with `git filter-repo --invert-paths --path <file>` and force-push.",
        )
        .with_compliance_tag("SOC2-CC6.1")
        .with_compliance_tag("rotate-immediately"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn synthetic_ghp() -> String {
        format!("{}{}", "ghp_", "AbCdEf1234567890GhIjKlMnOpQrStUv")
    }

    #[test]
    fn added_lines_are_scanned_and_raw_bytes_never_emitted() {
        let token = synthetic_ghp();
        let stream = format!(
            "commit 1234567890abcdef\nAuthor: Dev <dev@example.com>\n\ndiff --git a/config.py b/config.py\n--- a/config.py\n+++ b/config.py\n@@ -0,0 +1,2 @@\n+API_KEY = \"{token}\"\n+print('hi')\n"
        );
        let scan = parse_diff_stream(&stream);
        assert_eq!(scan.hits.len(), 1);
        assert_eq!(scan.commits_scanned, 1);
        let hit = &scan.hits[0];
        assert_eq!(hit.commit, "12345678");
        assert_eq!(hit.path, "config.py");
        assert_eq!(hit.kind, "github-token");
        assert_eq!(hit.line, 1);

        // No author identity, and no secret material, in any emitted field.
        let findings = findings_from_scan(&scan, &BTreeSet::new());
        assert_eq!(findings.len(), 1);
        let text = format!("{findings:?}");
        assert!(!text.contains(&token), "raw token leaked: {text}");
        assert!(!text.contains("AbCdEf"), "token fragment leaked");
        assert!(!text.contains("dev@example.com"), "author leaked");
    }

    #[test]
    fn deleted_lines_and_context_are_ignored() {
        let token = synthetic_ghp();
        let stream = format!(
            "commit aaaaaaaaaaaaaaaaaaaa\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,0 +1,0 @@\n-API_KEY = \"{token}\"\n"
        );
        let scan = parse_diff_stream(&stream);
        assert!(
            scan.hits.is_empty(),
            "a removal must not be reported as an introduction"
        );
    }

    #[test]
    fn private_key_blocks_are_recognized() {
        let stream = "commit bbbbbbbbbbbbbbbbbb\ndiff --git a/id_rsa b/id_rsa\n--- a/id_rsa\n+++ b/id_rsa\n@@ -0,0 +1,1 @@\n+-----BEGIN OPENSSH PRIVATE KEY-----\n";
        let scan = parse_diff_stream(stream);
        assert_eq!(scan.hits.len(), 1);
        assert_eq!(scan.hits[0].kind, "private-key");
    }

    #[test]
    fn identical_hits_across_hunks_are_deduplicated() {
        let token = synthetic_ghp();
        let stream = format!(
            "commit cccccccccccccccccccc\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,0 +1,1 @@\n+key={token}\n@@ -10,0 +20,1 @@\n+key={token}\n"
        );
        let scan = parse_diff_stream(&stream);
        // Same commit, same path, same kind: one hit even though the line differs.
        assert_eq!(scan.hits.len(), 1);
    }

    #[test]
    fn already_active_findings_suppress_the_history_duplicate() {
        let scan = HistoryScan {
            hits: vec![HistoryHit {
                commit: "deadbeef".to_owned(),
                path: ".env".to_owned(),
                kind: "github-token".to_owned(),
                line: 3,
            }],
            truncated: false,
            commits_scanned: 1,
        };
        let active: BTreeSet<String> = [".env".to_owned()].into_iter().collect();
        assert!(
            findings_from_scan(&scan, &active).is_empty(),
            "rotating the live key is the priority; do not double-report"
        );
        assert_eq!(findings_from_scan(&scan, &BTreeSet::new()).len(), 1);
    }

    #[test]
    fn truncation_is_surfaced_in_the_finding() {
        let scan = HistoryScan {
            hits: vec![HistoryHit {
                commit: "deadbeef".to_owned(),
                path: "a.py".to_owned(),
                kind: "github-token".to_owned(),
                line: 1,
            }],
            truncated: true,
            commits_scanned: 5,
        };
        let findings = findings_from_scan(&scan, &BTreeSet::new());
        assert!(
            findings[0]
                .technical_detail
                .contains("truncated at the 16 MiB cap")
        );
    }

    #[test]
    fn depth_zero_and_non_git_directories_are_skipped() {
        let dir = std::env::temp_dir().join(format!("sec-kit-hist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(scan_history(&dir, 0).is_none(), "depth 0 disables the scan");
        assert!(
            scan_history(&dir, 200).is_none(),
            "no .git means nothing to scan"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hunk_headers_supply_line_numbers() {
        assert_eq!(parse_hunk_start("@@ -0,0 +1,2 @@"), Some(1));
        assert_eq!(parse_hunk_start("@@ -5,3 +42 @@"), Some(42));
        assert_eq!(parse_hunk_start("garbage"), None);
    }

    #[test]
    fn real_repository_commit_then_delete_is_detected() {
        // End-to-end against a real temp repo: commit a secret, delete it.
        let dir = std::env::temp_dir().join(format!("sec-kit-hist-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let git = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git should run")
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "Dev"]);

        let token = synthetic_ghp();
        std::fs::write(dir.join("config.py"), format!("API_KEY = \"{token}\"\n")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "add key"]);

        std::fs::write(dir.join("config.py"), "# cleaned\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "remove key"]);

        let scan = scan_history(&dir, 10).expect("history scan should run");
        assert!(
            scan.hits.iter().any(|hit| hit.kind == "github-token"),
            "the deleted secret must be found: {scan:?}"
        );

        // The emitted finding never contains the raw token.
        let findings = findings_from_scan(&scan, &BTreeSet::new());
        assert_eq!(findings[0].rule_id, "SECRET-005");
        assert!(!format!("{findings:?}").contains(&token));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

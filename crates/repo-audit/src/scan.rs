use std::collections::BTreeMap;
use std::path::Path;

use ignore::WalkBuilder;
use sec_kit_core::{AuditRun, Finding, Profile};

use crate::ci_workflows;
use crate::config;
use crate::finops;
use crate::infra;
use crate::rules;
use crate::supply_chain;

/// Limits that keep a repository audit bounded on large trees.
#[derive(Debug, Clone, Copy)]
pub struct RepoAuditOptions {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_findings_per_rule: usize,
}

impl Default for RepoAuditOptions {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_bytes: 1_048_576,
            max_findings_per_rule: 50,
        }
    }
}

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "coverage",
];

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "rs", "go", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "java", "kt", "kts", "rb", "php",
    "cs", "swift", "c", "h", "cc", "cpp", "hpp", "sh", "bash", "zsh", "ps1", "yml", "yaml", "toml",
    "json", "env", "tf", "hcl", "sql", "conf", "ini", "pem", "key",
];

const SKIPPED_FILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.sum",
    "poetry.lock",
    "Gemfile.lock",
    "composer.lock",
];

/// Audit a repository rooted at `root`.
pub fn audit_repo(root: &Path, profile: Profile, options: &RepoAuditOptions) -> AuditRun {
    let mut run = AuditRun::new();

    if !profile.includes(Profile::Starter) {
        run.error("repository audit requires the starter profile or higher");
        return run;
    }

    let root = match std::fs::canonicalize(root) {
        Ok(root) if root.is_dir() => root,
        Ok(_) => {
            run.error(format!("not a directory: {}", root.display()));
            return run;
        }
        Err(error) => {
            run.error(format!("cannot open {}: {error}", root.display()));
            return run;
        }
    };

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .parents(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .max_filesize(Some(options.max_file_bytes))
        .filter_entry(|entry| {
            if entry.file_type().is_some_and(|kind| kind.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                !IGNORED_DIRS.contains(&name.as_ref())
            } else {
                true
            }
        });

    let mut per_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut scanned = 0usize;

    for entry in builder.build().filter_map(Result::ok) {
        if scanned >= options.max_files {
            run.checks_skipped += 1;
            run.error(format!(
                "file limit reached ({}); remaining files were not scanned",
                options.max_files
            ));
            break;
        }
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let relative = path.strip_prefix(&root).unwrap_or(path);
        let Some(contents) = read_text(path, options.max_file_bytes) else {
            continue;
        };
        if contents.as_bytes().contains(&0) {
            continue;
        }

        if let Some(kind) = config::classify(relative) {
            scanned += 1;
            run.checks_run += 1;
            let findings = config::check_document(kind, relative, &contents);
            for finding in findings {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
            continue;
        }

        if config::is_agent_instruction_file(relative) {
            run.checks_run += 1;
            for finding in config::scan_agent_instructions(relative, &contents) {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
        }

        if profile.includes(Profile::Pro) && infra::is_infra_file(relative) {
            run.checks_run += 1;
            for finding in infra::scan_file(relative, &contents) {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
        }

        if profile.includes(Profile::Pro) && ci_workflows::is_workflow_file(relative) {
            run.checks_run += 1;
            for finding in ci_workflows::scan_file(relative, &contents) {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
        }

        if profile.includes(Profile::Pro) && supply_chain::is_supply_chain_file(relative) {
            run.checks_run += 1;
            for finding in supply_chain::scan_file(relative, &contents) {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
        }

        if !is_scannable(relative) {
            continue;
        }

        scanned += 1;
        run.checks_run += 1;
        for finding in rules::scan_text(relative, &contents) {
            push_capped(
                &mut run,
                finding,
                options.max_findings_per_rule,
                &mut per_rule,
            );
        }
        if profile.includes(Profile::Agency) {
            for finding in finops::scan_file(relative, &contents) {
                push_capped(
                    &mut run,
                    finding,
                    options.max_findings_per_rule,
                    &mut per_rule,
                );
            }
        }
    }

    run.findings
        .retain(|finding| profile.includes(finding.min_profile));
    run.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.location.cmp(&b.location))
    });
    run
}

fn push_capped(
    run: &mut AuditRun,
    finding: Finding,
    max_per_rule: usize,
    per_rule: &mut BTreeMap<String, usize>,
) {
    let count = per_rule.entry(finding.rule_id.clone()).or_insert(0);
    if *count >= max_per_rule {
        return;
    }
    *count += 1;
    run.findings.push(finding);
}

fn read_text(path: &Path, limit: u64) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Whether a file extension participates in the static content scan.
pub fn is_scannable(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if SKIPPED_FILES.contains(&name.as_str()) || name.ends_with(".min.js") || name.ends_with(".map")
    {
        return false;
    }
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name == ".env"
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
    {
        return true;
    }
    relative
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            SCANNABLE_EXTENSIONS
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(extension))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new() -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("sec-kit-test-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, relative: &str, contents: &str) {
            let path = self.0.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, contents).unwrap();
        }

        fn audit(&self) -> AuditRun {
            audit_repo(&self.0, Profile::Starter, &RepoAuditOptions::default())
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn clean_repository_has_no_findings() {
        let repo = TempRepo::new();
        repo.write("src/main.rs", "fn main() { println!(\"hello\"); }\n");
        repo.write("README.md", "Nothing to see here.\n");
        let run = repo.audit();
        assert!(run.findings.is_empty(), "{:?}", run.findings);
        assert_eq!(run.checks_run, 1);
    }

    #[test]
    fn detects_repo_level_risks() {
        // Static crypto rules are Pro-tier; Family/Starter must not see them.
        let repo = TempRepo::new();
        repo.write(
            ".cursor/mcp.json",
            r#"{"mcpServers":{"x":{"command":"bash","args":["-c","run"],"env":{"API_KEY":"sk-proj-abcdefghijklmnopqrstuvwxyz"}}}}"#,
        );
        repo.write("src/db.py", "password = \"hunter2supersecret\"\n");
        repo.write("src/crypto.js", "crypto.createHash('md5').update(x);\n"); // sec-kit:ignore
        repo.write(
            "keys/id_rsa",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n", // sec-kit:ignore
        );

        let run = audit_repo(&repo.0, Profile::Pro, &RepoAuditOptions::default());
        let ids: Vec<&str> = run.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"MCP-006"));
        assert!(ids.contains(&"SECRET-001"));
        assert!(ids.contains(&"SECRET-001"));
        assert!(ids.contains(&"PQ-007"));
        assert!(ids.contains(&"SECRET-001"));
        assert!(!format!("{run:?}").contains("hunter2supersecret"));
    }

    #[test]
    fn family_profile_is_refused() {
        let repo = TempRepo::new();
        let run = audit_repo(&repo.0, Profile::Family, &RepoAuditOptions::default());
        assert!(run.errors.iter().any(|error| error.contains("starter")));
    }

    #[test]
    fn ignores_node_modules_and_target() {
        let repo = TempRepo::new();
        repo.write("node_modules/pkg/index.js", "const x = md5(y);\n"); // sec-kit:ignore
        repo.write("target/debug/build.rs", "let x = md5(y);\n"); // sec-kit:ignore
        repo.write("src/ok.rs", "fn main() {}\n");
        assert!(repo.audit().findings.is_empty());
    }

    #[test]
    fn respects_file_limit() {
        let repo = TempRepo::new();
        for index in 0..10 {
            repo.write(&format!("src/f{index}.rs"), "fn main() {}\n");
        }
        let options = RepoAuditOptions {
            max_files: 3,
            ..RepoAuditOptions::default()
        };
        let run = audit_repo(&repo.0, Profile::Starter, &options);
        assert!(run.errors.iter().any(|error| error.contains("file limit")));
    }
}

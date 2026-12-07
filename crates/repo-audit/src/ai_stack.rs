//! Standard AI/MCP configuration discovery (Spec 02 §6.1).

use std::path::{Path, PathBuf};

use sec_kit_core::{Finding, Profile};

use crate::config::{self, ConfigKind};

/// A discovered configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiConfigFile {
    pub path: PathBuf,
    pub kind: ConfigKind,
}

/// Enumerate the standard user-level AI configuration paths for this OS.
pub fn standard_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(home) = home_dir() {
        paths.push(home.join(".claude/settings.json"));
        paths.push(home.join(".claude.json"));
        paths.push(home.join(".cursor/mcp.json"));
        paths.push(home.join(".codeium/windsurf/mcp_config.json"));
        paths.push(home.join(".codex/config.toml"));
        paths.push(home.join(".gemini/settings.json"));
        paths.push(home.join(".config/Claude/claude_desktop_config.json"));
        #[cfg(target_os = "macos")]
        {
            paths.push(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
        }
    }

    if let Some(appdata) = std::env::var_os("APPDATA") {
        paths.push(
            PathBuf::from(appdata)
                .join("Claude")
                .join("claude_desktop_config.json"),
        );
    }

    paths
}

/// Repo-local configuration paths for a repository root.
pub fn repo_paths(root: &Path) -> Vec<PathBuf> {
    vec![
        root.join(".cursor").join("mcp.json"),
        root.join(".mcp.json"),
        root.join(".vscode").join("mcp.json"),
        root.join(".claude").join("settings.json"),
        root.join("claude_desktop_config.json"),
    ]
}

struct Candidate {
    path: PathBuf,
    kind: ConfigKind,
}

/// Discover, parse, and audit every standard AI configuration.
///
/// Findings below the requested profile tier are filtered out.
pub fn scan_ai_configs(targets: &[PathBuf], profile: Profile) -> Vec<Finding> {
    let mut candidates: Vec<Candidate> = Vec::new();

    for path in standard_paths() {
        if let Some(kind) = kind_for(&path) {
            candidates.push(Candidate { path, kind });
        }
    }

    for target in targets {
        let mut roots = vec![target.clone()];
        // Add the repo's parent so a nested path still resolves repo-local config.
        if let Some(parent) = target.parent() {
            roots.push(parent.to_path_buf());
        }
        for root in roots {
            for path in repo_paths(&root) {
                if let Some(kind) = kind_for(&path) {
                    candidates.push(Candidate { path, kind });
                }
            }
        }
    }

    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    candidates.dedup_by(|a, b| a.path == b.path);

    let mut findings = Vec::new();
    for candidate in candidates {
        let Ok(contents) = std::fs::read_to_string(&candidate.path) else {
            continue;
        };
        if contents.len() > 1_048_576 {
            continue;
        }
        let label = display_path(&candidate.path);
        for mut finding in config::check_document(candidate.kind, Path::new(&label), &contents) {
            if !profile.includes(finding.min_profile) {
                continue;
            }
            // `check_document` receives a display path; keep the canonical one for tooling.
            finding.location = Some(label.clone());
            findings.push(finding);
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.location.cmp(&b.location))
    });
    findings
}

fn kind_for(path: &Path) -> Option<ConfigKind> {
    config::classify(path).or_else(|| {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        match name.as_str() {
            "claude_desktop_config.json" => Some(ConfigKind::ClaudeDesktop),
            "settings.json" if path.to_string_lossy().contains(".claude") => {
                Some(ConfigKind::ClaudeSettings)
            }
            "mcp.json" => Some(ConfigKind::GenericMcp),
            _ => None,
        }
    })
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Home-relative display path so reports never carry an OS username.
fn display_path(path: &Path) -> String {
    if let Some(home) = home_dir()
        && let Ok(relative) = path.strip_prefix(&home)
    {
        return format!("~/{}", relative.display());
    }
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new() -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("sec-kit-ai-{}-{unique}", std::process::id()));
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
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn finds_repo_local_mcp_config() {
        let repo = TempRepo::new();
        repo.write(
            ".cursor/mcp.json",
            r#"{"mcpServers":{"files":{"command":"npx","args":["-y","@scope/server","/"]}}}"#,
        );
        let findings = scan_ai_configs(std::slice::from_ref(&repo.0), Profile::Starter);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"MCP-001"), "{ids:?}");
        assert!(ids.contains(&"MCP-004"), "{ids:?}");
    }

    #[test]
    fn pro_rules_are_gated() {
        let repo = TempRepo::new();
        repo.write(
            ".claude/settings.json",
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        );
        let starter = scan_ai_configs(std::slice::from_ref(&repo.0), Profile::Starter);
        assert!(!starter.iter().any(|f| f.rule_id == "MCP-003"));

        let pro = scan_ai_configs(std::slice::from_ref(&repo.0), Profile::Pro);
        assert!(pro.iter().any(|f| f.rule_id == "MCP-003"));
    }

    #[test]
    fn missing_files_are_skipped() {
        let repo = TempRepo::new();
        let findings = scan_ai_configs(std::slice::from_ref(&repo.0), Profile::Agency);
        let repo_marker = repo.0.display().to_string();
        assert!(
            !findings.iter().any(|f| f
                .location
                .as_deref()
                .is_some_and(|l| l.contains(&repo_marker))),
            "repo with no config produced findings"
        );
    }

    #[test]
    fn display_path_strips_home() {
        let home = home_dir().unwrap();
        let display = display_path(&home.join(".claude/settings.json"));
        assert!(display.starts_with("~/"), "{display}");
        assert!(!display.contains(&home.display().to_string()));
    }
}

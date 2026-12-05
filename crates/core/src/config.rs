use std::path::PathBuf;

use crate::profile::Profile;

/// Inputs shared by every audit suite (Spec 02 §3).
#[derive(Debug, Clone, Default)]
pub struct ScanConfig {
    pub profile: Profile,
    /// Directories to inspect for repository and AI-stack checks.
    pub target_paths: Vec<PathBuf>,
    /// Hostnames to probe for edge/TLS/DNS posture.
    pub target_domains: Vec<String>,
    /// When true, no network probes run.
    pub offline_only: bool,
}

impl ScanConfig {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.target_paths.push(path.into());
        self
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.target_domains.push(domain.into());
        self
    }

    pub const fn offline(mut self, offline: bool) -> Self {
        self.offline_only = offline;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_accumulates_targets() {
        let config = ScanConfig::new(Profile::Pro)
            .with_path("/tmp/repo")
            .with_domain("example.com")
            .offline(true);
        assert_eq!(config.profile, Profile::Pro);
        assert_eq!(config.target_paths.len(), 1);
        assert_eq!(config.target_domains, vec!["example.com"]);
        assert!(config.offline_only);
    }
}

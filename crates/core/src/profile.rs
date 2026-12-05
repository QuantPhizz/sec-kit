use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Additive capability tiers. The declaration order is the capability order:
/// every higher tier includes everything the lower tier can do.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Read-only household posture view.
    #[default]
    Family,
    /// Adds repo/AI configuration audit and diff previews.
    Starter,
    /// Adds network probes, FinOps rules, and report exports.
    Pro,
    /// Adds multi-target agency reporting and baseline drift.
    Agency,
}

impl Profile {
    pub const ALL: [Profile; 4] = [
        Profile::Family,
        Profile::Starter,
        Profile::Pro,
        Profile::Agency,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Profile::Family => "family",
            Profile::Starter => "starter",
            Profile::Pro => "pro",
            Profile::Agency => "agency",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Profile::Family => 0,
            Profile::Starter => 1,
            Profile::Pro => 2,
            Profile::Agency => 3,
        }
    }

    /// Only non-family profiles may ever mutate a host.
    pub const fn allows_remediation(self) -> bool {
        !matches!(self, Profile::Family)
    }

    pub const fn allows_network_probes(self) -> bool {
        !matches!(self, Profile::Family)
    }

    pub const fn includes(self, other: Profile) -> bool {
        self.rank() >= other.rank()
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when a profile name is not recognised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownProfile(pub String);

impl fmt::Display for UnknownProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown profile `{}` (expected one of: family, starter, pro, agency)",
            self.0
        )
    }
}

impl std::error::Error for UnknownProfile {}

impl FromStr for Profile {
    type Err = UnknownProfile;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "family" => Ok(Profile::Family),
            "starter" => Ok(Profile::Starter),
            "pro" => Ok(Profile::Pro),
            "agency" => Ok(Profile::Agency),
            other => Err(UnknownProfile(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_are_strictly_ordered() {
        assert!(Profile::Family < Profile::Starter);
        assert!(Profile::Starter < Profile::Pro);
        assert!(Profile::Pro < Profile::Agency);
    }

    #[test]
    fn family_is_the_only_read_only_tier() {
        assert!(!Profile::Family.allows_remediation());
        for profile in [Profile::Starter, Profile::Pro, Profile::Agency] {
            assert!(
                profile.allows_remediation(),
                "{profile} must allow remediation"
            );
        }
    }

    #[test]
    fn includes_is_additive() {
        assert!(Profile::Agency.includes(Profile::Family));
        assert!(Profile::Agency.includes(Profile::Agency));
        assert!(!Profile::Starter.includes(Profile::Pro));
    }

    #[test]
    fn parses_case_insensitively() {
        assert_eq!("PRO".parse::<Profile>().unwrap(), Profile::Pro);
        assert_eq!(" Family ".parse::<Profile>().unwrap(), Profile::Family);
        assert!("enterprise".parse::<Profile>().is_err());
    }

    #[test]
    fn serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&Profile::Agency).unwrap(),
            "\"agency\""
        );
    }
}

use std::fmt;

/// Validation failure for a probe target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    Empty,
    TooLong,
    IpLiteral(String),
    InvalidLabel(String),
    NotFullyQualified(String),
    NonAscii,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetError::Empty => write!(f, "target is empty"),
            TargetError::TooLong => write!(f, "target exceeds 253 characters"),
            TargetError::IpLiteral(value) => {
                write!(f, "target `{value}` is an IP literal; provide a hostname")
            }
            TargetError::InvalidLabel(label) => write!(f, "invalid DNS label `{label}`"),
            TargetError::NotFullyQualified(value) => {
                write!(f, "target `{value}` must be a fully qualified hostname")
            }
            TargetError::NonAscii => write!(f, "target must be ASCII (use punycode for IDNs)"),
        }
    }
}

impl std::error::Error for TargetError {}

/// Normalize and validate a user-supplied hostname.
///
/// Accepts `example.com`, `https://example.com/path`, `example.com:8443`, and
/// rejects schemes other than `https`, paths are discarded, and IP literals are
/// refused because DNS posture is only meaningful for names.
pub fn normalize_domain(input: &str) -> Result<String, TargetError> {
    let mut value = input.trim();
    if value.is_empty() {
        return Err(TargetError::Empty);
    }

    let lower = value.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        value = &value[value.len() - rest.len()..];
    } else if lower.starts_with("http://") {
        return Err(TargetError::InvalidLabel("http scheme".to_owned()));
    }

    // Drop userinfo if present.
    if let Some(at) = value.rfind('@') {
        value = &value[at + 1..];
    }

    // Drop path, query, fragment.
    let end = value.find(['/', '?', '#']).unwrap_or(value.len());
    value = &value[..end];

    // Detect IPv6 literals before port stripping, including bracketed form.
    let bare = value
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']').map(|(inner, _)| inner))
        .unwrap_or(value);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(TargetError::IpLiteral(bare.to_owned()));
    }

    // Drop port.
    if let Some(colon) = value.rfind(':') {
        let (host, port) = (&value[..colon], &value[colon + 1..]);
        if port.chars().all(|c| c.is_ascii_digit()) && !host.is_empty() {
            value = host;
        }
    }

    value = value.trim_end_matches('.');
    if value.is_empty() {
        return Err(TargetError::Empty);
    }
    if value.len() > 253 {
        return Err(TargetError::TooLong);
    }
    if !value.is_ascii() {
        return Err(TargetError::NonAscii);
    }
    if value.parse::<std::net::IpAddr>().is_ok() || value.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(TargetError::IpLiteral(value.to_owned()));
    }

    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return Err(TargetError::NotFullyQualified(value.to_owned()));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(TargetError::InvalidLabel((*label).to_owned()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TargetError::InvalidLabel((*label).to_owned()));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(TargetError::InvalidLabel((*label).to_owned()));
        }
    }

    Ok(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_hostnames() {
        assert_eq!(normalize_domain("Example.COM").unwrap(), "example.com");
        assert_eq!(
            normalize_domain("https://example.com/path?q=1").unwrap(),
            "example.com"
        );
        assert_eq!(normalize_domain("example.com:8443").unwrap(), "example.com");
        assert_eq!(normalize_domain("example.com.").unwrap(), "example.com");
    }

    #[test]
    fn rejects_ip_literals() {
        assert!(matches!(
            normalize_domain("192.0.2.10"),
            Err(TargetError::IpLiteral(_))
        ));
        assert!(matches!(
            normalize_domain("2001:db8::1"),
            Err(TargetError::IpLiteral(_))
        ));
    }

    #[test]
    fn rejects_invalid_labels() {
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("-bad.example.com").is_err());
        assert!(normalize_domain("bad_label.example.com").is_err());
        assert!(normalize_domain("http://example.com").is_err());
        assert!(normalize_domain("münchen.de").is_err());
        assert!(normalize_domain("").is_err());
    }
}

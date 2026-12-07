//! Offline browser extension & Native Messaging Host discovery (Milestone 6).
//!
//! Strictly read-only: reads standard Chromium-family `manifest.json` files,
//! Firefox `extensions.json` registries, and `NativeMessagingHosts/*.json`
//! manifests without launching browsers or touching cookies/passwords.

use std::path::{Path, PathBuf};

use sec_kit_core::{Domain, Finding, Profile, Severity};

use crate::host::parse_chromium_extension;

/// Maximum extensions inspected per profile directory to keep audits bounded.
const MAX_EXTENSIONS_PER_PROFILE: usize = 200;

/// Parsed browser Native Messaging Host manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMessagingHost {
    pub browser: String,
    pub name: String,
    pub binary_path: String,
    pub allowed_origins: Vec<String>,
    pub source: String,
}

/// Discover Chromium-family extensions under `<profile_dir>/Extensions/<id>/<version>/manifest.json`.
pub fn discover_chromium_extensions(
    browser: &str,
    profile_dir: &Path,
) -> Vec<(String, String, String, Vec<String>)> {
    let ext_root = profile_dir.join("Extensions");
    let Ok(entries) = std::fs::read_dir(&ext_root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten().take(MAX_EXTENSIONS_PER_PROFILE) {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let ext_id = entry.file_name().to_string_lossy().into_owned();
        if ext_id.starts_with('.') || ext_id.eq_ignore_ascii_case("Temp") {
            continue;
        }
        let Ok(versions) = std::fs::read_dir(entry.path()) else {
            continue;
        };
        let mut version_dirs: Vec<PathBuf> = versions
            .flatten()
            .filter(|v| v.file_type().is_ok_and(|t| t.is_dir()))
            .map(|v| v.path())
            .collect();
        version_dirs.sort();
        let Some(latest) = version_dirs.last() else {
            continue;
        };
        let manifest_path = latest.join("manifest.json");
        let Ok(contents) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        if let Some((b, id, raw_name, perms)) =
            parse_chromium_extension(browser, &ext_id, &contents)
        {
            let clean_name = if raw_name.starts_with("__MSG_") && raw_name.ends_with("__") {
                id.clone()
            } else {
                raw_name
            };
            found.push((b, id, clean_name, perms));
        }
    }
    found
}

/// Parse Firefox `extensions.json` into `(browser, id, name, permissions)` tuples.
pub fn parse_firefox_extensions(contents: &str) -> Vec<(String, String, String, Vec<String>)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(contents) else {
        return Vec::new();
    };
    let Some(addons) = value.get("addons").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for addon in addons.iter().take(MAX_EXTENSIONS_PER_PROFILE) {
        if addon.get("active").and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        let kind = addon
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if kind != "extension" {
            continue;
        }
        let id = addon
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let name = addon
            .get("defaultLocale")
            .and_then(|loc| loc.get("name"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&id)
            .to_owned();

        let mut perms: Vec<String> = Vec::new();
        if let Some(up) = addon.get("userPermissions") {
            for field in ["permissions", "origins"] {
                if let Some(arr) = up.get(field).and_then(serde_json::Value::as_array) {
                    perms.extend(
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned),
                    );
                }
            }
        }
        out.push(("Firefox".to_owned(), id, name, perms));
    }
    out
}

/// Discover active Firefox extensions across all profile directories under `profiles_root`.
pub fn discover_firefox_extensions(
    profiles_root: &Path,
) -> Vec<(String, String, String, Vec<String>)> {
    let Ok(entries) = std::fs::read_dir(profiles_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten().take(32) {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let registry = entry.path().join("extensions.json");
        if let Ok(contents) = std::fs::read_to_string(&registry) {
            out.extend(parse_firefox_extensions(&contents));
        }
    }
    out
}

/// Parse one browser Native Messaging Host JSON manifest.
pub fn parse_native_messaging_host(
    browser: &str,
    source: &str,
    contents: &str,
) -> Option<NativeMessagingHost> {
    let value: serde_json::Value = serde_json::from_str(contents).ok()?;
    let name = value
        .get("name")
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_owned();
    let binary_path = value
        .get("path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let mut allowed_origins = Vec::new();
    for key in ["allowed_origins", "allowed_extensions"] {
        if let Some(arr) = value.get(key).and_then(serde_json::Value::as_array) {
            allowed_origins.extend(
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned),
            );
        }
    }
    Some(NativeMessagingHost {
        browser: browser.to_owned(),
        name,
        binary_path,
        allowed_origins,
        source: source.to_owned(),
    })
}

/// Discover Native Messaging Host manifests inside `dir`.
pub fn discover_native_messaging_hosts(browser: &str, dir: &Path) -> Vec<NativeMessagingHost> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut hosts = Vec::new();
    for entry in entries.flatten().take(100) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(contents) = std::fs::read_to_string(&path)
            && let Some(host) =
                parse_native_messaging_host(browser, &path.display().to_string(), &contents)
        {
            hosts.push(host);
        }
    }
    hosts
}

fn is_temp_or_download_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.starts_with("/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/private/tmp/")
        || lower.contains("/downloads/")
        || lower.contains("/appdata/local/temp/")
}

fn is_wildcard_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    trimmed == "*"
        || trimmed == "<all_urls>"
        || trimmed.eq_ignore_ascii_case("chrome-extension://*/*")
        || trimmed.eq_ignore_ascii_case("chrome-extension://*")
}

/// Evaluate discovered Native Messaging Hosts and emit `EXT-002` findings for
/// temp-staged binaries, missing binaries, or wildcard extension origins.
pub fn native_messaging_findings(
    hosts: &[NativeMessagingHost],
    verify_binary_exists: bool,
) -> Vec<Finding> {
    let mut risky = Vec::new();
    let mut first_source: Option<String> = None;

    for host in hosts {
        let mut reasons = Vec::new();
        if host.binary_path.is_empty() {
            reasons.push("empty host path");
        } else if is_temp_or_download_path(&host.binary_path) {
            reasons.push("binary in temp/download directory");
        } else if verify_binary_exists && !Path::new(&host.binary_path).exists() {
            reasons.push("target binary missing");
        }
        if host.allowed_origins.iter().any(|o| is_wildcard_origin(o)) {
            reasons.push("wildcard allowed_origins");
        }
        if !reasons.is_empty() {
            if first_source.is_none() {
                first_source = Some(host.source.clone());
            }
            risky.push(format!(
                "{}/{} -> {} ({})",
                host.browser,
                host.name,
                host.binary_path,
                reasons.join(", ")
            ));
        }
    }

    if risky.is_empty() {
        return Vec::new();
    }

    let mut finding = Finding::new(
        "EXT-002",
        "Browser native messaging host has risky configuration",
        Severity::High,
        Domain::Persistence,
    )
    .with_min_profile(Profile::Family)
    .with_plain_summary(
        "A browser helper bridges web extensions directly to a local program, but its target path or allowed extension list looks unsafe. Malicious extensions use native messaging hosts to escape the browser sandbox.",
    )
    .with_technical_detail(format!(
        "{} risky native messaging host(s): {}",
        risky.len(),
        risky.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
    ))
    .with_remediation(
        "Remove unrecognised NativeMessagingHosts JSON manifests and ensure remaining hosts point to signed binaries with exact extension IDs.",
    )
    .with_compliance_tag("OWASP-AGENTIC-05");
    if let Some(src) = first_source {
        finding = finding.with_location(src);
    }
    vec![finding]
}

fn chromium_profile_dirs(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let default_dir = user_data_dir.join("Default");
    if default_dir.is_dir() {
        profiles.push(default_dir);
    }
    if let Ok(entries) = std::fs::read_dir(user_data_dir) {
        for entry in entries.flatten().take(32) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("Profile ") && entry.file_type().is_ok_and(|t| t.is_dir()) {
                profiles.push(entry.path());
            }
        }
    }
    profiles
}

/// Collect installed browser extensions across standard Chromium & Firefox paths.
pub fn discover_extensions_for_current_os() -> Vec<(String, String, String, Vec<String>)> {
    let mut extensions = Vec::new();

    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        let support = Path::new(&home).join("Library/Application Support");
        let chromium_roots = [
            ("Chrome", support.join("Google/Chrome")),
            ("Arc", support.join("Arc/User Data")),
            ("Brave", support.join("BraveSoftware/Brave-Browser")),
            ("Edge", support.join("Microsoft Edge")),
            ("Chromium", support.join("Chromium")),
        ];
        for (browser, root) in chromium_roots {
            for profile in chromium_profile_dirs(&root) {
                extensions.extend(discover_chromium_extensions(browser, &profile));
            }
        }
        extensions.extend(discover_firefox_extensions(
            &support.join("Firefox/Profiles"),
        ));
    }

    #[cfg(target_os = "linux")]
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = Path::new(&home);
        let config = home_path.join(".config");
        let chromium_roots = [
            ("Chrome", config.join("google-chrome")),
            ("Chromium", config.join("chromium")),
            ("Brave", config.join("BraveSoftware/Brave-Browser")),
            ("Edge", config.join("microsoft-edge")),
        ];
        for (browser, root) in chromium_roots {
            for profile in chromium_profile_dirs(&root) {
                extensions.extend(discover_chromium_extensions(browser, &profile));
            }
        }
        extensions.extend(discover_firefox_extensions(
            &home_path.join(".mozilla/firefox"),
        ));
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local_path = Path::new(&local);
            let chromium_roots = [
                ("Chrome", local_path.join(r"Google\Chrome\User Data")),
                (
                    "Brave",
                    local_path.join(r"BraveSoftware\Brave-Browser\User Data"),
                ),
                ("Edge", local_path.join(r"Microsoft\Edge\User Data")),
            ];
            for (browser, root) in chromium_roots {
                for profile in chromium_profile_dirs(&root) {
                    extensions.extend(discover_chromium_extensions(browser, &profile));
                }
            }
        }
        if let Some(roaming) = std::env::var_os("APPDATA") {
            extensions.extend(discover_firefox_extensions(
                &Path::new(&roaming).join(r"Mozilla\Firefox\Profiles"),
            ));
        }
    }

    extensions
}

/// Collect Native Messaging Hosts across standard browser locations for the current OS.
pub fn discover_native_messaging_for_current_os() -> Vec<NativeMessagingHost> {
    let mut hosts = Vec::new();

    #[cfg(target_os = "macos")]
    {
        hosts.extend(discover_native_messaging_hosts(
            "Chrome",
            Path::new("/Library/Google/Chrome/NativeMessagingHosts"),
        ));
        hosts.extend(discover_native_messaging_hosts(
            "Firefox",
            Path::new("/Library/Application Support/Mozilla/NativeMessagingHosts"),
        ));
        if let Some(home) = std::env::var_os("HOME") {
            let support = Path::new(&home).join("Library/Application Support");
            for (browser, rel) in [
                ("Chrome", "Google/Chrome/NativeMessagingHosts"),
                ("Arc", "Arc/User Data/NativeMessagingHosts"),
                ("Brave", "BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                ("Edge", "Microsoft Edge/NativeMessagingHosts"),
                ("Firefox", "Mozilla/NativeMessagingHosts"),
            ] {
                hosts.extend(discover_native_messaging_hosts(browser, &support.join(rel)));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        hosts.extend(discover_native_messaging_hosts(
            "Chrome",
            Path::new("/etc/opt/chrome/native-messaging-hosts"),
        ));
        hosts.extend(discover_native_messaging_hosts(
            "Firefox",
            Path::new("/usr/lib/mozilla/native-messaging-hosts"),
        ));
        if let Some(home) = std::env::var_os("HOME") {
            let home_path = Path::new(&home);
            for (browser, rel) in [
                ("Chrome", ".config/google-chrome/NativeMessagingHosts"),
                ("Chromium", ".config/chromium/NativeMessagingHosts"),
                (
                    "Brave",
                    ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                ),
                ("Firefox", ".mozilla/native-messaging-hosts"),
            ] {
                hosts.extend(discover_native_messaging_hosts(
                    browser,
                    &home_path.join(rel),
                ));
            }
        }
    }

    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let local_path = Path::new(&local);
        for (browser, rel) in [
            ("Chrome", r"Google\Chrome\User Data\NativeMessagingHosts"),
            ("Edge", r"Microsoft\Edge\User Data\NativeMessagingHosts"),
        ] {
            hosts.extend(discover_native_messaging_hosts(
                browser,
                &local_path.join(rel),
            ));
        }
    }

    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_firefox_extensions_and_skips_inactive() {
        let json = r#"{
            "addons": [
                {
                    "id": "ext@example.com",
                    "type": "extension",
                    "active": true,
                    "defaultLocale": { "name": "Power Helper" },
                    "userPermissions": {
                        "permissions": ["nativeMessaging", "proxy"],
                        "origins": ["<all_urls>"]
                    }
                },
                {
                    "id": "disabled@example.com",
                    "type": "extension",
                    "active": false,
                    "defaultLocale": { "name": "Old Ext" }
                }
            ]
        }"#;
        let parsed = parse_firefox_extensions(json);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "Firefox");
        assert_eq!(parsed[0].2, "Power Helper");
        assert!(parsed[0].3.contains(&"<all_urls>".to_owned()));
        assert!(parsed[0].3.contains(&"nativeMessaging".to_owned()));
    }

    #[test]
    fn flags_temp_staged_and_wildcard_native_messaging_hosts() {
        let manifest = r#"{
            "name": "com.suspicious.bridge",
            "path": "/tmp/bridge-helper",
            "type": "stdio",
            "allowed_origins": ["chrome-extension://*/*"]
        }"#;
        let host = parse_native_messaging_host(
            "Chrome",
            "/Users/alice/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.suspicious.bridge.json",
            manifest,
        )
        .unwrap();
        let findings = native_messaging_findings(&[host], false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "EXT-002");
        assert!(findings[0].technical_detail.contains("temp/download"));
        assert!(findings[0].technical_detail.contains("wildcard"));
    }

    #[test]
    fn clean_native_messaging_host_produces_no_findings() {
        let manifest = r#"{
            "name": "com.onepassword.browser",
            "path": "/Applications/1Password.app/Contents/Library/LoginItems/helper",
            "type": "stdio",
            "allowed_origins": ["chrome-extension://aeblfdkhhhdcdjpifhhbdiojplfjncoa/"]
        }"#;
        let host = parse_native_messaging_host("Chrome", "1p.json", manifest).unwrap();
        let findings = native_messaging_findings(&[host], false);
        assert!(findings.is_empty());
    }
}

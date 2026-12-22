use std::path::{Path, PathBuf};

use super::{PersistenceEntry, RemoteAccessTool, SignatureState, SshHygiene};

/// Parse a launchd `.plist` (XML or binary-as-text) into a persistence entry.
///
/// Explicitly disabled agents (`<key>Disabled</key><true/>`) are skipped because
/// launchd does not launch them at login.
pub fn parse_launchd_plist(source: &str, contents: &str) -> Option<PersistenceEntry> {
    if plist_bool(contents, "Disabled") == Some(true) {
        return None;
    }
    let label = plist_value(contents, "Label").unwrap_or_else(|| {
        Path::new(source)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_owned())
    });
    let program = plist_value(contents, "Program")
        .or_else(|| first_array_item(contents, "ProgramArguments"))
        .unwrap_or_default();
    if program.is_empty() {
        return None;
    }
    let arguments = array_items(contents, "ProgramArguments");
    let remote_access = RemoteAccessTool::detect(&format!("{label} {program}"));

    Some(PersistenceEntry {
        name: label,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

fn plist_bool(contents: &str, key: &str) -> Option<bool> {
    let needle = format!("<key>{key}</key>");
    let start = contents.find(&needle)? + needle.len();
    let rest = contents[start..].trim_start();
    if rest.starts_with("<true/>") {
        Some(true)
    } else if rest.starts_with("<false/>") {
        Some(false)
    } else {
        None
    }
}

fn plist_value(contents: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = contents.find(&needle)? + needle.len();
    let rest = &contents[start..];
    let open = rest.find("<string>")?;
    let after = &rest[open + "<string>".len()..];
    let close = after.find("</string>")?;
    Some(after[..close].trim().to_owned())
}

fn array_items(contents: &str, key: &str) -> Vec<String> {
    let needle = format!("<key>{key}</key>");
    let Some(start) = contents.find(&needle) else {
        return Vec::new();
    };
    let rest = &contents[start..];
    let Some(array_start) = rest.find("<array>") else {
        return Vec::new();
    };
    let Some(array_end) = rest.find("</array>") else {
        return Vec::new();
    };
    let block = &rest[array_start..array_end];
    block
        .split("<string>")
        .skip(1)
        .filter_map(|chunk| chunk.split("</string>").next())
        .map(|value| value.trim().to_owned())
        .collect()
}

fn first_array_item(contents: &str, key: &str) -> Option<String> {
    array_items(contents, key).into_iter().next()
}

/// Parse a systemd unit file into a persistence entry.
pub fn parse_systemd_unit(source: &str, contents: &str) -> Option<PersistenceEntry> {
    let mut exec = None;
    let mut working_directory = None;
    for line in contents.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("ExecStart=") {
            exec = Some(value.trim().to_owned());
        }
        if let Some(value) = line.strip_prefix("WorkingDirectory=") {
            working_directory = Some(value.trim().to_owned());
        }
    }
    let exec = exec?;
    let (program, arguments) = split_command(&exec);
    let mut arguments = arguments;
    if let Some(directory) = working_directory {
        arguments.push(directory);
    }
    let name = Path::new(source)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    let remote_access = RemoteAccessTool::detect(&format!("{name} {program}"));

    Some(PersistenceEntry {
        name,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

/// Split a shell-like command line into program and arguments.
pub fn split_command(command: &str) -> (String, Vec<String>) {
    let mut parts = command.split_whitespace().map(str::to_owned);
    let program = parts.next().unwrap_or_default();
    (program, parts.collect())
}

/// Parse a freedesktop `.desktop` autostart entry.
pub fn parse_desktop_entry(source: &str, contents: &str) -> Option<PersistenceEntry> {
    let mut name = None;
    let mut exec = None;
    for line in contents.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Name=") {
            name = Some(value.trim().to_owned());
        }
        if let Some(value) = line.strip_prefix("Exec=") {
            exec = Some(value.trim().to_owned());
        }
    }
    let exec = exec?;
    let (program, arguments) = split_command(&exec);
    let name = name.unwrap_or_else(|| {
        Path::new(source)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_owned())
    });
    let remote_access = RemoteAccessTool::detect(&format!("{name} {program}"));
    Some(PersistenceEntry {
        name,
        program,
        arguments,
        source: source.to_owned(),
        signature: SignatureState::Unknown,
        remote_access,
    })
}

/// Parse `~/.ssh/config` for KexAlgorithms lines.
pub fn parse_ssh_config(contents: &str) -> (Vec<String>, usize) {
    let mut kex = Vec::new();
    let mut blocks = 0usize;
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("host ") || lower == "host *" {
            blocks += 1;
        }
        if let Some((key, value)) = trimmed.split_once(char::is_whitespace)
            && key.eq_ignore_ascii_case("kexalgorithms")
        {
            kex.push(value.trim().to_owned());
        }
    }
    (kex, blocks)
}

/// Detect overrides of well-known domains in a hosts file.
pub fn parse_hosts_overrides(contents: &str) -> Vec<String> {
    const ALLOWED: &[&str] = &[
        "localhost", // sec-kit:ignore
        "localhost.localdomain",
        "localhost4",
        "localhost6",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
    ];
    const LOOPBACK: &[&str] = &["127.0.0.1", "::1", "0.0.0.0"]; // sec-kit:ignore
    let mut overrides = Vec::new();
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if !LOOPBACK.contains(&address) {
            continue;
        }
        for host in fields {
            let host = host.to_ascii_lowercase();
            if host.contains('.') && !ALLOWED.contains(&host.as_str()) {
                overrides.push(host);
            }
        }
    }
    overrides.sort();
    overrides.dedup();
    overrides
}

/// Parse a Chromium-family extension `manifest.json` for risky permissions.
pub fn parse_chromium_extension(
    browser: &str,
    extension_id: &str,
    contents: &str,
) -> Option<(String, String, String, Vec<String>)> {
    let value: serde_json::Value = serde_json::from_str(contents).ok()?;
    let name = value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(extension_id)
        .to_owned();
    let mut permissions: Vec<String> = value
        .get("permissions")
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if let Some(hosts) = value
        .get("host_permissions")
        .and_then(serde_json::Value::as_array)
    {
        permissions.extend(
            hosts
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned),
        );
    }
    Some((
        browser.to_owned(),
        extension_id.to_owned(),
        name,
        permissions,
    ))
}

/// Discover launchd persistence entries under a set of directories.
pub fn discover_launchd(directories: &[PathBuf]) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    for directory in directories {
        let Ok(read_dir) = std::fs::read_dir(directory) else {
            continue;
        };
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            if path
                .extension()
                .is_some_and(|extension| extension == "plist")
                && let Ok(contents) = std::fs::read_to_string(&path)
                && let Some(entry) = parse_launchd_plist(&path.display().to_string(), &contents)
            {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Discover systemd unit persistence entries under a set of directories.
pub fn discover_systemd(directories: &[PathBuf]) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    for directory in directories {
        let Ok(read_dir) = std::fs::read_dir(directory) else {
            continue;
        };
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            let relevant = path
                .extension()
                .is_some_and(|extension| extension == "service" || extension == "timer");
            if relevant
                && let Ok(contents) = std::fs::read_to_string(&path)
                && let Some(entry) = parse_systemd_unit(&path.display().to_string(), &contents)
            {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Discover freedesktop autostart entries.
pub fn discover_autostart(directory: &Path) -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let Ok(read_dir) = std::fs::read_dir(directory) else {
        return entries;
    };
    for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
        if path
            .extension()
            .is_some_and(|extension| extension == "desktop")
            && let Ok(contents) = std::fs::read_to_string(&path)
            && let Some(entry) = parse_desktop_entry(&path.display().to_string(), &contents)
        {
            entries.push(entry);
        }
    }
    entries
}

/// Inspect `~/.ssh` permissions and configuration.
pub fn inspect_ssh(home: &Path) -> SshHygiene {
    let ssh_dir = home.join(".ssh");
    if !ssh_dir.is_dir() {
        return SshHygiene::default();
    }

    let dir_private = mode_is_at_most(&ssh_dir, 0o700);
    let mut loose_keys = Vec::new();
    if let Ok(read_dir) = std::fs::read_dir(&ssh_dir) {
        for path in read_dir.filter_map(Result::ok).map(|entry| entry.path()) {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let looks_private = name.starts_with("id_") && !name.ends_with(".pub");
            if looks_private && !mode_is_at_most(&path, 0o600) {
                loose_keys.push(name);
            }
        }
    }
    loose_keys.sort();

    let (kex_algorithms, config_blocks) = std::fs::read_to_string(ssh_dir.join("config"))
        .map(|contents| parse_ssh_config(&contents))
        .unwrap_or_default();

    SshHygiene {
        ssh_dir_present: true,
        dir_private,
        loose_keys,
        kex_algorithms,
        config_blocks,
    }
}

#[cfg(unix)]
fn mode_is_at_most(path: &Path, limit: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.permissions().mode() & 0o777 <= limit)
        .unwrap_or(true)
}

#[cfg(not(unix))]
fn mode_is_at_most(_path: &Path, _limit: u32) -> bool {
    true
}

/// Read hosts overrides from a platform path.
pub fn hosts_overrides_at(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|contents| parse_hosts_overrides(&contents))
        .unwrap_or_default()
}

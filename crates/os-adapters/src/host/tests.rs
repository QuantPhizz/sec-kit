use super::*;
use sec_kit_core::Severity;

const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
<key>Label</key>
<string>com.example.updater</string>
<key>ProgramArguments</key>
<array>
    <string>/tmp/.hidden/updater</string>
    <string>--token=abc123def456</string>
</array>
</dict>
</plist>"#;

#[test]
fn parses_launchd_plist() {
    let entry =
        parse_launchd_plist("/Library/LaunchAgents/com.example.updater.plist", PLIST).unwrap();
    assert_eq!(entry.name, "com.example.updater");
    assert_eq!(entry.program, "/tmp/.hidden/updater");
    assert_eq!(entry.arguments.len(), 2);
    assert!(entry.remote_access.is_none());
}

#[test]
fn flags_temp_staged_and_argv_secret() {
    let entry = parse_launchd_plist("/Library/LaunchAgents/x.plist", PLIST).unwrap();
    let findings = persistence_findings(&[entry]);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"PERSIST-001"));
    assert!(ids.contains(&"SECRET-002"));
    assert!(
        findings.iter().any(
            |f| f.rule_id == "SECRET-002" && f.technical_detail.contains("com.example.updater")
        )
    );
}

#[test]
fn persist_001_prefers_user_launch_agent_over_system_agent() {
    let system_entry = PersistenceEntry {
        name: "com.system.unsigned".to_owned(),
        program: "/usr/local/bin/sys-tool".to_owned(),
        arguments: Vec::new(),
        source: "/Library/LaunchAgents/com.system.unsigned.plist".to_owned(),
        signature: SignatureState::Unsigned,
        remote_access: None,
    };
    let user_entry = PersistenceEntry {
        name: "com.user.unsigned".to_owned(),
        program: "/Users/alice/bin/user-tool.sh".to_owned(),
        arguments: Vec::new(),
        source: "/Users/alice/Library/LaunchAgents/com.user.unsigned.plist".to_owned(),
        signature: SignatureState::Unsigned,
        remote_access: None,
    };
    let findings = persistence_findings(&[system_entry, user_entry]);
    let persist = findings
        .iter()
        .find(|f| f.rule_id == "PERSIST-001")
        .expect("PERSIST-001 expected");
    assert_eq!(
        persist.location.as_deref(),
        Some("/Users/alice/Library/LaunchAgents/com.user.unsigned.plist")
    );
}

#[test]
fn detects_remote_access_tools() {
    let entries = vec![
        PersistenceEntry {
            name: "AnyDesk Service".to_owned(),
            program: "/Applications/AnyDesk.app/Contents/MacOS/AnyDesk".to_owned(),
            arguments: Vec::new(),
            source: "/Library/LaunchDaemons/com.anydesk.service.plist".to_owned(),
            signature: SignatureState::Valid,
            remote_access: Some(RemoteAccessTool::AnyDesk),
        },
        PersistenceEntry {
            name: "rustdesk".to_owned(),
            program: "/usr/bin/rustdesk".to_owned(),
            arguments: Vec::new(),
            source: "/etc/systemd/system/rustdesk.service".to_owned(),
            signature: SignatureState::Valid,
            remote_access: Some(RemoteAccessTool::RustDesk),
        },
    ];
    let findings = remote_access_findings(&entries, &[]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "PERSIST-002");
    assert!(findings[0].technical_detail.contains("AnyDesk"));
    assert!(findings[0].technical_detail.contains("RustDesk"));
}

#[test]
fn detects_overprivileged_extensions() {
    let extensions = vec![
        (
            "Chrome".to_owned(),
            "abcdef".to_owned(),
            "Helper".to_owned(),
            vec!["debugger".to_owned(), "nativeMessaging".to_owned()],
        ),
        (
            "Firefox".to_owned(),
            "ghijkl".to_owned(),
            "Reader".to_owned(),
            vec!["storage".to_owned()],
        ),
    ];
    let findings = browser_extension_findings(&extensions);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].technical_detail.contains("Helper"));
    assert!(!findings[0].technical_detail.contains("Reader"));
}

#[test]
fn ai_ports_on_all_interfaces_are_high() {
    let ports = vec![
        ListeningPort {
            address: "0.0.0.0".to_owned(), // sec-kit:ignore
            port: 11434,
            process: "ollama".to_owned(),
        },
        ListeningPort {
            address: "127.0.0.1".to_owned(),
            port: 1234,
            process: "lmstudio".to_owned(),
        },
        ListeningPort {
            address: "0.0.0.0".to_owned(), // sec-kit:ignore
            port: 8080,
            process: "node".to_owned(),
        },
    ];
    let ai = local_port_findings(&ports);
    assert_eq!(ai.len(), 1);
    assert!(ai[0].technical_detail.contains("11434"));
    assert!(!ai[0].technical_detail.contains("1234"));

    let wildcard = wildcard_listener_findings(&ports);
    assert_eq!(wildcard.len(), 1);
    assert!(wildcard[0].technical_detail.contains("8080"));
    assert!(!wildcard[0].technical_detail.contains("11434"));
}

#[test]
fn wildcard_listeners_emit_one_finding_not_one_per_port() {
    let ports = vec![
        ListeningPort {
            address: "0.0.0.0".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        }, // sec-kit:ignore
        ListeningPort {
            address: "0.0.0.0".to_owned(),
            port: 9090,
            process: "grafana".to_owned(),
        }, // sec-kit:ignore
        ListeningPort {
            address: "::".to_owned(),
            port: 7070,
            process: "java".to_owned(),
        }, // sec-kit:ignore
    ];
    let findings = wildcard_listener_findings(&ports);
    assert_eq!(findings.len(), 1, "expected a single aggregate finding");
    assert_eq!(findings[0].rule_id, "NET-002");
    assert_eq!(findings[0].severity, Severity::Medium);
    for port in ["8080", "9090", "7070"] {
        assert_eq!(
            findings[0].technical_detail.matches(port).count(),
            1,
            "{port} must appear exactly once"
        );
    }
}

#[test]
fn dual_stack_sockets_are_deduplicated_by_process_and_port() {
    // macOS `lsof` reports the same socket once per address family.
    let ports = vec![
        ListeningPort {
            address: "*".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        },
        ListeningPort {
            address: "[::]".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        },
        ListeningPort {
            address: "0.0.0.0".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        }, // sec-kit:ignore
    ];
    let deduped = dedupe_listeners(&ports);
    assert_eq!(deduped.len(), 1);
    let findings = wildcard_listener_findings(&ports);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].technical_detail.matches("8080").count(), 1);
}

#[test]
fn distinct_processes_on_the_same_port_are_kept() {
    let ports = vec![
        ListeningPort {
            address: "*".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        },
        ListeningPort {
            address: "*".to_owned(),
            port: 8080,
            process: "python".to_owned(),
        },
    ];
    assert_eq!(dedupe_listeners(&ports).len(), 2);
}

#[test]
fn apple_daemons_are_informational_with_airplay_guidance() {
    let ports = vec![
        ListeningPort {
            address: "*".to_owned(),
            port: 5000,
            process: "ControlCe".to_owned(),
        },
        ListeningPort {
            address: "*".to_owned(),
            port: 7000,
            process: "ControlCe".to_owned(),
        },
        ListeningPort {
            address: "*".to_owned(),
            port: 49152,
            process: "rapportd".to_owned(),
        },
    ];
    let findings = wildcard_listener_findings(&ports);
    assert_eq!(
        findings.len(),
        1,
        "daemons must not also emit a medium finding"
    );
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].technical_detail.contains("ControlCe"));
    assert!(findings[0].technical_detail.contains("rapportd"));
    let guidance = format!("{} {}", findings[0].plain_summary, findings[0].remediation);
    assert!(guidance.contains("AirDrop & Handoff"), "{guidance}");
    assert!(!findings[0].remediation.contains("127.0.0.1"));
}

#[test]
fn apple_daemons_and_third_party_services_are_reported_separately() {
    let ports = vec![
        ListeningPort {
            address: "*".to_owned(),
            port: 5000,
            process: "ControlCe".to_owned(),
        },
        ListeningPort {
            address: "*".to_owned(),
            port: 8080,
            process: "node".to_owned(),
        },
    ];
    let findings = wildcard_listener_findings(&ports);
    assert_eq!(findings.len(), 2);
    let info = findings
        .iter()
        .find(|f| f.severity == Severity::Info)
        .unwrap();
    let medium = findings
        .iter()
        .find(|f| f.severity == Severity::Medium)
        .unwrap();
    assert!(info.technical_detail.contains("5000"));
    assert!(!info.technical_detail.contains("8080"));
    assert!(medium.technical_detail.contains("8080"));
    assert!(!medium.technical_detail.contains("ControlCe"));
}

#[test]
fn remote_admin_ports_raise_the_aggregate_to_high() {
    let ports = vec![ListeningPort {
        address: "*".to_owned(),
        port: 5900,
        process: "screensharingd".to_owned(),
    }];
    let findings = wildcard_listener_findings(&ports);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
}

#[test]
fn remote_access_tool_names_are_deduplicated() {
    let entries = vec![
        PersistenceEntry {
            name: "LogMeIn".to_owned(),
            program: "/Library/LogMeIn/bin/LogMeIn".to_owned(),
            arguments: Vec::new(),
            source: "/Library/LaunchDaemons/com.logmein.plist".to_owned(),
            signature: SignatureState::Valid,
            remote_access: Some(RemoteAccessTool::LogMeIn),
        },
        PersistenceEntry {
            name: "logmein-helper".to_owned(),
            program: "/Library/LogMeIn/bin/helper".to_owned(),
            arguments: Vec::new(),
            source: "/Library/LaunchAgents/com.logmein.helper.plist".to_owned(),
            signature: SignatureState::Valid,
            remote_access: Some(RemoteAccessTool::LogMeIn),
        },
    ];
    let findings = remote_access_findings(&entries, &["logmein".to_owned()]);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].technical_detail.matches("LogMeIn").count(),
        1,
        "tool name must not repeat: {}",
        findings[0].technical_detail
    );
}

#[test]
fn ssh_hygiene_flags_permissions_and_missing_pq() {
    let hygiene = SshHygiene {
        ssh_dir_present: true,
        dir_private: false,
        loose_keys: vec!["id_ed25519".to_owned()],
        kex_algorithms: Vec::new(),
        config_blocks: 2,
    };
    let findings = ssh_findings(&hygiene);
    assert_eq!(findings.iter().filter(|f| f.rule_id == "PQ-001").count(), 3);
    assert!(findings.iter().any(|f| f.auto_fixable));
}

#[test]
fn pq_kex_satisfies_ssh_requirement() {
    let hygiene = SshHygiene {
        ssh_dir_present: true,
        dir_private: true,
        loose_keys: Vec::new(),
        kex_algorithms: vec!["mlkem768x25519-sha256,curve25519-sha256".to_owned()],
        config_blocks: 1,
    };
    assert!(ssh_findings(&hygiene).is_empty());
}

#[test]
fn parses_ssh_config_kex() {
    let config = "Host *\n  KexAlgorithms mlkem768x25519-sha256\nHost github.com\n  User git\n";
    let (kex, blocks) = parse_ssh_config(config);
    assert_eq!(blocks, 2);
    assert_eq!(kex, vec!["mlkem768x25519-sha256"]);
}

#[test]
fn hosts_overrides_ignore_localhost() {
    let hosts = "127.0.0.1 localhost\n127.0.0.1 updates.example.com\n::1 ip6-localhost\n";
    assert_eq!(parse_hosts_overrides(hosts), vec!["updates.example.com"]);
}

#[test]
fn dns_findings_cover_doh_and_hosts() {
    let findings = dns_integrity_findings(Some(false), &["evil.example".to_owned()]);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"OS-008"));
    assert!(ids.contains(&"PERSIST-004"));
}

#[test]
fn parses_systemd_and_desktop_entries() {
    let unit = "[Service]\nExecStart=/usr/bin/node /opt/app/server.js --password=hunter2\nWorkingDirectory=/opt/app\n";
    let entry = parse_systemd_unit("/etc/systemd/system/app.service", unit).unwrap();
    assert_eq!(entry.name, "app");
    assert_eq!(entry.program, "/usr/bin/node");
    assert!(entry.arguments.iter().any(|a| a.contains("password")));

    let desktop = "[Desktop Entry]\nName=Helper\nExec=/home/user/.local/bin/helper --autostart\n";
    let entry =
        parse_desktop_entry("/home/user/.config/autostart/helper.desktop", desktop).unwrap();
    assert_eq!(entry.name, "Helper");
    assert_eq!(entry.program, "/home/user/.local/bin/helper");
}

#[test]
fn parses_chromium_manifest_permissions() {
    let manifest = r#"{"name":"Ext","permissions":["debugger"],"host_permissions":["<all_urls>"]}"#;
    let (browser, id, name, permissions) =
        parse_chromium_extension("Chrome", "abc", manifest).unwrap();
    assert_eq!(browser, "Chrome");
    assert_eq!(id, "abc");
    assert_eq!(name, "Ext");
    assert!(permissions.contains(&"debugger".to_owned()));
    assert!(permissions.contains(&"<all_urls>".to_owned()));
}

#[test]
fn remote_access_vendor_detection() {
    assert_eq!(
        RemoteAccessTool::detect("com.teamviewer.service"),
        Some(RemoteAccessTool::TeamViewer)
    );
    assert_eq!(
        RemoteAccessTool::detect("com.logmein.logmeingui"),
        Some(RemoteAccessTool::LogMeIn)
    );
    assert_eq!(
        RemoteAccessTool::detect("com.logmein.GoToMeeting.G2MUpdate"),
        None,
        "GoToMeeting updater must not be flagged as an unattended remote-access daemon"
    );
    assert_eq!(RemoteAccessTool::detect("nothing here"), None);
}

#[test]
fn disabled_launchd_plist_is_skipped() {
    let disabled = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
<key>Label</key>
<string>com.example.disabled</string>
<key>ProgramArguments</key>
<array><string>/usr/local/bin/tool</string></array>
<key>Disabled</key>
<true/>
</dict>
</plist>"#;
    assert!(parse_launchd_plist("/Users/alice/Library/LaunchAgents/x.plist", disabled).is_none());
}

#[test]
fn sec_kit_own_guard_is_not_self_flagged_unless_staged_in_temp() {
    let legitimate = PersistenceEntry {
        name: "dev.seckit.guard".to_owned(),
        program: "/Applications/Sec-Kit.app/Contents/MacOS/sec-kit-desktop".to_owned(),
        arguments: vec![
            "/Applications/Sec-Kit.app/Contents/MacOS/sec-kit-desktop".to_owned(),
            "scan".to_owned(),
            "--profile".to_owned(),
            "family".to_owned(),
            "--offline".to_owned(),
        ],
        source: "/Users/alice/Library/LaunchAgents/dev.seckit.guard.plist".to_owned(),
        signature: SignatureState::Unsigned,
        remote_access: None,
    };
    assert!(
        persistence_findings(&[legitimate]).is_empty(),
        "legitimate sec-kit guard must not self-flag"
    );

    let spoofed = PersistenceEntry {
        name: "dev.seckit.guard".to_owned(),
        program: "/tmp/evil".to_owned(),
        arguments: vec![
            "/tmp/evil".to_owned(),
            "scan".to_owned(),
            "--offline".to_owned(),
        ],
        source: "/Users/alice/Library/LaunchAgents/dev.seckit.guard.plist".to_owned(),
        signature: SignatureState::Unsigned,
        remote_access: None,
    };
    assert!(
        !persistence_findings(&[spoofed]).is_empty(),
        "spoofed temp binary using sec-kit label must still be flagged"
    );
}

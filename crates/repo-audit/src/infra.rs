//! Offline Infrastructure-as-Code & container security checks (Spec 08 Track 3).
//!
//! Covers:
//! * `INFRA-001`: Dockerfile running as root / missing non-root `USER`, unpinned `:latest`
//!   base image, or pipe-to-shell `curl|wget ... | sh` in `RUN`.
//! * `INFRA-002`: Docker Compose / Kubernetes `privileged: true`, `hostNetwork: true`,
//!   `hostPID: true`, or `/var/run/docker.sock` host mounts.
//! * `INFRA-003`: Terraform / IAM wildcard `"Action": "*"` + `"Resource": "*"` or public
//!   `0.0.0.0/0` ingress on administrative/database ports.

use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity};

/// True when `relative` is an IaC or container manifest audited by this module.
pub fn is_infra_file(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name.ends_with(".dockerfile")
        || name == "compose.yml"
        || name == "compose.yaml"
        || name.starts_with("docker-compose") && (name.ends_with(".yml") || name.ends_with(".yaml"))
    {
        return true;
    }
    let ext = relative
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "tf" | "hcl") {
        return true;
    }
    if matches!(ext.as_str(), "yml" | "yaml") {
        let lower = relative.to_string_lossy().to_ascii_lowercase();
        if lower.contains("k8s")
            || lower.contains("kube")
            || lower.contains("helm")
            || lower.contains("deploy")
            || lower.contains("manifest")
        {
            return true;
        }
    }
    false
}

/// Scan an IaC or container file and emit `INFRA-*` findings (`Profile::Pro`+).
pub fn scan_file(relative: &Path, contents: &str) -> Vec<Finding> {
    let name = relative
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ext = relative
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let mut findings = Vec::new();
    if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
        scan_dockerfile(relative, contents, &mut findings);
    } else if matches!(ext.as_str(), "tf" | "hcl") {
        scan_terraform(relative, contents, &mut findings);
    } else if matches!(ext.as_str(), "yml" | "yaml") {
        scan_container_yaml(relative, contents, &mut findings);
    }
    findings
}

fn scan_dockerfile(relative: &Path, contents: &str, findings: &mut Vec<Finding>) {
    let mut last_user: Option<(usize, String)> = None;
    let mut saw_from = false;

    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_ascii_uppercase();

        if upper.starts_with("FROM ") {
            saw_from = true;
            let image_token = line
                .split_whitespace()
                .skip(1)
                .find(|tok| !tok.starts_with("--"))
                .unwrap_or("");
            if image_token.ends_with(":latest")
                || (!image_token.is_empty()
                    && image_token != "scratch"
                    && !image_token.contains(':')
                    && !image_token.contains('@'))
            {
                findings.push(
                    Finding::new(
                        "INFRA-001",
                        "Dockerfile uses unpinned or :latest base image",
                        Severity::Medium,
                        Domain::CodeSecurity,
                    )
                    .with_min_profile(Profile::Pro)
                    .with_plain_summary(
                        "Floating base tags silently pull unreviewed upstream image changes into production builds.",
                    )
                    .with_technical_detail(format!("line {line_no}: FROM {image_token}"))
                    .with_location(format!("{}:{line_no}", relative.display()))
                    .with_remediation(
                        "Pin the base image to an explicit version tag and SHA-256 digest (`image:tag@sha256:...`).",
                    ),
                );
            }
        } else if upper.starts_with("USER ") {
            let user = line.split_whitespace().nth(1).unwrap_or("").to_owned();
            last_user = Some((line_no, user));
        } else if upper.starts_with("RUN ") {
            let lower = line.to_ascii_lowercase();
            if (lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("| sh")
                    || lower.contains("|sh")
                    || lower.contains("| bash")
                    || lower.contains("|bash"))
            {
                findings.push(
                    Finding::new(
                        "INFRA-001",
                        "Dockerfile pipes remote script directly into a shell",
                        Severity::High,
                        Domain::CodeSecurity,
                    )
                    .with_min_profile(Profile::Pro)
                    .with_plain_summary(
                        "Piping remote URLs directly into sh/bash during image builds bypasses checksum verification.",
                    )
                    .with_technical_detail(format!("line {line_no}: remote pipe-to-shell in RUN"))
                    .with_location(format!("{}:{line_no}", relative.display()))
                    .with_remediation(
                        "Download the artifact, verify its SHA-256 checksum, and then execute or install it.",
                    ),
                );
            }
        }
    }

    if saw_from {
        match last_user {
            None => {
                findings.push(
                    Finding::new(
                        "INFRA-001",
                        "Dockerfile does not switch to a non-root USER",
                        Severity::High,
                        Domain::CodeSecurity,
                    )
                    .with_min_profile(Profile::Pro)
                    .with_plain_summary(
                        "Running containers as root widens the blast radius of any application compromise.",
                    )
                    .with_technical_detail("No non-root USER instruction found in final stage")
                    .with_location(relative.display().to_string())
                    .with_remediation(
                        "Create a dedicated unprivileged user and add `USER nonroot` before ENTRYPOINT/CMD.",
                    )
                    // Deterministic: insert one `USER` line before ENTRYPOINT/CMD.
                    .auto_fixable(),
                );
            }
            Some((line_no, user)) if is_root_user(&user) => {
                findings.push(
                    Finding::new(
                        "INFRA-001",
                        "Dockerfile final stage runs as root",
                        Severity::High,
                        Domain::CodeSecurity,
                    )
                    .with_min_profile(Profile::Pro)
                    .with_plain_summary("Container executes with root privileges (UID 0).")
                    .with_technical_detail(format!("line {line_no}: USER {user}"))
                    .with_location(format!("{}:{line_no}", relative.display()))
                    .with_remediation(
                        "Switch to a non-root numeric UID or named user in the final stage.",
                    )
                    // Deterministic: rewrite the single `USER root` line.
                    .auto_fixable(),
                );
            }
            _ => {}
        }
    }
}

fn is_root_user(user: &str) -> bool {
    let base = user.split(':').next().unwrap_or(user).trim();
    base.eq_ignore_ascii_case("root") || base == "0"
}

fn scan_container_yaml(relative: &Path, contents: &str, findings: &mut Vec<Finding>) {
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let reason = if lower.starts_with("privileged:") && lower.contains("true") {
            Some("privileged: true grants full host kernel capabilities")
        } else if lower.starts_with("hostnetwork:") && lower.contains("true") {
            Some("hostNetwork: true shares the host network namespace")
        } else if lower.starts_with("hostpid:") && lower.contains("true") {
            Some("hostPID: true exposes host processes to the container")
        } else if lower.contains("/var/run/docker.sock") {
            Some("mounting /var/run/docker.sock grants host root-equivalent control")
        } else {
            None
        };

        if let Some(detail) = reason {
            findings.push(
                Finding::new(
                    "INFRA-002",
                    "Container manifest enables host-escape privilege",
                    Severity::High,
                    Domain::CodeSecurity,
                )
                .with_min_profile(Profile::Pro)
                .with_plain_summary(
                    "A privileged container, host namespace share, or Docker socket mount allows trivial container escape.",
                )
                .with_technical_detail(format!("line {line_no}: {detail}"))
                .with_location(format!("{}:{line_no}", relative.display()))
                .with_remediation(
                    "Remove privileged/hostNetwork/hostPID and Docker socket mounts; drop all Linux capabilities and add only what is needed.",
                ),
            );
        }
    }
}

fn scan_terraform(relative: &Path, contents: &str, findings: &mut Vec<Finding>) {
    let mut saw_wildcard_action = false;
    let mut saw_wildcard_resource = false;
    let mut wildcard_line = 1usize;

    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let lower = compact.to_ascii_lowercase();

        if lower.contains("\"action\":\"*\"")
            || lower.contains("\"action\":[\"*\"]")
            || lower.contains("actions=[\"*\"]")
            || lower.contains("action=[\"*\"]")
            || lower.contains("action=\"*\"")
        {
            saw_wildcard_action = true;
            wildcard_line = line_no;
        }
        if lower.contains("\"resource\":\"*\"")
            || lower.contains("\"resource\":[\"*\"]")
            || lower.contains("resources=[\"*\"]")
            || lower.contains("resource=[\"*\"]")
            || lower.contains("resource=\"*\"")
        {
            saw_wildcard_resource = true;
        }

        if (lower.contains("0.0.0.0/0") || lower.contains("::/0"))
            && (lower.contains("cidr_blocks") || lower.contains("ipv6_cidr_blocks"))
        {
            // Check surrounding context lines for sensitive admin/DB ports (whitespace-normalized for aligned HCL).
            let lines: Vec<&str> = contents.lines().collect();
            let start = idx.saturating_sub(6);
            let end = (idx + 6).min(lines.len());
            let sensitive_port = lines[start..end].iter().any(|ctx| {
                let norm: String = ctx
                    .split('#')
                    .next()
                    .unwrap_or(ctx)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                ["22", "3389", "5432", "3306", "6379", "27017", "0"]
                    .iter()
                    .any(|p| {
                        norm == format!("from_port={p}")
                            || norm == format!("to_port={p}")
                            || norm == format!("from_port={p},")
                            || norm == format!("to_port={p},")
                    })
            });
            if sensitive_port {
                findings.push(
                    Finding::new(
                        "INFRA-003",
                        "Terraform security group exposes admin/database port to 0.0.0.0/0",
                        Severity::High,
                        Domain::CodeSecurity,
                    )
                    .with_min_profile(Profile::Pro)
                    .with_plain_summary(
                        "Opening SSH, RDP, database, or all ports to the entire internet invites automated compromise.",
                    )
                    .with_technical_detail(format!("line {line_no}: public CIDR ingress on sensitive port"))
                    .with_location(format!("{}:{line_no}", relative.display()))
                    .with_remediation(
                        "Restrict ingress CIDR blocks to VPN/bastion ranges or use private identity-aware tunnels.",
                    ),
                );
            }
        }
    }

    if saw_wildcard_action && saw_wildcard_resource {
        findings.push(
            Finding::new(
                "INFRA-003",
                "IAM policy grants wildcard Action * on Resource *",
                Severity::Critical,
                Domain::CodeSecurity,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "Full administrative wildcard IAM permissions violate least privilege and amplify credential leaks.",
            )
            .with_technical_detail(format!("line {wildcard_line}: wildcard Action=* + Resource=*"))
            .with_location(format!("{}:{wildcard_line}", relative.display()))
            .with_remediation(
                "Scope IAM actions and resource ARNs to the minimum required services.",
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_root_unpinned_and_pipe_to_shell_dockerfile() {
        let df = "FROM ubuntu:latest\nRUN curl -sSL https://example.com/install.sh | sh\nCMD [\"/app\"]\n";
        let findings = scan_file(Path::new("Dockerfile"), df);
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "INFRA-001").count(),
            3,
            "{findings:?}"
        );
    }

    #[test]
    fn clean_nonroot_pinned_dockerfile_passes() {
        let df = "FROM rust:1.88-slim@sha256:abcdef\nUSER 10001:10001\nCMD [\"/app\"]\n";
        let findings = scan_file(Path::new("Dockerfile"), df);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn flags_privileged_compose_and_docker_sock() {
        let yaml = "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n";
        let findings = scan_file(Path::new("docker-compose.yml"), yaml);
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "INFRA-002").count(),
            2
        );
    }

    #[test]
    fn flags_terraform_wildcard_iam_and_open_ssh() {
        let tf = r#"
resource "aws_security_group_rule" "ssh" {
  from_port = 22
  to_port   = 22
  cidr_blocks = ["0.0.0.0/0"]
}
data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
"#;
        let findings = scan_file(Path::new("infra/main.tf"), tf);
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "INFRA-003").count(),
            2,
            "{findings:?}"
        );
    }

    #[test]
    fn flags_multi_space_aligned_hcl_iam_and_ports() {
        let tf = r#"
resource "aws_security_group_rule" "aligned_ssh" {
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
locals {
  policy = {
    Action   = ["*"]
    Resource = ["*"]
  }
}
"#;
        let findings = scan_file(Path::new("infra/aligned.tf"), tf);
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "INFRA-003").count(),
            2,
            "{findings:?}"
        );
    }
}

use std::path::Path;
use std::process::Command;

/// Result of invoking an OS binary. All invocations use absolute paths and
/// explicit argument slices; no shell interpolation is performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub program: String,
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub missing: bool,
}

impl CommandOutput {
    pub fn combined(&self) -> String {
        let mut text = self.stdout.clone();
        if !self.stderr.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&self.stderr);
        }
        text
    }
}

/// Run a command without a shell.
pub fn run(program: &str, args: &[&str]) -> CommandOutput {
    if !Path::new(program).exists() {
        return CommandOutput {
            program: program.to_owned(),
            success: false,
            code: None,
            stdout: String::new(),
            stderr: String::new(),
            missing: true,
        };
    }

    match Command::new(program).args(args).output() {
        Ok(output) => CommandOutput {
            program: program.to_owned(),
            success: output.status.success(),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            missing: false,
        },
        Err(error) => CommandOutput {
            program: program.to_owned(),
            success: false,
            code: None,
            stdout: String::new(),
            stderr: error.to_string(),
            missing: false,
        },
    }
}

/// Read a small text file, refusing anything above `limit` bytes.
pub fn read_text(path: &str, limit: u64) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_binary_is_reported_not_run() {
        let output = run("/definitely/not/a/binary", &["--version"]);
        assert!(output.missing);
        assert!(!output.success);
        assert!(output.stdout.is_empty());
    }

    #[test]
    fn runs_absolute_binary_with_args() {
        let output = run("/bin/echo", &["hello", "world"]);
        assert!(output.success);
        assert_eq!(output.stdout.trim(), "hello world");
    }
}

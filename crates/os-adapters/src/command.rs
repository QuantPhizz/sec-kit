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
    use std::path::PathBuf;

    /// An absolute system binary that reliably exists on this platform, the
    /// arguments to run, and the stdout it must produce.
    ///
    /// `run` intentionally rejects bare program names (no `PATH` lookup) and
    /// reports a missing binary as failure, so these fixtures must be real
    /// absolute system paths rather than something like `echo`.
    fn system_echo() -> (PathBuf, &'static [&'static str], &'static str) {
        #[cfg(windows)]
        {
            // `cmd.exe` lives under %SYSTEMROOT%; the drive root is not fixed.
            let root = std::env::var_os("SYSTEMROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let program = root.join("System32").join("cmd.exe");
            (program, &["/C", "echo", "hello", "world"], "hello world")
        }
        #[cfg(not(windows))]
        {
            (
                PathBuf::from("/bin/echo"),
                &["hello", "world"],
                "hello world",
            )
        }
    }

    /// An absolute system binary together with arguments that exit non-zero.
    fn system_failing() -> (PathBuf, &'static [&'static str], i32) {
        #[cfg(windows)]
        {
            let root = std::env::var_os("SYSTEMROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let program = root.join("System32").join("cmd.exe");
            (program, &["/C", "exit", "3"], 3)
        }
        #[cfg(not(windows))]
        {
            (PathBuf::from("/bin/sh"), &["-c", "exit 3"], 3)
        }
    }

    #[test]
    fn missing_binary_is_reported_not_run() {
        let output = run("/definitely/not/a/binary", &["--version"]);
        assert!(output.missing, "expected missing flag: {output:?}");
        assert!(
            !output.success,
            "missing binary must not succeed: {output:?}"
        );
        assert!(output.stdout.is_empty(), "unexpected stdout: {output:?}");
    }

    #[test]
    fn runs_absolute_binary_with_args() {
        let (program, args, expected) = system_echo();
        let program = program.display().to_string();
        let output = run(&program, args);

        assert!(
            !output.missing,
            "fixture binary {program} was not found: {output:?}"
        );
        assert!(
            output.success,
            "unexpected failure running {program}: {output:?}"
        );
        assert_eq!(
            output.stdout.trim(),
            expected,
            "unexpected stdout from {program}: {output:?}"
        );
        assert_eq!(
            output.code,
            Some(0),
            "expected a zero exit code from {program}: {output:?}"
        );
        assert!(
            output.stderr.trim().is_empty(),
            "unexpected stderr from {program}: {output:?}"
        );
    }

    #[test]
    fn non_zero_exit_is_captured() {
        let (program, args, expected_code) = system_failing();
        let program = program.display().to_string();
        let output = run(&program, args);

        assert!(
            !output.missing,
            "fixture binary {program} was not found: {output:?}"
        );
        assert!(
            !output.success,
            "non-zero exit must not report success: {output:?}"
        );
        assert_eq!(
            output.code,
            Some(expected_code),
            "unexpected exit code from {program}: {output:?}"
        );
    }

    #[test]
    fn read_text_rejects_oversized_files() {
        let dir = std::env::temp_dir().join(format!(
            "sec-kit-command-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.txt");
        std::fs::write(&path, "0123456789").unwrap();

        let path_str = path.display().to_string();
        assert!(
            read_text(&path_str, 1024).is_some(),
            "small file should read"
        );
        assert!(
            read_text(&path_str, 4).is_none(),
            "file above the limit must be refused"
        );
        assert!(
            read_text("/definitely/not/a/file", 1024).is_none(),
            "missing file must be refused"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

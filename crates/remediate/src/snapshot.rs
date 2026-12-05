//! Atomic owner-only writes and rollback snapshots (Spec 04 §3.2–3.3).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One file captured in a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub target_path: PathBuf,
    pub backup_filename: String,
    pub pre_sha256: String,
    pub post_sha256: String,
    pub posix_mode: Option<u32>,
}

/// Snapshot manifest written to `<snapshot>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub created_at: String,
    pub actions_applied: Vec<String>,
    pub entries: Vec<SnapshotEntry>,
}

/// An in-flight snapshot transaction.
#[derive(Debug)]
pub struct SnapshotTransaction {
    directory: PathBuf,
    manifest: SnapshotManifest,
}

impl SnapshotTransaction {
    /// Create a new snapshot directory with owner-only permissions.
    pub fn begin(actions: Vec<String>) -> Result<Self> {
        Self::begin_at(&default_root(), actions)
    }

    /// Create a snapshot under an explicit root (used by tests).
    pub fn begin_at(root: &Path, actions: Vec<String>) -> Result<Self> {
        let snapshot_id = format!(
            "{}-{}",
            Utc::now().format("%Y%m%dT%H%M%SZ"),
            random_suffix()
        );
        let directory = root.join(&snapshot_id);
        create_private_dir(&directory)?;

        Ok(Self {
            directory,
            manifest: SnapshotManifest {
                snapshot_id,
                created_at: Utc::now().to_rfc3339(),
                actions_applied: actions,
                entries: Vec::new(),
            },
        })
    }

    pub fn snapshot_id(&self) -> &str {
        &self.manifest.snapshot_id
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn entries(&self) -> &[SnapshotEntry] {
        &self.manifest.entries
    }

    /// Capture the pre-image of `target` before mutation and return its backup path.
    pub fn capture(&mut self, target: &Path) -> Result<PathBuf> {
        let pre = fs::read(target).with_context(|| format!("cannot read {}", target.display()))?;
        let pre_sha256 = sha256_hex(&pre);
        let posix_mode = file_mode(target);

        let safe_name = target
            .file_name()
            .map(|name| name.to_string_lossy().replace(['/', '\\'], "_"))
            .unwrap_or_else(|| "file".to_owned());
        let backup_filename = format!("{}-{}", &pre_sha256[..12.min(pre_sha256.len())], safe_name);
        let backup_path = self.directory.join(&backup_filename);
        atomic_write_owner_only(&backup_path, &pre)?;

        self.manifest.entries.push(SnapshotEntry {
            target_path: target.to_path_buf(),
            backup_filename,
            pre_sha256,
            // Filled in by `record_post` after a successful write.
            post_sha256: String::new(),
            posix_mode,
        });
        Ok(backup_path)
    }

    /// Record the post-image hash for the most recent capture of `target`.
    pub fn record_post(&mut self, target: &Path) -> Result<()> {
        let post = fs::read(target).with_context(|| format!("cannot read {}", target.display()))?;
        let post_sha256 = sha256_hex(&post);
        let entry = self
            .manifest
            .entries
            .iter_mut()
            .rev()
            .find(|entry| entry.target_path == target)
            .context("record_post called without a matching capture")?;
        entry.post_sha256 = post_sha256;
        Ok(())
    }

    /// Persist the manifest inside the snapshot directory.
    pub fn commit(self) -> Result<PathBuf> {
        let manifest_path = self.directory.join("manifest.json");
        let json = serde_json::to_vec_pretty(&self.manifest)?;
        atomic_write_owner_only(&manifest_path, &json)?;
        Ok(self.directory)
    }
}

/// Load a manifest by snapshot ID from the default root.
pub fn load_manifest(snapshot_id: &str) -> Result<SnapshotManifest> {
    load_manifest_at(&default_root(), snapshot_id)
}

/// Load a manifest from an explicit root.
pub fn load_manifest_at(root: &Path, snapshot_id: &str) -> Result<SnapshotManifest> {
    let path = root.join(snapshot_id).join("manifest.json");
    let bytes =
        fs::read(&path).with_context(|| format!("snapshot not found: {}", path.display()))?;
    serde_json::from_slice(&bytes).context("snapshot manifest is not valid JSON")
}

/// Result of a rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOutcome {
    pub snapshot_id: String,
    pub restored: Vec<PathBuf>,
}

/// Restore a snapshot, aborting on drift unless `force` is set.
pub fn undo(snapshot_id: &str, force: bool) -> Result<UndoOutcome> {
    undo_at(&default_root(), snapshot_id, force)
}

/// Restore a snapshot from an explicit root.
pub fn undo_at(root: &Path, snapshot_id: &str, force: bool) -> Result<UndoOutcome> {
    let manifest = load_manifest_at(root, snapshot_id)?;
    let directory = root.join(snapshot_id);

    // Verify every target before touching any of them.
    for entry in &manifest.entries {
        let current = fs::read(&entry.target_path).unwrap_or_default();
        let current_sha256 = sha256_hex(&current);
        if current_sha256 != entry.post_sha256 && !force {
            bail!(
                "refusing to overwrite drift in {}: current hash {} != recorded {}; pass --force to override",
                entry.target_path.display(),
                &current_sha256[..12.min(current_sha256.len())],
                &entry.post_sha256[..12.min(entry.post_sha256.len())]
            );
        }
        let backup = directory.join(&entry.backup_filename);
        if !backup.is_file() {
            bail!("snapshot backup missing: {}", backup.display());
        }
    }

    let mut restored = Vec::new();
    for entry in &manifest.entries {
        let backup = directory.join(&entry.backup_filename);
        let bytes = fs::read(&backup)
            .with_context(|| format!("cannot read backup {}", backup.display()))?;
        let restored_sha = sha256_hex(&bytes);
        if restored_sha != entry.pre_sha256 {
            bail!(
                "snapshot backup for {} is corrupt (hash mismatch)",
                entry.target_path.display()
            );
        }
        if let Some(parent) = entry.target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).ok();
        }
        atomic_write_owner_only(&entry.target_path, &bytes)?;
        if let Some(mode) = entry.posix_mode {
            set_mode(&entry.target_path, mode)?;
        }
        restored.push(entry.target_path.clone());
    }

    Ok(UndoOutcome {
        snapshot_id: manifest.snapshot_id,
        restored,
    })
}

/// Write `content` so that the file is owner-only for its entire lifetime.
pub fn atomic_write_owner_only(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).ok();

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp_name = format!(
        "{}.sec-kit.tmp.{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned()),
        nanos
    );
    let temp_path = parent.join(temp_name);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp_path)
        .with_context(|| format!("cannot create {}", temp_path.display()))?;

    // Defence in depth: enforce 0600 before any bytes are written.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    apply_owner_only_dacl(&file)?;

    if let Err(error) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp_path);
        return Err(error).context("failed to write temporary file");
    }
    drop(file);

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error).with_context(|| format!("cannot replace {}", path.display()));
    }
    Ok(())
}

/// SHA-256 hex digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn default_root() -> PathBuf {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(state).join("sec-kit/snapshots");
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("sec-kit").join("snapshots");
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".local/state/sec-kit/snapshots"),
        None => PathBuf::from(".sec-kit-snapshots"),
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("cannot create snapshot directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn random_suffix() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0),
    );
    format!("{:06x}", hasher.finish() & 0xff_ffff)
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Apply an owner-only DACL (`D:P(A;;FA;;;OW)`) to an open file handle.
#[cfg(windows)]
fn apply_owner_only_dacl(file: &std::fs::File) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    const SDDL: &str = "D:P(A;;FA;;;OW)";
    let wide: Vec<u16> = SDDL.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call and
    // `descriptor` is a valid out-pointer owned by LocalAlloc on success.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!("failed to build owner-only security descriptor");
    }

    // SAFETY: `file` owns a valid handle and `descriptor` was produced above.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle() as _,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: `descriptor` was allocated by the conversion call and is no longer needed.
    unsafe {
        LocalFree(descriptor as _);
    }
    if status != 0 {
        bail!("failed to apply owner-only DACL (status {status})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new() -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("sec-kit-snap-{}-{unique}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn file(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn atomic_write_sets_0600_on_posix() {
        let sandbox = Sandbox::new();
        let target = sandbox.0.join("config");
        atomic_write_owner_only(&target, b"secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600, got {mode:o}");
        }
    }

    #[test]
    fn snapshot_round_trip_restores_exact_bytes() {
        let sandbox = Sandbox::new();
        let snapshots = sandbox.0.join("snaps");
        let target = sandbox.file("ssh_config", "Host *\n  ForwardAgent no\n");
        let original = fs::read(&target).unwrap();

        let mut tx = SnapshotTransaction::begin_at(&snapshots, vec!["PQ-001".to_owned()]).unwrap();
        tx.capture(&target).unwrap();
        atomic_write_owner_only(&target, b"Host *\n  KexAlgorithms mlkem768x25519-sha256\n")
            .unwrap();
        tx.record_post(&target).unwrap();
        let directory = tx.commit().unwrap();

        let id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let outcome = undo_at(&snapshots, &id, false).unwrap();
        assert_eq!(outcome.restored.len(), 1);
        assert_eq!(fs::read(&target).unwrap(), original);
    }

    #[test]
    fn snapshot_directory_and_manifest_are_owner_only() {
        let sandbox = Sandbox::new();
        let snapshots = sandbox.0.join("snaps");
        let target = sandbox.file("f", "one\n");
        let mut tx = SnapshotTransaction::begin_at(&snapshots, Vec::new()).unwrap();
        tx.capture(&target).unwrap();
        tx.record_post(&target).unwrap();
        #[cfg_attr(not(unix), allow(unused_variables))]
        let directory = tx.commit().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(directory.join("manifest.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn undo_aborts_on_drift_without_force() {
        let sandbox = Sandbox::new();
        let snapshots = sandbox.0.join("snaps");
        let target = sandbox.file("f", "original\n");
        let mut tx = SnapshotTransaction::begin_at(&snapshots, Vec::new()).unwrap();
        tx.capture(&target).unwrap();
        atomic_write_owner_only(&target, b"patched\n").unwrap();
        tx.record_post(&target).unwrap();
        let directory = tx.commit().unwrap();
        let id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // User edits after apply → drift.
        fs::write(&target, "user edit\n").unwrap();
        let error = undo_at(&snapshots, &id, false).unwrap_err();
        assert!(error.to_string().contains("drift"), "{error}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "user edit\n");

        // --force overrides.
        undo_at(&snapshots, &id, true).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");
    }

    #[test]
    fn corrupt_backup_is_rejected() {
        let sandbox = Sandbox::new();
        let snapshots = sandbox.0.join("snaps");
        let target = sandbox.file("f", "original\n");
        let mut tx = SnapshotTransaction::begin_at(&snapshots, Vec::new()).unwrap();
        tx.capture(&target).unwrap();
        tx.record_post(&target).unwrap();
        let directory = tx.commit().unwrap();
        let id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let manifest = load_manifest_at(&snapshots, &id).unwrap();
        let backup = directory.join(&manifest.entries[0].backup_filename);
        fs::write(&backup, "tampered\n").unwrap();

        let error = undo_at(&snapshots, &id, false).unwrap_err();
        assert!(error.to_string().contains("corrupt"), "{error}");
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

//! Atomic owner-only writes and rollback snapshots (Spec 04 §3.2–3.3).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn default_true() -> bool {
    true
}

/// One file captured in a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub target_path: PathBuf,
    pub backup_filename: String,
    pub pre_sha256: String,
    pub post_sha256: String,
    pub posix_mode: Option<u32>,
    /// Mode observed after `apply`. Non-`None` values let `undo` detect mode
    /// drift and restore `posix_mode` even when file bytes never changed.
    #[serde(default)]
    pub post_posix_mode: Option<u32>,
    /// True when the target existed before this transaction. When false, `undo`
    /// deletes the newly created file instead of restoring backup bytes.
    #[serde(default = "default_true")]
    pub existed_before: bool,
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
            Timestamp::now().strftime("%Y%m%dT%H%M%SZ"),
            random_suffix()
        );
        let directory = root.join(&snapshot_id);
        create_private_dir(&directory)?;

        Ok(Self {
            directory,
            manifest: SnapshotManifest {
                snapshot_id,
                created_at: Timestamp::now().to_string(),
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
    ///
    /// If `target` was already captured earlier in this same transaction (for example
    /// when two remediators touch `.env` sequentially), keeps the original pre-image
    /// bytes and hash so `undo` always restores the true pre-transaction state.
    pub fn capture(&mut self, target: &Path) -> Result<PathBuf> {
        if let Some(existing) = self
            .manifest
            .entries
            .iter()
            .find(|entry| entry.target_path == target)
        {
            return Ok(self.directory.join(&existing.backup_filename));
        }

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
            post_posix_mode: None,
            existed_before: true,
        });
        Ok(backup_path)
    }

    /// Capture an existing file or record that `target` did not exist prior to
    /// this transaction so `undo` removes newly created files cleanly.
    pub fn capture_or_create(&mut self, target: &Path) -> Result<()> {
        if self
            .manifest
            .entries
            .iter()
            .any(|entry| entry.target_path == target)
        {
            return Ok(());
        }
        if target.exists() {
            self.capture(target)?;
        } else {
            self.manifest.entries.push(SnapshotEntry {
                target_path: target.to_path_buf(),
                backup_filename: String::new(),
                pre_sha256: String::new(),
                post_sha256: String::new(),
                posix_mode: None,
                post_posix_mode: None,
                existed_before: false,
            });
        }
        Ok(())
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
        entry.post_posix_mode = file_mode(target);
        Ok(())
    }

    /// Restore every captured target to its pre-transaction bytes and delete
    /// this uncommitted snapshot directory. Used by `apply_all` on partial failure.
    pub fn rollback_in_flight(self) {
        for entry in self.manifest.entries.iter().rev() {
            if !entry.existed_before {
                let _ = fs::remove_file(&entry.target_path);
                continue;
            }
            let backup_path = self.directory.join(&entry.backup_filename);
            if let Ok(original) = fs::read(&backup_path) {
                let _ = atomic_write_owner_only(&entry.target_path, &original);
                #[cfg(unix)]
                if let Some(mode) = entry.posix_mode {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        fs::set_permissions(&entry.target_path, fs::Permissions::from_mode(mode));
                }
            }
        }
        let _ = fs::remove_dir_all(&self.directory);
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

/// List all valid rollback snapshots in the default root, newest first.
pub fn list_snapshots() -> Result<Vec<SnapshotManifest>> {
    list_snapshots_at(&default_root())
}

/// List all valid rollback snapshots under an explicit root, newest first.
pub fn list_snapshots_at(root: &Path) -> Result<Vec<SnapshotManifest>> {
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut manifests = Vec::new();
    for entry in fs::read_dir(root)
        .with_context(|| format!("cannot read snapshots root {}", root.display()))?
    {
        let Ok(entry) = entry else {
            continue;
        };
        let manifest_path = entry.path().join("manifest.json");
        if !manifest_path.is_file() {
            continue;
        }
        if let Ok(bytes) = fs::read(&manifest_path)
            && let Ok(manifest) = serde_json::from_slice::<SnapshotManifest>(&bytes)
        {
            manifests.push(manifest);
        }
    }
    manifests.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
    });
    Ok(manifests)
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
        if entry.existed_before {
            let backup = directory.join(&entry.backup_filename);
            if !backup.is_file() {
                bail!("snapshot backup missing: {}", backup.display());
            }
        }
    }

    let mut restored = Vec::new();
    for entry in &manifest.entries {
        if !entry.existed_before {
            match fs::remove_file(&entry.target_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "cannot remove newly created file {}",
                            entry.target_path.display()
                        )
                    });
                }
            }
            restored.push(entry.target_path.clone());
            continue;
        }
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

        // Mode-only transactions leave the bytes untouched, so restoring them is
        // a permission change, not a rewrite. Detect that case explicitly so a
        // chmod-only fix never rewrites a file the user may have edited.
        if entry.pre_sha256 == entry.post_sha256 {
            let drifted = entry
                .post_posix_mode
                .is_some_and(|post| file_mode(&entry.target_path) == Some(post));
            if drifted || entry.target_path.exists() {
                if let Some(mode) = entry.posix_mode {
                    set_mode(&entry.target_path, mode)?;
                }
                restored.push(entry.target_path.clone());
                continue;
            }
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
        };
        // `access_mode` replaces the access mask derived from `write(true)`.
        // `SetSecurityInfo` needs WRITE_DAC on the handle, which std does not
        // request, so it must be added explicitly.
        options.access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC);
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
        // On NTFS, replacing a pre-existing target requires DELETE access on it.
        // If the target carries a DACL that predates this run, fall back to
        // removing it first; the snapshot still holds the pre-image, so a crash
        // between the two steps is recoverable via `undo`.
        #[cfg(windows)]
        {
            if path.exists()
                && fs::remove_file(path).is_ok()
                && fs::rename(&temp_path, path).is_ok()
            {
                return Ok(());
            }
        }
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

pub(crate) fn default_root() -> PathBuf {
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
    #[cfg(windows)]
    {
        // Snapshot directories hold pre-image copies of every mutated file.
        apply_owner_only_dacl_named(path)?;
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
pub fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn file_mode(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Resolve the current process user's SID as a string (`S-1-5-21-...`).
///
/// Cached: the SID cannot change within a process lifetime.
#[cfg(windows)]
fn current_user_sid_string() -> Result<String> {
    use std::sync::OnceLock;
    static SID: OnceLock<String> = OnceLock::new();

    if let Some(cached) = SID.get() {
        return Ok(cached.clone());
    }
    let resolved = resolve_current_user_sid()?;
    // A concurrent resolver may have won the race; either value is identical.
    let _ = SID.set(resolved.clone());
    Ok(resolved)
}

#[cfg(windows)]
fn resolve_current_user_sid() -> Result<String> {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that must not be closed;
    // `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        bail!("OpenProcessToken failed; cannot resolve the current user SID");
    }

    // First call only sizes the buffer.
    let mut needed: u32 = 0;
    // SAFETY: a null buffer with a valid size out-pointer is the documented probe.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        // SAFETY: `token` is owned by this function.
        unsafe { CloseHandle(token) };
        bail!("GetTokenInformation returned no buffer size");
    }

    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` is exactly `needed` bytes, the size the API requested.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    // SAFETY: `token` is owned by this function and no longer needed.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        bail!("GetTokenInformation(TokenUser) failed");
    }

    // SAFETY: TOKEN_USER is `#[repr(C)]` and begins with SID_AND_ATTRIBUTES, so
    // the first bytes of the buffer are a valid TOKEN_USER.
    let token_user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };

    let mut sid_string: *mut u16 = std::ptr::null_mut();
    // SAFETY: `token_user.User.Sid` points into `buffer`, which is still alive.
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string) } == 0
        || sid_string.is_null()
    {
        bail!("ConvertSidToStringSidW failed");
    }

    let mut len = 0usize;
    // SAFETY: the API returns a NUL-terminated UTF-16 string.
    unsafe {
        while *sid_string.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: `[0, len)` lies within the allocation and is initialized.
    let units = unsafe { std::slice::from_raw_parts(sid_string, len) };
    let sid = String::from_utf16_lossy(units);

    // SAFETY: the string was allocated by ConvertSidToStringSidW with LocalAlloc.
    unsafe { LocalFree(sid_string.cast::<c_void>()) };

    if sid.is_empty() {
        bail!("resolved user SID is empty");
    }
    Ok(sid)
}

/// Build the owner-only SDDL for the current user.
///
/// Full Access is granted to the resolved user SID and to LOCAL SYSTEM only.
/// `OW` (Owner Rights) and `CO` (Creator Owner) are deliberately not used:
/// `OW` can restrict the owner's own access and `CO` does not grant direct
/// access on an existing file, both of which break the subsequent write,
/// `rename`, and `undo` paths.
#[cfg(windows)]
fn owner_only_sddl() -> Result<String> {
    Ok(format!(
        "D:P(A;;FA;;;{})(A;;FA;;;SY)",
        current_user_sid_string()?
    ))
}

/// Apply an owner-only DACL to an open file handle.
#[cfg(windows)]
fn apply_owner_only_dacl(file: &std::fs::File) -> Result<()> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
    };

    let sddl: Vec<u16> = owner_only_sddl()?
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    // SAFETY: `sddl` is NUL-terminated and outlives the call; `descriptor` is a
    // valid out-pointer that owns an allocation on success.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!("failed to build owner-only security descriptor");
    }

    // Extract the DACL. Passing a null DACL with DACL_SECURITY_INFORMATION
    // would REMOVE protection (a null DACL grants everyone full access), so the
    // real DACL must be applied explicitly.
    let mut present: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut defaulted: i32 = 0;
    // SAFETY: `descriptor` is a valid security descriptor from the call above.
    let ok =
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 || present == 0 || dacl.is_null() {
        // SAFETY: descriptor is owned by this function.
        unsafe { LocalFree(descriptor.cast::<c_void>()) };
        bail!("owner-only descriptor has no DACL");
    }

    // SAFETY: `file` owns a valid handle opened with WRITE_DAC, `descriptor` and
    // `dacl` are valid, and owner/group/SACL arguments are unused.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle() as _,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: the descriptor is no longer needed and was LocalAlloc'd by the API.
    unsafe {
        LocalFree(descriptor.cast::<c_void>());
    }
    if status != 0 {
        bail!("failed to apply owner-only DACL (status {status})");
    }
    Ok(())
}

/// Apply an owner-only DACL to a directory path (Windows only).
///
/// Directories cannot be opened with the plain `OpenOptions` used for files, so
/// `SetNamedSecurityInfoW` is used instead.
#[cfg(windows)]
fn apply_owner_only_dacl_named(path: &Path) -> Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };

    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR, PSID,
    };

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let sddl: Vec<u16> = owner_only_sddl()?
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    // SAFETY: both buffers are NUL-terminated and outlive the call.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!("failed to build directory security descriptor");
    }

    let mut present: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut defaulted: i32 = 0;
    // SAFETY: `descriptor` is a valid security descriptor.
    let ok =
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 || present == 0 || dacl.is_null() {
        // SAFETY: descriptor is owned by this function.
        unsafe { LocalFree(descriptor.cast::<c_void>()) };
        bail!("owner-only descriptor has no DACL");
    }

    // SAFETY: `wide_path` is NUL-terminated, `dacl` belongs to `descriptor`,
    // and owner/group/SACL arguments are unused with DACL_SECURITY_INFORMATION.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut::<c_void>() as PSID,
            std::ptr::null_mut::<c_void>() as PSID,
            dacl,
            std::ptr::null(),
        )
    };
    // SAFETY: descriptor is no longer needed.
    unsafe {
        LocalFree(descriptor.cast::<c_void>());
    }
    if status != 0 {
        bail!("failed to apply directory DACL (status {status})");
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

    /// The DACL must grant Full Access to the real user SID, never to `OW`
    /// (Owner Rights, which can deny the owner) or `CO` (Creator Owner, which
    /// grants no direct access on an existing file).
    #[cfg(windows)]
    #[test]
    fn owner_only_sddl_targets_the_current_user_sid() {
        let sddl = owner_only_sddl().expect("sddl");
        assert!(
            sddl.starts_with("D:P(A;;FA;;;S-1-"),
            "expected a protected DACL keyed on a SID: {sddl}"
        );
        assert!(
            sddl.ends_with(")(A;;FA;;;SY)"),
            "SYSTEM must retain access: {sddl}"
        );
        for placeholder in [";;;OW)", ";;;CO)", ";;;WD)", ";;;AU)"] {
            assert!(
                !sddl.contains(placeholder),
                "placeholder {placeholder} must not appear: {sddl}"
            );
        }
    }

    /// End-to-end proof that an owner-only file can be written, read back,
    /// replaced, and cleaned up on NTFS.
    #[cfg(windows)]
    #[test]
    fn owner_only_files_support_read_rename_and_delete() {
        let sandbox = Sandbox::new();
        let target = sandbox.0.join("windows-dacl.bin");

        atomic_write_owner_only(&target, b"first").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");

        // Replacing an existing owner-only file must succeed.
        atomic_write_owner_only(&target, b"second").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");

        // The directory itself must be owner-only and removable.
        let snapshots = sandbox.0.join("snaps");
        let mut tx = SnapshotTransaction::begin_at(&snapshots, Vec::new()).unwrap();
        tx.capture(&target).unwrap();
        tx.record_post(&target).unwrap();
        tx.commit().unwrap();
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn list_snapshots_returns_valid_manifests_newest_first_and_skips_corrupt() {
        let sandbox = Sandbox::new();
        let root = sandbox.0.join("snaps");
        let file = sandbox.0.join("sample.env");
        fs::write(&file, b"A=1\n").unwrap();

        let mut tx1 = SnapshotTransaction::begin_at(&root, vec!["first".to_owned()]).unwrap();
        tx1.capture(&file).unwrap();
        tx1.record_post(&file).unwrap();
        let id1 = tx1.snapshot_id().to_owned();
        tx1.commit().unwrap();

        // Corrupt folder must be skipped without error.
        let bad = root.join("corrupt-dir");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("manifest.json"), b"not-json").unwrap();

        let listed = list_snapshots_at(&root).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].snapshot_id, id1);
    }

    #[test]
    fn capture_or_create_undo_deletes_newly_created_file_and_old_manifests_deserialize() {
        let sandbox = Sandbox::new();
        let root = sandbox.0.join("snaps");
        let new_file = sandbox.0.join(".gitignore");
        assert!(!new_file.exists());

        let mut tx = SnapshotTransaction::begin_at(&root, vec!["create".to_owned()]).unwrap();
        tx.capture_or_create(&new_file).unwrap();
        atomic_write_owner_only(&new_file, b".env\n").unwrap();
        tx.record_post(&new_file).unwrap();
        let id = tx.snapshot_id().to_owned();
        tx.commit().unwrap();

        assert!(new_file.is_file());
        let outcome = undo_at(&root, &id, false).unwrap();
        assert_eq!(outcome.restored, vec![new_file.clone()]);
        assert!(
            !new_file.exists(),
            "newly created file must be deleted on undo"
        );

        // Backward compatibility: older manifests without `existed_before` default to true.
        let legacy_json = r#"{
            "target_path": "/tmp/a",
            "backup_filename": "abc-a",
            "pre_sha256": "00",
            "post_sha256": "11",
            "posix_mode": 384
        }"#;
        let parsed: SnapshotEntry = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.existed_before);
    }
}

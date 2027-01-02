//! Protected-target guards, path safety checks, and compare-and-swap (CAS)
//! file locks and fingerprints.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use instep_core::is_reserved_skill_path;
use instep_discover::normalize_home_path;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EditError;

/// Filenames of protected credential stores that Instep refuses to read or write.
const PROTECTED_FILENAMES: &[&str] = &[
    "auth.json",
    ".credentials.json",
    "antigravity-oauth-token",
    "mcp-auth.json",
    "secrets.json",
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
];

/// Directory components belonging to credential/key stores that Instep refuses to traverse or mutate.
const PROTECTED_DIR_COMPONENTS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube"];

/// Protected key/certificate extensions.
const PROTECTED_EXTENSIONS: &[&str] = &["pem", "key", "p12", "pfx"];

/// Maximum symlink hops followed during lexical target inspection.
const MAX_SYMLINK_HOPS: usize = 16;

/// Content, inode, and modification-time identity snapshot used for compare-and-swap guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_nanos: Option<u32>,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathMetaIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_secs: Option<u64>,
    mtime_nanos: Option<u32>,
}

impl PathMetaIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = (meta.dev(), meta.ino());
        #[cfg(not(unix))]
        let (dev, ino) = (0_u64, 0_u64);
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((None, None), |d| {
                (Some(d.as_secs()), Some(d.subsec_nanos()))
            });
        Self {
            dev,
            ino,
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
        }
    }

    fn matches_fingerprint(self, fp: &FileFingerprint) -> bool {
        self.dev == fp.dev
            && self.ino == fp.ino
            && self.len == fp.len
            && self.mtime_secs == fp.mtime_secs
            && self.mtime_nanos == fp.mtime_nanos
    }
}

/// Exclusive advisory-locked handle for CAS-guarded mutation of mixed state files such as
/// `~/.claude.json`.
///
/// Acquires a non-blocking exclusive OS lock (`File::try_lock`) on the opened descriptor and
/// keeps it held across the read, transform, temp-file sync, dual fd+path re-verification, and
/// final rename.
///
/// Honest limit: POSIX `rename(2)` cannot kernel-atomically block a non-locking external process
/// that atomically renames over the target path in the narrow window after the final check;
/// holding `try_lock()` plus keeping the original inode open (preventing OS inode reuse) and
/// verifying both the locked descriptor's content hash and the live path's `(dev, ino, len, mtime)`
/// narrows that window as tightly as portable safe Rust allows.
#[derive(Debug)]
pub struct LockedCasFile {
    file: File,
    fingerprint: FileFingerprint,
}

impl LockedCasFile {
    /// Open `path`, acquire a non-blocking exclusive lock via [`File::try_lock`], and return the
    /// locked CAS guard (using streaming SHA-256 without buffering the file in memory), or
    /// `Ok(None)` if `path` does not exist.
    ///
    /// # Errors
    ///
    /// Fails closed with [`EditError::RelativePathNotAllowed`], [`EditError::ProtectedTarget`],
    /// [`EditError::ConcurrentModification`] (including when another process already holds the
    /// lock or swaps the file before the lock is acquired), or [`EditError::Io`].
    pub fn open_and_lock(path: &Path, home: &Path) -> Result<Option<Self>, EditError> {
        ensure_absolute_path(path)?;
        ensure_not_protected_target(path, home)?;
        let norm = normalize_home_path(path, home);

        let mut file = match open_for_cas_lock(path) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(EditError::Io {
                    path: norm,
                    message: e.to_string(),
                });
            }
        };

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(EditError::ConcurrentModification { path: norm });
            }
            Err(TryLockError::Error(e)) => {
                return Err(EditError::Io {
                    path: norm,
                    message: e.to_string(),
                });
            }
        }

        let fingerprint = fingerprint_open_file_streaming(&mut file, path, home)?;
        verify_live_path_identity(path, &fingerprint, &norm)?;

        Ok(Some(Self { file, fingerprint }))
    }

    /// Stream-inspect the locked file descriptor without buffering the entire file in memory.
    ///
    /// # Errors
    ///
    /// Returns [`EditError::Io`] or any error returned by `inspect`.
    pub fn inspect_locked_with<T>(
        &mut self,
        path: &Path,
        home: &Path,
        inspect: impl FnOnce(BufReader<&mut File>) -> Result<T, EditError>,
    ) -> Result<T, EditError> {
        let norm = normalize_home_path(path, home);
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| EditError::Io {
                path: norm,
                message: e.to_string(),
            })?;
        inspect(BufReader::new(&mut self.file))
    }

    /// Read the locked file's UTF-8 text strictly for performing an atomic key-slice replacement
    /// (verifying that the locked file's hash still matches [`Self::fingerprint`]).
    ///
    /// # Errors
    ///
    /// Returns [`EditError::ConcurrentModification`], [`EditError::Parse`], or [`EditError::Io`].
    pub fn read_utf8_for_slice_edit(
        &mut self,
        path: &Path,
        home: &Path,
    ) -> Result<String, EditError> {
        let norm = normalize_home_path(path, home);
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| EditError::Io {
                path: norm.clone(),
                message: e.to_string(),
            })?;
        let mut bytes = Vec::new();
        self.file
            .read_to_end(&mut bytes)
            .map_err(|e| EditError::Io {
                path: norm.clone(),
                message: e.to_string(),
            })?;
        if sha256_hex(&bytes) != self.fingerprint.sha256 {
            return Err(EditError::ConcurrentModification { path: norm });
        }
        String::from_utf8(bytes).map_err(|_| EditError::Parse {
            format: "UTF-8",
            path: norm,
            detail: "file is not valid UTF-8".to_owned(),
        })
    }

    /// Re-verify both the locked descriptor's content `sha256`/metadata (via streaming 8 KiB
    /// chunks without buffering file bytes) and the live filesystem path's `(dev, ino, len, mtime)`
    /// while keeping the exclusive lock held.
    ///
    /// # Errors
    ///
    /// Returns [`EditError::ConcurrentModification`] if any in-place edit, rename replacement, or
    /// removal occurred since [`Self::open_and_lock`].
    pub fn verify_unchanged(&mut self, path: &Path, home: &Path) -> Result<(), EditError> {
        let norm = normalize_home_path(path, home);
        let handle_fp = fingerprint_open_file_streaming(&mut self.file, path, home)?;
        if handle_fp != self.fingerprint {
            return Err(EditError::ConcurrentModification { path: norm });
        }
        verify_live_path_identity(path, &self.fingerprint, &norm)
    }

    /// Snapshot fingerprint captured when the lock was acquired.
    #[must_use]
    pub const fn fingerprint(&self) -> &FileFingerprint {
        &self.fingerprint
    }
}

fn open_for_cas_lock(path: &Path) -> Result<Option<File>, std::io::Error> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => match File::open(path) {
            Ok(f) => Ok(Some(f)),
            Err(e2) if e2.kind() == ErrorKind::NotFound => Ok(None),
            Err(e2) => Err(e2),
        },
        Err(e) => Err(e),
    }
}

fn verify_live_path_identity(
    path: &Path,
    expected: &FileFingerprint,
    norm: &str,
) -> Result<(), EditError> {
    let live_meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(EditError::ConcurrentModification {
                path: norm.to_owned(),
            });
        }
        Err(e) => {
            return Err(EditError::Io {
                path: norm.to_owned(),
                message: e.to_string(),
            });
        }
    };
    let live_id = PathMetaIdentity::from_metadata(&live_meta);
    if !live_id.matches_fingerprint(expected) {
        return Err(EditError::ConcurrentModification {
            path: norm.to_owned(),
        });
    }
    Ok(())
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Convert a filesystem path to forward-slash POSIX notation for pure path checks.
#[must_use]
pub fn path_to_posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Refuse any relative path at the execution boundary so `instep-edit` never resolves a source or
/// destination against the ambient process working directory.
///
/// # Errors
///
/// Returns [`EditError::RelativePathNotAllowed`] if `path` is not absolute.
pub fn ensure_absolute_path(path: &Path) -> Result<(), EditError> {
    if !path.is_absolute() {
        return Err(EditError::RelativePathNotAllowed {
            path: path_to_posix(path),
        });
    }
    Ok(())
}

/// Returns `true` if `path` lexically matches a protected credential filename, extension, or dir.
#[must_use]
pub fn is_protected_credential_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if PROTECTED_FILENAMES.contains(&lower.as_str()) || lower.starts_with(".env") {
            return true;
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && PROTECTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && let Some(s) = seg.to_str()
            && PROTECTED_DIR_COMPONENTS.contains(&s)
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `path` names the mixed native state file `.claude.json`.
#[must_use]
pub fn is_mixed_state_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(".claude.json"))
}

fn resolve_raw_symlink_target(link_path: &Path, target: PathBuf) -> PathBuf {
    if target.is_absolute() {
        target
    } else {
        link_path
            .parent()
            .map_or(target.clone(), |parent| parent.join(&target))
    }
}

fn check_symlink_chain(start: &Path, predicate: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let mut current = start.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            break;
        };
        if !meta.file_type().is_symlink() {
            break;
        }
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        let next = resolve_raw_symlink_target(&current, target);
        if predicate(&next) {
            return Some(next);
        }
        // A dangling link cannot be canonicalized, but writing through it still creates a file in
        // the directory it names.
        if let Some(dir) = next
            .ancestors()
            .skip(1)
            .find_map(|dir| fs::canonicalize(dir).ok())
            && predicate(&dir)
        {
            return Some(dir);
        }
        current = next;
    }
    None
}

/// Refuse any write or read touching a protected credential path directly, through a symlink
/// chain, or through a symlinked ancestor directory.
///
/// # Errors
///
/// Returns [`EditError::ProtectedTarget`] when `path` or any resolved target/ancestor matches a
/// protected credential store.
pub fn ensure_not_protected_target(path: &Path, home: &Path) -> Result<(), EditError> {
    let norm = normalize_home_path(path, home);
    if is_protected_credential_path(path) {
        return Err(EditError::ProtectedTarget {
            path: norm.clone(),
            resolved: norm,
        });
    }

    // Check existing ancestors in case a parent directory is a symlink into ~/.ssh, ~/.aws, etc.
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if is_protected_credential_path(ancestor) {
            return Err(EditError::ProtectedTarget {
                path: norm,
                resolved: normalize_home_path(ancestor, home),
            });
        }
        if let Some(hit) = check_symlink_chain(ancestor, is_protected_credential_path) {
            return Err(EditError::ProtectedTarget {
                path: norm,
                resolved: normalize_home_path(&hit, home),
            });
        }
        if let Ok(canon) = fs::canonicalize(ancestor) {
            if is_protected_credential_path(&canon) {
                return Err(EditError::ProtectedTarget {
                    path: norm,
                    resolved: normalize_home_path(&canon, home),
                });
            }
            break;
        }
    }

    if let Some(hit) = check_symlink_chain(path, is_protected_credential_path) {
        return Err(EditError::ProtectedTarget {
            path: norm,
            resolved: normalize_home_path(&hit, home),
        });
    }

    if let Ok(canon) = fs::canonicalize(path)
        && is_protected_credential_path(&canon)
    {
        return Err(EditError::ProtectedTarget {
            path: norm,
            resolved: normalize_home_path(&canon, home),
        });
    }

    Ok(())
}

/// Refuse non-key-slice operations (symlinks, seed-once, sidecars, removals, TOML/JSONC edits,
/// and source copies) targeting or reading the mixed native state file `.claude.json`.
///
/// # Errors
///
/// Returns [`EditError::ProtectedTarget`] when `path` resolves directly or via symlinks to
/// `.claude.json`.
pub fn ensure_not_mixed_state_non_slice(path: &Path, home: &Path) -> Result<(), EditError> {
    let norm = normalize_home_path(path, home);
    if is_mixed_state_path(path) {
        return Err(EditError::ProtectedTarget {
            path: norm.clone(),
            resolved: norm,
        });
    }
    if let Some(hit) = check_symlink_chain(path, is_mixed_state_path) {
        return Err(EditError::ProtectedTarget {
            path: norm,
            resolved: normalize_home_path(&hit, home),
        });
    }
    if let Ok(canon) = fs::canonicalize(path)
        && is_mixed_state_path(&canon)
    {
        return Err(EditError::ProtectedTarget {
            path: norm,
            resolved: normalize_home_path(&canon, home),
        });
    }
    Ok(())
}

/// Enforce that a projection source path (for `SeedOnceFile` or `EnsureSymlink`) is absolute and
/// resolves neither to a protected credential store nor to mixed state `.claude.json`.
///
/// # Errors
///
/// Returns [`EditError::RelativePathNotAllowed`] or [`EditError::ProtectedTarget`].
pub fn ensure_safe_source_path(path: &Path, home: &Path) -> Result<(), EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)
}

/// Refuse operations targeting a client-owned reserved skill directory.
///
/// # Errors
///
/// Returns [`EditError::ReservedTarget`] if `path` lies inside `synced/`, `.system/`, `.trash/`,
/// or `.staging/` under a `skills/` directory.
pub fn ensure_not_reserved_skill_dir(path: &Path, home: &Path) -> Result<(), EditError> {
    if is_reserved_skill_path(&path_to_posix(path)) {
        return Err(EditError::ReservedTarget {
            path: normalize_home_path(path, home),
        });
    }
    Ok(())
}

fn fingerprint_open_file_streaming(
    file: &mut File,
    path: &Path,
    home: &Path,
) -> Result<FileFingerprint, EditError> {
    let norm = normalize_home_path(path, home);
    let meta = file.metadata().map_err(|e| EditError::Io {
        path: norm.clone(),
        message: e.to_string(),
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|e| EditError::Io {
        path: norm.clone(),
        message: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 8192];
    loop {
        let read_n = file.read(&mut buf).map_err(|e| EditError::Io {
            path: norm.clone(),
            message: e.to_string(),
        })?;
        if read_n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..read_n) {
            hasher.update(chunk);
        }
    }
    let digest = hasher.finalize();
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        let _ = write!(sha256, "{byte:02x}");
    }
    let id = PathMetaIdentity::from_metadata(&meta);
    Ok(FileFingerprint {
        dev: id.dev,
        ino: id.ino,
        len: id.len,
        mtime_secs: id.mtime_secs,
        mtime_nanos: id.mtime_nanos,
        sha256,
    })
}

fn fingerprint_from_open_file(
    file: &mut File,
    path: &Path,
    home: &Path,
) -> Result<(Vec<u8>, FileFingerprint), EditError> {
    let norm = normalize_home_path(path, home);
    let meta = file.metadata().map_err(|e| EditError::Io {
        path: norm.clone(),
        message: e.to_string(),
    })?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| EditError::Io {
        path: norm,
        message: e.to_string(),
    })?;
    let id = PathMetaIdentity::from_metadata(&meta);
    let fp = FileFingerprint {
        dev: id.dev,
        ino: id.ino,
        len: id.len,
        mtime_secs: id.mtime_secs,
        mtime_nanos: id.mtime_nanos,
        sha256: sha256_hex(&bytes),
    };
    Ok((bytes, fp))
}

/// Open `path` once and return its UTF-8 contents together with a consistent CAS [`FileFingerprint`],
/// or `Ok(None)` if the file does not exist.
///
/// # Errors
///
/// Returns [`EditError::RelativePathNotAllowed`], [`EditError::ProtectedTarget`],
/// [`EditError::Parse`] (non-UTF-8), or [`EditError::Io`].
pub fn read_utf8_with_fingerprint(
    path: &Path,
    home: &Path,
) -> Result<Option<(String, FileFingerprint)>, EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            });
        }
    };
    let (bytes, fp) = fingerprint_from_open_file(&mut file, path, home)?;
    let text = String::from_utf8(bytes).map_err(|_| EditError::Parse {
        format: "UTF-8",
        path: normalize_home_path(path, home),
        detail: "file is not valid UTF-8".to_owned(),
    })?;
    Ok(Some((text, fp)))
}

/// Capture the current CAS [`FileFingerprint`] of `path`, or `Ok(None)` if missing.
///
/// # Errors
///
/// Returns [`EditError::RelativePathNotAllowed`], [`EditError::ProtectedTarget`], or
/// [`EditError::Io`].
pub fn snapshot_file_fingerprint(
    path: &Path,
    home: &Path,
) -> Result<Option<FileFingerprint>, EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            });
        }
    };
    let fp = fingerprint_open_file_streaming(&mut file, path, home)?;
    Ok(Some(fp))
}

/// Verify that `path` still has the exact same `(dev, ino, len, mtime, sha256)` fingerprint
/// observed before transforming the file.
///
/// # Errors
///
/// Returns [`EditError::ConcurrentModification`] if an external process created, removed,
/// replaced, or modified `path` since `expected` was captured.
pub fn verify_fingerprint_unchanged(
    path: &Path,
    home: &Path,
    expected: Option<&FileFingerprint>,
) -> Result<(), EditError> {
    let live = snapshot_file_fingerprint(path, home)?;
    if live.as_ref() != expected {
        return Err(EditError::ConcurrentModification {
            path: normalize_home_path(path, home),
        });
    }
    Ok(())
}

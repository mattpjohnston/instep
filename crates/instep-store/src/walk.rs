//! Depth-first traversal, with directories sorted as "name/" so that e.g. a.txt
//! precedes a/b. On Unix every lookup below the root is relative to an open fd.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path};

use unicode_normalization::UnicodeNormalization;

use crate::StoreError;
use platform::Directory;

pub(super) fn visit(
    root: &Path,
    mut consume: impl FnMut(&str, File) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    // Strip a trailing slash or /. before lstat, even for a symlink passed as root.
    let root = root.components().as_path();
    for component in root.components() {
        match component {
            Component::ParentDir => {
                return Err(StoreError::InvalidPathComponent { path: root.into() });
            }
            Component::Normal(name) => {
                validate_root_component(root, name)?;
            }
            _ => {}
        }
    }
    let metadata = fs::symlink_metadata(root).map_err(|e| io_error(root, e))?;
    if is_link(&metadata) {
        return Err(StoreError::SymlinkRejected { path: root.into() });
    }
    if !metadata.is_dir() {
        return Err(StoreError::SpecialFileRejected { path: root.into() });
    }
    let canon = fs::canonicalize(root).map_err(|e| io_error(root, e))?;
    for component in canon.components() {
        if let Component::Normal(name) = component
            && let Some(s) = name.to_str()
            && is_protected_name(s)
        {
            return Err(StoreError::ProtectedPath { path: root.into() });
        }
    }

    let dir = Directory::root(root).map_err(|e| io_error(root, e))?;
    let mut stack = vec![children(dir, String::new())?];
    while let Some((dir, prefix, entries)) = stack.last_mut() {
        let Some(name) = entries.next() else {
            stack.pop();
            continue;
        };
        let path = format!("{prefix}{name}");
        let error = |e| io_error(Path::new(&path), e);
        if let Some(child) = name.strip_suffix('/') {
            let next = dir.child(child).map_err(error)?;
            stack.push(children(next, path)?);
        } else {
            let file = dir.file(&name).map_err(error)?;
            if !file.metadata().map_err(error)?.is_file() {
                return Err(StoreError::SpecialFileRejected { path: path.into() });
            }
            consume(&path, file)?;
        }
    }
    Ok(())
}

pub(super) fn io_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.into(),
        source,
    }
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    metadata.is_symlink()
}

enum Kind {
    Directory,
    Regular,
    Link,
    Special,
}

type Frame = (Directory, String, std::vec::IntoIter<String>);

fn children(dir: Directory, prefix: String) -> Result<Frame, StoreError> {
    let mut seen = BTreeSet::new();
    let mut names = Vec::new();
    let entries = dir.entries().map_err(|e| io_error(Path::new(&prefix), e))?;
    for (name, kind) in entries {
        let path = Path::new(&prefix).join(&name);
        let name = validate_entry_name(&path)?;
        let folded = fold_case_key(name);
        if !seen.insert(folded) {
            return Err(StoreError::CaseCollision { path });
        }
        match kind {
            Kind::Link => return Err(StoreError::SymlinkRejected { path }),
            Kind::Special => return Err(StoreError::SpecialFileRejected { path }),
            Kind::Directory => names.push(format!("{name}/")),
            Kind::Regular => names.push(name.to_owned()),
        }
    }
    names.sort_unstable();
    Ok((dir, prefix, names.into_iter()))
}

pub(crate) fn fold_case_key(name: &str) -> String {
    name.nfc()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .collect()
}

fn is_protected_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "auth.json"
            | ".credentials.json"
            | "antigravity-oauth-token"
            | "mcp-auth.json"
            | "secrets.json"
            | ".claude.json"
            | ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
    ) || lower.starts_with(".env")
        || [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

fn validate_root_component(root: &Path, raw: &std::ffi::OsStr) -> Result<(), StoreError> {
    let invalid = || StoreError::InvalidPathComponent { path: root.into() };
    let name = raw.to_str().ok_or_else(invalid)?;
    if name.contains("..") || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    if is_protected_name(name) {
        return Err(StoreError::ProtectedPath { path: root.into() });
    }
    Ok(())
}

pub(crate) fn validate_entry_name(path: &Path) -> Result<&str, StoreError> {
    let invalid = || StoreError::InvalidPathComponent { path: path.into() };
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    if name.contains("..") || name.contains(['/', '\\']) || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let lower = name.to_ascii_lowercase();
    let stem = lower
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let device = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    if name.ends_with(['.', ' '])
        || matches!(stem, "con" | "prn" | "aux" | "nul")
        || device.is_some_and(|suffix| matches!(suffix.as_bytes(), [b'1'..=b'9']))
    {
        return Err(StoreError::ReservedFilename { path: path.into() });
    }
    if is_protected_name(name) {
        return Err(StoreError::ProtectedPath { path: path.into() });
    }
    Ok(name)
}

#[cfg(unix)]
mod platform {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};

    use super::Kind;

    const READ: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK);

    pub(super) struct Directory(File);

    impl Directory {
        pub(super) fn root(root: &Path) -> io::Result<Self> {
            Ok(Self(
                fs::open(root, READ | OFlags::DIRECTORY, Mode::empty())?.into(),
            ))
        }

        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            Ok(Self(
                fs::openat(&self.0, name, READ | OFlags::DIRECTORY, Mode::empty())?.into(),
            ))
        }

        pub(super) fn file(&self, name: &str) -> io::Result<File> {
            Ok(fs::openat(&self.0, name, READ, Mode::empty())?.into())
        }

        pub(super) fn entries(&self) -> io::Result<Vec<(OsString, Kind)>> {
            let mut entries = Vec::new();
            for entry in Dir::read_from(&self.0)? {
                let entry = entry?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                // The fd-relative equivalent of symlink_metadata, including on filesystems
                // where the directory entry itself has no file type.
                let stat = fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?;
                let kind = match FileType::from_raw_mode(stat.st_mode) {
                    FileType::RegularFile => Kind::Regular,
                    FileType::Directory => Kind::Directory,
                    FileType::Symlink => Kind::Link,
                    _ => Kind::Special,
                };
                entries.push((
                    std::ffi::OsStr::from_bytes(name.to_bytes()).to_owned(),
                    kind,
                ));
            }
            Ok(entries)
        }
    }
}

#[cfg(not(unix))]
mod platform {
    use std::ffi::OsString;
    use std::fs::{self, File};
    use std::io;
    use std::path::{Path, PathBuf};

    use super::Kind;

    pub(super) struct Directory(PathBuf);

    impl Directory {
        pub(super) fn root(root: &Path) -> io::Result<Self> {
            let metadata = fs::symlink_metadata(root)?;
            if super::is_link(&metadata) || !metadata.is_dir() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(Self(root.into()))
        }

        pub(super) fn child(&self, name: &str) -> io::Result<Self> {
            Self::root(&self.0.join(name))
        }

        pub(super) fn file(&self, name: &str) -> io::Result<File> {
            let mut options = File::options();
            options.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                options.custom_flags(OPEN_REPARSE_POINT);
            }
            options.open(self.0.join(name))
        }

        pub(super) fn entries(&self) -> io::Result<Vec<(OsString, Kind)>> {
            fs::read_dir(&self.0)?
                .map(|entry| {
                    let entry = entry?;
                    let meta = fs::symlink_metadata(entry.path())?;
                    let kind = if super::is_link(&meta) {
                        Kind::Link
                    } else if meta.is_dir() {
                        Kind::Directory
                    } else if meta.is_file() {
                        Kind::Regular
                    } else {
                        Kind::Special
                    };
                    Ok((entry.file_name(), kind))
                })
                .collect()
        }
    }
}

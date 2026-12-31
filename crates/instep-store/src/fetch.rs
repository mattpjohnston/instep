//! Safe bare-mirror git fetching, confined tree extraction, immutable content-addressed
//! skill store materialization, and read-only Codex manual-only overlays.
//!
//! Never checks out an untrusted git working tree, disables git hooks/fsmonitor/submodules/ext
//! helpers, enforces bounded command timeouts, validates every git tree entry against the same
//! confinement rules as [`crate::hash_skill_tree`] before writing a byte, and publishes immutable
//! store entries via atomic rename.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    LockedSkill, SkillTreeSnapshot, StoreError, hash_skill_tree, validate_commit_sha,
    validate_source_url, verify_tree_against_lock, walk,
};

/// Canonical `agents/openai.yaml` sidecar written inside read-only Codex overlays for manual-only
/// immutable store skills whose upstream tree omits implicit-invocation policy.
pub const CODEX_OVERLAY_OPENAI_YAML: &str = "policy:\n  allow_implicit_invocation: false\n";

/// Default per-command timeout for bounded `git` subprocesses.
pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum single blob size permitted when extracting a skill from a bare git mirror (64 MiB).
const MAX_BLOB_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum cumulative extracted byte count for a single skill tree (256 MiB).
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parsed git skill source normalized from GitHub shorthand (`owner/repo`), GitHub
/// `/tree/<ref>[/<subpath>]` URLs, or explicit HTTPS/SSH git repository URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGitSource {
    pub repo_url: String,
    pub git_ref: Option<String>,
    pub subpath: Option<String>,
}

/// Policy controlling whether missing pinned git skills or overlays may be materialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchPolicy {
    /// Strictly read-only (`instep plan`): zero network calls and zero filesystem writes.
    ReadOnlyCache,
    /// Offline materialization (`instep apply --offline`): zero network calls, allows building
    /// local read-only Codex overlays from already-verified cached store entries.
    OfflineCache,
    /// Fetch missing pinned commits into `<cache_dir>/git`, stage into `<cache_dir>/store`,
    /// and materialize read-only Codex overlays as needed.
    FetchMissing,
}

/// Configuration for bare git mirror and content-addressed store operations.
#[derive(Debug, Clone)]
pub struct StoreFetchOptions {
    pub cache_dir: PathBuf,
    pub timeout: Duration,
}

impl StoreFetchOptions {
    /// Construct store fetch options rooted at `cache_dir` with [`DEFAULT_GIT_TIMEOUT`].
    #[must_use]
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            cache_dir,
            timeout: DEFAULT_GIT_TIMEOUT,
        }
    }
}

/// One skill directory discovered inside a pinned git commit tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredGitSkill {
    pub name: String,
    pub skill_path: String,
}

/// One skill staged, hashed, and published in the immutable content-addressed store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedStoreEntry {
    pub skill_path: String,
    pub commit: String,
    pub store_dir: PathBuf,
    pub effective_dir: PathBuf,
    pub snapshot: SkillTreeSnapshot,
    pub has_codex_manual_policy: bool,
}

/// Result of resolving a locked skill against the local content-addressed store under a
/// [`FetchPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLockedSkill {
    pub store_dir: PathBuf,
    pub effective_dir: PathBuf,
    pub cached: bool,
    pub manual_only: bool,
    pub has_codex_manual_policy: bool,
}

/// Parse GitHub shorthand (`owner/repo`), GitHub `/tree/<ref>[/<subpath>]` URLs, or credential-free
/// HTTPS/SSH git URLs into a validated [`ParsedGitSource`].
///
/// # Errors
///
/// Returns [`StoreError::InvalidSourceUrl`] or [`StoreError::InvalidSubpath`] if the source embeds
/// credentials, query strings, fragments, control characters, leading dashes, or unsafe segments.
pub fn parse_git_source(raw: &str) -> Result<ParsedGitSource, StoreError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.starts_with('-')
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err(StoreError::InvalidSourceUrl);
    }

    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") || lower.starts_with("file://") {
        return Err(StoreError::InvalidSourceUrl);
    }

    if let Some(parsed) = try_parse_github_tree_url(raw)? {
        return Ok(parsed);
    }

    if !raw.contains("://")
        && !raw.contains('@')
        && !raw.contains(':')
        && let Some((owner, repo)) = raw.split_once('/')
        && !repo.contains('/')
    {
        if !is_safe_repo_slug(owner) || !is_safe_repo_slug(repo.trim_end_matches(".git")) {
            return Err(StoreError::InvalidSourceUrl);
        }
        let repo_clean = repo.trim_end_matches(".git");
        return Ok(ParsedGitSource {
            repo_url: format!("https://github.com/{owner}/{repo_clean}.git"),
            git_ref: None,
            subpath: None,
        });
    }

    validate_source_url(raw)?;
    Ok(ParsedGitSource {
        repo_url: raw.to_owned(),
        git_ref: None,
        subpath: None,
    })
}

fn is_safe_repo_slug(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn try_parse_github_tree_url(raw: &str) -> Result<Option<ParsedGitSource>, StoreError> {
    let Some(rest) = raw
        .strip_prefix("https://github.com/")
        .or_else(|| raw.strip_prefix("https://www.github.com/"))
    else {
        return Ok(None);
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 4 || parts.get(2) != Some(&"tree") {
        return Ok(None);
    }
    let owner = parts.first().copied().unwrap_or("");
    let repo = parts.get(1).copied().unwrap_or("");
    let git_ref = parts.get(3).copied().unwrap_or("");
    if !is_safe_repo_slug(owner)
        || !is_safe_repo_slug(repo.trim_end_matches(".git"))
        || git_ref.is_empty()
        || git_ref.starts_with('-')
        || git_ref == "."
        || git_ref == ".."
    {
        return Err(StoreError::InvalidSourceUrl);
    }
    let subpath = if parts.len() > 4 {
        let joined = parts.get(4..).unwrap_or(&[]).join("/");
        let cleaned = joined.trim_end_matches('/');
        if cleaned.is_empty() {
            None
        } else {
            Some(validate_relative_subpath(cleaned)?)
        }
    } else {
        None
    };
    let repo_clean = repo.trim_end_matches(".git");
    Ok(Some(ParsedGitSource {
        repo_url: format!("https://github.com/{owner}/{repo_clean}.git"),
        git_ref: Some(git_ref.to_owned()),
        subpath,
    }))
}

/// Validate a relative POSIX subpath inside a git repository (rejecting absolute paths, `..`,
/// backslashes, control characters, Windows reserved names, and protected credential names).
///
/// # Errors
///
/// Returns [`StoreError::InvalidSubpath`] or [`StoreError::ProtectedPath`] on unsafe paths.
pub fn validate_relative_subpath(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".to_owned());
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(StoreError::InvalidSubpath {
            subpath: raw.to_owned(),
        });
    }
    let mut clean_parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(StoreError::InvalidSubpath {
                subpath: raw.to_owned(),
            });
        }
        walk::validate_entry_name(Path::new(seg))?;
        clean_parts.push(seg);
    }
    Ok(clean_parts.join("/"))
}

/// Normalize a credential-free git repository URL for deterministic comparison and mirror keying.
#[must_use]
pub fn normalize_repo_url_key(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let stripped = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if let Some((scheme, rest)) = stripped.split_once("://") {
        if let Some((host, path)) = rest.split_once('/') {
            format!(
                "{}://{}/{path}",
                scheme.to_ascii_lowercase(),
                host.to_ascii_lowercase()
            )
        } else {
            format!(
                "{}://{}",
                scheme.to_ascii_lowercase(),
                rest.to_ascii_lowercase()
            )
        }
    } else if let Some((user_host, path)) = stripped.split_once(':') {
        format!("{}:{path}", user_host.to_ascii_lowercase())
    } else {
        stripped.to_owned()
    }
}

/// Return `true` when two repository URLs refer to the same upstream repository after normalizing
/// scheme/host casing, trailing slashes, and optional `.git` suffixes.
#[must_use]
pub fn same_repo_url(a: &str, b: &str) -> bool {
    normalize_repo_url_key(a) == normalize_repo_url_key(b)
}

/// Validate and extract the 64-character lowercase hex digest from an `agent-tree-v1:sha256:<hex>`
/// tree digest string.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTreeDigest`] if the prefix or 64-char hex digest is invalid.
pub fn digest_hex_from_tree_digest(tree_digest: &str) -> Result<&str, StoreError> {
    let Some(hex) = tree_digest.strip_prefix("agent-tree-v1:sha256:") else {
        return Err(StoreError::InvalidTreeDigest);
    };
    if hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        Ok(hex)
    } else {
        Err(StoreError::InvalidTreeDigest)
    }
}

/// Compute the deterministic store directory path `<cache_dir>/store/<hex>` for a tree digest.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTreeDigest`] if `tree_digest` is malformed.
pub fn store_dir_for_digest(cache_dir: &Path, tree_digest: &str) -> Result<PathBuf, StoreError> {
    let hex = digest_hex_from_tree_digest(tree_digest)?;
    Ok(cache_dir.join("store").join(hex))
}

/// Compute the deterministic Codex manual-only overlay path
/// `<cache_dir>/overlays/<hex>-codex-manual` for a tree digest.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTreeDigest`] if `tree_digest` is malformed.
pub fn codex_overlay_dir_for_digest(
    cache_dir: &Path,
    tree_digest: &str,
) -> Result<PathBuf, StoreError> {
    let hex = digest_hex_from_tree_digest(tree_digest)?;
    Ok(cache_dir
        .join("overlays")
        .join(format!("{hex}-codex-manual")))
}

/// Resolved remote git reference (`commit` SHA plus canonical remote ref name such as
/// `refs/heads/main`, `refs/tags/v1.0`, or `HEAD`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRemoteRef {
    pub commit: String,
    pub full_ref: String,
}

/// Resolve a remote git ref (branch, tag, or `HEAD` when `None`) to a full 40/64-character hex
/// commit SHA without cloning the repository.
///
/// # Errors
///
/// Returns [`StoreError::InvalidSourceUrl`], [`StoreError::GitCommandFailed`],
/// [`StoreError::GitTimeout`], or [`StoreError::InvalidCommitSha`].
pub fn resolve_remote_ref(
    repo_url: &str,
    git_ref: Option<&str>,
    opts: &StoreFetchOptions,
) -> Result<String, StoreError> {
    resolve_remote_ref_detailed(repo_url, git_ref, opts).map(|r| r.commit)
}

/// Resolve a remote git ref to both its pinned commit SHA and canonical full ref name
/// (`refs/heads/...`, `refs/tags/...`, or `HEAD`).
///
/// # Errors
///
/// Returns [`StoreError::InvalidSourceUrl`], [`StoreError::GitCommandFailed`],
/// [`StoreError::GitTimeout`], or [`StoreError::InvalidCommitSha`].
pub fn resolve_remote_ref_detailed(
    repo_url: &str,
    git_ref: Option<&str>,
    opts: &StoreFetchOptions,
) -> Result<ResolvedRemoteRef, StoreError> {
    validate_source_url(repo_url)?;
    let target_ref = git_ref.unwrap_or("HEAD");
    if target_ref.is_empty()
        || target_ref.starts_with('-')
        || target_ref
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(StoreError::GitCommandFailed {
            command: "git ls-remote".to_owned(),
            detail: "invalid git ref".to_owned(),
        });
    }
    if validate_commit_sha(target_ref).is_ok() {
        let lower = target_ref.to_ascii_lowercase();
        return Ok(ResolvedRemoteRef {
            commit: lower.clone(),
            full_ref: lower,
        });
    }

    let mut args = vec!["ls-remote".to_owned(), "--".to_owned(), repo_url.to_owned()];
    if target_ref == "HEAD" {
        args.push(target_ref.to_owned());
    } else if target_ref.starts_with("refs/tags/") {
        args.push(target_ref.to_owned());
        args.push(format!("{target_ref}^{{}}"));
    } else if target_ref.starts_with("refs/") {
        args.push(target_ref.to_owned());
    } else {
        args.push(format!("refs/heads/{target_ref}"));
        args.push(format!("refs/tags/{target_ref}"));
        args.push(format!("refs/tags/{target_ref}^{{}}"));
    }
    let output = run_git_bounded(None, &args, None, opts.timeout)?;
    let text = String::from_utf8_lossy(&output);
    parse_ls_remote_output(&text, target_ref).ok_or_else(|| StoreError::GitCommandFailed {
        command: "git ls-remote".to_owned(),
        detail: format!("ref '{target_ref}' not found in repository"),
    })
}

fn parse_ls_remote_output(text: &str, target_ref: &str) -> Option<ResolvedRemoteRef> {
    let mut exact_match: Option<ResolvedRemoteRef> = None;
    let mut peeled_tag: Option<ResolvedRemoteRef> = None;
    let tag_full = if target_ref.starts_with("refs/tags/") {
        target_ref.to_owned()
    } else {
        format!("refs/tags/{target_ref}")
    };
    let head_full = format!("refs/heads/{target_ref}");
    let peeled_name = format!("{tag_full}^{{}}");

    for line in text.lines() {
        let Some((sha, name)) = line.split_once('\t') else {
            continue;
        };
        if validate_commit_sha(sha).is_err() {
            continue;
        }
        let lower_sha = sha.to_ascii_lowercase();
        if name == target_ref || name == head_full || name == tag_full {
            exact_match = Some(ResolvedRemoteRef {
                commit: lower_sha.clone(),
                full_ref: name.to_owned(),
            });
        }
        if name == peeled_name {
            peeled_tag = Some(ResolvedRemoteRef {
                commit: lower_sha,
                full_ref: tag_full.clone(),
            });
        }
    }
    peeled_tag.or(exact_match)
}

/// Ensure a bare git mirror under `<cache_dir>/git/<url-hash>` contains the exact pinned `commit`.
///
/// Cache hits (`cat-file -e <commit>^{commit}`) perform zero network operations.
///
/// # Errors
///
/// Returns [`StoreError::InvalidSourceUrl`], [`StoreError::InvalidCommitSha`],
/// [`StoreError::GitCommandFailed`], [`StoreError::GitTimeout`], or [`StoreError::Io`].
pub fn ensure_bare_mirror_commit(
    repo_url: &str,
    commit: &str,
    opts: &StoreFetchOptions,
) -> Result<PathBuf, StoreError> {
    validate_source_url(repo_url)?;
    validate_commit_sha(commit)?;

    let git_root = opts.cache_dir.join("git");
    fs::create_dir_all(&git_root).map_err(|e| walk::io_error(&git_root, e))?;
    let mirror_key = sha256_hex(normalize_repo_url_key(repo_url).as_bytes());
    let mirror_dir = git_root.join(&mirror_key);
    let lock_path = git_root.join(format!("{mirror_key}.lock"));
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| walk::io_error(&lock_path, e))?;
    lock_file
        .lock()
        .map_err(|e| walk::io_error(&lock_path, e))?;

    if !mirror_dir.join("HEAD").is_file() {
        fs::create_dir_all(&mirror_dir).map_err(|e| walk::io_error(&mirror_dir, e))?;
        run_git_bounded(
            None,
            &[
                "init".to_owned(),
                "--bare".to_owned(),
                "--quiet".to_owned(),
                mirror_dir.to_string_lossy().into_owned(),
            ],
            None,
            opts.timeout,
        )?;
    }

    let commit_spec = format!("{commit}^{{commit}}");
    if run_git_bounded(
        Some(&mirror_dir),
        &["cat-file".to_owned(), "-e".to_owned(), commit_spec.clone()],
        None,
        opts.timeout,
    )
    .is_ok()
    {
        return Ok(mirror_dir);
    }

    // Attempt targeted single-commit fetch first; fall back to fetching heads/tags if the
    // upstream server disables `uploadpack.allowReachableSHA1InWant`.
    let direct_fetch = run_git_bounded(
        Some(&mirror_dir),
        &[
            "fetch".to_owned(),
            "--no-tags".to_owned(),
            "--depth=1".to_owned(),
            "--".to_owned(),
            repo_url.to_owned(),
            commit.to_owned(),
        ],
        None,
        opts.timeout,
    );
    if direct_fetch.is_err() {
        run_git_bounded(
            Some(&mirror_dir),
            &[
                "fetch".to_owned(),
                "--no-tags".to_owned(),
                "--".to_owned(),
                repo_url.to_owned(),
                "+refs/heads/*:refs/remotes/origin/*".to_owned(),
                "+refs/tags/*:refs/tags/*".to_owned(),
            ],
            None,
            opts.timeout,
        )?;
    }

    run_git_bounded(
        Some(&mirror_dir),
        &["cat-file".to_owned(), "-e".to_owned(), commit_spec],
        None,
        opts.timeout,
    )?;

    Ok(mirror_dir)
}

#[derive(Debug, Clone)]
struct GitTreeEntry {
    mode: String,
    oid: String,
    rel_path: String,
}

fn list_commit_tree_entries(
    mirror_dir: &Path,
    commit: &str,
    prefix: Option<&str>,
    timeout: Duration,
) -> Result<Vec<GitTreeEntry>, StoreError> {
    let mut args = vec![
        "ls-tree".to_owned(),
        "-r".to_owned(),
        "-z".to_owned(),
        commit.to_owned(),
    ];
    if let Some(sub) = prefix
        && !sub.is_empty()
        && sub != "."
    {
        args.push("--".to_owned());
        args.push(sub.to_owned());
    }
    let raw = run_git_bounded(Some(mirror_dir), &args, None, timeout)?;
    let mut entries = Vec::new();
    for record in raw.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            return Err(StoreError::GitCommandFailed {
                command: "git ls-tree".to_owned(),
                detail: "malformed git ls-tree record".to_owned(),
            });
        };
        let header = std::str::from_utf8(record.get(..tab_pos).unwrap_or(&[])).map_err(|_| {
            StoreError::GitCommandFailed {
                command: "git ls-tree".to_owned(),
                detail: "non-UTF-8 git ls-tree header".to_owned(),
            }
        })?;
        let path_bytes = record.get(tab_pos.saturating_add(1)..).unwrap_or(&[]);
        let rel_path =
            std::str::from_utf8(path_bytes).map_err(|_| StoreError::InvalidPathComponent {
                path: PathBuf::from("<non-utf8>"),
            })?;
        let mut cols = header.split(' ');
        let mode = cols.next().unwrap_or("");
        let kind = cols.next().unwrap_or("");
        let oid = cols.next().unwrap_or("");
        if mode.is_empty() || oid.is_empty() || kind.is_empty() {
            return Err(StoreError::GitCommandFailed {
                command: "git ls-tree".to_owned(),
                detail: "incomplete git ls-tree metadata".to_owned(),
            });
        }
        entries.push(GitTreeEntry {
            mode: mode.to_owned(),
            oid: oid.to_owned(),
            rel_path: rel_path.to_owned(),
        });
    }
    Ok(entries)
}

fn is_valid_skill_dir_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !matches!(name, "synced" | ".system" | ".trash" | ".staging")
        && walk::validate_entry_name(Path::new(name)).is_ok()
}

fn repo_slug_from_url(repo_url: &str) -> String {
    let norm = normalize_repo_url_key(repo_url);
    norm.rsplit('/')
        .next()
        .filter(|s| is_valid_skill_dir_name(s))
        .unwrap_or("skill")
        .to_owned()
}

/// Discover all candidate skills inside a pinned git commit (at `subpath` if given, or across the
/// repository root and standard `skills/`, `.agents/skills/`, `.claude/skills/` directories).
///
/// # Errors
///
/// Returns [`StoreError::InvalidCommitSha`], [`StoreError::InvalidSubpath`],
/// [`StoreError::GitCommandFailed`], or [`StoreError::GitTimeout`].
pub fn discover_skills_in_commit(
    mirror_dir: &Path,
    commit: &str,
    subpath: Option<&str>,
    repo_url: &str,
    opts: &StoreFetchOptions,
) -> Result<Vec<DiscoveredGitSkill>, StoreError> {
    validate_commit_sha(commit)?;
    let clean_sub = match subpath {
        Some(raw) => {
            let s = validate_relative_subpath(raw)?;
            (s != ".").then_some(s)
        }
        None => None,
    };
    let entries = list_commit_tree_entries(mirror_dir, commit, clean_sub.as_deref(), opts.timeout)?;

    let mut skill_dirs: BTreeSet<String> = BTreeSet::new();
    for entry in &entries {
        if !matches!(entry.mode.as_str(), "100644" | "100755") {
            continue;
        }
        if entry.rel_path == "SKILL.md" {
            skill_dirs.insert(".".to_owned());
        } else if let Some(dir) = entry.rel_path.strip_suffix("/SKILL.md") {
            skill_dirs.insert(dir.to_owned());
        }
    }

    let base = clean_sub.as_deref().unwrap_or(".");
    if skill_dirs.contains(base) {
        let name = if base == "." {
            repo_slug_from_url(repo_url)
        } else {
            base.rsplit('/')
                .next()
                .filter(|s| is_valid_skill_dir_name(s))
                .unwrap_or("skill")
                .to_owned()
        };
        return Ok(vec![DiscoveredGitSkill {
            name,
            skill_path: base.to_owned(),
        }]);
    }

    let direct_prefix = if base == "." {
        String::new()
    } else {
        format!("{base}/")
    };
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    collect_direct_skill_children(&skill_dirs, &direct_prefix, &mut found);

    if found.is_empty() && clean_sub.is_none() {
        for standard_root in ["skills/", ".agents/skills/", ".claude/skills/"] {
            collect_direct_skill_children(&skill_dirs, standard_root, &mut found);
            if !found.is_empty() {
                break;
            }
        }
    }

    Ok(found
        .into_iter()
        .map(|(name, skill_path)| DiscoveredGitSkill { name, skill_path })
        .collect())
}

fn collect_direct_skill_children(
    skill_dirs: &BTreeSet<String>,
    prefix: &str,
    out: &mut BTreeMap<String, String>,
) {
    for dir in skill_dirs {
        let Some(rest) = dir.strip_prefix(prefix) else {
            continue;
        };
        if rest.is_empty() || rest.contains('/') || !is_valid_skill_dir_name(rest) {
            continue;
        }
        out.entry(rest.to_owned()).or_insert_with(|| dir.clone());
    }
}

/// Extract a skill subtree from `mirror_dir` at `commit`, validate every entry against confinement
/// rules before writing to disk, hash with [`hash_skill_tree`], verify against `expected_lock` if
/// provided, publish atomically into `<cache_dir>/store/<hex>`, and build a read-only Codex
/// manual-only overlay when required.
///
/// # Errors
///
/// Fails closed on symlinks, special files, protected names, reserved names, case collisions,
/// digest/script drift against `expected_lock`, or git/IO errors.
pub fn materialize_skill_from_commit(
    mirror_dir: &Path,
    commit: &str,
    skill_path: &str,
    expected_lock: Option<&LockedSkill>,
    opts: &StoreFetchOptions,
) -> Result<MaterializedStoreEntry, StoreError> {
    validate_commit_sha(commit)?;
    let clean_path = validate_relative_subpath(skill_path)?;
    let prefix_arg = (clean_path != ".").then_some(clean_path.as_str());
    let raw_entries = list_commit_tree_entries(mirror_dir, commit, prefix_arg, opts.timeout)?;
    let scoped = validate_and_scope_tree_entries(&raw_entries, &clean_path)?;
    if scoped.is_empty() {
        return Err(StoreError::SkillNotFoundInRepo {
            skill: clean_path,
            repo_url: mirror_dir.to_string_lossy().into_owned(),
        });
    }

    let store_root = opts.cache_dir.join("store");
    fs::create_dir_all(&store_root).map_err(|e| walk::io_error(&store_root, e))?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = store_root.join(format!(".staging-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging_dir).map_err(|e| walk::io_error(&staging_dir, e))?;

    let ctx = PublishContext {
        mirror_dir,
        staging_dir: &staging_dir,
        store_root: &store_root,
        commit,
        skill_path: &clean_path,
        expected_lock,
        opts,
    };
    let result = extract_and_publish(&ctx, &scoped);
    if result.is_err() {
        let _ = remove_dir_readonly_safe(&staging_dir);
    }
    result
}

#[derive(Debug, Clone)]
struct ScopedBlob {
    rel_path: String,
    oid: String,
    executable: bool,
}

fn validate_and_scope_tree_entries(
    entries: &[GitTreeEntry],
    skill_path: &str,
) -> Result<Vec<ScopedBlob>, StoreError> {
    let strip_prefix = if skill_path == "." {
        String::new()
    } else {
        format!("{skill_path}/")
    };
    let mut sibling_cases: BTreeMap<String, BTreeMap<String, (String, bool)>> = BTreeMap::new();
    let mut out = Vec::new();

    for entry in entries {
        let rel = if strip_prefix.is_empty() {
            entry.rel_path.as_str()
        } else if let Some(rest) = entry.rel_path.strip_prefix(&strip_prefix) {
            rest
        } else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let path_obj = Path::new(rel);
        match entry.mode.as_str() {
            "120000" => {
                return Err(StoreError::SymlinkRejected {
                    path: path_obj.into(),
                });
            }
            "100644" | "100755" => {}
            _ => {
                return Err(StoreError::SpecialFileRejected {
                    path: path_obj.into(),
                });
            }
        }

        let mut dir_key = String::new();
        let segments: Vec<&str> = rel.split('/').collect();
        for (idx, seg) in segments.iter().enumerate() {
            let seg_path = if dir_key.is_empty() {
                PathBuf::from(seg)
            } else {
                PathBuf::from(format!("{dir_key}/{seg}"))
            };
            walk::validate_entry_name(&seg_path)?;
            let folded = walk::fold_case_key(seg);
            let is_dir = idx + 1 < segments.len();
            let dir_map = sibling_cases.entry(dir_key.clone()).or_default();
            if let Some((prev_exact, prev_is_dir)) = dir_map.get(&folded) {
                if !(is_dir && *prev_is_dir && prev_exact == seg) {
                    return Err(StoreError::CaseCollision { path: seg_path });
                }
            } else {
                dir_map.insert(folded, ((*seg).to_owned(), is_dir));
            }
            if !dir_key.is_empty() {
                dir_key.push('/');
            }
            dir_key.push_str(seg);
        }

        out.push(ScopedBlob {
            rel_path: rel.to_owned(),
            oid: entry.oid.clone(),
            executable: entry.mode == "100755",
        });
    }
    Ok(out)
}

struct PublishContext<'a> {
    mirror_dir: &'a Path,
    staging_dir: &'a Path,
    store_root: &'a Path,
    commit: &'a str,
    skill_path: &'a str,
    expected_lock: Option<&'a LockedSkill>,
    opts: &'a StoreFetchOptions,
}

fn verify_snapshot_matches_expected(
    dir: &Path,
    expected_lock: Option<&LockedSkill>,
    expected_digest: Option<&str>,
) -> Result<SkillTreeSnapshot, StoreError> {
    if let Some(locked) = expected_lock {
        let snap = verify_tree_against_lock(dir, locked)?;
        if snap.disable_model_invocation != locked.disable_model_invocation {
            return Err(StoreError::LockMismatch {
                skill: locked.skill_path.clone(),
                detail: "disable_model_invocation in lockfile disagrees with SKILL.md".to_owned(),
            });
        }
        return Ok(snap);
    }
    let snap = hash_skill_tree(dir)?;
    if let Some(exp) = expected_digest
        && snap.tree_digest != exp
    {
        return Err(StoreError::DigestMismatch {
            expected: exp.to_owned(),
            actual: snap.tree_digest,
        });
    }
    Ok(snap)
}

fn extract_and_publish(
    ctx: &PublishContext<'_>,
    blobs: &[ScopedBlob],
) -> Result<MaterializedStoreEntry, StoreError> {
    extract_blobs_to_dir(ctx.mirror_dir, blobs, ctx.staging_dir, ctx.opts.timeout)?;

    let snapshot = verify_snapshot_matches_expected(ctx.staging_dir, ctx.expected_lock, None)?;
    let hex = digest_hex_from_tree_digest(&snapshot.tree_digest)?;
    set_tree_readonly(ctx.staging_dir)?;

    let final_dir = ctx.store_root.join(hex);
    if fs::symlink_metadata(&final_dir).is_ok() {
        let existing_snap = verify_snapshot_matches_expected(
            &final_dir,
            ctx.expected_lock,
            Some(&snapshot.tree_digest),
        )?;
        let _ = remove_dir_readonly_safe(ctx.staging_dir);
        let (effective_dir, has_codex_manual_policy, _) = resolve_or_build_codex_overlay(
            &final_dir,
            hex,
            existing_snap.disable_model_invocation,
            ctx.opts,
            FetchPolicy::FetchMissing,
        )?;
        return Ok(MaterializedStoreEntry {
            skill_path: ctx.skill_path.to_owned(),
            commit: ctx.commit.to_owned(),
            store_dir: final_dir,
            effective_dir,
            snapshot: existing_snap,
            has_codex_manual_policy,
        });
    }

    if let Err(err) = fs::rename(ctx.staging_dir, &final_dir) {
        if fs::symlink_metadata(&final_dir).is_ok() {
            let _ = remove_dir_readonly_safe(ctx.staging_dir);
            let _ = verify_snapshot_matches_expected(
                &final_dir,
                ctx.expected_lock,
                Some(&snapshot.tree_digest),
            )?;
        } else {
            return Err(walk::io_error(&final_dir, err));
        }
    }

    let (effective_dir, has_codex_manual_policy, _) = resolve_or_build_codex_overlay(
        &final_dir,
        hex,
        snapshot.disable_model_invocation,
        ctx.opts,
        FetchPolicy::FetchMissing,
    )?;

    Ok(MaterializedStoreEntry {
        skill_path: ctx.skill_path.to_owned(),
        commit: ctx.commit.to_owned(),
        store_dir: final_dir,
        effective_dir,
        snapshot,
        has_codex_manual_policy,
    })
}

fn stream_git_blobs(
    stdout: impl Read,
    blobs: &[ScopedBlob],
    staging_dir: &Path,
) -> Result<(), StoreError> {
    let mut reader = BufReader::new(stdout);
    let mut header = String::new();
    let mut total_bytes: u64 = 0;

    for blob in blobs {
        header.clear();
        let n = reader
            .read_line(&mut header)
            .map_err(|e| walk::io_error(Path::new(&blob.rel_path), e))?;
        if n == 0 {
            return Err(StoreError::GitCommandFailed {
                command: "git cat-file --batch".to_owned(),
                detail: "unexpected EOF reading git blob stream".to_owned(),
            });
        }
        let mut parts = header.trim_end_matches(['\r', '\n']).split(' ');
        let _oid = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        let size_str = parts.next().unwrap_or("");
        if obj_type != "blob" {
            return Err(StoreError::GitCommandFailed {
                command: "git cat-file --batch".to_owned(),
                detail: format!(
                    "expected blob object for '{}', got '{obj_type}'",
                    blob.rel_path
                ),
            });
        }
        let size: u64 = size_str.parse().map_err(|_| StoreError::GitCommandFailed {
            command: "git cat-file --batch".to_owned(),
            detail: "invalid blob size in git cat-file stream".to_owned(),
        })?;
        if size > MAX_BLOB_BYTES {
            return Err(StoreError::GitCommandFailed {
                command: "git cat-file --batch".to_owned(),
                detail: format!(
                    "blob '{}' exceeds {MAX_BLOB_BYTES} byte limit ({size} bytes)",
                    blob.rel_path
                ),
            });
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(StoreError::GitCommandFailed {
                command: "git cat-file --batch".to_owned(),
                detail: format!("extracted skill tree exceeds {MAX_TOTAL_BYTES} byte limit"),
            });
        }

        let dst = staging_dir.join(&blob.rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| walk::io_error(parent, e))?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst)
            .map_err(|e| walk::io_error(&dst, e))?;
        let mut limited = reader.by_ref().take(size);
        let copied = io::copy(&mut limited, &mut file).map_err(|e| walk::io_error(&dst, e))?;
        if copied != size {
            return Err(StoreError::GitCommandFailed {
                command: "git cat-file --batch".to_owned(),
                detail: format!("truncated git blob stream for '{}'", blob.rel_path),
            });
        }
        let mut nl = [0_u8; 1];
        reader
            .read_exact(&mut nl)
            .map_err(|e| walk::io_error(Path::new(&blob.rel_path), e))?;
        #[cfg(unix)]
        {
            let mode = if blob.executable { 0o755 } else { 0o644 };
            file.set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|e| walk::io_error(&dst, e))?;
        }
    }
    Ok(())
}

fn extract_blobs_to_dir(
    mirror_dir: &Path,
    blobs: &[ScopedBlob],
    staging_dir: &Path,
    timeout: Duration,
) -> Result<(), StoreError> {
    if blobs.is_empty() {
        return Ok(());
    }
    let mut stdin_payload = String::new();
    for blob in blobs {
        stdin_payload.push_str(&blob.oid);
        stdin_payload.push('\n');
    }

    let args = ["cat-file".to_owned(), "--batch".to_owned()];
    let mut cmd = configure_git_command(Some(mirror_dir), &args, true);
    let cmd_label = "git cat-file --batch";
    let mut child = cmd.spawn().map_err(|e| StoreError::GitCommandFailed {
        command: cmd_label.to_owned(),
        detail: e.to_string(),
    })?;

    let stdin_bytes = stdin_payload.into_bytes();
    let mut child_stdin = child.stdin.take();
    let stdin_handle = thread::spawn(move || {
        if let Some(mut s) = child_stdin.take() {
            let _ = s.write_all(&stdin_bytes);
        }
    });

    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(mut err) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            let _ = stderr_tx.send(buf);
        });
    }

    let (extract_tx, extract_rx) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        let owned_blobs = blobs.to_vec();
        let owned_staging = staging_dir.to_path_buf();
        thread::spawn(move || {
            let res = stream_git_blobs(out, &owned_blobs, &owned_staging);
            let _ = extract_tx.send(res);
        });
    }

    let start = Instant::now();
    let mut extract_result: Option<Result<(), StoreError>> = None;
    let status = loop {
        if extract_result.is_none()
            && let Ok(res) = extract_rx.try_recv()
        {
            if res.is_err() {
                terminate_process_group(&mut child);
                let _ = stdin_handle.join();
                return res;
            }
            extract_result = Some(res);
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    terminate_process_group(&mut child);
                    return Err(StoreError::GitTimeout {
                        command: cmd_label.to_owned(),
                        secs: timeout.as_secs(),
                    });
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                terminate_process_group(&mut child);
                return Err(StoreError::GitCommandFailed {
                    command: cmd_label.to_owned(),
                    detail: e.to_string(),
                });
            }
        }
    };

    let _ = stdin_handle.join();
    let extract_outcome = match extract_result {
        Some(res) => res,
        None => extract_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_else(|_| {
                Err(StoreError::GitCommandFailed {
                    command: cmd_label.to_owned(),
                    detail: "timed out finalizing git blob extraction".to_owned(),
                })
            }),
    };
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();

    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(StoreError::GitCommandFailed {
            command: cmd_label.to_owned(),
            detail: if msg.is_empty() {
                format!("exited with {status}")
            } else {
                msg
            },
        });
    }
    extract_outcome
}

/// Resolve a locked skill against `<cache_dir>/store/<hex>`, verifying integrity on disk and
/// optionally fetching from git if missing under [`FetchPolicy::FetchMissing`].
///
/// Under [`FetchPolicy::ReadOnlyCache`], this function performs strictly zero network calls and
/// zero filesystem writes.
///
/// # Errors
///
/// Fails closed on invalid lock metadata, tampered cache contents (`DigestMismatch` /
/// `ScriptMismatch`), missing remote commits, or git/IO errors.
pub fn resolve_locked_skill(
    locked: &LockedSkill,
    opts: &StoreFetchOptions,
    policy: FetchPolicy,
) -> Result<ResolvedLockedSkill, StoreError> {
    validate_source_url(&locked.source_url)?;
    validate_commit_sha(&locked.commit)?;
    let _ = validate_relative_subpath(&locked.skill_path)?;
    let hex = digest_hex_from_tree_digest(&locked.tree_digest)?;
    let store_dir = store_dir_for_digest(&opts.cache_dir, &locked.tree_digest)?;

    if fs::symlink_metadata(&store_dir).is_ok() {
        let snapshot = verify_snapshot_matches_expected(&store_dir, Some(locked), None)?;
        let (effective_dir, has_codex_manual_policy, overlay_ready) =
            resolve_or_build_codex_overlay(
                &store_dir,
                hex,
                snapshot.disable_model_invocation,
                opts,
                policy,
            )?;
        return Ok(ResolvedLockedSkill {
            store_dir,
            effective_dir,
            cached: overlay_ready,
            manual_only: snapshot.disable_model_invocation,
            has_codex_manual_policy,
        });
    }

    match policy {
        FetchPolicy::ReadOnlyCache | FetchPolicy::OfflineCache => {
            let planned_dir = if locked.disable_model_invocation {
                codex_overlay_dir_for_digest(&opts.cache_dir, &locked.tree_digest)?
            } else {
                store_dir.clone()
            };
            Ok(ResolvedLockedSkill {
                effective_dir: planned_dir,
                store_dir,
                cached: false,
                manual_only: locked.disable_model_invocation,
                has_codex_manual_policy: locked.disable_model_invocation,
            })
        }
        FetchPolicy::FetchMissing => {
            let mirror = ensure_bare_mirror_commit(&locked.source_url, &locked.commit, opts)?;
            let mat = materialize_skill_from_commit(
                &mirror,
                &locked.commit,
                &locked.skill_path,
                Some(locked),
                opts,
            )?;
            Ok(ResolvedLockedSkill {
                store_dir: mat.store_dir,
                effective_dir: mat.effective_dir,
                cached: true,
                manual_only: mat.snapshot.disable_model_invocation,
                has_codex_manual_policy: mat.has_codex_manual_policy,
            })
        }
    }
}

#[derive(Deserialize)]
struct CodexOpenAiYaml {
    policy: Option<CodexPolicy>,
}

#[derive(Deserialize)]
struct CodexPolicy {
    allow_implicit_invocation: Option<bool>,
}

fn find_case_insensitive_child(
    dir: &Path,
    target_lower: &str,
) -> Result<Option<(std::ffi::OsString, PathBuf, bool)>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(walk::io_error(dir, e)),
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|e| walk::io_error(dir, e))?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(target_lower))
        {
            let path = entry.path();
            let is_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
            return Ok(Some((name, path, is_dir)));
        }
    }
    Ok(None)
}

/// Returns `true` if `dir/agents/openai.yaml` (matched case-insensitively on the `agents` and
/// `openai.yaml` segments) exists and parses with top-level `policy.allow_implicit_invocation == false`.
#[must_use]
pub fn dir_has_codex_manual_policy(dir: &Path) -> bool {
    store_has_codex_manual_policy(dir).2
}

/// Returns `(agents_is_non_dir, yaml_exists, disables_implicit_invocation)`.
fn store_has_codex_manual_policy(store_dir: &Path) -> (bool, bool, bool) {
    let Ok(Some((_, agents_path, is_dir))) = find_case_insensitive_child(store_dir, "agents")
    else {
        return (false, false, false);
    };
    if !is_dir {
        return (true, false, false);
    }
    let Ok(Some((_, yaml_path, yaml_is_dir))) =
        find_case_insensitive_child(&agents_path, "openai.yaml")
    else {
        return (false, false, false);
    };
    if yaml_is_dir {
        return (false, true, false);
    }
    let Ok(raw) = fs::read_to_string(&yaml_path) else {
        return (false, true, false);
    };
    let disables = serde_saphyr::from_str::<CodexOpenAiYaml>(&raw)
        .ok()
        .and_then(|doc| doc.policy)
        .and_then(|pol| pol.allow_implicit_invocation)
        == Some(false);
    (false, true, disables)
}

/// Returns `(effective_dir, has_codex_manual_policy, ready_on_disk)`.
fn resolve_or_build_codex_overlay(
    store_dir: &Path,
    hex: &str,
    manual_only: bool,
    opts: &StoreFetchOptions,
    policy: FetchPolicy,
) -> Result<(PathBuf, bool, bool), StoreError> {
    let (agents_is_non_dir, yaml_exists, upstream_disables) =
        store_has_codex_manual_policy(store_dir);
    if !manual_only || upstream_disables {
        return Ok((store_dir.to_path_buf(), upstream_disables, true));
    }
    // Never clobber an upstream `agents` regular file or an existing `agents/openai.yaml`
    // that does not disable implicit invocation; let the planner emit an explicit skip warning.
    if agents_is_non_dir || yaml_exists {
        return Ok((store_dir.to_path_buf(), false, true));
    }

    let overlay_dir = opts
        .cache_dir
        .join("overlays")
        .join(format!("{hex}-codex-manual"));
    if fs::symlink_metadata(&overlay_dir).is_ok() {
        verify_existing_codex_overlay(store_dir, &overlay_dir, hex)?;
        return Ok((overlay_dir, true, true));
    }
    if policy == FetchPolicy::ReadOnlyCache {
        return Ok((overlay_dir, true, false));
    }

    // Both `OfflineCache` and `FetchMissing` materialize the local overlay without any network I/O.
    ensure_codex_overlay_materialized(store_dir, &overlay_dir, hex)?;
    Ok((overlay_dir, true, true))
}

fn verify_existing_codex_overlay(
    store_dir: &Path,
    overlay_dir: &Path,
    hex: &str,
) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(overlay_dir).map_err(|e| walk::io_error(overlay_dir, e))?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::SymlinkRejected {
            path: overlay_dir.to_path_buf(),
        });
    }
    if !meta.is_dir() {
        return Err(StoreError::SpecialFileRejected {
            path: overlay_dir.to_path_buf(),
        });
    }

    let mut expected_top: BTreeSet<std::ffi::OsString> = BTreeSet::new();
    let mut store_agents_name: Option<std::ffi::OsString> = None;
    for entry_res in fs::read_dir(store_dir).map_err(|e| walk::io_error(store_dir, e))? {
        let entry = entry_res.map_err(|e| walk::io_error(store_dir, e))?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("agents"))
        {
            store_agents_name = Some(name);
        } else {
            expected_top.insert(name);
        }
    }

    let mut seen_top = BTreeSet::new();
    for entry_res in fs::read_dir(overlay_dir).map_err(|e| walk::io_error(overlay_dir, e))? {
        let entry = entry_res.map_err(|e| walk::io_error(overlay_dir, e))?;
        let name = entry.file_name();
        let path = entry.path();
        if name == "agents" {
            verify_overlay_agents_dir(store_dir, store_agents_name.as_deref(), &path, hex)?;
            seen_top.insert(name);
            continue;
        }
        if !expected_top.contains(&name) {
            return Err(StoreError::DigestMismatch {
                expected: "overlay matching store entries".to_owned(),
                actual: format!("unexpected overlay entry '{}'", name.to_string_lossy()),
            });
        }
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("skill.md"))
        {
            verify_overlay_skill_md_copy(&store_dir.join(&name), &path)?;
        } else {
            let expected_rel = PathBuf::from("../..").join("store").join(hex).join(&name);
            verify_overlay_entry_matches(&expected_rel, &path)?;
        }
        seen_top.insert(name);
    }

    if !seen_top.contains(std::ffi::OsStr::new("agents"))
        || expected_top.iter().any(|k| !seen_top.contains(k))
    {
        return Err(StoreError::DigestMismatch {
            expected: "complete Codex manual overlay".to_owned(),
            actual: "incomplete overlay directory".to_owned(),
        });
    }
    Ok(())
}

fn verify_overlay_agents_dir(
    store_dir: &Path,
    store_agents_name: Option<&std::ffi::OsStr>,
    overlay_agents: &Path,
    hex: &str,
) -> Result<(), StoreError> {
    let meta =
        fs::symlink_metadata(overlay_agents).map_err(|e| walk::io_error(overlay_agents, e))?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::SymlinkRejected {
            path: overlay_agents.to_path_buf(),
        });
    }
    if !meta.is_dir() {
        return Err(StoreError::SpecialFileRejected {
            path: overlay_agents.to_path_buf(),
        });
    }
    let mut expected_sub: BTreeSet<std::ffi::OsString> = BTreeSet::new();
    if let Some(agents_name) = store_agents_name {
        let store_agents = store_dir.join(agents_name);
        if store_agents.is_dir() {
            for entry_res in
                fs::read_dir(&store_agents).map_err(|e| walk::io_error(&store_agents, e))?
            {
                let entry = entry_res.map_err(|e| walk::io_error(&store_agents, e))?;
                expected_sub.insert(entry.file_name());
            }
        }
    }
    let mut saw_yaml = false;
    let mut seen_sub = BTreeSet::new();
    for entry_res in fs::read_dir(overlay_agents).map_err(|e| walk::io_error(overlay_agents, e))? {
        let entry = entry_res.map_err(|e| walk::io_error(overlay_agents, e))?;
        let name = entry.file_name();
        let path = entry.path();
        if name == "openai.yaml" {
            let ym = fs::symlink_metadata(&path).map_err(|e| walk::io_error(&path, e))?;
            if ym.file_type().is_symlink() || !ym.is_file() {
                return Err(StoreError::SymlinkRejected { path });
            }
            let raw = fs::read_to_string(&path).map_err(|e| walk::io_error(&path, e))?;
            if raw != CODEX_OVERLAY_OPENAI_YAML {
                return Err(StoreError::DigestMismatch {
                    expected: "canonical Codex manual sidecar".to_owned(),
                    actual: "modified overlay agents/openai.yaml".to_owned(),
                });
            }
            saw_yaml = true;
            continue;
        }
        if !expected_sub.contains(&name) {
            return Err(StoreError::DigestMismatch {
                expected: "overlay agents entries matching store".to_owned(),
                actual: format!(
                    "unexpected overlay agents entry '{}'",
                    name.to_string_lossy()
                ),
            });
        }
        let Some(agents_name) = store_agents_name else {
            return Err(StoreError::DigestMismatch {
                expected: "store agents dir".to_owned(),
                actual: format!(
                    "unexpected overlay agents entry '{}'",
                    name.to_string_lossy()
                ),
            });
        };
        let expected_rel = PathBuf::from("../../..")
            .join("store")
            .join(hex)
            .join(agents_name)
            .join(&name);
        verify_overlay_entry_matches(&expected_rel, &path)?;
        seen_sub.insert(name);
    }
    if !saw_yaml || expected_sub.iter().any(|k| !seen_sub.contains(k)) {
        return Err(StoreError::DigestMismatch {
            expected: "overlay agents/openai.yaml and store agents entries".to_owned(),
            actual: "incomplete overlay agents directory".to_owned(),
        });
    }
    Ok(())
}

fn verify_overlay_skill_md_copy(
    store_skill_md: &Path,
    overlay_skill_md: &Path,
) -> Result<(), StoreError> {
    let meta =
        fs::symlink_metadata(overlay_skill_md).map_err(|e| walk::io_error(overlay_skill_md, e))?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::SymlinkRejected {
            path: overlay_skill_md.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(StoreError::SpecialFileRejected {
            path: overlay_skill_md.to_path_buf(),
        });
    }
    let expected = fs::read(store_skill_md).map_err(|e| walk::io_error(store_skill_md, e))?;
    let actual = fs::read(overlay_skill_md).map_err(|e| walk::io_error(overlay_skill_md, e))?;
    if actual != expected {
        return Err(StoreError::DigestMismatch {
            expected: "overlay SKILL.md matching immutable store".to_owned(),
            actual: "modified overlay SKILL.md".to_owned(),
        });
    }
    Ok(())
}

fn verify_overlay_entry_matches(
    expected_target: &Path,
    overlay_entry: &Path,
) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let meta =
            fs::symlink_metadata(overlay_entry).map_err(|e| walk::io_error(overlay_entry, e))?;
        if !meta.file_type().is_symlink() {
            return Err(StoreError::DigestMismatch {
                expected: expected_target.to_string_lossy().into_owned(),
                actual: "non-symlink entry inside Codex overlay".to_owned(),
            });
        }
        let target = fs::read_link(overlay_entry).map_err(|e| walk::io_error(overlay_entry, e))?;
        if target != expected_target {
            return Err(StoreError::DigestMismatch {
                expected: expected_target.to_string_lossy().into_owned(),
                actual: target.to_string_lossy().into_owned(),
            });
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (expected_target, overlay_entry);
        Ok(())
    }
}

fn ensure_codex_overlay_materialized(
    store_dir: &Path,
    overlay_dir: &Path,
    hex: &str,
) -> Result<(), StoreError> {
    if fs::symlink_metadata(overlay_dir).is_ok() {
        verify_existing_codex_overlay(store_dir, overlay_dir, hex)?;
        return Ok(());
    }

    let overlays_root = overlay_dir
        .parent()
        .ok_or_else(|| walk::io_error(overlay_dir, io::ErrorKind::InvalidInput.into()))?;
    fs::create_dir_all(overlays_root).map_err(|e| walk::io_error(overlays_root, e))?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = overlays_root.join(format!(".staging-overlay-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging).map_err(|e| walk::io_error(&staging, e))?;

    let build_res = populate_codex_overlay_dir(store_dir, &staging, hex);
    if let Err(err) = build_res {
        let _ = remove_dir_readonly_safe(&staging);
        return Err(err);
    }

    if fs::symlink_metadata(overlay_dir).is_ok() {
        let _ = remove_dir_readonly_safe(&staging);
        verify_existing_codex_overlay(store_dir, overlay_dir, hex)?;
        return Ok(());
    }
    if let Err(err) = fs::rename(&staging, overlay_dir) {
        if fs::symlink_metadata(overlay_dir).is_ok() {
            let _ = remove_dir_readonly_safe(&staging);
            verify_existing_codex_overlay(store_dir, overlay_dir, hex)?;
            return Ok(());
        }
        let _ = remove_dir_readonly_safe(&staging);
        return Err(walk::io_error(overlay_dir, err));
    }
    Ok(())
}

fn populate_codex_overlay_dir(
    store_dir: &Path,
    staging: &Path,
    hex: &str,
) -> Result<(), StoreError> {
    let entries = fs::read_dir(store_dir).map_err(|e| walk::io_error(store_dir, e))?;
    let mut had_agents_dir = false;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| walk::io_error(store_dir, e))?;
        let name = entry.file_name();
        let src = entry.path();
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("agents"))
            && src.is_dir()
        {
            had_agents_dir = true;
            let agents_dst = staging.join("agents");
            fs::create_dir_all(&agents_dst).map_err(|e| walk::io_error(&agents_dst, e))?;
            for sub_res in fs::read_dir(&src).map_err(|e| walk::io_error(&src, e))? {
                let sub = sub_res.map_err(|e| walk::io_error(&src, e))?;
                let sub_name = sub.file_name();
                let rel_target = PathBuf::from("../../..")
                    .join("store")
                    .join(hex)
                    .join(&name)
                    .join(&sub_name);
                link_or_copy_overlay_entry(&rel_target, &sub.path(), &agents_dst.join(&sub_name))?;
            }
        } else if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("skill.md"))
            && src.is_file()
        {
            // Codex ignores symlinked SKILL.md files and resolves SKILL.md's real path before
            // loading sibling agents/openai.yaml, so write SKILL.md as a real read-only file.
            let dst = staging.join(&name);
            let bytes = fs::read(&src).map_err(|e| walk::io_error(&src, e))?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst)
                .map_err(|e| walk::io_error(&dst, e))?;
            file.write_all(&bytes)
                .map_err(|e| walk::io_error(&dst, e))?;
            #[cfg(unix)]
            {
                file.set_permissions(fs::Permissions::from_mode(0o444))
                    .map_err(|e| walk::io_error(&dst, e))?;
            }
        } else {
            let rel_target = PathBuf::from("../..").join("store").join(hex).join(&name);
            link_or_copy_overlay_entry(&rel_target, &src, &staging.join(&name))?;
        }
    }
    if !had_agents_dir {
        let agents_dst = staging.join("agents");
        fs::create_dir_all(&agents_dst).map_err(|e| walk::io_error(&agents_dst, e))?;
    }
    let agents_dir = staging.join("agents");
    let yaml_dst = agents_dir.join("openai.yaml");
    fs::write(&yaml_dst, CODEX_OVERLAY_OPENAI_YAML).map_err(|e| walk::io_error(&yaml_dst, e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(&yaml_dst, fs::Permissions::from_mode(0o444))
            .map_err(|e| walk::io_error(&yaml_dst, e))?;
        fs::set_permissions(&agents_dir, fs::Permissions::from_mode(0o555))
            .map_err(|e| walk::io_error(&agents_dir, e))?;
        fs::set_permissions(staging, fs::Permissions::from_mode(0o555))
            .map_err(|e| walk::io_error(staging, e))?;
    }
    Ok(())
}

fn link_or_copy_overlay_entry(
    rel_target: &Path,
    abs_src: &Path,
    dst: &Path,
) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let _ = abs_src;
        std::os::unix::fs::symlink(rel_target, dst).map_err(|e| walk::io_error(dst, e))
    }
    #[cfg(not(unix))]
    {
        let _ = rel_target;
        if abs_src.is_dir() {
            fs::create_dir_all(dst).map_err(|e| walk::io_error(dst, e))?;
            for entry_res in fs::read_dir(abs_src).map_err(|e| walk::io_error(abs_src, e))? {
                let entry = entry_res.map_err(|e| walk::io_error(abs_src, e))?;
                link_or_copy_overlay_entry(
                    rel_target,
                    &entry.path(),
                    &dst.join(entry.file_name()),
                )?;
            }
            Ok(())
        } else {
            fs::copy(abs_src, dst)
                .map(|_| ())
                .map_err(|e| walk::io_error(dst, e))
        }
    }
}

fn set_tree_readonly(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        for entry_res in fs::read_dir(dir).map_err(|e| walk::io_error(dir, e))? {
            let entry = entry_res.map_err(|e| walk::io_error(dir, e))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| walk::io_error(&path, e))?;
            if meta.is_dir() {
                set_tree_readonly(&path)?;
            } else if meta.is_file() {
                let exec = meta.permissions().mode() & 0o111 != 0;
                let mode = if exec { 0o555 } else { 0o444 };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                    .map_err(|e| walk::io_error(&path, e))?;
            }
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555))
            .map_err(|e| walk::io_error(dir, e))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn remove_dir_readonly_safe(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() {
                        let _ = remove_dir_readonly_safe(&p);
                    } else if meta.is_file() {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
                    }
                }
            }
        }
    }
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

const REPO_SCOPED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_SUPER_PREFIX",
    "GIT_NAMESPACE",
    "GIT_SHALLOW_FILE",
];

fn configure_git_command(git_dir: Option<&Path>, args: &[String], has_stdin: bool) -> Command {
    let mut cmd = Command::new("git");
    for var in REPO_SCOPED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0").args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=user",
    ]);
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        cmd.args(["-c", "core.sshCommand=ssh -o BatchMode=yes"]);
    }
    if let Some(dir) = git_dir {
        cmd.arg("--git-dir").arg(dir);
    }
    cmd.args(args)
        .stdin(if has_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        // Put git and any spawned remote helpers (e.g. git-remote-https) in a dedicated process
        // group so timeout cleanup terminates the entire tree and never hangs on open pipes.
        cmd.process_group(0);
    }
    cmd
}

fn run_git_bounded(
    git_dir: Option<&Path>,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>, StoreError> {
    let mut cmd = configure_git_command(git_dir, args, stdin_bytes.is_some());

    let cmd_label = format!("git {}", args.first().map_or("command", String::as_str));
    let mut child = cmd.spawn().map_err(|e| StoreError::GitCommandFailed {
        command: cmd_label.clone(),
        detail: e.to_string(),
    })?;

    let stdin_handle = stdin_bytes.map(|bytes| {
        let owned = bytes.to_vec();
        let mut child_stdin = child.stdin.take();
        thread::spawn(move || {
            if let Some(mut s) = child_stdin.take() {
                let _ = s.write_all(&owned);
            }
        })
    });

    let (stdout_tx, stdout_rx) = mpsc::channel();
    if let Some(mut out) = child.stdout.take() {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            let _ = stdout_tx.send(buf);
        });
    }
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(mut err) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            let _ = stderr_tx.send(buf);
        });
    }

    let status = wait_child_bounded(&mut child, &cmd_label, timeout)?;
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout = stdout_rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| StoreError::GitTimeout {
            command: cmd_label.clone(),
            secs: timeout.as_secs(),
        })?;
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();

    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(StoreError::GitCommandFailed {
            command: cmd_label,
            detail: if msg.is_empty() {
                format!("exited with {status}")
            } else {
                msg
            },
        });
    }
    Ok(stdout)
}

fn terminate_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        let _ = Command::new("kill")
            .args(["-KILL", "--", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child_bounded(
    child: &mut std::process::Child,
    cmd_label: &str,
    timeout: Duration,
) -> Result<std::process::ExitStatus, StoreError> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    terminate_process_group(child);
                    return Err(StoreError::GitTimeout {
                        command: cmd_label.to_owned(),
                        secs: timeout.as_secs(),
                    });
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                terminate_process_group(child);
                return Err(StoreError::GitCommandFailed {
                    command: cmd_label.to_owned(),
                    detail: e.to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ResolvedRemoteRef, parse_ls_remote_output};

    #[test]
    fn ls_remote_parser_requires_exact_ref_and_prefers_peeled_tags() {
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let sha_c = "c".repeat(40);
        let output = format!(
            "{sha_a}\trefs/heads/foo/main\n{sha_b}\trefs/tags/v1.0\n{sha_c}\trefs/tags/v1.0^{{}}\n"
        );
        assert_eq!(parse_ls_remote_output(&output, "main"), None);
        assert_eq!(
            parse_ls_remote_output(&output, "foo/main"),
            Some(ResolvedRemoteRef {
                commit: sha_a,
                full_ref: "refs/heads/foo/main".to_owned(),
            })
        );
        assert_eq!(
            parse_ls_remote_output(&output, "v1.0"),
            Some(ResolvedRemoteRef {
                commit: sha_c.clone(),
                full_ref: "refs/tags/v1.0".to_owned(),
            })
        );
        assert_eq!(
            parse_ls_remote_output(&output, "refs/tags/v1.0"),
            Some(ResolvedRemoteRef {
                commit: sha_c,
                full_ref: "refs/tags/v1.0".to_owned(),
            })
        );
    }
}

#![forbid(unsafe_code)]

//! Read-only inspection and update review of staged skills. No skill code is run.

mod diff;
mod fetch;
mod lock;
mod signals;
mod tree;
mod walk;

pub use diff::{
    GitRefTransition, SecurityDiffReport, SecurityFinding, SecurityRule, SecuritySeverity,
    diff_skill_trees,
};
pub use fetch::{
    CODEX_OVERLAY_OPENAI_YAML, DEFAULT_GIT_TIMEOUT, DiscoveredGitSkill, FetchPolicy,
    MaterializedStoreEntry, ParsedGitSource, ResolvedLockedSkill, ResolvedRemoteRef,
    StoreFetchOptions, codex_overlay_dir_for_digest, digest_hex_from_tree_digest,
    dir_has_codex_manual_policy, discover_skills_in_commit, ensure_bare_mirror_commit,
    materialize_skill_from_commit, normalize_repo_url_key, parse_git_source, resolve_locked_skill,
    resolve_remote_ref, resolve_remote_ref_detailed, same_repo_url, store_dir_for_digest,
    validate_relative_subpath,
};
pub use lock::{
    InstepLock, LOCK_SCHEMA_V1, LockedSkill, parse_lock, serialize_lock, validate_commit_sha,
    validate_source_url, verify_tree_against_lock,
};
pub use tree::{FileSummary, PayloadFlags, SkillTreeSnapshot, hash_skill_tree};

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("refused symbolic link at {path:?}")]
    SymlinkRejected { path: PathBuf },
    #[error("refused special file at {path:?}")]
    SpecialFileRejected { path: PathBuf },
    #[error("invalid path component in {path:?}")]
    InvalidPathComponent { path: PathBuf },
    #[error("reserved filename at {path:?}")]
    ReservedFilename { path: PathBuf },
    #[error("case-insensitive name collision at {path:?}")]
    CaseCollision { path: PathBuf },
    #[error("refused protected credential path at {path:?}")]
    ProtectedPath { path: PathBuf },
    #[error("could not inspect {path:?}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid SKILL.md YAML frontmatter")]
    InvalidFrontmatter,
    #[error("invalid lock JSON: {0}")]
    LockJson(#[from] serde_json::Error),
    #[error("unsupported lock schema, expected {LOCK_SCHEMA_V1}")]
    UnsupportedSchema,
    #[error(
        "source URL must not contain embedded credentials, query strings, fragments, or whitespace"
    )]
    InvalidSourceUrl,
    #[error("commit must be a 40- or 64-character hexadecimal git commit SHA")]
    InvalidCommitSha,
    #[error("invalid repository subpath '{subpath}'")]
    InvalidSubpath { subpath: String },
    #[error("invalid tree digest format (expected agent-tree-v1:sha256:<64-hex>)")]
    InvalidTreeDigest,
    #[error("tree digest mismatch: expected {expected}, found {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("script inventory differs from the lock")]
    ScriptMismatch,
    #[error("git command '{command}' failed: {detail}")]
    GitCommandFailed { command: String, detail: String },
    #[error("git command '{command}' timed out after {secs}s")]
    GitTimeout { command: String, secs: u64 },
    #[error("skill '{skill}' not found in repository {repo_url}")]
    SkillNotFoundInRepo { skill: String, repo_url: String },
    #[error("skill '{skill}' is missing from instep.lock")]
    MissingLockEntry { skill: String },
    #[error("lockfile entry for '{skill}' does not match manifest: {detail}")]
    LockMismatch { skill: String, detail: String },
    #[error("locked skill '{skill}' ({digest}) is not present in local cache")]
    SkillNotCached { skill: String, digest: String },
    #[error("could not compile update review pattern: {0}")]
    Pattern(#[from] regex::Error),
}

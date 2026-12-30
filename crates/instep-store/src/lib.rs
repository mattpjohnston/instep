#![forbid(unsafe_code)]

//! Read-only inspection and update review of staged skills. No skill code is run.

mod diff;
mod lock;
mod signals;
mod tree;
mod walk;

pub use diff::{
    GitRefTransition, SecurityDiffReport, SecurityFinding, SecurityRule, SecuritySeverity,
    diff_skill_trees,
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
    #[error("tree digest mismatch: expected {expected}, found {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("script inventory differs from the lock")]
    ScriptMismatch,
    #[error("could not compile update review pattern: {0}")]
    Pattern(#[from] regex::Error),
}

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{SkillTreeSnapshot, StoreError, hash_skill_tree};

pub const LOCK_SCHEMA_V1: &str = "instep.lock/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstepLock {
    pub schema: String,
    pub skills: BTreeMap<String, LockedSkill>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LockedSkill {
    pub source_url: String,
    pub git_ref: Option<String>,
    pub commit: String,
    pub skill_path: String,
    pub tree_digest: String,
    pub disable_model_invocation: bool,
    pub allowed_tools: BTreeSet<String>,
    pub description_bytes: u64,
    pub scripts: BTreeMap<String, String>,
}

/// Validate that a lockfile `source_url` never embeds credentials, query strings, fragments,
/// control characters, or whitespace. Allows HTTPS/HTTP without userinfo as well as SSH
/// (`git@host:org/repo` or `ssh://git@host/org/repo` without `:password`).
///
/// # Errors
/// Returns [`StoreError::InvalidSourceUrl`] without echoing the rejected value.
pub fn validate_source_url(url: &str) -> Result<(), StoreError> {
    if url.trim().is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err(StoreError::InvalidSourceUrl);
    }
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.is_empty() {
            return Err(StoreError::InvalidSourceUrl);
        }
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            if authority.contains('@') {
                return Err(StoreError::InvalidSourceUrl);
            }
            return Ok(());
        }
        if scheme.eq_ignore_ascii_case("ssh") {
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && (userinfo.is_empty()
                    || userinfo.contains(':')
                    || userinfo.contains('@')
                    || host.is_empty())
            {
                return Err(StoreError::InvalidSourceUrl);
            }
            return Ok(());
        }
        return Err(StoreError::InvalidSourceUrl);
    }
    // SCP-style git URL: `git@host:org/repo(.git)` (no `:password` before `@`).
    if let Some((user, after_at)) = url.split_once('@')
        && !user.is_empty()
        && !user.contains(':')
        && let Some((host, path)) = after_at.split_once(':')
        && !host.is_empty()
        && !path.is_empty()
    {
        return Ok(());
    }
    Err(StoreError::InvalidSourceUrl)
}

/// Validate that a pinned git commit is a full 40-character SHA-1 or 64-character SHA-256 hex digest.
///
/// # Errors
/// Returns [`StoreError::InvalidCommitSha`] for branch names, tags, or non-hex strings.
pub fn validate_commit_sha(commit: &str) -> Result<(), StoreError> {
    if matches!(commit.len(), 40 | 64) && commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(StoreError::InvalidCommitSha)
    }
}

impl InstepLock {
    fn validate(&self) -> Result<(), StoreError> {
        if self.schema != LOCK_SCHEMA_V1 {
            return Err(StoreError::UnsupportedSchema);
        }
        for skill in self.skills.values() {
            validate_source_url(&skill.source_url)?;
            validate_commit_sha(&skill.commit)?;
        }
        Ok(())
    }
}

/// Parse a strict, versioned skill lock.
///
/// # Errors
/// Returns an error for malformed JSON, unexpected fields, invalid URLs/commits, or an unsupported schema.
pub fn parse_lock(raw: &str) -> Result<InstepLock, StoreError> {
    let lock: InstepLock = serde_json::from_str(raw)?;
    lock.validate()?;
    Ok(lock)
}

/// Render a stable lock suitable for version control.
///
/// # Errors
/// Returns an error if validation fails or serialization fails.
pub fn serialize_lock(lock: &InstepLock) -> Result<String, StoreError> {
    lock.validate()?;
    let mut json = serde_json::to_string_pretty(lock)?;
    json.push('\n');
    Ok(json)
}

/// Inspect a staged skill and verify its content and executable inventory.
///
/// # Errors
/// Returns an inspection error or a mismatch if the skill differs from the lock.
pub fn verify_tree_against_lock(
    root: &Path,
    expected: &LockedSkill,
) -> Result<SkillTreeSnapshot, StoreError> {
    let snapshot = hash_skill_tree(root)?;
    if snapshot.tree_digest != expected.tree_digest {
        return Err(StoreError::DigestMismatch {
            expected: expected.tree_digest.clone(),
            actual: snapshot.tree_digest,
        });
    }
    // File modes are deliberately absent from the portable tree framing.
    if snapshot.scripts != expected.scripts {
        return Err(StoreError::ScriptMismatch);
    }
    Ok(snapshot)
}

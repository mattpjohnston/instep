//! Comment-preserving structural edit engine, WAL transaction journal,
//! ownership ledger, protected-target enforcement, and `~/.claude.json` CAS guard.

#![forbid(unsafe_code)]

pub mod cas;
pub mod structural;
pub mod wal;

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use instep_core::{PLAN_SCHEMA_V1, PlanOp, PlanPaths, PlanSkip, ProjectionPlan};
use instep_discover::DiscoverOptions;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cas::{
    FileFingerprint, LockedCasFile, ensure_absolute_path, ensure_not_mixed_state_non_slice,
    ensure_not_protected_target, ensure_not_reserved_skill_dir, ensure_safe_source_path,
    is_mixed_state_path, is_protected_credential_path, path_to_posix, read_utf8_with_fingerprint,
    sha256_hex, snapshot_file_fingerprint, verify_fingerprint_unchanged,
};
pub use structural::{
    CODEX_MANUAL_SIDECAR_YAML, ExistingMcpEntry, ManagedMcpState, codex_sidecar_already_converged,
    is_valid_env_var_name, json_doc_is_effectively_empty, json_key_slice_entry_converged,
    json_key_slice_inspect_mcp, json_key_slice_inspect_mcp_from_path,
    json_key_slice_inspect_mcp_reader, json_key_slice_remove_mcp,
    json_key_slice_restore_managed_mcp, json_key_slice_set_mcp, jsonc_doc_is_effectively_empty,
    jsonc_inspect_mcp, jsonc_remove_mcp, jsonc_restore_managed_mcp, jsonc_set_mcp,
    toml_doc_is_empty, toml_inspect_compat, toml_inspect_mcp, toml_remove_compat, toml_remove_mcp,
    toml_restore_managed_mcp, toml_set_compat, toml_set_mcp, validate_mcp_transport_env_refs,
};
pub use wal::{
    ConfigKeyFormat, LedgerDelta, OpExecState, PostState, PreImage, TxJournal, TxOpRecord,
    TxStatus, apply_plan, find_unfinished_tx, load_ledger, load_tx_journal, resume_tx, rollback_tx,
};

use crate::wal::{annotate_parse_path, read_optional_utf8, symlink_already_matches};

/// Typed errors returned by structural edits, WAL transactions, and CAS checks.
#[derive(Debug, Error)]
pub enum EditError {
    #[error("refused to modify protected credential path {path} (resolves to {resolved})")]
    ProtectedTarget { path: String, resolved: String },

    #[error("refused to modify client-owned reserved directory path {path}")]
    ReservedTarget { path: String },

    #[error("refused relative path {path}: all execution paths must be absolute")]
    RelativePathNotAllowed { path: String },

    #[error("refused to overwrite unowned path {path}: {reason}")]
    Conflict { path: String, reason: String },

    #[error("refused to remove unowned path {path}: not tracked in ownership ledger")]
    UnownedPath { path: String },

    #[error("missing source file for projection: {path}")]
    MissingSource { path: String },

    #[error("concurrent external modification detected for {path}; re-run `instep apply`")]
    ConcurrentModification { path: String },

    #[error(
        "refused to roll back {path}: on-disk target was modified after the transaction ({detail})"
    )]
    PostApplyModified { path: String, detail: String },

    #[error(
        "refused to roll back superseded transaction '{txid}': newer transaction '{newer_txid}' must be rolled back first"
    )]
    SupersededTransaction { txid: String, newer_txid: String },

    #[error(
        "unfinished transaction '{txid}' exists; run `instep apply --resume` or `instep rollback {txid}`"
    )]
    UnfinishedTransaction { txid: String },

    #[error("transaction '{txid}' not found")]
    TransactionNotFound { txid: String },

    #[error("transaction '{txid}' has already been rolled back")]
    AlreadyRolledBack { txid: String },

    #[error("invalid transaction id '{txid}'")]
    InvalidTxId { txid: String },

    #[error("injected failure during transaction '{txid}' after {completed_ops} completed op(s)")]
    InjectedFailure { txid: String, completed_ops: usize },

    #[error("failed to parse {format} file {path}: {detail}")]
    Parse {
        format: &'static str,
        path: String,
        detail: String,
    },

    #[error("invalid {format} structure in {path}: {detail}")]
    InvalidDocument {
        format: &'static str,
        path: String,
        detail: String,
    },

    #[error("invalid operation: {detail}")]
    InvalidOperation { detail: String },

    #[error("filesystem error at {path}: {message}")]
    Io { path: String, message: String },
}

/// Callback invoked immediately before a CAS-guarded atomic swap.
pub type CasSwapHook = Box<dyn Fn(&Path)>;

/// Optional deterministic test hooks for crash-injection and CAS race testing.
#[derive(Default)]
pub struct ApplyHooks {
    pub fail_after_op: Option<usize>,
    pub fail_before_ledger_persist: Option<usize>,
    pub before_cas_swap: Option<CasSwapHook>,
}

impl fmt::Debug for ApplyHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyHooks")
            .field("fail_after_op", &self.fail_after_op)
            .field(
                "fail_before_ledger_persist",
                &self.fail_before_ledger_persist,
            )
            .field(
                "before_cas_swap",
                &self.before_cas_swap.as_ref().map(|_| "<hook>"),
            )
            .finish()
    }
}

/// Structured result emitted by `instep apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApplyReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub applied_ops: usize,
    pub resumed: bool,
    pub skipped: Vec<PlanSkip>,
    pub converged: bool,
}

/// Structured result emitted by `instep rollback <txid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RollbackReport {
    pub txid: String,
    pub status: TxStatus,
    pub restored_paths: Vec<String>,
}

/// Derive pure [`PlanPaths`] from [`DiscoverOptions`], checking read-only whether an existing
/// `opencode.json` file is already present before defaulting to `opencode.jsonc`.
#[must_use]
pub fn plan_paths_from_discover_options(options: &DiscoverOptions) -> PlanPaths {
    let opencode_json = options
        .home_dir
        .join(".config")
        .join("opencode")
        .join("opencode.json");
    let opencode_config = if fs::symlink_metadata(&opencode_json).is_ok() {
        Some(path_to_posix(&opencode_json))
    } else {
        None
    };
    let amp_json = options
        .home_dir
        .join(".config")
        .join("amp")
        .join("settings.json");
    let amp_jsonc = options
        .home_dir
        .join(".config")
        .join("amp")
        .join("settings.jsonc");
    let amp_config = if fs::symlink_metadata(&amp_json).is_ok() {
        None
    } else if fs::symlink_metadata(&amp_jsonc).is_ok() {
        Some(path_to_posix(&amp_jsonc))
    } else {
        None
    };
    let repo_root = fs::canonicalize(&options.cwd)
        .ok()
        .or_else(|| options.cwd.is_absolute().then(|| options.cwd.clone()))
        .map(|p| path_to_posix(&p));
    PlanPaths {
        home: path_to_posix(&options.home_dir),
        repo_root,
        codex_home: options.codex_home.as_deref().map(path_to_posix),
        pi_agent_dir: options.pi_agent_dir.as_deref().map(path_to_posix),
        copilot_home: options.copilot_home.as_deref().map(path_to_posix),
        opencode_config,
        amp_config,
    }
}

/// Inspect existing files and symlinks strictly read-only, dropping every operation in `plan` that
/// is already converged on disk so repeated `plan`/`apply` runs yield `0 ops` and `0 writes`.
///
/// Prune operations (`RemoveManagedPath`, `*RemoveMcp`) are preserved even when the target is
/// already absent on disk so `apply` cleanly removes stale ownership entries from `ledger.json`.
///
/// # Errors
///
/// Fails closed with [`EditError::RelativePathNotAllowed`], [`EditError::ProtectedTarget`],
/// [`EditError::ReservedTarget`], [`EditError::Parse`], [`EditError::InvalidDocument`], or
/// [`EditError::Io`].
pub fn filter_noop_ops(plan: &ProjectionPlan, home: &Path) -> Result<ProjectionPlan, EditError> {
    ensure_absolute_path(home)?;
    let mut active_ops = Vec::with_capacity(plan.ops.len());
    for op in &plan.ops {
        if op_needs_execution(op, home)? {
            active_ops.push(op.clone());
        }
    }
    Ok(ProjectionPlan {
        schema: PLAN_SCHEMA_V1.to_owned(),
        ops: active_ops,
        skips: plan.skips.clone(),
        repo_scopes: plan.repo_scopes.clone(),
    })
}

fn ensure_standard_target(path: &Path, home: &Path) -> Result<(), EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)?;
    ensure_not_reserved_skill_dir(path, home)
}

fn op_needs_execution(op: &PlanOp, home: &Path) -> Result<bool, EditError> {
    match op {
        PlanOp::EnsureSymlink { .. }
        | PlanOp::SeedOnceFile { .. }
        | PlanOp::WriteCodexManualSidecar { .. }
        | PlanOp::RemoveManagedPath { .. } => path_op_needs_execution(op, home),
        _ => config_op_needs_execution(op, home),
    }
}

fn path_op_needs_execution(op: &PlanOp, home: &Path) -> Result<bool, EditError> {
    match op {
        PlanOp::EnsureSymlink { dst, src, .. } => {
            let dst_path = Path::new(dst);
            ensure_standard_target(dst_path, home)?;
            ensure_safe_source_path(Path::new(src), home)?;
            Ok(!symlink_already_matches(dst_path, Path::new(src)))
        }
        PlanOp::SeedOnceFile { dst, src, .. } => {
            let dst_path = Path::new(dst);
            ensure_standard_target(dst_path, home)?;
            ensure_safe_source_path(Path::new(src), home)?;
            Ok(fs::symlink_metadata(dst_path).is_err())
        }
        PlanOp::WriteCodexManualSidecar { dst, .. } => {
            let dst_path = Path::new(dst);
            ensure_standard_target(dst_path, home)?;
            let existing = read_optional_utf8(dst_path, home)?;
            Ok(!existing
                .as_deref()
                .is_some_and(codex_sidecar_already_converged))
        }
        PlanOp::RemoveManagedPath { dst, .. } => {
            let path = Path::new(dst);
            ensure_standard_target(path, home)?;
            match fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                // Keep RemoveManagedPath even when already missing on disk so `apply` prunes
                // the stale entry from `ledger.managed_paths` and subsequent plans converge.
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
                Err(e) => Err(EditError::Io {
                    path: dst.clone(),
                    message: e.to_string(),
                }),
            }
        }
        _ => Ok(false),
    }
}

fn decode_jsonc_layout(
    v2_servers_wrapper: bool,
    amp_mcp_key: bool,
) -> Result<instep_core::JsoncMcpLayout, EditError> {
    instep_core::JsoncMcpLayout::from_flags(v2_servers_wrapper, amp_mcp_key).ok_or_else(|| {
        EditError::InvalidOperation {
            detail:
                "invalid JSONC MCP layout flags: both v2_servers_wrapper and amp_mcp_key are set"
                    .to_owned(),
        }
    })
}

fn config_op_needs_execution(op: &PlanOp, home: &Path) -> Result<bool, EditError> {
    match op {
        PlanOp::TomlSetMcp {
            file,
            server_name,
            spec,
            enabled,
            ..
        } => {
            validate_mcp_transport_env_refs(spec)?;
            check_config_transform(file, home, false, |raw| {
                toml_set_mcp(raw, server_name, spec, *enabled)
            })
        }
        PlanOp::TomlRemoveMcp {
            file, server_name, ..
        } => {
            check_config_prune_transform(file, home, false, |raw| toml_remove_mcp(raw, server_name))
        }
        PlanOp::TomlSetCompat {
            file,
            flag,
            enabled,
            ..
        } => check_config_transform(file, home, false, |raw| {
            toml_set_compat(raw, flag, *enabled)
        }),
        PlanOp::JsoncSetMcp {
            file,
            server_name,
            spec,
            enabled,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            validate_mcp_transport_env_refs(spec)?;
            let layout = decode_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            check_config_transform(file, home, false, |raw| {
                jsonc_set_mcp(raw, server_name, spec, *enabled, layout)
            })
        }
        PlanOp::JsoncRemoveMcp {
            file,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = decode_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            check_config_prune_transform(file, home, false, |raw| {
                jsonc_remove_mcp(raw, server_name, layout)
            })
        }
        PlanOp::JsonKeySliceSetMcp {
            file,
            server_name,
            spec,
            exposure,
            enabled,
            use_server_url,
            require_cas,
            ..
        } => {
            validate_mcp_transport_env_refs(spec)?;
            let path = Path::new(file);
            ensure_absolute_path(path)?;
            ensure_not_protected_target(path, home)?;
            if !*require_cas {
                ensure_not_mixed_state_non_slice(path, home)?;
            }
            ensure_not_reserved_skill_dir(path, home)?;
            let existing = json_key_slice_inspect_mcp_from_path(path, server_name, home)?
                .unwrap_or(ExistingMcpEntry::Absent);
            Ok(!json_key_slice_entry_converged(
                &existing,
                spec,
                *exposure,
                *enabled,
                *use_server_url,
            ))
        }
        PlanOp::JsonKeySliceRemoveMcp {
            file,
            server_name,
            require_cas,
            ..
        } => {
            let path = Path::new(file);
            ensure_absolute_path(path)?;
            ensure_not_protected_target(path, home)?;
            if !*require_cas {
                ensure_not_mixed_state_non_slice(path, home)?;
            }
            ensure_not_reserved_skill_dir(path, home)?;
            let _ = json_key_slice_inspect_mcp_from_path(path, server_name, home)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn check_config_transform(
    file: &str,
    home: &Path,
    allow_mixed_state: bool,
    transform: impl FnOnce(Option<&str>) -> Result<Option<String>, EditError>,
) -> Result<bool, EditError> {
    let path = Path::new(file);
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    if !allow_mixed_state {
        ensure_not_mixed_state_non_slice(path, home)?;
    }
    ensure_not_reserved_skill_dir(path, home)?;
    let existing = read_optional_utf8(path, home)?;
    let changed = transform(existing.as_deref())
        .map_err(|err| annotate_parse_path(err, path, home))?
        .is_some();
    Ok(changed)
}

fn check_config_prune_transform(
    file: &str,
    home: &Path,
    allow_mixed_state: bool,
    transform: impl FnOnce(Option<&str>) -> Result<Option<String>, EditError>,
) -> Result<bool, EditError> {
    let path = Path::new(file);
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    if !allow_mixed_state {
        ensure_not_mixed_state_non_slice(path, home)?;
    }
    ensure_not_reserved_skill_dir(path, home)?;
    let existing = read_optional_utf8(path, home)?;
    // Validate document structure, and keep the prune op even if the key is already gone on disk
    // so `apply` cleanly prunes the stale ownership entry from `ledger.managed_keys`.
    let _ = transform(existing.as_deref()).map_err(|err| annotate_parse_path(err, path, home))?;
    Ok(true)
}

//! Secret-free write-ahead transaction journal (WAL), ownership ledger
//! persistence, atomic file/symlink swaps, crash recovery (`--resume`), and
//! post-apply-verified reversible rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use instep_core::{
    JsoncMcpLayout, LEDGER_SCHEMA_V1, McpExposure, McpSpecTransport, OwnedKind, OwnedPath,
    OwnershipLedger, PlanOp, PlanSkip, ProjectionPlan, TX_SCHEMA_V1, compat_ledger_key,
    mcp_ledger_key, normalize_plan_path,
};
use instep_discover::normalize_home_path;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::cas::{
    LockedCasFile, ensure_absolute_path, ensure_not_mixed_state_non_slice,
    ensure_not_protected_target, ensure_not_reserved_skill_dir, ensure_safe_source_path,
    path_to_posix, sha256_hex,
};
use crate::structural::{
    CODEX_MANUAL_SIDECAR_YAML, ExistingMcpEntry, ManagedMcpState, json_doc_is_effectively_empty,
    json_key_slice_entry_converged, json_key_slice_inspect_mcp,
    json_key_slice_inspect_mcp_from_path, json_key_slice_inspect_mcp_reader,
    json_key_slice_remove_mcp, json_key_slice_restore_managed_mcp, json_key_slice_set_mcp,
    jsonc_doc_is_effectively_empty, jsonc_inspect_mcp, jsonc_remove_mcp, jsonc_restore_managed_mcp,
    jsonc_set_mcp, toml_doc_is_empty, toml_inspect_compat, toml_inspect_mcp, toml_remove_compat,
    toml_remove_mcp, toml_restore_managed_mcp, toml_set_compat, toml_set_mcp,
    validate_mcp_transport_env_refs,
};
use crate::{ApplyHooks, ApplyReport, EditError, RollbackReport, filter_noop_ops};

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state of a write-ahead transaction journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TxStatus {
    Prepared,
    Applying,
    Committed,
    RolledBack,
}

/// Configuration file format for structured key-level pre-images and post-states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigKeyFormat {
    Toml,
    Jsonc,
    JsonSlice,
}

/// Execution progress of an individual operation recorded in a [`TxJournal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OpExecState {
    Pending,
    Started,
    Completed,
}

fn resolve_jsonc_layout(
    v2_servers_wrapper: bool,
    amp_mcp_key: bool,
) -> Result<JsoncMcpLayout, EditError> {
    JsoncMcpLayout::from_flags(v2_servers_wrapper, amp_mcp_key).ok_or_else(|| {
        EditError::InvalidDocument {
            format: "WAL",
            path: "<wal>".to_owned(),
            detail: "invalid JSONC MCP layout: both v2_servers_wrapper and amp_mcp_key are set"
                .to_owned(),
        }
    })
}

/// Secret-free captured pre-transaction state for a single operation target.
///
/// Never stores raw file blobs, Base64 payloads, or arbitrary JSON values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PreImage {
    /// No filesystem mutation occurs (e.g. ledger-only cleanup or preserved user edit).
    NoOp,
    /// Target path did not exist prior to this operation.
    Missing,
    /// Target path was a symlink pointing to `target`.
    Symlink { target: String },
    /// Target path was the canonical Codex manual-invocation sidecar YAML.
    CodexSidecar,
    /// Target path was an unchanged seed-once file sourced from `src` with digest `sha256`.
    SeedOnceSource { src: String, sha256: String },
    /// Target path was an unchanged Instep-rendered managed file backed by `<state_dir>/blobs/<sha256>`.
    ManagedFile { sha256: String },
    /// Leaf MCP key did not exist prior to this operation.
    McpKeyAbsent {
        format: ConfigKeyFormat,
        server_name: String,
        #[serde(default)]
        v2_servers_wrapper: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        amp_mcp_key: bool,
        #[serde(default)]
        require_cas: bool,
        file_existed: bool,
    },
    /// Leaf MCP key was previously Instep-owned with strictly non-secret env-ref-only state.
    ManagedMcp {
        format: ConfigKeyFormat,
        server_name: String,
        #[serde(default)]
        require_cas: bool,
        state: ManagedMcpState,
    },
    /// TOML compat flag boolean value prior to this operation (`None` when absent).
    CompatBool {
        flag: String,
        previous: Option<bool>,
        file_existed: bool,
    },
}

/// Observed post-execution state verified before rolling back an operation so post-apply user
/// edits are never overwritten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PostState {
    /// No filesystem mutation was performed by this operation.
    NoOp,
    /// Target path was removed by this operation.
    Missing,
    /// Target path is a symlink matching `target`.
    Symlink { target: String },
    /// Target path is a regular file matching `sha256`.
    FileHash { sha256: String },
    /// Config leaf MCP entry matches `state`.
    ManagedMcp {
        format: ConfigKeyFormat,
        server_name: String,
        state: ManagedMcpState,
    },
    /// Config leaf MCP entry is absent.
    McpKeyAbsent {
        format: ConfigKeyFormat,
        server_name: String,
        #[serde(default)]
        v2_servers_wrapper: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        amp_mcp_key: bool,
    },
    /// TOML compat flag equals `enabled`.
    CompatBool { flag: String, enabled: bool },
}

/// Exact per-operation ownership ledger delta recorded in the WAL before execution.
///
/// Serves both as planned `ExpectedOwnership` for crash-safe `--resume` reconstruction and as
/// the invertible delta for rollback without overwriting unrelated newer ledger entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LedgerDelta {
    /// No ownership ledger mutation (used when an operation is skipped to preserve user state).
    NoOp,
    /// Insert or update an entry in `ledger.managed_paths`.
    SetPath {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<OwnedPath>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replaced_aliases: Vec<(String, OwnedPath)>,
        next: OwnedPath,
    },
    /// Remove an entry from `ledger.managed_paths`.
    RemovePath {
        path: String,
        previous: OwnedPath,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extra_aliases: Vec<(String, OwnedPath)>,
    },
    /// Insert a key into `ledger.managed_keys[file]`.
    AddKey {
        file: String,
        key: String,
        was_present: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_scope: Option<String>,
    },
    /// Remove a key from `ledger.managed_keys[file]`.
    RemoveKey {
        file: String,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_scope: Option<String>,
    },
}

/// One planned operation plus its secret-free pre-image, expected ownership delta, execution
/// state, and observed post-apply verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TxOpRecord {
    pub op: PlanOp,
    pub state: OpExecState,
    pub pre_image: PreImage,
    pub ledger_delta: LedgerDelta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_state: Option<PostState>,
}

/// Write-ahead journal persisted under `<state_dir>/tx/<txid>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TxJournal {
    pub schema: String,
    pub txid: String,
    #[serde(default)]
    pub sequence: u64,
    pub created_at: String,
    pub status: TxStatus,
    pub completed_ops: usize,
    pub entries: Vec<TxOpRecord>,
}

/// Load `<state_dir>/ledger.json` strictly read-only, returning [`OwnershipLedger::empty`] when
/// absent.
///
/// # Errors
///
/// Returns [`EditError::Parse`], [`EditError::InvalidDocument`], or [`EditError::Io`] if the
/// ledger file exists but cannot be read or validated.
pub fn load_ledger(state_dir: &Path) -> Result<OwnershipLedger, EditError> {
    ensure_absolute_path(state_dir)?;
    let path = state_dir.join("ledger.json");
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(OwnershipLedger::empty()),
        Err(e) => {
            return Err(EditError::Io {
                path: path_to_posix(&path),
                message: e.to_string(),
            });
        }
    };
    let ledger: OwnershipLedger = serde_json::from_str(&raw).map_err(|err| EditError::Parse {
        format: "JSON",
        path: path_to_posix(&path),
        detail: format!("line {}, column {}", err.line(), err.column()),
    })?;
    if ledger.schema != LEDGER_SCHEMA_V1 {
        return Err(EditError::InvalidDocument {
            format: "ledger",
            path: path_to_posix(&path),
            detail: format!(
                "unsupported ledger schema '{}' (expected '{LEDGER_SCHEMA_V1}')",
                ledger.schema
            ),
        });
    }
    Ok(ledger)
}

/// Inspect `<state_dir>/tx/` strictly read-only and return the oldest unfinished (`prepared` or
/// `applying`) transaction ID, if any exists.
///
/// # Errors
///
/// Returns [`EditError::Io`] or [`EditError::Parse`] if a transaction journal file is unreadable
/// or malformed.
pub fn find_unfinished_tx(state_dir: &Path) -> Result<Option<String>, EditError> {
    ensure_absolute_path(state_dir)?;
    let journals = list_tx_journals(state_dir)?;
    for journal in journals {
        if matches!(journal.status, TxStatus::Prepared | TxStatus::Applying) {
            return Ok(Some(journal.txid));
        }
    }
    Ok(None)
}

/// Read and validate a transaction journal by `txid`.
///
/// # Errors
///
/// Returns [`EditError::InvalidTxId`], [`EditError::TransactionNotFound`], [`EditError::Parse`],
/// or [`EditError::InvalidDocument`].
pub fn load_tx_journal(state_dir: &Path, txid: &str) -> Result<TxJournal, EditError> {
    ensure_absolute_path(state_dir)?;
    validate_txid(txid)?;
    let path = tx_journal_path(state_dir, txid);
    if !path.exists() {
        return Err(EditError::TransactionNotFound {
            txid: txid.to_owned(),
        });
    }
    read_journal_file(&path)
}

/// Apply a [`ProjectionPlan`] via secret-free WAL journal, atomic swaps, ownership ledger updates,
/// and `~/.claude.json` locked CAS protection.
///
/// When `resume` is `true` and an unfinished (`prepared`/`applying`) transaction exists in
/// `state_dir`, that transaction is resumed idempotently instead of starting a new transaction.
///
/// # Errors
///
/// Fails closed with [`EditError::UnfinishedTransaction`], [`EditError::RelativePathNotAllowed`],
/// [`EditError::ProtectedTarget`], [`EditError::ReservedTarget`], [`EditError::Conflict`],
/// [`EditError::UnownedPath`], [`EditError::ConcurrentModification`], or
/// [`EditError::InjectedFailure`].
pub fn apply_plan(
    plan: &ProjectionPlan,
    state_dir: &Path,
    home: &Path,
    resume: bool,
    hooks: &ApplyHooks,
) -> Result<ApplyReport, EditError> {
    ensure_absolute_path(state_dir)?;
    ensure_absolute_path(home)?;
    if let Some(unfinished_id) = find_unfinished_tx(state_dir)? {
        if resume {
            return resume_tx(state_dir, &unfinished_id, home, hooks);
        }
        return Err(EditError::UnfinishedTransaction {
            txid: unfinished_id,
        });
    }

    let mut ledger = load_ledger(state_dir)?;
    let filtered = filter_noop_ops(plan, home)?;
    if filtered.ops.is_empty() {
        return Ok(ApplyReport {
            txid: None,
            applied_ops: 0,
            resumed: false,
            skipped: filtered.skips,
            converged: true,
        });
    }

    let entries = prepare_op_records(
        &filtered.ops,
        &filtered.repo_scopes,
        &ledger,
        state_dir,
        home,
    )?;
    let sequence = next_tx_sequence(state_dir)?;
    let txid = generate_txid(sequence);
    let mut journal = TxJournal {
        schema: TX_SCHEMA_V1.to_owned(),
        txid,
        sequence,
        created_at: utc_now_iso8601(),
        status: TxStatus::Prepared,
        completed_ops: 0,
        entries,
    };
    save_tx_journal(state_dir, &journal, home)?;

    let mut report = execute_tx_from_progress(&mut journal, &mut ledger, state_dir, home, hooks)?;
    report.skipped.extend(filtered.skips);
    Ok(report)
}

/// Resume an interrupted `prepared` or `applying` transaction idempotently from its WAL journal,
/// reconstructing any ownership entry whose disk mutation landed before the crash.
///
/// # Errors
///
/// Returns [`EditError::TransactionNotFound`], [`EditError::InvalidOperation`],
/// [`EditError::ConcurrentModification`], [`EditError::InjectedFailure`], or filesystem errors.
pub fn resume_tx(
    state_dir: &Path,
    txid: &str,
    home: &Path,
    hooks: &ApplyHooks,
) -> Result<ApplyReport, EditError> {
    ensure_absolute_path(state_dir)?;
    ensure_absolute_path(home)?;
    let mut journal = load_tx_journal(state_dir, txid)?;
    if !matches!(journal.status, TxStatus::Prepared | TxStatus::Applying) {
        return Err(EditError::InvalidOperation {
            detail: format!(
                "transaction '{txid}' is not resumable (status: {:?})",
                journal.status
            ),
        });
    }
    let mut ledger = load_ledger(state_dir)?;
    let mut report = execute_tx_from_progress(&mut journal, &mut ledger, state_dir, home, hooks)?;
    report.resumed = true;
    Ok(report)
}

/// Roll back the newest non-rolled-back transaction (`prepared`, `applying`, or `committed`) by:
/// 1. Rejecting out-of-order rollback if a newer non-rolled-back transaction exists.
/// 2. Verifying every executed operation's on-disk `PostState` matches before touching disk.
/// 3. Reverting ONLY operations that actually executed (leaving `Pending` ops untouched).
/// 4. Inverting ONLY this transaction's ledger deltas on the live `ledger.json`.
///
/// # Errors
///
/// Returns [`EditError::InvalidTxId`], [`EditError::TransactionNotFound`],
/// [`EditError::AlreadyRolledBack`], [`EditError::SupersededTransaction`],
/// [`EditError::PostApplyModified`], [`EditError::ConcurrentModification`], or filesystem errors.
pub fn rollback_tx(state_dir: &Path, txid: &str, home: &Path) -> Result<RollbackReport, EditError> {
    ensure_absolute_path(state_dir)?;
    ensure_absolute_path(home)?;
    let mut journal = load_tx_journal(state_dir, txid)?;
    if journal.status == TxStatus::RolledBack {
        return Err(EditError::AlreadyRolledBack {
            txid: txid.to_owned(),
        });
    }
    ensure_not_superseded(state_dir, &journal)?;

    let plan = plan_rollback_actions(&journal.entries, home)?;

    let mut restored_paths = Vec::new();
    let mut ledger = load_ledger(state_dir)?;
    for (idx, action) in plan.into_iter().rev() {
        let Some(entry) = journal.entries.get(idx) else {
            continue;
        };
        match action {
            RollbackAction::Skip => {}
            RollbackAction::LedgerOnly => {
                invert_ledger_delta(&mut ledger, &entry.ledger_delta);
            }
            RollbackAction::RevertDiskAndLedger => {
                restore_pre_image(entry, state_dir, home)?;
                invert_ledger_delta(&mut ledger, &entry.ledger_delta);
                restored_paths.push(normalize_plan_path(entry.op.target_path()));
            }
        }
    }

    save_ledger(state_dir, &ledger, home)?;
    journal.status = TxStatus::RolledBack;
    save_tx_journal(state_dir, &journal, home)?;

    Ok(RollbackReport {
        txid: journal.txid,
        status: TxStatus::RolledBack,
        restored_paths,
    })
}

fn execute_tx_from_progress(
    journal: &mut TxJournal,
    ledger: &mut OwnershipLedger,
    state_dir: &Path,
    home: &Path,
    hooks: &ApplyHooks,
) -> Result<ApplyReport, EditError> {
    if journal.status == TxStatus::Prepared && hooks.fail_after_op == Some(0) {
        return Err(EditError::InjectedFailure {
            txid: journal.txid.clone(),
            completed_ops: 0,
        });
    }
    if journal.status == TxStatus::Prepared {
        journal.status = TxStatus::Applying;
        save_tx_journal(state_dir, journal, home)?;
    }

    let mut applied_now = 0_usize;
    let mut skipped = Vec::new();
    let total_ops = journal.entries.len();

    for idx in 0..total_ops {
        let Some(entry) = journal.entries.get(idx).cloned() else {
            break;
        };
        if entry.state == OpExecState::Completed {
            continue;
        }
        if let Some(slot) = journal.entries.get_mut(idx) {
            slot.state = OpExecState::Started;
        }
        save_tx_journal(state_dir, journal, home)?;

        let remaining_remove_keys =
            collect_remaining_remove_keys(journal.entries.get(idx..).unwrap_or(&[]));
        let post_state = match execute_single_op(
            &entry,
            ledger,
            &remaining_remove_keys,
            state_dir,
            home,
            hooks,
            &mut skipped,
        ) {
            Ok(ps) => ps,
            Err(err) => {
                if matches!(err, EditError::ConcurrentModification { .. })
                    && journal.completed_ops == 0
                {
                    if let Some(slot) = journal.entries.get_mut(idx) {
                        slot.state = OpExecState::Pending;
                    }
                    journal.status = TxStatus::RolledBack;
                    let _ = save_tx_journal(state_dir, journal, home);
                }
                return Err(err);
            }
        };

        let mut applied_delta = entry.ledger_delta.clone();
        if matches!(entry.op, PlanOp::EnsureSymlink { .. }) && matches!(post_state, PostState::NoOp)
        {
            applied_delta = LedgerDelta::NoOp;
        }
        if let PostState::ManagedMcp { state, .. } = &post_state
            && let LedgerDelta::AddKey { next_digest, .. } = &mut applied_delta
        {
            *next_digest = Some(managed_mcp_state_digest(state)?);
        }

        let op_ordinal = idx.saturating_add(1);
        if hooks.fail_before_ledger_persist == Some(op_ordinal) {
            return Err(EditError::InjectedFailure {
                txid: journal.txid.clone(),
                completed_ops: journal.completed_ops,
            });
        }

        apply_ledger_delta(ledger, &applied_delta);
        save_ledger(state_dir, ledger, home)?;

        if let Some(slot) = journal.entries.get_mut(idx) {
            slot.ledger_delta = applied_delta;
            slot.state = OpExecState::Completed;
            slot.post_state = Some(post_state);
        }
        journal.completed_ops = op_ordinal;
        applied_now = applied_now.saturating_add(1);
        save_tx_journal(state_dir, journal, home)?;

        if hooks.fail_after_op == Some(journal.completed_ops) {
            return Err(EditError::InjectedFailure {
                txid: journal.txid.clone(),
                completed_ops: journal.completed_ops,
            });
        }
    }

    journal.status = TxStatus::Committed;
    save_tx_journal(state_dir, journal, home)?;

    Ok(ApplyReport {
        txid: Some(journal.txid.clone()),
        applied_ops: applied_now,
        resumed: false,
        skipped,
        converged: true,
    })
}

fn collect_remaining_remove_keys(entries: &[TxOpRecord]) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for entry in entries {
        if let LedgerDelta::RemovePath {
            path,
            extra_aliases,
            ..
        } = &entry.ledger_delta
        {
            keys.insert(path.clone());
            for (alias, _) in extra_aliases {
                keys.insert(alias.clone());
            }
        }
    }
    keys
}

fn execute_single_op(
    entry: &TxOpRecord,
    ledger: &OwnershipLedger,
    remaining_remove_keys: &BTreeSet<String>,
    state_dir: &Path,
    home: &Path,
    hooks: &ApplyHooks,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    match &entry.op {
        PlanOp::EnsureSymlink { dst, src, .. } => {
            exec_ensure_symlink(dst, src, &entry.pre_image, ledger, state_dir, home, skipped)
        }
        PlanOp::SeedOnceFile { dst, src, .. } => {
            exec_seed_once(dst, src, &entry.ledger_delta, home)
        }
        PlanOp::WriteManagedFile {
            dst,
            content,
            content_sha256,
            ..
        } => exec_write_managed_file(
            dst,
            content,
            content_sha256,
            &entry.ledger_delta,
            ledger,
            state_dir,
            home,
        ),
        PlanOp::WriteCodexManualSidecar { dst, .. } => {
            exec_codex_sidecar(dst, &entry.ledger_delta, ledger, home)
        }
        PlanOp::RemoveManagedPath { dst, .. } => exec_remove_managed_path(
            dst,
            entry,
            ledger,
            remaining_remove_keys,
            state_dir,
            home,
            skipped,
        ),
        _ => execute_config_op(entry, home, hooks, skipped),
    }
}

fn execute_config_op(
    entry: &TxOpRecord,
    home: &Path,
    hooks: &ApplyHooks,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    match &entry.op {
        PlanOp::TomlSetMcp {
            file,
            server_name,
            spec,
            enabled,
            ..
        } => exec_toml_set_mcp(file, server_name, spec, *enabled, &entry.pre_image, home),
        PlanOp::TomlRemoveMcp {
            file, server_name, ..
        } => exec_toml_remove_mcp(file, server_name, &entry.pre_image, home, skipped),
        PlanOp::TomlSetCompat {
            file,
            flag,
            enabled,
            ..
        } => exec_toml_set_compat(file, flag, *enabled, &entry.pre_image, home),
        PlanOp::JsoncSetMcp {
            file,
            server_name,
            spec,
            enabled,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            exec_jsonc_set_mcp(
                file,
                server_name,
                spec,
                *enabled,
                layout,
                &entry.pre_image,
                home,
            )
        }
        PlanOp::JsoncRemoveMcp {
            file,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            exec_jsonc_remove_mcp(file, server_name, layout, &entry.pre_image, home, skipped)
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
            let ctx = JsonSliceContext {
                file,
                server_name,
                require_cas: *require_cas,
                home,
                hooks,
            };
            exec_json_slice_set(
                &ctx,
                spec,
                *exposure,
                *enabled,
                *use_server_url,
                &entry.pre_image,
            )
        }
        PlanOp::JsonKeySliceRemoveMcp {
            file,
            server_name,
            require_cas,
            ..
        } => {
            let ctx = JsonSliceContext {
                file,
                server_name,
                require_cas: *require_cas,
                home,
                hooks,
            };
            exec_json_slice_remove(&ctx, &entry.pre_image, skipped)
        }
        _ => Ok(PostState::NoOp),
    }
}

fn exec_ensure_symlink(
    dst: &str,
    src: &str,
    pre_image: &PreImage,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let dst_path = Path::new(dst);
    let src_path = Path::new(src);
    ensure_standard_write_target(dst_path, home)?;
    ensure_safe_source_path(src_path, home)?;

    let key = normalize_plan_path(dst);
    if matches!(pre_image, PreImage::NoOp) {
        skipped.push(PlanSkip {
            dst: key,
            reason: "existing managed seed-once file has missing or changed source; preserved"
                .to_owned(),
        });
        return Ok(PostState::NoOp);
    }

    let target_norm = normalize_plan_path(src);
    if symlink_already_matches(dst_path, src_path) {
        return Ok(PostState::Symlink {
            target: target_norm,
        });
    }

    if let PreImage::SeedOnceSource {
        src: seed_src,
        sha256,
    } = pre_image
        && !seed_source_matches_sha256(Path::new(seed_src), sha256, home)
    {
        skipped.push(PlanSkip {
            dst: key,
            reason: "existing managed seed-once file has missing or changed source; preserved"
                .to_owned(),
        });
        return Ok(PostState::NoOp);
    }
    if let PreImage::ManagedFile { sha256 } = pre_image
        && !managed_blob_matches(state_dir, sha256)
    {
        skipped.push(PlanSkip {
            dst: key,
            reason: "existing managed file backup blob is missing or changed; preserved".to_owned(),
        });
        return Ok(PostState::NoOp);
    }

    check_symlink_conflict(dst_path, src_path, &key, ledger, home)?;
    atomic_replace_symlink(dst_path, src_path, home)?;
    Ok(PostState::Symlink {
        target: target_norm,
    })
}

fn expected_sha256_from_delta(delta: &LedgerDelta) -> Option<&str> {
    match delta {
        LedgerDelta::SetPath { next, .. } => next.sha256.as_deref(),
        _ => None,
    }
}

fn exec_seed_once(
    dst: &str,
    src: &str,
    delta: &LedgerDelta,
    home: &Path,
) -> Result<PostState, EditError> {
    let dst_path = Path::new(dst);
    let src_path = Path::new(src);
    ensure_standard_write_target(dst_path, home)?;
    ensure_safe_source_path(src_path, home)?;

    let expected_sha =
        expected_sha256_from_delta(delta).ok_or_else(|| EditError::InvalidOperation {
            detail: format!("WAL seed-once entry for {dst} is missing expected sha256"),
        })?;

    if let Ok(meta) = fs::symlink_metadata(dst_path) {
        if meta.is_file() && !meta.file_type().is_symlink() {
            let existing = fs::read(dst_path).map_err(|e| EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            })?;
            if sha256_hex(&existing) == expected_sha {
                return Ok(PostState::FileHash {
                    sha256: expected_sha.to_owned(),
                });
            }
        }
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "destination already exists with different content before seed-once completed"
                .to_owned(),
        });
    }

    let bytes = read_source_bytes(src_path, home)?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(EditError::ConcurrentModification {
            path: normalize_home_path(src_path, home),
        });
    }
    atomic_write_bytes(dst_path, &bytes, home, false)?;
    Ok(PostState::FileHash { sha256: actual_sha })
}

fn exec_codex_sidecar(
    dst: &str,
    delta: &LedgerDelta,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<PostState, EditError> {
    let dst_path = Path::new(dst);
    ensure_standard_write_target(dst_path, home)?;

    let canonical_bytes = CODEX_MANUAL_SIDECAR_YAML.as_bytes();
    let expected_sha = expected_sha256_from_delta(delta)
        .map_or_else(|| sha256_hex(canonical_bytes), ToOwned::to_owned);

    let key = normalize_plan_path(dst);
    if let Ok(meta) = fs::symlink_metadata(dst_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(EditError::Conflict {
                path: normalize_home_path(dst_path, home),
                reason: "destination exists as a symlink or directory".to_owned(),
            });
        }
        let existing_bytes = fs::read(dst_path).map_err(|e| EditError::Io {
            path: normalize_home_path(dst_path, home),
            message: e.to_string(),
        })?;
        if sha256_hex(&existing_bytes) == expected_sha {
            return Ok(PostState::FileHash {
                sha256: expected_sha,
            });
        }
        if !ledger.managed_paths.contains_key(&key) {
            return Err(EditError::Conflict {
                path: normalize_home_path(dst_path, home),
                reason: "unowned agents/openai.yaml already exists".to_owned(),
            });
        }
    }

    atomic_write_bytes(dst_path, canonical_bytes, home, false)?;
    Ok(PostState::FileHash {
        sha256: expected_sha,
    })
}

fn exec_write_managed_file(
    dst: &str,
    content: &str,
    content_sha256: &str,
    ledger_delta: &LedgerDelta,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<PostState, EditError> {
    let dst_path = Path::new(dst);
    ensure_standard_write_target(dst_path, home)?;

    let key = normalize_plan_path(dst);
    let (next_bytes, next_sha) = if !content.is_empty() {
        let bytes = content.as_bytes().to_vec();
        let sha = sha256_hex(&bytes);
        store_managed_blob(state_dir, &sha, &bytes, home)?;
        (bytes, sha)
    } else if !content_sha256.is_empty() {
        let bytes = read_managed_blob(state_dir, content_sha256, home)?;
        (bytes, content_sha256.to_owned())
    } else {
        return Err(EditError::InvalidOperation {
            detail: format!("WAL managed-file entry for {dst} has neither content nor digest"),
        });
    };

    let delta_prev = match ledger_delta {
        LedgerDelta::SetPath { previous, .. } => previous.as_ref(),
        _ => None,
    };
    let allowed_prev = ledger.managed_paths.get(&key).or(delta_prev);

    match fs::symlink_metadata(dst_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            });
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            let matches_owned_link = allowed_prev.is_some_and(|owned| {
                owned.kind == OwnedKind::Symlink
                    && symlink_matches_owned_target(dst_path, owned.target.as_deref())
            });
            if !matches_owned_link {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "destination exists as an unowned or user-retargeted symlink"
                        .to_owned(),
                });
            }
        }
        Ok(meta) => {
            if !meta.is_file() {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "destination exists as a directory".to_owned(),
                });
            }
            let existing = fs::read(dst_path).map_err(|e| EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            })?;
            let existing_sha = sha256_hex(&existing);
            if existing_sha == next_sha {
                return Ok(PostState::FileHash { sha256: next_sha });
            }
            let matches_prev = allowed_prev.is_some_and(|owned| {
                matches!(owned.kind, OwnedKind::ManagedFile | OwnedKind::SeedOnce)
                    && owned.sha256.as_deref() == Some(existing_sha.as_str())
            });
            if !matches_prev {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "managed file was modified outside Instep".to_owned(),
                });
            }
        }
    }

    atomic_write_bytes(dst_path, &next_bytes, home, false)?;
    Ok(PostState::FileHash { sha256: next_sha })
}

fn exec_remove_managed_path(
    dst: &str,
    entry: &TxOpRecord,
    ledger: &OwnershipLedger,
    remaining_remove_keys: &BTreeSet<String>,
    state_dir: &Path,
    home: &Path,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let delta = &entry.ledger_delta;
    let pre_image = &entry.pre_image;
    let path = Path::new(dst);
    ensure_standard_write_target(path, home)?;

    let LedgerDelta::RemovePath {
        previous: owned,
        extra_aliases,
        ..
    } = delta
    else {
        return Err(EditError::InvalidOperation {
            detail: format!("WAL remove-path entry for {dst} is missing previous ownership"),
        });
    };

    let key = normalize_plan_path(dst);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return if matches!(pre_image, PreImage::NoOp) {
                Ok(PostState::NoOp)
            } else {
                Ok(PostState::Missing)
            };
        }
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            });
        }
    };

    let other_scope_survives = lookup_all_owned_aliases(ledger, path, &key)
        .iter()
        .any(|(k, alias)| alias.repo_root != owned.repo_root && !remaining_remove_keys.contains(k));
    if other_scope_survives {
        skipped.push(PlanSkip {
            dst: key,
            reason: "physical path is still owned by another repository/host scope; preserved link and dropped stale ownership".to_owned(),
        });
        return Ok(PostState::NoOp);
    }

    if meta.file_type().is_symlink() {
        let matches_symlink = (owned.kind == OwnedKind::Symlink
            && symlink_matches_owned_target(path, owned.target.as_deref()))
            || extra_aliases.iter().any(|(_, alias)| {
                alias.kind == OwnedKind::Symlink
                    && symlink_matches_owned_target(path, alias.target.as_deref())
            });
        if matches!(pre_image, PreImage::NoOp) {
            if !matches_symlink {
                skipped.push(PlanSkip {
                    dst: key,
                    reason: "managed symlink was retargeted by user; preserved user symlink"
                        .to_owned(),
                });
            }
            return Ok(PostState::NoOp);
        }
        if matches_symlink {
            fs::remove_file(path).map_err(|e| EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            })?;
            return Ok(PostState::Missing);
        }
        skipped.push(PlanSkip {
            dst: key,
            reason: "managed symlink was retargeted by user; preserved user symlink".to_owned(),
        });
        return Ok(PostState::NoOp);
    }

    match owned.kind {
        OwnedKind::Symlink => {
            if let Some((_, file_alias)) = extra_aliases
                .iter()
                .find(|(_, alias)| alias.kind != OwnedKind::Symlink)
            {
                return remove_owned_regular_file(
                    path, &meta, file_alias, pre_image, state_dir, home, skipped,
                );
            }
            skipped.push(PlanSkip {
                dst: key,
                reason: "managed symlink was replaced with a regular file; preserved user file"
                    .to_owned(),
            });
            Ok(PostState::NoOp)
        }
        OwnedKind::SeedOnce | OwnedKind::CodexSidecar | OwnedKind::ManagedFile => {
            remove_owned_regular_file(path, &meta, owned, pre_image, state_dir, home, skipped)
        }
    }
}

fn remove_owned_regular_file(
    path: &Path,
    meta: &fs::Metadata,
    owned: &OwnedPath,
    pre_image: &PreImage,
    state_dir: &Path,
    home: &Path,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let key = normalize_plan_path(&path_to_posix(path));
    if meta.is_file() && !meta.file_type().is_symlink() {
        let bytes = fs::read(path).map_err(|e| EditError::Io {
            path: normalize_home_path(path, home),
            message: e.to_string(),
        })?;
        if owned.sha256.as_deref() == Some(sha256_hex(&bytes).as_str()) {
            if matches!(pre_image, PreImage::NoOp) {
                skipped.push(PlanSkip {
                    dst: key,
                    reason: "managed file has no restorable non-secret source; preserved"
                        .to_owned(),
                });
                return Ok(PostState::NoOp);
            }
            if let PreImage::SeedOnceSource { src, sha256 } = pre_image
                && !seed_source_matches_sha256(Path::new(src), sha256, home)
            {
                skipped.push(PlanSkip {
                    dst: key,
                    reason: "seed-once source file is missing or changed; preserved managed file"
                        .to_owned(),
                });
                return Ok(PostState::NoOp);
            }
            if let PreImage::ManagedFile { sha256 } = pre_image
                && !managed_blob_matches(state_dir, sha256)
            {
                skipped.push(PlanSkip {
                    dst: key,
                    reason: "managed file backup blob is missing or changed; preserved file"
                        .to_owned(),
                });
                return Ok(PostState::NoOp);
            }
            fs::remove_file(path).map_err(|e| EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            })?;
            return Ok(PostState::Missing);
        }
        skipped.push(PlanSkip {
            dst: key,
            reason: "managed file was modified by user; preserved hand-edited file".to_owned(),
        });
    } else {
        skipped.push(PlanSkip {
            dst: key,
            reason: "managed file type changed on disk; preserved".to_owned(),
        });
    }
    Ok(PostState::NoOp)
}

fn ensure_config_pre_image_still_matches(
    path: &Path,
    pre_image: &PreImage,
    home: &Path,
) -> Result<(), EditError> {
    if !disk_matches_pre_image(path, pre_image, home)? {
        return Err(EditError::Conflict {
            path: normalize_home_path(path, home),
            reason: "config key was modified externally before operation executed".to_owned(),
        });
    }
    Ok(())
}

fn exec_toml_set_mcp(
    file: &str,
    server_name: &str,
    spec: &McpSpecTransport,
    enabled: bool,
    pre_image: &PreImage,
    home: &Path,
) -> Result<PostState, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;
    validate_mcp_transport_env_refs(spec)?;

    let existing = read_optional_utf8(path, home)?;
    let final_text = if let Some(updated) =
        toml_set_mcp(existing.as_deref(), server_name, spec, enabled)
            .map_err(|err| annotate_parse_path(err, path, home))?
    {
        ensure_config_pre_image_still_matches(path, pre_image, home)?;
        atomic_write_bytes(path, updated.as_bytes(), home, false)?;
        updated
    } else {
        existing.unwrap_or_default()
    };

    let ExistingMcpEntry::Managed(state) = toml_inspect_mcp(Some(&final_text), server_name)
        .map_err(|err| annotate_parse_path(err, path, home))?
    else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: normalize_home_path(path, home),
            detail: format!("failed to verify written managed MCP entry '{server_name}'"),
        });
    };
    Ok(PostState::ManagedMcp {
        format: ConfigKeyFormat::Toml,
        server_name: server_name.to_owned(),
        state,
    })
}

fn exec_toml_remove_mcp(
    file: &str,
    server_name: &str,
    pre_image: &PreImage,
    home: &Path,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;

    if matches!(pre_image, PreImage::NoOp) {
        let existing = read_optional_utf8(path, home)?;
        if !matches!(
            toml_inspect_mcp(existing.as_deref(), server_name)
                .map_err(|err| annotate_parse_path(err, path, home))?,
            ExistingMcpEntry::Absent
        ) {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(file),
                    mcp_ledger_key(server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
        }
        return Ok(PostState::NoOp);
    }

    let existing = read_optional_utf8(path, home)?;
    if let PreImage::ManagedMcp { state, .. } = pre_image {
        let current = toml_inspect_mcp(existing.as_deref(), server_name)
            .map_err(|err| annotate_parse_path(err, path, home))?;
        if current == ExistingMcpEntry::Absent {
            return Ok(PostState::McpKeyAbsent {
                format: ConfigKeyFormat::Toml,
                server_name: server_name.to_owned(),
                v2_servers_wrapper: false,
                amp_mcp_key: false,
            });
        }
        if current != ExistingMcpEntry::Managed(state.clone()) {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(file),
                    mcp_ledger_key(server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
            return Ok(PostState::NoOp);
        }
    }
    if let Some(updated) = toml_remove_mcp(existing.as_deref(), server_name)
        .map_err(|err| annotate_parse_path(err, path, home))?
    {
        atomic_write_bytes(path, updated.as_bytes(), home, false)?;
    }
    Ok(PostState::McpKeyAbsent {
        format: ConfigKeyFormat::Toml,
        server_name: server_name.to_owned(),
        v2_servers_wrapper: false,
        amp_mcp_key: false,
    })
}

fn exec_toml_set_compat(
    file: &str,
    flag: &str,
    enabled: bool,
    pre_image: &PreImage,
    home: &Path,
) -> Result<PostState, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;

    let existing = read_optional_utf8(path, home)?;
    if let Some(updated) = toml_set_compat(existing.as_deref(), flag, enabled)
        .map_err(|err| annotate_parse_path(err, path, home))?
    {
        ensure_config_pre_image_still_matches(path, pre_image, home)?;
        atomic_write_bytes(path, updated.as_bytes(), home, false)?;
    }
    Ok(PostState::CompatBool {
        flag: flag.to_owned(),
        enabled,
    })
}

fn exec_jsonc_set_mcp(
    file: &str,
    server_name: &str,
    spec: &McpSpecTransport,
    enabled: bool,
    layout: JsoncMcpLayout,
    pre_image: &PreImage,
    home: &Path,
) -> Result<PostState, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;
    validate_mcp_transport_env_refs(spec)?;

    let existing = read_optional_utf8(path, home)?;
    let final_text = if let Some(updated) =
        jsonc_set_mcp(existing.as_deref(), server_name, spec, enabled, layout)
            .map_err(|err| annotate_parse_path(err, path, home))?
    {
        ensure_config_pre_image_still_matches(path, pre_image, home)?;
        atomic_write_bytes(path, updated.as_bytes(), home, false)?;
        updated
    } else {
        existing.unwrap_or_default()
    };

    let ExistingMcpEntry::Managed(state) =
        jsonc_inspect_mcp(Some(&final_text), server_name, layout)
            .map_err(|err| annotate_parse_path(err, path, home))?
    else {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: normalize_home_path(path, home),
            detail: format!("failed to verify written managed MCP entry '{server_name}'"),
        });
    };
    Ok(PostState::ManagedMcp {
        format: ConfigKeyFormat::Jsonc,
        server_name: server_name.to_owned(),
        state,
    })
}

fn exec_jsonc_remove_mcp(
    file: &str,
    server_name: &str,
    layout: JsoncMcpLayout,
    pre_image: &PreImage,
    home: &Path,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;

    if matches!(pre_image, PreImage::NoOp) {
        let existing = read_optional_utf8(path, home)?;
        if !matches!(
            jsonc_inspect_mcp(existing.as_deref(), server_name, layout)
                .map_err(|err| annotate_parse_path(err, path, home))?,
            ExistingMcpEntry::Absent
        ) {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(file),
                    mcp_ledger_key(server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
        }
        return Ok(PostState::NoOp);
    }

    let existing = read_optional_utf8(path, home)?;
    if let PreImage::ManagedMcp { state, .. } = pre_image {
        let current = jsonc_inspect_mcp(existing.as_deref(), server_name, layout)
            .map_err(|err| annotate_parse_path(err, path, home))?;
        if current == ExistingMcpEntry::Absent {
            let (v2_servers_wrapper, amp_mcp_key) = layout.to_flags();
            return Ok(PostState::McpKeyAbsent {
                format: ConfigKeyFormat::Jsonc,
                server_name: server_name.to_owned(),
                v2_servers_wrapper,
                amp_mcp_key,
            });
        }
        if current != ExistingMcpEntry::Managed(state.clone()) {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(file),
                    mcp_ledger_key(server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
            return Ok(PostState::NoOp);
        }
    }
    if let Some(updated) = jsonc_remove_mcp(existing.as_deref(), server_name, layout)
        .map_err(|err| annotate_parse_path(err, path, home))?
    {
        atomic_write_bytes(path, updated.as_bytes(), home, false)?;
    }
    let (v2_servers_wrapper, amp_mcp_key) = layout.to_flags();
    Ok(PostState::McpKeyAbsent {
        format: ConfigKeyFormat::Jsonc,
        server_name: server_name.to_owned(),
        v2_servers_wrapper,
        amp_mcp_key,
    })
}

struct JsonSliceContext<'a> {
    file: &'a str,
    server_name: &'a str,
    require_cas: bool,
    home: &'a Path,
    hooks: &'a ApplyHooks,
}

fn inspect_locked_cas_mcp(
    locked: &mut LockedCasFile,
    path: &Path,
    server_name: &str,
    home: &Path,
) -> Result<ExistingMcpEntry, EditError> {
    if locked.fingerprint().len == 0 {
        return Ok(ExistingMcpEntry::Absent);
    }
    locked
        .inspect_locked_with(path, home, |reader| {
            json_key_slice_inspect_mcp_reader(reader, server_name)
        })
        .map_err(|err| annotate_parse_path(err, path, home))
}

fn check_mcp_pre_image_matches(
    current: &ExistingMcpEntry,
    pre_image: &PreImage,
    path: &Path,
    home: &Path,
) -> Result<(), EditError> {
    let matches = match pre_image {
        PreImage::McpKeyAbsent { .. } => *current == ExistingMcpEntry::Absent,
        PreImage::ManagedMcp { state, .. } => *current == ExistingMcpEntry::Managed(state.clone()),
        _ => false,
    };
    if !matches {
        return Err(EditError::Conflict {
            path: normalize_home_path(path, home),
            reason: "config key was modified externally before operation executed".to_owned(),
        });
    }
    Ok(())
}

fn exec_json_slice_set(
    ctx: &JsonSliceContext<'_>,
    spec: &McpSpecTransport,
    exposure: Option<McpExposure>,
    enabled: bool,
    use_server_url: bool,
    pre_image: &PreImage,
) -> Result<PostState, EditError> {
    validate_mcp_transport_env_refs(spec)?;
    let path = Path::new(ctx.file);
    ensure_json_slice_target(path, ctx.require_cas, ctx.home)?;

    if ctx.require_cas {
        let mut locked = LockedCasFile::open_and_lock(path, ctx.home)?;
        let current = match locked.as_mut() {
            Some(guard) => inspect_locked_cas_mcp(guard, path, ctx.server_name, ctx.home)?,
            None => ExistingMcpEntry::Absent,
        };
        if json_key_slice_entry_converged(&current, spec, exposure, enabled, use_server_url)
            && let ExistingMcpEntry::Managed(state) = current
        {
            return Ok(PostState::ManagedMcp {
                format: ConfigKeyFormat::JsonSlice,
                server_name: ctx.server_name.to_owned(),
                state,
            });
        }
        check_mcp_pre_image_matches(&current, pre_image, path, ctx.home)?;
        let existing = match locked.as_mut() {
            Some(guard) => Some(guard.read_utf8_for_slice_edit(path, ctx.home)?),
            None => None,
        };
        let final_text = if let Some(updated) = json_key_slice_set_mcp(
            existing.as_deref(),
            ctx.server_name,
            spec,
            exposure,
            enabled,
            use_server_url,
        )
        .map_err(|err| annotate_parse_path(err, path, ctx.home))?
        {
            atomic_write_with_locked_cas(
                path,
                updated.as_bytes(),
                ctx.home,
                locked.as_mut(),
                ctx.hooks,
            )?;
            updated
        } else {
            existing.unwrap_or_default()
        };
        let ExistingMcpEntry::Managed(state) =
            json_key_slice_inspect_mcp(Some(&final_text), ctx.server_name)
                .map_err(|err| annotate_parse_path(err, path, ctx.home))?
        else {
            return Err(EditError::InvalidDocument {
                format: "JSON",
                path: normalize_home_path(path, ctx.home),
                detail: format!(
                    "failed to verify written managed MCP entry '{}'",
                    ctx.server_name
                ),
            });
        };
        return Ok(PostState::ManagedMcp {
            format: ConfigKeyFormat::JsonSlice,
            server_name: ctx.server_name.to_owned(),
            state,
        });
    }

    let final_text = write_json_slice(ctx, |existing| {
        let updated = json_key_slice_set_mcp(
            existing,
            ctx.server_name,
            spec,
            exposure,
            enabled,
            use_server_url,
        )?;
        if updated.is_some() {
            let current = json_key_slice_inspect_mcp(existing, ctx.server_name)?;
            check_mcp_pre_image_matches(&current, pre_image, path, ctx.home)?;
        }
        Ok(updated)
    })?;
    let ExistingMcpEntry::Managed(state) =
        json_key_slice_inspect_mcp(Some(&final_text), ctx.server_name)
            .map_err(|err| annotate_parse_path(err, path, ctx.home))?
    else {
        return Err(EditError::InvalidDocument {
            format: "JSON",
            path: normalize_home_path(path, ctx.home),
            detail: format!(
                "failed to verify written managed MCP entry '{}'",
                ctx.server_name
            ),
        });
    };
    Ok(PostState::ManagedMcp {
        format: ConfigKeyFormat::JsonSlice,
        server_name: ctx.server_name.to_owned(),
        state,
    })
}

fn absent_json_slice_post_state(server_name: &str) -> PostState {
    PostState::McpKeyAbsent {
        format: ConfigKeyFormat::JsonSlice,
        server_name: server_name.to_owned(),
        v2_servers_wrapper: false,
        amp_mcp_key: false,
    }
}

fn exec_json_slice_remove(
    ctx: &JsonSliceContext<'_>,
    pre_image: &PreImage,
    skipped: &mut Vec<PlanSkip>,
) -> Result<PostState, EditError> {
    let path = Path::new(ctx.file);
    ensure_json_slice_target(path, ctx.require_cas, ctx.home)?;

    if matches!(pre_image, PreImage::NoOp) {
        let current = json_key_slice_inspect_mcp_from_path(path, ctx.server_name, ctx.home)?
            .unwrap_or(ExistingMcpEntry::Absent);
        if !matches!(current, ExistingMcpEntry::Absent) {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(ctx.file),
                    mcp_ledger_key(ctx.server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
        }
        return Ok(PostState::NoOp);
    }

    if ctx.require_cas {
        let Some(mut locked) = LockedCasFile::open_and_lock(path, ctx.home)? else {
            return Ok(absent_json_slice_post_state(ctx.server_name));
        };
        let current = inspect_locked_cas_mcp(&mut locked, path, ctx.server_name, ctx.home)?;
        if current == ExistingMcpEntry::Absent {
            return Ok(absent_json_slice_post_state(ctx.server_name));
        }
        if let PreImage::ManagedMcp { state, .. } = pre_image
            && current != ExistingMcpEntry::Managed(state.clone())
        {
            skipped.push(PlanSkip {
                dst: format!(
                    "{}#{}",
                    normalize_plan_path(ctx.file),
                    mcp_ledger_key(ctx.server_name)
                ),
                reason: "managed MCP server was modified outside Instep; preserved user entry"
                    .to_owned(),
            });
            return Ok(PostState::NoOp);
        }
        let existing = locked.read_utf8_for_slice_edit(path, ctx.home)?;
        if let Some(updated) = json_key_slice_remove_mcp(Some(&existing), ctx.server_name)
            .map_err(|err| annotate_parse_path(err, path, ctx.home))?
        {
            atomic_write_with_locked_cas(
                path,
                updated.as_bytes(),
                ctx.home,
                Some(&mut locked),
                ctx.hooks,
            )?;
        }
        return Ok(absent_json_slice_post_state(ctx.server_name));
    }

    let mut preserved_user_edit = false;
    let _ = write_json_slice(ctx, |existing| {
        if let PreImage::ManagedMcp { state, .. } = pre_image {
            let current = json_key_slice_inspect_mcp(existing, ctx.server_name)?;
            if current == ExistingMcpEntry::Absent {
                return Ok(None);
            }
            if current != ExistingMcpEntry::Managed(state.clone()) {
                preserved_user_edit = true;
                return Ok(None);
            }
        }
        json_key_slice_remove_mcp(existing, ctx.server_name)
    })?;
    if preserved_user_edit {
        skipped.push(PlanSkip {
            dst: format!(
                "{}#{}",
                normalize_plan_path(ctx.file),
                mcp_ledger_key(ctx.server_name)
            ),
            reason: "managed MCP server was modified outside Instep; preserved user entry"
                .to_owned(),
        });
        return Ok(PostState::NoOp);
    }
    Ok(absent_json_slice_post_state(ctx.server_name))
}

fn write_json_slice(
    ctx: &JsonSliceContext<'_>,
    transform: impl FnOnce(Option<&str>) -> Result<Option<String>, EditError>,
) -> Result<String, EditError> {
    let path = Path::new(ctx.file);
    ensure_json_slice_target(path, ctx.require_cas, ctx.home)?;

    if ctx.require_cas {
        let mut locked = LockedCasFile::open_and_lock(path, ctx.home)?;
        let existing = match locked.as_mut() {
            Some(guard) => Some(guard.read_utf8_for_slice_edit(path, ctx.home)?),
            None => None,
        };
        if let Some(updated) = transform(existing.as_deref())
            .map_err(|err| annotate_parse_path(err, path, ctx.home))?
        {
            atomic_write_with_locked_cas(
                path,
                updated.as_bytes(),
                ctx.home,
                locked.as_mut(),
                ctx.hooks,
            )?;
            return Ok(updated);
        }
        return Ok(existing.unwrap_or_default());
    }

    let existing = read_optional_utf8(path, ctx.home)?;
    if let Some(updated) =
        transform(existing.as_deref()).map_err(|err| annotate_parse_path(err, path, ctx.home))?
    {
        atomic_write_bytes(path, updated.as_bytes(), ctx.home, false)?;
        return Ok(updated);
    }
    Ok(existing.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Preflight validation and secret-free WAL preparation
// ---------------------------------------------------------------------------

fn find_deepest_existing_ancestor(path: &Path) -> Option<(PathBuf, Vec<std::ffi::OsString>)> {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            tail.reverse();
            return Some((cur.to_path_buf(), tail));
        }
        let name = cur.file_name()?;
        tail.push(name.to_os_string());
        cur = cur.parent()?;
    }
}

fn ensure_resolved_parent_repo_confined(
    dst_path: &Path,
    resolved_parent: &Path,
    repo_scope: Option<&str>,
    home: &Path,
) -> Result<(), EditError> {
    let Some(repo_root) = repo_scope else {
        return Ok(());
    };
    let canon_repo = fs::canonicalize(repo_root).map_err(|e| EditError::Io {
        path: normalize_home_path(Path::new(repo_root), home),
        message: e.to_string(),
    })?;
    let Some((ancestor, tail)) = find_deepest_existing_ancestor(resolved_parent) else {
        return Ok(());
    };
    let mut canon_full = fs::canonicalize(&ancestor).map_err(|e| EditError::Io {
        path: normalize_home_path(&ancestor, home),
        message: e.to_string(),
    })?;
    for seg in tail {
        canon_full.push(seg);
    }
    let norm_full = PathBuf::from(normalize_plan_path(&path_to_posix(&canon_full)));
    if !norm_full.starts_with(&canon_repo) {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason:
                "repo-scoped destination resolves outside repository root via symlinked ancestor"
                    .to_owned(),
        });
    }
    Ok(())
}

/// Check the folder that will hold `leaf`. Checking both together keeps the folder a name on the
/// way, so an ordinary one called `.envs` is allowed.
fn ensure_safe_parent_dir(dir: &Path, leaf: &OsStr, home: &Path) -> Result<(), EditError> {
    ensure_absolute_path(dir)?;
    ensure_not_protected_target(&dir.join(leaf), home)?;
    ensure_not_mixed_state_non_slice(dir, home)?;
    ensure_not_reserved_skill_dir(dir, home)
}

fn expand_dangling_symlink_ancestor(
    ancestor: &Path,
    tail: Vec<std::ffi::OsString>,
    leaf: &OsStr,
    home: &Path,
) -> Result<PathBuf, EditError> {
    let raw_target = fs::read_link(ancestor).map_err(|err| EditError::Io {
        path: normalize_home_path(ancestor, home),
        message: err.to_string(),
    })?;
    let expanded = if raw_target.is_absolute() {
        raw_target
    } else {
        let base = ancestor
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .or_else(|| ancestor.parent().map(Path::to_path_buf));
        if let Some(b) = base {
            b.join(raw_target)
        } else {
            raw_target
        }
    };
    let mut next = PathBuf::from(normalize_plan_path(&path_to_posix(&expanded)));
    for seg in tail {
        next.push(seg);
    }
    ensure_safe_parent_dir(&next, leaf, home)?;
    Ok(next)
}

fn resolve_writable_parent_dir(
    dst_path: &Path,
    repo_scope: Option<&str>,
    home: &Path,
) -> Result<PathBuf, EditError> {
    let mut cur = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let leaf = dst_path.file_name().unwrap_or_default();

    for _ in 0..16 {
        ensure_safe_parent_dir(&cur, leaf, home)?;
        let Some((ancestor, tail)) = find_deepest_existing_ancestor(&cur) else {
            break;
        };
        let meta = fs::symlink_metadata(&ancestor).map_err(|e| EditError::Io {
            path: normalize_home_path(&ancestor, home),
            message: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            match fs::metadata(&ancestor) {
                Ok(target_meta) if target_meta.is_dir() => break,
                Ok(_) => {
                    return Err(EditError::Conflict {
                        path: normalize_home_path(dst_path, home),
                        reason: format!(
                            "parent directory symlink {} points to a non-directory",
                            normalize_home_path(&ancestor, home)
                        ),
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    cur = expand_dangling_symlink_ancestor(&ancestor, tail, leaf, home)?;
                }
                Err(e) => {
                    return Err(EditError::Conflict {
                        path: normalize_home_path(dst_path, home),
                        reason: format!(
                            "parent directory symlink {} cannot be resolved: {e}",
                            normalize_home_path(&ancestor, home)
                        ),
                    });
                }
            }
        } else if !meta.is_dir() {
            return Err(EditError::Conflict {
                path: normalize_home_path(dst_path, home),
                reason: format!(
                    "parent path {} is not a directory",
                    normalize_home_path(&ancestor, home)
                ),
            });
        } else {
            break;
        }
    }

    if let Some((ancestor, _)) = find_deepest_existing_ancestor(&cur)
        && fs::symlink_metadata(&ancestor).is_ok_and(|m| m.file_type().is_symlink())
        && fs::metadata(&ancestor).is_err()
    {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: format!(
                "parent directory symlink loop at {}",
                normalize_home_path(&ancestor, home)
            ),
        });
    }

    ensure_safe_parent_dir(&cur, leaf, home)?;
    ensure_resolved_parent_repo_confined(dst_path, &cur, repo_scope, home)?;
    Ok(cur)
}

fn ensure_repo_scope_confined(
    dst_path: &Path,
    repo_scope: Option<&str>,
    home: &Path,
) -> Result<(), EditError> {
    let _ = resolve_writable_parent_dir(dst_path, repo_scope, home)?;
    Ok(())
}

fn validate_no_physical_collisions(ops: &[PlanOp], home: &Path) -> Result<(), EditError> {
    let mut seen_writes: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_removes: BTreeMap<String, String> = BTreeMap::new();
    for op in ops {
        let (dst, is_remove) = match op {
            PlanOp::EnsureSymlink { dst, src, .. } => {
                let phys_dst = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
                    Path::new(dst),
                )));
                let phys_src = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
                    Path::new(src),
                )));
                if phys_dst == phys_src {
                    return Err(EditError::Conflict {
                        path: normalize_home_path(Path::new(dst), home),
                        reason: "refused to create self-referential symlink".to_owned(),
                    });
                }
                (dst.as_str(), false)
            }
            PlanOp::SeedOnceFile { dst, .. }
            | PlanOp::WriteManagedFile { dst, .. }
            | PlanOp::WriteCodexManualSidecar { dst, .. } => (dst.as_str(), false),
            PlanOp::RemoveManagedPath { dst, .. } => (dst.as_str(), true),
            _ => continue,
        };
        let phys_dst = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
            Path::new(dst),
        )));
        if let Some(prev) = seen_writes.get(&phys_dst) {
            return Err(EditError::Conflict {
                path: normalize_home_path(Path::new(dst), home),
                reason: format!(
                    "multiple operations in one plan target the same physical path (conflicts with {})",
                    normalize_home_path(Path::new(prev), home)
                ),
            });
        }
        if is_remove {
            seen_removes
                .entry(phys_dst)
                .or_insert_with(|| dst.to_owned());
        } else {
            if let Some(prev) = seen_removes.get(&phys_dst) {
                return Err(EditError::Conflict {
                    path: normalize_home_path(Path::new(dst), home),
                    reason: format!(
                        "multiple operations in one plan target the same physical path (conflicts with {})",
                        normalize_home_path(Path::new(prev), home)
                    ),
                });
            }
            seen_writes.insert(phys_dst, dst.to_owned());
        }
    }
    Ok(())
}

fn collect_planned_remove_keys(ops: &[PlanOp], ledger: &OwnershipLedger) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for op in ops {
        if let PlanOp::RemoveManagedPath { dst, .. } = op {
            let key = normalize_plan_path(dst);
            if let Some(owned) = ledger.managed_paths.get(&key) {
                keys.insert(key.clone());
                for (alias_k, alias_owned) in lookup_all_owned_aliases(ledger, Path::new(dst), &key)
                {
                    if alias_owned.repo_root == owned.repo_root {
                        keys.insert(alias_k);
                    }
                }
            }
        }
    }
    keys
}

fn prepare_op_records(
    ops: &[PlanOp],
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<Vec<TxOpRecord>, EditError> {
    validate_no_physical_collisions(ops, home)?;
    let planned_remove_keys = collect_planned_remove_keys(ops, ledger);
    let mut claimed_physical_removals = BTreeSet::new();
    let mut records = Vec::with_capacity(ops.len());
    for op in ops {
        records.push(prepare_single_op(
            op,
            repo_scopes,
            ledger,
            &planned_remove_keys,
            &mut claimed_physical_removals,
            state_dir,
            home,
        )?);
    }
    Ok(records)
}

fn prepare_single_op(
    op: &PlanOp,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    planned_remove_keys: &BTreeSet<String>,
    claimed_physical_removals: &mut BTreeSet<String>,
    state_dir: &Path,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    match op {
        PlanOp::EnsureSymlink { dst, src, .. } => {
            prepare_ensure_symlink(op, dst, src, repo_scopes, ledger, state_dir, home)
        }
        PlanOp::SeedOnceFile { dst, src, .. } => {
            prepare_seed_once(op, dst, src, repo_scopes, ledger, home)
        }
        PlanOp::WriteManagedFile {
            dst,
            content,
            content_sha256,
            harness,
            reason,
        } => prepare_write_managed_file(
            &ManagedFileOpMeta {
                dst,
                content,
                content_sha256,
                harness: *harness,
                reason,
            },
            repo_scopes,
            ledger,
            state_dir,
            home,
        ),
        PlanOp::WriteCodexManualSidecar { dst, .. } => {
            prepare_codex_sidecar(op, dst, repo_scopes, ledger, home)
        }
        PlanOp::RemoveManagedPath { dst, .. } => prepare_remove_managed_path(
            op,
            dst,
            ledger,
            planned_remove_keys,
            claimed_physical_removals,
            state_dir,
            home,
        ),
        PlanOp::TomlSetCompat { file, flag, .. } => {
            prepare_compat_set(op, file, flag, repo_scopes, ledger, home)
        }
        _ => prepare_mcp_op(op, repo_scopes, ledger, home),
    }
}

fn prepare_mcp_op(
    op: &PlanOp,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let (target, set_spec) = match op {
        PlanOp::TomlSetMcp {
            file,
            server_name,
            spec,
            ..
        } => (
            McpPrepareSpec::new(
                file,
                server_name,
                ConfigKeyFormat::Toml,
                JsoncMcpLayout::McpServers,
                false,
            ),
            Some(spec),
        ),
        PlanOp::TomlRemoveMcp {
            file, server_name, ..
        } => (
            McpPrepareSpec::new(
                file,
                server_name,
                ConfigKeyFormat::Toml,
                JsoncMcpLayout::McpServers,
                false,
            ),
            None,
        ),
        PlanOp::JsoncSetMcp {
            file,
            server_name,
            spec,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            (
                McpPrepareSpec::new(file, server_name, ConfigKeyFormat::Jsonc, layout, false),
                Some(spec),
            )
        }
        PlanOp::JsoncRemoveMcp {
            file,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            (
                McpPrepareSpec::new(file, server_name, ConfigKeyFormat::Jsonc, layout, false),
                None,
            )
        }
        PlanOp::JsonKeySliceSetMcp {
            file,
            server_name,
            spec,
            require_cas,
            ..
        } => (
            McpPrepareSpec::new(
                file,
                server_name,
                ConfigKeyFormat::JsonSlice,
                JsoncMcpLayout::McpServers,
                *require_cas,
            ),
            Some(spec),
        ),
        PlanOp::JsonKeySliceRemoveMcp {
            file,
            server_name,
            require_cas,
            ..
        } => (
            McpPrepareSpec::new(
                file,
                server_name,
                ConfigKeyFormat::JsonSlice,
                JsoncMcpLayout::McpServers,
                *require_cas,
            ),
            None,
        ),
        _ => {
            return Err(EditError::InvalidOperation {
                detail: "unexpected non-MCP operation in MCP prepare path".to_owned(),
            });
        }
    };
    match set_spec {
        Some(spec) => prepare_mcp_set(op, target, spec, repo_scopes, ledger, home),
        None => prepare_mcp_remove(op, target, ledger, home),
    }
}

fn prepare_ensure_symlink(
    op: &PlanOp,
    dst: &str,
    src: &str,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let dst_path = Path::new(dst);
    let src_path = Path::new(src);
    ensure_standard_write_target(dst_path, home)?;
    ensure_safe_source_path(src_path, home)?;

    let key = normalize_plan_path(dst);
    let next_scope = repo_scopes.get(&key).cloned();
    ensure_repo_scope_confined(dst_path, next_scope.as_deref(), home)?;
    let exact_owned = ledger.managed_paths.get(&key);
    let alias_owned = lookup_all_owned_aliases(ledger, dst_path, &key);
    if let Some(existing_owned) = exact_owned
        && existing_owned.repo_root != next_scope
    {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "managed path is owned by a different repository/host scope; refusing cross-scope takeover"
                .to_owned(),
        });
    }
    for (_, existing_owned) in &alias_owned {
        if existing_owned.repo_root != next_scope {
            return Err(EditError::Conflict {
                path: normalize_home_path(dst_path, home),
                reason: "managed path is owned by a different repository/host scope; refusing cross-scope takeover"
                    .to_owned(),
            });
        }
    }
    check_symlink_conflict(dst_path, src_path, &key, ledger, home)?;

    let pre_image = classify_symlink_pre_image(dst_path, &key, ledger, state_dir, home)?;
    if matches!(pre_image, PreImage::NoOp) {
        return Ok(TxOpRecord {
            op: op.clone(),
            state: OpExecState::Pending,
            pre_image: PreImage::NoOp,
            ledger_delta: LedgerDelta::NoOp,
            post_state: None,
        });
    }

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::SetPath {
            path: key.clone(),
            previous: exact_owned.cloned(),
            replaced_aliases: alias_owned,
            next: OwnedPath {
                kind: OwnedKind::Symlink,
                target: Some(normalize_plan_path(src)),
                sha256: None,
                repo_root: repo_scopes.get(&key).cloned(),
            },
        },
        post_state: None,
    })
}

fn classify_symlink_pre_image(
    dst_path: &Path,
    key: &str,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<PreImage, EditError> {
    match fs::symlink_metadata(dst_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(PreImage::Missing),
        Err(e) => Err(EditError::Io {
            path: normalize_home_path(dst_path, home),
            message: e.to_string(),
        }),
        Ok(meta) if meta.file_type().is_symlink() => {
            let old_raw = fs::read_link(dst_path).map_err(|e| EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            })?;
            let resolved_old = if old_raw.is_absolute() {
                old_raw
            } else {
                dst_path
                    .parent()
                    .map_or(old_raw.clone(), |p| p.join(&old_raw))
            };
            ensure_safe_source_path(&resolved_old, home)?;
            Ok(PreImage::Symlink {
                target: normalize_plan_path(&path_to_posix(&resolved_old)),
            })
        }
        Ok(_) => {
            let Some((_, owned)) = lookup_owned_path(ledger, dst_path, key) else {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "refused to overwrite unowned regular file with symlink".to_owned(),
                });
            };
            match (owned.kind, owned.target.as_deref(), owned.sha256.as_deref()) {
                (OwnedKind::SeedOnce, Some(seed_src), Some(sha)) => {
                    if seed_source_matches_sha256(Path::new(seed_src), sha, home) {
                        Ok(PreImage::SeedOnceSource {
                            src: normalize_plan_path(seed_src),
                            sha256: sha.to_owned(),
                        })
                    } else {
                        Ok(PreImage::NoOp)
                    }
                }
                (OwnedKind::ManagedFile, _, Some(sha)) => {
                    let existing = fs::read(dst_path).map_err(|e| EditError::Io {
                        path: normalize_home_path(dst_path, home),
                        message: e.to_string(),
                    })?;
                    if sha256_hex(&existing) != sha {
                        return Err(EditError::Conflict {
                            path: normalize_home_path(dst_path, home),
                            reason: "managed file was modified outside Instep".to_owned(),
                        });
                    }
                    store_managed_blob(state_dir, sha, &existing, home)?;
                    Ok(PreImage::ManagedFile {
                        sha256: sha.to_owned(),
                    })
                }
                _ => Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "existing managed file cannot be replaced without a restorable source"
                        .to_owned(),
                }),
            }
        }
    }
}

fn prepare_seed_once(
    op: &PlanOp,
    dst: &str,
    src: &str,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let dst_path = Path::new(dst);
    let src_path = Path::new(src);
    ensure_standard_write_target(dst_path, home)?;
    ensure_safe_source_path(src_path, home)?;

    if fs::symlink_metadata(dst_path).is_ok() {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "seed-once destination already exists".to_owned(),
        });
    }

    let bytes = read_source_bytes(src_path, home)?;
    let expected_sha = sha256_hex(&bytes);
    let key = normalize_plan_path(dst);
    let next_scope = repo_scopes.get(&key).cloned();
    ensure_repo_scope_confined(dst_path, next_scope.as_deref(), home)?;
    if let Some(existing_owned) = ledger.managed_paths.get(&key)
        && existing_owned.repo_root != next_scope
    {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "managed path is owned by a different repository/host scope; refusing cross-scope takeover"
                .to_owned(),
        });
    }

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image: PreImage::Missing,
        ledger_delta: LedgerDelta::SetPath {
            path: key.clone(),
            previous: ledger.managed_paths.get(&key).cloned(),
            replaced_aliases: Vec::new(),
            next: OwnedPath {
                kind: OwnedKind::SeedOnce,
                target: Some(normalize_plan_path(src)),
                sha256: Some(expected_sha),
                repo_root: repo_scopes.get(&key).cloned(),
            },
        },
        post_state: None,
    })
}

fn prepare_codex_sidecar(
    op: &PlanOp,
    dst: &str,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let dst_path = Path::new(dst);
    ensure_standard_write_target(dst_path, home)?;

    let key = normalize_plan_path(dst);
    let next_scope = repo_scopes.get(&key).cloned();
    ensure_repo_scope_confined(dst_path, next_scope.as_deref(), home)?;
    if let Some(existing_owned) = ledger.managed_paths.get(&key)
        && existing_owned.repo_root != next_scope
    {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "managed path is owned by a different repository/host scope; refusing cross-scope takeover"
                .to_owned(),
        });
    }
    let canonical_sha = sha256_hex(CODEX_MANUAL_SIDECAR_YAML.as_bytes());
    let pre_image = match fs::symlink_metadata(dst_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => PreImage::Missing,
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            });
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "destination exists as a symlink or directory".to_owned(),
                });
            }
            let Some(owned) = ledger.managed_paths.get(&key) else {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "unowned agents/openai.yaml already exists".to_owned(),
                });
            };
            let existing = fs::read(dst_path).map_err(|e| EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            })?;
            if owned.kind == OwnedKind::CodexSidecar
                && owned.sha256.as_deref() == Some(sha256_hex(&existing).as_str())
                && sha256_hex(&existing) == canonical_sha
            {
                PreImage::CodexSidecar
            } else {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "agents/openai.yaml was modified outside Instep".to_owned(),
                });
            }
        }
    };

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::SetPath {
            path: key.clone(),
            previous: ledger.managed_paths.get(&key).cloned(),
            replaced_aliases: Vec::new(),
            next: OwnedPath {
                kind: OwnedKind::CodexSidecar,
                target: None,
                sha256: Some(canonical_sha),
                repo_root: repo_scopes.get(&key).cloned(),
            },
        },
        post_state: None,
    })
}

struct ManagedFileOpMeta<'a> {
    dst: &'a str,
    content: &'a str,
    content_sha256: &'a str,
    harness: Option<instep_core::HarnessId>,
    reason: &'a str,
}

fn prepare_write_managed_file(
    meta_op: &ManagedFileOpMeta<'_>,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let dst = meta_op.dst;
    let dst_path = Path::new(dst);
    ensure_standard_write_target(dst_path, home)?;

    let key = normalize_plan_path(dst);
    let next_scope = repo_scopes.get(&key).cloned();
    ensure_repo_scope_confined(dst_path, next_scope.as_deref(), home)?;
    if let Some(existing_owned) = ledger.managed_paths.get(&key)
        && existing_owned.repo_root != next_scope
    {
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "managed path is owned by a different repository/host scope; refusing cross-scope takeover"
                .to_owned(),
        });
    }

    let next_sha = if !meta_op.content.is_empty() {
        let sha = sha256_hex(meta_op.content.as_bytes());
        store_managed_blob(state_dir, &sha, meta_op.content.as_bytes(), home)?;
        sha
    } else if !meta_op.content_sha256.is_empty()
        && managed_blob_matches(state_dir, meta_op.content_sha256)
    {
        meta_op.content_sha256.to_owned()
    } else {
        return Err(EditError::InvalidOperation {
            detail: format!("managed file op for {dst} has missing content and backup blob"),
        });
    };

    let pre_image = classify_write_managed_pre_image(dst_path, &key, ledger, state_dir, home)?;

    // Journal only the content SHA-256 digest in tx/*.json (never raw file contents).
    let redacted_op = PlanOp::WriteManagedFile {
        dst: dst.to_owned(),
        content: String::new(),
        content_sha256: next_sha.clone(),
        harness: meta_op.harness,
        reason: meta_op.reason.to_owned(),
    };

    Ok(TxOpRecord {
        op: redacted_op,
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::SetPath {
            path: key.clone(),
            previous: ledger.managed_paths.get(&key).cloned(),
            replaced_aliases: Vec::new(),
            next: OwnedPath {
                kind: OwnedKind::ManagedFile,
                target: None,
                sha256: Some(next_sha),
                repo_root: next_scope,
            },
        },
        post_state: None,
    })
}

fn classify_write_managed_pre_image(
    dst_path: &Path,
    key: &str,
    ledger: &OwnershipLedger,
    state_dir: &Path,
    home: &Path,
) -> Result<PreImage, EditError> {
    match fs::symlink_metadata(dst_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(PreImage::Missing),
        Err(e) => Err(EditError::Io {
            path: normalize_home_path(dst_path, home),
            message: e.to_string(),
        }),
        Ok(meta) if meta.file_type().is_symlink() => {
            let Some(owned) = ledger.managed_paths.get(key) else {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "unowned symlink exists at managed destination".to_owned(),
                });
            };
            if owned.kind != OwnedKind::Symlink
                || !symlink_matches_owned_target(dst_path, owned.target.as_deref())
            {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "symlink at managed destination was retargeted outside Instep"
                        .to_owned(),
                });
            }
            let target = owned.target.as_deref().ok_or_else(|| EditError::Conflict {
                path: normalize_home_path(dst_path, home),
                reason: "managed symlink has no recorded target".to_owned(),
            })?;
            ensure_safe_source_path(Path::new(target), home)?;
            Ok(PreImage::Symlink {
                target: normalize_plan_path(target),
            })
        }
        Ok(meta) => {
            if !meta.is_file() {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "destination exists as a directory".to_owned(),
                });
            }
            let Some(owned) = ledger.managed_paths.get(key) else {
                return Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "unowned file already exists at managed destination".to_owned(),
                });
            };
            let existing = fs::read(dst_path).map_err(|e| EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            })?;
            let existing_sha = sha256_hex(&existing);
            if owned.kind == OwnedKind::ManagedFile
                && owned.sha256.as_deref() == Some(existing_sha.as_str())
            {
                store_managed_blob(state_dir, &existing_sha, &existing, home)?;
                Ok(PreImage::ManagedFile {
                    sha256: existing_sha,
                })
            } else if owned.kind == OwnedKind::SeedOnce
                && owned.sha256.as_deref() == Some(existing_sha.as_str())
                && let Some(seed_src) = owned.target.as_deref()
                && seed_source_matches_sha256(Path::new(seed_src), &existing_sha, home)
            {
                Ok(PreImage::SeedOnceSource {
                    src: normalize_plan_path(seed_src),
                    sha256: existing_sha,
                })
            } else {
                Err(EditError::Conflict {
                    path: normalize_home_path(dst_path, home),
                    reason: "managed file was modified outside Instep".to_owned(),
                })
            }
        }
    }
}

fn prepare_remove_managed_path(
    op: &PlanOp,
    dst: &str,
    ledger: &OwnershipLedger,
    planned_remove_keys: &BTreeSet<String>,
    claimed_physical_removals: &mut BTreeSet<String>,
    state_dir: &Path,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let dst_path = Path::new(dst);
    ensure_standard_write_target(dst_path, home)?;

    let key = normalize_plan_path(dst);
    let Some(owned) = ledger.managed_paths.get(&key).cloned() else {
        return Err(EditError::UnownedPath {
            path: normalize_home_path(dst_path, home),
        });
    };
    let all_aliases = lookup_all_owned_aliases(ledger, dst_path, &key);
    let other_scope_survives = all_aliases.iter().any(|(alias_k, alias_owned)| {
        alias_owned.repo_root != owned.repo_root && !planned_remove_keys.contains(alias_k)
    });
    let extra_aliases: Vec<(String, OwnedPath)> = all_aliases
        .into_iter()
        .filter(|(_, alias_owned)| alias_owned.repo_root == owned.repo_root)
        .collect();

    let phys_dst = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(dst_path)));
    let already_claimed = claimed_physical_removals.contains(&phys_dst);
    let mut pre_image = if other_scope_survives || already_claimed {
        PreImage::NoOp
    } else {
        classify_remove_path_pre_image(dst_path, &owned, state_dir, home)?
    };
    if !other_scope_survives && !already_claimed && matches!(pre_image, PreImage::NoOp) {
        for (_, alias_owned) in &extra_aliases {
            let candidate = classify_remove_path_pre_image(dst_path, alias_owned, state_dir, home)?;
            if !matches!(candidate, PreImage::NoOp) {
                pre_image = candidate;
                break;
            }
        }
    }
    if !matches!(pre_image, PreImage::NoOp) {
        claimed_physical_removals.insert(phys_dst);
    }
    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::RemovePath {
            path: key,
            previous: owned,
            extra_aliases,
        },
        post_state: None,
    })
}

fn classify_remove_path_pre_image(
    dst_path: &Path,
    owned: &OwnedPath,
    state_dir: &Path,
    home: &Path,
) -> Result<PreImage, EditError> {
    let meta = match fs::symlink_metadata(dst_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PreImage::NoOp),
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            });
        }
    };

    match owned.kind {
        OwnedKind::Symlink => {
            if meta.file_type().is_symlink()
                && symlink_matches_owned_target(dst_path, owned.target.as_deref())
                && let Some(target) = owned.target.as_deref()
            {
                ensure_safe_source_path(Path::new(target), home)?;
                Ok(PreImage::Symlink {
                    target: normalize_plan_path(target),
                })
            } else {
                Ok(PreImage::NoOp)
            }
        }
        OwnedKind::CodexSidecar => {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let bytes = fs::read(dst_path).map_err(|e| EditError::Io {
                    path: normalize_home_path(dst_path, home),
                    message: e.to_string(),
                })?;
                let digest = sha256_hex(&bytes);
                let canonical = sha256_hex(CODEX_MANUAL_SIDECAR_YAML.as_bytes());
                if owned.sha256.as_deref() == Some(digest.as_str()) && digest == canonical {
                    return Ok(PreImage::CodexSidecar);
                }
            }
            Ok(PreImage::NoOp)
        }
        OwnedKind::SeedOnce => {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let bytes = fs::read(dst_path).map_err(|e| EditError::Io {
                    path: normalize_home_path(dst_path, home),
                    message: e.to_string(),
                })?;
                let digest = sha256_hex(&bytes);
                if owned.sha256.as_deref() == Some(digest.as_str())
                    && let Some(seed_src) = owned.target.as_deref()
                    && seed_source_matches_sha256(Path::new(seed_src), &digest, home)
                {
                    return Ok(PreImage::SeedOnceSource {
                        src: normalize_plan_path(seed_src),
                        sha256: digest,
                    });
                }
            }
            Ok(PreImage::NoOp)
        }
        OwnedKind::ManagedFile => {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let bytes = fs::read(dst_path).map_err(|e| EditError::Io {
                    path: normalize_home_path(dst_path, home),
                    message: e.to_string(),
                })?;
                let digest = sha256_hex(&bytes);
                if owned.sha256.as_deref() == Some(digest.as_str()) {
                    store_managed_blob(state_dir, &digest, &bytes, home)?;
                    return Ok(PreImage::ManagedFile { sha256: digest });
                }
            }
            Ok(PreImage::NoOp)
        }
    }
}

#[derive(Clone, Copy)]
struct McpPrepareSpec<'a> {
    file: &'a str,
    server_name: &'a str,
    format: ConfigKeyFormat,
    jsonc_layout: JsoncMcpLayout,
    require_cas: bool,
}

impl<'a> McpPrepareSpec<'a> {
    const fn new(
        file: &'a str,
        server_name: &'a str,
        format: ConfigKeyFormat,
        jsonc_layout: JsoncMcpLayout,
        require_cas: bool,
    ) -> Self {
        Self {
            file,
            server_name,
            format,
            jsonc_layout,
            require_cas,
        }
    }
}

fn inspect_mcp_path_by_format(
    spec: &McpPrepareSpec<'_>,
    path: &Path,
    home: &Path,
) -> Result<(bool, ExistingMcpEntry), EditError> {
    match spec.format {
        ConfigKeyFormat::JsonSlice => {
            match json_key_slice_inspect_mcp_from_path(path, spec.server_name, home)? {
                Some(entry) => Ok((true, entry)),
                None => Ok((false, ExistingMcpEntry::Absent)),
            }
        }
        ConfigKeyFormat::Toml => {
            let existing = read_optional_utf8(path, home)?;
            let entry = toml_inspect_mcp(existing.as_deref(), spec.server_name)
                .map_err(|err| annotate_parse_path(err, path, home))?;
            Ok((existing.is_some(), entry))
        }
        ConfigKeyFormat::Jsonc => {
            let existing = read_optional_utf8(path, home)?;
            let entry = jsonc_inspect_mcp(existing.as_deref(), spec.server_name, spec.jsonc_layout)
                .map_err(|err| annotate_parse_path(err, path, home))?;
            Ok((existing.is_some(), entry))
        }
    }
}

fn prepare_mcp_set(
    op: &PlanOp,
    target: McpPrepareSpec<'_>,
    transport: &McpSpecTransport,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let path = Path::new(target.file);
    ensure_json_slice_target(path, target.require_cas, home)?;
    validate_mcp_transport_env_refs(transport)?;

    let (file_existed, inspected) = inspect_mcp_path_by_format(&target, path, home)?;
    let norm_file = normalize_plan_path(target.file);
    let key = mcp_ledger_key(target.server_name);
    let scope_lookup_key = format!("{norm_file}#{key}");
    let is_owned = ledger
        .managed_keys
        .get(&norm_file)
        .is_some_and(|set| set.contains(&key));
    let recorded_digest = ledger
        .managed_key_digests
        .get(&norm_file)
        .and_then(|map| map.get(&key))
        .cloned();
    let recorded_scope = ledger
        .managed_key_scopes
        .get(&norm_file)
        .and_then(|map| map.get(&key))
        .cloned();
    let next_scope = repo_scopes.get(&scope_lookup_key).cloned();
    if is_owned && recorded_scope != next_scope {
        return Err(EditError::Conflict {
            path: normalize_home_path(path, home),
            reason: format!(
                "MCP server '{}' is owned by a different repository/host scope; refusing cross-scope takeover",
                target.server_name
            ),
        });
    }

    let pre_image = match inspected {
        ExistingMcpEntry::Absent => {
            let (v2_servers_wrapper, amp_mcp_key) = target.jsonc_layout.to_flags();
            PreImage::McpKeyAbsent {
                format: target.format,
                server_name: target.server_name.to_owned(),
                v2_servers_wrapper,
                amp_mcp_key,
                require_cas: target.require_cas,
                file_existed,
            }
        }
        ExistingMcpEntry::Managed(state) => {
            if !is_owned {
                return Err(EditError::Conflict {
                    path: normalize_home_path(path, home),
                    reason: format!(
                        "unowned MCP server '{}' already exists in config; refusing to overwrite user-managed entry",
                        target.server_name
                    ),
                });
            }
            let observed_digest = managed_mcp_state_digest(&state)?;
            if recorded_digest.as_deref() != Some(observed_digest.as_str()) {
                return Err(EditError::Conflict {
                    path: normalize_home_path(path, home),
                    reason: format!(
                        "MCP server '{}' was modified outside Instep; refusing to overwrite or journal",
                        target.server_name
                    ),
                });
            }
            PreImage::ManagedMcp {
                format: target.format,
                server_name: target.server_name.to_owned(),
                require_cas: target.require_cas,
                state,
            }
        }
        ExistingMcpEntry::UnmanagedOrSecret { reason } => {
            return Err(EditError::Conflict {
                path: normalize_home_path(path, home),
                reason: format!(
                    "MCP server '{}' contains custom fields or literal secrets ({reason}); refusing to overwrite or journal",
                    target.server_name
                ),
            });
        }
    };

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::AddKey {
            file: norm_file,
            key,
            was_present: is_owned,
            previous_digest: recorded_digest,
            next_digest: None,
            previous_scope: recorded_scope,
            next_scope,
        },
        post_state: None,
    })
}

fn prepare_mcp_remove(
    op: &PlanOp,
    target: McpPrepareSpec<'_>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let path = Path::new(target.file);
    ensure_json_slice_target(path, target.require_cas, home)?;

    let norm_file = normalize_plan_path(target.file);
    let key = mcp_ledger_key(target.server_name);
    let is_owned = ledger
        .managed_keys
        .get(&norm_file)
        .is_some_and(|set| set.contains(&key));
    if !is_owned {
        return Err(EditError::UnownedPath {
            path: format!("{}#{key}", normalize_home_path(path, home)),
        });
    }
    let recorded_digest = ledger
        .managed_key_digests
        .get(&norm_file)
        .and_then(|map| map.get(&key))
        .cloned();
    let recorded_scope = ledger
        .managed_key_scopes
        .get(&norm_file)
        .and_then(|map| map.get(&key))
        .cloned();

    let (_, inspected) = inspect_mcp_path_by_format(&target, path, home)?;
    let pre_image = match inspected {
        ExistingMcpEntry::Absent | ExistingMcpEntry::UnmanagedOrSecret { .. } => PreImage::NoOp,
        ExistingMcpEntry::Managed(state) => {
            let observed_digest = managed_mcp_state_digest(&state)?;
            if recorded_digest.as_deref() == Some(observed_digest.as_str()) {
                PreImage::ManagedMcp {
                    format: target.format,
                    server_name: target.server_name.to_owned(),
                    require_cas: target.require_cas,
                    state,
                }
            } else {
                PreImage::NoOp
            }
        }
    };

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image,
        ledger_delta: LedgerDelta::RemoveKey {
            file: norm_file,
            key,
            previous_digest: recorded_digest,
            previous_scope: recorded_scope,
        },
        post_state: None,
    })
}

fn prepare_compat_set(
    op: &PlanOp,
    file: &str,
    flag: &str,
    repo_scopes: &BTreeMap<String, String>,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<TxOpRecord, EditError> {
    let path = Path::new(file);
    ensure_standard_write_target(path, home)?;

    let existing = read_optional_utf8(path, home)?;
    let previous = toml_inspect_compat(existing.as_deref(), flag)
        .map_err(|err| annotate_parse_path(err, path, home))?;
    let norm_file = normalize_plan_path(file);
    let key = compat_ledger_key(flag);
    let scope_lookup_key = format!("{norm_file}#{key}");
    let is_owned = ledger
        .managed_keys
        .get(&norm_file)
        .is_some_and(|set| set.contains(&key));
    let recorded_scope = ledger
        .managed_key_scopes
        .get(&norm_file)
        .and_then(|map| map.get(&key))
        .cloned();
    let next_scope = repo_scopes.get(&scope_lookup_key).cloned();
    if is_owned && recorded_scope != next_scope {
        return Err(EditError::Conflict {
            path: normalize_home_path(path, home),
            reason: format!(
                "compat flag '{flag}' is owned by a different repository/host scope; refusing cross-scope takeover"
            ),
        });
    }

    if previous.is_some() && !is_owned {
        return Err(EditError::Conflict {
            path: normalize_home_path(path, home),
            reason: format!(
                "unowned compat flag '{flag}' already exists in config; refusing to overwrite user-managed entry"
            ),
        });
    }

    Ok(TxOpRecord {
        op: op.clone(),
        state: OpExecState::Pending,
        pre_image: PreImage::CompatBool {
            flag: flag.to_owned(),
            previous,
            file_existed: existing.is_some(),
        },
        ledger_delta: LedgerDelta::AddKey {
            file: norm_file,
            key,
            was_present: is_owned,
            previous_digest: None,
            next_digest: None,
            previous_scope: recorded_scope,
            next_scope,
        },
        post_state: None,
    })
}

fn ensure_standard_write_target(path: &Path, home: &Path) -> Result<(), EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)?;
    ensure_not_reserved_skill_dir(path, home)
}

fn ensure_json_slice_target(
    path: &Path,
    allow_mixed_state: bool,
    home: &Path,
) -> Result<(), EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    if !allow_mixed_state {
        ensure_not_mixed_state_non_slice(path, home)?;
    }
    ensure_not_reserved_skill_dir(path, home)
}

fn read_source_bytes(src_path: &Path, home: &Path) -> Result<Vec<u8>, EditError> {
    fs::read(src_path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            EditError::MissingSource {
                path: normalize_home_path(src_path, home),
            }
        } else {
            EditError::Io {
                path: normalize_home_path(src_path, home),
                message: e.to_string(),
            }
        }
    })
}

fn lookup_all_owned_aliases(
    ledger: &OwnershipLedger,
    dst_path: &Path,
    ledger_key: &str,
) -> Vec<(String, OwnedPath)> {
    let phys_dst = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(dst_path)));
    let mut aliases = Vec::new();
    for (k, owned) in &ledger.managed_paths {
        if k == ledger_key {
            continue;
        }
        let phys_k =
            normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(Path::new(k))));
        if phys_k == phys_dst {
            aliases.push((k.clone(), owned.clone()));
        }
    }
    aliases
}

fn lookup_owned_path<'a>(
    ledger: &'a OwnershipLedger,
    dst_path: &Path,
    ledger_key: &str,
) -> Option<(&'a str, &'a OwnedPath)> {
    if let Some((k, owned)) = ledger.managed_paths.get_key_value(ledger_key) {
        return Some((k.as_str(), owned));
    }
    let phys_dst = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(dst_path)));
    for (k, owned) in &ledger.managed_paths {
        let phys_k =
            normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(Path::new(k))));
        if phys_k == phys_dst {
            return Some((k.as_str(), owned));
        }
    }
    None
}

fn check_symlink_conflict(
    dst_path: &Path,
    src_path: &Path,
    ledger_key: &str,
    ledger: &OwnershipLedger,
    home: &Path,
) -> Result<(), EditError> {
    let meta = match fs::symlink_metadata(dst_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(dst_path, home),
                message: e.to_string(),
            });
        }
    };

    if meta.file_type().is_symlink() {
        if symlink_already_matches(dst_path, src_path) {
            return Ok(());
        }
        let is_broken = fs::metadata(dst_path).is_err();
        let exact_matches = ledger.managed_paths.get(ledger_key).is_some_and(|owned| {
            owned.kind == OwnedKind::Symlink
                && symlink_matches_owned_target(dst_path, owned.target.as_deref())
        });
        let alias_matches = !exact_matches
            && lookup_all_owned_aliases(ledger, dst_path, ledger_key)
                .iter()
                .any(|(_, owned)| {
                    owned.kind == OwnedKind::Symlink
                        && symlink_matches_owned_target(dst_path, owned.target.as_deref())
                });
        if is_broken || exact_matches || alias_matches {
            return Ok(());
        }
        return Err(EditError::Conflict {
            path: normalize_home_path(dst_path, home),
            reason: "unowned or user-retargeted symlink already points to a different target"
                .to_owned(),
        });
    }

    if meta.is_file()
        && let Ok(bytes) = fs::read(dst_path)
    {
        let digest = sha256_hex(&bytes);
        let matches_owned_file = |owned: &OwnedPath| {
            owned.sha256.as_deref() == Some(digest.as_str())
                && ((owned.kind == OwnedKind::SeedOnce && owned.target.is_some())
                    || owned.kind == OwnedKind::ManagedFile)
        };
        if ledger
            .managed_paths
            .get(ledger_key)
            .is_some_and(matches_owned_file)
            || lookup_all_owned_aliases(ledger, dst_path, ledger_key)
                .iter()
                .any(|(_, owned)| matches_owned_file(owned))
        {
            return Ok(());
        }
    }

    Err(EditError::Conflict {
        path: normalize_home_path(dst_path, home),
        reason: "refused to overwrite unowned regular file or directory with symlink".to_owned(),
    })
}

fn canonicalize_parent_keep_leaf(path: &Path) -> PathBuf {
    let Some(leaf) = path.file_name() else {
        return fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    };
    let Some(parent) = path.parent() else {
        return path.to_path_buf();
    };
    match fs::canonicalize(parent) {
        Ok(canon_parent) => canon_parent.join(leaf),
        Err(_) => path.to_path_buf(),
    }
}

fn symlink_matches_owned_target(dst: &Path, owned_target: Option<&str>) -> bool {
    let Some(expected) = owned_target else {
        return false;
    };
    let Ok(raw_target) = fs::read_link(dst) else {
        return false;
    };
    let resolved_raw = if raw_target.is_absolute() {
        raw_target
    } else {
        let base = dst
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .or_else(|| dst.parent().map(Path::to_path_buf));
        base.map_or(raw_target.clone(), |p| p.join(&raw_target))
    };
    let norm_raw = normalize_plan_path(&path_to_posix(&resolved_raw));
    let norm_exp = normalize_plan_path(expected);
    if norm_raw == norm_exp {
        return true;
    }
    let one_hop_raw = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
        Path::new(&norm_raw),
    )));
    let one_hop_exp = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
        Path::new(&norm_exp),
    )));
    one_hop_raw == one_hop_exp
}

/// Returns `true` when `dst` is already a symlink whose direct target equals `expected_src`.
pub(crate) fn symlink_already_matches(dst: &Path, expected_src: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dst) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    symlink_matches_owned_target(dst, Some(&path_to_posix(expected_src)))
}

/// Returns `true` when `dst` is already converged to `expected_src` for the current plan:
/// - Always `true` on a direct one-hop target match.
/// - For chained symlinks (e.g. `~/.claude/CLAUDE.md -> ~/.codex/AGENTS.md -> ~/dot/AGENTS.md`),
///   returns `true` only if `dst` transitively resolves to `expected_src` AND no intermediate
///   hop in the chain is being removed or retargeted by another op in `all_ops`.
pub(crate) fn symlink_converged_for_plan(
    dst: &Path,
    expected_src: &Path,
    all_ops: &[PlanOp],
) -> bool {
    if fs::metadata(dst).is_err() {
        return false;
    }
    if symlink_already_matches(dst, expected_src) {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(dst) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let (Ok(canon_dst), Ok(canon_exp)) = (fs::canonicalize(dst), fs::canonicalize(expected_src))
    else {
        return false;
    };
    if canon_dst != canon_exp {
        return false;
    }

    let self_norm = normalize_plan_path(&path_to_posix(dst));
    let self_one_hop = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(dst)));

    let mut changing_paths: BTreeSet<String> = BTreeSet::new();
    for op in all_ops {
        let p = match op {
            PlanOp::RemoveManagedPath { dst: p, .. }
            | PlanOp::EnsureSymlink { dst: p, .. }
            | PlanOp::SeedOnceFile { dst: p, .. }
            | PlanOp::WriteManagedFile { dst: p, .. }
            | PlanOp::WriteCodexManualSidecar { dst: p, .. } => p.as_str(),
            _ => continue,
        };
        let norm_p = normalize_plan_path(p);
        let one_hop_p =
            normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(Path::new(p))));
        if norm_p == self_norm || one_hop_p == self_one_hop {
            continue;
        }
        changing_paths.insert(norm_p);
        changing_paths.insert(one_hop_p);
    }

    // Walk every intermediate hop of the symlink chain; if any hop is being removed or
    // retargeted in this plan, we must NOT treat `dst` as converged.
    let mut current = dst.to_path_buf();
    for _ in 0..16 {
        let Ok(raw_target) = fs::read_link(&current) else {
            break;
        };
        let next = if raw_target.is_absolute() {
            raw_target
        } else {
            let base = current
                .parent()
                .and_then(|p| fs::canonicalize(p).ok())
                .or_else(|| current.parent().map(Path::to_path_buf));
            base.map_or(raw_target.clone(), |p| p.join(&raw_target))
        };
        let norm_next = normalize_plan_path(&path_to_posix(&next));
        let one_hop_next = normalize_plan_path(&path_to_posix(&canonicalize_parent_keep_leaf(
            Path::new(&norm_next),
        )));
        if changing_paths.contains(&norm_next) || changing_paths.contains(&one_hop_next) {
            return false;
        }
        current = PathBuf::from(norm_next);
    }
    true
}

// ---------------------------------------------------------------------------
// Rollback ordering, post-state verification, and secret-free restoration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollbackAction {
    Skip,
    LedgerOnly,
    RevertDiskAndLedger,
}

fn ensure_not_superseded(state_dir: &Path, target: &TxJournal) -> Result<(), EditError> {
    let journals = list_tx_journals(state_dir)?;
    let newer = journals
        .into_iter()
        .filter(|other| other.txid != target.txid && other.status != TxStatus::RolledBack)
        .filter(|other| {
            if other.sequence == target.sequence {
                (&other.created_at, &other.txid) > (&target.created_at, &target.txid)
            } else {
                other.sequence > target.sequence
            }
        })
        .max_by(|a, b| {
            (a.sequence, &a.created_at, &a.txid).cmp(&(b.sequence, &b.created_at, &b.txid))
        });

    if let Some(newer_tx) = newer {
        return Err(EditError::SupersededTransaction {
            txid: target.txid.clone(),
            newer_txid: newer_tx.txid,
        });
    }
    Ok(())
}

fn rollback_slot_key(op: &PlanOp) -> (String, String) {
    let target = normalize_plan_path(op.target_path());
    let sub = match op {
        PlanOp::TomlSetMcp { server_name, .. }
        | PlanOp::TomlRemoveMcp { server_name, .. }
        | PlanOp::JsoncSetMcp { server_name, .. }
        | PlanOp::JsoncRemoveMcp { server_name, .. }
        | PlanOp::JsonKeySliceSetMcp { server_name, .. }
        | PlanOp::JsonKeySliceRemoveMcp { server_name, .. } => mcp_ledger_key(server_name),
        PlanOp::TomlSetCompat { flag, .. } => compat_ledger_key(flag),
        PlanOp::EnsureSymlink { .. }
        | PlanOp::SeedOnceFile { .. }
        | PlanOp::WriteManagedFile { .. }
        | PlanOp::WriteCodexManualSidecar { .. }
        | PlanOp::RemoveManagedPath { .. } => String::new(),
    };
    (target, sub)
}

fn plan_rollback_actions(
    entries: &[TxOpRecord],
    home: &Path,
) -> Result<Vec<(usize, RollbackAction)>, EditError> {
    let mut actions = vec![RollbackAction::Skip; entries.len()];
    let mut checked_slots = BTreeSet::new();

    for (idx, entry) in entries.iter().enumerate().rev() {
        let slot_key = rollback_slot_key(&entry.op);
        let is_latest_for_slot = checked_slots.insert(slot_key);
        let action = match entry.state {
            OpExecState::Pending => RollbackAction::Skip,
            OpExecState::Completed => {
                let ps = entry
                    .post_state
                    .as_ref()
                    .ok_or_else(|| EditError::InvalidDocument {
                        format: "WAL",
                        path: normalize_home_path(Path::new(entry.op.target_path()), home),
                        detail: "completed WAL entry is missing post_state".to_owned(),
                    })?;
                if is_latest_for_slot {
                    verify_post_state(Path::new(entry.op.target_path()), ps, home)?;
                }
                if matches!(ps, PostState::NoOp) {
                    RollbackAction::LedgerOnly
                } else {
                    RollbackAction::RevertDiskAndLedger
                }
            }
            OpExecState::Started => classify_started_op_rollback(entry, home)?,
        };
        if let Some(slot) = actions.get_mut(idx) {
            *slot = action;
        }
    }

    Ok(actions.into_iter().enumerate().collect())
}

fn classify_started_op_rollback(
    entry: &TxOpRecord,
    home: &Path,
) -> Result<RollbackAction, EditError> {
    let target_path = Path::new(entry.op.target_path());
    if let Some(expected_ps) = expected_post_state_for_started(entry)
        && verify_post_state(target_path, &expected_ps, home).is_ok()
    {
        return if matches!(expected_ps, PostState::NoOp) {
            Ok(RollbackAction::LedgerOnly)
        } else {
            Ok(RollbackAction::RevertDiskAndLedger)
        };
    }
    if disk_matches_pre_image(target_path, &entry.pre_image, home)? {
        return Ok(RollbackAction::LedgerOnly);
    }
    Err(EditError::PostApplyModified {
        path: normalize_home_path(target_path, home),
        detail: "in-flight operation target matches neither its pre-image nor expected post-state"
            .to_owned(),
    })
}

fn expected_post_state_for_started(entry: &TxOpRecord) -> Option<PostState> {
    match &entry.op {
        PlanOp::EnsureSymlink { src, .. } => Some(if matches!(entry.pre_image, PreImage::NoOp) {
            PostState::NoOp
        } else {
            PostState::Symlink {
                target: normalize_plan_path(src),
            }
        }),
        PlanOp::SeedOnceFile { .. }
        | PlanOp::WriteManagedFile { .. }
        | PlanOp::WriteCodexManualSidecar { .. } => expected_sha256_from_delta(&entry.ledger_delta)
            .map(|sha| PostState::FileHash {
                sha256: sha.to_owned(),
            }),
        PlanOp::RemoveManagedPath { .. } => Some(if matches!(entry.pre_image, PreImage::NoOp) {
            PostState::NoOp
        } else {
            PostState::Missing
        }),
        PlanOp::TomlSetCompat { flag, enabled, .. } => Some(PostState::CompatBool {
            flag: flag.clone(),
            enabled: *enabled,
        }),
        PlanOp::TomlRemoveMcp { server_name, .. } => Some(expected_removed_mcp_post(
            &entry.pre_image,
            ConfigKeyFormat::Toml,
            server_name,
            JsoncMcpLayout::McpServers,
        )),
        PlanOp::JsoncRemoveMcp {
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => JsoncMcpLayout::from_flags(*v2_servers_wrapper, *amp_mcp_key).map(|layout| {
            expected_removed_mcp_post(
                &entry.pre_image,
                ConfigKeyFormat::Jsonc,
                server_name,
                layout,
            )
        }),
        PlanOp::JsonKeySliceRemoveMcp { server_name, .. } => Some(expected_removed_mcp_post(
            &entry.pre_image,
            ConfigKeyFormat::JsonSlice,
            server_name,
            JsoncMcpLayout::McpServers,
        )),
        _ => expected_set_mcp_post_state(&entry.op),
    }
}

fn expected_removed_mcp_post(
    pre_image: &PreImage,
    format: ConfigKeyFormat,
    server_name: &str,
    jsonc_layout: JsoncMcpLayout,
) -> PostState {
    if matches!(pre_image, PreImage::NoOp) {
        PostState::NoOp
    } else {
        let (v2_servers_wrapper, amp_mcp_key) = jsonc_layout.to_flags();
        PostState::McpKeyAbsent {
            format,
            server_name: server_name.to_owned(),
            v2_servers_wrapper,
            amp_mcp_key,
        }
    }
}

fn expected_set_mcp_post_state(op: &PlanOp) -> Option<PostState> {
    match op {
        PlanOp::TomlSetMcp {
            server_name,
            spec,
            enabled,
            ..
        } => {
            let rendered = toml_set_mcp(None, server_name, spec, *enabled).ok()??;
            let ExistingMcpEntry::Managed(state) =
                toml_inspect_mcp(Some(&rendered), server_name).ok()?
            else {
                return None;
            };
            Some(PostState::ManagedMcp {
                format: ConfigKeyFormat::Toml,
                server_name: server_name.clone(),
                state,
            })
        }
        PlanOp::JsoncSetMcp {
            server_name,
            spec,
            enabled,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let layout = JsoncMcpLayout::from_flags(*v2_servers_wrapper, *amp_mcp_key)?;
            let rendered = jsonc_set_mcp(None, server_name, spec, *enabled, layout).ok()??;
            let ExistingMcpEntry::Managed(state) =
                jsonc_inspect_mcp(Some(&rendered), server_name, layout).ok()?
            else {
                return None;
            };
            Some(PostState::ManagedMcp {
                format: ConfigKeyFormat::Jsonc,
                server_name: server_name.clone(),
                state,
            })
        }
        PlanOp::JsonKeySliceSetMcp {
            server_name,
            spec,
            exposure,
            enabled,
            use_server_url,
            ..
        } => {
            let rendered = json_key_slice_set_mcp(
                None,
                server_name,
                spec,
                *exposure,
                *enabled,
                *use_server_url,
            )
            .ok()??;
            let ExistingMcpEntry::Managed(state) =
                json_key_slice_inspect_mcp(Some(&rendered), server_name).ok()?
            else {
                return None;
            };
            Some(PostState::ManagedMcp {
                format: ConfigKeyFormat::JsonSlice,
                server_name: server_name.clone(),
                state,
            })
        }
        _ => None,
    }
}

fn verify_post_state(path: &Path, post_state: &PostState, home: &Path) -> Result<(), EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    ensure_not_reserved_skill_dir(path, home)?;
    let norm = normalize_home_path(path, home);

    match post_state {
        PostState::NoOp => Ok(()),
        PostState::Missing | PostState::Symlink { .. } | PostState::FileHash { .. } => {
            verify_path_post_state(path, post_state, &norm)
        }
        PostState::ManagedMcp { .. }
        | PostState::McpKeyAbsent { .. }
        | PostState::CompatBool { .. } => verify_config_post_state(path, post_state, home, &norm),
    }
}

fn verify_path_post_state(
    path: &Path,
    post_state: &PostState,
    norm: &str,
) -> Result<(), EditError> {
    match post_state {
        PostState::Missing => match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(EditError::PostApplyModified {
                path: norm.to_owned(),
                detail: "path was recreated after transaction removed it".to_owned(),
            }),
            Err(e) => Err(EditError::Io {
                path: norm.to_owned(),
                message: e.to_string(),
            }),
        },
        PostState::Symlink { target } => {
            let meta = fs::symlink_metadata(path).map_err(|_| EditError::PostApplyModified {
                path: norm.to_owned(),
                detail: "managed symlink no longer exists".to_owned(),
            })?;
            if !meta.file_type().is_symlink() || !symlink_matches_owned_target(path, Some(target)) {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: "managed symlink was replaced or retargeted after apply".to_owned(),
                });
            }
            Ok(())
        }
        PostState::FileHash { sha256 } => {
            let meta = fs::symlink_metadata(path).map_err(|_| EditError::PostApplyModified {
                path: norm.to_owned(),
                detail: "managed file no longer exists".to_owned(),
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: "managed file was replaced with a symlink or directory".to_owned(),
                });
            }
            let bytes = fs::read(path).map_err(|e| EditError::Io {
                path: norm.to_owned(),
                message: e.to_string(),
            })?;
            if sha256_hex(&bytes) != *sha256 {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: "file contents were modified after apply".to_owned(),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_config_post_state(
    path: &Path,
    post_state: &PostState,
    home: &Path,
    norm: &str,
) -> Result<(), EditError> {
    match post_state {
        PostState::ManagedMcp {
            format,
            server_name,
            state,
        } => {
            let spec = McpPrepareSpec {
                file: &path_to_posix(path),
                server_name,
                format: *format,
                jsonc_layout: state.jsonc_layout()?,
                require_cas: false,
            };
            let (_, current) = inspect_mcp_path_by_format(&spec, path, home)?;
            if current != ExistingMcpEntry::Managed(state.clone()) {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: format!("MCP server '{server_name}' was modified after apply"),
                });
            }
            Ok(())
        }
        PostState::McpKeyAbsent {
            format,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
        } => {
            let spec = McpPrepareSpec {
                file: &path_to_posix(path),
                server_name,
                format: *format,
                jsonc_layout: resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?,
                require_cas: false,
            };
            let (_, current) = inspect_mcp_path_by_format(&spec, path, home)?;
            if current != ExistingMcpEntry::Absent {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: format!("MCP server '{server_name}' was recreated after removal"),
                });
            }
            Ok(())
        }
        PostState::CompatBool { flag, enabled } => {
            let existing = read_optional_utf8(path, home)?;
            let current = toml_inspect_compat(existing.as_deref(), flag)
                .map_err(|err| annotate_parse_path(err, path, home))?;
            if current != Some(*enabled) {
                return Err(EditError::PostApplyModified {
                    path: norm.to_owned(),
                    detail: format!("compat flag '{flag}' was modified after apply"),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn disk_matches_pre_image(
    path: &Path,
    pre_image: &PreImage,
    home: &Path,
) -> Result<bool, EditError> {
    match pre_image {
        PreImage::NoOp => Ok(true),
        PreImage::Missing => Ok(matches!(
            fs::symlink_metadata(path),
            Err(e) if e.kind() == ErrorKind::NotFound
        )),
        PreImage::Symlink { target } => Ok(symlink_matches_owned_target(path, Some(target))),
        PreImage::CodexSidecar => {
            let canonical = sha256_hex(CODEX_MANUAL_SIDECAR_YAML.as_bytes());
            Ok(file_matches_sha256(path, &canonical))
        }
        PreImage::SeedOnceSource { sha256, .. } | PreImage::ManagedFile { sha256 } => {
            Ok(file_matches_sha256(path, sha256))
        }
        PreImage::McpKeyAbsent {
            format,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let spec = McpPrepareSpec {
                file: &path_to_posix(path),
                server_name,
                format: *format,
                jsonc_layout: resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?,
                require_cas: false,
            };
            let (_, current) = inspect_mcp_path_by_format(&spec, path, home)?;
            Ok(current == ExistingMcpEntry::Absent)
        }
        PreImage::ManagedMcp {
            format,
            server_name,
            state,
            ..
        } => {
            let spec = McpPrepareSpec {
                file: &path_to_posix(path),
                server_name,
                format: *format,
                jsonc_layout: state.jsonc_layout()?,
                require_cas: false,
            };
            let (_, current) = inspect_mcp_path_by_format(&spec, path, home)?;
            Ok(current == ExistingMcpEntry::Managed(state.clone()))
        }
        PreImage::CompatBool { flag, previous, .. } => {
            let existing = read_optional_utf8(path, home)?;
            Ok(toml_inspect_compat(existing.as_deref(), flag)
                .map_err(|err| annotate_parse_path(err, path, home))?
                == *previous)
        }
    }
}

fn file_matches_sha256(path: &Path, expected: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    fs::read(path).is_ok_and(|bytes| sha256_hex(&bytes) == expected)
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn managed_blob_path(state_dir: &Path, sha256: &str) -> Option<PathBuf> {
    is_valid_sha256_hex(sha256).then(|| state_dir.join("blobs").join(sha256))
}

fn store_managed_blob(
    state_dir: &Path,
    sha256: &str,
    bytes: &[u8],
    home: &Path,
) -> Result<(), EditError> {
    let Some(path) = managed_blob_path(state_dir, sha256) else {
        return Err(EditError::InvalidOperation {
            detail: format!("invalid managed blob digest '{sha256}'"),
        });
    };
    if managed_blob_matches(state_dir, sha256) {
        return Ok(());
    }
    atomic_write_bytes(&path, bytes, home, true)
}

fn managed_blob_matches(state_dir: &Path, sha256: &str) -> bool {
    let Some(path) = managed_blob_path(state_dir, sha256) else {
        return false;
    };
    file_matches_sha256(&path, sha256)
}

fn read_managed_blob(state_dir: &Path, sha256: &str, home: &Path) -> Result<Vec<u8>, EditError> {
    let Some(path) = managed_blob_path(state_dir, sha256) else {
        return Err(EditError::InvalidOperation {
            detail: format!("invalid managed blob digest '{sha256}'"),
        });
    };
    let meta = fs::symlink_metadata(&path).map_err(|_| EditError::PostApplyModified {
        path: normalize_home_path(&path, home),
        detail: "managed file backup blob is no longer readable for rollback".to_owned(),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(EditError::PostApplyModified {
            path: normalize_home_path(&path, home),
            detail: "managed file backup blob is not a regular file".to_owned(),
        });
    }
    let bytes = fs::read(&path).map_err(|_| EditError::PostApplyModified {
        path: normalize_home_path(&path, home),
        detail: "managed file backup blob could not be read for rollback".to_owned(),
    })?;
    if sha256_hex(&bytes) != sha256 {
        return Err(EditError::PostApplyModified {
            path: normalize_home_path(&path, home),
            detail: "managed file backup blob digest mismatch".to_owned(),
        });
    }
    Ok(bytes)
}

fn restore_pre_image(entry: &TxOpRecord, state_dir: &Path, home: &Path) -> Result<(), EditError> {
    let path = Path::new(entry.op.target_path());
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    ensure_not_reserved_skill_dir(path, home)?;

    match &entry.pre_image {
        PreImage::NoOp => Ok(()),
        PreImage::Missing => restore_missing(path, home),
        PreImage::Symlink { target } => {
            ensure_not_mixed_state_non_slice(path, home)?;
            ensure_safe_source_path(Path::new(target), home)?;
            atomic_replace_symlink(path, Path::new(target), home)
        }
        PreImage::CodexSidecar => {
            ensure_not_mixed_state_non_slice(path, home)?;
            atomic_write_bytes(path, CODEX_MANUAL_SIDECAR_YAML.as_bytes(), home, false)
        }
        PreImage::SeedOnceSource { src, sha256 } => {
            ensure_not_mixed_state_non_slice(path, home)?;
            let src_path = Path::new(src);
            ensure_safe_source_path(src_path, home)?;
            let bytes = fs::read(src_path).map_err(|_| EditError::PostApplyModified {
                path: normalize_home_path(src_path, home),
                detail: "seed-once source file is no longer readable for rollback".to_owned(),
            })?;
            if sha256_hex(&bytes) != *sha256 {
                return Err(EditError::PostApplyModified {
                    path: normalize_home_path(src_path, home),
                    detail: "seed-once source file changed since transaction was applied"
                        .to_owned(),
                });
            }
            atomic_write_bytes(path, &bytes, home, false)
        }
        PreImage::ManagedFile { sha256 } => {
            ensure_not_mixed_state_non_slice(path, home)?;
            let bytes = read_managed_blob(state_dir, sha256, home)?;
            atomic_write_bytes(path, &bytes, home, false)
        }
        PreImage::McpKeyAbsent {
            format,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            require_cas,
            file_existed,
        } => {
            let jsonc_layout = resolve_jsonc_layout(*v2_servers_wrapper, *amp_mcp_key)?;
            restore_mcp_key_absent(
                path,
                *format,
                server_name,
                jsonc_layout,
                *require_cas,
                *file_existed,
                home,
            )
        }
        PreImage::ManagedMcp {
            format,
            server_name,
            require_cas,
            state,
        } => restore_managed_mcp(path, *format, server_name, *require_cas, state, home),
        PreImage::CompatBool {
            flag,
            previous,
            file_existed,
        } => restore_compat_bool(path, flag, *previous, *file_existed, home),
    }
}

fn restore_missing(path: &Path, home: &Path) -> Result<(), EditError> {
    ensure_not_mixed_state_non_slice(path, home)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => fs::remove_file(path)
            .map_err(|e| EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(EditError::Io {
            path: normalize_home_path(path, home),
            message: e.to_string(),
        }),
    }
}

fn restore_mcp_key_absent(
    path: &Path,
    format: ConfigKeyFormat,
    server_name: &str,
    jsonc_layout: JsoncMcpLayout,
    require_cas: bool,
    file_existed: bool,
    home: &Path,
) -> Result<(), EditError> {
    ensure_json_slice_target(path, require_cas, home)?;
    match format {
        ConfigKeyFormat::Toml => {
            let existing = read_optional_utf8(path, home)?;
            if let Some(updated) = toml_remove_mcp(existing.as_deref(), server_name)
                .map_err(|err| annotate_parse_path(err, path, home))?
            {
                if !file_existed && toml_doc_is_empty(&updated) {
                    remove_file_if_present(path, home)?;
                } else {
                    atomic_write_bytes(path, updated.as_bytes(), home, false)?;
                }
            }
        }
        ConfigKeyFormat::Jsonc => {
            let existing = read_optional_utf8(path, home)?;
            if let Some(updated) = jsonc_remove_mcp(existing.as_deref(), server_name, jsonc_layout)
                .map_err(|err| annotate_parse_path(err, path, home))?
            {
                if !file_existed && jsonc_doc_is_effectively_empty(&updated, jsonc_layout) {
                    remove_file_if_present(path, home)?;
                } else {
                    atomic_write_bytes(path, updated.as_bytes(), home, false)?;
                }
            }
        }
        ConfigKeyFormat::JsonSlice => {
            restore_json_slice_remove(path, server_name, require_cas, file_existed, home)?;
        }
    }
    Ok(())
}

fn restore_json_slice_remove(
    path: &Path,
    server_name: &str,
    require_cas: bool,
    file_existed: bool,
    home: &Path,
) -> Result<(), EditError> {
    if require_cas {
        let Some(mut locked) = LockedCasFile::open_and_lock(path, home)? else {
            return Ok(());
        };
        let existing = locked.read_utf8_for_slice_edit(path, home)?;
        if let Some(updated) = json_key_slice_remove_mcp(Some(&existing), server_name)
            .map_err(|err| annotate_parse_path(err, path, home))?
        {
            if !file_existed && json_doc_is_effectively_empty(&updated) {
                locked.verify_unchanged(path, home)?;
                remove_file_if_present(path, home)?;
            } else {
                atomic_write_with_locked_cas(
                    path,
                    updated.as_bytes(),
                    home,
                    Some(&mut locked),
                    &ApplyHooks::default(),
                )?;
            }
        }
        return Ok(());
    }
    let existing = read_optional_utf8(path, home)?;
    if let Some(updated) = json_key_slice_remove_mcp(existing.as_deref(), server_name)
        .map_err(|err| annotate_parse_path(err, path, home))?
    {
        if !file_existed && json_doc_is_effectively_empty(&updated) {
            remove_file_if_present(path, home)?;
        } else {
            atomic_write_bytes(path, updated.as_bytes(), home, false)?;
        }
    }
    Ok(())
}

fn restore_managed_mcp(
    path: &Path,
    format: ConfigKeyFormat,
    server_name: &str,
    require_cas: bool,
    state: &ManagedMcpState,
    home: &Path,
) -> Result<(), EditError> {
    ensure_json_slice_target(path, require_cas, home)?;
    match format {
        ConfigKeyFormat::Toml => {
            let existing = read_optional_utf8(path, home)?;
            if let Some(updated) = toml_restore_managed_mcp(existing.as_deref(), server_name, state)
                .map_err(|err| annotate_parse_path(err, path, home))?
            {
                atomic_write_bytes(path, updated.as_bytes(), home, false)?;
            }
        }
        ConfigKeyFormat::Jsonc => {
            let existing = read_optional_utf8(path, home)?;
            if let Some(updated) =
                jsonc_restore_managed_mcp(existing.as_deref(), server_name, state)
                    .map_err(|err| annotate_parse_path(err, path, home))?
            {
                atomic_write_bytes(path, updated.as_bytes(), home, false)?;
            }
        }
        ConfigKeyFormat::JsonSlice => {
            let hooks = ApplyHooks::default();
            let ctx = JsonSliceContext {
                file: &path_to_posix(path),
                server_name,
                require_cas,
                home,
                hooks: &hooks,
            };
            let _ = write_json_slice(&ctx, |existing| {
                json_key_slice_restore_managed_mcp(existing, server_name, state)
            })?;
        }
    }
    Ok(())
}

fn restore_compat_bool(
    path: &Path,
    flag: &str,
    previous: Option<bool>,
    file_existed: bool,
    home: &Path,
) -> Result<(), EditError> {
    ensure_standard_write_target(path, home)?;
    let existing = read_optional_utf8(path, home)?;
    match previous {
        Some(prev_val) => {
            if let Some(updated) = toml_set_compat(existing.as_deref(), flag, prev_val)
                .map_err(|err| annotate_parse_path(err, path, home))?
            {
                atomic_write_bytes(path, updated.as_bytes(), home, false)?;
            }
        }
        None => {
            if let Some(updated) = toml_remove_compat(existing.as_deref(), flag)
                .map_err(|err| annotate_parse_path(err, path, home))?
            {
                if !file_existed && toml_doc_is_empty(&updated) {
                    remove_file_if_present(path, home)?;
                } else {
                    atomic_write_bytes(path, updated.as_bytes(), home, false)?;
                }
            }
        }
    }
    Ok(())
}

fn remove_file_if_present(path: &Path, home: &Path) -> Result<(), EditError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(EditError::Io {
            path: normalize_home_path(path, home),
            message: e.to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Ledger deltas and journal persistence
// ---------------------------------------------------------------------------

fn managed_mcp_state_digest(state: &ManagedMcpState) -> Result<String, EditError> {
    let bytes = serde_json::to_vec(state).map_err(|err| EditError::InvalidDocument {
        format: "JSON",
        path: "<managed-mcp-state>".to_owned(),
        detail: err.to_string(),
    })?;
    Ok(sha256_hex(&bytes))
}

fn seed_source_matches_sha256(seed_src: &Path, expected_sha: &str, home: &Path) -> bool {
    if ensure_safe_source_path(seed_src, home).is_err() {
        return false;
    }
    let Ok(meta) = fs::metadata(seed_src) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    fs::read(seed_src).is_ok_and(|src_bytes| sha256_hex(&src_bytes) == expected_sha)
}

fn apply_ledger_delta(ledger: &mut OwnershipLedger, delta: &LedgerDelta) {
    match delta {
        LedgerDelta::NoOp => {}
        LedgerDelta::SetPath {
            path,
            replaced_aliases,
            next,
            ..
        } => {
            for (old_path, _) in replaced_aliases {
                ledger.managed_paths.remove(old_path);
            }
            ledger.managed_paths.insert(path.clone(), next.clone());
        }
        LedgerDelta::RemovePath {
            path,
            extra_aliases,
            ..
        } => {
            ledger.managed_paths.remove(path);
            for (old_path, _) in extra_aliases {
                ledger.managed_paths.remove(old_path);
            }
        }
        LedgerDelta::AddKey {
            file,
            key,
            next_digest,
            next_scope,
            ..
        } => {
            record_managed_key(
                ledger,
                file,
                key,
                next_digest.as_deref(),
                next_scope.as_deref(),
            );
        }
        LedgerDelta::RemoveKey { file, key, .. } => {
            remove_managed_key(ledger, file, key);
        }
    }
}

fn invert_ledger_delta(ledger: &mut OwnershipLedger, delta: &LedgerDelta) {
    match delta {
        LedgerDelta::NoOp => {}
        LedgerDelta::SetPath {
            path,
            previous,
            replaced_aliases,
            ..
        } => {
            if let Some(prev) = previous {
                ledger.managed_paths.insert(path.clone(), prev.clone());
            } else {
                ledger.managed_paths.remove(path);
            }
            for (old_path, old_owned) in replaced_aliases {
                ledger
                    .managed_paths
                    .insert(old_path.clone(), old_owned.clone());
            }
        }
        LedgerDelta::RemovePath {
            path,
            previous,
            extra_aliases,
        } => {
            ledger.managed_paths.insert(path.clone(), previous.clone());
            for (old_path, old_owned) in extra_aliases {
                ledger
                    .managed_paths
                    .insert(old_path.clone(), old_owned.clone());
            }
        }
        LedgerDelta::AddKey {
            file,
            key,
            was_present,
            previous_digest,
            previous_scope,
            ..
        } => {
            if *was_present {
                record_managed_key(
                    ledger,
                    file,
                    key,
                    previous_digest.as_deref(),
                    previous_scope.as_deref(),
                );
            } else {
                remove_managed_key(ledger, file, key);
            }
        }
        LedgerDelta::RemoveKey {
            file,
            key,
            previous_digest,
            previous_scope,
        } => {
            record_managed_key(
                ledger,
                file,
                key,
                previous_digest.as_deref(),
                previous_scope.as_deref(),
            );
        }
    }
}

fn record_managed_key(
    ledger: &mut OwnershipLedger,
    file: &str,
    key: &str,
    digest: Option<&str>,
    scope: Option<&str>,
) {
    let norm = normalize_plan_path(file);
    ledger
        .managed_keys
        .entry(norm.clone())
        .or_default()
        .insert(key.to_owned());
    match digest {
        Some(d) => {
            ledger
                .managed_key_digests
                .entry(norm.clone())
                .or_default()
                .insert(key.to_owned(), d.to_owned());
        }
        None => {
            remove_managed_key_digest(ledger, &norm, key);
        }
    }
    match scope {
        Some(s) => {
            ledger
                .managed_key_scopes
                .entry(norm)
                .or_default()
                .insert(key.to_owned(), normalize_plan_path(s));
        }
        None => {
            remove_managed_key_scope(ledger, &norm, key);
        }
    }
}

fn remove_managed_key(ledger: &mut OwnershipLedger, file: &str, key: &str) {
    let norm = normalize_plan_path(file);
    if let Some(set) = ledger.managed_keys.get_mut(&norm) {
        set.remove(key);
        if set.is_empty() {
            ledger.managed_keys.remove(&norm);
        }
    }
    remove_managed_key_digest(ledger, &norm, key);
    remove_managed_key_scope(ledger, &norm, key);
}

fn remove_managed_key_digest(ledger: &mut OwnershipLedger, norm_file: &str, key: &str) {
    if let Some(map) = ledger.managed_key_digests.get_mut(norm_file) {
        map.remove(key);
        if map.is_empty() {
            ledger.managed_key_digests.remove(norm_file);
        }
    }
}

fn remove_managed_key_scope(ledger: &mut OwnershipLedger, norm_file: &str, key: &str) {
    if let Some(map) = ledger.managed_key_scopes.get_mut(norm_file) {
        map.remove(key);
        if map.is_empty() {
            ledger.managed_key_scopes.remove(norm_file);
        }
    }
}

fn list_tx_journals(state_dir: &Path) -> Result<Vec<TxJournal>, EditError> {
    let tx_dir = state_dir.join("tx");
    let entries = match fs::read_dir(&tx_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(EditError::Io {
                path: path_to_posix(&tx_dir),
                message: e.to_string(),
            });
        }
    };

    let mut journals = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| EditError::Io {
            path: path_to_posix(&tx_dir),
            message: e.to_string(),
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            journals.push(read_journal_file(&path)?);
        }
    }
    journals.sort_by(|a, b| {
        (a.sequence, &a.created_at, &a.txid).cmp(&(b.sequence, &b.created_at, &b.txid))
    });
    Ok(journals)
}

fn next_tx_sequence(state_dir: &Path) -> Result<u64, EditError> {
    let max_seq = list_tx_journals(state_dir)?
        .into_iter()
        .map(|j| j.sequence)
        .max()
        .unwrap_or(0);
    Ok(max_seq.saturating_add(1))
}

fn save_ledger(state_dir: &Path, ledger: &OwnershipLedger, home: &Path) -> Result<(), EditError> {
    let path = state_dir.join("ledger.json");
    let mut rendered =
        serde_json::to_string_pretty(ledger).map_err(|err| EditError::InvalidDocument {
            format: "ledger",
            path: path_to_posix(&path),
            detail: err.to_string(),
        })?;
    rendered.push('\n');
    atomic_write_bytes(&path, rendered.as_bytes(), home, true)
}

fn tx_journal_path(state_dir: &Path, txid: &str) -> PathBuf {
    state_dir.join("tx").join(format!("{txid}.json"))
}

fn save_tx_journal(state_dir: &Path, journal: &TxJournal, home: &Path) -> Result<(), EditError> {
    let path = tx_journal_path(state_dir, &journal.txid);
    let mut rendered =
        serde_json::to_string_pretty(journal).map_err(|err| EditError::InvalidDocument {
            format: "WAL",
            path: path_to_posix(&path),
            detail: err.to_string(),
        })?;
    rendered.push('\n');
    atomic_write_bytes(&path, rendered.as_bytes(), home, true)
}

fn read_journal_file(path: &Path) -> Result<TxJournal, EditError> {
    let raw = fs::read_to_string(path).map_err(|e| EditError::Io {
        path: path_to_posix(path),
        message: e.to_string(),
    })?;
    let journal: TxJournal = serde_json::from_str(&raw).map_err(|err| EditError::Parse {
        format: "WAL",
        path: path_to_posix(path),
        detail: format!("line {}, column {}", err.line(), err.column()),
    })?;
    if journal.schema != TX_SCHEMA_V1 {
        return Err(EditError::InvalidDocument {
            format: "WAL",
            path: path_to_posix(path),
            detail: format!(
                "unsupported WAL schema '{}' (expected '{TX_SCHEMA_V1}')",
                journal.schema
            ),
        });
    }
    Ok(journal)
}

fn validate_txid(txid: &str) -> Result<(), EditError> {
    let valid = !txid.is_empty()
        && txid != "."
        && txid != ".."
        && txid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !valid {
        return Err(EditError::InvalidTxId {
            txid: txid.to_owned(),
        });
    }
    Ok(())
}

fn generate_txid(sequence: u64) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let pid = std::process::id();
    let local_seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("tx-{sequence:06}-{millis:016}-{pid}-{local_seq}")
}

pub(crate) fn read_optional_utf8(path: &Path, home: &Path) -> Result<Option<String>, EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(EditError::Io {
            path: normalize_home_path(path, home),
            message: e.to_string(),
        }),
    }
}

pub(crate) fn annotate_parse_path(err: EditError, path: &Path, home: &Path) -> EditError {
    let norm = normalize_home_path(path, home);
    match err {
        EditError::Parse { format, detail, .. } => EditError::Parse {
            format,
            path: norm,
            detail,
        },
        EditError::InvalidDocument { format, detail, .. } => EditError::InvalidDocument {
            format,
            path: norm,
            detail,
        },
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Atomic filesystem writes and CAS-locked swaps
// ---------------------------------------------------------------------------

fn ensure_parent_dir(path: &Path, home: &Path, private_mode: bool) -> Result<PathBuf, EditError> {
    let parent = resolve_writable_parent_dir(path, None, home)?;
    fs::create_dir_all(&parent).map_err(|e| EditError::Io {
        path: normalize_home_path(&parent, home),
        message: e.to_string(),
    })?;
    #[cfg(unix)]
    if private_mode {
        let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    Ok(parent)
}

fn stage_temp_file(
    parent: &Path,
    dst: &Path,
    bytes: &[u8],
    home: &Path,
    private_mode: bool,
) -> Result<NamedTempFile, EditError> {
    let mut tmp = NamedTempFile::new_in(parent).map_err(|e| EditError::Io {
        path: normalize_home_path(parent, home),
        message: e.to_string(),
    })?;

    #[cfg(unix)]
    if private_mode {
        let _ = tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    } else if let Ok(meta) = fs::metadata(dst) {
        let _ = tmp.as_file().set_permissions(meta.permissions());
    }
    #[cfg(not(unix))]
    let _ = (dst, private_mode);

    tmp.write_all(bytes).map_err(|e| EditError::Io {
        path: normalize_home_path(dst, home),
        message: e.to_string(),
    })?;
    tmp.flush().map_err(|e| EditError::Io {
        path: normalize_home_path(dst, home),
        message: e.to_string(),
    })?;
    tmp.as_file().sync_all().map_err(|e| EditError::Io {
        path: normalize_home_path(dst, home),
        message: e.to_string(),
    })?;
    Ok(tmp)
}

fn atomic_write_bytes(
    path: &Path,
    bytes: &[u8],
    home: &Path,
    private_mode: bool,
) -> Result<(), EditError> {
    let parent = ensure_parent_dir(path, home, private_mode)?;
    let tmp = stage_temp_file(&parent, path, bytes, home, private_mode)?;
    tmp.persist(path).map_err(|e| EditError::Io {
        path: normalize_home_path(path, home),
        message: e.error.to_string(),
    })?;
    Ok(())
}

fn atomic_write_with_locked_cas(
    path: &Path,
    bytes: &[u8],
    home: &Path,
    locked: Option<&mut LockedCasFile>,
    hooks: &ApplyHooks,
) -> Result<(), EditError> {
    let parent = ensure_parent_dir(path, home, false)?;
    let tmp = stage_temp_file(&parent, path, bytes, home, false)?;
    if let Some(hook) = &hooks.before_cas_swap {
        hook(path);
    }
    if let Some(guard) = locked {
        guard.verify_unchanged(path, home)?;
        // Keep the exclusive OS lock held across the atomic rename.
        tmp.persist(path).map_err(|e| EditError::Io {
            path: normalize_home_path(path, home),
            message: e.error.to_string(),
        })?;
    } else {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(EditError::ConcurrentModification {
                    path: normalize_home_path(path, home),
                });
            }
            Err(e) => {
                return Err(EditError::Io {
                    path: normalize_home_path(path, home),
                    message: e.to_string(),
                });
            }
        }
        tmp.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == ErrorKind::AlreadyExists {
                EditError::ConcurrentModification {
                    path: normalize_home_path(path, home),
                }
            } else {
                EditError::Io {
                    path: normalize_home_path(path, home),
                    message: e.error.to_string(),
                }
            }
        })?;
    }
    Ok(())
}

fn atomic_replace_symlink(dst: &Path, src: &Path, home: &Path) -> Result<(), EditError> {
    let parent = ensure_parent_dir(dst, home, false)?;
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = parent.join(format!(".instep-link-{}-{seq}", std::process::id()));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, &tmp_link).map_err(|e| EditError::Io {
            path: normalize_home_path(dst, home),
            message: e.to_string(),
        })?;
        if let Err(err) = fs::rename(&tmp_link, dst) {
            let _ = fs::remove_file(&tmp_link);
            return Err(EditError::Io {
                path: normalize_home_path(dst, home),
                message: err.to_string(),
            });
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = tmp_link;
        Err(EditError::InvalidOperation {
            detail: format!(
                "atomic symlink replacement is not supported on this platform for {}",
                normalize_home_path(dst, home)
            ),
        })
    }
}

fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = i64::try_from(days).unwrap_or(0).saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

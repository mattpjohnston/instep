#![forbid(unsafe_code)]

mod agent_ux;
mod git_skills;
mod mutate;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use instep_core::{
    CompareReport, EvidenceGrade, ExplainReport, HarnessId, HostFacts, InterpolationVars,
    JsoncMcpLayout, LayerExplainReport, LayerKind, ManifestInput, PlanOp, ProjectionPlan,
    RECEIPT_SCHEMA_V1, ReceiptV1, RedactionMode, ScanReport, build_plan_with_skills,
    collect_referenced_bins, compare_receipts, diagnose, explain, explain_layered_resource,
    parse_manifest_toml, receipt_v1_json_schema, resolve_layers, to_receipt,
};
use instep_discover::{
    DiscoverError, DiscoverOptions, ImportError, ImportSummary, ManifestReadError,
    SkillResolveError, detect_installed_harnesses, detect_linux_distro, discover_host,
    import_host_setup_with_config_dir, normalize_home_path, read_manifest_file,
    resolve_binary_in_path, verify_repo_local_gitignored,
};
use instep_edit::{
    ApplyHooks, ApplyReport, EditError, RollbackReport, apply_plan,
    ensure_not_mixed_state_non_slice, ensure_not_protected_target, ensure_not_reserved_skill_dir,
    filter_noop_ops, find_unfinished_tx, load_ledger, plan_paths_from_discover_options,
    populate_skill_dir_aliases, resume_tx, rollback_tx,
};
use instep_store::{
    FetchPolicy, GitRefTransition, InstepLock, LOCK_SCHEMA_V1, LockedSkill, SecurityDiffReport,
    SecuritySeverity, StoreError, diff_skill_trees, hash_skill_tree, parse_lock, serialize_lock,
    validate_commit_sha, validate_source_url, verify_tree_against_lock,
};

use crate::agent_ux::{
    SkillArgs, StatusArgs, SyncArgs, run_skill, run_status, run_sync, write_error_output,
    write_usage_error_json,
};
use crate::git_skills::{SkillMaterializeContext, resolve_all_skills, resolve_cache_dir};
use crate::mutate::{
    AddArgs, AdoptArgs, RemoveArgs, UpdateManifestArgs, run_add, run_adopt, run_remove,
    run_update_manifest,
};

/// Inspect and align coding-agent setups across harnesses and machines.
#[derive(Debug, Parser)]
#[command(name = "instep", version, about)]
struct Cli {
    /// Override the home directory inspected (useful for fixtures and clean-room checks).
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    /// Override the working directory inspected for project-level rules.
    #[arg(long, global = true)]
    cwd: Option<PathBuf>,

    /// Override the host identifier recorded in reports and receipts.
    #[arg(long, global = true)]
    host_id: Option<String>,

    /// Emit machine-readable JSON to stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Single-call read-only snapshot of host health, WAL state, planned drift, MCP adoption, and next actions.
    Status(StatusArgs),
    /// Reconcile manifests, lock-verified git skills, and all client projections atomically (or preview with `--dry-run`).
    Sync(SyncArgs),
    /// Read-only x-ray of installed harnesses, missing skills, leaks, and Turn-0 weight.
    Scan,
    /// Import existing host setup read-only into starter `profile.toml` and `local.toml` files.
    Init(InitArgs),
    /// Adopt secret-free MCP servers from installed harnesses into your manifest.
    Adopt(AdoptArgs),
    /// Add or update a skill source, MCP server, or managed file in your manifest and sync.
    Add(AddArgs),
    /// Remove a skill source, MCP server, managed file, or agent from your manifest and sync.
    Remove(RemoveArgs),
    /// Install or print the bundled first-party `instep` agent skill (`SKILL.md`).
    Skill(SkillArgs),
    /// Explain how one skill or instruction resolves across detected harnesses.
    Why {
        /// Skill name or instruction path fragment to inspect.
        resource: String,
        /// Restrict output to a single harness (claude, codex, antigravity, pi, opencode, copilot, grok, cursor, amp, t3-code).
        #[arg(long)]
        harness: Option<HarnessId>,
    },
    /// Explain how a manifest resource resolves across L0–L5 layers with taint and provenance.
    Explain(ExplainArgs),
    /// Preview exact filesystem and config edits needed to reconcile resolved layers (read-only).
    Plan(PlanArgs),
    /// Reconcile resolved layers atomically via write-ahead journal and CAS guards.
    Apply(ApplyArgs),
    /// Roll back a recorded transaction by restoring pre-images and the prior ownership ledger.
    Rollback(RollbackArgs),
    /// Pin or verify a staged skill tree in a deterministic `instep.lock/v1` lockfile.
    Lock(LockArgs),
    /// Update pinned git skills with automatic `SEC-001..SEC-010` review, or diff two staged directories with `--review`.
    Update(UpdateArgs),
    /// Show Turn-0 startup weight breakdown by harness.
    Budget,
    /// Export a portable, `$HOME`-normalized `instep.receipt/v1` JSON snapshot.
    Receipt {
        /// Write receipt to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Redaction level for host identity and names (`public` redacts identifiers; `peer` keeps normalized names).
        #[arg(long, value_enum, default_value_t = CliRedaction::Public)]
        redact: CliRedaction,
    },
    /// Compare two `instep.receipt/v1` files across hosts.
    Diff {
        /// Path to the first host receipt JSON file.
        receipt_a: PathBuf,
        /// Path to the second host receipt JSON file.
        receipt_b: PathBuf,
    },
    /// Emit the canonical JSON Schema for `instep.receipt/v1`.
    Schema {
        /// Write schema to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Import existing `.skill-lock.json`, symlinks, and harness configs read-only.
    #[arg(long)]
    import: bool,
    /// Directory where Instep writes `profile.toml` and `local.toml` (default: `${XDG_CONFIG_HOME}/instep`).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Overwrite existing `profile.toml` or `local.toml` in `--out-dir`.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ManifestArgs {
    /// Path to the base profile manifest (default: `${HOME}/.config/instep/profile.toml` if present).
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Path to the local-private manifest (default: `${HOME}/.config/instep/local.toml` if present).
    #[arg(long)]
    local: Option<PathBuf>,
    /// Path to the repository manifest (default: `${CWD}/.agents/manifest.toml` if present).
    #[arg(long)]
    repo_manifest: Option<PathBuf>,
    /// Path to the gitignored repo-local manifest (default: `${CWD}/.agents/manifest.local.toml` if present).
    #[arg(long)]
    repo_local: Option<PathBuf>,
    /// Active profile name evaluated by `when.profile` predicates.
    #[arg(long)]
    profile_name: Option<String>,
    /// Active host role evaluated by `when.role` predicates (repeatable).
    #[arg(long = "role")]
    roles: Vec<String>,
    /// Explicit binary override `name=path` for `${BIN:<name>}` interpolation (repeatable).
    #[arg(long = "bin")]
    bins: Vec<String>,
}

#[derive(Debug, Args)]
struct ExplainArgs {
    /// Resource identifier or typed query (`instruction:<id>`, `skill:<id>`, `mcp:<name>`, `compat:<harness>.<flag>`, `hands-off:<path>`).
    resource: String,
    #[command(flatten)]
    manifest: ManifestArgs,
}

#[derive(Debug, Args)]
pub(crate) struct StoreArgs {
    /// Path to the global `instep.lock` file (default: sibling of `--profile` or `${XDG_CONFIG_HOME}/instep/instep.lock`).
    #[arg(long)]
    lock: Option<PathBuf>,
    /// Path to the repository `instep.lock` file (default: `${REPO_ROOT}/.agents/instep.lock`).
    #[arg(long)]
    repo_lock: Option<PathBuf>,
    /// Directory storing git mirrors, immutable content-addressed skills, and Codex overlays (default: `${XDG_CACHE_HOME}/instep`).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PlanArgs {
    #[command(flatten)]
    manifest: ManifestArgs,
    #[command(flatten)]
    store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    #[command(flatten)]
    manifest: ManifestArgs,
    #[command(flatten)]
    store: StoreArgs,
    /// Resume an unfinished transaction journal instead of starting a new apply.
    #[arg(long)]
    resume: bool,
    /// Forbid network git fetches; fail closed if any locked git skill is missing from local cache.
    #[arg(long)]
    offline: bool,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    /// Transaction identifier recorded under `<state-dir>/tx/<txid>.json`.
    txid: String,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct LockArgs {
    /// Path to the staged skill directory to hash or verify (confined, no symlinks).
    skill_dir: PathBuf,
    /// Logical skill name stored in `instep.lock`.
    #[arg(long)]
    name: String,
    /// Upstream repository URL pinned in `instep.lock` (required when creating/updating a lock).
    #[arg(long)]
    source_url: Option<String>,
    /// Upstream git commit SHA pinned in `instep.lock` (required when creating/updating a lock).
    #[arg(long)]
    commit: Option<String>,
    /// Optional git ref (tag or branch) recorded alongside the commit SHA.
    #[arg(long)]
    git_ref: Option<String>,
    /// Relative path to the skill inside the upstream repository (defaults to `.`).
    #[arg(long)]
    skill_path: Option<String>,
    /// Write or update a deterministic `instep.lock/v1` file at this path.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Verify `skill_dir` strictly against an existing `instep.lock/v1` file instead of writing.
    #[arg(long)]
    verify: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    /// Run static security review (`SEC-001..SEC-010`) across two staged skill directories instead of updating manifest git skills.
    #[arg(long)]
    review: bool,
    /// Baseline (currently active) staged skill directory (required with `--review`).
    old_dir: Option<PathBuf>,
    /// Candidate (updated) staged skill directory (required with `--review`).
    new_dir: Option<PathBuf>,
    /// Optional git ref name to evaluate for `SEC-008` tag repointing (`--review` mode).
    #[arg(long)]
    git_ref: Option<String>,
    /// Previous commit SHA resolved by `--git-ref` (`--review` mode).
    #[arg(long)]
    old_commit: Option<String>,
    /// Candidate commit SHA resolved by `--git-ref` (`--review` mode).
    #[arg(long)]
    new_commit: Option<String>,
    /// Explicitly approve reported `MEDIUM+` security findings after review.
    #[arg(long)]
    approve: bool,
    #[command(flatten)]
    manifest_update: UpdateManifestArgs,
}

#[derive(Debug)]
pub(crate) struct MissingInputError(pub(crate) String);

impl fmt::Display for MissingInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MissingInputError {}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRedaction {
    Public,
    Peer,
}

impl From<CliRedaction> for RedactionMode {
    fn from(value: CliRedaction) -> Self {
        match value {
            CliRedaction::Public => Self::Public,
            CliRedaction::Peer => Self::Peer,
        }
    }
}

fn main() -> ExitCode {
    let json_requested = env::args_os().any(|arg| arg == "--json");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            let mut stderr = io::stderr().lock();
            if json_requested {
                write_usage_error_json(&err.to_string(), &mut stderr);
            } else {
                let _ = err.print();
            }
            return ExitCode::from(2);
        }
    };
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            let code = exit_code_for_error(&err);
            let mut stderr = io::stderr().lock();
            write_error_output(cli.json, &err, code, &mut stderr);
            ExitCode::from(code)
        }
    }
}

pub(crate) fn exit_code_for_error(err: &anyhow::Error) -> u8 {
    for cause in err.chain() {
        if let Some(edit_err) = cause.downcast_ref::<EditError>() {
            return match edit_err {
                EditError::UnfinishedTransaction { .. }
                | EditError::ConcurrentModification { .. }
                | EditError::PostApplyModified { .. }
                | EditError::SupersededTransaction { .. } => 4,
                EditError::TransactionNotFound { .. } | EditError::MissingSource { .. } => 3,
                _ => 2,
            };
        }
    }
    if is_missing_input_error(err) { 3 } else { 2 }
}

fn is_missing_input_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<DiscoverError>().is_some()
            || matches!(
                cause.downcast_ref::<ImportError>(),
                Some(ImportError::Discover(_))
            )
            || cause.downcast_ref::<MissingInputError>().is_some()
            || matches!(
                cause.downcast_ref::<ManifestReadError>(),
                Some(ManifestReadError::NotFound(_))
            )
            || matches!(
                cause.downcast_ref::<SkillResolveError>(),
                Some(SkillResolveError::NotFound { .. })
            )
            || matches!(
                cause.downcast_ref::<StoreError>(),
                Some(StoreError::SkillNotCached { .. })
            )
            || matches!(
                cause.downcast_ref::<StoreError>(),
                Some(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
            )
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    })
}

fn run(cli: &Cli) -> Result<ExitCode> {
    let mut stdout = io::stdout().lock();

    match &cli.command {
        Command::Schema { out } => {
            let schema = receipt_v1_json_schema();
            let rendered = format!("{}\n", serde_json::to_string_pretty(&schema)?);
            write_or_print(cli, out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff {
            receipt_a,
            receipt_b,
        } => {
            let rec_a = load_receipt(receipt_a)?;
            let rec_b = load_receipt(receipt_b)?;
            let cmp = compare_receipts(&rec_a, &rec_b);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&cmp)?)?;
            } else {
                render_compare(&cmp, &mut stdout)?;
            }
            if cmp.has_unexpected_drift() {
                Ok(ExitCode::from(1))
            } else if cmp.has_unverified() {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::Status(args) => run_status(cli, args, &mut stdout),
        Command::Sync(args) => run_sync(cli, args, &mut stdout),
        Command::Scan => run_scan_or_budget(cli, false, &mut stdout),
        Command::Init(args) => run_init(cli, args, &mut stdout),
        Command::Adopt(args) => run_adopt(cli, args, &mut stdout),
        Command::Add(args) => run_add(cli, args, &mut stdout),
        Command::Remove(args) => run_remove(cli, args, &mut stdout),
        Command::Skill(args) => run_skill(cli, args, &mut stdout),
        Command::Why { resource, harness } => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let report = explain(&snapshot, resource, *harness);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                render_explain(&report, &mut stdout)?;
            }
            let explicit_undetected =
                harness.is_some() && report.harnesses.iter().all(|h| !h.detected);
            let any_missing = report
                .harnesses
                .iter()
                .any(|h| h.detected && matches!(h.grade, EvidenceGrade::Missing));
            if any_missing || !report.related_findings.is_empty() {
                Ok(ExitCode::from(1))
            } else if explicit_undetected {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::Explain(args) => run_explain(cli, args, &mut stdout),
        Command::Plan(args) => run_plan(cli, args, &mut stdout),
        Command::Apply(args) => run_apply(cli, args, &mut stdout),
        Command::Rollback(args) => run_rollback(cli, args, &mut stdout),
        Command::Lock(args) => run_lock(cli, args, &mut stdout),
        Command::Update(args) => run_update(cli, args, &mut stdout),
        Command::Budget => run_scan_or_budget(cli, true, &mut stdout),
        Command::Receipt { out, redact } => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let receipt = to_receipt(&snapshot, (*redact).into());
            let rendered = format!("{}\n", serde_json::to_string_pretty(&receipt)?);
            write_or_print(cli, out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_scan_or_budget(cli: &Cli, budget_only: bool, stdout: &mut impl Write) -> Result<ExitCode> {
    let snapshot = discover_host(&build_options(cli)?)?;
    let report = diagnose(&snapshot);
    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else if budget_only {
        render_budget(&report, stdout)?;
    } else {
        render_scan(&report, stdout)?;
    }
    if report.has_actionable_findings() {
        Ok(ExitCode::from(1))
    } else if report.has_unverified_gaps() {
        Ok(ExitCode::from(3))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub(crate) fn resolve_config_dir(
    cli: &Cli,
    explicit: Option<&PathBuf>,
    home_dir: &Path,
) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return absolutize_path(dir);
    }
    if cli.home.is_some() {
        return Ok(home_dir.join(".config").join("instep"));
    }
    if let Some(xdg) = env_non_empty("XDG_CONFIG_HOME") {
        let xdg_path = PathBuf::from(&xdg);
        if !xdg_path.is_absolute() {
            return Err(EditError::RelativePathNotAllowed { path: xdg }.into());
        }
        return Ok(xdg_path.join("instep"));
    }
    Ok(home_dir.join(".config").join("instep"))
}

fn ensure_safe_init_target(path: &Path, home: &Path, force: bool) -> Result<()> {
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)?;
    ensure_not_reserved_skill_dir(path, home)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            bail!(
                "refused to overwrite directory {}",
                normalize_home_path(path, home)
            );
        }
        if !force {
            bail!(
                "refused to overwrite existing {}; pass --force to replace",
                normalize_home_path(path, home)
            );
        }
    }
    Ok(())
}

fn run_init(cli: &Cli, args: &InitArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    if !args.import {
        bail!("pass --import to import an existing host setup into starter manifests");
    }
    let options = build_options(cli)?;
    let out_dir = resolve_config_dir(cli, args.out_dir.as_ref(), &options.home_dir)?;
    ensure_not_protected_target(&out_dir, &options.home_dir)?;
    ensure_not_mixed_state_non_slice(&out_dir, &options.home_dir)?;
    ensure_not_reserved_skill_dir(&out_dir, &options.home_dir)?;

    let profile_path = out_dir.join("profile.toml");
    let local_path = out_dir.join("local.toml");
    let lock_path = out_dir.join("instep.lock");
    ensure_safe_init_target(&profile_path, &options.home_dir, args.force)?;
    ensure_safe_init_target(&local_path, &options.home_dir, args.force)?;

    let profile_existed = fs::symlink_metadata(&profile_path).is_ok();
    let local_existed = fs::symlink_metadata(&local_path).is_ok();
    let bundle = import_host_setup_with_config_dir(&options, Some(&out_dir))?;

    let rendered_lock = bundle.lock_json.as_deref();
    if rendered_lock.is_some() {
        ensure_safe_init_target(&lock_path, &options.home_dir, args.force)?;
    }

    write_file_atomically(&profile_path, &bundle.profile_toml)?;
    if let Err(err) = write_file_atomically(&local_path, &bundle.local_toml) {
        if !profile_existed {
            let _ = fs::remove_file(&profile_path);
        }
        return Err(err);
    }
    if let Some(lock_json) = rendered_lock
        && let Err(err) = write_file_atomically(&lock_path, lock_json)
    {
        if !profile_existed {
            let _ = fs::remove_file(&profile_path);
        }
        if !local_existed {
            let _ = fs::remove_file(&local_path);
        }
        return Err(err);
    }

    let norm_out = normalize_home_path(&out_dir, &options.home_dir);
    let norm_profile = normalize_home_path(&profile_path, &options.home_dir);
    let norm_local = normalize_home_path(&local_path, &options.home_dir);
    let norm_lock = rendered_lock.map(|_| normalize_home_path(&lock_path, &options.home_dir));

    if cli.json {
        let mut payload = serde_json::json!({
            "out_dir": norm_out,
            "profile_path": norm_profile,
            "local_path": norm_local,
            "summary": bundle.summary,
        });
        if let (Some(lp), Some(map)) = (&norm_lock, payload.as_object_mut()) {
            map.insert("lock_path".to_owned(), serde_json::json!(lp));
        }
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        render_init_summary(
            &norm_profile,
            &norm_local,
            norm_lock.as_deref(),
            &bundle.summary,
            stdout,
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn render_init_summary(
    profile_path: &str,
    local_path: &str,
    lock_path: Option<&str>,
    summary: &ImportSummary,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "instep init --import · detected: {} harness(es)",
        summary.detected_harnesses.len()
    )?;
    writeln!(out, "  wrote {profile_path} (L0 tracked starter)")?;
    writeln!(out, "  wrote {local_path} (L3 local-private)")?;
    if let Some(lp) = lock_path {
        writeln!(out, "  wrote {lp} (instep.lock/v1 hashed from local copy)")?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "IMPORTED: {} instruction rule(s) · {} file(s) · {} agent(s) · {} MCP server(s) · {} upstream source(s) ({} skill(s), {} rename(s)) · {} git-symlink source(s) ({} skill(s)) · {} local L3 skill(s) · {} hands_off path(s)",
        summary.imported_instruction_rules,
        summary.imported_files,
        summary.imported_agents,
        summary.imported_mcp_servers,
        summary.imported_upstream_sources,
        summary.imported_upstream_skills,
        summary.imported_renames,
        summary.imported_git_symlink_sources,
        summary.imported_git_symlink_skills,
        summary.imported_local_skills,
        summary.hands_off_paths.len()
    )?;
    if summary.conflicts.is_empty() {
        writeln!(out, "CONFLICTS: none")?;
    } else {
        writeln!(out)?;
        writeln!(out, "CONFLICTS QUEUED ({})", summary.conflicts.len())?;
        for c in &summary.conflicts {
            let h = c.harness.map_or("shared", HarnessId::as_str);
            writeln!(
                out,
                "  {:<11} {:<11} {} — {} (next: {})",
                c.kind.tag(),
                h,
                sanitize_terminal_text(&c.path),
                sanitize_terminal_text(&c.detail),
                sanitize_terminal_text(&c.next_action)
            )?;
        }
    }
    writeln!(out)?;
    writeln!(
        out,
        "No harness files changed. Review conflicts, then run `instep plan`."
    )?;
    Ok(())
}

fn run_explain(cli: &Cli, args: &ExplainArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let harnesses_installed = detect_installed_harnesses(&options)?;
    let inputs = load_manifest_inputs(cli, &options, &args.manifest)?;
    let facts = build_host_facts(&options, &args.manifest, harnesses_installed);
    let vars = build_interpolation_vars(cli, &options, &args.manifest, &inputs)?;
    let resolved = resolve_layers(&inputs, &facts, &vars)?;
    let report = explain_layered_resource(&resolved, &args.resource);

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_layer_explain(&report, stdout)?;
    }

    if report.found {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

pub(crate) fn resolve_state_dir(
    cli: &Cli,
    explicit: Option<&PathBuf>,
    home_dir: &Path,
) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return absolutize_path(dir);
    }
    if cli.home.is_some() {
        return Ok(home_dir.join(".local").join("state").join("instep"));
    }
    if let Some(xdg) = env_non_empty("XDG_STATE_HOME") {
        let xdg_path = PathBuf::from(&xdg);
        if !xdg_path.is_absolute() {
            return Err(EditError::RelativePathNotAllowed { path: xdg }.into());
        }
        return Ok(xdg_path.join("instep"));
    }
    Ok(home_dir.join(".local").join("state").join("instep"))
}

pub(crate) fn resolve_global_lock_path(
    cli: &Cli,
    manifest: &ManifestArgs,
    store: &StoreArgs,
    home_dir: &Path,
) -> Result<PathBuf> {
    if let Some(explicit) = &store.lock {
        return absolutize_path(explicit);
    }
    if let Some(profile) = &manifest.profile {
        let abs = absolutize_path(profile)?;
        if let Some(parent) = abs.parent()
            && !parent.as_os_str().is_empty()
        {
            return Ok(parent.join("instep.lock"));
        }
    }
    Ok(resolve_config_dir(cli, None, home_dir)?.join("instep.lock"))
}

pub(crate) fn build_filtered_plan(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest: &ManifestArgs,
    store: &StoreArgs,
    state_dir: &Path,
    fetch_policy: FetchPolicy,
    require_cached: bool,
) -> Result<ProjectionPlan> {
    let snapshot = discover_host(options)?;
    let harnesses_installed: BTreeSet<HarnessId> = snapshot
        .harnesses
        .iter()
        .filter(|h| h.detected)
        .map(|h| h.harness)
        .collect();
    let inputs = load_manifest_inputs(cli, options, manifest)?;
    let facts = build_host_facts(options, manifest, harnesses_installed);
    let vars = build_interpolation_vars(cli, options, manifest, &inputs)?;
    let resolved = resolve_layers(&inputs, &facts, &vars)?;
    let repo_root_path = vars.repo_root.as_deref().map(Path::new);
    let global_lock_path = resolve_global_lock_path(cli, manifest, store, &options.home_dir)?;
    let repo_lock_path = match &store.repo_lock {
        Some(p) => Some(absolutize_path(p)?),
        None => repo_root_path.map(|r| r.join(".agents").join("instep.lock")),
    };
    let cache_dir = resolve_cache_dir(
        store.cache_dir.as_ref(),
        cli.home.is_some(),
        &options.home_dir,
    )?;
    let mat_ctx = SkillMaterializeContext {
        home: &options.home_dir,
        repo_root: repo_root_path,
        global_lock_path: &global_lock_path,
        repo_lock_path: repo_lock_path.as_deref(),
        cache_dir: &cache_dir,
        fetch_policy,
        require_cached,
    };
    let materialized = resolve_all_skills(&resolved, &mat_ctx)?;
    let ledger = load_ledger(state_dir)?;
    let mut plan_paths = plan_paths_from_discover_options(options);
    plan_paths.repo_root = vars.repo_root;
    populate_skill_dir_aliases(&mut plan_paths, &materialized, &ledger);
    let raw_plan =
        build_plan_with_skills(&resolved, &snapshot, &ledger, &plan_paths, &materialized);
    Ok(filter_noop_ops(&raw_plan, &options.home_dir)?)
}

fn run_plan(cli: &Cli, args: &PlanArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    if let Some(txid) = find_unfinished_tx(&state_dir)? {
        return Err(EditError::UnfinishedTransaction { txid }.into());
    }
    let plan = build_filtered_plan(
        cli,
        &options,
        &args.manifest,
        &args.store,
        &state_dir,
        FetchPolicy::ReadOnlyCache,
        false,
    )?;

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&plan)?)?;
    } else {
        render_plan(&plan, &options.home_dir, stdout)?;
    }

    if plan.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn run_apply(cli: &Cli, args: &ApplyArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    let hooks = ApplyHooks::default();

    let report = if let Some(txid) = find_unfinished_tx(&state_dir)? {
        if args.resume {
            resume_tx(&state_dir, &txid, &options.home_dir, &hooks)?
        } else {
            return Err(EditError::UnfinishedTransaction { txid }.into());
        }
    } else {
        let fetch_policy = if args.offline {
            FetchPolicy::OfflineCache
        } else {
            FetchPolicy::FetchMissing
        };
        let plan = build_filtered_plan(
            cli,
            &options,
            &args.manifest,
            &args.store,
            &state_dir,
            fetch_policy,
            args.offline,
        )?;
        apply_plan(&plan, &state_dir, &options.home_dir, false, &hooks)?
    };

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_apply_report(&report, stdout)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rollback(cli: &Cli, args: &RollbackArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    let report = rollback_tx(&state_dir, &args.txid, &options.home_dir)?;

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_rollback_report(&report, &options.home_dir, stdout)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn ensure_safe_file_path(path: &Path, home: &Path) -> Result<()> {
    let typed = std::path::absolute(path)?;
    ensure_not_protected_target(&typed, home)?;
    ensure_not_mixed_state_non_slice(&typed, home)?;
    Ok(())
}

fn ensure_safe_lock_file_path(path: &Path, home: &Path) -> Result<PathBuf> {
    // `absolutize_path` resolves symlinks away, so check the path as typed first.
    ensure_safe_file_path(path, home)?;
    let abs = absolutize_path(path)?;
    ensure_safe_file_path(&abs, home)?;
    Ok(abs)
}

fn run_lock_verify(
    cli: &Cli,
    args: &LockArgs,
    verify_path: &Path,
    home: &Path,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    if args.out.is_some() {
        bail!("--verify and --out cannot be combined");
    }
    let abs_lock = ensure_safe_lock_file_path(verify_path, home)?;
    let raw = fs::read_to_string(&abs_lock)?;
    let lock = parse_lock(&raw)?;
    let Some(expected) = lock.skills.get(&args.name) else {
        return Err(anyhow::Error::new(MissingInputError(format!(
            "skill '{}' not found in lockfile {}",
            args.name,
            normalize_home_path(&abs_lock, home)
        ))));
    };
    let snapshot = verify_tree_against_lock(&args.skill_dir, expected)?;
    if cli.json {
        let payload = serde_json::json!({
            "verified": true,
            "name": args.name,
            "tree_digest": snapshot.tree_digest,
            "disable_model_invocation": snapshot.disable_model_invocation,
            "allowed_tools": snapshot.allowed_tools,
            "description_bytes": snapshot.description_bytes,
            "scripts": snapshot.scripts,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep lock · verified '{}' · {} ({} script(s))",
            args.name,
            snapshot.tree_digest,
            snapshot.scripts.len()
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn canonicalize_deepest_existing(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut resolved = canon;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return resolved;
        }
        let Some(name) = cur.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return path.to_path_buf();
        };
        cur = parent;
    }
}

fn ensure_out_outside_skill_dir(out_path: &Path, skill_dir: &Path) -> Result<()> {
    let Ok(canon_skill) = fs::canonicalize(skill_dir) else {
        return Ok(());
    };
    let resolved_out = canonicalize_deepest_existing(out_path);
    if resolved_out == canon_skill || resolved_out.starts_with(&canon_skill) {
        bail!(
            "--out path must lie outside skill_dir so the lockfile does not invalidate the skill tree digest"
        );
    }
    Ok(())
}

/// Resolve a write target so symlinked manifests or lockfiles (e.g. `~/.config/instep/profile.toml`
/// symlinked into a dotfiles repo) atomically update their target without replacing the symlink.
pub(crate) fn resolve_write_target_preserving_symlink(path: &Path) -> Result<PathBuf> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(path.to_path_buf());
    };
    if !meta.file_type().is_symlink() {
        return Ok(path.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    let raw_target = fs::read_link(path)
        .with_context(|| format!("failed to read symlink {}", path.display()))?;
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        let base = path
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .or_else(|| path.parent().map(Path::to_path_buf));
        base.map_or(raw_target.clone(), |p| p.join(&raw_target))
    };
    Ok(canonicalize_deepest_existing(&PathBuf::from(
        instep_core::normalize_plan_path(&joined.to_string_lossy()),
    )))
}

pub(crate) fn write_file_atomically(path: &Path, content: &str) -> Result<()> {
    let write_path = resolve_write_target_preserving_symlink(path)?;
    if let Some(parent) = write_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let parent = write_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let file_name = write_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("instep.lock");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{pid}-{nanos}"));
    let existing_perms = fs::metadata(&write_path).ok().map(|m| m.permissions());
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp_path, perms).with_context(|| {
                format!("failed to preserve permissions on {}", tmp_path.display())
            })?;
        }
        f.write_all(content.as_bytes())
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to sync temp file {}", tmp_path.display()))?;
    }
    if let Err(err) = fs::rename(&tmp_path, &write_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to replace {}", write_path.display()));
    }
    Ok(())
}

fn run_lock(cli: &Cli, args: &LockArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    if args.name.trim().is_empty() {
        bail!("--name must not be empty");
    }

    if let Some(verify_path) = &args.verify {
        return run_lock_verify(cli, args, verify_path, &options.home_dir, stdout);
    }

    let source_url = args
        .source_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--source-url is required unless --verify is passed"))?;
    let commit = args
        .commit
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--commit is required unless --verify is passed"))?;

    validate_source_url(source_url)?;
    validate_commit_sha(commit)?;

    let abs_out = if let Some(out_path) = &args.out {
        let abs = ensure_safe_lock_file_path(out_path, &options.home_dir)?;
        ensure_out_outside_skill_dir(&abs, &args.skill_dir)?;
        Some(abs)
    } else {
        None
    };

    let snapshot = hash_skill_tree(&args.skill_dir)?;
    let skill_entry = LockedSkill {
        source_url: source_url.to_owned(),
        git_ref: args.git_ref.clone(),
        commit: commit.to_owned(),
        skill_path: args.skill_path.clone().unwrap_or_else(|| ".".to_owned()),
        tree_digest: snapshot.tree_digest.clone(),
        disable_model_invocation: snapshot.disable_model_invocation,
        allowed_tools: snapshot.allowed_tools.clone(),
        description_bytes: snapshot.description_bytes,
        scripts: snapshot.scripts.clone(),
    };

    let mut lock = if let Some(abs_out) = &abs_out {
        match fs::read_to_string(abs_out) {
            Ok(raw) => parse_lock(&raw)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => InstepLock {
                schema: LOCK_SCHEMA_V1.to_owned(),
                skills: BTreeMap::new(),
            },
            Err(e) => return Err(e.into()),
        }
    } else {
        InstepLock {
            schema: LOCK_SCHEMA_V1.to_owned(),
            skills: BTreeMap::new(),
        }
    };
    lock.skills.insert(args.name.clone(), skill_entry);
    let rendered = serialize_lock(&lock)?;

    if let Some(abs_out) = &abs_out {
        write_file_atomically(abs_out, &rendered)?;
        if cli.json {
            stdout.write_all(rendered.as_bytes())?;
        } else {
            writeln!(
                stdout,
                "instep lock · pinned '{}' -> {} ({} script(s)) · wrote {}",
                args.name,
                snapshot.tree_digest,
                snapshot.scripts.len(),
                normalize_home_path(abs_out, &options.home_dir)
            )?;
        }
    } else if cli.json {
        stdout.write_all(rendered.as_bytes())?;
    } else {
        writeln!(
            stdout,
            "instep lock · '{}' · {} ({} script(s))",
            args.name,
            snapshot.tree_digest,
            snapshot.scripts.len()
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_update(cli: &Cli, args: &UpdateArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    if !args.review {
        if args.old_dir.is_some() || args.new_dir.is_some() {
            bail!("positional <old-dir> <new-dir> require --review");
        }
        return run_update_manifest(cli, &args.manifest_update, args.approve, stdout);
    }

    let (Some(old_dir), Some(new_dir)) = (&args.old_dir, &args.new_dir) else {
        bail!("--review requires <old-dir> and <new-dir>");
    };

    let git_ref_change = match (&args.git_ref, &args.old_commit, &args.new_commit) {
        (None, None, None) => None,
        (Some(git_ref), Some(old_commit), Some(new_commit)) => Some(GitRefTransition {
            git_ref: git_ref.clone(),
            old_commit: old_commit.clone(),
            new_commit: new_commit.clone(),
        }),
        _ => bail!("--git-ref, --old-commit, and --new-commit must be provided together"),
    };

    let report = diff_skill_trees(old_dir, new_dir, git_ref_change.as_ref())?;
    let needs_approval = report.requires_approval();
    let approved = !needs_approval || args.approve;

    if cli.json {
        let payload = serde_json::json!({
            "old_digest": report.old_digest,
            "new_digest": report.new_digest,
            "changed": report.changed,
            "requires_approval": needs_approval,
            "approved": approved,
            "findings": report.findings,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        render_update_review(&report, approved, stdout)?;
    }

    if approved {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

pub(crate) fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let hidden = matches!(
            ch as u32,
            0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f | 0x061c | 0x000e_0000..=0x000e_007f
        );
        if ch.is_control() || hidden {
            for esc in ch.escape_unicode() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn render_update_review(
    report: &SecurityDiffReport,
    approved: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "instep update --review · changed: {} · findings: {}",
        report.changed,
        report.findings.len()
    )?;
    writeln!(out, "old: {}", report.old_digest)?;
    writeln!(out, "new: {}", report.new_digest)?;
    writeln!(out)?;

    if report.findings.is_empty() {
        writeln!(out, "SECURITY FINDINGS: none (clean update)")?;
        return Ok(());
    }

    writeln!(out, "SECURITY FINDINGS ({})", report.findings.len())?;
    for f in &report.findings {
        let sev = match f.severity {
            SecuritySeverity::Critical => "CRITICAL",
            SecuritySeverity::High => "HIGH",
            SecuritySeverity::Medium => "MEDIUM",
        };
        let path = f
            .path
            .as_deref()
            .map_or_else(|| "<git-ref>".to_owned(), sanitize_terminal_text);
        writeln!(
            out,
            "  {}  {:<8}  {path:?}  {} ({})",
            f.rule.code(),
            sev,
            f.summary,
            f.detail
        )?;
    }
    writeln!(out)?;
    if approved {
        writeln!(out, "STATUS: approved via --approve")?;
    } else if io::stdin().is_terminal() {
        writeln!(
            out,
            "STATUS: blocked (re-run with --approve after reviewing findings)"
        )?;
    } else {
        writeln!(
            out,
            "STATUS: blocked (non-TTY session requires explicit --approve after review)"
        )?;
    }
    Ok(())
}

fn load_manifest_slot(
    layer: LayerKind,
    explicit: Option<&PathBuf>,
    default_path: PathBuf,
    home: &Path,
) -> Result<Option<ManifestInput>> {
    let (path, is_explicit) = match explicit {
        Some(p) => (absolutize_path(p)?, true),
        None => (default_path, false),
    };
    let raw = match read_manifest_file(&path, home) {
        Ok(text) => text,
        Err(ManifestReadError::NotFound(_)) if !is_explicit => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if layer == LayerKind::RepoLocal && !is_explicit {
        verify_repo_local_gitignored(&path, home)?;
    }
    let label = normalize_home_path(&path, home);
    let manifest = parse_manifest_toml(&raw, &label)?;
    Ok(Some(ManifestInput {
        layer,
        label,
        manifest,
    }))
}

pub(crate) fn load_manifest_inputs(
    cli: &Cli,
    options: &DiscoverOptions,
    args: &ManifestArgs,
) -> Result<Vec<ManifestInput>> {
    let home = &options.home_dir;
    let cwd = &options.cwd;
    let config_dir = resolve_config_dir(cli, None, home)?;
    let slots = [
        (
            LayerKind::Base,
            args.profile.as_ref(),
            config_dir.join("profile.toml"),
        ),
        (
            LayerKind::LocalPrivate,
            args.local.as_ref(),
            config_dir.join("local.toml"),
        ),
        (
            LayerKind::Repo,
            args.repo_manifest.as_ref(),
            cwd.join(".agents").join("manifest.toml"),
        ),
        (
            LayerKind::RepoLocal,
            args.repo_local.as_ref(),
            cwd.join(".agents").join("manifest.local.toml"),
        ),
    ];

    let mut inputs = Vec::new();
    for (layer, explicit, default_path) in slots {
        if let Some(input) = load_manifest_slot(layer, explicit, default_path, home)? {
            inputs.push(input);
        }
    }

    if inputs.is_empty() {
        return Err(anyhow::Error::new(MissingInputError(
            "no manifest files found; pass --profile, --local, --repo-manifest, or --repo-local"
                .to_owned(),
        )));
    }
    Ok(inputs)
}

pub(crate) fn build_host_facts(
    options: &DiscoverOptions,
    args: &ManifestArgs,
    harnesses_installed: BTreeSet<HarnessId>,
) -> HostFacts {
    let env_set: BTreeSet<String> = env::vars_os()
        .filter_map(|(k, v)| (!v.is_empty()).then(|| k.into_string().ok()).flatten())
        .collect();
    HostFacts {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        distro: detect_linux_distro(),
        host: options.host_id.clone(),
        profile: args.profile_name.clone(),
        roles: args.roles.iter().cloned().collect(),
        harnesses_installed,
        env_set,
    }
}

fn parse_bin_overrides(entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut bins = BTreeMap::new();
    for entry in entries {
        let Some((name, path)) = entry.split_once('=') else {
            bail!("invalid --bin '{entry}': expected '<name>=<path>'");
        };
        let valid_name = !name.is_empty()
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !valid_name || path.is_empty() {
            bail!("invalid --bin '{entry}': expected '<name>=<path>' with valid binary name");
        }
        bins.insert(name.to_owned(), path.replace('\\', "/"));
    }
    Ok(bins)
}

pub(crate) fn absolutize_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .context("could not determine current working directory")?
            .join(path)
    };
    let resolved = canonicalize_deepest_existing(&abs);
    if resolved.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        let normalized = PathBuf::from(instep_core::normalize_plan_path(
            &resolved.to_string_lossy(),
        ));
        Ok(canonicalize_deepest_existing(&normalized))
    } else {
        Ok(resolved)
    }
}

fn path_to_posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn same_directory(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn infer_repo_root_from_manifest(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    if parent.file_name().and_then(|n| n.to_str()) == Some(".agents") {
        parent.parent().map(Path::to_path_buf)
    } else if !parent.as_os_str().is_empty() {
        Some(parent.to_path_buf())
    } else {
        None
    }
}

pub(crate) fn build_interpolation_vars(
    cli: &Cli,
    options: &DiscoverOptions,
    args: &ManifestArgs,
    inputs: &[ManifestInput],
) -> Result<InterpolationVars> {
    let home = path_to_posix(&options.home_dir);
    let custom_home = cli.home.is_some();

    let xdg_dir = |var: &str, suffix: &str| {
        if custom_home {
            format!("{home}/{suffix}")
        } else {
            env_non_empty(var).map_or_else(|| format!("{home}/{suffix}"), |v| v.replace('\\', "/"))
        }
    };
    let xdg_config_home = xdg_dir("XDG_CONFIG_HOME", ".config");
    let xdg_data_home = xdg_dir("XDG_DATA_HOME", ".local/share");
    let xdg_state_home = xdg_dir("XDG_STATE_HOME", ".local/state");
    let xdg_cache_home = xdg_dir("XDG_CACHE_HOME", ".cache");

    let profile_dir = match args.profile.as_deref() {
        Some(p) => {
            let abs = absolutize_path(p)?;
            abs.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map_or_else(|| format!("{xdg_config_home}/instep"), path_to_posix)
        }
        None => format!("{xdg_config_home}/instep"),
    };
    let local_dir = match args.local.as_deref() {
        Some(p) => {
            let abs = absolutize_path(p)?;
            abs.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map_or_else(
                    || format!("{xdg_config_home}/instep/local"),
                    |parent| {
                        let parent_posix = path_to_posix(parent);
                        if parent.file_name().and_then(|n| n.to_str()) == Some("local") {
                            parent_posix
                        } else {
                            format!("{parent_posix}/local")
                        }
                    },
                )
        }
        None => format!("{xdg_config_home}/instep/local"),
    };

    let has_repo_layer = inputs.iter().any(|i| i.layer.is_repo_scoped());
    let repo_root = if cli.cwd.is_some() {
        if same_directory(&options.cwd, &options.home_dir)
            && !has_repo_layer
            && !options.cwd.join(".git").exists()
        {
            None
        } else {
            Some(path_to_posix(&options.cwd))
        }
    } else if let Some(explicit_repo) = args.repo_manifest.as_ref().or(args.repo_local.as_ref()) {
        let abs = absolutize_path(explicit_repo)?;
        infer_repo_root_from_manifest(&abs).map(|p| path_to_posix(&p))
    } else if has_repo_layer
        || options.cwd.join(".git").exists()
        || !same_directory(&options.cwd, &options.home_dir)
    {
        Some(path_to_posix(&options.cwd))
    } else {
        None
    };

    let mut bins = parse_bin_overrides(&args.bins)?;
    if !custom_home {
        let manifest_refs: Vec<_> = inputs.iter().map(|i| &i.manifest).collect();
        let path_env = env::var_os("PATH");
        for name in collect_referenced_bins(&manifest_refs) {
            if !bins.contains_key(&name)
                && let Some(found) =
                    resolve_binary_in_path(&name, &options.home_dir, path_env.as_deref())
            {
                bins.insert(name, found);
            }
        }
    }

    Ok(InterpolationVars {
        home,
        xdg_config_home,
        xdg_data_home,
        xdg_state_home,
        xdg_cache_home,
        profile_dir,
        local_dir,
        repo_root,
        bins,
    })
}

pub(crate) fn render_plan(
    plan: &ProjectionPlan,
    home: &Path,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "instep plan · schema: {} · mode: read-only",
        plan.schema
    )?;
    writeln!(out)?;

    if plan.ops.is_empty() {
        writeln!(out, "PLAN: already converged (0 ops)")?;
    } else {
        writeln!(out, "PLANNED OPS ({})", plan.ops.len())?;
        for op in &plan.ops {
            let (tag, detail) = format_plan_op(op, home);
            writeln!(out, "  {tag:<9} {detail}")?;
        }
    }

    if !plan.skips.is_empty() {
        writeln!(out)?;
        writeln!(out, "SKIPPED ({})", plan.skips.len())?;
        for skip in &plan.skips {
            let dst = normalize_home_path(Path::new(&skip.dst), home);
            writeln!(out, "  SKIP      {dst} — {}", skip.reason)?;
        }
    }

    writeln!(out)?;
    writeln!(out, "No files changed.")?;
    Ok(())
}

fn jsonc_mcp_prefix(v2_servers_wrapper: bool, amp_mcp_key: bool) -> &'static str {
    match JsoncMcpLayout::from_flags(v2_servers_wrapper, amp_mcp_key) {
        Some(JsoncMcpLayout::OpenCodeV2) => "mcp.servers",
        Some(JsoncMcpLayout::AmpMcpServers) => "amp.mcpServers",
        Some(JsoncMcpLayout::McpServers) | None => "mcpServers",
    }
}

pub(crate) fn format_plan_op(op: &PlanOp, home: &Path) -> (&'static str, String) {
    let norm = |p: &str| normalize_home_path(Path::new(p), home);
    match op {
        PlanOp::EnsureSymlink { dst, src, .. } => {
            ("SYMLINK", format!("{} -> {}", norm(dst), norm(src)))
        }
        PlanOp::SeedOnceFile { dst, src, .. } => {
            ("SEED", format!("{} <- {}", norm(dst), norm(src)))
        }
        PlanOp::WriteManagedFile { dst, reason, .. } => {
            ("WRITE", format!("{} ({reason})", norm(dst)))
        }
        PlanOp::WriteCodexManualSidecar {
            skill_name, dst, ..
        } => ("SIDECAR", format!("{} ({skill_name})", norm(dst))),
        PlanOp::TomlSetMcp {
            file,
            harness,
            server_name,
            ..
        } => (
            "TOML-SET",
            format!("{} [mcp_servers.{server_name}] ({harness})", norm(file)),
        ),
        PlanOp::TomlRemoveMcp {
            file,
            harness,
            server_name,
        } => (
            "TOML-DEL",
            format!("{} [mcp_servers.{server_name}] ({harness})", norm(file)),
        ),
        PlanOp::TomlSetCompat {
            file,
            harness,
            flag,
            enabled,
        } => (
            "COMPAT",
            format!("{} {flag}={enabled} ({harness})", norm(file)),
        ),
        PlanOp::JsoncSetMcp {
            file,
            harness,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
            ..
        } => {
            let prefix = jsonc_mcp_prefix(*v2_servers_wrapper, *amp_mcp_key);
            (
                "JSONC-SET",
                format!("{} {prefix}.{server_name} ({harness})", norm(file)),
            )
        }
        PlanOp::JsoncRemoveMcp {
            file,
            harness,
            server_name,
            v2_servers_wrapper,
            amp_mcp_key,
        } => {
            let prefix = jsonc_mcp_prefix(*v2_servers_wrapper, *amp_mcp_key);
            (
                "JSONC-DEL",
                format!("{} {prefix}.{server_name} ({harness})", norm(file)),
            )
        }
        PlanOp::JsonKeySliceSetMcp {
            file,
            harness,
            server_name,
            require_cas,
            ..
        } => {
            let cas = if *require_cas { " [CAS]" } else { "" };
            (
                "JSON-SET",
                format!("{} mcpServers.{server_name} ({harness}){cas}", norm(file)),
            )
        }
        PlanOp::JsonKeySliceRemoveMcp {
            file,
            harness,
            server_name,
            require_cas,
        } => {
            let cas = if *require_cas { " [CAS]" } else { "" };
            (
                "JSON-DEL",
                format!("{} mcpServers.{server_name} ({harness}){cas}", norm(file)),
            )
        }
        PlanOp::RemoveManagedPath { dst, reason } => ("PRUNE", format!("{} — {reason}", norm(dst))),
    }
}

pub(crate) fn render_apply_report(report: &ApplyReport, out: &mut impl Write) -> io::Result<()> {
    if let Some(txid) = &report.txid {
        let mode = if report.resumed { "resumed" } else { "applied" };
        writeln!(
            out,
            "instep apply · tx: {txid} · {mode} {} op(s)",
            report.applied_ops
        )?;
        writeln!(out, "rollback: instep rollback {txid}")?;
    } else {
        writeln!(out, "instep apply · already converged (0 ops, 0 writes)")?;
    }
    if !report.skipped.is_empty() {
        writeln!(out)?;
        writeln!(out, "SKIPPED ({})", report.skipped.len())?;
        for skip in &report.skipped {
            writeln!(out, "  SKIP      {} — {}", skip.dst, skip.reason)?;
        }
    }
    Ok(())
}

fn render_rollback_report(
    report: &RollbackReport,
    home: &Path,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "instep rollback · tx: {} · restored {} path(s)",
        report.txid,
        report.restored_paths.len()
    )?;
    for path in &report.restored_paths {
        writeln!(
            out,
            "  RESTORE   {}",
            normalize_home_path(Path::new(path), home)
        )?;
    }
    Ok(())
}

fn render_layer_explain(report: &LayerExplainReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "instep explain · resource: {}", report.resource)?;
    writeln!(out)?;

    if report.found {
        for (idx, item) in report.matches.iter().enumerate() {
            if idx > 0 {
                writeln!(out)?;
            }
            writeln!(out, "  MATCH    {} {}", item.kind, item.id)?;
            writeln!(
                out,
                "  LAYER    L{} {}  [{}]",
                item.winning_layer.rank(),
                item.winning_layer,
                item.taint
            )?;
            writeln!(out, "  SOURCE   {}", item.source_label)?;
            writeln!(out, "  VALUE    {}", item.summary)?;
            if item.shadowed.is_empty() {
                writeln!(out, "  SHADOWED none")?;
            } else {
                writeln!(out, "  SHADOWED ({})", item.shadowed.len())?;
                for prev in &item.shadowed {
                    writeln!(
                        out,
                        "    - L{} {:<13} [{}]  {}  —  {}",
                        prev.layer.rank(),
                        prev.layer.as_str(),
                        prev.taint,
                        prev.source_label,
                        prev.summary
                    )?;
                }
            }
        }
    } else {
        writeln!(out, "  STATUS   not found in resolved profile")?;
    }

    if !report.skipped_by_predicate.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "SKIPPED BY PREDICATE ({})",
            report.skipped_by_predicate.len()
        )?;
        for entry in &report.skipped_by_predicate {
            writeln!(
                out,
                "  SKIP     L{} {:<13} [{}]  {} {}  ({})  —  {}",
                entry.layer.rank(),
                entry.layer.as_str(),
                entry.taint,
                entry.kind,
                entry.resource,
                entry.source_label,
                entry.reason
            )?;
        }
    }
    Ok(())
}

fn load_receipt(path: &PathBuf) -> Result<ReceiptV1> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let receipt: ReceiptV1 = serde_json::from_str(&raw)
        .with_context(|| format!("invalid receipt JSON in {}", path.display()))?;
    if receipt.schema != RECEIPT_SCHEMA_V1 {
        bail!(
            "unsupported receipt schema '{}' in {} (expected '{RECEIPT_SCHEMA_V1}')",
            receipt.schema,
            path.display()
        );
    }
    Ok(receipt)
}

fn resolve_home_dir(cli: &Cli) -> Result<PathBuf> {
    if let Some(path) = &cli.home {
        return absolutize_path(path);
    }
    let raw = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("could not determine HOME directory; pass --home <dir>")?;
    absolutize_path(&raw)
}

pub(crate) fn build_options(cli: &Cli) -> Result<DiscoverOptions> {
    let custom_home = cli.home.is_some();
    let home_dir = resolve_home_dir(cli)?;
    let cwd = if let Some(path) = &cli.cwd {
        absolutize_path(path)?
    } else {
        let raw = env::current_dir().context("could not determine current working directory")?;
        absolutize_path(&raw)?
    };
    let host_id = cli.host_id.clone().unwrap_or_else(default_host_id);
    let opencode_disable_claude_skills = env::var("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS")
        .ok()
        .as_deref()
        == Some("1");

    // When --home is explicitly overridden (fixtures/tests), ignore ambient harness home overrides
    // so clean-room inspections do not accidentally read host-level directories.
    let (codex_home, pi_agent_dir, copilot_home) = if custom_home {
        (None, None, None)
    } else {
        (
            env::var_os("CODEX_HOME").map(PathBuf::from),
            env::var_os("PI_CODING_AGENT_DIR").map(PathBuf::from),
            env::var_os("COPILOT_HOME").map(PathBuf::from),
        )
    };

    Ok(DiscoverOptions {
        home_dir,
        cwd,
        host_id,
        captured_at: utc_now_iso8601(),
        opencode_disable_claude_skills,
        codex_home,
        pi_agent_dir,
        copilot_home,
    })
}

fn default_host_id() -> String {
    env::var("HOSTNAME")
        .or_else(|_| env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("{}-{}", env::consts::OS, env::consts::ARCH))
        .trim_end_matches(".local")
        .to_ascii_lowercase()
}

fn write_or_print(
    cli: &Cli,
    out: Option<&PathBuf>,
    content: &str,
    stdout: &mut impl Write,
) -> Result<()> {
    if let Some(path) = out {
        // The home directory only shortens the path in an error message, so it may be missing.
        ensure_safe_file_path(path, &resolve_home_dir(cli).unwrap_or_default())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        stdout.write_all(content.as_bytes())?;
    }
    Ok(())
}

fn render_scan(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    let detected = report.harnesses.iter().filter(|h| h.detected).count();
    writeln!(
        out,
        "instep scan · host: {} ({}/{}) · mode: read-only (on-disk)",
        report.host_id, report.os, report.arch
    )?;
    writeln!(
        out,
        "observed: {} · harnesses: {detected}/{} detected · skills: {} ({} auto · {} manual)",
        report.captured_at,
        report.harnesses.len(),
        report.shared_skill_count,
        report.auto_skill_count,
        report.manual_skill_count
    )?;
    writeln!(out)?;

    if report.findings.is_empty() {
        writeln!(out, "FINDINGS: none")?;
    } else {
        writeln!(out, "FINDINGS ({})", report.findings.len())?;
        for f in &report.findings {
            let harness = f.harness.map_or("shared", HarnessId::as_str);
            writeln!(
                out,
                "  {:<8} {:<4} {:<11} {}  [{}]",
                f.kind.tag(),
                f.severity,
                harness,
                f.summary,
                f.evidence
            )?;
        }
    }

    writeln!(out)?;
    render_budget_table(report, out)?;

    if !report.gaps.is_empty() {
        writeln!(out)?;
        writeln!(out, "UNVERIFIED GAPS ({})", report.gaps.len())?;
        for gap in &report.gaps {
            let h = gap.harness.map_or("host", HarnessId::as_str);
            writeln!(out, "  GAP      {h:<11} {} — {}", gap.surface, gap.detail)?;
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "No files changed. No network requests. No model calls."
    )?;
    Ok(())
}

fn render_budget(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep budget · host: {} ({}/{}) · proxy: 4 B/tok (estimated)",
        report.host_id, report.os, report.arch
    )?;
    writeln!(out, "observed: {}", report.captured_at)?;
    writeln!(out)?;
    render_budget_table(report, out)
}

fn render_budget_table(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "STARTUP CONTEXT ESTIMATE (TURN 0 · ON-DISK PROXY)")?;
    writeln!(
        out,
        "  {:<12} {:>10} {:>12} {:>13} {:>6} {:>13}  GAPS",
        "HARNESS", "INSTR", "AUTO SKILLS", "MANUAL RISK", "MCP", "TURN-0 EST"
    )?;
    for h in &report.harnesses {
        if !h.detected {
            continue;
        }
        let instr_tok = instep_core::estimate_tokens(h.instructions_bytes);
        let auto_tok = instep_core::estimate_tokens(h.auto_skills_frontmatter_bytes);
        let risk_str = if h.manual_skills_risk_bytes > 0 {
            format!(
                "+~{} tok?",
                instep_core::estimate_tokens(h.manual_skills_risk_bytes)
            )
        } else {
            "0 tok".to_owned()
        };
        let gap_str = if h.gap_count > 0 {
            format!("+{} unverified", h.gap_count)
        } else {
            "0 gaps".to_owned()
        };
        writeln!(
            out,
            "  {:<12} {:>6} tok {:>8} tok {:>13} {:>6} {:>9} tok  {}",
            h.harness.as_str(),
            format!("~{instr_tok}"),
            format!("~{auto_tok}"),
            risk_str,
            h.mcp_server_count,
            format!("~{}", h.estimated_turn0_tokens),
            gap_str
        )?;
    }
    Ok(())
}

fn render_explain(report: &ExplainReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "instep why · resource: {}", report.resource)?;
    if let Some(path) = &report.canonical_path {
        let mode = if report.manual_only == Some(true) {
            "manual"
        } else {
            "auto"
        };
        writeln!(out, "canonical: {path} ({mode})")?;
    } else {
        writeln!(out, "canonical: not found in ${{HOME}}/.agents/skills")?;
    }
    writeln!(out)?;
    for row in &report.harnesses {
        writeln!(
            out,
            "  {:<12} {:<10} {}",
            row.harness.as_str(),
            row.grade,
            row.detail
        )?;
    }
    if !report.related_findings.is_empty() {
        writeln!(out)?;
        writeln!(out, "RELATED FINDINGS ({})", report.related_findings.len())?;
        for f in &report.related_findings {
            writeln!(
                out,
                "  {} — {} (next: {})",
                f.kind.tag(),
                f.summary,
                f.next_action
            )?;
        }
    }
    Ok(())
}

fn render_compare(cmp: &CompareReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep diff · {} ({}) vs {} ({})",
        cmp.host_a, cmp.os_a, cmp.host_b, cmp.os_b
    )?;
    writeln!(
        out,
        "observed: {} = {} · {} = {}",
        cmp.host_a, cmp.captured_at_a, cmp.host_b, cmp.captured_at_b
    )?;
    writeln!(out)?;

    if cmp.unexpected_drift.is_empty() {
        writeln!(out, "UNEXPECTED DRIFT: none")?;
    } else {
        writeln!(out, "UNEXPECTED DRIFT ({})", cmp.unexpected_drift.len())?;
        for d in &cmp.unexpected_drift {
            writeln!(out, "  DRIFT    {}", d.summary)?;
        }
    }

    if !cmp.expected_differences.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "EXPECTED DIFFERENCES ({})",
            cmp.expected_differences.len()
        )?;
        for d in &cmp.expected_differences {
            writeln!(out, "  EXPECT   {}", d.summary)?;
        }
    }

    if !cmp.unverified.is_empty() {
        writeln!(out)?;
        writeln!(out, "UNVERIFIED ({})", cmp.unverified.len())?;
        for d in &cmp.unverified {
            writeln!(out, "  GAP      {}", d.summary)?;
        }
    }
    Ok(())
}

/// Format current UTC time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm, unsigned-safe).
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

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn clap_cli_command_graph_passes_debug_assert() {
        super::Cli::command().debug_assert();
    }
}

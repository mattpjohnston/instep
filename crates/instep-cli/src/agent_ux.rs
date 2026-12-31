//! Agent-first CLI commands (`status`, `sync`, `skill`) and structured `instep.error/v1` stderr
//! formatting when `--json` is passed.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use instep_core::{
    Finding, HarnessBudget, HarnessId, ManifestError, PlanOp, PlanSkip, ProjectionPlan, ScanReport,
    UnverifiedGap, diagnose, resolve_layers,
};
use instep_discover::{
    DiscoverError, DiscoverOptions, ImportError, ManifestReadError, McpAdoptConflict,
    SkillResolveError, discover_adoptable_mcp, discover_host, normalize_home_path,
};
use instep_edit::{
    ApplyHooks, EditError, apply_plan, ensure_not_mixed_state_non_slice,
    ensure_not_protected_target, ensure_not_reserved_skill_dir, find_unfinished_tx, resume_tx,
};
use instep_store::{FetchPolicy, StoreError};
use serde::Serialize;

use crate::{
    Cli, ManifestArgs, MissingInputError, StoreArgs, absolutize_path, build_filtered_plan,
    build_host_facts, build_interpolation_vars, build_options, exit_code_for_error, format_plan_op,
    load_manifest_inputs, render_apply_report, render_plan, resolve_state_dir,
    sanitize_terminal_text, write_file_atomically,
};

pub(crate) const STATUS_SCHEMA_V1: &str = "instep.status/v1";
pub(crate) const SYNC_SCHEMA_V1: &str = "instep.sync/v1";
pub(crate) const ERROR_SCHEMA_V1: &str = "instep.error/v1";
pub(crate) const SKILL_SCHEMA_V1: &str = "instep.skill/v1";
pub(crate) const SKILL_INSTALL_SCHEMA_V1: &str = "instep.skill-install/v1";

pub(crate) const BUNDLED_INSTEP_SKILL_MD: &str = include_str!("../../../skills/instep/SKILL.md");

#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    #[command(flatten)]
    pub(crate) manifest: ManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SyncArgs {
    #[command(flatten)]
    pub(crate) manifest: ManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Preview planned operations read-only without writing files or fetching remote git commits.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Resume an unfinished WAL transaction instead of starting a new reconcile.
    #[arg(long)]
    pub(crate) resume: bool,
    /// Forbid network git fetches; fail closed if any locked git skill is missing from local cache.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SkillArgs {
    #[command(subcommand)]
    pub(crate) action: SkillAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SkillAction {
    /// Install the bundled first-party `instep` skill (`SKILL.md`) for coding agents.
    Install(SkillInstallArgs),
    /// Print the bundled first-party `instep` skill (`SKILL.md`) to stdout.
    Show,
}

#[derive(Debug, Args)]
pub(crate) struct SkillInstallArgs {
    /// Directory where `SKILL.md` is written (default: `${HOME}/.agents/skills/instep`).
    #[arg(long)]
    pub(crate) target: Option<PathBuf>,
    /// Overwrite an existing modified `SKILL.md` or replace a conflicting skill link.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    schema: &'static str,
    code: &'static str,
    exit_code: u8,
    message: String,
    next_action: Option<String>,
}

#[derive(Debug, Serialize)]
struct StatusReport {
    schema: &'static str,
    host_id: String,
    os: String,
    arch: String,
    captured_at: String,
    detected_harnesses: Vec<HarnessId>,
    unfinished_tx: Option<String>,
    manifests: StatusManifests,
    scan: StatusScanSummary,
    plan: Option<StatusPlanSummary>,
    plan_error: Option<String>,
    mcp_adoption: StatusMcpAdoption,
    next_actions: Vec<StatusNextAction>,
}

#[derive(Debug, Serialize)]
struct StatusManifests {
    configured: bool,
    layers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StatusScanSummary {
    shared_skill_count: u64,
    auto_skill_count: u64,
    manual_skill_count: u64,
    finding_count: usize,
    gap_count: usize,
    findings: Vec<Finding>,
    gaps: Vec<UnverifiedGap>,
    harnesses: Vec<HarnessBudget>,
}

#[derive(Debug, Serialize)]
struct StatusPlanSummary {
    converged: bool,
    op_count: usize,
    skip_count: usize,
    ops: Vec<PlanOp>,
    skips: Vec<PlanSkip>,
}

#[derive(Debug, Serialize)]
struct StatusMcpAdoption {
    adoptable_count: usize,
    conflict_count: usize,
    adoptable_names: Vec<String>,
    conflicts: Vec<McpAdoptConflict>,
}

#[derive(Debug, Serialize)]
struct StatusNextAction {
    priority: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    hint: String,
    reason: String,
}

#[derive(Debug, Serialize)]
struct SyncDryRunReport {
    schema: &'static str,
    dry_run: bool,
    converged: bool,
    op_count: usize,
    skip_count: usize,
    plan: ProjectionPlan,
}

#[derive(Debug, Serialize)]
struct SyncApplyReport {
    schema: &'static str,
    dry_run: bool,
    noop: bool,
    resumed: bool,
    txid: Option<String>,
    applied_ops: usize,
    skipped: Vec<PlanSkip>,
}

#[derive(Debug, Serialize)]
struct SkillLinkOutcome {
    harness: HarnessId,
    path: String,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct SkillInstallReport {
    schema: &'static str,
    name: &'static str,
    skill_path: String,
    changed: bool,
    links: Vec<SkillLinkOutcome>,
}

pub(crate) fn write_error_output(
    json: bool,
    err: &anyhow::Error,
    exit_code: u8,
    stderr: &mut impl Write,
) {
    if !json {
        let _ = writeln!(stderr, "error: {err:#}");
        return;
    }
    let (code, next_action) = classify_error(err);
    let envelope = ErrorEnvelope {
        schema: ERROR_SCHEMA_V1,
        code,
        exit_code,
        message: format!("{err:#}"),
        next_action,
    };
    if let Ok(rendered) = serde_json::to_string_pretty(&envelope) {
        let _ = writeln!(stderr, "{rendered}");
    } else {
        let _ = writeln!(stderr, "error: {err:#}");
    }
}

pub(crate) fn write_usage_error_json(message: &str, stderr: &mut impl Write) {
    let envelope = ErrorEnvelope {
        schema: ERROR_SCHEMA_V1,
        code: "usage_error",
        exit_code: 2,
        message: message.trim().to_owned(),
        next_action: Some("run `instep --help` or `instep <subcommand> --help`".to_owned()),
    };
    if let Ok(rendered) = serde_json::to_string_pretty(&envelope) {
        let _ = writeln!(stderr, "{rendered}");
    } else {
        let _ = writeln!(stderr, "{message}");
    }
}

fn classify_error(err: &anyhow::Error) -> (&'static str, Option<String>) {
    for cause in err.chain() {
        if let Some(edit_err) = cause.downcast_ref::<EditError>() {
            return classify_edit_error(edit_err);
        }
        if let Some(store_err) = cause.downcast_ref::<StoreError>() {
            return classify_store_error(store_err);
        }
        if let Some(skill_err) = cause.downcast_ref::<SkillResolveError>() {
            return classify_skill_error(skill_err);
        }
        if let Some(read_err) = cause.downcast_ref::<ManifestReadError>() {
            return match read_err {
                ManifestReadError::ProtectedTarget { .. } => (
                    "protected_target",
                    Some(
                        "point Instep away from credential files and use env-var references"
                            .to_owned(),
                    ),
                ),
                ManifestReadError::NotFound(_) => (
                    "missing_input",
                    Some("check the manifest path or run `instep init --import`".to_owned()),
                ),
                _ => ("io_error", None),
            };
        }
        if cause.downcast_ref::<ManifestError>().is_some() {
            return (
                "manifest_error",
                Some(
                    "fix the manifest syntax or policy violation, then run `instep sync --dry-run`"
                        .to_owned(),
                ),
            );
        }
        if cause.downcast_ref::<MissingInputError>().is_some() {
            return (
                "missing_input",
                Some("run `instep init --import` or pass explicit manifest paths".to_owned()),
            );
        }
        if let Some(import_err) = cause.downcast_ref::<ImportError>() {
            return match import_err {
                ImportError::Discover(_) => ("missing_input", None),
                ImportError::Validation(_) => ("manifest_error", None),
            };
        }
        if cause.downcast_ref::<DiscoverError>().is_some() {
            return ("missing_input", None);
        }
    }
    ("error", None)
}

fn classify_edit_error(err: &EditError) -> (&'static str, Option<String>) {
    match err {
        EditError::UnfinishedTransaction { txid } => (
            "unfinished_transaction",
            Some(format!(
                "run `instep sync --resume` or `instep rollback {txid}`"
            )),
        ),
        EditError::ConcurrentModification { .. } => (
            "concurrent_modification",
            Some("retry `instep sync` once the other client finishes writing".to_owned()),
        ),
        EditError::PostApplyModified { .. } => (
            "post_apply_modified",
            Some(
                "inspect manual edits in the target file before rolling back or syncing".to_owned(),
            ),
        ),
        EditError::SupersededTransaction { .. } => (
            "superseded_transaction",
            Some("roll back the most recent transaction first".to_owned()),
        ),
        EditError::TransactionNotFound { .. } => (
            "transaction_not_found",
            Some("verify the transaction ID recorded in your Instep state directory".to_owned()),
        ),
        EditError::ProtectedTarget { .. } => (
            "protected_target",
            Some("never target credential files; use `--env-ref` or `--header-env`".to_owned()),
        ),
        EditError::Conflict { .. } => (
            "unowned_conflict",
            Some("remove or align the conflicting unmanaged entry, then retry".to_owned()),
        ),
        EditError::MissingSource { .. } => (
            "missing_input",
            Some(
                "ensure the declared source file exists on disk before running `instep sync`"
                    .to_owned(),
            ),
        ),
        _ => ("edit_error", None),
    }
}

fn classify_store_error(err: &StoreError) -> (&'static str, Option<String>) {
    match err {
        StoreError::SkillNotCached { .. } => (
            "skill_not_cached",
            Some("rerun `instep sync` without `--offline` to fetch the pinned commit".to_owned()),
        ),
        StoreError::DigestMismatch { .. } => (
            "lock_digest_mismatch",
            Some(
                "inspect upstream changes with `instep update` before updating `instep.lock`"
                    .to_owned(),
            ),
        ),
        StoreError::ProtectedPath { .. } | StoreError::SymlinkRejected { .. } => (
            "protected_target",
            Some("remove symlinks or protected filenames from the skill tree".to_owned()),
        ),
        _ => ("store_error", None),
    }
}

fn classify_skill_error(err: &SkillResolveError) -> (&'static str, Option<String>) {
    match err {
        SkillResolveError::NotFound { .. } => (
            "missing_input",
            Some("verify the local skill path exists on disk".to_owned()),
        ),
        SkillResolveError::ProtectedTarget { .. } => (
            "protected_target",
            Some("point skill sources away from credential files or directories".to_owned()),
        ),
        SkillResolveError::Collision { .. } => (
            "skill_collision",
            Some(
                "pass `--id <existing-id>` to update an existing source or remove one declaration"
                    .to_owned(),
            ),
        ),
        SkillResolveError::InvalidSkill { .. } | SkillResolveError::Io { .. } => {
            ("skill_error", None)
        }
    }
}

struct ManifestStatusState {
    manifests: StatusManifests,
    resolved_mcp_names: BTreeSet<String>,
    plan: Option<StatusPlanSummary>,
    plan_error: Option<String>,
    plan_error_exit_code: Option<u8>,
}

fn evaluate_manifest_and_plan_status(
    cli: &Cli,
    options: &DiscoverOptions,
    args: &StatusArgs,
    state_dir: &Path,
    detected_harnesses: &[HarnessId],
    unfinished_tx: Option<&str>,
) -> ManifestStatusState {
    let inputs = match load_manifest_inputs(cli, options, &args.manifest) {
        Ok(inputs) => inputs,
        Err(err)
            if err
                .chain()
                .any(|c| c.downcast_ref::<MissingInputError>().is_some()) =>
        {
            return ManifestStatusState {
                manifests: StatusManifests {
                    configured: false,
                    layers: Vec::new(),
                },
                resolved_mcp_names: BTreeSet::new(),
                plan: None,
                plan_error: None,
                plan_error_exit_code: None,
            };
        }
        Err(err) => {
            return ManifestStatusState {
                manifests: StatusManifests {
                    configured: true,
                    layers: Vec::new(),
                },
                resolved_mcp_names: BTreeSet::new(),
                plan: None,
                plan_error_exit_code: Some(exit_code_for_error(&err)),
                plan_error: Some(format!("{err:#}")),
            };
        }
    };

    let layers: Vec<String> = inputs
        .iter()
        .map(|i| format!("L{} {}", i.layer.rank(), i.label))
        .collect();
    let installed_set: BTreeSet<HarnessId> = detected_harnesses.iter().copied().collect();
    let facts = build_host_facts(options, &args.manifest, installed_set);
    let resolved_mcp_names = build_interpolation_vars(cli, options, &args.manifest, &inputs)
        .and_then(|vars| Ok(resolve_layers(&inputs, &facts, &vars)?))
        .map_or_default(|profile| profile.mcp.into_keys().collect());

    if unfinished_tx.is_some() {
        return ManifestStatusState {
            manifests: StatusManifests {
                configured: true,
                layers,
            },
            resolved_mcp_names,
            plan: None,
            plan_error: None,
            plan_error_exit_code: None,
        };
    }

    match build_filtered_plan(
        cli,
        options,
        &args.manifest,
        &args.store,
        state_dir,
        FetchPolicy::ReadOnlyCache,
        false,
    ) {
        Ok(plan) => ManifestStatusState {
            manifests: StatusManifests {
                configured: true,
                layers,
            },
            resolved_mcp_names,
            plan: Some(StatusPlanSummary {
                converged: plan.is_empty(),
                op_count: plan.ops.len(),
                skip_count: plan.skips.len(),
                ops: plan.ops,
                skips: plan.skips,
            }),
            plan_error: None,
            plan_error_exit_code: None,
        },
        Err(err) => ManifestStatusState {
            manifests: StatusManifests {
                configured: true,
                layers,
            },
            resolved_mcp_names,
            plan: None,
            plan_error_exit_code: Some(exit_code_for_error(&err)),
            plan_error: Some(format!("{err:#}")),
        },
    }
}

fn build_status_next_actions(
    unfinished_tx: Option<&str>,
    manifests_configured: bool,
    plan: Option<&StatusPlanSummary>,
    plan_error: Option<&str>,
    mcp: &StatusMcpAdoption,
    scan: &ScanReport,
) -> Vec<StatusNextAction> {
    let mut actions = Vec::new();
    if let Some(txid) = unfinished_tx {
        actions.push(StatusNextAction {
            priority: "high",
            command: Some("instep sync --resume".to_owned()),
            hint: format!("run `instep sync --resume` or `instep rollback {txid}`"),
            reason: format!("unfinished transaction {txid} blocks new writes"),
        });
        return actions;
    }
    if let Some(err) = plan_error {
        actions.push(StatusNextAction {
            priority: "high",
            command: None,
            hint: "fix the manifest or lockfile error reported in plan_error, then run `instep sync --dry-run`"
                .to_owned(),
            reason: sanitize_terminal_text(err),
        });
    } else if !manifests_configured {
        actions.push(StatusNextAction {
            priority: "high",
            command: Some("instep init --import".to_owned()),
            hint: "run `instep init --import`".to_owned(),
            reason: "import your existing setup read-only into starter profile.toml and local.toml"
                .to_owned(),
        });
    } else if let Some(p) = plan
        && !p.converged
    {
        actions.push(StatusNextAction {
            priority: "high",
            command: Some("instep sync".to_owned()),
            hint: "run `instep sync`".to_owned(),
            reason: format!(
                "reconcile {} pending projection operation(s) across clients",
                p.op_count
            ),
        });
    }

    if mcp.adoptable_count > 0 {
        actions.push(StatusNextAction {
            priority: "medium",
            command: Some("instep adopt mcp --all".to_owned()),
            hint: "run `instep adopt mcp --all`".to_owned(),
            reason: format!(
                "adopt {} unmanaged secret-free MCP server(s) ({})",
                mcp.adoptable_count,
                mcp.adoptable_names.join(", ")
            ),
        });
    }

    let mut seen_hints = BTreeSet::new();
    for finding in &scan.findings {
        if actions.len() >= 8 {
            break;
        }
        let hint = sanitize_terminal_text(&finding.next_action);
        if seen_hints.insert(hint.clone()) {
            actions.push(StatusNextAction {
                priority: "low",
                command: None,
                hint,
                reason: sanitize_terminal_text(&finding.summary),
            });
        }
    }
    actions
}

pub(crate) fn run_status(
    cli: &Cli,
    args: &StatusArgs,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    let unfinished_tx = find_unfinished_tx(&state_dir)?;
    let snapshot = discover_host(&options)?;
    let scan = diagnose(&snapshot);
    let detected_harnesses: Vec<HarnessId> = snapshot
        .harnesses
        .iter()
        .filter(|h| h.detected)
        .map(|h| h.harness)
        .collect();

    let manifest_state = evaluate_manifest_and_plan_status(
        cli,
        &options,
        args,
        &state_dir,
        &detected_harnesses,
        unfinished_tx.as_deref(),
    );

    let raw_mcp = discover_adoptable_mcp(&options)?;
    let adoptable_names: Vec<String> = raw_mcp
        .adoptable
        .into_iter()
        .filter(|s| !manifest_state.resolved_mcp_names.contains(&s.name))
        .map(|s| s.name)
        .collect();
    let conflicts: Vec<McpAdoptConflict> = raw_mcp
        .conflicts
        .into_iter()
        .filter(|c| !manifest_state.resolved_mcp_names.contains(&c.name))
        .collect();
    let mcp_adoption = StatusMcpAdoption {
        adoptable_count: adoptable_names.len(),
        conflict_count: conflicts.len(),
        adoptable_names,
        conflicts,
    };

    let next_actions = build_status_next_actions(
        unfinished_tx.as_deref(),
        manifest_state.manifests.configured,
        manifest_state.plan.as_ref(),
        manifest_state.plan_error.as_deref(),
        &mcp_adoption,
        &scan,
    );

    let has_actionable = scan.has_actionable_findings();
    let has_gaps = scan.has_unverified_gaps();
    let plan_drifted = manifest_state.plan.as_ref().is_some_and(|p| !p.converged);
    let plan_error_code = manifest_state.plan_error_exit_code;

    let report = StatusReport {
        schema: STATUS_SCHEMA_V1,
        host_id: scan.host_id,
        os: scan.os,
        arch: scan.arch,
        captured_at: scan.captured_at,
        detected_harnesses,
        unfinished_tx,
        manifests: manifest_state.manifests,
        scan: StatusScanSummary {
            shared_skill_count: scan.shared_skill_count,
            auto_skill_count: scan.auto_skill_count,
            manual_skill_count: scan.manual_skill_count,
            finding_count: scan.findings.len(),
            gap_count: scan.gaps.len(),
            findings: scan.findings,
            gaps: scan.gaps,
            harnesses: scan.harnesses,
        },
        plan: manifest_state.plan,
        plan_error: manifest_state.plan_error,
        mcp_adoption,
        next_actions,
    };

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_status(&report, &options.home_dir, stdout)?;
    }

    if report.unfinished_tx.is_some() {
        Ok(ExitCode::from(4))
    } else if let Some(code) = plan_error_code {
        Ok(ExitCode::from(code))
    } else if has_actionable || plan_drifted {
        Ok(ExitCode::from(1))
    } else if has_gaps {
        Ok(ExitCode::from(3))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn render_status(report: &StatusReport, home: &Path, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep status · host: {} ({}/{}) · mode: read-only",
        report.host_id, report.os, report.arch
    )?;
    writeln!(
        out,
        "observed: {} · harnesses: {}/{} detected · skills: {} ({} auto · {} manual)",
        report.captured_at,
        report.detected_harnesses.len(),
        report.scan.harnesses.len(),
        report.scan.shared_skill_count,
        report.scan.auto_skill_count,
        report.scan.manual_skill_count
    )?;
    if let Some(txid) = &report.unfinished_tx {
        writeln!(
            out,
            "WAL: UNFINISHED transaction {txid} (run `instep sync --resume` or `instep rollback {txid}`)"
        )?;
    }
    if report.manifests.configured {
        writeln!(
            out,
            "MANIFESTS: {} layer(s) ({})",
            report.manifests.layers.len(),
            report.manifests.layers.join(", ")
        )?;
    } else {
        writeln!(
            out,
            "MANIFESTS: none configured (run `instep init --import`)"
        )?;
    }
    if let Some(err) = &report.plan_error {
        writeln!(out, "PLAN ERROR: {}", sanitize_terminal_text(err))?;
    } else if let Some(plan) = &report.plan {
        if plan.converged {
            writeln!(out, "PLAN: converged (0 ops, {} skip(s))", plan.skip_count)?;
        } else {
            writeln!(
                out,
                "PLAN: {} pending op(s) · {} skip(s)",
                plan.op_count, plan.skip_count
            )?;
            for op in &plan.ops {
                let (tag, detail) = format_plan_op(op, home);
                writeln!(out, "  {tag:<9} {detail}")?;
            }
        }
    }
    writeln!(
        out,
        "SCAN: {} finding(s) · {} unverified gap(s) · MCP adoptable: {} ({} conflict(s))",
        report.scan.finding_count,
        report.scan.gap_count,
        report.mcp_adoption.adoptable_count,
        report.mcp_adoption.conflict_count
    )?;
    if !report.next_actions.is_empty() {
        writeln!(out)?;
        writeln!(out, "NEXT ACTIONS ({})", report.next_actions.len())?;
        for action in &report.next_actions {
            let label = action.command.as_deref().unwrap_or(&action.hint);
            writeln!(
                out,
                "  {:<6} {} — {}",
                action.priority.to_ascii_uppercase(),
                sanitize_terminal_text(label),
                sanitize_terminal_text(&action.reason)
            )?;
        }
    }
    writeln!(out)?;
    writeln!(out, "No files changed.")?;
    Ok(())
}

pub(crate) fn run_sync(cli: &Cli, args: &SyncArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    if args.dry_run && args.resume {
        bail!("--dry-run and --resume cannot be combined");
    }
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;

    if args.dry_run {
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
            args.offline,
        )?;
        let converged = plan.is_empty();
        if cli.json {
            let payload = SyncDryRunReport {
                schema: SYNC_SCHEMA_V1,
                dry_run: true,
                converged,
                op_count: plan.ops.len(),
                skip_count: plan.skips.len(),
                plan,
            };
            writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        } else {
            render_plan(&plan, &options.home_dir, stdout)?;
        }
        return if converged {
            Ok(ExitCode::SUCCESS)
        } else {
            Ok(ExitCode::from(1))
        };
    }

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
        let payload = SyncApplyReport {
            schema: SYNC_SCHEMA_V1,
            dry_run: false,
            noop: report.applied_ops == 0,
            resumed: report.resumed,
            txid: report.txid,
            applied_ops: report.applied_ops,
            skipped: report.skipped,
        };
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        render_apply_report(&report, stdout)?;
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_skill(cli: &Cli, args: &SkillArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    match &args.action {
        SkillAction::Show => {
            if cli.json {
                let payload = serde_json::json!({
                    "schema": SKILL_SCHEMA_V1,
                    "name": "instep",
                    "content": BUNDLED_INSTEP_SKILL_MD,
                });
                writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
            } else {
                stdout.write_all(BUNDLED_INSTEP_SKILL_MD.as_bytes())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        SkillAction::Install(install_args) => run_skill_install(cli, install_args, stdout),
    }
}

fn ensure_safe_skill_install_dir(raw_dir: &Path, resolved_dir: &Path, home: &Path) -> Result<()> {
    for candidate in [raw_dir, resolved_dir] {
        ensure_not_protected_target(candidate, home)?;
        ensure_not_mixed_state_non_slice(candidate, home)?;
        ensure_not_reserved_skill_dir(candidate, home)?;
    }
    if let Ok(meta) = fs::symlink_metadata(raw_dir)
        && (!meta.is_dir() || meta.file_type().is_symlink())
    {
        bail!(
            "refused to install skill into non-directory or symlink path {}",
            normalize_home_path(raw_dir, home)
        );
    }
    Ok(())
}

fn expand_raw_skill_target_dir(raw: Option<&PathBuf>, home: &Path) -> Result<PathBuf> {
    let Some(path) = raw else {
        return Ok(home.join(".agents").join("skills").join("instep"));
    };
    if let Some(s) = path.to_str() {
        if s == "~" {
            return Ok(home.to_path_buf());
        }
        if let Some(rest) = s.strip_prefix("~/") {
            return Ok(home.join(rest));
        }
    }
    if path.is_absolute() {
        Ok(path.clone())
    } else {
        Ok(std::env::current_dir()
            .context("could not determine current working directory")?
            .join(path))
    }
}

fn run_skill_install(
    cli: &Cli,
    args: &SkillInstallArgs,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let custom_target = args.target.is_some();
    let raw_target_dir = expand_raw_skill_target_dir(args.target.as_ref(), &options.home_dir)?;
    let target_dir = absolutize_path(&raw_target_dir)?;
    ensure_safe_skill_install_dir(&raw_target_dir, &target_dir, &options.home_dir)?;

    let skill_md_path = target_dir.join("SKILL.md");
    ensure_not_protected_target(&skill_md_path, &options.home_dir)?;
    ensure_not_mixed_state_non_slice(&skill_md_path, &options.home_dir)?;
    ensure_not_reserved_skill_dir(&skill_md_path, &options.home_dir)?;

    let mut changed = true;
    if let Ok(meta) = fs::symlink_metadata(&skill_md_path) {
        if meta.is_dir() {
            bail!(
                "refused to overwrite directory {}",
                normalize_home_path(&skill_md_path, &options.home_dir)
            );
        }
        if meta.file_type().is_symlink() {
            if !args.force {
                bail!(
                    "refused to overwrite symlink {}; pass --force to replace",
                    normalize_home_path(&skill_md_path, &options.home_dir)
                );
            }
            fs::remove_file(&skill_md_path)
                .with_context(|| format!("failed to remove symlink {}", skill_md_path.display()))?;
        } else {
            let existing = fs::read_to_string(&skill_md_path)
                .with_context(|| format!("failed to read existing {}", skill_md_path.display()))?;
            if existing == BUNDLED_INSTEP_SKILL_MD {
                changed = false;
            } else if !args.force {
                bail!(
                    "refused to overwrite modified {}; pass --force to replace",
                    normalize_home_path(&skill_md_path, &options.home_dir)
                );
            }
        }
    }

    if changed {
        write_file_atomically(&skill_md_path, BUNDLED_INSTEP_SKILL_MD)?;
    }

    let links = if custom_target {
        Vec::new()
    } else {
        link_installed_skill_for_detected_harnesses(&target_dir, &options.home_dir, args.force)
    };

    let norm_skill = normalize_home_path(&skill_md_path, &options.home_dir);
    let report = SkillInstallReport {
        schema: SKILL_INSTALL_SCHEMA_V1,
        name: "instep",
        skill_path: norm_skill.clone(),
        changed,
        links,
    };
    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        let verb = if changed { "installed" } else { "up to date" };
        writeln!(stdout, "instep skill install · {verb}: {norm_skill}")?;
        for link in &report.links {
            writeln!(
                stdout,
                "  {:<12} {:<11} {}",
                link.harness.as_str(),
                link.status,
                link.path
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
fn link_installed_skill_for_detected_harnesses(
    canonical_skill_dir: &Path,
    home: &Path,
    force: bool,
) -> Vec<SkillLinkOutcome> {
    let mut outcomes = Vec::new();
    let shared_skills = home.join(".agents").join("skills");
    let shared_canon = fs::canonicalize(&shared_skills).ok();
    let candidates = [
        (
            HarnessId::Claude,
            home.join(".claude"),
            home.join(".claude").join("skills"),
        ),
        (
            HarnessId::Antigravity,
            home.join(".gemini").join("config").join("skills"),
            home.join(".gemini").join("config").join("skills"),
        ),
    ];

    for (harness, detect_dir, skills_dir) in candidates {
        if !detect_dir.exists() {
            continue;
        }
        if shared_canon.is_some() && fs::canonicalize(&skills_dir).ok() == shared_canon {
            continue;
        }
        let link_path = skills_dir.join("instep");
        let norm_link = normalize_home_path(&link_path, home);
        if ensure_not_protected_target(&link_path, home).is_err()
            || ensure_not_mixed_state_non_slice(&link_path, home).is_err()
            || ensure_not_reserved_skill_dir(&link_path, home).is_err()
        {
            outcomes.push(SkillLinkOutcome {
                harness,
                path: norm_link,
                status: "skipped_protected",
            });
            continue;
        }
        let status =
            ensure_harness_skill_symlink(canonical_skill_dir, &skills_dir, &link_path, force)
                .unwrap_or("skipped_unwritable");
        outcomes.push(SkillLinkOutcome {
            harness,
            path: norm_link,
            status,
        });
    }
    outcomes
}

#[cfg(unix)]
fn ensure_harness_skill_symlink(
    canonical_skill_dir: &Path,
    skills_dir: &Path,
    link_path: &Path,
    force: bool,
) -> Result<&'static str> {
    if let Ok(meta) = fs::symlink_metadata(link_path) {
        if meta.file_type().is_symlink() {
            if fs::canonicalize(link_path).ok() == fs::canonicalize(canonical_skill_dir).ok() {
                return Ok("up_to_date");
            }
            if !force {
                return Ok("skipped_conflict");
            }
            fs::remove_file(link_path)
                .with_context(|| format!("failed to replace link {}", link_path.display()))?;
        } else {
            return Ok("skipped_conflict");
        }
    }
    fs::create_dir_all(skills_dir)
        .with_context(|| format!("failed to create {}", skills_dir.display()))?;
    std::os::unix::fs::symlink(canonical_skill_dir, link_path).with_context(|| {
        format!(
            "failed to symlink {} -> {}",
            link_path.display(),
            canonical_skill_dir.display()
        )
    })?;
    Ok("linked")
}

#[cfg(not(unix))]
fn link_installed_skill_for_detected_harnesses(
    _canonical_skill_dir: &Path,
    _home: &Path,
    _force: bool,
) -> Vec<SkillLinkOutcome> {
    Vec::new()
}

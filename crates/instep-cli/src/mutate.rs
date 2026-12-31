//! Agent-first manifest mutation commands: `adopt mcp`, `add skill|mcp|file`,
//! `remove skill|mcp|file|agent`, and git-aware `update`.
//!
//! Every manifest edit preserves comments via `toml_edit`, self-validates with
//! `parse_manifest_toml` + `resolve_layers` before touching disk, writes atomically,
//! and reconciles via the WAL unless `--no-sync` is passed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use instep_core::{
    HarnessId, LayerKind, ManifestInput, McpExposure, McpSpecTransport, ProjectionMode,
    ResolvedSkillSource, SkillOrigin, is_valid_env_var_name, looks_like_inline_secret_value,
    parse_manifest_toml, resolve_layers,
};
use instep_discover::{
    AdoptedMcpServer, DiscoverOptions, detect_installed_harnesses, discover_adoptable_mcp,
    normalize_home_path, resolve_local_skill_spec,
};
use instep_edit::{
    ApplyHooks, ApplyReport, EditError, FileManifestEdit, McpManifestEdit, RemovableResourceKind,
    SkillManifestEdit, apply_plan, ensure_not_mixed_state_non_slice, ensure_not_protected_target,
    ensure_not_reserved_skill_dir, find_unfinished_tx, manifest_remove_resource,
    manifest_update_skill_ref, manifest_upsert_file, manifest_upsert_mcp, manifest_upsert_skill,
    validate_mcp_transport_env_refs,
};
use instep_store::{
    DiscoveredGitSkill, FetchPolicy, GitRefTransition, InstepLock, LOCK_SCHEMA_V1, LockedSkill,
    SecurityDiffReport, StoreFetchOptions, diff_skill_trees, discover_skills_in_commit,
    ensure_bare_mirror_commit, materialize_skill_from_commit, parse_git_source, parse_lock,
    resolve_locked_skill, resolve_remote_ref_detailed, same_repo_url, serialize_lock,
    store_dir_for_digest,
};

use crate::git_skills::{
    merge_git_subpaths, resolve_cache_dir, select_locked_entries, try_verified_in_place_dir,
};
use crate::{
    Cli, ManifestArgs, MissingInputError, StoreArgs, absolutize_path, build_filtered_plan,
    build_host_facts, build_interpolation_vars, build_options, load_manifest_inputs,
    render_apply_report, render_update_review, resolve_config_dir, resolve_global_lock_path,
    resolve_state_dir, resolve_write_target_preserving_symlink, sanitize_terminal_text,
    write_file_atomically,
};

#[derive(Debug, Args)]
pub(crate) struct AdoptArgs {
    #[command(subcommand)]
    pub(crate) target: AdoptTarget,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AdoptTarget {
    /// Adopt secret-free OAuth/HTTP and clean stdio MCP servers from detected harnesses.
    Mcp(AdoptMcpArgs),
}

#[derive(Debug, Args)]
pub(crate) struct MutateManifestArgs {
    /// Path to the base profile manifest (default: `${XDG_CONFIG_HOME}/instep/profile.toml`).
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Path to the local-private manifest (default: `${XDG_CONFIG_HOME}/instep/local.toml`).
    #[arg(long)]
    pub(crate) local_manifest: Option<PathBuf>,
    /// Path to the repository manifest (default: `${CWD}/.agents/manifest.toml` if present).
    #[arg(long)]
    pub(crate) repo_manifest: Option<PathBuf>,
    /// Path to the gitignored repo-local manifest (default: `${CWD}/.agents/manifest.local.toml` if present).
    #[arg(long)]
    pub(crate) repo_local: Option<PathBuf>,
    /// Active profile name evaluated by `when.profile` predicates.
    #[arg(long)]
    pub(crate) profile_name: Option<String>,
    /// Active host role evaluated by `when.role` predicates (repeatable).
    #[arg(long = "role")]
    pub(crate) roles: Vec<String>,
    /// Explicit binary override `name=path` for `${BIN:<name>}` interpolation (repeatable).
    #[arg(long = "bin")]
    pub(crate) bins: Vec<String>,
}

impl MutateManifestArgs {
    fn to_manifest_args(&self) -> ManifestArgs {
        ManifestArgs {
            profile: self.profile.clone(),
            local: self.local_manifest.clone(),
            repo_manifest: self.repo_manifest.clone(),
            repo_local: self.repo_local.clone(),
            profile_name: self.profile_name.clone(),
            roles: self.roles.clone(),
            bins: self.bins.clone(),
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct MutateWriteArgs {
    /// Write into `local.toml` (`local_only = true`) instead of `profile.toml`.
    #[arg(long)]
    pub(crate) local: bool,
    /// Update manifests without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AdoptMcpArgs {
    /// Specific MCP server name to adopt (omit with `--all` to adopt every clean server, or omit both to preview).
    pub(crate) name: Option<String>,
    /// Adopt all clean, unambiguous MCP servers discovered across installed harnesses.
    #[arg(long)]
    pub(crate) all: bool,
    /// Override target harnesses for adopted MCP servers (repeatable).
    #[arg(long = "harness")]
    pub(crate) harnesses: Vec<HarnessId>,
    /// Project adopted MCP servers to every detected harness instead of only currently observed harnesses.
    #[arg(long, conflicts_with = "harnesses")]
    pub(crate) all_harnesses: bool,
    #[command(flatten)]
    pub(crate) write_opts: MutateWriteArgs,
    #[command(flatten)]
    pub(crate) manifest: MutateManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct AddArgs {
    #[command(subcommand)]
    pub(crate) target: AddTarget,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AddTarget {
    /// Pin and add a git or local `[[skills]]` source (runs SEC-001..SEC-010 before installing git skills).
    Skill(AddSkillArgs),
    /// Add or update a secret-free `[mcp.<name>]` server declaration.
    Mcp(AddMcpArgs),
    /// Add or update a `[[files]]` symlink or seed-once projection.
    File(AddFileArgs),
}

#[derive(Debug, Args)]
pub(crate) struct AddSkillArgs {
    /// Git source (`owner/repo`, GitHub `/tree/<ref>/<subpath>`, HTTPS/SSH URL) or local directory path.
    pub(crate) source: String,
    /// Explicit `[[skills]]` source identifier (defaults to repo or directory slug).
    #[arg(long)]
    pub(crate) id: Option<String>,
    /// Git branch, tag, or commit SHA to pin (defaults to URL ref or `HEAD`).
    #[arg(long = "ref")]
    pub(crate) git_ref: Option<String>,
    /// Relative subpath inside a git repository containing skills.
    #[arg(long)]
    pub(crate) subpath: Option<String>,
    /// Only include named skills from the source (repeatable).
    #[arg(long = "include")]
    pub(crate) include: Vec<String>,
    /// Exclude named skills from the source (repeatable).
    #[arg(long = "exclude")]
    pub(crate) exclude: Vec<String>,
    /// Rename an upstream skill `old=new` (repeatable).
    #[arg(long = "rename")]
    pub(crate) rename: Vec<String>,
    /// Restrict skill projection to specific harnesses (repeatable).
    #[arg(long = "harness")]
    pub(crate) harnesses: Vec<HarnessId>,
    /// Custom destination skills directory instead of `${HOME}/.agents/skills`.
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Write into `local.toml` (`local_only = true`) instead of `profile.toml`.
    #[arg(long)]
    pub(crate) local: bool,
    /// Approve reported `MEDIUM+` security findings after review.
    #[arg(long)]
    pub(crate) approve: bool,
    /// Update manifest and lockfile without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
    #[command(flatten)]
    pub(crate) manifest: MutateManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliMcpExposure {
    Direct,
    Deferred,
    Codemode,
}

impl From<CliMcpExposure> for McpExposure {
    fn from(value: CliMcpExposure) -> Self {
        match value {
            CliMcpExposure::Direct => Self::Direct,
            CliMcpExposure::Deferred => Self::Deferred,
            CliMcpExposure::Codemode => Self::Codemode,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct AddMcpArgs {
    /// Logical MCP server name under `[mcp.<name>]`.
    pub(crate) name: String,
    /// Credential-free remote HTTP(S) / OAuth MCP endpoint URL.
    #[arg(long, conflicts_with = "command", required_unless_present = "command")]
    pub(crate) url: Option<String>,
    /// Stdio MCP server executable command.
    #[arg(long, conflicts_with = "url", required_unless_present = "url")]
    pub(crate) command: Option<String>,
    /// Positional arguments passed to `--command` (repeatable).
    #[arg(long = "arg", requires = "command", allow_hyphen_values = true)]
    pub(crate) args: Vec<String>,
    /// Environment variable name referenced by stdio MCP (repeatable; variable name only, never value).
    #[arg(long = "env-ref", requires = "command")]
    pub(crate) env_refs: Vec<String>,
    /// HTTP header bound to an env var `Header=ENV_VAR` (repeatable; variable name only, never value).
    #[arg(long = "header-env", requires = "url")]
    pub(crate) header_envs: Vec<String>,
    /// Restrict projection to specific harnesses (repeatable; omit for all detected harnesses).
    #[arg(long = "harness")]
    pub(crate) harnesses: Vec<HarnessId>,
    /// Optional exposure mode (`direct`, `deferred`, `codemode`).
    #[arg(long, value_enum)]
    pub(crate) exposure: Option<CliMcpExposure>,
    /// Declare the server disabled (`enabled = false`).
    #[arg(long)]
    pub(crate) disabled: bool,
    /// Write into `local.toml` (`local_only = true`) instead of `profile.toml`.
    #[arg(long)]
    pub(crate) local: bool,
    /// Update manifest without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
    #[command(flatten)]
    pub(crate) manifest: MutateManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliProjectionMode {
    Symlink,
    SeedOnce,
}

impl From<CliProjectionMode> for ProjectionMode {
    fn from(value: CliProjectionMode) -> Self {
        match value {
            CliProjectionMode::Symlink => Self::Symlink,
            CliProjectionMode::SeedOnce => Self::SeedOnce,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct AddFileArgs {
    /// Source file path (supports `${HOME}`, `~`, `${PROFILE_DIR}`, `${LOCAL_DIR}`).
    pub(crate) source: String,
    /// Target destination path (supports `${HOME}`, `~`).
    pub(crate) target: String,
    /// Explicit `[[files]]` identifier (defaults to target filename stem).
    #[arg(long)]
    pub(crate) id: Option<String>,
    /// Projection mode (`symlink` or `seed-once`).
    #[arg(long, value_enum, default_value_t = CliProjectionMode::Symlink)]
    pub(crate) mode: CliProjectionMode,
    /// Optional OS filter (`macos`, `linux`, `windows`; repeatable).
    #[arg(long = "os")]
    pub(crate) os: Vec<String>,
    /// Write into `local.toml` (`local_only = true`) instead of `profile.toml`.
    #[arg(long)]
    pub(crate) local: bool,
    /// Update manifest without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
    #[command(flatten)]
    pub(crate) manifest: MutateManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliRemoveKind {
    Skill,
    Mcp,
    File,
    Agent,
}

impl CliRemoveKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::Mcp => "mcp",
            Self::File => "file",
            Self::Agent => "agent",
        }
    }
}

impl From<CliRemoveKind> for RemovableResourceKind {
    fn from(value: CliRemoveKind) -> Self {
        match value {
            CliRemoveKind::Skill => Self::Skill,
            CliRemoveKind::Mcp => Self::Mcp,
            CliRemoveKind::File => Self::File,
            CliRemoveKind::Agent => Self::Agent,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct RemoveArgs {
    /// Resource kind to remove (`skill`, `mcp`, `file`, `agent`).
    #[arg(value_enum)]
    pub(crate) kind: CliRemoveKind,
    /// Resource identifier (`id` or server/agent name).
    pub(crate) id: String,
    /// Edit `local.toml` instead of `profile.toml`.
    #[arg(long)]
    pub(crate) local: bool,
    /// Update manifest without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
    #[command(flatten)]
    pub(crate) manifest: MutateManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct UpdateManifestArgs {
    /// Restrict update check to one pinned git `[[skills]]` source ID.
    #[arg(long)]
    pub(crate) skill: Option<String>,
    /// Override upstream git branch or tag resolved during manifest update.
    #[arg(long = "ref")]
    pub(crate) target_ref: Option<String>,
    /// Update manifest and lockfile without running `apply` immediately.
    #[arg(long)]
    pub(crate) no_sync: bool,
    #[command(flatten)]
    pub(crate) manifest: ManifestArgs,
    #[command(flatten)]
    pub(crate) store: StoreArgs,
    /// Directory storing the ownership ledger and WAL journals (default: `${XDG_STATE_HOME}/instep`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
}

fn target_manifest_path(
    cli: &Cli,
    manifest: &ManifestArgs,
    home: &Path,
    local: bool,
) -> Result<(PathBuf, LayerKind)> {
    let config_dir = resolve_config_dir(cli, None, home)?;
    if local {
        let path = match &manifest.local {
            Some(p) => absolutize_path(p)?,
            None => config_dir.join("local.toml"),
        };
        Ok((path, LayerKind::LocalPrivate))
    } else {
        let path = match &manifest.profile {
            Some(p) => absolutize_path(p)?,
            None => config_dir.join("profile.toml"),
        };
        Ok((path, LayerKind::Base))
    }
}

fn ensure_safe_manifest_write_path(path: &Path, home: &Path) -> Result<()> {
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)?;
    ensure_not_reserved_skill_dir(path, home)?;
    Ok(())
}

fn read_optional_manifest(path: &Path, home: &Path) -> Result<Option<String>> {
    ensure_safe_manifest_write_path(path, home)?;
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn validate_candidate_manifest(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest_args: &ManifestArgs,
    target_path: &Path,
    target_layer: LayerKind,
    candidate_toml: &str,
) -> Result<instep_core::ResolvedProfile> {
    let label = normalize_home_path(target_path, &options.home_dir);
    let parsed = parse_manifest_toml(candidate_toml, &label)?;
    let harnesses_installed = detect_installed_harnesses(options)?;
    let mut inputs = match load_manifest_inputs(cli, options, manifest_args) {
        Ok(list) => list,
        Err(err)
            if err
                .chain()
                .any(|c| c.downcast_ref::<MissingInputError>().is_some()) =>
        {
            Vec::new()
        }
        Err(err) => return Err(err),
    };
    inputs.retain(|i| i.layer != target_layer);
    inputs.push(ManifestInput {
        layer: target_layer,
        label,
        manifest: parsed,
    });
    inputs.sort_by_key(|i| i.layer);
    let facts = build_host_facts(options, manifest_args, harnesses_installed);
    let vars = build_interpolation_vars(cli, options, manifest_args, &inputs)?;
    Ok(resolve_layers(&inputs, &facts, &vars)?)
}

/// Tracks pre-images of all manifests and lockfiles written during a mutation command so any
/// write error or pre-WAL reconcile failure restores every file atomically (including symlinked
/// dotfiles targets).
struct FileSnapshotGuard {
    snapshots: Vec<(PathBuf, Option<String>)>,
}

impl FileSnapshotGuard {
    const fn new() -> Self {
        Self {
            snapshots: Vec::new(),
        }
    }

    fn record_and_write(&mut self, path: &Path, content: &str) -> Result<()> {
        let write_target = resolve_write_target_preserving_symlink(path)?;
        if !self.snapshots.iter().any(|(p, _)| p == &write_target) {
            let prev = match fs::read_to_string(&write_target) {
                Ok(text) => Some(text),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to snapshot {} before writing",
                            write_target.display()
                        )
                    });
                }
            };
            self.snapshots.push((write_target.clone(), prev));
        }
        write_file_atomically(&write_target, content)
    }

    fn rollback(self) {
        for (target, prev) in self.snapshots.into_iter().rev() {
            if let Some(old) = prev {
                let _ = write_file_atomically(&target, &old);
            } else {
                let _ = fs::remove_file(&target);
            }
        }
    }
}

fn reconcile_or_rollback(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest: &ManifestArgs,
    store: &StoreArgs,
    state_dir: &Path,
    no_sync: bool,
    guard: FileSnapshotGuard,
) -> Result<Option<ApplyReport>> {
    match maybe_reconcile(cli, options, manifest, store, state_dir, no_sync) {
        Ok(rep) => Ok(rep),
        Err(err) => {
            if find_unfinished_tx(state_dir).ok().flatten().is_none() {
                guard.rollback();
            }
            Err(err)
        }
    }
}

fn allocate_unique_slug(base: &str, used: &BTreeSet<String>) -> String {
    if !used.contains(base) {
        return base.to_owned();
    }
    let mut n = 2_usize;
    loop {
        let cand = format!("{base}-{n}");
        if !used.contains(&cand) {
            return cand;
        }
        n = n.saturating_add(1);
    }
}

struct LayerUsedIds {
    skills: BTreeSet<String>,
    files: BTreeSet<String>,
    file_targets: BTreeMap<String, String>,
}

fn collect_used_ids_across_layers(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest_args: &ManifestArgs,
    current_toml: Option<&str>,
) -> LayerUsedIds {
    let mut skills = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut file_targets = BTreeMap::new();
    let mut record = |m: &instep_core::ManifestFile| {
        for s in &m.skills {
            skills.insert(s.id.clone());
        }
        for f in &m.files {
            files.insert(f.id.clone());
            file_targets
                .entry(f.target.clone())
                .or_insert_with(|| f.id.clone());
        }
        for ov in &m.overlays {
            for s in &ov.skills {
                skills.insert(s.id.clone());
            }
            for f in &ov.files {
                files.insert(f.id.clone());
                file_targets
                    .entry(f.target.clone())
                    .or_insert_with(|| f.id.clone());
            }
        }
    };
    if let Ok(inputs) = load_manifest_inputs(cli, options, manifest_args) {
        for inp in &inputs {
            record(&inp.manifest);
        }
    }
    if let Some(raw) = current_toml
        && let Ok(parsed) = parse_manifest_toml(raw, "<manifest>")
    {
        record(&parsed);
    }
    LayerUsedIds {
        skills,
        files,
        file_targets,
    }
}

fn resolve_default_skill_id(
    current_toml: Option<&str>,
    used_across_layers: &BTreeSet<String>,
    base_slug: &str,
    new_source: &SkillOrigin,
    include: &[String],
    exclude: &[String],
    rename: &BTreeMap<String, String>,
) -> String {
    if let Some(raw) = current_toml
        && let Ok(parsed) = parse_manifest_toml(raw, "<manifest>")
    {
        for existing in &parsed.skills {
            let same_origin = match (&existing.source, new_source) {
                (
                    SkillOrigin::Git {
                        url: u1,
                        subpath: s1,
                        ..
                    },
                    SkillOrigin::Git {
                        url: u2,
                        subpath: s2,
                        ..
                    },
                ) => same_repo_url(u1, u2) && s1 == s2,
                (SkillOrigin::Local { path: p1 }, SkillOrigin::Local { path: p2 }) => p1 == p2,
                _ => false,
            };
            if same_origin
                && existing.include == include
                && existing.exclude == exclude
                && existing.rename == *rename
            {
                return existing.id.clone();
            }
        }
    }
    allocate_unique_slug(base_slug, used_across_layers)
}

fn resolve_default_file_id(
    current_toml: Option<&str>,
    used: &LayerUsedIds,
    base_slug: &str,
    target: &str,
) -> String {
    if let Some(raw) = current_toml
        && let Ok(parsed) = parse_manifest_toml(raw, "<manifest>")
        && let Some(existing) = parsed.files.iter().find(|f| f.target == target)
    {
        return existing.id.clone();
    }
    if let Some(existing_id) = used.file_targets.get(target) {
        return existing_id.clone();
    }
    allocate_unique_slug(base_slug, &used.files)
}

fn precheck_wal_for_sync(state_dir: &Path, no_sync: bool) -> Result<()> {
    if !no_sync && let Some(txid) = find_unfinished_tx(state_dir)? {
        return Err(EditError::UnfinishedTransaction { txid }.into());
    }
    Ok(())
}

fn maybe_reconcile(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest: &ManifestArgs,
    store: &StoreArgs,
    state_dir: &Path,
    no_sync: bool,
) -> Result<Option<ApplyReport>> {
    if no_sync {
        return Ok(None);
    }
    let plan = build_filtered_plan(
        cli,
        options,
        manifest,
        store,
        state_dir,
        FetchPolicy::FetchMissing,
        false,
    )?;
    let report = apply_plan(
        &plan,
        state_dir,
        &options.home_dir,
        false,
        &ApplyHooks::default(),
    )?;
    Ok(Some(report))
}

fn load_or_empty_lock(path: &Path, home: &Path) -> Result<InstepLock> {
    ensure_safe_manifest_write_path(path, home)?;
    match fs::read_to_string(path) {
        Ok(raw) => Ok(parse_lock(&raw)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(InstepLock {
            schema: LOCK_SCHEMA_V1.to_owned(),
            skills: BTreeMap::new(),
        }),
        Err(e) => Err(e.into()),
    }
}

fn slugify_id(raw: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_end_matches('-');
    if trimmed.is_empty() {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn expand_tilde_to_home_token(raw: &str) -> String {
    if raw == "~" {
        "${HOME}".to_owned()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        format!("${{HOME}}/{rest}")
    } else {
        raw.to_owned()
    }
}

fn parse_rename_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in pairs {
        let Some((from, to)) = entry.split_once('=') else {
            bail!("invalid --rename '{entry}': expected '<upstream>=<installed>'");
        };
        if from.trim().is_empty() || to.trim().is_empty() {
            bail!("invalid --rename '{entry}': names must not be empty");
        }
        map.insert(from.trim().to_owned(), to.trim().to_owned());
    }
    Ok(map)
}

fn parse_header_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in pairs {
        let Some((header, var)) = entry.split_once('=') else {
            bail!("invalid --header-env: expected '<Header>=<ENV_VAR>'");
        };
        let header = header.trim();
        let var = var.trim();
        if header.is_empty() || !is_valid_env_var_name(var) || looks_like_inline_secret_value(var) {
            bail!(
                "invalid --header-env for header '{header}': header must be non-empty and value must be a POSIX env var name (never a literal secret)"
            );
        }
        map.insert(header.to_owned(), var.to_owned());
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// `instep adopt mcp`
// ---------------------------------------------------------------------------

pub(crate) fn run_adopt(cli: &Cli, args: &AdoptArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    match &args.target {
        AdoptTarget::Mcp(mcp_args) => run_adopt_mcp(cli, mcp_args, stdout),
    }
}

fn run_adopt_mcp(cli: &Cli, args: &AdoptMcpArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let report = discover_adoptable_mcp(&options)?;

    // Preview mode when neither `<name>` nor `--all` is supplied.
    if args.name.is_none() && !args.all {
        if cli.json {
            writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
        } else {
            render_adopt_mcp_preview(&report, stdout)?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    let selected: Vec<&AdoptedMcpServer> = if let Some(name) = args.name.as_deref() {
        if let Some(srv) = report.adoptable.iter().find(|s| s.name == name) {
            vec![srv]
        } else if let Some(conflict) = report.conflicts.iter().find(|c| c.name == name) {
            bail!(
                "cannot auto-adopt MCP server '{name}': {} ({})",
                conflict.detail,
                conflict.next_action
            );
        } else {
            return Err(anyhow::Error::new(MissingInputError(format!(
                "MCP server '{name}' was not found on any detected harness"
            ))));
        }
    } else {
        report.adoptable.iter().collect()
    };

    let manifest_args = args.manifest.to_manifest_args();
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.write_opts.no_sync)?;
    let (manifest_path, layer) = target_manifest_path(
        cli,
        &manifest_args,
        &options.home_dir,
        args.write_opts.local,
    )?;
    let mut rendered = read_optional_manifest(&manifest_path, &options.home_dir)?;

    let mut adopted_names = Vec::with_capacity(selected.len());
    for srv in &selected {
        let harnesses = if args.all_harnesses {
            Vec::new()
        } else if !args.harnesses.is_empty() {
            let mut h = args.harnesses.clone();
            h.sort();
            h.dedup();
            h
        } else {
            srv.harnesses.clone()
        };
        let edit = McpManifestEdit {
            name: srv.name.clone(),
            transport: srv.transport.clone(),
            harnesses,
            exposure: srv.exposure,
            enabled: srv.enabled,
            local_only: args.write_opts.local,
        };
        rendered = Some(manifest_upsert_mcp(
            rendered.as_deref(),
            &edit,
            args.write_opts.local,
        )?);
        adopted_names.push(srv.name.clone());
    }

    let apply_report = if let Some(text) = rendered.filter(|_| !adopted_names.is_empty()) {
        validate_candidate_manifest(cli, &options, &manifest_args, &manifest_path, layer, &text)?;
        let mut guard = FileSnapshotGuard::new();
        if let Err(err) = guard.record_and_write(&manifest_path, &text) {
            guard.rollback();
            return Err(err);
        }
        reconcile_or_rollback(
            cli,
            &options,
            &manifest_args,
            &args.store,
            &state_dir,
            args.write_opts.no_sync,
            guard,
        )?
    } else {
        None
    };

    let norm_manifest = normalize_home_path(&manifest_path, &options.home_dir);
    render_adopt_mcp_result(
        cli.json,
        &norm_manifest,
        &adopted_names,
        &report.conflicts,
        apply_report.as_ref(),
        stdout,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn render_adopt_mcp_result(
    json: bool,
    norm_manifest: &str,
    adopted_names: &[String],
    conflicts: &[instep_discover::McpAdoptConflict],
    apply_report: Option<&ApplyReport>,
    stdout: &mut impl Write,
) -> Result<()> {
    if json {
        let payload = serde_json::json!({
            "manifest_path": norm_manifest,
            "adopted": adopted_names,
            "conflicts": conflicts,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep adopt mcp · adopted {} server(s) into {norm_manifest}",
            adopted_names.len()
        )?;
        for name in adopted_names {
            writeln!(stdout, "  + [mcp.{name}]")?;
        }
        if !conflicts.is_empty() {
            writeln!(
                stdout,
                "  skipped {} conflict(s) (run `instep adopt mcp` for details)",
                conflicts.len()
            )?;
        }
        if let Some(rep) = apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(())
}

fn render_adopt_mcp_preview(
    report: &instep_discover::McpAdoptReport,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "instep adopt mcp · adoptable: {} · conflicts: {}",
        report.adoptable.len(),
        report.conflicts.len()
    )?;
    for srv in &report.adoptable {
        let harnesses: Vec<&str> = srv.harnesses.iter().map(|h| h.as_str()).collect();
        let detail = match &srv.transport {
            McpSpecTransport::Http { url, .. } => format!("http {url}"),
            McpSpecTransport::Stdio {
                command, env_refs, ..
            } => {
                if env_refs.is_empty() {
                    format!("stdio {command}")
                } else {
                    format!("stdio {command} (env_refs: {})", env_refs.join(", "))
                }
            }
        };
        writeln!(
            out,
            "  ADOPT     {:<18} {} [{}]",
            sanitize_terminal_text(&srv.name),
            sanitize_terminal_text(&detail),
            harnesses.join(",")
        )?;
    }
    for c in &report.conflicts {
        writeln!(
            out,
            "  CONFLICT  {:<18} {} (next: {})",
            sanitize_terminal_text(&c.name),
            sanitize_terminal_text(&c.detail),
            sanitize_terminal_text(&c.next_action)
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// `instep add skill | mcp | file`
// ---------------------------------------------------------------------------

pub(crate) fn run_add(cli: &Cli, args: &AddArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    match &args.target {
        AddTarget::Skill(a) => run_add_skill(cli, a, stdout),
        AddTarget::Mcp(a) => run_add_mcp(cli, a, stdout),
        AddTarget::File(a) => run_add_file(cli, a, stdout),
    }
}

fn is_local_skill_source_arg(raw: &str) -> bool {
    raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with("~/")
        || raw == "~"
        || raw.starts_with("${")
}

fn run_add_skill(cli: &Cli, args: &AddSkillArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let manifest_args = args.manifest.to_manifest_args();
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.no_sync)?;
    let (manifest_path, layer) =
        target_manifest_path(cli, &manifest_args, &options.home_dir, args.local)?;
    let rename = parse_rename_pairs(&args.rename)?;

    let ctx = AddTargetCtx {
        options: &options,
        manifest_args: &manifest_args,
        state_dir: &state_dir,
        manifest_path: &manifest_path,
        layer,
    };
    if is_local_skill_source_arg(&args.source) {
        return run_add_local_skill(cli, args, &ctx, rename, stdout);
    }

    run_add_git_skill(cli, args, &ctx, rename, stdout)
}

fn check_local_source_path_safe(path: &str, home: &Path) -> Result<()> {
    if !path.contains("${") {
        let p = Path::new(path);
        if p.is_absolute() {
            ensure_safe_manifest_write_path(p, home)?;
        }
    }
    Ok(())
}

struct AddTargetCtx<'a> {
    options: &'a DiscoverOptions,
    manifest_args: &'a ManifestArgs,
    state_dir: &'a Path,
    manifest_path: &'a Path,
    layer: LayerKind,
}

fn run_add_local_skill(
    cli: &Cli,
    args: &AddSkillArgs,
    ctx: &AddTargetCtx<'_>,
    rename: BTreeMap<String, String>,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let raw_path = expand_tilde_to_home_token(&args.source);
    let stored_path = if raw_path.starts_with("./") || raw_path.starts_with("../") {
        let abs = absolutize_path(Path::new(&raw_path))?;
        ensure_safe_manifest_write_path(&abs, &ctx.options.home_dir)?;
        normalize_home_path(&abs, &ctx.options.home_dir)
    } else {
        check_local_source_path_safe(&raw_path, &ctx.options.home_dir)?;
        raw_path
    };
    let current = read_optional_manifest(ctx.manifest_path, &ctx.options.home_dir)?;
    let origin = SkillOrigin::Local {
        path: stored_path.clone(),
    };
    let id = args.id.clone().unwrap_or_else(|| {
        let used =
            collect_used_ids_across_layers(cli, ctx.options, ctx.manifest_args, current.as_deref());
        let leaf = Path::new(&stored_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("local-skills");
        resolve_default_skill_id(
            current.as_deref(),
            &used.skills,
            &slugify_id(leaf),
            &origin,
            &args.include,
            &args.exclude,
            &rename,
        )
    });
    let mut harnesses = args.harnesses.clone();
    harnesses.sort();
    harnesses.dedup();
    let edit = SkillManifestEdit {
        id: id.clone(),
        source: origin,
        include: args.include.clone(),
        exclude: args.exclude.clone(),
        rename,
        harnesses,
        target: args.target.as_deref().map(expand_tilde_to_home_token),
        local_only: args.local,
    };
    let rendered = manifest_upsert_skill(current.as_deref(), &edit, args.local)?;
    let resolved = validate_candidate_manifest(
        cli,
        ctx.options,
        ctx.manifest_args,
        ctx.manifest_path,
        ctx.layer,
        &rendered,
    )?;
    if let Some(spec) = resolved.skills.get(&id) {
        let _ = resolve_local_skill_spec(spec, &ctx.options.home_dir, None)?;
    }
    let mut guard = FileSnapshotGuard::new();
    if let Err(err) = guard.record_and_write(ctx.manifest_path, &rendered) {
        guard.rollback();
        return Err(err);
    }
    let apply_report = reconcile_or_rollback(
        cli,
        ctx.options,
        ctx.manifest_args,
        &args.store,
        ctx.state_dir,
        args.no_sync,
        guard,
    )?;
    let norm_manifest = normalize_home_path(ctx.manifest_path, &ctx.options.home_dir);
    if cli.json {
        let payload = serde_json::json!({
            "id": id,
            "kind": "local",
            "path": stored_path,
            "manifest_path": norm_manifest,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep add skill · added local source '{id}' ({stored_path}) to {norm_manifest}"
        )?;
        if let Some(rep) = &apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn filter_discovered_git_skills(
    discovered: &[DiscoveredGitSkill],
    include: &[String],
    exclude: &[String],
    rename: &BTreeMap<String, String>,
) -> Result<Vec<(String, DiscoveredGitSkill)>> {
    let by_name: BTreeMap<&str, &DiscoveredGitSkill> =
        discovered.iter().map(|d| (d.name.as_str(), d)).collect();
    let exclude_set: BTreeSet<&str> = exclude.iter().map(String::as_str).collect();
    let mut selected = Vec::new();
    let mut seen_out = BTreeSet::new();

    if include.is_empty() {
        for d in discovered {
            if exclude_set.contains(d.name.as_str()) {
                continue;
            }
            let out_name = rename
                .get(&d.name)
                .cloned()
                .unwrap_or_else(|| d.name.clone());
            if !seen_out.insert(out_name.clone()) {
                bail!("duplicate output skill name '{out_name}'");
            }
            selected.push((out_name, d.clone()));
        }
    } else {
        for name in include {
            if exclude_set.contains(name.as_str()) {
                continue;
            }
            let Some(d) = by_name.get(name.as_str()) else {
                let avail: Vec<&str> = by_name.keys().copied().collect();
                bail!(
                    "skill '{name}' not found in repository (available: {})",
                    avail.join(", ")
                );
            };
            let out_name = rename.get(name).cloned().unwrap_or_else(|| name.clone());
            if !seen_out.insert(out_name.clone()) {
                bail!("duplicate output skill name '{out_name}'");
            }
            selected.push((out_name, (*d).clone()));
        }
    }

    if selected.is_empty() {
        bail!("no skills matched in repository");
    }
    Ok(selected)
}

struct StagedGitAdd {
    id: String,
    repo_url: String,
    commit: String,
    requested_ref: Option<String>,
    effective_subpath: Option<String>,
    staged: Vec<(
        String,
        DiscoveredGitSkill,
        instep_store::MaterializedStoreEntry,
    )>,
    any_requires_approval: bool,
}

fn run_add_git_skill(
    cli: &Cli,
    args: &AddSkillArgs,
    ctx: &AddTargetCtx<'_>,
    rename: BTreeMap<String, String>,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let parsed = parse_git_source(&args.source)?;
    let effective_subpath = merge_git_subpaths(
        "add-skill",
        args.subpath.as_deref(),
        parsed.subpath.as_deref(),
    )?;
    let requested_ref = args.git_ref.as_deref().or(parsed.git_ref.as_deref());

    let cache_dir = resolve_cache_dir(
        args.store.cache_dir.as_ref(),
        cli.home.is_some(),
        &ctx.options.home_dir,
    )?;
    let fetch_opts = StoreFetchOptions::new(cache_dir);
    let resolved_ref = resolve_remote_ref_detailed(&parsed.repo_url, requested_ref, &fetch_opts)?;
    let commit = resolved_ref.commit;
    let mirror_dir = ensure_bare_mirror_commit(&parsed.repo_url, &commit, &fetch_opts)?;
    let discovered = discover_skills_in_commit(
        &mirror_dir,
        &commit,
        effective_subpath.as_deref(),
        &parsed.repo_url,
        &fetch_opts,
    )?;
    let selected =
        filter_discovered_git_skills(&discovered, &args.include, &args.exclude, &rename)?;

    let empty_base = tempfile::tempdir().context("failed to create empty review baseline")?;
    let mut staged = Vec::with_capacity(selected.len());
    let mut reviews: Vec<(String, SecurityDiffReport)> = Vec::new();
    let mut any_requires_approval = false;

    for (out_name, item) in selected {
        let mat = materialize_skill_from_commit(
            &mirror_dir,
            &commit,
            &item.skill_path,
            None,
            &fetch_opts,
        )?;
        let report = diff_skill_trees(empty_base.path(), &mat.store_dir, None)?;
        if report.requires_approval() {
            any_requires_approval = true;
        }
        reviews.push((out_name.clone(), report));
        staged.push((out_name, item, mat));
    }

    if any_requires_approval && !args.approve {
        render_blocked_security_reviews(cli.json, &reviews, stdout)?;
        return Ok(ExitCode::from(2));
    }

    let current = read_optional_manifest(ctx.manifest_path, &ctx.options.home_dir)?;
    let git_origin = SkillOrigin::Git {
        url: parsed.repo_url.clone(),
        git_ref: commit.clone(),
        subpath: effective_subpath.clone(),
    };
    let id = args.id.clone().unwrap_or_else(|| {
        let used =
            collect_used_ids_across_layers(cli, ctx.options, ctx.manifest_args, current.as_deref());
        let slug_src = parsed
            .repo_url
            .trim_end_matches(".git")
            .rsplit('/')
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("-");
        resolve_default_skill_id(
            current.as_deref(),
            &used.skills,
            &slugify_id(&slug_src),
            &git_origin,
            &args.include,
            &args.exclude,
            &rename,
        )
    });

    commit_added_git_skill(
        cli,
        args,
        ctx,
        rename,
        StagedGitAdd {
            id,
            repo_url: parsed.repo_url,
            commit,
            requested_ref: Some(resolved_ref.full_ref),
            effective_subpath,
            staged,
            any_requires_approval,
        },
        stdout,
    )
}

fn commit_added_git_skill(
    cli: &Cli,
    args: &AddSkillArgs,
    ctx: &AddTargetCtx<'_>,
    rename: BTreeMap<String, String>,
    added: StagedGitAdd,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let mut harnesses = args.harnesses.clone();
    harnesses.sort();
    harnesses.dedup();
    let edit = SkillManifestEdit {
        id: added.id.clone(),
        source: SkillOrigin::Git {
            url: added.repo_url.clone(),
            git_ref: added.commit.clone(),
            subpath: added.effective_subpath,
        },
        include: args.include.clone(),
        exclude: args.exclude.clone(),
        rename,
        harnesses,
        target: args.target.as_deref().map(expand_tilde_to_home_token),
        local_only: args.local,
    };

    let current = read_optional_manifest(ctx.manifest_path, &ctx.options.home_dir)?;
    let rendered_manifest = manifest_upsert_skill(current.as_deref(), &edit, args.local)?;
    validate_candidate_manifest(
        cli,
        ctx.options,
        ctx.manifest_args,
        ctx.manifest_path,
        ctx.layer,
        &rendered_manifest,
    )?;

    let lock_path =
        resolve_global_lock_path(cli, ctx.manifest_args, &args.store, &ctx.options.home_dir)?;
    let mut lock = load_or_empty_lock(&lock_path, &ctx.options.home_dir)?;
    for (out_name, item, _) in &added.staged {
        if let Some(existing) = lock.skills.get(out_name)
            && !same_repo_url(&existing.source_url, &added.repo_url)
        {
            bail!(
                "skill '{out_name}' is already pinned in instep.lock from {}; pass --rename {}=<new-name> to avoid overwriting it",
                existing.source_url,
                item.name
            );
        }
    }
    let mut added_names = Vec::with_capacity(added.staged.len());
    for (out_name, item, mat) in added.staged {
        lock.skills.insert(
            out_name.clone(),
            LockedSkill {
                source_url: added.repo_url.clone(),
                git_ref: added.requested_ref.clone(),
                commit: added.commit.clone(),
                skill_path: item.skill_path,
                tree_digest: mat.snapshot.tree_digest,
                disable_model_invocation: mat.snapshot.disable_model_invocation,
                allowed_tools: mat.snapshot.allowed_tools,
                description_bytes: mat.snapshot.description_bytes,
                scripts: mat.snapshot.scripts,
            },
        );
        added_names.push(out_name);
    }
    let rendered_lock = serialize_lock(&lock)?;
    let mut guard = FileSnapshotGuard::new();
    if let Err(err) = guard
        .record_and_write(&lock_path, &rendered_lock)
        .and_then(|()| guard.record_and_write(ctx.manifest_path, &rendered_manifest))
    {
        guard.rollback();
        return Err(err);
    }

    let apply_report = reconcile_or_rollback(
        cli,
        ctx.options,
        ctx.manifest_args,
        &args.store,
        ctx.state_dir,
        args.no_sync,
        guard,
    )?;
    let norm_manifest = normalize_home_path(ctx.manifest_path, &ctx.options.home_dir);
    let norm_lock = normalize_home_path(&lock_path, &ctx.options.home_dir);
    render_added_git_skill(
        cli.json,
        &AddedGitSkillView {
            id: &added.id,
            repo_url: &added.repo_url,
            commit: &added.commit,
            skills: &added_names,
            manifest_path: &norm_manifest,
            lock_path: &norm_lock,
            approved: !added.any_requires_approval || args.approve,
            apply: apply_report.as_ref(),
        },
        stdout,
    )?;
    Ok(ExitCode::SUCCESS)
}

struct AddedGitSkillView<'a> {
    id: &'a str,
    repo_url: &'a str,
    commit: &'a str,
    skills: &'a [String],
    manifest_path: &'a str,
    lock_path: &'a str,
    approved: bool,
    apply: Option<&'a ApplyReport>,
}

fn render_added_git_skill(
    json: bool,
    view: &AddedGitSkillView<'_>,
    stdout: &mut impl Write,
) -> Result<()> {
    if json {
        let payload = serde_json::json!({
            "id": view.id,
            "kind": "git",
            "repo_url": view.repo_url,
            "commit": view.commit,
            "skills": view.skills,
            "manifest_path": view.manifest_path,
            "lock_path": view.lock_path,
            "approved": view.approved,
            "apply": view.apply,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep add skill · pinned '{}' @ {} ({} skill(s)) · wrote {} and {}",
            view.id,
            view.commit.get(..12).unwrap_or(view.commit),
            view.skills.len(),
            view.manifest_path,
            view.lock_path
        )?;
        if let Some(rep) = view.apply {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(())
}

fn render_blocked_security_reviews(
    json: bool,
    reviews: &[(String, SecurityDiffReport)],
    stdout: &mut impl Write,
) -> Result<()> {
    if json {
        let items: Vec<serde_json::Value> = reviews
            .iter()
            .filter(|(_, r)| r.requires_approval())
            .map(|(skill, r)| {
                serde_json::json!({
                    "skill": skill,
                    "old_digest": r.old_digest,
                    "new_digest": r.new_digest,
                    "requires_approval": true,
                    "approved": false,
                    "findings": r.findings,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "requires_approval": true,
            "approved": false,
            "reviews": items,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        for (skill, report) in reviews {
            if report.requires_approval() {
                writeln!(stdout, "=== security review: {skill} ===")?;
                render_update_review(report, false, stdout)?;
            }
        }
    }
    Ok(())
}

fn run_add_mcp(cli: &Cli, args: &AddMcpArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let manifest_args = args.manifest.to_manifest_args();
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.no_sync)?;
    let (manifest_path, layer) =
        target_manifest_path(cli, &manifest_args, &options.home_dir, args.local)?;

    let transport = if let Some(url) = &args.url {
        let header_env_refs = parse_header_env_pairs(&args.header_envs)?;
        McpSpecTransport::Http {
            url: url.clone(),
            header_env_refs,
        }
    } else if let Some(command) = &args.command {
        for var in &args.env_refs {
            if !is_valid_env_var_name(var) || looks_like_inline_secret_value(var) {
                bail!(
                    "invalid --env-ref: expected a POSIX environment variable name (never a literal secret)"
                );
            }
        }
        McpSpecTransport::Stdio {
            command: command.clone(),
            args: args.args.clone(),
            env_refs: args.env_refs.clone(),
        }
    } else {
        bail!("pass either --url or --command");
    };
    validate_mcp_transport_env_refs(&transport)?;

    let mut harnesses = args.harnesses.clone();
    harnesses.sort();
    harnesses.dedup();
    let edit = McpManifestEdit {
        name: args.name.clone(),
        transport,
        harnesses,
        exposure: args.exposure.map(Into::into),
        enabled: !args.disabled,
        local_only: args.local,
    };
    let current = read_optional_manifest(&manifest_path, &options.home_dir)?;
    let rendered = manifest_upsert_mcp(current.as_deref(), &edit, args.local)?;
    validate_candidate_manifest(
        cli,
        &options,
        &manifest_args,
        &manifest_path,
        layer,
        &rendered,
    )?;
    let mut guard = FileSnapshotGuard::new();
    if let Err(err) = guard.record_and_write(&manifest_path, &rendered) {
        guard.rollback();
        return Err(err);
    }

    let apply_report = reconcile_or_rollback(
        cli,
        &options,
        &manifest_args,
        &args.store,
        &state_dir,
        args.no_sync,
        guard,
    )?;
    let norm_manifest = normalize_home_path(&manifest_path, &options.home_dir);
    if cli.json {
        let payload = serde_json::json!({
            "name": args.name,
            "manifest_path": norm_manifest,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep add mcp · added [mcp.{}] to {norm_manifest}",
            args.name
        )?;
        if let Some(rep) = &apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_add_file(cli: &Cli, args: &AddFileArgs, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let manifest_args = args.manifest.to_manifest_args();
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.no_sync)?;
    let (manifest_path, layer) =
        target_manifest_path(cli, &manifest_args, &options.home_dir, args.local)?;

    let source = expand_tilde_to_home_token(&args.source);
    let target = expand_tilde_to_home_token(&args.target);
    check_local_source_path_safe(&source, &options.home_dir)?;
    check_local_source_path_safe(&target, &options.home_dir)?;

    let current = read_optional_manifest(&manifest_path, &options.home_dir)?;
    let id = args.id.clone().unwrap_or_else(|| {
        let used =
            collect_used_ids_across_layers(cli, &options, &manifest_args, current.as_deref());
        let stem = Path::new(&target)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        resolve_default_file_id(current.as_deref(), &used, &slugify_id(stem), &target)
    });
    let edit = FileManifestEdit {
        id: id.clone(),
        source: source.clone(),
        target: target.clone(),
        mode: args.mode.into(),
        os_filter: args.os.clone(),
        local_only: args.local,
    };
    let rendered = manifest_upsert_file(current.as_deref(), &edit, args.local)?;
    validate_candidate_manifest(
        cli,
        &options,
        &manifest_args,
        &manifest_path,
        layer,
        &rendered,
    )?;
    let mut guard = FileSnapshotGuard::new();
    if let Err(err) = guard.record_and_write(&manifest_path, &rendered) {
        guard.rollback();
        return Err(err);
    }

    let apply_report = reconcile_or_rollback(
        cli,
        &options,
        &manifest_args,
        &args.store,
        &state_dir,
        args.no_sync,
        guard,
    )?;
    let norm_manifest = normalize_home_path(&manifest_path, &options.home_dir);
    if cli.json {
        let payload = serde_json::json!({
            "id": id,
            "source": source,
            "target": target,
            "manifest_path": norm_manifest,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep add file · added '{id}' ({source} -> {target}) to {norm_manifest}"
        )?;
        if let Some(rep) = &apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// `instep remove skill | mcp | file | agent`
// ---------------------------------------------------------------------------

pub(crate) fn run_remove(
    cli: &Cli,
    args: &RemoveArgs,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let manifest_args = args.manifest.to_manifest_args();
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.no_sync)?;
    let (manifest_path, layer) =
        target_manifest_path(cli, &manifest_args, &options.home_dir, args.local)?;
    let norm_manifest = normalize_home_path(&manifest_path, &options.home_dir);

    let Some(current) = read_optional_manifest(&manifest_path, &options.home_dir)? else {
        return Err(anyhow::Error::new(MissingInputError(format!(
            "manifest not found: {norm_manifest}"
        ))));
    };

    // Snapshot which git lock entries belonged to this skill before removing it.
    let lock_path = resolve_global_lock_path(cli, &manifest_args, &args.store, &options.home_dir)?;
    let old_resolved = if args.kind.as_str() == "skill" {
        validate_candidate_manifest(
            cli,
            &options,
            &manifest_args,
            &manifest_path,
            layer,
            &current,
        )
        .ok()
    } else {
        None
    };

    let Some(rendered) = manifest_remove_resource(&current, args.kind.into(), &args.id)? else {
        return Err(anyhow::Error::new(MissingInputError(format!(
            "{} '{}' not found in {norm_manifest}",
            args.kind.as_str(),
            args.id
        ))));
    };
    let _ = validate_candidate_manifest(
        cli,
        &options,
        &manifest_args,
        &manifest_path,
        layer,
        &rendered,
    )?;

    let mut guard = FileSnapshotGuard::new();
    if let Err(err) = guard.record_and_write(&manifest_path, &rendered) {
        guard.rollback();
        return Err(err);
    }

    if let Some(old_prof) = old_resolved
        && let Some(removed_spec) = old_prof.skills.get(&args.id)
        && matches!(removed_spec.source, SkillOrigin::Git { .. })
        && lock_path.is_file()
        && let Err(err) = prune_orphaned_lock_entries(
            cli,
            &options,
            &manifest_args,
            &lock_path,
            removed_spec,
            &mut guard,
        )
    {
        guard.rollback();
        return Err(err);
    }

    let apply_report = reconcile_or_rollback(
        cli,
        &options,
        &manifest_args,
        &args.store,
        &state_dir,
        args.no_sync,
        guard,
    )?;
    if cli.json {
        let payload = serde_json::json!({
            "kind": args.kind.as_str(),
            "id": args.id,
            "manifest_path": norm_manifest,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            stdout,
            "instep remove {} · removed '{}' from {norm_manifest}",
            args.kind.as_str(),
            args.id
        )?;
        if let Some(rep) = &apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn collect_referenced_lock_names(
    spec: &ResolvedSkillSource,
    lock: &InstepLock,
) -> BTreeSet<String> {
    let SkillOrigin::Git {
        url,
        git_ref,
        subpath,
    } = &spec.source
    else {
        return BTreeSet::new();
    };
    let Ok(parsed) = parse_git_source(url) else {
        return BTreeSet::new();
    };
    let Ok(eff_sub) = merge_git_subpaths(&spec.id, subpath.as_deref(), parsed.subpath.as_deref())
    else {
        return BTreeSet::new();
    };
    select_locked_entries(spec, &parsed.repo_url, git_ref, eff_sub.as_deref(), lock)
        .map_or_default(|pairs| pairs.into_iter().map(|(n, _)| n).collect())
}

fn collect_raw_git_lock_names(
    spec: &instep_core::SkillSourceSpec,
    lock: &InstepLock,
) -> BTreeSet<String> {
    let SkillOrigin::Git {
        url,
        git_ref,
        subpath,
    } = &spec.source
    else {
        return BTreeSet::new();
    };
    let Ok(parsed) = parse_git_source(url) else {
        return BTreeSet::new();
    };
    let Ok(eff_sub) = merge_git_subpaths(&spec.id, subpath.as_deref(), parsed.subpath.as_deref())
    else {
        return BTreeSet::new();
    };
    let synthetic = ResolvedSkillSource {
        id: spec.id.clone(),
        source: spec.source.clone(),
        include: spec.include.clone(),
        exclude: spec.exclude.clone(),
        rename: spec.rename.clone(),
        harnesses: spec.harnesses.clone(),
        target: spec.target.clone(),
        provenance: instep_core::LayerProvenance {
            winning_layer: LayerKind::Base,
            source_label: String::new(),
            taint: instep_core::Taint::Tracked,
            shadowed: Vec::new(),
        },
    };
    select_locked_entries(
        &synthetic,
        &parsed.repo_url,
        git_ref,
        eff_sub.as_deref(),
        lock,
    )
    .map_or_default(|pairs| pairs.into_iter().map(|(n, _)| n).collect())
}

fn prune_orphaned_lock_entries(
    cli: &Cli,
    options: &DiscoverOptions,
    manifest_args: &ManifestArgs,
    lock_path: &Path,
    removed_spec: &ResolvedSkillSource,
    guard: &mut FileSnapshotGuard,
) -> Result<()> {
    let mut lock = load_or_empty_lock(lock_path, &options.home_dir)?;
    let removed_names = collect_referenced_lock_names(removed_spec, &lock);
    // Inspect all raw non-repo manifests (including `when`-filtered blocks and overlays for other
    // platforms) so removing one skill on macOS never prunes a lock entry needed on Linux.
    let mut still_used = BTreeSet::new();
    if let Ok(inputs) = load_manifest_inputs(cli, options, manifest_args) {
        for input in &inputs {
            if input.layer.is_repo_scoped() {
                continue;
            }
            for spec in &input.manifest.skills {
                still_used.extend(collect_raw_git_lock_names(spec, &lock));
            }
            for ov in &input.manifest.overlays {
                for spec in &ov.skills {
                    still_used.extend(collect_raw_git_lock_names(spec, &lock));
                }
            }
        }
    }
    let mut changed = false;
    for name in removed_names {
        if !still_used.contains(&name) && lock.skills.remove(&name).is_some() {
            changed = true;
        }
    }
    if changed {
        guard.record_and_write(lock_path, &serialize_lock(&lock)?)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Git-aware `instep update` (manifest mode)
// ---------------------------------------------------------------------------

struct PlannedSkillUpdate {
    source_id: String,
    layer: LayerKind,
    repo_url: String,
    old_commit: String,
    new_commit: String,
    updated_locks: Vec<(String, LockedSkill)>,
    reviews: Vec<(String, SecurityDiffReport)>,
}

fn select_git_update_targets<'a>(
    resolved: &'a instep_core::ResolvedProfile,
    skill_filter: Option<&str>,
) -> Result<Vec<&'a ResolvedSkillSource>> {
    if let Some(skill_id) = skill_filter {
        let Some(spec) = resolved.skills.get(skill_id) else {
            return Err(anyhow::Error::new(MissingInputError(format!(
                "skill source '{skill_id}' not found in resolved manifests"
            ))));
        };
        if !matches!(spec.source, SkillOrigin::Git { .. }) {
            bail!("skill source '{skill_id}' is a local directory, not a git skill source");
        }
        Ok(vec![spec])
    } else {
        Ok(resolved
            .skills
            .values()
            .filter(|s| matches!(s.source, SkillOrigin::Git { .. }))
            .collect())
    }
}

pub(crate) fn run_update_manifest(
    cli: &Cli,
    args: &UpdateManifestArgs,
    approve: bool,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let state_dir = resolve_state_dir(cli, args.state_dir.as_ref(), &options.home_dir)?;
    precheck_wal_for_sync(&state_dir, args.no_sync)?;

    let harnesses_installed = detect_installed_harnesses(&options)?;
    let inputs = load_manifest_inputs(cli, &options, &args.manifest)?;
    let facts = build_host_facts(&options, &args.manifest, harnesses_installed);
    let vars = build_interpolation_vars(cli, &options, &args.manifest, &inputs)?;
    let resolved = resolve_layers(&inputs, &facts, &vars)?;
    let targets = select_git_update_targets(&resolved, args.skill.as_deref())?;
    if args.target_ref.is_some() && args.skill.is_none() && targets.len() > 1 {
        bail!("--ref requires --skill <id> when multiple git skill sources are configured");
    }

    if targets.is_empty() {
        return render_update_manifest_result(cli.json, &[], &[], false, None, stdout);
    }

    let global_lock_path =
        resolve_global_lock_path(cli, &args.manifest, &args.store, &options.home_dir)?;
    let repo_root_path = vars.repo_root.as_deref().map(Path::new);
    let repo_lock_path = match &args.store.repo_lock {
        Some(p) => Some(absolutize_path(p)?),
        None => repo_root_path.map(|r| r.join(".agents").join("instep.lock")),
    };
    let cache_dir = resolve_cache_dir(
        args.store.cache_dir.as_ref(),
        cli.home.is_some(),
        &options.home_dir,
    )?;
    let fetch_opts = StoreFetchOptions::new(cache_dir);

    let mut global_lock = load_or_empty_lock(&global_lock_path, &options.home_dir)?;
    let mut repo_lock = match &repo_lock_path {
        Some(p) if p.is_file() => Some(load_or_empty_lock(p, &options.home_dir)?),
        _ => None,
    };

    let mut planned = Vec::new();
    let mut up_to_date = Vec::new();
    let mut all_reviews: Vec<(String, SecurityDiffReport)> = Vec::new();
    let mut any_requires_approval = false;

    for spec in targets {
        let is_repo = spec.provenance.winning_layer.is_repo_scoped();
        let lock_ref = if is_repo {
            repo_lock.as_ref().ok_or_else(|| {
                anyhow::anyhow!("missing repository instep.lock for '{}'", spec.id)
            })?
        } else {
            &global_lock
        };
        match plan_single_git_update(
            spec,
            lock_ref,
            args.target_ref.as_deref(),
            &fetch_opts,
            &options.home_dir,
            vars.repo_root.as_deref(),
        )? {
            None => up_to_date.push(spec.id.clone()),
            Some(upd) => {
                for (name, rep) in &upd.reviews {
                    if rep.requires_approval() {
                        any_requires_approval = true;
                    }
                    all_reviews.push((name.clone(), rep.clone()));
                }
                planned.push(upd);
            }
        }
    }

    if any_requires_approval && !approve {
        render_blocked_security_reviews(cli.json, &all_reviews, stdout)?;
        return Ok(ExitCode::from(2));
    }

    if planned.is_empty() {
        return render_update_manifest_result(cli.json, &[], &up_to_date, false, None, stdout);
    }

    let mut lock_targets = LockWriteTargets {
        global_lock_path: &global_lock_path,
        global_lock: &mut global_lock,
        repo_lock_path: repo_lock_path.as_deref(),
        repo_lock: repo_lock.as_mut(),
    };
    let guard = commit_planned_updates(cli, args, &options, &planned, &mut lock_targets)?;

    let apply_report = reconcile_or_rollback(
        cli,
        &options,
        &args.manifest,
        &args.store,
        &state_dir,
        args.no_sync,
        guard,
    )?;

    render_update_manifest_result(
        cli.json,
        &planned,
        &up_to_date,
        any_requires_approval,
        apply_report.as_ref(),
        stdout,
    )
}

fn render_update_manifest_result(
    json: bool,
    planned: &[PlannedSkillUpdate],
    up_to_date: &[String],
    any_requires_approval: bool,
    apply_report: Option<&ApplyReport>,
    stdout: &mut impl Write,
) -> Result<ExitCode> {
    if json {
        let updated_json: Vec<serde_json::Value> = planned
            .iter()
            .map(|u| {
                serde_json::json!({
                    "id": u.source_id,
                    "repo_url": u.repo_url,
                    "old_commit": u.old_commit,
                    "new_commit": u.new_commit,
                    "skills": u.updated_locks.iter().map(|(n, _)| n).collect::<Vec<_>>(),
                })
            })
            .collect();
        let payload = serde_json::json!({
            "updated": updated_json,
            "up_to_date": up_to_date,
            "requires_approval": any_requires_approval,
            "approved": true,
            "apply": apply_report,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else if planned.is_empty() {
        writeln!(
            stdout,
            "instep update · all {} git skill source(s) already up to date",
            up_to_date.len()
        )?;
    } else {
        writeln!(
            stdout,
            "instep update · updated {} git skill source(s) ({} already up to date)",
            planned.len(),
            up_to_date.len()
        )?;
        for u in planned {
            writeln!(
                stdout,
                "  {}  {} -> {}",
                u.source_id,
                u.old_commit.get(..12).unwrap_or(&u.old_commit),
                u.new_commit.get(..12).unwrap_or(&u.new_commit)
            )?;
        }
        if let Some(rep) = apply_report {
            render_apply_report(rep, stdout)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_old_skill_dir_for_diff(
    spec: &ResolvedSkillSource,
    output_name: &str,
    locked: &LockedSkill,
    fetch_opts: &StoreFetchOptions,
    home: &Path,
    repo_scope: Option<&str>,
) -> Result<PathBuf> {
    if let Ok(store_dir) = store_dir_for_digest(&fetch_opts.cache_dir, &locked.tree_digest)
        && fs::symlink_metadata(&store_dir).is_ok()
    {
        let resolved = resolve_locked_skill(locked, fetch_opts, FetchPolicy::ReadOnlyCache)?;
        if resolved.cached {
            return Ok(resolved.store_dir);
        }
    }
    if let Some(in_place) = try_verified_in_place_dir(spec, output_name, locked, repo_scope, home) {
        return Ok(PathBuf::from(in_place.source_path));
    }
    let resolved = resolve_locked_skill(locked, fetch_opts, FetchPolicy::FetchMissing)?;
    Ok(resolved.store_dir)
}

fn plan_single_git_update(
    spec: &ResolvedSkillSource,
    lock: &InstepLock,
    ref_override: Option<&str>,
    fetch_opts: &StoreFetchOptions,
    home: &Path,
    repo_scope: Option<&str>,
) -> Result<Option<PlannedSkillUpdate>> {
    let SkillOrigin::Git {
        url,
        git_ref: old_commit,
        subpath,
    } = &spec.source
    else {
        return Ok(None);
    };
    let parsed = parse_git_source(url)?;
    let eff_sub = merge_git_subpaths(&spec.id, subpath.as_deref(), parsed.subpath.as_deref())?;
    let selected =
        select_locked_entries(spec, &parsed.repo_url, old_commit, eff_sub.as_deref(), lock)?;

    let target_ref = ref_override
        .or_else(|| selected.first().and_then(|(_, l)| l.git_ref.as_deref()))
        .or(parsed.git_ref.as_deref())
        .unwrap_or("HEAD");
    let resolved_ref = resolve_remote_ref_detailed(&parsed.repo_url, Some(target_ref), fetch_opts)?;
    let new_commit = resolved_ref.commit;
    if new_commit.eq_ignore_ascii_case(old_commit) {
        return Ok(None);
    }

    let mirror_dir = ensure_bare_mirror_commit(&parsed.repo_url, &new_commit, fetch_opts)?;

    let mut updated_locks = Vec::with_capacity(selected.len());
    let mut reviews = Vec::with_capacity(selected.len());
    for (output_name, old_locked) in selected {
        let old_dir = resolve_old_skill_dir_for_diff(
            spec,
            &output_name,
            old_locked,
            fetch_opts,
            home,
            repo_scope,
        )?;
        let mat = materialize_skill_from_commit(
            &mirror_dir,
            &new_commit,
            &old_locked.skill_path,
            None,
            fetch_opts,
        )?;
        // Only pass a GitRefTransition (SEC-008) when the same tag ref moved to a different commit,
        // never on normal branch/HEAD advances or explicit upgrades to a different tag.
        let same_tag_moved = resolved_ref.full_ref.starts_with("refs/tags/")
            && old_locked.git_ref.as_deref().is_some_and(|prev| {
                prev == resolved_ref.full_ref
                    || format!("refs/tags/{prev}") == resolved_ref.full_ref
            });
        let ref_transition = same_tag_moved.then(|| GitRefTransition {
            git_ref: resolved_ref.full_ref.clone(),
            old_commit: old_commit.clone(),
            new_commit: new_commit.clone(),
        });
        let report = diff_skill_trees(&old_dir, &mat.store_dir, ref_transition.as_ref())?;
        reviews.push((output_name.clone(), report));
        updated_locks.push((
            output_name,
            LockedSkill {
                source_url: old_locked.source_url.clone(),
                git_ref: Some(resolved_ref.full_ref.clone()),
                commit: new_commit.clone(),
                skill_path: old_locked.skill_path.clone(),
                tree_digest: mat.snapshot.tree_digest,
                disable_model_invocation: mat.snapshot.disable_model_invocation,
                allowed_tools: mat.snapshot.allowed_tools,
                description_bytes: mat.snapshot.description_bytes,
                scripts: mat.snapshot.scripts,
            },
        ));
    }

    Ok(Some(PlannedSkillUpdate {
        source_id: spec.id.clone(),
        layer: spec.provenance.winning_layer,
        repo_url: parsed.repo_url,
        old_commit: old_commit.clone(),
        new_commit,
        updated_locks,
        reviews,
    }))
}

fn manifest_path_for_layer(
    cli: &Cli,
    args: &ManifestArgs,
    options: &DiscoverOptions,
    layer: LayerKind,
) -> Result<PathBuf> {
    let config_dir = resolve_config_dir(cli, None, &options.home_dir)?;
    match layer {
        LayerKind::Base => Ok(match &args.profile {
            Some(p) => absolutize_path(p)?,
            None => config_dir.join("profile.toml"),
        }),
        LayerKind::LocalPrivate => Ok(match &args.local {
            Some(p) => absolutize_path(p)?,
            None => config_dir.join("local.toml"),
        }),
        LayerKind::Repo => Ok(match &args.repo_manifest {
            Some(p) => absolutize_path(p)?,
            None => options.cwd.join(".agents").join("manifest.toml"),
        }),
        LayerKind::RepoLocal => Ok(match &args.repo_local {
            Some(p) => absolutize_path(p)?,
            None => options.cwd.join(".agents").join("manifest.local.toml"),
        }),
        LayerKind::Platform | LayerKind::Profile => {
            bail!("cannot auto-edit overlay layer '{layer}'; update its manifest ref directly")
        }
    }
}

struct LockWriteTargets<'a> {
    global_lock_path: &'a Path,
    global_lock: &'a mut InstepLock,
    repo_lock_path: Option<&'a Path>,
    repo_lock: Option<&'a mut InstepLock>,
}

fn commit_planned_updates(
    cli: &Cli,
    args: &UpdateManifestArgs,
    options: &DiscoverOptions,
    planned: &[PlannedSkillUpdate],
    locks: &mut LockWriteTargets<'_>,
) -> Result<FileSnapshotGuard> {
    let mut edits_by_file: BTreeMap<PathBuf, (LayerKind, String)> = BTreeMap::new();
    let mut touched_global_lock = false;
    let mut touched_repo_lock = false;

    for upd in planned {
        let mpath = manifest_path_for_layer(cli, &args.manifest, options, upd.layer)?;
        let text = if let Some((_, cur)) = edits_by_file.get(&mpath) {
            cur.clone()
        } else {
            read_optional_manifest(&mpath, &options.home_dir)?
                .ok_or_else(|| anyhow::anyhow!("manifest missing: {}", mpath.display()))?
        };
        let next = manifest_update_skill_ref(&text, &upd.source_id, &upd.new_commit)?.ok_or_else(
            || {
                anyhow::anyhow!(
                    "skill source '{}' was not found as a top-level [[skills]] entry in {}",
                    upd.source_id,
                    normalize_home_path(&mpath, &options.home_dir)
                )
            },
        )?;
        edits_by_file.insert(mpath, (upd.layer, next));

        if upd.layer.is_repo_scoped() {
            if let Some(rl) = locks.repo_lock.as_deref_mut() {
                for (name, locked) in &upd.updated_locks {
                    rl.skills.insert(name.clone(), locked.clone());
                }
                touched_repo_lock = true;
            }
        } else {
            for (name, locked) in &upd.updated_locks {
                locks
                    .global_lock
                    .skills
                    .insert(name.clone(), locked.clone());
            }
            touched_global_lock = true;
        }
    }

    // Validate every edited manifest before writing any lockfile or manifest.
    for (mpath, (layer, candidate)) in &edits_by_file {
        validate_candidate_manifest(cli, options, &args.manifest, mpath, *layer, candidate)?;
    }

    let mut guard = FileSnapshotGuard::new();
    let write_res: Result<()> = (|| {
        if touched_global_lock {
            guard.record_and_write(locks.global_lock_path, &serialize_lock(locks.global_lock)?)?;
        }
        if touched_repo_lock
            && let (Some(rl_path), Some(rl)) = (locks.repo_lock_path, locks.repo_lock.as_deref())
        {
            guard.record_and_write(rl_path, &serialize_lock(rl)?)?;
        }
        for (mpath, (_, candidate)) in &edits_by_file {
            guard.record_and_write(mpath, candidate)?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        guard.rollback();
        return Err(err);
    }
    Ok(guard)
}

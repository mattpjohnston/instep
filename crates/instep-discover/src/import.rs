//! Strictly read-only host importer for `instep init --import`.
//!
//! Reads existing `.skill-lock.json`, git-backed symlinks, and harness
//! configurations without opening protected credential stores or mutating any
//! harness file, then renders validated starter `profile.toml` (`L0`) and
//! `local.toml` (`L3`) manifests plus an explicit conflict queue.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};

use instep_core::{
    HarnessId, HostFacts, HostSnapshot, InterpolationVars, LayerKind, MANIFEST_SCHEMA_V1,
    ManifestInput, McpExposure, McpSpecTransport, normalize_plan_path, parse_manifest_toml,
    resolve_layers,
};
use instep_store::{
    InstepLock, LOCK_SCHEMA_V1, LockedSkill, hash_skill_tree, serialize_lock, validate_commit_sha,
    validate_relative_subpath, validate_source_url,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use toml_edit::{Key, Value as TomlValue};

use crate::mcp_adopt::{AdoptedMcpServer, discover_adoptable_mcp};
use crate::{
    DiscoverError, DiscoverOptions, PathSafety, check_manifest_mixed_state, check_path_safety,
    codex_root, discover_host, find_git_root, harness_instruction_paths, harness_skills_dir,
    normalize_home_path, read_grok_compat_flags,
};

/// Errors returned while inspecting a host for `instep init --import`.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error(transparent)]
    Discover(#[from] DiscoverError),

    #[error("generated manifest failed validation: {0}")]
    Validation(String),
}

/// Category of conflict queued during `instep init --import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportConflictKind {
    UnmanagedInstructionFile,
    BrokenInstructionSymlink,
    ProtectedPath,
    InvalidSkillLock,
    UnmanagedMcpServer,
    BrokenSkillLink,
    DedicatedOnlySkill,
    UnsafeSkillPath,
}

impl ImportConflictKind {
    /// Short human-readable tag for CLI summaries.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::UnmanagedInstructionFile => "INST-FILE",
            Self::BrokenInstructionSymlink => "BROKEN-INST",
            Self::ProtectedPath => "PROTECTED",
            Self::InvalidSkillLock => "SKILL-LOCK",
            Self::UnmanagedMcpServer => "MCP-MANUAL",
            Self::BrokenSkillLink => "BROKEN-SKL",
            Self::DedicatedOnlySkill => "DEDICATED",
            Self::UnsafeSkillPath => "UNSAFE-PATH",
        }
    }
}

/// One conflict queued explicitly for user review instead of being silently overwritten or copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportConflict {
    pub kind: ImportConflictKind,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessId>,
    pub detail: String,
    pub next_action: String,
}

/// Summary statistics and queued conflicts from a read-only `instep init --import` scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub detected_harnesses: Vec<HarnessId>,
    pub imported_instruction_rules: usize,
    #[serde(default)]
    pub imported_files: usize,
    #[serde(default)]
    pub imported_agents: usize,
    #[serde(default)]
    pub imported_mcp_servers: usize,
    pub imported_upstream_sources: usize,
    pub imported_upstream_skills: usize,
    pub imported_renames: usize,
    pub imported_git_symlink_sources: usize,
    pub imported_git_symlink_skills: usize,
    pub imported_local_skills: usize,
    pub hands_off_paths: Vec<String>,
    pub conflicts: Vec<ImportConflict>,
}

/// Validated starter manifests, optional starter `instep.lock/v1` JSON, and conflict report
/// produced by [`import_host_setup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBundle {
    pub profile_toml: String,
    pub local_toml: String,
    pub lock_json: Option<String>,
    pub summary: ImportSummary,
}

#[derive(Debug, Deserialize)]
struct RawSkillLock {
    #[serde(default)]
    skills: BTreeMap<String, RawSkillLockEntry>,
}

#[derive(Debug, Deserialize)]
struct RawSkillLockEntry {
    #[serde(default)]
    source: Option<String>,
    #[serde(rename = "sourceUrl", default)]
    source_url: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(rename = "skillName", default)]
    skill_name: Option<String>,
    #[serde(rename = "skillPath", default)]
    skill_path: Option<String>,
}

#[derive(Debug, Clone)]
struct ImportedInstruction {
    id: String,
    source: String,
    harnesses: Vec<HarnessId>,
    targets: BTreeMap<HarnessId, String>,
}

#[derive(Debug, Clone)]
struct ImportedFileRule {
    id: String,
    source: String,
    target: String,
    local_only: bool,
}

#[derive(Debug, Clone)]
struct ImportedAgentRule {
    id: String,
    source: String,
    harnesses: Vec<HarnessId>,
    local_only: bool,
}

#[derive(Debug, Clone)]
struct ImportedGitSkillSource {
    id: String,
    url: String,
    git_ref: String,
    include: Vec<String>,
    rename: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct ImportedLocalSkillSource {
    id: String,
    path: String,
    include: Vec<String>,
    rename: BTreeMap<String, String>,
    local_only: bool,
}

#[derive(Debug, Clone)]
struct RawLocalSkill {
    installed_name: String,
    parent_norm: String,
    skill_dir_norm: String,
    source_name: String,
}

/// Inspect an existing host strictly read-only and generate validated `profile.toml` (`L0`) and
/// `local.toml` (`L3`) starter manifests plus an explicit conflict queue.
///
/// # Errors
///
/// Returns [`ImportError::Discover`] if `options.home_dir` does not exist or
/// [`ImportError::Validation`] if generated TOML fails manifest validation.
pub fn import_host_setup(options: &DiscoverOptions) -> Result<ImportBundle, ImportError> {
    import_host_setup_with_config_dir(options, None)
}

/// Inspect an existing host strictly read-only, recognizing `config_dir/local` as Instep's
/// machine-private local directory when `config_dir` is provided.
///
/// # Errors
///
/// Returns [`ImportError::Discover`] if `options.home_dir` does not exist or
/// [`ImportError::Validation`] if generated TOML fails manifest validation.
pub fn import_host_setup_with_config_dir(
    options: &DiscoverOptions,
    config_dir: Option<&Path>,
) -> Result<ImportBundle, ImportError> {
    let snapshot = discover_host(options)?;
    let home = &options.home_dir;
    let local_dirs = LocalDirMatcher::new(home, config_dir);
    let mut conflicts = Vec::new();

    let detected_harnesses: Vec<HarnessId> = snapshot
        .harnesses
        .iter()
        .filter(|h| h.detected)
        .map(|h| h.harness)
        .collect();

    let (profile_instructions, local_instructions) =
        collect_instructions(options, &snapshot, &local_dirs, &mut conflicts);
    let (mut profile_files, mut local_files) =
        collect_supporting_files(home, &local_dirs, &mut conflicts);
    let (profile_agents, local_agents) = collect_agent_symlinks(
        options,
        &detected_harnesses,
        &local_dirs,
        &mut profile_files,
        &mut local_files,
    );
    let mcp_report = discover_adoptable_mcp(options)?;
    for conflict in mcp_report.conflicts {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::UnmanagedMcpServer,
            path: conflict.path,
            harness: conflict.harness,
            detail: conflict.detail,
            next_action: conflict.next_action,
        });
    }
    let skill_sets = collect_skills(home, &snapshot, &local_dirs, &mut conflicts);
    let hands_off_paths = collect_hands_off(options, &snapshot);
    let grok_compat = collect_grok_compat(home, &detected_harnesses);
    collect_harness_conflicts(&snapshot, &mut conflicts);

    conflicts.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.harness.cmp(&b.harness))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    let profile_toml = render_profile_toml(&ProfileImportSections {
        hands_off: &hands_off_paths,
        instructions: &profile_instructions,
        files: &profile_files,
        agents: &profile_agents,
        mcp_servers: &mcp_report.adoptable,
        upstream: &skill_sets.upstream,
        git_symlinks: &skill_sets.git_symlinks,
        grok_compat,
    });
    let local_toml = render_local_toml(
        &local_instructions,
        &local_files,
        &local_agents,
        &skill_sets.local_private,
    );

    let expected_skill_blocks =
        skill_sets.upstream.len() + skill_sets.git_symlinks.len() + skill_sets.local_private.len();
    validate_generated_bundle(
        &profile_toml,
        &local_toml,
        home,
        config_dir,
        expected_skill_blocks,
    )?;

    finalize_import_bundle(FinalizeImportInput {
        profile_toml,
        local_toml,
        detected_harnesses,
        imported_instruction_rules: profile_instructions.len() + local_instructions.len(),
        imported_files: profile_files.len() + local_files.len(),
        imported_agents: profile_agents.len() + local_agents.len(),
        imported_mcp_servers: mcp_report.adoptable.len(),
        skill_sets,
        hands_off_paths,
        conflicts,
    })
}

struct FinalizeImportInput {
    profile_toml: String,
    local_toml: String,
    detected_harnesses: Vec<HarnessId>,
    imported_instruction_rules: usize,
    imported_files: usize,
    imported_agents: usize,
    imported_mcp_servers: usize,
    skill_sets: ImportedSkillSets,
    hands_off_paths: Vec<String>,
    conflicts: Vec<ImportConflict>,
}

fn finalize_import_bundle(input: FinalizeImportInput) -> Result<ImportBundle, ImportError> {
    let imported_upstream_skills: usize = input
        .skill_sets
        .upstream
        .iter()
        .map(|s| s.include.len())
        .sum();
    let imported_renames: usize = input
        .skill_sets
        .upstream
        .iter()
        .map(|s| s.rename.len())
        .chain(input.skill_sets.git_symlinks.iter().map(|s| s.rename.len()))
        .chain(
            input
                .skill_sets
                .local_private
                .iter()
                .map(|s| s.rename.len()),
        )
        .sum();
    let imported_git_symlink_skills: usize = input
        .skill_sets
        .git_symlinks
        .iter()
        .map(|s| s.include.len().max(1))
        .sum();
    let imported_local_skills: usize = input
        .skill_sets
        .local_private
        .iter()
        .map(|s| s.include.len().max(1))
        .sum();

    let lock_json = if input.skill_sets.locked_skills.is_empty() {
        None
    } else {
        let lock = InstepLock {
            schema: LOCK_SCHEMA_V1.to_owned(),
            skills: input.skill_sets.locked_skills,
        };
        Some(serialize_lock(&lock).map_err(|err| ImportError::Validation(err.to_string()))?)
    };

    Ok(ImportBundle {
        profile_toml: input.profile_toml,
        local_toml: input.local_toml,
        lock_json,
        summary: ImportSummary {
            detected_harnesses: input.detected_harnesses,
            imported_instruction_rules: input.imported_instruction_rules,
            imported_files: input.imported_files,
            imported_agents: input.imported_agents,
            imported_mcp_servers: input.imported_mcp_servers,
            imported_upstream_sources: input.skill_sets.upstream.len(),
            imported_upstream_skills,
            imported_renames,
            imported_git_symlink_sources: input.skill_sets.git_symlinks.len(),
            imported_git_symlink_skills,
            imported_local_skills,
            hands_off_paths: input.hands_off_paths,
            conflicts: input.conflicts,
        },
    })
}

fn validate_generated_bundle(
    profile_toml: &str,
    local_toml: &str,
    home: &Path,
    config_dir: Option<&Path>,
    expected_skill_blocks: usize,
) -> Result<(), ImportError> {
    let profile = parse_manifest_toml(profile_toml, "profile.toml")
        .map_err(|err| ImportError::Validation(err.to_string()))?;
    let local = parse_manifest_toml(local_toml, "local.toml")
        .map_err(|err| ImportError::Validation(err.to_string()))?;
    let mut vars = InterpolationVars::with_home(home.to_string_lossy().replace('\\', "/"));
    if let Some(dir) = config_dir {
        let dir_posix = dir.to_string_lossy().replace('\\', "/");
        vars.profile_dir.clone_from(&dir_posix);
        vars.local_dir = format!("{dir_posix}/local");
    }
    let resolved = resolve_layers(
        &[
            ManifestInput {
                layer: LayerKind::Base,
                label: "profile.toml".to_owned(),
                manifest: profile,
            },
            ManifestInput {
                layer: LayerKind::LocalPrivate,
                label: "local.toml".to_owned(),
                manifest: local,
            },
        ],
        &HostFacts::default(),
        &vars,
    )
    .map_err(|err| ImportError::Validation(err.to_string()))?;
    if resolved.skills.len() != expected_skill_blocks {
        return Err(ImportError::Validation(format!(
            "skill source ID collision during import (expected {expected_skill_blocks}, resolved {})",
            resolved.skills.len()
        )));
    }
    Ok(())
}

const fn default_user_instruction_target(harness: HarnessId) -> &'static str {
    match harness {
        HarnessId::Claude => "${HOME}/.claude/CLAUDE.md",
        HarnessId::Codex => "${HOME}/.codex/AGENTS.md",
        HarnessId::Antigravity => "${HOME}/.gemini/GEMINI.md",
        HarnessId::Pi => "${HOME}/.pi/agent/AGENTS.md",
        HarnessId::OpenCode => "${HOME}/.config/opencode/AGENTS.md",
        HarnessId::Copilot => "${HOME}/.copilot/copilot-instructions.md",
        HarnessId::Grok => "${HOME}/.grok/AGENTS.md",
        HarnessId::Cursor => "${HOME}/.cursor/rules/AGENTS.md",
        HarnessId::Amp => "${HOME}/.config/amp/AGENTS.md",
        HarnessId::T3Code => "${HOME}/.t3/AGENTS.md",
    }
}

fn contains_unsafe_manifest_chars(raw: &str, allow_home_prefix: bool) -> bool {
    if raw.chars().any(char::is_control) {
        return true;
    }
    let rest = if allow_home_prefix {
        raw.strip_prefix("${HOME}").unwrap_or(raw)
    } else {
        raw
    };
    rest.contains("${")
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

struct LocalDirMatcher {
    lexical_prefixes: Vec<String>,
    canonical_prefixes: Vec<PathBuf>,
}

impl LocalDirMatcher {
    fn new(home: &Path, config_dir: Option<&Path>) -> Self {
        let mut lexical_prefixes = vec!["${HOME}/.config/instep/local".to_owned()];
        let mut canonical_prefixes = Vec::new();
        let default_local = home.join(".config").join("instep").join("local");
        canonical_prefixes.push(canonicalize_deepest_existing(&default_local));

        if let Some(dir) = config_dir {
            let custom_local = dir.join("local");
            let lex = normalize_link_path(&custom_local, home);
            if !lexical_prefixes.contains(&lex) {
                lexical_prefixes.push(lex);
            }
            let canon = canonicalize_deepest_existing(&custom_local);
            let canon_norm = normalize_link_path(&canon, home);
            if !lexical_prefixes.contains(&canon_norm) {
                lexical_prefixes.push(canon_norm);
            }
            if !canonical_prefixes.contains(&canon) {
                canonical_prefixes.push(canon);
            }
        }

        Self {
            lexical_prefixes,
            canonical_prefixes,
        }
    }

    fn contains(&self, raw_path: &Path, norm_path: &str) -> bool {
        if self.lexical_prefixes.iter().any(|prefix| {
            norm_path == prefix
                || norm_path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return true;
        }
        let canon = canonicalize_deepest_existing(raw_path);
        self.canonical_prefixes
            .iter()
            .any(|prefix| canon == *prefix || canon.starts_with(prefix))
    }
}

struct InstructionSlot {
    harnesses: Vec<HarnessId>,
    targets: BTreeMap<HarnessId, String>,
}

type InstructionGroupMap = BTreeMap<String, Vec<InstructionSlot>>;

fn push_grouped_instruction(
    groups: &mut InstructionGroupMap,
    source: String,
    harness: HarnessId,
    dst: String,
) {
    let slots = groups.entry(source).or_default();
    let is_default = dst == default_user_instruction_target(harness);
    for slot in slots.iter_mut() {
        if !slot.harnesses.contains(&harness) && !slot.targets.contains_key(&harness) {
            if is_default {
                slot.harnesses.push(harness);
            } else {
                slot.targets.insert(harness, dst);
            }
            return;
        }
    }
    let mut harnesses = Vec::new();
    let mut targets = BTreeMap::new();
    if is_default {
        harnesses.push(harness);
    } else {
        targets.insert(harness, dst);
    }
    slots.push(InstructionSlot { harnesses, targets });
}

fn finalize_instruction_groups(
    groups: InstructionGroupMap,
    prefix: &str,
) -> Vec<ImportedInstruction> {
    let mut out = Vec::new();
    let mut index = 0_usize;
    for (source, slots) in groups {
        for mut slot in slots {
            slot.harnesses.sort();
            index = index.saturating_add(1);
            let id = if index == 1 {
                prefix.to_owned()
            } else {
                format!("{prefix}_{index}")
            };
            out.push(ImportedInstruction {
                id,
                source: source.clone(),
                harnesses: slot.harnesses,
                targets: slot.targets,
            });
        }
    }
    out
}

struct InstructionImportSink<'a> {
    home: &'a Path,
    local_dirs: &'a LocalDirMatcher,
    profile_groups: InstructionGroupMap,
    local_groups: InstructionGroupMap,
    conflicts: &'a mut Vec<ImportConflict>,
}

fn collect_instructions(
    options: &DiscoverOptions,
    snapshot: &HostSnapshot,
    local_dirs: &LocalDirMatcher,
    conflicts: &mut Vec<ImportConflict>,
) -> (Vec<ImportedInstruction>, Vec<ImportedInstruction>) {
    let mut sink = InstructionImportSink {
        home: &options.home_dir,
        local_dirs,
        profile_groups: BTreeMap::new(),
        local_groups: BTreeMap::new(),
        conflicts,
    };

    for hs in snapshot.harnesses.iter().filter(|h| h.detected) {
        for inst_path in harness_instruction_paths(options, hs.harness) {
            inspect_instruction_for_import(&inst_path, hs.harness, &mut sink);
        }
    }

    (
        finalize_instruction_groups(sink.profile_groups, "global"),
        finalize_instruction_groups(sink.local_groups, "local"),
    )
}

fn inspect_instruction_for_import(
    inst_path: &Path,
    harness: HarnessId,
    sink: &mut InstructionImportSink<'_>,
) {
    let home = sink.home;
    let norm_dst = normalize_home_path(inst_path, home);
    if check_manifest_mixed_state(inst_path, home).is_err() {
        sink.conflicts.push(ImportConflict {
            kind: ImportConflictKind::ProtectedPath,
            path: norm_dst,
            harness: Some(harness),
            detail: "instruction path resolves to mixed native state file .claude.json".to_owned(),
            next_action: "remove or retarget this instruction path away from .claude.json"
                .to_owned(),
        });
        return;
    }

    match check_path_safety(inst_path, home) {
        PathSafety::Missing => {}
        PathSafety::Protected { resolved } => {
            sink.conflicts.push(ImportConflict {
                kind: ImportConflictKind::ProtectedPath,
                path: norm_dst,
                harness: Some(harness),
                detail: format!("instruction path resolves to protected target {resolved}"),
                next_action: "retarget or remove symlink pointing into credential storage"
                    .to_owned(),
            });
        }
        PathSafety::BrokenSymlink => {
            sink.conflicts.push(ImportConflict {
                kind: ImportConflictKind::BrokenInstructionSymlink,
                path: norm_dst.clone(),
                harness: Some(harness),
                detail: format!("broken instruction symlink at {norm_dst}"),
                next_action: format!("repair or remove broken symlink {norm_dst}"),
            });
        }
        PathSafety::IoError(err) => {
            sink.conflicts.push(ImportConflict {
                kind: ImportConflictKind::UnmanagedInstructionFile,
                path: norm_dst,
                harness: Some(harness),
                detail: format!("could not inspect instruction path: {err}"),
                next_action: "fix permissions and re-run `instep init --import`".to_owned(),
            });
        }
        PathSafety::Clean { is_symlink: false } => {
            if fs::metadata(inst_path).is_ok_and(|m| m.is_file()) {
                sink.conflicts.push(ImportConflict {
                    kind: ImportConflictKind::UnmanagedInstructionFile,
                    path: norm_dst.clone(),
                    harness: Some(harness),
                    detail: format!(
                        "regular file exists at {norm_dst}; Instep will not overwrite unowned files"
                    ),
                    next_action: format!(
                        "merge content into ${{HOME}}/.agents/AGENTS.md or add {norm_dst} to hands_off"
                    ),
                });
            }
        }
        PathSafety::Clean { is_symlink: true } => {
            import_instruction_symlink(inst_path, &norm_dst, harness, sink);
        }
    }
}

fn resolve_lexical_link_target(link_path: &Path, raw_target: PathBuf) -> PathBuf {
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        // Resolve the containing directory first so `..` follows OS semantics when
        // `link_path`'s parent directory is itself a symlink, without dereferencing
        // the final target leaf.
        let base_dir = link_path
            .parent()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        base_dir.map_or(raw_target.clone(), |p| p.join(&raw_target))
    };
    PathBuf::from(normalize_plan_path(&joined.to_string_lossy()))
}

fn normalize_link_path(path: &Path, home: &Path) -> String {
    let direct = normalize_home_path(path, home);
    if direct == "${HOME}" || direct.starts_with("${HOME}/") {
        return direct;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        let rebuilt = canon_parent.join(name);
        let via_parent = normalize_home_path(&rebuilt, home);
        if via_parent == "${HOME}" || via_parent.starts_with("${HOME}/") {
            return via_parent;
        }
    }
    if let Ok(canon) = fs::canonicalize(path) {
        let via_canon = normalize_home_path(&canon, home);
        if via_canon == "${HOME}" || via_canon.starts_with("${HOME}/") {
            return via_canon;
        }
    }
    direct
}

fn import_instruction_symlink(
    inst_path: &Path,
    norm_dst: &str,
    harness: HarnessId,
    sink: &mut InstructionImportSink<'_>,
) {
    let Ok(raw_target) = fs::read_link(inst_path) else {
        return;
    };
    let resolved = resolve_lexical_link_target(inst_path, raw_target);
    let norm_src = normalize_link_path(&resolved, sink.home);
    if contains_unsafe_manifest_chars(&norm_src, true)
        || contains_unsafe_manifest_chars(norm_dst, true)
    {
        sink.conflicts.push(ImportConflict {
            kind: ImportConflictKind::UnsafeSkillPath,
            path: norm_dst.to_owned(),
            harness: Some(harness),
            detail: "instruction path contains control characters or '${' interpolation syntax"
                .to_owned(),
            next_action: "rename the path to remove control characters or '${...}' tokens"
                .to_owned(),
        });
        return;
    }

    if sink.local_dirs.contains(&resolved, &norm_src)
        || sink.local_dirs.contains(inst_path, norm_dst)
    {
        push_grouped_instruction(
            &mut sink.local_groups,
            norm_src,
            harness,
            norm_dst.to_owned(),
        );
    } else {
        push_grouped_instruction(
            &mut sink.profile_groups,
            norm_src,
            harness,
            norm_dst.to_owned(),
        );
    }
}

struct ImportedSkillSets {
    upstream: Vec<ImportedGitSkillSource>,
    locked_skills: BTreeMap<String, LockedSkill>,
    git_symlinks: Vec<ImportedLocalSkillSource>,
    local_private: Vec<ImportedLocalSkillSource>,
}

fn read_skill_lock(home: &Path, conflicts: &mut Vec<ImportConflict>) -> RawSkillLock {
    let lock_path = home.join(".agents").join(".skill-lock.json");
    let norm = normalize_home_path(&lock_path, home);
    if check_manifest_mixed_state(&lock_path, home).is_err() {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::ProtectedPath,
            path: norm,
            harness: None,
            detail: ".skill-lock.json resolves to mixed native state file .claude.json".to_owned(),
            next_action: "remove the symlink at ~/.agents/.skill-lock.json".to_owned(),
        });
        return RawSkillLock {
            skills: BTreeMap::new(),
        };
    }

    match check_path_safety(&lock_path, home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => RawSkillLock {
            skills: BTreeMap::new(),
        },
        PathSafety::Protected { resolved } => {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::ProtectedPath,
                path: norm,
                harness: None,
                detail: format!(".skill-lock.json resolves to protected target {resolved}"),
                next_action: "retarget or remove symlink ~/.agents/.skill-lock.json".to_owned(),
            });
            RawSkillLock {
                skills: BTreeMap::new(),
            }
        }
        PathSafety::IoError(err) => {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::InvalidSkillLock,
                path: norm,
                harness: None,
                detail: format!("could not inspect .skill-lock.json: {err}"),
                next_action: "check file permissions on ~/.agents/.skill-lock.json".to_owned(),
            });
            RawSkillLock {
                skills: BTreeMap::new(),
            }
        }
        PathSafety::Clean { .. } => {
            let Ok(file) = File::open(&lock_path) else {
                return RawSkillLock {
                    skills: BTreeMap::new(),
                };
            };
            if let Ok(parsed) = serde_json::from_reader::<_, RawSkillLock>(BufReader::new(file)) {
                parsed
            } else {
                conflicts.push(ImportConflict {
                    kind: ImportConflictKind::InvalidSkillLock,
                    path: norm,
                    harness: None,
                    detail: "could not parse ~/.agents/.skill-lock.json as valid JSON".to_owned(),
                    next_action:
                        "repair ~/.agents/.skill-lock.json or declare [[skills]] blocks manually"
                            .to_owned(),
                });
                RawSkillLock {
                    skills: BTreeMap::new(),
                }
            }
        }
    }
}

fn validate_import_source_url(url: &str) -> Result<(), &'static str> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed != url {
        return Err("source URL is empty or has surrounding whitespace");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err("source URL contains whitespace, control chars, query, or fragment");
    }
    if trimmed.contains("${") {
        return Err("source URL contains '${' interpolation syntax");
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !matches!(scheme, "https" | "http" | "ssh" | "git") {
            return Err("unsupported source URL scheme");
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("source URL must not embed credentials or userinfo");
        }
        return Ok(());
    }
    if let Some((user_host, repo)) = trimmed.split_once(':')
        && let Some((user, host)) = user_host.rsplit_once('@')
        && !user.is_empty()
        && !host.is_empty()
        && !host.contains('/')
        && !user.contains('@')
        && !user.contains(':')
        && !repo.is_empty()
    {
        return Ok(());
    }
    Err("source URL is neither a credential-free URL nor git@host:owner/repo")
}

fn validate_import_commit(commit: &str) -> bool {
    let len = commit.len();
    (len == 40 || len == 64) && commit.bytes().all(|b| b.is_ascii_hexdigit())
}

fn upstream_skill_name(installed_name: &str, entry: &RawSkillLockEntry) -> String {
    if let Some(name) = entry.skill_name.as_deref()
        && !name.trim().is_empty()
    {
        return name.trim().to_owned();
    }
    if let Some(skill_path) = entry.skill_path.as_deref() {
        let normalized = skill_path.replace('\\', "/");
        let trimmed = normalized
            .strip_suffix("/SKILL.md")
            .or_else(|| normalized.strip_suffix("SKILL.md"))
            .unwrap_or(&normalized)
            .trim_end_matches('/');
        if let Some(last) = trimmed.rsplit('/').next()
            && !last.is_empty()
            && last != "."
            && last != ".."
        {
            return last.to_owned();
        }
    }
    installed_name.to_owned()
}

fn slugify_source_id(hint: Option<&str>, url: &str) -> String {
    let raw = hint.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        let stripped = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .or_else(|| url.strip_prefix("ssh://"))
            .or_else(|| url.strip_prefix("git://"))
            .unwrap_or(url);
        let after_host = stripped
            .split_once('/')
            .or_else(|| stripped.split_once(':'))
            .map_or(stripped, |(_, tail)| tail);
        after_host.trim_end_matches(".git")
    });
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
        "upstream-skills".to_owned()
    } else {
        trimmed.to_owned()
    }
}

struct UpstreamGroupAcc {
    source_hint: Option<String>,
    include: BTreeSet<String>,
    rename: BTreeMap<String, String>,
}

struct ValidatedLockSkill {
    url: String,
    commit: String,
    source_hint: Option<String>,
    upstream: String,
    skill_path: String,
}

fn validate_upstream_lock_entry(
    installed_name: &str,
    entry: &RawSkillLockEntry,
    installed_names: &BTreeSet<String>,
    conflicts: &mut Vec<ImportConflict>,
) -> Option<ValidatedLockSkill> {
    if !installed_names.contains(installed_name) {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::InvalidSkillLock,
            path: format!("${{HOME}}/.agents/skills/{installed_name}"),
            harness: None,
            detail: format!(
                "skill '{installed_name}' is listed in .skill-lock.json but missing on disk; omitted from profile.toml"
            ),
            next_action: "remove stale entry from .skill-lock.json or reinstall the skill"
                .to_owned(),
        });
        return None;
    }
    let Some(url) = entry.source_url.as_deref() else {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::InvalidSkillLock,
            path: format!("${{HOME}}/.agents/.skill-lock.json#{installed_name}"),
            harness: None,
            detail: format!("skill '{installed_name}' in .skill-lock.json is missing sourceUrl"),
            next_action:
                "skill routed to local.toml; add a pinned [[skills]] source in profile.toml if upstream"
                    .to_owned(),
        });
        return None;
    };
    if let Err(reason) = validate_import_source_url(url) {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::InvalidSkillLock,
            path: format!("${{HOME}}/.agents/.skill-lock.json#{installed_name}"),
            harness: None,
            detail: format!("refused unsafe sourceUrl for '{installed_name}': {reason}"),
            next_action:
                "replace credential-bearing or malformed URL with a clean HTTPS/SSH repo URL"
                    .to_owned(),
        });
        return None;
    }
    let Some(commit) = entry
        .commit
        .as_deref()
        .filter(|c| validate_import_commit(c))
    else {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::InvalidSkillLock,
            path: format!("${{HOME}}/.agents/.skill-lock.json#{installed_name}"),
            harness: None,
            detail: format!(
                "skill '{installed_name}' in .skill-lock.json is missing or has an invalid commit SHA"
            ),
            next_action: "pin an explicit 40- or 64-character hex commit SHA".to_owned(),
        });
        return None;
    };
    let upstream = upstream_skill_name(installed_name, entry);
    if contains_unsafe_manifest_chars(&upstream, false)
        || contains_unsafe_manifest_chars(installed_name, false)
    {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::UnsafeSkillPath,
            path: format!("${{HOME}}/.agents/skills/{installed_name}"),
            harness: None,
            detail: "skill name contains control characters or '${' interpolation syntax"
                .to_owned(),
            next_action: "rename the skill directory before importing".to_owned(),
        });
        return None;
    }
    let skill_path = entry.skill_path.as_deref().map_or_else(
        || upstream.clone(),
        |raw| {
            let norm = raw.replace('\\', "/");
            let trimmed = norm
                .strip_suffix("/SKILL.md")
                .or_else(|| norm.strip_suffix("SKILL.md"))
                .unwrap_or(&norm)
                .trim_matches('/');
            if trimmed.is_empty() {
                ".".to_owned()
            } else {
                trimmed.to_owned()
            }
        },
    );
    Some(ValidatedLockSkill {
        url: url.to_owned(),
        commit: commit.to_owned(),
        source_hint: entry.source.clone(),
        upstream,
        skill_path,
    })
}

fn allocate_unique_id(base: &str, used_ids: &mut BTreeSet<String>) -> String {
    if used_ids.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 2_usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

fn collect_upstream_lock_skills(
    home: &Path,
    raw_lock: RawSkillLock,
    installed_names: &BTreeSet<String>,
    used_ids: &mut BTreeSet<String>,
    conflicts: &mut Vec<ImportConflict>,
) -> (
    Vec<ImportedGitSkillSource>,
    BTreeMap<String, LockedSkill>,
    BTreeSet<String>,
) {
    let mut groups: BTreeMap<(String, String), UpstreamGroupAcc> = BTreeMap::new();
    let mut locked_skills: BTreeMap<String, LockedSkill> = BTreeMap::new();
    let mut claimed = BTreeSet::new();
    let shared_root = home.join(".agents").join("skills");

    for (installed_name, entry) in raw_lock.skills {
        let Some(valid) =
            validate_upstream_lock_entry(&installed_name, &entry, installed_names, conflicts)
        else {
            continue;
        };
        let skill_dir = shared_root.join(&installed_name);
        let validated_path = match validate_source_url(&valid.url)
            .and_then(|()| validate_commit_sha(&valid.commit))
            .and_then(|()| validate_relative_subpath(&valid.skill_path))
        {
            Ok(p) => p,
            Err(err) => {
                conflicts.push(ImportConflict {
                    kind: ImportConflictKind::InvalidSkillLock,
                    path: format!("${{HOME}}/.agents/.skill-lock.json#{installed_name}"),
                    harness: None,
                    detail: format!(
                        "upstream skill '{installed_name}' failed lock metadata validation: {err}; omitted from profile.toml"
                    ),
                    next_action:
                        "fix the lock metadata in ~/.agents/.skill-lock.json or re-add the skill with `instep lock`"
                            .to_owned(),
                });
                claimed.insert(installed_name);
                continue;
            }
        };
        let snapshot = match hash_skill_tree(&skill_dir) {
            Ok(snap) => snap,
            Err(err) => {
                conflicts.push(ImportConflict {
                    kind: ImportConflictKind::UnsafeSkillPath,
                    path: format!("${{HOME}}/.agents/skills/{installed_name}"),
                    harness: None,
                    detail: format!(
                        "could not hash upstream skill '{installed_name}' for instep.lock: {err}; omitted from profile.toml and local.toml"
                    ),
                    next_action:
                        "remove symlinks, protected files, or unsafe filenames from this skill directory and re-run `instep init --import`"
                            .to_owned(),
                });
                claimed.insert(installed_name);
                continue;
            }
        };
        let acc = groups
            .entry((valid.url.clone(), valid.commit.clone()))
            .or_insert_with(|| UpstreamGroupAcc {
                source_hint: valid.source_hint,
                include: BTreeSet::new(),
                rename: BTreeMap::new(),
            });
        if acc.include.contains(&valid.upstream) {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::InvalidSkillLock,
                path: format!("${{HOME}}/.agents/.skill-lock.json#{installed_name}"),
                harness: None,
                detail: format!(
                    "upstream skill '{}' in {} collides with another installed skill in the same commit group",
                    valid.upstream, valid.url
                ),
                next_action:
                    "deduplicate or declare a separate [[skills]] source block for the second skill"
                        .to_owned(),
            });
            continue;
        }
        acc.include.insert(valid.upstream.clone());
        if valid.upstream != installed_name {
            acc.rename.insert(valid.upstream, installed_name.clone());
        }
        locked_skills.insert(
            installed_name.clone(),
            LockedSkill {
                source_url: valid.url,
                git_ref: None,
                commit: valid.commit,
                skill_path: validated_path,
                tree_digest: snapshot.tree_digest,
                disable_model_invocation: snapshot.disable_model_invocation,
                allowed_tools: snapshot.allowed_tools,
                description_bytes: snapshot.description_bytes,
                scripts: snapshot.scripts,
            },
        );
        claimed.insert(installed_name);
    }

    (
        assign_upstream_ids(groups, used_ids),
        locked_skills,
        claimed,
    )
}

fn assign_upstream_ids(
    groups: BTreeMap<(String, String), UpstreamGroupAcc>,
    used_ids: &mut BTreeSet<String>,
) -> Vec<ImportedGitSkillSource> {
    let mut slug_counts: BTreeMap<String, usize> = BTreeMap::new();
    let entries: Vec<_> = groups
        .into_iter()
        .map(|((url, commit), acc)| {
            let base = slugify_source_id(acc.source_hint.as_deref(), &url);
            *slug_counts.entry(base.clone()).or_insert(0) += 1;
            (base, url, commit, acc)
        })
        .collect();

    let mut out = Vec::with_capacity(entries.len());
    for (base, url, commit, acc) in entries {
        let preferred = if slug_counts.get(&base).copied().unwrap_or(0) > 1 {
            let short = commit.get(..7).unwrap_or(&commit);
            format!("{base}-{short}")
        } else {
            base
        };
        let id = allocate_unique_id(&preferred, used_ids);
        out.push(ImportedGitSkillSource {
            id,
            url,
            git_ref: commit,
            include: acc.include.into_iter().collect(),
            rename: acc.rename,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn is_git_tracked_file(file_path: &Path) -> bool {
    let Ok(canon_file) = fs::canonicalize(file_path) else {
        return false;
    };
    let Some(git_root) = find_git_root(&canon_file) else {
        return false;
    };
    let Ok(rel) = canon_file.strip_prefix(&git_root) else {
        return false;
    };
    std::process::Command::new("git")
        .arg("-C")
        .arg(&git_root)
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(rel)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn collect_supporting_files(
    home: &Path,
    local_dirs: &LocalDirMatcher,
    conflicts: &mut Vec<ImportConflict>,
) -> (Vec<ImportedFileRule>, Vec<ImportedFileRule>) {
    let agents_dir = home.join(".agents");
    if !matches!(
        check_path_safety(&agents_dir, home),
        PathSafety::Clean { .. }
    ) {
        return (Vec::new(), Vec::new());
    }
    let Ok(entries) = fs::read_dir(&agents_dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut profile_files = Vec::new();
    let mut local_files = Vec::new();
    let mut used_ids = BTreeSet::new();

    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.')
            || name.eq_ignore_ascii_case("AGENTS.md")
            || !Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            continue;
        }
        if check_manifest_mixed_state(&path, home).is_err() {
            continue;
        }
        let PathSafety::Clean { is_symlink: true } = check_path_safety(&path, home) else {
            continue;
        };
        let Ok(raw_target) = fs::read_link(&path) else {
            continue;
        };
        let resolved = resolve_lexical_link_target(&path, raw_target);
        if !fs::metadata(&resolved).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let norm_src = normalize_link_path(&resolved, home);
        let norm_dst = normalize_home_path(&path, home);
        if contains_unsafe_manifest_chars(&norm_src, true)
            || contains_unsafe_manifest_chars(&norm_dst, true)
        {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::UnsafeSkillPath,
                path: norm_dst,
                harness: None,
                detail: "supporting doc symlink contains control characters or '${' syntax"
                    .to_owned(),
                next_action: "rename the file before importing".to_owned(),
            });
            continue;
        }
        let stem = Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("doc");
        let id = allocate_unique_id(&slugify_source_id(Some(stem), stem), &mut used_ids);
        if local_dirs.contains(&resolved, &norm_src) {
            local_files.push(ImportedFileRule {
                id,
                source: norm_src,
                target: norm_dst,
                local_only: true,
            });
        } else if is_git_tracked_file(&resolved) {
            profile_files.push(ImportedFileRule {
                id,
                source: norm_src,
                target: norm_dst,
                local_only: false,
            });
        }
    }
    (profile_files, local_files)
}

struct AgentImportAcc<'a> {
    used_agent_ids: BTreeMap<String, String>,
    profile_agents: Vec<ImportedAgentRule>,
    local_agents: Vec<ImportedAgentRule>,
    profile_files: &'a mut Vec<ImportedFileRule>,
    local_files: &'a mut Vec<ImportedFileRule>,
    used_file_ids: BTreeSet<String>,
}

impl AgentImportAcc<'_> {
    fn record_agent_link(
        &mut self,
        harness: HarnessId,
        agent_id: String,
        norm_src: String,
        norm_dst: String,
        is_local: bool,
    ) {
        if let Some(prev_src) = self.used_agent_ids.get(&agent_id) {
            if prev_src == &norm_src {
                let target_vec = if is_local {
                    &mut self.local_agents
                } else {
                    &mut self.profile_agents
                };
                if let Some(existing) = target_vec.iter_mut().find(|a| a.id == agent_id)
                    && !existing.harnesses.contains(&harness)
                {
                    existing.harnesses.push(harness);
                    existing.harnesses.sort();
                    return;
                }
            }
            let fid = allocate_unique_id(
                &slugify_source_id(
                    Some(&format!("agent-{}-{agent_id}", harness.as_str())),
                    &agent_id,
                ),
                &mut self.used_file_ids,
            );
            let rule = ImportedFileRule {
                id: fid,
                source: norm_src,
                target: norm_dst,
                local_only: is_local,
            };
            if is_local {
                self.local_files.push(rule);
            } else {
                self.profile_files.push(rule);
            }
        } else {
            self.used_agent_ids
                .insert(agent_id.clone(), norm_src.clone());
            let rule = ImportedAgentRule {
                id: agent_id,
                source: norm_src,
                harnesses: vec![harness],
                local_only: is_local,
            };
            if is_local {
                self.local_agents.push(rule);
            } else {
                self.profile_agents.push(rule);
            }
        }
    }
}

fn collect_agent_symlinks(
    options: &DiscoverOptions,
    detected: &[HarnessId],
    local_dirs: &LocalDirMatcher,
    profile_files: &mut Vec<ImportedFileRule>,
    local_files: &mut Vec<ImportedFileRule>,
) -> (Vec<ImportedAgentRule>, Vec<ImportedAgentRule>) {
    let home = &options.home_dir;
    let roots = [
        (HarnessId::Claude, home.join(".claude").join("agents"), "md"),
        (HarnessId::Codex, codex_root(options).join("agents"), "toml"),
        (
            HarnessId::OpenCode,
            home.join(".config").join("opencode").join("agents"),
            "md",
        ),
    ];
    let used_file_ids: BTreeSet<String> = profile_files
        .iter()
        .chain(local_files.iter())
        .map(|f| f.id.clone())
        .collect();
    let mut acc = AgentImportAcc {
        used_agent_ids: BTreeMap::new(),
        profile_agents: Vec::new(),
        local_agents: Vec::new(),
        profile_files,
        local_files,
        used_file_ids,
    };

    for (harness, dir, expected_ext) in roots {
        if !detected.contains(&harness)
            || !matches!(check_path_safety(&dir, home), PathSafety::Clean { .. })
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();

        for path in paths {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if file_name.starts_with('.')
                || !Path::new(file_name)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext))
                || check_manifest_mixed_state(&path, home).is_err()
            {
                continue;
            }
            let PathSafety::Clean { is_symlink: true } = check_path_safety(&path, home) else {
                continue;
            };
            let Ok(raw_target) = fs::read_link(&path) else {
                continue;
            };
            let resolved = resolve_lexical_link_target(&path, raw_target);
            if !fs::metadata(&resolved).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let norm_src = normalize_link_path(&resolved, home);
            let norm_dst = normalize_home_path(&path, home);
            let Some(stem) = Path::new(file_name).file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if contains_unsafe_manifest_chars(&norm_src, true)
                || contains_unsafe_manifest_chars(&norm_dst, true)
                || contains_unsafe_manifest_chars(stem, false)
            {
                continue;
            }
            let is_local = local_dirs.contains(&resolved, &norm_src);
            if !is_local && !is_git_tracked_file(&resolved) {
                continue;
            }
            acc.record_agent_link(harness, stem.to_owned(), norm_src, norm_dst, is_local);
        }
    }

    (acc.profile_agents, acc.local_agents)
}

fn is_git_tracked_skill_dir(skill_dir: &Path) -> bool {
    let Ok(canon_dir) = fs::canonicalize(skill_dir) else {
        return false;
    };
    let Some(git_root) = find_git_root(&canon_dir) else {
        return false;
    };
    let skill_md = canon_dir.join("SKILL.md");
    let Ok(rel) = skill_md.strip_prefix(&git_root) else {
        return false;
    };
    std::process::Command::new("git")
        .arg("-C")
        .arg(&git_root)
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(rel)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn collapse_local_skill_group(
    skills: Vec<RawLocalSkill>,
    local_only: bool,
    forbidden_parents: &BTreeSet<String>,
    prefix: &str,
    used_ids: &mut BTreeSet<String>,
) -> Vec<ImportedLocalSkillSource> {
    let mut by_parent: BTreeMap<String, Vec<RawLocalSkill>> = BTreeMap::new();
    let mut standalone = Vec::new();
    for item in skills {
        if forbidden_parents.contains(&item.parent_norm) {
            standalone.push(item);
        } else {
            by_parent
                .entry(item.parent_norm.clone())
                .or_default()
                .push(item);
        }
    }

    let mut out = Vec::new();
    let mut idx = 0_usize;
    for (parent_norm, items) in by_parent {
        idx = idx.saturating_add(1);
        let preferred = if idx == 1 {
            prefix.to_owned()
        } else {
            format!("{prefix}-{idx}")
        };
        let id = allocate_unique_id(&preferred, used_ids);
        let mut include = BTreeSet::new();
        let mut rename = BTreeMap::new();
        for item in items {
            if !include.insert(item.source_name.clone()) {
                // Multiple installed aliases pointing at the same source skill cannot share one
                // `rename` map key; split extra aliases into standalone source blocks so none are lost.
                standalone.push(item);
                continue;
            }
            if item.source_name != item.installed_name {
                rename.insert(item.source_name, item.installed_name);
            }
        }
        out.push(ImportedLocalSkillSource {
            id,
            path: parent_norm,
            include: include.into_iter().collect(),
            rename,
            local_only,
        });
    }

    for item in standalone {
        let slug = slugify_source_id(Some(&item.installed_name), &item.installed_name);
        let id = allocate_unique_id(&format!("{prefix}-{slug}"), used_ids);
        let mut rename = BTreeMap::new();
        if item.source_name != item.installed_name {
            rename.insert(item.source_name.clone(), item.installed_name.clone());
        }
        out.push(ImportedLocalSkillSource {
            id,
            path: item.skill_dir_norm,
            include: vec![item.source_name],
            rename,
            local_only,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn collect_skills(
    home: &Path,
    snapshot: &HostSnapshot,
    local_dirs: &LocalDirMatcher,
    conflicts: &mut Vec<ImportConflict>,
) -> ImportedSkillSets {
    let installed_names: BTreeSet<String> = snapshot
        .shared_skills
        .iter()
        .map(|s| s.name.clone())
        .collect();
    let raw_lock = read_skill_lock(home, conflicts);
    let mut used_ids = BTreeSet::new();
    let (upstream, locked_skills, claimed_from_lock) =
        collect_upstream_lock_skills(home, raw_lock, &installed_names, &mut used_ids, conflicts);

    let shared_root = home.join(".agents").join("skills");
    let mut git_symlink_raw = Vec::new();
    let mut local_raw = Vec::new();

    for name in installed_names {
        if claimed_from_lock.contains(&name) {
            continue;
        }
        let skill_path = shared_root.join(&name);
        classify_unclaimed_skill(
            &name,
            &skill_path,
            home,
            local_dirs,
            &mut git_symlink_raw,
            &mut local_raw,
            conflicts,
        );
    }

    let git_symlinks = collapse_local_skill_group(
        git_symlink_raw,
        false,
        &BTreeSet::new(),
        "tracked-local",
        &mut used_ids,
    );
    let tracked_paths: BTreeSet<String> = git_symlinks.iter().map(|s| s.path.clone()).collect();
    let local_private = collapse_local_skill_group(
        local_raw,
        true,
        &tracked_paths,
        "local-skills",
        &mut used_ids,
    );

    ImportedSkillSets {
        upstream,
        locked_skills,
        git_symlinks,
        local_private,
    }
}

fn classify_unclaimed_skill(
    name: &str,
    skill_path: &Path,
    home: &Path,
    local_dirs: &LocalDirMatcher,
    git_symlink_raw: &mut Vec<RawLocalSkill>,
    local_raw: &mut Vec<RawLocalSkill>,
    conflicts: &mut Vec<ImportConflict>,
) {
    let norm_installed = normalize_home_path(skill_path, home);
    if check_manifest_mixed_state(skill_path, home).is_err() {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::ProtectedPath,
            path: norm_installed,
            harness: None,
            detail: "skill path resolves to mixed native state file .claude.json".to_owned(),
            next_action: "remove the symlink".to_owned(),
        });
        return;
    }

    let PathSafety::Clean { is_symlink } = check_path_safety(skill_path, home) else {
        return;
    };

    let target_dir = if is_symlink {
        let Ok(raw_target) = fs::read_link(skill_path) else {
            return;
        };
        resolve_lexical_link_target(skill_path, raw_target)
    } else {
        skill_path.to_path_buf()
    };

    let Some(parent) = target_dir.parent() else {
        return;
    };
    let Some(source_name) = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToOwned::to_owned)
    else {
        return;
    };
    let parent_norm = normalize_link_path(parent, home);
    let skill_dir_norm = normalize_link_path(&target_dir, home);
    if contains_unsafe_manifest_chars(&parent_norm, true)
        || contains_unsafe_manifest_chars(&skill_dir_norm, true)
        || contains_unsafe_manifest_chars(&source_name, false)
        || contains_unsafe_manifest_chars(name, false)
    {
        conflicts.push(ImportConflict {
            kind: ImportConflictKind::UnsafeSkillPath,
            path: norm_installed,
            harness: None,
            detail: "skill path contains control characters or '${' interpolation syntax"
                .to_owned(),
            next_action: "rename the skill directory before importing".to_owned(),
        });
        return;
    }

    let raw = RawLocalSkill {
        installed_name: name.to_owned(),
        parent_norm,
        skill_dir_norm: skill_dir_norm.clone(),
        source_name,
    };

    if is_symlink
        && !local_dirs.contains(&target_dir, &skill_dir_norm)
        && is_git_tracked_skill_dir(&target_dir)
    {
        git_symlink_raw.push(raw);
    } else {
        local_raw.push(raw);
    }
}

fn collect_hands_off(options: &DiscoverOptions, snapshot: &HostSnapshot) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for hs in snapshot.harnesses.iter().filter(|h| h.detected) {
        let skills_root = harness_skills_dir(options, hs.harness);
        for reserved in &hs.reserved_dirs {
            let norm = normalize_home_path(&skills_root.join(reserved), &options.home_dir);
            if !contains_unsafe_manifest_chars(&norm, true) {
                paths.insert(norm);
            }
        }
    }
    paths.into_iter().collect()
}

fn collect_grok_compat(home: &Path, detected: &[HarnessId]) -> (bool, bool) {
    if detected.contains(&HarnessId::Grok) {
        read_grok_compat_flags(home)
    } else {
        (false, false)
    }
}

fn collect_harness_conflicts(snapshot: &HostSnapshot, conflicts: &mut Vec<ImportConflict>) {
    for hs in snapshot.harnesses.iter().filter(|h| h.detected) {
        for broken in &hs.broken_skill_links {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::BrokenSkillLink,
                path: format!("{}:{broken}", hs.harness.as_str()),
                harness: Some(hs.harness),
                detail: format!(
                    "{} has broken skill link '{broken}'",
                    hs.harness.display_name()
                ),
                next_action: format!(
                    "remove or repair broken link '{broken}' in {}",
                    hs.harness.display_name()
                ),
            });
        }
        for dedicated in &hs.dedicated_only_skills {
            conflicts.push(ImportConflict {
                kind: ImportConflictKind::DedicatedOnlySkill,
                path: dedicated.canonical_path.clone(),
                harness: Some(hs.harness),
                detail: format!(
                    "skill '{}' exists only under {} and is not in ${{HOME}}/.agents/skills",
                    dedicated.name,
                    hs.harness.display_name()
                ),
                next_action:
                    "move to ${HOME}/.agents/skills to share across harnesses, or leave dedicated"
                        .to_owned(),
            });
        }
    }
}

fn toml_str(val: &str) -> String {
    TomlValue::from(val).to_string()
}

fn toml_key(key: &str) -> String {
    Key::new(key).to_string()
}

fn write_toml_string_list(out: &mut String, key: &str, items: &[String]) {
    if items.len() <= 3 {
        let joined: Vec<String> = items.iter().map(|s| toml_str(s)).collect();
        let _ = writeln!(out, "{key} = [{}]", joined.join(", "));
        return;
    }
    let _ = writeln!(out, "{key} = [");
    for item in items {
        let _ = writeln!(out, "  {},", toml_str(item));
    }
    out.push_str("]\n");
}

fn write_instruction_blocks(
    out: &mut String,
    instructions: &[ImportedInstruction],
    local_only: bool,
) {
    for inst in instructions {
        let _ = writeln!(out, "\n[instructions.{}]", toml_key(&inst.id));
        let _ = writeln!(out, "source = {}", toml_str(&inst.source));
        if !inst.harnesses.is_empty() {
            let names: Vec<String> = inst
                .harnesses
                .iter()
                .map(|h| h.as_str().to_owned())
                .collect();
            write_toml_string_list(out, "harnesses", &names);
        }
        if !inst.targets.is_empty() {
            let pairs: Vec<String> = inst
                .targets
                .iter()
                .map(|(h, p)| format!("{} = {}", toml_key(h.as_str()), toml_str(p)))
                .collect();
            let _ = writeln!(out, "targets = {{ {} }}", pairs.join(", "));
        }
        out.push_str("mode = \"symlink\"\n");
        if local_only {
            out.push_str("local_only = true\n");
        }
    }
}

fn write_local_skill_blocks(out: &mut String, sources: &[ImportedLocalSkillSource]) {
    for src in sources {
        out.push_str("\n[[skills]]\n");
        let _ = writeln!(out, "id = {}", toml_str(&src.id));
        let _ = writeln!(
            out,
            "source = {{ kind = \"local\", path = {} }}",
            toml_str(&src.path)
        );
        if !src.include.is_empty() {
            write_toml_string_list(out, "include", &src.include);
        }
        if !src.rename.is_empty() {
            let pairs: Vec<String> = src
                .rename
                .iter()
                .map(|(from, to)| format!("{} = {}", toml_key(from), toml_str(to)))
                .collect();
            let _ = writeln!(out, "rename = {{ {} }}", pairs.join(", "));
        }
        if src.local_only {
            out.push_str("local_only = true\n");
        }
    }
}

fn write_file_blocks(out: &mut String, files: &[ImportedFileRule]) {
    for f in files {
        out.push_str("\n[[files]]\n");
        let _ = writeln!(out, "id = {}", toml_str(&f.id));
        let _ = writeln!(out, "source = {}", toml_str(&f.source));
        let _ = writeln!(out, "target = {}", toml_str(&f.target));
        out.push_str("mode = \"symlink\"\n");
        if f.local_only {
            out.push_str("local_only = true\n");
        }
    }
}

fn write_agent_blocks(out: &mut String, agents: &[ImportedAgentRule]) {
    for a in agents {
        let _ = writeln!(out, "\n[agents.{}]", toml_key(&a.id));
        let _ = writeln!(out, "source = {}", toml_str(&a.source));
        if !a.harnesses.is_empty() {
            let names: Vec<String> = a.harnesses.iter().map(|h| h.as_str().to_owned()).collect();
            write_toml_string_list(out, "harnesses", &names);
        }
        if a.local_only {
            out.push_str("local_only = true\n");
        }
    }
}

fn write_mcp_blocks(out: &mut String, servers: &[AdoptedMcpServer]) {
    for srv in servers {
        let key = toml_key(&srv.name);
        let _ = writeln!(out, "\n[mcp.{key}]");
        if !srv.harnesses.is_empty() {
            let names: Vec<String> = srv
                .harnesses
                .iter()
                .map(|h| h.as_str().to_owned())
                .collect();
            write_toml_string_list(out, "harnesses", &names);
        }
        if let Some(exp) = srv.exposure {
            let label = match exp {
                McpExposure::Direct => "direct",
                McpExposure::Deferred => "deferred",
                McpExposure::Codemode => "codemode",
                McpExposure::Unknown => "unknown",
            };
            let _ = writeln!(out, "exposure = {}", toml_str(label));
        }
        if !srv.enabled {
            out.push_str("enabled = false\n");
        }
        let _ = writeln!(out, "[mcp.{key}.transport]");
        match &srv.transport {
            McpSpecTransport::Http {
                url,
                header_env_refs,
            } => {
                out.push_str("kind = \"http\"\n");
                let _ = writeln!(out, "url = {}", toml_str(url));
                if !header_env_refs.is_empty() {
                    let pairs: Vec<String> = header_env_refs
                        .iter()
                        .map(|(h, v)| format!("{} = {}", toml_key(h), toml_str(v)))
                        .collect();
                    let _ = writeln!(out, "header_env_refs = {{ {} }}", pairs.join(", "));
                }
            }
            McpSpecTransport::Stdio {
                command,
                args,
                env_refs,
            } => {
                out.push_str("kind = \"stdio\"\n");
                let _ = writeln!(out, "command = {}", toml_str(command));
                if !args.is_empty() {
                    write_toml_string_list(out, "args", args);
                }
                if !env_refs.is_empty() {
                    write_toml_string_list(out, "env_refs", env_refs);
                }
            }
        }
    }
}

struct ProfileImportSections<'a> {
    hands_off: &'a [String],
    instructions: &'a [ImportedInstruction],
    files: &'a [ImportedFileRule],
    agents: &'a [ImportedAgentRule],
    mcp_servers: &'a [AdoptedMcpServer],
    upstream: &'a [ImportedGitSkillSource],
    git_symlinks: &'a [ImportedLocalSkillSource],
    grok_compat: (bool, bool),
}

fn render_profile_toml(sec: &ProfileImportSections<'_>) -> String {
    let mut out = String::new();
    out.push_str("# Generated read-only by `instep init --import`.\n");
    out.push_str("# Review queued conflicts and run `instep plan` before `instep apply`.\n");
    let _ = writeln!(out, "schema = {}", toml_str(MANIFEST_SCHEMA_V1));

    if !sec.hands_off.is_empty() {
        out.push('\n');
        write_toml_string_list(&mut out, "hands_off", sec.hands_off);
    }

    write_instruction_blocks(&mut out, sec.instructions, false);
    write_file_blocks(&mut out, sec.files);
    write_agent_blocks(&mut out, sec.agents);
    write_mcp_blocks(&mut out, sec.mcp_servers);

    if sec.grok_compat.0 || sec.grok_compat.1 {
        out.push_str("\n[compat.grok]\n");
        if sec.grok_compat.0 {
            out.push_str("claude_rules = false\n");
        }
        if sec.grok_compat.1 {
            out.push_str("cursor_rules = false\n");
        }
    }

    write_local_skill_blocks(&mut out, sec.git_symlinks);

    for src in sec.upstream {
        out.push_str("\n[[skills]]\n");
        let _ = writeln!(out, "id = {}", toml_str(&src.id));
        let _ = writeln!(
            out,
            "source = {{ kind = \"git\", url = {}, ref = {} }}",
            toml_str(&src.url),
            toml_str(&src.git_ref)
        );
        if !src.include.is_empty() {
            write_toml_string_list(&mut out, "include", &src.include);
        }
        if !src.rename.is_empty() {
            let pairs: Vec<String> = src
                .rename
                .iter()
                .map(|(from, to)| format!("{} = {}", toml_key(from), toml_str(to)))
                .collect();
            let _ = writeln!(out, "rename = {{ {} }}", pairs.join(", "));
        }
    }

    out
}

fn render_local_toml(
    local_instructions: &[ImportedInstruction],
    local_files: &[ImportedFileRule],
    local_agents: &[ImportedAgentRule],
    local_skills: &[ImportedLocalSkillSource],
) -> String {
    let mut out = String::new();
    out.push_str("# Machine-private L3 overrides generated read-only by `instep init --import`.\n");
    out.push_str(
        "# Keep this file untracked; Instep blocks local_only entries from tracked layers.\n",
    );
    let _ = writeln!(out, "schema = {}", toml_str(MANIFEST_SCHEMA_V1));
    out.push_str("local_only = true\n");

    write_instruction_blocks(&mut out, local_instructions, true);
    write_file_blocks(&mut out, local_files);
    write_agent_blocks(&mut out, local_agents);
    write_local_skill_blocks(&mut out, local_skills);
    out
}

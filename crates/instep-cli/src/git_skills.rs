//! Unified resolution of local and lock-verified pinned git `[[skills]]` declarations
//! into [`MaterializedSkill`] entries for pure projection planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use instep_core::{
    LayerKind, MaterializedSkill, ResolvedProfile, ResolvedSkillSource, SkillOrigin,
    normalize_plan_path,
};
use instep_discover::{SkillResolveError, normalize_home_path, resolve_local_skill_spec};
use instep_edit::{
    ensure_not_mixed_state_non_slice, ensure_not_protected_target, ensure_not_reserved_skill_dir,
};
use instep_store::{
    FetchPolicy, InstepLock, LockedSkill, StoreError, StoreFetchOptions,
    dir_has_codex_manual_policy, parse_git_source, parse_lock, resolve_locked_skill, same_repo_url,
    store_dir_for_digest, validate_commit_sha, validate_relative_subpath, verify_tree_against_lock,
};

/// Context for resolving both local and lock-verified git `[[skills]]` declarations.
pub(crate) struct SkillMaterializeContext<'a> {
    pub(crate) home: &'a Path,
    pub(crate) repo_root: Option<&'a Path>,
    pub(crate) global_lock_path: &'a Path,
    pub(crate) repo_lock_path: Option<&'a Path>,
    pub(crate) cache_dir: &'a Path,
    pub(crate) fetch_policy: FetchPolicy,
    pub(crate) require_cached: bool,
}

/// Resolve all local and pinned git `[[skills]]` sources in deterministic layer order, enforcing
/// lock verification for git skills and rejecting same-layer skill name collisions across both
/// local and git declarations.
pub(crate) fn resolve_all_skills(
    profile: &ResolvedProfile,
    ctx: &SkillMaterializeContext<'_>,
) -> Result<Vec<MaterializedSkill>> {
    let mut specs: Vec<&ResolvedSkillSource> = profile.skills.values().collect();
    specs.sort_by(|a, b| {
        (a.provenance.winning_layer, a.id.as_str())
            .cmp(&(b.provenance.winning_layer, b.id.as_str()))
    });

    let has_global_git = specs.iter().any(|s| {
        matches!(s.source, SkillOrigin::Git { .. }) && !s.provenance.winning_layer.is_repo_scoped()
    });
    let has_repo_git = specs.iter().any(|s| {
        matches!(s.source, SkillOrigin::Git { .. }) && s.provenance.winning_layer.is_repo_scoped()
    });

    let global_lock = if has_global_git {
        load_optional_lockfile(ctx.global_lock_path, ctx.home)?
    } else {
        None
    };
    let repo_lock = if has_repo_git {
        match ctx.repo_lock_path {
            Some(path) => {
                if let Some(root) = ctx.repo_root {
                    ensure_repo_lock_confined(path, root, ctx.home)?;
                }
                load_optional_lockfile(path, ctx.home)?
            }
            None => None,
        }
    } else {
        None
    };

    let fetch_opts = StoreFetchOptions::new(ctx.cache_dir.to_path_buf());
    let mut by_scope_and_name: BTreeMap<(bool, String), (LayerKind, String, MaterializedSkill)> =
        BTreeMap::new();

    for spec in specs {
        let layer = spec.provenance.winning_layer;
        let repo_scoped = layer.is_repo_scoped();
        let items = match &spec.source {
            SkillOrigin::Local { .. } => resolve_local_skill_spec(spec, ctx.home, ctx.repo_root)?,
            SkillOrigin::Git {
                url,
                git_ref,
                subpath,
            } => {
                let lock = if repo_scoped {
                    repo_lock.as_ref()
                } else {
                    global_lock.as_ref()
                };
                resolve_git_skill_spec(
                    spec,
                    url,
                    git_ref,
                    subpath.as_deref(),
                    lock,
                    ctx,
                    &fetch_opts,
                )?
            }
        };

        for item in items {
            let key = (repo_scoped, item.name.clone());
            if let Some((prev_layer, prev_id, _)) = by_scope_and_name.get(&key)
                && *prev_layer == layer
            {
                return Err(SkillResolveError::Collision {
                    skill_name: item.name,
                    first: prev_id.clone(),
                    second: spec.id.clone(),
                }
                .into());
            }
            by_scope_and_name.insert(key, (layer, spec.id.clone(), item));
        }
    }

    Ok(by_scope_and_name
        .into_values()
        .map(|(_, _, item)| item)
        .collect())
}

fn ensure_repo_lock_confined(lock_path: &Path, repo_root: &Path, home: &Path) -> Result<()> {
    if fs::symlink_metadata(lock_path).is_err() {
        return Ok(());
    }
    let canon_repo = fs::canonicalize(repo_root).map_err(|e| StoreError::Io {
        path: repo_root.to_path_buf(),
        source: e,
    })?;
    let canon_lock = fs::canonicalize(lock_path).map_err(|e| StoreError::Io {
        path: lock_path.to_path_buf(),
        source: e,
    })?;
    if !canon_lock.starts_with(&canon_repo) {
        bail!(
            "repo lockfile {} resolves outside repository root",
            normalize_home_path(lock_path, home)
        );
    }
    Ok(())
}

fn load_optional_lockfile(path: &Path, home: &Path) -> Result<Option<InstepLock>> {
    ensure_not_protected_target(path, home)?;
    ensure_not_mixed_state_non_slice(path, home)?;
    ensure_not_reserved_skill_dir(path, home)?;
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(parse_lock(&raw)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source: e,
        }
        .into()),
    }
}

fn is_valid_output_skill_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name != "."
        && name != ".."
        && !matches!(name, "synced" | ".system" | ".trash" | ".staging")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.chars().any(char::is_control)
}

fn skill_path_leaf(skill_path: &str) -> Option<&str> {
    let trimmed = skill_path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        None
    } else {
        trimmed.rsplit('/').next()
    }
}

fn skill_path_matches_subpath(skill_path: &str, subpath: Option<&str>) -> bool {
    let Some(sub) = subpath else {
        return true;
    };
    if sub == "." {
        return true;
    }
    skill_path == sub
        || skill_path
            .strip_prefix(sub)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn skill_path_matches_upstream_name(
    skill_path: &str,
    upstream_name: &str,
    subpath: Option<&str>,
) -> bool {
    if !skill_path_matches_subpath(skill_path, subpath) {
        return false;
    }
    if skill_path == "." {
        return true;
    }
    if let Some(sub) = subpath
        && sub != "."
        && skill_path == sub
    {
        return skill_path_leaf(sub) == Some(upstream_name);
    }
    skill_path_leaf(skill_path) == Some(upstream_name)
}

pub(crate) fn merge_git_subpaths(
    spec_id: &str,
    manifest_subpath: Option<&str>,
    url_subpath: Option<&str>,
) -> Result<Option<String>> {
    match (manifest_subpath, url_subpath) {
        (Some(m), Some(u)) => {
            let cm = validate_relative_subpath(m)?;
            let cu = validate_relative_subpath(u)?;
            if cm != cu {
                bail!(
                    "git skill source '{spec_id}' has conflicting subpath '{cm}' vs URL subpath '{cu}'"
                );
            }
            Ok((cm != ".").then_some(cm))
        }
        (Some(m), None) => {
            let cm = validate_relative_subpath(m)?;
            Ok((cm != ".").then_some(cm))
        }
        (None, Some(u)) => {
            let cu = validate_relative_subpath(u)?;
            Ok((cu != ".").then_some(cu))
        }
        (None, None) => Ok(None),
    }
}

fn resolve_git_skill_spec(
    spec: &ResolvedSkillSource,
    raw_url: &str,
    git_ref: &str,
    manifest_subpath: Option<&str>,
    lock: Option<&InstepLock>,
    ctx: &SkillMaterializeContext<'_>,
    fetch_opts: &StoreFetchOptions,
) -> Result<Vec<MaterializedSkill>> {
    validate_commit_sha(git_ref).map_err(|_| {
        anyhow::anyhow!(
            "git skill source '{}' must pin a 40- or 64-character commit SHA (found '{}')",
            spec.id,
            git_ref
        )
    })?;
    let parsed = parse_git_source(raw_url)?;
    let effective_subpath =
        merge_git_subpaths(&spec.id, manifest_subpath, parsed.subpath.as_deref())?;

    let Some(lockfile) = lock else {
        let missing_path = if spec.provenance.winning_layer.is_repo_scoped() {
            ctx.repo_lock_path.map_or_else(
                || "<repo>/.agents/instep.lock".to_owned(),
                |p| normalize_home_path(p, ctx.home),
            )
        } else {
            normalize_home_path(ctx.global_lock_path, ctx.home)
        };
        bail!(
            "git skill source '{}' requires lockfile {} (run `instep lock` to pin skills)",
            spec.id,
            missing_path
        );
    };

    let selected = select_locked_entries(
        spec,
        &parsed.repo_url,
        git_ref,
        effective_subpath.as_deref(),
        lockfile,
    )?;

    let repo_scope = spec
        .provenance
        .winning_layer
        .is_repo_scoped()
        .then(|| {
            ctx.repo_root.map(|r| {
                let canon = fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf());
                normalize_plan_path(&canon.to_string_lossy())
            })
        })
        .flatten();

    let mut out = Vec::with_capacity(selected.len());
    for (output_name, locked) in selected {
        if let Some(in_place) =
            try_verified_in_place_dir(spec, &output_name, locked, repo_scope.as_deref(), ctx.home)
        {
            out.push(in_place);
            continue;
        }
        let resolved = resolve_locked_skill(locked, fetch_opts, ctx.fetch_policy).with_context(
            || {
                let entry_path = store_dir_for_digest(ctx.cache_dir, &locked.tree_digest)
                    .unwrap_or_else(|_| ctx.cache_dir.to_path_buf());
                format!(
                    "skill '{output_name}' failed cache verification at {} (remove the corrupted cache directory or re-run `instep lock`)",
                    normalize_home_path(&entry_path, ctx.home)
                )
            },
        )?;
        if ctx.require_cached && !resolved.cached {
            return Err(StoreError::SkillNotCached {
                skill: output_name,
                digest: locked.tree_digest.clone(),
            }
            .into());
        }
        out.push(MaterializedSkill {
            name: output_name,
            source_path: normalize_plan_path(&resolved.effective_dir.to_string_lossy()),
            manual_only: resolved.manual_only,
            has_codex_manual_policy: resolved.has_codex_manual_policy,
            immutable_source: true,
            harnesses: spec.harnesses.clone(),
            target: spec.target.clone(),
            repo_root: repo_scope.clone(),
        });
    }
    Ok(out)
}

/// If the target destination is already a symlink-free regular directory whose confined
/// `agent-tree-v1` digest and script inventory match `locked` bit-for-bit (such as an upstream
/// skill imported in place by `instep init --import`), treat it as verified in place without
/// network fetches or clobbering the user directory.
pub(crate) fn try_verified_in_place_dir(
    spec: &ResolvedSkillSource,
    output_name: &str,
    locked: &LockedSkill,
    repo_scope: Option<&str>,
    home: &Path,
) -> Option<MaterializedSkill> {
    let base_dir = if let Some(target_dir) = &spec.target {
        let p = Path::new(target_dir);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            Path::new(repo_scope?).join(p)
        }
    } else if let Some(repo) = repo_scope {
        Path::new(repo).join(".agents").join("skills")
    } else {
        home.join(".agents").join("skills")
    };
    let dst = base_dir.join(output_name);
    let meta = fs::symlink_metadata(&dst).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    if let Some(repo) = repo_scope {
        let canon_repo = fs::canonicalize(repo).ok()?;
        let canon_dst = fs::canonicalize(&dst).ok()?;
        if !canon_dst.starts_with(&canon_repo) {
            return None;
        }
    }
    let snapshot = verify_tree_against_lock(&dst, locked).ok()?;
    if snapshot.disable_model_invocation != locked.disable_model_invocation {
        return None;
    }
    let has_codex_manual_policy = dir_has_codex_manual_policy(&dst);
    Some(MaterializedSkill {
        name: output_name.to_owned(),
        source_path: normalize_plan_path(&dst.to_string_lossy()),
        manual_only: snapshot.disable_model_invocation,
        has_codex_manual_policy,
        immutable_source: true,
        harnesses: spec.harnesses.clone(),
        target: spec.target.clone(),
        repo_root: repo_scope.map(ToOwned::to_owned),
    })
}

pub(crate) fn select_locked_entries<'a>(
    spec: &ResolvedSkillSource,
    repo_url: &str,
    commit: &str,
    subpath: Option<&str>,
    lockfile: &'a InstepLock,
) -> Result<Vec<(String, &'a LockedSkill)>> {
    let exclude_set: BTreeSet<&str> = spec.exclude.iter().map(String::as_str).collect();
    for (orig, renamed) in &spec.rename {
        if !is_valid_output_skill_name(renamed) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!("invalid rename target '{renamed}' for skill '{orig}'"),
            }
            .into());
        }
    }

    if !spec.include.is_empty() {
        return select_explicit_included_entries(
            spec,
            repo_url,
            commit,
            subpath,
            lockfile,
            &exclude_set,
        );
    }

    let mut matched = Vec::new();
    for (output_name, locked) in &lockfile.skills {
        if !same_repo_url(&locked.source_url, repo_url)
            || !locked.commit.eq_ignore_ascii_case(commit)
            || !skill_path_matches_subpath(&locked.skill_path, subpath)
        {
            continue;
        }
        if !is_valid_output_skill_name(output_name) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!("invalid locked skill name '{output_name}'"),
            }
            .into());
        }
        let leaf = skill_path_leaf(&locked.skill_path);
        if exclude_set.contains(output_name.as_str())
            || leaf.is_some_and(|l| exclude_set.contains(l))
        {
            continue;
        }
        matched.push((output_name.clone(), locked));
    }

    for (orig, renamed) in &spec.rename {
        let found = matched.iter().any(|(out_name, locked)| {
            out_name == renamed
                && skill_path_matches_upstream_name(&locked.skill_path, orig, subpath)
        });
        if !found {
            return Err(StoreError::MissingLockEntry {
                skill: renamed.clone(),
            }
            .into());
        }
    }

    if matched.is_empty() {
        return Err(StoreError::MissingLockEntry {
            skill: spec.id.clone(),
        }
        .into());
    }
    Ok(matched)
}

fn select_explicit_included_entries<'a>(
    spec: &ResolvedSkillSource,
    repo_url: &str,
    commit: &str,
    subpath: Option<&str>,
    lockfile: &'a InstepLock,
    exclude_set: &BTreeSet<&str>,
) -> Result<Vec<(String, &'a LockedSkill)>> {
    let include_set: BTreeSet<&str> = spec.include.iter().map(String::as_str).collect();
    for orig in spec.rename.keys() {
        if !include_set.contains(orig.as_str()) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!("renamed skill '{orig}' is not listed in include"),
            }
            .into());
        }
    }

    let mut out = Vec::new();
    let mut seen_outputs = BTreeSet::new();
    for upstream_name in &spec.include {
        if exclude_set.contains(upstream_name.as_str()) {
            continue;
        }
        let output_name = spec
            .rename
            .get(upstream_name)
            .cloned()
            .unwrap_or_else(|| upstream_name.clone());
        if !is_valid_output_skill_name(&output_name) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!("invalid output skill name '{output_name}'"),
            }
            .into());
        }
        if !seen_outputs.insert(output_name.clone()) {
            return Err(SkillResolveError::Collision {
                skill_name: output_name,
                first: spec.id.clone(),
                second: spec.id.clone(),
            }
            .into());
        }
        let Some(locked) = lockfile.skills.get(&output_name) else {
            return Err(StoreError::MissingLockEntry { skill: output_name }.into());
        };
        if !same_repo_url(&locked.source_url, repo_url) {
            return Err(StoreError::LockMismatch {
                skill: output_name,
                detail: "source_url does not match manifest".to_owned(),
            }
            .into());
        }
        if !locked.commit.eq_ignore_ascii_case(commit) {
            return Err(StoreError::LockMismatch {
                skill: output_name,
                detail: format!(
                    "lockfile pins commit {}, manifest pins {commit}",
                    locked.commit
                ),
            }
            .into());
        }
        if !skill_path_matches_upstream_name(&locked.skill_path, upstream_name, subpath) {
            return Err(StoreError::LockMismatch {
                skill: output_name,
                detail: format!(
                    "lockfile skill_path '{}' does not match '{}' under subpath {:?}",
                    locked.skill_path, upstream_name, subpath
                ),
            }
            .into());
        }
        out.push((output_name, locked));
    }
    Ok(out)
}

/// Resolve the cache directory (`--cache-dir` > `${XDG_CACHE_HOME}/instep` > `${HOME}/.cache/instep`),
/// rejecting relative `XDG_CACHE_HOME` and protected credential paths, and normalizing any `..` or
/// `.` segments even when the target directory does not exist yet.
pub(crate) fn resolve_cache_dir(
    explicit: Option<&PathBuf>,
    custom_home: bool,
    home: &Path,
) -> Result<PathBuf> {
    let raw_dir = if let Some(p) = explicit {
        p.clone()
    } else if custom_home {
        home.join(".cache").join("instep")
    } else if let Some(xdg) = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|v| !v.is_empty())
    {
        let xdg_path = PathBuf::from(&xdg);
        if !xdg_path.is_absolute() {
            return Err(instep_edit::EditError::RelativePathNotAllowed { path: xdg }.into());
        }
        xdg_path.join("instep")
    } else {
        home.join(".cache").join("instep")
    };
    let dir = crate::absolutize_path(&raw_dir)?;
    ensure_not_protected_target(&dir, home)?;
    ensure_not_mixed_state_non_slice(&dir, home)?;
    ensure_not_reserved_skill_dir(&dir, home)?;
    Ok(dir)
}

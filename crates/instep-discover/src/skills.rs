//! Read-only resolution of `SkillOrigin::Local` manifest entries into
//! [`MaterializedSkill`] items ready for pure projection planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use instep_core::{
    LayerKind, MaterializedSkill, ResolvedProfile, ResolvedSkillSource, SkillOrigin,
    normalize_plan_path,
};
use thiserror::Error;

use crate::{
    ManifestReadError, PathSafety, RESERVED_SKILL_DIRS, SafeRead, check_manifest_mixed_state,
    check_path_safety, codex_yaml_disables_implicit_invocation,
    frontmatter_disables_model_invocation, normalize_home_path, safe_read_to_string,
    split_frontmatter,
};

/// Errors returned when resolving local `[[skills]]` declarations on disk.
#[derive(Debug, Error)]
pub enum SkillResolveError {
    #[error("local skill source '{id}' not found: {path}")]
    NotFound { id: String, path: String },

    #[error("local skill source '{id}' refused protected target {path} (resolves to {resolved})")]
    ProtectedTarget {
        id: String,
        path: String,
        resolved: String,
    },

    #[error("invalid skill source '{id}': {detail}")]
    InvalidSkill { id: String, detail: String },

    #[error(
        "skill name collision for '{skill_name}': declared by both '{first}' and '{second}' (pass --id <existing-id> to update an existing source or remove one)"
    )]
    Collision {
        skill_name: String,
        first: String,
        second: String,
    },

    #[error("filesystem error reading skill source {path}: {message}")]
    Io { path: String, message: String },
}

/// Resolve all `SkillOrigin::Local` declarations in `profile` strictly read-only into
/// deterministic [`MaterializedSkill`] records.
///
/// Higher-precedence layers override lower-precedence layers on identical output skill names.
/// Same-layer collisions and missing `include` entries fail closed.
///
/// # Errors
///
/// Returns [`SkillResolveError`] if a local source path is missing, resolves to a protected
/// credential target, contains invalid renames, misses an explicitly included skill, or collides
/// within the same layer.
pub fn resolve_local_skills(
    profile: &ResolvedProfile,
    home: &Path,
    repo_root: Option<&Path>,
) -> Result<Vec<MaterializedSkill>, SkillResolveError> {
    let mut specs: Vec<&ResolvedSkillSource> = profile.skills.values().collect();
    specs.sort_by(|a, b| {
        (a.provenance.winning_layer, a.id.as_str())
            .cmp(&(b.provenance.winning_layer, b.id.as_str()))
    });

    let mut by_scope_and_name: BTreeMap<(bool, String), (LayerKind, String, MaterializedSkill)> =
        BTreeMap::new();

    for spec in specs {
        let SkillOrigin::Local { path } = &spec.source else {
            continue;
        };
        let resolved_items = resolve_one_local_spec(spec, path, home, repo_root)?;
        let layer = spec.provenance.winning_layer;
        let repo_scoped = layer.is_repo_scoped();

        for item in resolved_items {
            let key = (repo_scoped, item.name.clone());
            if let Some((prev_layer, prev_id, _)) = by_scope_and_name.get(&key)
                && *prev_layer == layer
            {
                return Err(SkillResolveError::Collision {
                    skill_name: item.name,
                    first: prev_id.clone(),
                    second: spec.id.clone(),
                });
            }
            by_scope_and_name.insert(key, (layer, spec.id.clone(), item));
        }
    }

    Ok(by_scope_and_name
        .into_values()
        .map(|(_, _, item)| item)
        .collect())
}

fn is_valid_skill_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name != "."
        && name != ".."
        && !RESERVED_SKILL_DIRS.contains(&name)
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn ensure_safe_skill_path(id: &str, path: &Path, home: &Path) -> Result<(), SkillResolveError> {
    if let Err(ManifestReadError::ProtectedTarget { resolved, .. }) =
        check_manifest_mixed_state(path, home)
    {
        return Err(SkillResolveError::ProtectedTarget {
            id: id.to_owned(),
            path: normalize_home_path(path, home),
            resolved,
        });
    }
    match check_path_safety(path, home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => Err(SkillResolveError::NotFound {
            id: id.to_owned(),
            path: normalize_home_path(path, home),
        }),
        PathSafety::Protected { resolved } => Err(SkillResolveError::ProtectedTarget {
            id: id.to_owned(),
            path: normalize_home_path(path, home),
            resolved,
        }),
        PathSafety::IoError(message) => Err(SkillResolveError::Io {
            path: normalize_home_path(path, home),
            message,
        }),
        PathSafety::Clean { .. } => Ok(()),
    }
}

fn anchor_local_source(
    spec: &ResolvedSkillSource,
    raw_path: &str,
    repo_root: Option<&Path>,
) -> Result<(PathBuf, Option<String>), SkillResolveError> {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        let repo_scope = spec
            .provenance
            .winning_layer
            .is_repo_scoped()
            .then(|| {
                repo_root.map(|r| {
                    let canon = fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf());
                    normalize_plan_path(&canon.to_string_lossy())
                })
            })
            .flatten();
        return Ok((p.to_path_buf(), repo_scope));
    }
    if spec.provenance.winning_layer.is_repo_scoped()
        && let Some(root) = repo_root
    {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let repo_scope = Some(normalize_plan_path(&canon.to_string_lossy()));
        return Ok((canon.join(p), repo_scope));
    }
    Err(SkillResolveError::InvalidSkill {
        id: spec.id.clone(),
        detail: format!("local skill path '{raw_path}' must be absolute"),
    })
}

fn discover_local_candidates(
    id: &str,
    root: &Path,
    home: &Path,
) -> Result<BTreeMap<String, PathBuf>, SkillResolveError> {
    ensure_safe_skill_path(id, root, home)?;
    let meta = fs::metadata(root).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            SkillResolveError::NotFound {
                id: id.to_owned(),
                path: normalize_home_path(root, home),
            }
        } else {
            SkillResolveError::Io {
                path: normalize_home_path(root, home),
                message: e.to_string(),
            }
        }
    })?;
    if !meta.is_dir() {
        return Err(SkillResolveError::InvalidSkill {
            id: id.to_owned(),
            detail: format!("'{}' is not a directory", normalize_home_path(root, home)),
        });
    }

    let mut candidates = BTreeMap::new();
    let direct_skill_md = root.join("SKILL.md");
    if direct_skill_md.exists() || fs::symlink_metadata(&direct_skill_md).is_ok() {
        ensure_safe_skill_path(id, &direct_skill_md, home)?;
        let Some(name) = root.file_name().and_then(|n| n.to_str()) else {
            return Err(SkillResolveError::InvalidSkill {
                id: id.to_owned(),
                detail: "single skill directory has no valid UTF-8 directory name".to_owned(),
            });
        };
        if !is_valid_skill_name(name) {
            return Err(SkillResolveError::InvalidSkill {
                id: id.to_owned(),
                detail: format!("invalid skill directory name '{name}'"),
            });
        }
        candidates.insert(name.to_owned(), root.to_path_buf());
        return Ok(candidates);
    }

    let entries = fs::read_dir(root).map_err(|e| SkillResolveError::Io {
        path: normalize_home_path(root, home),
        message: e.to_string(),
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| SkillResolveError::Io {
            path: normalize_home_path(root, home),
            message: e.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_valid_skill_name(&name) {
            continue;
        }
        let child = entry.path();
        if let Err(ManifestReadError::ProtectedTarget { resolved, .. }) =
            check_manifest_mixed_state(&child, home)
        {
            return Err(SkillResolveError::ProtectedTarget {
                id: id.to_owned(),
                path: normalize_home_path(&child, home),
                resolved,
            });
        }
        match check_path_safety(&child, home) {
            PathSafety::Missing | PathSafety::BrokenSymlink => continue,
            PathSafety::Protected { resolved } => {
                return Err(SkillResolveError::ProtectedTarget {
                    id: id.to_owned(),
                    path: normalize_home_path(&child, home),
                    resolved,
                });
            }
            PathSafety::IoError(message) => {
                return Err(SkillResolveError::Io {
                    path: normalize_home_path(&child, home),
                    message,
                });
            }
            PathSafety::Clean { .. } => {}
        }
        if !child.is_dir() {
            continue;
        }
        let skill_md = child.join("SKILL.md");
        if fs::symlink_metadata(&skill_md).is_err() {
            continue;
        }
        ensure_safe_skill_path(id, &skill_md, home)?;
        candidates.insert(name, child);
    }

    Ok(candidates)
}

fn ensure_repo_confined_canonical(
    spec_id: &str,
    path: &Path,
    repo_scope: Option<&str>,
    home: &Path,
) -> Result<(), SkillResolveError> {
    let Some(repo_root) = repo_scope else {
        return Ok(());
    };
    let canon_repo = fs::canonicalize(repo_root).map_err(|e| SkillResolveError::Io {
        path: normalize_home_path(Path::new(repo_root), home),
        message: e.to_string(),
    })?;
    let canon_path = fs::canonicalize(path).map_err(|e| SkillResolveError::Io {
        path: normalize_home_path(path, home),
        message: e.to_string(),
    })?;
    if !canon_path.starts_with(&canon_repo) {
        return Err(SkillResolveError::InvalidSkill {
            id: spec_id.to_owned(),
            detail: format!(
                "repo-scoped skill path '{}' resolves outside repository root",
                normalize_home_path(path, home)
            ),
        });
    }
    Ok(())
}

fn inspect_local_skill_flags(
    spec_id: &str,
    skill_dir: &Path,
    repo_scope: Option<&str>,
    home: &Path,
) -> Result<(bool, bool), SkillResolveError> {
    ensure_repo_confined_canonical(spec_id, skill_dir, repo_scope, home)?;
    let skill_md = skill_dir.join("SKILL.md");
    ensure_repo_confined_canonical(spec_id, &skill_md, repo_scope, home)?;
    let raw_md = match safe_read_to_string(&skill_md, home) {
        SafeRead::Ok(text) => text,
        SafeRead::Missing => {
            return Err(SkillResolveError::NotFound {
                id: spec_id.to_owned(),
                path: normalize_home_path(&skill_md, home),
            });
        }
        SafeRead::Protected { resolved } => {
            return Err(SkillResolveError::ProtectedTarget {
                id: spec_id.to_owned(),
                path: normalize_home_path(&skill_md, home),
                resolved,
            });
        }
        SafeRead::IoError(message) => {
            return Err(SkillResolveError::Io {
                path: normalize_home_path(&skill_md, home),
                message,
            });
        }
    };
    let (frontmatter, _) = split_frontmatter(&raw_md);
    let manual_only = frontmatter.is_some_and(frontmatter_disables_model_invocation);

    let agents_dir = skill_dir.join("agents");
    if fs::symlink_metadata(&agents_dir).is_ok() {
        ensure_repo_confined_canonical(spec_id, &agents_dir, repo_scope, home)?;
    }
    let yaml_path = agents_dir.join("openai.yaml");
    if fs::symlink_metadata(&yaml_path).is_ok() {
        ensure_repo_confined_canonical(spec_id, &yaml_path, repo_scope, home)?;
    }
    let has_codex_manual_policy = match safe_read_to_string(&yaml_path, home) {
        SafeRead::Ok(content) => codex_yaml_disables_implicit_invocation(&content),
        SafeRead::Missing => false,
        SafeRead::Protected { resolved } => {
            return Err(SkillResolveError::ProtectedTarget {
                id: spec_id.to_owned(),
                path: normalize_home_path(&yaml_path, home),
                resolved,
            });
        }
        SafeRead::IoError(message) => {
            return Err(SkillResolveError::Io {
                path: normalize_home_path(&yaml_path, home),
                message,
            });
        }
    };
    Ok((manual_only, has_codex_manual_policy))
}

/// Resolve a single `SkillOrigin::Local` manifest declaration strictly read-only into
/// [`MaterializedSkill`] items.
///
/// # Errors
///
/// Returns [`SkillResolveError`] if the local source path is missing, resolves to a protected
/// credential target, escapes repository confinement, or has invalid `include`/`rename` entries.
pub fn resolve_local_skill_spec(
    spec: &ResolvedSkillSource,
    home: &Path,
    repo_root: Option<&Path>,
) -> Result<Vec<MaterializedSkill>, SkillResolveError> {
    let SkillOrigin::Local { path } = &spec.source else {
        return Ok(Vec::new());
    };
    resolve_one_local_spec(spec, path, home, repo_root)
}

fn resolve_one_local_spec(
    spec: &ResolvedSkillSource,
    raw_path: &str,
    home: &Path,
    repo_root: Option<&Path>,
) -> Result<Vec<MaterializedSkill>, SkillResolveError> {
    let (root, repo_scope) = anchor_local_source(spec, raw_path, repo_root)?;
    let candidates = discover_local_candidates(&spec.id, &root, home)?;

    let include_set: BTreeSet<&str> = spec.include.iter().map(String::as_str).collect();
    let exclude_set: BTreeSet<&str> = spec.exclude.iter().map(String::as_str).collect();

    for req in &spec.include {
        if !candidates.contains_key(req.as_str()) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!(
                    "included skill '{req}' not found under '{}'",
                    normalize_home_path(&root, home)
                ),
            });
        }
    }
    for (orig, renamed) in &spec.rename {
        if !is_valid_skill_name(renamed) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!("invalid rename target '{renamed}' for skill '{orig}'"),
            });
        }
        if !candidates.contains_key(orig.as_str()) {
            return Err(SkillResolveError::InvalidSkill {
                id: spec.id.clone(),
                detail: format!(
                    "renamed skill '{orig}' not found under '{}'",
                    normalize_home_path(&root, home)
                ),
            });
        }
    }

    let mut out = Vec::new();
    let mut seen_outputs = BTreeSet::new();

    for (natural_name, skill_dir) in candidates {
        if !include_set.is_empty() && !include_set.contains(natural_name.as_str()) {
            continue;
        }
        if exclude_set.contains(natural_name.as_str()) {
            continue;
        }
        let output_name = spec
            .rename
            .get(&natural_name)
            .cloned()
            .unwrap_or(natural_name);
        if !seen_outputs.insert(output_name.clone()) {
            return Err(SkillResolveError::Collision {
                skill_name: output_name,
                first: spec.id.clone(),
                second: spec.id.clone(),
            });
        }

        let (manual_only, has_codex_manual_policy) =
            inspect_local_skill_flags(&spec.id, &skill_dir, repo_scope.as_deref(), home)?;
        let source_path = normalize_plan_path(&skill_dir.to_string_lossy());
        out.push(MaterializedSkill {
            name: output_name,
            source_path,
            manual_only,
            has_codex_manual_policy,
            immutable_source: false,
            harnesses: spec.harnesses.clone(),
            target: spec.target.clone(),
            repo_root: repo_scope.clone(),
        });
    }

    Ok(out)
}

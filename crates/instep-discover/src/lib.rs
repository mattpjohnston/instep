#![forbid(unsafe_code)]

pub mod import;
pub mod mcp_adopt;
pub mod skills;
mod t3_json;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufReader, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use instep_core::{
    EvidenceGrade, FindingKind, GapReason, HarnessId, HarnessSnapshot, HostSnapshot,
    InstructionEntry, LeakObservation, McpExposure, McpServerEntry, McpTransport, Severity,
    SkillEntry, UnverifiedGap,
};
use serde::Deserialize;
use thiserror::Error;
use toml_edit::DocumentMut;

pub use import::{
    ImportBundle, ImportConflict, ImportConflictKind, ImportError, ImportSummary,
    import_host_setup, import_host_setup_with_config_dir,
};
pub use mcp_adopt::{AdoptedMcpServer, McpAdoptConflict, McpAdoptReport, discover_adoptable_mcp};
pub use skills::{SkillResolveError, resolve_local_skill_spec, resolve_local_skills};

/// Errors returned by read-only discovery.
#[derive(Debug, Error)]
pub enum DiscoverError {
    #[error("home directory does not exist: {0}")]
    MissingHome(PathBuf),
}

/// Errors returned while safely reading a manifest file.
#[derive(Debug, Error)]
pub enum ManifestReadError {
    #[error("manifest file not found: {0}")]
    NotFound(PathBuf),

    #[error("refused to read manifest {path}: resolves to protected target {resolved}")]
    ProtectedTarget { path: String, resolved: String },

    #[error("refused repo-local manifest {path}: {detail}")]
    UntrackedRepoLocal { path: String, detail: String },

    #[error("could not read manifest {path}: {message}")]
    IoError { path: String, message: String },
}

/// Options controlling read-only discovery.
#[derive(Debug, Clone)]
pub struct DiscoverOptions {
    pub home_dir: PathBuf,
    pub cwd: PathBuf,
    pub host_id: String,
    pub captured_at: String,
    pub opencode_disable_claude_skills: bool,
    pub codex_home: Option<PathBuf>,
    pub pi_agent_dir: Option<PathBuf>,
    pub copilot_home: Option<PathBuf>,
}

/// Reserved client-owned directories that must never be counted as shared skills.
pub(crate) const RESERVED_SKILL_DIRS: &[&str] = &["synced", ".system", ".trash", ".staging"];

/// Filenames of protected credential stores that Instep refuses to open, even through symlinks.
const PROTECTED_FILENAMES: &[&str] = &[
    "auth.json",
    ".credentials.json",
    "antigravity-oauth-token",
    "mcp-auth.json",
    "secrets.json",
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
];

/// Directory components belonging to credential/key stores that Instep refuses to traverse.
const PROTECTED_DIR_COMPONENTS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube"];

/// Protected key/certificate extensions.
const PROTECTED_EXTENSIONS: &[&str] = &["pem", "key", "p12", "pfx"];

pub(crate) enum PathSafety {
    Clean { is_symlink: bool },
    Missing,
    BrokenSymlink,
    Protected { resolved: String },
    IoError(String),
}

pub(crate) enum SafeRead {
    Ok(String),
    Missing,
    Protected { resolved: String },
    IoError(String),
}

/// Mutable collectors shared during a single host discovery pass.
struct ScanSink<'a> {
    home: &'a Path,
    leaks: &'a mut Vec<LeakObservation>,
    gaps: &'a mut Vec<UnverifiedGap>,
}

impl ScanSink<'_> {
    fn record_protected(
        &mut self,
        harness: Option<HarnessId>,
        surface: &str,
        path: &Path,
        resolved: &str,
    ) {
        let norm = normalize_home_path(path, self.home);
        self.leaks.push(LeakObservation {
            kind: FindingKind::ProtectedPathRedirect,
            severity: Severity::High,
            consumer: harness,
            source_owner: None,
            path: norm.clone(),
            bytes: 0,
            adds_startup_weight: false,
            summary: format!(
                "refused to read {norm}: path resolves to protected target {resolved}"
            ),
            next_action: format!("remove or retarget symlink {norm} away from credential storage"),
        });
        self.gaps.push(UnverifiedGap {
            harness,
            surface: surface.to_owned(),
            reason: GapReason::ProtectedTarget,
            detail: format!("refused to open {norm}: resolves to protected credential store"),
        });
    }

    fn record_read_error(
        &mut self,
        harness: Option<HarnessId>,
        surface: &str,
        path: &Path,
        err: &str,
    ) {
        let norm = normalize_home_path(path, self.home);
        self.gaps.push(UnverifiedGap {
            harness,
            surface: surface.to_owned(),
            reason: GapReason::ReadError,
            detail: format!("could not read {norm}: {err}"),
        });
    }
}

/// Scan a host strictly read-only without opening protected credential targets or executing tools.
///
/// # Errors
///
/// Returns [`DiscoverError::MissingHome`] if `options.home_dir` does not exist.
pub fn discover_host(options: &DiscoverOptions) -> Result<HostSnapshot, DiscoverError> {
    if !options.home_dir.is_dir() {
        return Err(DiscoverError::MissingHome(options.home_dir.clone()));
    }

    let home = &options.home_dir;
    let mut host_gaps = Vec::new();
    let mut leaks = Vec::new();
    let shared_skills = {
        let mut sink = ScanSink {
            home,
            leaks: &mut leaks,
            gaps: &mut host_gaps,
        };
        scan_shared_skills(&mut sink)
    };
    let shared_names: BTreeSet<&str> = shared_skills.iter().map(|s| s.name.as_str()).collect();

    let mut harnesses = Vec::with_capacity(HarnessId::ALL.len());
    let mut t3_disabled_skills = Vec::new();
    for harness in HarnessId::ALL {
        let (hs, disabled) = scan_harness(options, harness, &shared_names, &mut leaks);
        if harness == HarnessId::T3Code {
            t3_disabled_skills = disabled;
        }
        harnesses.push(hs);
    }

    {
        let mut sink = ScanSink {
            home,
            leaks: &mut leaks,
            gaps: &mut host_gaps,
        };
        detect_leaks(
            options,
            &harnesses,
            &shared_names,
            &t3_disabled_skills,
            &mut sink,
        );
    }

    Ok(HostSnapshot {
        host_id: options.host_id.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        captured_at: options.captured_at.clone(),
        shared_skills,
        harnesses,
        leaks,
        host_gaps,
    })
}

/// Normalize a path by replacing the host home prefix with `${HOME}` and using `/` separators.
/// An empty `home` means that the home directory is unknown.
#[must_use]
pub fn normalize_home_path(path: &Path, home: &Path) -> String {
    if !home.as_os_str().is_empty()
        && let Ok(rel) = path.strip_prefix(home)
    {
        if rel.as_os_str().is_empty() {
            "${HOME}".to_owned()
        } else {
            format!("${{HOME}}/{}", rel.to_string_lossy().replace('\\', "/"))
        }
    } else {
        path.to_string_lossy().replace('\\', "/")
    }
}

fn is_mixed_state_manifest_target(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(".claude.json"))
}

pub(crate) fn check_manifest_mixed_state(
    path: &Path,
    home: &Path,
) -> Result<(), ManifestReadError> {
    let norm = normalize_home_path(path, home);
    if is_mixed_state_manifest_target(path) {
        return Err(ManifestReadError::ProtectedTarget {
            path: norm.clone(),
            resolved: norm,
        });
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
        && let Ok(target) = fs::read_link(path)
    {
        let raw_target = if target.is_absolute() {
            target
        } else {
            path.parent().map_or(target.clone(), |p| p.join(&target))
        };
        if is_mixed_state_manifest_target(&raw_target) {
            return Err(ManifestReadError::ProtectedTarget {
                path: norm,
                resolved: normalize_home_path(&raw_target, home),
            });
        }
    }
    if let Ok(canonical) = fs::canonicalize(path)
        && is_mixed_state_manifest_target(&canonical)
    {
        return Err(ManifestReadError::ProtectedTarget {
            path: norm,
            resolved: normalize_home_path(&canonical, home),
        });
    }
    Ok(())
}

/// Read a manifest file strictly read-only, refusing direct or symlinked paths into protected
/// credential stores or mixed native state files such as `.claude.json`.
///
/// # Errors
///
/// Returns [`ManifestReadError::NotFound`] if the file does not exist,
/// [`ManifestReadError::ProtectedTarget`] if the path or symlink target is protected, or
/// [`ManifestReadError::IoError`] for other filesystem read errors.
pub fn read_manifest_file(path: &Path, home: &Path) -> Result<String, ManifestReadError> {
    check_manifest_mixed_state(path, home)?;
    match safe_read_to_string(path, home) {
        SafeRead::Ok(text) => Ok(text),
        SafeRead::Missing => Err(ManifestReadError::NotFound(path.to_path_buf())),
        SafeRead::Protected { resolved } => Err(ManifestReadError::ProtectedTarget {
            path: normalize_home_path(path, home),
            resolved,
        }),
        SafeRead::IoError(message) => Err(ManifestReadError::IoError {
            path: normalize_home_path(path, home),
            message,
        }),
    }
}

fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_dir() {
        Some(start)
    } else {
        start.parent()
    };
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

/// Verify that an auto-discovered repository-local manifest is untracked and gitignored when it
/// sits inside a Git repository.
///
/// # Errors
///
/// Returns [`ManifestReadError::UntrackedRepoLocal`] if the file is inside a Git repository and
/// is tracked or not gitignored, or if Git status cannot be confirmed.
pub fn verify_repo_local_gitignored(path: &Path, home: &Path) -> Result<(), ManifestReadError> {
    // Do NOT canonicalize `path` itself before locating `.git`, or a tracked symlink pointing
    // outside the repository would escape git tracking and gitignore verification.
    let Some(git_root) = find_git_root(path) else {
        return Ok(());
    };
    let rel = path.strip_prefix(&git_root).unwrap_or(path);
    let norm = normalize_home_path(path, home);

    let tracked = std::process::Command::new("git")
        .arg("-C")
        .arg(&git_root)
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(rel)
        .output();
    match tracked {
        Ok(out) if out.status.success() => {
            return Err(ManifestReadError::UntrackedRepoLocal {
                path: norm,
                detail: "file is tracked by git; repo-local manifests must stay gitignored"
                    .to_owned(),
            });
        }
        Ok(_) => {}
        Err(err) => {
            return Err(ManifestReadError::UntrackedRepoLocal {
                path: norm,
                detail: format!("could not verify git tracking status: {err}"),
            });
        }
    }

    let ignored = std::process::Command::new("git")
        .arg("-C")
        .arg(&git_root)
        .args(["check-ignore", "-q", "--"])
        .arg(rel)
        .output();
    match ignored {
        Ok(out) if out.status.success() => Ok(()),
        Ok(_) => Err(ManifestReadError::UntrackedRepoLocal {
            path: norm,
            detail: "file is not gitignored; add it to .gitignore or .git/info/exclude".to_owned(),
        }),
        Err(err) => Err(ManifestReadError::UntrackedRepoLocal {
            path: norm,
            detail: format!("could not verify gitignore status: {err}"),
        }),
    }
}

/// Detect which supported harnesses have an existing, non-protected config directory under `options`.
///
/// # Errors
///
/// Returns [`DiscoverError::MissingHome`] if `options.home_dir` does not exist.
pub fn detect_installed_harnesses(
    options: &DiscoverOptions,
) -> Result<BTreeSet<HarnessId>, DiscoverError> {
    if !options.home_dir.is_dir() {
        return Err(DiscoverError::MissingHome(options.home_dir.clone()));
    }
    let mut installed = BTreeSet::new();
    for harness in HarnessId::ALL {
        let root = harness_config_dir(options, harness);
        if matches!(
            check_path_safety(&root, &options.home_dir),
            PathSafety::Clean { .. }
        ) {
            installed.insert(harness);
        }
    }
    Ok(installed)
}

/// Detect the Linux distribution slug from `/etc/os-release` when running on Linux.
#[must_use]
pub fn detect_linux_distro() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/etc/os-release").ok()?;
        for line in raw.lines() {
            if let Some(val) = line.strip_prefix("ID=") {
                let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_ascii_lowercase());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Resolve an executable binary name along `path_env` without opening protected credential paths.
#[must_use]
pub fn resolve_binary_in_path(name: &str, home: &Path, path_env: Option<&OsStr>) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return None;
    }
    let paths = path_env?;
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join(name);
        if !matches!(
            check_path_safety(&candidate, home),
            PathSafety::Clean { .. }
        ) {
            continue;
        }
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        if meta.permissions().mode() & 0o111 == 0 {
            continue;
        }
        return Some(candidate.to_string_lossy().replace('\\', "/"));
    }
    None
}

fn is_protected_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if PROTECTED_FILENAMES.contains(&lower.as_str()) || lower.starts_with(".env") {
            return true;
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && PROTECTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && let Some(s) = seg.to_str()
            && PROTECTED_DIR_COMPONENTS.contains(&s.to_ascii_lowercase().as_str())
        {
            return true;
        }
    }
    false
}

pub(crate) fn check_path_safety(path: &Path, home: &Path) -> PathSafety {
    if is_protected_path(path) {
        return PathSafety::Protected {
            resolved: normalize_home_path(path, home),
        };
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return PathSafety::Missing,
        Err(e) => return PathSafety::IoError(e.to_string()),
    };

    let is_symlink = meta.file_type().is_symlink();
    if is_symlink {
        match fs::read_link(path) {
            Ok(target) => {
                let raw_target = if target.is_absolute() {
                    target
                } else {
                    path.parent().map_or(target.clone(), |p| p.join(&target))
                };
                if is_protected_path(&raw_target) {
                    return PathSafety::Protected {
                        resolved: normalize_home_path(&raw_target, home),
                    };
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return PathSafety::Missing,
            Err(e) => return PathSafety::IoError(e.to_string()),
        }
    }

    match fs::canonicalize(path) {
        Ok(canonical) => {
            if is_protected_path(&canonical) {
                PathSafety::Protected {
                    resolved: normalize_home_path(&canonical, home),
                }
            } else {
                PathSafety::Clean { is_symlink }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if is_symlink {
                PathSafety::BrokenSymlink
            } else {
                PathSafety::Missing
            }
        }
        Err(e) => PathSafety::IoError(e.to_string()),
    }
}

pub(crate) fn safe_read_to_string(path: &Path, home: &Path) -> SafeRead {
    if let Err(ManifestReadError::ProtectedTarget { resolved, .. }) =
        check_manifest_mixed_state(path, home)
    {
        return SafeRead::Protected { resolved };
    }
    match check_path_safety(path, home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => SafeRead::Missing,
        PathSafety::Protected { resolved } => SafeRead::Protected { resolved },
        PathSafety::IoError(err) => SafeRead::IoError(err),
        PathSafety::Clean { .. } => match fs::read_to_string(path) {
            Ok(text) => SafeRead::Ok(text),
            Err(e) if e.kind() == ErrorKind::NotFound => SafeRead::Missing,
            Err(e) => SafeRead::IoError(e.to_string()),
        },
    }
}

fn parse_skill_dir(
    path: &Path,
    name: &str,
    harness: Option<HarnessId>,
    surface: &str,
    sink: &mut ScanSink<'_>,
) -> Option<SkillEntry> {
    let skill_md = path.join("SKILL.md");
    let content = match safe_read_to_string(&skill_md, sink.home) {
        SafeRead::Ok(text) => text,
        SafeRead::Missing => return None,
        SafeRead::Protected { resolved } => {
            sink.record_protected(harness, surface, &skill_md, &resolved);
            return None;
        }
        SafeRead::IoError(err) => {
            sink.record_read_error(harness, surface, &skill_md, &err);
            return None;
        }
    };

    let (fm, body) = split_frontmatter(&content);
    let manual_only = fm.is_some_and(frontmatter_disables_model_invocation);
    let has_codex_manual_policy = check_codex_manual_policy(path, surface, sink);
    let frontmatter_bytes = fm.map_or(0, |s| u64::try_from(s.len()).unwrap_or(u64::MAX));
    let body_lines = u64::try_from(body.lines().count()).unwrap_or(u64::MAX);
    let script_count = count_files_recursively(&path.join("scripts"), harness, surface, sink);
    let has_unpinned_runner = mentions_unpinned_runner(&content);

    Some(SkillEntry {
        name: name.to_owned(),
        canonical_path: normalize_home_path(path, sink.home),
        manual_only,
        has_codex_manual_policy,
        frontmatter_bytes,
        body_lines,
        script_count,
        has_unpinned_runner,
    })
}

fn scan_shared_skills(sink: &mut ScanSink<'_>) -> Vec<SkillEntry> {
    let root = sink.home.join(".agents").join("skills");
    match check_path_safety(&root, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return Vec::new(),
        PathSafety::Protected { resolved } => {
            sink.record_protected(None, "shared-skills", &root, &resolved);
            return Vec::new();
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(None, "shared-skills", &root, &err);
            return Vec::new();
        }
        PathSafety::Clean { .. } => {}
    }

    let entries = match fs::read_dir(&root) {
        Ok(rd) => rd,
        Err(e) => {
            sink.record_read_error(None, "shared-skills", &root, &e.to_string());
            return Vec::new();
        }
    };

    let mut skills = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                sink.record_read_error(None, "shared-skills", &root, &e.to_string());
                continue;
            }
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        match check_path_safety(&path, sink.home) {
            PathSafety::Missing | PathSafety::BrokenSymlink => continue,
            PathSafety::Protected { resolved } => {
                sink.record_protected(None, "shared-skills", &path, &resolved);
                continue;
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(None, "shared-skills", &path, &err);
                continue;
            }
            PathSafety::Clean { .. } => {}
        }
        if let Some(skill) = parse_skill_dir(&path, name, None, "shared-skills", sink) {
            skills.push(skill);
        }
    }

    skills.sort_by(|a, b| a.name.cmp(&b.name));
    skills
}

pub(crate) fn split_frontmatter(content: &str) -> (Option<&str>, &str) {
    let Some(rest) = content
        .strip_prefix("---\n")
        .or_else(|| content.strip_prefix("---\r\n"))
    else {
        return (None, content);
    };
    if let Some(end_idx) = rest.find("\n---") {
        let fm = rest.get(..end_idx);
        let after_marker = rest.get(end_idx.saturating_add(4)..).unwrap_or("");
        let body = after_marker
            .strip_prefix("\r\n")
            .or_else(|| after_marker.strip_prefix('\n'))
            .unwrap_or(after_marker);
        (fm, body)
    } else {
        (None, content)
    }
}

fn strip_yaml_comment(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.starts_with('#') {
        return "";
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return trimmed;
    }
    let idx = trimmed
        .find(" #")
        .into_iter()
        .chain(trimmed.find("\t#"))
        .min();
    match idx {
        Some(pos) => trimmed.get(..pos).unwrap_or(trimmed).trim(),
        None => trimmed,
    }
}

fn parse_yaml_bool(value: &str) -> Option<bool> {
    let cleaned = strip_yaml_comment(value)
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    match cleaned.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

pub(crate) fn frontmatter_disables_model_invocation(fm: &str) -> bool {
    for line in fm.lines() {
        // Top-level YAML key only (zero leading indentation).
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((key, val)) = line.split_once(':')
            && key.trim() == "disable-model-invocation"
        {
            return parse_yaml_bool(val) == Some(true);
        }
    }
    false
}

/// Parses `agents/openai.yaml` checking direct `policy.allow_implicit_invocation == false`
/// while rejecting nested mappings (such as `policy.other.allow_implicit_invocation`)
/// and honoring inline YAML comments (such as `policy: # comment`).
pub(crate) fn codex_yaml_disables_implicit_invocation(content: &str) -> bool {
    let mut in_policy_section = false;
    let mut child_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());

        if indent == 0 {
            child_indent = None;
            if let Some((key, val)) = trimmed.split_once(':') {
                let k = key.trim();
                let v = strip_yaml_comment(val);
                if k == "policy" && v.is_empty() {
                    in_policy_section = true;
                    continue;
                }
            }
            in_policy_section = false;
            continue;
        }

        if !in_policy_section {
            continue;
        }

        let expected = *child_indent.get_or_insert(indent);
        if indent == expected
            && let Some((key, val)) = trimmed.split_once(':')
            && key.trim() == "allow_implicit_invocation"
        {
            return parse_yaml_bool(val) == Some(false);
        }
    }
    false
}

fn check_codex_manual_policy(skill_dir: &Path, surface: &str, sink: &mut ScanSink<'_>) -> bool {
    let yaml_path = skill_dir.join("agents").join("openai.yaml");
    match safe_read_to_string(&yaml_path, sink.home) {
        SafeRead::Ok(content) => codex_yaml_disables_implicit_invocation(&content),
        SafeRead::Missing => false,
        SafeRead::Protected { resolved } => {
            sink.record_protected(Some(HarnessId::Codex), surface, &yaml_path, &resolved);
            false
        }
        SafeRead::IoError(err) => {
            sink.record_read_error(Some(HarnessId::Codex), surface, &yaml_path, &err);
            false
        }
    }
}

fn count_files_recursively(
    dir: &Path,
    harness: Option<HarnessId>,
    surface: &str,
    sink: &mut ScanSink<'_>,
) -> u64 {
    match check_path_safety(dir, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return 0,
        PathSafety::Protected { resolved } => {
            sink.record_protected(harness, surface, dir, &resolved);
            return 0;
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(harness, surface, dir, &err);
            return 0;
        }
        PathSafety::Clean { is_symlink: true } => {
            // Never traverse symlinked scripts/ directories.
            return 0;
        }
        PathSafety::Clean { is_symlink: false } => {}
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return 0,
        Err(e) => {
            sink.record_read_error(harness, surface, dir, &e.to_string());
            return 0;
        }
    };

    let mut count = 0_u64;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                sink.record_read_error(harness, surface, dir, &e.to_string());
                continue;
            }
        };
        let path = entry.path();
        match check_path_safety(&path, sink.home) {
            PathSafety::Missing
            | PathSafety::BrokenSymlink
            | PathSafety::Clean { is_symlink: true } => continue,
            PathSafety::Protected { resolved } => {
                sink.record_protected(harness, surface, &path, &resolved);
                continue;
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(harness, surface, &path, &err);
                continue;
            }
            PathSafety::Clean { is_symlink: false } => {}
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            count = count.saturating_add(count_files_recursively(&path, harness, surface, sink));
        } else if meta.is_file() {
            count = count.saturating_add(1);
        }
    }
    count
}

fn mentions_unpinned_runner(content: &str) -> bool {
    content.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (lower.contains("npx ") || lower.contains("pnpm dlx ") || lower.contains("bunx "))
            && lower.contains("@latest")
    })
}

pub(crate) fn codex_root(options: &DiscoverOptions) -> PathBuf {
    options
        .codex_home
        .clone()
        .unwrap_or_else(|| options.home_dir.join(".codex"))
}

pub(crate) fn pi_root(options: &DiscoverOptions) -> PathBuf {
    options
        .pi_agent_dir
        .clone()
        .unwrap_or_else(|| options.home_dir.join(".pi").join("agent"))
}

pub(crate) fn copilot_root(options: &DiscoverOptions) -> PathBuf {
    options
        .copilot_home
        .clone()
        .unwrap_or_else(|| options.home_dir.join(".copilot"))
}

fn harness_config_dir(options: &DiscoverOptions, harness: HarnessId) -> PathBuf {
    let home = &options.home_dir;
    match harness {
        HarnessId::Claude => home.join(".claude"),
        HarnessId::Codex => codex_root(options),
        HarnessId::Antigravity => home.join(".gemini"),
        HarnessId::Pi => pi_root(options),
        HarnessId::OpenCode => home.join(".config").join("opencode"),
        HarnessId::Copilot => copilot_root(options),
        HarnessId::Grok => home.join(".grok"),
        HarnessId::Cursor => home.join(".cursor"),
        HarnessId::Amp => home.join(".config").join("amp"),
        HarnessId::T3Code => home.join(".t3"),
    }
}

fn harness_instruction_paths(options: &DiscoverOptions, harness: HarnessId) -> Vec<PathBuf> {
    let home = &options.home_dir;
    match harness {
        HarnessId::Claude => vec![home.join(".claude").join("CLAUDE.md")],
        HarnessId::Codex => {
            let root = codex_root(options);
            vec![root.join("AGENTS.override.md"), root.join("AGENTS.md")]
        }
        HarnessId::Antigravity => vec![
            home.join(".gemini").join("GEMINI.md"),
            home.join(".gemini").join("AGENTS.md"),
        ],
        HarnessId::Pi => {
            let root = pi_root(options);
            vec![root.join("AGENTS.override.md"), root.join("AGENTS.md")]
        }
        HarnessId::OpenCode => vec![home.join(".config").join("opencode").join("AGENTS.md")],
        HarnessId::Copilot => vec![copilot_root(options).join("copilot-instructions.md")],
        HarnessId::Grok => vec![home.join(".grok").join("AGENTS.md")],
        HarnessId::Cursor => Vec::new(),
        HarnessId::Amp => vec![home.join(".config").join("amp").join("AGENTS.md")],
        HarnessId::T3Code => vec![home.join(".t3").join("AGENTS.md")],
    }
}

fn harness_skills_dir(options: &DiscoverOptions, harness: HarnessId) -> PathBuf {
    let home = &options.home_dir;
    match harness {
        HarnessId::Claude => home.join(".claude").join("skills"),
        HarnessId::Codex => codex_root(options).join("skills"),
        HarnessId::Antigravity => home.join(".gemini").join("config").join("skills"),
        HarnessId::Pi => pi_root(options).join("skills"),
        HarnessId::OpenCode => home.join(".config").join("opencode").join("skills"),
        HarnessId::Copilot => copilot_root(options).join("skills"),
        HarnessId::Grok => home.join(".grok").join("skills"),
        HarnessId::Cursor => home.join(".cursor").join("skills"),
        HarnessId::Amp => home.join(".config").join("amp").join("skills"),
        HarnessId::T3Code => home.join(".t3").join("skills"),
    }
}

fn scan_harness(
    options: &DiscoverOptions,
    harness: HarnessId,
    shared_names: &BTreeSet<&str>,
    leaks: &mut Vec<LeakObservation>,
) -> (HarnessSnapshot, Vec<String>) {
    let home = &options.home_dir;
    let root = harness_config_dir(options, harness);

    let mut instructions = Vec::new();
    let mut dedicated_skills = BTreeSet::new();
    let mut dedicated_only_skills = Vec::new();
    let mut skill_overrides = Vec::new();
    let mut reserved_dirs = BTreeSet::new();
    let mut broken_skill_links = Vec::new();
    let mut mcp_servers = Vec::new();
    let mut t3_disabled_skills = Vec::new();
    let mut gaps = Vec::new();

    let detected = {
        let mut sink = ScanSink {
            home,
            leaks,
            gaps: &mut gaps,
        };
        match check_path_safety(&root, home) {
            PathSafety::Clean { .. } => true,
            PathSafety::Missing | PathSafety::BrokenSymlink => false,
            PathSafety::Protected { resolved } => {
                sink.record_protected(Some(harness), "harness", &root, &resolved);
                false
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(Some(harness), "harness", &root, &err);
                false
            }
        }
    };

    if detected {
        let mut sink = ScanSink {
            home,
            leaks,
            gaps: &mut gaps,
        };

        for inst_path in harness_instruction_paths(options, harness) {
            if let Some(entry) = inspect_instruction(&inst_path, harness, &mut sink) {
                instructions.push(entry);
            }
        }

        let skills_root = harness_skills_dir(options, harness);
        let mut skill_scan = if harness == HarnessId::Amp {
            scan_amp_tiered_skills(options, shared_names, &mut sink)
        } else {
            scan_dedicated_skill_dir(&skills_root, harness, shared_names, false, &mut sink)
        };
        skill_scan.broken.sort();
        skill_scan.broken.dedup();
        skill_scan
            .dedicated_only
            .sort_by(|a, b| a.name.cmp(&b.name));
        skill_scan.overrides.sort_by(|a, b| a.name.cmp(&b.name));
        dedicated_skills = skill_scan.dedicated;
        dedicated_only_skills = skill_scan.dedicated_only;
        skill_overrides = skill_scan.overrides;
        reserved_dirs = skill_scan.reserved;
        broken_skill_links = skill_scan.broken;

        read_harness_mcp(
            options,
            harness,
            &mut mcp_servers,
            &mut t3_disabled_skills,
            &mut sink,
        );

        if harness == HarnessId::Cursor {
            gaps.push(UnverifiedGap {
                harness: Some(harness),
                surface: "user-rules".to_owned(),
                reason: GapReason::AppManaged,
                detail:
                    "Cursor User Rules are application-managed and cannot be proven from disk alone"
                        .to_owned(),
            });
        }
    }

    (
        HarnessSnapshot {
            harness,
            detected,
            instructions,
            dedicated_skills,
            dedicated_only_skills,
            skill_overrides,
            reserved_dirs,
            broken_skill_links,
            mcp_servers,
            gaps,
        },
        t3_disabled_skills,
    )
}

fn inspect_instruction(
    path: &Path,
    harness: HarnessId,
    sink: &mut ScanSink<'_>,
) -> Option<InstructionEntry> {
    let norm_path = normalize_home_path(path, sink.home);
    match check_path_safety(path, sink.home) {
        PathSafety::Missing => None,
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(harness), "instructions", path, &resolved);
            None
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(harness), "instructions", path, &err);
            None
        }
        PathSafety::BrokenSymlink => {
            let target = fs::read_link(path).ok();
            Some(InstructionEntry {
                path: norm_path,
                resolved_target: target.map(|t| normalize_home_path(&t, sink.home)),
                bytes: 0,
                grade: EvidenceGrade::Missing,
                broken_symlink: true,
            })
        }
        PathSafety::Clean { is_symlink } => {
            let meta = match fs::metadata(path) {
                Ok(m) => m,
                Err(e) => {
                    sink.record_read_error(Some(harness), "instructions", path, &e.to_string());
                    return None;
                }
            };
            if !meta.is_file() {
                return None;
            }
            let resolved_target = if is_symlink {
                fs::read_link(path)
                    .ok()
                    .map(|t| normalize_home_path(&t, sink.home))
            } else {
                None
            };
            Some(InstructionEntry {
                path: norm_path,
                resolved_target,
                bytes: meta.len(),
                grade: EvidenceGrade::OnDisk,
                broken_symlink: false,
            })
        }
    }
}

#[derive(Default)]
struct SkillDirScan {
    dedicated: BTreeSet<String>,
    dedicated_only: Vec<SkillEntry>,
    overrides: Vec<SkillEntry>,
    reserved: BTreeSet<String>,
    broken: Vec<String>,
}

fn amp_tiered_skill_dirs(options: &DiscoverOptions) -> Vec<(PathBuf, bool)> {
    let home_canon = fs::canonicalize(&options.home_dir).ok();
    let cwd_canon = fs::canonicalize(&options.cwd).ok();
    let mut dirs = Vec::new();
    let mut seen_dirs = BTreeSet::new();
    let mut push_unique = |path: PathBuf, overrides_shared: bool| {
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen_dirs.insert(key) {
            dirs.push((path, overrides_shared));
        }
    };

    // Project and ancestor tiers (cwd up to git root, strictly excluding $HOME) override ~/.agents/skills.
    if cwd_canon != home_canon {
        let git_root_canon = find_git_root(&options.cwd).and_then(|r| fs::canonicalize(r).ok());
        let mut cur: Option<&Path> = Some(options.cwd.as_path());
        while let Some(dir) = cur {
            let dir_canon = fs::canonicalize(dir).ok();
            if home_canon.is_some() && dir_canon == home_canon {
                break;
            }
            push_unique(dir.join(".agents").join("skills"), true);
            push_unique(dir.join(".claude").join("skills"), true);
            match (&git_root_canon, &dir_canon) {
                (Some(gr), Some(dc)) if gr == dc => break,
                (None, _) => break,
                _ => cur = dir.parent(),
            }
        }
    }

    // User tiers in Amp precedence order: ~/.config/amp/skills and ~/.config/agents/skills sit
    // above ~/.agents/skills, while ~/.claude/skills sits below ~/.agents/skills.
    push_unique(
        options.home_dir.join(".config").join("amp").join("skills"),
        true,
    );
    push_unique(
        options
            .home_dir
            .join(".config")
            .join("agents")
            .join("skills"),
        true,
    );
    push_unique(options.home_dir.join(".claude").join("skills"), false);
    dirs
}

fn scan_amp_tiered_skills(
    options: &DiscoverOptions,
    shared_names: &BTreeSet<&str>,
    sink: &mut ScanSink<'_>,
) -> SkillDirScan {
    let mut combined = SkillDirScan::default();
    let mut seen_dedicated_only = BTreeSet::new();
    let mut seen_overrides = BTreeSet::new();
    for (tier_dir, overrides_shared) in amp_tiered_skill_dirs(options) {
        let tier_scan = scan_dedicated_skill_dir(
            &tier_dir,
            HarnessId::Amp,
            shared_names,
            overrides_shared,
            sink,
        );
        combined.reserved.extend(tier_scan.reserved);
        combined.broken.extend(tier_scan.broken);
        combined.dedicated.extend(tier_scan.dedicated);
        for entry in tier_scan.dedicated_only {
            if seen_dedicated_only.insert(entry.name.clone()) {
                combined.dedicated_only.push(entry);
            }
        }
        for entry in tier_scan.overrides {
            if seen_overrides.insert(entry.name.clone()) {
                combined.overrides.push(entry);
            }
        }
    }
    combined
}

fn scan_dedicated_skill_dir(
    root: &Path,
    harness: HarnessId,
    shared_names: &BTreeSet<&str>,
    capture_shared_overrides: bool,
    sink: &mut ScanSink<'_>,
) -> SkillDirScan {
    let mut scan = SkillDirScan::default();
    match check_path_safety(root, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return scan,
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(harness), "skills", root, &resolved);
            return scan;
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(harness), "skills", root, &err);
            return scan;
        }
        PathSafety::Clean { .. } => {}
    }

    let entries = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) => {
            sink.record_read_error(Some(harness), "skills", root, &e.to_string());
            return scan;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                sink.record_read_error(Some(harness), "skills", root, &e.to_string());
                continue;
            }
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if RESERVED_SKILL_DIRS.contains(&name) {
            scan.reserved.insert(name.to_owned());
            continue;
        }
        if name.starts_with('.') {
            continue;
        }

        match check_path_safety(&path, sink.home) {
            PathSafety::Missing => continue,
            PathSafety::BrokenSymlink => {
                scan.broken.push(name.to_owned());
                continue;
            }
            PathSafety::Protected { resolved } => {
                sink.record_protected(Some(harness), "skills", &path, &resolved);
                continue;
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(Some(harness), "skills", &path, &err);
                continue;
            }
            PathSafety::Clean { .. } => {}
        }

        let skill_md = path.join("SKILL.md");
        if !check_not_mixed_state_target(&skill_md, harness, "skills", sink) {
            continue;
        }
        match check_path_safety(&skill_md, sink.home) {
            PathSafety::Missing | PathSafety::BrokenSymlink => continue,
            PathSafety::Protected { resolved } => {
                sink.record_protected(Some(harness), "skills", &skill_md, &resolved);
                continue;
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(Some(harness), "skills", &skill_md, &err);
                continue;
            }
            PathSafety::Clean { .. } => {}
        }

        if shared_names.contains(name) {
            if capture_shared_overrides {
                if let Some(skill_entry) =
                    parse_skill_dir(&path, name, Some(harness), "skills", sink)
                {
                    scan.dedicated.insert(name.to_owned());
                    scan.overrides.push(skill_entry);
                }
            } else if skill_md.is_file() {
                scan.dedicated.insert(name.to_owned());
            }
        } else if let Some(skill_entry) =
            parse_skill_dir(&path, name, Some(harness), "skills", sink)
        {
            scan.dedicated.insert(name.to_owned());
            scan.dedicated_only.push(skill_entry);
        }
    }
    scan.broken.sort();
    scan.dedicated_only.sort_by(|a, b| a.name.cmp(&b.name));
    scan
}

/// Strictly allowlisted JSON projection for MCP server maps; ignores all unrelated keys.
#[derive(Debug, Deserialize)]
struct AllowlistedMcpJson {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, AllowlistedServer>,
}

/// Retains only transport presence flags, never storing command arguments, URLs, or headers.
#[derive(Debug, Deserialize)]
pub(crate) struct AllowlistedServer {
    #[serde(default)]
    pub(crate) command: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    pub(crate) url: Option<serde::de::IgnoredAny>,
    #[serde(rename = "serverUrl", default)]
    pub(crate) server_url: Option<serde::de::IgnoredAny>,
    pub(crate) enabled: Option<bool>,
    pub(crate) exposure: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AllowlistedOpenCodeJson {
    mcp: Option<AllowlistedOpenCodeMcp>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AllowlistedOpenCodeMcp {
    V2 {
        servers: BTreeMap<String, AllowlistedOpenCodeServer>,
    },
    Legacy(BTreeMap<String, AllowlistedOpenCodeServer>),
}

#[derive(Debug, Deserialize)]
struct AllowlistedOpenCodeServer {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    url: Option<serde::de::IgnoredAny>,
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct AllowlistedAmpJson {
    #[serde(rename = "amp.mcpServers", default)]
    amp_mcp_servers: BTreeMap<String, AllowlistedServer>,
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, AllowlistedServer>,
}

fn check_not_mixed_state_target(
    path: &Path,
    harness: HarnessId,
    surface: &str,
    sink: &mut ScanSink<'_>,
) -> bool {
    if let Err(ManifestReadError::ProtectedTarget { resolved, .. }) =
        check_manifest_mixed_state(path, sink.home)
    {
        sink.record_protected(Some(harness), surface, path, &resolved);
        return false;
    }
    true
}

fn read_harness_mcp(
    options: &DiscoverOptions,
    harness: HarnessId,
    out: &mut Vec<McpServerEntry>,
    t3_disabled_skills: &mut Vec<String>,
    sink: &mut ScanSink<'_>,
) {
    let home = &options.home_dir;
    match harness {
        HarnessId::Claude => {
            read_allowlisted_mcp_json(
                &home.join(".claude.json"),
                harness,
                McpExposure::Deferred,
                out,
                sink,
            );
        }
        HarnessId::Antigravity => {
            read_allowlisted_mcp_json(
                &home.join(".gemini").join("config").join("mcp_config.json"),
                harness,
                McpExposure::Direct,
                out,
                sink,
            );
        }
        HarnessId::Pi => {
            read_allowlisted_mcp_json(
                &pi_root(options).join("mcp.json"),
                harness,
                McpExposure::Codemode,
                out,
                sink,
            );
        }
        HarnessId::Copilot => {
            read_allowlisted_mcp_json(
                &copilot_root(options).join("mcp-config.json"),
                harness,
                McpExposure::Direct,
                out,
                sink,
            );
        }
        HarnessId::Cursor => {
            read_allowlisted_mcp_json(
                &home.join(".cursor").join("mcp.json"),
                harness,
                McpExposure::Direct,
                out,
                sink,
            );
        }
        HarnessId::Codex => {
            read_toml_mcp_servers(&codex_root(options).join("config.toml"), harness, out, sink);
        }
        HarnessId::Grok => {
            read_toml_mcp_servers(&home.join(".grok").join("config.toml"), harness, out, sink);
        }
        HarnessId::OpenCode => {
            read_opencode_mcp(out, sink);
        }
        HarnessId::Amp => {
            read_amp_mcp(out, sink);
        }
        HarnessId::T3Code => {
            read_t3_settings(
                &home.join(".t3").join("userdata").join("settings.json"),
                out,
                t3_disabled_skills,
                sink,
            );
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
}

fn read_allowlisted_mcp_json(
    path: &Path,
    harness: HarnessId,
    default_exposure: McpExposure,
    out: &mut Vec<McpServerEntry>,
    sink: &mut ScanSink<'_>,
) {
    if harness != HarnessId::Claude && !check_not_mixed_state_target(path, harness, "mcp", sink) {
        return;
    }
    match check_path_safety(path, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return,
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(harness), "mcp", path, &resolved);
            return;
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(harness), "mcp", path, &err);
            return;
        }
        PathSafety::Clean { .. } => {}
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => {
            sink.record_read_error(Some(harness), "mcp", path, &e.to_string());
            return;
        }
    };

    // Streaming deserialization skips unrelated fields via serde::de::IgnoredAny without building a DOM.
    match serde_json::from_reader::<_, AllowlistedMcpJson>(BufReader::new(file)) {
        Ok(parsed) => {
            for (name, srv) in parsed.mcp_servers {
                let transport = if srv.command.is_some() {
                    McpTransport::Stdio
                } else if srv.url.is_some() || srv.server_url.is_some() {
                    McpTransport::Http
                } else {
                    McpTransport::Unknown
                };
                let exposure = match srv.exposure.as_deref() {
                    Some("direct") => McpExposure::Direct,
                    Some("deferred") => McpExposure::Deferred,
                    Some("codemode") => McpExposure::Codemode,
                    _ => default_exposure,
                };
                out.push(McpServerEntry {
                    name,
                    transport,
                    exposure,
                    enabled: srv.enabled.unwrap_or(true),
                });
            }
        }
        Err(_) => {
            sink.gaps.push(UnverifiedGap {
                harness: Some(harness),
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: format!(
                    "could not parse MCP JSON file {}",
                    normalize_home_path(path, sink.home)
                ),
            });
        }
    }
}

fn read_toml_mcp_servers(
    path: &Path,
    harness: HarnessId,
    out: &mut Vec<McpServerEntry>,
    sink: &mut ScanSink<'_>,
) {
    if !check_not_mixed_state_target(path, harness, "mcp", sink) {
        return;
    }
    let raw = match safe_read_to_string(path, sink.home) {
        SafeRead::Ok(text) => text,
        SafeRead::Missing => return,
        SafeRead::Protected { resolved } => {
            sink.record_protected(Some(harness), "mcp", path, &resolved);
            return;
        }
        SafeRead::IoError(err) => {
            sink.record_read_error(Some(harness), "mcp", path, &err);
            return;
        }
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        sink.gaps.push(UnverifiedGap {
            harness: Some(harness),
            surface: "mcp".to_owned(),
            reason: GapReason::ParseError,
            detail: format!(
                "could not parse TOML config {}",
                normalize_home_path(path, sink.home)
            ),
        });
        return;
    };
    let Some(table) = doc.get("mcp_servers").and_then(|v| v.as_table()) else {
        return;
    };
    for (name, item) in table {
        let Some(sub) = item.as_table() else {
            continue;
        };
        let transport = if sub.contains_key("command") {
            McpTransport::Stdio
        } else if sub.contains_key("url") {
            McpTransport::Http
        } else {
            McpTransport::Unknown
        };
        let enabled = sub
            .get("enabled")
            .and_then(toml_edit::Item::as_bool)
            .unwrap_or(true);
        out.push(McpServerEntry {
            name: name.to_owned(),
            transport,
            exposure: McpExposure::Direct,
            enabled,
        });
    }
}

fn read_opencode_mcp(out: &mut Vec<McpServerEntry>, sink: &mut ScanSink<'_>) {
    let candidates = [
        sink.home
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
        sink.home
            .join(".config")
            .join("opencode")
            .join("opencode.jsonc"),
    ];
    let parse_opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    for path in candidates {
        if !check_not_mixed_state_target(&path, HarnessId::OpenCode, "mcp", sink) {
            return;
        }
        let raw = match safe_read_to_string(&path, sink.home) {
            SafeRead::Ok(text) => text,
            SafeRead::Missing => continue,
            SafeRead::Protected { resolved } => {
                sink.record_protected(Some(HarnessId::OpenCode), "mcp", &path, &resolved);
                return;
            }
            SafeRead::IoError(err) => {
                sink.record_read_error(Some(HarnessId::OpenCode), "mcp", &path, &err);
                return;
            }
        };
        let parsed = jsonc_parser::parse_to_serde_value(&raw, &parse_opts)
            .ok()
            .flatten()
            .and_then(|val| serde_json::from_value::<AllowlistedOpenCodeJson>(val).ok());

        if let Some(parsed) = parsed {
            if let Some(mcp) = parsed.mcp {
                let map = match mcp {
                    AllowlistedOpenCodeMcp::V2 { servers }
                    | AllowlistedOpenCodeMcp::Legacy(servers) => servers,
                };
                for (name, srv) in map {
                    let transport = match srv.kind.as_deref() {
                        Some("local") => McpTransport::Stdio,
                        Some("remote") => McpTransport::Http,
                        _ if srv.url.is_some() => McpTransport::Http,
                        _ => McpTransport::Unknown,
                    };
                    out.push(McpServerEntry {
                        name,
                        transport,
                        exposure: McpExposure::Direct,
                        enabled: srv.enabled.unwrap_or(true),
                    });
                }
            }
        } else {
            sink.gaps.push(UnverifiedGap {
                harness: Some(HarnessId::OpenCode),
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: format!(
                    "could not parse OpenCode config {}",
                    normalize_home_path(&path, sink.home)
                ),
            });
        }
        return;
    }
}

fn detect_grok_leaks(sink: &mut ScanSink<'_>) {
    let (claude_rules_disabled, cursor_rules_disabled) = read_grok_compat_flags(sink.home);
    if !cursor_rules_disabled {
        let dir = sink.home.join(".cursor").join("rules");
        for (path, bytes) in list_files_with_ext(&dir, "mdc", HarnessId::Grok, sink) {
            let norm = normalize_home_path(&path, sink.home);
            sink.leaks.push(LeakObservation {
                kind: FindingKind::CrossHarnessRuleLeak,
                severity: Severity::High,
                consumer: Some(HarnessId::Grok),
                source_owner: Some(HarnessId::Cursor),
                path: norm.clone(),
                bytes,
                adds_startup_weight: true,
                summary: format!(
                    "Grok can inherit Cursor rule {norm} (~{} tok) unless [compat.cursor] rules = false",
                    instep_core::estimate_tokens(bytes)
                ),
                next_action: "set `[compat.cursor] rules = false` in ~/.grok/config.toml or verify with `grok inspect --json`".to_owned(),
            });
        }
    }
    if !claude_rules_disabled {
        let dir = sink.home.join(".claude").join("rules");
        for (path, bytes) in list_files_with_ext(&dir, "md", HarnessId::Grok, sink) {
            let norm = normalize_home_path(&path, sink.home);
            sink.leaks.push(LeakObservation {
                kind: FindingKind::CrossHarnessRuleLeak,
                severity: Severity::High,
                consumer: Some(HarnessId::Grok),
                source_owner: Some(HarnessId::Claude),
                path: norm.clone(),
                bytes,
                adds_startup_weight: true,
                summary: format!(
                    "Grok can inherit Claude rule {norm} (~{} tok) unless [compat.claude] rules = false",
                    instep_core::estimate_tokens(bytes)
                ),
                next_action: "set `[compat.claude] rules = false` in ~/.grok/config.toml".to_owned(),
            });
        }
    }
}

fn push_allowlisted_servers(
    servers: BTreeMap<String, AllowlistedServer>,
    default_exposure: McpExposure,
    out: &mut Vec<McpServerEntry>,
) {
    for (name, srv) in servers {
        let transport = if srv.command.is_some() {
            McpTransport::Stdio
        } else if srv.url.is_some() || srv.server_url.is_some() {
            McpTransport::Http
        } else {
            McpTransport::Unknown
        };
        let exposure = match srv.exposure.as_deref() {
            Some("direct") => McpExposure::Direct,
            Some("deferred") => McpExposure::Deferred,
            Some("codemode") => McpExposure::Codemode,
            _ => default_exposure,
        };
        out.push(McpServerEntry {
            name,
            transport,
            exposure,
            enabled: srv.enabled.unwrap_or(true),
        });
    }
}

fn read_amp_mcp(out: &mut Vec<McpServerEntry>, sink: &mut ScanSink<'_>) {
    let candidates = [
        sink.home.join(".config").join("amp").join("settings.json"),
        sink.home.join(".config").join("amp").join("settings.jsonc"),
    ];
    let parse_opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    for path in candidates {
        if !check_not_mixed_state_target(&path, HarnessId::Amp, "mcp", sink) {
            return;
        }
        let raw = match safe_read_to_string(&path, sink.home) {
            SafeRead::Ok(text) => text,
            SafeRead::Missing => continue,
            SafeRead::Protected { resolved } => {
                sink.record_protected(Some(HarnessId::Amp), "mcp", &path, &resolved);
                return;
            }
            SafeRead::IoError(err) => {
                sink.record_read_error(Some(HarnessId::Amp), "mcp", &path, &err);
                return;
            }
        };
        let parsed = jsonc_parser::parse_to_serde_value(&raw, &parse_opts)
            .ok()
            .flatten()
            .and_then(|val| serde_json::from_value::<AllowlistedAmpJson>(val).ok());

        if let Some(parsed) = parsed {
            let mut merged = parsed.mcp_servers;
            merged.extend(parsed.amp_mcp_servers);
            push_allowlisted_servers(merged, McpExposure::Direct, out);
        } else {
            sink.gaps.push(UnverifiedGap {
                harness: Some(HarnessId::Amp),
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: format!(
                    "could not parse Amp CLI config {}",
                    normalize_home_path(&path, sink.home)
                ),
            });
        }
        return;
    }
}

fn read_t3_settings(
    path: &Path,
    out: &mut Vec<McpServerEntry>,
    disabled_out: &mut Vec<String>,
    sink: &mut ScanSink<'_>,
) {
    if !check_not_mixed_state_target(path, HarnessId::T3Code, "mcp", sink) {
        return;
    }
    match check_path_safety(path, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return,
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(HarnessId::T3Code), "mcp", path, &resolved);
            return;
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(HarnessId::T3Code), "mcp", path, &err);
            return;
        }
        PathSafety::Clean { .. } => {}
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => {
            sink.record_read_error(Some(HarnessId::T3Code), "mcp", path, &e.to_string());
            return;
        }
    };
    if let Ok(parsed) = t3_json::parse_t3_settings(BufReader::new(file)) {
        if !parsed.servers.is_empty() {
            push_allowlisted_servers(parsed.servers, McpExposure::Direct, out);
        }
        if parsed.mcp_invalid {
            sink.gaps.push(UnverifiedGap {
                harness: Some(HarnessId::T3Code),
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: format!(
                    "invalid mcpServers field in {}",
                    normalize_home_path(path, sink.home)
                ),
            });
        }
        disabled_out.extend(parsed.disabled_skills);
        if parsed.disabled_skills_invalid {
            sink.gaps.push(UnverifiedGap {
                harness: Some(HarnessId::T3Code),
                surface: "skills".to_owned(),
                reason: GapReason::ParseError,
                detail: format!(
                    "invalid disabledSkills field in {}",
                    normalize_home_path(path, sink.home)
                ),
            });
        }
    } else {
        sink.gaps.push(UnverifiedGap {
            harness: Some(HarnessId::T3Code),
            surface: "mcp".to_owned(),
            reason: GapReason::ParseError,
            detail: format!(
                "could not parse MCP JSON file {}",
                normalize_home_path(path, sink.home)
            ),
        });
    }
}

fn detect_t3_discrepancies(
    harnesses: &[HarnessSnapshot],
    shared_names: &BTreeSet<&str>,
    t3_disabled_skills: &[String],
    sink: &mut ScanSink<'_>,
) {
    let Some(t3) = harnesses
        .iter()
        .find(|h| h.harness == HarnessId::T3Code && h.detected)
    else {
        return;
    };

    for srv in t3.mcp_servers.iter().filter(|m| m.enabled) {
        let owners: Vec<HarnessId> = harnesses
            .iter()
            .filter(|h| h.detected && h.harness != HarnessId::T3Code)
            .filter(|h| {
                h.mcp_servers
                    .iter()
                    .any(|m| m.enabled && m.name == srv.name)
            })
            .map(|h| h.harness)
            .collect();
        if let Some(&first_owner) = owners.first() {
            let labels: Vec<&str> = owners.iter().map(|h| h.display_name()).collect();
            sink.leaks.push(LeakObservation {
                kind: FindingKind::DuplicateMcpOwnership,
                severity: Severity::Medium,
                consumer: Some(HarnessId::T3Code),
                source_owner: Some(first_owner),
                path: format!("${{HOME}}/.t3/userdata/settings.json#mcp:{}", srv.name),
                bytes: 0,
                adds_startup_weight: false,
                summary: format!(
                    "T3 Code duplicates MCP server '{}' already enabled in {}",
                    srv.name,
                    labels.join(", ")
                ),
                next_action: format!(
                    "remove '{}' from ~/.t3/userdata/settings.json or keep ownership in the underlying provider",
                    srv.name
                ),
            });
        }
    }

    detect_t3_provider_skill_discrepancies(harnesses, shared_names, t3_disabled_skills, sink);
}

fn detect_t3_provider_skill_discrepancies(
    harnesses: &[HarnessSnapshot],
    shared_names: &BTreeSet<&str>,
    t3_disabled_skills: &[String],
    sink: &mut ScanSink<'_>,
) {
    for disabled in t3_disabled_skills {
        if shared_names.contains(disabled.as_str()) {
            sink.leaks.push(LeakObservation {
                kind: FindingKind::ProviderSkillDiscrepancy,
                severity: Severity::Low,
                consumer: Some(HarnessId::T3Code),
                source_owner: None,
                path: format!("${{HOME}}/.t3/userdata/settings.json#disabledSkills:{disabled}"),
                bytes: 0,
                adds_startup_weight: false,
                summary: format!(
                    "T3 Code disables shared skill '{disabled}' in settings.json while underlying providers still load it"
                ),
                next_action: format!(
                    "remove '{disabled}' from disabledSkills in ~/.t3/userdata/settings.json or restrict the skill across providers"
                ),
            });
        }
    }

    for provider in harnesses
        .iter()
        .filter(|h| h.detected && h.harness != HarnessId::T3Code)
    {
        let skills_unreadable = provider.gaps.iter().any(|g| {
            g.surface == "skills"
                && matches!(g.reason, GapReason::ReadError | GapReason::ProtectedTarget)
        });
        if skills_unreadable {
            continue;
        }
        if provider.harness.requires_dedicated_skill_links()
            || provider.harness.has_dedicated_skill_mirror()
        {
            let missing_count = shared_names
                .iter()
                .filter(|name| !provider.dedicated_skills.contains(**name))
                .count();
            if missing_count > 0 {
                sink.leaks.push(LeakObservation {
                    kind: FindingKind::ProviderSkillDiscrepancy,
                    severity: Severity::Medium,
                    consumer: Some(HarnessId::T3Code),
                    source_owner: Some(provider.harness),
                    path: format!("${{HOME}}/.t3#provider:{}", provider.harness.as_str()),
                    bytes: 0,
                    adds_startup_weight: false,
                    summary: format!(
                        "T3 Code sessions backed by {} miss {missing_count} of {} shared skill(s) visible to native providers",
                        provider.harness.display_name(),
                        shared_names.len()
                    ),
                    next_action: format!(
                        "run `instep apply` to link missing shared skills into {}",
                        provider.harness.display_name()
                    ),
                });
            }
        }
    }

    let detected_providers: Vec<&HarnessSnapshot> = harnesses
        .iter()
        .filter(|h| h.detected && h.harness != HarnessId::T3Code)
        .collect();
    if detected_providers.len() >= 2 {
        for provider in detected_providers {
            if !provider.dedicated_only_skills.is_empty() {
                sink.leaks.push(LeakObservation {
                    kind: FindingKind::ProviderSkillDiscrepancy,
                    severity: Severity::Low,
                    consumer: Some(HarnessId::T3Code),
                    source_owner: Some(provider.harness),
                    path: format!("${{HOME}}/.t3#dedicated:{}", provider.harness.as_str()),
                    bytes: 0,
                    adds_startup_weight: false,
                    summary: format!(
                        "{} has {} dedicated-only skill(s) not shared with other T3 Code providers",
                        provider.harness.display_name(),
                        provider.dedicated_only_skills.len()
                    ),
                    next_action:
                        "promote shared skills into ~/.agents/skills so T3 Code behaves consistently across providers"
                            .to_owned(),
                });
            }
        }
    }
}

fn detect_leaks(
    options: &DiscoverOptions,
    harnesses: &[HarnessSnapshot],
    shared_names: &BTreeSet<&str>,
    t3_disabled_skills: &[String],
    sink: &mut ScanSink<'_>,
) {
    let home = &options.home_dir;
    let cwd = &options.cwd;
    let is_detected = |id: HarnessId| harnesses.iter().any(|h| h.harness == id && h.detected);

    if is_detected(HarnessId::Grok) {
        detect_grok_leaks(sink);
    }

    if is_detected(HarnessId::Copilot) {
        let cwd_is_home = fs::canonicalize(cwd).ok() == fs::canonicalize(home).ok();
        let dir = home.join(".claude").join("rules");
        for (path, bytes) in list_files_with_ext(&dir, "md", HarnessId::Copilot, sink) {
            let norm = normalize_home_path(&path, home);
            sink.leaks.push(LeakObservation {
                kind: FindingKind::CrossHarnessRuleLeak,
                severity: Severity::Medium,
                consumer: Some(HarnessId::Copilot),
                source_owner: Some(HarnessId::Claude),
                path: norm.clone(),
                bytes,
                adds_startup_weight: cwd_is_home,
                summary: format!(
                    "Copilot CLI discovers {norm} (~{} tok) as a repository rule when started in $HOME",
                    instep_core::estimate_tokens(bytes)
                ),
                next_action: "check `copilot instruction list --json` and avoid launching Copilot from $HOME when Claude rules exist".to_owned(),
            });
        }
    }

    if is_detected(HarnessId::OpenCode) && !options.opencode_disable_claude_skills {
        let synced_dir = home.join(".claude").join("skills").join("synced");
        match check_path_safety(&synced_dir, home) {
            PathSafety::Missing | PathSafety::BrokenSymlink => {}
            PathSafety::Protected { resolved } => {
                sink.record_protected(Some(HarnessId::OpenCode), "skills", &synced_dir, &resolved);
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(Some(HarnessId::OpenCode), "skills", &synced_dir, &err);
            }
            PathSafety::Clean { .. } => match fs::metadata(&synced_dir) {
                Ok(m) if m.is_dir() => {
                    sink.leaks.push(LeakObservation {
                        kind: FindingKind::UnisolatedSkillInheritance,
                        severity: Severity::Medium,
                        consumer: Some(HarnessId::OpenCode),
                        source_owner: Some(HarnessId::Claude),
                        path: "${HOME}/.claude/skills/synced".to_owned(),
                        bytes: 0,
                        adds_startup_weight: false,
                        summary: "OpenCode reads ~/.claude/skills natively and may inherit Claude account-synced skills".to_owned(),
                        next_action: "export OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1 in your shell environment".to_owned(),
                    });
                }
                Ok(_) => {}
                Err(e) => sink.record_read_error(
                    Some(HarnessId::OpenCode),
                    "skills",
                    &synced_dir,
                    &e.to_string(),
                ),
            },
        }
    }

    if is_detected(HarnessId::Claude) {
        detect_project_claude_shadow(cwd, sink);
    }

    if is_detected(HarnessId::T3Code) {
        detect_t3_discrepancies(harnesses, shared_names, t3_disabled_skills, sink);
    }
}

fn check_project_file_len(path: &Path, sink: &mut ScanSink<'_>) -> Option<u64> {
    match check_path_safety(path, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => None,
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(HarnessId::Claude), "instructions", path, &resolved);
            None
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(HarnessId::Claude), "instructions", path, &err);
            None
        }
        PathSafety::Clean { .. } => match fs::metadata(path) {
            Ok(m) if m.is_file() => Some(m.len()),
            Ok(_) => None,
            Err(e) => {
                sink.record_read_error(
                    Some(HarnessId::Claude),
                    "instructions",
                    path,
                    &e.to_string(),
                );
                None
            }
        },
    }
}

fn detect_project_claude_shadow(cwd: &Path, sink: &mut ScanSink<'_>) {
    let project_agents = cwd.join("AGENTS.md");
    let project_claude_local = cwd.join("CLAUDE.local.md");
    let project_claude = cwd.join("CLAUDE.md");

    let agents_bytes = check_project_file_len(&project_agents, sink);
    let local_present = check_project_file_len(&project_claude_local, sink).is_some();

    let Some(bytes) = agents_bytes else {
        return;
    };
    if !local_present {
        return;
    }

    let claude_imports_agents = match safe_read_to_string(&project_claude, sink.home) {
        SafeRead::Ok(s) => s.contains("@AGENTS.md"),
        SafeRead::Missing => false,
        SafeRead::Protected { resolved } => {
            sink.record_protected(
                Some(HarnessId::Claude),
                "instructions",
                &project_claude,
                &resolved,
            );
            false
        }
        SafeRead::IoError(err) => {
            sink.record_read_error(
                Some(HarnessId::Claude),
                "instructions",
                &project_claude,
                &err,
            );
            false
        }
    };
    if !claude_imports_agents {
        sink.leaks.push(LeakObservation {
            kind: FindingKind::ProjectInstructionShadowed,
            severity: Severity::High,
            consumer: Some(HarnessId::Claude),
            source_owner: None,
            path: normalize_home_path(&project_agents, sink.home),
            bytes,
            adds_startup_weight: false,
            summary:
                "project CLAUDE.local.md can suppress Claude Code's automatic AGENTS.md fallback"
                    .to_owned(),
            next_action: "add `@AGENTS.md` to project CLAUDE.md or configure Claude to load both"
                .to_owned(),
        });
    }
}

fn read_grok_compat_flags(home: &Path) -> (bool, bool) {
    let path = home.join(".grok").join("config.toml");
    let SafeRead::Ok(raw) = safe_read_to_string(&path, home) else {
        return (false, false);
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return (false, false);
    };
    let compat = doc.get("compat").and_then(|v| v.as_table());
    let claude_disabled = compat
        .and_then(|c| c.get("claude"))
        .and_then(toml_edit::Item::as_table)
        .and_then(|t| t.get("rules"))
        .and_then(toml_edit::Item::as_bool)
        == Some(false);
    let cursor_disabled = compat
        .and_then(|c| c.get("cursor"))
        .and_then(toml_edit::Item::as_table)
        .and_then(|t| t.get("rules"))
        .and_then(toml_edit::Item::as_bool)
        == Some(false);
    (claude_disabled, cursor_disabled)
}

fn list_files_with_ext(
    dir: &Path,
    ext: &str,
    harness: HarnessId,
    sink: &mut ScanSink<'_>,
) -> Vec<(PathBuf, u64)> {
    match check_path_safety(dir, sink.home) {
        PathSafety::Missing | PathSafety::BrokenSymlink => return Vec::new(),
        PathSafety::Protected { resolved } => {
            sink.record_protected(Some(harness), "rules", dir, &resolved);
            return Vec::new();
        }
        PathSafety::IoError(err) => {
            sink.record_read_error(Some(harness), "rules", dir, &err);
            return Vec::new();
        }
        PathSafety::Clean { .. } => {}
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            sink.record_read_error(Some(harness), "rules", dir, &e.to_string());
            return Vec::new();
        }
    };

    let mut out = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                sink.record_read_error(Some(harness), "rules", dir, &e.to_string());
                continue;
            }
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(ext) {
            continue;
        }
        match check_path_safety(&path, sink.home) {
            PathSafety::Missing | PathSafety::BrokenSymlink => continue,
            PathSafety::Protected { resolved } => {
                sink.record_protected(Some(harness), "rules", &path, &resolved);
                continue;
            }
            PathSafety::IoError(err) => {
                sink.record_read_error(Some(harness), "rules", &path, &err);
                continue;
            }
            PathSafety::Clean { .. } => {}
        }
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => out.push((path, meta.len())),
            Ok(_) => {}
            Err(e) => sink.record_read_error(Some(harness), "rules", &path, &e.to_string()),
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

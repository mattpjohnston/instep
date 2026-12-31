//! Pure 6-layer additive manifest resolver (`L0`–`L5`), closed predicates,
//! bounded token interpolation, fail-closed `local-only` taint lattice, and
//! repository workspace sandboxing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{HarnessId, McpExposure};

/// Schema identifier for layered Instep manifests.
pub const MANIFEST_SCHEMA_V1: &str = "instep.manifest/v1";

/// Ordered composition layers (`L0` lowest precedence through `L5` highest).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum LayerKind {
    Base,
    Platform,
    Profile,
    LocalPrivate,
    Repo,
    RepoLocal,
}

impl LayerKind {
    /// Numeric layer rank (`0` for `Base` through `5` for `RepoLocal`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Platform => 1,
            Self::Profile => 2,
            Self::LocalPrivate => 3,
            Self::Repo => 4,
            Self::RepoLocal => 5,
        }
    }

    /// Stable machine-readable layer slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Platform => "platform",
            Self::Profile => "profile",
            Self::LocalPrivate => "local-private",
            Self::Repo => "repo",
            Self::RepoLocal => "repo-local",
        }
    }

    /// Whether this layer is intended to live in version control and must never carry `local-only` taint.
    #[must_use]
    pub const fn is_tracked(self) -> bool {
        matches!(
            self,
            Self::Base | Self::Platform | Self::Profile | Self::Repo
        )
    }

    /// Whether this layer belongs to repository scope (`L4` or `L5`).
    #[must_use]
    pub const fn is_repo_scoped(self) -> bool {
        matches!(self, Self::Repo | Self::RepoLocal)
    }
}

impl fmt::Display for LayerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Two-point taint lattice preventing private local configuration from leaking into tracked outputs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Taint {
    Tracked,
    LocalOnly,
}

impl Taint {
    /// Least upper bound in the taint lattice (`LocalOnly` dominates `Tracked`).
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::LocalOnly, _) | (_, Self::LocalOnly) => Self::LocalOnly,
            (Self::Tracked, Self::Tracked) => Self::Tracked,
        }
    }

    /// Stable machine-readable taint label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tracked => "tracked",
            Self::LocalOnly => "local-only",
        }
    }
}

impl fmt::Display for Taint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Projection strategy for an instruction rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionMode {
    #[default]
    Symlink,
    SeedOnce,
}

impl ProjectionMode {
    /// Stable machine-readable mode label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Symlink => "symlink",
            Self::SeedOnce => "seed-once",
        }
    }
}

impl fmt::Display for ProjectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Category of a resolved or predicate-skipped manifest resource.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    Instruction,
    File,
    Agent,
    Skill,
    Mcp,
    Compat,
    HandsOff,
}

impl ResourceKind {
    /// Stable machine-readable resource category label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Instruction => "instruction",
            Self::File => "file",
            Self::Agent => "agent",
            Self::Skill => "skill",
            Self::Mcp => "mcp",
            Self::Compat => "compat",
            Self::HandsOff => "hands-off",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Host facts evaluated by closed manifest predicates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostFacts {
    pub os: String,
    pub arch: String,
    pub distro: Option<String>,
    pub host: String,
    pub profile: Option<String>,
    #[serde(default)]
    pub roles: BTreeSet<String>,
    #[serde(default)]
    pub harnesses_installed: BTreeSet<HarnessId>,
    #[serde(default)]
    pub env_set: BTreeSet<String>,
}

/// Atomic predicate clause with no nested negation.
///
/// Different specified keys are combined with logical AND. Within a key,
/// `os`, `arch`, `distro`, `host`, `profile`, `role`, and `harness_installed`
/// match if any listed value matches `HostFacts`; `env_set` matches if all
/// listed variable names are set in `facts.env_set` (empty list never matches).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PredicateLeaf {
    #[serde(default)]
    pub os: Option<Vec<String>>,
    #[serde(default)]
    pub arch: Option<Vec<String>>,
    #[serde(default)]
    pub distro: Option<Vec<String>>,
    #[serde(default)]
    pub host: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<Vec<String>>,
    #[serde(default)]
    pub role: Option<Vec<String>>,
    #[serde(default)]
    pub harness_installed: Option<Vec<HarnessId>>,
    #[serde(default)]
    pub env_set: Option<Vec<String>>,
}

impl PredicateLeaf {
    fn as_refs(&self) -> LeafRefs<'_> {
        LeafRefs {
            os: self.os.as_deref(),
            arch: self.arch.as_deref(),
            distro: self.distro.as_deref(),
            host: self.host.as_deref(),
            profile: self.profile.as_deref(),
            role: self.role.as_deref(),
            harness_installed: self.harness_installed.as_deref(),
            env_set: self.env_set.as_deref(),
        }
    }

    /// Evaluate this atomic predicate against observed [`HostFacts`].
    #[must_use]
    pub fn matches(&self, facts: &HostFacts) -> bool {
        self.as_refs().matches(facts)
    }

    fn describe_clauses(&self) -> Vec<String> {
        self.as_refs().describe()
    }
}

/// Closed, non-Turing-complete predicate with compile-time bounded `not` depth of 1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    #[serde(default)]
    pub os: Option<Vec<String>>,
    #[serde(default)]
    pub arch: Option<Vec<String>>,
    #[serde(default)]
    pub distro: Option<Vec<String>>,
    #[serde(default)]
    pub host: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<Vec<String>>,
    #[serde(default)]
    pub role: Option<Vec<String>>,
    #[serde(default)]
    pub harness_installed: Option<Vec<HarnessId>>,
    #[serde(default)]
    pub env_set: Option<Vec<String>>,
    #[serde(default)]
    pub not: Option<Box<PredicateLeaf>>,
}

impl Predicate {
    fn as_refs(&self) -> LeafRefs<'_> {
        LeafRefs {
            os: self.os.as_deref(),
            arch: self.arch.as_deref(),
            distro: self.distro.as_deref(),
            host: self.host.as_deref(),
            profile: self.profile.as_deref(),
            role: self.role.as_deref(),
            harness_installed: self.harness_installed.as_deref(),
            env_set: self.env_set.as_deref(),
        }
    }

    /// Evaluate this predicate against observed [`HostFacts`].
    #[must_use]
    pub fn matches(&self, facts: &HostFacts) -> bool {
        self.as_refs().matches(facts) && self.not.as_deref().is_none_or(|neg| !neg.matches(facts))
    }

    fn describe(&self) -> String {
        let mut parts = self.as_refs().describe();
        if let Some(neg) = &self.not {
            let inner = neg.describe_clauses().join(", ");
            parts.push(format!("not({inner})"));
        }
        if parts.is_empty() {
            "empty predicate".to_owned()
        } else {
            parts.join(" & ")
        }
    }
}

struct LeafRefs<'a> {
    os: Option<&'a [String]>,
    arch: Option<&'a [String]>,
    distro: Option<&'a [String]>,
    host: Option<&'a [String]>,
    profile: Option<&'a [String]>,
    role: Option<&'a [String]>,
    harness_installed: Option<&'a [HarnessId]>,
    env_set: Option<&'a [String]>,
}

impl LeafRefs<'_> {
    fn matches(&self, facts: &HostFacts) -> bool {
        let os_ok = self
            .os
            .is_none_or(|list| list.iter().any(|v| v == &facts.os));
        let arch_ok = self
            .arch
            .is_none_or(|list| list.iter().any(|v| v == &facts.arch));
        let distro_ok = self.distro.is_none_or(|list| {
            facts
                .distro
                .as_ref()
                .is_some_and(|d| list.iter().any(|v| v == d))
        });
        let host_ok = self
            .host
            .is_none_or(|list| list.iter().any(|v| v == &facts.host));
        let profile_ok = self.profile.is_none_or(|list| {
            facts
                .profile
                .as_ref()
                .is_some_and(|p| list.iter().any(|v| v == p))
        });
        let role_ok = self
            .role
            .is_none_or(|list| list.iter().any(|r| facts.roles.contains(r)));
        let harness_ok = self
            .harness_installed
            .is_none_or(|list| list.iter().any(|h| facts.harnesses_installed.contains(h)));
        let env_ok = self
            .env_set
            .is_none_or(|list| !list.is_empty() && list.iter().all(|k| facts.env_set.contains(k)));

        os_ok && arch_ok && distro_ok && host_ok && profile_ok && role_ok && harness_ok && env_ok
    }

    fn describe(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if let Some(v) = self.os {
            parts.push(format!("os=[{}]", v.join(",")));
        }
        if let Some(v) = self.arch {
            parts.push(format!("arch=[{}]", v.join(",")));
        }
        if let Some(v) = self.distro {
            parts.push(format!("distro=[{}]", v.join(",")));
        }
        if let Some(v) = self.host {
            parts.push(format!("host=[{}]", v.join(",")));
        }
        if let Some(v) = self.profile {
            parts.push(format!("profile=[{}]", v.join(",")));
        }
        if let Some(v) = self.role {
            parts.push(format!("role=[{}]", v.join(",")));
        }
        if let Some(v) = self.harness_installed {
            let names: Vec<&str> = v.iter().copied().map(HarnessId::as_str).collect();
            parts.push(format!("harness_installed=[{}]", names.join(",")));
        }
        if let Some(v) = self.env_set {
            parts.push(format!("env_set=[{}]", v.join(",")));
        }
        parts
    }
}

/// Allowed interpolation variable values for the 6 closed token families.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterpolationVars {
    pub home: String,
    pub xdg_config_home: String,
    pub xdg_data_home: String,
    pub xdg_state_home: String,
    pub xdg_cache_home: String,
    pub profile_dir: String,
    pub local_dir: String,
    pub repo_root: Option<String>,
    #[serde(default)]
    pub bins: BTreeMap<String, String>,
}

impl InterpolationVars {
    /// Construct standard POSIX/XDG interpolation variables rooted at `home`.
    #[must_use]
    pub fn with_home(home: impl Into<String>) -> Self {
        let home = home.into();
        let xdg_config_home = format!("{home}/.config");
        let profile_dir = format!("{xdg_config_home}/instep");
        let local_dir = format!("{profile_dir}/local");
        Self {
            xdg_data_home: format!("{home}/.local/share"),
            xdg_state_home: format!("{home}/.local/state"),
            xdg_cache_home: format!("{home}/.cache"),
            xdg_config_home,
            profile_dir,
            local_dir,
            home,
            repo_root: None,
            bins: BTreeMap::new(),
        }
    }
}

/// Errors produced when parsing or resolving layered manifests.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    #[error("failed to parse manifest '{label}': {message}")]
    Parse { label: String, message: String },

    #[error("unsupported manifest schema '{found}' in '{label}' (expected '{expected}')")]
    UnsupportedSchema {
        label: String,
        found: String,
        expected: &'static str,
    },

    #[error("unknown interpolation token '{token}'")]
    UnknownToken { token: String },

    #[error("unresolved interpolation token '{token}': {reason}")]
    UnresolvedToken { token: String, reason: String },

    #[error(
        "invalid overlay layer '{overlay_layer}' in '{label}': cannot declare layer lower than file layer '{file_layer}'"
    )]
    InvalidOverlayLayer {
        label: String,
        file_layer: LayerKind,
        overlay_layer: LayerKind,
    },

    #[error("taint violation{context}: {detail}", context = format_taint_context(*.layer, .label.as_deref()))]
    TaintViolation {
        layer: Option<LayerKind>,
        label: Option<String>,
        detail: String,
    },

    #[error("repo workspace sandbox violation in '{label}' for '{resource}': {detail}")]
    RepoSandboxViolation {
        label: String,
        resource: String,
        detail: String,
    },

    #[error("invalid manifest rule '{resource}' in '{label}': {detail}")]
    InvalidRule {
        label: String,
        resource: String,
        detail: String,
    },
}

fn format_taint_context(layer: Option<LayerKind>, label: Option<&str>) -> String {
    match (layer, label) {
        (Some(l), Some(lbl)) => format!(" in layer '{l}' ({lbl})"),
        (Some(l), None) => format!(" in layer '{l}'"),
        (None, Some(lbl)) => format!(" in '{lbl}'"),
        (None, None) => String::new(),
    }
}

fn attach_taint_context(err: ManifestError, layer: LayerKind, label: &str) -> ManifestError {
    match err {
        ManifestError::TaintViolation {
            layer: None,
            label: None,
            detail,
        } => ManifestError::TaintViolation {
            layer: Some(layer),
            label: Some(label.to_owned()),
            detail,
        },
        other => other,
    }
}

fn is_valid_bin_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Expand the 6 closed token families (`HOME`, `XDG_*`, `PROFILE_DIR`, `LOCAL_DIR`, `REPO_ROOT`,
/// and `BIN:<name>`), returning `(expanded, used_local_dir)`.
///
/// # Errors
///
/// Fails closed with:
/// - [`ManifestError::UnknownToken`] if an unknown, malformed, or unclosed `${...}` token appears.
/// - [`ManifestError::UnresolvedToken`] if `${REPO_ROOT}` or `${BIN:<name>}` has no value in `vars`.
/// - [`ManifestError::TaintViolation`] if `${LOCAL_DIR}` is referenced when `allow_local_dir` is `false`.
pub fn expand_tokens(
    input: &str,
    vars: &InterpolationVars,
    allow_local_dir: bool,
) -> Result<(String, bool), ManifestError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut used_local_dir = false;

    while let Some((before, after_open)) = rest.split_once("${") {
        out.push_str(before);
        let Some((token, after_close)) = after_open.split_once('}') else {
            return Err(ManifestError::UnknownToken {
                token: format!("${{{after_open}"),
            });
        };

        let replacement = match token {
            "HOME" => vars.home.as_str(),
            "XDG_CONFIG_HOME" => vars.xdg_config_home.as_str(),
            "XDG_DATA_HOME" => vars.xdg_data_home.as_str(),
            "XDG_STATE_HOME" => vars.xdg_state_home.as_str(),
            "XDG_CACHE_HOME" => vars.xdg_cache_home.as_str(),
            "PROFILE_DIR" => vars.profile_dir.as_str(),
            "LOCAL_DIR" => {
                if !allow_local_dir {
                    return Err(ManifestError::TaintViolation {
                        layer: None,
                        label: None,
                        detail: "token '${LOCAL_DIR}' is forbidden in tracked layers".to_owned(),
                    });
                }
                used_local_dir = true;
                vars.local_dir.as_str()
            }
            "REPO_ROOT" => {
                let Some(root) = vars.repo_root.as_deref() else {
                    return Err(ManifestError::UnresolvedToken {
                        token: "${REPO_ROOT}".to_owned(),
                        reason: "no repository root is configured".to_owned(),
                    });
                };
                root
            }
            other => {
                if let Some(bin_name) = other.strip_prefix("BIN:") {
                    if !is_valid_bin_name(bin_name) {
                        return Err(ManifestError::UnknownToken {
                            token: format!("${{{other}}}"),
                        });
                    }
                    let Some(resolved) = vars.bins.get(bin_name) else {
                        return Err(ManifestError::UnresolvedToken {
                            token: format!("${{BIN:{bin_name}}}"),
                            reason: format!("binary '{bin_name}' was not resolved"),
                        });
                    };
                    resolved.as_str()
                } else {
                    return Err(ManifestError::UnknownToken {
                        token: format!("${{{other}}}"),
                    });
                }
            }
        };

        out.push_str(replacement);
        rest = after_close;
    }

    out.push_str(rest);
    Ok((out, used_local_dir))
}

/// Statically check token syntax and `${LOCAL_DIR}` taint without requiring runtime
/// `${REPO_ROOT}` or `${BIN:<name>}` bindings (used for predicate-skipped blocks).
fn validate_static_tokens(input: &str, allow_local_dir: bool) -> Result<bool, ManifestError> {
    let mut rest = input;
    let mut used_local_dir = false;

    while let Some((_, after_open)) = rest.split_once("${") {
        let Some((token, after_close)) = after_open.split_once('}') else {
            return Err(ManifestError::UnknownToken {
                token: format!("${{{after_open}"),
            });
        };

        match token {
            "HOME" | "XDG_CONFIG_HOME" | "XDG_DATA_HOME" | "XDG_STATE_HOME" | "XDG_CACHE_HOME"
            | "PROFILE_DIR" | "REPO_ROOT" => {}
            "LOCAL_DIR" => {
                if !allow_local_dir {
                    return Err(ManifestError::TaintViolation {
                        layer: None,
                        label: None,
                        detail: "token '${LOCAL_DIR}' is forbidden in tracked layers".to_owned(),
                    });
                }
                used_local_dir = true;
            }
            other => {
                if let Some(bin_name) = other.strip_prefix("BIN:") {
                    if !is_valid_bin_name(bin_name) {
                        return Err(ManifestError::UnknownToken {
                            token: format!("${{{other}}}"),
                        });
                    }
                } else {
                    return Err(ManifestError::UnknownToken {
                        token: format!("${{{other}}}"),
                    });
                }
            }
        }
        rest = after_close;
    }

    Ok(used_local_dir)
}

fn scan_bin_tokens(input: &str, out: &mut BTreeSet<String>) {
    let mut rest = input;
    while let Some((_, after_open)) = rest.split_once("${") {
        let Some((token, after_close)) = after_open.split_once('}') else {
            break;
        };
        if let Some(name) = token.strip_prefix("BIN:")
            && is_valid_bin_name(name)
        {
            out.insert(name.to_owned());
        }
        rest = after_close;
    }
}

fn collect_bins_from_rules(
    instructions: &BTreeMap<String, InstructionRule>,
    files: &[FileRule],
    agents: &BTreeMap<String, AgentSpec>,
    skills: &[SkillSourceSpec],
    mcp: &BTreeMap<String, McpServerSpec>,
    hands_off: &[String],
    out: &mut BTreeSet<String>,
) {
    for rule in instructions.values() {
        scan_bin_tokens(&rule.source, out);
        for target in rule.targets.values() {
            scan_bin_tokens(target, out);
        }
    }
    for rule in files {
        scan_bin_tokens(&rule.source, out);
        scan_bin_tokens(&rule.target, out);
    }
    for spec in agents.values() {
        if let Some(src) = &spec.source {
            scan_bin_tokens(src, out);
        }
    }
    for spec in skills {
        match &spec.source {
            SkillOrigin::Git {
                url,
                git_ref,
                subpath,
            } => {
                scan_bin_tokens(url, out);
                scan_bin_tokens(git_ref, out);
                if let Some(sub) = subpath {
                    scan_bin_tokens(sub, out);
                }
            }
            SkillOrigin::Local { path } => scan_bin_tokens(path, out),
        }
        if let Some(target) = &spec.target {
            scan_bin_tokens(target, out);
        }
    }
    for spec in mcp.values() {
        match &spec.transport {
            McpSpecTransport::Stdio { command, args, .. } => {
                scan_bin_tokens(command, out);
                for arg in args {
                    scan_bin_tokens(arg, out);
                }
            }
            McpSpecTransport::Http { url, .. } => scan_bin_tokens(url, out),
        }
    }
    for path in hands_off {
        scan_bin_tokens(path, out);
    }
}

/// Collect all valid `${BIN:<name>}` binary names referenced anywhere across parsed manifests.
#[must_use]
pub fn collect_referenced_bins(manifests: &[&ManifestFile]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for m in manifests {
        collect_bins_from_rules(
            &m.instructions,
            &m.files,
            &m.agents,
            &m.skills,
            &m.mcp,
            &m.hands_off,
            &mut out,
        );
        for ov in &m.overlays {
            collect_bins_from_rules(
                &ov.instructions,
                &ov.files,
                &ov.agents,
                &ov.skills,
                &ov.mcp,
                &ov.hands_off,
                &mut out,
            );
        }
    }
    out
}

/// Instruction projection rule inside a manifest layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstructionRule {
    pub source: String,
    #[serde(default)]
    pub targets: BTreeMap<HarnessId, String>,
    #[serde(default)]
    pub harnesses: Vec<HarnessId>,
    #[serde(default)]
    pub mode: ProjectionMode,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Managed file projection rule (`[[files]]`) for supporting docs, rules, templates, or scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub id: String,
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub mode: ProjectionMode,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Per-harness model and execution overrides for a portable `[agents.<id>]` definition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentModelOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<String>,
}

/// Subagent / custom agent definition (`[agents.<id>]`).
///
/// Either links a native file directly (`source`) or renders a portable definition
/// (`description` + `instructions`) into each target client's native subagent format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harnesses: Vec<HarnessId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<HarnessId, AgentModelOverride>,
    #[serde(default)]
    pub mode: ProjectionMode,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Origin of a skill collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SkillOrigin {
    Git {
        url: String,
        #[serde(rename = "ref", alias = "git_ref")]
        git_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<String>,
    },
    Local {
        path: String,
    },
}

/// Skill source entry inside a manifest layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkillSourceSpec {
    pub id: String,
    pub source: SkillOrigin,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub rename: BTreeMap<String, String>,
    #[serde(default)]
    pub harnesses: Vec<HarnessId>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Transport definition for an MCP server specification (holds env variable names, never secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum McpSpecTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env_refs: Vec<String>,
    },
    Http {
        url: String,
        #[serde(default)]
        header_env_refs: BTreeMap<String, String>,
    },
}

const fn default_true() -> bool {
    true
}

/// MCP server declaration inside a manifest layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    pub transport: McpSpecTransport,
    #[serde(default)]
    pub harnesses: Vec<HarnessId>,
    #[serde(default)]
    pub exposure: Option<McpExposure>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Compatibility toggle rule with optional predicate and `local_only` marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompatRule {
    pub enabled: bool,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
}

/// Compatibility flag specification: either a bare boolean or a full [`CompatRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum CompatSpec {
    Flag(bool),
    Rule(Box<CompatRule>),
}

impl CompatSpec {
    fn as_rule(&self) -> (bool, Option<&Predicate>, bool) {
        match self {
            Self::Flag(enabled) => (*enabled, None, false),
            Self::Rule(rule) => (rule.enabled, rule.when.as_ref(), rule.local_only),
        }
    }
}

/// Inline layer overlay block inside a manifest file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverlayBlock {
    pub layer: LayerKind,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub when: Option<Predicate>,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub instructions: BTreeMap<String, InstructionRule>,
    #[serde(default)]
    pub files: Vec<FileRule>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentSpec>,
    #[serde(default)]
    pub skills: Vec<SkillSourceSpec>,
    #[serde(default)]
    pub mcp: BTreeMap<String, McpServerSpec>,
    #[serde(default)]
    pub compat: BTreeMap<HarnessId, BTreeMap<String, CompatSpec>>,
    #[serde(default)]
    pub hands_off: Vec<String>,
}

/// Parsed `instep.manifest/v1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub schema: String,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub instructions: BTreeMap<String, InstructionRule>,
    #[serde(default)]
    pub files: Vec<FileRule>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentSpec>,
    #[serde(default)]
    pub skills: Vec<SkillSourceSpec>,
    #[serde(default)]
    pub mcp: BTreeMap<String, McpServerSpec>,
    #[serde(default)]
    pub compat: BTreeMap<HarnessId, BTreeMap<String, CompatSpec>>,
    #[serde(default)]
    pub hands_off: Vec<String>,
    #[serde(default)]
    pub overlays: Vec<OverlayBlock>,
}

/// Manifest document paired with its base layer and human-readable source label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManifestInput {
    pub layer: LayerKind,
    pub label: String,
    pub manifest: ManifestFile,
}

/// Parse and schema-check a `TOML` manifest string purely in memory.
///
/// # Errors
///
/// Returns [`ManifestError::Parse`] on syntax or unknown-field errors, or
/// [`ManifestError::UnsupportedSchema`] if `schema != MANIFEST_SCHEMA_V1`.
pub fn parse_manifest_toml(raw: &str, label: &str) -> Result<ManifestFile, ManifestError> {
    let manifest: ManifestFile = toml_edit::de::from_str(raw).map_err(|err| {
        let line_suffix = err.span().map_or_else(String::new, |span| {
            let prefix = raw.get(..span.start).unwrap_or("");
            let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
            format!(" at line {line}")
        });
        ManifestError::Parse {
            label: label.to_owned(),
            message: format!("invalid manifest TOML syntax or field type{line_suffix}"),
        }
    })?;
    if manifest.schema != MANIFEST_SCHEMA_V1 {
        return Err(ManifestError::UnsupportedSchema {
            label: label.to_owned(),
            found: manifest.schema,
            expected: MANIFEST_SCHEMA_V1,
        });
    }
    Ok(manifest)
}

/// Earlier layer value shadowed by a higher-precedence layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowedEntry {
    pub layer: LayerKind,
    pub source_label: String,
    pub taint: Taint,
    pub summary: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub value: serde_json::Value,
}

/// Provenance tracking which layer won and which earlier definitions were shadowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LayerProvenance {
    pub winning_layer: LayerKind,
    pub source_label: String,
    pub taint: Taint,
    #[serde(default)]
    pub shadowed: Vec<ShadowedEntry>,
}

impl LayerProvenance {
    fn strip_local_shadowed(&self) -> Self {
        Self {
            winning_layer: self.winning_layer,
            source_label: self.source_label.clone(),
            taint: self.taint,
            shadowed: self
                .shadowed
                .iter()
                .filter(|s| s.taint == Taint::Tracked && s.layer != LayerKind::LocalPrivate)
                .cloned()
                .collect(),
        }
    }
}

/// Record of a manifest rule or overlay item skipped because its `when` predicate did not match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkippedEntry {
    pub kind: ResourceKind,
    pub resource: String,
    pub layer: LayerKind,
    pub source_label: String,
    pub taint: Taint,
    pub reason: String,
}

/// Summary of an active layer chunk that contributed to resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoadedLayer {
    pub layer: LayerKind,
    pub source_label: String,
    pub taint: Taint,
}

/// Resolved instruction projection entry with expanded paths and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedInstruction {
    pub id: String,
    pub source: String,
    pub targets: BTreeMap<HarnessId, String>,
    pub mode: ProjectionMode,
    pub provenance: LayerProvenance,
}

impl ResolvedInstruction {
    fn summary(&self) -> String {
        let targets = self
            .targets
            .iter()
            .map(|(h, p)| format!("{}={p}", h.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "source={} mode={} targets=[{targets}]",
            self.source, self.mode
        )
    }
}

/// Resolved managed file projection entry with expanded paths and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedFile {
    pub id: String,
    pub source: String,
    pub target: String,
    pub mode: ProjectionMode,
    pub provenance: LayerProvenance,
}

impl ResolvedFile {
    fn summary(&self) -> String {
        format!(
            "source={} target={} mode={}",
            self.source, self.target, self.mode
        )
    }
}

/// Resolved subagent projection entry (either direct file link or portable definition).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedAgent {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harnesses: Vec<HarnessId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<HarnessId, AgentModelOverride>,
    pub mode: ProjectionMode,
    pub provenance: LayerProvenance,
}

impl ResolvedAgent {
    fn summary(&self) -> String {
        let harnesses = self
            .harnesses
            .iter()
            .map(|h| h.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(src) = &self.source {
            format!("source={src} mode={} harnesses=[{harnesses}]", self.mode)
        } else {
            let desc = self.description.as_deref().unwrap_or("");
            format!(
                "portable read_only={} harnesses=[{harnesses}] desc={desc}",
                self.read_only
            )
        }
    }
}

/// Resolved skill source entry with expanded paths and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedSkillSource {
    pub id: String,
    pub source: SkillOrigin,
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    pub rename: BTreeMap<String, String>,
    pub harnesses: Vec<HarnessId>,
    pub target: Option<String>,
    pub provenance: LayerProvenance,
}

impl ResolvedSkillSource {
    fn summary(&self) -> String {
        let origin = match &self.source {
            SkillOrigin::Git {
                url,
                git_ref,
                subpath,
            } => match subpath {
                Some(sub) => format!("git:{url}@{git_ref}:{sub}"),
                None => format!("git:{url}@{git_ref}"),
            },
            SkillOrigin::Local { path } => format!("local:{path}"),
        };
        let harnesses = self
            .harnesses
            .iter()
            .map(|h| h.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let mut parts = vec![origin];
        if !harnesses.is_empty() {
            parts.push(format!("harnesses=[{harnesses}]"));
        }
        if !self.include.is_empty() {
            parts.push(format!("include=[{}]", self.include.join(", ")));
        }
        if !self.exclude.is_empty() {
            parts.push(format!("exclude=[{}]", self.exclude.join(", ")));
        }
        if let Some(target) = &self.target {
            parts.push(format!("target={target}"));
        }
        parts.join(" ")
    }
}

/// Resolved MCP server declaration with expanded paths/binaries and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedMcpServer {
    pub name: String,
    pub transport: McpSpecTransport,
    pub harnesses: Vec<HarnessId>,
    pub exposure: Option<McpExposure>,
    pub enabled: bool,
    pub provenance: LayerProvenance,
}

impl ResolvedMcpServer {
    fn summary(&self) -> String {
        let transport = match &self.transport {
            McpSpecTransport::Stdio { command, args, .. } => {
                if args.is_empty() {
                    format!("stdio:{command}")
                } else {
                    format!("stdio:{command} {}", args.join(" "))
                }
            }
            McpSpecTransport::Http { url, .. } => format!("http:{url}"),
        };
        let exposure = match self.exposure {
            Some(McpExposure::Direct) => "direct",
            Some(McpExposure::Deferred) => "deferred",
            Some(McpExposure::Codemode) => "codemode",
            Some(McpExposure::Unknown) => "unknown",
            None => "default",
        };
        let harnesses = self
            .harnesses
            .iter()
            .map(|h| h.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{transport} enabled={} exposure={exposure} harnesses=[{harnesses}]",
            self.enabled
        )
    }
}

/// Resolved compatibility flag with provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedCompatFlag {
    pub harness: HarnessId,
    pub flag: String,
    pub enabled: bool,
    pub provenance: LayerProvenance,
}

impl ResolvedCompatFlag {
    fn summary(&self) -> String {
        format!("{}.{}={}", self.harness.as_str(), self.flag, self.enabled)
    }
}

/// Resolved hands-off exclusion path with provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedHandsOff {
    pub path: String,
    pub provenance: LayerProvenance,
}

/// Final resolved view produced by composing `L0`–`L5` layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedProfile {
    pub schema: String,
    pub layers_loaded: Vec<LoadedLayer>,
    pub instructions: BTreeMap<String, ResolvedInstruction>,
    #[serde(default)]
    pub files: BTreeMap<String, ResolvedFile>,
    #[serde(default)]
    pub agents: BTreeMap<String, ResolvedAgent>,
    pub skills: BTreeMap<String, ResolvedSkillSource>,
    pub mcp: BTreeMap<String, ResolvedMcpServer>,
    pub compat: BTreeMap<HarnessId, BTreeMap<String, ResolvedCompatFlag>>,
    pub hands_off: Vec<ResolvedHandsOff>,
    pub skipped_by_predicate: Vec<SkippedEntry>,
}

impl ResolvedProfile {
    /// Return a sanitized copy with all `LocalOnly` items, shadowed `LocalOnly` records,
    /// `LocalPrivate` layers, and `LocalOnly` skipped entries stripped so nothing local-only
    /// can leak into tracked or public exports.
    #[must_use]
    pub fn public_view(&self) -> Self {
        let layers_loaded = self
            .layers_loaded
            .iter()
            .filter(|l| l.taint == Taint::Tracked && l.layer != LayerKind::LocalPrivate)
            .cloned()
            .collect();

        let instructions = self
            .instructions
            .iter()
            .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
            .map(|(k, v)| {
                let mut cloned = v.clone();
                cloned.provenance = v.provenance.strip_local_shadowed();
                (k.clone(), cloned)
            })
            .collect();

        let files = self
            .files
            .iter()
            .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
            .map(|(k, v)| {
                let mut cloned = v.clone();
                cloned.provenance = v.provenance.strip_local_shadowed();
                (k.clone(), cloned)
            })
            .collect();

        let agents = self
            .agents
            .iter()
            .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
            .map(|(k, v)| {
                let mut cloned = v.clone();
                cloned.provenance = v.provenance.strip_local_shadowed();
                (k.clone(), cloned)
            })
            .collect();

        let skills = self
            .skills
            .iter()
            .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
            .map(|(k, v)| {
                let mut cloned = v.clone();
                cloned.provenance = v.provenance.strip_local_shadowed();
                (k.clone(), cloned)
            })
            .collect();

        let mcp = self
            .mcp
            .iter()
            .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
            .map(|(k, v)| {
                let mut cloned = v.clone();
                cloned.provenance = v.provenance.strip_local_shadowed();
                (k.clone(), cloned)
            })
            .collect();

        let mut compat = BTreeMap::new();
        for (harness, flags) in &self.compat {
            let kept: BTreeMap<String, ResolvedCompatFlag> = flags
                .iter()
                .filter(|(_, v)| v.provenance.taint == Taint::Tracked)
                .map(|(k, v)| {
                    let mut cloned = v.clone();
                    cloned.provenance = v.provenance.strip_local_shadowed();
                    (k.clone(), cloned)
                })
                .collect();
            if !kept.is_empty() {
                compat.insert(*harness, kept);
            }
        }

        let hands_off = self
            .hands_off
            .iter()
            .filter(|h| h.provenance.taint == Taint::Tracked)
            .map(|h| ResolvedHandsOff {
                path: h.path.clone(),
                provenance: h.provenance.strip_local_shadowed(),
            })
            .collect();

        let skipped_by_predicate = self
            .skipped_by_predicate
            .iter()
            .filter(|s| s.taint == Taint::Tracked && s.layer != LayerKind::LocalPrivate)
            .cloned()
            .collect();

        Self {
            schema: self.schema.clone(),
            layers_loaded,
            instructions,
            files,
            agents,
            skills,
            mcp,
            compat,
            hands_off,
            skipped_by_predicate,
        }
    }
}

/// One resolved match returned by [`explain_layered_resource`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExplainedResource {
    pub kind: ResourceKind,
    pub id: String,
    pub winning_layer: LayerKind,
    pub source_label: String,
    pub taint: Taint,
    pub resolved_value: serde_json::Value,
    pub summary: String,
    pub shadowed: Vec<ShadowedEntry>,
}

/// Layered provenance explanation for a queried resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LayerExplainReport {
    pub resource: String,
    pub found: bool,
    pub matches: Vec<ExplainedResource>,
    pub skipped_by_predicate: Vec<SkippedEntry>,
}

struct LayerChunk<'a> {
    layer: LayerKind,
    input_idx: usize,
    chunk_idx: usize,
    source_label: String,
    origin_tracked: bool,
    repo_sandboxed: bool,
    base_taint: Taint,
    when: Option<&'a Predicate>,
    instructions: &'a BTreeMap<String, InstructionRule>,
    files: &'a [FileRule],
    agents: &'a BTreeMap<String, AgentSpec>,
    skills: &'a [SkillSourceSpec],
    mcp: &'a BTreeMap<String, McpServerSpec>,
    compat: &'a BTreeMap<HarnessId, BTreeMap<String, CompatSpec>>,
    hands_off: &'a [String],
}

struct TrackedSourceRef {
    layer: LayerKind,
    source_label: String,
    resource: String,
    canonical_source: String,
    display_source: String,
}

struct ResolverState<'a> {
    facts: &'a HostFacts,
    vars: &'a InterpolationVars,
    layers_loaded: Vec<LoadedLayer>,
    instructions: BTreeMap<String, ResolvedInstruction>,
    files: BTreeMap<String, ResolvedFile>,
    agents: BTreeMap<String, ResolvedAgent>,
    skills: BTreeMap<String, ResolvedSkillSource>,
    mcp: BTreeMap<String, ResolvedMcpServer>,
    compat: BTreeMap<HarnessId, BTreeMap<String, ResolvedCompatFlag>>,
    hands_off: BTreeMap<String, ResolvedHandsOff>,
    skipped_by_predicate: Vec<SkippedEntry>,
    local_only_sources: BTreeSet<String>,
    tracked_sources: Vec<TrackedSourceRef>,
}

fn validate_and_push_overlays<'a>(
    input: &'a ManifestInput,
    input_idx: usize,
    file_taint: Taint,
    chunks: &mut Vec<LayerChunk<'a>>,
) -> Result<(), ManifestError> {
    for (ov_idx, ov) in input.manifest.overlays.iter().enumerate() {
        if ov.layer < input.layer {
            return Err(ManifestError::InvalidOverlayLayer {
                label: input.label.clone(),
                file_layer: input.layer,
                overlay_layer: ov.layer,
            });
        }
        if input.layer.is_tracked() && !ov.layer.is_tracked() {
            return Err(ManifestError::TaintViolation {
                layer: Some(ov.layer),
                label: Some(input.label.clone()),
                detail: format!(
                    "tracked manifest cannot declare an inline '{}' overlay",
                    ov.layer
                ),
            });
        }
        let origin_tracked = input.layer.is_tracked() || ov.layer.is_tracked();
        if origin_tracked && ov.local_only {
            return Err(ManifestError::TaintViolation {
                layer: Some(ov.layer),
                label: Some(input.label.clone()),
                detail: "tracked overlay cannot set local_only = true".to_owned(),
            });
        }
        let ov_taint = if ov.layer == LayerKind::LocalPrivate || ov.local_only {
            Taint::LocalOnly
        } else {
            Taint::Tracked
        };
        let source_label = match &ov.label {
            Some(tag) => format!("{}#{tag}", input.label),
            None => format!("{}#overlay[{ov_idx}]", input.label),
        };
        chunks.push(LayerChunk {
            layer: ov.layer,
            input_idx,
            chunk_idx: ov_idx.saturating_add(1),
            source_label,
            origin_tracked,
            repo_sandboxed: input.layer.is_repo_scoped() || ov.layer.is_repo_scoped(),
            base_taint: file_taint.join(ov_taint),
            when: ov.when.as_ref(),
            instructions: &ov.instructions,
            files: &ov.files,
            agents: &ov.agents,
            skills: &ov.skills,
            mcp: &ov.mcp,
            compat: &ov.compat,
            hands_off: &ov.hands_off,
        });
    }
    Ok(())
}

fn flatten_and_validate_inputs(
    inputs: &[ManifestInput],
) -> Result<Vec<LayerChunk<'_>>, ManifestError> {
    let mut chunks = Vec::new();

    for (input_idx, input) in inputs.iter().enumerate() {
        let m = &input.manifest;
        if m.schema != MANIFEST_SCHEMA_V1 {
            return Err(ManifestError::UnsupportedSchema {
                label: input.label.clone(),
                found: m.schema.clone(),
                expected: MANIFEST_SCHEMA_V1,
            });
        }
        if input.layer.is_tracked() && m.local_only {
            return Err(ManifestError::TaintViolation {
                layer: Some(input.layer),
                label: Some(input.label.clone()),
                detail: "tracked layer cannot set local_only = true".to_owned(),
            });
        }
        let file_taint = if input.layer == LayerKind::LocalPrivate || m.local_only {
            Taint::LocalOnly
        } else {
            Taint::Tracked
        };

        chunks.push(LayerChunk {
            layer: input.layer,
            input_idx,
            chunk_idx: 0,
            source_label: input.label.clone(),
            origin_tracked: input.layer.is_tracked(),
            repo_sandboxed: input.layer.is_repo_scoped(),
            base_taint: file_taint,
            when: None,
            instructions: &m.instructions,
            files: &m.files,
            agents: &m.agents,
            skills: &m.skills,
            mcp: &m.mcp,
            compat: &m.compat,
            hands_off: &m.hands_off,
        });

        validate_and_push_overlays(input, input_idx, file_taint, &mut chunks)?;
    }

    chunks.sort_by_key(|c| (c.layer, c.input_idx, c.chunk_idx));
    Ok(chunks)
}

/// Resolve an arbitrary set of [`ManifestInput`] layers deterministically in `L0`–`L5` order.
///
/// # Errors
///
/// Fails closed on schema mismatch, invalid overlay layer rank, unknown/unresolved tokens,
/// `local-only` taint violations, `L4 Repo` workspace sandbox escapes, or malformed rules.
pub fn resolve_layers(
    inputs: &[ManifestInput],
    facts: &HostFacts,
    vars: &InterpolationVars,
) -> Result<ResolvedProfile, ManifestError> {
    let chunks = flatten_and_validate_inputs(inputs)?;
    let mut state = ResolverState {
        facts,
        vars,
        layers_loaded: Vec::new(),
        instructions: BTreeMap::new(),
        files: BTreeMap::new(),
        agents: BTreeMap::new(),
        skills: BTreeMap::new(),
        mcp: BTreeMap::new(),
        compat: BTreeMap::new(),
        hands_off: BTreeMap::new(),
        skipped_by_predicate: Vec::new(),
        local_only_sources: BTreeSet::new(),
        tracked_sources: Vec::new(),
    };

    for chunk in &chunks {
        state.apply_chunk(chunk)?;
    }

    enforce_no_private_asset_reclassification(&state)?;

    Ok(ResolvedProfile {
        schema: MANIFEST_SCHEMA_V1.to_owned(),
        layers_loaded: state.layers_loaded,
        instructions: state.instructions,
        files: state.files,
        agents: state.agents,
        skills: state.skills,
        mcp: state.mcp,
        compat: state.compat,
        hands_off: state.hands_off.into_values().collect(),
        skipped_by_predicate: state.skipped_by_predicate,
    })
}

fn canonicalize_lexical_path(raw: &str) -> String {
    let Some((kind, segs)) = split_lexical_path(raw) else {
        return raw.replace('\\', "/");
    };
    let mut stack = Vec::new();
    for seg in segs {
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    match kind {
        PathRoot::Unix => format!("/{}", stack.join("/")),
        PathRoot::WindowsDrive(d) => format!("{d}:/{}", stack.join("/")),
        PathRoot::Relative => stack.join("/"),
    }
}

fn enforce_no_private_asset_reclassification(
    state: &ResolverState<'_>,
) -> Result<(), ManifestError> {
    if state.local_only_sources.is_empty() {
        return Ok(());
    }
    for entry in &state.tracked_sources {
        if state.local_only_sources.contains(&entry.canonical_source) {
            return Err(ManifestError::TaintViolation {
                layer: Some(entry.layer),
                label: Some(entry.source_label.clone()),
                detail: format!(
                    "tracked resource '{}' references private local-only asset '{}'",
                    entry.resource, entry.display_source
                ),
            });
        }
    }
    Ok(())
}

impl ResolverState<'_> {
    fn apply_chunk(&mut self, chunk: &LayerChunk<'_>) -> Result<(), ManifestError> {
        if let Some(pred) = chunk.when
            && !pred.matches(self.facts)
        {
            self.record_skipped_chunk(
                chunk,
                &format!("overlay predicate not met: {}", pred.describe()),
            )?;
            return Ok(());
        }

        self.layers_loaded.push(LoadedLayer {
            layer: chunk.layer,
            source_label: chunk.source_label.clone(),
            taint: chunk.base_taint,
        });

        for (id, rule) in chunk.instructions {
            self.apply_instruction(chunk, id, rule)?;
        }
        for rule in chunk.files {
            self.apply_file(chunk, rule)?;
        }
        for (id, spec) in chunk.agents {
            self.apply_agent(chunk, id, spec)?;
        }
        for spec in chunk.skills {
            self.apply_skill(chunk, spec)?;
        }
        for (name, spec) in chunk.mcp {
            self.apply_mcp(chunk, name, spec)?;
        }
        for (harness, flags) in chunk.compat {
            for (flag, spec) in flags {
                self.apply_compat(chunk, *harness, flag, spec)?;
            }
        }
        for path in chunk.hands_off {
            self.apply_hands_off(chunk, path)?;
        }
        Ok(())
    }

    fn record_skipped_chunk(
        &mut self,
        chunk: &LayerChunk<'_>,
        reason: &str,
    ) -> Result<(), ManifestError> {
        for (id, rule) in chunk.instructions {
            let taint = self.validate_skipped_instruction(chunk, rule)?;
            self.push_skipped(ResourceKind::Instruction, id, chunk, taint, reason);
        }
        for rule in chunk.files {
            let taint = self.validate_skipped_file(chunk, rule)?;
            self.push_skipped(ResourceKind::File, &rule.id, chunk, taint, reason);
        }
        for (id, spec) in chunk.agents {
            let taint = self.validate_skipped_agent(chunk, spec)?;
            self.push_skipped(ResourceKind::Agent, id, chunk, taint, reason);
        }
        for spec in chunk.skills {
            let taint = self.validate_skipped_skill(chunk, spec)?;
            self.push_skipped(ResourceKind::Skill, &spec.id, chunk, taint, reason);
        }
        for (name, spec) in chunk.mcp {
            let taint = self.validate_skipped_mcp(chunk, spec)?;
            self.push_skipped(ResourceKind::Mcp, name, chunk, taint, reason);
        }
        for (harness, flags) in chunk.compat {
            for (flag, spec) in flags {
                let (_, _, rule_local) = spec.as_rule();
                let taint = self.check_rule_taint(chunk, rule_local)?;
                let resource = format!("{}.{flag}", harness.as_str());
                self.push_skipped(ResourceKind::Compat, &resource, chunk, taint, reason);
            }
        }
        for raw_path in chunk.hands_off {
            let used_local = self.check_static_tokens(chunk, raw_path)?;
            let taint = chunk.base_taint.join(taint_from_bool(used_local));
            self.push_skipped(ResourceKind::HandsOff, raw_path, chunk, taint, reason);
        }
        Ok(())
    }

    fn push_skipped(
        &mut self,
        kind: ResourceKind,
        resource: &str,
        chunk: &LayerChunk<'_>,
        taint: Taint,
        reason: &str,
    ) {
        self.skipped_by_predicate.push(SkippedEntry {
            kind,
            resource: resource.to_owned(),
            layer: chunk.layer,
            source_label: chunk.source_label.clone(),
            taint,
            reason: reason.to_owned(),
        });
    }

    fn check_rule_taint(
        &self,
        chunk: &LayerChunk<'_>,
        rule_local_only: bool,
    ) -> Result<Taint, ManifestError> {
        let _ = self;
        if chunk.origin_tracked && rule_local_only {
            return Err(ManifestError::TaintViolation {
                layer: Some(chunk.layer),
                label: Some(chunk.source_label.clone()),
                detail: "tracked layer rule cannot set local_only = true".to_owned(),
            });
        }
        Ok(chunk.base_taint.join(taint_from_bool(rule_local_only)))
    }

    fn check_static_tokens(
        &self,
        chunk: &LayerChunk<'_>,
        input: &str,
    ) -> Result<bool, ManifestError> {
        let _ = self;
        validate_static_tokens(input, !chunk.origin_tracked)
            .map_err(|err| attach_taint_context(err, chunk.layer, &chunk.source_label))
    }

    fn expand_for_chunk(
        &self,
        chunk: &LayerChunk<'_>,
        input: &str,
    ) -> Result<(String, bool), ManifestError> {
        let (expanded, mut used_local) = expand_tokens(input, self.vars, !chunk.origin_tracked)
            .map_err(|err| attach_taint_context(err, chunk.layer, &chunk.source_label))?;
        if !self.vars.local_dir.is_empty()
            && path_reaches_root(&expanded, &self.vars.local_dir, false)
        {
            if chunk.origin_tracked {
                return Err(ManifestError::TaintViolation {
                    layer: Some(chunk.layer),
                    label: Some(chunk.source_label.clone()),
                    detail: format!(
                        "tracked layer path '{expanded}' references private local directory '{}'",
                        self.vars.local_dir
                    ),
                });
            }
            used_local = true;
        }
        Ok((expanded, used_local))
    }

    fn validate_skipped_instruction(
        &self,
        chunk: &LayerChunk<'_>,
        rule: &InstructionRule,
    ) -> Result<Taint, ManifestError> {
        let mut taint = self.check_rule_taint(chunk, rule.local_only)?;
        if self.check_static_tokens(chunk, &rule.source)? {
            taint = taint.join(Taint::LocalOnly);
        }
        for target in rule.targets.values() {
            if self.check_static_tokens(chunk, target)? {
                taint = taint.join(Taint::LocalOnly);
            }
        }
        Ok(taint)
    }

    fn validate_skipped_file(
        &self,
        chunk: &LayerChunk<'_>,
        rule: &FileRule,
    ) -> Result<Taint, ManifestError> {
        let mut taint = self.check_rule_taint(chunk, rule.local_only)?;
        if self.check_static_tokens(chunk, &rule.source)?
            || self.check_static_tokens(chunk, &rule.target)?
        {
            taint = taint.join(Taint::LocalOnly);
        }
        Ok(taint)
    }

    fn validate_skipped_agent(
        &self,
        chunk: &LayerChunk<'_>,
        spec: &AgentSpec,
    ) -> Result<Taint, ManifestError> {
        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        if let Some(src) = &spec.source
            && self.check_static_tokens(chunk, src)?
        {
            taint = taint.join(Taint::LocalOnly);
        }
        Ok(taint)
    }

    fn validate_skipped_skill(
        &self,
        chunk: &LayerChunk<'_>,
        spec: &SkillSourceSpec,
    ) -> Result<Taint, ManifestError> {
        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        match &spec.source {
            SkillOrigin::Git {
                url,
                git_ref,
                subpath,
            } => {
                let sub_local = match subpath {
                    Some(sub) => self.check_static_tokens(chunk, sub)?,
                    None => false,
                };
                if self.check_static_tokens(chunk, url)?
                    || self.check_static_tokens(chunk, git_ref)?
                    || sub_local
                {
                    taint = taint.join(Taint::LocalOnly);
                }
            }
            SkillOrigin::Local { path } => {
                if self.check_static_tokens(chunk, path)? {
                    taint = taint.join(Taint::LocalOnly);
                }
            }
        }
        if let Some(target) = &spec.target
            && self.check_static_tokens(chunk, target)?
        {
            taint = taint.join(Taint::LocalOnly);
        }
        Ok(taint)
    }

    fn validate_skipped_mcp(
        &self,
        chunk: &LayerChunk<'_>,
        spec: &McpServerSpec,
    ) -> Result<Taint, ManifestError> {
        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        match &spec.transport {
            McpSpecTransport::Stdio { command, args, .. } => {
                if self.check_static_tokens(chunk, command)? {
                    taint = taint.join(Taint::LocalOnly);
                }
                for arg in args {
                    if self.check_static_tokens(chunk, arg)? {
                        taint = taint.join(Taint::LocalOnly);
                    }
                }
            }
            McpSpecTransport::Http { url, .. } => {
                if self.check_static_tokens(chunk, url)? {
                    taint = taint.join(Taint::LocalOnly);
                }
            }
        }
        Ok(taint)
    }

    fn apply_instruction(
        &mut self,
        chunk: &LayerChunk<'_>,
        id: &str,
        rule: &InstructionRule,
    ) -> Result<(), ManifestError> {
        if let Some(pred) = &rule.when
            && !pred.matches(self.facts)
        {
            let taint = self.validate_skipped_instruction(chunk, rule)?;
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::Instruction, id, chunk, taint, &reason);
            return Ok(());
        }

        let mut taint = self.check_rule_taint(chunk, rule.local_only)?;
        if rule.targets.is_empty() && rule.harnesses.is_empty() {
            return Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource: id.to_owned(),
                detail: "instruction rule must declare at least one target or harness".to_owned(),
            });
        }

        let (source, src_local) = self.expand_for_chunk(chunk, &rule.source)?;
        taint = taint.join(taint_from_bool(src_local));

        let mut targets = BTreeMap::new();
        for (harness, raw_target) in &rule.targets {
            let (expanded, used_local) = self.expand_for_chunk(chunk, raw_target)?;
            taint = taint.join(taint_from_bool(used_local));
            targets.insert(*harness, expanded);
        }
        for harness in &rule.harnesses {
            if !targets.contains_key(harness) {
                let template = default_instruction_target(*harness, chunk.layer);
                let (expanded, used_local) = self.expand_for_chunk(chunk, template)?;
                taint = taint.join(taint_from_bool(used_local));
                targets.insert(*harness, expanded);
            }
        }

        for target_path in targets.values() {
            self.enforce_local_only_repo_barrier(chunk, taint, id, target_path)?;
            self.enforce_repo_sandbox(chunk, id, target_path)?;
        }
        self.enforce_repo_sandbox(chunk, id, &source)?;

        let canon_source = canonicalize_lexical_path(&source);
        if taint == Taint::LocalOnly {
            self.local_only_sources.insert(canon_source);
        } else {
            self.tracked_sources.push(TrackedSourceRef {
                layer: chunk.layer,
                source_label: chunk.source_label.clone(),
                resource: id.to_owned(),
                canonical_source: canon_source,
                display_source: source.clone(),
            });
        }

        let shadowed = self
            .instructions
            .get(id)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        self.instructions.insert(
            id.to_owned(),
            ResolvedInstruction {
                id: id.to_owned(),
                source,
                targets,
                mode: rule.mode,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn apply_file(&mut self, chunk: &LayerChunk<'_>, rule: &FileRule) -> Result<(), ManifestError> {
        if rule.id.trim().is_empty() {
            return Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource: "<empty-file-id>".to_owned(),
                detail: "file rule id must not be empty".to_owned(),
            });
        }
        if let Some(pred) = &rule.when
            && !pred.matches(self.facts)
        {
            let taint = self.validate_skipped_file(chunk, rule)?;
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::File, &rule.id, chunk, taint, &reason);
            return Ok(());
        }

        let mut taint = self.check_rule_taint(chunk, rule.local_only)?;
        let (source, src_local) = self.expand_for_chunk(chunk, &rule.source)?;
        let (target, dst_local) = self.expand_for_chunk(chunk, &rule.target)?;
        taint = taint.join(taint_from_bool(src_local || dst_local));

        self.enforce_local_only_repo_barrier(chunk, taint, &rule.id, &target)?;
        self.enforce_repo_sandbox(chunk, &rule.id, &source)?;
        self.enforce_repo_sandbox(chunk, &rule.id, &target)?;

        let canon_source = canonicalize_lexical_path(&source);
        if taint == Taint::LocalOnly {
            self.local_only_sources.insert(canon_source);
        } else {
            self.tracked_sources.push(TrackedSourceRef {
                layer: chunk.layer,
                source_label: chunk.source_label.clone(),
                resource: format!("file:{}", rule.id),
                canonical_source: canon_source,
                display_source: source.clone(),
            });
        }

        let shadowed = self
            .files
            .get(&rule.id)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        self.files.insert(
            rule.id.clone(),
            ResolvedFile {
                id: rule.id.clone(),
                source,
                target,
                mode: rule.mode,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn resolve_agent_source(
        &mut self,
        chunk: &LayerChunk<'_>,
        id: &str,
        spec: &AgentSpec,
        taint: &mut Taint,
    ) -> Result<Option<String>, ManifestError> {
        let resource = format!("agent:{id}");
        match (&spec.source, &spec.instructions) {
            (Some(raw_src), None) => {
                if spec.harnesses.is_empty() {
                    return Err(ManifestError::InvalidRule {
                        label: chunk.source_label.clone(),
                        resource,
                        detail: "direct-source agent must specify at least one target harness"
                            .to_owned(),
                    });
                }
                let (expanded, src_local) = self.expand_for_chunk(chunk, raw_src)?;
                *taint = taint.join(taint_from_bool(src_local));
                self.enforce_repo_sandbox(chunk, &resource, &expanded)?;
                let canon_source = canonicalize_lexical_path(&expanded);
                if *taint == Taint::LocalOnly {
                    self.local_only_sources.insert(canon_source);
                } else {
                    self.tracked_sources.push(TrackedSourceRef {
                        layer: chunk.layer,
                        source_label: chunk.source_label.clone(),
                        resource,
                        canonical_source: canon_source,
                        display_source: expanded.clone(),
                    });
                }
                Ok(Some(expanded))
            }
            (None, Some(instructions)) => {
                let desc_ok = spec
                    .description
                    .as_deref()
                    .is_some_and(|d| !d.trim().is_empty());
                if !desc_ok || instructions.trim().is_empty() {
                    return Err(ManifestError::InvalidRule {
                        label: chunk.source_label.clone(),
                        resource,
                        detail: "portable agent requires non-empty description and instructions"
                            .to_owned(),
                    });
                }
                Ok(None)
            }
            (Some(_), Some(_)) => Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource,
                detail: "agent cannot specify both 'source' and portable 'instructions'".to_owned(),
            }),
            (None, None) => Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource,
                detail: "agent must specify either 'source' or portable 'instructions'".to_owned(),
            }),
        }
    }

    fn apply_agent(
        &mut self,
        chunk: &LayerChunk<'_>,
        id: &str,
        spec: &AgentSpec,
    ) -> Result<(), ManifestError> {
        if !is_valid_agent_id(id) {
            return Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource: id.to_owned(),
                detail: "agent id must contain only ASCII letters, digits, '-' or '_'".to_owned(),
            });
        }
        if let Some(pred) = &spec.when
            && !pred.matches(self.facts)
        {
            let taint = self.validate_skipped_agent(chunk, spec)?;
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::Agent, id, chunk, taint, &reason);
            return Ok(());
        }

        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        let resolved_source = self.resolve_agent_source(chunk, id, spec, &mut taint)?;

        if chunk.repo_sandboxed && self.vars.repo_root.is_none() {
            return Err(ManifestError::RepoSandboxViolation {
                label: chunk.source_label.clone(),
                resource: format!("agent:{id}"),
                detail: "L4 repo manifest requires an active ${REPO_ROOT} workspace sandbox"
                    .to_owned(),
            });
        }
        if chunk.layer.is_repo_scoped() && taint == Taint::LocalOnly {
            let repo_target = self.vars.repo_root.as_deref().map_or_else(
                || format!(".claude/agents/{id}.md"),
                |r| format!("{r}/.claude/agents/{id}.md"),
            );
            self.enforce_local_only_repo_barrier(
                chunk,
                taint,
                &format!("agent:{id}"),
                &repo_target,
            )?;
        }

        let shadowed = self
            .agents
            .get(id)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        self.agents.insert(
            id.to_owned(),
            ResolvedAgent {
                id: id.to_owned(),
                source: resolved_source,
                description: spec.description.clone(),
                instructions: spec.instructions.clone(),
                read_only: spec.read_only,
                disallowed_tools: spec.disallowed_tools.clone(),
                harnesses: spec.harnesses.clone(),
                models: spec.models.clone(),
                mode: spec.mode,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn resolve_skill_target(
        &self,
        chunk: &LayerChunk<'_>,
        spec: &SkillSourceSpec,
        taint: &mut Taint,
    ) -> Result<Option<String>, ManifestError> {
        if let Some(raw_target) = &spec.target {
            let (expanded, t_local) = self.expand_for_chunk(chunk, raw_target)?;
            *taint = taint.join(taint_from_bool(t_local));
            self.enforce_local_only_repo_barrier(chunk, *taint, &spec.id, &expanded)?;
            self.enforce_repo_sandbox(chunk, &spec.id, &expanded)?;
            return Ok(Some(expanded));
        }
        if chunk.layer.is_repo_scoped() && *taint == Taint::LocalOnly {
            let repo_default = self.vars.repo_root.as_deref().map_or_else(
                || format!(".agents/skills/{}", spec.id),
                |r| format!("{r}/.agents/skills/{}", spec.id),
            );
            self.enforce_local_only_repo_barrier(
                chunk,
                *taint,
                &format!("skill:{}", spec.id),
                &repo_default,
            )?;
        }
        Ok(None)
    }

    fn apply_skill(
        &mut self,
        chunk: &LayerChunk<'_>,
        spec: &SkillSourceSpec,
    ) -> Result<(), ManifestError> {
        if spec.id.trim().is_empty() {
            return Err(ManifestError::InvalidRule {
                label: chunk.source_label.clone(),
                resource: "<empty-skill-id>".to_owned(),
                detail: "skill source id must not be empty".to_owned(),
            });
        }
        if let Some(pred) = &spec.when
            && !pred.matches(self.facts)
        {
            let taint = self.validate_skipped_skill(chunk, spec)?;
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::Skill, &spec.id, chunk, taint, &reason);
            return Ok(());
        }

        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        let resolved_source = match &spec.source {
            SkillOrigin::Git {
                url,
                git_ref,
                subpath,
            } => {
                let (u, u_local) = self.expand_for_chunk(chunk, url)?;
                let (r, r_local) = self.expand_for_chunk(chunk, git_ref)?;
                let (s, s_local) = match subpath {
                    Some(raw_sub) => {
                        let (exp, local) = self.expand_for_chunk(chunk, raw_sub)?;
                        (Some(exp), local)
                    }
                    None => (None, false),
                };
                taint = taint.join(taint_from_bool(u_local || r_local || s_local));
                SkillOrigin::Git {
                    url: u,
                    git_ref: r,
                    subpath: s,
                }
            }
            SkillOrigin::Local { path } => {
                let (p, p_local) = self.expand_for_chunk(chunk, path)?;
                taint = taint.join(taint_from_bool(p_local));
                SkillOrigin::Local { path: p }
            }
        };

        let resolved_target = self.resolve_skill_target(chunk, spec, &mut taint)?;
        if let SkillOrigin::Local { path } = &resolved_source {
            self.enforce_repo_sandbox(chunk, &spec.id, path)?;
        }

        if let SkillOrigin::Local { path } = &resolved_source {
            let canon_path = canonicalize_lexical_path(path);
            if taint == Taint::LocalOnly {
                self.local_only_sources.insert(canon_path);
            } else {
                self.tracked_sources.push(TrackedSourceRef {
                    layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    resource: spec.id.clone(),
                    canonical_source: canon_path,
                    display_source: path.clone(),
                });
            }
        }

        let shadowed = self
            .skills
            .get(&spec.id)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        self.skills.insert(
            spec.id.clone(),
            ResolvedSkillSource {
                id: spec.id.clone(),
                source: resolved_source,
                include: spec.include.clone(),
                exclude: spec.exclude.clone(),
                rename: spec.rename.clone(),
                harnesses: spec.harnesses.clone(),
                target: resolved_target,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn apply_mcp(
        &mut self,
        chunk: &LayerChunk<'_>,
        name: &str,
        spec: &McpServerSpec,
    ) -> Result<(), ManifestError> {
        if let Some(pred) = &spec.when
            && !pred.matches(self.facts)
        {
            let taint = self.validate_skipped_mcp(chunk, spec)?;
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::Mcp, name, chunk, taint, &reason);
            return Ok(());
        }

        let mut taint = self.check_rule_taint(chunk, spec.local_only)?;
        let transport = match &spec.transport {
            McpSpecTransport::Stdio {
                command,
                args,
                env_refs,
            } => {
                let (cmd, cmd_local) = self.expand_for_chunk(chunk, command)?;
                taint = taint.join(taint_from_bool(cmd_local));
                let mut resolved_args = Vec::with_capacity(args.len());
                for arg in args {
                    let (a, a_local) = self.expand_for_chunk(chunk, arg)?;
                    taint = taint.join(taint_from_bool(a_local));
                    resolved_args.push(a);
                }
                McpSpecTransport::Stdio {
                    command: cmd,
                    args: resolved_args,
                    env_refs: env_refs.clone(),
                }
            }
            McpSpecTransport::Http {
                url,
                header_env_refs,
            } => {
                let (expanded_url, u_local) = self.expand_for_chunk(chunk, url)?;
                taint = taint.join(taint_from_bool(u_local));
                McpSpecTransport::Http {
                    url: expanded_url,
                    header_env_refs: header_env_refs.clone(),
                }
            }
        };

        let shadowed = self
            .mcp
            .get(name)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        self.mcp.insert(
            name.to_owned(),
            ResolvedMcpServer {
                name: name.to_owned(),
                transport,
                harnesses: spec.harnesses.clone(),
                exposure: spec.exposure,
                enabled: spec.enabled,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn apply_compat(
        &mut self,
        chunk: &LayerChunk<'_>,
        harness: HarnessId,
        flag: &str,
        spec: &CompatSpec,
    ) -> Result<(), ManifestError> {
        let (enabled, when, rule_local_only) = spec.as_rule();
        let taint = self.check_rule_taint(chunk, rule_local_only)?;
        if let Some(pred) = when
            && !pred.matches(self.facts)
        {
            let resource = format!("{}.{flag}", harness.as_str());
            let reason = format!("rule predicate not met: {}", pred.describe());
            self.push_skipped(ResourceKind::Compat, &resource, chunk, taint, &reason);
            return Ok(());
        }

        let harness_map = self.compat.entry(harness).or_default();
        let shadowed = harness_map
            .get(flag)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.summary(), prev));

        harness_map.insert(
            flag.to_owned(),
            ResolvedCompatFlag {
                harness,
                flag: flag.to_owned(),
                enabled,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn apply_hands_off(
        &mut self,
        chunk: &LayerChunk<'_>,
        raw_path: &str,
    ) -> Result<(), ManifestError> {
        let (expanded, used_local) = self.expand_for_chunk(chunk, raw_path)?;
        let taint = chunk.base_taint.join(taint_from_bool(used_local));
        let shadowed = self
            .hands_off
            .get(&expanded)
            .map_or_default(|prev| append_shadowed(&prev.provenance, prev.path.clone(), prev));

        self.hands_off.insert(
            expanded.clone(),
            ResolvedHandsOff {
                path: expanded,
                provenance: LayerProvenance {
                    winning_layer: chunk.layer,
                    source_label: chunk.source_label.clone(),
                    taint,
                    shadowed,
                },
            },
        );
        Ok(())
    }

    fn enforce_repo_sandbox(
        &self,
        chunk: &LayerChunk<'_>,
        resource: &str,
        candidate: &str,
    ) -> Result<(), ManifestError> {
        if !chunk.repo_sandboxed {
            return Ok(());
        }
        let Some(repo_root) = self.vars.repo_root.as_deref() else {
            return Err(ManifestError::RepoSandboxViolation {
                label: chunk.source_label.clone(),
                resource: resource.to_owned(),
                detail: "L4 repo manifest requires an active ${REPO_ROOT} workspace sandbox"
                    .to_owned(),
            });
        };
        if !path_is_confined_to_root(candidate, repo_root) {
            return Err(ManifestError::RepoSandboxViolation {
                label: chunk.source_label.clone(),
                resource: resource.to_owned(),
                detail: format!("path '{candidate}' escapes repository root '{repo_root}'"),
            });
        }
        Ok(())
    }

    fn enforce_local_only_repo_barrier(
        &self,
        chunk: &LayerChunk<'_>,
        taint: Taint,
        resource: &str,
        target_path: &str,
    ) -> Result<(), ManifestError> {
        if taint != Taint::LocalOnly {
            return Ok(());
        }
        let Some(repo_root) = self.vars.repo_root.as_deref() else {
            return Ok(());
        };
        if path_reaches_root(target_path, repo_root, true) {
            return Err(ManifestError::TaintViolation {
                layer: Some(chunk.layer),
                label: Some(chunk.source_label.clone()),
                detail: format!(
                    "local-only resource '{resource}' cannot project into repository root '{repo_root}' (target '{target_path}')"
                ),
            });
        }
        Ok(())
    }
}

const fn taint_from_bool(is_local: bool) -> Taint {
    if is_local {
        Taint::LocalOnly
    } else {
        Taint::Tracked
    }
}

fn append_shadowed<T: Serialize>(
    prev: &LayerProvenance,
    prev_summary: String,
    prev_item: &T,
) -> Vec<ShadowedEntry> {
    let mut out = prev.shadowed.clone();
    let mut value = to_json_value(prev_item);
    if let Some(map) = value.as_object_mut() {
        map.remove("provenance");
    }
    out.push(ShadowedEntry {
        layer: prev.winning_layer,
        source_label: prev.source_label.clone(),
        taint: prev.taint,
        summary: prev_summary,
        value,
    });
    out
}

const fn default_instruction_target(harness: HarnessId, layer: LayerKind) -> &'static str {
    if layer.is_repo_scoped() {
        match harness {
            HarnessId::Claude => "${REPO_ROOT}/CLAUDE.md",
            HarnessId::Codex
            | HarnessId::Antigravity
            | HarnessId::Pi
            | HarnessId::OpenCode
            | HarnessId::Grok
            | HarnessId::Amp
            | HarnessId::T3Code => "${REPO_ROOT}/AGENTS.md",
            HarnessId::Copilot => "${REPO_ROOT}/.github/copilot-instructions.md",
            HarnessId::Cursor => "${REPO_ROOT}/.cursor/rules/AGENTS.md",
        }
    } else {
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
}

#[derive(Debug, PartialEq, Eq)]
enum PathRoot {
    Unix,
    WindowsDrive(char),
    Relative,
}

fn split_lexical_path(raw: &str) -> Option<(PathRoot, Vec<String>)> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let slash = raw.replace('\\', "/");
    let mut chars = slash.chars();
    let (root, remainder) = if let Some(rest) = slash.strip_prefix('/') {
        (PathRoot::Unix, rest)
    } else if let (Some(drive), Some(':'), Some('/')) = (chars.next(), chars.next(), chars.next())
        && drive.is_ascii_alphabetic()
    {
        (
            PathRoot::WindowsDrive(drive.to_ascii_lowercase()),
            slash.get(3..).unwrap_or(""),
        )
    } else {
        (PathRoot::Relative, slash.as_str())
    };
    let segments = remainder
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(ToOwned::to_owned)
        .collect();
    Some((root, segments))
}

fn normalize_root_segments(root: &str) -> Option<(PathRoot, Vec<String>)> {
    let (kind, raw_segs) = split_lexical_path(root)?;
    if kind == PathRoot::Relative {
        return None;
    }
    let mut stack = Vec::new();
    for seg in raw_segs {
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    Some((kind, stack))
}

/// Strict workspace confinement check for `L4 Repo` paths: returns `true` iff `candidate`
/// stays within `repo_root` at every traversal step (rejecting any `..` escape above
/// `repo_root` even if later segments attempt to re-enter).
fn path_is_confined_to_root(candidate: &str, repo_root: &str) -> bool {
    let Some((root_kind, root_segs)) = normalize_root_segments(repo_root) else {
        return false;
    };
    let Some((cand_kind, cand_segs)) = split_lexical_path(candidate) else {
        return false;
    };

    if cand_kind == PathRoot::Relative {
        let mut depth = 0_usize;
        for seg in cand_segs {
            if seg == ".." {
                if depth == 0 {
                    return false;
                }
                depth = depth.saturating_sub(1);
            } else {
                depth = depth.saturating_add(1);
            }
        }
        return true;
    }

    if cand_kind != root_kind {
        return false;
    }

    // Walk segments: prefix before entering root must match root_segs directly with no `..`
    // escaping above root_segs once matched.
    if cand_segs.len() < root_segs.len() {
        return false;
    }
    let Some(prefix) = cand_segs.get(..root_segs.len()) else {
        return false;
    };
    if prefix != root_segs.as_slice() {
        return false;
    }
    let Some(tail) = cand_segs.get(root_segs.len()..) else {
        return false;
    };

    let mut depth = 0_usize;
    for seg in tail {
        if seg == ".." {
            if depth == 0 {
                return false;
            }
            depth = depth.saturating_sub(1);
        } else {
            depth = depth.saturating_add(1);
        }
    }
    true
}

/// Fail-closed reachability check for `LocalOnly` taint barrier: returns `true` if the
/// final lexically normalized destination of `candidate` lies inside `repo_root`.
fn path_reaches_root(candidate: &str, repo_root: &str, anchor_relative_to_root: bool) -> bool {
    let Some((root_kind, raw_root_segs)) = split_lexical_path(repo_root) else {
        return false;
    };
    let Some((cand_kind, cand_segs)) = split_lexical_path(candidate) else {
        return false;
    };

    let mut root_segs = Vec::new();
    for seg in raw_root_segs {
        if seg == ".." {
            root_segs.pop();
        } else {
            root_segs.push(seg);
        }
    }

    if root_kind == PathRoot::Relative {
        if cand_kind != PathRoot::Relative {
            return false;
        }
        let mut stack = if anchor_relative_to_root {
            root_segs.clone()
        } else {
            Vec::new()
        };
        let mut escaped = false;
        for seg in cand_segs {
            if seg == ".." {
                if stack.pop().is_none() {
                    escaped = true;
                }
            } else {
                stack.push(seg);
            }
        }
        return !escaped
            && stack.len() >= root_segs.len()
            && stack
                .get(..root_segs.len())
                .is_some_and(|prefix| prefix == root_segs.as_slice());
    }

    let mut stack = if cand_kind == PathRoot::Relative {
        if !anchor_relative_to_root {
            return false;
        }
        root_segs.clone()
    } else if cand_kind == root_kind {
        Vec::new()
    } else {
        return false;
    };

    for seg in cand_segs {
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }

    stack.len() >= root_segs.len()
        && stack
            .get(..root_segs.len())
            .is_some_and(|prefix| prefix == root_segs.as_slice())
}

fn is_valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn parse_resource_query(query: &str) -> (Option<ResourceKind>, &str) {
    if let Some(rest) = query.strip_prefix("instruction:") {
        (Some(ResourceKind::Instruction), rest)
    } else if let Some(rest) = query.strip_prefix("file:") {
        (Some(ResourceKind::File), rest)
    } else if let Some(rest) = query.strip_prefix("agent:") {
        (Some(ResourceKind::Agent), rest)
    } else if let Some(rest) = query.strip_prefix("skill:") {
        (Some(ResourceKind::Skill), rest)
    } else if let Some(rest) = query.strip_prefix("mcp:") {
        (Some(ResourceKind::Mcp), rest)
    } else if let Some(rest) = query.strip_prefix("compat:") {
        (Some(ResourceKind::Compat), rest)
    } else if let Some(rest) = query.strip_prefix("hands-off:") {
        (Some(ResourceKind::HandsOff), rest)
    } else {
        (None, query)
    }
}

fn to_json_value<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or(serde_json::Value::Null)
}

fn collect_skill_matches(profile: &ResolvedProfile, name: &str, out: &mut Vec<ExplainedResource>) {
    for spec in profile.skills.values() {
        let matches_id = spec.id == name;
        let matches_include = spec.include.iter().any(|s| s == name);
        let matches_rename = spec.rename.values().any(|s| s == name);
        if matches_id || matches_include || matches_rename {
            out.push(ExplainedResource {
                kind: ResourceKind::Skill,
                id: spec.id.clone(),
                winning_layer: spec.provenance.winning_layer,
                source_label: spec.provenance.source_label.clone(),
                taint: spec.provenance.taint,
                resolved_value: to_json_value(spec),
                summary: spec.summary(),
                shadowed: spec.provenance.shadowed.clone(),
            });
        }
    }
}

fn collect_compat_matches(profile: &ResolvedProfile, name: &str, out: &mut Vec<ExplainedResource>) {
    for (harness, flags) in &profile.compat {
        for (flag, entry) in flags {
            let qualified = format!("{}.{flag}", harness.as_str());
            if qualified == name || flag == name {
                out.push(ExplainedResource {
                    kind: ResourceKind::Compat,
                    id: qualified,
                    winning_layer: entry.provenance.winning_layer,
                    source_label: entry.provenance.source_label.clone(),
                    taint: entry.provenance.taint,
                    resolved_value: to_json_value(entry),
                    summary: entry.summary(),
                    shadowed: entry.provenance.shadowed.clone(),
                });
            }
        }
    }
}

/// Explain how a named resource resolved across layers, including shadowed entries and
/// rules skipped because their `when` predicate did not match.
#[must_use]
pub fn explain_layered_resource(profile: &ResolvedProfile, resource: &str) -> LayerExplainReport {
    let (kind_filter, needle) = parse_resource_query(resource);
    let mut matches = Vec::new();

    if kind_filter.is_none_or(|k| k == ResourceKind::Instruction)
        && let Some(inst) = profile.instructions.get(needle)
    {
        matches.push(ExplainedResource {
            kind: ResourceKind::Instruction,
            id: inst.id.clone(),
            winning_layer: inst.provenance.winning_layer,
            source_label: inst.provenance.source_label.clone(),
            taint: inst.provenance.taint,
            resolved_value: to_json_value(inst),
            summary: inst.summary(),
            shadowed: inst.provenance.shadowed.clone(),
        });
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::File)
        && let Some(file) = profile.files.get(needle)
    {
        matches.push(ExplainedResource {
            kind: ResourceKind::File,
            id: file.id.clone(),
            winning_layer: file.provenance.winning_layer,
            source_label: file.provenance.source_label.clone(),
            taint: file.provenance.taint,
            resolved_value: to_json_value(file),
            summary: file.summary(),
            shadowed: file.provenance.shadowed.clone(),
        });
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::Agent)
        && let Some(agent) = profile.agents.get(needle)
    {
        matches.push(ExplainedResource {
            kind: ResourceKind::Agent,
            id: agent.id.clone(),
            winning_layer: agent.provenance.winning_layer,
            source_label: agent.provenance.source_label.clone(),
            taint: agent.provenance.taint,
            resolved_value: to_json_value(agent),
            summary: agent.summary(),
            shadowed: agent.provenance.shadowed.clone(),
        });
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::Skill) {
        collect_skill_matches(profile, needle, &mut matches);
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::Mcp)
        && let Some(server) = profile.mcp.get(needle)
    {
        matches.push(ExplainedResource {
            kind: ResourceKind::Mcp,
            id: server.name.clone(),
            winning_layer: server.provenance.winning_layer,
            source_label: server.provenance.source_label.clone(),
            taint: server.provenance.taint,
            resolved_value: to_json_value(server),
            summary: server.summary(),
            shadowed: server.provenance.shadowed.clone(),
        });
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::Compat) {
        collect_compat_matches(profile, needle, &mut matches);
    }

    if kind_filter.is_none_or(|k| k == ResourceKind::HandsOff) {
        for entry in &profile.hands_off {
            if entry.path == needle {
                matches.push(ExplainedResource {
                    kind: ResourceKind::HandsOff,
                    id: entry.path.clone(),
                    winning_layer: entry.provenance.winning_layer,
                    source_label: entry.provenance.source_label.clone(),
                    taint: entry.provenance.taint,
                    resolved_value: to_json_value(entry),
                    summary: entry.path.clone(),
                    shadowed: entry.provenance.shadowed.clone(),
                });
            }
        }
    }

    let skipped_by_predicate = profile
        .skipped_by_predicate
        .iter()
        .filter(|entry| {
            kind_filter.is_none_or(|k| entry.kind == k)
                && (entry.resource == needle
                    || (entry.kind == ResourceKind::Compat
                        && entry
                            .resource
                            .split_once('.')
                            .is_some_and(|(_, flag)| flag == needle)))
        })
        .cloned()
        .collect();

    LayerExplainReport {
        resource: resource.to_owned(),
        found: !matches.is_empty(),
        matches,
        skipped_by_predicate,
    }
}

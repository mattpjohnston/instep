//! Pure projection planner and ownership ledger types.
//!
//! Computes deterministic [`ProjectionPlan`] operations strictly from a
//! [`ResolvedProfile`], an observed [`HostSnapshot`], an [`OwnershipLedger`],
//! and explicit [`PlanPaths`] with zero filesystem, environment, clock, or
//! network I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    HarnessId, HarnessSnapshot, HostSnapshot, McpExposure, McpSpecTransport, ProjectionMode,
    ResolvedAgent, ResolvedMcpServer, ResolvedProfile,
};

/// Schema identifier for projection plans.
pub const PLAN_SCHEMA_V1: &str = "instep.plan/v1";

/// Schema identifier for the local ownership ledger.
pub const LEDGER_SCHEMA_V1: &str = "instep.ledger/v1";

/// Schema identifier for write-ahead transaction journals.
pub const TX_SCHEMA_V1: &str = "instep.tx/v1";

/// Client-owned skill subdirectories that Instep must never overwrite or prune.
const RESERVED_SKILL_DIRS: &[&str] = &["synced", ".system", ".trash", ".staging"];

/// Kind of filesystem path tracked by the local ownership ledger.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum OwnedKind {
    Symlink,
    SeedOnce,
    CodexSidecar,
    ManagedFile,
}

/// Ownership record for a single managed filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OwnedPath {
    pub kind: OwnedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Repository root owning this path when projected by a repo-scoped layer (`L4`/`L5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
}

/// Local ownership ledger recording only the leaf paths and config keys Instep created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OwnershipLedger {
    pub schema: String,
    #[serde(default)]
    pub managed_paths: BTreeMap<String, OwnedPath>,
    #[serde(default)]
    pub managed_keys: BTreeMap<String, BTreeSet<String>>,
    /// SHA-256 digests of Instep-written managed key payloads (`file -> key -> sha256`)
    /// so external hand-edits to owned MCP entries are detected and never journaled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_key_digests: BTreeMap<String, BTreeMap<String, String>>,
    /// Repository root owning a repo-scoped managed key (`file -> key -> repo_root`)
    /// so applying in one repository never prunes another repository's entries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_key_scopes: BTreeMap<String, BTreeMap<String, String>>,
}

impl OwnershipLedger {
    /// Create an empty `instep.ledger/v1` ownership ledger.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema: LEDGER_SCHEMA_V1.to_owned(),
            managed_paths: BTreeMap::new(),
            managed_keys: BTreeMap::new(),
            managed_key_digests: BTreeMap::new(),
            managed_key_scopes: BTreeMap::new(),
        }
    }
}

/// Explicit host root paths supplied by the caller so planning remains strictly pure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlanPaths {
    pub home: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi_agent_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copilot_home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opencode_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amp_config: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skill_dir_aliases: BTreeMap<String, String>,
}

impl PlanPaths {
    /// Construct standard harness paths rooted at `home`.
    #[must_use]
    pub fn with_home(home: impl Into<String>) -> Self {
        Self {
            home: normalize_plan_path(&home.into()),
            repo_root: None,
            codex_home: None,
            pi_agent_dir: None,
            copilot_home: None,
            opencode_config: None,
            amp_config: None,
            skill_dir_aliases: BTreeMap::new(),
        }
    }

    /// Resolved shared `~/.agents/skills` directory after applying directory aliases.
    #[must_use]
    pub fn shared_skills_root(&self) -> String {
        self.resolve_skills_dir(&join_plan_path(&self.home, ".agents/skills"))
    }

    /// Resolved Claude skills directory (defaults to `${HOME}/.claude/skills`).
    #[must_use]
    pub fn claude_skills_root(&self) -> String {
        self.resolve_skills_dir(&join_plan_path(&self.home, ".claude/skills"))
    }

    /// Resolved Antigravity skills directory (defaults to `${HOME}/.gemini/config/skills`).
    #[must_use]
    pub fn antigravity_skills_root(&self) -> String {
        self.resolve_skills_dir(&join_plan_path(&self.home, ".gemini/config/skills"))
    }

    /// Resolved repository `.agents/skills` directory after applying directory aliases.
    #[must_use]
    pub fn repo_shared_skills_root(&self, repo_root: &str) -> String {
        self.resolve_skills_dir(&join_plan_path(repo_root, ".agents/skills"))
    }

    /// Resolved repository `.claude/skills` directory after applying directory aliases.
    #[must_use]
    pub fn repo_claude_skills_root(&self, repo_root: &str) -> String {
        self.resolve_skills_dir(&join_plan_path(repo_root, ".claude/skills"))
    }

    /// Resolved Codex home directory (`$CODEX_HOME` or `${HOME}/.codex`).
    #[must_use]
    pub fn codex_root(&self) -> String {
        self.codex_home
            .as_deref()
            .map_or_else(|| join_plan_path(&self.home, ".codex"), normalize_plan_path)
    }

    /// Resolved Pi agent directory (`$PI_CODING_AGENT_DIR` or `${HOME}/.pi/agent`).
    #[must_use]
    pub fn pi_root(&self) -> String {
        self.pi_agent_dir.as_deref().map_or_else(
            || join_plan_path(&self.home, ".pi/agent"),
            normalize_plan_path,
        )
    }

    /// Resolved Copilot home directory (`$COPILOT_HOME` or `${HOME}/.copilot`).
    #[must_use]
    pub fn copilot_root(&self) -> String {
        self.copilot_home.as_deref().map_or_else(
            || join_plan_path(&self.home, ".copilot"),
            normalize_plan_path,
        )
    }

    /// Resolve a skills directory alias (e.g. symlinked `~/.claude/skills`, repo `.claude/skills`,
    /// or custom `target` directories pointing to the same physical directory) to one canonical
    /// representative path so duplicate or self-referential ops are never emitted.
    #[must_use]
    pub fn resolve_skills_dir(&self, raw_dir: &str) -> String {
        let norm = normalize_plan_path(raw_dir);
        self.skill_dir_aliases
            .get(&norm)
            .map_or(norm, |alias| normalize_plan_path(alias))
    }

    /// Resolved `OpenCode` config path (existing `opencode.json` or default `opencode.jsonc`).
    #[must_use]
    pub fn opencode_config_path(&self) -> String {
        self.opencode_config.as_deref().map_or_else(
            || join_plan_path(&self.home, ".config/opencode/opencode.jsonc"),
            normalize_plan_path,
        )
    }

    /// Resolved Amp CLI config path (existing `settings.jsonc` or default `settings.json`).
    #[must_use]
    pub fn amp_config_path(&self) -> String {
        self.amp_config.as_deref().map_or_else(
            || join_plan_path(&self.home, ".config/amp/settings.json"),
            normalize_plan_path,
        )
    }

    /// Target MCP configuration file path for a harness.
    #[must_use]
    pub fn mcp_config_path(&self, harness: HarnessId) -> String {
        match harness {
            HarnessId::Claude => join_plan_path(&self.home, ".claude.json"),
            HarnessId::Codex => join_plan_path(&self.codex_root(), "config.toml"),
            HarnessId::Grok => join_plan_path(&self.home, ".grok/config.toml"),
            HarnessId::OpenCode => self.opencode_config_path(),
            HarnessId::Copilot => join_plan_path(&self.copilot_root(), "mcp-config.json"),
            HarnessId::Antigravity => join_plan_path(&self.home, ".gemini/config/mcp_config.json"),
            HarnessId::Pi => join_plan_path(&self.pi_root(), "mcp.json"),
            HarnessId::Cursor => join_plan_path(&self.home, ".cursor/mcp.json"),
            HarnessId::Amp => self.amp_config_path(),
            HarnessId::T3Code => join_plan_path(&self.home, ".t3/userdata/settings.json"),
        }
    }

    /// Target TOML configuration file for compatibility flags, if supported by the harness.
    #[must_use]
    pub fn compat_config_path(&self, harness: HarnessId) -> Option<String> {
        match harness {
            HarnessId::Grok => Some(join_plan_path(&self.home, ".grok/config.toml")),
            HarnessId::Codex => Some(join_plan_path(&self.codex_root(), "config.toml")),
            _ => None,
        }
    }

    /// Target native agent definition file path for a harness, if supported.
    #[must_use]
    pub fn agent_file_path(
        &self,
        harness: HarnessId,
        id: &str,
        repo_scoped: bool,
    ) -> Option<String> {
        if repo_scoped {
            let root = self.repo_root.as_deref()?;
            return match harness {
                HarnessId::Claude => Some(join_plan_path(root, &format!(".claude/agents/{id}.md"))),
                HarnessId::Codex => Some(join_plan_path(root, &format!(".codex/agents/{id}.toml"))),
                HarnessId::OpenCode => {
                    Some(join_plan_path(root, &format!(".opencode/agents/{id}.md")))
                }
                _ => None,
            };
        }
        match harness {
            HarnessId::Claude => Some(join_plan_path(
                &self.home,
                &format!(".claude/agents/{id}.md"),
            )),
            HarnessId::Codex => Some(join_plan_path(
                &self.codex_root(),
                &format!("agents/{id}.toml"),
            )),
            HarnessId::OpenCode => Some(join_plan_path(
                &self.home,
                &format!(".config/opencode/agents/{id}.md"),
            )),
            _ => None,
        }
    }

    /// Map a normalized config file path back to its owning harness.
    #[must_use]
    pub fn harness_for_config_file(&self, file: &str) -> Option<HarnessId> {
        let norm = normalize_plan_path(file);
        for harness in HarnessId::ALL {
            if self.mcp_config_path(harness) == norm {
                return Some(harness);
            }
        }
        let opencode_json = join_plan_path(&self.home, ".config/opencode/opencode.json");
        let opencode_jsonc = join_plan_path(&self.home, ".config/opencode/opencode.jsonc");
        if norm == opencode_json || norm == opencode_jsonc {
            return Some(HarnessId::OpenCode);
        }
        let amp_json = join_plan_path(&self.home, ".config/amp/settings.json");
        let amp_jsonc = join_plan_path(&self.home, ".config/amp/settings.jsonc");
        if norm == amp_json || norm == amp_jsonc {
            return Some(HarnessId::Amp);
        }
        None
    }
}

/// Structural JSONC container path for harness MCP server maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum JsoncMcpLayout {
    /// Standard top-level `mcpServers.<name>` (Copilot).
    #[default]
    McpServers,
    /// `OpenCode` v2 `mcp.servers.<name>` with `type: "local" | "remote"` and `{env:VAR}`.
    OpenCodeV2,
    /// Amp CLI top-level `"amp.mcpServers".<name>` with standard MCP shape.
    AmpMcpServers,
}

impl JsoncMcpLayout {
    /// Decode backward-compatible `(v2_servers_wrapper, amp_mcp_key)` flags into a typed layout,
    /// returning `None` if both flags are set simultaneously.
    #[must_use]
    pub const fn from_flags(v2_servers_wrapper: bool, amp_mcp_key: bool) -> Option<Self> {
        match (v2_servers_wrapper, amp_mcp_key) {
            (false, false) => Some(Self::McpServers),
            (true, false) => Some(Self::OpenCodeV2),
            (false, true) => Some(Self::AmpMcpServers),
            (true, true) => None,
        }
    }

    /// Encode this layout into backward-compatible `(v2_servers_wrapper, amp_mcp_key)` flags.
    #[must_use]
    pub const fn to_flags(self) -> (bool, bool) {
        match self {
            Self::McpServers => (false, false),
            Self::OpenCodeV2 => (true, false),
            Self::AmpMcpServers => (false, true),
        }
    }
}

/// One resolved skill tree ready to be materialized into `~/.agents/skills/<name>` and projected
/// to client-specific skill directories and Codex manual sidecars in a single atomic plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MaterializedSkill {
    pub name: String,
    pub source_path: String,
    pub manual_only: bool,
    #[serde(default)]
    pub has_codex_manual_policy: bool,
    /// When `true`, `source_path` resides in an immutable content-addressed store whose tree
    /// digest must never be mutated in place by writing a Codex sidecar into it.
    #[serde(default)]
    pub immutable_source: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harnesses: Vec<HarnessId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
}

/// Atomic planned filesystem or structural configuration operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum PlanOp {
    EnsureSymlink {
        dst: String,
        src: String,
        harness: Option<HarnessId>,
        reason: String,
    },
    SeedOnceFile {
        dst: String,
        src: String,
        harness: Option<HarnessId>,
        reason: String,
    },
    WriteManagedFile {
        dst: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        content: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        content_sha256: String,
        harness: Option<HarnessId>,
        reason: String,
    },
    WriteCodexManualSidecar {
        skill_name: String,
        dst: String,
        reason: String,
    },
    TomlSetMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
        spec: McpSpecTransport,
        enabled: bool,
    },
    TomlRemoveMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
    },
    TomlSetCompat {
        file: String,
        harness: HarnessId,
        flag: String,
        enabled: bool,
    },
    JsoncSetMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
        spec: McpSpecTransport,
        enabled: bool,
        #[serde(default)]
        v2_servers_wrapper: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        amp_mcp_key: bool,
    },
    JsoncRemoveMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
        #[serde(default)]
        v2_servers_wrapper: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        amp_mcp_key: bool,
    },
    JsonKeySliceSetMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
        spec: McpSpecTransport,
        exposure: Option<McpExposure>,
        enabled: bool,
        use_server_url: bool,
        require_cas: bool,
    },
    JsonKeySliceRemoveMcp {
        file: String,
        harness: HarnessId,
        server_name: String,
        require_cas: bool,
    },
    RemoveManagedPath {
        dst: String,
        reason: String,
    },
}

impl PlanOp {
    /// Primary filesystem target path affected by this operation.
    #[must_use]
    pub fn target_path(&self) -> &str {
        match self {
            Self::EnsureSymlink { dst, .. }
            | Self::SeedOnceFile { dst, .. }
            | Self::WriteManagedFile { dst, .. }
            | Self::WriteCodexManualSidecar { dst, .. }
            | Self::RemoveManagedPath { dst, .. } => dst,
            Self::TomlSetMcp { file, .. }
            | Self::TomlRemoveMcp { file, .. }
            | Self::TomlSetCompat { file, .. }
            | Self::JsoncSetMcp { file, .. }
            | Self::JsoncRemoveMcp { file, .. }
            | Self::JsonKeySliceSetMcp { file, .. }
            | Self::JsonKeySliceRemoveMcp { file, .. } => file,
        }
    }

    fn sort_key(&self) -> (u8, usize, &str, &str) {
        match self {
            Self::EnsureSymlink { dst, src, .. } => (0, 0, dst, src),
            Self::SeedOnceFile { dst, src, .. } => (1, 0, dst, src),
            Self::WriteManagedFile { dst, reason, .. } => (2, 0, dst, reason),
            Self::WriteCodexManualSidecar {
                dst, skill_name, ..
            } => (3, 0, dst, skill_name),
            Self::TomlSetMcp {
                file, server_name, ..
            } => (4, 0, file, server_name),
            Self::TomlSetCompat { file, flag, .. } => (5, 0, file, flag),
            Self::JsoncSetMcp {
                file, server_name, ..
            } => (6, 0, file, server_name),
            Self::JsonKeySliceSetMcp {
                file, server_name, ..
            } => (7, 0, file, server_name),
            Self::TomlRemoveMcp {
                file, server_name, ..
            } => (8, 0, file, server_name),
            Self::JsoncRemoveMcp {
                file, server_name, ..
            } => (9, 0, file, server_name),
            Self::JsonKeySliceRemoveMcp {
                file, server_name, ..
            } => (10, 0, file, server_name),
            Self::RemoveManagedPath { dst, reason } => {
                // Prune deepest paths first (e.g. `<skill>/agents/openai.yaml` before its parent
                // `<skill>` symlink); rollback runs in reverse so parents are restored first.
                let depth_desc = usize::MAX.saturating_sub(dst.matches('/').count());
                (11, depth_desc, dst, reason)
            }
        }
    }
}

/// Target intentionally skipped by planning policy (`hands_off`, reserved dirs, unsupported flags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlanSkip {
    pub dst: String,
    pub reason: String,
}

/// Deterministic projection plan produced by [`build_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectionPlan {
    pub schema: String,
    pub ops: Vec<PlanOp>,
    pub skips: Vec<PlanSkip>,
    /// Repository root ownership scopes for repo-layer (`L4`/`L5`) targets (`dst` or `file#key` -> `repo_root`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repo_scopes: BTreeMap<String, String>,
}

impl ProjectionPlan {
    /// Returns `true` when no operations need to be executed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Canonical ownership-ledger key for a managed MCP server entry inside a config file.
#[must_use]
pub fn mcp_ledger_key(server_name: &str) -> String {
    format!("mcp:{server_name}")
}

/// Canonical ownership-ledger key for a managed compatibility flag inside a config file.
#[must_use]
pub fn compat_ledger_key(flag: &str) -> String {
    format!("compat:{flag}")
}

/// Lexically normalize a POSIX plan path (converting `\`, collapsing `//`, stripping trailing `/`).
#[must_use]
pub fn normalize_plan_path(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let is_abs = slash.starts_with('/');
    let mut parts = Vec::new();
    for seg in slash.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.last().is_some_and(|p| *p != "..") {
                parts.pop();
            } else if !is_abs {
                parts.push(seg);
            }
        } else {
            parts.push(seg);
        }
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

/// Returns `true` if `path` lies inside a client-owned reserved skill directory
/// (`synced`, `.system`, `.trash`, `.staging`).
#[must_use]
pub fn is_reserved_skill_path(path: &str) -> bool {
    let norm = normalize_plan_path(path);
    let mut prev_was_skills = false;
    for seg in norm.split('/') {
        if prev_was_skills && RESERVED_SKILL_DIRS.contains(&seg) {
            return true;
        }
        prev_was_skills = seg == "skills";
    }
    false
}

/// Returns `true` if `path` is an absolute POSIX or Windows-drive path.
#[must_use]
pub fn is_absolute_plan_path(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'/' | b'\\'))
}

fn relative_path_stays_confined(raw: &str) -> bool {
    let slash = raw.replace('\\', "/");
    let mut depth = 0_usize;
    for seg in slash.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if depth == 0 {
                return false;
            }
            depth = depth.saturating_sub(1);
        } else {
            depth = depth.saturating_add(1);
        }
    }
    depth > 0
}

fn anchor_plan_path(raw: &str, repo_root: Option<&str>, allow_repo_anchor: bool) -> Option<String> {
    let norm = normalize_plan_path(raw);
    if is_absolute_plan_path(&norm) {
        return Some(norm);
    }
    if !allow_repo_anchor || !relative_path_stays_confined(raw) {
        return None;
    }
    let root = repo_root.map(normalize_plan_path)?;
    if !is_absolute_plan_path(&root) {
        return None;
    }
    Some(join_plan_path(&root, &norm))
}

fn join_plan_path(base: &str, rel: &str) -> String {
    let base_norm = normalize_plan_path(base);
    let rel_clean = rel.trim_start_matches('/');
    if base_norm == "/" {
        format!("/{rel_clean}")
    } else if base_norm.is_empty() {
        normalize_plan_path(rel_clean)
    } else {
        normalize_plan_path(&format!("{base_norm}/{rel_clean}"))
    }
}

fn resolve_parent_via_aliases(path: &str, paths: &PlanPaths) -> String {
    let norm = normalize_plan_path(path);
    let Some((parent, leaf)) = norm.rsplit_once('/') else {
        return norm;
    };
    if parent.is_empty() || leaf.is_empty() {
        return norm;
    }
    let resolved_parent = paths.resolve_skills_dir(parent);
    if resolved_parent == parent {
        norm
    } else {
        join_plan_path(&resolved_parent, leaf)
    }
}

fn expand_home_placeholder(raw: &str, home: &str) -> String {
    if raw == "${HOME}" {
        normalize_plan_path(home)
    } else if let Some(rest) = raw.strip_prefix("${HOME}/") {
        join_plan_path(home, rest)
    } else {
        normalize_plan_path(raw)
    }
}

fn match_hands_off<'a>(dst: &str, hands_off: &'a [String]) -> Option<&'a str> {
    let norm = normalize_plan_path(dst);
    for entry in hands_off {
        if norm == *entry
            || norm
                .strip_prefix(entry.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Some(entry.as_str());
        }
    }
    None
}

fn map_compat_flag(harness: HarnessId, raw_flag: &str) -> String {
    if harness == HarnessId::Grok {
        match raw_flag {
            "cursor_rules" => return "compat.cursor.rules".to_owned(),
            "claude_rules" => return "compat.claude.rules".to_owned(),
            _ => {}
        }
    }
    if raw_flag.starts_with("compat.") {
        raw_flag.to_owned()
    } else {
        format!("compat.{raw_flag}")
    }
}

fn yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_yaml_keyword = matches!(
        lower.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off" | ".inf" | "-.inf" | ".nan"
    );
    let looks_numeric = trimmed.parse::<f64>().is_ok();
    let needs_quotes = trimmed.is_empty()
        || trimmed != raw
        || is_yaml_keyword
        || looks_numeric
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains(':')
        || raw.contains('#')
        || raw.contains('"')
        || raw.contains('\'')
        || raw.starts_with([
            '-', '?', '*', '&', '!', '|', '>', '%', '@', '`', '[', '{', ']', '}', ',',
        ]);
    if needs_quotes {
        serde_json::to_string(raw).unwrap_or_else(|_| format!("\"{}\"", raw.replace('"', "\\\"")))
    } else {
        raw.to_owned()
    }
}

fn toml_string_literal(raw: &str) -> String {
    toml_edit::Value::from(raw).to_string()
}

fn render_claude_agent(
    agent: &ResolvedAgent,
    description: &str,
    instructions: &str,
    override_cfg: Option<&crate::AgentModelOverride>,
) -> String {
    let mut out = String::from("---\n");
    let _ = writeln!(out, "name: {}", yaml_scalar(&agent.id));
    let _ = writeln!(out, "description: {}", yaml_scalar(description));
    if let Some(model) = override_cfg.and_then(|m| m.model.as_deref()) {
        let _ = writeln!(out, "model: {}", yaml_scalar(model));
    }
    if let Some(effort) = override_cfg.and_then(|m| m.effort.as_deref()) {
        let _ = writeln!(out, "effort: {}", yaml_scalar(effort));
    }
    let mut disallowed: Vec<String> = Vec::new();
    if agent.read_only {
        for tool in ["Edit", "Write", "NotebookEdit"] {
            disallowed.push(tool.to_owned());
        }
    }
    for tool in &agent.disallowed_tools {
        if !disallowed.iter().any(|existing| existing == tool) {
            disallowed.push(tool.clone());
        }
    }
    if !disallowed.is_empty() {
        let _ = writeln!(
            out,
            "disallowedTools: {}",
            yaml_scalar(&disallowed.join(", "))
        );
    }
    out.push_str("---\n\n");
    out.push_str(instructions);
    out.push('\n');
    out
}

fn render_codex_agent(
    agent: &ResolvedAgent,
    description: &str,
    instructions: &str,
    override_cfg: Option<&crate::AgentModelOverride>,
) -> Result<String, String> {
    if !agent.disallowed_tools.is_empty() {
        return Err(format!(
            "Codex does not support per-tool disallowed_tools restrictions ([{}])",
            agent.disallowed_tools.join(", ")
        ));
    }
    let mut out = String::new();
    let _ = writeln!(out, "name = {}", toml_string_literal(&agent.id));
    let _ = writeln!(out, "description = {}", toml_string_literal(description));
    if let Some(model) = override_cfg.and_then(|m| m.model.as_deref()) {
        let _ = writeln!(out, "model = {}", toml_string_literal(model));
    }
    if let Some(effort) = override_cfg.and_then(|m| m.effort.as_deref()) {
        let _ = writeln!(
            out,
            "model_reasoning_effort = {}",
            toml_string_literal(effort)
        );
    }
    let sandbox = override_cfg
        .and_then(|m| m.sandbox_mode.as_deref())
        .or(agent.read_only.then_some("read-only"));
    if let Some(mode) = sandbox {
        let _ = writeln!(out, "sandbox_mode = {}", toml_string_literal(mode));
    }
    let _ = writeln!(
        out,
        "developer_instructions = {}",
        toml_string_literal(instructions)
    );
    Ok(out)
}

fn render_opencode_agent(
    agent: &ResolvedAgent,
    description: &str,
    instructions: &str,
    override_cfg: Option<&crate::AgentModelOverride>,
) -> String {
    let mut out = String::from("---\n");
    let _ = writeln!(out, "description: {}", yaml_scalar(description));
    out.push_str("mode: subagent\n");
    if let Some(model) = override_cfg.and_then(|m| m.model.as_deref()) {
        let _ = writeln!(out, "model: {}", yaml_scalar(model));
    }
    let mut disabled_tools: Vec<String> = Vec::new();
    if agent.read_only {
        disabled_tools.push("write".to_owned());
        disabled_tools.push("edit".to_owned());
    }
    for tool in &agent.disallowed_tools {
        let lower = tool.trim().to_ascii_lowercase();
        if !lower.is_empty() && !disabled_tools.iter().any(|existing| existing == &lower) {
            disabled_tools.push(lower);
        }
    }
    if !disabled_tools.is_empty() {
        out.push_str("tools:\n");
        for tool in disabled_tools {
            let _ = writeln!(out, "  {}: false", yaml_scalar(&tool));
        }
    }
    out.push_str("---\n\n");
    out.push_str(instructions);
    out.push('\n');
    out
}

fn render_portable_agent(harness: HarnessId, agent: &ResolvedAgent) -> Result<String, String> {
    let Some(description) = agent.description.as_deref().map(str::trim) else {
        return Err("portable agent is missing description".to_owned());
    };
    let Some(instructions) = agent.instructions.as_deref().map(str::trim) else {
        return Err("portable agent is missing instructions".to_owned());
    };
    let override_cfg = agent.models.get(&harness);

    match harness {
        HarnessId::Claude => Ok(render_claude_agent(
            agent,
            description,
            instructions,
            override_cfg,
        )),
        HarnessId::Codex => render_codex_agent(agent, description, instructions, override_cfg),
        HarnessId::OpenCode => Ok(render_opencode_agent(
            agent,
            description,
            instructions,
            override_cfg,
        )),
        _ => Err(format!(
            "portable agent rendering not supported for {}",
            harness.display_name()
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SkillMutability {
    Mutable,
    ImmutableStore,
}

struct EffectiveSkill {
    name: String,
    source_path: String,
    shared_path: String,
    manual_only: bool,
    has_codex_manual_policy: bool,
    mutability: SkillMutability,
    harnesses: Vec<HarnessId>,
    repo_root: Option<String>,
}

fn find_harness(snapshot: &HostSnapshot, id: HarnessId) -> Option<&HarnessSnapshot> {
    snapshot.harnesses.iter().find(|h| h.harness == id)
}

fn build_set_mcp_op(harness: HarnessId, file: String, server: &ResolvedMcpServer) -> PlanOp {
    match harness {
        HarnessId::Claude => PlanOp::JsonKeySliceSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            exposure: server.exposure,
            enabled: server.enabled,
            use_server_url: false,
            require_cas: true,
        },
        HarnessId::Codex | HarnessId::Grok => PlanOp::TomlSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            enabled: server.enabled,
        },
        HarnessId::OpenCode => PlanOp::JsoncSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            enabled: server.enabled,
            v2_servers_wrapper: true,
            amp_mcp_key: false,
        },
        HarnessId::Copilot => PlanOp::JsoncSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            enabled: server.enabled,
            v2_servers_wrapper: false,
            amp_mcp_key: false,
        },
        HarnessId::Amp => PlanOp::JsoncSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            enabled: server.enabled,
            v2_servers_wrapper: false,
            amp_mcp_key: true,
        },
        HarnessId::Antigravity => PlanOp::JsonKeySliceSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            exposure: server.exposure,
            enabled: server.enabled,
            use_server_url: true,
            require_cas: false,
        },
        HarnessId::Pi | HarnessId::Cursor | HarnessId::T3Code => PlanOp::JsonKeySliceSetMcp {
            file,
            harness,
            server_name: server.name.clone(),
            spec: server.transport.clone(),
            exposure: server.exposure,
            enabled: server.enabled,
            use_server_url: false,
            require_cas: false,
        },
    }
}

struct PlanBuilder<'a> {
    paths: &'a PlanPaths,
    hands_off: Vec<String>,
    desired_paths: BTreeSet<String>,
    desired_keys: BTreeMap<String, BTreeSet<String>>,
    repo_scopes: BTreeMap<String, String>,
    path_ops: BTreeMap<String, PlanOp>,
    ops: Vec<PlanOp>,
    skips: Vec<PlanSkip>,
}

impl<'a> PlanBuilder<'a> {
    fn new(profile: &ResolvedProfile, paths: &'a PlanPaths) -> Self {
        let hands_off = profile
            .hands_off
            .iter()
            .map(|h| {
                anchor_plan_path(
                    &h.path,
                    paths.repo_root.as_deref(),
                    h.provenance.winning_layer.is_repo_scoped(),
                )
                .unwrap_or_else(|| normalize_plan_path(&h.path))
            })
            .collect();
        Self {
            paths,
            hands_off,
            desired_paths: BTreeSet::new(),
            desired_keys: BTreeMap::new(),
            repo_scopes: BTreeMap::new(),
            path_ops: BTreeMap::new(),
            ops: Vec::new(),
            skips: Vec::new(),
        }
    }

    fn check_path_allowed(&mut self, dst: &str) -> bool {
        if let Some(ho) = match_hands_off(dst, &self.hands_off) {
            self.skips.push(PlanSkip {
                dst: dst.to_owned(),
                reason: format!("excluded by hands_off ({ho})"),
            });
            return false;
        }
        if is_reserved_skill_path(dst) {
            self.skips.push(PlanSkip {
                dst: dst.to_owned(),
                reason: "inside client-owned reserved skill directory".to_owned(),
            });
            return false;
        }
        true
    }

    fn project_instructions(&mut self, profile: &ResolvedProfile) {
        for (id, inst) in &profile.instructions {
            let is_repo_scoped = inst.provenance.winning_layer.is_repo_scoped();
            let Some(src) = anchor_plan_path(
                &inst.source,
                self.paths.repo_root.as_deref(),
                is_repo_scoped,
            ) else {
                for raw_target in inst.targets.values() {
                    self.skips.push(PlanSkip {
                        dst: normalize_plan_path(raw_target),
                        reason: format!(
                            "instruction '{id}' source '{}' cannot be anchored to an absolute path",
                            inst.source
                        ),
                    });
                }
                continue;
            };
            for (harness, raw_target) in &inst.targets {
                let Some(dst) =
                    anchor_plan_path(raw_target, self.paths.repo_root.as_deref(), is_repo_scoped)
                else {
                    self.skips.push(PlanSkip {
                        dst: normalize_plan_path(raw_target),
                        reason: format!(
                            "instruction '{id}' target '{raw_target}' cannot be anchored to an absolute path"
                        ),
                    });
                    continue;
                };
                if !self.check_path_allowed(&dst) {
                    continue;
                }
                self.desired_paths.insert(dst.clone());
                if is_repo_scoped && let Some(root) = self.paths.repo_root.as_deref() {
                    self.repo_scopes
                        .insert(dst.clone(), normalize_plan_path(root));
                }
                let op = match inst.mode {
                    ProjectionMode::Symlink => PlanOp::EnsureSymlink {
                        dst: dst.clone(),
                        src: src.clone(),
                        harness: Some(*harness),
                        reason: format!("instruction '{id}' for {}", harness.as_str()),
                    },
                    ProjectionMode::SeedOnce => PlanOp::SeedOnceFile {
                        dst: dst.clone(),
                        src: src.clone(),
                        harness: Some(*harness),
                        reason: format!("seed-once instruction '{id}' for {}", harness.as_str()),
                    },
                };
                self.path_ops.insert(dst, op);
            }
        }
    }

    fn project_files(&mut self, profile: &ResolvedProfile) {
        let mut files: Vec<_> = profile.files.values().collect();
        files.sort_by(|a, b| {
            (a.provenance.winning_layer, a.id.as_str())
                .cmp(&(b.provenance.winning_layer, b.id.as_str()))
        });
        for file in files {
            let is_repo_scoped = file.provenance.winning_layer.is_repo_scoped();
            let Some(src) = anchor_plan_path(
                &file.source,
                self.paths.repo_root.as_deref(),
                is_repo_scoped,
            ) else {
                self.skips.push(PlanSkip {
                    dst: normalize_plan_path(&file.target),
                    reason: format!(
                        "file '{}' source '{}' cannot be anchored to an absolute path",
                        file.id, file.source
                    ),
                });
                continue;
            };
            let Some(dst) = anchor_plan_path(
                &file.target,
                self.paths.repo_root.as_deref(),
                is_repo_scoped,
            ) else {
                self.skips.push(PlanSkip {
                    dst: normalize_plan_path(&file.target),
                    reason: format!(
                        "file '{}' target '{}' cannot be anchored to an absolute path",
                        file.id, file.target
                    ),
                });
                continue;
            };
            if !self.check_path_allowed(&dst) {
                continue;
            }
            self.desired_paths.insert(dst.clone());
            if is_repo_scoped && let Some(root) = self.paths.repo_root.as_deref() {
                self.repo_scopes
                    .insert(dst.clone(), normalize_plan_path(root));
            }
            let op = match file.mode {
                ProjectionMode::Symlink => PlanOp::EnsureSymlink {
                    dst: dst.clone(),
                    src,
                    harness: None,
                    reason: format!("file '{}' symlink projection", file.id),
                },
                ProjectionMode::SeedOnce => PlanOp::SeedOnceFile {
                    dst: dst.clone(),
                    src,
                    harness: None,
                    reason: format!("file '{}' seed-once projection", file.id),
                },
            };
            self.path_ops.insert(dst, op);
        }
    }

    fn project_agents(&mut self, profile: &ResolvedProfile, snapshot: &HostSnapshot) {
        const PORTABLE_AGENT_HARNESSES: [HarnessId; 3] =
            [HarnessId::Claude, HarnessId::Codex, HarnessId::OpenCode];

        for agent in profile.agents.values() {
            let is_repo_scoped = agent.provenance.winning_layer.is_repo_scoped();
            let targets: BTreeSet<HarnessId> = if agent.harnesses.is_empty() {
                PORTABLE_AGENT_HARNESSES
                    .into_iter()
                    .filter(|h| find_harness(snapshot, *h).is_some_and(|hs| hs.detected))
                    .collect()
            } else {
                agent.harnesses.iter().copied().collect()
            };

            for harness in targets {
                let Some(dst) = self
                    .paths
                    .agent_file_path(harness, &agent.id, is_repo_scoped)
                else {
                    self.skips.push(PlanSkip {
                        dst: format!("{}:agent:{}", harness.as_str(), agent.id),
                        reason: format!(
                            "subagent projection not supported for {}",
                            harness.display_name()
                        ),
                    });
                    continue;
                };
                if !self.check_path_allowed(&dst) {
                    continue;
                }
                let op = if let Some(raw_src) = &agent.source {
                    let Some(src) =
                        anchor_plan_path(raw_src, self.paths.repo_root.as_deref(), is_repo_scoped)
                    else {
                        self.skips.push(PlanSkip {
                            dst,
                            reason: format!(
                                "agent '{}' source '{raw_src}' cannot be anchored to an absolute path",
                                agent.id
                            ),
                        });
                        continue;
                    };
                    match agent.mode {
                        ProjectionMode::Symlink => PlanOp::EnsureSymlink {
                            dst: dst.clone(),
                            src,
                            harness: Some(harness),
                            reason: format!("agent '{}' for {}", agent.id, harness.as_str()),
                        },
                        ProjectionMode::SeedOnce => PlanOp::SeedOnceFile {
                            dst: dst.clone(),
                            src,
                            harness: Some(harness),
                            reason: format!(
                                "seed-once agent '{}' for {}",
                                agent.id,
                                harness.as_str()
                            ),
                        },
                    }
                } else {
                    let content = match render_portable_agent(harness, agent) {
                        Ok(rendered) => rendered,
                        Err(reason) => {
                            self.skips.push(PlanSkip { dst, reason });
                            continue;
                        }
                    };
                    PlanOp::WriteManagedFile {
                        dst: dst.clone(),
                        content,
                        content_sha256: String::new(),
                        harness: Some(harness),
                        reason: format!("portable agent '{}' for {}", agent.id, harness.as_str()),
                    }
                };
                self.desired_paths.insert(dst.clone());
                if is_repo_scoped && let Some(root) = self.paths.repo_root.as_deref() {
                    self.repo_scopes
                        .insert(dst.clone(), normalize_plan_path(root));
                }
                self.path_ops.insert(dst, op);
            }
        }
    }

    fn collect_effective_skills(
        &mut self,
        snapshot: &HostSnapshot,
        ledger: &OwnershipLedger,
        materialized_skills: &[MaterializedSkill],
    ) -> BTreeMap<(Option<String>, String), EffectiveSkill> {
        let mut effective = BTreeMap::new();
        for skill in materialized_skills {
            if let Some(entry) = self.materialize_one_skill(skill) {
                let key = (entry.repo_root.clone(), entry.name.clone());
                effective.insert(key, entry);
            }
        }
        for skill in &snapshot.shared_skills {
            let key = (None, skill.name.clone());
            if RESERVED_SKILL_DIRS.contains(&skill.name.as_str())
                || skill.name.starts_with('.')
                || effective.contains_key(&key)
            {
                continue;
            }
            let expanded = expand_home_placeholder(&skill.canonical_path, &self.paths.home);
            let Some(raw_shared_path) =
                anchor_plan_path(&expanded, self.paths.repo_root.as_deref(), true)
            else {
                self.skips.push(PlanSkip {
                    dst: expanded,
                    reason: format!(
                        "skill '{}' source '{}' cannot be anchored to an absolute path",
                        skill.name, skill.canonical_path
                    ),
                });
                continue;
            };
            let shared_path = resolve_parent_via_aliases(&raw_shared_path, self.paths);
            // A shared skill link previously owned by Instep that is no longer declared in
            // `materialized_skills` is being removed; do not treat it as a surviving unmanaged
            // skill or keep its mirrors/sidecar desired.
            if ledger
                .managed_paths
                .contains_key(&normalize_plan_path(&raw_shared_path))
                || ledger
                    .managed_paths
                    .contains_key(&normalize_plan_path(&shared_path))
            {
                continue;
            }
            effective.insert(
                key,
                EffectiveSkill {
                    name: skill.name.clone(),
                    source_path: shared_path.clone(),
                    shared_path,
                    manual_only: skill.manual_only,
                    has_codex_manual_policy: skill.has_codex_manual_policy,
                    mutability: SkillMutability::Mutable,
                    harnesses: Vec::new(),
                    repo_root: None,
                },
            );
        }
        effective
    }

    fn materialize_one_skill(&mut self, skill: &MaterializedSkill) -> Option<EffectiveSkill> {
        if RESERVED_SKILL_DIRS.contains(&skill.name.as_str()) || skill.name.starts_with('.') {
            return None;
        }
        let is_repo_scoped = skill.repo_root.is_some();
        let repo_anchor = skill
            .repo_root
            .as_deref()
            .or(self.paths.repo_root.as_deref());
        let Some(src) = anchor_plan_path(&skill.source_path, repo_anchor, is_repo_scoped) else {
            self.skips.push(PlanSkip {
                dst: skill.source_path.clone(),
                reason: format!(
                    "skill '{}' source '{}' cannot be anchored to an absolute path",
                    skill.name, skill.source_path
                ),
            });
            return None;
        };
        let raw_target_dir = if let Some(target_dir) = &skill.target {
            target_dir.clone()
        } else if let Some(repo) = skill.repo_root.as_deref() {
            join_plan_path(repo, ".agents/skills")
        } else {
            join_plan_path(&self.paths.home, ".agents/skills")
        };
        let Some(anchored_dir) = anchor_plan_path(&raw_target_dir, repo_anchor, is_repo_scoped)
        else {
            self.skips.push(PlanSkip {
                dst: join_plan_path(&raw_target_dir, &skill.name),
                reason: format!(
                    "skill '{}' destination cannot be anchored to an absolute path",
                    skill.name
                ),
            });
            return None;
        };
        let resolved_dir = self.paths.resolve_skills_dir(&anchored_dir);
        let shared_dst = join_plan_path(&resolved_dir, &skill.name);
        if !self.check_path_allowed(&shared_dst) {
            return None;
        }
        let resolved_src = resolve_parent_via_aliases(&src, self.paths);
        if shared_dst != src && shared_dst != resolved_src {
            self.desired_paths.insert(shared_dst.clone());
            if let Some(repo) = &skill.repo_root {
                self.repo_scopes
                    .insert(shared_dst.clone(), normalize_plan_path(repo));
            }
            self.path_ops.insert(
                shared_dst.clone(),
                PlanOp::EnsureSymlink {
                    dst: shared_dst.clone(),
                    src: src.clone(),
                    harness: None,
                    reason: format!("materialize skill '{}' into shared skills", skill.name),
                },
            );
        }
        Some(EffectiveSkill {
            name: skill.name.clone(),
            source_path: src,
            shared_path: shared_dst,
            manual_only: skill.manual_only,
            has_codex_manual_policy: skill.has_codex_manual_policy,
            mutability: if skill.immutable_source {
                SkillMutability::ImmutableStore
            } else {
                SkillMutability::Mutable
            },
            harnesses: skill.harnesses.clone(),
            repo_root: skill.repo_root.clone(),
        })
    }

    fn project_shared_skills(
        &mut self,
        snapshot: &HostSnapshot,
        ledger: &OwnershipLedger,
        effective_skills: &BTreeMap<(Option<String>, String), EffectiveSkill>,
    ) {
        let global_targets = [
            (HarnessId::Claude, self.paths.claude_skills_root()),
            (HarnessId::Antigravity, self.paths.antigravity_skills_root()),
        ];

        for skill in effective_skills.values() {
            if let Some(repo) = skill.repo_root.as_deref() {
                if !skill.harnesses.is_empty() && !skill.harnesses.contains(&HarnessId::Claude) {
                    continue;
                }
                if find_harness(snapshot, HarnessId::Claude).is_none_or(|hs| !hs.detected) {
                    continue;
                }
                let dst = join_plan_path(&self.paths.repo_claude_skills_root(repo), &skill.name);
                if dst == skill.shared_path {
                    continue;
                }
                if !is_absolute_plan_path(&dst) || !self.check_path_allowed(&dst) {
                    continue;
                }
                self.desired_paths.insert(dst.clone());
                self.repo_scopes
                    .insert(dst.clone(), normalize_plan_path(repo));
                self.path_ops.insert(
                    dst.clone(),
                    PlanOp::EnsureSymlink {
                        dst,
                        src: skill.shared_path.clone(),
                        harness: Some(HarnessId::Claude),
                        reason: format!("project repo skill '{}' for claude", skill.name),
                    },
                );
                continue;
            }

            for (harness, skills_dir) in &global_targets {
                if !skill.harnesses.is_empty() && !skill.harnesses.contains(harness) {
                    continue;
                }
                let Some(hs) = find_harness(snapshot, *harness) else {
                    continue;
                };
                if !hs.detected {
                    continue;
                }
                let dst = join_plan_path(skills_dir, &skill.name);
                if dst == skill.shared_path {
                    continue;
                }
                if !is_absolute_plan_path(&dst) {
                    self.skips.push(PlanSkip {
                        dst,
                        reason: "skill target path is not absolute".to_owned(),
                    });
                    continue;
                }
                if !self.check_path_allowed(&dst) {
                    continue;
                }
                self.desired_paths.insert(dst.clone());
                let already_managed = ledger
                    .managed_paths
                    .contains_key(&normalize_plan_path(&dst));
                let broken = hs.broken_skill_links.iter().any(|b| b == &skill.name);
                if already_managed || !hs.dedicated_skills.contains(&skill.name) || broken {
                    self.path_ops.insert(
                        dst.clone(),
                        PlanOp::EnsureSymlink {
                            dst,
                            src: skill.shared_path.clone(),
                            harness: Some(*harness),
                            reason: format!(
                                "project shared skill '{}' for {}",
                                skill.name,
                                harness.as_str()
                            ),
                        },
                    );
                }
            }
        }
    }

    fn project_codex_sidecars(
        &mut self,
        snapshot: &HostSnapshot,
        effective_skills: &BTreeMap<(Option<String>, String), EffectiveSkill>,
    ) {
        let codex_detected = find_harness(snapshot, HarnessId::Codex).is_some_and(|hs| hs.detected);
        if !codex_detected {
            return;
        }
        let shared_global_prefix = self.paths.shared_skills_root();
        for skill in effective_skills.values() {
            if !skill.manual_only {
                continue;
            }
            let in_codex_shared_dir = skill.shared_path
                == join_plan_path(&shared_global_prefix, &skill.name)
                || skill.repo_root.as_deref().is_some_and(|repo| {
                    skill.shared_path
                        == join_plan_path(&self.paths.repo_shared_skills_root(repo), &skill.name)
                });
            if !in_codex_shared_dir
                && !skill.harnesses.is_empty()
                && !skill.harnesses.contains(&HarnessId::Codex)
            {
                continue;
            }
            let dst = join_plan_path(&skill.source_path, "agents/openai.yaml");
            if !self.check_path_allowed(&dst) {
                continue;
            }
            if skill.mutability == SkillMutability::ImmutableStore && !skill.has_codex_manual_policy
            {
                self.skips.push(PlanSkip {
                    dst,
                    reason: format!(
                        "manual skill '{}' comes from an immutable content-addressed store; sidecar requires overlay",
                        skill.name
                    ),
                });
                continue;
            }
            self.desired_paths.insert(dst.clone());
            if let Some(repo) = &skill.repo_root {
                self.repo_scopes
                    .insert(dst.clone(), normalize_plan_path(repo));
            }
            if !skill.has_codex_manual_policy {
                self.path_ops.insert(
                    dst.clone(),
                    PlanOp::WriteCodexManualSidecar {
                        skill_name: skill.name.clone(),
                        dst,
                        reason: format!(
                            "manual skill '{}' requires Codex agents/openai.yaml policy",
                            skill.name
                        ),
                    },
                );
            }
        }
    }

    fn project_mcp(&mut self, profile: &ResolvedProfile, snapshot: &HostSnapshot) {
        let detected_harnesses: Vec<HarnessId> = snapshot
            .harnesses
            .iter()
            .filter(|h| h.detected)
            .map(|h| h.harness)
            .collect();

        for server in profile.mcp.values() {
            let auto_targets = server.harnesses.is_empty();
            let candidate_targets: BTreeSet<HarnessId> = if auto_targets {
                detected_harnesses.iter().copied().collect()
            } else {
                server.harnesses.iter().copied().collect()
            };

            let mut active_targets = Vec::with_capacity(candidate_targets.len());
            for harness in candidate_targets {
                let file = self.paths.mcp_config_path(harness);
                if let Some(ho) = match_hands_off(&file, &self.hands_off) {
                    self.skips.push(PlanSkip {
                        dst: file,
                        reason: format!(
                            "MCP server '{}' excluded by hands_off ({ho})",
                            server.name
                        ),
                    });
                    continue;
                }
                active_targets.push((harness, file));
            }

            // Avoid duplicating MCP ownership across T3 Code and its underlying providers when
            // harnesses are auto-selected, only after excluding hands_off targets so a server is
            // never dropped when all underlying providers are hands_off.
            let has_other_active_provider =
                active_targets.iter().any(|(h, _)| *h != HarnessId::T3Code);
            if auto_targets && has_other_active_provider {
                active_targets.retain(|(h, file)| {
                    if *h == HarnessId::T3Code {
                        self.skips.push(PlanSkip {
                            dst: format!("{file}#{}", mcp_ledger_key(&server.name)),
                            reason: format!(
                                "skipped duplicate MCP '{}' for T3 Code because an underlying provider already owns it; list 't3-code' in harnesses to project explicitly",
                                server.name
                            ),
                        });
                        false
                    } else {
                        true
                    }
                });
            }

            for (harness, file) in active_targets {
                let ledger_key = mcp_ledger_key(&server.name);
                self.desired_keys
                    .entry(file.clone())
                    .or_default()
                    .insert(ledger_key.clone());
                if server.provenance.winning_layer.is_repo_scoped()
                    && let Some(root) = self.paths.repo_root.as_deref()
                {
                    self.repo_scopes
                        .insert(format!("{file}#{ledger_key}"), normalize_plan_path(root));
                }

                self.ops.push(build_set_mcp_op(harness, file, server));
            }
        }
    }

    fn project_compat(&mut self, profile: &ResolvedProfile) {
        for (harness, flags) in &profile.compat {
            for (raw_flag, entry) in flags {
                let Some(file) = self.paths.compat_config_path(*harness) else {
                    self.skips.push(PlanSkip {
                        dst: format!("{}.{raw_flag}", harness.as_str()),
                        reason: format!("compat flag projection not supported for {harness}"),
                    });
                    continue;
                };
                if let Some(ho) = match_hands_off(&file, &self.hands_off) {
                    self.skips.push(PlanSkip {
                        dst: file,
                        reason: format!("compat flag '{raw_flag}' excluded by hands_off ({ho})"),
                    });
                    continue;
                }
                let flag = map_compat_flag(*harness, raw_flag);
                let ledger_key = compat_ledger_key(&flag);
                self.desired_keys
                    .entry(file.clone())
                    .or_default()
                    .insert(ledger_key.clone());
                if entry.provenance.winning_layer.is_repo_scoped()
                    && let Some(root) = self.paths.repo_root.as_deref()
                {
                    self.repo_scopes
                        .insert(format!("{file}#{ledger_key}"), normalize_plan_path(root));
                }
                self.ops.push(PlanOp::TomlSetCompat {
                    file,
                    harness: *harness,
                    flag,
                    enabled: entry.enabled,
                });
            }
        }
    }

    fn prune_unowned_removed(&mut self, ledger: &OwnershipLedger) {
        let active_repo = self.paths.repo_root.as_deref().map(normalize_plan_path);
        self.prune_unowned_paths(ledger, active_repo.as_deref());
        self.prune_unowned_keys(ledger, active_repo.as_deref());
    }

    fn prune_unowned_paths(&mut self, ledger: &OwnershipLedger, active_repo: Option<&str>) {
        // Group candidate prunes by alias-resolved path so merging two previously separate
        // skills directories (e.g. `.agents/skills` and `.claude/skills`) emits a single
        // physical removal while the WAL drops all aliased ledger keys in one transaction.
        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (raw_dst, owned) in &ledger.managed_paths {
            if let Some(owner_repo) = owned.repo_root.as_deref().map(normalize_plan_path)
                && active_repo != Some(owner_repo.as_str())
            {
                continue;
            }
            let dst = normalize_plan_path(raw_dst);
            if !is_absolute_plan_path(&dst) {
                self.skips.push(PlanSkip {
                    dst,
                    reason: "relative ledger path cannot be pruned safely".to_owned(),
                });
                continue;
            }
            let resolved_dst = resolve_parent_via_aliases(&dst, self.paths);
            if self.desired_paths.contains(&dst) || self.desired_paths.contains(&resolved_dst) {
                continue;
            }
            if !self.check_path_allowed(&dst) {
                continue;
            }
            grouped.entry(resolved_dst).or_default().push(dst);
        }
        for (resolved_dst, mut candidates) in grouped {
            candidates.sort();
            let chosen = if candidates.iter().any(|c| c == &resolved_dst) {
                resolved_dst
            } else if let Some(first) = candidates.into_iter().next() {
                first
            } else {
                continue;
            };
            self.ops.push(PlanOp::RemoveManagedPath {
                dst: chosen,
                reason: "managed path is no longer declared by profile or shared skills".to_owned(),
            });
        }
    }

    fn prune_unowned_keys(&mut self, ledger: &OwnershipLedger, active_repo: Option<&str>) {
        for (raw_file, keys) in &ledger.managed_keys {
            let file = normalize_plan_path(raw_file);
            if !is_absolute_plan_path(&file) {
                self.skips.push(PlanSkip {
                    dst: file,
                    reason: "relative ledger config file cannot be pruned safely".to_owned(),
                });
                continue;
            }
            let harness = self.paths.harness_for_config_file(&file);
            for key in keys {
                if let Some(owner_repo) = ledger
                    .managed_key_scopes
                    .get(&file)
                    .and_then(|scopes| scopes.get(key))
                    .map(|r| normalize_plan_path(r))
                    && active_repo != Some(owner_repo.as_str())
                {
                    continue;
                }
                if self
                    .desired_keys
                    .get(&file)
                    .is_some_and(|desired| desired.contains(key))
                {
                    continue;
                }
                let Some(server_name) = key.strip_prefix("mcp:") else {
                    continue;
                };
                if let Some(ho) = match_hands_off(&file, &self.hands_off) {
                    self.skips.push(PlanSkip {
                        dst: format!("{file}#{key}"),
                        reason: format!("prune skipped due to hands_off ({ho})"),
                    });
                    continue;
                }
                let Some(harness) = harness else {
                    self.skips.push(PlanSkip {
                        dst: format!("{file}#{key}"),
                        reason: "unrecognized config file in ownership ledger".to_owned(),
                    });
                    continue;
                };
                let op = match harness {
                    HarnessId::Claude => PlanOp::JsonKeySliceRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                        require_cas: true,
                    },
                    HarnessId::Codex | HarnessId::Grok => PlanOp::TomlRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                    },
                    HarnessId::OpenCode => PlanOp::JsoncRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                        v2_servers_wrapper: true,
                        amp_mcp_key: false,
                    },
                    HarnessId::Copilot => PlanOp::JsoncRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                        v2_servers_wrapper: false,
                        amp_mcp_key: false,
                    },
                    HarnessId::Amp => PlanOp::JsoncRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                        v2_servers_wrapper: false,
                        amp_mcp_key: true,
                    },
                    HarnessId::Antigravity
                    | HarnessId::Pi
                    | HarnessId::Cursor
                    | HarnessId::T3Code => PlanOp::JsonKeySliceRemoveMcp {
                        file: file.clone(),
                        harness,
                        server_name: server_name.to_owned(),
                        require_cas: false,
                    },
                };
                self.ops.push(op);
            }
        }
    }

    fn finish(mut self) -> ProjectionPlan {
        self.ops.extend(self.path_ops.into_values());
        self.ops.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        self.skips
            .sort_by(|a, b| (&a.dst, &a.reason).cmp(&(&b.dst, &b.reason)));
        self.skips.dedup();
        ProjectionPlan {
            schema: PLAN_SCHEMA_V1.to_owned(),
            ops: self.ops,
            skips: self.skips,
            repo_scopes: self.repo_scopes,
        }
    }
}

/// Purely compute the deterministic projection plan required to reconcile `profile` and
/// `snapshot` against `ledger` using explicit host paths `paths`.
#[must_use]
pub fn build_plan(
    profile: &ResolvedProfile,
    snapshot: &HostSnapshot,
    ledger: &OwnershipLedger,
    paths: &PlanPaths,
) -> ProjectionPlan {
    build_plan_with_skills(profile, snapshot, ledger, paths, &[])
}

/// Purely compute the deterministic projection plan including explicit [`MaterializedSkill`]
/// entries resolved from `[[skills]]` declarations in `profile`.
#[must_use]
pub fn build_plan_with_skills(
    profile: &ResolvedProfile,
    snapshot: &HostSnapshot,
    ledger: &OwnershipLedger,
    paths: &PlanPaths,
    materialized_skills: &[MaterializedSkill],
) -> ProjectionPlan {
    let mut builder = PlanBuilder::new(profile, paths);
    builder.project_instructions(profile);
    builder.project_files(profile);
    builder.project_agents(profile, snapshot);
    let effective_skills = builder.collect_effective_skills(snapshot, ledger, materialized_skills);
    builder.project_shared_skills(snapshot, ledger, &effective_skills);
    builder.project_codex_sidecars(snapshot, &effective_skills);
    builder.project_mcp(profile, snapshot);
    builder.project_compat(profile);
    builder.prune_unowned_removed(ledger);
    builder.finish()
}

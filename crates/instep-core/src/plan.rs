//! Pure projection planner and ownership ledger types.
//!
//! Computes deterministic [`ProjectionPlan`] operations strictly from a
//! [`ResolvedProfile`], an observed [`HostSnapshot`], an [`OwnershipLedger`],
//! and explicit [`PlanPaths`] with zero filesystem, environment, clock, or
//! network I/O.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    HarnessId, HarnessSnapshot, HostSnapshot, McpExposure, McpSpecTransport, ProjectionMode,
    ResolvedMcpServer, ResolvedProfile,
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
        }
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

    fn sort_key(&self) -> (u8, &str, &str) {
        match self {
            Self::EnsureSymlink { dst, src, .. } => (0, dst, src),
            Self::SeedOnceFile { dst, src, .. } => (1, dst, src),
            Self::WriteCodexManualSidecar {
                dst, skill_name, ..
            } => (2, dst, skill_name),
            Self::TomlSetMcp {
                file, server_name, ..
            } => (3, file, server_name),
            Self::TomlSetCompat { file, flag, .. } => (4, file, flag),
            Self::JsoncSetMcp {
                file, server_name, ..
            } => (5, file, server_name),
            Self::JsonKeySliceSetMcp {
                file, server_name, ..
            } => (6, file, server_name),
            Self::TomlRemoveMcp {
                file, server_name, ..
            } => (7, file, server_name),
            Self::JsoncRemoveMcp {
                file, server_name, ..
            } => (8, file, server_name),
            Self::JsonKeySliceRemoveMcp {
                file, server_name, ..
            } => (9, file, server_name),
            Self::RemoveManagedPath { dst, reason } => (10, dst, reason),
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

    fn project_shared_skills(&mut self, snapshot: &HostSnapshot) {
        let targets = [
            (
                HarnessId::Claude,
                join_plan_path(&self.paths.home, ".claude/skills"),
            ),
            (
                HarnessId::Antigravity,
                join_plan_path(&self.paths.home, ".gemini/config/skills"),
            ),
        ];

        for (harness, skills_dir) in targets {
            let Some(hs) = find_harness(snapshot, harness) else {
                continue;
            };
            if !hs.detected {
                continue;
            }
            for skill in &snapshot.shared_skills {
                if RESERVED_SKILL_DIRS.contains(&skill.name.as_str()) || skill.name.starts_with('.')
                {
                    continue;
                }
                let dst = join_plan_path(&skills_dir, &skill.name);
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
                let broken = hs.broken_skill_links.iter().any(|b| b == &skill.name);
                if !hs.dedicated_skills.contains(&skill.name) || broken {
                    let expanded = expand_home_placeholder(&skill.canonical_path, &self.paths.home);
                    let Some(src) =
                        anchor_plan_path(&expanded, self.paths.repo_root.as_deref(), true)
                    else {
                        self.skips.push(PlanSkip {
                            dst,
                            reason: format!(
                                "skill '{}' source '{}' cannot be anchored to an absolute path",
                                skill.name, skill.canonical_path
                            ),
                        });
                        continue;
                    };
                    self.path_ops.insert(
                        dst.clone(),
                        PlanOp::EnsureSymlink {
                            dst,
                            src,
                            harness: Some(harness),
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

    fn project_codex_sidecars(&mut self, snapshot: &HostSnapshot) {
        let codex_detected = find_harness(snapshot, HarnessId::Codex).is_some_and(|hs| hs.detected);
        if !codex_detected {
            return;
        }
        for skill in &snapshot.shared_skills {
            if !skill.manual_only {
                continue;
            }
            let expanded = expand_home_placeholder(&skill.canonical_path, &self.paths.home);
            let Some(skill_dir) =
                anchor_plan_path(&expanded, self.paths.repo_root.as_deref(), true)
            else {
                self.skips.push(PlanSkip {
                    dst: expanded,
                    reason: format!(
                        "manual skill '{}' path cannot be anchored to an absolute path",
                        skill.name
                    ),
                });
                continue;
            };
            let dst = join_plan_path(&skill_dir, "agents/openai.yaml");
            if !self.check_path_allowed(&dst) {
                continue;
            }
            self.desired_paths.insert(dst.clone());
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
            if self.desired_paths.contains(&dst) {
                continue;
            }
            if !self.check_path_allowed(&dst) {
                continue;
            }
            self.ops.push(PlanOp::RemoveManagedPath {
                dst,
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
    let mut builder = PlanBuilder::new(profile, paths);
    builder.project_instructions(profile);
    builder.project_shared_skills(snapshot);
    builder.project_codex_sidecars(snapshot);
    builder.project_mcp(profile, snapshot);
    builder.project_compat(profile);
    builder.prune_unowned_removed(ledger);
    builder.finish()
}

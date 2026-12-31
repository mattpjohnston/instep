#![forbid(unsafe_code)]

pub mod manifest;
pub mod mcp_safety;
pub mod plan;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

pub use manifest::{
    AgentModelOverride, AgentSpec, CompatRule, CompatSpec, ExplainedResource, FileRule, HostFacts,
    InstructionRule, InterpolationVars, LayerExplainReport, LayerKind, LayerProvenance,
    LoadedLayer, MANIFEST_SCHEMA_V1, ManifestError, ManifestFile, ManifestInput, McpServerSpec,
    McpSpecTransport, OverlayBlock, Predicate, PredicateLeaf, ProjectionMode, ResolvedAgent,
    ResolvedCompatFlag, ResolvedFile, ResolvedHandsOff, ResolvedInstruction, ResolvedMcpServer,
    ResolvedProfile, ResolvedSkillSource, ResourceKind, ShadowedEntry, SkillOrigin,
    SkillSourceSpec, SkippedEntry, Taint, collect_referenced_bins, expand_tokens,
    explain_layered_resource, parse_manifest_toml, resolve_layers,
};
pub use mcp_safety::{
    extract_dollar_env_ref, extract_opencode_env_ref, is_valid_env_var_name,
    looks_like_inline_secret_value, normalize_env_ref_name, stdio_args_contain_secret_like_value,
    url_has_embedded_credentials,
};
pub use plan::{
    JsoncMcpLayout, LEDGER_SCHEMA_V1, MaterializedSkill, OwnedKind, OwnedPath, OwnershipLedger,
    PLAN_SCHEMA_V1, PlanOp, PlanPaths, PlanSkip, ProjectionPlan, TX_SCHEMA_V1, build_plan,
    build_plan_with_skills, compat_ledger_key, is_absolute_plan_path, is_reserved_skill_path,
    mcp_ledger_key, normalize_plan_path,
};

/// Schema identifier for portable host receipts.
pub const RECEIPT_SCHEMA_V1: &str = "instep.receipt/v1";

/// Schema identifier for scan reports.
pub const SCAN_SCHEMA_V1: &str = "instep.scan/v1";

/// Skill body line ceiling flagged as an activation-weight outlier.
pub const SKILL_BODY_LINE_CEILING: u64 = 500;

/// Hosted skill count ceiling enforced by Amp CLI (`amp clone user-skills`).
pub const AMP_HOSTED_SKILL_CEILING: u64 = 200;

/// Supported coding-agent harnesses.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessId {
    Claude,
    Codex,
    Antigravity,
    Pi,
    #[serde(rename = "opencode")]
    OpenCode,
    Copilot,
    Grok,
    Cursor,
    Amp,
    T3Code,
}

impl HarnessId {
    /// All supported harnesses in canonical display order.
    pub const ALL: [Self; 10] = [
        Self::Claude,
        Self::Codex,
        Self::Antigravity,
        Self::Pi,
        Self::OpenCode,
        Self::Copilot,
        Self::Grok,
        Self::Cursor,
        Self::Amp,
        Self::T3Code,
    ];

    /// Stable machine-readable slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Pi => "pi",
            Self::OpenCode => "opencode",
            Self::Copilot => "copilot",
            Self::Grok => "grok",
            Self::Cursor => "cursor",
            Self::Amp => "amp",
            Self::T3Code => "t3-code",
        }
    }

    /// Human-readable harness label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
            Self::Pi => "Pi",
            Self::OpenCode => "OpenCode",
            Self::Copilot => "Copilot CLI",
            Self::Grok => "Grok Build",
            Self::Cursor => "Cursor",
            Self::Amp => "Amp CLI",
            Self::T3Code => "T3 Code",
        }
    }

    /// Whether this harness reads `~/.agents/skills` directly without requiring per-skill links.
    #[must_use]
    pub const fn reads_shared_skills_natively(self) -> bool {
        matches!(
            self,
            Self::Codex
                | Self::Pi
                | Self::OpenCode
                | Self::Copilot
                | Self::Grok
                | Self::Antigravity
                | Self::Amp
                | Self::T3Code
        )
    }

    /// Whether this harness requires dedicated per-skill links to discover shared skills.
    #[must_use]
    pub const fn requires_dedicated_skill_links(self) -> bool {
        matches!(self, Self::Claude)
    }

    /// Whether this harness also maintains a dedicated global skill mirror directory.
    #[must_use]
    pub const fn has_dedicated_skill_mirror(self) -> bool {
        matches!(self, Self::Antigravity)
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Error returned when parsing an unknown harness slug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseHarnessError(pub String);

impl fmt::Display for ParseHarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown harness '{}'; expected one of: claude, codex, antigravity (agy), pi, opencode, copilot, grok, cursor, amp, t3-code (t3)",
            self.0
        )
    }
}

impl std::error::Error for ParseHarnessError {}

impl FromStr for HarnessId {
    type Err = ParseHarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "pi" => Ok(Self::Pi),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            "copilot" => Ok(Self::Copilot),
            "grok" => Ok(Self::Grok),
            "cursor" => Ok(Self::Cursor),
            "amp" | "amp-cli" => Ok(Self::Amp),
            "t3" | "t3-code" | "t3code" => Ok(Self::T3Code),
            other => Err(ParseHarnessError(other.to_owned())),
        }
    }
}

/// How strongly a fact about a harness was established.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceGrade {
    Reported,
    OnDisk,
    Missing,
    Unverified,
}

impl fmt::Display for EvidenceGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Reported => "reported",
            Self::OnDisk => "on-disk",
            Self::Missing => "missing",
            Self::Unverified => "unverified",
        };
        f.pad(label)
    }
}

/// Provenance of a byte or token figure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    Measured,
    Estimated,
    Unverified,
}

/// Explicit reason why a surface could not be verified.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    ProbeNotRun,
    AppManaged,
    AuthRequired,
    CloudManaged,
    MissingBinary,
    ParseError,
    ReadError,
    ProtectedTarget,
}

/// Recorded coverage gap so missing evidence is never folded into zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnverifiedGap {
    pub harness: Option<HarnessId>,
    pub surface: String,
    pub reason: GapReason,
    pub detail: String,
}

/// Finding severity level.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::High => "HIGH",
            Self::Medium => "MED",
            Self::Low => "LOW",
        };
        f.pad(label)
    }
}

/// Category of diagnostic finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    ProtectedPathRedirect,
    MissingSkill,
    MissingSkillMirror,
    MissingCodexManualPolicy,
    CrossHarnessRuleLeak,
    UnisolatedSkillInheritance,
    ProjectInstructionShadowed,
    BrokenSymlink,
    ScriptPayload,
    UnpinnedRunner,
    OversizedSkill,
    HostedSkillCeiling,
    ProviderSkillDiscrepancy,
    DuplicateMcpOwnership,
}

impl FindingKind {
    /// Short terminal tag readable without colour.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::ProtectedPathRedirect => "SECURITY",
            Self::MissingSkill => "MISSING",
            Self::MissingSkillMirror => "MIRROR",
            Self::MissingCodexManualPolicy => "POLICY",
            Self::CrossHarnessRuleLeak | Self::UnisolatedSkillInheritance => "LEAK",
            Self::ProjectInstructionShadowed => "SHADOW",
            Self::BrokenSymlink => "BROKEN",
            Self::ScriptPayload => "SCRIPT",
            Self::UnpinnedRunner => "UNPINNED",
            Self::OversizedSkill => "SIZE",
            Self::HostedSkillCeiling => "CEILING",
            Self::ProviderSkillDiscrepancy => "PROVIDER",
            Self::DuplicateMcpOwnership => "DUP-MCP",
        }
    }

    /// Stable machine key used in receipt finding counts.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::ProtectedPathRedirect => "protected_path_redirect",
            Self::MissingSkill => "missing_skill",
            Self::MissingSkillMirror => "missing_skill_mirror",
            Self::MissingCodexManualPolicy => "missing_codex_manual_policy",
            Self::CrossHarnessRuleLeak => "cross_harness_rule_leak",
            Self::UnisolatedSkillInheritance => "unisolated_skill_inheritance",
            Self::ProjectInstructionShadowed => "project_instruction_shadowed",
            Self::BrokenSymlink => "broken_symlink",
            Self::ScriptPayload => "script_payload",
            Self::UnpinnedRunner => "unpinned_runner",
            Self::OversizedSkill => "oversized_skill",
            Self::HostedSkillCeiling => "hosted_skill_ceiling",
            Self::ProviderSkillDiscrepancy => "provider_skill_discrepancy",
            Self::DuplicateMcpOwnership => "duplicate_mcp_ownership",
        }
    }
}

/// Transport type of a declared MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    Stdio,
    Http,
    Unknown,
}

/// How a harness exposes MCP tool definitions at Turn 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum McpExposure {
    Direct,
    Deferred,
    Codemode,
    Unknown,
}

/// Non-secret metadata for a declared MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpServerEntry {
    pub name: String,
    pub transport: McpTransport,
    pub exposure: McpExposure,
    pub enabled: bool,
}

/// Metadata extracted from a canonical shared skill directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillEntry {
    pub name: String,
    pub canonical_path: String,
    pub manual_only: bool,
    pub has_codex_manual_policy: bool,
    pub frontmatter_bytes: u64,
    pub body_lines: u64,
    pub script_count: u64,
    pub has_unpinned_runner: bool,
}

/// Instruction file observed for a harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstructionEntry {
    pub path: String,
    pub resolved_target: Option<String>,
    pub bytes: u64,
    pub grade: EvidenceGrade,
    pub broken_symlink: bool,
}

/// Detected cross-harness compatibility leak, shadowing, or protected redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeakObservation {
    pub kind: FindingKind,
    pub severity: Severity,
    pub consumer: Option<HarnessId>,
    pub source_owner: Option<HarnessId>,
    pub path: String,
    pub bytes: u64,
    pub adds_startup_weight: bool,
    pub summary: String,
    pub next_action: String,
}

/// Observed state for one harness on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HarnessSnapshot {
    pub harness: HarnessId,
    pub detected: bool,
    pub instructions: Vec<InstructionEntry>,
    pub dedicated_skills: BTreeSet<String>,
    #[serde(default)]
    pub dedicated_only_skills: Vec<SkillEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skill_overrides: Vec<SkillEntry>,
    pub reserved_dirs: BTreeSet<String>,
    pub broken_skill_links: Vec<String>,
    pub mcp_servers: Vec<McpServerEntry>,
    pub gaps: Vec<UnverifiedGap>,
}

/// Complete read-only observation snapshot of one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostSnapshot {
    pub host_id: String,
    pub os: String,
    pub arch: String,
    pub captured_at: String,
    pub shared_skills: Vec<SkillEntry>,
    pub harnesses: Vec<HarnessSnapshot>,
    pub leaks: Vec<LeakObservation>,
    pub host_gaps: Vec<UnverifiedGap>,
}

/// Individual actionable diagnostic finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    pub severity: Severity,
    pub kind: FindingKind,
    pub harness: Option<HarnessId>,
    pub resource: String,
    pub summary: String,
    pub evidence: EvidenceGrade,
    pub next_action: String,
}

/// Turn-0 startup weight summary for a single harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HarnessBudget {
    pub harness: HarnessId,
    pub detected: bool,
    pub instructions_bytes: u64,
    pub auto_skills_count: u64,
    pub auto_skills_frontmatter_bytes: u64,
    pub manual_skills_count: u64,
    pub manual_skills_risk_bytes: u64,
    pub mcp_server_count: u64,
    pub estimated_turn0_tokens: u64,
    pub provenance: Provenance,
    pub gap_count: u64,
}

/// Output of `instep scan` / `instep budget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScanReport {
    pub schema: String,
    pub host_id: String,
    pub os: String,
    pub arch: String,
    pub captured_at: String,
    pub shared_skill_count: u64,
    pub auto_skill_count: u64,
    pub manual_skill_count: u64,
    pub total_script_files: u64,
    pub skills_with_scripts: u64,
    pub harnesses: Vec<HarnessBudget>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<UnverifiedGap>,
}

impl ScanReport {
    /// Whether any high or medium actionable finding exists (drives exit code `1`).
    #[must_use]
    pub fn has_actionable_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| matches!(f.severity, Severity::High | Severity::Medium))
    }

    /// Whether any unverified coverage gaps prevent a clean `0` verdict (drives exit code `3`).
    #[must_use]
    pub fn has_unverified_gaps(&self) -> bool {
        !self.gaps.is_empty()
    }
}

/// Redaction level for exported host receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RedactionMode {
    Public,
    Peer,
}

/// Per-harness portable record stored inside `instep.receipt/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptHarness {
    pub detected: bool,
    pub instruction_paths: Vec<String>,
    pub instructions_bytes: u64,
    pub dedicated_skill_count: u64,
    pub dedicated_skills: Vec<String>,
    pub missing_shared_skills: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub mcp_server_count: u64,
    pub estimated_turn0_tokens: u64,
    pub evidence: EvidenceGrade,
    pub gap_reasons: Vec<GapReason>,
}

/// Portable, `$HOME`-normalized host receipt (`instep.receipt/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptV1 {
    pub schema: String,
    pub captured_at: String,
    pub host_id: String,
    pub os: String,
    pub arch: String,
    pub redaction: RedactionMode,
    pub shared_skill_count: u64,
    pub auto_skill_count: u64,
    pub manual_skill_count: u64,
    pub harnesses: BTreeMap<String, ReceiptHarness>,
    pub finding_counts: BTreeMap<String, u64>,
    pub gaps: Vec<UnverifiedGap>,
}

/// Classification for a cross-host difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiffCategory {
    UnexpectedDrift,
    ExpectedDifference,
    Unverified,
}

/// Single difference row comparing two host receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiffItem {
    pub category: DiffCategory,
    pub harness: Option<String>,
    pub field: String,
    pub host_a_value: String,
    pub host_b_value: String,
    pub summary: String,
}

/// Result of comparing two `ReceiptV1` documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompareReport {
    pub host_a: String,
    pub host_b: String,
    pub captured_at_a: String,
    pub captured_at_b: String,
    pub os_a: String,
    pub os_b: String,
    pub unexpected_drift: Vec<DiffItem>,
    pub expected_differences: Vec<DiffItem>,
    pub unverified: Vec<DiffItem>,
}

impl CompareReport {
    /// Returns true if any unexpected cross-host drift was detected.
    #[must_use]
    pub fn has_unexpected_drift(&self) -> bool {
        !self.unexpected_drift.is_empty()
    }

    /// Returns true if any compared surface was unverified.
    #[must_use]
    pub fn has_unverified(&self) -> bool {
        !self.unverified.is_empty()
    }
}

/// Per-harness explanation row returned by `instep why`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HarnessExplainRow {
    pub harness: HarnessId,
    pub detected: bool,
    pub grade: EvidenceGrade,
    pub detail: String,
}

/// Explanation output for one resource across harnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExplainReport {
    pub resource: String,
    pub found_in_shared: bool,
    pub canonical_path: Option<String>,
    pub manual_only: Option<bool>,
    pub has_codex_manual_policy: Option<bool>,
    pub harnesses: Vec<HarnessExplainRow>,
    pub related_findings: Vec<Finding>,
}

/// Conservative 4-byte-per-token proxy for non-tokenized estimates.
#[must_use]
pub const fn estimate_tokens(bytes: u64) -> u64 {
    bytes.div_ceil(4)
}

/// Produce the canonical JSON Schema document for [`ReceiptV1`].
#[must_use]
pub fn receipt_v1_json_schema() -> serde_json::Value {
    let schema = schema_for!(ReceiptV1);
    serde_json::to_value(&schema).unwrap_or(serde_json::Value::Null)
}

struct SkillStats {
    auto_count: u64,
    manual_count: u64,
    auto_frontmatter_bytes: u64,
    manual_frontmatter_bytes: u64,
    total_script_files: u64,
    skills_with_scripts: u64,
}

fn inspect_shared_skills(
    skills: &[SkillEntry],
    codex_detected: bool,
    findings: &mut Vec<Finding>,
) -> SkillStats {
    let mut stats = SkillStats {
        auto_count: 0,
        manual_count: 0,
        auto_frontmatter_bytes: 0,
        manual_frontmatter_bytes: 0,
        total_script_files: 0,
        skills_with_scripts: 0,
    };

    for skill in skills {
        if skill.manual_only {
            stats.manual_count = stats.manual_count.saturating_add(1);
            stats.manual_frontmatter_bytes = stats
                .manual_frontmatter_bytes
                .saturating_add(skill.frontmatter_bytes);
            if codex_detected && !skill.has_codex_manual_policy {
                findings.push(Finding {
                    severity: Severity::Medium,
                    kind: FindingKind::MissingCodexManualPolicy,
                    harness: Some(HarnessId::Codex),
                    resource: skill.name.clone(),
                    summary: format!(
                        "manual skill '{}' lacks Codex agents/openai.yaml (policy.allow_implicit_invocation: false)",
                        skill.name
                    ),
                    evidence: EvidenceGrade::OnDisk,
                    next_action: format!(
                        "add {}/agents/openai.yaml or review Codex implicit-invocation policy",
                        skill.canonical_path
                    ),
                });
            }
        } else {
            stats.auto_count = stats.auto_count.saturating_add(1);
            stats.auto_frontmatter_bytes = stats
                .auto_frontmatter_bytes
                .saturating_add(skill.frontmatter_bytes);
        }

        if skill.script_count > 0 {
            stats.skills_with_scripts = stats.skills_with_scripts.saturating_add(1);
            stats.total_script_files = stats.total_script_files.saturating_add(skill.script_count);
        }

        if skill.has_unpinned_runner {
            findings.push(Finding {
                severity: Severity::Medium,
                kind: FindingKind::UnpinnedRunner,
                harness: None,
                resource: skill.name.clone(),
                summary: format!(
                    "skill '{}' invokes an unpinned @latest runner (npx/dlx/bunx)",
                    skill.name
                ),
                evidence: EvidenceGrade::OnDisk,
                next_action: format!(
                    "inspect {}/SKILL.md and pin an explicit version",
                    skill.canonical_path
                ),
            });
        }

        if skill.body_lines > SKILL_BODY_LINE_CEILING {
            findings.push(Finding {
                severity: Severity::Low,
                kind: FindingKind::OversizedSkill,
                harness: None,
                resource: skill.name.clone(),
                summary: format!(
                    "skill '{}' body is {} lines (exceeds {} line ceiling)",
                    skill.name, skill.body_lines, SKILL_BODY_LINE_CEILING
                ),
                evidence: EvidenceGrade::OnDisk,
                next_action: format!(
                    "move reference detail out of {}/SKILL.md into on-demand references/",
                    skill.canonical_path
                ),
            });
        }
    }

    if stats.total_script_files > 0 {
        findings.push(Finding {
            severity: Severity::Low,
            kind: FindingKind::ScriptPayload,
            harness: None,
            resource: "${HOME}/.agents/skills".to_owned(),
            summary: format!(
                "{} script file(s) found under scripts/ across {} skill(s)",
                stats.total_script_files, stats.skills_with_scripts
            ),
            evidence: EvidenceGrade::OnDisk,
            next_action: "review executable scripts before approving upstream updates".to_owned(),
        });
    }

    stats
}

fn collect_amp_ceiling_finding(
    hs: &HarnessSnapshot,
    shared_names: &BTreeSet<&str>,
    findings: &mut Vec<Finding>,
) {
    let total_amp_skills = u64::try_from(shared_names.len())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::try_from(hs.dedicated_only_skills.len()).unwrap_or(u64::MAX));
    if total_amp_skills > AMP_HOSTED_SKILL_CEILING {
        findings.push(Finding {
            severity: Severity::Medium,
            kind: FindingKind::HostedSkillCeiling,
            harness: Some(HarnessId::Amp),
            resource: "${HOME}/.config/amp".to_owned(),
            summary: format!(
                "Amp CLI discovers {total_amp_skills} skills, exceeding the {AMP_HOSTED_SKILL_CEILING}-skill hosted repo ceiling"
            ),
            evidence: EvidenceGrade::OnDisk,
            next_action:
                "scope or reduce skills to 200 or fewer before publishing with `amp clone user-skills`"
                    .to_owned(),
        });
    }
}

fn collect_harness_findings(
    hs: &HarnessSnapshot,
    shared_names: &BTreeSet<&str>,
    findings: &mut Vec<Finding>,
) -> u64 {
    let mut instructions_bytes = 0_u64;
    for inst in &hs.instructions {
        if inst.broken_symlink {
            findings.push(Finding {
                severity: Severity::High,
                kind: FindingKind::BrokenSymlink,
                harness: Some(hs.harness),
                resource: inst.path.clone(),
                summary: format!(
                    "{} instruction link {} is broken",
                    hs.harness.display_name(),
                    inst.path
                ),
                evidence: EvidenceGrade::OnDisk,
                next_action: format!("repair or remove broken symlink {}", inst.path),
            });
        } else {
            instructions_bytes = instructions_bytes.saturating_add(inst.bytes);
        }
    }

    for broken in &hs.broken_skill_links {
        findings.push(Finding {
            severity: Severity::High,
            kind: FindingKind::BrokenSymlink,
            harness: Some(hs.harness),
            resource: broken.clone(),
            summary: format!(
                "{} skill link '{broken}' is broken",
                hs.harness.display_name()
            ),
            evidence: EvidenceGrade::OnDisk,
            next_action: format!("remove or relink broken skill '{broken}'"),
        });
    }

    let skills_unreadable = hs.gaps.iter().any(|g| {
        g.surface == "skills"
            && matches!(g.reason, GapReason::ReadError | GapReason::ProtectedTarget)
    });

    if hs.detected
        && !skills_unreadable
        && (hs.harness.requires_dedicated_skill_links() || hs.harness.has_dedicated_skill_mirror())
    {
        let missing: Vec<&str> = shared_names
            .iter()
            .copied()
            .filter(|name| !hs.dedicated_skills.contains(*name))
            .collect();
        if !missing.is_empty() {
            let (severity, kind, verb) = if hs.harness.requires_dedicated_skill_links() {
                (Severity::High, FindingKind::MissingSkill, "is missing")
            } else {
                (
                    Severity::Medium,
                    FindingKind::MissingSkillMirror,
                    "dedicated mirror directory lacks",
                )
            };
            let sample: Vec<&str> = missing.iter().copied().take(5).collect();
            let suffix = if missing.len() > 5 {
                format!(", +{} more", missing.len().saturating_sub(5))
            } else {
                String::new()
            };
            findings.push(Finding {
                severity,
                kind,
                harness: Some(hs.harness),
                resource: missing.join(","),
                summary: format!(
                    "{} {verb} {} of {} shared skill(s) ({}{})",
                    hs.harness.display_name(),
                    missing.len(),
                    shared_names.len(),
                    sample.join(", "),
                    suffix
                ),
                evidence: EvidenceGrade::OnDisk,
                next_action: format!(
                    "run `instep why <skill> --harness {}` to inspect missing links",
                    hs.harness
                ),
            });
        }
    }

    if hs.detected && !skills_unreadable && hs.harness == HarnessId::Amp {
        collect_amp_ceiling_finding(hs, shared_names, findings);
    }

    instructions_bytes
}

struct HarnessSkillWeights {
    auto_count: u64,
    auto_bytes: u64,
    manual_count: u64,
    manual_risk_bytes: u64,
}

fn compute_native_shared_skill_weights(
    shared_skills: &[SkillEntry],
    skill_overrides: &[SkillEntry],
    stats: &SkillStats,
) -> (u64, u64, u64) {
    if skill_overrides.is_empty() {
        return (
            stats.auto_count,
            stats.auto_frontmatter_bytes,
            stats.manual_count,
        );
    }
    let overrides: BTreeMap<&str, &SkillEntry> = skill_overrides
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    let mut eff_auto_count = 0_u64;
    let mut eff_auto_bytes = 0_u64;
    let mut eff_manual_count = 0_u64;
    for skill in shared_skills {
        let effective = overrides.get(skill.name.as_str()).copied().unwrap_or(skill);
        if effective.manual_only {
            eff_manual_count = eff_manual_count.saturating_add(1);
        } else {
            eff_auto_count = eff_auto_count.saturating_add(1);
            eff_auto_bytes = eff_auto_bytes.saturating_add(effective.frontmatter_bytes);
        }
    }
    (eff_auto_count, eff_auto_bytes, eff_manual_count)
}

fn compute_harness_skill_weights(
    snapshot: &HostSnapshot,
    hs: &HarnessSnapshot,
    stats: &SkillStats,
) -> HarnessSkillWeights {
    if !hs.detected {
        return HarnessSkillWeights {
            auto_count: 0,
            auto_bytes: 0,
            manual_count: 0,
            manual_risk_bytes: 0,
        };
    }

    let dedicated_auto_count = u64::try_from(
        hs.dedicated_only_skills
            .iter()
            .filter(|s| !s.manual_only)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let dedicated_auto_bytes: u64 = hs
        .dedicated_only_skills
        .iter()
        .filter(|s| !s.manual_only)
        .map(|s| s.frontmatter_bytes)
        .sum();
    let dedicated_manual_count = u64::try_from(
        hs.dedicated_only_skills
            .iter()
            .filter(|s| s.manual_only)
            .count(),
    )
    .unwrap_or(u64::MAX);

    let (auto_count, auto_bytes, shared_manual_count) = if hs.harness.reads_shared_skills_natively()
    {
        let (eff_auto, eff_bytes, eff_manual) = compute_native_shared_skill_weights(
            &snapshot.shared_skills,
            &hs.skill_overrides,
            stats,
        );
        (
            eff_auto.saturating_add(dedicated_auto_count),
            eff_bytes.saturating_add(dedicated_auto_bytes),
            eff_manual,
        )
    } else {
        let count = u64::try_from(
            snapshot
                .shared_skills
                .iter()
                .filter(|s| !s.manual_only && hs.dedicated_skills.contains(&s.name))
                .count(),
        )
        .unwrap_or(u64::MAX);
        let bytes: u64 = snapshot
            .shared_skills
            .iter()
            .filter(|s| !s.manual_only && hs.dedicated_skills.contains(&s.name))
            .map(|s| s.frontmatter_bytes)
            .sum();
        (
            count.saturating_add(dedicated_auto_count),
            bytes.saturating_add(dedicated_auto_bytes),
            stats.manual_count,
        )
    };

    HarnessSkillWeights {
        auto_count,
        auto_bytes,
        manual_count: shared_manual_count.saturating_add(dedicated_manual_count),
        manual_risk_bytes: compute_manual_risk_bytes(snapshot, hs, stats),
    }
}

fn compute_manual_risk_bytes(
    snapshot: &HostSnapshot,
    hs: &HarnessSnapshot,
    stats: &SkillStats,
) -> u64 {
    match hs.harness {
        HarnessId::Codex => {
            let shared_risk: u64 = snapshot
                .shared_skills
                .iter()
                .filter(|s| s.manual_only && !s.has_codex_manual_policy)
                .map(|s| s.frontmatter_bytes)
                .sum();
            let dedicated_risk: u64 = hs
                .dedicated_only_skills
                .iter()
                .filter(|s| s.manual_only && !s.has_codex_manual_policy)
                .map(|s| s.frontmatter_bytes)
                .sum();
            shared_risk.saturating_add(dedicated_risk)
        }
        HarnessId::Grok | HarnessId::OpenCode | HarnessId::Cursor => {
            let dedicated_manual_bytes: u64 = hs
                .dedicated_only_skills
                .iter()
                .filter(|s| s.manual_only)
                .map(|s| s.frontmatter_bytes)
                .sum();
            stats
                .manual_frontmatter_bytes
                .saturating_add(dedicated_manual_bytes)
        }
        HarnessId::Claude
        | HarnessId::Antigravity
        | HarnessId::Pi
        | HarnessId::Copilot
        | HarnessId::Amp
        | HarnessId::T3Code => 0,
    }
}

fn inspect_harness_budget(
    snapshot: &HostSnapshot,
    hs: &HarnessSnapshot,
    shared_names: &BTreeSet<&str>,
    stats: &SkillStats,
    findings: &mut Vec<Finding>,
    all_gaps: &mut Vec<UnverifiedGap>,
) -> HarnessBudget {
    let instructions_bytes = collect_harness_findings(hs, shared_names, findings);

    let mut harness_gaps = hs.gaps.clone();
    let enabled_mcp_count = hs.mcp_servers.iter().filter(|m| m.enabled).count();
    if hs.detected && enabled_mcp_count > 0 {
        harness_gaps.push(UnverifiedGap {
            harness: Some(hs.harness),
            surface: "mcp-schemas".to_owned(),
            reason: GapReason::ProbeNotRun,
            detail: format!(
                "{enabled_mcp_count} enabled MCP server(s) not probed for Turn-0 schema weight"
            ),
        });
    }

    let leak_bytes: u64 = snapshot
        .leaks
        .iter()
        .filter(|l| l.consumer == Some(hs.harness) && l.adds_startup_weight)
        .map(|l| l.bytes)
        .sum();

    let weights = compute_harness_skill_weights(snapshot, hs, stats);
    let total_est_bytes = instructions_bytes
        .saturating_add(leak_bytes)
        .saturating_add(weights.auto_bytes);

    let gap_count = u64::try_from(harness_gaps.len()).unwrap_or(u64::MAX);
    all_gaps.extend(harness_gaps);

    HarnessBudget {
        harness: hs.harness,
        detected: hs.detected,
        instructions_bytes: instructions_bytes.saturating_add(leak_bytes),
        auto_skills_count: weights.auto_count,
        auto_skills_frontmatter_bytes: weights.auto_bytes,
        manual_skills_count: weights.manual_count,
        manual_skills_risk_bytes: weights.manual_risk_bytes,
        mcp_server_count: u64::try_from(hs.mcp_servers.len()).unwrap_or(u64::MAX),
        estimated_turn0_tokens: if hs.detected {
            estimate_tokens(total_est_bytes)
        } else {
            0
        },
        provenance: if hs.detected {
            Provenance::Estimated
        } else {
            Provenance::Unverified
        },
        gap_count,
    }
}

/// Run deterministic M0 diagnostics and startup budget attribution on a [`HostSnapshot`].
#[must_use]
pub fn diagnose(snapshot: &HostSnapshot) -> ScanReport {
    let shared_skill_count = u64::try_from(snapshot.shared_skills.len()).unwrap_or(u64::MAX);
    let mut findings = Vec::new();
    let shared_names: BTreeSet<&str> = snapshot
        .shared_skills
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    let codex_detected = snapshot
        .harnesses
        .iter()
        .any(|h| h.harness == HarnessId::Codex && h.detected);

    let stats = inspect_shared_skills(&snapshot.shared_skills, codex_detected, &mut findings);

    let mut budgets = Vec::with_capacity(snapshot.harnesses.len());
    let mut all_gaps = snapshot.host_gaps.clone();
    for hs in &snapshot.harnesses {
        budgets.push(inspect_harness_budget(
            snapshot,
            hs,
            &shared_names,
            &stats,
            &mut findings,
            &mut all_gaps,
        ));
    }

    for leak in &snapshot.leaks {
        findings.push(Finding {
            severity: leak.severity,
            kind: leak.kind,
            harness: leak.consumer,
            resource: leak.path.clone(),
            summary: leak.summary.clone(),
            evidence: EvidenceGrade::OnDisk,
            next_action: leak.next_action.clone(),
        });
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.harness.cmp(&b.harness))
            .then_with(|| a.resource.cmp(&b.resource))
    });

    ScanReport {
        schema: SCAN_SCHEMA_V1.to_owned(),
        host_id: snapshot.host_id.clone(),
        os: snapshot.os.clone(),
        arch: snapshot.arch.clone(),
        captured_at: snapshot.captured_at.clone(),
        shared_skill_count,
        auto_skill_count: stats.auto_count,
        manual_skill_count: stats.manual_count,
        total_script_files: stats.total_script_files,
        skills_with_scripts: stats.skills_with_scripts,
        harnesses: budgets,
        findings,
        gaps: all_gaps,
    }
}

fn explain_native_shared_skill_note(
    harness: HarnessId,
    skill: &SkillEntry,
    has_dedicated: bool,
) -> &'static str {
    if harness == HarnessId::Codex && skill.manual_only && !skill.has_codex_manual_policy {
        "reads ~/.agents/skills natively, but missing Codex agents/openai.yaml policy.allow_implicit_invocation: false"
    } else if harness == HarnessId::Amp {
        if has_dedicated {
            "present in a higher-precedence Amp skill directory (project/ancestor, ~/.config/amp/skills, ~/.config/agents/skills, or ~/.claude/skills)"
        } else {
            "reads ~/.agents/skills natively (Amp tiered skill discovery)"
        }
    } else if harness == HarnessId::T3Code {
        if has_dedicated {
            "present in ~/.t3/skills and ~/.agents/skills (availability depends on active provider)"
        } else {
            "reads ~/.agents/skills via T3 Code providers (verify per-provider links for Claude/Antigravity)"
        }
    } else {
        "reads ~/.agents/skills natively (not yet natively probed)"
    }
}

fn explain_harness_row(
    hs: &HarnessSnapshot,
    resource: &str,
    shared: Option<&SkillEntry>,
) -> HarnessExplainRow {
    if !hs.detected {
        return HarnessExplainRow {
            harness: hs.harness,
            detected: false,
            grade: EvidenceGrade::Unverified,
            detail: "harness not detected on this host".to_owned(),
        };
    }

    let has_dedicated = hs.dedicated_skills.contains(resource);

    if let Some(skill) = shared {
        let (grade, detail) = if hs.harness.requires_dedicated_skill_links() {
            if has_dedicated {
                (
                    EvidenceGrade::OnDisk,
                    "dedicated skill link present (not yet natively probed)".to_owned(),
                )
            } else {
                (
                    EvidenceGrade::Missing,
                    format!(
                        "missing dedicated skill link for {} (present in {})",
                        hs.harness.display_name(),
                        skill.canonical_path
                    ),
                )
            }
        } else if hs.harness.has_dedicated_skill_mirror() {
            if has_dedicated {
                (
                    EvidenceGrade::OnDisk,
                    "present in ~/.agents/skills and dedicated mirror (not yet natively probed)"
                        .to_owned(),
                )
            } else {
                (
                    EvidenceGrade::OnDisk,
                    "present in ~/.agents/skills; missing dedicated mirror link under ~/.gemini/config/skills"
                        .to_owned(),
                )
            }
        } else if hs.harness.reads_shared_skills_natively() {
            let note = explain_native_shared_skill_note(hs.harness, skill, has_dedicated);
            (EvidenceGrade::OnDisk, note.to_owned())
        } else if has_dedicated {
            (
                EvidenceGrade::OnDisk,
                "present in harness skill directory".to_owned(),
            )
        } else {
            (
                EvidenceGrade::Missing,
                "absent from harness skill directory".to_owned(),
            )
        };
        return HarnessExplainRow {
            harness: hs.harness,
            detected: true,
            grade,
            detail,
        };
    }

    if has_dedicated {
        return HarnessExplainRow {
            harness: hs.harness,
            detected: true,
            grade: EvidenceGrade::OnDisk,
            detail: "present in harness skill directory only (absent from ~/.agents/skills)"
                .to_owned(),
        };
    }

    if let Some(inst) = hs.instructions.iter().find(|i| i.path.contains(resource)) {
        let detail = match &inst.resolved_target {
            Some(t) => format!("{} -> {} ({} B)", inst.path, t, inst.bytes),
            None => format!("{} ({} B)", inst.path, inst.bytes),
        };
        HarnessExplainRow {
            harness: hs.harness,
            detected: true,
            grade: inst.grade,
            detail,
        }
    } else {
        HarnessExplainRow {
            harness: hs.harness,
            detected: true,
            grade: EvidenceGrade::Missing,
            detail: format!("no skill or instruction matching '{resource}'"),
        }
    }
}

/// Explain the exact status of a single skill or resource across harnesses.
#[must_use]
pub fn explain(
    snapshot: &HostSnapshot,
    resource: &str,
    filter: Option<HarnessId>,
) -> ExplainReport {
    let report = diagnose(snapshot);
    let shared = snapshot.shared_skills.iter().find(|s| s.name == resource);

    let harnesses = snapshot
        .harnesses
        .iter()
        .filter(|hs| filter.is_none_or(|t| hs.harness == t))
        .map(|hs| explain_harness_row(hs, resource, shared))
        .collect();

    let related_findings = report
        .findings
        .into_iter()
        .filter(|f| {
            let harness_ok = filter.is_none_or(|t| f.harness.is_none() || f.harness == Some(t));
            let matches_resource =
                f.resource == resource || f.resource.split(',').any(|item| item == resource);
            harness_ok && matches_resource
        })
        .collect();

    ExplainReport {
        resource: resource.to_owned(),
        found_in_shared: shared.is_some(),
        canonical_path: shared.map(|s| s.canonical_path.clone()),
        manual_only: shared.map(|s| s.manual_only),
        has_codex_manual_policy: shared.map(|s| s.has_codex_manual_policy),
        harnesses,
        related_findings,
    }
}

fn redact_names(items: &[String], prefix: &str) -> Vec<String> {
    (1..=items.len())
        .map(|idx| format!("{prefix}-{idx}"))
        .collect()
}

fn redact_surface_public(surface: &str) -> String {
    const ALLOWED_SURFACES: &[&str] = &[
        "harness",
        "shared-skills",
        "skills",
        "instructions",
        "mcp",
        "mcp-schemas",
        "rules",
        "user-rules",
    ];
    if ALLOWED_SURFACES.contains(&surface) {
        surface.to_owned()
    } else {
        "redacted-surface".to_owned()
    }
}

fn format_finding_counts(counts: &BTreeMap<String, u64>) -> String {
    if counts.is_empty() {
        return "none".to_owned();
    }
    counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn symmetric_diff_summary(a: &[String], b: &[String]) -> (String, String) {
    let set_a: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let set_b: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    let only_a: Vec<&str> = set_a.difference(&set_b).copied().collect();
    let only_b: Vec<&str> = set_b.difference(&set_a).copied().collect();
    let fmt = |items: &[&str], total: usize| {
        if items.is_empty() {
            format!("{total} total")
        } else {
            format!("{total} total (only: [{}])", items.join(", "))
        }
    };
    (fmt(&only_a, a.len()), fmt(&only_b, b.len()))
}

fn redact_instruction_path_public(path: &str) -> String {
    const STANDARD_INSTRUCTION_PATHS: &[&str] = &[
        "${HOME}/.claude/CLAUDE.md",
        "${HOME}/.codex/AGENTS.override.md",
        "${HOME}/.codex/AGENTS.md",
        "${HOME}/.gemini/GEMINI.md",
        "${HOME}/.gemini/AGENTS.md",
        "${HOME}/.pi/agent/AGENTS.override.md",
        "${HOME}/.pi/agent/AGENTS.md",
        "${HOME}/.config/opencode/AGENTS.md",
        "${HOME}/.copilot/copilot-instructions.md",
        "${HOME}/.grok/AGENTS.md",
    ];
    if STANDARD_INSTRUCTION_PATHS.contains(&path) {
        return path.to_owned();
    }
    let file_name = path.rsplit('/').next().unwrap_or("instructions.md");
    format!("<redacted-path>/{file_name}")
}

fn build_receipt_harness(
    hs: &HarnessSnapshot,
    report: &ScanReport,
    shared_names: &BTreeSet<&str>,
    redaction: RedactionMode,
) -> ReceiptHarness {
    let budget = report.harnesses.iter().find(|b| b.harness == hs.harness);
    let raw_missing: Vec<String> = if hs.detected
        && (hs.harness.requires_dedicated_skill_links() || hs.harness.has_dedicated_skill_mirror())
    {
        shared_names
            .iter()
            .copied()
            .filter(|name| !hs.dedicated_skills.contains(*name))
            .map(ToOwned::to_owned)
            .collect()
    } else {
        Vec::new()
    };

    let raw_dedicated: Vec<String> = hs.dedicated_skills.iter().cloned().collect();
    let mut raw_mcp: Vec<String> = hs.mcp_servers.iter().map(|m| m.name.clone()).collect();
    raw_mcp.sort();

    let (dedicated_skills, missing_shared_skills, mcp_servers) = match redaction {
        RedactionMode::Public => (
            redact_names(&raw_dedicated, "redacted-skill"),
            redact_names(&raw_missing, "redacted-missing"),
            redact_names(&raw_mcp, "redacted-mcp"),
        ),
        RedactionMode::Peer => (raw_dedicated, raw_missing, raw_mcp),
    };

    let gap_reasons: Vec<GapReason> = report
        .gaps
        .iter()
        .filter(|g| g.harness == Some(hs.harness))
        .map(|g| g.reason)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let instruction_paths: Vec<String> = match redaction {
        RedactionMode::Public => hs
            .instructions
            .iter()
            .map(|i| redact_instruction_path_public(&i.path))
            .collect(),
        RedactionMode::Peer => hs.instructions.iter().map(|i| i.path.clone()).collect(),
    };

    ReceiptHarness {
        detected: hs.detected,
        instruction_paths,
        instructions_bytes: budget.map_or(0, |b| b.instructions_bytes),
        dedicated_skill_count: u64::try_from(hs.dedicated_skills.len()).unwrap_or(u64::MAX),
        dedicated_skills,
        missing_shared_skills,
        mcp_server_count: u64::try_from(hs.mcp_servers.len()).unwrap_or(u64::MAX),
        mcp_servers,
        estimated_turn0_tokens: budget.map_or(0, |b| b.estimated_turn0_tokens),
        evidence: if hs.detected {
            EvidenceGrade::OnDisk
        } else {
            EvidenceGrade::Unverified
        },
        gap_reasons,
    }
}

/// Convert a [`HostSnapshot`] into a portable [`ReceiptV1`].
#[must_use]
pub fn to_receipt(snapshot: &HostSnapshot, redaction: RedactionMode) -> ReceiptV1 {
    let report = diagnose(snapshot);
    let shared_names: BTreeSet<&str> = snapshot
        .shared_skills
        .iter()
        .map(|s| s.name.as_str())
        .collect();

    let mut harnesses = BTreeMap::new();
    for hs in &snapshot.harnesses {
        harnesses.insert(
            hs.harness.as_str().to_owned(),
            build_receipt_harness(hs, &report, &shared_names, redaction),
        );
    }

    let mut finding_counts: BTreeMap<String, u64> = BTreeMap::new();
    for f in &report.findings {
        let entry = finding_counts
            .entry(f.kind.key().to_owned())
            .or_insert(0_u64);
        *entry = entry.saturating_add(1);
    }

    let host_id = match redaction {
        RedactionMode::Public => format!("{}-{}", snapshot.os, snapshot.arch),
        RedactionMode::Peer => snapshot.host_id.clone(),
    };

    let gaps = match redaction {
        RedactionMode::Public => report
            .gaps
            .into_iter()
            .map(|g| UnverifiedGap {
                harness: g.harness,
                surface: redact_surface_public(&g.surface),
                reason: g.reason,
                detail: "redacted in public receipt".to_owned(),
            })
            .collect(),
        RedactionMode::Peer => report.gaps,
    };

    ReceiptV1 {
        schema: RECEIPT_SCHEMA_V1.to_owned(),
        captured_at: snapshot.captured_at.clone(),
        host_id,
        os: snapshot.os.clone(),
        arch: snapshot.arch.clone(),
        redaction,
        shared_skill_count: report.shared_skill_count,
        auto_skill_count: report.auto_skill_count,
        manual_skill_count: report.manual_skill_count,
        harnesses,
        finding_counts,
        gaps,
    }
}

fn has_surface_gap(receipt: &ReceiptV1, harness: Option<&str>, surface: &str) -> bool {
    receipt.gaps.iter().any(|g| {
        g.harness.map(HarnessId::as_str) == harness
            && g.surface == surface
            && matches!(
                g.reason,
                GapReason::ParseError | GapReason::ReadError | GapReason::ProtectedTarget
            )
    })
}

fn has_any_coverage_gap(receipt: &ReceiptV1) -> bool {
    receipt.gaps.iter().any(|g| {
        matches!(
            g.reason,
            GapReason::ParseError | GapReason::ReadError | GapReason::ProtectedTarget
        )
    })
}

struct CompareAcc<'a> {
    a: &'a ReceiptV1,
    b: &'a ReceiptV1,
    any_public: bool,
    unexpected_drift: Vec<DiffItem>,
    expected_differences: Vec<DiffItem>,
    unverified: Vec<DiffItem>,
}

impl CompareAcc<'_> {
    fn compare_mcp(&mut self, key: &str, ha: &ReceiptHarness, hb: &ReceiptHarness) {
        let gap_a = has_surface_gap(self.a, Some(key), "mcp");
        let gap_b = has_surface_gap(self.b, Some(key), "mcp");
        if gap_a || gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "mcp_servers".to_owned(),
                host_a_value: if gap_a {
                    "unverified".to_owned()
                } else {
                    ha.mcp_server_count.to_string()
                },
                host_b_value: if gap_b {
                    "unverified".to_owned()
                } else {
                    hb.mcp_server_count.to_string()
                },
                summary: format!(
                    "{key} MCP comparison incomplete due to parse/read gap on one host"
                ),
            });
        } else if self.any_public {
            if ha.mcp_server_count != hb.mcp_server_count {
                self.unexpected_drift.push(DiffItem {
                    category: DiffCategory::UnexpectedDrift,
                    harness: Some(key.to_owned()),
                    field: "mcp_servers".to_owned(),
                    host_a_value: format!("{} server(s)", ha.mcp_server_count),
                    host_b_value: format!("{} server(s)", hb.mcp_server_count),
                    summary: format!(
                        "{key} MCP server count differs ({} on {} vs {} on {})",
                        ha.mcp_server_count, self.a.host_id, hb.mcp_server_count, self.b.host_id
                    ),
                });
            }
        } else if ha.mcp_servers != hb.mcp_servers {
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: Some(key.to_owned()),
                field: "mcp_servers".to_owned(),
                host_a_value: ha.mcp_servers.join(", "),
                host_b_value: hb.mcp_servers.join(", "),
                summary: format!(
                    "{key} MCP servers differ ({}: [{}] vs {}: [{}])",
                    self.a.host_id,
                    ha.mcp_servers.join(", "),
                    self.b.host_id,
                    hb.mcp_servers.join(", ")
                ),
            });
        }
    }

    fn compare_skills(&mut self, key: &str, ha: &ReceiptHarness, hb: &ReceiptHarness) {
        let gap_a = has_surface_gap(self.a, Some(key), "skills");
        let gap_b = has_surface_gap(self.b, Some(key), "skills");
        if gap_a || gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "dedicated_skills".to_owned(),
                host_a_value: if gap_a {
                    "unverified".to_owned()
                } else {
                    ha.dedicated_skill_count.to_string()
                },
                host_b_value: if gap_b {
                    "unverified".to_owned()
                } else {
                    hb.dedicated_skill_count.to_string()
                },
                summary: format!(
                    "{key} skill comparison incomplete due to read/protection gap on one host"
                ),
            });
            return;
        }

        let dedicated_differs = if self.any_public {
            ha.dedicated_skill_count != hb.dedicated_skill_count
        } else {
            ha.dedicated_skill_count != hb.dedicated_skill_count
                || ha.dedicated_skills != hb.dedicated_skills
        };
        if dedicated_differs {
            let (val_a, val_b) = if self.any_public {
                (
                    format!("{} skill(s)", ha.dedicated_skill_count),
                    format!("{} skill(s)", hb.dedicated_skill_count),
                )
            } else {
                symmetric_diff_summary(&ha.dedicated_skills, &hb.dedicated_skills)
            };
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: Some(key.to_owned()),
                field: "dedicated_skills".to_owned(),
                summary: format!(
                    "{key} dedicated skills differ ({}: {val_a} vs {}: {val_b})",
                    self.a.host_id, self.b.host_id
                ),
                host_a_value: val_a,
                host_b_value: val_b,
            });
        }

        let shared_gap_a = has_surface_gap(self.a, None, "shared-skills");
        let shared_gap_b = has_surface_gap(self.b, None, "shared-skills");
        if shared_gap_a || shared_gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "missing_shared_skills".to_owned(),
                host_a_value: if shared_gap_a {
                    "unverified".to_owned()
                } else {
                    ha.missing_shared_skills.len().to_string()
                },
                host_b_value: if shared_gap_b {
                    "unverified".to_owned()
                } else {
                    hb.missing_shared_skills.len().to_string()
                },
                summary: format!(
                    "{key} missing-skill comparison incomplete due to shared-skills gap on one host"
                ),
            });
            return;
        }

        let missing_differs = if self.any_public {
            ha.missing_shared_skills.len() != hb.missing_shared_skills.len()
        } else {
            ha.missing_shared_skills != hb.missing_shared_skills
        };
        if missing_differs {
            let (val_a, val_b) = if self.any_public {
                (
                    ha.missing_shared_skills.len().to_string(),
                    hb.missing_shared_skills.len().to_string(),
                )
            } else {
                symmetric_diff_summary(&ha.missing_shared_skills, &hb.missing_shared_skills)
            };
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: Some(key.to_owned()),
                field: "missing_shared_skills".to_owned(),
                summary: format!(
                    "{key} missing shared skills differ ({}: {val_a} vs {}: {val_b})",
                    self.a.host_id, self.b.host_id
                ),
                host_a_value: val_a,
                host_b_value: val_b,
            });
        }
    }

    fn compare_instructions(&mut self, key: &str, ha: &ReceiptHarness, hb: &ReceiptHarness) {
        let gap_a = has_surface_gap(self.a, Some(key), "instructions");
        let gap_b = has_surface_gap(self.b, Some(key), "instructions");
        if gap_a || gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "instructions".to_owned(),
                host_a_value: if gap_a {
                    "unverified".to_owned()
                } else {
                    format!("{} B", ha.instructions_bytes)
                },
                host_b_value: if gap_b {
                    "unverified".to_owned()
                } else {
                    format!("{} B", hb.instructions_bytes)
                },
                summary: format!(
                    "{key} instruction comparison incomplete due to read/protection gap on one host"
                ),
            });
            return;
        }

        let (paths_a, paths_b): (Vec<String>, Vec<String>) = if self.any_public {
            (
                ha.instruction_paths
                    .iter()
                    .map(|p| redact_instruction_path_public(p))
                    .collect(),
                hb.instruction_paths
                    .iter()
                    .map(|p| redact_instruction_path_public(p))
                    .collect(),
            )
        } else {
            (ha.instruction_paths.clone(), hb.instruction_paths.clone())
        };

        if paths_a != paths_b {
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: Some(key.to_owned()),
                field: "instruction_paths".to_owned(),
                host_a_value: paths_a.join(", "),
                host_b_value: paths_b.join(", "),
                summary: format!(
                    "{key} instruction paths differ ({}: [{}] vs {}: [{}])",
                    self.a.host_id,
                    paths_a.join(", "),
                    self.b.host_id,
                    paths_b.join(", ")
                ),
            });
        }

        if ha.instructions_bytes != hb.instructions_bytes {
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: Some(key.to_owned()),
                field: "instructions_bytes".to_owned(),
                host_a_value: format!("{} B", ha.instructions_bytes),
                host_b_value: format!("{} B", hb.instructions_bytes),
                summary: format!(
                    "{key} instruction bytes differ ({} B on {} vs {} B on {})",
                    ha.instructions_bytes, self.a.host_id, hb.instructions_bytes, self.b.host_id
                ),
            });
        }
    }

    fn compare_harness(&mut self, key: &str) {
        let (Some(ha), Some(hb)) = (self.a.harnesses.get(key), self.b.harnesses.get(key)) else {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "presence".to_owned(),
                host_a_value: self.a.harnesses.contains_key(key).to_string(),
                host_b_value: self.b.harnesses.contains_key(key).to_string(),
                summary: format!("{key} was not recorded in both receipts"),
            });
            return;
        };

        let root_gap_a = has_surface_gap(self.a, Some(key), "harness");
        let root_gap_b = has_surface_gap(self.b, Some(key), "harness");
        if root_gap_a || root_gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: Some(key.to_owned()),
                field: "presence".to_owned(),
                host_a_value: if root_gap_a {
                    "unverified".to_owned()
                } else {
                    ha.detected.to_string()
                },
                host_b_value: if root_gap_b {
                    "unverified".to_owned()
                } else {
                    hb.detected.to_string()
                },
                summary: format!(
                    "{key} detection incomplete due to harness root read/protection gap on one host"
                ),
            });
            return;
        }

        if ha.detected != hb.detected {
            self.expected_differences.push(DiffItem {
                category: DiffCategory::ExpectedDifference,
                harness: Some(key.to_owned()),
                field: "detected".to_owned(),
                host_a_value: ha.detected.to_string(),
                host_b_value: hb.detected.to_string(),
                summary: format!(
                    "{key} is installed on one host only ({}={}, {}={})",
                    self.a.host_id, ha.detected, self.b.host_id, hb.detected
                ),
            });
            return;
        }
        if !ha.detected {
            return;
        }

        self.compare_instructions(key, ha, hb);
        self.compare_mcp(key, ha, hb);
        self.compare_skills(key, ha, hb);
    }
}

impl CompareAcc<'_> {
    fn compare_shared_inventory(&mut self) {
        let shared_gap_a = has_surface_gap(self.a, None, "shared-skills");
        let shared_gap_b = has_surface_gap(self.b, None, "shared-skills");
        if shared_gap_a || shared_gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: None,
                field: "shared_skills".to_owned(),
                host_a_value: if shared_gap_a {
                    "unverified".to_owned()
                } else {
                    self.a.shared_skill_count.to_string()
                },
                host_b_value: if shared_gap_b {
                    "unverified".to_owned()
                } else {
                    self.b.shared_skill_count.to_string()
                },
                summary:
                    "shared skill comparison incomplete due to read/protection gap on one host"
                        .to_owned(),
            });
            return;
        }

        if self.a.shared_skill_count != self.b.shared_skill_count {
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: None,
                field: "shared_skill_count".to_owned(),
                host_a_value: self.a.shared_skill_count.to_string(),
                host_b_value: self.b.shared_skill_count.to_string(),
                summary: format!(
                    "shared skill inventory differs ({} on {} vs {} on {})",
                    self.a.shared_skill_count,
                    self.a.host_id,
                    self.b.shared_skill_count,
                    self.b.host_id
                ),
            });
        }
        if self.a.auto_skill_count != self.b.auto_skill_count
            || self.a.manual_skill_count != self.b.manual_skill_count
        {
            let val_a = format!(
                "{} auto / {} manual",
                self.a.auto_skill_count, self.a.manual_skill_count
            );
            let val_b = format!(
                "{} auto / {} manual",
                self.b.auto_skill_count, self.b.manual_skill_count
            );
            self.unexpected_drift.push(DiffItem {
                category: DiffCategory::UnexpectedDrift,
                harness: None,
                field: "skill_invocation_split".to_owned(),
                summary: format!(
                    "shared skill auto/manual split differs ({}: {val_a} vs {}: {val_b})",
                    self.a.host_id, self.b.host_id
                ),
                host_a_value: val_a,
                host_b_value: val_b,
            });
        }
    }
    fn compare_finding_counts(&mut self) {
        if self.a.finding_counts == self.b.finding_counts {
            return;
        }
        let coverage_gap_a = has_any_coverage_gap(self.a);
        let coverage_gap_b = has_any_coverage_gap(self.b);
        if coverage_gap_a || coverage_gap_b {
            self.unverified.push(DiffItem {
                category: DiffCategory::Unverified,
                harness: None,
                field: "finding_counts".to_owned(),
                host_a_value: if coverage_gap_a {
                    "unverified".to_owned()
                } else {
                    format_finding_counts(&self.a.finding_counts)
                },
                host_b_value: if coverage_gap_b {
                    "unverified".to_owned()
                } else {
                    format_finding_counts(&self.b.finding_counts)
                },
                summary:
                    "finding-count comparison incomplete due to read/parse/protection gap on one host"
                        .to_owned(),
            });
            return;
        }
        let val_a = format_finding_counts(&self.a.finding_counts);
        let val_b = format_finding_counts(&self.b.finding_counts);
        self.unexpected_drift.push(DiffItem {
            category: DiffCategory::UnexpectedDrift,
            harness: None,
            field: "finding_counts".to_owned(),
            summary: format!(
                "finding counts differ ({}: [{val_a}] vs {}: [{val_b}])",
                self.a.host_id, self.b.host_id
            ),
            host_a_value: val_a,
            host_b_value: val_b,
        });
    }
}

/// Compare two portable host receipts, separating unexpected drift from expected OS differences.
#[must_use]
pub fn compare_receipts(a: &ReceiptV1, b: &ReceiptV1) -> CompareReport {
    let any_public = a.redaction == RedactionMode::Public || b.redaction == RedactionMode::Public;
    let mut acc = CompareAcc {
        a,
        b,
        any_public,
        unexpected_drift: Vec::new(),
        expected_differences: Vec::new(),
        unverified: Vec::new(),
    };

    if any_public {
        acc.unverified.push(DiffItem {
            category: DiffCategory::Unverified,
            harness: None,
            field: "redaction".to_owned(),
            host_a_value: format!("{:?}", a.redaction).to_ascii_lowercase(),
            host_b_value: format!("{:?}", b.redaction).to_ascii_lowercase(),
            summary: "public-redacted receipts omit MCP names, skill names, and non-standard paths; compare --redact peer receipts for identifier-level verification".to_owned(),
        });
    }

    if a.os != b.os || a.arch != b.arch {
        acc.expected_differences.push(DiffItem {
            category: DiffCategory::ExpectedDifference,
            harness: None,
            field: "platform".to_owned(),
            host_a_value: format!("{}/{}", a.os, a.arch),
            host_b_value: format!("{}/{}", b.os, b.arch),
            summary: format!(
                "hosts run different platforms ({}/{} vs {}/{})",
                a.os, a.arch, b.os, b.arch
            ),
        });
    }

    acc.compare_shared_inventory();
    acc.compare_finding_counts();

    let all_keys: BTreeSet<&str> = a
        .harnesses
        .keys()
        .chain(b.harnesses.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        acc.compare_harness(key);
    }

    if !a.gaps.is_empty() || !b.gaps.is_empty() {
        acc.unverified.push(DiffItem {
            category: DiffCategory::Unverified,
            harness: None,
            field: "gaps".to_owned(),
            host_a_value: a.gaps.len().to_string(),
            host_b_value: b.gaps.len().to_string(),
            summary: format!(
                "unverified coverage gaps present ({} on {}, {} on {})",
                a.gaps.len(),
                a.host_id,
                b.gaps.len(),
                b.host_id
            ),
        });
    }

    CompareReport {
        host_a: a.host_id.clone(),
        host_b: b.host_id.clone(),
        captured_at_a: a.captured_at.clone(),
        captured_at_b: b.captured_at.clone(),
        os_a: a.os.clone(),
        os_b: b.os.clone(),
        unexpected_drift: acc.unexpected_drift,
        expected_differences: acc.expected_differences,
        unverified: acc.unverified,
    }
}

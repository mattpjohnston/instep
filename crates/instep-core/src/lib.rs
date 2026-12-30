#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

/// Schema identifier for portable host receipts.
pub const RECEIPT_SCHEMA_V1: &str = "instep.receipt/v1";

/// Schema identifier for scan reports.
pub const SCAN_SCHEMA_V1: &str = "instep.scan/v1";

/// Skill body line ceiling flagged as an activation-weight outlier.
pub const SKILL_BODY_LINE_CEILING: u64 = 500;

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
    OpenCode,
    Copilot,
    Grok,
    Cursor,
}

impl HarnessId {
    /// All supported harnesses in canonical display order.
    pub const ALL: [Self; 8] = [
        Self::Claude,
        Self::Codex,
        Self::Antigravity,
        Self::Pi,
        Self::OpenCode,
        Self::Copilot,
        Self::Grok,
        Self::Cursor,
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
        }
    }

    /// Whether this harness reads `~/.agents/skills` directly without per-skill links.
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
        )
    }

    /// Whether this harness also maintains its own global skill link directory that should stay aligned.
    #[must_use]
    pub const fn expects_dedicated_skill_links(self) -> bool {
        matches!(self, Self::Claude | Self::Antigravity)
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
            "unknown harness '{}'; expected one of: claude, codex, antigravity (agy), pi, opencode, copilot, grok, cursor",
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
}

/// Recorded coverage gap so missing evidence is never folded into zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnverifiedGap {
    pub harness: HarnessId,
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
    MissingSkill,
    MissingCodexManualPolicy,
    CrossHarnessRuleLeak,
    UnisolatedSkillInheritance,
    ProjectInstructionShadowed,
    BrokenSymlink,
    ScriptPayload,
    UnpinnedRunner,
    OversizedSkill,
}

impl FindingKind {
    /// Short terminal tag readable without colour.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::MissingSkill => "MISSING",
            Self::MissingCodexManualPolicy => "POLICY",
            Self::CrossHarnessRuleLeak | Self::UnisolatedSkillInheritance => "LEAK",
            Self::ProjectInstructionShadowed => "SHADOW",
            Self::BrokenSymlink => "BROKEN",
            Self::ScriptPayload => "SCRIPT",
            Self::UnpinnedRunner => "UNPINNED",
            Self::OversizedSkill => "SIZE",
        }
    }

    /// Stable machine key used in receipt finding counts.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::MissingSkill => "missing_skill",
            Self::MissingCodexManualPolicy => "missing_codex_manual_policy",
            Self::CrossHarnessRuleLeak => "cross_harness_rule_leak",
            Self::UnisolatedSkillInheritance => "unisolated_skill_inheritance",
            Self::ProjectInstructionShadowed => "project_instruction_shadowed",
            Self::BrokenSymlink => "broken_symlink",
            Self::ScriptPayload => "script_payload",
            Self::UnpinnedRunner => "unpinned_runner",
            Self::OversizedSkill => "oversized_skill",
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

/// Detected cross-harness compatibility leak or shadowing issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeakObservation {
    pub kind: FindingKind,
    pub severity: Severity,
    pub consumer: HarnessId,
    pub source_owner: Option<HarnessId>,
    pub path: String,
    pub bytes: u64,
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
    pub missing_shared_skills: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub estimated_turn0_tokens: u64,
    pub evidence: EvidenceGrade,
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
                        "manual skill '{}' lacks Codex agents/openai.yaml (allow_implicit_invocation: false)",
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

    if hs.detected && hs.harness.expects_dedicated_skill_links() {
        let missing: Vec<&str> = shared_names
            .iter()
            .copied()
            .filter(|name| !hs.dedicated_skills.contains(*name))
            .collect();
        if !missing.is_empty() {
            let sample: Vec<&str> = missing.iter().copied().take(5).collect();
            let suffix = if missing.len() > 5 {
                format!(", +{} more", missing.len().saturating_sub(5))
            } else {
                String::new()
            };
            findings.push(Finding {
                severity: Severity::High,
                kind: FindingKind::MissingSkill,
                harness: Some(hs.harness),
                resource: format!("{} skill(s)", missing.len()),
                summary: format!(
                    "{} is missing {} of {} shared skill(s) ({}{})",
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

    instructions_bytes
}

fn inspect_harness_budget(
    snapshot: &HostSnapshot,
    hs: &HarnessSnapshot,
    shared_names: &BTreeSet<&str>,
    stats: &SkillStats,
    findings: &mut Vec<Finding>,
) -> HarnessBudget {
    let instructions_bytes = collect_harness_findings(hs, shared_names, findings);

    let leak_bytes: u64 = snapshot
        .leaks
        .iter()
        .filter(|l| l.consumer == hs.harness)
        .map(|l| l.bytes)
        .sum();

    let (effective_auto_count, effective_auto_bytes) = if !hs.detected {
        (0, 0)
    } else if hs.harness.reads_shared_skills_natively() {
        (stats.auto_count, stats.auto_frontmatter_bytes)
    } else {
        let count = u64::try_from(
            snapshot
                .shared_skills
                .iter()
                .filter(|s| !s.manual_only && hs.dedicated_skills.contains(&s.name))
                .count(),
        )
        .unwrap_or(u64::MAX);
        let bytes = snapshot
            .shared_skills
            .iter()
            .filter(|s| !s.manual_only && hs.dedicated_skills.contains(&s.name))
            .map(|s| s.frontmatter_bytes)
            .sum();
        (count, bytes)
    };

    let manual_risk_bytes = if hs.detected {
        match hs.harness {
            HarnessId::Codex => snapshot
                .shared_skills
                .iter()
                .filter(|s| s.manual_only && !s.has_codex_manual_policy)
                .map(|s| s.frontmatter_bytes)
                .sum(),
            HarnessId::Grok | HarnessId::OpenCode | HarnessId::Cursor => {
                stats.manual_frontmatter_bytes
            }
            HarnessId::Claude | HarnessId::Antigravity | HarnessId::Pi | HarnessId::Copilot => 0,
        }
    } else {
        0
    };

    let total_est_bytes = instructions_bytes
        .saturating_add(leak_bytes)
        .saturating_add(effective_auto_bytes);

    HarnessBudget {
        harness: hs.harness,
        detected: hs.detected,
        instructions_bytes: instructions_bytes.saturating_add(leak_bytes),
        auto_skills_count: effective_auto_count,
        auto_skills_frontmatter_bytes: effective_auto_bytes,
        manual_skills_count: if hs.detected { stats.manual_count } else { 0 },
        manual_skills_risk_bytes: manual_risk_bytes,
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
        gap_count: u64::try_from(hs.gaps.len()).unwrap_or(u64::MAX),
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
    let mut all_gaps = Vec::new();
    for hs in &snapshot.harnesses {
        all_gaps.extend(hs.gaps.iter().cloned());
        budgets.push(inspect_harness_budget(
            snapshot,
            hs,
            &shared_names,
            &stats,
            &mut findings,
        ));
    }

    for leak in &snapshot.leaks {
        findings.push(Finding {
            severity: leak.severity,
            kind: leak.kind,
            harness: Some(leak.consumer),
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

    if let Some(skill) = shared {
        let has_dedicated = hs.dedicated_skills.contains(resource);
        let (grade, detail) = if hs.harness.expects_dedicated_skill_links() {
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
        } else if hs.harness.reads_shared_skills_natively() {
            let note = if hs.harness == HarnessId::Codex
                && skill.manual_only
                && !skill.has_codex_manual_policy
            {
                "reads ~/.agents/skills natively, but missing Codex agents/openai.yaml manual-only policy"
            } else {
                "reads ~/.agents/skills natively (not yet natively probed)"
            };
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
            harness_ok && (f.resource == resource || f.summary.contains(resource))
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
        let budget = report.harnesses.iter().find(|b| b.harness == hs.harness);
        let missing_shared_skills = if hs.detected && hs.harness.expects_dedicated_skill_links() {
            shared_names
                .iter()
                .copied()
                .filter(|name| !hs.dedicated_skills.contains(*name))
                .map(ToOwned::to_owned)
                .collect()
        } else {
            Vec::new()
        };

        let mut mcp_servers: Vec<String> = hs.mcp_servers.iter().map(|m| m.name.clone()).collect();
        mcp_servers.sort();

        harnesses.insert(
            hs.harness.as_str().to_owned(),
            ReceiptHarness {
                detected: hs.detected,
                instruction_paths: hs.instructions.iter().map(|i| i.path.clone()).collect(),
                instructions_bytes: budget.map_or(0, |b| b.instructions_bytes),
                dedicated_skill_count: u64::try_from(hs.dedicated_skills.len()).unwrap_or(u64::MAX),
                missing_shared_skills,
                mcp_servers,
                estimated_turn0_tokens: budget.map_or(0, |b| b.estimated_turn0_tokens),
                evidence: if hs.detected {
                    EvidenceGrade::OnDisk
                } else {
                    EvidenceGrade::Unverified
                },
            },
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
        gaps: report.gaps,
    }
}

fn compare_harness_entry(
    key: &str,
    a: &ReceiptV1,
    b: &ReceiptV1,
    unexpected_drift: &mut Vec<DiffItem>,
    expected_differences: &mut Vec<DiffItem>,
    unverified: &mut Vec<DiffItem>,
) {
    let (Some(ha), Some(hb)) = (a.harnesses.get(key), b.harnesses.get(key)) else {
        unverified.push(DiffItem {
            category: DiffCategory::Unverified,
            harness: Some(key.to_owned()),
            field: "presence".to_owned(),
            host_a_value: a.harnesses.contains_key(key).to_string(),
            host_b_value: b.harnesses.contains_key(key).to_string(),
            summary: format!("{key} was not recorded in both receipts"),
        });
        return;
    };

    if ha.detected != hb.detected {
        expected_differences.push(DiffItem {
            category: DiffCategory::ExpectedDifference,
            harness: Some(key.to_owned()),
            field: "detected".to_owned(),
            host_a_value: ha.detected.to_string(),
            host_b_value: hb.detected.to_string(),
            summary: format!(
                "{key} is installed on one host only ({}={}, {}={})",
                a.host_id, ha.detected, b.host_id, hb.detected
            ),
        });
        return;
    }
    if !ha.detected {
        return;
    }

    if ha.mcp_servers != hb.mcp_servers {
        unexpected_drift.push(DiffItem {
            category: DiffCategory::UnexpectedDrift,
            harness: Some(key.to_owned()),
            field: "mcp_servers".to_owned(),
            host_a_value: ha.mcp_servers.join(", "),
            host_b_value: hb.mcp_servers.join(", "),
            summary: format!(
                "{key} MCP servers differ ({}: [{}] vs {}: [{}])",
                a.host_id,
                ha.mcp_servers.join(", "),
                b.host_id,
                hb.mcp_servers.join(", ")
            ),
        });
    }

    if ha.dedicated_skill_count != hb.dedicated_skill_count {
        unexpected_drift.push(DiffItem {
            category: DiffCategory::UnexpectedDrift,
            harness: Some(key.to_owned()),
            field: "dedicated_skill_count".to_owned(),
            host_a_value: ha.dedicated_skill_count.to_string(),
            host_b_value: hb.dedicated_skill_count.to_string(),
            summary: format!(
                "{key} dedicated skills differ ({} on {} vs {} on {})",
                ha.dedicated_skill_count, a.host_id, hb.dedicated_skill_count, b.host_id
            ),
        });
    }

    if ha.missing_shared_skills != hb.missing_shared_skills {
        unexpected_drift.push(DiffItem {
            category: DiffCategory::UnexpectedDrift,
            harness: Some(key.to_owned()),
            field: "missing_shared_skills".to_owned(),
            host_a_value: ha.missing_shared_skills.len().to_string(),
            host_b_value: hb.missing_shared_skills.len().to_string(),
            summary: format!(
                "{key} missing shared skills differ ({} on {} vs {} on {})",
                ha.missing_shared_skills.len(),
                a.host_id,
                hb.missing_shared_skills.len(),
                b.host_id
            ),
        });
    }
}

/// Compare two portable host receipts, separating unexpected drift from expected OS differences.
#[must_use]
pub fn compare_receipts(a: &ReceiptV1, b: &ReceiptV1) -> CompareReport {
    let mut unexpected_drift = Vec::new();
    let mut expected_differences = Vec::new();
    let mut unverified = Vec::new();

    if a.os != b.os || a.arch != b.arch {
        expected_differences.push(DiffItem {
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

    if a.shared_skill_count != b.shared_skill_count {
        unexpected_drift.push(DiffItem {
            category: DiffCategory::UnexpectedDrift,
            harness: None,
            field: "shared_skill_count".to_owned(),
            host_a_value: a.shared_skill_count.to_string(),
            host_b_value: b.shared_skill_count.to_string(),
            summary: format!(
                "shared skill inventory differs ({} on {} vs {} on {})",
                a.shared_skill_count, a.host_id, b.shared_skill_count, b.host_id
            ),
        });
    }

    let all_keys: BTreeSet<&str> = a
        .harnesses
        .keys()
        .chain(b.harnesses.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        compare_harness_entry(
            key,
            a,
            b,
            &mut unexpected_drift,
            &mut expected_differences,
            &mut unverified,
        );
    }

    CompareReport {
        host_a: a.host_id.clone(),
        host_b: b.host_id.clone(),
        captured_at_a: a.captured_at.clone(),
        captured_at_b: b.captured_at.clone(),
        os_a: a.os.clone(),
        os_b: b.os.clone(),
        unexpected_drift,
        expected_differences,
        unverified,
    }
}

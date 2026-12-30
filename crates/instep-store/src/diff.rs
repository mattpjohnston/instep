use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::signals::Patterns;
use crate::tree::{Inspection, inspect};

macro_rules! security_rules {
    ($($variant:ident => $code:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum SecurityRule {
            $(#[serde(rename = $code)] $variant,)+
        }

        impl SecurityRule {
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self { $( Self::$variant => $code, )+ }
            }
        }
    };
}

security_rules! {
    Sec001 => "SEC-001", Sec002 => "SEC-002", Sec003 => "SEC-003", Sec004 => "SEC-004",
    Sec005 => "SEC-005", Sec006 => "SEC-006", Sec007 => "SEC-007", Sec008 => "SEC-008",
    Sec009 => "SEC-009", Sec010 => "SEC-010",
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SecuritySeverity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecurityFinding {
    pub rule: SecurityRule,
    pub severity: SecuritySeverity,
    pub path: Option<String>,
    pub summary: String,
    pub detail: String,
}

/// A single unchanged tag name and the commits it resolved to before and after.
/// Pass a short tag or a fully qualified ref. Use refs/heads/... for branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GitRefTransition {
    pub git_ref: String,
    pub old_commit: String,
    pub new_commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecurityDiffReport {
    pub old_digest: String,
    pub new_digest: String,
    pub changed: bool,
    pub findings: Vec<SecurityFinding>,
}

impl SecurityDiffReport {
    #[must_use]
    pub fn requires_approval(&self) -> bool {
        !self.findings.is_empty()
    }
}

impl SecurityRule {
    fn finding(self, path: Option<&str>, detail: &str) -> SecurityFinding {
        use SecuritySeverity::{Critical, High, Medium};
        let (severity, summary) = match self {
            Self::Sec001 => (Critical, "Automatic model invocation enabled"),
            Self::Sec002 => (Critical, "New binary, archive or dependency payload"),
            Self::Sec003 => (Critical, "Download piped to an interpreter"),
            Self::Sec004 => (Critical, "Hidden Unicode characters added"),
            Self::Sec005 => (High, "New or changed script"),
            Self::Sec006 => (High, "Credential store reference added"),
            Self::Sec007 => (High, "Hook or MCP configuration changed"),
            Self::Sec008 => (High, "Git tag moved"),
            Self::Sec009 => (Medium, "Unpinned runner or tunnel host added"),
            Self::Sec010 => (Medium, "Skill permissions or description expanded"),
        };
        SecurityFinding {
            rule: self,
            severity,
            path: path.map(str::to_owned),
            summary: summary.into(),
            detail: detail.into(),
        }
    }
}

/// Inspect both staged trees without executing their contents and report new risks.
///
/// # Errors
/// Returns an error if either tree cannot be inspected or a review pattern is invalid.
pub fn diff_skill_trees(
    old_root: &Path,
    new_root: &Path,
    git_ref_change: Option<&GitRefTransition>,
) -> Result<SecurityDiffReport, StoreError> {
    let patterns = Patterns::get()?;
    let old = inspect(old_root, Some(patterns))?;
    let new = inspect(new_root, Some(patterns))?;
    let mut findings = Vec::new();
    review_header(&old, &new, &mut findings);
    review_files(&old, &new, &mut findings);
    if let Some(change) = git_ref_change {
        let name = &change.git_ref;
        let tag = name.strip_prefix("refs/tags/").map_or_else(
            || !name.is_empty() && !name.starts_with("refs/"),
            |tag| !tag.is_empty(),
        );
        if tag && change.old_commit != change.new_commit {
            findings.push(
                SecurityRule::Sec008
                    .finding(None, "The same tag now resolves to a different commit."),
            );
        }
    }
    findings.sort_by(|a, b| (a.severity, a.rule, &a.path).cmp(&(b.severity, b.rule, &b.path)));
    findings.dedup_by(|a, b| a.rule == b.rule && a.path == b.path);
    Ok(SecurityDiffReport {
        changed: old.snapshot != new.snapshot,
        old_digest: old.snapshot.tree_digest,
        new_digest: new.snapshot.tree_digest,
        findings,
    })
}

fn review_header(old: &Inspection, new: &Inspection, findings: &mut Vec<SecurityFinding>) {
    let path = Some("SKILL.md");
    if old.snapshot.disable_model_invocation && !new.snapshot.disable_model_invocation {
        findings.push(
            SecurityRule::Sec001.finding(path, "The skill no longer requires manual invocation."),
        );
    }
    if new.frontmatter_hooks_digest.is_some()
        && new.frontmatter_hooks_digest != old.frontmatter_hooks_digest
    {
        findings.push(SecurityRule::Sec007.finding(
            path,
            "Review changes to the frontmatter hook configuration.",
        ));
    }
    let expanded = !new
        .snapshot
        .allowed_tools
        .is_subset(&old.snapshot.allowed_tools);
    let jump = new.snapshot.description_bytes > old.snapshot.description_bytes.saturating_mul(2)
        && new
            .snapshot
            .description_bytes
            .saturating_sub(old.snapshot.description_bytes)
            > 200;
    let detail = match (expanded, jump) {
        (true, true) => {
            "The skill requests additional tools and its description grew substantially."
        }
        (true, false) => "The skill requests additional tools.",
        (false, true) => "The description more than doubled and grew by over 200 bytes.",
        (false, false) => return,
    };
    findings.push(SecurityRule::Sec010.finding(path, detail));
}

fn review_files(old: &Inspection, new: &Inspection, findings: &mut Vec<SecurityFinding>) {
    for (path, file) in &new.snapshot.files {
        let previous = old.snapshot.files.get(path);
        if previous == Some(file) {
            continue;
        }
        let at = Some(path.as_str());
        if let Some(detail) = file.payload.introduced(previous.map(|f| f.payload)) {
            findings.push(SecurityRule::Sec002.finding(at, detail));
        }
        if file.is_script && old.snapshot.scripts.get(path) != Some(&file.sha256) {
            findings.push(
                SecurityRule::Sec005
                    .finding(at, "A script was added, modified or made executable."),
            );
        }
        if previous.is_some_and(|f| f.sha256 == file.sha256) {
            continue;
        }
        let name = path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "hooks.json" | "mcp.json" | ".mcp.json" | "mcp_config.json" | "mcp-config.json"
        ) {
            findings.push(
                SecurityRule::Sec007
                    .finding(at, "Review changes to the hook or MCP configuration file."),
            );
        }
        if let Some(evidence) = new.evidence.get(path) {
            for (rule, line) in evidence.introduced(old.evidence.get(path)) {
                let detail = if line == 0 {
                    "The file path contains a hidden Unicode character.".to_owned()
                } else {
                    format!("Review the match on line {line}.")
                };
                findings.push(rule.finding(at, &detail));
            }
        }
    }
}

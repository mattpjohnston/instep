use std::collections::BTreeSet;

use instep_core::{
    EvidenceGrade, FindingKind, HarnessId, HarnessSnapshot, HostSnapshot, InstructionEntry,
    McpExposure, McpServerEntry, McpTransport, RedactionMode, SkillEntry, compare_receipts,
    diagnose, explain, to_receipt,
};

fn base_snapshot(host_id: &str, os: &str) -> HostSnapshot {
    let skills = vec![
        SkillEntry {
            name: "rust-craft".to_owned(),
            canonical_path: "${HOME}/.agents/skills/rust-craft".to_owned(),
            manual_only: false,
            has_codex_manual_policy: false,
            frontmatter_bytes: 200,
            body_lines: 60,
            script_count: 0,
            has_unpinned_runner: false,
        },
        SkillEntry {
            name: "release-gate".to_owned(),
            canonical_path: "${HOME}/.agents/skills/release-gate".to_owned(),
            manual_only: true,
            has_codex_manual_policy: false,
            frontmatter_bytes: 160,
            body_lines: 80,
            script_count: 2,
            has_unpinned_runner: false,
        },
    ];

    let mut claude_skills = BTreeSet::new();
    claude_skills.insert("release-gate".to_owned());

    HostSnapshot {
        host_id: host_id.to_owned(),
        os: os.to_owned(),
        arch: "aarch64".to_owned(),
        captured_at: "2026-12-30T21:00:00Z".to_owned(),
        shared_skills: skills,
        harnesses: vec![
            HarnessSnapshot {
                harness: HarnessId::Claude,
                detected: true,
                instructions: vec![InstructionEntry {
                    path: "${HOME}/.claude/CLAUDE.md".to_owned(),
                    resolved_target: Some("${HOME}/.agents/AGENTS.md".to_owned()),
                    bytes: 4000,
                    grade: EvidenceGrade::OnDisk,
                    broken_symlink: false,
                }],
                dedicated_skills: claude_skills,
                reserved_dirs: BTreeSet::from(["synced".to_owned()]),
                broken_skill_links: Vec::new(),
                mcp_servers: vec![McpServerEntry {
                    name: "docs".to_owned(),
                    transport: McpTransport::Http,
                    exposure: McpExposure::Deferred,
                    enabled: true,
                }],
                gaps: Vec::new(),
            },
            HarnessSnapshot {
                harness: HarnessId::Codex,
                detected: true,
                instructions: vec![InstructionEntry {
                    path: "${HOME}/.codex/AGENTS.md".to_owned(),
                    resolved_target: Some("${HOME}/.agents/AGENTS.md".to_owned()),
                    bytes: 4000,
                    grade: EvidenceGrade::OnDisk,
                    broken_symlink: false,
                }],
                dedicated_skills: BTreeSet::new(),
                reserved_dirs: BTreeSet::from([".system".to_owned()]),
                broken_skill_links: Vec::new(),
                mcp_servers: vec![McpServerEntry {
                    name: "docs".to_owned(),
                    transport: McpTransport::Http,
                    exposure: McpExposure::Direct,
                    enabled: true,
                }],
                gaps: Vec::new(),
            },
        ],
        leaks: Vec::new(),
    }
}

#[test]
fn diagnose_catches_missing_claude_skill_and_missing_codex_manual_policy() {
    let snap = base_snapshot("laptop-a", "macos");
    let report = diagnose(&snap);

    assert!(report.has_actionable_findings());
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::MissingSkill
            && f.harness == Some(HarnessId::Claude)
            && f.summary.contains("rust-craft")
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::MissingCodexManualPolicy
            && f.harness == Some(HarnessId::Codex)
            && f.resource == "release-gate"
    }));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ScriptPayload)
    );
}

#[test]
fn explain_reports_on_disk_never_reported_for_filesystem_checks() {
    let snap = base_snapshot("laptop-a", "macos");
    let explanation = explain(&snap, "rust-craft", None);

    assert!(explanation.found_in_shared);
    let claude = explanation
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Claude);
    assert!(matches!(
        claude.map(|c| c.grade),
        Some(EvidenceGrade::Missing)
    ));

    let codex = explanation
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Codex);
    assert!(matches!(
        codex.map(|c| c.grade),
        Some(EvidenceGrade::OnDisk)
    ));
}

#[test]
fn receipt_redaction_and_cross_host_diff_separate_expected_from_drift() {
    let mac = base_snapshot("work-mbp", "macos");
    let mut linux = base_snapshot("dev-box", "linux");
    if let Some(claude) = linux
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Claude)
    {
        claude.mcp_servers.push(McpServerEntry {
            name: "community".to_owned(),
            transport: McpTransport::Http,
            exposure: McpExposure::Deferred,
            enabled: true,
        });
    }

    let pub_mac = to_receipt(&mac, RedactionMode::Public);
    assert_eq!(pub_mac.host_id, "macos-aarch64");

    let peer_mac = to_receipt(&mac, RedactionMode::Peer);
    let peer_linux = to_receipt(&linux, RedactionMode::Peer);
    assert_eq!(peer_mac.host_id, "work-mbp");

    let cmp = compare_receipts(&peer_mac, &peer_linux);
    assert!(cmp.has_unexpected_drift());
    assert!(
        cmp.unexpected_drift
            .iter()
            .any(|d| d.harness.as_deref() == Some("claude") && d.field == "mcp_servers")
    );
    assert!(
        cmp.expected_differences
            .iter()
            .any(|d| d.field == "platform")
    );
}

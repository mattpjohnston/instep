use std::collections::BTreeSet;

use instep_core::{
    EvidenceGrade, FindingKind, GapReason, HarnessId, HarnessSnapshot, HostSnapshot,
    InstructionEntry, LeakObservation, McpExposure, McpServerEntry, McpTransport, RedactionMode,
    Severity, SkillEntry, UnverifiedGap, compare_receipts, diagnose, explain, to_receipt,
};

fn make_harness(
    harness: HarnessId,
    inst_path: &str,
    dedicated: BTreeSet<String>,
    dedicated_only: Vec<SkillEntry>,
    reserved: BTreeSet<String>,
    mcp: Vec<McpServerEntry>,
) -> HarnessSnapshot {
    HarnessSnapshot {
        harness,
        detected: true,
        instructions: vec![InstructionEntry {
            path: inst_path.to_owned(),
            resolved_target: Some("${HOME}/.agents/AGENTS.md".to_owned()),
            bytes: 4000,
            grade: EvidenceGrade::OnDisk,
            broken_symlink: false,
        }],
        dedicated_skills: dedicated,
        dedicated_only_skills: dedicated_only,
        skill_overrides: Vec::new(),
        reserved_dirs: reserved,
        broken_skill_links: Vec::new(),
        mcp_servers: mcp,
        gaps: Vec::new(),
    }
}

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
    let agy_only = SkillEntry {
        name: "agy-only".to_owned(),
        canonical_path: "${HOME}/.gemini/config/skills/agy-only".to_owned(),
        manual_only: false,
        has_codex_manual_policy: false,
        frontmatter_bytes: 120,
        body_lines: 30,
        script_count: 0,
        has_unpinned_runner: false,
    };
    let docs_mcp = |exposure| {
        vec![McpServerEntry {
            name: "docs".to_owned(),
            transport: McpTransport::Http,
            exposure,
            enabled: true,
        }]
    };

    HostSnapshot {
        host_id: host_id.to_owned(),
        os: os.to_owned(),
        arch: "aarch64".to_owned(),
        captured_at: "2026-12-30T21:00:00Z".to_owned(),
        shared_skills: skills,
        harnesses: vec![
            make_harness(
                HarnessId::Claude,
                "${HOME}/.claude/CLAUDE.md",
                BTreeSet::from(["release-gate".to_owned()]),
                Vec::new(),
                BTreeSet::from(["synced".to_owned()]),
                docs_mcp(McpExposure::Deferred),
            ),
            make_harness(
                HarnessId::Codex,
                "${HOME}/.codex/AGENTS.md",
                BTreeSet::new(),
                Vec::new(),
                BTreeSet::from([".system".to_owned()]),
                docs_mcp(McpExposure::Direct),
            ),
            make_harness(
                HarnessId::Antigravity,
                "${HOME}/.gemini/GEMINI.md",
                BTreeSet::from(["release-gate".to_owned(), "agy-only".to_owned()]),
                vec![agy_only],
                BTreeSet::new(),
                Vec::new(),
            ),
        ],
        leaks: Vec::new(),
        host_gaps: Vec::new(),
    }
}

#[test]
fn diagnose_catches_missing_skills_codex_policy_dedicated_budget_and_unprobed_mcp_gaps() {
    let snap = base_snapshot("laptop-a", "macos");
    let report = diagnose(&snap);

    assert!(report.has_actionable_findings());
    assert!(report.has_unverified_gaps());
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::MissingSkill
            && f.harness == Some(HarnessId::Claude)
            && f.resource == "rust-craft"
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::MissingSkillMirror
            && f.harness == Some(HarnessId::Antigravity)
            && f.resource == "rust-craft"
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::MissingCodexManualPolicy
            && f.harness == Some(HarnessId::Codex)
            && f.resource == "release-gate"
    }));
    // Antigravity budget must include its dedicated-only auto skill (+1 skill, +120 B).
    let agy = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Antigravity);
    assert_eq!(agy.map(|h| h.auto_skills_count), Some(2));
    assert_eq!(agy.map(|h| h.auto_skills_frontmatter_bytes), Some(320));

    // Enabled MCP servers on Claude and Codex must surface explicit ProbeNotRun gaps.
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::Claude) && g.reason == GapReason::ProbeNotRun
        })
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| { g.harness == Some(HarnessId::Codex) && g.reason == GapReason::ProbeNotRun })
    );
}

#[test]
fn explain_handles_shared_dedicated_only_antigravity_mirror_and_exact_matching() {
    let snap = base_snapshot("laptop-a", "macos");
    let explanation = explain(&snap, "rust-craft", None);

    assert!(explanation.found_in_shared);
    let claude = explanation
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Claude);
    assert_eq!(claude.map(|c| c.grade), Some(EvidenceGrade::Missing));

    let codex = explanation
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Codex);
    assert_eq!(codex.map(|c| c.grade), Some(EvidenceGrade::OnDisk));

    let agy = explanation
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Antigravity);
    assert_eq!(agy.map(|a| a.grade), Some(EvidenceGrade::OnDisk));
    assert!(agy.is_some_and(|a| a.detail.contains("mirror")));

    let dedicated = explain(&snap, "agy-only", Some(HarnessId::Antigravity));
    assert!(!dedicated.found_in_shared);
    assert_eq!(
        dedicated.harnesses.first().map(|h| h.grade),
        Some(EvidenceGrade::OnDisk)
    );

    let substring = explain(&snap, "craft", None);
    assert_eq!(substring.related_findings.len(), 0);
}

#[test]
fn shadowed_project_instruction_does_not_inflate_startup_budget() {
    let mut snap = base_snapshot("laptop-a", "macos");
    snap.leaks.push(LeakObservation {
        kind: FindingKind::ProjectInstructionShadowed,
        severity: Severity::High,
        consumer: Some(HarnessId::Claude),
        source_owner: None,
        path: "${HOME}/repo/AGENTS.md".to_owned(),
        bytes: 8000,
        adds_startup_weight: false,
        summary: "CLAUDE.local.md shadows AGENTS.md".to_owned(),
        next_action: "import @AGENTS.md".to_owned(),
    });

    let report = diagnose(&snap);
    let claude = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Claude);
    assert_eq!(claude.map(|h| h.instructions_bytes), Some(4000));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ProjectInstructionShadowed)
    );
}

#[test]
fn opencode_serializes_as_opencode_without_hyphen() -> Result<(), Box<dyn std::error::Error>> {
    let serialized = serde_json::to_string(&HarnessId::OpenCode)?;
    assert_eq!(serialized, "\"opencode\"");
    let parsed: HarnessId = serde_json::from_str("\"opencode\"")?;
    assert_eq!(parsed, HarnessId::OpenCode);
    Ok(())
}

#[test]
fn public_redaction_strips_identifiers_paths_and_gap_surfaces_and_avoids_self_diff_drift()
-> Result<(), Box<dyn std::error::Error>> {
    let mut snap = base_snapshot("alice-corp-mbp", "macos");
    if let Some(claude) = snap
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Claude)
    {
        claude
            .dedicated_skills
            .insert("secret-alice-skill".to_owned());
        claude.mcp_servers.push(McpServerEntry {
            name: "https://alice-internal-token-mcp".to_owned(),
            transport: McpTransport::Http,
            exposure: McpExposure::Deferred,
            enabled: true,
        });
        claude.instructions.push(InstructionEntry {
            path: "/opt/corp-alice/CLAUDE.md".to_owned(),
            resolved_target: None,
            bytes: 120,
            grade: EvidenceGrade::OnDisk,
            broken_symlink: false,
        });
        claude.instructions.push(InstructionEntry {
            path: "${HOME}/.codex/private-client/AGENTS.md".to_owned(),
            resolved_target: None,
            bytes: 80,
            grade: EvidenceGrade::OnDisk,
            broken_symlink: false,
        });
        claude.gaps.push(UnverifiedGap {
            harness: Some(HarnessId::Claude),
            surface: "/opt/corp-alice/custom-secret-surface".to_owned(),
            reason: GapReason::ReadError,
            detail: "permission denied on /Users/alice/.claude.json".to_owned(),
        });
    }

    let pub_rec = to_receipt(&snap, RedactionMode::Public);
    assert_eq!(pub_rec.host_id, "macos-aarch64");
    let raw = serde_json::to_string(&pub_rec)?;
    for canary in [
        "alice-corp-mbp",
        "secret-alice-skill",
        "alice-internal-token-mcp",
        "corp-alice",
        "private-client",
        "custom-secret-surface",
        "/Users/alice",
    ] {
        assert!(
            !raw.contains(canary),
            "public receipt leaked '{canary}': {raw}"
        );
    }

    // Comparing public vs peer receipts from the SAME configuration must NOT report false drift.
    let peer_rec = to_receipt(&snap, RedactionMode::Peer);
    let cmp_self = compare_receipts(&pub_rec, &peer_rec);
    assert_eq!(cmp_self.unexpected_drift.len(), 0);
    assert!(cmp_self.unverified.iter().any(|d| d.field == "redaction"));
    Ok(())
}

#[test]
fn compare_receipts_catches_swaps_splits_counts_and_respects_surface_gaps() {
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
    if let Some(agy) = linux
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Antigravity)
    {
        agy.dedicated_skills.remove("agy-only");
        agy.dedicated_skills.insert("agy-other".to_owned());
    }
    // Flip one shared skill from manual to auto (same total shared_skill_count = 2).
    if let Some(skill) = linux
        .shared_skills
        .iter_mut()
        .find(|s| s.name == "release-gate")
    {
        skill.manual_only = false;
    }

    let peer_mac = to_receipt(&mac, RedactionMode::Peer);
    let peer_linux = to_receipt(&linux, RedactionMode::Peer);
    let cmp = compare_receipts(&peer_mac, &peer_linux);

    assert!(cmp.has_unexpected_drift());
    assert!(
        cmp.unexpected_drift
            .iter()
            .any(|d| d.field == "skill_invocation_split")
    );
    let swap = cmp
        .unexpected_drift
        .iter()
        .find(|d| d.harness.as_deref() == Some("antigravity") && d.field == "dedicated_skills");
    assert!(swap.is_some());
    assert_ne!(
        swap.map(|d| d.host_a_value.as_str()),
        swap.map(|d| d.host_b_value.as_str()),
        "equal-count skill swap must show distinct per-host values"
    );
    let findings_diff = cmp
        .unexpected_drift
        .iter()
        .find(|d| d.field == "finding_counts");
    assert!(findings_diff.is_some());
    assert_ne!(
        findings_diff.map(|d| d.host_a_value.as_str()),
        findings_diff.map(|d| d.host_b_value.as_str()),
        "finding_counts diff must display concrete per-host counts"
    );
}

#[test]
fn unreadable_skills_gap_suppresses_false_missing_and_false_diff_drift() {
    let mut clean_a = base_snapshot("box-a", "macos");
    clean_a.shared_skills.truncate(1);
    if let Some(c) = clean_a
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Claude)
    {
        c.dedicated_skills = BTreeSet::from(["rust-craft".to_owned()]);
    }
    if let Some(a) = clean_a
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Antigravity)
    {
        a.dedicated_skills = BTreeSet::from(["rust-craft".to_owned()]);
        a.dedicated_only_skills.clear();
    }

    let mut unreadable_b = clean_a.clone();
    unreadable_b.host_id = "box-b".to_owned();
    if let Some(c) = unreadable_b
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Claude)
    {
        c.dedicated_skills.clear();
        c.gaps.push(UnverifiedGap {
            harness: Some(HarnessId::Claude),
            surface: "skills".to_owned(),
            reason: GapReason::ReadError,
            detail: "permission denied".to_owned(),
        });
    }

    let cmp_unreadable = compare_receipts(
        &to_receipt(&clean_a, RedactionMode::Peer),
        &to_receipt(&unreadable_b, RedactionMode::Peer),
    );
    assert_eq!(cmp_unreadable.unexpected_drift.len(), 0);
    assert!(
        cmp_unreadable
            .unverified
            .iter()
            .any(|d| d.harness.as_deref() == Some("claude") && d.field == "dedicated_skills")
    );
}

#[test]
fn amp_hosted_skill_ceiling_flags_above_200_and_t3_aliases_parse()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!("amp".parse::<HarnessId>()?, HarnessId::Amp);
    assert_eq!("t3".parse::<HarnessId>()?, HarnessId::T3Code);
    assert_eq!("t3-code".parse::<HarnessId>()?, HarnessId::T3Code);
    assert_eq!("t3code".parse::<HarnessId>()?, HarnessId::T3Code);

    let shared_200: Vec<SkillEntry> = (0..200)
        .map(|i| SkillEntry {
            name: format!("skill-{i:03}"),
            canonical_path: format!("${{HOME}}/.agents/skills/skill-{i:03}"),
            manual_only: false,
            has_codex_manual_policy: false,
            frontmatter_bytes: 32,
            body_lines: 10,
            script_count: 0,
            has_unpinned_runner: false,
        })
        .collect();

    let mut snap = HostSnapshot {
        host_id: "amp-host".to_owned(),
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        captured_at: "2026-12-30T21:00:00Z".to_owned(),
        shared_skills: shared_200,
        harnesses: vec![
            make_harness(
                HarnessId::Amp,
                "${HOME}/.config/amp/AGENTS.md",
                BTreeSet::new(),
                Vec::new(),
                BTreeSet::new(),
                Vec::new(),
            ),
            make_harness(
                HarnessId::T3Code,
                "${HOME}/.t3/AGENTS.md",
                BTreeSet::new(),
                Vec::new(),
                BTreeSet::new(),
                Vec::new(),
            ),
        ],
        leaks: Vec::new(),
        host_gaps: Vec::new(),
    };

    // At exactly 200 skills, no HostedSkillCeiling finding should fire.
    let at_limit = diagnose(&snap);
    assert!(
        !at_limit
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::HostedSkillCeiling)
    );

    // Adding 1 Amp dedicated-only skill pushes discovered total to 201 -> fires HostedSkillCeiling.
    if let Some(amp) = snap
        .harnesses
        .iter_mut()
        .find(|h| h.harness == HarnessId::Amp)
    {
        amp.dedicated_only_skills.push(SkillEntry {
            name: "amp-extra".to_owned(),
            canonical_path: "${HOME}/.config/amp/skills/amp-extra".to_owned(),
            manual_only: false,
            has_codex_manual_policy: false,
            frontmatter_bytes: 32,
            body_lines: 10,
            script_count: 0,
            has_unpinned_runner: false,
        });
    }
    let over_limit = diagnose(&snap);
    assert!(over_limit.findings.iter().any(|f| {
        f.kind == FindingKind::HostedSkillCeiling && f.harness == Some(HarnessId::Amp)
    }));

    let why_amp = explain(&snap, "skill-000", Some(HarnessId::Amp));
    assert!(
        why_amp
            .harnesses
            .first()
            .is_some_and(|r| r.detail.contains("tiered skill discovery"))
    );
    let why_t3 = explain(&snap, "skill-000", Some(HarnessId::T3Code));
    assert!(
        why_t3
            .harnesses
            .first()
            .is_some_and(|r| r.detail.contains("T3 Code providers"))
    );
    Ok(())
}

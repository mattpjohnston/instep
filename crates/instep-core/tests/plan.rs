use std::collections::{BTreeMap, BTreeSet};

use instep_core::{
    HarnessId, HarnessSnapshot, HostFacts, HostSnapshot, InterpolationVars, LEDGER_SCHEMA_V1,
    LayerKind, ManifestInput, McpExposure, McpSpecTransport, OwnedKind, OwnedPath, OwnershipLedger,
    PLAN_SCHEMA_V1, PlanOp, PlanPaths, SkillEntry, build_plan, mcp_ledger_key, parse_manifest_toml,
    resolve_layers,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn harness_snapshot(harness: HarnessId, detected: bool) -> HarnessSnapshot {
    HarnessSnapshot {
        harness,
        detected,
        instructions: Vec::new(),
        dedicated_skills: BTreeSet::new(),
        dedicated_only_skills: Vec::new(),
        skill_overrides: Vec::new(),
        reserved_dirs: BTreeSet::new(),
        broken_skill_links: Vec::new(),
        mcp_servers: Vec::new(),
        gaps: Vec::new(),
    }
}

fn sample_snapshot(detected: &[HarnessId], shared_skills: Vec<SkillEntry>) -> HostSnapshot {
    let harnesses = HarnessId::ALL
        .into_iter()
        .map(|h| harness_snapshot(h, detected.contains(&h)))
        .collect();
    HostSnapshot {
        host_id: "fixture-host".to_owned(),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        captured_at: "2026-01-01T00:00:00Z".to_owned(),
        shared_skills,
        harnesses,
        leaks: Vec::new(),
        host_gaps: Vec::new(),
    }
}

fn shared_skill(name: &str, manual_only: bool, has_codex_manual_policy: bool) -> SkillEntry {
    SkillEntry {
        name: name.to_owned(),
        canonical_path: format!("${{HOME}}/.agents/skills/{name}"),
        manual_only,
        has_codex_manual_policy,
        frontmatter_bytes: 64,
        body_lines: 20,
        script_count: 0,
        has_unpinned_runner: false,
    }
}

fn assert_expected_mcp_ops(plan: &instep_core::ProjectionPlan) {
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::TomlSetMcp { file, harness: HarnessId::Codex, server_name, .. }
            if file == "/opt/custom-codex/config.toml" && server_name == "docs"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceSetMcp {
            file,
            harness: HarnessId::Pi,
            exposure: Some(McpExposure::Codemode),
            require_cas: false,
            use_server_url: false,
            ..
        } if file == "/opt/custom-pi/mcp.json"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsoncSetMcp {
            file,
            harness: HarnessId::Copilot,
            v2_servers_wrapper: false,
            amp_mcp_key: false,
            ..
        } if file == "/opt/custom-copilot/mcp-config.json"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsoncSetMcp {
            file,
            harness: HarnessId::OpenCode,
            v2_servers_wrapper: true,
            amp_mcp_key: false,
            ..
        } if file == "/home/dev/.config/opencode/opencode.json"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceSetMcp {
            file,
            harness: HarnessId::Claude,
            require_cas: true,
            use_server_url: false,
            ..
        } if file == "/home/dev/.claude.json"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceSetMcp {
            file,
            harness: HarnessId::Antigravity,
            require_cas: false,
            use_server_url: true,
            ..
        } if file == "/home/dev/.gemini/config/mcp_config.json"
    )));
}

#[test]
fn build_plan_projects_all_surfaces_honors_custom_paths_and_is_deterministic() -> TestResult {
    let manifest_toml = r#"
schema = "instep.manifest/v1"

hands_off = [
  "${HOME}/.claude/skills/keep-manual",
  "${HOME}/.cursor/mcp.json",
]

[instructions.global]
source = "${HOME}/.agents/AGENTS.md"
harnesses = ["claude", "codex"]
mode = "symlink"

[instructions.grok_seed]
source = "${HOME}/.agents/AGENTS.md"
targets = { grok = "${HOME}/.grok/AGENTS.md", claude = "${HOME}/.claude/skills/synced/blocked.md" }
mode = "seed-once"

[mcp.docs]
harnesses = ["claude", "codex", "grok", "opencode", "copilot", "antigravity", "pi", "cursor"]
exposure = "codemode"
[mcp.docs.transport]
kind = "http"
url = "https://docs.example.com/mcp"
header_env_refs = { Authorization = "DOCS_TOKEN" }

[compat.grok]
cursor_rules = false
claude_rules = false
"#;

    let manifest = parse_manifest_toml(manifest_toml, "profile.toml")?;
    let vars = InterpolationVars::with_home("/home/dev");
    let facts = HostFacts {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        host: "fixture-host".to_owned(),
        ..HostFacts::default()
    };
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest,
        }],
        &facts,
        &vars,
    )?;

    let snapshot = sample_snapshot(
        &[HarnessId::Claude, HarnessId::Codex, HarnessId::Antigravity],
        vec![
            shared_skill("rust-craft", false, false),
            shared_skill("release-deploy", true, false),
            shared_skill("keep-manual", false, false),
        ],
    );
    let paths = PlanPaths {
        home: "/home/dev".to_owned(),
        repo_root: None,
        codex_home: Some("/opt/custom-codex".to_owned()),
        pi_agent_dir: Some("/opt/custom-pi".to_owned()),
        copilot_home: Some("/opt/custom-copilot".to_owned()),
        opencode_config: Some("/home/dev/.config/opencode/opencode.json".to_owned()),
        amp_config: None,
        skill_dir_aliases: BTreeMap::new(),
    };

    let ledger = OwnershipLedger::empty();
    let plan_a = build_plan(&resolved, &snapshot, &ledger, &paths);
    let plan_b = build_plan(&resolved, &snapshot, &ledger, &paths);
    assert_eq!(plan_a, plan_b, "planner must be strictly deterministic");
    assert_eq!(plan_a.schema, PLAN_SCHEMA_V1);
    assert!(!plan_a.is_empty());

    assert_expected_mcp_ops(&plan_a);
    assert_expected_skips_and_sidecar(&plan_a);
    Ok(())
}

fn assert_expected_skips_and_sidecar(plan: &instep_core::ProjectionPlan) {
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteCodexManualSidecar { skill_name, dst, .. }
            if skill_name == "release-deploy"
                && dst == "/home/dev/.agents/skills/release-deploy/agents/openai.yaml"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::TomlSetCompat { file, harness: HarnessId::Grok, flag, enabled: false }
            if file == "/home/dev/.grok/config.toml" && flag == "compat.cursor.rules"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::TomlSetCompat { file, harness: HarnessId::Grok, flag, enabled: false }
            if file == "/home/dev/.grok/config.toml" && flag == "compat.claude.rules"
    )));
    assert!(!plan.ops.iter().any(|op| {
        op.target_path().contains("synced")
            || op.target_path() == "/home/dev/.claude/skills/keep-manual"
            || op.target_path() == "/home/dev/.cursor/mcp.json"
    }));
    for expected in [
        "/home/dev/.cursor/mcp.json",
        "/home/dev/.claude/skills/keep-manual",
        "/home/dev/.claude/skills/synced/blocked.md",
    ] {
        assert!(plan.skips.iter().any(|s| s.dst == expected));
    }
}

#[test]
fn build_plan_prunes_only_ledger_owned_removed_paths_and_keys() -> TestResult {
    let manifest = parse_manifest_toml("schema = \"instep.manifest/v1\"\n", "profile.toml")?;
    let vars = InterpolationVars::with_home("/home/dev");
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest,
        }],
        &HostFacts::default(),
        &vars,
    )?;

    let mut ledger = OwnershipLedger {
        schema: LEDGER_SCHEMA_V1.to_owned(),
        managed_paths: BTreeMap::from([(
            "/home/dev/.claude/skills/old-skill".to_owned(),
            OwnedPath {
                kind: OwnedKind::Symlink,
                target: Some("/home/dev/.agents/skills/old-skill".to_owned()),
                sha256: None,
                repo_root: None,
            },
        )]),
        managed_keys: BTreeMap::from([
            (
                "/home/dev/.claude.json".to_owned(),
                BTreeSet::from([mcp_ledger_key("old-claude-mcp")]),
            ),
            (
                "/home/dev/.codex/config.toml".to_owned(),
                BTreeSet::from([mcp_ledger_key("old-codex-mcp")]),
            ),
            (
                "/home/dev/.config/opencode/opencode.jsonc".to_owned(),
                BTreeSet::from([mcp_ledger_key("old-oc-mcp")]),
            ),
        ]),
        managed_key_digests: BTreeMap::new(),
        managed_key_scopes: BTreeMap::new(),
    };
    // Also ensure an owned reserved path in a tampered ledger is still skipped.
    ledger.managed_paths.insert(
        "/home/dev/.claude/skills/synced/cloud".to_owned(),
        OwnedPath {
            kind: OwnedKind::Symlink,
            target: Some("/elsewhere".to_owned()),
            sha256: None,
            repo_root: None,
        },
    );

    let snapshot = sample_snapshot(&[HarnessId::Claude, HarnessId::Codex], Vec::new());
    let plan = build_plan(
        &resolved,
        &snapshot,
        &ledger,
        &PlanPaths::with_home("/home/dev"),
    );

    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::RemoveManagedPath { dst, .. } if dst == "/home/dev/.claude/skills/old-skill"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceRemoveMcp { file, server_name, require_cas: true, .. }
            if file == "/home/dev/.claude.json" && server_name == "old-claude-mcp"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::TomlRemoveMcp { file, server_name, .. }
            if file == "/home/dev/.codex/config.toml" && server_name == "old-codex-mcp"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsoncRemoveMcp {
            file,
            server_name,
            v2_servers_wrapper: true,
            amp_mcp_key: false,
            ..
        } if file == "/home/dev/.config/opencode/opencode.jsonc" && server_name == "old-oc-mcp"
    )));
    assert!(
        !plan
            .ops
            .iter()
            .any(|op| op.target_path().contains("synced"))
    );

    // JSON round-trip preserves exact plan structure including McpSpecTransport.
    let round_trip: instep_core::ProjectionPlan =
        serde_json::from_str(&serde_json::to_string(&plan)?)?;
    assert_eq!(round_trip, plan);
    let _ = McpSpecTransport::Http {
        url: "https://example.com".to_owned(),
        header_env_refs: BTreeMap::new(),
    };
    Ok(())
}

#[test]
fn build_plan_anchors_repo_relative_paths_and_never_emits_unanchored_relative_ops() -> TestResult {
    let repo_manifest = parse_manifest_toml(
        r#"
schema = "instep.manifest/v1"
hands_off = ["IGNORED.md"]
[instructions.repo_guide]
source = ".agents/AGENTS.md"
targets = { claude = "CLAUDE.md", codex = "IGNORED.md" }
mode = "symlink"
"#,
        ".agents/manifest.toml",
    )?;
    let mut vars = InterpolationVars::with_home("/home/dev");
    vars.repo_root = Some("/work/my-repo".to_owned());
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Repo,
            label: ".agents/manifest.toml".to_owned(),
            manifest: repo_manifest,
        }],
        &HostFacts::default(),
        &vars,
    )?;

    let snapshot = sample_snapshot(&[HarnessId::Claude], Vec::new());
    let mut anchored_paths = PlanPaths::with_home("/home/dev");
    anchored_paths.repo_root = Some("/work/my-repo".to_owned());

    let plan = build_plan(
        &resolved,
        &snapshot,
        &OwnershipLedger::empty(),
        &anchored_paths,
    );
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::EnsureSymlink { dst, src, .. }
            if dst == "/work/my-repo/CLAUDE.md" && src == "/work/my-repo/.agents/AGENTS.md"
    )));
    assert!(
        plan.skips
            .iter()
            .any(|s| s.dst == "/work/my-repo/IGNORED.md")
    );

    // Without `repo_root`, relative repo paths MUST be skipped rather than emitted unanchored.
    let no_repo_plan = build_plan(
        &resolved,
        &snapshot,
        &OwnershipLedger::empty(),
        &PlanPaths::with_home("/home/dev"),
    );
    assert!(
        no_repo_plan.ops.is_empty(),
        "planner must never emit unanchored relative paths: {:?}",
        no_repo_plan.ops
    );
    assert!(
        no_repo_plan
            .skips
            .iter()
            .any(|s| s.reason.contains("cannot be anchored"))
    );
    Ok(())
}

#[test]
fn build_plan_projects_amp_jsonc_and_avoids_duplicating_t3_code_mcp() -> TestResult {
    let manifest = parse_manifest_toml(
        r#"
schema = "instep.manifest/v1"

[mcp.auto_shared]
[mcp.auto_shared.transport]
kind = "http"
url = "https://docs.example.com/mcp"

[mcp.t3_explicit]
harnesses = ["t3-code", "amp"]
[mcp.t3_explicit.transport]
kind = "stdio"
command = "/usr/local/bin/mcp-helper"
env_refs = ["HELPER_TOKEN"]
"#,
        "profile.toml",
    )?;
    let vars = InterpolationVars::with_home("/home/dev");
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest,
        }],
        &HostFacts::default(),
        &vars,
    )?;

    let snapshot = sample_snapshot(
        &[HarnessId::Claude, HarnessId::Amp, HarnessId::T3Code],
        Vec::new(),
    );
    let mut paths = PlanPaths::with_home("/home/dev");
    paths.amp_config = Some("/home/dev/.config/amp/settings.jsonc".to_owned());

    let plan = build_plan(&resolved, &snapshot, &OwnershipLedger::empty(), &paths);

    // Auto-targeted MCP projects to Claude and Amp (amp.mcpServers layout), but skips T3 Code
    // to prevent duplicating MCP ownership across T3 and its underlying providers.
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsoncSetMcp {
            file,
            harness: HarnessId::Amp,
            server_name,
            v2_servers_wrapper: false,
            amp_mcp_key: true,
            ..
        } if file == "/home/dev/.config/amp/settings.jsonc" && server_name == "auto_shared"
    )));
    assert!(!plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceSetMcp {
            harness: HarnessId::T3Code,
            server_name,
            ..
        } if server_name == "auto_shared"
    )));
    assert!(plan.skips.iter().any(|s| {
        s.dst == "/home/dev/.t3/userdata/settings.json#mcp:auto_shared"
            && s.reason.contains("T3 Code")
    }));

    // Explicit `harnesses = ["t3-code", "amp"]` projects to both Amp and T3 Code settings.json.
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::JsonKeySliceSetMcp {
            file,
            harness: HarnessId::T3Code,
            server_name,
            require_cas: false,
            ..
        } if file == "/home/dev/.t3/userdata/settings.json" && server_name == "t3_explicit"
    )));
    Ok(())
}

#[test]
fn t3_auto_target_projects_when_other_detected_providers_are_hands_off() -> TestResult {
    let manifest = parse_manifest_toml(
        r#"
schema = "instep.manifest/v1"
hands_off = ["${HOME}/.claude.json"]

[mcp.docs]
[mcp.docs.transport]
kind = "http"
url = "https://docs.example.com/mcp"
"#,
        "profile.toml",
    )?;
    let vars = InterpolationVars::with_home("/home/dev");
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest,
        }],
        &HostFacts::default(),
        &vars,
    )?;

    let snapshot = sample_snapshot(&[HarnessId::Claude, HarnessId::T3Code], Vec::new());
    let mut ledger = OwnershipLedger::empty();
    ledger.managed_keys.insert(
        "/home/dev/.t3/userdata/settings.json".to_owned(),
        BTreeSet::from([mcp_ledger_key("docs")]),
    );
    let plan = build_plan(
        &resolved,
        &snapshot,
        &ledger,
        &PlanPaths::with_home("/home/dev"),
    );

    assert!(
        plan.ops.iter().any(|op| matches!(
            op,
            PlanOp::JsonKeySliceSetMcp {
                file,
                harness: HarnessId::T3Code,
                server_name,
                ..
            } if file == "/home/dev/.t3/userdata/settings.json" && server_name == "docs"
        )),
        "T3 Code must receive auto-targeted MCP when all other detected providers are hands_off"
    );
    assert!(
        !plan
            .ops
            .iter()
            .any(|op| matches!(op, PlanOp::JsonKeySliceRemoveMcp { .. })),
        "existing managed T3 Code MCP entry must not be pruned when Claude is hands_off"
    );
    Ok(())
}

#[test]
fn plan_projects_files_and_portable_agents() -> TestResult {
    let manifest_raw = r#"
schema = "instep.manifest/v1"

[[files]]
id = "stacks-doc"
source = "${HOME}/dotfiles/agents/stacks.md"
target = "${HOME}/.agents/stacks.md"

[[files]]
id = "pi-settings"
source = "${HOME}/dotfiles/pi/templates/settings.json"
target = "${HOME}/.pi/agent/settings.json"
mode = "seed-once"

[agents.scout]
description = "Read-only scout: bounded checks"
instructions = "Return concise file and line evidence."
read_only = true

[agents.scout.models.claude]
model = "opus"
effort = "high"

[agents.scout.models.codex]
model = "gpt-6.3-astra"
effort = "high"
"#;
    let facts = HostFacts {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        distro: None,
        host: "mbp".to_owned(),
        profile: None,
        roles: BTreeSet::new(),
        harnesses_installed: BTreeSet::from([
            HarnessId::Claude,
            HarnessId::Codex,
            HarnessId::OpenCode,
        ]),
        env_set: BTreeSet::new(),
    };
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(manifest_raw, "profile.toml")?,
        }],
        &facts,
        &InterpolationVars::with_home("/home/dev"),
    )?;
    let snapshot = sample_snapshot(
        &[HarnessId::Claude, HarnessId::Codex, HarnessId::OpenCode],
        Vec::new(),
    );
    let plan = build_plan(
        &resolved,
        &snapshot,
        &OwnershipLedger::empty(),
        &PlanPaths::with_home("/home/dev"),
    );

    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::EnsureSymlink { dst, src, .. }
            if dst == "/home/dev/.agents/stacks.md" && src == "/home/dev/dotfiles/agents/stacks.md"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::SeedOnceFile { dst, .. } if dst == "/home/dev/.pi/agent/settings.json"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteManagedFile { dst, content, harness: Some(HarnessId::Claude), .. }
            if dst == "/home/dev/.claude/agents/scout.md"
                && content.contains("model: opus")
                && content.contains("disallowedTools: Edit, Write, NotebookEdit")
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteManagedFile { dst, content, harness: Some(HarnessId::Codex), .. }
            if dst == "/home/dev/.codex/agents/scout.toml"
                && content.contains("model = \"gpt-6.3-astra\"")
                && content.contains("sandbox_mode = \"read-only\"")
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteManagedFile { dst, content, harness: Some(HarnessId::OpenCode), .. }
            if dst == "/home/dev/.config/opencode/agents/scout.md"
                && content.contains("mode: subagent")
                && content.contains("write: false")
    )));
    Ok(())
}

#[test]
fn plan_unifies_materialized_skills_and_protects_immutable_store_sidecar() -> TestResult {
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml("schema = \"instep.manifest/v1\"\n", "profile.toml")?,
        }],
        &HostFacts::default(),
        &InterpolationVars::with_home("/home/dev"),
    )?;
    let snapshot = sample_snapshot(
        &[HarnessId::Claude, HarnessId::Codex, HarnessId::Antigravity],
        Vec::new(),
    );
    let materialized = vec![
        instep_core::MaterializedSkill {
            name: "rust-craft".to_owned(),
            source_path: "/home/dev/dotfiles/agents/skills/rust-craft".to_owned(),
            manual_only: true,
            has_codex_manual_policy: false,
            immutable_source: false,
            harnesses: Vec::new(),
            target: None,
            repo_root: None,
        },
        instep_core::MaterializedSkill {
            name: "store-manual".to_owned(),
            source_path: "/home/dev/.cache/instep/store/abc".to_owned(),
            manual_only: true,
            has_codex_manual_policy: false,
            immutable_source: true,
            harnesses: Vec::new(),
            target: None,
            repo_root: None,
        },
    ];
    let plan = instep_core::build_plan_with_skills(
        &resolved,
        &snapshot,
        &OwnershipLedger::empty(),
        &PlanPaths::with_home("/home/dev"),
        &materialized,
    );

    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::EnsureSymlink { dst, src, .. }
            if dst == "/home/dev/.agents/skills/rust-craft"
                && src == "/home/dev/dotfiles/agents/skills/rust-craft"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::EnsureSymlink { dst, src, harness: Some(HarnessId::Claude), .. }
            if dst == "/home/dev/.claude/skills/rust-craft"
                && src == "/home/dev/.agents/skills/rust-craft"
    )));
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteCodexManualSidecar { dst, skill_name, .. }
            if dst == "/home/dev/dotfiles/agents/skills/rust-craft/agents/openai.yaml"
                && skill_name == "rust-craft"
    )));
    assert!(plan.skips.iter().any(|s| {
        s.dst == "/home/dev/.cache/instep/store/abc/agents/openai.yaml"
            && s.reason.contains("immutable")
    }));
    Ok(())
}

#[test]
fn plan_merges_read_only_with_disallowed_tools_quotes_yaml_and_avoids_self_symlink() -> TestResult {
    let manifest_raw = r#"
schema = "instep.manifest/v1"

[agents.true]
description = "Read-only scout with Bash disabled"
instructions = "Inspect only."
read_only = true
disallowed_tools = ["Bash"]
"#;
    let facts = HostFacts {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        distro: None,
        host: "mbp".to_owned(),
        profile: None,
        roles: BTreeSet::new(),
        harnesses_installed: BTreeSet::from([
            HarnessId::Claude,
            HarnessId::Codex,
            HarnessId::OpenCode,
        ]),
        env_set: BTreeSet::new(),
    };
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(manifest_raw, "profile.toml")?,
        }],
        &facts,
        &InterpolationVars::with_home("/home/dev"),
    )?;
    let snapshot = sample_snapshot(
        &[HarnessId::Claude, HarnessId::Codex, HarnessId::OpenCode],
        Vec::new(),
    );
    let materialized = vec![instep_core::MaterializedSkill {
        name: "direct-claude".to_owned(),
        source_path: "/home/dev/dotfiles/skills/direct-claude".to_owned(),
        manual_only: false,
        has_codex_manual_policy: false,
        immutable_source: false,
        harnesses: vec![HarnessId::Claude],
        target: Some("/home/dev/.claude/skills".to_owned()),
        repo_root: None,
    }];
    let plan = instep_core::build_plan_with_skills(
        &resolved,
        &snapshot,
        &OwnershipLedger::empty(),
        &PlanPaths::with_home("/home/dev"),
        &materialized,
    );

    // Claude merges read_only + disallowed_tools and quotes YAML keyword name "true".
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteManagedFile { dst, content, harness: Some(HarnessId::Claude), .. }
            if dst == "/home/dev/.claude/agents/true.md"
                && content.contains("name: \"true\"")
                && content.contains("disallowedTools: Edit, Write, NotebookEdit, Bash")
    )));
    // OpenCode merges write, edit, bash into tools map.
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::WriteManagedFile { dst, content, harness: Some(HarnessId::OpenCode), .. }
            if dst == "/home/dev/.config/opencode/agents/true.md"
                && content.contains("write: false")
                && content.contains("edit: false")
                && content.contains("bash: false")
    )));
    // Codex cannot express per-tool disallowed_tools so emits an explicit skip instead of silently dropping it.
    assert!(plan.skips.iter().any(|s| {
        s.dst == "/home/dev/.codex/agents/true.toml" && s.reason.contains("disallowed_tools")
    }));
    // Custom target == ~/.claude/skills must link to real source, NEVER to itself!
    assert!(plan.ops.iter().any(|op| matches!(
        op,
        PlanOp::EnsureSymlink { dst, src, .. }
            if dst == "/home/dev/.claude/skills/direct-claude"
                && src == "/home/dev/dotfiles/skills/direct-claude"
    )));
    Ok(())
}

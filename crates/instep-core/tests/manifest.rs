use std::collections::{BTreeMap, BTreeSet};

use instep_core::{
    CompatRule, CompatSpec, HarnessId, HostFacts, InstructionRule, InterpolationVars, LayerKind,
    MANIFEST_SCHEMA_V1, ManifestError, ManifestFile, ManifestInput, McpExposure, McpServerSpec,
    McpSpecTransport, OverlayBlock, Predicate, PredicateLeaf, ProjectionMode, ResourceKind,
    SkillOrigin, SkillSourceSpec, Taint, expand_tokens, explain_layered_resource,
    parse_manifest_toml, resolve_layers,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_facts() -> HostFacts {
    HostFacts {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        distro: None,
        host: "studio-a".to_owned(),
        profile: Some("work".to_owned()),
        roles: BTreeSet::from(["dev".to_owned(), "gpu".to_owned()]),
        harnesses_installed: BTreeSet::from([HarnessId::Claude, HarnessId::Codex, HarnessId::Grok]),
        env_set: BTreeSet::from(["DOCS_TOKEN".to_owned(), "ORG_ID".to_owned()]),
    }
}

fn sample_vars() -> InterpolationVars {
    let mut vars = InterpolationVars::with_home("/Users/alice");
    vars.repo_root = Some("/Users/alice/repos/sample".to_owned());
    vars.bins
        .insert("uvx".to_owned(), "/opt/homebrew/bin/uvx".to_owned());
    vars.bins.insert(
        "python3.12".to_owned(),
        "/usr/local/bin/python3.12".to_owned(),
    );
    vars.bins
        .insert("my_tool-1".to_owned(), "/opt/bin/my_tool-1".to_owned());
    vars
}

const SIX_LAYER_L0_TOML: &str = r#"
schema = "instep.manifest/v1"

[instructions.global]
source = "${PROFILE_DIR}/AGENTS.md"
harnesses = ["claude", "codex"]
mode = "symlink"

[mcp.docs]
harnesses = ["claude", "codex"]
exposure = "deferred"
[mcp.docs.transport]
kind = "http"
url = "https://docs-l0.example/mcp"

[compat.grok]
cursor_rules = true

[[skills]]
id = "core-pack"
source = { kind = "git", url = "https://git.example/skills", ref = "v0" }
include = ["rust-craft"]
harnesses = ["claude", "codex"]

[[overlays]]
layer = "platform"
label = "macos-arm"
when = { os = ["macos"], arch = ["aarch64"] }
[overlays.mcp.docs]
harnesses = ["claude", "codex"]
[overlays.mcp.docs.transport]
kind = "http"
url = "https://docs-l1.example/mcp"
[overlays.compat.grok]
cursor_rules = false

[[overlays]]
layer = "profile"
label = "work-profile"
when = { profile = ["work"], role = ["dev"] }
[overlays.mcp.docs]
harnesses = ["claude", "codex"]
[overlays.mcp.docs.transport]
kind = "http"
url = "https://docs-l2.example/mcp"

[[overlays]]
layer = "platform"
label = "linux-only-overlay"
when = { os = ["linux"] }
[overlays.mcp.docs]
[overlays.mcp.docs.transport]
kind = "http"
url = "https://docs-linux-skipped.example/mcp"
"#;

const SIX_LAYER_L3_TOML: &str = r#"
schema = "instep.manifest/v1"
[mcp.docs]
harnesses = ["claude"]
[mcp.docs.transport]
kind = "stdio"
command = "${BIN:uvx}"
args = ["--config", "${LOCAL_DIR}/docs.json"]
env_refs = ["DOCS_TOKEN"]
"#;

const SIX_LAYER_L4_TOML: &str = r#"
schema = "instep.manifest/v1"
[instructions.repo_policy]
source = "${REPO_ROOT}/.agents/AGENTS.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
mode = "seed-once"
[mcp.docs]
harnesses = ["claude", "codex"]
[mcp.docs.transport]
kind = "http"
url = "https://docs-l4-repo.example/mcp"
"#;

const SIX_LAYER_L5_TOML: &str = r#"
schema = "instep.manifest/v1"
[mcp.docs]
harnesses = ["claude", "codex"]
enabled = false
[mcp.docs.transport]
kind = "http"
url = "https://docs-l5-repo-local.example/mcp"
"#;

fn six_layer_inputs() -> Result<Vec<ManifestInput>, ManifestError> {
    // Intentionally out of layer order to verify deterministic L0 -> L5 sorting.
    Ok(vec![
        ManifestInput {
            layer: LayerKind::RepoLocal,
            label: ".agents/manifest.local.toml".to_owned(),
            manifest: parse_manifest_toml(SIX_LAYER_L5_TOML, ".agents/manifest.local.toml")?,
        },
        ManifestInput {
            layer: LayerKind::LocalPrivate,
            label: "local.toml".to_owned(),
            manifest: parse_manifest_toml(SIX_LAYER_L3_TOML, "local.toml")?,
        },
        ManifestInput {
            layer: LayerKind::Repo,
            label: ".agents/manifest.toml".to_owned(),
            manifest: parse_manifest_toml(SIX_LAYER_L4_TOML, ".agents/manifest.toml")?,
        },
        ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(SIX_LAYER_L0_TOML, "profile.toml")?,
        },
    ])
}

#[test]
fn layer_kind_ordering_ranks_and_taint_lattice() {
    let ordered = [
        LayerKind::Base,
        LayerKind::Platform,
        LayerKind::Profile,
        LayerKind::LocalPrivate,
        LayerKind::Repo,
        LayerKind::RepoLocal,
    ];
    for (idx, layer) in ordered.iter().enumerate() {
        assert_eq!(usize::from(layer.rank()), idx);
    }
    assert!(LayerKind::Base < LayerKind::Platform);
    assert!(LayerKind::Platform < LayerKind::Profile);
    assert!(LayerKind::Profile < LayerKind::LocalPrivate);
    assert!(LayerKind::LocalPrivate < LayerKind::Repo);
    assert!(LayerKind::Repo < LayerKind::RepoLocal);

    assert_eq!(LayerKind::Base.as_str(), "base");
    assert_eq!(LayerKind::Platform.as_str(), "platform");
    assert_eq!(LayerKind::Profile.as_str(), "profile");
    assert_eq!(LayerKind::LocalPrivate.as_str(), "local-private");
    assert_eq!(LayerKind::Repo.as_str(), "repo");
    assert_eq!(LayerKind::RepoLocal.as_str(), "repo-local");

    assert_eq!(Taint::Tracked.join(Taint::Tracked), Taint::Tracked);
    assert_eq!(Taint::Tracked.join(Taint::LocalOnly), Taint::LocalOnly);
    assert_eq!(Taint::LocalOnly.join(Taint::Tracked), Taint::LocalOnly);
    assert_eq!(Taint::LocalOnly.join(Taint::LocalOnly), Taint::LocalOnly);
}

#[test]
fn six_layer_precedence_resolves_deterministically_with_full_shadow_history() -> TestResult {
    let resolved = resolve_layers(&six_layer_inputs()?, &sample_facts(), &sample_vars())?;

    let docs = resolved.mcp.get("docs").ok_or("missing docs mcp")?;
    assert_eq!(docs.provenance.winning_layer, LayerKind::RepoLocal);
    assert_eq!(docs.provenance.source_label, ".agents/manifest.local.toml");
    assert_eq!(docs.provenance.taint, Taint::Tracked);
    assert!(!docs.enabled);

    let shadow_layers: Vec<LayerKind> = docs.provenance.shadowed.iter().map(|s| s.layer).collect();
    assert_eq!(
        shadow_layers,
        vec![
            LayerKind::Base,
            LayerKind::Platform,
            LayerKind::Profile,
            LayerKind::LocalPrivate,
            LayerKind::Repo,
        ]
    );
    assert_eq!(
        docs.provenance.shadowed.get(3).map(|s| s.taint),
        Some(Taint::LocalOnly)
    );

    assert!(resolved.skipped_by_predicate.iter().any(|s| {
        s.kind == ResourceKind::Mcp
            && s.resource == "docs"
            && s.layer == LayerKind::Platform
            && s.source_label == "profile.toml#linux-only-overlay"
    }));

    let grok_cursor = resolved
        .compat
        .get(&HarnessId::Grok)
        .and_then(|m| m.get("cursor_rules"))
        .ok_or("missing grok cursor_rules")?;
    assert!(!grok_cursor.enabled);
    assert_eq!(grok_cursor.provenance.winning_layer, LayerKind::Platform);
    assert_eq!(grok_cursor.provenance.shadowed.len(), 1);

    let global_inst = resolved
        .instructions
        .get("global")
        .ok_or("missing global instruction")?;
    assert_eq!(
        global_inst
            .targets
            .get(&HarnessId::Claude)
            .map(String::as_str),
        Some("/Users/alice/.claude/CLAUDE.md")
    );
    assert_eq!(
        global_inst
            .targets
            .get(&HarnessId::Codex)
            .map(String::as_str),
        Some("/Users/alice/.codex/AGENTS.md")
    );

    let repo_inst = resolved
        .instructions
        .get("repo_policy")
        .ok_or("missing repo_policy")?;
    assert_eq!(repo_inst.mode, ProjectionMode::SeedOnce);
    assert_eq!(
        repo_inst
            .targets
            .get(&HarnessId::Claude)
            .map(String::as_str),
        Some("/Users/alice/repos/sample/CLAUDE.md")
    );
    Ok(())
}

#[test]
fn closed_predicates_evaluate_every_field_and_reject_unknown_or_nested_not() {
    let mut facts = sample_facts();
    facts.distro = Some("fedora".to_owned());

    let full_match = Predicate {
        os: Some(vec!["linux".to_owned(), "macos".to_owned()]),
        arch: Some(vec!["aarch64".to_owned()]),
        distro: Some(vec!["fedora".to_owned()]),
        host: Some(vec!["studio-a".to_owned()]),
        profile: Some(vec!["work".to_owned()]),
        role: Some(vec!["ops".to_owned(), "gpu".to_owned()]),
        harness_installed: Some(vec![HarnessId::Cursor, HarnessId::Claude]),
        env_set: Some(vec!["DOCS_TOKEN".to_owned(), "ORG_ID".to_owned()]),
        not: Some(Box::new(PredicateLeaf {
            os: Some(vec!["windows".to_owned()]),
            role: Some(vec!["ci".to_owned()]),
            ..PredicateLeaf::default()
        })),
    };
    assert!(full_match.matches(&facts));

    let missing_env = Predicate {
        env_set: Some(vec!["DOCS_TOKEN".to_owned(), "MISSING_VAR".to_owned()]),
        ..Predicate::default()
    };
    assert!(!missing_env.matches(&facts));

    let empty_env = Predicate {
        env_set: Some(Vec::new()),
        ..Predicate::default()
    };
    assert!(!empty_env.matches(&facts));

    let negated_hit = Predicate {
        os: Some(vec!["macos".to_owned()]),
        not: Some(Box::new(PredicateLeaf {
            host: Some(vec!["studio-a".to_owned()]),
            ..PredicateLeaf::default()
        })),
        ..Predicate::default()
    };
    assert!(!negated_hit.matches(&facts));

    let invalid_manifests = [
        r#"
schema = "instep.manifest/v1"
[mcp.bad]
when = { shell = ["zsh"] }
[mcp.bad.transport]
kind = "http"
url = "https://example.invalid"
"#,
        r#"
schema = "instep.manifest/v1"
[mcp.bad]
when = { not = { not = { os = ["windows"] } } }
[mcp.bad.transport]
kind = "http"
url = "https://example.invalid"
"#,
        r#"
schema = "instep.manifest/v1"
arbitrary_script = "echo nope"
"#,
    ];
    for raw in invalid_manifests {
        assert!(matches!(
            parse_manifest_toml(raw, "bad.toml"),
            Err(ManifestError::Parse { .. })
        ));
    }

    assert!(matches!(
        parse_manifest_toml("schema = \"instep.manifest/v99\"\n", "v99.toml"),
        Err(ManifestError::UnsupportedSchema { .. })
    ));
}

#[test]
fn interpolation_supports_only_six_token_families_and_fails_closed() -> TestResult {
    let vars = sample_vars();

    let (home_exp, used_local) = expand_tokens("${HOME}/.agents/AGENTS.md", &vars, false)?;
    assert_eq!(home_exp, "/Users/alice/.agents/AGENTS.md");
    assert!(!used_local);

    let (xdg_exp, used_local) = expand_tokens(
        "${XDG_CONFIG_HOME}:${XDG_DATA_HOME}:${XDG_STATE_HOME}:${XDG_CACHE_HOME}",
        &vars,
        false,
    )?;
    assert_eq!(
        xdg_exp,
        "/Users/alice/.config:/Users/alice/.local/share:/Users/alice/.local/state:/Users/alice/.cache"
    );
    assert!(!used_local);

    let (prof_exp, _) = expand_tokens("${PROFILE_DIR}/rules.md", &vars, false)?;
    assert_eq!(prof_exp, "/Users/alice/.config/instep/rules.md");

    let (repo_exp, _) = expand_tokens("${REPO_ROOT}/CLAUDE.md", &vars, false)?;
    assert_eq!(repo_exp, "/Users/alice/repos/sample/CLAUDE.md");

    let (bin_exp, _) = expand_tokens(
        "${BIN:uvx}|${BIN:python3.12}|${BIN:my_tool-1}",
        &vars,
        false,
    )?;
    assert_eq!(
        bin_exp,
        "/opt/homebrew/bin/uvx|/usr/local/bin/python3.12|/opt/bin/my_tool-1"
    );

    let (local_exp, used_local) = expand_tokens("${LOCAL_DIR}/personal-notes.md", &vars, true)?;
    assert_eq!(
        local_exp,
        "/Users/alice/.config/instep/local/personal-notes.md"
    );
    assert!(used_local);
    assert!(matches!(
        expand_tokens("${LOCAL_DIR}/personal-notes.md", &vars, false),
        Err(ManifestError::TaintViolation { .. })
    ));

    let no_repo = InterpolationVars::with_home("/Users/alice");
    assert!(matches!(
        expand_tokens("${REPO_ROOT}/CLAUDE.md", &no_repo, false),
        Err(ManifestError::UnresolvedToken { .. })
    ));
    assert!(matches!(
        expand_tokens("${BIN:missing}", &vars, false),
        Err(ManifestError::UnresolvedToken { .. })
    ));

    for bad in [
        "${USER}",
        "${AWS_SECRET_ACCESS_KEY}",
        "${}",
        "${HOME",
        "${HOME_${USER}}",
        "${BIN:}",
        "${BIN:..}",
        "${BIN:../sh}",
        "${BIN:foo/bar}",
        "${BIN:bad name}",
    ] {
        assert!(
            matches!(
                expand_tokens(bad, &vars, true),
                Err(ManifestError::UnknownToken { .. })
            ),
            "expected UnknownToken for '{bad}'"
        );
    }

    let mut tricky_vars = InterpolationVars::with_home("/Users/${USER}");
    tricky_vars.repo_root = Some("/repo".to_owned());
    let (non_recursive, _) = expand_tokens("${HOME}/file", &tricky_vars, false)?;
    assert_eq!(non_recursive, "/Users/${USER}/file");
    Ok(())
}

const TAINT_CASES: &[(LayerKind, &str)] = &[
    (
        LayerKind::Base,
        "schema = \"instep.manifest/v1\"\nlocal_only = true\n",
    ),
    (
        LayerKind::Base,
        r#"
schema = "instep.manifest/v1"
[instructions.leak]
source = "${LOCAL_DIR}/secret.md"
harnesses = ["claude"]
when = { os = ["linux"] }
"#,
    ),
    (
        LayerKind::Base,
        r#"
schema = "instep.manifest/v1"
[[overlays]]
layer = "local-private"
[overlays.compat.grok]
cursor_rules = false
"#,
    ),
    (
        LayerKind::Repo,
        r#"
schema = "instep.manifest/v1"
[[overlays]]
layer = "repo-local"
[overlays.instructions.escape_via_overlay]
source = "${HOME}/.agents/AGENTS.md"
targets = { claude = "${HOME}/.claude/CLAUDE.md" }
"#,
    ),
    (
        LayerKind::LocalPrivate,
        r#"
schema = "instep.manifest/v1"
[instructions.leak_repo]
source = "${LOCAL_DIR}/personal-notes.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
"#,
    ),
    (
        LayerKind::LocalPrivate,
        r#"
schema = "instep.manifest/v1"
[instructions.leak_relative]
source = "${LOCAL_DIR}/personal-notes.md"
targets = { claude = "CLAUDE.md" }
"#,
    ),
    (
        LayerKind::RepoLocal,
        r#"
schema = "instep.manifest/v1"
[[skills]]
id = "private-skills"
source = { kind = "local", path = "${LOCAL_DIR}/skills" }
target = "/Users/alice/repos/other/../sample/.agents/skills"
local_only = true
"#,
    ),
];

#[test]
fn taint_barrier_rejects_tracked_leaks_lower_overlays_and_repo_projections() -> TestResult {
    let facts = sample_facts();
    let vars = sample_vars();

    for (idx, (layer, raw)) in TAINT_CASES.iter().enumerate() {
        let manifest = parse_manifest_toml(raw, "case.toml")?;
        let res = resolve_layers(
            &[ManifestInput {
                layer: *layer,
                label: "case.toml".to_owned(),
                manifest,
            }],
            &facts,
            &vars,
        );
        assert!(
            matches!(res, Err(ManifestError::TaintViolation { .. })),
            "taint case {idx} should fail with TaintViolation, got {res:?}"
        );
    }

    let lower_overlay = parse_manifest_toml(
        "schema = \"instep.manifest/v1\"\n[[overlays]]\nlayer = \"base\"\n",
        "platform.toml",
    )?;
    assert!(matches!(
        resolve_layers(
            &[ManifestInput {
                layer: LayerKind::Platform,
                label: "platform.toml".to_owned(),
                manifest: lower_overlay,
            }],
            &facts,
            &vars,
        ),
        Err(ManifestError::InvalidOverlayLayer { .. })
    ));
    Ok(())
}

const PUBLIC_VIEW_BASE_TOML: &str = r#"
schema = "instep.manifest/v1"
hands_off = ["${HOME}/.claude/skills/synced"]
[instructions.global]
source = "${PROFILE_DIR}/AGENTS.md"
harnesses = ["claude"]
[mcp.shared_docs]
[mcp.shared_docs.transport]
kind = "http"
url = "https://public.example/mcp"
[mcp.overridden_by_repo]
[mcp.overridden_by_repo.transport]
kind = "http"
url = "https://base.example/mcp"
"#;

const PUBLIC_VIEW_LOCAL_TOML: &str = r#"
schema = "instep.manifest/v1"
hands_off = ["${LOCAL_DIR}/secret-vault"]
[instructions.global]
source = "${LOCAL_DIR}/private-notes.md"
harnesses = ["claude"]
[mcp.private_mcp]
[mcp.private_mcp.transport]
kind = "http"
url = "https://private-canary.internal/mcp"
[mcp.overridden_by_repo]
[mcp.overridden_by_repo.transport]
kind = "http"
url = "https://local-shadow-canary.internal/mcp"
[mcp.skipped_private]
when = { os = ["linux"] }
[mcp.skipped_private.transport]
kind = "http"
url = "https://skipped-private-canary.internal/mcp"
"#;

const PUBLIC_VIEW_REPO_TOML: &str = r#"
schema = "instep.manifest/v1"
[mcp.overridden_by_repo]
[mcp.overridden_by_repo.transport]
kind = "http"
url = "https://repo.example/mcp"
"#;

#[test]
fn public_view_strips_all_local_only_entries_layers_shadows_and_skips() -> TestResult {
    let resolved = resolve_layers(
        &[
            ManifestInput {
                layer: LayerKind::Base,
                label: "profile.toml".to_owned(),
                manifest: parse_manifest_toml(PUBLIC_VIEW_BASE_TOML, "profile.toml")?,
            },
            ManifestInput {
                layer: LayerKind::LocalPrivate,
                label: "local-secret-file.toml".to_owned(),
                manifest: parse_manifest_toml(PUBLIC_VIEW_LOCAL_TOML, "local-secret-file.toml")?,
            },
            ManifestInput {
                layer: LayerKind::Repo,
                label: ".agents/manifest.toml".to_owned(),
                manifest: parse_manifest_toml(PUBLIC_VIEW_REPO_TOML, ".agents/manifest.toml")?,
            },
        ],
        &sample_facts(),
        &sample_vars(),
    )?;

    let global = resolved
        .instructions
        .get("global")
        .ok_or("missing global")?;
    assert_eq!(global.provenance.winning_layer, LayerKind::LocalPrivate);
    assert_eq!(global.provenance.taint, Taint::LocalOnly);
    assert_eq!(global.provenance.shadowed.len(), 1);

    let public = resolved.public_view();
    assert!(!public.instructions.contains_key("global"));
    assert!(!public.mcp.contains_key("private_mcp"));
    assert!(public.mcp.contains_key("shared_docs"));
    let repo_mcp = public
        .mcp
        .get("overridden_by_repo")
        .ok_or("missing overridden_by_repo")?;
    assert_eq!(repo_mcp.provenance.shadowed.len(), 1);
    assert_eq!(
        repo_mcp.provenance.shadowed.first().map(|s| s.layer),
        Some(LayerKind::Base)
    );
    assert_eq!(public.hands_off.len(), 1);
    assert_eq!(public.skipped_by_predicate.len(), 0);

    let serialized = serde_json::to_string(&public)?;
    for canary in [
        "private-notes.md",
        "private-canary",
        "local-shadow-canary",
        "skipped-private-canary",
        "secret-vault",
        "local-secret-file.toml",
    ] {
        assert!(
            !serialized.contains(canary),
            "public_view leaked '{canary}': {serialized}"
        );
    }
    Ok(())
}

#[test]
fn l4_repo_sandbox_rejects_escapes_and_home_targets() -> TestResult {
    let facts = sample_facts();
    let vars = sample_vars();
    let escape_cases = [
        r#"
schema = "instep.manifest/v1"
[instructions.escape]
source = "${REPO_ROOT}/AGENTS.md"
targets = { claude = "${REPO_ROOT}/../escape.md" }
"#,
        r#"
schema = "instep.manifest/v1"
[instructions.reenter]
source = "${REPO_ROOT}/AGENTS.md"
targets = { claude = "${REPO_ROOT}/../sample/CLAUDE.md" }
"#,
        r#"
schema = "instep.manifest/v1"
[instructions.home_target]
source = "${REPO_ROOT}/AGENTS.md"
targets = { claude = "${HOME}/.claude/CLAUDE.md" }
"#,
        r#"
schema = "instep.manifest/v1"
[instructions.prefix_trick]
source = "${REPO_ROOT}/AGENTS.md"
targets = { claude = "/Users/alice/repos/sample-evil/CLAUDE.md" }
"#,
        r#"
schema = "instep.manifest/v1"
[instructions.src_escape]
source = "${HOME}/.agents/AGENTS.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
"#,
        r#"
schema = "instep.manifest/v1"
[[skills]]
id = "bad-local"
source = { kind = "local", path = "../outside-skills" }
"#,
        r#"
schema = "instep.manifest/v1"
[[skills]]
id = "bad-target"
source = { kind = "local", path = "${REPO_ROOT}/.agents/skills" }
target = "${HOME}/.claude/skills"
"#,
    ];

    for (idx, raw) in escape_cases.iter().enumerate() {
        let manifest = parse_manifest_toml(raw, "repo.toml")?;
        let res = resolve_layers(
            &[ManifestInput {
                layer: LayerKind::Repo,
                label: ".agents/manifest.toml".to_owned(),
                manifest,
            }],
            &facts,
            &vars,
        );
        assert!(
            matches!(res, Err(ManifestError::RepoSandboxViolation { .. })),
            "case {idx} should fail with RepoSandboxViolation, got {res:?}"
        );
    }

    let no_repo_vars = InterpolationVars::with_home("/Users/alice");
    let rel_repo = parse_manifest_toml(
        "schema = \"instep.manifest/v1\"\n[instructions.rel]\nsource = \".agents/AGENTS.md\"\ntargets = { claude = \"CLAUDE.md\" }\n",
        ".agents/manifest.toml",
    )?;
    assert!(matches!(
        resolve_layers(
            &[ManifestInput {
                layer: LayerKind::Repo,
                label: ".agents/manifest.toml".to_owned(),
                manifest: rel_repo,
            }],
            &facts,
            &no_repo_vars,
        ),
        Err(ManifestError::RepoSandboxViolation { .. })
    ));
    Ok(())
}

#[test]
fn l4_repo_sandbox_allows_in_repo_paths_and_bin_tokens_for_mcp() -> TestResult {
    let valid_repo = parse_manifest_toml(
        r#"
schema = "instep.manifest/v1"
[instructions.repo_rules]
source = ".agents/AGENTS.md"
targets = { claude = "${REPO_ROOT}/docs/../CLAUDE.md" }

[[skills]]
id = "repo-skills"
source = { kind = "local", path = "${REPO_ROOT}/.agents/skills" }
target = "${REPO_ROOT}/.claude/skills"

[mcp.repo_tool]
[mcp.repo_tool.transport]
kind = "stdio"
command = "${BIN:uvx}"
args = ["repo-mcp"]
"#,
        ".agents/manifest.toml",
    )?;
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Repo,
            label: ".agents/manifest.toml".to_owned(),
            manifest: valid_repo,
        }],
        &sample_facts(),
        &sample_vars(),
    )?;
    assert!(resolved.instructions.contains_key("repo_rules"));
    assert!(resolved.skills.contains_key("repo-skills"));
    assert!(resolved.mcp.contains_key("repo_tool"));
    Ok(())
}

fn http_mcp(url: &str, when: Option<Predicate>, exposure: Option<McpExposure>) -> McpServerSpec {
    McpServerSpec {
        transport: McpSpecTransport::Http {
            url: url.to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        harnesses: vec![HarnessId::Claude],
        exposure,
        enabled: true,
        when,
        local_only: false,
    }
}

fn sample_explain_manifest() -> ManifestFile {
    let linux_pred = Predicate {
        os: Some(vec!["linux".to_owned()]),
        ..Predicate::default()
    };
    let work_pred = Predicate {
        profile: Some(vec!["work".to_owned()]),
        ..Predicate::default()
    };
    ManifestFile {
        schema: MANIFEST_SCHEMA_V1.to_owned(),
        local_only: false,
        instructions: BTreeMap::from([(
            "main".to_owned(),
            InstructionRule {
                source: "${PROFILE_DIR}/AGENTS.md".to_owned(),
                targets: BTreeMap::new(),
                harnesses: vec![HarnessId::Claude],
                mode: ProjectionMode::Symlink,
                when: None,
                local_only: false,
            },
        )]),
        files: Vec::new(),
        agents: BTreeMap::new(),
        skills: vec![SkillSourceSpec {
            id: "pack-a".to_owned(),
            source: SkillOrigin::Git {
                url: "https://git.example/pack".to_owned(),
                git_ref: "v1".to_owned(),
                subpath: None,
            },
            include: vec!["rust-craft".to_owned()],
            exclude: Vec::new(),
            rename: BTreeMap::from([("rust-craft".to_owned(), "rust-pro".to_owned())]),
            harnesses: vec![HarnessId::Claude],
            target: None,
            when: None,
            local_only: false,
        }],
        mcp: BTreeMap::from([
            (
                "docs".to_owned(),
                http_mcp(
                    "https://base.example/mcp",
                    None,
                    Some(McpExposure::Deferred),
                ),
            ),
            (
                "linux_only".to_owned(),
                http_mcp("https://linux.example/mcp", Some(linux_pred), None),
            ),
        ]),
        compat: BTreeMap::from([(
            HarnessId::Grok,
            BTreeMap::from([(
                "cursor_rules".to_owned(),
                CompatSpec::Rule(Box::new(CompatRule {
                    enabled: false,
                    when: None,
                    local_only: false,
                })),
            )]),
        )]),
        hands_off: Vec::new(),
        overlays: vec![OverlayBlock {
            layer: LayerKind::Profile,
            label: Some("work".to_owned()),
            when: Some(work_pred),
            local_only: false,
            instructions: BTreeMap::new(),
            files: Vec::new(),
            agents: BTreeMap::new(),
            skills: Vec::new(),
            mcp: BTreeMap::from([(
                "docs".to_owned(),
                http_mcp("https://work.example/mcp", None, Some(McpExposure::Direct)),
            )]),
            compat: BTreeMap::new(),
            hands_off: Vec::new(),
        }],
    }
}

#[test]
fn explain_layered_resource_reports_winner_shadowed_and_predicate_skipped() -> TestResult {
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: sample_explain_manifest(),
        }],
        &sample_facts(),
        &sample_vars(),
    )?;

    let docs_report = explain_layered_resource(&resolved, "mcp:docs");
    assert!(docs_report.found);
    let first = docs_report.matches.first().ok_or("expected docs match")?;
    assert_eq!(first.winning_layer, LayerKind::Profile);
    assert_eq!(first.source_label, "profile.toml#work");
    assert_eq!(first.shadowed.len(), 1);
    assert_eq!(
        first.shadowed.first().map(|s| s.layer),
        Some(LayerKind::Base)
    );

    assert!(explain_layered_resource(&resolved, "pack-a").found);
    assert!(explain_layered_resource(&resolved, "rust-craft").found);
    assert!(explain_layered_resource(&resolved, "rust-pro").found);
    assert!(explain_layered_resource(&resolved, "compat:grok.cursor_rules").found);
    assert!(explain_layered_resource(&resolved, "cursor_rules").found);

    let skipped_report = explain_layered_resource(&resolved, "linux_only");
    assert!(!skipped_report.found);
    assert_eq!(skipped_report.skipped_by_predicate.len(), 1);
    assert_eq!(
        skipped_report
            .skipped_by_predicate
            .first()
            .map(|s| s.resource.as_str()),
        Some("linux_only")
    );
    Ok(())
}

#[test]
fn expanded_local_dir_path_and_relative_repo_root_cannot_bypass_taint() -> TestResult {
    // Tracked L0 referencing the expanded local_dir path instead of ${LOCAL_DIR} must fail closed.
    let expanded_leak = r#"
schema = "instep.manifest/v1"
[instructions.sneaky]
source = "${HOME}/.config/instep/local/secret.md"
harnesses = ["claude"]
"#;
    let err = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(expanded_leak, "profile.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(err, Err(ManifestError::TaintViolation { .. })));

    // Relative repo_root (".") must still enforce the LocalOnly -> repo barrier.
    let mut rel_vars = sample_vars();
    rel_vars.repo_root = Some(".".to_owned());
    let l3_to_rel_repo = r#"
schema = "instep.manifest/v1"
[instructions.leak]
source = "${LOCAL_DIR}/secret.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
"#;
    let rel_err = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::LocalPrivate,
            label: "local.toml".to_owned(),
            manifest: parse_manifest_toml(l3_to_rel_repo, "local.toml")?,
        }],
        &sample_facts(),
        &rel_vars,
    );
    assert!(matches!(rel_err, Err(ManifestError::TaintViolation { .. })));

    // L5 RepoLocal must also be workspace-sandboxed to ${REPO_ROOT}.
    let l5_escape = r#"
schema = "instep.manifest/v1"
[instructions.escape]
source = "${REPO_ROOT}/AGENTS.md"
targets = { claude = "${HOME}/.claude/CLAUDE.md" }
"#;
    let l5_err = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::RepoLocal,
            label: ".agents/manifest.local.toml".to_owned(),
            manifest: parse_manifest_toml(l5_escape, ".agents/manifest.local.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(
        l5_err,
        Err(ManifestError::RepoSandboxViolation { .. })
    ));

    // Changing only MCP harnesses and exposure produces distinct winning & shadowed provenance.
    let mcp_diff_toml = r#"
schema = "instep.manifest/v1"
[mcp.docs]
harnesses = ["claude"]
exposure = "deferred"
[mcp.docs.transport]
kind = "http"
url = "https://docs.example/mcp"

[[overlays]]
layer = "profile"
label = "work"
when = { profile = ["work"] }
[overlays.mcp.docs]
harnesses = ["claude", "codex"]
exposure = "direct"
[overlays.mcp.docs.transport]
kind = "http"
url = "https://docs.example/mcp"
"#;
    let resolved = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(mcp_diff_toml, "profile.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    )?;
    let report = explain_layered_resource(&resolved, "mcp:docs");
    let item = report.matches.first().ok_or("missing mcp:docs")?;
    let prev = item.shadowed.first().ok_or("missing shadowed mcp:docs")?;
    assert_ne!(item.summary, prev.summary);
    assert!(item.summary.contains("exposure=direct"));
    assert!(item.summary.contains("claude, codex"));
    assert!(prev.summary.contains("exposure=deferred"));
    assert_eq!(
        prev.value.get("exposure").and_then(|v| v.as_str()),
        Some("deferred")
    );
    Ok(())
}

#[test]
fn toml_parse_error_never_echoes_source_line_contents() {
    for raw in [
        "schema = \"instep.manifest/v1\"\nsecret_token = \"NEVER_ECHO_THIS_SECRET_999\" invalid\n",
        "schema = \"instep.manifest/v1\"\nlocal_only = \"NEVER_ECHO_THIS_SECRET_999\"\n",
    ] {
        let err = parse_manifest_toml(raw, "bad.toml");
        assert!(err.is_err());
        if let Err(e) = err {
            let rendered = e.to_string();
            assert!(
                !rendered.contains("NEVER_ECHO_THIS_SECRET_999"),
                "TOML parse error echoed raw source content: {rendered}"
            );
        }
    }
}

#[test]
fn shadowed_tracked_entry_sharing_l3_private_source_fails_closed() -> TestResult {
    let l0 = r#"
schema = "instep.manifest/v1"
[instructions.shared_doc]
source = "${HOME}/custom-private/secret.md"
harnesses = ["claude"]

[[overlays]]
layer = "profile"
label = "override-winner"
when = { profile = ["work"] }
[overlays.instructions.shared_doc]
source = "${PROFILE_DIR}/public.md"
harnesses = ["claude"]
"#;
    let l3 = r#"
schema = "instep.manifest/v1"
[instructions.private_doc]
source = "${HOME}/custom-private/secret.md"
harnesses = ["claude"]
"#;
    let err = resolve_layers(
        &[
            ManifestInput {
                layer: LayerKind::Base,
                label: "profile.toml".to_owned(),
                manifest: parse_manifest_toml(l0, "profile.toml")?,
            },
            ManifestInput {
                layer: LayerKind::LocalPrivate,
                label: "local.toml".to_owned(),
                manifest: parse_manifest_toml(l3, "local.toml")?,
            },
        ],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(err, Err(ManifestError::TaintViolation { .. })));
    Ok(())
}

#[test]
fn files_and_agents_resolve_with_predicates_taint_and_repo_sandbox() -> TestResult {
    let l0 = r#"
schema = "instep.manifest/v1"

[[files]]
id = "stacks-doc"
source = "${HOME}/dotfiles/agents/stacks.md"
target = "${HOME}/.agents/stacks.md"

[[files]]
id = "linux-only-helper"
source = "${HOME}/dotfiles/scripts/bg-compute"
target = "${HOME}/.local/bin/bg-compute"
when = { os = ["linux"] }

[agents.scout]
description = "Read-only scout for bounded questions."
instructions = "Answer with exact file and line references. Do not edit files."
read_only = true

[agents.scout.models.claude]
model = "opus"
effort = "high"

[agents.scout.models.codex]
model = "gpt-6.3-astra"
effort = "high"
"#;
    let l3 = r#"
schema = "instep.manifest/v1"

[[files]]
id = "local-notes"
source = "${LOCAL_DIR}/notes.md"
target = "${HOME}/.agents/notes.md"
mode = "seed-once"
"#;
    let resolved = resolve_layers(
        &[
            ManifestInput {
                layer: LayerKind::Base,
                label: "profile.toml".to_owned(),
                manifest: parse_manifest_toml(l0, "profile.toml")?,
            },
            ManifestInput {
                layer: LayerKind::LocalPrivate,
                label: "local.toml".to_owned(),
                manifest: parse_manifest_toml(l3, "local.toml")?,
            },
        ],
        &sample_facts(),
        &sample_vars(),
    )?;

    assert!(resolved.files.contains_key("stacks-doc"));
    assert!(!resolved.files.contains_key("linux-only-helper"));
    assert!(resolved.files.contains_key("local-notes"));
    assert!(resolved.agents.contains_key("scout"));
    assert!(explain_layered_resource(&resolved, "file:stacks-doc").found);
    assert!(explain_layered_resource(&resolved, "agent:scout").found);
    assert_eq!(
        explain_layered_resource(&resolved, "file:linux-only-helper")
            .skipped_by_predicate
            .len(),
        1
    );

    let public = resolved.public_view();
    assert!(public.files.contains_key("stacks-doc"));
    assert!(!public.files.contains_key("local-notes"));

    // Tracked L0 referencing ${LOCAL_DIR} in [[files]] must fail with TaintViolation.
    let bad_taint = r#"
schema = "instep.manifest/v1"
[[files]]
id = "leak"
source = "${LOCAL_DIR}/secret.md"
target = "${HOME}/.agents/leak.md"
"#;
    let err = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Base,
            label: "profile.toml".to_owned(),
            manifest: parse_manifest_toml(bad_taint, "profile.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(err, Err(ManifestError::TaintViolation { .. })));

    // L4 repo [[files]] escaping ${REPO_ROOT} must fail with RepoSandboxViolation.
    let bad_repo = r#"
schema = "instep.manifest/v1"
[[files]]
id = "escape"
source = "${REPO_ROOT}/docs/guide.md"
target = "${HOME}/.agents/escape.md"
"#;
    let err = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::Repo,
            label: ".agents/manifest.toml".to_owned(),
            manifest: parse_manifest_toml(bad_repo, ".agents/manifest.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(
        err,
        Err(ManifestError::RepoSandboxViolation { .. })
    ));
    Ok(())
}

#[test]
fn repo_local_local_only_skill_without_explicit_target_fails_taint_barrier() -> TestResult {
    let bad_l5_skill = r#"
schema = "instep.manifest/v1"
[[skills]]
id = "private-repo-skill"
local_only = true
source = { kind = "local", path = "${REPO_ROOT}/skills/private" }
"#;
    let err_l5 = resolve_layers(
        &[ManifestInput {
            layer: LayerKind::RepoLocal,
            label: ".agents/manifest.local.toml".to_owned(),
            manifest: parse_manifest_toml(bad_l5_skill, ".agents/manifest.local.toml")?,
        }],
        &sample_facts(),
        &sample_vars(),
    );
    assert!(matches!(err_l5, Err(ManifestError::TaintViolation { .. })));
    Ok(())
}

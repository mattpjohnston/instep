use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use instep_core::{
    HarnessId, JsoncMcpLayout, McpExposure, McpSpecTransport, OwnedKind, PLAN_SCHEMA_V1, PlanOp,
    ProjectionPlan,
};
use instep_edit::{
    ApplyHooks, EditError, TxStatus, apply_plan, filter_noop_ops, find_unfinished_tx,
    json_key_slice_remove_mcp, json_key_slice_set_mcp, jsonc_remove_mcp, jsonc_set_mcp,
    load_ledger, load_tx_journal, path_to_posix, resume_tx, rollback_tx, sha256_hex,
    toml_remove_mcp, toml_set_compat, toml_set_mcp,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

#[cfg(unix)]
fn make_symlink(src: &Path, dst: &Path) -> TestResult {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    std::os::unix::fs::symlink(src, dst)?;
    Ok(())
}

fn plan_from_ops(ops: Vec<PlanOp>) -> ProjectionPlan {
    ProjectionPlan {
        schema: PLAN_SCHEMA_V1.to_owned(),
        ops,
        skips: Vec::new(),
        repo_scopes: BTreeMap::new(),
    }
}

#[test]
fn toml_structural_edits_preserve_comments_projects_hooks_model_and_user_mcp() -> TestResult {
    let original = r#"# Global Codex configuration
model = "gpt-5.4" # pinned user model

[projects."/work/my-app"]
trust_level = "trusted"

[hooks.state]
last_checked = "2026-01-01T00:00:00Z"

# Hand-edited user MCP server
[mcp_servers.personal]
command = "/usr/local/bin/personal-mcp"
"#;

    let http_spec = McpSpecTransport::Http {
        url: "https://docs.example.com/mcp".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "DOCS_TOKEN".to_owned())]),
    };

    let after_add =
        toml_set_mcp(Some(original), "docs", &http_spec, true)?.ok_or("expected add")?;
    assert!(after_add.contains("# Global Codex configuration"));
    assert!(after_add.contains("model = \"gpt-5.4\" # pinned user model"));
    assert!(after_add.contains("[projects.\"/work/my-app\"]"));
    assert!(after_add.contains("[hooks.state]"));
    assert!(after_add.contains("# Hand-edited user MCP server"));
    assert!(after_add.contains("[mcp_servers.personal]"));
    assert!(after_add.contains("[mcp_servers.docs]"));
    assert!(after_add.contains("https://docs.example.com/mcp"));
    assert!(after_add.contains("DOCS_TOKEN"));

    // Second pass with identical spec is a strict no-op.
    assert!(toml_set_mcp(Some(&after_add), "docs", &http_spec, true)?.is_none());

    // Switching transport to stdio updates only `docs` and removes stale `url`/`env_http_headers`.
    let stdio_spec = McpSpecTransport::Stdio {
        command: "/opt/bin/uvx".to_owned(),
        args: vec!["mcp-docs".to_owned()],
        env_refs: vec!["DOCS_API_KEY".to_owned()],
    };
    let after_update =
        toml_set_mcp(Some(&after_add), "docs", &stdio_spec, false)?.ok_or("expected update")?;
    let parsed: toml_edit::DocumentMut = after_update.parse()?;
    let docs_tbl = parsed
        .get("mcp_servers")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("docs"))
        .and_then(|v| v.as_table())
        .ok_or("missing docs table")?;
    assert_eq!(
        docs_tbl.get("command").and_then(toml_edit::Item::as_str),
        Some("/opt/bin/uvx")
    );
    assert_eq!(
        docs_tbl.get("enabled").and_then(toml_edit::Item::as_bool),
        Some(false)
    );
    assert!(docs_tbl.get("url").is_none());
    assert!(toml_set_mcp(Some(&after_update), "docs", &stdio_spec, false)?.is_none());

    // Compat toggle preserves everything and converges cleanly.
    let after_compat =
        toml_set_compat(Some(&after_update), "cursor_rules", false)?.ok_or("expected compat")?;
    assert!(after_compat.contains("# Global Codex configuration"));
    assert!(after_compat.contains("[compat.cursor]"));
    assert!(toml_set_compat(Some(&after_compat), "compat.cursor.rules", false)?.is_none());

    // Removing owned `docs` leaves `personal`, `[projects]`, `[hooks.state]`, and comments intact.
    let after_rm = toml_remove_mcp(Some(&after_compat), "docs")?.ok_or("expected removal")?;
    assert!(after_rm.contains("[mcp_servers.personal]"));
    assert!(after_rm.contains("[hooks.state]"));
    assert!(!after_rm.contains("[mcp_servers.docs]"));
    assert!(toml_remove_mcp(Some(&after_rm), "docs")?.is_none());
    Ok(())
}

#[test]
fn jsonc_cst_preserves_comments_and_trailing_commas_for_opencode_and_copilot() -> TestResult {
    let opencode_raw = r#"{
  // User model preference
  "model": "claude-sonnet",
  /* Managed and hand-edited MCP section */
  "mcp": {
    "servers": {
      // Hand-edited personal server
      "personal": {
        "type": "remote",
        "url": "https://personal.example/mcp",
      },
    },
  },
}
"#;

    let stdio_spec = McpSpecTransport::Stdio {
        command: "/opt/bin/uvx".to_owned(),
        args: vec!["docs-mcp".to_owned(), "--stdio".to_owned()],
        env_refs: vec!["DOCS_KEY".to_owned()],
    };
    let oc_added = jsonc_set_mcp(
        Some(opencode_raw),
        "docs",
        &stdio_spec,
        true,
        JsoncMcpLayout::OpenCodeV2,
    )?
    .ok_or("expected opencode add")?;
    assert!(oc_added.contains("// User model preference"));
    assert!(oc_added.contains("/* Managed and hand-edited MCP section */"));
    assert!(oc_added.contains("// Hand-edited personal server"));
    assert!(oc_added.contains("\"type\": \"local\""));
    assert!(oc_added.contains("\"{env:DOCS_KEY}\""));
    // Verify valid JSONC and idempotent second call.
    let parse_opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    let oc_val: serde_json::Value = jsonc_parser::parse_to_serde_value(&oc_added, &parse_opts)?;
    assert_eq!(
        oc_val.pointer("/mcp/servers/docs/type"),
        Some(&serde_json::json!("local"))
    );
    assert_eq!(
        oc_val.pointer("/mcp/servers/docs/environment/DOCS_KEY"),
        Some(&serde_json::json!("{env:DOCS_KEY}"))
    );
    assert!(
        jsonc_set_mcp(
            Some(&oc_added),
            "docs",
            &stdio_spec,
            true,
            JsoncMcpLayout::OpenCodeV2,
        )?
        .is_none()
    );

    // Remove `docs` and verify `personal` + all comments survive.
    let oc_removed = jsonc_remove_mcp(Some(&oc_added), "docs", JsoncMcpLayout::OpenCodeV2)?
        .ok_or("expected opencode remove")?;
    assert!(oc_removed.contains("// User model preference"));
    assert!(oc_removed.contains("// Hand-edited personal server"));
    assert!(!oc_removed.contains("\"docs\""));
    let oc_after: serde_json::Value = jsonc_parser::parse_to_serde_value(&oc_removed, &parse_opts)?;
    assert!(
        oc_after
            .pointer("/mcp/servers/personal")
            .is_some_and(serde_json::Value::is_object)
    );
    assert!(jsonc_remove_mcp(Some(&oc_removed), "docs", JsoncMcpLayout::OpenCodeV2)?.is_none());
    Ok(())
}

#[test]
fn jsonc_cst_preserves_comments_and_trailing_commas_for_copilot() -> TestResult {
    let parse_opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    let copilot_raw = r#"{
  // Keep user's Copilot settings
  "mcpServers": {
    "existing": {
      "url": "https://existing.example/mcp",
    },
  },
}
"#;
    let http_spec = McpSpecTransport::Http {
        url: "https://remote.example/mcp".to_owned(),
        header_env_refs: BTreeMap::from([("X-Api-Key".to_owned(), "COPILOT_MCP_KEY".to_owned())]),
    };
    let cp_added = jsonc_set_mcp(
        Some(copilot_raw),
        "remote",
        &http_spec,
        true,
        JsoncMcpLayout::McpServers,
    )?
    .ok_or("expected copilot add")?;
    assert!(cp_added.contains("// Keep user's Copilot settings"));
    assert!(cp_added.contains("${COPILOT_MCP_KEY}"));
    assert!(
        jsonc_set_mcp(
            Some(&cp_added),
            "remote",
            &http_spec,
            true,
            JsoncMcpLayout::McpServers,
        )?
        .is_none()
    );
    let cp_val: serde_json::Value = jsonc_parser::parse_to_serde_value(&cp_added, &parse_opts)?;
    assert_eq!(
        cp_val.pointer("/mcpServers/existing/url"),
        Some(&serde_json::json!("https://existing.example/mcp"))
    );
    assert_eq!(
        cp_val.pointer("/mcpServers/remote/url"),
        Some(&serde_json::json!("https://remote.example/mcp"))
    );
    Ok(())
}

#[test]
fn json_key_slice_updates_claude_pi_antigravity_and_cursor_without_touching_oauth() -> TestResult {
    let claude_raw = r#"{
  "oauthToken": "SECRET_OAUTH_TOKEN_NEVER_TOUCH",
  "oauthAccount": { "email": "dev@example.com" },
  "numStartups": 42,
  "mcpServers": {
    "user_local": { "command": "/usr/local/bin/mine" }
  }
}"#;
    let http_spec = McpSpecTransport::Http {
        url: "https://docs.example.com/mcp".to_owned(),
        header_env_refs: BTreeMap::new(),
    };

    let claude_updated =
        json_key_slice_set_mcp(Some(claude_raw), "docs", &http_spec, None, true, false)?
            .ok_or("expected claude update")?;
    let claude_val: serde_json::Value = serde_json::from_str(&claude_updated)?;
    assert_eq!(
        claude_val.pointer("/oauthToken"),
        Some(&serde_json::json!("SECRET_OAUTH_TOKEN_NEVER_TOUCH"))
    );
    assert_eq!(
        claude_val.pointer("/oauthAccount/email"),
        Some(&serde_json::json!("dev@example.com"))
    );
    assert_eq!(
        claude_val.pointer("/numStartups"),
        Some(&serde_json::json!(42))
    );
    assert_eq!(
        claude_val.pointer("/mcpServers/user_local/command"),
        Some(&serde_json::json!("/usr/local/bin/mine"))
    );
    assert_eq!(
        claude_val.pointer("/mcpServers/docs/url"),
        Some(&serde_json::json!("https://docs.example.com/mcp"))
    );
    assert!(
        json_key_slice_set_mcp(Some(&claude_updated), "docs", &http_spec, None, true, false)?
            .is_none()
    );

    // Antigravity uses `serverUrl`.
    let agy_updated = json_key_slice_set_mcp(None, "docs", &http_spec, None, true, true)?
        .ok_or("expected agy update")?;
    let agy_val: serde_json::Value = serde_json::from_str(&agy_updated)?;
    assert_eq!(
        agy_val.pointer("/mcpServers/docs/serverUrl"),
        Some(&serde_json::json!("https://docs.example.com/mcp"))
    );
    assert!(agy_val.pointer("/mcpServers/docs/url").is_none());

    // Pi preserves `exposure`.
    let pi_updated = json_key_slice_set_mcp(
        None,
        "docs",
        &http_spec,
        Some(McpExposure::Codemode),
        true,
        false,
    )?
    .ok_or("expected pi update")?;
    let pi_val: serde_json::Value = serde_json::from_str(&pi_updated)?;
    assert_eq!(
        pi_val.pointer("/mcpServers/docs/exposure"),
        Some(&serde_json::json!("codemode"))
    );

    // Removing `docs` from Claude leaves `oauthToken` and `user_local` intact.
    let claude_removed =
        json_key_slice_remove_mcp(Some(&claude_updated), "docs")?.ok_or("expected remove")?;
    let claude_after: serde_json::Value = serde_json::from_str(&claude_removed)?;
    assert_eq!(
        claude_after.pointer("/oauthToken"),
        Some(&serde_json::json!("SECRET_OAUTH_TOKEN_NEVER_TOUCH"))
    );
    assert!(
        claude_after
            .pointer("/mcpServers/user_local")
            .is_some_and(serde_json::Value::is_object)
    );
    assert!(claude_after.pointer("/mcpServers/docs").is_none());
    Ok(())
}

#[cfg(unix)]
fn seed_reserved_skill_dirs(home: &Path) -> TestResult {
    write_file(&home.join(".claude/skills/synced/cloud.txt"), "cloud-owned")?;
    write_file(&home.join(".claude/skills/.trash/old.txt"), "trash-owned")?;
    write_file(
        &home.join(".claude/skills/.staging/tmp.txt"),
        "staging-owned",
    )?;
    write_file(&home.join(".codex/skills/.system/sys.txt"), "system-owned")?;
    write_file(
        &home.join(".claude/skills/user-custom/SKILL.md"),
        "user-owned",
    )?;
    Ok(())
}

#[cfg(unix)]
fn assert_reserved_skill_dirs_intact(home: &Path) {
    assert!(home.join(".claude/skills/synced/cloud.txt").is_file());
    assert!(home.join(".claude/skills/.trash/old.txt").is_file());
    assert!(home.join(".claude/skills/.staging/tmp.txt").is_file());
    assert!(home.join(".codex/skills/.system/sys.txt").is_file());
    assert!(home.join(".claude/skills/user-custom/SKILL.md").is_file());
}

#[test]
#[cfg(unix)]
fn symlinks_seed_once_conflicts_reserved_dirs_and_ledger_only_pruning() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let shared_skill = home.join(".agents/skills/clean-skill");
    write_file(&shared_skill.join("SKILL.md"), "# clean-skill\n")?;
    let policy_src = home.join(".agents/AGENTS.md");
    write_file(&policy_src, "# Shared policy\n")?;
    seed_reserved_skill_dirs(&home)?;

    let existing_seed_dst = home.join(".grok/AGENTS.md");
    write_file(&existing_seed_dst, "# Hand-edited Grok instructions\n")?;
    let fresh_seed_dst = home.join(".copilot/copilot-instructions.md");
    let unowned_regular = home.join(".claude/CLAUDE.md");
    write_file(&unowned_regular, "# My hand-written CLAUDE.md\n")?;

    let conflict_plan = plan_from_ops(vec![PlanOp::EnsureSymlink {
        dst: path_to_posix(&unowned_regular),
        src: path_to_posix(&policy_src),
        harness: Some(HarnessId::Claude),
        reason: "test conflict".to_owned(),
    }]);
    let conflict_err = apply_plan(&conflict_plan, &state, &home, false, &ApplyHooks::default());
    assert!(matches!(conflict_err, Err(EditError::Conflict { .. })));
    assert_eq!(
        fs::read_to_string(&unowned_regular)?,
        "# My hand-written CLAUDE.md\n"
    );

    let claude_skill_link = home.join(".claude/skills/clean-skill");
    let valid_plan = plan_from_ops(vec![
        PlanOp::EnsureSymlink {
            dst: path_to_posix(&claude_skill_link),
            src: path_to_posix(&shared_skill),
            harness: Some(HarnessId::Claude),
            reason: "project clean-skill".to_owned(),
        },
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&existing_seed_dst),
            src: path_to_posix(&policy_src),
            harness: Some(HarnessId::Grok),
            reason: "seed existing".to_owned(),
        },
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&fresh_seed_dst),
            src: path_to_posix(&policy_src),
            harness: Some(HarnessId::Copilot),
            reason: "seed fresh".to_owned(),
        },
    ]);

    let report = apply_plan(&valid_plan, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(report.applied_ops, 2);
    assert_eq!(
        fs::read_to_string(&existing_seed_dst)?,
        "# Hand-edited Grok instructions\n"
    );
    assert_eq!(fs::read_to_string(&fresh_seed_dst)?, "# Shared policy\n");
    assert!(
        fs::symlink_metadata(&claude_skill_link)?
            .file_type()
            .is_symlink()
    );

    // Strict second-apply idempotency: 0 ops planned, 0 ops executed, unchanged mtime.
    assert!(filter_noop_ops(&valid_plan, &home)?.is_empty());
    let mtime_before = fs::metadata(&fresh_seed_dst)?.modified()?;
    let second = apply_plan(&valid_plan, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(second.applied_ops, 0);
    assert!(second.txid.is_none());
    assert_eq!(fs::metadata(&fresh_seed_dst)?.modified()?, mtime_before);

    let ledger = load_ledger(&state)?;
    assert_eq!(
        ledger
            .managed_paths
            .get(&path_to_posix(&claude_skill_link))
            .map(|p| p.kind),
        Some(OwnedKind::Symlink)
    );
    assert_eq!(
        ledger
            .managed_paths
            .get(&path_to_posix(&fresh_seed_dst))
            .map(|p| p.kind),
        Some(OwnedKind::SeedOnce)
    );
    verify_prune_semantics(
        &home,
        &state,
        &claude_skill_link,
        &fresh_seed_dst,
        &unowned_regular,
    )?;
    assert_reserved_skill_dirs_intact(&home);
    Ok(())
}

#[cfg(unix)]
fn verify_prune_semantics(
    home: &Path,
    state: &Path,
    claude_skill_link: &Path,
    fresh_seed_dst: &Path,
    unowned_regular: &Path,
) -> TestResult {
    write_file(fresh_seed_dst, "# User customized copilot instructions\n")?;
    let prune_plan = plan_from_ops(vec![
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(claude_skill_link),
            reason: "prune removed skill".to_owned(),
        },
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(fresh_seed_dst),
            reason: "prune removed seed-once".to_owned(),
        },
    ]);
    apply_plan(&prune_plan, state, home, false, &ApplyHooks::default())?;
    assert!(fs::symlink_metadata(claude_skill_link).is_err());
    assert_eq!(
        fs::read_to_string(fresh_seed_dst)?,
        "# User customized copilot instructions\n"
    );
    let bogus_remove = plan_from_ops(vec![PlanOp::RemoveManagedPath {
        dst: path_to_posix(unowned_regular),
        reason: "should fail".to_owned(),
    }]);
    assert!(matches!(
        apply_plan(&bogus_remove, state, home, false, &ApplyHooks::default()),
        Err(EditError::UnownedPath { .. })
    ));
    Ok(())
}

#[cfg(unix)]
fn build_crash_test_plan(codex_cfg: &Path, grok_cfg: &Path, claude_json: &Path) -> ProjectionPlan {
    let spec = McpSpecTransport::Http {
        url: "https://docs.example.com/mcp".to_owned(),
        header_env_refs: BTreeMap::new(),
    };
    plan_from_ops(vec![
        PlanOp::TomlSetMcp {
            file: path_to_posix(codex_cfg),
            harness: HarnessId::Codex,
            server_name: "docs".to_owned(),
            spec: spec.clone(),
            enabled: true,
        },
        PlanOp::TomlSetCompat {
            file: path_to_posix(grok_cfg),
            harness: HarnessId::Grok,
            flag: "compat.cursor.rules".to_owned(),
            enabled: false,
        },
        PlanOp::JsonKeySliceSetMcp {
            file: path_to_posix(claude_json),
            harness: HarnessId::Claude,
            server_name: "docs".to_owned(),
            spec,
            exposure: None,
            enabled: true,
            use_server_url: false,
            require_cas: true,
        },
    ])
}

#[cfg(unix)]
fn run_crash_recovery_scenario(recover_with_resume: bool) -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let codex_cfg = home.join(".codex/config.toml");
    let grok_cfg = home.join(".grok/config.toml");
    let claude_json = home.join(".claude.json");
    let codex_orig = "# Codex original\nmodel = \"gpt-5.4\"\n";
    let grok_orig = "# Grok original\n";
    let claude_orig = r#"{"oauthToken":"WAL_SECRET_CANARY_999","mcpServers":{"keep":{"url":"https://keep.example"}}}"#;
    write_file(&codex_cfg, codex_orig)?;
    write_file(&grok_cfg, grok_orig)?;
    write_file(&claude_json, claude_orig)?;

    let plan = build_crash_test_plan(&codex_cfg, &grok_cfg, &claude_json);
    let crash_hooks = ApplyHooks {
        fail_after_op: Some(1),
        ..ApplyHooks::default()
    };
    let txid = match apply_plan(&plan, &state, &home, false, &crash_hooks) {
        Err(EditError::InjectedFailure {
            txid,
            completed_ops,
        }) => {
            assert_eq!(completed_ops, 1);
            txid
        }
        other => return Err(format!("expected InjectedFailure, got {other:?}").into()),
    };

    let tx_raw = fs::read_to_string(state.join("tx").join(format!("{txid}.json")))?;
    assert!(!tx_raw.contains("WAL_SECRET_CANARY_999"));
    let _: toml_edit::DocumentMut = fs::read_to_string(&codex_cfg)?.parse()?;
    let _: toml_edit::DocumentMut = fs::read_to_string(&grok_cfg)?.parse()?;
    let _: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
    assert_eq!(find_unfinished_tx(&state)?.as_deref(), Some(txid.as_str()));

    let blocked = apply_plan(&plan, &state, &home, false, &ApplyHooks::default());
    assert!(matches!(
        blocked,
        Err(EditError::UnfinishedTransaction { txid: ref id }) if id == &txid
    ));

    if recover_with_resume {
        let resumed = apply_plan(&plan, &state, &home, true, &ApplyHooks::default())?;
        assert!(resumed.resumed);
        assert_eq!(resumed.applied_ops, 2);
        assert_eq!(load_tx_journal(&state, &txid)?.status, TxStatus::Committed);
        assert!(filter_noop_ops(&plan, &home)?.is_empty());
        let claude_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
        assert_eq!(
            claude_val.pointer("/oauthToken"),
            Some(&serde_json::json!("WAL_SECRET_CANARY_999"))
        );
        assert_eq!(
            claude_val.pointer("/mcpServers/docs/url"),
            Some(&serde_json::json!("https://docs.example.com/mcp"))
        );
    } else {
        let rolled = rollback_tx(&state, &txid, &home)?;
        assert_eq!(rolled.status, TxStatus::RolledBack);
        assert_eq!(fs::read_to_string(&codex_cfg)?, codex_orig);
        assert_eq!(fs::read_to_string(&grok_cfg)?, grok_orig);
        let claude_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
        assert_eq!(
            claude_val.pointer("/oauthToken"),
            Some(&serde_json::json!("WAL_SECRET_CANARY_999"))
        );
        assert!(claude_val.pointer("/mcpServers/docs").is_none());
        assert!(
            claude_val
                .pointer("/mcpServers/keep")
                .is_some_and(serde_json::Value::is_object)
        );
        assert!(load_ledger(&state)?.managed_keys.is_empty());
        assert!(matches!(
            rollback_tx(&state, &txid, &home),
            Err(EditError::AlreadyRolledBack { .. })
        ));
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn crash_injection_recovers_cleanly_via_both_resume_and_rollback() -> TestResult {
    run_crash_recovery_scenario(true)?;
    run_crash_recovery_scenario(false)?;
    Ok(())
}

#[test]
fn claude_json_cas_detects_concurrent_external_writer_and_preserves_external_write() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let claude_json = home.join(".claude.json");

    write_file(
        &claude_json,
        r#"{"oauthToken":"INITIAL_TOKEN","mcpServers":{"keep":{"url":"https://keep.example"}}}"#,
    )?;

    let plan = plan_from_ops(vec![PlanOp::JsonKeySliceSetMcp {
        file: path_to_posix(&claude_json),
        harness: HarnessId::Claude,
        server_name: "docs".to_owned(),
        spec: McpSpecTransport::Http {
            url: "https://docs.example.com/mcp".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        exposure: None,
        enabled: true,
        use_server_url: false,
        require_cas: true,
    }]);

    let hook_fired = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_fired);
    let hooks = ApplyHooks {
        before_cas_swap: Some(Box::new(move |path: &Path| {
            hook_flag.store(true, Ordering::SeqCst);
            let _ = fs::write(
                path,
                r#"{"oauthToken":"REFRESHED_BY_LIVE_CLAUDE","mcpServers":{"keep":{"url":"https://keep.example"}}}"#,
            );
        })),
        ..ApplyHooks::default()
    };

    let res = apply_plan(&plan, &state, &home, false, &hooks);
    assert!(hook_fired.load(Ordering::SeqCst));
    assert!(matches!(res, Err(EditError::ConcurrentModification { .. })));

    // External writer's refreshed token MUST remain intact, un-clobbered by Instep!
    let live_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
    assert_eq!(
        live_val.pointer("/oauthToken"),
        Some(&serde_json::json!("REFRESHED_BY_LIVE_CLAUDE"))
    );
    assert!(live_val.pointer("/mcpServers/docs").is_none());
    Ok(())
}

#[test]
fn ordinary_folders_named_like_protected_files_accept_edits_and_rollback() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let src = home.join("source.md");
    write_file(&src, "# Policy\n")?;
    fs::create_dir_all(home.join(".envs/py/docs"))?;
    for dir in [".environments/dev/docs", ".envs/py/docs", ".envs"] {
        let dst = home.join(dir).join("AGENTS.md");
        let plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst),
            src: path_to_posix(&src),
            harness: None,
            reason: "ordinary folder".to_owned(),
        }]);
        let report = apply_plan(&plan, &state, &home, false, &ApplyHooks::default())?;
        assert_eq!(fs::read_to_string(&dst)?, "# Policy\n", "{dir}");
        assert!(filter_noop_ops(&plan, &home)?.ops.is_empty(), "{dir}");
        let txid = report.txid.ok_or("missing transaction")?;
        rollback_tx(&state, &txid, &home)?;
        assert!(!dst.exists(), "{dir}");
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn protected_credential_targets_are_refused_on_all_write_paths() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src_file = home.join(".agents").join("AGENTS.md");
    write_file(&src_file, "# Policy\n")?;

    let direct_targets = [
        home.join(".codex").join("auth.json"),
        home.join(".claude").join(".credentials.json"),
        home.join(".gemini").join("antigravity-oauth-token"),
        home.join(".config").join("mcp-auth.json"),
        home.join(".env"),
        home.join(".env.local"),
        home.join(".ssh").join("id_ed25519"),
        home.join(".aws").join("credentials"),
        home.join(".gnupg").join("trustdb.gpg"),
        home.join(".kube").join("config"),
        home.join(".KUBE").join("config"),
        home.join("certs").join("server.pem"),
        home.join("certs").join("private.key"),
        home.join("certs").join("bundle.p12"),
        home.join("certs").join("bundle.pfx"),
        home.join(".ssh").join("id_rsa"),
        home.join(".ssh").join("id_ecdsa"),
    ];

    for target in &direct_targets {
        let plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
            dst: path_to_posix(target),
            src: path_to_posix(&src_file),
            harness: None,
            reason: "protected test".to_owned(),
        }]);
        assert!(
            matches!(
                filter_noop_ops(&plan, &home),
                Err(EditError::ProtectedTarget { .. })
            ),
            "expected ProtectedTarget for {}",
            target.display()
        );
        assert!(
            matches!(
                apply_plan(&plan, &state, &home, false, &ApplyHooks::default()),
                Err(EditError::ProtectedTarget { .. })
            ),
            "expected apply ProtectedTarget for {}",
            target.display()
        );
    }

    // Symlink redirect to a protected credential store must also be refused.
    let auth_real = home.join(".codex").join("auth.json");
    write_file(&auth_real, "AUTH_CANARY_DO_NOT_OVERWRITE")?;
    let evil_link = home.join(".codex").join("config.toml");
    make_symlink(&auth_real, &evil_link)?;

    let redirect_plan = plan_from_ops(vec![PlanOp::TomlSetCompat {
        file: path_to_posix(&evil_link),
        harness: HarnessId::Codex,
        flag: "compat.cursor.rules".to_owned(),
        enabled: false,
    }]);
    assert!(matches!(
        apply_plan(&redirect_plan, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::ProtectedTarget { .. })
    ));
    assert_eq!(
        fs::read_to_string(&auth_real)?,
        "AUTH_CANARY_DO_NOT_OVERWRITE"
    );

    // Non-key-slice writes to `.claude.json` are refused as ProtectedTarget.
    let claude_json = home.join(".claude.json");
    write_file(&claude_json, r#"{"oauthToken":"KEEP"}"#)?;
    let bad_claude = plan_from_ops(vec![PlanOp::EnsureSymlink {
        dst: path_to_posix(&claude_json),
        src: path_to_posix(&src_file),
        harness: Some(HarnessId::Claude),
        reason: "must refuse symlink over .claude.json".to_owned(),
    }]);
    assert!(matches!(
        apply_plan(&bad_claude, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::ProtectedTarget { .. })
    ));

    // Symlinked ancestor directory redirecting into ~/.ssh is refused even when leaf does not exist yet.
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir)?;
    let evil_dir = home.join(".claude").join("linked_dir");
    make_symlink(&ssh_dir, &evil_dir)?;
    let via_ancestor = plan_from_ops(vec![PlanOp::SeedOnceFile {
        dst: path_to_posix(&evil_dir.join("injected.md")),
        src: path_to_posix(&src_file),
        harness: None,
        reason: "ancestor symlink escape".to_owned(),
    }]);
    assert!(matches!(
        apply_plan(&via_ancestor, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::ProtectedTarget { .. })
    ));
    assert!(!ssh_dir.join("injected.md").exists());
    Ok(())
}

#[test]
fn toml_without_trailing_newline_and_claude_rollback_preserving_post_apply_oauth_refresh()
-> TestResult {
    // Comment-only TOML without trailing newline must still parse cleanly after adding an MCP server.
    let no_nl = "# Comment without trailing newline";
    let http_spec = McpSpecTransport::Http {
        url: "https://docs.example.com/mcp".to_owned(),
        header_env_refs: BTreeMap::new(),
    };
    let rendered = toml_set_mcp(Some(no_nl), "docs", &http_spec, true)?.ok_or("expected edit")?;
    let parsed: toml_edit::DocumentMut = rendered.parse()?;
    assert!(parsed.get("mcp_servers").is_some());
    assert!(rendered.contains("# Comment without trailing newline"));

    // Rollback of a committed `~/.claude.json` key-slice edit preserves OAuth tokens refreshed AFTER apply.
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let claude_json = home.join(".claude.json");
    write_file(
        &claude_json,
        r#"{"oauthToken":"TOKEN_V1","mcpServers":{"keep":{"command":"/bin/ok"}}}"#,
    )?;
    // Tx 1 establishes Instep ownership of `docs` at old URL.
    let old_spec = McpSpecTransport::Http {
        url: "https://old.example".to_owned(),
        header_env_refs: BTreeMap::new(),
    };
    let plan_v1 = plan_from_ops(vec![PlanOp::JsonKeySliceSetMcp {
        file: path_to_posix(&claude_json),
        harness: HarnessId::Claude,
        server_name: "docs".to_owned(),
        spec: old_spec,
        exposure: None,
        enabled: true,
        use_server_url: false,
        require_cas: true,
    }]);
    apply_plan(&plan_v1, &state, &home, false, &ApplyHooks::default())?;

    // Tx 2 updates owned `docs` to new URL.
    let plan = plan_from_ops(vec![PlanOp::JsonKeySliceSetMcp {
        file: path_to_posix(&claude_json),
        harness: HarnessId::Claude,
        server_name: "docs".to_owned(),
        spec: http_spec,
        exposure: None,
        enabled: true,
        use_server_url: false,
        require_cas: true,
    }]);
    let applied = apply_plan(&plan, &state, &home, false, &ApplyHooks::default())?;
    let txid = applied.txid.ok_or("expected txid")?;

    // Live Claude refreshes its OAuth token after apply.
    let mut live: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
    if let Some(obj) = live.as_object_mut() {
        obj.insert(
            "oauthToken".to_owned(),
            serde_json::Value::String("TOKEN_V2_AFTER_APPLY".to_owned()),
        );
    }
    write_file(&claude_json, &serde_json::to_string_pretty(&live)?)?;

    // Rollback restores ONLY `mcpServers.docs` back to old URL while keeping `TOKEN_V2_AFTER_APPLY`!
    rollback_tx(&state, &txid, &home)?;
    let after: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
    assert_eq!(
        after.pointer("/oauthToken"),
        Some(&serde_json::json!("TOKEN_V2_AFTER_APPLY"))
    );
    assert_eq!(
        after.pointer("/mcpServers/docs/url"),
        Some(&serde_json::json!("https://old.example"))
    );
    assert!(
        after
            .pointer("/mcpServers/keep")
            .is_some_and(serde_json::Value::is_object)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Regressions for all 7 security, WAL, rollback, crash, prune, CAS & path fixes
// ---------------------------------------------------------------------------

#[test]
#[cfg(unix)]
fn claude_json_source_direct_and_symlink_refused_for_seed_once_and_symlink() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let claude_json = home.join(".claude.json");
    write_file(&claude_json, r#"{"oauthToken":"OAUTH_EXFIL_CANARY_42"}"#)?;

    let hop1 = home.join(".agents").join("alias-to-claude.json");
    let hop2 = home.join(".agents").join("double-alias.json");
    make_symlink(&claude_json, &hop1)?;
    make_symlink(&hop1, &hop2)?;

    let dst_seed = home.join(".codex").join("AGENTS.md");
    let dst_link = home.join(".claude").join("CLAUDE.md");

    for src in [&claude_json, &hop1, &hop2] {
        let seed_plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst_seed),
            src: path_to_posix(src),
            harness: Some(HarnessId::Codex),
            reason: "exfil seed-once".to_owned(),
        }]);
        assert!(matches!(
            filter_noop_ops(&seed_plan, &home),
            Err(EditError::ProtectedTarget { .. })
        ));
        assert!(matches!(
            apply_plan(&seed_plan, &state, &home, false, &ApplyHooks::default()),
            Err(EditError::ProtectedTarget { .. })
        ));
        assert!(
            !dst_seed.exists(),
            "zero bytes may be copied from .claude.json"
        );

        let link_plan = plan_from_ops(vec![PlanOp::EnsureSymlink {
            dst: path_to_posix(&dst_link),
            src: path_to_posix(src),
            harness: Some(HarnessId::Claude),
            reason: "exfil symlink".to_owned(),
        }]);
        assert!(matches!(
            filter_noop_ops(&link_plan, &home),
            Err(EditError::ProtectedTarget { .. })
        ));
        assert!(matches!(
            apply_plan(&link_plan, &state, &home, false, &ApplyHooks::default()),
            Err(EditError::ProtectedTarget { .. })
        ));
        assert!(fs::symlink_metadata(&dst_link).is_err());
    }
    Ok(())
}

fn assert_state_dir_secret_free(state: &Path, forbidden: &[&str]) -> TestResult {
    let mut files = Vec::new();
    let ledger_path = state.join("ledger.json");
    if ledger_path.is_file() {
        files.push(ledger_path);
    }
    let tx_dir = state.join("tx");
    if tx_dir.is_dir() {
        for entry in fs::read_dir(&tx_dir)? {
            let path = entry?.path();
            if path.is_file() {
                files.push(path);
            }
        }
    }
    assert!(
        !files.is_empty(),
        "expected WAL/ledger artifacts in state_dir"
    );
    for file in files {
        let raw = fs::read_to_string(&file)?;
        for secret in forbidden {
            assert!(
                !raw.contains(secret),
                "forbidden string '{secret}' leaked into {}: {raw}",
                file.display()
            );
        }
    }
    Ok(())
}

fn four_harness_set_mcp_ops(
    opencode_cfg: &Path,
    codex_cfg: &Path,
    pi_cfg: &Path,
    claude_cfg: &Path,
    server_name: &str,
    spec: &McpSpecTransport,
) -> Vec<PlanOp> {
    vec![
        PlanOp::JsoncSetMcp {
            file: path_to_posix(opencode_cfg),
            harness: HarnessId::OpenCode,
            server_name: server_name.to_owned(),
            spec: spec.clone(),
            enabled: true,
            v2_servers_wrapper: true,
            amp_mcp_key: false,
        },
        PlanOp::TomlSetMcp {
            file: path_to_posix(codex_cfg),
            harness: HarnessId::Codex,
            server_name: server_name.to_owned(),
            spec: spec.clone(),
            enabled: true,
        },
        PlanOp::JsonKeySliceSetMcp {
            file: path_to_posix(pi_cfg),
            harness: HarnessId::Pi,
            server_name: server_name.to_owned(),
            spec: spec.clone(),
            exposure: None,
            enabled: true,
            use_server_url: false,
            require_cas: false,
        },
        PlanOp::JsonKeySliceSetMcp {
            file: path_to_posix(claude_cfg),
            harness: HarnessId::Claude,
            server_name: server_name.to_owned(),
            spec: spec.clone(),
            exposure: None,
            enabled: true,
            use_server_url: false,
            require_cas: true,
        },
    ]
}

#[test]
fn wal_and_ledger_never_contain_secrets_and_unowned_servers_are_never_overwritten() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let opencode_cfg = home.join(".config/opencode/opencode.jsonc");
    let codex_cfg = home.join(".codex/config.toml");
    let pi_cfg = home.join(".pi/agent/mcp.json");
    let claude_cfg = home.join(".claude.json");

    let opencode_orig = "{\n  // Secret user server\n  \"mcp\": { \"servers\": { \"personal\": { \"type\": \"remote\", \"url\": \"https://priv.example\", \"headers\": { \"Authorization\": \"Bearer TOP_SECRET_HEADER_999\" } } } }\n}\n";
    let codex_orig = "[mcp_servers.personal]\nurl = \"https://priv.example\"\nhttp_headers = { Authorization = \"Bearer TOP_SECRET_HEADER_999\" }\n";
    let pi_orig = r#"{"apiKey":"UNRELATED_PI_SECRET","mcpServers":{"personal":{"url":"https://priv.example","headers":{"Authorization":"Bearer TOP_SECRET_HEADER_999"}}}}"#;
    let claude_orig = r#"{"oauthToken":"CLAUDE_OAUTH_SECRET_999","mcpServers":{"personal":{"url":"https://priv.example","headers":{"Authorization":"Bearer TOP_SECRET_HEADER_999"}}}}"#;

    write_file(&opencode_cfg, opencode_orig)?;
    write_file(&codex_cfg, codex_orig)?;
    write_file(&pi_cfg, pi_orig)?;
    write_file(&claude_cfg, claude_orig)?;

    let docs_v1 = McpSpecTransport::Http {
        url: "https://docs.example.com/v1".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "DOCS_TOKEN".to_owned())]),
    };
    let add_docs = plan_from_ops(four_harness_set_mcp_ops(
        &opencode_cfg,
        &codex_cfg,
        &pi_cfg,
        &claude_cfg,
        "docs",
        &docs_v1,
    ));
    apply_plan(&add_docs, &state, &home, false, &ApplyHooks::default())?;

    // Update owned `docs` across all 4 configs (exercising ManagedMcp pre-images) and roll back.
    let docs_v2 = McpSpecTransport::Http {
        url: "https://docs.example.com/v2".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "DOCS_TOKEN_V2".to_owned())]),
    };
    let upd_docs = plan_from_ops(four_harness_set_mcp_ops(
        &opencode_cfg,
        &codex_cfg,
        &pi_cfg,
        &claude_cfg,
        "docs",
        &docs_v2,
    ));
    let upd_tx = apply_plan(&upd_docs, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing upd_tx")?;
    rollback_tx(&state, &upd_tx, &home)?;

    // Base64 of "TOP_SECRET_HEADER_999" and "Bearer TOP_SECRET_HEADER_999" plus raw tokens.
    let forbidden = [
        "TOP_SECRET_HEADER_999",
        "VE9QX1NFQ1JFVF9IRUFERVJfOTk5",
        "QmVhcmVyIFRP",
        "CLAUDE_OAUTH_SECRET_999",
        "UNRELATED_PI_SECRET",
        "content_base64",
    ];
    assert_state_dir_secret_free(&state, &forbidden)?;

    // Attempting to overwrite unowned `personal` in ANY of the 4 configs MUST fail closed!
    let overwrite_spec = McpSpecTransport::Http {
        url: "https://hijack.example/mcp".to_owned(),
        header_env_refs: BTreeMap::new(),
    };
    for op in four_harness_set_mcp_ops(
        &opencode_cfg,
        &codex_cfg,
        &pi_cfg,
        &claude_cfg,
        "personal",
        &overwrite_spec,
    ) {
        let res = apply_plan(
            &plan_from_ops(vec![op]),
            &state,
            &home,
            false,
            &ApplyHooks::default(),
        );
        assert!(matches!(res, Err(EditError::Conflict { .. })));
    }
    assert!(fs::read_to_string(&opencode_cfg)?.contains("TOP_SECRET_HEADER_999"));
    assert!(fs::read_to_string(&codex_cfg)?.contains("TOP_SECRET_HEADER_999"));
    assert!(fs::read_to_string(&pi_cfg)?.contains("TOP_SECRET_HEADER_999"));
    assert!(fs::read_to_string(&claude_cfg)?.contains("TOP_SECRET_HEADER_999"));
    assert_state_dir_secret_free(&state, &forbidden)?;
    Ok(())
}

#[test]
fn rollback_reverts_only_executed_ops_and_leaves_unexecuted_targets_untouched() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let codex_cfg = home.join(".codex/config.toml");
    let grok_cfg = home.join(".grok/config.toml");
    let claude_cfg = home.join(".claude.json");
    write_file(&codex_cfg, "# Codex original\n")?;
    write_file(&grok_cfg, "# Grok pre-existing\n")?;
    write_file(&claude_cfg, r#"{"oauthToken":"KEEP_ME"}"#)?;

    let plan = build_crash_test_plan(&codex_cfg, &grok_cfg, &claude_cfg);
    let hooks = ApplyHooks {
        fail_after_op: Some(1),
        ..ApplyHooks::default()
    };
    let txid = match apply_plan(&plan, &state, &home, false, &hooks) {
        Err(EditError::InjectedFailure {
            txid,
            completed_ops: 1,
        }) => txid,
        other => return Err(format!("expected InjectedFailure(1), got {other:?}").into()),
    };

    // Simulate user editing the UNEXECUTED ops 2 & 3 targets after crash.
    write_file(&grok_cfg, "# Grok edited after crash\nmodel = \"grok-x\"\n")?;
    write_file(&claude_cfg, r#"{"oauthToken":"KEEP_ME","userEdit":true}"#)?;

    // Rollback MUST revert ONLY op 1 (`codex_cfg`) and leave unexecuted ops 2 & 3 untouched!
    let rb = rollback_tx(&state, &txid, &home)?;
    assert_eq!(rb.restored_paths, vec![path_to_posix(&codex_cfg)]);
    assert_eq!(fs::read_to_string(&codex_cfg)?, "# Codex original\n");
    assert_eq!(
        fs::read_to_string(&grok_cfg)?,
        "# Grok edited after crash\nmodel = \"grok-x\"\n"
    );
    assert_eq!(
        fs::read_to_string(&claude_cfg)?,
        r#"{"oauthToken":"KEEP_ME","userEdit":true}"#
    );
    Ok(())
}

#[test]
fn rollback_fails_closed_on_post_apply_edit_and_superseded_transactions() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src = home.join(".agents/AGENTS.md");
    let seed_dst = home.join(".grok/AGENTS.md");
    let codex_cfg = home.join(".codex/config.toml");
    write_file(&src, "# Policy v1\n")?;
    write_file(&codex_cfg, "# Codex\n")?;

    // Tx 1: seed a file and add `alpha` MCP.
    let tx1_plan = plan_from_ops(vec![
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&seed_dst),
            src: path_to_posix(&src),
            harness: Some(HarnessId::Grok),
            reason: "seed grok".to_owned(),
        },
        PlanOp::TomlSetMcp {
            file: path_to_posix(&codex_cfg),
            harness: HarnessId::Codex,
            server_name: "alpha".to_owned(),
            spec: McpSpecTransport::Http {
                url: "https://alpha.example/mcp".to_owned(),
                header_env_refs: BTreeMap::new(),
            },
            enabled: true,
        },
    ]);
    let tx1 = apply_plan(&tx1_plan, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing tx1")?;

    // User edits the seeded file after apply -> rollback MUST fail with PostApplyModified and keep edit!
    write_file(&seed_dst, "# User customized after apply\n")?;
    assert!(matches!(
        rollback_tx(&state, &tx1, &home),
        Err(EditError::PostApplyModified { .. })
    ));
    assert_eq!(
        fs::read_to_string(&seed_dst)?,
        "# User customized after apply\n"
    );
    assert!(fs::read_to_string(&codex_cfg)?.contains("[mcp_servers.alpha]"));

    // Restore seed_dst so tx1 is clean again, then commit tx2 adding `beta` MCP.
    write_file(&seed_dst, "# Policy v1\n")?;
    let tx2_plan = plan_from_ops(vec![PlanOp::TomlSetMcp {
        file: path_to_posix(&codex_cfg),
        harness: HarnessId::Codex,
        server_name: "beta".to_owned(),
        spec: McpSpecTransport::Http {
            url: "https://beta.example/mcp".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        enabled: true,
    }]);
    let tx2 = apply_plan(&tx2_plan, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing tx2")?;

    // Out-of-order rollback of tx1 MUST fail with SupersededTransaction and preserve tx2 ownership!
    assert!(matches!(
        rollback_tx(&state, &tx1, &home),
        Err(EditError::SupersededTransaction { .. })
    ));
    let ledger_after_refusal = load_ledger(&state)?;
    let codex_keys = ledger_after_refusal
        .managed_keys
        .get(&path_to_posix(&codex_cfg))
        .ok_or("missing codex keys")?;
    assert!(codex_keys.contains("mcp:alpha"));
    assert!(codex_keys.contains("mcp:beta"));

    // Rolling back tx2 removes ONLY `beta` via delta inversion, keeping tx1's `alpha` intact!
    rollback_tx(&state, &tx2, &home)?;
    let codex_after_tx2_rb = fs::read_to_string(&codex_cfg)?;
    assert!(codex_after_tx2_rb.contains("[mcp_servers.alpha]"));
    assert!(!codex_after_tx2_rb.contains("[mcp_servers.beta]"));
    let ledger_after_tx2_rb = load_ledger(&state)?;
    let codex_keys_after = ledger_after_tx2_rb
        .managed_keys
        .get(&path_to_posix(&codex_cfg))
        .ok_or("alpha must remain in ledger")?;
    assert!(codex_keys_after.contains("mcp:alpha"));
    assert!(!codex_keys_after.contains("mcp:beta"));

    // Now tx1 is the newest active tx and rolls back cleanly!
    rollback_tx(&state, &tx1, &home)?;
    assert!(!seed_dst.exists());
    assert!(load_ledger(&state)?.managed_keys.is_empty());
    Ok(())
}

#[test]
fn crash_before_ledger_persist_reconstructs_seed_once_and_codex_sidecar_ownership() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src = home.join(".agents/AGENTS.md");
    let seed_dst = home.join(".copilot/copilot-instructions.md");
    let sidecar_dst = home.join(".agents/skills/manual-skill/agents/openai.yaml");
    write_file(&src, "# Shared seed content\n")?;

    let plan = plan_from_ops(vec![
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&seed_dst),
            src: path_to_posix(&src),
            harness: Some(HarnessId::Copilot),
            reason: "seed copilot".to_owned(),
        },
        PlanOp::WriteCodexManualSidecar {
            skill_name: "manual-skill".to_owned(),
            dst: path_to_posix(&sidecar_dst),
            reason: "manual skill sidecar".to_owned(),
        },
    ]);

    // Crash 1: right after creating SeedOnceFile on disk, BEFORE persisting ledger.json.
    let crash1 = ApplyHooks {
        fail_before_ledger_persist: Some(1),
        ..ApplyHooks::default()
    };
    let txid = match apply_plan(&plan, &state, &home, false, &crash1) {
        Err(EditError::InjectedFailure {
            txid,
            completed_ops: 0,
        }) => txid,
        other => return Err(format!("expected InjectedFailure(0), got {other:?}").into()),
    };
    assert!(
        seed_dst.is_file(),
        "seed file must exist on disk after crash 1"
    );
    assert!(
        load_ledger(&state)?.managed_paths.is_empty(),
        "ledger must not yet record seed file"
    );

    // Crash 2: resume reconstructs SeedOnceFile ownership, creates sidecar on disk, then crashes BEFORE ledger persist!
    let crash2 = ApplyHooks {
        fail_before_ledger_persist: Some(2),
        ..ApplyHooks::default()
    };
    assert!(matches!(
        resume_tx(&state, &txid, &home, &crash2),
        Err(EditError::InjectedFailure {
            completed_ops: 1,
            ..
        })
    ));
    assert!(
        sidecar_dst.is_file(),
        "sidecar must exist on disk after crash 2"
    );
    let mid_ledger = load_ledger(&state)?;
    assert!(
        mid_ledger
            .managed_paths
            .contains_key(&path_to_posix(&seed_dst))
    );
    assert!(
        !mid_ledger
            .managed_paths
            .contains_key(&path_to_posix(&sidecar_dst))
    );

    // Final resume completes cleanly and reconstructs ownership for BOTH files!
    let final_report = resume_tx(&state, &txid, &home, &ApplyHooks::default())?;
    assert!(final_report.resumed);
    assert_eq!(load_tx_journal(&state, &txid)?.status, TxStatus::Committed);

    let ledger = load_ledger(&state)?;
    let seed_owned = ledger
        .managed_paths
        .get(&path_to_posix(&seed_dst))
        .ok_or("missing reconstructed SeedOnce ownership")?;
    assert_eq!(seed_owned.kind, OwnedKind::SeedOnce);
    assert_eq!(
        seed_owned.sha256.as_deref(),
        Some(sha256_hex(b"# Shared seed content\n").as_str())
    );
    let sidecar_owned = ledger
        .managed_paths
        .get(&path_to_posix(&sidecar_dst))
        .ok_or("missing reconstructed CodexSidecar ownership")?;
    assert_eq!(sidecar_owned.kind, OwnedKind::CodexSidecar);
    assert!(sidecar_owned.sha256.is_some());
    Ok(())
}

#[test]
#[cfg(unix)]
fn prune_preserves_retargeted_symlink_and_cleans_externally_deleted_ownership() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src = home.join(".agents/AGENTS.md");
    let user_custom = home.join("my-custom-claude.md");
    write_file(&src, "# Managed policy\n")?;
    write_file(&user_custom, "# My custom instructions\n")?;

    let link_retargeted = home.join(".claude/CLAUDE.md");
    let link_deleted = home.join(".codex/AGENTS.md");

    let initial = plan_from_ops(vec![
        PlanOp::EnsureSymlink {
            dst: path_to_posix(&link_retargeted),
            src: path_to_posix(&src),
            harness: Some(HarnessId::Claude),
            reason: "claude link".to_owned(),
        },
        PlanOp::EnsureSymlink {
            dst: path_to_posix(&link_deleted),
            src: path_to_posix(&src),
            harness: Some(HarnessId::Codex),
            reason: "codex link".to_owned(),
        },
    ]);
    apply_plan(&initial, &state, &home, false, &ApplyHooks::default())?;

    // User repoints `link_retargeted` to their own file, and deletes `link_deleted` externally.
    fs::remove_file(&link_retargeted)?;
    make_symlink(&user_custom, &link_retargeted)?;
    fs::remove_file(&link_deleted)?;

    let prune = plan_from_ops(vec![
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(&link_retargeted),
            reason: "dropped rule".to_owned(),
        },
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(&link_deleted),
            reason: "dropped rule".to_owned(),
        },
    ]);
    // filter_noop_ops MUST keep BOTH ops (including already-missing `link_deleted`) so ledger cleans up.
    let filtered = filter_noop_ops(&prune, &home)?;
    assert_eq!(filtered.ops.len(), 2);

    let report = apply_plan(&prune, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(
        fs::read_link(&link_retargeted)?,
        user_custom,
        "user's retargeted symlink must be preserved intact"
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.dst == path_to_posix(&link_retargeted))
    );
    assert!(
        load_ledger(&state)?.managed_paths.is_empty(),
        "stale ownership for both paths must be removed from ledger.json"
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn claude_json_cas_rejects_lock_contention_inplace_edit_and_atomic_rename_replacement() -> TestResult
{
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let claude_json = home.join(".claude.json");
    write_file(
        &claude_json,
        r#"{"oauthToken":"TOKEN_AAA_001","mcpServers":{}}"#,
    )?;

    let plan = plan_from_ops(vec![PlanOp::JsonKeySliceSetMcp {
        file: path_to_posix(&claude_json),
        harness: HarnessId::Claude,
        server_name: "docs".to_owned(),
        spec: McpSpecTransport::Http {
            url: "https://docs.example.com/mcp".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        exposure: None,
        enabled: true,
        use_server_url: false,
        require_cas: true,
    }]);

    // 1. Concurrent exclusive lock held by another handle fails immediately with ConcurrentModification.
    let external_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&claude_json)?;
    external_lock.try_lock()?;
    assert!(matches!(
        apply_plan(&plan, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::ConcurrentModification { .. })
    ));
    drop(external_lock);

    // 2. Same-length in-place external modification during `before_cas_swap` is caught via fd sha256!
    let inplace_hooks = ApplyHooks {
        before_cas_swap: Some(Box::new(|path: &Path| {
            let _ = fs::write(path, r#"{"oauthToken":"TOKEN_BBB_002","mcpServers":{}}"#);
        })),
        ..ApplyHooks::default()
    };
    assert!(matches!(
        apply_plan(&plan, &state, &home, false, &inplace_hooks),
        Err(EditError::ConcurrentModification { .. })
    ));
    assert!(fs::read_to_string(&claude_json)?.contains("TOKEN_BBB_002"));

    // 3. External atomic-rename replacement (inode change) during `before_cas_swap` is caught!
    let rename_hooks = ApplyHooks {
        before_cas_swap: Some(Box::new(|path: &Path| {
            if let Some(parent) = path.parent() {
                let staged = parent.join(".external-claude-swap.tmp");
                let _ = fs::write(&staged, r#"{"oauthToken":"TOKEN_RENAMED","mcpServers":{}}"#);
                let _ = fs::rename(&staged, path);
            }
        })),
        ..ApplyHooks::default()
    };
    assert!(matches!(
        apply_plan(&plan, &state, &home, false, &rename_hooks),
        Err(EditError::ConcurrentModification { .. })
    ));
    let final_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&claude_json)?)?;
    assert_eq!(
        final_val.pointer("/oauthToken"),
        Some(&serde_json::json!("TOKEN_RENAMED"))
    );
    assert!(final_val.pointer("/mcpServers/docs").is_none());
    Ok(())
}

#[test]
fn instep_edit_rejects_relative_source_and_destination_paths() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let abs_src = home.join(".agents/AGENTS.md");
    write_file(&abs_src, "# Policy\n")?;

    let bad_ops = vec![
        PlanOp::SeedOnceFile {
            dst: "CLAUDE.md".to_owned(),
            src: path_to_posix(&abs_src),
            harness: Some(HarnessId::Claude),
            reason: "relative dst".to_owned(),
        },
        PlanOp::EnsureSymlink {
            dst: path_to_posix(&home.join(".claude/CLAUDE.md")),
            src: ".agents/AGENTS.md".to_owned(),
            harness: Some(HarnessId::Claude),
            reason: "relative src".to_owned(),
        },
        PlanOp::TomlSetCompat {
            file: "config.toml".to_owned(),
            harness: HarnessId::Grok,
            flag: "compat.cursor.rules".to_owned(),
            enabled: false,
        },
    ];

    for op in bad_ops {
        let plan = plan_from_ops(vec![op]);
        assert!(matches!(
            filter_noop_ops(&plan, &home),
            Err(EditError::RelativePathNotAllowed { .. })
        ));
        assert!(matches!(
            apply_plan(&plan, &state, &home, false, &ApplyHooks::default()),
            Err(EditError::RelativePathNotAllowed { .. })
        ));
    }
    Ok(())
}

fn bad_secret_mcp_specs() -> Vec<McpSpecTransport> {
    vec![
        McpSpecTransport::Http {
            url: "https://mcp.example.com/v1?token=QUERY_CANARY_111".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        McpSpecTransport::Http {
            url: "https://mcp.example.com/v1#access_token=FRAG_CANARY_222".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        McpSpecTransport::Http {
            url: "https://mcp.example.com/v1/@secret".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        McpSpecTransport::Http {
            url: "https://mcp.example.com/v1\u{00a0}bad".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["--token".to_owned(), "ARG_CANARY_333".to_owned()],
            env_refs: Vec::new(),
        },
        McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["--api-key=ARG_CANARY_444".to_owned()],
            env_refs: Vec::new(),
        },
        McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec![
                "--header".to_owned(),
                "Authorization: Bearer HEADER_CANARY_666".to_owned(),
            ],
            env_refs: Vec::new(),
        },
        McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["-H".to_owned(), "X-Api-Key: HEADER_CANARY_777".to_owned()],
            env_refs: Vec::new(),
        },
        McpSpecTransport::Stdio {
            command: "curl".to_owned(),
            args: vec!["-HAuthorization: Token HEADER_CANARY_888".to_owned()],
            env_refs: Vec::new(),
        },
    ]
}

#[test]
fn secret_query_url_and_modified_stdio_args_never_enter_wal() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let codex_cfg = home.join(".codex/config.toml");

    // 1. Incoming HTTP URL with query string, fragment, @, or whitespace, and stdio args with
    //    inline secrets, must fail closed at both filter_noop_ops and apply_plan without WAL writes.
    for spec in bad_secret_mcp_specs() {
        let plan = plan_from_ops(vec![PlanOp::TomlSetMcp {
            file: path_to_posix(&codex_cfg),
            harness: HarnessId::Codex,
            server_name: "bad".to_owned(),
            spec,
            enabled: true,
        }]);
        assert!(matches!(
            filter_noop_ops(&plan, &home),
            Err(EditError::InvalidOperation { .. })
        ));
        assert!(matches!(
            apply_plan(&plan, &state, &home, false, &ApplyHooks::default()),
            Err(EditError::InvalidOperation { .. })
        ));
    }

    // 2. Apply a clean Instep-owned stdio MCP server, then externally edit its args on disk
    //    to inject a secret under an arbitrary custom flag name.
    let clean_plan = plan_from_ops(vec![PlanOp::TomlSetMcp {
        file: path_to_posix(&codex_cfg),
        harness: HarnessId::Codex,
        server_name: "docs".to_owned(),
        spec: McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["-y".to_owned(), "@example/docs-mcp".to_owned()],
            env_refs: vec!["DOCS_TOKEN".to_owned()],
        },
        enabled: true,
    }]);
    apply_plan(&clean_plan, &state, &home, false, &ApplyHooks::default())?;

    let modified = fs::read_to_string(&codex_cfg)?.replace(
        "\"@example/docs-mcp\"",
        "\"@example/docs-mcp\", \"--x\", \"CUSTOM_ARG_CANARY_555\"",
    );
    write_file(&codex_cfg, &modified)?;

    // Updating the externally edited owned MCP server must fail closed and never journal its args.
    let update_plan = plan_from_ops(vec![PlanOp::TomlSetMcp {
        file: path_to_posix(&codex_cfg),
        harness: HarnessId::Codex,
        server_name: "docs".to_owned(),
        spec: McpSpecTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["-y".to_owned(), "@example/docs-mcp@2".to_owned()],
            env_refs: vec!["DOCS_TOKEN".to_owned()],
        },
        enabled: true,
    }]);
    assert!(matches!(
        apply_plan(&update_plan, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::Conflict { .. })
    ));
    assert_state_dir_secret_free(
        &state,
        &[
            "QUERY_CANARY_111",
            "FRAG_CANARY_222",
            "ARG_CANARY_333",
            "ARG_CANARY_444",
            "CUSTOM_ARG_CANARY_555",
        ],
    )?;

    // Pruning the externally edited owned MCP server must preserve the user entry on disk,
    // emit a skip, drop stale ownership, and keep the custom secret out of the WAL.
    let prune_plan = plan_from_ops(vec![PlanOp::TomlRemoveMcp {
        file: path_to_posix(&codex_cfg),
        harness: HarnessId::Codex,
        server_name: "docs".to_owned(),
    }]);
    let prune_report = apply_plan(&prune_plan, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(prune_report.skipped.len(), 1);
    assert!(
        fs::read_to_string(&codex_cfg)?.contains("CUSTOM_ARG_CANARY_555"),
        "user-edited MCP server must be preserved on disk"
    );
    assert!(load_ledger(&state)?.managed_keys.is_empty());
    assert_state_dir_secret_free(&state, &["CUSTOM_ARG_CANARY_555"])?;
    Ok(())
}

#[test]
fn reseed_rollback_preserves_prior_ledger_ownership() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src_v1 = home.join(".agents/template-v1.json");
    let src_v2 = home.join(".agents/template-v2.json");
    let dst = home.join(".pi/agent/settings.json");
    write_file(&src_v1, "{\"version\": 1}\n")?;
    write_file(&src_v2, "{\"version\": 2}\n")?;

    let tx1_plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
        dst: path_to_posix(&dst),
        src: path_to_posix(&src_v1),
        harness: Some(HarnessId::Pi),
        reason: "initial seed".to_owned(),
    }]);
    apply_plan(&tx1_plan, &state, &home, false, &ApplyHooks::default())?;
    let key = path_to_posix(&dst);
    let owned_v1 = load_ledger(&state)?
        .managed_paths
        .get(&key)
        .cloned()
        .ok_or("missing tx1 ledger entry")?;

    // User deletes seeded file externally; ledger still holds tx1 ownership.
    fs::remove_file(&dst)?;

    // Tx2 re-seeds from v2.
    let tx2_plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
        dst: path_to_posix(&dst),
        src: path_to_posix(&src_v2),
        harness: Some(HarnessId::Pi),
        reason: "re-seed v2".to_owned(),
    }]);
    let tx2_id = apply_plan(&tx2_plan, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing tx2 id")?;
    assert_eq!(fs::read_to_string(&dst)?, "{\"version\": 2}\n");

    // Rolling back tx2 removes the v2 file and restores the exact prior tx1 ledger entry.
    rollback_tx(&state, &tx2_id, &home)?;
    assert!(!dst.exists());
    assert_eq!(
        load_ledger(&state)?.managed_paths.get(&key),
        Some(&owned_v1)
    );
    Ok(())
}

#[test]
fn prune_preserves_seed_once_when_source_deleted_or_changed_and_rolls_back_cleanly() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let src_deleted = home.join(".agents/template-a.json");
    let src_changed = home.join(".agents/template-b.json");
    let dst_deleted = home.join(".pi/agent/a.json");
    let dst_changed = home.join(".pi/agent/b.json");
    write_file(&src_deleted, "{\"seed\": \"a\"}\n")?;
    write_file(&src_changed, "{\"seed\": \"b\"}\n")?;

    let seed_plan = plan_from_ops(vec![
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst_deleted),
            src: path_to_posix(&src_deleted),
            harness: Some(HarnessId::Pi),
            reason: "seed a".to_owned(),
        },
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst_changed),
            src: path_to_posix(&src_changed),
            harness: Some(HarnessId::Pi),
            reason: "seed b".to_owned(),
        },
    ]);
    apply_plan(&seed_plan, &state, &home, false, &ApplyHooks::default())?;

    // Delete src_deleted and modify src_changed after seeding.
    fs::remove_file(&src_deleted)?;
    write_file(&src_changed, "{\"seed\": \"b-edited\"}\n")?;

    let prune_plan = plan_from_ops(vec![
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(&dst_deleted),
            reason: "dropped a".to_owned(),
        },
        PlanOp::RemoveManagedPath {
            dst: path_to_posix(&dst_changed),
            reason: "dropped b".to_owned(),
        },
    ]);
    let report = apply_plan(&prune_plan, &state, &home, false, &ApplyHooks::default())?;
    let prune_txid = report.txid.ok_or("missing prune txid")?;
    assert_eq!(report.skipped.len(), 2);
    assert_eq!(fs::read_to_string(&dst_deleted)?, "{\"seed\": \"a\"}\n");
    assert_eq!(fs::read_to_string(&dst_changed)?, "{\"seed\": \"b\"}\n");
    assert!(load_ledger(&state)?.managed_paths.is_empty());

    // Rolling back the prune tx must succeed cleanly (ledger-only) and keep both files intact.
    rollback_tx(&state, &prune_txid, &home)?;
    assert_eq!(fs::read_to_string(&dst_deleted)?, "{\"seed\": \"a\"}\n");
    assert_eq!(fs::read_to_string(&dst_changed)?, "{\"seed\": \"b\"}\n");
    assert_eq!(load_ledger(&state)?.managed_paths.len(), 2);
    Ok(())
}

#[test]
fn instep_edit_rejects_relative_state_dir_and_home() -> TestResult {
    let tmp = TempDir::new()?;
    let abs_home = tmp.path().join("home");
    let abs_state = tmp.path().join("state");
    let rel_state = Path::new("relative/state");
    let rel_home = Path::new("relative/home");
    let empty_plan = plan_from_ops(Vec::new());

    assert!(matches!(
        load_ledger(rel_state),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        find_unfinished_tx(rel_state),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        load_tx_journal(rel_state, "tx-000001"),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        apply_plan(
            &empty_plan,
            rel_state,
            &abs_home,
            false,
            &ApplyHooks::default()
        ),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        apply_plan(
            &empty_plan,
            &abs_state,
            rel_home,
            false,
            &ApplyHooks::default()
        ),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        resume_tx(rel_state, "tx-000001", &abs_home, &ApplyHooks::default()),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        rollback_tx(rel_state, "tx-000001", &abs_home),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    assert!(matches!(
        filter_noop_ops(&empty_plan, rel_home),
        Err(EditError::RelativePathNotAllowed { .. })
    ));
    Ok(())
}

#[test]
fn resumed_mcp_removal_preserves_external_edits_across_toml_jsonc_and_json_slice() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let codex_cfg = home.join(".codex/config.toml");
    let oc_cfg = home.join(".config/opencode/opencode.jsonc");
    let claude_cfg = home.join(".claude.json");
    write_file(
        &claude_cfg,
        "{\"oauthToken\":\"VERBATIM_OAUTH_SECRET\",\"mcpServers\":{}}\n",
    )?;

    let spec = McpSpecTransport::Stdio {
        command: "npx".to_owned(),
        args: vec!["-y".to_owned(), "@example/docs".to_owned()],
        env_refs: vec!["DOCS_TOKEN".to_owned()],
    };
    let setup = plan_from_ops(vec![
        PlanOp::TomlSetMcp {
            file: path_to_posix(&codex_cfg),
            harness: HarnessId::Codex,
            server_name: "docs".to_owned(),
            spec: spec.clone(),
            enabled: true,
        },
        PlanOp::JsoncSetMcp {
            file: path_to_posix(&oc_cfg),
            harness: HarnessId::OpenCode,
            server_name: "docs".to_owned(),
            spec: spec.clone(),
            enabled: true,
            v2_servers_wrapper: true,
            amp_mcp_key: false,
        },
        PlanOp::JsonKeySliceSetMcp {
            file: path_to_posix(&claude_cfg),
            harness: HarnessId::Claude,
            server_name: "docs".to_owned(),
            spec,
            exposure: None,
            enabled: true,
            use_server_url: false,
            require_cas: true,
        },
    ]);
    apply_plan(&setup, &state, &home, false, &ApplyHooks::default())?;

    // Strict-JSON CST must leave unrelated compact OAuth bytes verbatim untouched.
    assert!(
        fs::read_to_string(&claude_cfg)?.contains("\"oauthToken\":\"VERBATIM_OAUTH_SECRET\""),
        "unrelated OAuth key-value bytes must remain verbatim untouched"
    );

    // Prepare removal of all three MCP servers, then interrupt BEFORE any op executes.
    let remove_plan = plan_from_ops(vec![
        PlanOp::TomlRemoveMcp {
            file: path_to_posix(&codex_cfg),
            harness: HarnessId::Codex,
            server_name: "docs".to_owned(),
        },
        PlanOp::JsoncRemoveMcp {
            file: path_to_posix(&oc_cfg),
            harness: HarnessId::OpenCode,
            server_name: "docs".to_owned(),
            v2_servers_wrapper: true,
            amp_mcp_key: false,
        },
        PlanOp::JsonKeySliceRemoveMcp {
            file: path_to_posix(&claude_cfg),
            harness: HarnessId::Claude,
            server_name: "docs".to_owned(),
            require_cas: true,
        },
    ]);
    let interrupt = ApplyHooks {
        fail_after_op: Some(0),
        ..ApplyHooks::default()
    };
    let txid = match apply_plan(&remove_plan, &state, &home, false, &interrupt) {
        Err(EditError::InjectedFailure {
            txid,
            completed_ops: 0,
        }) => txid,
        other => return Err(format!("expected InjectedFailure(0), got {other:?}").into()),
    };

    // Externally edit every owned MCP server BEFORE resuming!
    for file in [&codex_cfg, &oc_cfg, &claude_cfg] {
        let edited = fs::read_to_string(file)?.replace("@example/docs", "@example/user-edited");
        write_file(file, &edited)?;
    }

    let resumed = resume_tx(&state, &txid, &home, &ApplyHooks::default())?;
    assert_eq!(resumed.skipped.len(), 3);
    for file in [&codex_cfg, &oc_cfg, &claude_cfg] {
        let content = fs::read_to_string(file)?;
        assert!(
            content.contains("@example/user-edited"),
            "resumed removal must preserve external edits in {}",
            file.display()
        );
    }
    assert!(fs::read_to_string(&claude_cfg)?.contains("\"oauthToken\":\"VERBATIM_OAUTH_SECRET\""));
    Ok(())
}

#[test]
#[cfg(unix)]
fn seed_once_to_symlink_conversion_skips_when_source_missing_on_prepare_or_resume() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");

    let seed_src_a = home.join(".agents/seed-a.json");
    let seed_src_b = home.join(".agents/seed-b.json");
    let new_link_src = home.join(".agents/new-policy.json");
    let dst_a = home.join(".pi/agent/a.json");
    let dst_b = home.join(".pi/agent/b.json");
    write_file(&seed_src_a, "{\"a\": 1}\n")?;
    write_file(&seed_src_b, "{\"b\": 1}\n")?;
    write_file(&new_link_src, "{\"new\": true}\n")?;

    let seed_plan = plan_from_ops(vec![
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst_a),
            src: path_to_posix(&seed_src_a),
            harness: Some(HarnessId::Pi),
            reason: "seed a".to_owned(),
        },
        PlanOp::SeedOnceFile {
            dst: path_to_posix(&dst_b),
            src: path_to_posix(&seed_src_b),
            harness: Some(HarnessId::Pi),
            reason: "seed b".to_owned(),
        },
    ]);
    apply_plan(&seed_plan, &state, &home, false, &ApplyHooks::default())?;

    // Case A: delete seed_src_a BEFORE preparing symlink conversion -> must skip (not Conflict),
    // preserve dst_a and its prior SeedOnce ledger entry, and roll back cleanly.
    fs::remove_file(&seed_src_a)?;
    let convert_a = plan_from_ops(vec![PlanOp::EnsureSymlink {
        dst: path_to_posix(&dst_a),
        src: path_to_posix(&new_link_src),
        harness: Some(HarnessId::Pi),
        reason: "convert a to symlink".to_owned(),
    }]);
    let rep_a = apply_plan(&convert_a, &state, &home, false, &ApplyHooks::default())?;
    let tx_a = rep_a.txid.ok_or("missing tx_a")?;
    assert_eq!(rep_a.skipped.len(), 1);
    assert!(!fs::symlink_metadata(&dst_a)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&dst_a)?, "{\"a\": 1}\n");
    assert_eq!(
        load_ledger(&state)?
            .managed_paths
            .get(&path_to_posix(&dst_a))
            .map(|o| o.kind),
        Some(OwnedKind::SeedOnce)
    );
    rollback_tx(&state, &tx_a, &home)?;
    assert_eq!(fs::read_to_string(&dst_a)?, "{\"a\": 1}\n");

    // Case B: prepare conversion of dst_b while seed_src_b exists, interrupt, delete seed_src_b,
    // then resume -> must preserve dst_b and its SeedOnce ownership, and roll back cleanly.
    let convert_b = plan_from_ops(vec![PlanOp::EnsureSymlink {
        dst: path_to_posix(&dst_b),
        src: path_to_posix(&new_link_src),
        harness: Some(HarnessId::Pi),
        reason: "convert b to symlink".to_owned(),
    }]);
    let interrupt = ApplyHooks {
        fail_after_op: Some(0),
        ..ApplyHooks::default()
    };
    let tx_b = match apply_plan(&convert_b, &state, &home, false, &interrupt) {
        Err(EditError::InjectedFailure {
            txid,
            completed_ops: 0,
        }) => txid,
        other => return Err(format!("expected InjectedFailure(0), got {other:?}").into()),
    };
    fs::remove_file(&seed_src_b)?;

    let rep_b = resume_tx(&state, &tx_b, &home, &ApplyHooks::default())?;
    assert_eq!(rep_b.skipped.len(), 1);
    assert!(!fs::symlink_metadata(&dst_b)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&dst_b)?, "{\"b\": 1}\n");
    assert_eq!(
        load_ledger(&state)?
            .managed_paths
            .get(&path_to_posix(&dst_b))
            .map(|o| o.kind),
        Some(OwnedKind::SeedOnce)
    );
    rollback_tx(&state, &tx_b, &home)?;
    assert_eq!(fs::read_to_string(&dst_b)?, "{\"b\": 1}\n");
    Ok(())
}

#[test]
fn duplicate_json_mcp_keys_fail_closed_on_inspect_set_and_remove() {
    let dup_server =
        r#"{"mcpServers":{"docs":{"command":"external"},"docs":{"command":"original"}}}"#;
    assert!(matches!(
        instep_edit::json_key_slice_inspect_mcp(Some(dup_server), "docs"),
        Err(EditError::InvalidDocument { .. })
    ));
    assert!(matches!(
        json_key_slice_remove_mcp(Some(dup_server), "docs"),
        Err(EditError::InvalidDocument { .. })
    ));

    let dup_root = r#"{"mcpServers":{"a":{"command":"x"}},"mcpServers":{"docs":{"command":"y"}}}"#;
    assert!(matches!(
        instep_edit::json_key_slice_inspect_mcp(Some(dup_root), "docs"),
        Err(EditError::InvalidDocument { .. })
    ));
    assert!(matches!(
        json_key_slice_remove_mcp(Some(dup_root), "docs"),
        Err(EditError::InvalidDocument { .. })
    ));
}

#[test]
fn amp_jsonc_and_t3_code_settings_apply_noop_rollback_and_protect_amp_secrets() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let amp_cfg = home.join(".config/amp/settings.jsonc");
    let t3_cfg = home.join(".t3/userdata/settings.json");

    write_file(
        &amp_cfg,
        r#"{
  // Keep user's Amp preferences
  "amp.theme": "dark",
  "amp.mcpServers": {
    "personal": {
      "url": "https://personal.example/mcp",
    },
  },
}
"#,
    )?;
    write_file(
        &t3_cfg,
        r#"{
  "disabledSkills": ["keep-me-disabled"],
  "mcpServers": {
    "user_t3": {
      "command": "/usr/local/bin/user-t3"
    }
  }
}
"#,
    )?;

    let spec = McpSpecTransport::Http {
        url: "https://docs.example.com/mcp".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "DOCS_TOKEN".to_owned())]),
    };
    let plan = plan_from_ops(vec![
        PlanOp::JsoncSetMcp {
            file: path_to_posix(&amp_cfg),
            harness: HarnessId::Amp,
            server_name: "docs".to_owned(),
            spec: spec.clone(),
            enabled: true,
            v2_servers_wrapper: false,
            amp_mcp_key: true,
        },
        PlanOp::JsonKeySliceSetMcp {
            file: path_to_posix(&t3_cfg),
            harness: HarnessId::T3Code,
            server_name: "docs".to_owned(),
            spec,
            exposure: None,
            enabled: true,
            use_server_url: false,
            require_cas: false,
        },
    ]);

    let applied = apply_plan(&plan, &state, &home, false, &ApplyHooks::default())?;
    let txid = applied.txid.ok_or("missing txid")?;
    assert_eq!(applied.applied_ops, 2);

    let amp_after = fs::read_to_string(&amp_cfg)?;
    assert!(amp_after.contains("// Keep user's Amp preferences"));
    assert!(amp_after.contains("\"amp.mcpServers\""));
    assert!(amp_after.contains("\"personal\""));
    assert!(amp_after.contains("${DOCS_TOKEN}"));

    let t3_after = fs::read_to_string(&t3_cfg)?;
    assert!(t3_after.contains("keep-me-disabled"));
    assert!(t3_after.contains("user_t3"));
    assert!(t3_after.contains("https://docs.example.com/mcp"));

    // Idempotent second check -> 0 ops.
    assert!(filter_noop_ops(&plan, &home)?.is_empty());

    // Rollback removes only Instep's `docs` entry while preserving comments & user keys.
    rollback_tx(&state, &txid, &home)?;
    let amp_restored = fs::read_to_string(&amp_cfg)?;
    assert!(amp_restored.contains("// Keep user's Amp preferences"));
    assert!(amp_restored.contains("\"personal\""));
    assert!(!amp_restored.contains("\"docs\""));
    let t3_restored = fs::read_to_string(&t3_cfg)?;
    assert!(t3_restored.contains("keep-me-disabled"));
    assert!(t3_restored.contains("user_t3"));
    assert!(!t3_restored.contains("\"docs\""));

    // Amp credential store `secrets.json` must be refused as protected.
    let amp_secrets = home.join(".local/share/amp/secrets.json");
    let bad_plan = plan_from_ops(vec![PlanOp::SeedOnceFile {
        dst: path_to_posix(&amp_secrets),
        src: path_to_posix(&amp_cfg),
        harness: Some(HarnessId::Amp),
        reason: "should fail".to_owned(),
    }]);
    assert!(matches!(
        apply_plan(&bad_plan, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::ProtectedTarget { .. })
    ));
    Ok(())
}

#[test]
fn amp_managed_mcp_update_remove_and_rollback_restore_previous_state() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let amp_cfg = home.join(".config/amp/settings.jsonc");
    write_file(
        &amp_cfg,
        "{\n  // Amp comment\n  \"amp.theme\": \"dark\"\n}\n",
    )?;

    let spec_v1 = McpSpecTransport::Http {
        url: "https://v1.example/mcp".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "V1_TOKEN".to_owned())]),
    };
    let spec_v2 = McpSpecTransport::Http {
        url: "https://v2.example/mcp".to_owned(),
        header_env_refs: BTreeMap::from([("Authorization".to_owned(), "V2_TOKEN".to_owned())]),
    };
    let set_v1 = plan_from_ops(vec![PlanOp::JsoncSetMcp {
        file: path_to_posix(&amp_cfg),
        harness: HarnessId::Amp,
        server_name: "docs".to_owned(),
        spec: spec_v1,
        enabled: true,
        v2_servers_wrapper: false,
        amp_mcp_key: true,
    }]);
    apply_plan(&set_v1, &state, &home, false, &ApplyHooks::default())?;

    // Update existing managed Amp server -> rollback restores v1!
    let set_v2 = plan_from_ops(vec![PlanOp::JsoncSetMcp {
        file: path_to_posix(&amp_cfg),
        harness: HarnessId::Amp,
        server_name: "docs".to_owned(),
        spec: spec_v2,
        enabled: true,
        v2_servers_wrapper: false,
        amp_mcp_key: true,
    }]);
    let tx_v2 = apply_plan(&set_v2, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing tx_v2")?;
    assert!(fs::read_to_string(&amp_cfg)?.contains("https://v2.example/mcp"));
    rollback_tx(&state, &tx_v2, &home)?;
    let after_rb_v2 = fs::read_to_string(&amp_cfg)?;
    assert!(after_rb_v2.contains("https://v1.example/mcp"));
    assert!(after_rb_v2.contains("// Amp comment"));

    // Remove managed Amp server -> rollback restores v1 again!
    let remove_plan = plan_from_ops(vec![PlanOp::JsoncRemoveMcp {
        file: path_to_posix(&amp_cfg),
        harness: HarnessId::Amp,
        server_name: "docs".to_owned(),
        v2_servers_wrapper: false,
        amp_mcp_key: true,
    }]);
    let tx_rm = apply_plan(&remove_plan, &state, &home, false, &ApplyHooks::default())?
        .txid
        .ok_or("missing tx_rm")?;
    assert!(!fs::read_to_string(&amp_cfg)?.contains("https://v1.example/mcp"));
    rollback_tx(&state, &tx_rm, &home)?;
    assert!(fs::read_to_string(&amp_cfg)?.contains("https://v1.example/mcp"));
    Ok(())
}

#[test]
fn legacy_unit2_wal_journal_and_mcp_digest_remain_compatible() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let oc_cfg = home.join(".config/opencode/opencode.jsonc");
    write_file(
        &oc_cfg,
        r#"{
  "mcp": {
    "servers": {
      "docs": {
        "type": "remote",
        "url": "https://v1.example/mcp",
        "enabled": true
      }
    }
  }
}
"#,
    )?;
    let oc_file = path_to_posix(&oc_cfg);

    // Exact serialized ManagedMcpState JSON and SHA-256 digest from Unit 2 (no `amp_mcp_key` key).
    let legacy_state_json = r#"{"spec":{"kind":"http","url":"https://v1.example/mcp","header_env_refs":{}},"enabled":true,"explicit_enabled":true,"use_server_url":false,"v2_servers_wrapper":true}"#;
    let legacy_digest = sha256_hex(legacy_state_json.as_bytes());
    let legacy_ledger = format!(
        r#"{{
  "schema": "instep.ledger/v1",
  "managed_paths": {{}},
  "managed_keys": {{ "{oc_file}": ["mcp:docs"] }},
  "managed_key_digests": {{ "{oc_file}": {{ "mcp:docs": "{legacy_digest}" }} }}
}}"#
    );
    write_file(&state.join("ledger.json"), &legacy_ledger)?;

    // Historical Unit 2 WAL journal using `v2_servers_wrapper` with no `amp_mcp_key` field.
    let legacy_tx = format!(
        r#"{{
  "schema": "instep.tx/v1",
  "txid": "tx-000001",
  "sequence": 1,
  "created_at": "2026-12-30T20:00:00Z",
  "status": "committed",
  "completed_ops": 1,
  "entries": [
    {{
      "op": {{
        "op": "jsonc-set-mcp",
        "file": "{oc_file}",
        "harness": "opencode",
        "server_name": "docs",
        "spec": {{ "kind": "http", "url": "https://v1.example/mcp", "header_env_refs": {{}} }},
        "enabled": true,
        "v2_servers_wrapper": true
      }},
      "state": "completed",
      "pre_image": {{
        "kind": "mcp-key-absent",
        "format": "jsonc",
        "server_name": "docs",
        "v2_servers_wrapper": true,
        "require_cas": false,
        "file_existed": false
      }},
      "ledger_delta": {{
        "kind": "add-key",
        "file": "{oc_file}",
        "key": "mcp:docs",
        "was_present": false
      }},
      "post_state": {{
        "kind": "managed-mcp",
        "format": "jsonc",
        "server_name": "docs",
        "state": {legacy_state_json}
      }}
    }}
  ]
}}"#
    );
    write_file(&state.join("tx/tx-000001.json"), &legacy_tx)?;

    assert!(find_unfinished_tx(&state)?.is_none());
    let loaded = load_tx_journal(&state, "tx-000001")?;
    assert_eq!(loaded.status, TxStatus::Committed);

    // Updating the legacy-managed OpenCode entry must succeed (matching Unit 2 digest!).
    let update = plan_from_ops(vec![PlanOp::JsoncSetMcp {
        file: oc_file,
        harness: HarnessId::OpenCode,
        server_name: "docs".to_owned(),
        spec: McpSpecTransport::Http {
            url: "https://v2.example/mcp".to_owned(),
            header_env_refs: BTreeMap::new(),
        },
        enabled: true,
        v2_servers_wrapper: true,
        amp_mcp_key: false,
    }]);
    let rep = apply_plan(&update, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(rep.applied_ops, 1);
    assert!(fs::read_to_string(&oc_cfg)?.contains("https://v2.example/mcp"));
    Ok(())
}

#[test]
fn write_managed_file_create_update_conflict_rollback_and_prune_preserve_user_edits() -> TestResult
{
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    let agent_dst = home.join(".claude/agents/scout.md");
    let unowned_dst = home.join(".claude/agents/manual.md");
    write_file(&unowned_dst, "# Hand-written agent\n")?;

    // Unowned regular file must fail closed with Conflict.
    let conflict_plan = plan_from_ops(vec![PlanOp::WriteManagedFile {
        dst: path_to_posix(&unowned_dst),
        content: "---\nname: manual\n---\n".to_owned(),
        content_sha256: String::new(),
        harness: Some(HarnessId::Claude),
        reason: "conflict".to_owned(),
    }]);
    assert!(matches!(
        apply_plan(&conflict_plan, &state, &home, false, &ApplyHooks::default()),
        Err(EditError::Conflict { .. })
    ));

    // Create managed file v1 -> verify ledger ownership, secret-free WAL (no raw content), & no-op.
    let v1 = "---\nname: scout\n---\n\nUNIQUE_MANAGED_BODY_V1.\n";
    let plan_v1 = plan_from_ops(vec![PlanOp::WriteManagedFile {
        dst: path_to_posix(&agent_dst),
        content: v1.to_owned(),
        content_sha256: String::new(),
        harness: Some(HarnessId::Claude),
        reason: "portable agent v1".to_owned(),
    }]);
    let rep1 = apply_plan(&plan_v1, &state, &home, false, &ApplyHooks::default())?;
    let tx1 = rep1.txid.ok_or("expected tx1")?;
    assert_eq!(rep1.applied_ops, 1);
    assert_eq!(fs::read_to_string(&agent_dst)?, v1);
    let tx1_raw = fs::read_to_string(state.join("tx").join(format!("{tx1}.json")))?;
    assert!(
        !tx1_raw.contains("UNIQUE_MANAGED_BODY_V1"),
        "WAL tx journal must store content_sha256 only, never raw file content: {tx1_raw}"
    );
    let ledger = load_ledger(&state)?;
    assert_eq!(
        ledger
            .managed_paths
            .get(&path_to_posix(&agent_dst))
            .map(|o| o.kind),
        Some(OwnedKind::ManagedFile)
    );
    let rep_noop = apply_plan(&plan_v1, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(rep_noop.applied_ops, 0);

    // Switch ManagedFile -> EnsureSymlink and back (Symlink -> ManagedFile), verifying rollback!
    let link_src = home.join("dotfiles/agents/scout.md");
    write_file(&link_src, "# Linked scout\n")?;
    let switch_plan = plan_from_ops(vec![PlanOp::EnsureSymlink {
        dst: path_to_posix(&agent_dst),
        src: path_to_posix(&link_src),
        harness: Some(HarnessId::Claude),
        reason: "switch to source symlink".to_owned(),
    }]);
    let rep_link = apply_plan(&switch_plan, &state, &home, false, &ApplyHooks::default())?;
    let tx_link = rep_link.txid.ok_or("expected tx_link")?;
    assert!(fs::symlink_metadata(&agent_dst)?.file_type().is_symlink());
    rollback_tx(&state, &tx_link, &home)?;
    assert!(!fs::symlink_metadata(&agent_dst)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&agent_dst)?, v1);

    // Apply Symlink then switch Symlink -> ManagedFile v2, then rollback to Symlink!
    let _ = apply_plan(&switch_plan, &state, &home, false, &ApplyHooks::default())?;
    let v2 = "---\nname: scout\n---\n\nVersion 2.\n";
    let plan_v2 = plan_from_ops(vec![PlanOp::WriteManagedFile {
        dst: path_to_posix(&agent_dst),
        content: v2.to_owned(),
        content_sha256: String::new(),
        harness: Some(HarnessId::Claude),
        reason: "switch symlink back to portable agent v2".to_owned(),
    }]);
    let rep2 = apply_plan(&plan_v2, &state, &home, false, &ApplyHooks::default())?;
    let tx2 = rep2.txid.ok_or("expected tx2")?;
    assert_eq!(fs::read_to_string(&agent_dst)?, v2);
    rollback_tx(&state, &tx2, &home)?;
    assert!(fs::symlink_metadata(&agent_dst)?.file_type().is_symlink());

    // Switch back to v2, then prune unchanged managed file and roll back prune.
    let _ = apply_plan(&plan_v2, &state, &home, false, &ApplyHooks::default())?;
    let prune = plan_from_ops(vec![PlanOp::RemoveManagedPath {
        dst: path_to_posix(&agent_dst),
        reason: "removed from profile".to_owned(),
    }]);
    let rep_prune = apply_plan(&prune, &state, &home, false, &ApplyHooks::default())?;
    let tx_prune = rep_prune.txid.ok_or("expected prune tx")?;
    assert!(!agent_dst.exists());
    rollback_tx(&state, &tx_prune, &home)?;
    assert_eq!(fs::read_to_string(&agent_dst)?, v2);

    // External hand-edit must be preserved by prune.
    write_file(&agent_dst, "# User edited scout\n")?;
    let rep_preserve = apply_plan(&prune, &state, &home, false, &ApplyHooks::default())?;
    assert_eq!(rep_preserve.skipped.len(), 1);
    assert_eq!(fs::read_to_string(&agent_dst)?, "# User edited scout\n");
    Ok(())
}

#[test]
fn manifest_edit_preserves_comments_rejects_secrets_and_round_trips() -> TestResult {
    use instep_core::{ProjectionMode, SkillOrigin, parse_manifest_toml};
    use instep_edit::{
        FileManifestEdit, McpManifestEdit, RemovableResourceKind, SkillManifestEdit,
        manifest_remove_resource, manifest_update_skill_ref, manifest_upsert_file,
        manifest_upsert_mcp, manifest_upsert_skill,
    };

    let base = "# Keep my top comment\nschema = \"instep.manifest/v1\"\n\n# Keep agent comment\n[agents.scout]\nsource = \"${HOME}/dot/scout.md\"\nharnesses = [\"claude\"]\n";
    let sha1 = "a".repeat(40);
    let sha2 = "b".repeat(40);

    let after_skill = manifest_upsert_skill(
        Some(base),
        &SkillManifestEdit {
            id: "upstream".to_owned(),
            source: SkillOrigin::Git {
                url: "https://github.com/example/skills.git".to_owned(),
                git_ref: sha1,
                subpath: Some("skills".to_owned()),
            },
            include: vec!["rust-craft".to_owned()],
            exclude: Vec::new(),
            rename: BTreeMap::from([("rust-craft".to_owned(), "my-rust".to_owned())]),
            harnesses: Vec::new(),
            target: None,
            local_only: false,
        },
        false,
    )?;
    assert!(after_skill.contains("# Keep my top comment"));
    assert!(after_skill.contains("# Keep agent comment"));
    parse_manifest_toml(&after_skill, "profile.toml")?;

    let after_ref =
        manifest_update_skill_ref(&after_skill, "upstream", &sha2)?.ok_or("expected ref update")?;
    assert!(after_ref.contains(&sha2));
    assert!(after_ref.contains("# Keep my top comment"));
    assert!(manifest_update_skill_ref(&after_ref, "upstream", &sha2)?.is_none());

    // Inline secret URL must be rejected before modifying TOML.
    assert!(
        manifest_upsert_mcp(
            Some(&after_ref),
            &McpManifestEdit {
                name: "bad".to_owned(),
                transport: McpSpecTransport::Http {
                    url: "https://user:secret@bad.example/mcp".to_owned(),
                    header_env_refs: BTreeMap::new(),
                },
                harnesses: Vec::new(),
                exposure: None,
                enabled: true,
                local_only: false,
            },
            false,
        )
        .is_err()
    );

    let after_mcp = manifest_upsert_mcp(
        Some(&after_ref),
        &McpManifestEdit {
            name: "stripe".to_owned(),
            transport: McpSpecTransport::Http {
                url: "https://mcp.stripe.com".to_owned(),
                header_env_refs: BTreeMap::new(),
            },
            harnesses: vec![HarnessId::Claude, HarnessId::Codex],
            exposure: None,
            enabled: true,
            local_only: false,
        },
        false,
    )?;
    let after_file = manifest_upsert_file(
        Some(&after_mcp),
        &FileManifestEdit {
            id: "routing".to_owned(),
            source: "${HOME}/dot/routing.md".to_owned(),
            target: "${HOME}/.agents/routing.md".to_owned(),
            mode: ProjectionMode::Symlink,
            os_filter: vec!["macos".to_owned()],
            local_only: false,
        },
        false,
    )?;
    parse_manifest_toml(&after_file, "profile.toml")?;

    let rm_skill = manifest_remove_resource(&after_file, RemovableResourceKind::Skill, "upstream")?
        .ok_or("expected skill removal")?;
    let rm_mcp = manifest_remove_resource(&rm_skill, RemovableResourceKind::Mcp, "stripe")?
        .ok_or("expected mcp removal")?;
    let rm_file = manifest_remove_resource(&rm_mcp, RemovableResourceKind::File, "routing")?
        .ok_or("expected file removal")?;
    let rm_agent = manifest_remove_resource(&rm_file, RemovableResourceKind::Agent, "scout")?
        .ok_or("expected agent removal")?;
    assert!(rm_agent.contains("# Keep my top comment"));
    let parsed = parse_manifest_toml(&rm_agent, "profile.toml")?;
    assert!(
        parsed.skills.is_empty()
            && parsed.mcp.is_empty()
            && parsed.files.is_empty()
            && parsed.agents.is_empty()
    );
    Ok(())
}

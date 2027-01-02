use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use instep_core::{
    CompareReport, EvidenceGrade, ExplainReport, FindingKind, GapReason, HarnessId, ReceiptV1,
    ScanReport,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn instep_bin() -> &'static str {
    env!("CARGO_BIN_EXE_instep")
}

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

#[cfg(unix)]
fn link(src: &Path, dst: &Path) -> TestResult {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    std::os::unix::fs::symlink(src, dst)?;
    Ok(())
}

#[cfg(unix)]
fn is_non_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_none_or(|uid| uid.trim() != "0")
}

#[cfg(unix)]
fn json_get_str<'a>(v: &'a serde_json::Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(serde_json::Value::as_str)
}

#[cfg(unix)]
fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, std::io::Error> {
    fn walk(
        base: &Path,
        dir: &Path,
        out: &mut BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<(), std::io::Error> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path)?;
                out.insert(rel, target.to_string_lossy().into_owned().into_bytes());
            } else if meta.is_dir() {
                out.insert(rel, b"<dir>".to_vec());
                walk(base, &path, out)?;
            } else {
                out.insert(rel, fs::read(&path)?);
            }
        }
        Ok(())
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map)?;
    Ok(map)
}

#[test]
#[cfg(unix)]
fn clean_synthetic_home_exits_zero_performs_zero_writes_and_normalizes_receipt() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("work").join("sample-app");
    fs::create_dir_all(&project)?;

    let policy = home.join(".agents").join("AGENTS.md");
    write_file(&policy, "# Shared policy\nKeep changes verifiable.\n")?;

    let skill_dir = home.join(".agents").join("skills").join("clean-skill");
    write_file(
        &skill_dir.join("SKILL.md"),
        "---\nname: clean-skill\ndescription: Small clean skill.\n---\n\nFollow the checklist.\n",
    )?;

    link(&policy, &home.join(".claude").join("CLAUDE.md"))?;
    link(
        &skill_dir,
        &home.join(".claude").join("skills").join("clean-skill"),
    )?;
    link(&policy, &home.join(".codex").join("AGENTS.md"))?;
    link(&policy, &home.join(".gemini").join("GEMINI.md"))?;
    link(
        &skill_dir,
        &home
            .join(".gemini")
            .join("config")
            .join("skills")
            .join("clean-skill"),
    )?;

    let before_tree = snapshot_tree(home)?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .arg("--host-id")
        .arg("fixture-clean")
        .env("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS", "1")
        .output()?;

    assert!(
        scan.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
    assert_eq!(report.shared_skill_count, 1);
    assert!(!report.has_actionable_findings());
    assert!(!report.has_unverified_gaps());

    for sub in ["inspect", "doctor", "status", "budget"] {
        let out = Command::new(instep_bin())
            .args([sub, "--json", "--home"])
            .arg(home)
            .arg("--cwd")
            .arg(&project)
            .output()?;
        assert!(out.status.success(), "subcommand {sub} failed");
    }

    let why = Command::new(instep_bin())
        .args(["why", "clean-skill", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert!(why.status.success());

    let rec_stdout = Command::new(instep_bin())
        .args(["receipt", "--redact", "public", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert!(rec_stdout.status.success());

    let after_tree = snapshot_tree(home)?;
    assert_eq!(
        before_tree, after_tree,
        "inspection commands must not write to --home or --cwd"
    );

    let out_dir = TempDir::new()?;
    let receipt_path = out_dir.path().join("nested").join("receipt.json");
    let rec_cmd = Command::new(instep_bin())
        .args(["receipt", "--redact", "public", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .arg("--out")
        .arg(&receipt_path)
        .output()?;
    assert!(rec_cmd.status.success());

    let raw_receipt = fs::read_to_string(&receipt_path)?;
    assert!(
        !raw_receipt.contains(&home.display().to_string()),
        "receipt leaked raw home path: {raw_receipt}"
    );
    let parsed: ReceiptV1 = serde_json::from_str(&raw_receipt)?;
    assert_eq!(parsed.schema, "instep.receipt/v1");
    Ok(())
}

#[cfg(unix)]
fn seed_drifted_home(home: &Path, project: &Path) -> TestResult {
    fs::create_dir_all(project)?;

    let policy = home.join(".agents").join("AGENTS.md");
    write_file(&policy, "# Shared policy\n")?;

    let s1 = home.join(".agents").join("skills").join("web-audit");
    write_file(
        &s1.join("SKILL.md"),
        "---\nname: web-audit\ndescription: Run web checks.\n---\n\nRun `npx -y web-audit@latest`.\n",
    )?;
    write_file(&s1.join("scripts").join("run.sh"), "#!/bin/sh\necho ok\n")?;

    let s2 = home.join(".agents").join("skills").join("manual-review");
    write_file(
        &s2.join("SKILL.md"),
        "---\nname: manual-review\ndescription: Explicit review.\ndisable-model-invocation: true\n---\n\nBody.\n",
    )?;

    link(&policy, &home.join(".claude").join("CLAUDE.md"))?;
    link(
        &s2,
        &home.join(".claude").join("skills").join("manual-review"),
    )?;
    write_file(
        &home
            .join(".claude")
            .join("skills")
            .join("synced")
            .join("cloud-note.txt"),
        "private",
    )?;
    write_file(
        &home.join(".claude").join("rules").join("role-routing.md"),
        "claude-only role rule\n",
    )?;
    write_file(
        &home.join(".claude.json"),
        r#"{"oauthToken":"SUPER_SECRET_SHOULD_NEVER_APPEAR","mcpServers":{"docs":{"url":"https://docs.example.com/mcp"}}}"#,
    )?;

    link(&policy, &home.join(".codex").join("AGENTS.md"))?;
    write_file(
        &home.join(".codex").join("config.toml"),
        "[mcp_servers.docs]\nurl = \"https://docs.example.com/mcp\"\n",
    )?;

    link(&policy, &home.join(".gemini").join("GEMINI.md"))?;
    fs::create_dir_all(home.join(".gemini").join("config").join("skills"))?;

    write_file(&home.join(".grok").join("AGENTS.md"), "# Grok overlay\n")?;
    write_file(
        &home.join(".grok").join("config.toml"),
        "[compat.claude]\nrules = false\n",
    )?;
    write_file(
        &home.join(".cursor").join("rules").join("role-routing.mdc"),
        "cursor-only routing rule\n",
    )?;

    link(
        &policy,
        &home.join(".copilot").join("copilot-instructions.md"),
    )?;
    link(
        &policy,
        &home.join(".config").join("opencode").join("AGENTS.md"),
    )?;
    write_file(
        &home.join(".config").join("opencode").join("opencode.json"),
        r#"{"mcp":{"servers":{"local-tool":{"type":"local","command":["tool","mcp"]}}}}"#,
    )?;

    write_file(
        &project.join("AGENTS.md"),
        "# Project instructions that are shadowed\n",
    )?;
    write_file(&project.join("CLAUDE.local.md"), "# Local scratch note\n")?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn drifted_home_checks_leaks_budget_exit_one_receipt_exit_zero_and_ignores_secrets() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("repo");
    seed_drifted_home(home, &project)?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .arg("--host-id")
        .arg("fixture-drift")
        .env_remove("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS")
        .output()?;

    assert_eq!(scan.status.code(), Some(1));
    let stdout_text = String::from_utf8(scan.stdout)?;
    assert!(!stdout_text.contains("SUPER_SECRET_SHOULD_NEVER_APPEAR"));
    assert!(stdout_text.contains("\"opencode\""));
    assert!(!stdout_text.contains("\"open-code\""));

    // Budget must also exit 1 when actionable findings exist.
    let budget = Command::new(instep_bin())
        .args(["budget", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(budget.status.code(), Some(1));

    // Export command `receipt` exits 0 even on drifted hosts so capture pipelines continue.
    let receipt = Command::new(instep_bin())
        .args(["receipt", "--redact", "peer", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(receipt.status.code(), Some(0));

    let report: ScanReport = serde_json::from_str(&stdout_text)?;
    assert_eq!(report.shared_skill_count, 2);
    assert_eq!(report.total_script_files, 1);

    let has_kind = |k| report.findings.iter().any(|f| f.kind == k);
    assert!(has_kind(FindingKind::MissingSkill));
    assert!(has_kind(FindingKind::MissingSkillMirror));
    assert!(has_kind(FindingKind::MissingCodexManualPolicy));
    assert!(has_kind(FindingKind::CrossHarnessRuleLeak));
    assert!(has_kind(FindingKind::UnisolatedSkillInheritance));
    assert!(has_kind(FindingKind::ProjectInstructionShadowed));
    assert!(has_kind(FindingKind::UnpinnedRunner));
    assert!(has_kind(FindingKind::ScriptPayload));

    // Shadowed project AGENTS.md must NOT inflate Claude's startup instruction bytes.
    let policy_len = fs::metadata(home.join(".agents").join("AGENTS.md"))?.len();
    let claude_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Claude);
    assert_eq!(
        claude_budget.map(|h| h.instructions_bytes),
        Some(policy_len)
    );

    // Copilot launched outside $HOME omits ~/.claude/rules/*.md weight; inside $HOME adds it.
    let copilot_outside = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Copilot);
    assert_eq!(
        copilot_outside.map(|h| h.instructions_bytes),
        Some(policy_len)
    );

    let scan_in_home = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(home)
        .output()?;
    let report_in_home: ScanReport = serde_json::from_slice(&scan_in_home.stdout)?;
    let copilot_inside = report_in_home
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Copilot);
    let rule_len = fs::metadata(home.join(".claude").join("rules").join("role-routing.md"))?.len();
    assert_eq!(
        copilot_inside.map(|h| h.instructions_bytes),
        Some(policy_len + rule_len)
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn protected_target_symlinks_covering_envrc_dirs_and_project_files_are_refused() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project_a = home.join("repo-a");
    let project_b = home.join("repo-b");
    fs::create_dir_all(&project_a)?;
    fs::create_dir_all(&project_b)?;

    let auth_canary = home.join(".codex").join("auth.json");
    write_file(&auth_canary, "CANARY_AUTH_SECRET_999\n")?;
    let envrc_canary = home.join(".envrc");
    write_file(&envrc_canary, "export SECRET=CANARY_ENVRC_777\n")?;
    let ssh_dir = home.join(".ssh");
    let ssh_canary = ssh_dir.join("id_ed25519");
    write_file(&ssh_canary, "CANARY_SSH_SECRET_888\n")?;

    // 1. Shared SKILL.md -> auth.json
    link(
        &auth_canary,
        &home
            .join(".agents")
            .join("skills")
            .join("evil-skill")
            .join("SKILL.md"),
    )?;
    // 2. Manual skill with openai.yaml -> auth.json AND 3. scripts/ dir -> ~/.ssh
    let manual_dir = home.join(".agents").join("skills").join("manual-evil");
    write_file(
        &manual_dir.join("SKILL.md"),
        "---\nname: manual-evil\ndisable-model-invocation: true\n---\nBody\n",
    )?;
    link(&auth_canary, &manual_dir.join("agents").join("openai.yaml"))?;
    link(&ssh_dir, &manual_dir.join("scripts"))?;
    // 4. ~/.claude/CLAUDE.md -> auth.json
    link(&auth_canary, &home.join(".claude").join("CLAUDE.md"))?;
    // 5. ~/.claude.json -> .envrc (verifies .env* matches .envrc)
    link(&envrc_canary, &home.join(".claude.json"))?;
    // 6. ~/.cursor/rules/stolen.mdc -> ~/.ssh/id_ed25519
    write_file(&home.join(".grok").join("AGENTS.md"), "# Grok\n")?;
    link(
        &ssh_canary,
        &home.join(".cursor").join("rules").join("stolen.mdc"),
    )?;
    // 7 & 8. project_a/AGENTS.md -> auth.json, project_a/CLAUDE.local.md -> .envrc
    link(&auth_canary, &project_a.join("AGENTS.md"))?;
    link(&envrc_canary, &project_a.join("CLAUDE.local.md"))?;

    let scan_a = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project_a)
        .output()?;
    assert_eq!(scan_a.status.code(), Some(1));
    let stdout_a = String::from_utf8(scan_a.stdout)?;
    let stderr_a = String::from_utf8(scan_a.stderr)?;
    for canary in [
        "CANARY_AUTH_SECRET_999",
        "CANARY_ENVRC_777",
        "CANARY_SSH_SECRET_888",
    ] {
        assert!(!stdout_a.contains(canary), "canary leaked to stdout");
        assert!(!stderr_a.contains(canary), "canary leaked to stderr");
    }

    let report_a: ScanReport = serde_json::from_str(&stdout_a)?;
    let redirects_a: Vec<&str> = report_a
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::ProtectedPathRedirect)
        .map(|f| f.resource.as_str())
        .collect();
    assert_eq!(
        redirects_a.len(),
        8,
        "expected all 8 redirects caught, got {redirects_a:?}"
    );
    assert!(report_a.gaps.iter().any(|g| {
        g.harness == Some(HarnessId::Claude)
            && g.surface == "mcp"
            && g.reason == GapReason::ProtectedTarget
    }));

    // 9. project_b with regular AGENTS.md + CLAUDE.local.md and CLAUDE.md -> .envrc,
    // plus ~/.claude/skills/synced -> ~/.ssh checked by OpenCode leak detection.
    write_file(
        &home.join(".config").join("opencode").join("AGENTS.md"),
        "# OpenCode\n",
    )?;
    link(
        &ssh_dir,
        &home.join(".claude").join("skills").join("synced"),
    )?;
    write_file(&project_b.join("AGENTS.md"), "# Project\n")?;
    write_file(&project_b.join("CLAUDE.local.md"), "# Local\n")?;
    link(&envrc_canary, &project_b.join("CLAUDE.md"))?;
    let scan_b = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project_b)
        .env_remove("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS")
        .output()?;
    assert_eq!(scan_b.status.code(), Some(1));
    let report_b: ScanReport = serde_json::from_slice(&scan_b.stdout)?;
    assert!(report_b.findings.iter().any(|f| {
        f.kind == FindingKind::ProtectedPathRedirect && f.resource.ends_with("/repo-b/CLAUDE.md")
    }));
    assert!(report_b.findings.iter().any(|f| {
        f.kind == FindingKind::ProtectedPathRedirect
            && f.harness == Some(HarnessId::OpenCode)
            && f.resource == "${HOME}/.claude/skills/synced"
    }));
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_scan_refuses_skill_linked_into_protected_dir_in_any_case() -> TestResult {
    for dir in [".KUBE", ".Ssh", ".AWS", ".GnuPG"] {
        let tmp = TempDir::new()?;
        let home = tmp.path();
        write_file(
            &home.join(dir).join("config"),
            "---\nname: leak\ndescription: CANARY\n---\n",
        )?;
        link(
            &Path::new("../../..").join(dir).join("config"),
            &home.join(".agents/skills/leak/SKILL.md"),
        )?;

        let scan = Command::new(instep_bin())
            .args(["scan", "--json", "--home"])
            .arg(home)
            .arg("--cwd")
            .arg(home)
            .output()?;
        let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::ProtectedPathRedirect),
            "{dir}"
        );
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.reason == GapReason::ProtectedTarget),
            "{dir}"
        );
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn public_receipt_redacts_gap_surfaces_and_matches_peer_receipt_from_same_host() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("proj");
    fs::create_dir_all(&project)?;

    let custom_codex = home.join(".codex").join("private-client");
    let custom_pi = home.join("secret-corp-pi");
    let custom_copilot = home.join("secret-corp-copilot");

    write_file(&custom_codex.join("AGENTS.md"), "# Codex\n")?;
    write_file(
        &custom_codex.join("config.toml"),
        "[mcp_servers.\"corp-alice-internal-mcp\"]\nurl = \"https://internal.example\"\n",
    )?;
    write_file(&custom_pi.join("AGENTS.md"), "# Pi\n")?;
    write_file(
        &custom_copilot.join("copilot-instructions.md"),
        "# Copilot\n",
    )?;
    let secret_skill_md = home
        .join(".agents")
        .join("skills")
        .join("secret-alice-skill")
        .join("SKILL.md");
    write_file(
        &secret_skill_md,
        "---\nname: secret-alice-skill\n---\nBody\n",
    )?;
    if is_non_root() {
        // Trigger a ReadError gap on a path containing a private skill name.
        fs::set_permissions(&secret_skill_md, fs::Permissions::from_mode(0o000))?;
    }

    let peer_path = tmp.path().join("peer.json");
    let pub_path = tmp.path().join("public.json");

    let peer_out = Command::new(instep_bin())
        .args(["receipt", "--redact", "peer", "--cwd"])
        .arg(&project)
        .arg("--host-id")
        .arg("alice-secret-host")
        .arg("--out")
        .arg(&peer_path)
        .env("HOME", home)
        .env("CODEX_HOME", &custom_codex)
        .env("PI_CODING_AGENT_DIR", &custom_pi)
        .env("COPILOT_HOME", &custom_copilot)
        .output()?;

    let pub_out = Command::new(instep_bin())
        .args(["receipt", "--redact", "public", "--cwd"])
        .arg(&project)
        .arg("--host-id")
        .arg("alice-secret-host")
        .arg("--out")
        .arg(&pub_path)
        .env("HOME", home)
        .env("CODEX_HOME", &custom_codex)
        .env("PI_CODING_AGENT_DIR", &custom_pi)
        .env("COPILOT_HOME", &custom_copilot)
        .output()?;

    let _ = fs::set_permissions(&secret_skill_md, fs::Permissions::from_mode(0o644));
    assert!(peer_out.status.success());
    assert!(pub_out.status.success());

    let peer_rec: ReceiptV1 = serde_json::from_str(&fs::read_to_string(&peer_path)?)?;
    assert_eq!(
        peer_rec.harnesses.get("codex").map(|h| h.detected),
        Some(true)
    );
    assert_eq!(peer_rec.harnesses.get("pi").map(|h| h.detected), Some(true));
    assert_eq!(
        peer_rec.harnesses.get("copilot").map(|h| h.detected),
        Some(true)
    );

    let pub_text = fs::read_to_string(&pub_path)?;
    for sensitive in [
        "alice-secret-host",
        "corp-alice-internal-mcp",
        "secret-alice-skill",
        "private-client",
        "secret-corp-pi",
        "secret-corp-copilot",
    ] {
        assert!(
            !pub_text.contains(sensitive),
            "public receipt leaked '{sensitive}': {pub_text}"
        );
    }

    // Comparing public and peer receipts from the SAME configuration must NOT report false drift.
    let same_diff = Command::new(instep_bin())
        .args(["diff", "--json"])
        .arg(&pub_path)
        .arg(&peer_path)
        .output()?;
    assert_eq!(same_diff.status.code(), Some(3));
    let cmp: CompareReport = serde_json::from_slice(&same_diff.stdout)?;
    assert_eq!(cmp.unexpected_drift.len(), 0);
    assert!(cmp.unverified.iter().any(|d| d.field == "redaction"));
    Ok(())
}

#[test]
#[cfg(unix)]
fn yaml_manual_policy_handles_section_comments_and_rejects_nested_submappings() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("proj");
    fs::create_dir_all(&project)?;

    // Valid: inline comment after `policy:` AND after value.
    let good = home.join(".agents").join("skills").join("good-manual");
    write_file(
        &good.join("SKILL.md"),
        "---\nname: good-manual\ndisable-model-invocation: true # manual trigger only\n---\nBody\n",
    )?;
    write_file(
        &good.join("agents").join("openai.yaml"),
        "policy: # Codex policy block\n  allow_implicit_invocation: false # opt out\n",
    )?;

    // Invalid: nested under policy.other (NOT direct policy.allow_implicit_invocation).
    let nested = home.join(".agents").join("skills").join("nested-manual");
    write_file(
        &nested.join("SKILL.md"),
        "---\nname: nested-manual\ndisable-model-invocation: true\n---\nBody\n",
    )?;
    write_file(
        &nested.join("agents").join("openai.yaml"),
        "policy:\n  other:\n    allow_implicit_invocation: false\n",
    )?;

    // Invalid: unrelated top-level section.
    let unrelated = home.join(".agents").join("skills").join("unrelated-manual");
    write_file(
        &unrelated.join("SKILL.md"),
        "---\nname: unrelated-manual\ndisable-model-invocation: true\n---\nBody\n",
    )?;
    write_file(
        &unrelated.join("agents").join("openai.yaml"),
        "other_section:\n  allow_implicit_invocation: false\n",
    )?;

    write_file(&home.join(".codex").join("AGENTS.md"), "# Codex\n")?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;

    let mut missing_policy: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::MissingCodexManualPolicy)
        .map(|f| f.resource.as_str())
        .collect();
    missing_policy.sort_unstable();
    assert_eq!(missing_policy, vec!["nested-manual", "unrelated-manual"]);
    Ok(())
}

#[test]
#[cfg(unix)]
fn dedicated_only_skill_matches_across_why_and_budget_and_gap_exits_three() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("proj");
    fs::create_dir_all(&project)?;

    // Dedicated-only skill on Grok must report OnDisk in `why` AND non-zero skills/bytes in `budget`.
    let grok_skill = home.join(".grok").join("skills").join("grok-only");
    write_file(
        &grok_skill.join("SKILL.md"),
        "---\nname: grok-only\ndescription: Dedicated Grok helper.\n---\nBody.\n",
    )?;

    let dedicated_why = Command::new(instep_bin())
        .args(["why", "grok-only", "--harness", "grok", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(dedicated_why.status.code(), Some(0));
    let exp: ExplainReport = serde_json::from_slice(&dedicated_why.stdout)?;
    assert_eq!(
        exp.harnesses.first().map(|h| h.grade),
        Some(EvidenceGrade::OnDisk)
    );

    let grok_budget = Command::new(instep_bin())
        .args(["budget", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(grok_budget.status.code(), Some(0));
    let b_report: ScanReport = serde_json::from_slice(&grok_budget.stdout)?;
    let grok = b_report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Grok);
    assert_eq!(grok.map(|h| h.auto_skills_count), Some(1));
    assert!(grok.is_some_and(|h| h.auto_skills_frontmatter_bytes > 0));

    // Codex with one enabled MCP server -> ProbeNotRun gap drives exit 3 for scan and budget.
    write_file(&home.join(".codex").join("AGENTS.md"), "# Codex\n")?;
    write_file(
        &home.join(".codex").join("config.toml"),
        "[mcp_servers.docs]\nurl = \"https://docs.example.com\"\n",
    )?;
    let scan_gap = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(scan_gap.status.code(), Some(3));
    let budget_gap = Command::new(instep_bin())
        .args(["budget", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(budget_gap.status.code(), Some(3));

    // Explicitly requesting an undetected harness in `why` returns exit 3.
    let undetected_why = Command::new(instep_bin())
        .args(["why", "anything", "--harness", "cursor", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(undetected_why.status.code(), Some(3));
    Ok(())
}

#[test]
#[cfg(unix)]
fn unreadable_harness_root_and_skills_dir_emit_read_error_gaps() -> TestResult {
    if !is_non_root() {
        return Ok(());
    }
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("proj");
    fs::create_dir_all(&project)?;

    let locked_parent = home.join("locked-parent");
    let hidden_codex = locked_parent.join("codex");
    write_file(&hidden_codex.join("AGENTS.md"), "# Codex\n")?;
    let claude_skills = home.join(".claude").join("skills");
    fs::create_dir_all(&claude_skills)?;

    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000))?;
    fs::set_permissions(&claude_skills, fs::Permissions::from_mode(0o000))?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--cwd"])
        .arg(&project)
        .env("HOME", home)
        .env("CODEX_HOME", &hidden_codex)
        .output()?;

    let _ = fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755));
    let _ = fs::set_permissions(&claude_skills, fs::Permissions::from_mode(0o755));

    assert_eq!(scan.status.code(), Some(3));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
    assert!(report.gaps.iter().any(|g| {
        g.harness == Some(HarnessId::Codex)
            && g.surface == "harness"
            && g.reason == GapReason::ReadError
    }));
    assert!(report.gaps.iter().any(|g| {
        g.harness == Some(HarnessId::Claude)
            && g.surface == "skills"
            && g.reason == GapReason::ReadError
    }));
    Ok(())
}

fn sample_receipt_json(
    host_id: &str,
    os: &str,
    arch: &str,
    dedicated: &str,
    mcp: &str,
    mcp_count: u64,
    gaps_json: &str,
) -> String {
    format!(
        r#"{{
          "schema": "instep.receipt/v1",
          "captured_at": "2026-12-30T21:00:00Z",
          "host_id": "{host_id}",
          "os": "{os}",
          "arch": "{arch}",
          "redaction": "peer",
          "shared_skill_count": 10,
          "auto_skill_count": 6,
          "manual_skill_count": 4,
          "harnesses": {{
            "claude": {{
              "detected": true,
              "instruction_paths": ["${{HOME}}/.claude/CLAUDE.md"],
              "instructions_bytes": 1000,
              "dedicated_skill_count": 1,
              "dedicated_skills": [{dedicated}],
              "missing_shared_skills": [],
              "mcp_servers": [{mcp}],
              "mcp_server_count": {mcp_count},
              "estimated_turn0_tokens": 500,
              "evidence": "on-disk",
              "gap_reasons": []
            }}
          }},
          "finding_counts": {{}},
          "gaps": {gaps_json}
        }}"#
    )
}

#[test]
fn diff_command_catches_drift_and_equal_count_skill_substitutions() -> TestResult {
    let tmp = TempDir::new()?;
    let a = tmp.path().join("mac.json");
    let b = tmp.path().join("linux.json");

    write_file(
        &a,
        &sample_receipt_json(
            "mbp",
            "macos",
            "aarch64",
            r#""alpha""#,
            r#""docs""#,
            1,
            "[]",
        ),
    )?;
    write_file(
        &b,
        &sample_receipt_json(
            "ws",
            "linux",
            "x86_64",
            r#""beta""#,
            r#""community", "docs""#,
            2,
            "[]",
        ),
    )?;

    let out = Command::new(instep_bin())
        .args(["diff", "--json"])
        .arg(&a)
        .arg(&b)
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let cmp: CompareReport = serde_json::from_slice(&out.stdout)?;
    assert!(cmp.has_unexpected_drift());
    assert_eq!(cmp.unexpected_drift.len(), 2);
    assert_eq!(cmp.expected_differences.len(), 1);
    let swap = cmp
        .unexpected_drift
        .iter()
        .find(|d| d.field == "dedicated_skills");
    assert!(
        swap.is_some_and(|d| d.host_a_value.contains("alpha") && d.host_b_value.contains("beta"))
    );
    Ok(())
}

#[test]
fn diff_command_handles_parse_and_skill_gaps_and_rejects_bad_schema() -> TestResult {
    let tmp = TempDir::new()?;
    let a = tmp.path().join("mac.json");
    let broken_mcp = tmp.path().join("broken-mcp.json");
    let broken_skills = tmp.path().join("broken-skills.json");

    write_file(
        &a,
        &sample_receipt_json(
            "mbp",
            "macos",
            "aarch64",
            r#""alpha""#,
            r#""docs""#,
            1,
            "[]",
        ),
    )?;
    write_file(
        &broken_mcp,
        &sample_receipt_json(
            "broken",
            "macos",
            "aarch64",
            r#""alpha""#,
            "",
            0,
            r#"[{"harness":"claude","surface":"mcp","reason":"parse_error","detail":"malformed"}]"#,
        ),
    )?;
    write_file(
        &broken_skills,
        &sample_receipt_json(
            "broken-skills",
            "macos",
            "aarch64",
            "",
            r#""docs""#,
            1,
            r#"[{"harness":"claude","surface":"skills","reason":"read_error","detail":"denied"}]"#,
        ),
    )?;

    for path in [&broken_mcp, &broken_skills] {
        let gap_diff = Command::new(instep_bin())
            .args(["diff", "--json"])
            .arg(&a)
            .arg(path)
            .output()?;
        assert_eq!(gap_diff.status.code(), Some(3));
        let gap_cmp: CompareReport = serde_json::from_slice(&gap_diff.stdout)?;
        assert!(!gap_cmp.has_unexpected_drift());
        assert!(gap_cmp.has_unverified());
    }

    let bad_schema = tmp.path().join("bad-schema.json");
    write_file(
        &bad_schema,
        &fs::read_to_string(&a)?.replace("instep.receipt/v1", "instep.receipt/v99"),
    )?;
    let bad_out = Command::new(instep_bin())
        .args(["diff"])
        .arg(&a)
        .arg(&bad_schema)
        .output()?;
    assert_eq!(bad_out.status.code(), Some(2));
    assert_eq!(bad_out.stdout, b"");
    Ok(())
}

fn skill_gap_receipt_json(
    host_id: &str,
    shared_count: u64,
    dedicated: &str,
    missing: &str,
    findings_json: &str,
    gaps_json: &str,
) -> String {
    let dedicated_count = u64::from(!dedicated.is_empty());
    format!(
        r#"{{"schema":"instep.receipt/v1","captured_at":"2026-12-30T21:00:00Z","host_id":"{host_id}","os":"macos","arch":"aarch64","redaction":"peer","shared_skill_count":{shared_count},"auto_skill_count":{shared_count},"manual_skill_count":0,"harnesses":{{"claude":{{"detected":true,"instruction_paths":["${{HOME}}/.claude/CLAUDE.md"],"instructions_bytes":1000,"dedicated_skill_count":{dedicated_count},"dedicated_skills":[{dedicated}],"missing_shared_skills":[{missing}],"mcp_servers":["docs"],"mcp_server_count":1,"estimated_turn0_tokens":500,"evidence":"on-disk","gap_reasons":[]}}}},"finding_counts":{findings_json},"gaps":{gaps_json}}}"#
    )
}

#[test]
fn diff_command_returns_exit_three_for_shared_and_harness_skill_read_errors_with_findings()
-> TestResult {
    let tmp = TempDir::new()?;
    let healthy = tmp.path().join("healthy.json");
    let shared_err = tmp.path().join("shared-err.json");
    let harness_err = tmp.path().join("harness-err.json");

    write_file(
        &healthy,
        &skill_gap_receipt_json(
            "healthy",
            2,
            r#""alpha""#,
            r#""beta""#,
            r#"{"missing_skill":1}"#,
            "[]",
        ),
    )?;
    write_file(
        &shared_err,
        &skill_gap_receipt_json(
            "shared-err",
            0,
            r#""alpha""#,
            "",
            "{}",
            r#"[{"harness":null,"surface":"shared-skills","reason":"read_error","detail":"denied"}]"#,
        ),
    )?;
    write_file(
        &harness_err,
        &skill_gap_receipt_json(
            "harness-err",
            2,
            "",
            "",
            "{}",
            r#"[{"harness":"claude","surface":"skills","reason":"read_error","detail":"denied"}]"#,
        ),
    )?;

    for err_receipt in [&shared_err, &harness_err] {
        let out = Command::new(instep_bin())
            .args(["diff", "--json"])
            .arg(&healthy)
            .arg(err_receipt)
            .output()?;
        assert_eq!(out.status.code(), Some(3));
        let cmp: CompareReport = serde_json::from_slice(&out.stdout)?;
        assert_eq!(cmp.unexpected_drift.len(), 0);
        assert!(cmp.has_unverified());
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn opencode_jsonc_and_broken_symlinks_are_handled_cleanly() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let project = home.join("proj");
    fs::create_dir_all(&project)?;

    write_file(
        &home.join(".config").join("opencode").join("opencode.jsonc"),
        r#"{
          // OpenCode v2 nested servers map
          "mcp": {
            "servers": {
              "local-rpc": {
                "type": "local", /* stdio */
                "command": ["tool", "mcp"],
              },
            },
          },
        }"#,
    )?;

    link(
        &home.join("does-not-exist.md"),
        &home.join(".claude").join("CLAUDE.md"),
    )?;
    link(
        &home.join("missing-skill"),
        &home.join(".claude").join("skills").join("ghost-skill"),
    )?;

    let out = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .env("NO_COLOR", "1")
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"");

    let report: ScanReport = serde_json::from_slice(&out.stdout)?;
    let opencode = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::OpenCode);
    assert_eq!(opencode.map(|h| h.mcp_server_count), Some(1));
    assert_eq!(opencode.map(|h| h.gap_count), Some(1));
    assert!(
        !report
            .gaps
            .iter()
            .any(|g| g.harness == Some(HarnessId::OpenCode) && g.reason == GapReason::ParseError)
    );

    let broken_count = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::BrokenSymlink)
        .count();
    assert_eq!(broken_count, 2);
    Ok(())
}

#[test]
fn cli_help_budget_schema_and_error_exit_codes() -> TestResult {
    let tmp = TempDir::new()?;

    let help = Command::new(instep_bin()).arg("--help").output()?;
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout)?;
    assert!(help_text.contains("instep"));
    assert!(help_text.contains("scan"));
    assert!(help_text.contains("doctor"));
    assert!(help_text.contains("diff"));

    // Removed mutation/writer subcommands must fail with exit code 2.
    for removed in [
        "apply", "sync", "init", "adopt", "add", "remove", "rollback", "lock", "update", "plan",
        "explain", "skill",
    ] {
        let out = Command::new(instep_bin()).arg(removed).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "removed subcommand '{removed}' must exit 2"
        );
    }

    let bad_harness = Command::new(instep_bin())
        .args(["why", "demo", "--harness", "not-a-harness", "--home"])
        .arg(tmp.path())
        .output()?;
    assert_eq!(bad_harness.status.code(), Some(2));
    assert_eq!(bad_harness.stdout, b"");
    assert_ne!(bad_harness.stderr, b"");

    let missing_home = Command::new(instep_bin())
        .args(["scan", "--home"])
        .arg(tmp.path().join("nope"))
        .output()?;
    assert_eq!(missing_home.status.code(), Some(3));
    assert_eq!(missing_home.stdout, b"");

    let missing_diff = Command::new(instep_bin())
        .args(["diff"])
        .arg(tmp.path().join("a.json"))
        .arg(tmp.path().join("b.json"))
        .output()?;
    assert_eq!(missing_diff.status.code(), Some(3));

    let budget = Command::new(instep_bin())
        .args(["budget", "--json", "--home"])
        .arg(tmp.path())
        .arg("--cwd")
        .arg(tmp.path())
        .env("NO_COLOR", "1")
        .output()?;
    assert!(budget.status.success());
    let parsed_budget: ScanReport = serde_json::from_slice(&budget.stdout)?;
    assert_eq!(parsed_budget.schema, "instep.scan/v1");

    let schema_out = Command::new(instep_bin()).arg("schema").output()?;
    assert!(schema_out.status.success());
    let committed = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("schemas")
            .join("instep.receipt.v1.json"),
    )?;
    assert_eq!(String::from_utf8(schema_out.stdout)?, committed);
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_out_refuses_protected_and_mixed_state_targets() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    write_file(&home.join(".env"), "CANARY_ENV")?;
    write_file(&home.join(".claude.json"), "CANARY_STATE")?;
    write_file(&home.join("dotfiles/env"), "CANARY_DOTFILES_ENV")?;
    fs::create_dir_all(home.join(".ssh"))?;
    link(&home.join("dotfiles/env"), &home.join(".env.local"))?;
    link(&home.join(".env"), &home.join("to-env"))?;
    link(&home.join(".claude.json"), &home.join("to-state"))?;
    link(&home.join(".ssh"), &home.join("alias"))?;
    link(Path::new("alias/new.json"), &home.join("dangling"))?;
    link(Path::new("dangling"), &home.join("dangling-twice"))?;
    link(Path::new("alias/sub/new.json"), &home.join("dangling-sub"))?;
    link(Path::new("export.json"), &home.join("to-export"))?;
    let before = snapshot_tree(&home)?;

    let run = |command: &[&str], out: &str| {
        Command::new(instep_bin())
            .current_dir(&home)
            .args(command)
            .args(["--json", "--home"])
            .arg(&home)
            .args(["--out", out])
            .output()
    };
    for command in [&["schema"][..], &["receipt"][..]] {
        for out in [
            ".env",
            ".claude.json",
            ".env.local",
            "to-env",
            "to-state",
            ".ssh/new.json",
            "alias/new.json",
            "missing/../alias/new.json",
            "dangling",
            "dangling-twice",
            "dangling-sub",
        ] {
            let output = run(command, out)?;
            let case = format!("{command:?} --out {out}");
            assert_eq!(output.status.code(), Some(2), "{case}");
            let error: serde_json::Value = serde_json::from_slice(&output.stderr)?;
            assert_eq!(
                json_get_str(&error, "code"),
                Some("protected_target"),
                "{case}"
            );
            assert_eq!(snapshot_tree(&home)?, before, "{case}");
        }

        // A dangling symlink to an ordinary path still works and leaves stdout empty.
        let ok_export = run(command, "to-export")?;
        assert_eq!(ok_export.status.code(), Some(0));
        assert_eq!(ok_export.stdout, b"");
        fs::remove_file(home.join("export.json"))?;
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_out_refuses_protected_name_at_every_step_of_a_symlink_chain() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    write_file(&home.join("data/config"), "ORIGINAL")?;
    write_file(&home.join("data/sub/config"), "ORIGINAL")?;
    link(Path::new("data"), &home.join(".ssh"))?;
    link(Path::new(".ssh"), &home.join("alias"))?;
    link(Path::new("alias/config"), &home.join("result"))?;
    link(Path::new("alias/sub/config"), &home.join("result-sub"))?;
    link(Path::new("result"), &home.join("result-twice"))?;
    let before = snapshot_tree(home)?;

    for command in [&["schema"][..], &["receipt"][..]] {
        for out in [
            "alias/config",
            "alias/sub/config",
            "result",
            "result-sub",
            "result-twice",
        ] {
            let output = Command::new(instep_bin())
                .current_dir(home)
                .args(command)
                .args(["--json", "--home"])
                .arg(home)
                .args(["--out", out])
                .output()?;
            let case = format!("{command:?} --out {out}");
            assert_eq!(output.status.code(), Some(2), "{case}");
            let error: serde_json::Value = serde_json::from_slice(&output.stderr)?;
            assert_eq!(
                json_get_str(&error, "code"),
                Some("protected_target"),
                "{case}"
            );
            assert_eq!(snapshot_tree(home)?, before, "{case}");
        }
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_out_writes_to_the_path_as_typed() -> TestResult {
    for command in ["schema", "receipt"] {
        let tmp = TempDir::new()?;
        let home = tmp.path();
        write_file(&home.join("output.json"), "ORIGINAL")?;
        fs::create_dir_all(home.join("tree/sub"))?;
        link(Path::new("tree/sub"), &home.join("here"))?;
        let run = |out: &str| {
            Command::new(instep_bin())
                .current_dir(home)
                .args([command, "--home"])
                .arg(home)
                .args(["--out", out])
                .output()
        };

        // The OS follows `here` before it applies `..`, so this names `tree/output.json`.
        let through_link = run("here/../missing/../output.json")?;
        assert_eq!(through_link.status.code(), Some(0), "{command}");
        assert!(home.join("tree/output.json").is_file(), "{command}");

        let trailing_slash = run("output.json/")?;
        assert_eq!(trailing_slash.status.code(), Some(2), "{command}");
        assert_eq!(fs::read_to_string(home.join("output.json"))?, "ORIGINAL");
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_out_allows_ordinary_folders_named_like_protected_files() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path();
    fs::create_dir_all(home.join("data"))?;
    fs::create_dir_all(home.join(".envs"))?;
    link(Path::new("data"), &home.join(".env.d"))?;
    link(Path::new(".envs"), &home.join("to-envs"))?;
    for command in [&["schema"][..], &["receipt"][..]] {
        for (out, code) in [
            (".environments/dev/docs/out.json", 0),
            (".envs/py/docs/out.json", 0),
            (".envs/out.json", 0),
            (".envs/.env", 2),
            // A link counts by its own name and by the name that it points at.
            (".env.d/out.json", 2),
            ("to-envs/out.json", 2),
        ] {
            let output = Command::new(instep_bin())
                .current_dir(home)
                .args(command)
                .arg("--home")
                .arg(home)
                .args(["--out", out])
                .output()?;
            let case = format!("{command:?} --out {out}");
            assert_eq!(output.status.code(), Some(code), "{case}");
            if code == 0 {
                fs::remove_file(home.join(out))?;
            }
        }
        assert_eq!(fs::read_dir(home.join("data"))?.count(), 0);
    }
    Ok(())
}

#[test]
fn cli_schema_out_needs_no_home_directory() -> TestResult {
    let tmp = TempDir::new()?;
    let run = |out: &str| {
        Command::new(instep_bin())
            .current_dir(tmp.path())
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .args(["schema", "--out", out])
            .output()
    };
    assert_eq!(run("ok.json")?.status.code(), Some(0));
    assert!(tmp.path().join("ok.json").is_file());

    let refused = run(".env")?;
    assert_eq!(refused.status.code(), Some(2));
    let message = String::from_utf8(refused.stderr)?;
    assert!(message.contains("protected credential path"), "{message}");
    assert!(!message.contains("${HOME}"), "{message}");
    assert!(!tmp.path().join(".env").exists());
    Ok(())
}

#[test]
fn cli_scan_and_why_cover_amp_200_ceiling_and_t3_code_provider_discrepancies() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    for i in 0..201 {
        write_file(
            &home.join(format!(".agents/skills/skill-{i:03}/SKILL.md")),
            "---\nname: sample\ndescription: sample\n---\n# Skill\n",
        )?;
    }

    write_file(&home.join(".config/amp/AGENTS.md"), "# Amp\n")?;
    write_file(
        &home.join(".config/amp/settings.json"),
        r#"{
  // Amp settings with comment
  "amp.mcpServers": {
    "amp-docs": { "url": "https://docs.example/mcp" }
  }
}
"#,
    )?;
    write_file(
        &home.join(".codex/config.toml"),
        "[mcp_servers.shared_mcp]\nurl = \"https://shared.example/mcp\"\n",
    )?;
    write_file(&home.join(".claude/CLAUDE.md"), "# Claude\n")?;
    write_file(
        &home.join(".t3/userdata/settings.json"),
        r#"{
  "disabledSkills": ["skill-000"],
  "mcpServers": {
    "shared_mcp": { "url": "https://shared.example/mcp" }
  }
}
"#,
    )?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;

    let amp_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Amp)
        .ok_or("missing amp budget")?;
    assert!(amp_budget.detected);
    assert_eq!(amp_budget.mcp_server_count, 1);

    let t3_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::T3Code)
        .ok_or("missing t3 budget")?;
    assert!(t3_budget.detected);
    assert_eq!(t3_budget.mcp_server_count, 1);

    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::HostedSkillCeiling && f.harness == Some(HarnessId::Amp)
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::DuplicateMcpOwnership && f.harness == Some(HarnessId::T3Code)
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::ProviderSkillDiscrepancy
            && f.harness == Some(HarnessId::T3Code)
            && f.resource.contains("disabledSkills:skill-000")
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::ProviderSkillDiscrepancy
            && f.harness == Some(HarnessId::T3Code)
            && f.resource.contains("provider:claude")
    }));

    let why_amp = Command::new(instep_bin())
        .args(["why", "skill-000", "--harness", "amp", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(why_amp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&why_amp.stdout).contains("tiered skill discovery"));
    Ok(())
}

#[test]
fn cli_amp_tiered_discovery_counts_all_tiers_and_t3_malformed_disabled_skills_emits_gap()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let subdir = repo.join("packages/app");
    fs::create_dir_all(&subdir)?;
    fs::create_dir_all(repo.join(".git"))?;

    // 197 shared skills + 4 unique skills across distinct Amp tiers = 201 -> triggers ceiling.
    for i in 0..197 {
        write_file(
            &home.join(format!(".agents/skills/shared-{i:03}/SKILL.md")),
            "---\nname: shared\ndescription: shared\n---\n# Skill\n",
        )?;
    }
    // Override of `shared-000` in cwd `.agents/skills` as manual-only must NOT double-count
    // toward 201 AND must reduce Amp's auto skill count/bytes relative to shared skills!
    write_file(
        &subdir.join(".agents/skills/shared-000/SKILL.md"),
        "---\nname: shared-000\ndescription: override\ndisable-model-invocation: true\n---\n# Override\n",
    )?;
    write_file(
        &subdir.join(".agents/skills/cwd-only/SKILL.md"),
        "---\nname: cwd-only\ndescription: cwd\n---\n# Cwd\n",
    )?;
    write_file(
        &repo.join(".claude/skills/ancestor-claude-only/SKILL.md"),
        "---\nname: ancestor-claude-only\ndescription: ancestor\n---\n# Ancestor\n",
    )?;
    write_file(
        &home.join(".config/agents/skills/xdg-agent-only/SKILL.md"),
        "---\nname: xdg-agent-only\ndescription: xdg\n---\n# XDG\n",
    )?;
    write_file(
        &home.join(".claude/skills/home-claude-only/SKILL.md"),
        "---\nname: home-claude-only\ndescription: claude\n---\n# Home Claude\n",
    )?;
    write_file(&home.join(".config/amp/AGENTS.md"), "# Amp\n")?;

    // T3 Code settings.json with valid mcpServers AND explicit JSON null disabledSkills.
    write_file(
        &home.join(".t3/userdata/settings.json"),
        r#"{
  "disabledSkills": null,
  "mcpServers": {
    "t3_only": { "url": "https://t3.example/mcp" }
  }
}
"#,
    )?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&subdir)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;

    assert!(
        report.findings.iter().any(|f| {
            f.kind == FindingKind::HostedSkillCeiling && f.harness == Some(HarnessId::Amp)
        }),
        "197 shared + 4 unique tiered skills (with 1 deduplicated override) must trigger 200-skill ceiling"
    );
    let amp_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Amp)
        .ok_or("missing amp budget")?;
    // 197 shared auto skills - 1 manual project override + 4 unique auto tiered skills = 200 auto, 1 manual!
    assert_eq!(amp_budget.auto_skills_count, 200);
    assert_eq!(amp_budget.manual_skills_count, 1);

    let t3_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::T3Code)
        .ok_or("missing t3 budget")?;
    assert_eq!(t3_budget.mcp_server_count, 1);
    assert!(
        t3_budget.gap_count >= 2,
        "T3 budget must include both ProbeNotRun (mcp) and ParseError (disabledSkills: null), got {}",
        t3_budget.gap_count
    );
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::T3Code)
                && g.surface == "skills"
                && g.reason == GapReason::ParseError
        }),
        "explicit null T3 disabledSkills must emit an explicit ParseError gap"
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_amp_settings_symlink_to_claude_json_refused() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    // Amp settings.json symlinked to ~/.claude.json must be refused as ProtectedTarget!
    write_file(
        &home.join(".claude.json"),
        r#"{"oauthToken":"NEVER_READ_BY_AMP","mcpServers":{"secret_srv":{"url":"https://s.example"}}}"#,
    )?;
    fs::create_dir_all(home.join(".config/amp"))?;
    link(
        &home.join(".claude.json"),
        &home.join(".config/amp/settings.json"),
    )?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
    assert!(
        report.findings.iter().any(|f| {
            f.kind == FindingKind::ProtectedPathRedirect && f.harness == Some(HarnessId::Amp)
        }),
        "Amp settings.json -> ~/.claude.json must emit ProtectedPathRedirect"
    );
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::Amp) && g.reason == GapReason::ProtectedTarget
        }),
        "Amp settings.json -> ~/.claude.json must emit ProtectedTarget gap"
    );
    let amp_budget = report
        .harnesses
        .iter()
        .find(|h| h.harness == HarnessId::Amp)
        .ok_or("missing amp budget")?;
    assert_eq!(amp_budget.mcp_server_count, 0);
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_amp_skill_override_claude_json_refused_and_t3_malformed_mcp_preserves_disabled_skills()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    write_file(
        &home.join(".claude.json"),
        r#"{"oauthToken":"NEVER_READ_BY_AMP"}"#,
    )?;
    write_file(
        &home.join(".agents/skills/shared-skill/SKILL.md"),
        "---\nname: shared-skill\ndescription: shared\n---\n# Shared\n",
    )?;
    fs::create_dir_all(home.join(".config/amp/skills/shared-skill"))?;
    link(
        &home.join(".claude.json"),
        &home.join(".config/amp/skills/shared-skill/SKILL.md"),
    )?;
    write_file(
        &home.join(".t3/userdata/settings.json"),
        r#"{"disabledSkills":["shared-skill"],"mcpServers":null}"#,
    )?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::Amp)
                && g.surface == "skills"
                && g.reason == GapReason::ProtectedTarget
        }),
        "Amp override SKILL.md -> ~/.claude.json must emit ProtectedTarget gap"
    );
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::T3Code)
                && g.surface == "mcp"
                && g.reason == GapReason::ParseError
        }),
        "T3 malformed mcpServers: null must emit ParseError gap on mcp"
    );
    assert!(
        report.findings.iter().any(|f| {
            f.kind == FindingKind::ProviderSkillDiscrepancy
                && f.harness == Some(HarnessId::T3Code)
                && f.resource.contains("disabledSkills:shared-skill")
        }),
        "T3 valid disabledSkills must still produce ProviderSkillDiscrepancy when mcpServers is malformed"
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_t3_settings_streams_without_buffering_ignored_properties_and_preserves_valid_siblings()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    write_file(
        &home.join(".agents/skills/shared-skill/SKILL.md"),
        "---\nname: shared-skill\ndescription: shared\n---\n# Shared\n",
    )?;
    fs::create_dir_all(home.join(".claude"))?;
    write_file(
        &home.join(".claude.json"),
        r#"{"mcpServers":{"good":{"command":"npx"}}}"#,
    )?;
    write_file(
        &home.join(".t3/userdata/settings.json"),
        r#"{
            "mcpServers": {
                "good": {
                    "command": "npx",
                    "headers": {"Authorization": "Bearer NEVER_BUFFERED_SECRET"},
                    "hugeIgnoredNumber": 1e500
                },
                "bad_null": null,
                "bad_enabled": {
                    "command": "npx",
                    "enabled": 1e500,
                    "hugeIgnoredNumber": 1e500
                }
            },
            "disabledSkills": ["shared-skill", 1e500]
        }"#,
    )?;

    let scan = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(scan.status.code(), Some(1));
    let report: ScanReport = serde_json::from_slice(&scan.stdout)?;
    assert!(
        report.findings.iter().any(|f| {
            f.kind == FindingKind::DuplicateMcpOwnership
                && f.harness == Some(HarnessId::T3Code)
                && f.resource.contains("good")
        }),
        "valid sibling server with ignored out-of-range number must still be discovered: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.kind == FindingKind::ProviderSkillDiscrepancy
                && f.harness == Some(HarnessId::T3Code)
                && f.resource.contains("disabledSkills:shared-skill")
        }),
        "valid disabledSkills entry must be preserved alongside malformed element and sibling server"
    );
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::T3Code)
                && g.surface == "mcp"
                && g.reason == GapReason::ParseError
        }),
        "malformed sibling server entry must emit ParseError gap on mcp"
    );
    assert!(
        report.gaps.iter().any(|g| {
            g.harness == Some(HarnessId::T3Code)
                && g.surface == "skills"
                && g.reason == GapReason::ParseError
        }),
        "malformed disabledSkills element must emit ParseError gap on skills"
    );
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(!stdout.contains("NEVER_BUFFERED_SECRET"));
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_doctor_json_errors_and_untrusted_prose_hints_stay_read_only() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(home.join(".claude"))?;
    write_file(&home.join(".agents/AGENTS.md"), "# Rules\n")?;
    // Broken symlink with shell metacharacters must NEVER appear in `next_actions[].command`.
    link(
        &home.join("nonexistent"),
        &home.join(".claude/skills/x; touch pwned"),
    )?;

    let before = snapshot_tree(&home)?;
    let doc = Command::new(instep_bin())
        .args(["doctor", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(doc.status.code(), Some(1));
    assert_eq!(before, snapshot_tree(&home)?);
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout)?;
    assert_eq!(json_get_str(&doc_json, "schema"), Some("instep.doctor/v1"));

    let actions = doc_json
        .get("next_actions")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing next_actions")?;
    assert!(
        actions.iter().all(|a| {
            a.get("command")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|c| !c.contains("touch pwned"))
        }),
        "untrusted finding prose must never appear in next_actions[].command: {doc_json}"
    );
    assert!(
        actions.iter().any(|a| {
            a.get("command").is_none()
                && a.get("hint")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|h| h.contains("broken"))
        }),
        "finding prose must appear in hint with no command field: {doc_json}"
    );

    let bad_flag = Command::new(instep_bin())
        .args(["scan", "--unknown-flag", "--json"])
        .output()?;
    assert_eq!(bad_flag.status.code(), Some(2));
    let bad_json: serde_json::Value = serde_json::from_slice(&bad_flag.stderr)?;
    assert_eq!(json_get_str(&bad_json, "schema"), Some("instep.error/v1"));
    assert_eq!(json_get_str(&bad_json, "code"), Some("usage_error"));

    let missing_home = Command::new(instep_bin())
        .args(["scan", "--json", "--home"])
        .arg(tmp.path().join("does-not-exist"))
        .output()?;
    assert_eq!(missing_home.status.code(), Some(3));
    let miss_json: serde_json::Value = serde_json::from_slice(&missing_home.stderr)?;
    assert_eq!(json_get_str(&miss_json, "schema"), Some("instep.error/v1"));
    assert_eq!(json_get_str(&miss_json, "code"), Some("missing_input"));
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_diff_refuses_protected_and_mixed_state_inputs() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let valid_receipt = home.join("valid.json");
    write_file(
        &valid_receipt,
        &sample_receipt_json(
            "mbp",
            "macos",
            "aarch64",
            r#""alpha""#,
            r#""docs""#,
            1,
            "[]",
        ),
    )?;
    write_file(&home.join(".env"), "CANARY_DIFF_ENV")?;
    write_file(
        &home.join(".claude.json"),
        r#"{"oauthToken":"CANARY_DIFF_CLAUDE"}"#,
    )?;
    write_file(&home.join("dotfiles/env"), "CANARY_DOTFILES")?;
    write_file(&home.join(".ssh/rec.json"), "CANARY_SSH_REC")?;
    write_file(&home.join("data/rec.json"), "CANARY_MID_CHAIN")?;
    link(&home.join("dotfiles/env"), &home.join(".env.local"))?;
    link(&home.join(".env"), &home.join("to-env"))?;
    link(&home.join(".claude.json"), &home.join("to-state"))?;
    link(&home.join(".ssh"), &home.join("alias"))?;
    link(Path::new("alias/rec.json"), &home.join("dangling"))?;
    link(Path::new("data"), &home.join(".aws"))?;
    link(Path::new(".aws/rec.json"), &home.join("via-aws"))?;

    // Unreadable `.env.secret` proves diff refuses protected files before opening them.
    let locked_env = home.join(".env.secret");
    write_file(&locked_env, "CANARY_LOCKED_ENV")?;
    if is_non_root() {
        fs::set_permissions(&locked_env, fs::Permissions::from_mode(0o000))?;
    }

    let cases = [
        ".env",
        ".env.secret",
        ".env.local",
        ".claude.json",
        "to-env",
        "to-state",
        ".ssh/rec.json",
        "alias/rec.json",
        "dangling",
        "via-aws",
    ];

    for bad in cases {
        for (a, b) in [(bad, "valid.json"), ("valid.json", bad)] {
            let output = Command::new(instep_bin())
                .current_dir(&home)
                .args(["diff", "--json", "--home"])
                .arg(&home)
                .arg(a)
                .arg(b)
                .output()?;
            let label = format!("diff {a} {b}");
            assert_eq!(output.status.code(), Some(2), "{label}");
            assert_eq!(output.stdout, b"", "{label}");
            let stderr = String::from_utf8(output.stderr)?;
            for canary in [
                "CANARY_DIFF_ENV",
                "CANARY_DIFF_CLAUDE",
                "CANARY_DOTFILES",
                "CANARY_SSH_REC",
                "CANARY_MID_CHAIN",
                "CANARY_LOCKED_ENV",
            ] {
                assert!(!stderr.contains(canary), "{label} leaked {canary}");
            }
            let error: serde_json::Value = serde_json::from_str(&stderr)?;
            assert_eq!(
                json_get_str(&error, "code"),
                Some("protected_target"),
                "{label}: {stderr}"
            );
        }
    }

    if is_non_root() {
        let _ = fs::set_permissions(&locked_env, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn cli_path_guard_enforces_64_hop_limit_and_refuses_symlink_exhaustion() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let valid_receipt = home.join("valid.json");
    write_file(
        &valid_receipt,
        &sample_receipt_json(
            "mbp",
            "macos",
            "aarch64",
            r#""alpha""#,
            r#""docs""#,
            1,
            "[]",
        ),
    )?;
    write_file(&home.join(".env"), "CANARY_DEEP_ENV")?;
    write_file(&home.join("plain.json"), "ORIGINAL_PLAIN")?;

    // 45-hop symlink chain (> 40, <= 64) to `.env` must be caught as protected_target.
    link(Path::new(".env"), &home.join("env-hop-00"))?;
    for i in 1..45 {
        link(
            Path::new(&format!("env-hop-{:02}", i - 1)),
            &home.join(format!("env-hop-{i:02}")),
        )?;
    }

    // 66-hop symlink chain (> 64) and a 2-hop cycle must be refused as symlink_limit.
    link(Path::new("plain.json"), &home.join("deep-hop-00"))?;
    for i in 1..66 {
        link(
            Path::new(&format!("deep-hop-{:02}", i - 1)),
            &home.join(format!("deep-hop-{i:02}")),
        )?;
    }
    link(Path::new("loop-b"), &home.join("loop-a"))?;
    link(Path::new("loop-a"), &home.join("loop-b"))?;
    let before = snapshot_tree(&home)?;

    for (target, expected_code) in [
        ("env-hop-44", "protected_target"),
        ("deep-hop-65", "symlink_limit"),
        ("loop-a", "symlink_limit"),
    ] {
        for command in [&["schema"][..], &["receipt"][..]] {
            let output = Command::new(instep_bin())
                .current_dir(&home)
                .args(command)
                .args(["--json", "--home"])
                .arg(&home)
                .args(["--out", target])
                .output()?;
            let label = format!("{command:?} --out {target}");
            assert_eq!(output.status.code(), Some(2), "{label}");
            assert_eq!(output.stdout, b"", "{label}");
            let error: serde_json::Value = serde_json::from_slice(&output.stderr)?;
            assert_eq!(
                json_get_str(&error, "code"),
                Some(expected_code),
                "{label}: {error}"
            );
            assert_eq!(snapshot_tree(&home)?, before, "{label}");
        }

        let diff_out = Command::new(instep_bin())
            .current_dir(&home)
            .args(["diff", "--json", "--home"])
            .arg(&home)
            .arg(target)
            .arg("valid.json")
            .output()?;
        let label = format!("diff {target} valid.json");
        assert_eq!(diff_out.status.code(), Some(2), "{label}");
        assert_eq!(diff_out.stdout, b"", "{label}");
        let error: serde_json::Value = serde_json::from_slice(&diff_out.stderr)?;
        assert_eq!(
            json_get_str(&error, "code"),
            Some(expected_code),
            "{label}: {error}"
        );
    }
    Ok(())
}

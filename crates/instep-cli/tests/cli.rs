use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use instep_core::{
    CompareReport, EvidenceGrade, ExplainReport, FindingKind, GapReason, HarnessId,
    LayerExplainReport, LayerKind, ReceiptV1, ScanReport, Taint,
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

    let budget = Command::new(instep_bin())
        .args(["budget", "--json", "--home"])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert!(budget.status.success());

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
    assert!(String::from_utf8(help.stdout)?.contains("instep"));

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

#[cfg(unix)]
fn seed_explain_fixture(home: &Path, repo: &Path) -> TestResult {
    fs::create_dir_all(home.join(".claude"))?;
    fs::create_dir_all(repo)?;

    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

    write_file(
        &home.join(".config").join("instep").join("profile.toml"),
        &format!(
            r#"
schema = "instep.manifest/v1"

[instructions.global]
source = "${{PROFILE_DIR}}/AGENTS.md"
harnesses = ["claude"]

[mcp.docs]
harnesses = ["claude"]
[mcp.docs.transport]
kind = "http"
url = "https://base.example/mcp"

[[overlays]]
layer = "platform"
label = "current-platform"
when = {{ os = ["{os}"], arch = ["{arch}"] }}
[overlays.mcp.docs]
harnesses = ["claude"]
[overlays.mcp.docs.transport]
kind = "http"
url = "https://platform.example/mcp"

[[overlays]]
layer = "profile"
label = "work-gpu"
when = {{ profile = ["work"], role = ["gpu"], harness_installed = ["claude"] }}
[overlays.mcp.docs]
harnesses = ["claude"]
[overlays.mcp.docs.transport]
kind = "stdio"
command = "${{BIN:uvx}}"
args = ["docs-mcp"]

[[overlays]]
layer = "profile"
label = "wrong-role"
when = {{ role = ["never-set"] }}
[overlays.mcp.docs]
[overlays.mcp.docs.transport]
kind = "http"
url = "https://skipped.example/mcp"
[overlays.mcp.only_skipped]
[overlays.mcp.only_skipped.transport]
kind = "http"
url = "https://only-skipped.example/mcp"
"#
        ),
    )?;

    write_file(
        &home.join(".config").join("instep").join("local.toml"),
        r#"
schema = "instep.manifest/v1"

[mcp.docs]
harnesses = ["claude"]
[mcp.docs.transport]
kind = "stdio"
command = "${BIN:uvx}"
args = ["--config", "${LOCAL_DIR}/docs.toml"]
"#,
    )?;

    write_file(
        &repo.join(".agents").join("manifest.toml"),
        r#"
schema = "instep.manifest/v1"

[instructions.repo_guide]
source = "${REPO_ROOT}/.agents/AGENTS.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
"#,
    )?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn explain_command_resolves_layers_human_and_json_with_zero_writes() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    seed_explain_fixture(&home, &repo)?;

    let before_home = snapshot_tree(&home)?;
    let before_repo = snapshot_tree(&repo)?;

    let run = |extra: &[&str]| {
        Command::new(instep_bin())
            .arg("explain")
            .args(extra)
            .args([
                "--profile-name",
                "work",
                "--role",
                "gpu",
                "--bin",
                "uvx=/opt/bin/uvx",
                "--home",
            ])
            .arg(&home)
            .arg("--cwd")
            .arg(&repo)
            .env("NO_COLOR", "1")
            .output()
    };

    let json_out = run(&["docs", "--json"])?;
    assert_eq!(json_out.status.code(), Some(0));
    assert_eq!(json_out.stderr, b"");
    let report: LayerExplainReport = serde_json::from_slice(&json_out.stdout)?;
    assert!(report.found);
    let m = report.matches.first().ok_or("missing docs match")?;
    assert_eq!(m.winning_layer, LayerKind::LocalPrivate);
    assert_eq!(m.taint, Taint::LocalOnly);
    assert_eq!(m.shadowed.len(), 3);
    assert_eq!(report.skipped_by_predicate.len(), 1);

    let human_out = run(&["docs"])?;
    assert_eq!(human_out.status.code(), Some(0));
    let human = String::from_utf8(human_out.stdout)?;
    assert!(human.contains("L3 local-private"));
    assert!(human.contains("[local-only]"));
    assert!(human.contains("SHADOWED (3)"));
    assert!(human.contains("SKIPPED BY PREDICATE (1)"));

    let skipped_out = run(&["only_skipped", "--json"])?;
    assert_eq!(skipped_out.status.code(), Some(1));
    let skipped_report: LayerExplainReport = serde_json::from_slice(&skipped_out.stdout)?;
    assert!(!skipped_report.found);
    assert_eq!(skipped_report.skipped_by_predicate.len(), 1);

    assert_eq!(run(&["does_not_exist"])?.status.code(), Some(1));
    assert_eq!(before_home, snapshot_tree(&home)?);
    assert_eq!(before_repo, snapshot_tree(&repo)?);
    Ok(())
}

#[test]
#[cfg(unix)]
fn explain_command_enforces_exit_two_on_policy_and_protected_target_errors() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&repo)?;

    let taint_profile = tmp.path().join("taint-profile.toml");
    write_file(
        &taint_profile,
        "schema = \"instep.manifest/v1\"\n[instructions.bad]\nsource = \"${LOCAL_DIR}/secret.md\"\nharnesses = [\"claude\"]\n",
    )?;
    let taint_out = Command::new(instep_bin())
        .args(["explain", "bad", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--profile")
        .arg(&taint_profile)
        .output()?;
    assert_eq!(taint_out.status.code(), Some(2));
    assert_eq!(taint_out.stdout, b"");

    let escape_repo = tmp.path().join("escape-repo.toml");
    write_file(
        &escape_repo,
        "schema = \"instep.manifest/v1\"\n[instructions.escape]\nsource = \"${REPO_ROOT}/AGENTS.md\"\ntargets = { claude = \"${HOME}/.claude/CLAUDE.md\" }\n",
    )?;
    let sandbox_out = Command::new(instep_bin())
        .args(["explain", "escape", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--repo-manifest")
        .arg(&escape_repo)
        .output()?;
    assert_eq!(sandbox_out.status.code(), Some(2));
    assert_eq!(sandbox_out.stdout, b"");

    let bad_schema = tmp.path().join("bad-schema.toml");
    write_file(&bad_schema, "schema = \"instep.manifest/v99\"\n")?;
    let schema_out = Command::new(instep_bin())
        .args(["explain", "anything", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--profile")
        .arg(&bad_schema)
        .output()?;
    assert_eq!(schema_out.status.code(), Some(2));
    assert_eq!(schema_out.stdout, b"");

    let unknown_tok = tmp.path().join("unknown-tok.toml");
    write_file(
        &unknown_tok,
        "schema = \"instep.manifest/v1\"\n[instructions.tok]\nsource = \"${AWS_SECRET_ACCESS_KEY}/a.md\"\nharnesses = [\"claude\"]\n",
    )?;
    let tok_out = Command::new(instep_bin())
        .args(["explain", "tok", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--profile")
        .arg(&unknown_tok)
        .output()?;
    assert_eq!(tok_out.status.code(), Some(2));
    assert_eq!(tok_out.stdout, b"");

    let secret_auth = home.join(".codex").join("auth.json");
    write_file(&secret_auth, "EXPLAIN_AUTH_CANARY_4242\n")?;
    let default_profile = home.join(".config").join("instep").join("profile.toml");
    link(&secret_auth, &default_profile)?;
    let protected_out = Command::new(instep_bin())
        .args(["explain", "anything", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(protected_out.status.code(), Some(2));
    assert_eq!(protected_out.stdout, b"");
    let stderr = String::from_utf8(protected_out.stderr)?;
    assert!(!stderr.contains("EXPLAIN_AUTH_CANARY_4242"));
    assert!(stderr.contains("protected target"));
    Ok(())
}

#[test]
fn explain_command_exits_three_on_missing_home_explicit_file_or_no_manifests() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("empty-home");
    let repo = tmp.path().join("empty-repo");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&repo)?;

    let missing_home = Command::new(instep_bin())
        .args(["explain", "docs", "--home"])
        .arg(tmp.path().join("no-such-home"))
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(missing_home.status.code(), Some(3));
    assert_eq!(missing_home.stdout, b"");

    for flag in ["--profile", "--local", "--repo-manifest", "--repo-local"] {
        let missing_explicit = Command::new(instep_bin())
            .args(["explain", "docs", "--home"])
            .arg(&home)
            .arg("--cwd")
            .arg(&repo)
            .arg(flag)
            .arg(tmp.path().join("missing.toml"))
            .output()?;
        assert_eq!(missing_explicit.status.code(), Some(3), "flag={flag}");
        assert_eq!(missing_explicit.stdout, b"");
    }

    let none_found = Command::new(instep_bin())
        .args(["explain", "docs", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(none_found.status.code(), Some(3));
    assert_eq!(none_found.stdout, b"");
    Ok(())
}

#[test]
#[cfg(unix)]
fn explain_command_handles_home_cwd_local_overlay_repo_local_and_invalid_bin() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&repo)?;

    // Running from $HOME (no .git, no repo manifest) must let L3 local.toml target ${HOME} cleanly.
    write_file(
        &home.join(".config").join("instep").join("local.toml"),
        r#"
schema = "instep.manifest/v1"
[instructions.priv]
source = "${LOCAL_DIR}/notes.md"
harnesses = ["claude"]
"#,
    )?;
    let in_home = Command::new(instep_bin())
        .args(["explain", "priv", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&home)
        .output()?;
    assert_eq!(in_home.status.code(), Some(0));

    // L3 local.toml projecting into ${REPO_ROOT} fails closed with exit 2.
    let bad_local = tmp.path().join("bad-local.toml");
    write_file(
        &bad_local,
        r#"
schema = "instep.manifest/v1"
[instructions.leak]
source = "${LOCAL_DIR}/notes.md"
targets = { claude = "${REPO_ROOT}/CLAUDE.md" }
"#,
    )?;
    let leak_out = Command::new(instep_bin())
        .args(["explain", "leak", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--local")
        .arg(&bad_local)
        .output()?;
    assert_eq!(leak_out.status.code(), Some(2));
    assert_eq!(leak_out.stdout, b"");

    // L5 repo-local overrides L4 repo and wins with exit 0.
    write_file(
        &repo.join(".agents").join("manifest.toml"),
        "schema = \"instep.manifest/v1\"\n[compat.grok]\ncursor_rules = true\n",
    )?;
    write_file(
        &repo.join(".agents").join("manifest.local.toml"),
        "schema = \"instep.manifest/v1\"\n[compat.grok]\ncursor_rules = false\n",
    )?;
    let l5_out = Command::new(instep_bin())
        .args(["explain", "compat:grok.cursor_rules", "--json", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(l5_out.status.code(), Some(0));
    let l5_report: LayerExplainReport = serde_json::from_slice(&l5_out.stdout)?;
    let matched = l5_report.matches.first().ok_or("missing compat match")?;
    assert_eq!(matched.winning_layer, LayerKind::RepoLocal);
    assert_eq!(matched.shadowed.len(), 1);

    // Malformed --bin flag exits 2.
    let bad_bin = Command::new(instep_bin())
        .args(["explain", "priv", "--bin", "missing_equals", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&home)
        .output()?;
    assert_eq!(bad_bin.status.code(), Some(2));
    assert_eq!(bad_bin.stdout, b"");
    Ok(())
}

#[test]
#[cfg(unix)]
fn explain_blocks_relative_cwd_taint_bypass_claude_json_and_unignored_repo_local() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&repo)?;

    // 1. Relative `--cwd .` must still block L3 -> ${REPO_ROOT} taint leak and accept valid L4.
    let l3_leak = tmp.path().join("l3-leak.toml");
    write_file(
        &l3_leak,
        "schema = \"instep.manifest/v1\"\n[instructions.leak]\nsource = \"${LOCAL_DIR}/s.md\"\ntargets = { claude = \"${REPO_ROOT}/CLAUDE.md\" }\n",
    )?;
    let rel_leak = Command::new(instep_bin())
        .current_dir(&repo)
        .args(["explain", "leak", "--home"])
        .arg(&home)
        .args(["--cwd", ".", "--local"])
        .arg(&l3_leak)
        .output()?;
    assert_eq!(rel_leak.status.code(), Some(2));

    let l4_valid = repo.join(".agents").join("manifest.toml");
    write_file(
        &l4_valid,
        "schema = \"instep.manifest/v1\"\n[instructions.repo_ok]\nsource = \"${REPO_ROOT}/AGENTS.md\"\ntargets = { claude = \"${REPO_ROOT}/CLAUDE.md\" }\n",
    )?;
    let rel_ok = Command::new(instep_bin())
        .current_dir(&repo)
        .args(["explain", "repo_ok", "--home"])
        .arg(&home)
        .args(["--cwd", "."])
        .output()?;
    assert_eq!(rel_ok.status.code(), Some(0));

    // 2. `.claude.json` passed as a manifest is refused without reading or echoing secrets.
    let claude_json = home.join(".claude.json");
    write_file(
        &claude_json,
        r#"{"oauthToken":"CLAUDE_JSON_SECRET_CANARY_777"}"#,
    )?;
    let mixed_out = Command::new(instep_bin())
        .args(["explain", "anything", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .arg("--profile")
        .arg(&claude_json)
        .output()?;
    assert_eq!(mixed_out.status.code(), Some(2));
    let mixed_err = String::from_utf8(mixed_out.stderr)?;
    assert!(!mixed_err.contains("CLAUDE_JSON_SECRET_CANARY_777"));
    assert!(mixed_err.contains("protected target"));

    // 3. Auto-discovered `.agents/manifest.local.toml` in a Git repo must be gitignored & untracked.
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .arg(&repo)
        .output()?;
    assert!(git_init.status.success());
    write_file(
        &repo.join(".agents").join("manifest.local.toml"),
        "schema = \"instep.manifest/v1\"\n[compat.grok]\ncursor_rules = false\n",
    )?;
    let unignored = Command::new(instep_bin())
        .args(["explain", "compat:grok.cursor_rules", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(unignored.status.code(), Some(2));
    assert!(String::from_utf8(unignored.stderr)?.contains("gitignored"));

    // Adding it to `.gitignore` allows L5 auto-discovery to succeed (while staying sandboxed).
    write_file(&repo.join(".gitignore"), ".agents/manifest.local.toml\n")?;
    let ignored_ok = Command::new(instep_bin())
        .args(["explain", "compat:grok.cursor_rules", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(ignored_ok.status.code(), Some(0));

    // A tracked symlink pointing OUTSIDE the repository must still be refused by gitignore/tracking checks.
    fs::remove_file(repo.join(".agents").join("manifest.local.toml"))?;
    let outside = tmp.path().join("outside-l5.toml");
    write_file(
        &outside,
        "schema = \"instep.manifest/v1\"\n[compat.grok]\ncursor_rules = false\n",
    )?;
    link(&outside, &repo.join(".agents").join("manifest.local.toml"))?;
    let add_out = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["add", "-f", ".agents/manifest.local.toml"])
        .output()?;
    assert!(add_out.status.success());
    let tracked_link_out = Command::new(instep_bin())
        .args(["explain", "compat:grok.cursor_rules", "--home"])
        .arg(&home)
        .arg("--cwd")
        .arg(&repo)
        .output()?;
    assert_eq!(tracked_link_out.status.code(), Some(2));
    assert!(String::from_utf8(tracked_link_out.stderr)?.contains("tracked by git"));
    Ok(())
}

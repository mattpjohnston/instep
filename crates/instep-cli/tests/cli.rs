use std::fs;
use std::path::Path;
use std::process::Command;

use instep_core::{CompareReport, ExplainReport, ReceiptV1, ScanReport};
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

#[test]
#[cfg(unix)]
fn clean_synthetic_home_exits_zero_and_normalizes_receipt_paths() -> TestResult {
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

    let receipt_path = tmp.path().join("receipt.json");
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

    write_file(&project.join("AGENTS.md"), "# Project instructions\n")?;
    write_file(&project.join("CLAUDE.local.md"), "# Local scratch note\n")?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn drifted_synthetic_home_catches_leaks_missing_links_codex_policy_and_ignores_secrets()
-> TestResult {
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
    assert!(
        !stdout_text.contains("SUPER_SECRET_SHOULD_NEVER_APPEAR"),
        "secret value leaked into CLI stdout"
    );

    let report: ScanReport = serde_json::from_str(&stdout_text)?;
    assert_eq!(report.shared_skill_count, 2);
    assert_eq!(report.total_script_files, 1);

    let has_kind = |k| report.findings.iter().any(|f| f.kind == k);
    assert!(has_kind(instep_core::FindingKind::MissingSkill));
    assert!(has_kind(instep_core::FindingKind::MissingCodexManualPolicy));
    assert!(has_kind(instep_core::FindingKind::CrossHarnessRuleLeak));
    assert!(has_kind(
        instep_core::FindingKind::UnisolatedSkillInheritance
    ));
    assert!(has_kind(
        instep_core::FindingKind::ProjectInstructionShadowed
    ));
    assert!(has_kind(instep_core::FindingKind::UnpinnedRunner));
    assert!(has_kind(instep_core::FindingKind::ScriptPayload));

    let why = Command::new(instep_bin())
        .args([
            "why",
            "web-audit",
            "--harness",
            "claude",
            "--json",
            "--home",
        ])
        .arg(home)
        .arg("--cwd")
        .arg(&project)
        .output()?;
    assert_eq!(why.status.code(), Some(1));
    let exp: ExplainReport = serde_json::from_slice(&why.stdout)?;
    assert!(exp.found_in_shared);
    assert_eq!(exp.harnesses.len(), 1);
    assert_eq!(
        exp.harnesses.first().map(|h| h.grade),
        Some(instep_core::EvidenceGrade::Missing)
    );
    Ok(())
}

#[test]
fn diff_command_compares_two_receipt_files() -> TestResult {
    let tmp = TempDir::new()?;
    let a = tmp.path().join("mac.json");
    let b = tmp.path().join("linux.json");

    write_file(
        &a,
        r#"{
          "schema": "instep.receipt/v1",
          "captured_at": "2026-12-30T21:00:00Z",
          "host_id": "mbp",
          "os": "macos",
          "arch": "aarch64",
          "redaction": "peer",
          "shared_skill_count": 10,
          "auto_skill_count": 6,
          "manual_skill_count": 4,
          "harnesses": {
            "claude": {
              "detected": true,
              "instruction_paths": ["${HOME}/.claude/CLAUDE.md"],
              "instructions_bytes": 1000,
              "dedicated_skill_count": 10,
              "missing_shared_skills": [],
              "mcp_servers": ["docs"],
              "estimated_turn0_tokens": 500,
              "evidence": "on-disk"
            }
          },
          "finding_counts": {},
          "gaps": []
        }"#,
    )?;
    write_file(
        &b,
        r#"{
          "schema": "instep.receipt/v1",
          "captured_at": "2026-12-30T21:05:00Z",
          "host_id": "ws",
          "os": "linux",
          "arch": "x86_64",
          "redaction": "peer",
          "shared_skill_count": 10,
          "auto_skill_count": 6,
          "manual_skill_count": 4,
          "harnesses": {
            "claude": {
              "detected": true,
              "instruction_paths": ["${HOME}/.claude/CLAUDE.md"],
              "instructions_bytes": 1000,
              "dedicated_skill_count": 10,
              "missing_shared_skills": [],
              "mcp_servers": ["community", "docs"],
              "estimated_turn0_tokens": 500,
              "evidence": "on-disk"
            }
          },
          "finding_counts": {},
          "gaps": []
        }"#,
    )?;

    let out = Command::new(instep_bin())
        .args(["diff", "--json"])
        .arg(&a)
        .arg(&b)
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let cmp: CompareReport = serde_json::from_slice(&out.stdout)?;
    assert!(cmp.has_unexpected_drift());
    assert_eq!(cmp.unexpected_drift.len(), 1);
    assert_eq!(cmp.expected_differences.len(), 1);
    Ok(())
}

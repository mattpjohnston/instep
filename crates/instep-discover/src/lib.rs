#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use instep_core::{
    EvidenceGrade, FindingKind, GapReason, HarnessId, HarnessSnapshot, HostSnapshot,
    InstructionEntry, LeakObservation, McpExposure, McpServerEntry, McpTransport, Severity,
    SkillEntry, UnverifiedGap,
};
use serde::Deserialize;
use thiserror::Error;
use toml_edit::DocumentMut;

/// Errors returned by read-only discovery.
#[derive(Debug, Error)]
pub enum DiscoverError {
    #[error("home directory does not exist: {0}")]
    MissingHome(PathBuf),
}

/// Options controlling read-only discovery.
#[derive(Debug, Clone)]
pub struct DiscoverOptions {
    pub home_dir: PathBuf,
    pub cwd: PathBuf,
    pub host_id: String,
    pub captured_at: String,
    pub opencode_disable_claude_skills: bool,
}

/// Reserved client-owned directories that must never be counted as shared skills.
const RESERVED_SKILL_DIRS: &[&str] = &["synced", ".system", ".trash", ".staging"];

/// Scan a host strictly read-only without reading any credential files or executing tools.
///
/// # Errors
///
/// Returns [`DiscoverError::MissingHome`] if `options.home_dir` does not exist.
pub fn discover_host(options: &DiscoverOptions) -> Result<HostSnapshot, DiscoverError> {
    if !options.home_dir.is_dir() {
        return Err(DiscoverError::MissingHome(options.home_dir.clone()));
    }

    let home = &options.home_dir;
    let shared_skills = scan_shared_skills(home);

    let mut harnesses = Vec::with_capacity(HarnessId::ALL.len());
    for harness in HarnessId::ALL {
        harnesses.push(scan_harness(home, harness));
    }

    let leaks = detect_leaks(
        home,
        &options.cwd,
        &harnesses,
        options.opencode_disable_claude_skills,
    );

    Ok(HostSnapshot {
        host_id: options.host_id.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        captured_at: options.captured_at.clone(),
        shared_skills,
        harnesses,
        leaks,
    })
}

/// Normalize a path by replacing the host home prefix with `${HOME}` and using `/` separators.
#[must_use]
pub fn normalize_home_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        if rel.as_os_str().is_empty() {
            "${HOME}".to_owned()
        } else {
            format!("${{HOME}}/{}", rel.to_string_lossy().replace('\\', "/"))
        }
    } else {
        path.to_string_lossy().replace('\\', "/")
    }
}

fn scan_shared_skills(home: &Path) -> Vec<SkillEntry> {
    let root = home.join(".agents").join("skills");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };

    let mut skills = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let skill_md = path.join("SKILL.md");
        let Ok(content) = fs::read_to_string(&skill_md) else {
            continue;
        };

        let (fm, body) = split_frontmatter(&content);
        let manual_only = fm.is_some_and(frontmatter_disables_model_invocation);
        let has_codex_manual_policy = check_codex_manual_policy(&path);
        let frontmatter_bytes = fm.map_or(0, |s| u64::try_from(s.len()).unwrap_or(u64::MAX));
        let body_lines = u64::try_from(body.lines().count()).unwrap_or(u64::MAX);
        let script_count = count_files_recursively(&path.join("scripts"));
        let has_unpinned_runner = mentions_unpinned_runner(&content);

        skills.push(SkillEntry {
            name: name.to_owned(),
            canonical_path: normalize_home_path(&path, home),
            manual_only,
            has_codex_manual_policy,
            frontmatter_bytes,
            body_lines,
            script_count,
            has_unpinned_runner,
        });
    }

    skills.sort_by(|a, b| a.name.cmp(&b.name));
    skills
}

fn split_frontmatter(content: &str) -> (Option<&str>, &str) {
    let Some(rest) = content
        .strip_prefix("---\n")
        .or_else(|| content.strip_prefix("---\r\n"))
    else {
        return (None, content);
    };
    if let Some(end_idx) = rest.find("\n---") {
        let fm = rest.get(..end_idx);
        let after_marker = rest.get(end_idx.saturating_add(4)..).unwrap_or("");
        let body = after_marker
            .strip_prefix("\r\n")
            .or_else(|| after_marker.strip_prefix('\n'))
            .unwrap_or(after_marker);
        (fm, body)
    } else {
        (None, content)
    }
}

fn frontmatter_disables_model_invocation(fm: &str) -> bool {
    fm.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "disable-model-invocation: true"
    })
}

fn check_codex_manual_policy(skill_dir: &Path) -> bool {
    let yaml_path = skill_dir.join("agents").join("openai.yaml");
    let Ok(content) = fs::read_to_string(yaml_path) else {
        return false;
    };
    content
        .lines()
        .any(|line| line.trim() == "allow_implicit_invocation: false")
}

fn count_files_recursively(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            count = count.saturating_add(count_files_recursively(&path));
        } else if meta.is_file() {
            count = count.saturating_add(1);
        }
    }
    count
}

fn mentions_unpinned_runner(content: &str) -> bool {
    content.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (lower.contains("npx ") || lower.contains("pnpm dlx ") || lower.contains("bunx "))
            && lower.contains("@latest")
    })
}

fn scan_harness(home: &Path, harness: HarnessId) -> HarnessSnapshot {
    let root = harness_config_dir(home, harness);
    let detected = root.exists();

    let mut instructions = Vec::new();
    let mut dedicated_skills = BTreeSet::new();
    let mut reserved_dirs = BTreeSet::new();
    let mut broken_skill_links = Vec::new();
    let mut mcp_servers = Vec::new();
    let mut gaps = Vec::new();

    if detected {
        for inst_path in harness_instruction_paths(home, harness) {
            if let Some(entry) = inspect_instruction(&inst_path, home) {
                instructions.push(entry);
            }
        }

        let skills_root = harness_skills_dir(home, harness);
        scan_dedicated_skill_dir(
            &skills_root,
            &mut dedicated_skills,
            &mut reserved_dirs,
            &mut broken_skill_links,
        );

        read_harness_mcp(home, harness, &mut mcp_servers, &mut gaps);

        if harness == HarnessId::Cursor {
            gaps.push(UnverifiedGap {
                harness,
                surface: "user-rules".to_owned(),
                reason: GapReason::AppManaged,
                detail:
                    "Cursor User Rules are application-managed and cannot be proven from disk alone"
                        .to_owned(),
            });
        }
    }

    HarnessSnapshot {
        harness,
        detected,
        instructions,
        dedicated_skills,
        reserved_dirs,
        broken_skill_links,
        mcp_servers,
        gaps,
    }
}

fn harness_config_dir(home: &Path, harness: HarnessId) -> PathBuf {
    match harness {
        HarnessId::Claude => home.join(".claude"),
        HarnessId::Codex => home.join(".codex"),
        HarnessId::Antigravity => home.join(".gemini"),
        HarnessId::Pi => home.join(".pi").join("agent"),
        HarnessId::OpenCode => home.join(".config").join("opencode"),
        HarnessId::Copilot => home.join(".copilot"),
        HarnessId::Grok => home.join(".grok"),
        HarnessId::Cursor => home.join(".cursor"),
    }
}

fn harness_instruction_paths(home: &Path, harness: HarnessId) -> Vec<PathBuf> {
    match harness {
        HarnessId::Claude => vec![home.join(".claude").join("CLAUDE.md")],
        HarnessId::Codex => vec![
            home.join(".codex").join("AGENTS.override.md"),
            home.join(".codex").join("AGENTS.md"),
        ],
        HarnessId::Antigravity => vec![
            home.join(".gemini").join("GEMINI.md"),
            home.join(".gemini").join("AGENTS.md"),
        ],
        HarnessId::Pi => vec![
            home.join(".pi").join("agent").join("AGENTS.override.md"),
            home.join(".pi").join("agent").join("AGENTS.md"),
        ],
        HarnessId::OpenCode => vec![home.join(".config").join("opencode").join("AGENTS.md")],
        HarnessId::Copilot => vec![home.join(".copilot").join("copilot-instructions.md")],
        HarnessId::Grok => vec![home.join(".grok").join("AGENTS.md")],
        HarnessId::Cursor => Vec::new(),
    }
}

fn harness_skills_dir(home: &Path, harness: HarnessId) -> PathBuf {
    match harness {
        HarnessId::Claude => home.join(".claude").join("skills"),
        HarnessId::Codex => home.join(".codex").join("skills"),
        HarnessId::Antigravity => home.join(".gemini").join("config").join("skills"),
        HarnessId::Pi => home.join(".pi").join("agent").join("skills"),
        HarnessId::OpenCode => home.join(".config").join("opencode").join("skills"),
        HarnessId::Copilot => home.join(".copilot").join("skills"),
        HarnessId::Grok => home.join(".grok").join("skills"),
        HarnessId::Cursor => home.join(".cursor").join("skills"),
    }
}

fn inspect_instruction(path: &Path, home: &Path) -> Option<InstructionEntry> {
    let meta = fs::symlink_metadata(path).ok()?;
    let norm_path = normalize_home_path(path, home);
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).ok();
        let resolved_meta = fs::metadata(path);
        match resolved_meta {
            Ok(rm) => Some(InstructionEntry {
                path: norm_path,
                resolved_target: target.map(|t| normalize_home_path(&t, home)),
                bytes: rm.len(),
                grade: EvidenceGrade::OnDisk,
                broken_symlink: false,
            }),
            Err(_) => Some(InstructionEntry {
                path: norm_path,
                resolved_target: target.map(|t| normalize_home_path(&t, home)),
                bytes: 0,
                grade: EvidenceGrade::Missing,
                broken_symlink: true,
            }),
        }
    } else if meta.is_file() {
        Some(InstructionEntry {
            path: norm_path,
            resolved_target: None,
            bytes: meta.len(),
            grade: EvidenceGrade::OnDisk,
            broken_symlink: false,
        })
    } else {
        None
    }
}

fn scan_dedicated_skill_dir(
    root: &Path,
    dedicated: &mut BTreeSet<String>,
    reserved: &mut BTreeSet<String>,
    broken: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if RESERVED_SKILL_DIRS.contains(&name) {
            reserved.insert(name.to_owned());
            continue;
        }
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if path.join("SKILL.md").is_file() {
                dedicated.insert(name.to_owned());
            } else if fs::metadata(&path).is_err() {
                broken.push(name.to_owned());
            }
        } else if meta.is_dir() && path.join("SKILL.md").is_file() {
            dedicated.insert(name.to_owned());
        }
    }
    broken.sort();
}

/// Strictly allowlisted JSON projection for MCP server maps; ignores all other keys/secrets.
#[derive(Debug, Deserialize)]
struct AllowlistedMcpJson {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, AllowlistedServer>,
}

#[derive(Debug, Deserialize)]
struct AllowlistedServer {
    command: Option<String>,
    url: Option<String>,
    #[serde(rename = "serverUrl")]
    server_url: Option<String>,
    enabled: Option<bool>,
    exposure: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AllowlistedOpenCodeJson {
    mcp: Option<AllowlistedOpenCodeMcp>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AllowlistedOpenCodeMcp {
    V2 {
        servers: BTreeMap<String, AllowlistedOpenCodeServer>,
    },
    Legacy(BTreeMap<String, AllowlistedOpenCodeServer>),
}

#[derive(Debug, Deserialize)]
struct AllowlistedOpenCodeServer {
    #[serde(rename = "type")]
    kind: Option<String>,
    url: Option<String>,
    enabled: Option<bool>,
}

fn read_harness_mcp(
    home: &Path,
    harness: HarnessId,
    out: &mut Vec<McpServerEntry>,
    gaps: &mut Vec<UnverifiedGap>,
) {
    match harness {
        HarnessId::Claude => {
            read_allowlisted_mcp_json(
                &home.join(".claude.json"),
                harness,
                McpExposure::Deferred,
                out,
                gaps,
            );
        }
        HarnessId::Antigravity => {
            read_allowlisted_mcp_json(
                &home.join(".gemini").join("config").join("mcp_config.json"),
                harness,
                McpExposure::Direct,
                out,
                gaps,
            );
        }
        HarnessId::Pi => {
            read_allowlisted_mcp_json(
                &home.join(".pi").join("agent").join("mcp.json"),
                harness,
                McpExposure::Codemode,
                out,
                gaps,
            );
        }
        HarnessId::Copilot => {
            read_allowlisted_mcp_json(
                &home.join(".copilot").join("mcp-config.json"),
                harness,
                McpExposure::Direct,
                out,
                gaps,
            );
        }
        HarnessId::Cursor => {
            read_allowlisted_mcp_json(
                &home.join(".cursor").join("mcp.json"),
                harness,
                McpExposure::Direct,
                out,
                gaps,
            );
        }
        HarnessId::Codex => {
            read_toml_mcp_servers(&home.join(".codex").join("config.toml"), harness, out, gaps);
        }
        HarnessId::Grok => {
            read_toml_mcp_servers(&home.join(".grok").join("config.toml"), harness, out, gaps);
        }
        HarnessId::OpenCode => {
            read_opencode_mcp(home, out, gaps);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
}

fn read_allowlisted_mcp_json(
    path: &Path,
    harness: HarnessId,
    default_exposure: McpExposure,
    out: &mut Vec<McpServerEntry>,
    gaps: &mut Vec<UnverifiedGap>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    match serde_json::from_str::<AllowlistedMcpJson>(&raw) {
        Ok(parsed) => {
            for (name, srv) in parsed.mcp_servers {
                let transport = if srv.command.is_some() {
                    McpTransport::Stdio
                } else if srv.url.is_some() || srv.server_url.is_some() {
                    McpTransport::Http
                } else {
                    McpTransport::Unknown
                };
                let exposure = match srv.exposure.as_deref() {
                    Some("direct") => McpExposure::Direct,
                    Some("deferred") => McpExposure::Deferred,
                    Some("codemode") => McpExposure::Codemode,
                    _ => default_exposure,
                };
                out.push(McpServerEntry {
                    name,
                    transport,
                    exposure,
                    enabled: srv.enabled.unwrap_or(true),
                });
            }
        }
        Err(_) => {
            gaps.push(UnverifiedGap {
                harness,
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: "could not parse MCP JSON file".to_owned(),
            });
        }
    }
}

fn read_toml_mcp_servers(
    path: &Path,
    harness: HarnessId,
    out: &mut Vec<McpServerEntry>,
    gaps: &mut Vec<UnverifiedGap>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        gaps.push(UnverifiedGap {
            harness,
            surface: "mcp".to_owned(),
            reason: GapReason::ParseError,
            detail: "could not parse TOML config".to_owned(),
        });
        return;
    };
    let Some(table) = doc.get("mcp_servers").and_then(|v| v.as_table()) else {
        return;
    };
    for (name, item) in table {
        let Some(sub) = item.as_table() else {
            continue;
        };
        let transport = if sub.contains_key("command") {
            McpTransport::Stdio
        } else if sub.contains_key("url") {
            McpTransport::Http
        } else {
            McpTransport::Unknown
        };
        let enabled = sub
            .get("enabled")
            .and_then(toml_edit::Item::as_bool)
            .unwrap_or(true);
        out.push(McpServerEntry {
            name: name.to_owned(),
            transport,
            exposure: McpExposure::Direct,
            enabled,
        });
    }
}

fn read_opencode_mcp(home: &Path, out: &mut Vec<McpServerEntry>, gaps: &mut Vec<UnverifiedGap>) {
    let candidates = [
        home.join(".config").join("opencode").join("opencode.json"),
        home.join(".config").join("opencode").join("opencode.jsonc"),
    ];
    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(parsed) = serde_json::from_str::<AllowlistedOpenCodeJson>(&raw) {
            if let Some(mcp) = parsed.mcp {
                let map = match mcp {
                    AllowlistedOpenCodeMcp::V2 { servers }
                    | AllowlistedOpenCodeMcp::Legacy(servers) => servers,
                };
                for (name, srv) in map {
                    let transport = match srv.kind.as_deref() {
                        Some("local") => McpTransport::Stdio,
                        Some("remote") => McpTransport::Http,
                        _ if srv.url.is_some() => McpTransport::Http,
                        _ => McpTransport::Unknown,
                    };
                    out.push(McpServerEntry {
                        name,
                        transport,
                        exposure: McpExposure::Direct,
                        enabled: srv.enabled.unwrap_or(true),
                    });
                }
            }
        } else {
            gaps.push(UnverifiedGap {
                harness: HarnessId::OpenCode,
                surface: "mcp".to_owned(),
                reason: GapReason::ParseError,
                detail: "could not parse OpenCode config (JSONC comments supported in M1)"
                    .to_owned(),
            });
        }
        return;
    }
}

fn detect_leaks(
    home: &Path,
    cwd: &Path,
    harnesses: &[HarnessSnapshot],
    opencode_disable_claude_skills: bool,
) -> Vec<LeakObservation> {
    let mut leaks = Vec::new();
    let is_detected = |id: HarnessId| harnesses.iter().any(|h| h.harness == id && h.detected);

    // 1. Grok compatibility rule leaks (~/.cursor/rules/*.mdc and ~/.claude/rules/*.md).
    if is_detected(HarnessId::Grok) {
        let (claude_rules_disabled, cursor_rules_disabled) = read_grok_compat_flags(home);
        if !cursor_rules_disabled {
            for (path, bytes) in list_files_with_ext(&home.join(".cursor").join("rules"), "mdc") {
                let norm = normalize_home_path(&path, home);
                leaks.push(LeakObservation {
                    kind: FindingKind::CrossHarnessRuleLeak,
                    severity: Severity::High,
                    consumer: HarnessId::Grok,
                    source_owner: Some(HarnessId::Cursor),
                    path: norm.clone(),
                    bytes,
                    summary: format!(
                        "Grok can inherit Cursor rule {norm} (~{} tok) unless [compat.cursor] rules = false",
                        instep_core::estimate_tokens(bytes)
                    ),
                    next_action: "set `[compat.cursor] rules = false` in ~/.grok/config.toml or verify with `grok inspect --json`".to_owned(),
                });
            }
        }
        if !claude_rules_disabled {
            for (path, bytes) in list_files_with_ext(&home.join(".claude").join("rules"), "md") {
                let norm = normalize_home_path(&path, home);
                leaks.push(LeakObservation {
                    kind: FindingKind::CrossHarnessRuleLeak,
                    severity: Severity::High,
                    consumer: HarnessId::Grok,
                    source_owner: Some(HarnessId::Claude),
                    path: norm.clone(),
                    bytes,
                    summary: format!(
                        "Grok can inherit Claude rule {norm} (~{} tok) unless [compat.claude] rules = false",
                        instep_core::estimate_tokens(bytes)
                    ),
                    next_action: "set `[compat.claude] rules = false` in ~/.grok/config.toml".to_owned(),
                });
            }
        }
    }

    // 2. Copilot CLI loading ~/.claude/rules/*.md when launched from $HOME.
    if is_detected(HarnessId::Copilot) {
        for (path, bytes) in list_files_with_ext(&home.join(".claude").join("rules"), "md") {
            let norm = normalize_home_path(&path, home);
            leaks.push(LeakObservation {
                kind: FindingKind::CrossHarnessRuleLeak,
                severity: Severity::Medium,
                consumer: HarnessId::Copilot,
                source_owner: Some(HarnessId::Claude),
                path: norm.clone(),
                bytes,
                summary: format!(
                    "Copilot CLI discovers {norm} (~{} tok) as a repository rule when started in $HOME",
                    instep_core::estimate_tokens(bytes)
                ),
                next_action: "check `copilot instruction list --json` and avoid launching Copilot from $HOME when Claude rules exist".to_owned(),
            });
        }
    }

    // 3. OpenCode reading ~/.claude/skills/synced/ without OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1.
    if is_detected(HarnessId::OpenCode)
        && !opencode_disable_claude_skills
        && home.join(".claude").join("skills").join("synced").is_dir()
    {
        leaks.push(LeakObservation {
            kind: FindingKind::UnisolatedSkillInheritance,
            severity: Severity::Medium,
            consumer: HarnessId::OpenCode,
            source_owner: Some(HarnessId::Claude),
            path: "${HOME}/.claude/skills/synced".to_owned(),
            bytes: 0,
            summary: "OpenCode reads ~/.claude/skills natively and may inherit Claude account-synced skills".to_owned(),
            next_action: "export OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1 in your shell environment".to_owned(),
        });
    }

    // 4. Project CLAUDE.local.md shadowing project AGENTS.md without a CLAUDE.md import.
    if is_detected(HarnessId::Claude) {
        let project_agents = cwd.join("AGENTS.md");
        let project_claude_local = cwd.join("CLAUDE.local.md");
        let project_claude = cwd.join("CLAUDE.md");
        if project_agents.is_file() && project_claude_local.is_file() {
            let claude_imports_agents =
                fs::read_to_string(&project_claude).is_ok_and(|s| s.contains("@AGENTS.md"));
            if !claude_imports_agents {
                let bytes = fs::metadata(&project_agents).map_or(0, |m| m.len());
                leaks.push(LeakObservation {
                    kind: FindingKind::ProjectInstructionShadowed,
                    severity: Severity::High,
                    consumer: HarnessId::Claude,
                    source_owner: None,
                    path: normalize_home_path(&project_agents, home),
                    bytes,
                    summary: "project CLAUDE.local.md can suppress Claude Code's automatic AGENTS.md fallback".to_owned(),
                    next_action: "add `@AGENTS.md` to project CLAUDE.md or configure Claude to load both".to_owned(),
                });
            }
        }
    }

    leaks
}

fn read_grok_compat_flags(home: &Path) -> (bool, bool) {
    let path = home.join(".grok").join("config.toml");
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, false);
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return (false, false);
    };
    let compat = doc.get("compat").and_then(|v| v.as_table());
    let claude_disabled = compat
        .and_then(|c| c.get("claude"))
        .and_then(toml_edit::Item::as_table)
        .and_then(|t| t.get("rules"))
        .and_then(toml_edit::Item::as_bool)
        == Some(false);
    let cursor_disabled = compat
        .and_then(|c| c.get("cursor"))
        .and_then(toml_edit::Item::as_table)
        .and_then(|t| t.get("rules"))
        .and_then(toml_edit::Item::as_bool)
        == Some(false);
    (claude_disabled, cursor_disabled)
}

fn list_files_with_ext(dir: &Path, ext: &str) -> Vec<(PathBuf, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext)
            && let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
        {
            out.push((path, meta.len()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

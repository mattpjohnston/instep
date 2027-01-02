#![forbid(unsafe_code)]

mod agent_ux;

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use instep_core::{
    CompareReport, EvidenceGrade, ExplainReport, HarnessId, RECEIPT_SCHEMA_V1, ReceiptV1,
    RedactionMode, ScanReport, compare_receipts, diagnose, explain, receipt_v1_json_schema,
    to_receipt,
};
use instep_discover::{DiscoverError, DiscoverOptions, discover_host, ensure_safe_path};

use crate::agent_ux::{run_doctor, write_error_output, write_usage_error_json};

/// Read-only verifier for effective coding-agent setups across harnesses and machines.
#[derive(Debug, Parser)]
#[command(name = "instep", version, about)]
struct Cli {
    /// Override the home directory inspected (useful for fixtures and clean-room checks).
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    /// Override the working directory inspected for project-level rules.
    #[arg(long, global = true)]
    cwd: Option<PathBuf>,

    /// Override the host identifier recorded in reports and receipts.
    #[arg(long, global = true)]
    host_id: Option<String>,

    /// Emit machine-readable JSON to stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read-only x-ray of installed harnesses, missing skills, leaks, and Turn-0 weight.
    #[command(visible_alias = "inspect")]
    Scan,
    /// Read-only health summary of findings, coverage gaps, and prioritized next actions.
    #[command(visible_alias = "status")]
    Doctor,
    /// Explain how one skill or instruction resolves across detected harnesses.
    Why {
        /// Skill name or instruction path fragment to inspect.
        resource: String,
        /// Restrict output to a single harness (claude, codex, antigravity, pi, opencode, copilot, grok, cursor, amp, t3-code).
        #[arg(long)]
        harness: Option<HarnessId>,
    },
    /// Show Turn-0 startup weight breakdown by harness.
    Budget,
    /// Export a portable, `$HOME`-normalized `instep.receipt/v1` JSON snapshot.
    Receipt {
        /// Write receipt to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Redaction level for host identity and names (`public` redacts identifiers; `peer` keeps normalized names).
        #[arg(long, value_enum, default_value_t = CliRedaction::Public)]
        redact: CliRedaction,
    },
    /// Compare two `instep.receipt/v1` files across hosts.
    Diff {
        /// Path to the first host receipt JSON file.
        receipt_a: PathBuf,
        /// Path to the second host receipt JSON file.
        receipt_b: PathBuf,
    },
    /// Emit the canonical JSON Schema for `instep.receipt/v1`.
    Schema {
        /// Write schema to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRedaction {
    Public,
    Peer,
}

impl From<CliRedaction> for RedactionMode {
    fn from(value: CliRedaction) -> Self {
        match value {
            CliRedaction::Public => Self::Public,
            CliRedaction::Peer => Self::Peer,
        }
    }
}

fn main() -> ExitCode {
    let json_requested = env::args_os().any(|arg| arg == "--json");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            let mut stderr = io::stderr().lock();
            if json_requested {
                write_usage_error_json(&err.to_string(), &mut stderr);
            } else {
                let _ = err.print();
            }
            return ExitCode::from(2);
        }
    };
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            let code = exit_code_for_error(&err);
            let mut stderr = io::stderr().lock();
            write_error_output(cli.json, &err, code, &mut stderr);
            ExitCode::from(code)
        }
    }
}

fn exit_code_for_error(err: &anyhow::Error) -> u8 {
    if is_missing_input_error(err) { 3 } else { 2 }
}

fn is_missing_input_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<DiscoverError>().is_some()
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    })
}

fn run(cli: &Cli) -> Result<ExitCode> {
    let mut stdout = io::stdout().lock();

    match &cli.command {
        Command::Schema { out } => {
            let schema = receipt_v1_json_schema();
            let rendered = format!("{}\n", serde_json::to_string_pretty(&schema)?);
            write_or_print(cli, out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff {
            receipt_a,
            receipt_b,
        } => {
            let home = resolve_home_dir(cli).unwrap_or_default();
            ensure_safe_file_path(receipt_a, &home)?;
            ensure_safe_file_path(receipt_b, &home)?;
            let rec_a = load_receipt(receipt_a)?;
            let rec_b = load_receipt(receipt_b)?;
            let cmp = compare_receipts(&rec_a, &rec_b);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&cmp)?)?;
            } else {
                render_compare(&cmp, &mut stdout)?;
            }
            if cmp.has_unexpected_drift() {
                Ok(ExitCode::from(1))
            } else if cmp.has_unverified() {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::Scan => run_scan_or_budget(cli, false, &mut stdout),
        Command::Doctor => run_doctor(cli, &mut stdout),
        Command::Why { resource, harness } => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let report = explain(&snapshot, resource, *harness);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                render_explain(&report, &mut stdout)?;
            }
            let explicit_undetected =
                harness.is_some() && report.harnesses.iter().all(|h| !h.detected);
            let any_missing = report
                .harnesses
                .iter()
                .any(|h| h.detected && matches!(h.grade, EvidenceGrade::Missing));
            if any_missing || !report.related_findings.is_empty() {
                Ok(ExitCode::from(1))
            } else if explicit_undetected {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::Budget => run_scan_or_budget(cli, true, &mut stdout),
        Command::Receipt { out, redact } => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let receipt = to_receipt(&snapshot, (*redact).into());
            let rendered = format!("{}\n", serde_json::to_string_pretty(&receipt)?);
            write_or_print(cli, out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_scan_or_budget(cli: &Cli, budget_only: bool, stdout: &mut impl Write) -> Result<ExitCode> {
    let snapshot = discover_host(&build_options(cli)?)?;
    let report = diagnose(&snapshot);
    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else if budget_only {
        render_budget(&report, stdout)?;
    } else {
        render_scan(&report, stdout)?;
    }
    if report.has_actionable_findings() {
        Ok(ExitCode::from(1))
    } else if report.has_unverified_gaps() {
        Ok(ExitCode::from(3))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn ensure_safe_file_path(path: &Path, home: &Path) -> Result<()> {
    let typed = std::path::absolute(path)?;
    ensure_safe_path(&typed, home)?;
    Ok(())
}

fn canonicalize_deepest_existing(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut resolved = canon;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return resolved;
        }
        let Some(name) = cur.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return path.to_path_buf();
        };
        cur = parent;
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn absolutize_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .context("could not determine current working directory")?
            .join(path)
    };
    let resolved = canonicalize_deepest_existing(&abs);
    if resolved
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        Ok(canonicalize_deepest_existing(&lexical_normalize(&resolved)))
    } else {
        Ok(resolved)
    }
}

pub(crate) fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let hidden = matches!(
            ch as u32,
            0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f | 0x061c | 0x000e_0000..=0x000e_007f
        );
        if ch.is_control() || hidden {
            for esc in ch.escape_unicode() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn load_receipt(path: &Path) -> Result<ReceiptV1> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let receipt: ReceiptV1 = serde_json::from_str(&raw)
        .with_context(|| format!("invalid receipt JSON in {}", path.display()))?;
    if receipt.schema != RECEIPT_SCHEMA_V1 {
        bail!(
            "unsupported receipt schema '{}' in {} (expected '{RECEIPT_SCHEMA_V1}')",
            receipt.schema,
            path.display()
        );
    }
    Ok(receipt)
}

fn resolve_home_dir(cli: &Cli) -> Result<PathBuf> {
    if let Some(path) = &cli.home {
        return absolutize_path(path);
    }
    let raw = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("could not determine HOME directory; pass --home <dir>")?;
    absolutize_path(&raw)
}

pub(crate) fn build_options(cli: &Cli) -> Result<DiscoverOptions> {
    let custom_home = cli.home.is_some();
    let home_dir = resolve_home_dir(cli)?;
    let cwd = if let Some(path) = &cli.cwd {
        absolutize_path(path)?
    } else {
        let raw = env::current_dir().context("could not determine current working directory")?;
        absolutize_path(&raw)?
    };
    let host_id = cli.host_id.clone().unwrap_or_else(default_host_id);
    let opencode_disable_claude_skills = env::var("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS")
        .ok()
        .as_deref()
        == Some("1");

    // When --home is explicitly overridden (fixtures/tests), ignore ambient harness home overrides
    // so clean-room inspections do not accidentally read host-level directories.
    let (codex_home, pi_agent_dir, copilot_home) = if custom_home {
        (None, None, None)
    } else {
        (
            env::var_os("CODEX_HOME").map(PathBuf::from),
            env::var_os("PI_CODING_AGENT_DIR").map(PathBuf::from),
            env::var_os("COPILOT_HOME").map(PathBuf::from),
        )
    };

    Ok(DiscoverOptions {
        home_dir,
        cwd,
        host_id,
        captured_at: utc_now_iso8601(),
        opencode_disable_claude_skills,
        codex_home,
        pi_agent_dir,
        copilot_home,
    })
}

fn default_host_id() -> String {
    env::var("HOSTNAME")
        .or_else(|_| env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| format!("{}-{}", env::consts::OS, env::consts::ARCH))
        .trim_end_matches(".local")
        .to_ascii_lowercase()
}

fn write_or_print(
    cli: &Cli,
    out: Option<&PathBuf>,
    content: &str,
    stdout: &mut impl Write,
) -> Result<()> {
    if let Some(path) = out {
        // The home directory only shortens the path in an error message, so it may be missing.
        ensure_safe_file_path(path, &resolve_home_dir(cli).unwrap_or_default())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        stdout.write_all(content.as_bytes())?;
    }
    Ok(())
}

fn render_scan(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    let detected = report.harnesses.iter().filter(|h| h.detected).count();
    writeln!(
        out,
        "instep scan · host: {} ({}/{}) · mode: read-only (on-disk)",
        report.host_id, report.os, report.arch
    )?;
    writeln!(
        out,
        "observed: {} · harnesses: {detected}/{} detected · skills: {} ({} auto · {} manual)",
        report.captured_at,
        report.harnesses.len(),
        report.shared_skill_count,
        report.auto_skill_count,
        report.manual_skill_count
    )?;
    writeln!(out)?;

    if report.findings.is_empty() {
        writeln!(out, "FINDINGS: none")?;
    } else {
        writeln!(out, "FINDINGS ({})", report.findings.len())?;
        for f in &report.findings {
            let harness = f.harness.map_or("shared", HarnessId::as_str);
            writeln!(
                out,
                "  {:<8} {:<4} {:<11} {}  [{}]",
                f.kind.tag(),
                f.severity,
                harness,
                sanitize_terminal_text(&f.summary),
                f.evidence
            )?;
        }
    }

    writeln!(out)?;
    render_budget_table(report, out)?;

    if !report.gaps.is_empty() {
        writeln!(out)?;
        writeln!(out, "UNVERIFIED GAPS ({})", report.gaps.len())?;
        for gap in &report.gaps {
            let h = gap.harness.map_or("host", HarnessId::as_str);
            writeln!(
                out,
                "  GAP      {h:<11} {} — {}",
                sanitize_terminal_text(&gap.surface),
                sanitize_terminal_text(&gap.detail)
            )?;
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "No files changed. No network requests. No model calls."
    )?;
    Ok(())
}

fn render_budget(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep budget · host: {} ({}/{}) · proxy: 4 B/tok (estimated)",
        report.host_id, report.os, report.arch
    )?;
    writeln!(out, "observed: {}", report.captured_at)?;
    writeln!(out)?;
    render_budget_table(report, out)
}

fn render_budget_table(report: &ScanReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "STARTUP CONTEXT ESTIMATE (TURN 0 · ON-DISK PROXY)")?;
    writeln!(
        out,
        "  {:<12} {:>10} {:>12} {:>13} {:>6} {:>13}  GAPS",
        "HARNESS", "INSTR", "AUTO SKILLS", "MANUAL RISK", "MCP", "TURN-0 EST"
    )?;
    for h in &report.harnesses {
        if !h.detected {
            continue;
        }
        let instr_tok = instep_core::estimate_tokens(h.instructions_bytes);
        let auto_tok = instep_core::estimate_tokens(h.auto_skills_frontmatter_bytes);
        let risk_str = if h.manual_skills_risk_bytes > 0 {
            format!(
                "+~{} tok?",
                instep_core::estimate_tokens(h.manual_skills_risk_bytes)
            )
        } else {
            "0 tok".to_owned()
        };
        let gap_str = if h.gap_count > 0 {
            format!("+{} unverified", h.gap_count)
        } else {
            "0 gaps".to_owned()
        };
        writeln!(
            out,
            "  {:<12} {:>6} tok {:>8} tok {:>13} {:>6} {:>9} tok  {}",
            h.harness.as_str(),
            format!("~{instr_tok}"),
            format!("~{auto_tok}"),
            risk_str,
            h.mcp_server_count,
            format!("~{}", h.estimated_turn0_tokens),
            gap_str
        )?;
    }
    Ok(())
}

fn render_explain(report: &ExplainReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep why · resource: {}",
        sanitize_terminal_text(&report.resource)
    )?;
    if let Some(path) = &report.canonical_path {
        let mode = if report.manual_only == Some(true) {
            "manual"
        } else {
            "auto"
        };
        writeln!(out, "canonical: {} ({mode})", sanitize_terminal_text(path))?;
    } else {
        writeln!(out, "canonical: not found in ${{HOME}}/.agents/skills")?;
    }
    writeln!(out)?;
    for row in &report.harnesses {
        writeln!(
            out,
            "  {:<12} {:<10} {}",
            row.harness.as_str(),
            row.grade,
            sanitize_terminal_text(&row.detail)
        )?;
    }
    if !report.related_findings.is_empty() {
        writeln!(out)?;
        writeln!(out, "RELATED FINDINGS ({})", report.related_findings.len())?;
        for f in &report.related_findings {
            writeln!(
                out,
                "  {} — {} (next: {})",
                f.kind.tag(),
                sanitize_terminal_text(&f.summary),
                sanitize_terminal_text(&f.next_action)
            )?;
        }
    }
    Ok(())
}

fn render_compare(cmp: &CompareReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep diff · {} ({}) vs {} ({})",
        cmp.host_a, cmp.os_a, cmp.host_b, cmp.os_b
    )?;
    writeln!(
        out,
        "observed: {} = {} · {} = {}",
        cmp.host_a, cmp.captured_at_a, cmp.host_b, cmp.captured_at_b
    )?;
    writeln!(out)?;

    if cmp.unexpected_drift.is_empty() {
        writeln!(out, "UNEXPECTED DRIFT: none")?;
    } else {
        writeln!(out, "UNEXPECTED DRIFT ({})", cmp.unexpected_drift.len())?;
        for d in &cmp.unexpected_drift {
            writeln!(out, "  DRIFT    {}", sanitize_terminal_text(&d.summary))?;
        }
    }

    if !cmp.expected_differences.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "EXPECTED DIFFERENCES ({})",
            cmp.expected_differences.len()
        )?;
        for d in &cmp.expected_differences {
            writeln!(out, "  EXPECT   {}", sanitize_terminal_text(&d.summary))?;
        }
    }

    if !cmp.unverified.is_empty() {
        writeln!(out)?;
        writeln!(out, "UNVERIFIED ({})", cmp.unverified.len())?;
        for d in &cmp.unverified {
            writeln!(out, "  GAP      {}", sanitize_terminal_text(&d.summary))?;
        }
    }
    Ok(())
}

/// Format current UTC time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm, unsigned-safe).
    let z = i64::try_from(days).unwrap_or(0).saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn clap_cli_command_graph_passes_debug_assert() {
        super::Cli::command().debug_assert();
    }
}

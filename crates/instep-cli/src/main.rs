#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use instep_core::{
    CompareReport, EvidenceGrade, ExplainReport, HarnessId, RECEIPT_SCHEMA_V1, ReceiptV1,
    RedactionMode, ScanReport, compare_receipts, diagnose, explain, receipt_v1_json_schema,
    to_receipt,
};
use instep_discover::{DiscoverError, DiscoverOptions, discover_host};

/// Inspect and align coding-agent setups across harnesses and machines.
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
    Scan,
    /// Explain how one skill or instruction resolves across detected harnesses.
    Why {
        /// Skill name or instruction path fragment to inspect.
        resource: String,
        /// Restrict output to a single harness (claude, codex, antigravity, pi, opencode, copilot, grok, cursor).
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
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            let code = if is_missing_input_error(&err) { 3 } else { 2 };
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "error: {err:#}");
            ExitCode::from(code)
        }
    }
}

fn is_missing_input_error(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<DiscoverError>().is_some() {
        return true;
    }
    err.chain().any(|cause| {
        cause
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
            write_or_print(out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff {
            receipt_a,
            receipt_b,
        } => {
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
        Command::Scan => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let report = diagnose(&snapshot);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                render_scan(&report, &mut stdout)?;
            }
            if report.has_actionable_findings() {
                Ok(ExitCode::from(1))
            } else if report.has_unverified_gaps() {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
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
        Command::Budget => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let report = diagnose(&snapshot);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                render_budget(&report, &mut stdout)?;
            }
            if report.has_actionable_findings() {
                Ok(ExitCode::from(1))
            } else if report.has_unverified_gaps() {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Command::Receipt { out, redact } => {
            let snapshot = discover_host(&build_options(cli)?)?;
            let receipt = to_receipt(&snapshot, (*redact).into());
            let rendered = format!("{}\n", serde_json::to_string_pretty(&receipt)?);
            write_or_print(out.as_ref(), &rendered, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn load_receipt(path: &PathBuf) -> Result<ReceiptV1> {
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

fn build_options(cli: &Cli) -> Result<DiscoverOptions> {
    let custom_home = cli.home.is_some();
    let home_dir = match &cli.home {
        Some(path) => path.clone(),
        None => env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .context("could not determine HOME directory; pass --home <dir>")?,
    };
    let cwd = match &cli.cwd {
        Some(path) => path.clone(),
        None => env::current_dir().context("could not determine current working directory")?,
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

fn write_or_print(out: Option<&PathBuf>, content: &str, stdout: &mut impl Write) -> Result<()> {
    if let Some(path) = out {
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
                f.summary,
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
            writeln!(out, "  GAP      {h:<11} {} — {}", gap.surface, gap.detail)?;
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
    writeln!(out, "instep why · resource: {}", report.resource)?;
    if let Some(path) = &report.canonical_path {
        let mode = if report.manual_only == Some(true) {
            "manual"
        } else {
            "auto"
        };
        writeln!(out, "canonical: {path} ({mode})")?;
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
            row.detail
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
                f.summary,
                f.next_action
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
            writeln!(out, "  DRIFT    {}", d.summary)?;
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
            writeln!(out, "  EXPECT   {}", d.summary)?;
        }
    }

    if !cmp.unverified.is_empty() {
        writeln!(out)?;
        writeln!(out, "UNVERIFIED ({})", cmp.unverified.len())?;
        for d in &cmp.unverified {
            writeln!(out, "  GAP      {}", d.summary)?;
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

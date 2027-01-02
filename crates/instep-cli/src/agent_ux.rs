//! Read-only `doctor` command and structured `instep.error/v1` stderr formatting for `--json`.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Result;
use instep_core::{Finding, HarnessBudget, HarnessId, ScanReport, UnverifiedGap, diagnose};
use instep_discover::{DiscoverError, PathGuardError, discover_host};
use serde::Serialize;

use crate::{Cli, build_options, sanitize_terminal_text};

pub(crate) const DOCTOR_SCHEMA_V1: &str = "instep.doctor/v1";
pub(crate) const ERROR_SCHEMA_V1: &str = "instep.error/v1";

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    schema: &'static str,
    code: &'static str,
    exit_code: u8,
    message: String,
    next_action: Option<String>,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    schema: &'static str,
    host_id: String,
    os: String,
    arch: String,
    captured_at: String,
    detected_harnesses: Vec<HarnessId>,
    scan: DoctorScanSummary,
    next_actions: Vec<DoctorNextAction>,
}

#[derive(Debug, Serialize)]
struct DoctorScanSummary {
    shared_skill_count: u64,
    auto_skill_count: u64,
    manual_skill_count: u64,
    finding_count: usize,
    gap_count: usize,
    findings: Vec<Finding>,
    gaps: Vec<UnverifiedGap>,
    harnesses: Vec<HarnessBudget>,
}

#[derive(Debug, Serialize)]
struct DoctorNextAction {
    priority: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    hint: String,
    reason: String,
}

pub(crate) fn write_error_output(
    json: bool,
    err: &anyhow::Error,
    exit_code: u8,
    stderr: &mut impl Write,
) {
    if !json {
        let _ = writeln!(stderr, "error: {err:#}");
        return;
    }
    let (code, next_action) = classify_error(err);
    let envelope = ErrorEnvelope {
        schema: ERROR_SCHEMA_V1,
        code,
        exit_code,
        message: format!("{err:#}"),
        next_action,
    };
    if let Ok(rendered) = serde_json::to_string_pretty(&envelope) {
        let _ = writeln!(stderr, "{rendered}");
    } else {
        let _ = writeln!(stderr, "error: {err:#}");
    }
}

pub(crate) fn write_usage_error_json(message: &str, stderr: &mut impl Write) {
    let envelope = ErrorEnvelope {
        schema: ERROR_SCHEMA_V1,
        code: "usage_error",
        exit_code: 2,
        message: message.trim().to_owned(),
        next_action: Some("run `instep --help` or `instep <subcommand> --help`".to_owned()),
    };
    if let Ok(rendered) = serde_json::to_string_pretty(&envelope) {
        let _ = writeln!(stderr, "{rendered}");
    } else {
        let _ = writeln!(stderr, "{message}");
    }
}

fn classify_error(err: &anyhow::Error) -> (&'static str, Option<String>) {
    for cause in err.chain() {
        if let Some(path_err) = cause.downcast_ref::<PathGuardError>() {
            return match path_err {
                PathGuardError::ProtectedTarget { .. } => (
                    "protected_target",
                    Some(
                        "choose a path outside protected credential files and .claude.json"
                            .to_owned(),
                    ),
                ),
                PathGuardError::SymlinkLoop { .. } => (
                    "symlink_limit",
                    Some(
                        "remove cyclic or overly deep symlink chains before passing this path"
                            .to_owned(),
                    ),
                ),
            };
        }
        if cause.downcast_ref::<DiscoverError>().is_some() {
            return (
                "missing_input",
                Some("pass an existing --home directory or check $HOME".to_owned()),
            );
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::NotFound
        {
            return (
                "missing_input",
                Some("verify the input path exists on disk".to_owned()),
            );
        }
    }
    ("error", None)
}

fn build_doctor_next_actions(scan: &ScanReport) -> Vec<DoctorNextAction> {
    let mut actions = Vec::new();
    let mut seen_hints = BTreeSet::new();
    for finding in &scan.findings {
        if actions.len() >= 8 {
            break;
        }
        let hint = sanitize_terminal_text(&finding.next_action);
        if seen_hints.insert(hint.clone()) {
            let priority = match finding.severity {
                instep_core::Severity::High => "high",
                instep_core::Severity::Medium => "medium",
                instep_core::Severity::Low => "low",
            };
            actions.push(DoctorNextAction {
                priority,
                command: None,
                hint,
                reason: sanitize_terminal_text(&finding.summary),
            });
        }
    }
    if actions.len() < 8 && !scan.gaps.is_empty() {
        actions.push(DoctorNextAction {
            priority: "medium",
            command: Some("instep scan --json".to_owned()),
            hint: "inspect unverified coverage gaps with `instep scan --json`".to_owned(),
            reason: format!(
                "{} surface(s) could not be verified from disk alone",
                scan.gaps.len()
            ),
        });
    }
    actions
}

pub(crate) fn run_doctor(cli: &Cli, stdout: &mut impl Write) -> Result<ExitCode> {
    let options = build_options(cli)?;
    let snapshot = discover_host(&options)?;
    let scan = diagnose(&snapshot);
    let detected_harnesses: Vec<HarnessId> = snapshot
        .harnesses
        .iter()
        .filter(|h| h.detected)
        .map(|h| h.harness)
        .collect();

    let next_actions = build_doctor_next_actions(&scan);
    let has_actionable = scan.has_actionable_findings();
    let has_gaps = scan.has_unverified_gaps();

    let report = DoctorReport {
        schema: DOCTOR_SCHEMA_V1,
        host_id: scan.host_id,
        os: scan.os,
        arch: scan.arch,
        captured_at: scan.captured_at,
        detected_harnesses,
        scan: DoctorScanSummary {
            shared_skill_count: scan.shared_skill_count,
            auto_skill_count: scan.auto_skill_count,
            manual_skill_count: scan.manual_skill_count,
            finding_count: scan.findings.len(),
            gap_count: scan.gaps.len(),
            findings: scan.findings,
            gaps: scan.gaps,
            harnesses: scan.harnesses,
        },
        next_actions,
    };

    if cli.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_doctor(&report, stdout)?;
    }

    if has_actionable {
        Ok(ExitCode::from(1))
    } else if has_gaps {
        Ok(ExitCode::from(3))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn render_doctor(report: &DoctorReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "instep doctor · host: {} ({}/{}) · mode: read-only (on-disk)",
        report.host_id, report.os, report.arch
    )?;
    writeln!(
        out,
        "observed: {} · harnesses: {}/{} detected · skills: {} ({} auto · {} manual)",
        report.captured_at,
        report.detected_harnesses.len(),
        report.scan.harnesses.len(),
        report.scan.shared_skill_count,
        report.scan.auto_skill_count,
        report.scan.manual_skill_count
    )?;
    writeln!(
        out,
        "HEALTH: {} finding(s) · {} unverified gap(s)",
        report.scan.finding_count, report.scan.gap_count
    )?;
    if !report.next_actions.is_empty() {
        writeln!(out)?;
        writeln!(out, "NEXT ACTIONS ({})", report.next_actions.len())?;
        for action in &report.next_actions {
            let label = action.command.as_deref().unwrap_or(&action.hint);
            writeln!(
                out,
                "  {:<6} {} — {}",
                action.priority.to_ascii_uppercase(),
                sanitize_terminal_text(label),
                sanitize_terminal_text(&action.reason)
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

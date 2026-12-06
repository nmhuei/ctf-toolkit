use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text};
use ctf_core::theme::glyphs::{FAIL, OK, WARN};
use ctf_solver::escalate::{
    EscalateVerdict, LocalWitnessContext, PolicyMode, PreflightFinding, PreflightReport,
    PreflightSeverity, StagePlan, StagePlanAnalysis, TaskManifest, TelemetryFeedback,
    VerifiedHandoff, VerifierKind, expected_spec_and_candidate_hint, normalize_candidate_compat,
    preflight_formal_workspace, preflight_stage_plan, preflight_task_manifest, verify_math_task,
    verify_task_in_workspace,
};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::args::EscalateAction;
use crate::output::{
    CellTone, ColAlign, ColPriority, JsonErrorBody, OutputFormat, OutputSink, StyledCell,
    TableColSpec,
};

const MAX_ESCALATE_JSON_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
struct VerifierKindItem {
    kind: &'static str,
    description: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct EscalateKindsReport {
    count: usize,
    kinds: Vec<VerifierKindItem>,
}

#[derive(Debug, Clone, Serialize)]
struct EscalateVerifyReport {
    task_id: String,
    schema_version: u32,
    spec_blake3: String,
    verdict: EscalateVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    handoff: Option<VerifiedHandoff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    feedback: Option<TelemetryFeedback>,
}

#[derive(Debug, Clone, Serialize)]
struct EscalatePlanReport {
    plan_id: String,
    policy: PolicyMode,
    stage_count: usize,
    analysis: StagePlanAnalysis,
    preflight: PreflightReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    written_out: Option<String>,
}

struct VerifyCmdArgs {
    task_json: PathBuf,
    candidate_json: Option<PathBuf>,
    candidate_inline: Option<String>,
    policy: Option<String>,
    handoff_out: Option<PathBuf>,
    formal_workspace: Option<PathBuf>,
    workspace: Option<PathBuf>,
    challenge_dir: Option<PathBuf>,
}

fn scrub_escalate_text(raw: &str) -> String {
    sanitize_terminal_text(&scrub_sensitive_text(raw, None, None))
}

fn parse_inline_json(raw: &str, field: &str) -> CtfResult<Value> {
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_ESCALATE_JSON_BYTES {
        return Err(CtfError::validation(
            field,
            format!("inline JSON exceeds maximum size ({MAX_ESCALATE_JSON_BYTES} bytes)"),
        ));
    }
    serde_json::from_str::<Value>(raw)
        .map_err(|e| CtfError::validation(field, format!("invalid inline JSON: {e}")))
}

fn write_atomic_json_file(out_path: &Path, bytes: &[u8]) -> CtfResult<()> {
    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "out",
                format!("refusing symlink output path {}", out_path.display()),
            ));
        }
        if meta.is_dir() {
            return Err(CtfError::validation(
                "out",
                format!("output path is a directory: {}", out_path.display()),
            ));
        }
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| CtfError::io(format!("creating output directory {}", parent.display()), e))?;
    let tmp_name = format!(".ctf-escalate-plan-{}.tmp", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CtfError::io(
            format!("writing temporary plan file {}", tmp_path.display()),
            err,
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CtfError::io(
            format!("persisting plan file to {}", out_path.display()),
            err,
        ));
    }
    Ok(())
}

fn parse_policy_opt(raw: Option<&str>) -> CtfResult<Option<PolicyMode>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_lowercase().as_str() {
        "truthful_quarantine" | "truthful-quarantine" | "truthful" => {
            Ok(Some(PolicyMode::TruthfulQuarantine))
        }
        "strict_math_only" | "strict-math-only" | "strict" => Ok(Some(PolicyMode::StrictMathOnly)),
        other => Err(CtfError::validation(
            "policy",
            format!(
                "unsupported policy `{other}`; expected `truthful_quarantine` or `strict_math_only`"
            ),
        )),
    }
}

fn read_bounded_json_file(path: &Path, field: &str) -> CtfResult<Value> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CtfError::not_found(field, path.display().to_string()));
        }
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    field,
                    format!("refusing symlink file at {}", path.display()),
                ));
            }
            return Err(CtfError::io(format!("opening {}", path.display()), err));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            field,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if meta.len() > MAX_ESCALATE_JSON_BYTES {
        return Err(CtfError::validation(
            field,
            format!(
                "{} exceeds maximum JSON file size ({MAX_ESCALATE_JSON_BYTES} bytes)",
                path.display()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_ESCALATE_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::io(format!("reading {}", path.display()), e))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_ESCALATE_JSON_BYTES {
        return Err(CtfError::validation(
            field,
            format!("{} exceeds maximum JSON file size", path.display()),
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| CtfError::validation(field, format!("{} is not valid UTF-8", path.display())))?;
    serde_json::from_str::<Value>(&text)
        .map_err(|e| CtfError::validation(field, format!("invalid JSON in {}: {e}", path.display())))
}

pub fn handle_escalate(
    action: EscalateAction,
    global_workspace: Option<&Path>,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    match action {
        EscalateAction::Kinds => handle_kinds(sink),
        EscalateAction::Verify {
            task_json,
            candidate_json,
            candidate_inline,
            policy,
            handoff_out,
            formal_workspace,
            workspace,
            challenge_dir,
        } => handle_verify(
            VerifyCmdArgs {
                task_json,
                candidate_json,
                candidate_inline,
                policy,
                handoff_out,
                formal_workspace,
                workspace: workspace.or_else(|| global_workspace.map(Path::to_path_buf)),
                challenge_dir,
            },
            sink,
        ),
        EscalateAction::Preflight {
            target_path,
            policy,
        } => handle_preflight(&target_path, policy.as_deref(), sink),
        EscalateAction::Plan { plan_json, out } => handle_plan(&plan_json, out.as_deref(), sink),
    }
}

fn handle_kinds(sink: &mut OutputSink) -> CtfResult<i32> {
    let kinds: Vec<VerifierKindItem> = VerifierKind::ALL
        .iter()
        .map(|k| VerifierKindItem {
            kind: k.as_str(),
            description: k.description(),
        })
        .collect();
    let report = EscalateKindsReport {
        count: kinds.len(),
        kinds,
    };

    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("escalate", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for item in &report.kinds {
                if !sink
                    .emit_ndjson_item(item)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for item in &report.kinds {
                if !sink
                    .emit_plain_row(&[item.kind, item.description])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("escalate kinds", &format!("{} verifiers", report.count))
                .map_err(|e| CtfError::io("write header", e))?;
            let specs = [
                TableColSpec::new("KIND", ColAlign::Left, ColPriority::Protect, 16, Some(28)),
                TableColSpec::new("DESCRIPTION", ColAlign::Left, ColPriority::Flex, 24, None),
            ];
            let rows: Vec<Vec<StyledCell>> = report
                .kinds
                .iter()
                .map(|item| {
                    vec![
                        StyledCell::toned(item.kind, CellTone::Accent),
                        StyledCell::plain(item.description),
                    ]
                })
                .collect();
            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

fn handle_verify(args: VerifyCmdArgs, sink: &mut OutputSink) -> CtfResult<i32> {
    let policy_override = parse_policy_opt(args.policy.as_deref())?;
    let task_val = read_bounded_json_file(&args.task_json, "task_json")?;
    let mut manifest = TaskManifest::from_value_compat(&task_val)?;
    if let Some(pol) = policy_override {
        manifest.policy = pol;
    }
    let spec_blake3 = manifest.spec_blake3();
    let candidate_val = match (args.candidate_json.as_deref(), args.candidate_inline.as_deref()) {
        (Some(path), None) => read_bounded_json_file(path, "candidate_json")?,
        (None, Some(inline)) => parse_inline_json(inline, "candidate_inline")?,
        (Some(_), Some(_)) => {
            return Err(CtfError::validation(
                "candidate_inline",
                "pass either <candidate_json> or --candidate-inline, not both",
            ));
        }
        (None, None) => {
            return Err(CtfError::validation(
                "candidate_json",
                "either <candidate_json> or --candidate-inline is required",
            ));
        }
    };
    let normalized_candidate = normalize_candidate_compat(manifest.kind, &candidate_val);
    let task = manifest.to_escalate_task();
    let mut verdict = if let Some(ws_dir) = args.workspace.as_deref() {
        let ctx = LocalWitnessContext {
            worker_dir: ws_dir,
            challenge_dir: args.challenge_dir.as_deref(),
        };
        verify_task_in_workspace(&task, &normalized_candidate, &ctx)?
    } else {
        verify_math_task(&task, &normalized_candidate)?
    };
    verdict.reason = scrub_escalate_text(&verdict.reason);

    let handoff = if verdict.verified {
        if let Some(out_path) = args.handoff_out.as_deref() {
            let ws_fallback: PathBuf = args
                .task_json
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let ws_dir = args.formal_workspace.as_deref().unwrap_or(&ws_fallback);
            Some(VerifiedHandoff::write_atomic_outside(
                ws_dir,
                out_path,
                Some(manifest.id.clone()),
                verdict.clone(),
                candidate_val,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    let feedback = if verdict.verified {
        None
    } else {
        Some(TelemetryFeedback::from_verdict(1, &manifest.id, &verdict))
    };

    let ok = verdict.verified;
    let exit_code = if ok {
        ExitCode::Ok.as_i32()
    } else {
        ExitCode::Runtime.as_i32()
    };

    let report = EscalateVerifyReport {
        task_id: manifest.id,
        schema_version: manifest.schema_version,
        spec_blake3,
        verdict,
        handoff,
        feedback,
    };

    match sink.format() {
        OutputFormat::Json => {
            let err = if ok {
                None
            } else {
                Some(JsonErrorBody {
                    code: String::from("CTF_ESCALATE_VERIFY_FAILED"),
                    message: report.verdict.reason.clone(),
                    cause: None,
                    hints: vec![expected_spec_and_candidate_hint(report.verdict.kind).to_owned()],
                    retryable: true,
                    exit_code,
                })
            };
            sink.emit_json_with_status("escalate", ok, &report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            let status = if ok { "verified" } else { "failed" };
            let checked = report.verdict.checked_constraints.to_string();
            sink.emit_plain_row(&[
                status,
                report.task_id.as_str(),
                report.verdict.kind.as_str(),
                checked.as_str(),
                report.verdict.reason.as_str(),
            ])
            .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            sink.emit_header("escalate verify", &report.task_id)
                .map_err(|e| CtfError::io("write header", e))?;
            if ok {
                sink.emit_ok(&format!(
                    "{} ({}, {} constraints): {}",
                    report.task_id,
                    report.verdict.kind.as_str(),
                    report.verdict.checked_constraints,
                    report.verdict.reason
                ))
                .map_err(|e| CtfError::io("write ok", e))?;
                if let Some(ref h) = report.handoff {
                    sink.emit_ok(&format!(
                        "handoff written (workspace_digest={}, artifacts={})",
                        h.workspace_digest,
                        h.artifacts.len()
                    ))
                    .map_err(|e| CtfError::io("write ok", e))?;
                }
            } else {
                sink.write_stdout_line(&format!(
                    "{FAIL} {} ({}): {}",
                    report.task_id,
                    report.verdict.kind.as_str(),
                    report.verdict.reason
                ))
                .map_err(|e| CtfError::io("write fail", e))?;
            }
        }
    }

    Ok(exit_code)
}

fn handle_preflight(
    target_path: &Path,
    policy: Option<&str>,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let policy_override = parse_policy_opt(policy)?;
    let meta = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CtfError::not_found(
                "target_path",
                target_path.display().to_string(),
            ));
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("inspecting {}", target_path.display()),
                err,
            ));
        }
    };

    let mut report = if meta.file_type().is_symlink() {
        PreflightReport {
            ok: false,
            policy: policy_override.unwrap_or_default(),
            checked_files: 0,
            findings: vec![PreflightFinding {
                severity: PreflightSeverity::Error,
                location: target_path.display().to_string(),
                rule: String::from("symlink_forbidden"),
                detail: String::from("symlink target is forbidden for formal preflight"),
            }],
        }
    } else if meta.is_dir() {
        preflight_formal_workspace(target_path, policy_override.unwrap_or_default())?
    } else if meta.is_file() {
        let val = read_bounded_json_file(target_path, "target_path")?;
        let mut rep = if val
            .as_object()
            .and_then(|o| o.get("stages"))
            .is_some_and(Value::is_array)
        {
            let mut plan = StagePlan::from_value_compat(&val)?;
            if let Some(pol) = policy_override {
                plan.policy = pol;
            }
            preflight_stage_plan(&plan)
        } else {
            let mut manifest = TaskManifest::from_value_compat(&val)?;
            if let Some(pol) = policy_override {
                manifest.policy = pol;
            }
            preflight_task_manifest(&manifest)
        };
        rep.checked_files = 1;
        rep
    } else {
        return Err(CtfError::validation(
            "target_path",
            format!("{} is neither a directory nor a regular file", target_path.display()),
        ));
    };
    for finding in &mut report.findings {
        finding.detail = scrub_escalate_text(&finding.detail);
    }

    let ok = report.ok;
    let exit_code = if ok {
        ExitCode::Ok.as_i32()
    } else {
        ExitCode::Runtime.as_i32()
    };

    match sink.format() {
        OutputFormat::Json => {
            let err = if ok {
                None
            } else {
                Some(JsonErrorBody {
                    code: String::from("CTF_ESCALATE_PREFLIGHT_REJECTED"),
                    message: format!(
                        "preflight rejected target with {} finding(s)",
                        report.findings.len()
                    ),
                    cause: None,
                    hints: Vec::new(),
                    retryable: false,
                    exit_code,
                })
            };
            sink.emit_json_with_status("escalate", ok, &report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            if report.findings.is_empty() {
                sink.emit_ndjson_item(&report)
                    .map_err(|e| CtfError::io("write ndjson", e))?;
            } else {
                for finding in &report.findings {
                    if !sink
                        .emit_ndjson_item(finding)
                        .map_err(|e| CtfError::io("write ndjson", e))?
                    {
                        break;
                    }
                }
            }
        }
        OutputFormat::Plain => {
            let status = if ok { "ok" } else { "rejected" };
            let checked = report.checked_files.to_string();
            let count = report.findings.len().to_string();
            sink.emit_plain_row(&[status, checked.as_str(), count.as_str()])
                .map_err(|e| CtfError::io("write plain", e))?;
            for f in &report.findings {
                let sev = match f.severity {
                    PreflightSeverity::Error => "error",
                    PreflightSeverity::Warning => "warning",
                };
                if !sink
                    .emit_plain_row(&[sev, f.location.as_str(), f.rule.as_str(), f.detail.as_str()])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            sink.emit_header("escalate preflight", &target_path.display().to_string())
                .map_err(|e| CtfError::io("write header", e))?;
            if ok {
                sink.emit_ok(&format!(
                    "preflight passed ({} file(s) checked, {} warning(s))",
                    report.checked_files,
                    report.findings.len()
                ))
                .map_err(|e| CtfError::io("write ok", e))?;
            } else {
                sink.write_stdout_line(&format!(
                    "{FAIL} preflight rejected ({} file(s) checked, {} finding(s))",
                    report.checked_files,
                    report.findings.len()
                ))
                .map_err(|e| CtfError::io("write fail", e))?;
            }
            if !report.findings.is_empty() {
                let specs = [
                    TableColSpec::new("SEVERITY", ColAlign::Left, ColPriority::Pin, 7, Some(10)),
                    TableColSpec::new("LOCATION", ColAlign::Left, ColPriority::Protect, 12, Some(28)),
                    TableColSpec::new("RULE", ColAlign::Left, ColPriority::Protect, 14, Some(28)),
                    TableColSpec::new("DETAIL", ColAlign::Left, ColPriority::Flex, 20, None),
                ];
                let rows: Vec<Vec<StyledCell>> = report
                    .findings
                    .iter()
                    .map(|f| {
                        let (sev_txt, tone) = match f.severity {
                            PreflightSeverity::Error => (format!("{FAIL} error"), CellTone::Error),
                            PreflightSeverity::Warning => {
                                (format!("{WARN} warn"), CellTone::Warning)
                            }
                        };
                        vec![
                            StyledCell::toned(sev_txt, tone),
                            StyledCell::plain(f.location.clone()),
                            StyledCell::toned(f.rule.clone(), CellTone::Bold),
                            StyledCell::plain(f.detail.clone()),
                        ]
                    })
                    .collect();
                sink.emit_styled_table(&specs, &rows)
                    .map_err(|e| CtfError::io("write table", e))?;
            }
        }
    }

    Ok(exit_code)
}

fn handle_plan(plan_json: &Path, out: Option<&Path>, sink: &mut OutputSink) -> CtfResult<i32> {
    let val = read_bounded_json_file(plan_json, "plan_json")?;
    let plan = StagePlan::from_value_compat(&val)?;
    let mut analysis = plan.validate_dag();
    for err in &mut analysis.errors {
        *err = scrub_escalate_text(err);
    }
    let mut preflight = preflight_stage_plan(&plan);
    for finding in &mut preflight.findings {
        finding.detail = scrub_escalate_text(&finding.detail);
    }
    let ok = analysis.valid && preflight.ok;
    let exit_code = if ok {
        ExitCode::Ok.as_i32()
    } else {
        ExitCode::Runtime.as_i32()
    };

    let written_out = if ok && let Some(out_path) = out {
        let bytes = serde_json::to_vec_pretty(&plan)?;
        write_atomic_json_file(out_path, &bytes)?;
        Some(out_path.display().to_string())
    } else {
        None
    };

    let report = EscalatePlanReport {
        plan_id: plan.plan_id,
        policy: plan.policy,
        stage_count: plan.stages.len(),
        analysis,
        preflight,
        written_out,
    };

    match sink.format() {
        OutputFormat::Json => {
            let err = if ok {
                None
            } else {
                let mut err_parts: Vec<String> = report.analysis.errors.clone();
                if !report.preflight.ok {
                    for finding in &report.preflight.findings {
                        if matches!(finding.severity, PreflightSeverity::Error) {
                            err_parts.push(format!(
                                "preflight [{}] {}: {}",
                                finding.rule, finding.location, finding.detail
                            ));
                        }
                    }
                    if err_parts.is_empty() {
                        err_parts.push(String::from("stage plan failed preflight hygiene checks"));
                    }
                }
                let code = if !report.analysis.valid {
                    String::from("CTF_ESCALATE_PLAN_INVALID")
                } else {
                    String::from("CTF_ESCALATE_PLAN_PREFLIGHT_REJECTED")
                };
                Some(JsonErrorBody {
                    code,
                    message: err_parts.join("; "),
                    cause: None,
                    hints: Vec::new(),
                    retryable: false,
                    exit_code,
                })
            };
            sink.emit_json_with_status("escalate", ok, &report, err)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            sink.emit_ndjson_item(&report)
                .map_err(|e| CtfError::io("write ndjson", e))?;
        }
        OutputFormat::Plain => {
            let status = if ok {
                "valid"
            } else if !report.analysis.valid {
                "invalid"
            } else {
                "preflight_rejected"
            };
            let count = report.stage_count.to_string();
            let topo = report.analysis.topo_order.join(",");
            sink.emit_plain_row(&[status, report.plan_id.as_str(), count.as_str(), topo.as_str()])
                .map_err(|e| CtfError::io("write plain", e))?;
        }
        OutputFormat::Human => {
            sink.emit_header("escalate plan", &report.plan_id)
                .map_err(|e| CtfError::io("write header", e))?;
            if ok {
                sink.emit_ok(&format!(
                    "{OK} DAG valid: {} stage(s), {} component(s), {} shared-var edge(s), topo=[{}]",
                    report.stage_count,
                    report.analysis.components.len(),
                    report.analysis.shared_var_edges.len(),
                    report.analysis.topo_order.join(" -> ")
                ))
                .map_err(|e| CtfError::io("write ok", e))?;
                if let Some(ref dest) = report.written_out {
                    sink.emit_ok(&format!("normalized StagePlan written to {dest}"))
                        .map_err(|e| CtfError::io("write ok", e))?;
                }
            } else {
                for err in &report.analysis.errors {
                    sink.write_stdout_line(&format!("{FAIL} {err}"))
                        .map_err(|e| CtfError::io("write fail", e))?;
                }
                if !report.preflight.ok {
                    for finding in &report.preflight.findings {
                        if matches!(finding.severity, PreflightSeverity::Error) {
                            sink.write_stdout_line(&format!(
                                "{FAIL} preflight [{}] {}: {}",
                                finding.rule, finding.location, finding.detail
                            ))
                            .map_err(|e| CtfError::io("write fail", e))?;
                        }
                    }
                }
            }
        }
    }

    Ok(exit_code)
}

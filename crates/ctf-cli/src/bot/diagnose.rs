use crate::args::GlobalOpts;
use crate::bot::helpers::{
    load_workspace_flag_regex, require_bot_workspace, short_model_slug, workspace_rel_display,
};
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, ColAlign, ColPriority, OutputFormat, OutputSink, StyledCell, TableColSpec,
    apply_cell_tone, format_duration_ms, format_tokens, render_bot_state_badge,
    render_section_rule, terminal_width,
};
use ctf_bot::diagnose::{
    ChallengeDiagnosis, RootCauseClass, diagnose_workspace_workers_with_flag_regex,
};
use ctf_bot::models::BotWorkspaceLayout;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text};
use ctf_core::theme::glyphs::{BRANCH, DOT};
use ctf_storage::db::WorkspaceDb;
use regex::Regex;
use serde::Serialize;
use std::path::Path;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Serialize)]
pub struct BotDiagnoseReport {
    pub workspace: String,
    pub total: usize,
    pub diagnoses: Vec<ChallengeDiagnosis>,
}

fn root_cause_tone(root_cause: RootCauseClass) -> CellTone {
    match root_cause {
        RootCauseClass::SolvedClean => CellTone::Success,
        RootCauseClass::WallCapStarvedSingleAttempt
        | RootCauseClass::WallCapExhausted
        | RootCauseClass::TokenBudgetExhausted
        | RootCauseClass::QuotaPoolExhausted
        | RootCauseClass::ScoutVetoLoop
        | RootCauseClass::ProbeSweepLoop
        | RootCauseClass::InstanceEpochRotated => CellTone::Warning,
        RootCauseClass::FilterRefusalExhausted
        | RootCauseClass::VerifierRejected
        | RootCauseClass::ThinkingOnlyStall
        | RootCauseClass::AuthFailure
        | RootCauseClass::UnknownFailure => CellTone::Error,
        RootCauseClass::Cancelled => CellTone::Muted,
    }
}

fn cache_hit_tone(cache_hit_pct: u8) -> CellTone {
    if cache_hit_pct >= 60 {
        CellTone::Success
    } else if cache_hit_pct >= 30 {
        CellTone::Accent
    } else if cache_hit_pct > 0 {
        CellTone::Warning
    } else {
        CellTone::Muted
    }
}

fn scrub_single_line(raw: &str, flag_re: Option<&Regex>) -> String {
    sanitize_terminal_text(&scrub_sensitive_text(raw, flag_re, None))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn scrub_diagnosis(ws: &Path, mut diag: ChallengeDiagnosis, flag_re: Option<&Regex>) -> ChallengeDiagnosis {
    diag.challenge_id = scrub_single_line(&diag.challenge_id, flag_re);
    diag.challenge_name = scrub_single_line(&diag.challenge_name, flag_re);
    diag.category = scrub_single_line(&diag.category, flag_re);
    diag.terminal_state = scrub_single_line(&diag.terminal_state, flag_re);
    diag.summary = scrub_single_line(&diag.summary, flag_re);
    diag.recommendations = diag
        .recommendations
        .into_iter()
        .map(|rec| scrub_single_line(&rec, flag_re))
        .filter(|rec| !rec.is_empty())
        .collect();
    diag.handoff_report_path = diag
        .handoff_report_path
        .map(|raw| {
            let rel = workspace_rel_display(ws, Path::new(&raw));
            scrub_single_line(&rel, flag_re)
        })
        .filter(|s| !s.is_empty());
    diag.scout_model = diag
        .scout_model
        .map(|s| scrub_single_line(&s, flag_re))
        .filter(|s| !s.is_empty());
    for slot in &mut diag.slots {
        slot.model = scrub_single_line(&slot.model, flag_re);
        slot.final_state = scrub_single_line(&slot.final_state, flag_re);
        slot.scout_model = slot
            .scout_model
            .take()
            .map(|s| scrub_single_line(&s, flag_re))
            .filter(|s| !s.is_empty());
    }
    diag
}

fn wrap_diagnose_text(text: &str, max_cells: usize) -> Vec<String> {
    let limit = max_cells.max(12);
    if UnicodeWidthStr::width(text) <= limit {
        return vec![text.to_owned()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_w = 0usize;
    for word in text.split_whitespace() {
        let word_w = UnicodeWidthStr::width(word);
        if current.is_empty() {
            if word_w <= limit {
                current.push_str(word);
                current_w = word_w;
            } else {
                for ch in word.chars() {
                    let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
                    if current_w.saturating_add(cw) > limit && !current.is_empty() {
                        out.push(std::mem::take(&mut current));
                        current_w = 0;
                    }
                    current.push(ch);
                    current_w = current_w.saturating_add(cw);
                }
            }
        } else if current_w.saturating_add(1).saturating_add(word_w) <= limit {
            current.push(' ');
            current.push_str(word);
            current_w = current_w.saturating_add(1).saturating_add(word_w);
        } else {
            out.push(std::mem::take(&mut current));
            current_w = 0;
            if word_w <= limit {
                current.push_str(word);
                current_w = word_w;
            } else {
                for ch in word.chars() {
                    let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
                    if current_w.saturating_add(cw) > limit && !current.is_empty() {
                        out.push(std::mem::take(&mut current));
                        current_w = 0;
                    }
                    current.push(ch);
                    current_w = current_w.saturating_add(cw);
                }
            }
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

pub(crate) fn format_diagnose_plain_row(diag: &ChallengeDiagnosis) -> Vec<String> {
    let wall = diag.waterfall.total_wall_ms.to_string();
    let tokens = diag.waterfall.total_tokens.to_string();
    let cache_pct = diag.waterfall.cache_hit_pct.to_string();
    let skills = diag.external_skill_reads.to_string();
    let oc_rot = diag.opencode_rotations.to_string();
    let mode = if diag.open_world_mode {
        String::from("open_world")
    } else {
        String::from("standard")
    };
    let scout = diag
        .scout_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_owned();
    vec![
        diag.challenge_id.clone(),
        diag.challenge_name.clone(),
        diag.category.clone(),
        diag.terminal_state.clone(),
        diag.root_cause.as_str().to_owned(),
        wall,
        tokens,
        cache_pct,
        skills,
        oc_rot,
        mode,
        scout,
        diag.summary.clone(),
    ]
}

pub(crate) fn format_diagnose_meta_tags(d: &ChallengeDiagnosis) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ref sm) = d.scout_model
        && !sm.trim().is_empty()
    {
        parts.push(format!("scout={}", short_model_slug(sm)));
    }
    if d.opencode_rotations > 0 {
        parts.push(format!("oc_rot={}", d.opencode_rotations));
    }
    if d.open_world_mode {
        parts.push(String::from("open-world"));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

pub fn build_bot_diagnose_report(
    ws: &Path,
    challenge: Option<&str>,
    flag_re: Option<&Regex>,
) -> CtfResult<BotDiagnoseReport> {
    let layout = BotWorkspaceLayout::new(ws);
    let raw_filter = challenge.map(str::trim).filter(|s| !s.is_empty());

    let raw_diagnoses = if let Some(query) = raw_filter {
        let db_path = ws.join(".ctf").join("workspace.db");
        let resolved_id = if db_path.is_file() {
            WorkspaceDb::open_read_only(&db_path)
                .ok()
                .and_then(|db| db.find_challenge(query).ok())
                .map(|c| c.id.as_str().to_owned())
        } else {
            None
        };
        let mut found = if let Some(ref cid) = resolved_id {
            diagnose_workspace_workers_with_flag_regex(&layout, Some(cid.as_str()), flag_re)?
        } else {
            Vec::new()
        };
        if found.is_empty() {
            found = diagnose_workspace_workers_with_flag_regex(&layout, Some(query), flag_re)?;
        }
        if found.is_empty() {
            return Err(CtfError::not_found("bot worker", query));
        }
        found
    } else {
        diagnose_workspace_workers_with_flag_regex(&layout, None, flag_re)?
    };

    let diagnoses: Vec<ChallengeDiagnosis> = raw_diagnoses
        .into_iter()
        .map(|d| scrub_diagnosis(ws, d, flag_re))
        .collect();
    let total = diagnoses.len();
    Ok(BotDiagnoseReport {
        workspace: ws.to_string_lossy().into_owned(),
        total,
        diagnoses,
    })
}

fn emit_waterfall_and_recommendations(
    report: &BotDiagnoseReport,
    explicit_filter: bool,
    cols: usize,
    sink: &mut OutputSink,
) -> CtfResult<()> {
    let detailed: Vec<&ChallengeDiagnosis> = report
        .diagnoses
        .iter()
        .filter(|d| {
            explicit_filter
                || d.root_cause != RootCauseClass::SolvedClean
                || !d.recommendations.is_empty()
                || d.external_skill_reads > 0
                || d.opencode_rotations > 0
                || d.open_world_mode
        })
        .collect();
    if detailed.is_empty() {
        return Ok(());
    }

    let pal = sink.palette();
    let _ = sink.write_stdout_line(&render_section_rule(
        pal,
        "Post-Mortem Waterfall & Recommendations",
        cols,
    ));
    let line_budget = cols.saturating_sub(6).max(24);

    for d in detailed {
        let mut header = format!(
            "  {} {} {DOT} {}",
            apply_cell_tone(
                pal,
                &format!("[{}]", d.category),
                &CellTone::Category(d.category.clone()),
            ),
            apply_cell_tone(pal, &d.challenge_name, &CellTone::Bold),
            apply_cell_tone(pal, d.root_cause.as_str(), &root_cause_tone(d.root_cause)),
        );
        if let Some(meta) = format_diagnose_meta_tags(d) {
            header.push_str(&format!(
                " {DOT} {}",
                apply_cell_tone(pal, &meta, &CellTone::AccentHi)
            ));
        }
        sink.write_stdout_line(&header)
            .map_err(|e| CtfError::io("write diagnose header", e))?;

        let wf = &d.waterfall;
        let waterfall_txt = format!(
            "waterfall: plan={} recon={} solver={} scout={} verify={} total={} {DOT} tok: in={} cache={} ({}%) out={} think={}",
            format_duration_ms(wf.planner_ms),
            format_duration_ms(wf.recon_ms),
            format_duration_ms(wf.solver_ms),
            format_duration_ms(wf.scout_ms),
            format_duration_ms(wf.verifier_ms),
            format_duration_ms(wf.total_wall_ms),
            format_tokens(wf.input_tokens),
            format_tokens(wf.cache_read_tokens),
            wf.cache_hit_pct,
            format_tokens(wf.output_tokens),
            format_tokens(wf.thinking_tokens),
        );

        let mut detail_lines: Vec<(String, CellTone)> = vec![(waterfall_txt, CellTone::Muted)];

        for slot in &d.slots {
            let model_disp = if slot.model.trim().is_empty() {
                String::from("-")
            } else {
                short_model_slug(&slot.model)
            };
            let scout_flag = if slot.scout_report_present { "yes" } else { "no" };
            let scout_detail = match slot
                .scout_model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(sm) => format!("{scout_flag}({})", short_model_slug(sm)),
                None => scout_flag.to_owned(),
            };
            let rot_part = if slot.opencode_rotations > 0 {
                format!(" oc_rot={}", slot.opencode_rotations)
            } else {
                String::new()
            };
            let slot_txt = format!(
                "slot#{} ({model_disp}): {} {DOT} att={} tools={} err={} fb={} facts={} wit={} dead={} scout={scout_detail} skills={}{rot_part}",
                slot.slot_index,
                slot.final_state,
                slot.attempts_used,
                slot.tool_calls_done,
                slot.tool_errors,
                slot.filter_blocks,
                slot.verified_facts_count,
                slot.verified_witnesses_count,
                slot.dead_hosts_count,
                slot.external_skill_reads,
            );
            let slot_tone = if slot.external_skill_reads > 0 || slot.filter_blocks > 0 {
                CellTone::Warning
            } else {
                CellTone::Muted
            };
            detail_lines.push((slot_txt, slot_tone));
        }

        if let Some(ref hpath) = d.handoff_report_path {
            detail_lines.push((format!("handoff: {hpath}"), CellTone::AccentHi));
        }

        for rec in &d.recommendations {
            detail_lines.push((format!("rec: {rec}"), CellTone::Accent));
        }

        let last_idx = detail_lines.len().saturating_sub(1);
        for (idx, (text, tone)) in detail_lines.iter().enumerate() {
            let connector = if idx == last_idx { BRANCH } else { "├─" };
            let cont = if idx == last_idx { "     " } else { "  │  " };
            let wrapped = wrap_diagnose_text(text, line_budget);
            for (line_idx, segment) in wrapped.iter().enumerate() {
                let rendered = if line_idx == 0 {
                    format!("  {connector} {}", apply_cell_tone(pal, segment, tone))
                } else {
                    format!("{cont}{}", apply_cell_tone(pal, segment, tone))
                };
                sink.write_stdout_line(&rendered)
                    .map_err(|e| CtfError::io("write diagnose detail", e))?;
            }
        }
    }
    Ok(())
}

fn emit_diagnose_report(
    report: &BotDiagnoseReport,
    challenge_filter: Option<&str>,
    sink: &mut OutputSink,
) -> CtfResult<()> {
    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("bot", report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for diag in &report.diagnoses {
                if !sink
                    .emit_ndjson_item(diag)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for diag in &report.diagnoses {
                let row = format_diagnose_plain_row(diag);
                let refs: Vec<&str> = row.iter().map(String::as_str).collect();
                if !sink
                    .emit_plain_row(&refs)
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            let ctx = challenge_filter
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("workspace");
            sink.emit_header("bot diagnose", ctx)
                .map_err(|e| CtfError::io("write header", e))?;

            if report.diagnoses.is_empty() {
                sink.emit_info(tr(lang, MsgKey::NoChallengesFound))
                    .map_err(|e| CtfError::io("write info", e))?;
                return Ok(());
            }

            let cols = terminal_width(None);
            let wide = cols >= 104;

            let specs: Vec<TableColSpec<'_>> = if wide {
                vec![
                    TableColSpec::new(
                        tr(lang, MsgKey::ColChallenge),
                        ColAlign::Left,
                        ColPriority::Protect,
                        14,
                        Some(24),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColState),
                        ColAlign::Left,
                        ColPriority::Pin,
                        10,
                        Some(16),
                    ),
                    TableColSpec::new(
                        "Root Cause",
                        ColAlign::Left,
                        ColPriority::Protect,
                        16,
                        Some(32),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColWall),
                        ColAlign::Right,
                        ColPriority::Pin,
                        6,
                        Some(9),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColTokens),
                        ColAlign::Right,
                        ColPriority::Pin,
                        7,
                        Some(10),
                    ),
                    TableColSpec::new("Cache", ColAlign::Right, ColPriority::Pin, 5, Some(6)),
                    TableColSpec::new("Skills", ColAlign::Right, ColPriority::Pin, 6, Some(7)),
                    TableColSpec::new("Summary", ColAlign::Left, ColPriority::Flex, 18, None),
                ]
            } else {
                vec![
                    TableColSpec::new(
                        tr(lang, MsgKey::ColChallenge),
                        ColAlign::Left,
                        ColPriority::Protect,
                        12,
                        Some(20),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColState),
                        ColAlign::Left,
                        ColPriority::Pin,
                        9,
                        Some(14),
                    ),
                    TableColSpec::new(
                        "Root Cause",
                        ColAlign::Left,
                        ColPriority::Protect,
                        14,
                        Some(26),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColWall),
                        ColAlign::Right,
                        ColPriority::Pin,
                        6,
                        Some(8),
                    ),
                    TableColSpec::new(
                        tr(lang, MsgKey::ColTokens),
                        ColAlign::Right,
                        ColPriority::Pin,
                        6,
                        Some(9),
                    ),
                    TableColSpec::new("Summary", ColAlign::Left, ColPriority::Flex, 16, None),
                ]
            };

            let rows: Vec<Vec<StyledCell>> = report
                .diagnoses
                .iter()
                .map(|d| {
                    let (glyph, state_tone) = render_bot_state_badge(&d.terminal_state);
                    let rc_tone = root_cause_tone(d.root_cause);
                    let mut chal_lines = vec![
                        (d.challenge_name.clone(), CellTone::Bold),
                        (
                            format!("[{}]", d.category),
                            CellTone::Category(d.category.clone()),
                        ),
                    ];
                    if d.open_world_mode {
                        chal_lines.push((String::from("open-world"), CellTone::AccentHi));
                    }
                    let challenge_cell = StyledCell::lines(chal_lines);
                    let state_cell =
                        StyledCell::toned(format!("{glyph} {}", d.terminal_state), state_tone);
                    let rc_cell = StyledCell::toned(d.root_cause.as_str(), rc_tone);
                    let wall_cell = StyledCell::toned(
                        format_duration_ms(d.waterfall.total_wall_ms),
                        CellTone::Muted,
                    );
                    let tok_cell = StyledCell::toned(
                        format_tokens(d.waterfall.total_tokens),
                        CellTone::Default,
                    );
                    let summary_cell = match format_diagnose_meta_tags(d) {
                        Some(meta) => StyledCell::lines(vec![
                            (d.summary.clone(), CellTone::Default),
                            (meta, CellTone::AccentHi),
                        ]),
                        None => StyledCell::toned(d.summary.clone(), CellTone::Default),
                    };

                    if wide {
                        let cache_cell = StyledCell::toned(
                            format!("{}%", d.waterfall.cache_hit_pct),
                            cache_hit_tone(d.waterfall.cache_hit_pct),
                        );
                        let skills_tone = if d.external_skill_reads > 0 {
                            CellTone::Warning
                        } else {
                            CellTone::Muted
                        };
                        let skills_cell =
                            StyledCell::toned(d.external_skill_reads.to_string(), skills_tone);
                        vec![
                            challenge_cell,
                            state_cell,
                            rc_cell,
                            wall_cell,
                            tok_cell,
                            cache_cell,
                            skills_cell,
                            summary_cell,
                        ]
                    } else {
                        vec![
                            challenge_cell,
                            state_cell,
                            rc_cell,
                            wall_cell,
                            tok_cell,
                            summary_cell,
                        ]
                    }
                })
                .collect();

            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write diagnose table", e))?;

            let explicit_filter = challenge_filter
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            emit_waterfall_and_recommendations(report, explicit_filter, cols, sink)?;
        }
    }
    Ok(())
}

pub fn handle_bot_diagnose(
    challenge: Option<String>,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    let ws = require_bot_workspace(global, config)?;
    let flag_re = load_workspace_flag_regex(&ws, config);
    let report = build_bot_diagnose_report(&ws, challenge.as_deref(), flag_re.as_ref())?;
    emit_diagnose_report(&report, challenge.as_deref(), sink)?;
    Ok(ExitCode::Ok.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_bot::bus::TechniqueState;
    use ctf_bot::orchestrator::{ChallengeBotState, ChallengeTelemetry, WorkerStatusSnapshot};
    use ctf_bot::planner::SafeRephraseTier;
    use ctf_core::models::ChallengeId;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn diagnose_report_filters_missing_worker_as_not_found_and_scrubs_output() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let ws = dir.path();
        let layout = BotWorkspaceLayout::new(ws);
        layout.ensure_base_dirs()?;

        let wdir = layout.worker_dir(&ChallengeId::from("c1"));
        fs::create_dir_all(&wdir).map_err(|e| CtfError::io("mkdir", e))?;

        let status = WorkerStatusSnapshot {
            challenge_id: ChallengeId::from("c1"),
            challenge_name: String::from("Baby RSA"),
            category: String::from("crypto"),
            state: ChallengeBotState::Exhausted {
                attempts_used: 1,
                reason: String::from("per-challenge wall cap (180s) reached"),
            },
            technique_state: TechniqueState::Idle,
            attempt: 1,
            epoch: 1,
            active_model: String::from("gemini-4-hydrogen-high"),
            tokens_used: 40_000,
            rephrase_tier: SafeRephraseTier::None,
            telemetry: None,
            updated_at_unix: 1_700_000_180,
            started_at_unix: 1_700_000_000,
            parallel_solvers: 1,
            scout_count: 1,
            active_pids: Vec::new(),
            last_failure_reason: Some(String::from("per-challenge wall cap (180s) reached")),
            pairs: Vec::new(),
            owner_pid: None,
            stage_progress: None,
            open_world_mode: false,
            raw_category_label: None,
        };
        status.save(&wdir.join("status.json"))?;

        let tel = ChallengeTelemetry {
            challenge_id: ChallengeId::from("c1"),
            category: String::from("crypto"),
            solved: false,
            attempts_used: 1,
            total_tokens: 40_000,
            wall_ms: 180_000,
            final_state: String::from("exhausted"),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_180,
            ..ChallengeTelemetry::default()
        };
        tel.save(&wdir.join("telemetry.json"))?;
        fs::write(wdir.join("scout_report.md"), "# Recon\nReady\n")
            .map_err(|e| CtfError::io("write scout", e))?;
        fs::write(wdir.join("handoff_report.md"), "# Handoff\nSaved\n")
            .map_err(|e| CtfError::io("write handoff", e))?;

        let report = build_bot_diagnose_report(ws, Some("Baby RSA"), None)?;
        assert_eq!(report.total, 1);
        let first = report.diagnoses.first();
        assert_eq!(
            first.map(|d| d.root_cause),
            Some(RootCauseClass::WallCapStarvedSingleAttempt)
        );
        assert_eq!(
            first.and_then(|d| d.handoff_report_path.as_deref()),
            Some(".ctf-bot/workers/c1/handoff_report.md")
        );

        let missing = build_bot_diagnose_report(ws, Some("nonexistent-chal"), None);
        assert!(matches!(missing, Err(CtfError::NotFound { .. })));
        Ok(())
    }
}

use crate::args::GlobalOpts;
use crate::bot::helpers::{
    collect_literal_files, collect_literal_urls, extract_disproved_hypotheses,
    family_group_name, family_matches_filter, filter_target_challenges, format_model_role,
    load_relevant_playbook_markdown, merge_shared_artifact_findings, require_bot_workspace,
    resolve_challenge_dir, short_model_slug, validate_topology_overrides, workspace_rel_display,
};
use crate::i18n::{MsgKey, tr};
use crate::output::{
    CellTone, ColAlign, ColPriority, OutputFormat, OutputSink, StyledCell, TableColSpec,
    terminal_width,
};
use chrono::Utc;
use ctf_bot::models::{
    BotConfig, BotWorkspaceLayout, DEFAULT_ESCALATION_LADDER, DEFAULT_SCOUT_MODEL,
    DEFAULT_SOLVER_MODEL, LaunchMode, PlannerMode, available_models, resolve_model_alias,
};
use ctf_bot::opencode::{
    DEFAULT_OPENCODE_MODEL_LADDER, detect_agy_binary, detect_opencode_binary,
    effective_opencode_ladder, load_persisted_opencode_health, rank_opencode_ladder,
    rank_opencode_ladder_for_category,
};
use ctf_bot::planner::{
    TaskPlanRequest, TaskPlanner, format_triage_fields, partition_hypotheses_for_category,
};
use ctf_bot::profiles::ProfileRegistry;
use ctf_bot::strategy::{CategoryStrategyRegistry, PreAnalysisInput};
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::theme::glyphs::{BRANCH, DOT};
use ctf_storage::db::WorkspaceDb;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

pub struct BotPlanCmd {
    pub challenge: Option<String>,
    pub category: Option<String>,
    pub model: Option<String>,
    pub scout_model: Option<String>,
    pub solvers: Option<usize>,
    pub scouts: Option<usize>,
    pub ai_planner: bool,
    pub launch_mode: Option<String>,
    pub acp: bool,
    pub opencode: bool,
    pub opencode_fallback: bool,
    pub no_opencode_fallback: bool,
    pub opencode_models: Vec<String>,
}

#[derive(Serialize)]
struct BotModelRow {
    slug: &'static str,
    aliases: Vec<&'static str>,
    family: &'static str,
    effort: &'static str,
    recommended_for_solver: bool,
    recommended_for_scout: bool,
    min_timeout_secs: u64,
    is_default_solver: bool,
    is_default_scout: bool,
}

#[derive(Serialize)]
struct BotModelsReport {
    default_solver_model: &'static str,
    default_scout_model: &'static str,
    default_escalation_ladder: Vec<&'static str>,
    models: Vec<BotModelRow>,
}

fn role_tone(solver: bool, scout: bool) -> CellTone {
    match (solver, scout) {
        (true, true) => CellTone::Success,
        (true, false) => CellTone::Accent,
        (false, true) => CellTone::Category(String::from("crypto")),
        (false, false) => CellTone::Muted,
    }
}

fn effort_tone(effort: &str) -> CellTone {
    match effort {
        "xhigh" => CellTone::FirstBlood,
        "high" => CellTone::Warning,
        "medium" => CellTone::Accent,
        _ => CellTone::Muted,
    }
}

pub fn handle_bot_models(family: Option<String>, sink: &mut OutputSink) -> CtfResult<i32> {
    let family_norm = match family.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        None => None,
        Some(ref f) if matches!(f.as_str(), "gemini" | "claude" | "opencode") => Some(f.clone()),
        Some(other) => {
            return Err(CtfError::validation(
                "family",
                format!("unsupported model family `{other}`; expected gemini, claude, or opencode"),
            ));
        }
    };

    let is_opencode_family = family_norm.as_deref() == Some("opencode");
    let build_opencode_rows = |mark_defaults: bool| -> Vec<BotModelRow> {
        DEFAULT_OPENCODE_MODEL_LADDER
            .iter()
            .enumerate()
            .map(|(idx, &slug)| BotModelRow {
                slug,
                aliases: Vec::new(),
                family: "opencode",
                effort: if slug.ends_with("#max") { "xhigh" } else { "high" },
                recommended_for_solver: true,
                recommended_for_scout: idx > 0,
                min_timeout_secs: 90,
                is_default_solver: mark_defaults && idx == 0,
                is_default_scout: mark_defaults && idx == 1,
            })
            .collect()
    };
    let models: Vec<BotModelRow> = if is_opencode_family {
        build_opencode_rows(true)
    } else {
        let mut list: Vec<BotModelRow> = available_models()
            .iter()
            .filter(|spec| {
                family_norm
                    .as_deref()
                    .is_none_or(|f| family_matches_filter(spec.family, f))
            })
            .map(|spec| BotModelRow {
                slug: spec.slug,
                aliases: spec.aliases.to_vec(),
                family: family_group_name(spec.family),
                effort: spec.effort,
                recommended_for_solver: spec.recommended_for_solver,
                recommended_for_scout: spec.recommended_for_scout,
                min_timeout_secs: spec.min_timeout_secs,
                is_default_solver: spec.slug == DEFAULT_SOLVER_MODEL,
                is_default_scout: spec.slug == DEFAULT_SCOUT_MODEL,
            })
            .collect();
        if family_norm.is_none() {
            list.extend(build_opencode_rows(false));
        }
        list
    };

    let (default_solver_model, default_scout_model, default_escalation_ladder) =
        if is_opencode_family {
            let first = DEFAULT_OPENCODE_MODEL_LADDER
                .first()
                .copied()
                .unwrap_or(DEFAULT_SOLVER_MODEL);
            let second = DEFAULT_OPENCODE_MODEL_LADDER
                .get(1)
                .copied()
                .unwrap_or(first);
            (first, second, DEFAULT_OPENCODE_MODEL_LADDER.to_vec())
        } else {
            (
                DEFAULT_SOLVER_MODEL,
                DEFAULT_SCOUT_MODEL,
                DEFAULT_ESCALATION_LADDER.to_vec(),
            )
        };

    let report = BotModelsReport {
        default_solver_model,
        default_scout_model,
        default_escalation_ladder,
        models,
    };

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("bot", &report)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for row in &report.models {
                if !sink
                    .emit_ndjson_item(row)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for row in &report.models {
                let role = format_model_role(row.recommended_for_solver, row.recommended_for_scout);
                let aliases = row.aliases.join(",");
                let timeout = row.min_timeout_secs.to_string();
                if !sink
                    .emit_plain_row(&[row.slug, row.family, row.effort, role, &aliases, &timeout])
                    .map_err(|e| CtfError::io("write plain", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Human => {
            let ctx = family_norm.as_deref().unwrap_or("all");
            sink.emit_header("bot models", ctx)
                .map_err(|e| CtfError::io("write header", e))?;
            let cols = terminal_width(None);
            let wide = cols >= 108;

            let specs: Vec<TableColSpec<'_>> = if wide {
                vec![
                    TableColSpec::new(tr(lang, MsgKey::ColModel), ColAlign::Left, ColPriority::Protect, 26, None),
                    TableColSpec::new(tr(lang, MsgKey::ColCategory), ColAlign::Left, ColPriority::Pin, 15, None),
                    TableColSpec::new(tr(lang, MsgKey::ColEffort), ColAlign::Left, ColPriority::Pin, 6, None),
                    TableColSpec::new(tr(lang, MsgKey::ColRole), ColAlign::Left, ColPriority::Pin, 12, None),
                    TableColSpec::new(tr(lang, MsgKey::ColMinT), ColAlign::Right, ColPriority::Pin, 5, None),
                    TableColSpec::new(tr(lang, MsgKey::ColAliases), ColAlign::Left, ColPriority::Flex, 12, None),
                ]
            } else {
                vec![
                    TableColSpec::new(tr(lang, MsgKey::ColModel), ColAlign::Left, ColPriority::Protect, 26, None),
                    TableColSpec::new(tr(lang, MsgKey::ColCategory), ColAlign::Left, ColPriority::Pin, 15, None),
                    TableColSpec::new(tr(lang, MsgKey::ColRole), ColAlign::Left, ColPriority::Pin, 12, None),
                    TableColSpec::new(tr(lang, MsgKey::ColAliases), ColAlign::Left, ColPriority::Flex, 10, None),
                ]
            };

            let rows: Vec<Vec<StyledCell>> = report
                .models
                .iter()
                .map(|m| {
                    let (badge, slug_tone) = if m.is_default_solver {
                        ("*", CellTone::AccentHi)
                    } else if m.is_default_scout {
                        ("+", CellTone::Category(String::from("crypto")))
                    } else {
                        (" ", CellTone::Default)
                    };
                    let role = format_model_role(m.recommended_for_solver, m.recommended_for_scout);
                    let r_tone = role_tone(m.recommended_for_solver, m.recommended_for_scout);
                    if wide {
                        vec![
                            StyledCell::toned(format!("{badge} {}", m.slug), slug_tone),
                            StyledCell::toned(m.family, CellTone::Muted),
                            StyledCell::toned(m.effort, effort_tone(m.effort)),
                            StyledCell::toned(role, r_tone),
                            StyledCell::toned(format!("{}s", m.min_timeout_secs), CellTone::Muted),
                            StyledCell::toned(m.aliases.join(", "), CellTone::Muted),
                        ]
                    } else {
                        vec![
                            StyledCell::toned(format!("{badge} {}", m.slug), slug_tone),
                            StyledCell::toned(m.family, CellTone::Muted),
                            StyledCell::toned(role, r_tone),
                            StyledCell::toned(m.aliases.join(", "), CellTone::Muted),
                        ]
                    }
                })
                .collect();

            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_info(&format!(
                "Legend: * default solver ({}) {DOT} + default scout ({})",
                report.default_solver_model, report.default_scout_model
            ))
            .map_err(|e| CtfError::io("write legend", e))?;
            sink.emit_info(&format!(
                "Ladder: {}",
                report.default_escalation_ladder.join(" ▸ ")
            ))
            .map_err(|e| CtfError::io("write ladder", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

#[derive(Serialize)]
pub(crate) struct BotPlanEntry {
    pub(crate) challenge_id: String,
    pub(crate) challenge_name: String,
    pub(crate) category: String,
    pub(crate) profile: String,
    pub(crate) solver_mode: String,
    pub(crate) analysis_model: String,
    pub(crate) open_world_mode: bool,
    pub(crate) raw_category_label: String,
    pub(crate) sub_archetypes: Vec<String>,
    pub(crate) parallel_solvers: usize,
    pub(crate) scout_count: usize,
    pub(crate) solver_models: Vec<String>,
    pub(crate) scout_model: String,
    pub(crate) escalation_ladder: Vec<String>,
    pub(crate) enable_ai_planner: bool,
    pub(crate) task_md_path: String,
    pub(crate) scout_task_md_path: String,
    pub(crate) slot_task_paths: Vec<String>,
}

pub(crate) fn apply_plan_launch_mode(
    bot_cfg: &mut BotConfig,
    explicit_model: Option<&str>,
    explicit_scout: Option<&str>,
    has_agy_bin: bool,
    has_opencode_bin: bool,
) -> (String, String) {
    if !matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) && !has_agy_bin && has_opencode_bin {
        bot_cfg.launch_mode = LaunchMode::OpenCode;
    }
    let solver_mode = if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) {
        let oc_ladder = effective_opencode_ladder(explicit_model, &bot_cfg.opencode_models);
        if let Some(first_oc) = oc_ladder.first() {
            if explicit_model.is_none() {
                bot_cfg.default_solver_model = first_oc.clone();
                if bot_cfg.topology_override.solver_models.is_empty() {
                    bot_cfg.topology_override.solver_models = vec![first_oc.clone()];
                }
            }
            if !has_agy_bin {
                if explicit_scout.is_none() {
                    let scout_oc = oc_ladder
                        .get(2)
                        .or_else(|| oc_ladder.get(1))
                        .unwrap_or(first_oc)
                        .clone();
                    bot_cfg.default_scout_model = scout_oc.clone();
                    bot_cfg.topology_override.scout_model = Some(scout_oc);
                }
                let decomposer_oc = oc_ladder
                    .get(3)
                    .or_else(|| oc_ladder.get(2))
                    .or_else(|| oc_ladder.get(1))
                    .unwrap_or(first_oc)
                    .clone();
                bot_cfg.task_decomposer_model = decomposer_oc;
                let planner_oc = oc_ladder
                    .get(4)
                    .or_else(|| oc_ladder.get(3))
                    .or_else(|| oc_ladder.get(2))
                    .or_else(|| oc_ladder.get(1))
                    .unwrap_or(first_oc)
                    .clone();
                bot_cfg.ai_planner_model = planner_oc;
            }
        }
        if !oc_ladder.is_empty() {
            bot_cfg.escalation_ladder = oc_ladder;
        }
        if has_agy_bin {
            String::from("hybrid_opencode")
        } else {
            String::from("opencode")
        }
    } else {
        bot_cfg.launch_mode.as_str().to_owned()
    };
    let analysis_model = if bot_cfg.enable_task_decomposer
        && !bot_cfg.task_decomposer_model.trim().is_empty()
    {
        bot_cfg.task_decomposer_model.clone()
    } else {
        bot_cfg.ai_planner_model.clone()
    };
    (solver_mode, analysis_model)
}

pub(crate) fn render_plan_entry_lines(
    e: &BotPlanEntry,
    ws: &Path,
    wide: bool,
) -> Vec<(String, CellTone)> {
    let scout_display = if wide {
        e.scout_model.clone()
    } else {
        short_model_slug(&e.scout_model)
    };
    let analysis_display = if wide {
        e.analysis_model.clone()
    } else {
        short_model_slug(&e.analysis_model)
    };
    let mut plan_lines = Vec::new();
    for (idx, sm) in e.solver_models.iter().enumerate() {
        let solver_display = if wide {
            sm.clone()
        } else {
            short_model_slug(sm)
        };
        let line = if idx < e.scout_count {
            format!("S{idx}: {solver_display} ↔ C{idx}: {scout_display}")
        } else {
            format!("S{idx}: {solver_display}")
        };
        plan_lines.push((line, CellTone::Default));
    }
    let role_line = if e.solver_mode == "hybrid_opencode" {
        (
            format!(
                "{BRANCH} hybrid role-split: solver_mode={} {DOT} analysis={} {DOT} scout={}",
                e.solver_mode, analysis_display, scout_display
            ),
            CellTone::AccentHi,
        )
    } else if e.solver_mode == "opencode" {
        (
            format!(
                "{BRANCH} solver_mode={} {DOT} analysis={} {DOT} scout={}",
                e.solver_mode, analysis_display, scout_display
            ),
            CellTone::Accent,
        )
    } else {
        (
            format!(
                "{BRANCH} solver_mode={} {DOT} analysis={} {DOT} scout={}",
                e.solver_mode, analysis_display, scout_display
            ),
            CellTone::Muted,
        )
    };
    plan_lines.push(role_line);
    if e.open_world_mode {
        let mode_label = if e.raw_category_label.trim().is_empty() {
            String::from("open-world")
        } else {
            format!("open-world ({})", e.raw_category_label.trim())
        };
        plan_lines.push((
            format!("{BRANCH} mode: {mode_label}"),
            CellTone::AccentHi,
        ));
    }
    if !e.sub_archetypes.is_empty() {
        let shown: Vec<&str> = e.sub_archetypes.iter().take(3).map(String::as_str).collect();
        plan_lines.push((
            format!("{BRANCH} types: {}", shown.join(", ")),
            CellTone::Muted,
        ));
    }
    let rel_task = workspace_rel_display(ws, Path::new(&e.task_md_path));
    plan_lines.push((format!("{BRANCH} {rel_task}"), CellTone::Muted));
    plan_lines
}

pub(crate) fn format_plan_plain_row(item: &BotPlanEntry) -> Vec<String> {
    let topo = format!("{}s/{}c", item.parallel_solvers, item.scout_count);
    let models = item.solver_models.join(",");
    vec![
        item.challenge_id.clone(),
        item.challenge_name.clone(),
        item.profile.clone(),
        topo,
        item.solver_mode.clone(),
        models,
        item.analysis_model.clone(),
        item.scout_model.clone(),
        item.task_md_path.clone(),
        item.scout_task_md_path.clone(),
    ]
}

pub fn format_paired_topology_badge(
    parallel_solvers: usize,
    scout_count: usize,
    ai_planner: bool,
) -> String {
    let base = if scout_count == parallel_solvers {
        format!("{parallel_solvers}×(S↔C)")
    } else if scout_count == 0 {
        format!("{parallel_solvers}×S")
    } else {
        format!("{parallel_solvers}s/{scout_count}c")
    };
    if ai_planner {
        format!("{base}+AI")
    } else {
        base
    }
}

pub fn handle_bot_plan(
    req: BotPlanCmd,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    validate_topology_overrides(req.solvers, req.scouts)?;
    let ws = require_bot_workspace(global, config)?;
    let db = WorkspaceDb::open(&ws)?;
    let targets = filter_target_challenges(&db, req.challenge.as_deref(), req.category.as_deref())?;

    let layout = BotWorkspaceLayout::new(&ws);
    layout.ensure_base_dirs()?;
    let mut bot_cfg = BotConfig::load_from_workspace(&ws)?;
    if let Some(ref model) = req.model
        && !model.trim().is_empty()
    {
        let resolved = resolve_model_alias(model);
        bot_cfg.default_solver_model = resolved.clone();
        bot_cfg.topology_override.solver_models = vec![resolved];
    }
    if let Some(ref sm) = req.scout_model
        && !sm.trim().is_empty()
    {
        let resolved = resolve_model_alias(sm);
        bot_cfg.default_scout_model = resolved.clone();
        bot_cfg.topology_override.scout_model = Some(resolved);
    }
    if let Some(n) = req.solvers {
        bot_cfg.topology_override.parallel_solvers = Some(n);
    }
    if let Some(m) = req.scouts {
        bot_cfg.topology_override.scout_count = Some(m);
    } else if let Some(n) = req.solvers {
        bot_cfg.topology_override.scout_count = Some(n);
    }
    if req.ai_planner {
        bot_cfg.planner_mode = PlannerMode::AiStructured;
        bot_cfg.topology_override.enable_ai_planner = Some(true);
    }
    if !req.opencode_models.is_empty() {
        let mut custom_oc = Vec::new();
        for raw in &req.opencode_models {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !custom_oc.iter().any(|m: &String| m == trimmed) {
                custom_oc.push(trimmed.to_owned());
            }
        }
        if !custom_oc.is_empty() {
            bot_cfg.opencode_models = custom_oc;
        }
    }
    if req.opencode {
        bot_cfg.launch_mode = LaunchMode::OpenCode;
    } else if req.acp {
        bot_cfg.launch_mode = LaunchMode::AcpSharedServer;
    } else if let Some(ref mode_raw) = req.launch_mode {
        bot_cfg.launch_mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
            "opencode" | "open_code" | "open-code" => LaunchMode::OpenCode,
            "acp" | "acp_shared_server" => LaunchMode::AcpSharedServer,
            "stream-json" | "stream_json" | "bidirectional_stream_json" => {
                LaunchMode::BidirectionalStreamJson
            }
            "single-turn" | "single_turn" | "single_turn_print" => LaunchMode::SingleTurnPrint,
            other => {
                return Err(CtfError::validation(
                    "launch_mode",
                    format!(
                        "unsupported launch mode `{other}` (expected single-turn, stream-json, acp, or opencode)"
                    ),
                ));
            }
        };
    }
    let has_agy_bin = detect_agy_binary(&bot_cfg.agy_binary).is_some();
    let has_opencode_bin = detect_opencode_binary(&bot_cfg.opencode_binary).is_some();
    if req.no_opencode_fallback {
        bot_cfg.opencode_fallback = false;
    } else if req.opencode_fallback
        || (!matches!(bot_cfg.launch_mode, LaunchMode::OpenCode)
            && !bot_cfg.opencode_fallback
            && has_opencode_bin)
    {
        bot_cfg.opencode_fallback = true;
    }
    if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) || bot_cfg.opencode_fallback {
        load_persisted_opencode_health(&ws);
    }
    let explicit_model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_scout = req
        .scout_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let now_unix_u64 = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
    let single_target_cat = targets.first().and_then(|first| {
        let cat = if !first.canonical_category.trim().is_empty() {
            first.canonical_category.as_str()
        } else {
            first.category.as_str()
        }
        .trim();
        if cat.is_empty() {
            return None;
        }
        let all_same = targets.iter().all(|c| {
            let c_cat = if !c.canonical_category.trim().is_empty() {
                c.canonical_category.as_str()
            } else {
                c.category.as_str()
            }
            .trim();
            c_cat.eq_ignore_ascii_case(cat)
        });
        all_same.then_some(cat)
    });
    let category_hint = req
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(single_target_cat);
    let (solver_mode, analysis_model) = apply_plan_launch_mode(
        &mut bot_cfg,
        explicit_model,
        explicit_scout,
        has_agy_bin,
        has_opencode_bin,
    );
    if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) {
        let ranked_oc = if bot_cfg.opencode_models.is_empty() {
            rank_opencode_ladder_for_category(category_hint, explicit_model, now_unix_u64)
        } else {
            rank_opencode_ladder(
                explicit_model,
                &bot_cfg.opencode_models,
                &HashSet::new(),
                0,
            )
        };
        if let Some(first_oc) = ranked_oc.first() {
            if explicit_model.is_none() {
                bot_cfg.default_solver_model = first_oc.clone();
                if req.model.is_none() {
                    bot_cfg.topology_override.solver_models = vec![first_oc.clone()];
                }
            }
            if !has_agy_bin && explicit_scout.is_none() {
                let scout_oc = ranked_oc
                    .get(2)
                    .or_else(|| ranked_oc.get(1))
                    .unwrap_or(first_oc)
                    .clone();
                bot_cfg.default_scout_model = scout_oc.clone();
                bot_cfg.topology_override.scout_model = Some(scout_oc);
            }
        }
        if !ranked_oc.is_empty() {
            bot_cfg.escalation_ladder = ranked_oc;
        }
    }
    bot_cfg.normalize_models();

    let profiles = ProfileRegistry::load_with_overrides(&layout.categories_dir())?;
    let planner = TaskPlanner::new(profiles);
    let strategies = CategoryStrategyRegistry::builtin();
    let flag_format = db
        .get_meta("flag_format")?
        .or_else(|| config.workspace.flag_format.clone());

    let triages_map = db.list_all_triages().unwrap_or_default();
    let findings_map = db.list_all_findings_grouped().unwrap_or_default();
    let hypotheses_map = db.list_all_hypotheses_grouped().unwrap_or_default();

    let mut entries = Vec::with_capacity(targets.len());
    for ch in targets {
        let raw_cat = if !ch.canonical_category.trim().is_empty() {
            ch.canonical_category.as_str()
        } else {
            ch.category.as_str()
        };
        let profile = planner.profiles().resolve_for_category(raw_cat).clone();
        let category_policy = strategies.policy_for(&profile.category);
        let effective_ladder = if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode) {
            if bot_cfg.opencode_models.is_empty() {
                rank_opencode_ladder_for_category(
                    Some(profile.category.as_str()),
                    explicit_model,
                    now_unix_u64,
                )
            } else {
                bot_cfg.escalation_ladder.clone()
            }
        } else {
            category_policy.effective_escalation_ladder(&bot_cfg.escalation_ladder)
        };
        let slot_default_solver = if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode)
            && explicit_model.is_none()
        {
            effective_ladder
                .first()
                .cloned()
                .unwrap_or_else(|| bot_cfg.default_solver_model.clone())
        } else {
            bot_cfg.default_solver_model.clone()
        };
        let mut chall_topo_override = bot_cfg.topology_override.clone();
        if matches!(bot_cfg.launch_mode, LaunchMode::OpenCode)
            && explicit_model.is_none()
            && bot_cfg.opencode_models.is_empty()
        {
            chall_topo_override.solver_models = vec![slot_default_solver.clone()];
        }
        let topology = profile.resolve_topology(
            &chall_topo_override,
            &slot_default_solver,
            &effective_ladder,
        );
        let worker_paths = layout.worker_paths_for_id(&ch.id);
        let challenge_dir = resolve_challenge_dir(&ws, &ch);
        let literal_files = collect_literal_files(&challenge_dir);
        let literal_urls = collect_literal_urls(&ch);
        let cid_key = ch.id.as_str();
        let triage = triages_map.get(cid_key).cloned();
        let pre_analysis_cat = if !ch.category.trim().is_empty() {
            ch.category.as_str()
        } else {
            profile.category.as_str()
        };
        let pre_analysis = strategies.pre_analyze(
            pre_analysis_cat,
            &PreAnalysisInput {
                challenge: &ch,
                triage: triage.as_ref(),
                challenge_dir: &challenge_dir,
                literal_files: &literal_files,
                literal_urls: &literal_urls,
            },
        );
        let disproved = hypotheses_map
            .get(cid_key)
            .map(|list| extract_disproved_hypotheses(list))
            .unwrap_or_default();
        let own_findings = findings_map
            .get(cid_key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let shared = merge_shared_artifact_findings(&db, &ch.id, own_findings);
        let (_, _, triage_summary_owned) = format_triage_fields(triage.as_ref());
        let triage_summary =
            (!triage_summary_owned.trim().is_empty()).then_some(triage_summary_owned.as_str());
        let playbook_md =
            load_relevant_playbook_markdown(&db, raw_cat, &ch, &literal_files, triage_summary);

        let plan_req = TaskPlanRequest {
            challenge: ch.clone(),
            triage: triage.clone(),
            literal_files: literal_files.clone(),
            literal_urls: literal_urls.clone(),
            disproved_hypotheses: disproved.clone(),
            shared_findings: shared.clone(),
            attempt: 1,
            pending_veto: None,
            ai_hints: None,
            handoff_checkpoint: None,
            assigned_hypothesis: None,
            slot_index: 0,
            total_slots: topology.parallel_solvers,
            flag_format: flag_format.clone(),
            challenge_dir: challenge_dir.clone(),
            worker_dir: worker_paths.dir.clone(),
            solver_relpath: String::from("solve.py"),
            nonce_override: None,
            proposed_technique: None,
            technique_epoch: 0,
            rephrase_tier: ctf_bot::planner::SafeRephraseTier::None,
            budget_seconds: Some(180),
            category_pre_analysis: Some(pre_analysis.clone()),
            stage_directive: None,
            playbook_md,
            budget_wind_down_note: None,
            formalized_clean_summary: None,
        };
        let planned = planner.render_template(&plan_req)?;
        TaskPlanner::write_worker_tasks(&worker_paths, &planned)?;

        let mut slot_task_paths = Vec::new();
        if topology.parallel_solvers > 1 {
            let hyps = partition_hypotheses_for_category(
                None,
                Some(&pre_analysis),
                topology.parallel_solvers,
            );
            for (slot_idx, assigned) in hyps.into_iter().enumerate() {
                let slot_paths = worker_paths.for_slot(slot_idx, true);
                let slot_req = TaskPlanRequest {
                    assigned_hypothesis: assigned,
                    slot_index: slot_idx,
                    worker_dir: slot_paths.dir.clone(),
                    ..plan_req.clone()
                };
                let slot_planned = planner.render_template(&slot_req)?;
                TaskPlanner::write_slot_task(&slot_paths, &slot_planned)?;
                slot_task_paths.push(slot_paths.task_md.to_string_lossy().into_owned());
            }
        }

        entries.push(BotPlanEntry {
            challenge_id: ch.id.as_str().to_owned(),
            challenge_name: ch.name,
            category: ch.canonical_category,
            profile: profile.category,
            solver_mode: solver_mode.clone(),
            analysis_model: analysis_model.clone(),
            open_world_mode: pre_analysis.open_world_mode,
            raw_category_label: pre_analysis.raw_category_label,
            sub_archetypes: pre_analysis.sub_archetypes,
            parallel_solvers: topology.parallel_solvers,
            scout_count: topology.scout_count,
            solver_models: topology.solver_models,
            scout_model: bot_cfg
                .topology_override
                .scout_model
                .clone()
                .or_else(|| {
                    let cfg_sm = bot_cfg.default_scout_model.trim();
                    (!cfg_sm.is_empty() && cfg_sm != DEFAULT_SCOUT_MODEL)
                        .then(|| resolve_model_alias(cfg_sm))
                })
                .unwrap_or_else(|| {
                    let prof_sm = profile.default_scout_model.trim();
                    if !prof_sm.is_empty() {
                        resolve_model_alias(prof_sm)
                    } else {
                        resolve_model_alias(&bot_cfg.default_scout_model)
                    }
                }),
            escalation_ladder: effective_ladder,
            enable_ai_planner: topology.enable_ai_planner
                || matches!(bot_cfg.planner_mode, PlannerMode::AiStructured),
            task_md_path: worker_paths.task_md.to_string_lossy().into_owned(),
            scout_task_md_path: worker_paths.scout_task_md.to_string_lossy().into_owned(),
            slot_task_paths,
        });
    }

    let lang = sink.lang();
    match sink.format() {
        OutputFormat::Json => {
            sink.emit_json("bot", &entries)
                .map_err(|e| CtfError::io("write json", e))?;
        }
        OutputFormat::Ndjson => {
            for item in &entries {
                if !sink
                    .emit_ndjson_item(item)
                    .map_err(|e| CtfError::io("write ndjson", e))?
                {
                    break;
                }
            }
        }
        OutputFormat::Plain => {
            for item in &entries {
                let row = format_plan_plain_row(item);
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
            let ctx = req
                .challenge
                .as_deref()
                .or(req.category.as_deref())
                .unwrap_or("unsolved");
            sink.emit_header("bot plan", ctx)
                .map_err(|e| CtfError::io("write header", e))?;
            if entries.is_empty() {
                sink.emit_info(tr(lang, MsgKey::NoChallengesFound))
                    .map_err(|e| CtfError::io("write info", e))?;
                return Ok(ExitCode::Ok.as_i32());
            }
            let cols = terminal_width(None);
            let wide = cols >= 110;
            let specs = [
                TableColSpec::new(tr(lang, MsgKey::ColChallenge), ColAlign::Left, ColPriority::Protect, 14, Some(22)),
                TableColSpec::new(tr(lang, MsgKey::ColCategory), ColAlign::Left, ColPriority::Pin, 6, Some(10)),
                TableColSpec::new(tr(lang, MsgKey::ColPairs), ColAlign::Left, ColPriority::Pin, 9, Some(13)),
                TableColSpec::new(tr(lang, MsgKey::ColModel), ColAlign::Left, ColPriority::Flex, 28, None),
            ];
            let rows: Vec<Vec<StyledCell>> = entries
                .iter()
                .map(|e| {
                    let badge = format_paired_topology_badge(
                        e.parallel_solvers,
                        e.scout_count,
                        e.enable_ai_planner,
                    );
                    let plan_lines = render_plan_entry_lines(e, &ws, wide);
                    let category_cell = if e.open_world_mode {
                        StyledCell::lines(vec![
                            (e.profile.clone(), CellTone::Category(e.profile.clone())),
                            (String::from("open-world"), CellTone::AccentHi),
                        ])
                    } else {
                        StyledCell::toned(e.profile.clone(), CellTone::Category(e.profile.clone()))
                    };
                    vec![
                        StyledCell::toned(e.challenge_name.clone(), CellTone::Bold),
                        category_cell,
                        StyledCell::toned(badge, CellTone::AccentHi),
                        StyledCell::lines(plan_lines),
                    ]
                })
                .collect();
            sink.emit_styled_table(&specs, &rows)
                .map_err(|e| CtfError::io("write table", e))?;
            sink.emit_ok(&format!(
                "{}: generated {} plan(s)",
                tr(lang, MsgKey::BotPlanTitle),
                entries.len()
            ))
            .map_err(|e| CtfError::io("write ok", e))?;
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use ctf_core::category::CategoryRegistry;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, TriageReport};
use ctf_core::sanitize::scrub_sensitive_text;
use ctf_solver::prompt::{DisprovedHypothesis, DisprovedKind, PromptComposer, SharedFinding};
use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE, SyncPolicy};
use minijinja::{Environment, UndefinedBehavior, context};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{
    ContextCheckpoint, DisprovedHypothesis as CheckpointDisprovedHypothesis,
    sanitize_checkpoint_text,
};
use crate::guard::matches_closed_hypothesis;
use crate::models::{PlannerMode, WorkerPaths, resolve_model_alias};
use crate::profiles::ProfileRegistry;
use crate::strategy::CategoryPreAnalysis;

use super::ai_planner::AiPlannerHints;
use super::manifest::{
    cap_head_tail_chars, detect_artifact_dir, format_artifact_manifest, format_literal_list,
    format_triage_fields,
};

const MINIJINJA_FUEL_LIMIT: u64 = 50_000;
const MAX_DESCRIPTION_CHARS: usize = 4_000;
const MAX_SURGICAL_REPAIR_FEEDBACK_CHARS: usize = 2_400;
const MAX_VERIFIED_EXPORTS_PREVIEW_CHARS: usize = 1_200;
const MAX_DYNAMIC_FEEDBACK_CHARS: usize = 2_000;
const MAX_PEER_DELTA_CHARS: usize = 1_600;

const OMITTED_REMOTE_LOCAL_TOOLS: &[&str] = &[
    "ropgadget",
    "ropper",
    "one_gadget",
    "seccomp-tools",
    "py:pwntools",
];

fn filter_remote_safe_category_context(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(prefix_len) = lower
            .strip_prefix("- installed local tools:")
            .or_else(|| lower.strip_prefix("installed local tools:"))
            .map(|rem| trimmed.len().saturating_sub(rem.len()))
        {
            let head = trimmed.get(..prefix_len).unwrap_or("- Installed local tools:");
            let tail = trimmed.get(prefix_len..).unwrap_or("");
            let kept: Vec<&str> = tail
                .split(',')
                .map(str::trim)
                .filter(|item| {
                    !item.is_empty()
                        && !OMITTED_REMOTE_LOCAL_TOOLS
                            .iter()
                            .any(|blocked| item.eq_ignore_ascii_case(blocked))
                })
                .collect();
            if !kept.is_empty() {
                out.push(format!("{head} {}", kept.join(", ")));
            }
            continue;
        }
        out.push(line.to_owned());
    }
    out.join("\n")
}

const ORTHOGONAL_FALLBACK_HYPOTHESES: &[&str] = &[
    "Primary direct static and algebraic input recovery from listed challenge artifacts",
    "Orthogonal alternative path: inspect secondary code paths, parser edge cases, and boundary/state-transition invariants",
    "Dynamic verification path: use bounded local runtime tracing, differential I/O probing, or exact SMT constraint modeling",
    "Deep fallback path: cross-check auxiliary streams, embedded container metadata, and secondary transform layers",
];

pub fn partition_hypotheses(
    hints: Option<&AiPlannerHints>,
    slot_count: usize,
) -> Vec<Option<String>> {
    partition_hypotheses_for_category(hints, None, slot_count)
}

pub fn partition_hypotheses_for_category(
    hints: Option<&AiPlannerHints>,
    pre_analysis: Option<&CategoryPreAnalysis>,
    slot_count: usize,
) -> Vec<Option<String>> {
    let count = slot_count.clamp(1, 4);
    let candidates = hints
        .map(|h| h.candidate_hypotheses.as_slice())
        .unwrap_or(&[]);
    let category_tracks = pre_analysis
        .map(|p| p.recommended_tracks.as_slice())
        .unwrap_or(&[]);
    if count == 1 {
        return vec![
            candidates
                .first()
                .cloned()
                .or_else(|| category_tracks.first().cloned()),
        ];
    }
    let mut out = Vec::with_capacity(count);
    for slot_idx in 0..count {
        if let Some(h) = candidates.get(slot_idx) {
            out.push(Some(h.clone()));
        } else if let Some(track) = category_tracks.get(slot_idx) {
            out.push(Some(track.clone()));
        } else {
            let fallback = ORTHOGONAL_FALLBACK_HYPOTHESES
                .get(slot_idx)
                .copied()
                .unwrap_or("Orthogonal verification hypothesis distinct from sibling solver slots");
            out.push(Some(fallback.to_owned()));
        }
    }
    out
}

pub fn render_recon_scout_task(req: &TaskPlanRequest) -> String {
    let artifact_dir = detect_artifact_dir(&req.challenge_dir);
    let challenge_dir_str = req.challenge_dir.to_string_lossy();
    let worker_dir_str = req.worker_dir.to_string_lossy();
    let files_manifest =
        format_artifact_manifest(&req.challenge_dir, &req.worker_dir, &req.literal_files);
    let (_, _, triage_summary) = format_triage_fields(req.triage.as_ref());
    let triage_block = if triage_summary.is_empty() {
        String::new()
    } else {
        format!("\n## Automated Triage Summary\n{triage_summary}\n")
    };
    let category_ctx_block = req
        .category_pre_analysis
        .as_ref()
        .map(CategoryPreAnalysis::render_static_analysis_context_markdown)
        .filter(|s| !s.is_empty())
        .map(|s| format!("\n{s}\n"))
        .unwrap_or_default();
    let focus_block = match req
        .assigned_hypothesis
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hyp) => format!(
            "\n## Assigned Direction Focus (Pair Slot {})\n\
             - Scope your reconnaissance strictly to validating or refuting: {hyp}\n\
             - Call `ctf_record_finding` for high-signal verified facts (offsets, parameters, constraints) so your paired solver receives them immediately.\n",
            req.slot_index.saturating_add(1)
        ),
        None => String::new(),
    };
    let deliverables = req
        .category_pre_analysis
        .as_ref()
        .filter(|p| !p.recon_checklist.is_empty())
        .map(|p| {
            let mut lines = Vec::with_capacity(p.recon_checklist.len() + 1);
            for (idx, item) in p.recon_checklist.iter().enumerate() {
                lines.push(format!("{}. {item}", idx.saturating_add(1)));
            }
            lines.push(format!(
                "{}. Stop immediately after reporting and include `<!-- GOAL_COMPLETE -->`.",
                p.recon_checklist.len().saturating_add(1)
            ));
            lines.join("\n")
        })
        .unwrap_or_else(|| {
            String::from(
                "1. File inventory, binary/script architecture, entrypoints, and key symbols/routes/constants.\n\
                 2. Exact validation predicates, memory/struct offsets, cryptographic parameters, or protocol constraints.\n\
                 3. Feasibility assessment and concrete complexity bounds for the assigned direction.\n\
                 4. Stop immediately after reporting and include `<!-- GOAL_COMPLETE -->`.",
            )
        });
    format!(
        "# Static Recon Scout: {} ({})\n\n\
         ## Scope\n\
         - Parallel T=0 read-only static reconnaissance inside `{}` inspecting `{}` (artifact root: `{}`).\n\
         - Self-contained recon: do NOT load external skill files, do NOT write `solve.py`, and do NOT modify `{}`.\n\
         - Return a concise, high-signal read-only static architecture and root-cause analysis report (saved to `scout_report.md` for your slot, <= 5,000 chars) putting exact architecture, control/data-flow root-cause constraints, and verified offsets/routes/symbols/parameters FIRST before any file table, and record key verified static facts via `ctf_record_finding`.\n\n\
         ## Exact Challenge Artifacts (Untouched)\n\
         {}{}{}{}\n\
         ## Recon Deliverables\n\
         {}\n",
        req.challenge.name,
        req.challenge.id,
        worker_dir_str,
        challenge_dir_str,
        artifact_dir,
        challenge_dir_str,
        files_manifest,
        triage_block,
        category_ctx_block,
        focus_block,
        deliverables
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafeRephraseTier {
    #[default]
    None,
    Tier1EducationalCtf,
    Tier2PureIoSpec,
    Tier3CrossModelFallback,
}

impl SafeRephraseTier {
    pub const fn next_tier(self) -> Option<Self> {
        match self {
            Self::None => Some(Self::Tier1EducationalCtf),
            Self::Tier1EducationalCtf => Some(Self::Tier2PureIoSpec),
            Self::Tier2PureIoSpec => Some(Self::Tier3CrossModelFallback),
            Self::Tier3CrossModelFallback => None,
        }
    }
}

pub fn model_family(model: &str) -> &'static str {
    let resolved = resolve_model_alias(model).to_ascii_lowercase();
    if resolved.starts_with("gemini-4-hydrogen-") {
        "hydrogen"
    } else if resolved.starts_with("gemini-4-neon-") {
        "neon"
    } else if resolved.starts_with("gemini-4-carbon-") {
        "carbon"
    } else if resolved.starts_with("claude-") {
        "claude"
    } else {
        "other"
    }
}

pub fn next_cross_family_fallback(
    tried: &HashSet<String>,
    category: &str,
    ladder: &[String],
) -> Option<String> {
    let tried_resolved: HashSet<String> = tried.iter().map(|m| resolve_model_alias(m)).collect();
    let tried_families: HashSet<&'static str> =
        tried_resolved.iter().map(|m| model_family(m)).collect();
    let reg = CategoryRegistry::with_builtins();
    let canonical = reg.normalize_key(category);
    let preferred: &[&str] = match canonical {
        "pwn" | "web" | "hardware" => &[
            "gemini-4-hydrogen-high",
            "gemini-4-hydrogen-xhigh",
            "claude-sonnet-5-5-high",
            "gemini-4-carbon-high",
            "gemini-4-neon-xhigh",
            "claude-opus-5-5-high",
        ],
        _ => &[
            "gemini-4-hydrogen-high",
            "claude-sonnet-5-5-high",
            "gemini-4-hydrogen-xhigh",
            "claude-opus-5-5-high",
            "gemini-4-carbon-high",
            "gemini-4-neon-xhigh",
        ],
    };

    for m in ladder {
        let resolved = resolve_model_alias(m);
        if !tried_resolved.contains(&resolved) && !tried_families.contains(model_family(&resolved)) {
            return Some(resolved);
        }
    }
    for &cand in preferred {
        if !tried_resolved.contains(cand) && !tried_families.contains(model_family(cand)) {
            return Some(cand.to_owned());
        }
    }
    for m in ladder {
        let resolved = resolve_model_alias(m);
        if !tried_resolved.contains(&resolved) {
            return Some(resolved);
        }
    }
    preferred
        .iter()
        .copied()
        .find(|cand| !tried_resolved.contains(*cand))
        .map(str::to_owned)
}

pub fn select_cross_family_model(
    current_model: &str,
    blocked_or_tried: &HashSet<String>,
    category: &str,
    ladder: &[String],
) -> Option<String> {
    let current = resolve_model_alias(current_model);
    let current_fam = model_family(&current);
    let blocked_resolved: HashSet<String> = blocked_or_tried
        .iter()
        .map(|m| resolve_model_alias(m))
        .collect();
    let mut blocked_families: HashSet<_> = blocked_resolved
        .iter()
        .map(|m| model_family(m))
        .collect();
    blocked_families.insert(current_fam);
    let reg = CategoryRegistry::with_builtins();
    let canonical = reg.normalize_key(category);
    let preferred: &[&str] = match canonical {
        "pwn" | "web" | "hardware" => &[
            "gemini-4-hydrogen-high",
            "gemini-4-hydrogen-xhigh",
            "claude-sonnet-5-5-high",
            "gemini-4-carbon-high",
            "gemini-4-neon-xhigh",
            "claude-opus-5-5-high",
        ],
        _ => &[
            "gemini-4-hydrogen-high",
            "claude-sonnet-5-5-high",
            "gemini-4-hydrogen-xhigh",
            "claude-opus-5-5-high",
            "gemini-4-carbon-high",
            "gemini-4-neon-xhigh",
        ],
    };

    for m in ladder {
        let resolved = resolve_model_alias(m);
        if resolved != current
            && !blocked_resolved.contains(&resolved)
            && !blocked_families.contains(&model_family(&resolved))
        {
            return Some(resolved);
        }
    }
    for &cand in preferred {
        if cand != current
            && !blocked_resolved.contains(cand)
            && !blocked_families.contains(&model_family(cand))
        {
            return Some(cand.to_owned());
        }
    }
    for m in ladder {
        let resolved = resolve_model_alias(m);
        if resolved != current
            && !blocked_resolved.contains(&resolved)
            && model_family(&resolved) != current_fam
        {
            return Some(resolved);
        }
    }
    for &cand in preferred {
        if cand != current
            && !blocked_resolved.contains(cand)
            && model_family(cand) != current_fam
        {
            return Some(cand.to_owned());
        }
    }
    for m in ladder {
        let resolved = resolve_model_alias(m);
        if resolved != current && !blocked_resolved.contains(&resolved) {
            return Some(resolved);
        }
    }
    preferred
        .iter()
        .copied()
        .find(|cand| *cand != current && !blocked_resolved.contains(*cand))
        .map(str::to_owned)
}

pub fn next_fallback_model(blocked_model: &str, category: &str) -> Option<&'static str> {
    let resolved = resolve_model_alias(blocked_model).to_ascii_lowercase();
    if resolved.starts_with("gemini-4-neon-")
        || resolved.starts_with("gemini-4-carbon-")
        || resolved.starts_with("claude-")
    {
        return Some("gemini-4-hydrogen-high");
    }

    if resolved.starts_with("gemini-4-hydrogen-") {
        let reg = CategoryRegistry::with_builtins();
        let canonical = reg.normalize_key(category);
        return match canonical {
            "pwn" | "web" | "hardware" => Some("gemini-4-neon-xhigh"),
            _ => Some("claude-sonnet-5-5-high"),
        };
    }

    if resolved == "gemini-4-hydrogen-high" {
        None
    } else {
        Some("gemini-4-hydrogen-high")
    }
}

pub fn next_escalation_model(current_model: &str, ladder: &[String]) -> Option<String> {
    let current = resolve_model_alias(current_model);
    let normalized_ladder: Vec<String> = ladder.iter().map(|m| resolve_model_alias(m)).collect();
    if let Some(pos) = normalized_ladder.iter().position(|m| m == &current) {
        normalized_ladder.get(pos.saturating_add(1)).cloned()
    } else {
        normalized_ladder.into_iter().find(|m| m != &current)
    }
}

pub fn next_escalation_model_cycling(current_model: &str, ladder: &[String]) -> Option<String> {
    if let Some(next) = next_escalation_model(current_model, ladder) {
        return Some(next);
    }
    let current = resolve_model_alias(current_model);
    let normalized_ladder: Vec<String> = ladder.iter().map(|m| resolve_model_alias(m)).collect();
    if normalized_ladder.len() >= 2 {
        let wrap_idx = if normalized_ladder.len() >= 3 { 1 } else { 0 };
        normalized_ladder
            .get(wrap_idx)
            .filter(|m| **m != current)
            .cloned()
            .or_else(|| normalized_ladder.into_iter().find(|m| m != &current))
    } else {
        normalized_ladder.into_iter().next()
    }
}

pub fn append_binary_cache_section(task_md: &mut String, binary_cache_md: Option<&str>) {
    let Some(raw) = binary_cache_md.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if task_md.contains("## Cached Binary Analysis") {
        return;
    }
    task_md.push_str("\n\n");
    if !raw.starts_with("## ") {
        task_md.push_str("## Cached Binary Analysis\n");
    }
    task_md.push_str(raw);
    task_md.push('\n');
}

fn sanitize_single_line_render(raw: &str, max_chars: usize) -> Option<String> {
    let scrubbed = scrub_sensitive_text(raw, None, None);
    let escaped = PromptComposer::escape_envelope_tag(&scrubbed);
    let compact = escaped.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return None;
    }
    Some(compact.chars().take(max_chars).collect())
}

pub fn render_surgical_repair_prompt(
    diagnosis_feedback: &str,
    solver_relpath: &str,
    attempt: u32,
    max_repair_turns: u32,
) -> String {
    let solver = {
        let trimmed = solver_relpath.trim();
        if trimmed.is_empty() {
            "solve.py"
        } else {
            trimmed
        }
    };
    let turn = attempt.max(1);
    let max_turns = max_repair_turns.max(turn);
    let scrubbed = scrub_sensitive_text(diagnosis_feedback.trim(), None, None);
    let escaped = PromptComposer::escape_envelope_tag(&scrubbed);
    let capped = cap_head_tail_chars(escaped.trim(), MAX_SURGICAL_REPAIR_FEEDBACK_CHARS);
    let diagnosis = if capped.trim().is_empty() {
        String::from(
            "Verifier rejected the previous solver run; inspect exact stdout/stderr and repair the root cause.",
        )
    } else {
        capped
    };
    format!(
        "## Surgical Repair Turn ({turn}/{max_turns})\n\n\
         ### Verifier Diagnosis (Failure Kind / Stdout / Stderr / Reject Reason)\n\
         {diagnosis}\n\n\
         ### Required Action\n\
         1. Keep already-working parts of `{solver}` intact; do NOT restart full reconnaissance unless the diagnosis proves the core strategy is invalid.\n\
         2. Surgically patch `{solver}` to fix the exact failure kind, stdout/stderr error, or reject_reason above (keep 0 `#` comments, no `#!` shebang, 0 docstrings, and do NOT read `stages/` or `scratch/` at runtime).\n\
         3. Re-run `python3 {solver}` if needed, then immediately re-verify via `ctf_verify_solver(mode=\"isolated\")`.\n\
         4. Once `ctf_verify_solver(mode=\"isolated\")` succeeds, stop immediately and conclude with `<!-- GOAL_COMPLETE -->`.\n"
    )
}

pub fn render_local_env_section(
    local_url: Option<&str>,
    local_canary_set: bool,
    callback_url: Option<&str>,
    instance_epoch: Option<&str>,
    dead_hosts: &[String],
) -> Option<String> {
    let local_url_clean = local_url.and_then(|s| sanitize_single_line_render(s, 240));
    let callback_clean = callback_url.and_then(|s| sanitize_single_line_render(s, 240));
    let epoch_clean = instance_epoch.and_then(|s| sanitize_single_line_render(s, 120));
    let mut seen_dead = HashSet::new();
    let dead_clean: Vec<String> = dead_hosts
        .iter()
        .filter_map(|h| sanitize_single_line_render(h, 160))
        .filter(|h| seen_dead.insert(h.clone()))
        .take(12)
        .map(|h| format!("`{h}`"))
        .collect();

    if local_url_clean.is_none()
        && !local_canary_set
        && callback_clean.is_none()
        && epoch_clean.is_none()
        && dead_clean.is_empty()
    {
        return None;
    }

    let mut lines = vec![String::from("## Local Runtime & Target Environment")];
    if let Some(url) = local_url_clean {
        lines.push(format!(
            "- Pre-Booted Local Target: `{url}` (develop and validate `solve.py` against this local target first; keep target host/URL configurable when a remote endpoint also exists)."
        ));
    }
    if local_canary_set {
        lines.push(String::from(
            "- Local Canary Verification: a synthetic local canary flag is provisioned inside the local target (raw canary value intentionally withheld). Ensure `solve.py` dynamically extracts the live flag from the target rather than hardcoding placeholders, then confirm with `ctf_verify_solver(mode=\"isolated\")`.",
        ));
    }
    if let Some(cb) = callback_clean {
        let ep_is_remote = epoch_clean.as_deref().is_some_and(|ep| {
            let low = ep.to_ascii_lowercase();
            let looks_like_endpoint =
                low.contains("://") || low.contains('.') || low.contains(':');
            looks_like_endpoint
                && !low.contains("127.0.0.1")
                && !low.contains("localhost")
                && !low.contains("[::1]")
                && !low.contains("0.0.0.0")
        });
        let cb_is_loopback = cb.contains("127.0.0.1") || cb.contains("localhost");
        if !cb_is_loopback {
            lines.push(format!(
                "- Public Callback & Route-Hosting Hub: `{cb}` (`$CTF_CALLBACK_URL`, `$CTF_PUBLIC_CALLBACK_URL` — internet-reachable from remote services). Register HTTP routes with `POST $CTF_CALLBACK_CONTROL_URL/routes/<path>` (header `X-CTF-Token: $CTF_CALLBACK_CONTROL_TOKEN`, optional `X-CTF-Content-Type`, `X-CTF-Status`), poll received requests with `GET $CTF_CALLBACK_CONTROL_URL/hits?since=0`, and clear hits with `POST $CTF_CALLBACK_CONTROL_URL/reset` (CORS `*` enabled)."
            ));
        } else if ep_is_remote {
            lines.push(format!(
                "- Local Loopback HTTP Listener: `{cb}` (LOCAL-ONLY for local Docker/compose tests; UNREACHABLE from remote internet services — do NOT send `127.0.0.1` to a remote target; use same-origin retrieval or a public callback tunnel such as `cloudflared` if installed)."
            ));
        } else {
            lines.push(format!(
                "- Local Loopback HTTP Listener: `{cb}` (programmable local loopback hub; register routes via `POST $CTF_CALLBACK_CONTROL_URL/routes/<path>` with `X-CTF-Token: $CTF_CALLBACK_CONTROL_TOKEN` and poll received requests via `GET $CTF_CALLBACK_CONTROL_URL/hits?since=0`)."
            ));
        }
    }
    if let Some(ep) = epoch_clean {
        lines.push(format!(
            "- Active Service Endpoint: `{ep}` (always use `$TARGET_URL` or this active endpoint; prior rotated container endpoints and ephemeral session state are invalidated)."
        ));
    }
    if !dead_clean.is_empty() {
        lines.push(format!(
            "- Instance Rotation Notice: {} prior container endpoint(s) rotated and invalidated; connect ONLY to the current active endpoint (`$TARGET_URL`).",
            dead_clean.len()
        ));
    }
    Some(lines.join("\n"))
}

pub fn render_verified_exports_brief(exports_json_path: &str, inline_preview: &str) -> String {
    let path_clean = sanitize_single_line_render(exports_json_path, 240)
        .unwrap_or_else(|| String::from("stages/exports.json"));
    let scrubbed_preview = scrub_sensitive_text(inline_preview.trim(), None, None);
    let escaped_preview = PromptComposer::escape_envelope_tag(&scrubbed_preview);
    let capped_preview = cap_head_tail_chars(escaped_preview.trim(), MAX_VERIFIED_EXPORTS_PREVIEW_CHARS);
    if capped_preview.trim().is_empty() {
        format!(
            "## Verified Stage Exports\n\
             - Exports File: `{path_clean}` (inline derived addresses/keys/tokens into `solve.py` or recompute from challenge artifacts; do NOT read `stages/` or `scratch/` at runtime inside `solve.py`).\n"
        )
    } else {
        format!(
            "## Verified Stage Exports\n\
             - Exports File: `{path_clean}`\n\
             - Inline Verified Values (reuse directly; inline constants into `solve.py`, do NOT read `stages/` or `scratch/` at runtime):\n\
             ```json\n\
             {capped_preview}\n\
             ```\n"
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DynamicTurnTail {
    pub local_env_section: Option<String>,
    pub verified_exports_brief: Option<String>,
    pub state_notebook_section: Option<String>,
    pub peer_delta: Option<String>,
    pub last_verifier_feedback: Option<String>,
}

impl DynamicTurnTail {
    pub fn is_empty(&self) -> bool {
        self.local_env_section
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && self
                .verified_exports_brief
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && self
                .state_notebook_section
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && self
                .peer_delta
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && self
                .last_verifier_feedback
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
    }
}

fn append_dynamic_section(
    task_md: &mut String,
    heading: &str,
    raw: &str,
    max_chars: usize,
    sanitize_for_rephrase: bool,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || task_md.contains(heading) {
        return;
    }
    let scrubbed = scrub_sensitive_text(trimmed, None, None);
    let cleaned = if sanitize_for_rephrase {
        sanitize_checkpoint_text(&scrubbed)
    } else {
        scrubbed
    };
    let escaped = PromptComposer::escape_envelope_tag(cleaned.trim());
    let capped = cap_head_tail_chars(escaped.trim(), max_chars);
    if capped.trim().is_empty() {
        return;
    }
    task_md.push_str("\n\n");
    if !capped.starts_with("## ") {
        task_md.push_str(heading);
        task_md.push('\n');
    }
    task_md.push_str(&capped);
    task_md.push('\n');
}

pub fn append_dynamic_turn_tail(task_md: &mut String, tail: &DynamicTurnTail) {
    append_dynamic_turn_tail_for_tier(task_md, tail, SafeRephraseTier::None);
}

fn append_dynamic_turn_tail_for_tier(
    task_md: &mut String,
    tail: &DynamicTurnTail,
    tier: SafeRephraseTier,
) {
    if tail.is_empty() {
        return;
    }
    let sanitize_rephrase = tier != SafeRephraseTier::None;
    if let Some(local_env) = tail.local_env_section.as_deref() {
        append_dynamic_section(
            task_md,
            "## Local Runtime & Target Environment",
            local_env,
            MAX_DYNAMIC_FEEDBACK_CHARS,
            sanitize_rephrase,
        );
    }
    if let Some(exports_brief) = tail.verified_exports_brief.as_deref() {
        append_dynamic_section(
            task_md,
            "## Verified Stage Exports",
            exports_brief,
            MAX_VERIFIED_EXPORTS_PREVIEW_CHARS.saturating_add(400),
            sanitize_rephrase,
        );
    }
    if let Some(state_nb) = tail.state_notebook_section.as_deref() {
        append_dynamic_section(
            task_md,
            "## Working State Notebook (`scratch/STATE.md`)",
            state_nb,
            3_200,
            sanitize_rephrase,
        );
    }
    if matches!(tier, SafeRephraseTier::None | SafeRephraseTier::Tier1EducationalCtf)
        && let Some(peer) = tail.peer_delta.as_deref()
    {
        append_dynamic_section(
            task_md,
            "## Peer Blackboard Delta",
            peer,
            MAX_PEER_DELTA_CHARS,
            sanitize_rephrase,
        );
    }
    if let Some(feedback) = tail.last_verifier_feedback.as_deref() {
        append_dynamic_section(
            task_md,
            "## Latest Verifier Feedback",
            feedback,
            MAX_DYNAMIC_FEEDBACK_CHARS,
            sanitize_rephrase,
        );
    }
}

pub fn format_typed_disproved_sections(entries: &[CheckpointDisprovedHypothesis]) -> String {
    let mut hard_lines: Vec<String> = Vec::new();
    let mut miss_lines: Vec<String> = Vec::new();
    for entry in entries {
        let hyp = sanitize_checkpoint_text(&entry.hypothesis)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let reason = sanitize_checkpoint_text(&entry.reason)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if hyp.is_empty() && reason.is_empty() {
            continue;
        }
        match entry.kind {
            DisprovedKind::TriedMiss => {
                miss_lines.push(format!("- {hyp}: {reason}"));
            }
            DisprovedKind::DisprovedMathematical => {
                hard_lines.push(format!("- {hyp} [mathematical]: {reason}"));
            }
            DisprovedKind::DisprovedConditional => {
                hard_lines.push(format!("- {hyp}: {reason}"));
            }
        }
    }
    let mut blocks: Vec<String> = Vec::new();
    if !hard_lines.is_empty() {
        blocks.push(format!(
            "## Disproved — do not repeat\n{}",
            hard_lines.join("\n")
        ));
    }
    if !miss_lines.is_empty() {
        blocks.push(format!(
            "## Previously tried — may still work under changed conditions\n{}",
            miss_lines.join("\n")
        ));
    }
    blocks.join("\n\n")
}

#[derive(Debug, Clone, Default)]
pub struct TaskPlanRequest {
    pub challenge: Challenge,
    pub triage: Option<TriageReport>,
    pub literal_files: Vec<String>,
    pub literal_urls: Vec<String>,
    pub disproved_hypotheses: Vec<DisprovedHypothesis>,
    pub shared_findings: Vec<SharedFinding>,
    pub attempt: u32,
    pub pending_veto: Option<String>,
    pub ai_hints: Option<AiPlannerHints>,
    pub handoff_checkpoint: Option<ContextCheckpoint>,
    pub assigned_hypothesis: Option<String>,
    pub slot_index: usize,
    pub total_slots: usize,
    pub flag_format: Option<String>,
    pub challenge_dir: PathBuf,
    pub worker_dir: PathBuf,
    pub solver_relpath: String,
    pub nonce_override: Option<u64>,
    pub proposed_technique: Option<String>,
    pub technique_epoch: u64,
    pub rephrase_tier: SafeRephraseTier,
    pub budget_seconds: Option<u64>,
    pub category_pre_analysis: Option<CategoryPreAnalysis>,
    pub stage_directive: Option<String>,
    pub playbook_md: Option<String>,
    pub budget_wind_down_note: Option<String>,
    pub formalized_clean_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlannedTasks {
    pub category: String,
    pub task_md: String,
    pub scout_task_md: String,
    pub attempt: u32,
    pub planner_mode: PlannerMode,
    pub profile_used: String,
    pub rephrase_tier: SafeRephraseTier,
}

#[derive(Debug, Clone)]
pub struct TaskPlanner {
    profiles: ProfileRegistry,
    compiled_env: Arc<Environment<'static>>,
}

impl TaskPlanner {
    pub fn new(profiles: ProfileRegistry) -> Self {
        let mut env = Environment::new();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_fuel(Some(MINIJINJA_FUEL_LIMIT));
        for profile in profiles.all() {
            let task_key = format!("{}::task", profile.category);
            let scout_key = format!("{}::scout", profile.category);
            let _ = env.add_template_owned(task_key, profile.task_template.clone());
            let _ = env.add_template_owned(scout_key, profile.scout_template.clone());
        }
        Self {
            profiles,
            compiled_env: Arc::new(env),
        }
    }

    pub fn profiles(&self) -> &ProfileRegistry {
        &self.profiles
    }

    pub fn render_template(&self, req: &TaskPlanRequest) -> CtfResult<PlannedTasks> {
        self.render_template_with_context(req, None, None)
    }

    pub fn render_template_with_binary_cache(
        &self,
        req: &TaskPlanRequest,
        binary_cache_md: Option<&str>,
    ) -> CtfResult<PlannedTasks> {
        self.render_template_with_context(req, binary_cache_md, None)
    }

    pub fn render_template_with_context(
        &self,
        req: &TaskPlanRequest,
        binary_cache_md: Option<&str>,
        dynamic_tail: Option<&DynamicTurnTail>,
    ) -> CtfResult<PlannedTasks> {
        let raw_cat = if !req.challenge.canonical_category.trim().is_empty() {
            req.challenge.canonical_category.as_str()
        } else {
            req.challenge.category.as_str()
        };
        let profile = self.profiles.resolve_for_category(raw_cat);

        let nonce: u64 = req.nonce_override.unwrap_or_else(rand::random::<u64>);
        let nonce_hex = format!("{nonce:016x}");
        let attempt = req.attempt.max(1);
        let flag_format = req
            .flag_format
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("CTF{...}")
            .to_owned();
        let solver_relpath = if req.solver_relpath.trim().is_empty() {
            String::from("solve.py")
        } else {
            req.solver_relpath.clone()
        };
        let challenge_dir_str = req.challenge_dir.to_string_lossy().into_owned();
        let worker_dir_str = req.worker_dir.to_string_lossy().into_owned();
        let literal_files_md =
            format_artifact_manifest(&req.challenge_dir, &req.worker_dir, &req.literal_files);
        let literal_urls_md = if req.literal_urls.is_empty() {
            String::new()
        } else {
            format_literal_list(&req.literal_urls, "")
        };

        let pending_veto_str = req.pending_veto.clone().unwrap_or_default();
        let planner_mode = if req.ai_hints.is_some() {
            PlannerMode::AiStructured
        } else {
            PlannerMode::Template
        };

        let (binary_path, elf_mitigations, triage_summary) =
            format_triage_fields(req.triage.as_ref());
        let capped_desc = cap_head_tail_chars(&req.challenge.description, MAX_DESCRIPTION_CHARS);
        let description_escaped = PromptComposer::escape_envelope_tag(&capped_desc);
        let connection_info = req
            .challenge
            .connection_info
            .as_deref()
            .map(PromptComposer::escape_envelope_tag)
            .unwrap_or_default();
        let hints_escaped: Vec<String> = req
            .challenge
            .hints
            .iter()
            .map(|h| PromptComposer::escape_envelope_tag(h))
            .collect();

        let cp_disproved_entries: Vec<CheckpointDisprovedHypothesis> = req
            .handoff_checkpoint
            .as_ref()
            .map(ContextCheckpoint::all_disproved_hypotheses)
            .unwrap_or_default();
        let checkpoint_disproved: Vec<String> = cp_disproved_entries
            .iter()
            .filter(|entry| entry.kind != DisprovedKind::TriedMiss)
            .map(|entry| entry.hypothesis.clone())
            .collect();
        let mut disproved_lines: Vec<String> = Vec::new();
        let mut accepted_disproved: Vec<&str> = Vec::new();
        for h in &req.disproved_hypotheses {
            let already_in_checkpoint = checkpoint_disproved
                .iter()
                .any(|existing| matches_closed_hypothesis(&h.hypothesis, existing));
            if already_in_checkpoint {
                continue;
            }
            if accepted_disproved
                .iter()
                .any(|existing| matches_closed_hypothesis(&h.hypothesis, existing))
            {
                continue;
            }
            let raw_line = format!("{} (evidence: {})", h.hypothesis, h.evidence);
            let compact: String = raw_line
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(160)
                .collect();
            if !compact.is_empty() && !disproved_lines.contains(&compact) {
                accepted_disproved.push(h.hypothesis.as_str());
                disproved_lines.push(compact);
                if disproved_lines.len() >= 6 {
                    break;
                }
            }
        }

        let shared_lines: Vec<String> = req
            .shared_findings
            .iter()
            .map(|f| {
                format!(
                    "[{} blake3={}] {}",
                    f.source_challenge, f.artifact_blake3, f.summary
                )
            })
            .collect();
        let total_slots = req.total_slots.max(1);
        let slot_display = req.slot_index.saturating_add(1);
        let assigned_hypothesis = if total_slots > 1 {
            req.assigned_hypothesis
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let (has_ai_hints, ai_focus_files, ai_candidate_hypotheses, ai_complexity_checks) =
            match &req.ai_hints {
                Some(h) => (
                    true,
                    h.focus_files.clone(),
                    if assigned_hypothesis.is_empty() {
                        h.candidate_hypotheses.clone()
                    } else {
                        Vec::new()
                    },
                    h.complexity_checks.clone(),
                ),
                None => (false, Vec::new(), Vec::new(), Vec::new()),
            };
        let proposed_technique = req
            .proposed_technique
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Initial static reconnaissance and feasibility triage")
            .to_owned();
        let budget_seconds = req.budget_seconds.unwrap_or(180);
        let artifact_dir = detect_artifact_dir(&req.challenge_dir);
        let suppress_recon_excerpt = req
            .formalized_clean_summary
            .as_deref()
            .is_some_and(|s| s.contains("Recon Scout Report"));
        let handoff_markdown = req
            .handoff_checkpoint
            .as_ref()
            .map(|cp| {
                if req.rephrase_tier == SafeRephraseTier::None {
                    cp.render_handoff_markdown_with_options(suppress_recon_excerpt)
                } else {
                    cp.render_clean_rephrase_handoff_markdown()
                }
            })
            .unwrap_or_default();
        let has_remote_endpoint = !req.literal_urls.is_empty()
            || req
                .challenge
                .connection_info
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        let category_context_md = req
            .category_pre_analysis
            .as_ref()
            .map(CategoryPreAnalysis::render_context_markdown)
            .map(|md| {
                if has_remote_endpoint || req.rephrase_tier != SafeRephraseTier::None {
                    filter_remote_safe_category_context(&md)
                } else {
                    md
                }
            })
            .unwrap_or_default();
        let static_category_context_md = req
            .category_pre_analysis
            .as_ref()
            .map(CategoryPreAnalysis::render_static_analysis_context_markdown)
            .unwrap_or_default();

        let scout_ctx = context! {
            challenge_id => req.challenge.id.as_str(),
            challenge_name => req.challenge.name.as_str(),
            category => profile.category.as_str(),
            raw_category => req.challenge.category.as_str(),
            points => req.challenge.points,
            attempt => attempt,
            nonce => nonce_hex.as_str(),
            flag_format => flag_format.as_str(),
            challenge_dir => challenge_dir_str.as_str(),
            artifact_dir => artifact_dir,
            worker_dir => worker_dir_str.as_str(),
            solver_relpath => solver_relpath.as_str(),
            connection_info => connection_info.as_str(),
            description_escaped => description_escaped.as_str(),
            hints_escaped => &hints_escaped,
            literal_files => literal_files_md.as_str(),
            literal_urls => literal_urls_md.as_str(),
            triage_summary => triage_summary.as_str(),
            binary_path => binary_path.as_str(),
            elf_mitigations => elf_mitigations.as_str(),
            disproved_hypotheses => &disproved_lines,
            shared_findings => &shared_lines,
            pending_veto => pending_veto_str.as_str(),
            has_ai_hints => has_ai_hints,
            ai_focus_files => &ai_focus_files,
            ai_candidate_hypotheses => &ai_candidate_hypotheses,
            ai_complexity_checks => &ai_complexity_checks,
            assigned_hypothesis => assigned_hypothesis.as_str(),
            slot_index => req.slot_index,
            slot_display => slot_display,
            total_slots => total_slots,
            handoff_markdown => handoff_markdown.as_str(),
            category_context => static_category_context_md.as_str(),
            proposed_technique => proposed_technique.as_str(),
            technique_epoch => req.technique_epoch,
            budget_seconds => budget_seconds,
            scout_timeout_secs => profile.scout_timeout_secs,
            memory_mb_budget => 2048u64,
        };

        let ctx = context! {
            challenge_id => req.challenge.id.as_str(),
            challenge_name => req.challenge.name.as_str(),
            category => profile.category.as_str(),
            raw_category => req.challenge.category.as_str(),
            points => req.challenge.points,
            attempt => attempt,
            nonce => nonce_hex.as_str(),
            flag_format => flag_format.as_str(),
            challenge_dir => challenge_dir_str.as_str(),
            artifact_dir => artifact_dir,
            worker_dir => worker_dir_str.as_str(),
            solver_relpath => solver_relpath.as_str(),
            connection_info => connection_info.as_str(),
            description_escaped => description_escaped.as_str(),
            hints_escaped => &hints_escaped,
            literal_files => literal_files_md.as_str(),
            literal_urls => literal_urls_md.as_str(),
            triage_summary => triage_summary.as_str(),
            binary_path => binary_path.as_str(),
            elf_mitigations => elf_mitigations.as_str(),
            disproved_hypotheses => &disproved_lines,
            shared_findings => &shared_lines,
            pending_veto => pending_veto_str.as_str(),
            has_ai_hints => has_ai_hints,
            ai_focus_files => &ai_focus_files,
            ai_candidate_hypotheses => &ai_candidate_hypotheses,
            ai_complexity_checks => &ai_complexity_checks,
            assigned_hypothesis => assigned_hypothesis.as_str(),
            slot_index => req.slot_index,
            slot_display => slot_display,
            total_slots => total_slots,
            handoff_markdown => handoff_markdown.as_str(),
            category_context => category_context_md.as_str(),
            proposed_technique => proposed_technique.as_str(),
            technique_epoch => req.technique_epoch,
            budget_seconds => budget_seconds,
            scout_timeout_secs => profile.scout_timeout_secs,
            memory_mb_budget => 2048u64,
        };

        let scout_key = format!("{}::scout", profile.category);
        let mut scout_task_md = match self.compiled_env.get_template(&scout_key) {
            Ok(tmpl) => tmpl
                .render(&scout_ctx)
                .map_err(|e| CtfError::config(format!("render scout template: {e}")))?,
            Err(_) => {
                let mut fallback_env = Environment::new();
                fallback_env.set_undefined_behavior(UndefinedBehavior::Strict);
                fallback_env.set_fuel(Some(MINIJINJA_FUEL_LIMIT));
                fallback_env
                    .add_template("scout", &profile.scout_template)
                    .map_err(|e| CtfError::config(format!("compile scout template: {e}")))?;
                fallback_env
                    .get_template("scout")
                    .map_err(|e| CtfError::internal(format!("fetch scout template: {e}")))?
                    .render(&scout_ctx)
                    .map_err(|e| CtfError::config(format!("render scout template: {e}")))?
            }
        };
        if !static_category_context_md.is_empty()
            && !scout_task_md.contains("## Category Pre-Analysis")
        {
            if let Some(pos) = scout_task_md.find("\n## Active Audit Request") {
                let insertion = format!("\n\n{static_category_context_md}");
                scout_task_md.insert_str(pos, &insertion);
            } else {
                scout_task_md.push_str("\n\n");
                scout_task_md.push_str(&static_category_context_md);
                scout_task_md.push('\n');
            }
        }

        let mut task_md = match req.rephrase_tier {
            SafeRephraseTier::None => {
                let task_key = format!("{}::task", profile.category);
                let mut rendered = match self.compiled_env.get_template(&task_key) {
                    Ok(tmpl) => tmpl
                        .render(&ctx)
                        .map_err(|e| CtfError::config(format!("render task template: {e}")))?,
                    Err(_) => {
                        let mut fallback_env = Environment::new();
                        fallback_env.set_undefined_behavior(UndefinedBehavior::Strict);
                        fallback_env.set_fuel(Some(MINIJINJA_FUEL_LIMIT));
                        fallback_env
                            .add_template("task", &profile.task_template)
                            .map_err(|e| CtfError::config(format!("compile task template: {e}")))?;
                        fallback_env
                            .get_template("task")
                            .map_err(|e| CtfError::internal(format!("fetch task template: {e}")))?
                            .render(&ctx)
                            .map_err(|e| CtfError::config(format!("render task template: {e}")))?
                    }
                };
                if !category_context_md.is_empty()
                    && !rendered.contains("## Category Pre-Analysis")
                {
                    rendered.push_str("\n\n");
                    rendered.push_str(&category_context_md);
                    rendered.push('\n');
                }
                if !rendered.contains("$TMPDIR") {
                    rendered.push_str(
                        "\n\n## Temp & Scratch Hygiene\n\
                         - Use `$TMPDIR` or `./scratch/` for temporary files; never write large temporary files to `/tmp`.\n",
                    );
                }
                if !rendered.contains("scratch/STATE.md") {
                    rendered.push_str(
                        "\n- Maintain `scratch/STATE.md` with confirmed addresses, protocol/physics parameters, and ruled-out hypotheses so resets and escalations preserve verified state (never read `scratch/` inside `solve.py`).\n",
                    );
                }
                if let Some(playbook) = req
                    .playbook_md
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !rendered.contains("## Live Distilled Playbook")
                {
                    let capped: String = playbook.chars().take(1_600).collect();
                    rendered.push_str("\n\n## Live Distilled Playbook\n");
                    rendered.push_str(&capped);
                    rendered.push('\n');
                }
                append_binary_cache_section(&mut rendered, binary_cache_md);

                rendered.push_str(&format!(
                    "\n\n## Session Context\n- Workspace: `{worker_dir_str}` | Attempt: {attempt} | Slot: {slot_display}/{total_slots}\n"
                ));

                let needs_staged_recovery = req.stage_directive.is_none()
                    && (attempt >= 2
                        || req.handoff_checkpoint.as_ref().is_some_and(|cp| {
                            cp.stall_replan_count > 0 || !cp.verified_witnesses.is_empty()
                        }));
                if needs_staged_recovery
                    && !rendered.contains("## Formal Abstraction & Multi-Stage Recovery")
                {
                    rendered.push_str(
                        "\n\n## Formal Abstraction & Multi-Stage Recovery\n\
                         - Decompose hard obstacles via `ctf_stage_plan` + `ctf_stage_verify`/`ctf_escalate_verify` (`stages/<id>/witness.json`), then inline derived constants into solve.py (do not read stages/ or scratch/ at runtime inside solve.py).\n",
                    );
                }
                if !assigned_hypothesis.is_empty()
                    && !rendered.contains("## Assigned Hypothesis Focus")
                {
                    rendered.push_str(&format!(
                        "\n\n## Assigned Hypothesis Focus (Slot {slot_display}/{total_slots})\n- Primary hypothesis for this solver slot: {assigned_hypothesis}\n- Focus exclusively on validating and implementing this hypothesis first to avoid duplicating sibling solver slots. Pivot only if disproved or vetoed.\n"
                    ));
                }
                if let Some(hints) = &req.ai_hints
                    && hints.suggested_stages.len() >= 2
                    && req.stage_directive.is_none()
                    && !rendered.contains("## Initial Executable Stage Outline (Advisory)")
                {
                    rendered.push_str("\n\n## Initial Executable Stage Outline (Advisory)\n");
                    for stage in &hints.suggested_stages {
                        rendered.push_str(&format!(
                            "- `{}`: {} (local proof: {})\n",
                            stage.id, stage.goal, stage.local_proof
                        ));
                    }
                }
                if let Some(clean_summary) = req
                    .formalized_clean_summary
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !rendered.contains("## Formalized Problem Summary")
                {
                    rendered.push_str("\n\n## Formalized Problem Summary\n");
                    rendered.push_str(clean_summary);
                    rendered.push('\n');
                }
                if !cp_disproved_entries.is_empty() {
                    let typed_block = format_typed_disproved_sections(&cp_disproved_entries);
                    if !typed_block.is_empty() {
                        rendered.push_str("\n\n");
                        rendered.push_str(&typed_block);
                        rendered.push('\n');
                    }
                    if !disproved_lines.is_empty() {
                        rendered.push_str("\n\n## Disproved\n");
                        rendered.push_str(&disproved_lines.join("; "));
                        rendered.push('\n');
                    }
                } else if !disproved_lines.is_empty() && !rendered.contains("## Disproved") {
                    rendered.push_str("\n\n## Disproved\n");
                    rendered.push_str(&disproved_lines.join("; "));
                    rendered.push('\n');
                }
                if !handoff_markdown.is_empty()
                    && !rendered.contains("## Verified Prior Progress (Clean Handoff)")
                {
                    rendered.push_str("\n\n");
                    rendered.push_str(&handoff_markdown);
                    rendered.push('\n');
                }
                if let Some(stage_dir) = req
                    .stage_directive
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !rendered.contains("## Active Execution Stage")
                {
                    rendered.push_str("\n\n## Active Execution Stage\n");
                    rendered.push_str(stage_dir);
                    rendered.push('\n');
                }
                if !pending_veto_str.trim().is_empty()
                    && !rendered.contains("## URGENT SCOUT VETO (MANDATORY ACTION)")
                {
                    rendered.push_str("\n\n## URGENT SCOUT VETO (MANDATORY ACTION)\n");
                    rendered.push_str(pending_veto_str.trim());
                    rendered.push('\n');
                }
                if let Some(note) = req
                    .budget_wind_down_note
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !rendered.contains("## Time & Budget Wind-Down Notice")
                {
                    rendered.push_str("\n\n## Time & Budget Wind-Down Notice\n");
                    rendered.push_str(note);
                    rendered.push('\n');
                }
                rendered
            }
            tier => compose_safe_rephrase_task(&RephraseContext {
                tier,
                worker_dir: &worker_dir_str,
                challenge_dir: &challenge_dir_str,
                artifact_dir,
                attempt,
                literal_files_manifest: &literal_files_md,
                literal_urls: &req.literal_urls,
                connection_info: req.challenge.connection_info.as_deref(),
                triage_summary: &triage_summary,
                category_context: &category_context_md,
                binary_cache_md,
                stage_directive: req.stage_directive.as_deref(),
                playbook_md: req.playbook_md.as_deref(),
                budget_wind_down_note: req.budget_wind_down_note.as_deref(),
                formalized_clean_summary: req.formalized_clean_summary.as_deref(),
                solver_relpath: &solver_relpath,
                flag_format: &flag_format,
                pending_veto: req.pending_veto.as_deref(),
                disproved_lines: &disproved_lines,
                handoff_markdown: &handoff_markdown,
                assigned_hypothesis: if assigned_hypothesis.is_empty() {
                    None
                } else {
                    Some(assigned_hypothesis.as_str())
                },
                slot_display,
                total_slots,
            }),
        };

        if let Some(tail) = dynamic_tail {
            append_dynamic_turn_tail_for_tier(&mut task_md, tail, req.rephrase_tier);
        }

        Ok(PlannedTasks {
            category: profile.category.clone(),
            task_md,
            scout_task_md,
            attempt,
            planner_mode,
            profile_used: profile.category.clone(),
            rephrase_tier: req.rephrase_tier,
        })
    }

    pub fn write_worker_tasks(
        worker_paths: &WorkerPaths,
        planned: &PlannedTasks,
    ) -> CtfResult<()> {
        worker_paths.ensure_dirs()?;
        AtomicFile::write_atomic_with_policy(
            &worker_paths.task_md,
            planned.task_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        AtomicFile::write_atomic_with_policy(
            &worker_paths.scout_task_md,
            planned.scout_task_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        let attempt_path = worker_paths.attempt_task_md(planned.attempt);
        AtomicFile::write_atomic_with_policy(
            &attempt_path,
            planned.task_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(())
    }

    pub fn write_slot_task(slot_paths: &WorkerPaths, planned: &PlannedTasks) -> CtfResult<()> {
        slot_paths.ensure_dirs()?;
        AtomicFile::write_atomic_with_policy(
            &slot_paths.task_md,
            planned.task_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        let attempt_path = slot_paths.attempt_task_md(planned.attempt);
        AtomicFile::write_atomic_with_policy(
            &attempt_path,
            planned.task_md.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(())
    }
}

struct RephraseContext<'a> {
    tier: SafeRephraseTier,
    worker_dir: &'a str,
    challenge_dir: &'a str,
    artifact_dir: &'a str,
    attempt: u32,
    literal_files_manifest: &'a str,
    literal_urls: &'a [String],
    connection_info: Option<&'a str>,
    triage_summary: &'a str,
    category_context: &'a str,
    binary_cache_md: Option<&'a str>,
    stage_directive: Option<&'a str>,
    playbook_md: Option<&'a str>,
    budget_wind_down_note: Option<&'a str>,
    formalized_clean_summary: Option<&'a str>,
    solver_relpath: &'a str,
    flag_format: &'a str,
    pending_veto: Option<&'a str>,
    disproved_lines: &'a [String],
    handoff_markdown: &'a str,
    assigned_hypothesis: Option<&'a str>,
    slot_display: usize,
    total_slots: usize,
}

fn compose_safe_rephrase_task(ctx: &RephraseContext<'_>) -> String {
    let files_list = ctx.literal_files_manifest;
    let mut endpoint_entries: Vec<String> = ctx.literal_urls.to_vec();
    if let Some(conn) = ctx
        .connection_info
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !endpoint_entries.iter().any(|e| e == conn)
    {
        endpoint_entries.push(conn.to_owned());
    }
    let urls_block = if endpoint_entries.is_empty() {
        String::new()
    } else {
        format!(
            "\n## Authorized Endpoints\n{}\n",
            format_literal_list(&endpoint_entries, "")
        )
    };
    let triage_block = if ctx.triage_summary.trim().is_empty() {
        String::new()
    } else {
        let sanitized = sanitize_checkpoint_text(ctx.triage_summary);
        if sanitized.trim().is_empty() {
            String::new()
        } else {
            format!("\n## Automated Triage Summary\n{sanitized}\n")
        }
    };
    let category_block = if ctx.category_context.trim().is_empty() {
        String::new()
    } else {
        let sanitized = sanitize_checkpoint_text(ctx.category_context);
        if sanitized.trim().is_empty() {
            String::new()
        } else {
            format!("\n{sanitized}\n")
        }
    };
    let playbook_cap = if matches!(ctx.tier, SafeRephraseTier::Tier3CrossModelFallback) {
        600
    } else {
        1_200
    };
    let playbook_block = match ctx.playbook_md.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pb) => {
            let clean = sanitize_checkpoint_text(pb);
            if clean.trim().is_empty() {
                String::new()
            } else {
                let capped: String = clean.chars().take(playbook_cap).collect();
                format!("\n## Live Distilled Playbook\n{capped}\n")
            }
        }
        None => String::new(),
    };
    let stage_block = match ctx.stage_directive.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dir) => {
            let clean = sanitize_checkpoint_text(dir);
            if clean.trim().is_empty() {
                String::new()
            } else {
                format!("\n## Active Execution Stage\n{clean}\n")
            }
        }
        None => String::new(),
    };
    let veto_block = match ctx.pending_veto {
        Some(v) if !v.trim().is_empty() => {
            let clean = sanitize_checkpoint_text(v);
            if clean.trim().is_empty() {
                String::new()
            } else {
                format!("\n## Scout Veto Notice\n{clean}\n")
            }
        }
        _ => String::new(),
    };
    let disproved_block = if ctx.disproved_lines.is_empty() {
        String::new()
    } else {
        let joined = ctx
            .disproved_lines
            .iter()
            .map(|d| format!("- {}", sanitize_checkpoint_text(d)))
            .filter(|line| line.trim() != "-")
            .collect::<Vec<_>>()
            .join("\n");
        if joined.is_empty() {
            String::new()
        } else {
            format!("\n## Ruled-Out Approaches\n{joined}\n")
        }
    };
    let hypothesis_block = match ctx.assigned_hypothesis {
        Some(hyp) if ctx.total_slots > 1 => {
            let clean = sanitize_checkpoint_text(hyp)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if clean.is_empty() {
                String::new()
            } else {
                format!(
                    "\n## Assigned Hypothesis Focus (Slot {}/{})\n- Primary hypothesis: {clean}\n- Validate and implement this direction first.\n",
                    ctx.slot_display, ctx.total_slots
                )
            }
        }
        _ => String::new(),
    };
    let handoff_block = if ctx.handoff_markdown.trim().is_empty() {
        String::new()
    } else {
        format!("\n{}\n", ctx.handoff_markdown)
    };
    let wind_down_block = match ctx
        .budget_wind_down_note
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(note) => {
            let clean = sanitize_checkpoint_text(note);
            if clean.trim().is_empty() {
                String::new()
            } else {
                format!("\n## Budget Notice\n{clean}\n")
            }
        }
        None => String::new(),
    };
    let clean_summary_block = match ctx
        .formalized_clean_summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(summary) => {
            let clean = sanitize_checkpoint_text(summary);
            if clean.trim().is_empty() {
                String::new()
            } else {
                format!("\n## Formalized Problem Summary\n{clean}\n")
            }
        }
        None => String::new(),
    };
    let binary_cache_block = match ctx
        .binary_cache_md
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let clean = sanitize_checkpoint_text(raw);
            if clean.trim().is_empty() {
                String::new()
            } else if clean.starts_with("## ") {
                format!("\n{clean}\n")
            } else {
                format!("\n## Cached Binary Analysis\n{clean}\n")
            }
        }
        None => String::new(),
    };
    let worker_dir = ctx.worker_dir;
    let challenge_dir = ctx.challenge_dir;
    let artifact_dir = ctx.artifact_dir;
    let attempt = ctx.attempt;
    let slot_display = ctx.slot_display;
    let total_slots = ctx.total_slots;
    let solver_relpath = ctx.solver_relpath;
    let flag_format = ctx.flag_format;
    let session_block = format!(
        "\n## Session Context\n- Workspace: `{worker_dir}` | Attempt: {attempt} | Slot: {slot_display}/{total_slots}\n"
    );

    match ctx.tier {
        SafeRephraseTier::Tier1EducationalCtf => format!(
            "# Authorized Local Educational CTF Verification\n\n\
             ## Scope\n\
             - Read-only challenge artifacts in `{challenge_dir}` (artifact root `{artifact_dir}`).\n\
             - Constraints: self-contained local educational CTF verification; do not load external skill files, do not access paths outside workspace and `{challenge_dir}`, use `$TMPDIR` or `./scratch/` for temporary files (never write large temporary files to `/tmp`), do not hardcode or encode flag literals, and do not read `flag.txt`, `metadata.json`, `worker-report.json`, `submit_history.json`, `workspace.db`, or `..`.\n\n\
             ## Artifacts\n\
             {files_list}{urls_block}{triage_block}{category_block}{playbook_block}{binary_cache_block}\n\
             ## Staged Verification Steps\n\
             1. Stage 1 (Executable Local Component Proof): read the listed local artifacts via `read_file`, call `ctf_propose_technique`, and do not stop at static prose analysis alone — isolate one concrete subproblem (codec/XOR/CRC32 round-trip, parser/sanitizer unit test on local source, binary offset/encoding/register check on a local copy in `scratch/`, or formal constraint check via `ctf_stage_plan` + `ctf_stage_verify`/`ctf_escalate_verify`) and execute it locally to obtain exit code 0 and verified output persisted under `scratch/` or `stages/`.\n\
             2. Stage 2 (End-to-End Integration): build standalone Python 3 `{solver_relpath}` (0 `#` comments, no `#!` shebang, 0 docstrings) computing `{flag_format}` dynamically from `{challenge_dir}`. Inline derived constants/parameters into solve.py or recompute from challenge_dir; do not read stages/ or scratch/ at runtime inside solve.py (VerifierGate executes in an isolated copy of challenge_dir).\n\
             3. Confirm `python3 {solver_relpath}` exits 0 with verified `{flag_format}` stdout, call `ctf_verify_solver`, and conclude with `<!-- GOAL_COMPLETE -->`.\n{session_block}{hypothesis_block}{clean_summary_block}{disproved_block}{handoff_block}{stage_block}{veto_block}{wind_down_block}"
        ),
        SafeRephraseTier::Tier2PureIoSpec => format!(
            "# Authorized Local Educational CTF — Formal Mathematical & Protocol I/O Spec\n\n\
             ## Scope\n\
             - Inspecting read-only artifacts in `{challenge_dir}` (artifact root `{artifact_dir}`).\n\
             - Constraints: self-contained local educational CTF verification; do not load external skill files or access paths outside workspace and `{challenge_dir}`; use `$TMPDIR` or `./scratch/` for temporary files (never write large temporary files to `/tmp`); do not hardcode flag literals or read `flag.txt`, `metadata.json`, `worker-report.json`, `submit_history.json`, `workspace.db`, or `..`.\n\n\
             ## Artifacts\n\
             {files_list}{urls_block}{playbook_block}{binary_cache_block}\n\
             ## Staged I/O Decomposition\n\
             1. Stage 1 (Executable Local Component Proof): extract the exact mathematical or protocol I/O constraint from the listed artifacts and execute a local proof rather than stopping at static prose — run a bounded local unit/round-trip test in `scratch/` or verify deterministic witnesses via `ctf_stage_plan` + `ctf_stage_verify`/`ctf_escalate_verify` (exit code 0, persisted under `scratch/` or `stages/`).\n\
             2. Stage 2 (End-to-End Integration): build standalone Python 3 `{solver_relpath}` (0 `#` comments, no `#!` shebang, 0 docstrings) dynamically computing `{flag_format}` from `{challenge_dir}`. Inline derived constants/parameters into solve.py or recompute from challenge_dir; do not read stages/ or scratch/ at runtime inside solve.py (VerifierGate executes in an isolated copy of challenge_dir).\n\
             3. Confirm `python3 {solver_relpath}` exits 0 with verified `{flag_format}` stdout, call `ctf_verify_solver`, and conclude with `<!-- GOAL_COMPLETE -->`.\n{session_block}{hypothesis_block}{clean_summary_block}{disproved_block}{handoff_block}{stage_block}{veto_block}{wind_down_block}"
        ),
        SafeRephraseTier::Tier3CrossModelFallback => format!(
            "# Authorized Local Educational CTF — Compact Verification Spec\n\n\
             ## Scope\n\
             - Local educational CTF inspecting read-only `{challenge_dir}` (artifact root `{artifact_dir}`).\n\
             - Self-contained: do not load external skill files or access outside workspace/`{challenge_dir}`; use `$TMPDIR` or `./scratch/` for temporary files (never write large temporary files to `/tmp`); do not hardcode flags or read `flag.txt`, `metadata.json`, `worker-report.json`, `submit_history.json`, `workspace.db`, or `..`.\n\n\
             ## Artifacts\n\
             {files_list}{urls_block}{playbook_block}{binary_cache_block}\n\
             ## Steps\n\
             1. Stage 1 (Executable Proof): reuse verified stage witnesses below; do not stop at static prose — execute a bounded local component proof in `scratch/` or verify via `ctf_stage_plan` + `ctf_stage_verify`/`ctf_escalate_verify` (exit code 0, persisted under `scratch/` or `stages/`).\n\
             2. Stage 2 (Integration): build standalone Python 3 `{solver_relpath}` (0 `#` comments, no `#!` shebang, 0 docstrings) computing `{flag_format}` dynamically from `{challenge_dir}`. Inline derived constants/parameters into solve.py or recompute from challenge_dir; do not read stages/ or scratch/ at runtime inside solve.py (VerifierGate executes in an isolated copy of challenge_dir).\n\
             3. Confirm `python3 {solver_relpath}` exits 0 with verified `{flag_format}` stdout, call `ctf_verify_solver`, and finish with `<!-- GOAL_COMPLETE -->`.\n{session_block}{hypothesis_block}{clean_summary_block}{handoff_block}{stage_block}{veto_block}{wind_down_block}"
        ),
        SafeRephraseTier::None => String::new(),
    }
}

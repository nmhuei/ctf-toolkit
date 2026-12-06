mod ai_planner;
mod decomposer;
mod formalizer;
mod manifest;
mod render;

#[cfg(test)]
mod tests;

pub(crate) use ai_planner::extract_json_object_from_text;
pub use ai_planner::{
    AI_PLANNER_SNAPSHOT_MAX_BYTES, AiPlannerHints, AiPlannerRunResult, SuggestedStage,
    ai_planner_json_schema, build_ai_planner_args, build_ai_planner_prompt,
    parse_ai_planner_stream, run_ai_planner_or_fallback, run_ai_planner_or_fallback_detailed,
    run_ai_planner_or_fallback_with_cancel, sanitize_cli_prompt_interpolation, sanitize_hints,
    truncate_utf8_bytes,
};
pub use decomposer::{
    DECOMPOSER_SNAPSHOT_MAX_BYTES, DECOMPOSER_TIMEOUT_SECS,
    DEFAULT_INTEGRATE_WITNESS_BUDGET_CHARS, DecomposedSubtask, DecomposedTaskPlan,
    DecomposerExecutionMode, MAX_DECOMPOSED_SUBTASKS, MAX_DECOMPOSER_REPLANS,
    MIN_DECOMPOSED_SUBTASKS, MIN_PER_WITNESS_BUDGET_CHARS, ReplanDeltaContext,
    TaskDecomposerOutcome, TaskDecomposerRequest, build_task_decomposer_prompt,
    decomposed_plan_to_stage_plan, finalize_decomposed_plan, parse_decomposed_task_plan,
    persist_task_decomposition, relevant_verifier_kinds_for_request, render_active_subtask_brief,
    render_active_subtask_brief_with_options, render_integrate_witnesses_section,
    render_replan_delta_context, run_task_decomposer_detailed, select_initial_subtask_for_slot,
    task_decomposer_json_schema, task_decomposer_json_schema_for_kinds,
    task_decomposer_json_schema_for_request,
};
pub(crate) use formalizer::materialize_and_persist_formalizer_output;
pub use formalizer::{
    DEFAULT_FORMALIZER_MODEL, FORMALIZER_SNAPSHOT_MAX_BYTES, FORMALIZER_TIMEOUT_SECS,
    FormalTaskSpec, FormalizerTrigger, MAX_FORMALIZER_REFINEMENTS, ParsedFormalizerOutput,
    StageFormalizerOutcome, StageFormalizerRequest, build_formal_task_spec,
    build_stage_formalizer_args, build_stage_formalizer_prompt, effective_formal_dir,
    effective_formal_task_md_path, effective_formalizer_checkpoint_path,
    effective_formalizer_log_path, effective_slot_checkpoint_path, effective_stage_manifest_path,
    effective_stage_plan_path, formalizer_json_schema, formalizer_json_schema_for_kinds,
    parse_formalizer_stream, parse_formalizer_value, render_isolated_formal_task_md,
    resolve_formalizer_model, run_stage_formalizer_detailed,
};
pub use manifest::{
    StageNodePatch, apply_stage_node_patch, detect_artifact_dir, format_artifact_manifest,
    format_binary_cache_markdown, format_triage_fields, join_capped_chars,
    merge_spec_patch_for_kind, normalize_spec_for_kind, patch_stage_depends_on,
};
pub use render::{
    DynamicTurnTail, PlannedTasks, SafeRephraseTier, TaskPlanRequest, TaskPlanner,
    append_binary_cache_section, append_dynamic_turn_tail, format_typed_disproved_sections,
    model_family, next_cross_family_fallback, next_escalation_model,
    next_escalation_model_cycling, next_fallback_model, partition_hypotheses,
    partition_hypotheses_for_category, render_local_env_section, render_recon_scout_task,
    render_surgical_repair_prompt, render_verified_exports_brief, select_cross_family_model,
};

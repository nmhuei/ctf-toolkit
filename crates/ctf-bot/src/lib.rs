pub mod acp;
pub mod binary_cache_harvest;
pub mod bus;
pub mod checkpoint;
pub mod diagnose;
pub mod guard;
pub mod launcher;
pub mod models;
pub mod opencode;
pub mod orchestrator;
pub mod pipeline;
pub mod planner;
pub mod problem;
pub mod profiles;
pub mod stages;
pub mod strategy;
pub mod stream;

pub use acp::{
    ACP_CLIENT_NAME, ACP_CLIENT_VERSION, ACP_DEFAULT_CANCEL_GRACE_MS,
    ACP_DEFAULT_CLOSE_TIMEOUT_MS, ACP_DEFAULT_INITIALIZE_TIMEOUT_SECS,
    ACP_DEFAULT_RPC_TIMEOUT_SECS, ACP_ERR_METHOD_NOT_FOUND, ACP_ERR_SESSION_NOT_FOUND,
    ACP_MAX_CONSECUTIVE_BOOT_FAILURES, ACP_MAX_REGISTERED_MCP_SERVERS, ACP_PROTOCOL_VERSION,
    ACP_SERVER_MEMORY_HIGH_BYTES, ACP_SERVER_MEMORY_MAX_BYTES, ACP_SERVER_TASKS_MAX,
    AcpCapabilities, AcpClient, AcpEnvVar, AcpMcpAttachment, AcpMcpSecretGuard, AcpMcpServerSpec,
    AcpPoolConfig, AcpPoolError, AcpPromptUsage, AcpServerPool, AcpSession, AcpSessionSpec,
    AcpSessionUpdate, AcpToolPolicy, AcpTranslatedUpdate, AcpTurnTranslator, build_acp_server_args,
    canonicalize_acp_tool_name, prepare_acp_mcp_server, select_permission_response,
};
pub use bus::{
    BUS_COMPACT_KEEP_EVENTS, BUS_MAX_BYTES, BUS_MAX_EVENTS, BUS_MAX_LINE_BYTES, BotMessageBus,
    BusCursor, BusEnvelope, BusFileLock, BusMessageKind, DEFAULT_PEER_DELTA_MAX_CHARS, PendingVeto,
    SpeculativeWinAction, StagePhase, SurfaceClaimEntry, TechniqueFsm, TechniqueState, VetoOutcome,
    VetoResponseOutcome, VetoTickAction, append_bus_lines_locked, bus_lock_path,
    read_bounded_utf8_lossy_line, read_bus_lines_from_cursor, read_bus_lines_from_offset,
    read_bus_lines_locked,
};
pub use checkpoint::{
    ContextCheckpoint, LOSAN_SIGNALS, MAX_DISPROVED_TECHNIQUES, MAX_FACT_CHARS,
    MAX_HANDOFF_MARKDOWN_CHARS, MAX_INSPECTED_FILES, MAX_PROGRESS_SIGNALS, MAX_TOOL_SUMMARY_CHARS,
    MAX_VERIFIED_FACTS, is_internal_plumbing_path, is_low_signal_fact_line,
    is_meaningful_fact_line, sanitize_checkpoint_text,
};
pub use diagnose::{
    ChallengeDiagnosis, RootCauseClass, SlotDiagnosisSummary, StageWaterfall,
    diagnose_worker_dir, diagnose_workspace_workers,
};
pub use guard::{
    ClosedHypothesisDecision, DEFAULT_MAX_ECHO_BYTES, DEFAULT_SPILL_MAX_BYTES, DualLedgerTracker,
    LoopGuardConfig, LoopVerdict, MINIFIED_LINE_THRESHOLD, MINIFIED_PREVIEW_CHARS, OutputKind,
    ProgressVerdict, SpillResult, StuckLoopGuard, ToolCallObservation, TurnProgressExtras,
    TurnProgressInput, canonicalize_tool_args, check_closed_hypothesis_proposal,
    has_budget_for_new_attempt, hash_tool_call, matches_closed_hypothesis,
    normalize_direction_tokens, normalize_error_signature, reduce_or_spill_output,
    skeletonize_command_or_args,
};
pub use launcher::{
    AGY_ENV_ALLOWLIST, AGY_WORKER_MEMORY_MAX_BYTES, AGY_WORKER_TASKS_MAX, AgyLaunchSpec,
    AgyProcessHandle, BOT_MCP_SERVER_NAME, EAGER_BOT_MCP_TOOLS, EAGER_SCOUT_MCP_TOOLS,
    EAGER_SOLVER_CRYPTO_MCP_TOOLS, EAGER_SOLVER_MCP_TOOLS, MAX_STREAM_LINE_BYTES,
    MAX_STREAM_LOG_BYTES, McpConfigContext, McpConfigGuard, STREAM_CHANNEL_CAPACITY,
    StreamCollectContext, StreamLine, StreamWatchdogConfig, WorkerRole, build_agy_command_args,
    build_worker_mcp_config_for_role, build_worker_mcp_config_json, build_worker_settings_json,
    encode_stdin_user_turn, read_bounded_line, resolve_launch_prompt,
    write_opencode_mcp_config_guarded, write_worker_agents_md, write_worker_mcp_config,
    write_worker_mcp_config_guarded, write_worker_settings,
};
pub use models::{
    BOT_DIR_NAME, BotBudgets, BotConfig, BotWorkspaceLayout, DEFAULT_ESCALATION_LADDER,
    DEFAULT_PLANNER_MODEL, DEFAULT_SCOUT_MODEL, DEFAULT_SOLVER_MODEL, LaunchMode, ModelFamily,
    ModelSpec, PlannerMode, QuotaPool, SCOUT_PROMPT, SOLVER_PROMPT, ScoutPaths, SlotPaths,
    TopologyOverride, WorkerPaths, available_models, effective_min_timeout_secs, find_model_spec,
    quota_pool_for_model, resolve_model_alias, sanitize_path_segment, sanitize_worker_key,
};
pub use opencode::{
    DEFAULT_OPENCODE_AGENT, DEFAULT_OPENCODE_BINARY, DEFAULT_OPENCODE_MODEL_LADDER, OpenCodeEvent,
    OpenCodeTurnConfig, OpenCodeTurnOutput, detect_agy_binary, detect_opencode_binary,
    effective_opencode_ladder, parse_opencode_ndjson_line, rank_opencode_ladder,
    resolve_opencode_binary, run_opencode_turn_with_rotation,
};
pub use pipeline::{
    Stage0Finding, Stage0Report, inject_stage0_into_pre_analysis, persist_stage0_artifacts,
    run_stage0_pipeline,
};
pub use orchestrator::{
    AgyBotOrchestrator, AgyBotRunner, BotRunnerBackend, BotStateSnapshot, BoxFuture,
    CategoryTelemetrySummary, ChallengeBotOutcome, ChallengeBotState, ChallengeTelemetry,
    ChallengeWorkItem, PairStatusSnapshot, RunLease, ScoutTurnRequest, ScoutTurnResult,
    SlotTelemetry, SolverTurnRequest, SolverTurnResult, StageProgressSnapshot,
    WorkerStatusSnapshot, compute_ram_pair_ceiling, default_verifier_gate,
    detect_available_memory_bytes, extract_allowed_wrapper_prefixes, extract_target_env,
    parse_proc_meminfo_available_bytes, scrub_flags_from_log_line,
};
pub use planner::{
    AI_PLANNER_SNAPSHOT_MAX_BYTES, AiPlannerHints, AiPlannerRunResult,
    DECOMPOSER_SNAPSHOT_MAX_BYTES, DECOMPOSER_TIMEOUT_SECS, DecomposedSubtask,
    DecomposedTaskPlan, DecomposerExecutionMode, FORMALIZER_SNAPSHOT_MAX_BYTES,
    FORMALIZER_TIMEOUT_SECS, FormalizerTrigger, MAX_DECOMPOSED_SUBTASKS, MAX_DECOMPOSER_REPLANS,
    MAX_FORMALIZER_REFINEMENTS, MIN_DECOMPOSED_SUBTASKS, ParsedFormalizerOutput, PlannedTasks,
    SafeRephraseTier, StageFormalizerOutcome, StageFormalizerRequest, SuggestedStage,
    TaskDecomposerOutcome, TaskDecomposerRequest, TaskPlanRequest, TaskPlanner,
    ai_planner_json_schema, build_ai_planner_args, build_ai_planner_prompt,
    build_stage_formalizer_args, build_stage_formalizer_prompt, build_task_decomposer_prompt,
    decomposed_plan_to_stage_plan, detect_artifact_dir, finalize_decomposed_plan,
    format_artifact_manifest, format_triage_fields, formalizer_json_schema,
    next_escalation_model, next_fallback_model, parse_ai_planner_stream,
    parse_decomposed_task_plan, parse_formalizer_stream, parse_formalizer_value,
    partition_hypotheses, partition_hypotheses_for_category, persist_task_decomposition,
    render_active_subtask_brief, render_active_subtask_brief_with_options,
    render_recon_scout_task, run_ai_planner_or_fallback, run_ai_planner_or_fallback_detailed,
    run_ai_planner_or_fallback_with_cancel, run_stage_formalizer_detailed,
    run_task_decomposer_detailed, sanitize_hints, select_cross_family_model,
    select_initial_subtask_for_slot, task_decomposer_json_schema, truncate_utf8_bytes,
};
pub use profiles::{CategoryProfile, CategoryTopology, ProfileRegistry};
pub use stages::{
    CapturedEscalateCall, FormalWorkspace, MAX_STAGE_SPEC_RETRIES, MAX_STAGE_TRANSITIONS,
    ScannedStageArtifacts, ScannedStageCandidate, StageLedger, StageVerifyOutcome,
    VerifiedStageWitness, materialize_formal_workspace,
};
pub use strategy::{
    AiMlStrategy, BlockchainStrategy, CategoryPolicy, CategoryPreAnalysis, CategoryStrategy,
    CategoryStrategyRegistry, CategoryVerifierHints, CryptoStrategy, ForensicsStrategy,
    GeneralStrategy, HardwareStrategy, OsintStrategy, PreAnalysisInput, PwnStrategy,
    ReverseStrategy, ToolchainInventory, WebStrategy,
};
pub use stream::{
    AgyExpandedCommand, AgyInitEvent, AgyResultEvent, AgyResultStatus, AgyStderrError,
    AgyStepState, AgyStepType, AgyStepUpdateEvent, AgyStreamEvent, AgyToolError, AgyToolInfo,
    AgyTurnOutcome, AgyTurnTracker, AgyUsage, ByteRangeProvenance, DigestEntry, DigestEntryKind,
    FilterBlockKind, GOAL_COMPLETE_MARKER, HeadTailBuffer, MAX_ACCUMULATED_DELTA_BYTES,
    MAX_SINGLE_TOOL_OUTPUT_BYTES, MAX_STREAM_DIGEST_BYTES, MAX_TRACKED_TOOL_OUTPUT_BYTES,
    MAX_TRACKED_TOOL_OUTPUTS, StreamDigestBatch, StreamDigestCursor, StreamDigestOptions,
    ToolExitStatus, ToolInputEntry, ToolOutputEntry, ToolReceipt, append_digest_entries_bounded,
    compact_head_tail_utf8, digest_ndjson_bytes, digest_ndjson_file_incremental,
    extract_diagnostic_error_signature, extract_tool_observation, is_thinking_signature_error,
    parse_retry_after_secs, parse_stderr_line, parse_stdout_line, render_digest_markdown,
};

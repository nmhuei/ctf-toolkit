pub mod escalate;
pub mod mcp;
pub mod prompt;
pub mod sandbox;
pub mod scheduler;
pub mod verifier;

pub use escalate::{
    ASSERT_OP_SCHEMA_NAMES, BitOrder, BoundaryEdge, ByteEncoding, CoeffOrder, ComposePlan,
    ConventionInvariant, ESCALATE_SCHEMA_VERSION, Endian, EscalateTask, EscalateVerdict,
    EscalationMode, FailureClass, FrameSignature, FunctionContract, InputPort, LiftOp,
    MAX_FORMAL_FILE_BYTES, MAX_FORMAL_FILES, MAX_FORMAL_TOTAL_BYTES, MAX_PRIMALITY_CHECK_BITS,
    ModRep, OffsetFrame, OutputPort, PolicyMode, PolyRing, PortType, PreflightFinding,
    PreflightReport, PreflightSeverity, ReductionKind, ReductionRole, ReframeMode,
    RepresentationKind, SharedVarEdge, StageNode, StagePlan, StagePlanAnalysis, StageWitnessRecord,
    TaskManifest, TelemetryFeedback, VarDecl, VerifiedHandoff, VerifierKind,
    audit_python_recipe_ast, canonical_blake3_hex, canonical_json_string, canonical_json_value,
    check_boundary_compatibility, extract_solver_blake3, merge_spec_patch_for_kind,
    normalize_candidate_compat, port_types_compatible, preflight_formal_workspace,
    preflight_stage_plan, preflight_task_manifest, render_verified_exports_python,
    validate_compose_plan, validate_local_witness_spec, verify_math_task,
    verify_output_fulfillment,
};
pub use mcp::{
    BUS_COMPACT_KEEP_EVENTS, BUS_MAX_BYTES, BUS_MAX_EVENTS, BUS_MAX_LINE_BYTES,
    BinCacheGadgetParam, BinCacheGetParams, BinCachePutParams, BinCacheSymbolParam, BusCursor,
    BusFactRecord, BusFileLock, BusHints, ClosedDirectionRecord, ERR_FORBIDDEN_SCOPE,
    ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_PARSE_ERROR, ERR_UNAUTHORIZED, InMemoryMcpBackend, JsonRpcRequest, JsonRpcResponse,
    MAX_INLINE_PEER_DELTA_CHARS, MAX_INLINE_PEER_DELTA_ITEMS, MAX_MCP_STDIO_LINE_BYTES,
    MCP_PROTOCOL_2025_11_25, MCP_PROTOCOL_2026_07_28, McpBackend, McpErrorData,
    McpResourceDescriptor, McpRole, McpRpcError, McpServer, McpToolDescriptor, McpWorkerSubrole,
    ScopedMcpClaims, SurfaceClaimRecord, append_bus_lines_locked, append_bus_lines_under_lock,
    bus_lock_path, build_worker_mcp_env, list_mcp_resources, list_mcp_tools, list_mcp_tools_for,
    load_bus_state_locked, read_bounded_utf8_lossy_line, read_bus_lines_from_cursor,
    read_bus_lines_from_offset, read_bus_lines_locked, read_bus_lines_unlocked, sign_mcp_token,
    verify_mcp_token,
};
pub use prompt::{
    BreakerState, DisprovedHypothesis, DisprovedKind, EngineCircuitBreaker, ExitOutcome,
    PromptComposer, PromptInputs, PromptMode, QuotaCircuitBreaker, RefusalClassifier,
    SharedFinding,
};
#[cfg(target_os = "linux")]
pub use sandbox::{apply_abstract_socket_landlock, apply_workspace_landlock};
pub use sandbox::{
    AppSliceLimits, ContainerAttributionContext, ContainerEngine, ContainerSnapshot,
    DEFAULT_APP_SLICE, EnvPolicy, LandlockEnforcement, LivenessState, PermissionProfile,
    ProcessGroupDropGuard, SandboxCommandSpec, SliceConfigStatus, SolverContainerTracker,
    StallWatchdog, SystemdScopeCaps, TurnContainerSignals, VerifierBackend, VerifierCommandOptions,
    VerifierSandbox, WatchdogSample, WatchdogThresholds, WorkerBackend, WorkerSandbox,
    WorkerSandboxRole, apply_ssd_temp_env, apply_worker_ssd_temp_env, build_sanitized_env,
    build_sanitized_env_with_policy, build_slice_set_property_args, bwrap_is_non_setuid,
    bwrap_supports_tmpfs_size, compute_app_slice_limits, create_ssd_tempdir,
    detect_host_total_memory_bytes, extract_container_signals_from_commands,
    is_broad_or_sensitive_host_dir, is_ramfs_or_tmpfs, kill_process_tree_fallback,
    list_child_scope_dirs, normalize_scope_unit, normalize_slice_unit, parse_inspect_snapshots,
    read_cgroup_memory_headroom_bytes, reap_orphan_canaries_all_engines,
    reap_orphan_canaries_all_engines_sync, reap_workspace_containers_sync,
    resolve_app_slice_cgroup_v2_dir, resolve_pid_cgroup_v2_path, resolve_ssd_scratch_root,
    resolve_worker_ssd_tmp_dir, sample_proc_cpu_and_io, scope_unit_matches_owner_pid,
    select_containers_to_reap, sweep_cgroup_subprocesses_in_dir, try_cgroup_kill_dir,
    waitid_peek_exited, write_podman_containers_conf_override,
};
pub use scheduler::{
    CancelReason, CancelledRun, ChallengeKey, DispatchedJob, HeapItem, MlfqWave, PINNED_BONUS,
    PriorityScheduler, SchedulerSnapshot, SlotStatus, TriageScoreInputs, WAVE_PROMOTE_SECS,
    WAVE_STRIDE, classify_mlfq_wave, compute_triage_score, compute_wspt_score,
};
pub use verifier::{
    AstAuditVerdict, AstFinding, AstFindingKind, CanaryComposeSession, ComposeCliRunner,
    ComposeEngine, MAX_SOLVER_FILE_BYTES, VerificationReceipt, VerificationStageResult,
    VerificationStageStatus, VerificationVerdict, VerifierGate, VerifierGateConfig,
    audit_python_solver, audit_python_solver_with_options, compile_flag_search_regex,
    format_failure_diagnostics, is_generic_flag_regex, normalize_flag_search_pattern,
    parse_compose_services_and_primary_port, parse_primary_compose_service_and_port,
    validate_candidate_flag,
};

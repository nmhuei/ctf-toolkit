mod hypothesis;
mod loop_guard;
mod spill;

#[cfg(test)]
mod tests;

pub use hypothesis::{
    ClosedHypothesisDecision, DisprovedEntryRef, DualLedgerTracker, ProgressVerdict, SPRT_LLR_MAX,
    SPRT_LOWER_FLOOR, SPRT_UPPER_REPLAN, SPRT_WARN_THRESHOLD, TurnProgressExtras,
    TurnProgressInput, check_closed_hypothesis_proposal, is_generic_verifier_feedback,
    matches_closed_hypothesis, normalize_direction_tokens,
};
pub use loop_guard::{
    ConstantGateDetected, ConstantGateTracker, ConstantGateVerdict,
    DEFAULT_CONSTANT_GATE_PIVOT_THRESHOLD, DEFAULT_CONSTANT_GATE_WARN_THRESHOLD,
    DEFAULT_MAX_ECHO_BYTES, DEFAULT_REPEAT_NUDGE_THRESHOLD, DEFAULT_REPEAT_PIVOT_THRESHOLD,
    LoopGuardConfig, LoopVerdict, RepeatTracker, RepeatVerdict, StuckLoopGuard,
    ToolCallObservation, canonicalize_tool_args, canonicalize_tool_name,
    has_budget_for_new_attempt, hash_tool_call, is_benign_bookkeeping_tool, is_poll_wait_tool,
    is_readonly_inspection_tool, normalize_error_signature, skeletonize_command_or_args,
};
pub use spill::{
    DEFAULT_SPILL_MAX_BYTES, DEFAULT_TOOL_OUTPUT_PREVIEW_BYTES, MINIFIED_LINE_THRESHOLD,
    MINIFIED_PREVIEW_CHARS, OutputKind, SPILL_MAX_BYTES, SPILL_MAX_LINES, SpillResult,
    TOOL_OUTPUT_SPILL_DIR_NAME, reduce_or_spill_output, scan_flag_candidates,
    spill_oversized_tool_output, spill_oversized_tool_output_with_limits,
};

pub(super) fn cap_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("").to_owned()
}

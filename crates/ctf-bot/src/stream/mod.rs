mod digest;
mod parser;
mod tracker;
mod types;

#[cfg(test)]
mod tests;

pub use digest::{
    ByteRangeProvenance, COLLAPSE_MIN_RUN, DigestEntry, DigestEntryKind, MAX_ARG_HEAD_CHARS,
    MAX_COLLAPSE_ENDPOINT_CHARS, MAX_DIGEST_LINE_BYTES, MAX_DIGEST_SCAN_BYTES,
    MAX_DIGEST_SCAN_LINES, MAX_NON_BUSY_THINK_ENTRIES, MAX_OUTPUT_HEAD_CHARS,
    MAX_RETAINED_DIGEST_ENTRIES, MAX_STREAM_DIGEST_BYTES, StreamDigestBatch, StreamDigestCursor,
    StreamDigestOptions, ToolExitStatus, append_digest_entries_bounded, digest_ndjson_bytes,
    digest_ndjson_file_incremental, render_digest_markdown,
};
pub use parser::{
    extract_diagnostic_error_signature, extract_tool_observation, is_thinking_signature_error,
    parse_probe_response_metrics, parse_retry_after_secs, parse_stderr_line, parse_stdout_line,
    parse_stdout_value,
};
pub use tracker::{
    AgyTurnTracker, FILTER_BURST_PARTIAL_OUTPUT_TOKENS, ToolInputEntry, ToolOutputEntry,
};
pub use types::{
    AgyExpandedCommand, AgyInitEvent, AgyResultEvent, AgyResultStatus, AgyStderrError,
    AgyStepState, AgyStepType, AgyStepUpdateEvent, AgyStreamEvent, AgyToolError, AgyToolInfo,
    AgyTurnOutcome, AgyUsage, CapturedStageVerify, FilterBlockKind, GOAL_COMPLETE_MARKER,
    HeadTailBuffer, MAX_ACCUMULATED_DELTA_BYTES, MAX_SINGLE_TOOL_INPUT_BYTES,
    MAX_SINGLE_TOOL_OUTPUT_BYTES, MAX_TRACKED_TOOL_INPUT_BYTES, MAX_TRACKED_TOOL_INPUTS,
    MAX_TRACKED_TOOL_OUTPUT_BYTES, MAX_TRACKED_TOOL_OUTPUTS, MAX_TRACKED_TOOL_RECEIPTS,
    ToolReceipt, compact_head_tail_utf8,
};

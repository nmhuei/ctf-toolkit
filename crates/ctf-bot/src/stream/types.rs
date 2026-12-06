use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_TRACKED_TOOL_OUTPUTS: usize = 64;
pub const MAX_TRACKED_TOOL_RECEIPTS: usize = 256;
pub const MAX_TRACKED_TOOL_OUTPUT_BYTES: usize = 1024 * 1024;
pub const MAX_SINGLE_TOOL_OUTPUT_BYTES: usize = 32 * 1024;
pub const MAX_TRACKED_TOOL_INPUTS: usize = 64;
pub const MAX_SINGLE_TOOL_INPUT_BYTES: usize = 16 * 1024;
pub const MAX_TRACKED_TOOL_INPUT_BYTES: usize = 512 * 1024;
pub const MAX_ACCUMULATED_DELTA_BYTES: usize = 512 * 1024;
pub const GOAL_COMPLETE_MARKER: &str = "<!-- GOAL_COMPLETE -->";

pub(super) fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

pub(super) fn truncate_utf8_suffix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut start = input.len().saturating_sub(max_bytes);
    while start < input.len() && !input.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    input.get(start..).unwrap_or("")
}

pub(super) fn append_capped_tail(buf: &mut String, addition: &str, max_bytes: usize) {
    if addition.is_empty() || max_bytes == 0 {
        return;
    }
    if addition.len() >= max_bytes {
        let tail = truncate_utf8_suffix(addition, max_bytes);
        buf.clear();
        buf.push_str(tail);
        return;
    }
    let new_len = buf.len().saturating_add(addition.len());
    if new_len > max_bytes {
        let shrink_target = max_bytes
            .saturating_sub(max_bytes / 4)
            .max(addition.len());
        let keep_existing = shrink_target.saturating_sub(addition.len());
        let mut drop_bytes = buf.len().saturating_sub(keep_existing);
        while drop_bytes < buf.len() && !buf.is_char_boundary(drop_bytes) {
            drop_bytes = drop_bytes.saturating_add(1);
        }
        buf.drain(..drop_bytes);
    }
    buf.push_str(addition);
}

pub fn compact_head_tail_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let marker = format!("\n... [compacted {} bytes] ...\n", raw.len());
    if max_bytes <= marker.len().saturating_add(16) {
        return truncate_utf8_prefix(raw, max_bytes).to_owned();
    }
    let budget = max_bytes.saturating_sub(marker.len());
    let head_budget = budget / 4;
    let tail_budget = budget.saturating_sub(head_budget);
    let head = truncate_utf8_prefix(raw, head_budget);
    let tail = truncate_utf8_suffix(raw, tail_budget);
    format!("{head}{marker}{tail}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadTailBuffer {
    head: String,
    tail: String,
    head_limit: usize,
    tail_limit: usize,
    total_bytes: usize,
    spilled_middle: bool,
}

impl HeadTailBuffer {
    pub fn new(max_bytes: usize) -> Self {
        let cap = max_bytes.max(64);
        let head_limit = cap / 4;
        let tail_limit = cap.saturating_sub(head_limit);
        Self {
            head: String::new(),
            tail: String::new(),
            head_limit,
            tail_limit,
            total_bytes: 0,
            spilled_middle: false,
        }
    }

    pub fn push_str(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if !self.spilled_middle && self.head.len().saturating_add(chunk.len()) <= self.head_limit {
            self.head.push_str(chunk);
            return;
        }
        if !self.spilled_middle {
            let rem = self.head_limit.saturating_sub(self.head.len());
            if rem > 0 {
                let prefix = truncate_utf8_prefix(chunk, rem);
                self.head.push_str(prefix);
                let rest = chunk.get(prefix.len()..).unwrap_or("");
                if !rest.is_empty() {
                    self.spilled_middle = true;
                    append_capped_tail(&mut self.tail, rest, self.tail_limit);
                }
                return;
            }
            self.spilled_middle = true;
        }
        append_capped_tail(&mut self.tail, chunk, self.tail_limit);
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    pub fn render(&self) -> String {
        if !self.spilled_middle {
            return self.head.clone();
        }
        let omitted = self
            .total_bytes
            .saturating_sub(self.head.len())
            .saturating_sub(self.tail.len());
        if omitted == 0 {
            format!("{}{}", self.head, self.tail)
        } else {
            format!(
                "{}\n... [{omitted} bytes omitted] ...\n{}",
                self.head, self.tail
            )
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    #[serde(default)]
    pub peak_step_prompt_tokens: u64,
}

impl AgyUsage {
    pub fn add_delta(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.thinking_tokens = self.thinking_tokens.saturating_add(other.thinking_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        self.peak_step_prompt_tokens = self
            .peak_step_prompt_tokens
            .max(other.peak_step_prompt_tokens);
    }

    pub fn pacer_tokens(&self) -> u64 {
        self.total_tokens.max(
            self.input_tokens
                .saturating_add(self.output_tokens)
                .saturating_add(self.thinking_tokens)
                .saturating_add(self.cache_read_tokens)
                .saturating_add(self.cache_write_tokens),
        )
    }

    pub fn effective_billable_tokens(&self) -> u64 {
        let cache_write_billable = self
            .cache_write_tokens
            .saturating_add(self.cache_write_tokens / 4);
        let sum = self
            .input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.thinking_tokens)
            .saturating_add(self.cache_read_tokens / 10)
            .saturating_add(cache_write_billable);
        if sum > 0 { sum } else { self.total_tokens }
    }

    pub fn effective_progress_tokens(&self) -> u64 {
        if self.peak_step_prompt_tokens > 0 {
            let cumulative_prompt = self
                .input_tokens
                .saturating_add(self.cache_read_tokens)
                .saturating_add(self.cache_write_tokens);
            let repeat_prompt = cumulative_prompt.saturating_sub(self.peak_step_prompt_tokens);
            self.output_tokens
                .saturating_add(self.thinking_tokens)
                .saturating_add(self.peak_step_prompt_tokens)
                .saturating_add(repeat_prompt / 10)
        } else {
            self.effective_billable_tokens()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyExpandedCommand {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyInitEvent {
    pub conversation_id: String,
    pub model: Option<String>,
    pub cwd: Option<String>,
    pub tools: Vec<String>,
    pub permission_mode: Option<String>,
    pub expanded_commands: Vec<AgyExpandedCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgyStepState {
    Active,
    Done,
    Error,
    Other(String),
}

impl AgyStepState {
    pub fn parse_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ACTIVE" => Self::Active,
            "DONE" => Self::Done,
            "ERROR" => Self::Error,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgyStepType {
    UserInput,
    SystemMessage,
    AgentResponse,
    Tool,
    ErrorMessage,
    Checkpoint,
    Other(String),
}

impl AgyStepType {
    pub fn parse_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user_input" => Self::UserInput,
            "system_message" => Self::SystemMessage,
            "agent_response" => Self::AgentResponse,
            "tool" => Self::Tool,
            "error_message" => Self::ErrorMessage,
            "checkpoint" => Self::Checkpoint,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyToolError {
    #[serde(rename = "type")]
    pub error_type: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyToolInfo {
    pub name: Option<String>,
    pub parameters: Option<Value>,
    pub output: Option<String>,
    pub error: Option<AgyToolError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgyStepUpdateEvent {
    pub conversation_id: Option<String>,
    pub step_index: u64,
    pub state: AgyStepState,
    pub step_type: AgyStepType,
    pub text_delta: Option<String>,
    pub tool_name: Option<String>,
    pub tool_info: Option<AgyToolInfo>,
    pub duration_seconds: Option<f64>,
    pub usage: Option<AgyUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgyResultStatus {
    Success,
    Error,
    Canceled,
    Interrupted,
    Invalid,
    Waiting,
    Running,
    Other(String),
}

impl AgyResultStatus {
    pub fn parse_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SUCCESS" => Self::Success,
            "ERROR" => Self::Error,
            "CANCELED" | "CANCELLED" => Self::Canceled,
            "INTERRUPTED" => Self::Interrupted,
            "INVALID" => Self::Invalid,
            "WAITING" => Self::Waiting,
            "RUNNING" => Self::Running,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgyResultEvent {
    pub conversation_id: Option<String>,
    pub status: AgyResultStatus,
    pub response: String,
    pub error: Option<String>,
    pub finished_reason: Option<String>,
    pub duration_seconds: Option<f64>,
    pub num_turns: u64,
    pub structured_output: Option<Value>,
    pub usage: Option<AgyUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AgyStderrError {
    pub short_error: String,
    pub status: Option<String>,
    pub error_code: Option<i64>,
    pub code_kind: Option<String>,
    pub retryable: bool,
    pub error_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AgyStreamEvent {
    Init(AgyInitEvent),
    StepUpdate(AgyStepUpdateEvent),
    Result(AgyResultEvent),
    StderrError(AgyStderrError),
    Raw(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FilterBlockKind {
    InlineSuccessBlock,
    HardFilterError,
    FilterRetryTimeout,
    SilentDefensivePivot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgyTurnOutcome {
    Completed {
        response: String,
        goal_complete: bool,
    },
    FilterBlocked {
        block_kind: FilterBlockKind,
        detail: String,
    },
    QuotaOrRateLimit {
        detail: String,
        retry_after_secs: Option<u64>,
    },
    TransientApiError {
        detail: String,
        retry_after_secs: Option<u64>,
    },
    Interrupted {
        detail: String,
    },
    TimedOut {
        detail: String,
    },
    Failed {
        detail: String,
    },
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ToolReceipt {
    pub id: String,
    pub tool_name: String,
    pub exit_code: Option<i32>,
    pub output_hash: Option<String>,
    pub cmd_head: String,
    pub is_echo_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInputEntry {
    pub seq: u64,
    pub tool_name: String,
    pub decoded_text: String,
    pub normalized_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ToolOutputEntry {
    pub seq: u64,
    pub tool_name: String,
    pub is_echo_only: bool,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub failed: bool,
    pub output: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedStageVerify {
    pub stage_id: String,
    pub candidate: Value,
    #[serde(default)]
    pub spec_patch: Option<Value>,
    #[serde(default)]
    pub depends_on: Option<Vec<String>>,
}

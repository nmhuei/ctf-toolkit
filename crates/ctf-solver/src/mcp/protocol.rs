use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use ctf_core::models::ChallengeId;
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::escalate::PolicyMode;
use crate::prompt::DisprovedKind;
use crate::scheduler::CancelReason;

use super::auth::{McpRole, McpWorkerSubrole, ScopedMcpClaims};

pub const MCP_PROTOCOL_2025_11_25: &str = "2025-11-25";
pub const MCP_PROTOCOL_2026_07_28: &str = "2026-07-28";

pub const ERR_PARSE_ERROR: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL_ERROR: i32 = -32603;
pub const ERR_UNAUTHORIZED: i32 = -32001;
pub const ERR_FORBIDDEN_SCOPE: i32 = -32003;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpErrorData {
    pub kind: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urgent_veto: Option<BotVetoNotice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl McpRpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_structured(code: i32, message: impl Into<String>, data: McpErrorData) -> Self {
        Self {
            code,
            message: message.into(),
            data: serde_json::to_value(data).ok(),
        }
    }

    pub fn forbidden_scope(message: impl Into<String>) -> Self {
        Self {
            code: ERR_FORBIDDEN_SCOPE,
            message: format!("ForbiddenScope: {}", message.into()),
            data: Some(json!({
                "kind": "ForbiddenScope",
                "code": "FORBIDDEN_SCOPE",
                "retryable": false
            })),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::with_structured(
            ERR_INVALID_PARAMS,
            message,
            McpErrorData {
                kind: String::from("InvalidParams"),
                code: String::from("INVALID_PARAMS"),
                field: None,
                retryable: true,
                hint: None,
                expected: None,
                urgent_veto: None,
            },
        )
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::with_structured(
            ERR_METHOD_NOT_FOUND,
            format!("method not found: {method}"),
            McpErrorData {
                kind: String::from("MethodNotFound"),
                code: String::from("METHOD_NOT_FOUND"),
                field: None,
                retryable: false,
                hint: Some(String::from("Call tools/list to inspect available tools")),
                expected: None,
                urgent_veto: None,
            },
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::with_structured(
            ERR_INTERNAL_ERROR,
            message,
            McpErrorData {
                kind: String::from("InternalError"),
                code: String::from("INTERNAL_ERROR"),
                field: None,
                retryable: false,
                hint: None,
                expected: None,
                urgent_veto: None,
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<McpRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: String::from("2.0"),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, error: McpRpcError) -> Self {
        Self {
            jsonrpc: String::from("2.0"),
            id,
            result: None,
            error: Some(error),
        }
    }
}

fn deserialize_feasible_or_verdict<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrVerdict {
        Bool(bool),
        Str(String),
    }
    match BoolOrVerdict::deserialize(deserializer)? {
        BoolOrVerdict::Bool(b) => Ok(b),
        BoolOrVerdict::Str(s) => match s.trim().to_ascii_uppercase().as_str() {
            "FEASIBLE" | "TRUE" | "OK" | "APPROVE" | "APPROVED" => Ok(true),
            "INFEASIBLE" | "VETO" | "FALSE" | "REJECT" | "REJECTED" => Ok(false),
            other => Err(serde::de::Error::custom(format!(
                "invalid feasible/verdict value `{other}`; expected bool or FEASIBLE|INFEASIBLE"
            ))),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetChallengeParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetTriageParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "When true (default), return a compact bounded triage summary; pass false for full raw report")]
    pub compact: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RecordFindingParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Optional BLAKE3 hex digest or identifier of the analyzed artifact")]
    pub artifact_blake3: Option<String>,
    #[serde(alias = "fact")]
    #[schemars(description = "Concise verified technical finding to share with sibling workers")]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RecordHypothesisParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Disproved hypothesis or dead-end direction summary")]
    pub hypothesis: String,
    #[schemars(description = "Concrete evidence showing why the hypothesis is disproved")]
    pub evidence: String,
    #[serde(default)]
    #[schemars(description = "Optional epistemic strength: tried_miss, disproved_conditional (default), or disproved_mathematical")]
    pub kind: Option<DisprovedKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinCacheSymbolParam {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BinCacheGadgetParam {
    pub address: String,
    pub instruction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BinCacheGetParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "64-hex BLAKE3 digest of the target binary (optional if binary_path is supplied)")]
    pub blake3: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional challenge-relative path to the target binary to hash and look up")]
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BinCachePutParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "64-hex BLAKE3 digest of the analyzed binary (optional if binary_path is supplied)")]
    pub blake3: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional challenge-relative path to the analyzed binary")]
    pub binary_path: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional display filename of the binary")]
    pub binary_name: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional CPU architecture (e.g. x86_64, aarch64)")]
    pub arch: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional executable format (e.g. elf, pe, macho)")]
    pub format: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional entry point address")]
    pub entry_point: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional binary protections map (e.g. pie, nx, canary, relro)")]
    pub protections: BTreeMap<String, String>,
    #[serde(default)]
    #[schemars(description = "Discovered symbols (name, address, kind)")]
    pub symbols: Vec<BinCacheSymbolParam>,
    #[serde(default)]
    #[schemars(description = "Discovered ROP/JOP gadgets (address, instruction)")]
    pub gadgets: Vec<BinCacheGadgetParam>,
    #[serde(default)]
    #[schemars(description = "Interesting strings extracted from the binary")]
    pub interesting_strings: Vec<String>,
    #[serde(default)]
    #[schemars(description = "Observed seccomp filter rules or syscall constraints")]
    pub seccomp_rules: Vec<String>,
    #[serde(default)]
    #[schemars(description = "Optional libc version or build-id summary")]
    pub libc_info: Option<String>,
    #[serde(default)]
    #[schemars(description = "Reusable reverse-engineering notes about the binary")]
    pub notes: Vec<String>,
    #[serde(default)]
    #[schemars(description = "Optional analysis source tags (e.g. checksec, objdump, ghidra)")]
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListSharedFindingsParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Maximum number of findings to return (default 25, clamped 1..=100)")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifySolverParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Optional inline Python solver source; when omitted, reads solver_path (default: solve.py)")]
    pub source_code: Option<String>,
    #[serde(default)]
    #[schemars(description = "Relative path to solver file inside slot/worker directory (default: solve.py when source_code is omitted)")]
    pub solver_path: Option<PathBuf>,
    #[serde(default)]
    #[schemars(description = "Optional recovered candidate flag to check against hardcoded literals")]
    pub candidate_flag: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional Rust regex pattern for flag literals")]
    pub flag_regex: Option<String>,
    #[serde(default)]
    #[schemars(description = "Verification mode: 'ast' (default static audit), 'isolated' (offline isolated execution), or 'full' (counterfactual + canary/live verification)")]
    pub mode: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional live verification timeout in seconds (clamped 5..=180)")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HoardFlagParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Verified candidate flag string to hoard locally")]
    pub flag: String,
    #[serde(default)]
    #[schemars(description = "Optional path to the solver that produced the flag")]
    pub solver_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EscalateVerifyParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Verification task specification (v2 TaskManifest, EscalateTask, or v1 flat instance JSON)")]
    pub task: Value,
    #[schemars(description = "Candidate mathematical witness JSON value to verify")]
    pub candidate: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EscalatePreflightParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Optional v1 instance.json or v2 TaskManifest JSON value to preflight")]
    pub task: Option<Value>,
    #[serde(default)]
    #[schemars(description = "Optional multi-stage DAG plan JSON value to preflight")]
    pub plan: Option<Value>,
    #[serde(default)]
    #[schemars(description = "Optional policy mode override (truthful_quarantine or strict_math_only)")]
    pub policy: Option<PolicyMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StagePlanParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Optional DAG stage plan JSON object to validate and upsert; omit along with stages to inspect current plan")]
    pub plan: Option<Value>,
    #[serde(default)]
    #[schemars(description = "Optional plan identifier when using flat stages shorthand (default: plan-1)")]
    pub plan_id: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional policy mode when using flat stages shorthand")]
    pub policy: Option<PolicyMode>,
    #[serde(default)]
    #[schemars(description = "Optional flat array of stage definitions (shorthand alternative to plan.stages)")]
    pub stages: Option<Vec<Value>>,
    #[serde(default)]
    #[schemars(description = "On inspect: include full task specs in response (default: false)")]
    pub include_specs: Option<bool>,
    #[serde(default)]
    #[schemars(description = "On inspect: include raw witness values in response (default: false)")]
    pub include_witness_values: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StageVerifyParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Stage identifier within the persisted challenge stage plan")]
    pub stage_id: String,
    #[schemars(description = "Candidate mathematical witness JSON value to verify for this stage")]
    pub candidate: Value,
    #[serde(default)]
    #[schemars(description = "Optional retry turn counter for structured failure telemetry")]
    pub turn: Option<u32>,
    #[serde(default)]
    #[schemars(description = "Optional task specification to upsert this stage node in the plan before verifying")]
    pub task: Option<Value>,
    #[serde(default)]
    #[schemars(description = "Optional upstream stage_ids this stage depends on when upserting")]
    pub depends_on: Option<Vec<String>>,
    #[serde(default)]
    #[schemars(description = "Optional JSON object merged into the existing stage spec before verifying")]
    pub spec_patch: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InstanceStatusParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SchedulerStatusParams {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CancelWorkerParams {
    #[schemars(description = "Target challenge ID whose worker should be cancelled")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Structured cancellation reason")]
    pub reason: CancelReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProposeTechniqueParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(alias = "summary")]
    #[schemars(description = "Concise summary of the planned solve technique for feasibility review")]
    pub technique_summary: String,
    #[serde(default)]
    #[schemars(description = "Optional asymptotic or operation complexity estimate")]
    pub expected_complexity: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional estimated wall-clock runtime in seconds")]
    pub estimated_seconds: Option<u64>,
    #[serde(default)]
    #[schemars(skip)]
    pub slot_index: Option<usize>,
    #[serde(default)]
    #[schemars(skip)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SubmitScoutVerdictParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on scout sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[schemars(description = "Active technique epoch number being audited")]
    pub epoch: u64,
    #[serde(alias = "verdict", deserialize_with = "deserialize_feasible_or_verdict")]
    #[schemars(description = "True if the proposed technique is viable within budget; false to issue a veto")]
    pub feasible: bool,
    #[serde(default)]
    #[schemars(description = "Optional estimated runtime in seconds on 1 CPU core")]
    pub estimated_seconds: Option<u64>,
    #[schemars(description = "Concise one-line verdict rationale")]
    pub reason: String,
    #[schemars(description = "Concrete static or quantitative evidence supporting the verdict")]
    pub evidence: String,
    #[serde(default)]
    #[schemars(description = "Actionable pivot suggestion when feasible is false")]
    pub suggested_pivot: Option<String>,
    #[serde(default)]
    #[schemars(skip)]
    pub slot_index: Option<usize>,
    #[serde(default)]
    #[schemars(skip)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PollBusParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Return only events with seq greater than since_seq (defaults to last seen bus seq for this session)")]
    pub since_seq: Option<u64>,
    #[serde(default)]
    #[schemars(description = "Maximum number of events to return (default 25, clamped 1..=100)")]
    pub limit: Option<usize>,
    #[serde(default)]
    #[schemars(description = "When true (default), return compact peer_delta summary and omit raw events; pass false for full event list")]
    pub compact: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RespondVetoParams {
    #[serde(default)]
    #[schemars(description = "Challenge ID (optional on worker sessions; defaults to token scope)")]
    pub challenge_id: ChallengeId,
    #[serde(default)]
    #[schemars(description = "Optional active veto epoch being accepted or rebutted (defaults to active veto epoch)")]
    pub epoch: Option<u64>,
    #[schemars(description = "True to accept veto and pivot; false to submit one evidence-backed rebuttal")]
    pub accepted: bool,
    #[serde(default)]
    #[schemars(description = "Concrete proof required when accepted is false")]
    pub proof: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional next technique summary to propose immediately upon accepting")]
    pub next_technique: Option<String>,
    #[serde(default)]
    #[schemars(skip)]
    pub slot_index: Option<usize>,
    #[serde(default)]
    #[schemars(skip)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotVetoNotice {
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    pub technique_summary: String,
    pub reason: String,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_pivot: Option<String>,
    pub rebuttal_used: bool,
    pub issued_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BotBusEvent {
    pub seq: u64,
    pub epoch: u64,
    pub challenge_id: ChallengeId,
    pub kind: String,
    pub actor: String,
    pub timestamp_unix: i64,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TechniqueProposalResult {
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    pub seq: u64,
    pub technique_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_complexity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScoutVerdictResult {
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    pub current_epoch: u64,
    pub accepted_verdict: bool,
    pub stale_epoch: bool,
    pub feasible: bool,
    pub veto_issued: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_technique: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VetoResponseResult {
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    pub accepted: bool,
    pub veto_cleared: bool,
    pub rebuttal_count: u32,
    pub seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SurfaceClaimRecord {
    pub slot_index: usize,
    pub actor: String,
    pub surface: String,
    pub attack_class: String,
    #[serde(default)]
    pub summary: String,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClosedDirectionRecord {
    pub direction: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<DisprovedKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusFactRecord {
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    pub fact: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusHints {
    pub latest_seq: u64,
    pub current_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urgent_veto: Option<BotVetoNotice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_delta: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Schema,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct McpResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

fn draft2020_schema_for<T: JsonSchema>() -> Schema {
    let mut schema = SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<T>();
    if let Some(obj) = schema.as_object_mut() {
        obj.remove("title");
    }
    schema
}

pub fn is_known_mcp_tool(name: &str) -> bool {
    matches!(
        name,
        "ctf_get_challenge"
            | "ctf_get_triage"
            | "ctf_record_finding"
            | "ctf_record_hypothesis"
            | "ctf_list_shared_findings"
            | "ctf_verify_solver"
            | "ctf_hoard_flag"
            | "ctf_escalate_verify"
            | "ctf_escalate_preflight"
            | "ctf_stage_plan"
            | "ctf_stage_verify"
            | "ctf_instance_status"
            | "ctf_scheduler_status"
            | "ctf_cancel_worker"
            | "ctf_propose_technique"
            | "ctf_submit_scout_verdict"
            | "ctf_poll_bus"
            | "ctf_respond_veto"
            | "ctf_bin_cache_get"
            | "ctf_bin_cache_put"
    )
}

pub fn is_tool_allowed_for(
    name: &str,
    role: McpRole,
    subrole: Option<McpWorkerSubrole>,
) -> bool {
    if !is_known_mcp_tool(name) {
        return false;
    }
    let resolved = subrole.unwrap_or(McpWorkerSubrole::Any);
    match (role, resolved) {
        (McpRole::Coordinator, _) => true,
        (McpRole::Worker, McpWorkerSubrole::Any) => {
            !matches!(name, "ctf_scheduler_status" | "ctf_cancel_worker")
        }
        (McpRole::Worker, McpWorkerSubrole::Scout) => matches!(
            name,
            "ctf_submit_scout_verdict"
                | "ctf_record_finding"
                | "ctf_poll_bus"
                | "ctf_get_challenge"
                | "ctf_get_triage"
                | "ctf_list_shared_findings"
                | "ctf_escalate_preflight"
                | "ctf_bin_cache_get"
                | "ctf_bin_cache_put"
        ),
        (McpRole::Worker, McpWorkerSubrole::Solver) => !matches!(
            name,
            "ctf_scheduler_status" | "ctf_cancel_worker" | "ctf_submit_scout_verdict"
        ),
    }
}

pub fn list_mcp_tools_for(role: McpRole, subrole: McpWorkerSubrole) -> Vec<McpToolDescriptor> {
    list_mcp_tools()
        .into_iter()
        .filter(|tool| is_tool_allowed_for(&tool.name, role, Some(subrole)))
        .collect()
}

pub(super) fn cached_tools_list_value(role: McpRole, subrole: McpWorkerSubrole) -> &'static Value {
    static COORD_TOOLS: OnceLock<Value> = OnceLock::new();
    static WORKER_ANY_TOOLS: OnceLock<Value> = OnceLock::new();
    static SOLVER_TOOLS: OnceLock<Value> = OnceLock::new();
    static SCOUT_TOOLS: OnceLock<Value> = OnceLock::new();

    match (role, subrole) {
        (McpRole::Coordinator, _) => COORD_TOOLS.get_or_init(|| {
            let tools = list_mcp_tools_for(McpRole::Coordinator, McpWorkerSubrole::Any);
            serde_json::to_value(json!({ "tools": tools }))
                .unwrap_or_else(|_| json!({ "tools": [] }))
        }),
        (McpRole::Worker, McpWorkerSubrole::Any) => WORKER_ANY_TOOLS.get_or_init(|| {
            let tools = list_mcp_tools_for(McpRole::Worker, McpWorkerSubrole::Any);
            serde_json::to_value(json!({ "tools": tools }))
                .unwrap_or_else(|_| json!({ "tools": [] }))
        }),
        (McpRole::Worker, McpWorkerSubrole::Solver) => SOLVER_TOOLS.get_or_init(|| {
            let tools = list_mcp_tools_for(McpRole::Worker, McpWorkerSubrole::Solver);
            serde_json::to_value(json!({ "tools": tools }))
                .unwrap_or_else(|_| json!({ "tools": [] }))
        }),
        (McpRole::Worker, McpWorkerSubrole::Scout) => SCOUT_TOOLS.get_or_init(|| {
            let tools = list_mcp_tools_for(McpRole::Worker, McpWorkerSubrole::Scout);
            serde_json::to_value(json!({ "tools": tools }))
                .unwrap_or_else(|_| json!({ "tools": [] }))
        }),
    }
}

pub fn list_mcp_tools() -> Vec<McpToolDescriptor> {
    vec![
        McpToolDescriptor {
            name: String::from("ctf_get_challenge"),
            description: String::from("Fetch metadata and connection info for an authorized challenge"),
            input_schema: draft2020_schema_for::<GetChallengeParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_get_triage"),
            description: String::from("Fetch automated binary, web, container, and crypto triage facts"),
            input_schema: draft2020_schema_for::<GetTriageParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_record_finding"),
            description: String::from("Record a reusable finding keyed by artifact blake3 digest"),
            input_schema: draft2020_schema_for::<RecordFindingParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_record_hypothesis"),
            description: String::from("Record a disproved hypothesis with supporting evidence"),
            input_schema: draft2020_schema_for::<RecordHypothesisParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_list_shared_findings"),
            description: String::from("List shared findings across challenges matching artifact digests"),
            input_schema: draft2020_schema_for::<ListSharedFindingsParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_verify_solver"),
            description: String::from("Verify a candidate Python solver via static AST audit ('ast'), offline isolated execution ('isolated'), or full counterfactual/canary verification ('full')"),
            input_schema: draft2020_schema_for::<VerifySolverParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_hoard_flag"),
            description: String::from("Record a verified candidate flag locally in the challenge vault"),
            input_schema: draft2020_schema_for::<HoardFlagParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_escalate_verify"),
            description: String::from("Deterministically verify a mathematical or AST-checked escalation witness"),
            input_schema: draft2020_schema_for::<EscalateVerifyParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_escalate_preflight"),
            description: String::from("Run reject-only preflight hygiene and policy checks on a task manifest or stage plan"),
            input_schema: draft2020_schema_for::<EscalatePreflightParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_stage_plan"),
            description: String::from("Validate and persist a multi-stage escalation DAG plan or inspect persisted stage statuses"),
            input_schema: draft2020_schema_for::<StagePlanParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_stage_verify"),
            description: String::from("Verify a single DAG stage witness after confirming upstream dependencies are verified"),
            input_schema: draft2020_schema_for::<StageVerifyParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_instance_status"),
            description: String::from("Inspect dynamic challenge container endpoint and remaining TTL"),
            input_schema: draft2020_schema_for::<InstanceStatusParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_scheduler_status"),
            description: String::from("Coordinator-only snapshot of active solver slots and queue depth"),
            input_schema: draft2020_schema_for::<SchedulerStatusParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_cancel_worker"),
            description: String::from("Coordinator-only cancellation of a queued or active challenge worker"),
            input_schema: draft2020_schema_for::<CancelWorkerParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_propose_technique"),
            description: String::from("Propose the next solver technique epoch for scout feasibility review"),
            input_schema: draft2020_schema_for::<ProposeTechniqueParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_submit_scout_verdict"),
            description: String::from("Submit a scout feasibility verdict or veto for the active technique epoch"),
            input_schema: draft2020_schema_for::<SubmitScoutVerdictParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_poll_bus"),
            description: String::from("Poll challenge worker-scout coordination bus events since a sequence number"),
            input_schema: draft2020_schema_for::<PollBusParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_respond_veto"),
            description: String::from("Accept a scout veto and pivot or submit one evidence-backed rebuttal for the epoch"),
            input_schema: draft2020_schema_for::<RespondVetoParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_bin_cache_get"),
            description: String::from("Fetch cached binary reverse-engineering metadata, symbols, gadgets, and notes by BLAKE3 or binary path"),
            input_schema: draft2020_schema_for::<BinCacheGetParams>(),
        },
        McpToolDescriptor {
            name: String::from("ctf_bin_cache_put"),
            description: String::from("Additively merge binary analysis metadata, symbols, gadgets, seccomp rules, and notes into the shared binary cache"),
            input_schema: draft2020_schema_for::<BinCachePutParams>(),
        },
    ]
}

pub fn list_mcp_resources(claims: &ScopedMcpClaims) -> Vec<McpResourceDescriptor> {
    let cid = claims
        .challenge_id
        .as_ref()
        .map_or("{challenge_id}", ChallengeId::as_str);
    let mut resources = Vec::with_capacity(7);
    if claims.role == McpRole::Coordinator {
        resources.push(McpResourceDescriptor {
            uri: String::from("ctf://workspace/summary"),
            name: String::from("Workspace Summary"),
            description: String::from("High-level workspace status and challenge counts"),
            mime_type: String::from("application/json"),
        });
    }
    resources.push(McpResourceDescriptor {
        uri: format!("ctf://challenge/{cid}/brief"),
        name: String::from("Challenge Brief"),
        description: String::from("Authorized challenge metadata and description"),
        mime_type: String::from("application/json"),
    });
    resources.push(McpResourceDescriptor {
        uri: format!("ctf://challenge/{cid}/triage"),
        name: String::from("Challenge Triage"),
        description: String::from("Automated static triage report for the challenge"),
        mime_type: String::from("application/json"),
    });
    resources.push(McpResourceDescriptor {
        uri: format!("ctf://challenge/{cid}/findings"),
        name: String::from("Challenge Findings"),
        description: String::from("Recorded findings and disproved hypotheses for the challenge"),
        mime_type: String::from("application/json"),
    });
    if claims.role == McpRole::Coordinator {
        resources.push(McpResourceDescriptor {
            uri: String::from("ctf://scheduler/queue"),
            name: String::from("Scheduler Queue"),
            description: String::from("Coordinator-only live scheduler queue snapshot"),
            mime_type: String::from("application/json"),
        });
    }
    resources.push(McpResourceDescriptor {
        uri: String::from("ctf://playbook/{category}"),
        name: String::from("Category Playbook"),
        description: String::from("Reusable solver playbook and strategy guidance for a challenge category"),
        mime_type: String::from("application/json"),
    });
    resources.push(McpResourceDescriptor {
        uri: String::from("ctf://escalate/kinds"),
        name: String::from("Escalate Verifier Kinds"),
        description: String::from("Compact catalog of deterministic escalation verifier kinds and descriptions"),
        mime_type: String::from("application/json"),
    });
    resources
}

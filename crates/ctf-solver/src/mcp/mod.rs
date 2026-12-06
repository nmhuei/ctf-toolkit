mod auth;
mod bus_io;
mod bus_state;
mod protocol;
mod server;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::Utc;
use ctf_core::binary_cache::{
    BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome, normalize_blake3_hex, validate_blake3_hex,
};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, TriageReport};
use ctf_core::sanitize::validate_contained_rel_path;
use dashmap::DashMap;
use serde_json::{Value, json};

use crate::escalate::{StagePlan, StageWitnessRecord};
use crate::prompt::{DisprovedHypothesis, DisprovedKind, SharedFinding};
use crate::scheduler::{CancelReason, SchedulerSnapshot};

pub use auth::{
    McpRole, McpWorkerSubrole, ScopedMcpClaims, build_worker_mcp_env, sign_mcp_token,
    verify_mcp_token,
};
pub use bus_io::{
    BUS_COMPACT_KEEP_EVENTS, BUS_MAX_BYTES, BUS_MAX_EVENTS, BUS_MAX_LINE_BYTES, BusCursor,
    BusFileLock, append_bus_lines_locked, append_bus_lines_under_lock, bus_lock_path,
    load_bus_state_locked, read_bounded_utf8_lossy_line, read_bus_lines_from_cursor,
    read_bus_lines_from_offset, read_bus_lines_locked, read_bus_lines_unlocked,
};
pub use bus_state::{
    BotBusState, BusVetoEventPayload, MAX_INLINE_PEER_DELTA_CHARS, MAX_INLINE_PEER_DELTA_ITEMS,
    format_veto_notice_summary,
};
pub use protocol::{
    BinCacheGadgetParam, BinCacheGetParams, BinCachePutParams, BinCacheSymbolParam, BotBusEvent,
    BotVetoNotice, BusFactRecord, BusHints, CancelWorkerParams, ClosedDirectionRecord,
    ERR_FORBIDDEN_SCOPE, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR, ERR_UNAUTHORIZED, EscalatePreflightParams,
    EscalateVerifyParams, GetChallengeParams, GetTriageParams, HoardFlagParams,
    InstanceStatusParams, JsonRpcRequest, JsonRpcResponse, ListSharedFindingsParams,
    MCP_PROTOCOL_2025_11_25, MCP_PROTOCOL_2026_07_28, McpErrorData, McpResourceDescriptor,
    McpRpcError, McpToolDescriptor, PollBusParams, ProposeTechniqueParams, RecordFindingParams,
    RecordHypothesisParams, RespondVetoParams, SchedulerStatusParams, ScoutVerdictResult,
    StagePlanParams, StageVerifyParams, SubmitScoutVerdictParams, SurfaceClaimRecord,
    TechniqueProposalResult, VerifySolverParams, VetoResponseResult, is_known_mcp_tool,
    is_tool_allowed_for, list_mcp_resources, list_mcp_tools, list_mcp_tools_for,
};
pub use server::{LiveVerifyRequest, LiveVerifyResponse, MAX_MCP_STDIO_LINE_BYTES, McpServer};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSolverFile {
    pub resolved_path: String,
    pub source: String,
}

pub trait McpBackend: Send + Sync {
    fn workspace_summary(&self) -> Value;
    fn get_challenge(&self, challenge_id: &ChallengeId) -> Option<Challenge>;
    fn get_triage(&self, challenge_id: &ChallengeId) -> Option<TriageReport>;
    fn record_finding(&self, challenge_id: &ChallengeId, finding: SharedFinding) -> CtfResult<()>;
    fn record_hypothesis(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
    ) -> CtfResult<()>;
    fn list_findings(&self, challenge_id: &ChallengeId) -> Vec<SharedFinding>;
    fn list_hypotheses(&self, challenge_id: &ChallengeId) -> Vec<DisprovedHypothesis>;
    fn hoard_flag(&self, challenge_id: &ChallengeId, flag: &str) -> CtfResult<()>;
    fn instance_status(&self, challenge_id: &ChallengeId) -> Value;
    fn scheduler_status(&self) -> SchedulerSnapshot;
    fn cancel_worker(&self, challenge_id: &ChallengeId, reason: CancelReason) -> CtfResult<bool>;
    fn propose_technique(
        &self,
        params: &ProposeTechniqueParams,
    ) -> CtfResult<TechniqueProposalResult>;
    fn submit_scout_verdict(
        &self,
        params: &SubmitScoutVerdictParams,
    ) -> CtfResult<ScoutVerdictResult>;
    fn poll_bus(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<Vec<BotBusEvent>>;
    fn respond_veto(&self, params: &RespondVetoParams) -> CtfResult<VetoResponseResult>;
    fn pending_veto(&self, challenge_id: &ChallengeId) -> Option<BotVetoNotice>;

    fn pending_veto_for_slot(
        &self,
        challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
    ) -> Option<BotVetoNotice> {
        self.pending_veto(challenge_id)
    }

    fn bus_hints(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
        exclude_actor: Option<&str>,
        slot_index: Option<usize>,
    ) -> BusHints {
        let events = self.poll_bus(challenge_id, since_seq).unwrap_or_default();
        let mut tmp = BotBusState::default();
        for ev in events {
            tmp.apply_event(ev);
        }
        let mut hints = tmp.collect_bus_hints(since_seq, exclude_actor, slot_index);
        hints.urgent_veto = self.pending_veto_for_slot(challenge_id, slot_index);
        hints
    }

    fn read_worker_solver_file(
        &self,
        _challenge_id: &ChallengeId,
        _rel_path: &Path,
        _slot_index: Option<usize>,
    ) -> CtfResult<Option<ResolvedSolverFile>> {
        Ok(None)
    }

    fn local_witness_context(
        &self,
        _challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
    ) -> Option<(PathBuf, Option<PathBuf>)> {
        None
    }

    fn workspace_flag_regex(&self, _challenge_id: &ChallengeId) -> Option<String> {
        None
    }

    fn allowed_wrapper_prefixes(&self, _challenge_id: &ChallengeId) -> Vec<String> {
        Vec::new()
    }

    fn poll_bus_with_veto(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
    ) -> CtfResult<(Vec<BotBusEvent>, Option<BotVetoNotice>)> {
        let events = self.poll_bus(challenge_id, since_seq)?;
        let veto = self.pending_veto(challenge_id);
        Ok((events, veto))
    }

    fn save_stage_plan(&self, _challenge_id: &ChallengeId, _plan: &StagePlan) -> CtfResult<()> {
        Ok(())
    }

    fn save_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
        plan: &StagePlan,
    ) -> CtfResult<()> {
        self.save_stage_plan(challenge_id, plan)
    }

    fn get_stage_plan(&self, _challenge_id: &ChallengeId) -> CtfResult<Option<StagePlan>> {
        Ok(None)
    }

    fn get_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
    ) -> CtfResult<Option<StagePlan>> {
        self.get_stage_plan(challenge_id)
    }

    fn record_stage_witness(
        &self,
        _challenge_id: &ChallengeId,
        _record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        Ok(())
    }

    fn record_stage_witness_for_slot(
        &self,
        challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
        record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        self.record_stage_witness(challenge_id, record)
    }

    fn list_stage_witnesses(
        &self,
        _challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        Ok(Vec::new())
    }

    fn list_stage_witnesses_for_slot(
        &self,
        challenge_id: &ChallengeId,
        _slot_index: Option<usize>,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        self.list_stage_witnesses(challenge_id)
    }

    fn get_playbook(&self, _category: &str) -> CtfResult<Option<String>> {
        Ok(None)
    }

    fn record_hypothesis_with_kind(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
        _kind: DisprovedKind,
    ) -> CtfResult<()> {
        self.record_hypothesis(challenge_id, hypothesis)
    }

    fn resolve_binary_blake3(
        &self,
        _challenge_dir: &Path,
        _binary_path: Option<&str>,
    ) -> CtfResult<Option<(String, String)>> {
        Ok(None)
    }

    fn get_binary_analysis(&self, _blake3: &str) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
        Ok(None)
    }

    fn put_binary_analysis(
        &self,
        entry: BinaryAnalysisCacheEntry,
    ) -> CtfResult<(BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome)> {
        Ok((entry, BinaryCacheMergeOutcome::default()))
    }

    fn verify_solver_live(
        &self,
        _challenge_id: &ChallengeId,
        _req: &LiveVerifyRequest,
    ) -> CtfResult<Option<LiveVerifyResponse>> {
        Ok(None)
    }
}

#[derive(Debug, Default)]
pub struct InMemoryMcpBackend {
    pub challenges: DashMap<ChallengeId, Challenge>,
    pub triages: DashMap<ChallengeId, TriageReport>,
    pub findings: DashMap<ChallengeId, Vec<SharedFinding>>,
    pub hypotheses: DashMap<ChallengeId, Vec<DisprovedHypothesis>>,
    pub hypothesis_kinds: DashMap<(ChallengeId, String), DisprovedKind>,
    pub hoarded_flags: DashMap<ChallengeId, String>,
    pub cancelled: DashMap<ChallengeId, CancelReason>,
    pub bot_buses: DashMap<ChallengeId, BotBusState>,
    pub stage_plans: DashMap<ChallengeId, StagePlan>,
    pub stage_witnesses: DashMap<ChallengeId, BTreeMap<String, StageWitnessRecord>>,
    pub slot_stage_plans: DashMap<(ChallengeId, usize), StagePlan>,
    pub slot_stage_witnesses: DashMap<(ChallengeId, usize), BTreeMap<String, StageWitnessRecord>>,
    pub playbooks: DashMap<String, String>,
    pub flag_regexes: DashMap<ChallengeId, String>,
    pub wrapper_prefixes: DashMap<ChallengeId, Vec<String>>,
    pub solver_files: DashMap<(ChallengeId, Option<usize>, String), String>,
    pub binary_cache: DashMap<String, BinaryAnalysisCacheEntry>,
    pub binary_paths: DashMap<(PathBuf, Option<String>), (String, String)>,
}

impl McpBackend for InMemoryMcpBackend {
    fn workspace_summary(&self) -> Value {
        json!({
            "challenge_count": self.challenges.len(),
            "triage_count": self.triages.len(),
            "hoarded_flag_count": self.hoarded_flags.len(),
        })
    }

    fn get_challenge(&self, challenge_id: &ChallengeId) -> Option<Challenge> {
        self.challenges.get(challenge_id).map(|v| v.clone())
    }

    fn get_triage(&self, challenge_id: &ChallengeId) -> Option<TriageReport> {
        self.triages.get(challenge_id).map(|v| v.clone())
    }

    fn record_finding(&self, challenge_id: &ChallengeId, finding: SharedFinding) -> CtfResult<()> {
        self.findings
            .entry(challenge_id.clone())
            .or_default()
            .push(finding);
        Ok(())
    }

    fn record_hypothesis(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
    ) -> CtfResult<()> {
        self.hypotheses
            .entry(challenge_id.clone())
            .or_default()
            .push(hypothesis);
        Ok(())
    }

    fn list_findings(&self, challenge_id: &ChallengeId) -> Vec<SharedFinding> {
        self.findings
            .get(challenge_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    fn list_hypotheses(&self, challenge_id: &ChallengeId) -> Vec<DisprovedHypothesis> {
        self.hypotheses
            .get(challenge_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    fn hoard_flag(&self, challenge_id: &ChallengeId, flag: &str) -> CtfResult<()> {
        self.hoarded_flags
            .insert(challenge_id.clone(), flag.to_owned());
        Ok(())
    }

    fn instance_status(&self, challenge_id: &ChallengeId) -> Value {
        self.challenges
            .get(challenge_id)
            .and_then(|c| c.container.clone())
            .map_or_else(
                || json!({ "challenge_id": challenge_id, "status": "unknown" }),
                |info| json!({ "challenge_id": challenge_id, "container": info }),
            )
    }

    fn scheduler_status(&self) -> SchedulerSnapshot {
        SchedulerSnapshot {
            max_concurrency: 1,
            category_soft_cap: 1,
            running_count: 0,
            queued_count: self.challenges.len(),
            cooldown_count: 0,
            completed_count: self.hoarded_flags.len(),
            cancelled_count: self.cancelled.len(),
            active_by_category: std::collections::HashMap::new(),
        }
    }

    fn cancel_worker(&self, challenge_id: &ChallengeId, reason: CancelReason) -> CtfResult<bool> {
        self.cancelled.insert(challenge_id.clone(), reason);
        Ok(true)
    }

    fn propose_technique(
        &self,
        params: &ProposeTechniqueParams,
    ) -> CtfResult<TechniqueProposalResult> {
        let mut entry = self.bot_buses.entry(params.challenge_id.clone()).or_default();
        let (result, _) = entry.propose_technique(params, Utc::now().timestamp())?;
        Ok(result)
    }

    fn submit_scout_verdict(
        &self,
        params: &SubmitScoutVerdictParams,
    ) -> CtfResult<ScoutVerdictResult> {
        let (result, disproved) = {
            let mut entry = self.bot_buses.entry(params.challenge_id.clone()).or_default();
            let (res, _, disp) = entry.submit_scout_verdict(params, Utc::now().timestamp())?;
            (res, disp)
        };
        if let Some(hyp) = disproved {
            self.record_hypothesis(&params.challenge_id, hyp)?;
        }
        Ok(result)
    }

    fn poll_bus(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<Vec<BotBusEvent>> {
        Ok(self
            .bot_buses
            .get(challenge_id)
            .map_or_else(Vec::new, |state| state.poll_bus(since_seq)))
    }

    fn respond_veto(&self, params: &RespondVetoParams) -> CtfResult<VetoResponseResult> {
        let mut entry = self.bot_buses.entry(params.challenge_id.clone()).or_default();
        let (result, _) = entry.respond_veto(params, Utc::now().timestamp())?;
        Ok(result)
    }

    fn pending_veto(&self, challenge_id: &ChallengeId) -> Option<BotVetoNotice> {
        self.bot_buses
            .get(challenge_id)
            .and_then(|state| state.pending_veto_for_slot(None))
    }

    fn pending_veto_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> Option<BotVetoNotice> {
        self.bot_buses
            .get(challenge_id)
            .and_then(|state| state.pending_veto_for_slot(slot_index))
    }

    fn bus_hints(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
        exclude_actor: Option<&str>,
        slot_index: Option<usize>,
    ) -> BusHints {
        self.bot_buses
            .get(challenge_id)
            .map_or_else(BusHints::default, |state| {
                state.collect_bus_hints(since_seq, exclude_actor, slot_index)
            })
    }

    fn read_worker_solver_file(
        &self,
        challenge_id: &ChallengeId,
        rel_path: &Path,
        slot_index: Option<usize>,
    ) -> CtfResult<Option<ResolvedSolverFile>> {
        let key_rel = rel_path.to_string_lossy().replace('\\', "/");
        if let Some(src) = self
            .solver_files
            .get(&(challenge_id.clone(), slot_index, key_rel.clone()))
        {
            let resolved_path = match slot_index {
                Some(idx) => format!("slot_{idx}/{key_rel}"),
                None => key_rel,
            };
            return Ok(Some(ResolvedSolverFile {
                resolved_path,
                source: src.clone(),
            }));
        }
        Ok(None)
    }

    fn workspace_flag_regex(&self, challenge_id: &ChallengeId) -> Option<String> {
        self.flag_regexes.get(challenge_id).map(|v| v.clone())
    }

    fn allowed_wrapper_prefixes(&self, challenge_id: &ChallengeId) -> Vec<String> {
        self.wrapper_prefixes
            .get(challenge_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    fn poll_bus_with_veto(
        &self,
        challenge_id: &ChallengeId,
        since_seq: u64,
    ) -> CtfResult<(Vec<BotBusEvent>, Option<BotVetoNotice>)> {
        Ok(self.bot_buses.get(challenge_id).map_or_else(
            || (Vec::new(), None),
            |state| (state.poll_bus(since_seq), state.pending_veto_for_slot(None)),
        ))
    }

    fn save_stage_plan(&self, challenge_id: &ChallengeId, plan: &StagePlan) -> CtfResult<()> {
        self.save_stage_plan_for_slot(challenge_id, None, plan)
    }

    fn save_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        plan: &StagePlan,
    ) -> CtfResult<()> {
        match slot_index {
            Some(idx) => {
                self.slot_stage_plans
                    .insert((challenge_id.clone(), idx), plan.clone());
            }
            None => {
                self.stage_plans.insert(challenge_id.clone(), plan.clone());
            }
        }
        let mut state = self.bot_buses.entry(challenge_id.clone()).or_default();
        let seq = state.last_seq.saturating_add(1);
        let stage_ids: Vec<&str> = plan.stages.iter().map(|s| s.stage_id.as_str()).collect();
        let mut payload = json!({
            "plan_id": plan.plan_id,
            "stages": stage_ids,
            "summary": format!("stage plan {} ({} stages)", plan.plan_id, plan.stages.len()),
        });
        if let Some(slot) = slot_index
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("slot_index"), json!(slot));
        }
        let event = BotBusEvent {
            seq,
            epoch: state.current_epoch,
            challenge_id: challenge_id.clone(),
            kind: String::from("stage_planned"),
            actor: String::from("mcp"),
            timestamp_unix: Utc::now().timestamp(),
            payload,
        };
        state.apply_event(event);
        Ok(())
    }

    fn get_stage_plan(&self, challenge_id: &ChallengeId) -> CtfResult<Option<StagePlan>> {
        self.get_stage_plan_for_slot(challenge_id, None)
    }

    fn get_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Option<StagePlan>> {
        if let Some(idx) = slot_index
            && let Some(plan) = self.slot_stage_plans.get(&(challenge_id.clone(), idx))
        {
            return Ok(Some(plan.clone()));
        }
        Ok(self.stage_plans.get(challenge_id).map(|v| v.clone()))
    }

    fn record_stage_witness(
        &self,
        challenge_id: &ChallengeId,
        record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        self.record_stage_witness_for_slot(challenge_id, None, record)
    }

    fn record_stage_witness_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        record: &StageWitnessRecord,
    ) -> CtfResult<()> {
        match slot_index {
            Some(idx) => {
                let mut map = self
                    .slot_stage_witnesses
                    .entry((challenge_id.clone(), idx))
                    .or_default();
                let preserve_existing = map
                    .get(&record.stage_id)
                    .is_some_and(|existing| existing.verified && !record.verified);
                if !preserve_existing {
                    map.insert(record.stage_id.clone(), record.clone());
                }
            }
            None => {
                let mut map = self
                    .stage_witnesses
                    .entry(challenge_id.clone())
                    .or_default();
                let preserve_existing = map
                    .get(&record.stage_id)
                    .is_some_and(|existing| existing.verified && !record.verified);
                if !preserve_existing {
                    map.insert(record.stage_id.clone(), record.clone());
                }
            }
        }
        if record.verified {
            let mut state = self.bot_buses.entry(challenge_id.clone()).or_default();
            let seq = state.last_seq.saturating_add(1);
            let summary = format!(
                "stage `{}` verified ({}, {} constraints, blake3={})",
                record.stage_id,
                record.kind.as_str(),
                record.checked_constraints,
                record.witness_blake3
            );
            let mut payload = json!({
                "fact": summary,
                "summary": summary,
                "stage_id": record.stage_id,
                "plan_id": record.plan_id,
                "task_id": record.task_id,
                "verifier_kind": record.kind,
                "checked_constraints": record.checked_constraints,
                "verdict_reason": record.reason,
                "witness_blake3": record.witness_blake3,
                "candidate_blake3": record.witness_blake3,
            });
            if let Some(slot) = slot_index
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert(String::from("slot_index"), json!(slot));
            }
            let event = BotBusEvent {
                seq,
                epoch: state.current_epoch,
                challenge_id: challenge_id.clone(),
                kind: String::from("stage_witness_verified"),
                actor: String::from("mcp"),
                timestamp_unix: Utc::now().timestamp(),
                payload,
            };
            state.apply_event(event);
        }
        Ok(())
    }

    fn list_stage_witnesses(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        self.list_stage_witnesses_for_slot(challenge_id, None)
    }

    fn list_stage_witnesses_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Vec<StageWitnessRecord>> {
        match slot_index {
            Some(idx) => Ok(self
                .slot_stage_witnesses
                .get(&(challenge_id.clone(), idx))
                .map_or_else(Vec::new, |map| map.values().cloned().collect())),
            None => Ok(self
                .stage_witnesses
                .get(challenge_id)
                .map_or_else(Vec::new, |map| map.values().cloned().collect())),
        }
    }

    fn get_playbook(&self, category: &str) -> CtfResult<Option<String>> {
        let trimmed = category.trim();
        if let Some(found) = self.playbooks.get(trimmed) {
            return Ok(Some(found.clone()));
        }
        let lower = trimmed.to_ascii_lowercase();
        Ok(self.playbooks.get(&lower).map(|v| v.clone()))
    }

    fn record_hypothesis_with_kind(
        &self,
        challenge_id: &ChallengeId,
        hypothesis: DisprovedHypothesis,
        kind: DisprovedKind,
    ) -> CtfResult<()> {
        self.hypothesis_kinds
            .insert((challenge_id.clone(), hypothesis.hypothesis.clone()), kind);
        self.record_hypothesis(challenge_id, hypothesis)
    }

    fn resolve_binary_blake3(
        &self,
        challenge_dir: &Path,
        binary_path: Option<&str>,
    ) -> CtfResult<Option<(String, String)>> {
        let clean_rel = binary_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(found) = self
            .binary_paths
            .get(&(challenge_dir.to_path_buf(), clean_rel.clone()))
        {
            return Ok(Some(found.clone()));
        }
        if let Some(found) = self.binary_paths.get(&(PathBuf::new(), clean_rel.clone())) {
            return Ok(Some(found.clone()));
        }
        if let Some(ref rel) = clean_rel
            && challenge_dir.is_dir()
            && let Ok(full) = validate_contained_rel_path(challenge_dir, Path::new(rel))
            && full.is_file()
        {
            let bytes = std::fs::read(&full)
                .map_err(|e| CtfError::io("read binary for blake3", e))?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            let name = full
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(rel.as_str())
                .to_owned();
            return Ok(Some((digest, name)));
        }
        Ok(None)
    }

    fn get_binary_analysis(&self, blake3: &str) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
        let Some(norm) = normalize_blake3_hex(blake3) else {
            return Ok(None);
        };
        Ok(self.binary_cache.get(&norm).map(|v| v.clone()))
    }

    fn put_binary_analysis(
        &self,
        mut entry: BinaryAnalysisCacheEntry,
    ) -> CtfResult<(BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome)> {
        entry.sanitize();
        if !validate_blake3_hex(&entry.blake3) {
            return Err(CtfError::validation(
                "blake3",
                "blake3 must be a 64-character hex digest",
            ));
        }
        let key = entry.blake3.clone();
        match self.binary_cache.get_mut(&key) {
            Some(mut existing) => {
                let outcome = existing.merge_from(&entry);
                Ok((existing.clone(), outcome))
            }
            None => {
                let outcome = BinaryCacheMergeOutcome {
                    created: true,
                    symbols_added: entry.symbols.len(),
                    gadgets_added: entry.gadgets.len(),
                    strings_added: entry.interesting_strings.len(),
                    seccomp_added: entry.seccomp_rules.len(),
                    notes_added: entry.notes.len(),
                };
                self.binary_cache.insert(key, entry.clone());
                Ok((entry, outcome))
            }
        }
    }
}

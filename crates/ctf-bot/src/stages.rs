use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{scrub_sensitive_text, validate_contained_rel_path};
use ctf_solver::escalate::{
    EscalateTask, FunctionContract, LocalWitnessContext, MAX_FORMAL_FILE_BYTES, PolicyMode,
    PreflightReport, PreflightSeverity, ReductionRole, StageNode, StagePlan, StageWitnessRecord,
    TaskManifest, VerifierKind, build_exec_receipt_from_verdict, canonical_blake3_hex,
    extract_solver_blake3, normalize_candidate_compat, preflight_formal_workspace,
    preflight_stage_plan, preflight_task_manifest, render_verified_exports_python,
    verify_output_fulfillment, verify_task_in_workspace,
};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::models::sanitize_path_segment;
use crate::stream::ToolReceipt;

pub const MAX_STAGE_SPEC_RETRIES: u32 = 2;
pub const MAX_STAGE_TRANSITIONS: u32 = 8;
pub const MAX_STAGE_DEAD_HOSTS: usize = 16;
const MAX_STAGE_LEDGER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 200;
const MAX_EXPORTS_PREVIEW_CHARS: usize = 400;

pub const fn is_pure_math_or_artifact_verifier(kind: VerifierKind) -> bool {
    match kind {
        VerifierKind::ModularLinear
        | VerifierKind::IntegerLinear
        | VerifierKind::XorSystem
        | VerifierKind::BooleanCnf
        | VerifierKind::NegacyclicProduct
        | VerifierKind::FiniteStateTrace
        | VerifierKind::UnivariateModularRoot
        | VerifierKind::PartialFactor
        | VerifierKind::RecurrenceTrace
        | VerifierKind::BitvectorSystem
        | VerifierKind::LatticeCvpSvp
        | VerifierKind::EccDlog
        | VerifierKind::ModularPowerDlog
        | VerifierKind::MultivariateModularPoly
        | VerifierKind::PythonRecipe
        | VerifierKind::ByteConstraint
        | VerifierKind::ForwardParity
        | VerifierKind::ChecksumPreimage
        | VerifierKind::PermutationInverse
        | VerifierKind::SpanReassembly
        | VerifierKind::FiniteFieldSystem => true,
        VerifierKind::LocalCommandWitness => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifiedStageWitness {
    pub stage_id: String,
    pub task_id: String,
    pub verifier_kind: VerifierKind,
    pub spec_blake3: String,
    pub candidate_blake3: String,
    pub checked_constraints: usize,
    pub verdict_reason: String,
    #[serde(default)]
    pub metrics: BTreeMap<String, String>,
    pub witness_relpath: String,
    pub summary: String,
    pub verified_at_unix: u64,
    #[serde(default)]
    pub source_slot: Option<usize>,
    #[serde(default)]
    pub instance_epoch_hash: Option<String>,
    #[serde(default)]
    pub instance_bound: bool,
    #[serde(default)]
    pub exports_preview: Option<String>,
    #[serde(default)]
    pub harness_relpath: Option<String>,
}

impl VerifiedStageWitness {
    pub fn canonical_digest(&self) -> String {
        let envelope = json!({
            "stage_id": self.stage_id,
            "task_id": self.task_id,
            "verifier_kind": self.verifier_kind,
            "spec_blake3": self.spec_blake3,
            "candidate_blake3": self.candidate_blake3,
        });
        canonical_blake3_hex(&envelope)
    }

    pub const fn survives_instance_rotation(&self) -> bool {
        is_pure_math_or_artifact_verifier(self.verifier_kind) && !self.instance_bound
    }

    pub fn solver_blake3(&self) -> Option<&str> {
        self.metrics
            .get("solver_blake3")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StageEpochInvalidation {
    pub rotated: bool,
    pub old_epoch_hash: Option<String>,
    pub new_epoch_hash: String,
    pub recorded_dead_host: Option<String>,
    pub invalidated_stages: Vec<String>,
    pub preserved_stages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapturedEscalateCall {
    pub task: EscalateTask,
    pub candidate: Value,
    #[serde(default)]
    pub stage_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageVerifyOutcome {
    Verified(Box<VerifiedStageWitness>),
    Rejected {
        reason: String,
        checked_constraints: usize,
        spec_blake3: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScannedStageCandidate {
    pub stage_id: String,
    pub candidate: Value,
    pub candidate_path: PathBuf,
    pub manifest: Option<TaskManifest>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScannedStageArtifacts {
    pub plans: Vec<StagePlan>,
    pub manifests: BTreeMap<String, TaskManifest>,
    pub candidates: Vec<ScannedStageCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalWorkspace {
    pub dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub task_md: PathBuf,
    pub task_json: PathBuf,
    pub copied_artifacts: Vec<String>,
    pub preflight: PreflightReport,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StageLedger {
    pub plan: Option<StagePlan>,
    pub witnesses: Vec<VerifiedStageWitness>,
    pub spec_retry_counts: BTreeMap<String, u32>,
    pub active_stage_id: Option<String>,
    pub stage_transitions: u32,
    #[serde(default)]
    pub formalizer_refinements: BTreeMap<String, u32>,
    #[serde(default)]
    pub stage_contracts: BTreeMap<String, FunctionContract>,
    #[serde(default)]
    pub clean_task_summary: Option<String>,
    #[serde(default)]
    pub instance_epoch_hash: Option<String>,
    #[serde(default)]
    pub instance_endpoint: Option<String>,
    #[serde(default)]
    pub dead_hosts: Vec<String>,
    #[serde(default)]
    pub failed_harness_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub failed_candidate_hashes: BTreeSet<String>,
    #[serde(default)]
    pub plan_epoch: u64,
    #[serde(default)]
    pub monolithic_fused: bool,
}

fn read_regular_bytes_nofollow(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    Some(buf)
}

fn read_regular_text_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    let buf = read_regular_bytes_nofollow(path, max_bytes)?;
    String::from_utf8(buf).ok()
}

fn normalize_blake3_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("blake3:")
        .or_else(|| trimmed.strip_prefix("BLAKE3:"))
        .unwrap_or(trimmed);
    stripped.trim().to_ascii_lowercase()
}

fn failed_candidate_key(stage_id: &str, spec_blake3: &str, candidate_hash: &str) -> String {
    format!(
        "{}:{}:{}",
        stage_id.trim().to_ascii_lowercase(),
        normalize_blake3_hex(spec_blake3),
        normalize_blake3_hex(candidate_hash)
    )
}

fn hash_contained_artifact_nofollow(root: &Path, raw_rel: &str) -> CtfResult<String> {
    let rel = Path::new(raw_rel.trim());
    let abs = validate_contained_rel_path(root, rel)?;
    ensure_no_symlink_in_rel_path(root, rel)?;
    let bytes = read_regular_bytes_nofollow(&abs, MAX_FORMAL_FILE_BYTES).ok_or_else(|| {
        CtfError::validation(
            "artifacts",
            format!("artifact `{raw_rel}` is missing, non-regular, symlink, or exceeds size cap"),
        )
    })?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

fn resolve_local_witness_harness_hash(
    worker_dir: &Path,
    task: &EscalateTask,
    normalized_candidate: &Value,
) -> Option<String> {
    if task.kind != VerifierKind::LocalCommandWitness {
        return None;
    }
    if let Some(cand_hash) = normalized_candidate
        .get("harness_blake3")
        .and_then(Value::as_str)
        .map(normalize_blake3_hex)
        .filter(|s| !s.is_empty())
    {
        return Some(cand_hash);
    }
    let rel = normalized_candidate
        .get("harness_relpath")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            task.spec
                .get("harness_relpath")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })?;
    hash_contained_artifact_nofollow(worker_dir, rel).ok()
}

fn read_regular_json_nofollow(path: &Path, max_bytes: u64) -> Option<Value> {
    let text = read_regular_text_nofollow(path, max_bytes)?;
    serde_json::from_str::<Value>(&text).ok()
}

fn extract_exports_preview(
    metrics: &BTreeMap<String, String>,
    candidate: &Value,
) -> Option<String> {
    let from_observed = metrics
        .get("observed_json")
        .or_else(|| metrics.get("observed_json_truncated"))
        .and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                let target = parsed
                    .get("exports")
                    .filter(|v| !v.is_null())
                    .or_else(|| parsed.get("candidate").filter(|v| !v.is_null()))
                    .unwrap_or(&parsed);
                serde_json::to_string(target).ok()
            } else {
                Some(trimmed.to_owned())
            }
        });
    let raw_preview = from_observed.or_else(|| {
        let non_empty = match candidate {
            Value::Null => false,
            Value::Object(m) => !m.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        non_empty
            .then(|| serde_json::to_string(candidate).ok())
            .flatten()
    })?;
    let scrubbed = scrub_sensitive_text(&raw_preview, None, None);
    let compact = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return None;
    }
    if compact.chars().count() <= MAX_EXPORTS_PREVIEW_CHARS {
        Some(compact)
    } else {
        let mut capped: String = compact
            .chars()
            .take(MAX_EXPORTS_PREVIEW_CHARS.saturating_sub(3))
            .collect();
        capped.push_str("...");
        Some(capped)
    }
}

fn compact_summary(stage_id: &str, kind: VerifierKind, reason: &str, checked: usize) -> String {
    let single_line: String = reason
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let raw = format!(
        "{stage_id} [{}] ({checked} checks): {single_line}",
        kind.as_str()
    );
    if raw.chars().count() <= MAX_SUMMARY_CHARS {
        raw
    } else {
        let mut out: String = raw.chars().take(MAX_SUMMARY_CHARS.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn preflight_error_summary(report: &PreflightReport) -> String {
    let errs: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.severity == PreflightSeverity::Error)
        .take(6)
        .map(|f| format!("{}: {} ({})", f.location, f.detail, f.rule))
        .collect();
    if errs.is_empty() {
        String::from("preflight failed")
    } else {
        errs.join("; ")
    }
}

impl StageLedger {
    pub fn ledger_path(slot_dir: &Path) -> PathBuf {
        slot_dir.join("stage_ledger.json")
    }

    pub fn load_or_default(slot_dir: &Path) -> Self {
        let path = Self::ledger_path(slot_dir);
        let Some(raw) = read_regular_text_nofollow(&path, MAX_STAGE_LEDGER_BYTES) else {
            return Self::default();
        };
        serde_json::from_str::<Self>(&raw).unwrap_or_default()
    }

    pub fn save(&self, slot_dir: &Path) -> CtfResult<PathBuf> {
        ensure_dir_mode(slot_dir, MODE_DIR_PRIVATE)?;
        let path = Self::ledger_path(slot_dir);
        let payload = serde_json::to_vec_pretty(self)
            .map_err(|e| CtfError::validation("stage_ledger", format!("serialize error: {e}")))?;
        AtomicFile::write_atomic_with_policy(
            &path,
            &payload,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        Ok(path)
    }

    pub fn set_plan(&mut self, plan: StagePlan) -> CtfResult<()> {
        let analysis = plan.validate_dag();
        if !analysis.valid {
            return Err(CtfError::validation(
                "stage_plan",
                format!("invalid stage DAG: {}", analysis.errors.join("; ")),
            ));
        }
        let report = preflight_stage_plan(&plan);
        if !report.ok {
            return Err(CtfError::validation(
                "stage_plan",
                format!(
                    "stage plan failed preflight: {}",
                    preflight_error_summary(&report)
                ),
            ));
        }
        self.plan = Some(plan);
        self.plan_epoch = self.plan_epoch.saturating_add(1);
        self.monolithic_fused = false;
        self.active_stage_id = self.next_ready_stage().map(|s| s.stage_id.clone());
        Ok(())
    }

    pub fn stage_by_id(&self, stage_id: &str) -> Option<&StageNode> {
        self.plan
            .as_ref()?
            .stages
            .iter()
            .find(|s| s.stage_id == stage_id)
    }

    pub fn witness_for_stage(&self, stage_id: &str) -> Option<&VerifiedStageWitness> {
        self.witnesses.iter().find(|w| w.stage_id == stage_id)
    }

    pub fn ready_stages(&self) -> Vec<&StageNode> {
        let Some(plan) = self.plan.as_ref() else {
            return Vec::new();
        };
        let analysis = plan.validate_dag();
        let verified_ids: BTreeSet<&str> = self
            .witnesses
            .iter()
            .map(|w| w.stage_id.as_str())
            .collect();
        let stage_map: BTreeMap<&str, &StageNode> = plan
            .stages
            .iter()
            .map(|s| (s.stage_id.as_str(), s))
            .collect();
        let mut ready = Vec::new();
        for sid in &analysis.topo_order {
            if verified_ids.contains(sid.as_str()) {
                continue;
            }
            if let Some(&node) = stage_map.get(sid.as_str())
                && node
                    .depends_on
                    .iter()
                    .all(|dep| dep.trim().is_empty() || verified_ids.contains(dep.trim()))
            {
                ready.push(node);
            }
        }
        ready
    }

    pub fn next_ready_stage(&self) -> Option<&StageNode> {
        self.ready_stages().into_iter().next()
    }

    pub fn clear_plan_for_monolithic(&mut self) {
        self.plan = None;
        self.active_stage_id = None;
        self.plan_epoch = self.plan_epoch.saturating_add(1);
        self.monolithic_fused = true;
    }

    pub fn remove_stale_disk_plan_files(slot_dir: &Path) {
        for plan_name in ["stage_plan.json", "stages.json"] {
            let _ = fs::remove_file(slot_dir.join(plan_name));
        }
    }

    pub fn active_plan_verified_count(&self) -> usize {
        let Some(ref plan) = self.plan else {
            return 0;
        };
        let verified_ids: BTreeSet<&str> = self
            .witnesses
            .iter()
            .map(|w| w.stage_id.as_str())
            .collect();
        plan.stages
            .iter()
            .filter(|s| verified_ids.contains(s.stage_id.as_str()))
            .count()
    }

    pub fn active_plan_witnesses(&self) -> Vec<VerifiedStageWitness> {
        if let Some(ref plan) = self.plan {
            let active_ids: BTreeSet<&str> = plan
                .stages
                .iter()
                .map(|s| s.stage_id.as_str())
                .collect();
            return self
                .witnesses
                .iter()
                .filter(|w| active_ids.contains(w.stage_id.as_str()))
                .cloned()
                .collect();
        }
        if self.monolithic_fused {
            return Vec::new();
        }
        self.witnesses.clone()
    }

    pub fn evict_witnesses(&mut self, stage_ids: &BTreeSet<String>) -> usize {
        if stage_ids.is_empty() {
            return 0;
        }
        let before = self.witnesses.len();
        self.witnesses
            .retain(|w| !stage_ids.contains(&w.stage_id));
        if let Some(ref active) = self.active_stage_id
            && stage_ids.contains(active)
        {
            self.active_stage_id = None;
        }
        before.saturating_sub(self.witnesses.len())
    }

    pub fn record_failed_candidate_hash(&mut self, hash: String) {
        let norm = normalize_blake3_hex(&hash);
        if !norm.is_empty() {
            self.failed_candidate_hashes.insert(norm);
        }
    }

    pub fn is_failed_candidate_hash(&self, hash: &str) -> bool {
        let norm = normalize_blake3_hex(hash);
        !norm.is_empty() && self.failed_candidate_hashes.contains(&norm)
    }

    pub fn all_verified(&self) -> bool {
        let Some(ref plan) = self.plan else {
            return false;
        };
        if plan.stages.is_empty() {
            return false;
        }
        let verified_ids: BTreeSet<&str> = self
            .witnesses
            .iter()
            .map(|w| w.stage_id.as_str())
            .collect();
        plan.stages
            .iter()
            .all(|s| verified_ids.contains(s.stage_id.as_str()))
    }

    pub fn has_verified_witnesses(&self) -> bool {
        !self.witnesses.is_empty()
    }

    pub fn can_retry_formal_spec(&self, spec_blake3: &str) -> bool {
        self.spec_retry_counts
            .get(spec_blake3)
            .copied()
            .unwrap_or(0)
            < MAX_STAGE_SPEC_RETRIES
    }

    pub fn record_spec_attempt(&mut self, spec_blake3: &str) -> u32 {
        let entry = self
            .spec_retry_counts
            .entry(spec_blake3.to_owned())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub fn reset_for_fresh_resume(&mut self) {
        self.stage_transitions = 0;
        self.spec_retry_counts.clear();
    }

    pub fn formalizer_refinement_count(&self, stage_id: &str) -> u32 {
        self.formalizer_refinements
            .get(stage_id.trim())
            .copied()
            .unwrap_or(0)
    }

    pub fn record_formalizer_refinement(&mut self, stage_id: &str) -> u32 {
        let key = stage_id.trim().to_owned();
        let entry = self.formalizer_refinements.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub fn set_stage_contract(&mut self, stage_id: impl Into<String>, contract: FunctionContract) {
        let key = stage_id.into().trim().to_owned();
        if !key.is_empty() {
            self.stage_contracts.insert(key, contract);
        }
    }

    pub fn stage_contract(&self, stage_id: &str) -> Option<&FunctionContract> {
        self.stage_contracts.get(stage_id.trim())
    }

    pub fn missing_dependencies(&self, stage_id: &str) -> Vec<String> {
        let Some(node) = self.stage_by_id(stage_id.trim()) else {
            return Vec::new();
        };
        let verified_ids: BTreeSet<&str> = self
            .witnesses
            .iter()
            .map(|w| w.stage_id.as_str())
            .collect();
        node.depends_on
            .iter()
            .map(|dep| dep.trim())
            .filter(|dep| !dep.is_empty() && !verified_ids.contains(*dep))
            .map(str::to_owned)
            .collect()
    }

    pub fn dependencies_satisfied(&self, stage_id: &str) -> bool {
        self.missing_dependencies(stage_id).is_empty()
    }

    pub fn reconcile_instance_epoch(
        &mut self,
        new_epoch_hash: &str,
        new_endpoint: &str,
    ) -> StageEpochInvalidation {
        let new_hash = new_epoch_hash.trim();
        let new_ep = new_endpoint.trim();
        if new_hash.is_empty() {
            return StageEpochInvalidation {
                rotated: false,
                old_epoch_hash: self.instance_epoch_hash.clone(),
                new_epoch_hash: String::new(),
                recorded_dead_host: None,
                invalidated_stages: Vec::new(),
                preserved_stages: self.witnesses.iter().map(|w| w.stage_id.clone()).collect(),
            };
        }
        if self.instance_epoch_hash.is_none() {
            self.instance_epoch_hash = Some(new_hash.to_owned());
            if !new_ep.is_empty() {
                self.instance_endpoint = Some(new_ep.to_owned());
            }
            return StageEpochInvalidation {
                rotated: false,
                old_epoch_hash: None,
                new_epoch_hash: new_hash.to_owned(),
                recorded_dead_host: None,
                invalidated_stages: Vec::new(),
                preserved_stages: self.witnesses.iter().map(|w| w.stage_id.clone()).collect(),
            };
        }
        if self.instance_epoch_hash.as_deref() == Some(new_hash) {
            if self
                .instance_endpoint
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                && !new_ep.is_empty()
            {
                self.instance_endpoint = Some(new_ep.to_owned());
            }
            return StageEpochInvalidation {
                rotated: false,
                old_epoch_hash: Some(new_hash.to_owned()),
                new_epoch_hash: new_hash.to_owned(),
                recorded_dead_host: None,
                invalidated_stages: Vec::new(),
                preserved_stages: self.witnesses.iter().map(|w| w.stage_id.clone()).collect(),
            };
        }

        let old_epoch_hash = self.instance_epoch_hash.replace(new_hash.to_owned());
        let prev_endpoint = self
            .instance_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut recorded_dead_host = None;
        if let Some(ref old_ep) = prev_endpoint
            && !old_ep.eq_ignore_ascii_case(new_ep)
        {
            if let Some(pos) = self
                .dead_hosts
                .iter()
                .position(|h| h.eq_ignore_ascii_case(old_ep))
            {
                self.dead_hosts.remove(pos);
            }
            while self.dead_hosts.len() >= MAX_STAGE_DEAD_HOSTS {
                self.dead_hosts.remove(0);
            }
            self.dead_hosts.push(old_ep.clone());
            recorded_dead_host = Some(old_ep.clone());
        }
        self.instance_endpoint = (!new_ep.is_empty()).then(|| new_ep.to_owned());

        let mut invalidated_set: BTreeSet<String> = self
            .witnesses
            .iter()
            .filter(|w| !w.survives_instance_rotation())
            .map(|w| w.stage_id.clone())
            .collect();

        if let Some(ref plan) = self.plan {
            loop {
                let mut changed = false;
                for node in &plan.stages {
                    if invalidated_set.contains(&node.stage_id) {
                        continue;
                    }
                    let dep_invalidated = node
                        .depends_on
                        .iter()
                        .any(|dep| invalidated_set.contains(dep.trim()));
                    if dep_invalidated {
                        invalidated_set.insert(node.stage_id.clone());
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
        }

        let mut invalidated_specs: BTreeSet<String> = BTreeSet::new();
        for w in &self.witnesses {
            if invalidated_set.contains(&w.stage_id) {
                invalidated_specs.insert(w.spec_blake3.clone());
            }
        }
        if let Some(ref plan) = self.plan {
            for node in &plan.stages {
                if invalidated_set.contains(&node.stage_id)
                    || !is_pure_math_or_artifact_verifier(node.task.kind)
                {
                    invalidated_specs
                        .insert(TaskManifest::from_escalate_task(&node.task).spec_blake3());
                }
            }
        }
        for spec_hash in &invalidated_specs {
            self.spec_retry_counts.remove(spec_hash);
        }
        for stage_id in &invalidated_set {
            if let Some(old_h) = self.failed_harness_hashes.remove(stage_id) {
                self.failed_candidate_hashes.remove(&normalize_blake3_hex(&old_h));
            }
            let prefix = format!("{}:", stage_id.trim().to_ascii_lowercase());
            self.failed_candidate_hashes
                .retain(|entry| !entry.starts_with(&prefix));
        }

        self.witnesses
            .retain(|w| !invalidated_set.contains(&w.stage_id));
        let preserved_stages: Vec<String> = self
            .witnesses
            .iter()
            .map(|w| w.stage_id.clone())
            .collect();
        let invalidated_stages: Vec<String> = invalidated_set.into_iter().collect();
        self.active_stage_id = self.next_ready_stage().map(|s| s.stage_id.clone());

        StageEpochInvalidation {
            rotated: true,
            old_epoch_hash,
            new_epoch_hash: new_hash.to_owned(),
            recorded_dead_host,
            invalidated_stages,
            preserved_stages,
        }
    }

    pub fn seed_from_persisted(
        &mut self,
        plan: Option<StagePlan>,
        records: &[StageWitnessRecord],
    ) -> usize {
        if self.plan.is_none()
            && let Some(p) = plan
        {
            let _ = self.set_plan(p);
        }
        let mut seeded = 0usize;
        for rec in records {
            if !rec.verified {
                continue;
            }
            let sid = rec.stage_id.trim();
            if sid.is_empty() || self.witness_for_stage(sid).is_some() {
                continue;
            }
            let spec_blake3 = self
                .stage_by_id(sid)
                .map(|node| TaskManifest::from_escalate_task(&node.task).spec_blake3())
                .unwrap_or_else(|| rec.witness_blake3.clone());
            let safe_id = sanitize_path_segment(sid, "stage");
            let exports_preview = extract_exports_preview(&rec.metrics, &rec.witness);
            let harness_relpath = rec
                .metrics
                .get("harness_relpath")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    rec.exec_receipt
                        .as_ref()
                        .map(|er| er.harness_relpath.trim().to_owned())
                        .filter(|s| !s.is_empty())
                });
            let witness = VerifiedStageWitness {
                stage_id: sid.to_owned(),
                task_id: rec.task_id.clone(),
                verifier_kind: rec.kind,
                spec_blake3,
                candidate_blake3: rec.witness_blake3.clone(),
                checked_constraints: rec.checked_constraints,
                verdict_reason: rec.reason.clone(),
                metrics: rec.metrics.clone(),
                witness_relpath: format!("stages/{safe_id}/witness.json"),
                summary: compact_summary(sid, rec.kind, &rec.reason, rec.checked_constraints),
                verified_at_unix: u64::try_from(rec.verified_at_unix).unwrap_or(0),
                source_slot: None,
                instance_epoch_hash: self.instance_epoch_hash.clone(),
                instance_bound: !is_pure_math_or_artifact_verifier(rec.kind),
                exports_preview,
                harness_relpath,
            };
            if self.record_verified_witness(witness) {
                seeded = seeded.saturating_add(1);
            }
        }
        let should_advance_active = match self.active_stage_id.as_deref() {
            None => true,
            Some(active) => self.witness_for_stage(active).is_some(),
        };
        if should_advance_active {
            self.active_stage_id = self.next_ready_stage().map(|s| s.stage_id.clone());
        }
        seeded
    }

    pub fn record_verified_witness(&mut self, witness: VerifiedStageWitness) -> bool {
        let digest = witness.canonical_digest();
        if self
            .witnesses
            .iter()
            .any(|existing| existing.canonical_digest() == digest)
        {
            return false;
        }
        let verified_stage_id = witness.stage_id.clone();
        if let Some(pos) = self
            .witnesses
            .iter()
            .position(|existing| existing.stage_id == verified_stage_id)
        {
            if let Some(slot) = self.witnesses.get_mut(pos) {
                *slot = witness;
            }
        } else {
            self.witnesses.push(witness);
        }
        let should_advance_active = match self.active_stage_id.as_deref() {
            None => true,
            Some(active) => {
                active == verified_stage_id || self.witness_for_stage(active).is_some()
            }
        };
        if should_advance_active {
            self.active_stage_id = self.next_ready_stage().map(|s| s.stage_id.clone());
        }
        true
    }

    pub fn verify_and_persist_candidate(
        &mut self,
        slot_dir: &Path,
        slot_index: Option<usize>,
        stage_id: &str,
        task: &EscalateTask,
        candidate: &Value,
    ) -> CtfResult<StageVerifyOutcome> {
        let ctx = LocalWitnessContext {
            worker_dir: slot_dir,
            challenge_dir: None,
        };
        self.verify_and_persist_candidate_with_receipts(
            &ctx, slot_index, stage_id, task, candidate, None,
        )
    }

    pub fn verify_and_persist_candidate_with_receipts(
        &mut self,
        ctx: &LocalWitnessContext<'_>,
        slot_index: Option<usize>,
        stage_id: &str,
        task: &EscalateTask,
        candidate: &Value,
        receipts: Option<&[ToolReceipt]>,
    ) -> CtfResult<StageVerifyOutcome> {
        let trimmed_stage_id = stage_id.trim();
        let effective_stage_id = if trimmed_stage_id.is_empty() {
            task.id.as_str()
        } else {
            trimmed_stage_id
        };
        let manifest = TaskManifest::from_escalate_task(task);
        let spec_blake3 = manifest.spec_blake3();
        let normalized_candidate = normalize_candidate_compat(task.kind, candidate);

        if self.plan.is_some()
            && self.stage_by_id(effective_stage_id).is_none()
            && effective_stage_id.starts_with("test_")
        {
            return Ok(StageVerifyOutcome::Rejected {
                reason: format!(
                    "unplanned_test_stage: stage `{effective_stage_id}` is not in the active plan"
                ),
                checked_constraints: 0,
                spec_blake3,
            });
        }

        let missing_deps = self.missing_dependencies(effective_stage_id);
        if !missing_deps.is_empty() {
            return Ok(StageVerifyOutcome::Rejected {
                reason: format!(
                    "dependency_unverified: stage `{effective_stage_id}` requires verified dependencies [{}]",
                    missing_deps.join(", ")
                ),
                checked_constraints: 0,
                spec_blake3,
            });
        }

        let stage_node = self.stage_by_id(effective_stage_id).cloned();

        if let Some(receipt_slice) = receipts {
            if let Some(claimed_id) = normalized_candidate
                .get("receipt_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let valid_claimed = receipt_slice.iter().any(|r| {
                    r.id == claimed_id && !r.is_echo_only && r.exit_code.unwrap_or(0) == 0
                });
                if !valid_claimed {
                    self.record_spec_attempt(&spec_blake3);
                    let _ = self.save(ctx.worker_dir);
                    return Ok(StageVerifyOutcome::Rejected {
                        reason: format!(
                            "unverified_execution: claimed receipt_id `{claimed_id}` is missing, echo-only, or failed"
                        ),
                        checked_constraints: 0,
                        spec_blake3,
                    });
                }
            }

            let requires_receipt = task.kind == VerifierKind::ForwardParity
                || (stage_node
                    .as_ref()
                    .and_then(|n| n.exec_witness.as_ref())
                    .is_some()
                    && task.kind != VerifierKind::LocalCommandWitness);
            if requires_receipt {
                let expected_exit = stage_node
                    .as_ref()
                    .and_then(|n| n.exec_witness.as_ref())
                    .and_then(|ew| ew.expected_exit_code)
                    .unwrap_or(0);
                let has_grounded_exec = receipt_slice.iter().any(|r| {
                    r.tool_name == "run_command"
                        && !r.is_echo_only
                        && r.exit_code.unwrap_or(0) == expected_exit
                });
                if !has_grounded_exec {
                    self.record_spec_attempt(&spec_blake3);
                    let _ = self.save(ctx.worker_dir);
                    return Ok(StageVerifyOutcome::Rejected {
                        reason: format!(
                            "unverified_execution: stage `{effective_stage_id}` requires a non-echo run_command receipt with exit_code={expected_exit}"
                        ),
                        checked_constraints: 0,
                        spec_blake3,
                    });
                }
            }
        }

        let mut artifact_digests: BTreeMap<String, String> = BTreeMap::new();
        if let Some(ref node) = stage_node {
            if let Some(ref ew) = node.exec_witness {
                for art_rel in &ew.required_artifacts {
                    match hash_contained_artifact_nofollow(ctx.worker_dir, art_rel) {
                        Ok(digest) => {
                            artifact_digests.insert(art_rel.clone(), digest);
                        }
                        Err(err) => {
                            self.record_spec_attempt(&spec_blake3);
                            let _ = self.save(ctx.worker_dir);
                            return Ok(StageVerifyOutcome::Rejected {
                                reason: format!(
                                    "exec_witness required artifact `{art_rel}` check failed: {err}"
                                ),
                                checked_constraints: 0,
                                spec_blake3,
                            });
                        }
                    }
                }
                if let Some(ref hrel) = ew.harness_relpath {
                    match hash_contained_artifact_nofollow(ctx.worker_dir, hrel) {
                        Ok(digest) => {
                            artifact_digests.insert(hrel.clone(), digest);
                        }
                        Err(err) => {
                            self.record_spec_attempt(&spec_blake3);
                            let _ = self.save(ctx.worker_dir);
                            return Ok(StageVerifyOutcome::Rejected {
                                reason: format!(
                                    "exec_witness harness `{hrel}` check failed: {err}"
                                ),
                                checked_constraints: 0,
                                spec_blake3,
                            });
                        }
                    }
                }
            }
            if let Some(ref expected_raw) = node.artifact_blake3 {
                let expected = normalize_blake3_hex(expected_raw);
                if let Some(cand_b3) = normalized_candidate
                    .get("artifact_blake3")
                    .and_then(Value::as_str)
                    .map(normalize_blake3_hex)
                    .filter(|s| !s.is_empty())
                    && cand_b3 != expected
                {
                    self.record_spec_attempt(&spec_blake3);
                    let _ = self.save(ctx.worker_dir);
                    return Ok(StageVerifyOutcome::Rejected {
                        reason: format!(
                            "artifact_blake3 mismatch: candidate `{cand_b3}` != stage expected `{expected}`"
                        ),
                        checked_constraints: 0,
                        spec_blake3,
                    });
                }
                if !artifact_digests.is_empty() {
                    let matched = artifact_digests
                        .values()
                        .any(|d| d.eq_ignore_ascii_case(&expected));
                    if !matched {
                        self.record_spec_attempt(&spec_blake3);
                        let _ = self.save(ctx.worker_dir);
                        return Ok(StageVerifyOutcome::Rejected {
                            reason: format!(
                                "artifact_blake3 mismatch: on-disk exec_witness artifacts do not match expected `{expected}`"
                            ),
                            checked_constraints: 0,
                            spec_blake3,
                        });
                    }
                } else if let Some(cand_rel) = normalized_candidate
                    .get("artifact_relpath")
                    .or_else(|| normalized_candidate.get("harness_relpath"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match hash_contained_artifact_nofollow(ctx.worker_dir, cand_rel) {
                        Ok(digest) if digest.eq_ignore_ascii_case(&expected) => {
                            artifact_digests.insert(cand_rel.to_owned(), digest);
                        }
                        Ok(digest) => {
                            self.record_spec_attempt(&spec_blake3);
                            let _ = self.save(ctx.worker_dir);
                            return Ok(StageVerifyOutcome::Rejected {
                                reason: format!(
                                    "artifact_blake3 mismatch for `{cand_rel}`: computed `{digest}` != expected `{expected}`"
                                ),
                                checked_constraints: 0,
                                spec_blake3,
                            });
                        }
                        Err(err) => {
                            self.record_spec_attempt(&spec_blake3);
                            let _ = self.save(ctx.worker_dir);
                            return Ok(StageVerifyOutcome::Rejected {
                                reason: format!(
                                    "artifact_blake3 verification failed for `{cand_rel}`: {err}"
                                ),
                                checked_constraints: 0,
                                spec_blake3,
                            });
                        }
                    }
                }
            }
        }

        let local_harness_hash =
            resolve_local_witness_harness_hash(ctx.worker_dir, task, &normalized_candidate);
        let candidate_blake3 = canonical_blake3_hex(&normalized_candidate);

        let verdict = match verify_task_in_workspace(task, &normalized_candidate, ctx) {
            Ok(v) => v,
            Err(err) => {
                self.record_spec_attempt(&spec_blake3);
                if let Some(ref h) = local_harness_hash {
                    self.failed_harness_hashes
                        .insert(effective_stage_id.to_owned(), h.clone());
                    self.record_failed_candidate_hash(failed_candidate_key(
                        effective_stage_id,
                        &spec_blake3,
                        h,
                    ));
                } else if is_pure_math_or_artifact_verifier(task.kind) {
                    self.record_failed_candidate_hash(failed_candidate_key(
                        effective_stage_id,
                        &spec_blake3,
                        &candidate_blake3,
                    ));
                }
                let _ = self.save(ctx.worker_dir);
                return Ok(StageVerifyOutcome::Rejected {
                    reason: err.to_string(),
                    checked_constraints: 0,
                    spec_blake3,
                });
            }
        };

        if !verdict.verified {
            self.record_spec_attempt(&spec_blake3);
            if let Some(ref h) = local_harness_hash {
                self.failed_harness_hashes
                    .insert(effective_stage_id.to_owned(), h.clone());
                self.record_failed_candidate_hash(failed_candidate_key(
                    effective_stage_id,
                    &spec_blake3,
                    h,
                ));
            } else if is_pure_math_or_artifact_verifier(task.kind) {
                self.record_failed_candidate_hash(failed_candidate_key(
                    effective_stage_id,
                    &spec_blake3,
                    &candidate_blake3,
                ));
            }
            let _ = self.save(ctx.worker_dir);
            return Ok(StageVerifyOutcome::Rejected {
                reason: verdict.reason,
                checked_constraints: verdict.checked_constraints,
                spec_blake3,
            });
        }

        let mut exec_receipt = build_exec_receipt_from_verdict(&verdict);
        if let Some(ref mut er) = exec_receipt
            && !artifact_digests.is_empty()
        {
            er.artifact_digests = artifact_digests.clone();
        }
        if let Some(ew) = stage_node.as_ref().and_then(|n| n.exec_witness.as_ref())
            && let Some(ref er) = exec_receipt
        {
            if let Some(ref exp_runner) = ew.runner
                && er.runner != exp_runner.trim()
            {
                self.record_spec_attempt(&spec_blake3);
                let _ = self.save(ctx.worker_dir);
                return Ok(StageVerifyOutcome::Rejected {
                    reason: format!(
                        "exec_witness runner mismatch: observed `{}` != expected `{}`",
                        er.runner,
                        exp_runner.trim()
                    ),
                    checked_constraints: verdict.checked_constraints,
                    spec_blake3,
                });
            }
            if let Some(ref exp_harness) = ew.harness_relpath
                && er.harness_relpath != exp_harness.trim()
            {
                self.record_spec_attempt(&spec_blake3);
                let _ = self.save(ctx.worker_dir);
                return Ok(StageVerifyOutcome::Rejected {
                    reason: format!(
                        "exec_witness harness_relpath mismatch: observed `{}` != expected `{}`",
                        er.harness_relpath,
                        exp_harness.trim()
                    ),
                    checked_constraints: verdict.checked_constraints,
                    spec_blake3,
                });
            }
            if let Some(exp_code) = ew.expected_exit_code
                && er.exit_code != exp_code
            {
                self.record_spec_attempt(&spec_blake3);
                let _ = self.save(ctx.worker_dir);
                return Ok(StageVerifyOutcome::Rejected {
                    reason: format!(
                        "exec_witness exit_code mismatch: observed {} != expected {exp_code}",
                        er.exit_code
                    ),
                    checked_constraints: verdict.checked_constraints,
                    spec_blake3,
                });
            }
        }

        let observed_exports_val = verdict
            .metrics
            .get("observed_json")
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .unwrap_or_else(|| normalized_candidate.clone());
        let extracted_solver_hash =
            extract_solver_blake3(&observed_exports_val, &normalized_candidate);
        if let Some(ref node) = stage_node {
            let expected_toy_hash = match &node.reduction {
                Some(ReductionRole::LiftTarget { toy_stage_id, .. }) => self
                    .witnesses
                    .iter()
                    .find(|w| w.stage_id == *toy_stage_id)
                    .and_then(VerifiedStageWitness::solver_blake3),
                _ => None,
            };
            if let Err((_, reason)) = verify_output_fulfillment(
                node,
                &observed_exports_val,
                &normalized_candidate,
                expected_toy_hash,
            ) {
                self.record_spec_attempt(&spec_blake3);
                let _ = self.save(ctx.worker_dir);
                return Ok(StageVerifyOutcome::Rejected {
                    reason,
                    checked_constraints: verdict.checked_constraints,
                    spec_blake3,
                });
            }
        }

        let safe_id = sanitize_path_segment(effective_stage_id, "stage");
        let stages_root = ctx.worker_dir.join("stages");
        let stage_dir = stages_root.join(&safe_id);
        ensure_dir_mode(&stages_root, MODE_DIR_PRIVATE)?;
        ensure_dir_mode(&stage_dir, MODE_DIR_PRIVATE)?;

        let witness_relpath = format!("stages/{safe_id}/witness.json");
        let witness_path = stage_dir.join("witness.json");
        let verified_at_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        let summary = compact_summary(
            effective_stage_id,
            task.kind,
            &verdict.reason,
            verdict.checked_constraints,
        );

        let mut merged_metrics = verdict.metrics.clone();
        for (art_rel, digest) in &artifact_digests {
            merged_metrics.insert(format!("artifact_blake3:{art_rel}"), digest.clone());
        }
        if let Some(ref s_hash) = extracted_solver_hash {
            merged_metrics.insert(String::from("solver_blake3"), s_hash.clone());
        }
        let exports_preview = extract_exports_preview(&verdict.metrics, &normalized_candidate);
        let harness_relpath = verdict
            .metrics
            .get("harness_relpath")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                task.spec
                    .get("harness_relpath")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| {
                stage_node
                    .as_ref()
                    .and_then(|n| n.exec_witness.as_ref())
                    .and_then(|ew| ew.harness_relpath.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });

        let witness = VerifiedStageWitness {
            stage_id: effective_stage_id.to_owned(),
            task_id: task.id.clone(),
            verifier_kind: task.kind,
            spec_blake3: spec_blake3.clone(),
            candidate_blake3: candidate_blake3.clone(),
            checked_constraints: verdict.checked_constraints,
            verdict_reason: verdict.reason.clone(),
            metrics: merged_metrics,
            witness_relpath: witness_relpath.clone(),
            summary,
            verified_at_unix,
            source_slot: slot_index,
            instance_epoch_hash: self.instance_epoch_hash.clone(),
            instance_bound: !is_pure_math_or_artifact_verifier(task.kind),
            exports_preview,
            harness_relpath,
        };

        let mut disk_payload = json!({
            "stage_id": witness.stage_id,
            "task_id": witness.task_id,
            "verifier_kind": witness.verifier_kind,
            "spec_blake3": witness.spec_blake3,
            "candidate_blake3": witness.candidate_blake3,
            "checked_constraints": witness.checked_constraints,
            "verdict_reason": witness.verdict_reason,
            "metrics": witness.metrics,
            "witness_relpath": witness.witness_relpath,
            "summary": witness.summary,
            "verified_at_unix": witness.verified_at_unix,
            "source_slot": witness.source_slot,
            "instance_epoch_hash": witness.instance_epoch_hash,
            "instance_bound": witness.instance_bound,
            "exports_preview": witness.exports_preview,
            "harness_relpath": witness.harness_relpath,
            "canonical_digest": witness.canonical_digest(),
            "candidate": normalized_candidate,
        });
        if let Some(ref er) = exec_receipt
            && let Some(obj) = disk_payload.as_object_mut()
        {
            obj.insert(String::from("exec_receipt"), json!(er));
        }
        let encoded = serde_json::to_vec_pretty(&disk_payload)
            .map_err(|e| CtfError::validation("stage_witness", format!("serialize error: {e}")))?;
        AtomicFile::write_atomic_with_policy(
            &witness_path,
            &encoded,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;
        if let Ok(exp_bytes) = serde_json::to_vec_pretty(&observed_exports_val) {
            let _ = AtomicFile::write_atomic_with_policy(
                &stage_dir.join("exports.json"),
                &exp_bytes,
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            );
        }

        if let Some(old_h) = self.failed_harness_hashes.remove(effective_stage_id) {
            self.failed_candidate_hashes
                .remove(&normalize_blake3_hex(&old_h));
        }
        let stage_prefix = format!("{}:", effective_stage_id.to_ascii_lowercase());
        self.failed_candidate_hashes
            .retain(|entry| !entry.starts_with(&stage_prefix));
        self.record_verified_witness(witness.clone());
        write_verified_exports_python_bundle(ctx.worker_dir, &self.witnesses);
        self.save(ctx.worker_dir)?;
        Ok(StageVerifyOutcome::Verified(Box::new(witness)))
    }

    pub fn scan_on_disk_plans_and_candidates(slot_dir: &Path) -> ScannedStageArtifacts {
        let mut out = ScannedStageArtifacts::default();
        for plan_name in ["stage_plan.json", "stages.json"] {
            let plan_path = slot_dir.join(plan_name);
            if let Some(val) = read_regular_json_nofollow(&plan_path, MAX_STAGE_LEDGER_BYTES)
                && let Some(plan) = StagePlan::from_value_compat(&val)
                    .ok()
                    .or_else(|| serde_json::from_value::<StagePlan>(val).ok())
            {
                out.plans.push(plan);
            }
        }

        let persisted_ledger = Self::load_or_default(slot_dir);

        let stages_dir = slot_dir.join("stages");
        if let Ok(meta) = fs::symlink_metadata(&stages_dir)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
            && let Ok(entries) = fs::read_dir(&stages_dir)
        {
            let mut stage_dirs: Vec<(String, PathBuf)> = Vec::new();
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                let Ok(em) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if em.file_type().is_symlink() || !em.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name().to_string_lossy().into_owned();
                if dir_name.starts_with('.') {
                    continue;
                }
                stage_dirs.push((dir_name, path));
            }
            stage_dirs.sort_by(|a, b| a.0.cmp(&b.0));

            for (dir_name, dir_path) in stage_dirs {
                let manifest_opt = read_regular_json_nofollow(
                    &dir_path.join("manifest.json"),
                    MAX_FORMAL_FILE_BYTES,
                )
                .and_then(|val| TaskManifest::from_value_compat(&val).ok());
                let stage_id = manifest_opt
                    .as_ref()
                    .map(|m| m.id.clone())
                    .unwrap_or(dir_name);
                if let Some(ref manifest) = manifest_opt {
                    out.manifests.insert(stage_id.clone(), manifest.clone());
                }

                let candidate_paths = [
                    dir_path.join("candidate.json"),
                    dir_path.join("formal").join("candidate.json"),
                ];
                for cand_path in candidate_paths {
                    if let Some(candidate) =
                        read_regular_json_nofollow(&cand_path, MAX_FORMAL_FILE_BYTES)
                    {
                        let raw_hash = canonical_blake3_hex(&candidate);
                        let failed_scoped = manifest_opt
                            .as_ref()
                            .map(|m| (m.kind, m.spec_blake3()))
                            .or_else(|| {
                                persisted_ledger.stage_by_id(&stage_id).map(|n| {
                                    (n.task.kind, TaskManifest::from_escalate_task(&n.task).spec_blake3())
                                })
                            })
                            .is_some_and(|(kind, spec_b3)| {
                                let norm = normalize_candidate_compat(kind, &candidate);
                                let norm_hash = canonical_blake3_hex(&norm);
                                persisted_ledger.is_failed_candidate_hash(&norm_hash)
                                    || persisted_ledger.is_failed_candidate_hash(
                                        &failed_candidate_key(&stage_id, &spec_b3, &norm_hash),
                                    )
                            });
                        if persisted_ledger.is_failed_candidate_hash(&raw_hash) || failed_scoped {
                            continue;
                        }
                        out.candidates.push(ScannedStageCandidate {
                            stage_id: stage_id.clone(),
                            candidate,
                            candidate_path: cand_path,
                            manifest: manifest_opt.clone(),
                        });
                    }
                }
            }
        }

        let verified_ids: BTreeSet<&str> = persisted_ledger
            .witnesses
            .iter()
            .map(|w| w.stage_id.as_str())
            .collect();
        let mut seen_candidate_stages: BTreeSet<String> = out
            .candidates
            .iter()
            .map(|c| c.stage_id.clone())
            .collect();
        let mut synth_candidates: Vec<ScannedStageCandidate> = Vec::new();
        for plan in persisted_ledger.plan.iter().chain(out.plans.iter()) {
            for (stage_idx, node) in plan.stages.iter().enumerate() {
                if verified_ids.contains(node.stage_id.as_str())
                    || seen_candidate_stages.contains(&node.stage_id)
                {
                    continue;
                }
                let safe_id = sanitize_path_segment(&node.stage_id, "subtask");
                if node.task.kind == VerifierKind::LocalCommandWitness {
                    let idx = stage_idx.saturating_add(1);
                    let mut probe_rels: Vec<String> = Vec::with_capacity(5);
                    if let Some(explicit) = node
                        .task
                        .spec
                        .get("harness_relpath")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        probe_rels.push(explicit.to_owned());
                    }
                    for fallback in [
                        format!("scratch/verify_{safe_id}.py"),
                        format!("scratch/stage_{safe_id}.py"),
                        format!("scratch/stage_{idx}.py"),
                        format!("scratch/{safe_id}.py"),
                    ] {
                        if !probe_rels.iter().any(|existing| existing == &fallback) {
                            probe_rels.push(fallback);
                        }
                    }
                    for probe_rel in probe_rels {
                        let rel_path = Path::new(&probe_rel);
                        let Ok(abs) = validate_contained_rel_path(slot_dir, rel_path) else {
                            continue;
                        };
                        if ensure_no_symlink_in_rel_path(slot_dir, rel_path).is_err() {
                            continue;
                        }
                        let Some(bytes) = read_regular_bytes_nofollow(&abs, MAX_FORMAL_FILE_BYTES)
                        else {
                            continue;
                        };
                        if bytes.is_empty() {
                            continue;
                        }
                        let script_hash = blake3::hash(&bytes).to_hex().to_string();
                        let mut manifest = out
                            .manifests
                            .get(&node.stage_id)
                            .cloned()
                            .unwrap_or_else(|| TaskManifest::from_escalate_task(&node.task));
                        if let Some(spec_obj) = manifest.spec.as_object_mut() {
                            spec_obj.insert(
                                String::from("harness_relpath"),
                                Value::String(probe_rel.clone()),
                            );
                        }
                        let spec_b3 = manifest.spec_blake3();
                        if persisted_ledger
                            .failed_harness_hashes
                            .get(&node.stage_id)
                            .is_some_and(|failed| failed == &script_hash)
                            || persisted_ledger.is_failed_candidate_hash(&script_hash)
                            || persisted_ledger.is_failed_candidate_hash(&failed_candidate_key(
                                &node.stage_id,
                                &spec_b3,
                                &script_hash,
                            ))
                        {
                            continue;
                        }
                        seen_candidate_stages.insert(node.stage_id.clone());
                        synth_candidates.push(ScannedStageCandidate {
                            stage_id: node.stage_id.clone(),
                            candidate: json!({
                                "harness_relpath": probe_rel,
                                "harness_blake3": script_hash,
                            }),
                            candidate_path: abs,
                            manifest: Some(manifest),
                        });
                        break;
                    }
                } else {
                    let node_spec_b3 = out
                        .manifests
                        .get(&node.stage_id)
                        .map(TaskManifest::spec_blake3)
                        .unwrap_or_else(|| TaskManifest::from_escalate_task(&node.task).spec_blake3());
                    for alias_rel in [
                        format!("scratch/stage_{safe_id}.json"),
                        format!("scratch/verify_{safe_id}.json"),
                    ] {
                        let rel_path = Path::new(&alias_rel);
                        let Ok(abs) = validate_contained_rel_path(slot_dir, rel_path) else {
                            continue;
                        };
                        if ensure_no_symlink_in_rel_path(slot_dir, rel_path).is_err() {
                            continue;
                        }
                        if let Some(candidate) =
                            read_regular_json_nofollow(&abs, MAX_FORMAL_FILE_BYTES)
                        {
                            let raw_hash = canonical_blake3_hex(&candidate);
                            let norm = normalize_candidate_compat(node.task.kind, &candidate);
                            let norm_hash = canonical_blake3_hex(&norm);
                            if persisted_ledger.is_failed_candidate_hash(&raw_hash)
                                || persisted_ledger.is_failed_candidate_hash(&norm_hash)
                                || persisted_ledger.is_failed_candidate_hash(&failed_candidate_key(
                                    &node.stage_id,
                                    &node_spec_b3,
                                    &norm_hash,
                                ))
                            {
                                continue;
                            }
                            seen_candidate_stages.insert(node.stage_id.clone());
                            synth_candidates.push(ScannedStageCandidate {
                                stage_id: node.stage_id.clone(),
                                candidate,
                                candidate_path: abs,
                                manifest: out.manifests.get(&node.stage_id).cloned(),
                            });
                            break;
                        }
                    }
                }
            }
        }
        out.candidates.extend(synth_candidates);

        out
    }
}

fn ensure_no_symlink_in_rel_path(root: &Path, rel: &Path) -> CtfResult<()> {
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                current.push(seg);
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    CtfError::io(format!("stat artifact {}", current.display()), e)
                })?;
                if meta.file_type().is_symlink() {
                    return Err(CtfError::validation(
                        "artifacts",
                        format!("symlink artifact `{}` is forbidden", rel.display()),
                    ));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    "artifacts",
                    format!("artifact path `{}` escapes workspace", rel.display()),
                ));
            }
        }
    }
    Ok(())
}

fn render_formal_task_markdown(manifest: &TaskManifest, copied_artifacts: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Formal Verification Stage: {}\n\n", manifest.id));
    out.push_str("## Objective\n");
    out.push_str(&format!("- Task ID: `{}`\n", manifest.id));
    out.push_str(&format!("- Domain: `{}`\n", manifest.domain));
    out.push_str(&format!("- Verifier Kind: `{}`\n", manifest.kind.as_str()));
    let policy_label = match manifest.policy {
        PolicyMode::TruthfulQuarantine => "truthful_quarantine",
        PolicyMode::StrictMathOnly => "strict_math_only",
    };
    out.push_str(&format!("- Policy Mode: `{policy_label}`\n"));
    if let Some(ref desc) = manifest.description
        && !desc.trim().is_empty()
    {
        out.push_str(&format!("- Summary: {}\n", desc.trim()));
    }
    if let Some(ref contract) = manifest.contract {
        out.push_str("\n## Mathematical Contract\n");
        if !contract.inputs.is_empty() {
            out.push_str("- Inputs:\n");
            for inp in &contract.inputs {
                match inp.bounds.as_deref() {
                    Some(b) if !b.trim().is_empty() => {
                        out.push_str(&format!(
                            "  - `{}` ({}, bounds: {})\n",
                            inp.name, inp.domain, b
                        ));
                    }
                    _ => {
                        out.push_str(&format!("  - `{}` ({})\n", inp.name, inp.domain));
                    }
                }
            }
        }
        if !contract.outputs.is_empty() {
            out.push_str("- Outputs:\n");
            for var in &contract.outputs {
                match var.bounds.as_deref() {
                    Some(b) if !b.trim().is_empty() => {
                        out.push_str(&format!(
                            "  - `{}` ({}, bounds: {})\n",
                            var.name, var.domain, b
                        ));
                    }
                    _ => {
                        out.push_str(&format!("  - `{}` ({})\n", var.name, var.domain));
                    }
                }
            }
        }
        if let Some(ref modulus) = contract.modulus {
            out.push_str(&format!("- Modulus: `{modulus}`\n"));
        }
        if let Some(bits) = contract.bit_width {
            out.push_str(&format!("- Bit Width: `{bits}`\n"));
        }
        if let Some(ref signedness) = contract.signedness {
            out.push_str(&format!("- Signedness: `{signedness}`\n"));
        }
        if let Some(ref ordering) = contract.ordering {
            out.push_str(&format!("- Ordering: `{ordering}`\n"));
        }
        if !contract.invariants.is_empty() {
            out.push_str("- Invariants:\n");
            for inv in &contract.invariants {
                out.push_str(&format!("  - {inv}\n"));
            }
        }
    }
    if !copied_artifacts.is_empty() {
        out.push_str("\n## Input Data Files\n");
        for rel in copied_artifacts {
            out.push_str(&format!("- `{rel}`\n"));
        }
    }
    out.push_str("\n## Output Contract\n");
    out.push_str("- Read `task.json` for the exact machine-checkable `spec`.\n");
    out.push_str(
        "- Write the verified candidate JSON solution to `candidate.json` in this workspace.\n",
    );
    out
}

fn strip_urls_in_hash_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        let comment_pos = if line.trim_start().starts_with('#') {
            line.find('#')
        } else {
            line.find(" #").map(|idx| idx + 1)
        };
        if let Some(pos) = comment_pos
            && let (Some(prefix), Some(comment)) = (line.get(..pos), line.get(pos..))
            && (comment.contains("http://") || comment.contains("https://"))
        {
            out.push_str(prefix);
            let mut first = true;
            for tok in comment.split_whitespace() {
                if !first {
                    out.push(' ');
                }
                first = false;
                if tok.starts_with("http://") || tok.starts_with("https://") {
                    out.push_str("[ref]");
                } else {
                    out.push_str(tok);
                }
            }
            out.push_str(nl);
        } else {
            out.push_str(chunk);
        }
    }
    out
}

pub fn materialize_formal_workspace(
    manifest: &TaskManifest,
    source_dir: &Path,
    formal_dir: &Path,
) -> CtfResult<FormalWorkspace> {
    let manifest_report = preflight_task_manifest(manifest);
    if !manifest_report.ok {
        return Err(CtfError::validation(
            "manifest",
            format!(
                "task manifest failed preflight: {}",
                preflight_error_summary(&manifest_report)
            ),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(formal_dir)
        && meta.file_type().is_symlink()
    {
        return Err(CtfError::validation(
            "formal_dir",
            "formal workspace directory cannot be a symlink",
        ));
    }
    let runtime_dir = match formal_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let candidate = parent.join("formal_runtime");
            if candidate == formal_dir {
                parent.join("formal_runtime_sidecar")
            } else {
                candidate
            }
        }
        _ => formal_dir.with_extension("runtime"),
    };
    if let Ok(meta) = fs::symlink_metadata(&runtime_dir)
        && meta.file_type().is_symlink()
    {
        return Err(CtfError::validation(
            "runtime_dir",
            "formal runtime directory cannot be a symlink",
        ));
    }
    ensure_dir_mode(&runtime_dir, MODE_DIR_PRIVATE)?;

    let stage_parent = formal_dir.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir_mode(stage_parent, MODE_DIR_PRIVATE)?;
    let stage_leaf = formal_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("formal");
    let staging_dir = stage_parent.join(format!(
        "{stage_leaf}.staging.{}.{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    ensure_dir_mode(&staging_dir, MODE_DIR_PRIVATE)?;

    let materialize_res: CtfResult<(Vec<String>, PreflightReport)> = (|| {
        let mut copied_artifacts = Vec::new();
        for raw_rel in &manifest.artifacts {
            let rel_path = Path::new(raw_rel);
            let src_path = validate_contained_rel_path(source_dir, rel_path)?;
            ensure_no_symlink_in_rel_path(source_dir, rel_path)?;

            let src_meta = fs::symlink_metadata(&src_path).map_err(|e| {
                CtfError::io(format!("stat source artifact {}", src_path.display()), e)
            })?;
            if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                return Err(CtfError::validation(
                    "artifacts",
                    format!("artifact `{raw_rel}` must be a regular non-symlink file"),
                ));
            }
            if src_meta.len() > MAX_FORMAL_FILE_BYTES {
                return Err(CtfError::validation(
                    "artifacts",
                    format!(
                        "artifact `{raw_rel}` exceeds maximum size ({MAX_FORMAL_FILE_BYTES} bytes)"
                    ),
                ));
            }
            let raw_text =
                read_regular_text_nofollow(&src_path, MAX_FORMAL_FILE_BYTES).ok_or_else(|| {
                    CtfError::validation(
                        "artifacts",
                        format!("artifact `{raw_rel}` must be valid UTF-8 regular text data"),
                    )
                })?;
            if raw_text.contains('\0') {
                return Err(CtfError::validation(
                    "artifacts",
                    format!("artifact `{raw_rel}` contains NUL bytes"),
                ));
            }
            let text = strip_urls_in_hash_comments(&raw_text);

            let dst_path = validate_contained_rel_path(&staging_dir, rel_path)?;
            if let Some(parent) = dst_path.parent() {
                ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
            }
            AtomicFile::write_atomic_with_policy(
                &dst_path,
                text.as_bytes(),
                MODE_PRIVATE,
                SyncPolicy::AtomicNoSync,
            )?;
            copied_artifacts.push(raw_rel.clone());
        }

        let staging_task_json = staging_dir.join("task.json");
        let manifest_bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|e| CtfError::validation("manifest", format!("serialize manifest: {e}")))?;
        AtomicFile::write_atomic_with_policy(
            &staging_task_json,
            &manifest_bytes,
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;

        let staging_task_md = staging_dir.join("TASK.md");
        let task_md_content = render_formal_task_markdown(manifest, &copied_artifacts);
        AtomicFile::write_atomic_with_policy(
            &staging_task_md,
            task_md_content.as_bytes(),
            MODE_PRIVATE,
            SyncPolicy::AtomicNoSync,
        )?;

        let preflight = preflight_formal_workspace(&staging_dir, manifest.policy)?;
        if !preflight.ok {
            return Err(CtfError::validation(
                "formal_workspace",
                format!(
                    "materialized formal workspace failed preflight: {}",
                    preflight_error_summary(&preflight)
                ),
            ));
        }
        Ok((copied_artifacts, preflight))
    })();

    let (copied_artifacts, preflight) = match materialize_res {
        Ok(res) => res,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    if formal_dir.exists() {
        let backup_dir = stage_parent.join(format!(
            "{stage_leaf}.old.{}.{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        if fs::rename(formal_dir, &backup_dir).is_ok() {
            if let Err(err) = fs::rename(&staging_dir, formal_dir) {
                let _ = fs::rename(&backup_dir, formal_dir);
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(CtfError::io(
                    format!("promote staged formal workspace {}", formal_dir.display()),
                    err,
                ));
            }
            let _ = fs::remove_dir_all(&backup_dir);
        } else {
            let _ = fs::remove_dir_all(formal_dir);
            if let Err(err) = fs::rename(&staging_dir, formal_dir) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(CtfError::io(
                    format!("promote staged formal workspace {}", formal_dir.display()),
                    err,
                ));
            }
        }
    } else if let Err(err) = fs::rename(&staging_dir, formal_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(CtfError::io(
            format!("promote staged formal workspace {}", formal_dir.display()),
            err,
        ));
    }
    ensure_dir_mode(formal_dir, MODE_DIR_PRIVATE)?;

    let task_json = formal_dir.join("task.json");
    let task_md = formal_dir.join("TASK.md");

    Ok(FormalWorkspace {
        dir: formal_dir.to_path_buf(),
        runtime_dir,
        task_md,
        task_json,
        copied_artifacts,
        preflight,
    })
}

pub fn write_verified_exports_python_bundle(
    worker_dir: &Path,
    witnesses: &[VerifiedStageWitness],
) {
    if witnesses.is_empty() {
        return;
    }
    let stages_root = worker_dir.join("stages");
    if ensure_dir_mode(&stages_root, MODE_DIR_PRIVATE).is_err() {
        return;
    }
    let mut exports_by_stage = BTreeMap::new();
    for w in witnesses {
        let safe_id = sanitize_path_segment(&w.stage_id, "stage");
        let exports_path = stages_root.join(&safe_id).join("exports.json");
        let parsed = fs::read_to_string(&exports_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .or_else(|| {
                w.metrics
                    .get("observed_json")
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            })
            .unwrap_or_else(|| json!({ "summary": w.summary }));
        exports_by_stage.insert(w.stage_id.clone(), parsed);
    }
    let py = render_verified_exports_python(&exports_by_stage);
    let _ = AtomicFile::write_atomic_with_policy(
        &stages_root.join("verified_exports.py"),
        py.as_bytes(),
        MODE_PRIVATE,
        SyncPolicy::AtomicNoSync,
    );
}

pub fn mount_upstream_exports_into_formal_workspace(
    formal_dir: &Path,
    slot_dir: &Path,
    dep_stage_ids: &[String],
) -> Vec<String> {
    if dep_stage_ids.is_empty() {
        return Vec::new();
    }
    let inputs_dir = formal_dir.join("inputs");
    let mut mounted = Vec::new();
    for dep in dep_stage_ids {
        let safe_id = sanitize_path_segment(dep, "stage");
        let src = slot_dir.join("stages").join(&safe_id).join("exports.json");
        let Ok(bytes) = fs::read(&src) else {
            continue;
        };
        if ensure_dir_mode(&inputs_dir, MODE_DIR_PRIVATE).is_err() {
            break;
        }
        let rel = format!("inputs/{safe_id}_exports.json");
        let dst = formal_dir.join(&rel);
        if AtomicFile::write_atomic_with_policy(&dst, &bytes, MODE_PRIVATE, SyncPolicy::AtomicNoSync)
            .is_ok()
        {
            mounted.push(rel);
        }
    }
    mounted
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_solver::escalate::{
        ESCALATE_SCHEMA_VERSION, EscalationMode, LocalExecExpectation, VarDecl,
    };
    use serde_json::json;
    use tempfile::tempdir;

    fn sample_linear_task(id: &str) -> EscalateTask {
        EscalateTask {
            id: id.to_owned(),
            kind: VerifierKind::ModularLinear,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "modulus": 17,
                "matrix": [[2, 3], [1, 4]],
                "rhs": [12, 11]
            }),
            description: Some(String::from("Solve 2x + 3y = 12, x + 4y = 11 mod 17")),
        }
    }

    fn sample_factor_task(id: &str) -> EscalateTask {
        EscalateTask {
            id: id.to_owned(),
            kind: VerifierKind::PartialFactor,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "n": 77,
                "require_complete": true
            }),
            description: Some(String::from("Factor n = 77")),
        }
    }

    fn make_stage_node(
        stage_id: &str,
        label: &str,
        depends_on: Vec<String>,
        shared_vars: Vec<String>,
        task: EscalateTask,
    ) -> StageNode {
        StageNode {
            stage_id: stage_id.to_owned(),
            label: label.to_owned(),
            depends_on,
            shared_vars,
            produces: Vec::new(),
            consumes: Vec::new(),
            artifact_blake3: None,
            exec_witness: None,
            isolated_dispatch: false,
            input_ports: Vec::new(),
            output_ports: Vec::new(),
            reduction: None,
            assumes: Vec::new(),
            task,
        }
    }

    #[test]
    fn stage_ledger_dag_order_verify_persist_and_retry_cap() -> CtfResult<()> {
        let dir = tempdir()?;
        let mut ledger = StageLedger::load_or_default(dir.path());
        assert!(!ledger.has_verified_witnesses());
        assert!(!ledger.all_verified());

        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("crypto-two-stage"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                make_stage_node(
                    "stage_2_factor",
                    "Factor modulus",
                    vec![String::from("stage_1_linear")],
                    vec![String::from("k")],
                    sample_factor_task("task_factor"),
                ),
                make_stage_node(
                    "stage_1_linear",
                    "Recover linear vector",
                    Vec::new(),
                    vec![String::from("k")],
                    sample_linear_task("task_linear"),
                ),
            ],
        };
        ledger.set_plan(plan)?;
        assert!(ledger.dependencies_satisfied("stage_1_linear"));
        assert!(!ledger.dependencies_satisfied("stage_2_factor"));
        assert_eq!(
            ledger.next_ready_stage().map(|s| s.stage_id.as_str()),
            Some("stage_1_linear")
        );

        let task2 = sample_factor_task("task_factor");
        let early_stage2 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "stage_2_factor",
            &task2,
            &json!({"factors": [7, 11]}),
        )?;
        assert!(matches!(
            early_stage2,
            StageVerifyOutcome::Rejected { ref reason, .. } if reason.contains("dependency_unverified")
        ));

        let task1 = sample_linear_task("task_linear");
        let spec_hash = TaskManifest::from_escalate_task(&task1).spec_blake3();
        assert!(ledger.can_retry_formal_spec(&spec_hash));

        let bad_1 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "stage_1_linear",
            &task1,
            &json!({"x": [1, 1]}),
        )?;
        assert!(matches!(bad_1, StageVerifyOutcome::Rejected { .. }));
        assert!(ledger.can_retry_formal_spec(&spec_hash));

        let bad_2 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "stage_1_linear",
            &task1,
            &json!({"x": [2, 2]}),
        )?;
        assert!(matches!(bad_2, StageVerifyOutcome::Rejected { .. }));
        assert!(!ledger.can_retry_formal_spec(&spec_hash));

        let ok_1 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "stage_1_linear",
            &task1,
            &json!({"x": [3, 2]}),
        )?;
        let StageVerifyOutcome::Verified(w1) = ok_1 else {
            return Err(CtfError::validation("test", "expected verified witness"));
        };
        assert_eq!(w1.stage_id, "stage_1_linear");
        assert_eq!(w1.witness_relpath, "stages/stage_1_linear/witness.json");
        let witness_file = dir.path().join(&w1.witness_relpath);
        assert!(witness_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&witness_file)?.permissions().mode() & 0o777;
            assert_eq!(mode, MODE_PRIVATE);
        }
        assert!(ledger.has_verified_witnesses());
        assert!(!ledger.all_verified());
        assert!(ledger.dependencies_satisfied("stage_2_factor"));
        assert_eq!(
            ledger.next_ready_stage().map(|s| s.stage_id.as_str()),
            Some("stage_2_factor")
        );

        let ok_2 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "stage_2_factor",
            &task2,
            &json!({"factors": [7, 11]}),
        )?;
        assert!(matches!(ok_2, StageVerifyOutcome::Verified(_)));
        assert!(ledger.all_verified());
        assert!(ledger.next_ready_stage().is_none());

        let reloaded = StageLedger::load_or_default(dir.path());
        assert_eq!(reloaded.witnesses.len(), 2);
        assert!(reloaded.all_verified());
        assert_eq!(
            reloaded.witness_for_stage("stage_1_linear").map(|w| w.canonical_digest()),
            Some(w1.canonical_digest())
        );
        Ok(())
    }

    #[test]
    fn scan_on_disk_discovers_plans_manifests_and_candidates() -> CtfResult<()> {
        let dir = tempdir()?;
        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("disk-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![make_stage_node(
                "s1",
                "Stage 1",
                Vec::new(),
                Vec::new(),
                sample_linear_task("s1"),
            )],
        };
        fs::write(
            dir.path().join("stage_plan.json"),
            serde_json::to_vec_pretty(&plan).map_err(|e| CtfError::validation("json", e.to_string()))?,
        )?;
        let s1_formal = dir.path().join("stages").join("s1").join("formal");
        fs::create_dir_all(&s1_formal)?;
        let manifest = TaskManifest::from_escalate_task(&sample_linear_task("s1"));
        fs::write(
            dir.path().join("stages").join("s1").join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)
                .map_err(|e| CtfError::validation("json", e.to_string()))?,
        )?;
        fs::write(s1_formal.join("candidate.json"), r#"{"x":[3,2]}"#)?;

        let scanned = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        assert_eq!(scanned.plans.len(), 1);
        assert!(scanned.manifests.contains_key("s1"));
        assert_eq!(scanned.candidates.len(), 1);
        assert_eq!(
            scanned.candidates.first().map(|c| c.stage_id.as_str()),
            Some("s1")
        );
        Ok(())
    }

    #[test]
    fn materialize_formal_workspace_copies_clean_data_splits_runtime_dir_and_rejects_bad_inputs()
    -> CtfResult<()> {
        let src = tempdir()?;
        let dst = tempdir()?;
        fs::write(src.path().join("matrix.txt"), "2 3 12\n1 4 11\n")?;

        let manifest = TaskManifest {
            schema_version: ESCALATE_SCHEMA_VERSION,
            id: String::from("stage_linear_1"),
            domain: String::from("modular_linear"),
            mode: EscalationMode::Candidate,
            policy: PolicyMode::StrictMathOnly,
            kind: VerifierKind::ModularLinear,
            spec: json!({
                "modulus": 17,
                "matrix": [[2, 3], [1, 4]],
                "rhs": [12, 11]
            }),
            contract: Some(FunctionContract {
                inputs: vec![VarDecl {
                    name: String::from("matrix"),
                    domain: String::from("Z_17^(2x2)"),
                    bounds: None,
                }],
                outputs: vec![VarDecl {
                    name: String::from("x"),
                    domain: String::from("Z_17^2"),
                    bounds: Some(String::from("0..16")),
                }],
                modulus: Some(String::from("17")),
                ..FunctionContract::default()
            }),
            artifacts: vec![String::from("matrix.txt")],
            description: Some(String::from("Solve exact modular congruence system")),
        };

        let formal = materialize_formal_workspace(&manifest, src.path(), &dst.path().join("formal"))?;
        assert!(formal.preflight.ok);
        assert!(formal.task_md.is_file());
        assert!(formal.task_json.is_file());
        assert!(formal.runtime_dir.is_dir());
        assert_eq!(
            formal.runtime_dir.file_name().and_then(|s| s.to_str()),
            Some("formal_runtime")
        );
        assert!(!formal.runtime_dir.starts_with(&formal.dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&formal.runtime_dir)?.permissions().mode() & 0o777;
            assert_eq!(mode, MODE_DIR_PRIVATE);
        }
        assert_eq!(formal.copied_artifacts, vec![String::from("matrix.txt")]);
        assert!(formal.dir.join("matrix.txt").is_file());

        fs::write(formal.dir.join("leftover.py"), "print('stale')\n")?;
        fs::write(
            src.path().join("notes.sage"),
            "from recip import * # https://github.com/mstreng/recip\nx = 1\n",
        )?;
        let mut clean_remat = manifest.clone();
        clean_remat.artifacts = vec![String::from("notes.sage")];
        let formal2 = materialize_formal_workspace(&clean_remat, src.path(), &formal.dir)?;
        assert!(!formal2.dir.join("leftover.py").exists());
        let copied_sage = fs::read_to_string(formal2.dir.join("notes.sage"))?;
        assert!(!copied_sage.contains("https://"));
        assert!(copied_sage.contains("x = 1"));

        let mut bad_manifest = manifest.clone();
        bad_manifest.description = Some(String::from("flag{secret_leak}"));
        let bad_res = materialize_formal_workspace(&bad_manifest, src.path(), &dst.path().join("bad1"));
        assert!(bad_res.is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(src.path().join("matrix.txt"), src.path().join("link.txt"))?;
            let mut sym_manifest = manifest;
            sym_manifest.artifacts = vec![String::from("link.txt")];
            let sym_res =
                materialize_formal_workspace(&sym_manifest, src.path(), &dst.path().join("bad2"));
            assert!(sym_res.is_err());
        }
        Ok(())
    }

    #[test]
    fn stage_ledger_receipt_grounding_exec_witness_and_seed_from_persisted_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        let artifact_bytes = b"verified-model-output-v1\n";
        fs::write(scratch.join("model.out"), artifact_bytes)?;
        let expected_b3 = blake3::hash(artifact_bytes).to_hex().to_string();

        let task = sample_linear_task("s_exec");
        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("exec-grounded"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![StageNode {
                stage_id: String::from("s_exec"),
                label: String::from("Grounded linear stage"),
                depends_on: Vec::new(),
                shared_vars: Vec::new(),
                produces: vec![String::from("x")],
                consumes: Vec::new(),
                artifact_blake3: Some(expected_b3.clone()),
                exec_witness: Some(LocalExecExpectation {
                    runner: Some(String::from("python3")),
                    harness_relpath: None,
                    required_artifacts: vec![String::from("scratch/model.out")],
                    timeout_secs: Some(10),
                    expected_exit_code: Some(0),
                }),
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: task.clone(),
            }],
        };

        let mut ledger = StageLedger::load_or_default(dir.path());
        ledger.set_plan(plan.clone())?;
        assert_eq!(ledger.formalizer_refinement_count("s_exec"), 0);
        assert_eq!(ledger.record_formalizer_refinement("s_exec"), 1);
        assert_eq!(ledger.formalizer_refinement_count("s_exec"), 1);

        let contract = FunctionContract {
            modulus: Some(String::from("17")),
            ..FunctionContract::default()
        };
        ledger.set_stage_contract("s_exec", contract.clone());
        assert_eq!(ledger.stage_contract("s_exec"), Some(&contract));
        ledger.clean_task_summary = Some(String::from("Recover modular linear solution"));

        let ctx = LocalWitnessContext {
            worker_dir: dir.path(),
            challenge_dir: None,
        };
        let echo_receipts = vec![ToolReceipt {
            id: String::from("r1"),
            tool_name: String::from("run_command"),
            exit_code: Some(0),
            output_hash: Some(String::from("abc")),
            cmd_head: String::from("echo ok"),
            is_echo_only: true,
            args_hash: None,
        }];
        let rejected_echo = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "s_exec",
            &task,
            &json!({"x": [3, 2]}),
            Some(&echo_receipts),
        )?;
        assert!(matches!(
            rejected_echo,
            StageVerifyOutcome::Rejected { ref reason, .. } if reason.contains("unverified_execution")
        ));

        let real_receipts = vec![ToolReceipt {
            id: String::from("r2"),
            tool_name: String::from("run_command"),
            exit_code: Some(0),
            output_hash: Some(String::from("def")),
            cmd_head: String::from("python3 solve.py"),
            is_echo_only: false,
            args_hash: None,
        }];
        fs::write(scratch.join("model.out"), b"tampered\n")?;
        let rejected_b3 = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "s_exec",
            &task,
            &json!({"x": [3, 2]}),
            Some(&real_receipts),
        )?;
        assert!(matches!(
            rejected_b3,
            StageVerifyOutcome::Rejected { ref reason, .. } if reason.contains("artifact_blake3 mismatch")
        ));

        fs::write(scratch.join("model.out"), artifact_bytes)?;
        let ok_res = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "s_exec",
            &task,
            &json!({"x": [3, 2]}),
            Some(&real_receipts),
        )?;
        let StageVerifyOutcome::Verified(w) = ok_res else {
            return Err(CtfError::validation("test", "expected grounded verification"));
        };
        assert_eq!(
            w.metrics.get("artifact_blake3:scratch/model.out").map(String::as_str),
            Some(expected_b3.as_str())
        );

        let mut fresh = StageLedger::default();
        let persisted_records = vec![
            StageWitnessRecord {
                stage_id: String::from("s_exec"),
                plan_id: String::from("exec-grounded"),
                task_id: String::from("s_exec"),
                kind: VerifierKind::ModularLinear,
                policy: PolicyMode::TruthfulQuarantine,
                verified: false,
                checked_constraints: 0,
                reason: String::from("unverified draft"),
                witness_blake3: String::from("bad"),
                witness: json!({}),
                metrics: BTreeMap::new(),
                verified_at_unix: 1_700_000_000,
                exec_receipt: None,
            },
            StageWitnessRecord {
                stage_id: String::from("s_exec"),
                plan_id: String::from("exec-grounded"),
                task_id: String::from("s_exec"),
                kind: VerifierKind::ModularLinear,
                policy: PolicyMode::TruthfulQuarantine,
                verified: true,
                checked_constraints: 2,
                reason: String::from("verified modular linear"),
                witness_blake3: w.candidate_blake3.clone(),
                witness: json!({"x": [3, 2]}),
                metrics: BTreeMap::new(),
                verified_at_unix: 1_700_000_005,
                exec_receipt: None,
            },
        ];
        assert_eq!(fresh.seed_from_persisted(Some(plan), &persisted_records), 1);
        assert!(fresh.all_verified());
        assert!(fresh.next_ready_stage().is_none());
        assert_eq!(fresh.seed_from_persisted(None, &persisted_records), 0);

        fs::write(
            scratch.join("witness.py"),
            "import json\nprint(json.dumps({'baseline': {'ok': False}, 'candidate': {'val': 42}}))\n",
        )?;
        let witness_task = EscalateTask {
            id: String::from("s_cmd_witness"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_relpath": "scratch/witness.py",
                "assertions": [
                    { "path": "baseline.ok", "op": "eq", "value": false },
                    { "path": "candidate.val", "op": "eq", "value": 42 }
                ]
            }),
            description: Some(String::from("Verify sandboxed local witness harness")),
        };
        let mut cmd_ledger = StageLedger::default();
        let cmd_res = cmd_ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "s_cmd_witness",
            &witness_task,
            &json!({"harness_relpath": "scratch/witness.py"}),
            None,
        )?;
        let StageVerifyOutcome::Verified(cw) = cmd_res else {
            return Err(CtfError::validation("test", "expected local command witness to verify"));
        };
        let persisted_witness_raw = fs::read_to_string(dir.path().join(&cw.witness_relpath))?;
        let persisted_witness_json: Value = serde_json::from_str(&persisted_witness_raw)
            .map_err(|e| CtfError::validation("json", e.to_string()))?;
        assert_eq!(
            persisted_witness_json
                .pointer("/exec_receipt/runner")
                .and_then(Value::as_str),
            Some("python3")
        );
        assert_eq!(
            persisted_witness_json
                .pointer("/exec_receipt/exit_code")
                .and_then(Value::as_i64),
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn instance_epoch_rotation_preserves_pure_witnesses_and_invalidates_instance_bound_dag()
    -> CtfResult<()> {
        for &kind in VerifierKind::ALL {
            assert_eq!(
                is_pure_math_or_artifact_verifier(kind),
                kind != VerifierKind::LocalCommandWitness
            );
        }

        let dir = tempdir()?;
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        fs::write(
            scratch.join("live_probe.py"),
            "import json\nprint(json.dumps({'baseline': {'ok': False}, 'candidate': {'leak': 1337}}))\n",
        )?;

        let task_s1 = sample_factor_task("t_s1");
        let task_s2 = EscalateTask {
            id: String::from("t_s2"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_relpath": "scratch/live_probe.py",
                "assertions": [
                    { "path": "baseline.ok", "op": "eq", "value": false },
                    { "path": "candidate.leak", "op": "eq", "value": 1337 }
                ]
            }),
            description: Some(String::from("Probe live instance leak")),
        };
        let task_s3 = sample_linear_task("t_s3");
        let s2_spec_hash = TaskManifest::from_escalate_task(&task_s2).spec_blake3();
        let s3_spec_hash = TaskManifest::from_escalate_task(&task_s3).spec_blake3();

        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("epoch-dag"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                make_stage_node("s1_pure", "Factor 77", Vec::new(), Vec::new(), task_s1.clone()),
                make_stage_node(
                    "s2_live",
                    "Live probe",
                    vec![String::from("s1_pure")],
                    Vec::new(),
                    task_s2.clone(),
                ),
                make_stage_node(
                    "s3_downstream",
                    "Downstream linear",
                    vec![String::from("s2_live")],
                    Vec::new(),
                    task_s3.clone(),
                ),
            ],
        };

        let mut ledger = StageLedger::load_or_default(dir.path());
        ledger.set_plan(plan)?;

        let init = ledger.reconcile_instance_epoch("epoch-hash-1", "10.0.0.1:31337");
        assert!(!init.rotated);
        assert_eq!(ledger.instance_epoch_hash.as_deref(), Some("epoch-hash-1"));
        assert_eq!(ledger.instance_endpoint.as_deref(), Some("10.0.0.1:31337"));
        assert!(ledger.dead_hosts.is_empty());

        let unchanged = ledger.reconcile_instance_epoch("epoch-hash-1", "10.0.0.1:31337");
        assert!(!unchanged.rotated);

        let r1 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "s1_pure",
            &task_s1,
            &json!({"factors": [7, 11]}),
        )?;
        let StageVerifyOutcome::Verified(w1) = r1 else {
            return Err(CtfError::validation("test", "expected s1_pure to verify"));
        };
        assert!(w1.survives_instance_rotation());
        assert_eq!(w1.instance_epoch_hash.as_deref(), Some("epoch-hash-1"));
        assert!(!w1.instance_bound);

        let mut w1_other_epoch = w1.clone();
        w1_other_epoch.instance_epoch_hash = Some(String::from("epoch-hash-999"));
        w1_other_epoch.instance_bound = true;
        assert_eq!(w1.canonical_digest(), w1_other_epoch.canonical_digest());
        assert!(!w1_other_epoch.survives_instance_rotation());

        let r2 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "s2_live",
            &task_s2,
            &json!({"harness_relpath": "scratch/live_probe.py"}),
        )?;
        let StageVerifyOutcome::Verified(w2) = r2 else {
            return Err(CtfError::validation("test", "expected s2_live to verify"));
        };
        assert!(!w2.survives_instance_rotation());
        assert!(w2.instance_bound);

        let r3 = ledger.verify_and_persist_candidate(
            dir.path(),
            Some(0),
            "s3_downstream",
            &task_s3,
            &json!({"x": [3, 2]}),
        )?;
        assert!(matches!(r3, StageVerifyOutcome::Verified(_)));
        assert!(ledger.all_verified());

        ledger.record_spec_attempt(&s2_spec_hash);
        ledger.record_spec_attempt(&s3_spec_hash);

        let inv = ledger.reconcile_instance_epoch("epoch-hash-2", "10.0.0.2:41337");
        assert!(inv.rotated);
        assert_eq!(inv.old_epoch_hash.as_deref(), Some("epoch-hash-1"));
        assert_eq!(inv.new_epoch_hash, "epoch-hash-2");
        assert_eq!(inv.recorded_dead_host.as_deref(), Some("10.0.0.1:31337"));
        assert_eq!(inv.preserved_stages, vec![String::from("s1_pure")]);
        assert_eq!(
            inv.invalidated_stages,
            vec![String::from("s2_live"), String::from("s3_downstream")]
        );
        assert_eq!(ledger.dead_hosts, vec![String::from("10.0.0.1:31337")]);
        assert!(ledger.witness_for_stage("s1_pure").is_some());
        assert!(ledger.witness_for_stage("s2_live").is_none());
        assert!(ledger.witness_for_stage("s3_downstream").is_none());
        assert_eq!(ledger.active_stage_id.as_deref(), Some("s2_live"));
        assert!(!ledger.spec_retry_counts.contains_key(&s2_spec_hash));
        assert!(!ledger.spec_retry_counts.contains_key(&s3_spec_hash));
        Ok(())
    }

    #[test]
    fn witness_populates_exports_preview_harness_relpath_and_scans_harness_without_candidate_json()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch)?;
        fs::write(
            scratch.join("verify_s1.py"),
            "import json\nprint(json.dumps({'baseline': {'ok': False}, 'candidate': {'verified': True}, 'exports': {'key_hex': 'deadbeef', 'iv': 42}}))\n",
        )?;

        let task = EscalateTask {
            id: String::from("s1"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_relpath": "scratch/verify_s1.py",
                "assertions": [
                    { "path": "baseline.ok", "op": "eq", "value": false },
                    { "path": "candidate.verified", "op": "eq", "value": true }
                ]
            }),
            description: Some(String::from("Local witness exports test")),
        };
        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("harness-scan-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![make_stage_node(
                "s1",
                "Stage 1",
                Vec::new(),
                Vec::new(),
                task.clone(),
            )],
        };

        let mut ledger = StageLedger::load_or_default(dir.path());
        ledger.set_plan(plan)?;
        ledger.save(dir.path())?;

        let scanned_before = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        assert_eq!(scanned_before.candidates.len(), 1);
        assert_eq!(
            scanned_before.candidates.first().map(|c| c.stage_id.as_str()),
            Some("s1")
        );
        assert_eq!(
            scanned_before
                .candidates
                .first()
                .and_then(|c| c.candidate.get("harness_relpath"))
                .and_then(Value::as_str),
            Some("scratch/verify_s1.py")
        );
        assert!(
            scanned_before
                .candidates
                .first()
                .and_then(|c| c.candidate.get("harness_blake3"))
                .and_then(Value::as_str)
                .is_some_and(|h| h.len() == 64)
        );

        let ctx = LocalWitnessContext {
            worker_dir: dir.path(),
            challenge_dir: None,
        };
        let outcome = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "s1",
            &task,
            &json!({}),
            None,
        )?;
        let StageVerifyOutcome::Verified(w) = outcome else {
            return Err(CtfError::validation("test", "expected s1 to verify"));
        };
        assert_eq!(w.harness_relpath.as_deref(), Some("scratch/verify_s1.py"));
        assert!(
            w.exports_preview
                .as_deref()
                .is_some_and(|p| p.contains("deadbeef") && p.contains("42"))
        );

        let scanned_after = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        assert!(scanned_after.candidates.is_empty());
        Ok(())
    }

    #[test]
    fn scan_probing_aliases_failed_hash_dedup_fresh_resume_and_finite_field_work() -> CtfResult<()> {
        assert!(is_pure_math_or_artifact_verifier(
            VerifierKind::FiniteFieldSystem
        ));

        let dir = tempdir()?;
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch)?;

        let witness_task = EscalateTask {
            id: String::from("probe_stage"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_relpath": "scratch/verify_probe_stage.py",
                "assertions": [
                    { "path": "baseline.ok", "op": "eq", "value": false },
                    { "path": "candidate.verified", "op": "eq", "value": true }
                ]
            }),
            description: Some(String::from("Probe alias and hash dedup")),
        };
        let math_task = sample_linear_task("math_stage");
        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("probe-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                make_stage_node(
                    "probe_stage",
                    "Probe Stage",
                    Vec::new(),
                    Vec::new(),
                    witness_task,
                ),
                make_stage_node(
                    "math_stage",
                    "Math Stage",
                    Vec::new(),
                    Vec::new(),
                    math_task,
                ),
            ],
        };

        let mut ledger = StageLedger::load_or_default(dir.path());
        ledger.set_plan(plan)?;
        ledger.save(dir.path())?;

        let failing_script =
            "import json\nprint(json.dumps({'baseline': {'ok': True}, 'candidate': {'verified': False}}))\n";
        fs::write(scratch.join("stage_1.py"), failing_script)?;
        fs::write(scratch.join("stage_math_stage.json"), r#"{"x":[3,2]}"#)?;

        let first_scan = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        assert_eq!(first_scan.candidates.len(), 2);
        let probe_cand = first_scan
            .candidates
            .iter()
            .find(|c| c.stage_id == "probe_stage")
            .ok_or_else(|| CtfError::validation("test", "missing probe_stage candidate"))?;
        assert_eq!(
            probe_cand.candidate.get("harness_relpath").and_then(Value::as_str),
            Some("scratch/stage_1.py")
        );
        let probe_task = probe_cand
            .manifest
            .as_ref()
            .map(TaskManifest::to_escalate_task)
            .ok_or_else(|| CtfError::validation("test", "expected ephemeral manifest"))?;
        assert_eq!(
            probe_task.spec.get("harness_relpath").and_then(Value::as_str),
            Some("scratch/stage_1.py")
        );

        let math_cand = first_scan
            .candidates
            .iter()
            .find(|c| c.stage_id == "math_stage")
            .ok_or_else(|| CtfError::validation("test", "missing math_stage candidate"))?;
        assert_eq!(math_cand.candidate, json!({"x": [3, 2]}));

        let ctx = LocalWitnessContext {
            worker_dir: dir.path(),
            challenge_dir: None,
        };
        let fail_out = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "probe_stage",
            &probe_task,
            &probe_cand.candidate,
            None,
        )?;
        assert!(matches!(fail_out, StageVerifyOutcome::Rejected { .. }));
        assert!(ledger.failed_harness_hashes.contains_key("probe_stage"));

        let second_scan = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        assert!(
            !second_scan
                .candidates
                .iter()
                .any(|c| c.stage_id == "probe_stage"),
            "unchanged failing harness must not be re-scanned"
        );

        ledger.stage_transitions = 4;
        ledger.reset_for_fresh_resume();
        assert_eq!(ledger.stage_transitions, 0);
        assert!(ledger.spec_retry_counts.is_empty());
        assert!(ledger.failed_harness_hashes.contains_key("probe_stage"));
        ledger.save(dir.path())?;

        let passing_script =
            "import json\nprint(json.dumps({'baseline': {'ok': False}, 'candidate': {'verified': True}}))\n";
        fs::write(scratch.join("stage_probe_stage.py"), passing_script)?;
        let third_scan = StageLedger::scan_on_disk_plans_and_candidates(dir.path());
        let fixed_cand = third_scan
            .candidates
            .iter()
            .find(|c| c.stage_id == "probe_stage")
            .ok_or_else(|| CtfError::validation("test", "missing fixed probe_stage candidate"))?;
        assert_eq!(
            fixed_cand.candidate.get("harness_relpath").and_then(Value::as_str),
            Some("scratch/stage_probe_stage.py")
        );
        let fixed_task = fixed_cand
            .manifest
            .as_ref()
            .map(TaskManifest::to_escalate_task)
            .ok_or_else(|| CtfError::validation("test", "expected fixed manifest"))?;
        let pass_out = ledger.verify_and_persist_candidate_with_receipts(
            &ctx,
            Some(0),
            "probe_stage",
            &fixed_task,
            &fixed_cand.candidate,
            None,
        )?;
        assert!(matches!(pass_out, StageVerifyOutcome::Verified(_)));
        assert!(!ledger.failed_harness_hashes.contains_key("probe_stage"));
        Ok(())
    }

    #[test]
    fn wave15_ready_stages_continue_probe_failed_candidate_dedup_sibling_witness_and_monolithic_clear()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch)?;

        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("parallel-dag"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                make_stage_node(
                    "branch_a",
                    "Independent branch A",
                    Vec::new(),
                    Vec::new(),
                    sample_linear_task("branch_a"),
                ),
                make_stage_node(
                    "branch_b",
                    "Independent branch B",
                    Vec::new(),
                    Vec::new(),
                    sample_factor_task("branch_b"),
                ),
                make_stage_node(
                    "join_c",
                    "Join stage C",
                    vec![String::from("branch_a"), String::from("branch_b")],
                    Vec::new(),
                    sample_linear_task("join_c"),
                ),
            ],
        };

        let mut ledger = StageLedger::load_or_default(dir.path());
        ledger.set_plan(plan)?;
        let ready_ids: Vec<&str> = ledger
            .ready_stages()
            .into_iter()
            .map(|s| s.stage_id.as_str())
            .collect();
        assert_eq!(ready_ids.len(), 2);
        assert!(ready_ids.contains(&"branch_a"));
        assert!(ready_ids.contains(&"branch_b"));
        assert!(!ready_ids.contains(&"join_c"));

        ledger.active_stage_id = Some(String::from("branch_b"));
        let sibling_w = VerifiedStageWitness {
            stage_id: String::from("branch_a"),
            task_id: String::from("branch_a"),
            verifier_kind: VerifierKind::ModularLinear,
            spec_blake3: String::from("spec_a"),
            candidate_blake3: String::from("cand_a"),
            checked_constraints: 2,
            verdict_reason: String::from("verified by sibling"),
            metrics: BTreeMap::new(),
            witness_relpath: String::from("stages/branch_a/witness.json"),
            summary: String::from("branch_a ok"),
            verified_at_unix: 1_700_000_000,
            source_slot: Some(1),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        assert!(ledger.record_verified_witness(sibling_w));
        assert_eq!(
            ledger.active_stage_id.as_deref(),
            Some("branch_b"),
            "sibling witness for branch_a must not clobber active_stage_id=branch_b"
        );

        let own_w = VerifiedStageWitness {
            stage_id: String::from("branch_b"),
            task_id: String::from("branch_b"),
            verifier_kind: VerifierKind::PartialFactor,
            spec_blake3: String::from("spec_b"),
            candidate_blake3: String::from("cand_b"),
            checked_constraints: 2,
            verdict_reason: String::from("verified by self"),
            metrics: BTreeMap::new(),
            witness_relpath: String::from("stages/branch_b/witness.json"),
            summary: String::from("branch_b ok"),
            verified_at_unix: 1_700_000_005,
            source_slot: Some(0),
            instance_epoch_hash: None,
            instance_bound: false,
            exports_preview: None,
            harness_relpath: None,
        };
        assert!(ledger.record_verified_witness(own_w));
        assert_eq!(ledger.active_stage_id.as_deref(), Some("join_c"));
        assert_eq!(
            ledger
                .ready_stages()
                .into_iter()
                .map(|s| s.stage_id.as_str())
                .collect::<Vec<_>>(),
            vec!["join_c"]
        );

        ledger.record_failed_candidate_hash(String::from("BLAKE3:DeadBeef0123"));
        assert!(ledger.is_failed_candidate_hash("deadbeef0123"));
        assert!(!ledger.is_failed_candidate_hash("otherhash"));

        ledger.clear_plan_for_monolithic();
        assert!(ledger.plan.is_none());
        assert!(ledger.active_stage_id.is_none());
        assert_eq!(ledger.witnesses.len(), 2);
        assert!(ledger.ready_stages().is_empty());

        let probe_dir = tempdir()?;
        let probe_scratch = probe_dir.path().join("scratch");
        fs::create_dir_all(&probe_scratch)?;
        let witness_task = EscalateTask {
            id: String::from("s_probe"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_relpath": "scratch/verify_s_probe.py",
                "assertions": [
                    { "path": "baseline.ok", "op": "eq", "value": false },
                    { "path": "candidate.verified", "op": "eq", "value": true }
                ]
            }),
            description: Some(String::from("Continue across failing probe harness")),
        };
        let probe_plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("continue-plan"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![make_stage_node(
                "s_probe",
                "Probe",
                Vec::new(),
                Vec::new(),
                witness_task,
            )],
        };
        let failing_py =
            "import json\nprint(json.dumps({'baseline': {'ok': True}, 'candidate': {'verified': False}}))\n";
        let passing_py =
            "import json\nprint(json.dumps({'baseline': {'ok': False}, 'candidate': {'verified': True}}))\n";
        fs::write(probe_scratch.join("verify_s_probe.py"), failing_py)?;
        fs::write(probe_scratch.join("stage_s_probe.py"), passing_py)?;
        let mut probe_ledger = StageLedger::load_or_default(probe_dir.path());
        probe_ledger.set_plan(probe_plan)?;
        probe_ledger.failed_harness_hashes.insert(
            String::from("s_probe"),
            blake3::hash(failing_py.as_bytes()).to_hex().to_string(),
        );
        probe_ledger.save(probe_dir.path())?;

        let scanned = StageLedger::scan_on_disk_plans_and_candidates(probe_dir.path());
        assert_eq!(scanned.candidates.len(), 1);
        assert_eq!(
            scanned
                .candidates
                .first()
                .and_then(|c| c.candidate.get("harness_relpath"))
                .and_then(Value::as_str),
            Some("scratch/stage_s_probe.py")
        );

        let dummy_task = EscalateTask {
            id: String::from("test_fsm"),
            kind: VerifierKind::ModularLinear,
            policy: PolicyMode::StrictMathOnly,
            spec: json!({ "modulus": 17, "matrix": [[1]], "rhs": [5] }),
            description: Some(String::from("dummy probe")),
        };
        let rejected_dummy = probe_ledger.verify_and_persist_candidate(
            probe_dir.path(),
            Some(0),
            "test_fsm",
            &dummy_task,
            &json!({ "x": [5] }),
        )?;
        assert!(matches!(
            rejected_dummy,
            StageVerifyOutcome::Rejected { ref reason, .. } if reason.contains("unplanned_test_stage")
        ));
        assert!(probe_ledger.witness_for_stage("test_fsm").is_none());
        Ok(())
    }
}

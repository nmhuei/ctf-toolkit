use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};

use ctf_solver::escalate::{StageNode, StagePlan};
use serde_json::Value;

use crate::models::sanitize_path_segment;
use crate::planner::DecomposedTaskPlan;
use crate::stages::StageLedger;

use super::status::lock_unpoisoned;

#[derive(Debug, Default)]
struct StageCoordinatorState {
    plan_epoch: u64,
    monolithic_override_epoch: Option<u64>,
    canonical_plan: Option<StagePlan>,
    verified_stages: HashSet<String>,
    active_claims: HashMap<String, HashSet<usize>>,
    parallel_groups: HashMap<String, String>,
}

fn extract_node_parallel_group(node: &StageNode) -> Option<String> {
    node.task
        .spec
        .get("parallel_group")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn record_plan_parallel_groups(
    plan: &StagePlan,
    parallel_groups: &mut HashMap<String, String>,
) {
    for node in &plan.stages {
        if let Some(group) = extract_node_parallel_group(node) {
            parallel_groups.insert(node.stage_id.clone(), group);
        }
    }
}

fn resolve_stage_parallel_group(
    stage_id: &str,
    node_opt: Option<&StageNode>,
    state: &StageCoordinatorState,
) -> Option<String> {
    if let Some(group) = state.parallel_groups.get(stage_id) {
        return Some(group.clone());
    }
    if let Some(node) = node_opt
        && let Some(group) = extract_node_parallel_group(node)
    {
        return Some(group);
    }
    state
        .canonical_plan
        .as_ref()
        .and_then(|plan| plan.stages.iter().find(|s| s.stage_id == stage_id))
        .and_then(extract_node_parallel_group)
}

#[derive(Debug)]
pub(super) struct StageCoordinator {
    state: StdMutex<StageCoordinatorState>,
}

impl StageCoordinator {
    pub(super) fn new(initial_plan: Option<StagePlan>) -> Self {
        let mut parallel_groups = HashMap::new();
        if let Some(ref plan) = initial_plan {
            record_plan_parallel_groups(plan, &mut parallel_groups);
        }
        Self {
            state: StdMutex::new(StageCoordinatorState {
                plan_epoch: 0,
                monolithic_override_epoch: None,
                canonical_plan: initial_plan,
                verified_stages: HashSet::new(),
                active_claims: HashMap::new(),
                parallel_groups,
            }),
        }
    }

    pub(super) fn register_decomposed_plan(&self, plan: &DecomposedTaskPlan) {
        let mut guard = lock_unpoisoned(&self.state);
        for sub in &plan.subtasks {
            if let Some(group) = sub
                .parallel_group
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
            {
                let raw_id = sub.subtask_id.trim();
                if !raw_id.is_empty() {
                    guard.parallel_groups.insert(raw_id.to_owned(), group.clone());
                }
                let safe_id = sanitize_path_segment(&sub.subtask_id, "subtask");
                guard.parallel_groups.insert(safe_id, group);
            }
        }
    }

    pub(super) fn sync_plan(&self, plan: &StagePlan) {
        if plan.stages.is_empty() {
            return;
        }
        let mut guard = lock_unpoisoned(&self.state);
        let should_replace = match guard.canonical_plan.as_ref() {
            None => true,
            Some(existing) => {
                existing.plan_id != plan.plan_id || plan.stages.len() > existing.stages.len()
            }
        };
        if should_replace {
            guard.plan_epoch = guard.plan_epoch.saturating_add(1);
            guard.monolithic_override_epoch = None;
            guard.canonical_plan = Some(plan.clone());
        }
        record_plan_parallel_groups(plan, &mut guard.parallel_groups);
    }

    pub(super) fn clear_plan_with_epoch(&self) -> u64 {
        let mut guard = lock_unpoisoned(&self.state);
        guard.plan_epoch = guard.plan_epoch.saturating_add(1);
        let epoch = guard.plan_epoch;
        guard.monolithic_override_epoch = Some(epoch);
        guard.canonical_plan = None;
        guard.active_claims.clear();
        epoch
    }

    pub(super) fn is_monolithic_override(&self) -> bool {
        lock_unpoisoned(&self.state).monolithic_override_epoch.is_some()
    }

    pub(super) fn evict_verified_stages(&self, stage_ids: &BTreeSet<String>) -> usize {
        if stage_ids.is_empty() {
            return 0;
        }
        let mut guard = lock_unpoisoned(&self.state);
        let before = guard.verified_stages.len();
        guard
            .verified_stages
            .retain(|sid| !stage_ids.contains(sid));
        for sid in stage_ids {
            guard.active_claims.remove(sid);
        }
        before.saturating_sub(guard.verified_stages.len())
    }

    pub(super) fn plan_epoch(&self) -> u64 {
        lock_unpoisoned(&self.state).plan_epoch
    }

    pub(super) fn canonical_plan(&self) -> Option<StagePlan> {
        lock_unpoisoned(&self.state).canonical_plan.clone()
    }

    pub(super) fn mark_verified(&self, stage_id: &str) {
        let trimmed = stage_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = lock_unpoisoned(&self.state);
        guard.verified_stages.insert(trimmed.to_owned());
        guard.active_claims.remove(trimmed);
    }

    pub(super) fn claim_next_ready_stage(
        self: &Arc<Self>,
        slot_index: usize,
        ledger: &StageLedger,
    ) -> Option<StageLeaseGuard> {
        let ready = ledger.ready_stages();
        if ready.is_empty() {
            return None;
        }
        let mut guard = lock_unpoisoned(&self.state);
        for w in &ledger.witnesses {
            let trimmed = w.stage_id.trim();
            if !trimmed.is_empty() {
                guard.verified_stages.insert(trimmed.to_owned());
                guard.active_claims.remove(trimmed);
            }
        }

        let candidates: Vec<&StageNode> = ready
            .into_iter()
            .filter(|node| !guard.verified_stages.contains(&node.stage_id))
            .collect();
        if candidates.is_empty() {
            return None;
        }

        let mut held_groups_by_others: HashSet<String> = HashSet::new();
        for (claimed_sid, holders) in &guard.active_claims {
            if holders.iter().any(|&holder| holder != slot_index)
                && let Some(group) = resolve_stage_parallel_group(claimed_sid, None, &guard)
            {
                held_groups_by_others.insert(group);
            }
        }

        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        struct StageClaimRank {
            is_claimed_by_other: bool,
            group_held_by_other: bool,
            other_holders: usize,
            total_holders: usize,
            idx: usize,
        }

        let mut best_choice: Option<(StageClaimRank, String)> = None;
        for (idx, node) in candidates.iter().enumerate() {
            let sid = node.stage_id.as_str();
            let (other_holders, total_holders) = match guard.active_claims.get(sid) {
                Some(holders) => (
                    holders.iter().filter(|&&h| h != slot_index).count(),
                    holders.len(),
                ),
                None => (0, 0),
            };
            let is_claimed_by_other = other_holders > 0;
            let group_held_by_other = resolve_stage_parallel_group(sid, Some(node), &guard)
                .as_deref()
                .is_some_and(|g| held_groups_by_others.contains(g));
            let key = StageClaimRank {
                is_claimed_by_other,
                group_held_by_other,
                other_holders,
                total_holders,
                idx,
            };
            let replace = match best_choice.as_ref() {
                None => true,
                Some((best_key, _)) => key < *best_key,
            };
            if replace {
                best_choice = Some((key, sid.to_owned()));
            }
        }

        let (_, chosen_stage_id) = best_choice?;
        guard
            .active_claims
            .entry(chosen_stage_id.clone())
            .or_default()
            .insert(slot_index);

        Some(StageLeaseGuard {
            coordinator: Arc::clone(self),
            stage_id: chosen_stage_id,
            slot_index,
            released: false,
        })
    }

    fn release_claim(&self, stage_id: &str, slot_index: usize) {
        let mut guard = lock_unpoisoned(&self.state);
        let should_remove = if let Some(holders) = guard.active_claims.get_mut(stage_id) {
            holders.remove(&slot_index);
            holders.is_empty()
        } else {
            false
        };
        if should_remove {
            guard.active_claims.remove(stage_id);
        }
    }
}

#[derive(Debug)]
pub(super) struct StageLeaseGuard {
    coordinator: Arc<StageCoordinator>,
    stage_id: String,
    slot_index: usize,
    released: bool,
}

impl StageLeaseGuard {
    pub(super) fn stage_id(&self) -> &str {
        &self.stage_id
    }

    pub(super) fn release_now(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.coordinator.release_claim(&self.stage_id, self.slot_index);
    }
}

impl Drop for StageLeaseGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

#[cfg(test)]
mod tests {
    use ctf_solver::escalate::{
        ESCALATE_SCHEMA_VERSION, EscalateTask, PolicyMode, StageNode, StagePlan, VerifierKind,
    };
    use serde_json::json;

    use crate::stages::StageLedger;

    use super::*;

    fn sample_stage_node(id: &str, deps: &[&str], parallel_group: Option<&str>) -> StageNode {
        let mut spec = json!({
            "runner": "python3",
            "harness_relpath": format!("scratch/verify_{id}.py"),
            "assertions": [
                {"path": "baseline.ok", "op": "eq", "value": false},
                {"path": "candidate.verified", "op": "eq", "value": true}
            ]
        });
        if let Some(group) = parallel_group
            && let Some(obj) = spec.as_object_mut()
        {
            obj.insert(String::from("parallel_group"), Value::String(group.to_owned()));
        }
        StageNode {
            stage_id: id.to_owned(),
            label: id.to_owned(),
            depends_on: deps.iter().map(|s| (*s).to_owned()).collect(),
            shared_vars: Vec::new(),
            produces: Vec::new(),
            consumes: Vec::new(),
            artifact_blake3: None,
            exec_witness: None,
            isolated_dispatch: false,
            input_ports: Vec::new(),
            output_ports: Vec::new(),
            reduction: None,
            assumes: Vec::new(),
            task: EscalateTask {
                id: id.to_owned(),
                kind: VerifierKind::LocalCommandWitness,
                policy: PolicyMode::TruthfulQuarantine,
                spec,
                description: None,
            },
        }
    }

    #[test]
    fn coordinator_prefers_unclaimed_distinct_parallel_groups_and_releases_on_drop() {
        let plan = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("plan-coord-1"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                sample_stage_node("s1", &[], Some("branch_a")),
                sample_stage_node("s2", &[], Some("branch_a")),
                sample_stage_node("s3", &[], Some("branch_b")),
                sample_stage_node("s4", &["s1", "s3"], None),
            ],
        };
        let ledger = StageLedger {
            plan: Some(plan.clone()),
            ..StageLedger::default()
        };

        let coord = Arc::new(StageCoordinator::new(Some(plan)));
        let g0 = coord.claim_next_ready_stage(0, &ledger);
        assert_eq!(g0.as_ref().map(StageLeaseGuard::stage_id), Some("s1"));

        let g1 = coord.claim_next_ready_stage(1, &ledger);
        assert_eq!(g1.as_ref().map(StageLeaseGuard::stage_id), Some("s3"));

        let g2 = coord.claim_next_ready_stage(2, &ledger);
        assert_eq!(g2.as_ref().map(StageLeaseGuard::stage_id), Some("s2"));

        let g3 = coord.claim_next_ready_stage(3, &ledger);
        assert_eq!(g3.as_ref().map(StageLeaseGuard::stage_id), Some("s1"));

        drop(g3);
        coord.mark_verified("s1");
        drop(g0);
        drop(g1);
        drop(g2);

        let g_after = coord.claim_next_ready_stage(0, &ledger);
        assert_eq!(g_after.as_ref().map(StageLeaseGuard::stage_id), Some("s2"));
    }

    #[test]
    fn sync_plan_upgrades_on_new_plan_id_or_richer_plan() {
        let plan_a = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("p1"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![sample_stage_node("s1", &[], None)],
        };
        let plan_b = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("p1"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![
                sample_stage_node("s1", &[], None),
                sample_stage_node("s2", &["s1"], None),
            ],
        };
        let plan_c = StagePlan {
            schema_version: ESCALATE_SCHEMA_VERSION,
            plan_id: String::from("p2"),
            policy: PolicyMode::TruthfulQuarantine,
            representation: None,
            reframe_mode: None,
            compose: None,
            stages: vec![sample_stage_node("alt", &[], None)],
        };

        let coord = StageCoordinator::new(None);
        assert!(coord.canonical_plan().is_none());
        coord.sync_plan(&plan_a);
        assert_eq!(coord.canonical_plan().map(|p| p.stages.len()), Some(1));
        coord.sync_plan(&plan_b);
        assert_eq!(coord.canonical_plan().map(|p| p.stages.len()), Some(2));
        coord.sync_plan(&plan_a);
        assert_eq!(coord.canonical_plan().map(|p| p.stages.len()), Some(2));
        coord.sync_plan(&plan_c);
        assert_eq!(
            coord.canonical_plan().map(|p| p.plan_id),
            Some(String::from("p2"))
        );

        let cleared_epoch = coord.clear_plan_with_epoch();
        assert!(cleared_epoch > 0);
        assert!(coord.canonical_plan().is_none());
        assert!(coord.is_monolithic_override());
        coord.mark_verified("alt");
        let evicted = coord.evict_verified_stages(&BTreeSet::from([String::from("alt")]));
        assert_eq!(evicted, 1);
    }
}

use std::collections::BTreeMap;

use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::prompt::{DisprovedHypothesis, DisprovedKind};

use super::protocol::{
    BotBusEvent, BotVetoNotice, BusFactRecord, BusHints, ClosedDirectionRecord,
    ProposeTechniqueParams, RespondVetoParams, ScoutVerdictResult, SubmitScoutVerdictParams,
    SurfaceClaimRecord, TechniqueProposalResult, VetoResponseResult,
};

pub const MAX_INLINE_PEER_DELTA_ITEMS: usize = 8;
pub const MAX_INLINE_PEER_DELTA_CHARS: usize = 1_200;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusVetoEventPayload {
    #[serde(default)]
    pub feasible: Option<bool>,
    #[serde(default)]
    pub technique_summary: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub suggested_pivot: Option<String>,
    #[serde(default)]
    pub slot_index: Option<usize>,
}

fn clean_optional_text(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

impl BusVetoEventPayload {
    pub fn from_value(payload: &Value) -> Self {
        if let Ok(mut parsed) = serde_json::from_value::<Self>(payload.clone()) {
            parsed.suggested_pivot = clean_optional_text(parsed.suggested_pivot.as_deref());
            parsed.technique_summary = clean_optional_text(parsed.technique_summary.as_deref());
            return parsed;
        }
        Self {
            feasible: payload.get("feasible").and_then(Value::as_bool),
            technique_summary: clean_optional_text(
                payload.get("technique_summary").and_then(Value::as_str),
            ),
            reason: payload
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            evidence: payload
                .get("evidence")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            suggested_pivot: clean_optional_text(
                payload.get("suggested_pivot").and_then(Value::as_str),
            ),
            slot_index: payload_slot_index(payload),
        }
    }
}

pub fn format_veto_notice_summary(notice: &BotVetoNotice) -> String {
    let mut out = format!(
        "[veto ep={}] technique='{}' reason='{}'",
        notice.epoch,
        notice.technique_summary.trim(),
        notice.reason.trim(),
    );
    if !notice.evidence.trim().is_empty() {
        out.push_str(&format!(" evidence='{}'", notice.evidence.trim()));
    }
    if let Some(pivot) = clean_optional_text(notice.suggested_pivot.as_deref()) {
        out.push_str(&format!(" suggested_pivot='{pivot}'"));
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct BotBusState {
    pub current_epoch: u64,
    pub current_technique: Option<String>,
    pub last_seq: u64,
    pub events: Vec<BotBusEvent>,
    pub active_veto: Option<BotVetoNotice>,
    pub rebuttals_by_epoch: BTreeMap<u64, u32>,
    pub active_epochs_by_slot: BTreeMap<usize, u64>,
    pub active_vetos_by_slot: BTreeMap<usize, BotVetoNotice>,
    pub active_claims_by_slot: BTreeMap<usize, SurfaceClaimRecord>,
    pub disproved_directions: Vec<ClosedDirectionRecord>,
    pub recent_facts: Vec<BusFactRecord>,
    pub pending_scout_epochs: BTreeMap<u64, String>,
    pub pending_scout_slots: BTreeMap<u64, usize>,
}

pub(super) fn payload_slot_index(payload: &Value) -> Option<usize> {
    payload
        .get("slot_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

impl BotBusState {
    fn sync_legacy_active_veto(&mut self) {
        self.active_veto = self
            .active_vetos_by_slot
            .get(&0)
            .cloned()
            .or_else(|| self.active_vetos_by_slot.values().next().cloned());
    }

    fn push_disproved_direction(
        &mut self,
        direction: String,
        reason: String,
        slot_index: Option<usize>,
        seq: u64,
        kind: Option<DisprovedKind>,
    ) {
        let clean_dir = direction.trim().to_owned();
        if clean_dir.is_empty() {
            return;
        }
        let clean_reason = reason.trim().to_owned();
        self.disproved_directions.push(ClosedDirectionRecord {
            direction: clean_dir,
            reason: clean_reason,
            slot_index,
            seq,
            kind,
        });
        if self.disproved_directions.len() > 64 {
            let drop_n = self.disproved_directions.len().saturating_sub(64);
            self.disproved_directions.drain(..drop_n);
        }
    }

    pub fn active_veto_for_slot(&self, slot_index: Option<usize>) -> Option<BotVetoNotice> {
        match slot_index {
            Some(slot) => self.active_vetos_by_slot.get(&slot).cloned(),
            None => self
                .active_vetos_by_slot
                .get(&0)
                .cloned()
                .or_else(|| self.active_veto.clone()),
        }
    }

    pub fn pending_veto_for_slot(&self, slot_index: Option<usize>) -> Option<BotVetoNotice> {
        self.active_veto_for_slot(slot_index)
            .filter(|v| !v.rebuttal_used)
    }

    pub fn is_epoch_active(&self, epoch: u64) -> bool {
        if epoch == 0 {
            return false;
        }
        self.pending_scout_epochs.contains_key(&epoch)
            || (epoch == self.current_epoch && self.current_technique.is_some())
    }

    pub fn apply_event(&mut self, event: BotBusEvent) {
        self.last_seq = self.last_seq.max(event.seq);
        match event.kind.as_str() {
            "technique_proposed" => {
                let slot_key = payload_slot_index(&event.payload).unwrap_or(0);
                let summary = event
                    .payload
                    .get("technique_summary")
                    .or_else(|| event.payload.get("summary"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if event.epoch > 0 {
                    if let Some(old_ep) = self.active_epochs_by_slot.get(&slot_key).copied()
                        && event.epoch > old_ep
                    {
                        self.pending_scout_epochs.remove(&old_ep);
                        self.pending_scout_slots.remove(&old_ep);
                    }
                    let slot_is_newer = self
                        .active_epochs_by_slot
                        .get(&slot_key)
                        .is_none_or(|&old| event.epoch >= old);
                    if slot_is_newer {
                        self.active_epochs_by_slot.insert(slot_key, event.epoch);
                        self.pending_scout_epochs.insert(
                            event.epoch,
                            summary
                                .clone()
                                .unwrap_or_else(|| format!("epoch-{}", event.epoch)),
                        );
                        self.pending_scout_slots.insert(event.epoch, slot_key);
                    }
                    if event.epoch >= self.current_epoch {
                        self.current_epoch = event.epoch;
                        self.current_technique = summary;
                    }
                }
            }
            "auto_scout_triggered" => {
                let slot_key = payload_slot_index(&event.payload).unwrap_or(0);
                let target_epoch = event
                    .payload
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .filter(|&e| e > 0)
                    .unwrap_or(event.epoch);
                let summary = event
                    .payload
                    .get("technique_summary")
                    .or_else(|| event.payload.get("summary"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| String::from("auto-scout inferred strategy"));
                if target_epoch > 0 {
                    if let Some(old_ep) = self.active_epochs_by_slot.get(&slot_key).copied()
                        && target_epoch > old_ep
                    {
                        self.pending_scout_epochs.remove(&old_ep);
                        self.pending_scout_slots.remove(&old_ep);
                    }
                    let slot_is_newer = self
                        .active_epochs_by_slot
                        .get(&slot_key)
                        .is_none_or(|&old| target_epoch >= old);
                    if slot_is_newer {
                        self.active_epochs_by_slot.insert(slot_key, target_epoch);
                        self.pending_scout_epochs
                            .insert(target_epoch, summary.clone());
                        self.pending_scout_slots.insert(target_epoch, slot_key);
                    }
                    if target_epoch >= self.current_epoch {
                        self.current_epoch = target_epoch;
                        self.current_technique = Some(summary);
                    }
                }
            }
            "scout_verdict" => {
                let parsed = BusVetoEventPayload::from_value(&event.payload);
                let feasible = parsed.feasible.unwrap_or(false);
                let target_slot = parsed
                    .slot_index
                    .or_else(|| self.pending_scout_slots.get(&event.epoch).copied())
                    .unwrap_or(0);
                if self.is_epoch_active(event.epoch) {
                    if !feasible {
                        let technique_summary = parsed
                            .technique_summary
                            .or_else(|| self.pending_scout_epochs.get(&event.epoch).cloned())
                            .or_else(|| self.current_technique.clone())
                            .unwrap_or_default();
                        let rebuttal_used = self
                            .rebuttals_by_epoch
                            .get(&event.epoch)
                            .copied()
                            .unwrap_or(0)
                            > 0;
                        let notice = BotVetoNotice {
                            challenge_id: event.challenge_id.clone(),
                            epoch: event.epoch,
                            technique_summary,
                            reason: parsed.reason,
                            evidence: parsed.evidence,
                            suggested_pivot: parsed.suggested_pivot,
                            rebuttal_used,
                            issued_at_unix: event.timestamp_unix,
                        };
                        self.active_vetos_by_slot.insert(target_slot, notice);
                        self.sync_legacy_active_veto();
                    } else if self
                        .active_vetos_by_slot
                        .get(&target_slot)
                        .is_some_and(|v| v.epoch == event.epoch)
                    {
                        self.active_vetos_by_slot.remove(&target_slot);
                        self.sync_legacy_active_veto();
                    }
                }
            }
            "veto_issued" => {
                let parsed = BusVetoEventPayload::from_value(&event.payload);
                let target_slot = parsed
                    .slot_index
                    .or_else(|| self.pending_scout_slots.get(&event.epoch).copied())
                    .unwrap_or(0);
                if self.is_epoch_active(event.epoch) {
                    let technique_summary = parsed
                        .technique_summary
                        .or_else(|| self.pending_scout_epochs.get(&event.epoch).cloned())
                        .or_else(|| self.current_technique.clone())
                        .unwrap_or_default();
                    let rebuttal_used = self
                        .rebuttals_by_epoch
                        .get(&event.epoch)
                        .copied()
                        .unwrap_or(0)
                        > 0;
                    let notice = BotVetoNotice {
                        challenge_id: event.challenge_id.clone(),
                        epoch: event.epoch,
                        technique_summary,
                        reason: parsed.reason,
                        evidence: parsed.evidence,
                        suggested_pivot: parsed.suggested_pivot,
                        rebuttal_used,
                        issued_at_unix: event.timestamp_unix,
                    };
                    self.active_vetos_by_slot.insert(target_slot, notice);
                    self.sync_legacy_active_veto();
                }
            }
            "veto_response" => {
                let accepted = event
                    .payload
                    .get("accepted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let target_slot = payload_slot_index(&event.payload)
                    .or_else(|| {
                        self.active_vetos_by_slot
                            .iter()
                            .find_map(|(&s, v)| (v.epoch == event.epoch).then_some(s))
                    })
                    .unwrap_or(0);
                if accepted {
                    let removed = if self
                        .active_vetos_by_slot
                        .get(&target_slot)
                        .is_some_and(|v| v.epoch == event.epoch)
                    {
                        self.active_vetos_by_slot.remove(&target_slot)
                    } else {
                        None
                    };
                    let fallback_dir = self.pending_scout_epochs.get(&event.epoch).cloned();
                    self.sync_legacy_active_veto();
                    self.pending_scout_epochs.remove(&event.epoch);
                    self.pending_scout_slots.remove(&event.epoch);
                    let kind = event
                        .payload
                        .get("kind")
                        .and_then(Value::as_str)
                        .and_then(DisprovedKind::parse_str);
                    if let Some(veto) = removed {
                        self.push_disproved_direction(
                            veto.technique_summary,
                            veto.reason,
                            Some(target_slot),
                            event.seq,
                            kind,
                        );
                    } else if let Some(dir) = fallback_dir {
                        self.push_disproved_direction(
                            dir,
                            String::from("veto accepted"),
                            Some(target_slot),
                            event.seq,
                            kind,
                        );
                    }
                } else {
                    let count = self.rebuttals_by_epoch.entry(event.epoch).or_insert(0);
                    *count = count.saturating_add(1);
                    if let Some(veto) = self.active_vetos_by_slot.get_mut(&target_slot)
                        && veto.epoch == event.epoch
                    {
                        veto.rebuttal_used = true;
                    }
                    self.sync_legacy_active_veto();
                }
            }
            "veto_accepted" => {
                let target_slot = payload_slot_index(&event.payload)
                    .or_else(|| {
                        self.active_vetos_by_slot
                            .iter()
                            .find_map(|(&s, v)| (v.epoch == event.epoch).then_some(s))
                    })
                    .unwrap_or(0);
                let removed = if self
                    .active_vetos_by_slot
                    .get(&target_slot)
                    .is_some_and(|v| v.epoch == event.epoch)
                {
                    self.active_vetos_by_slot.remove(&target_slot)
                } else {
                    None
                };
                let direction = removed
                    .as_ref()
                    .map(|v| v.technique_summary.clone())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        event
                            .payload
                            .get("technique_summary")
                            .or_else(|| event.payload.get("direction"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .or_else(|| self.pending_scout_epochs.get(&event.epoch).cloned())
                    .unwrap_or_default();
                let reason = removed
                    .as_ref()
                    .map(|v| v.reason.clone())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        event
                            .payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| String::from("veto accepted"));
                let kind = event
                    .payload
                    .get("kind")
                    .and_then(Value::as_str)
                    .and_then(DisprovedKind::parse_str);
                self.sync_legacy_active_veto();
                self.pending_scout_epochs.remove(&event.epoch);
                self.pending_scout_slots.remove(&event.epoch);
                self.push_disproved_direction(direction, reason, Some(target_slot), event.seq, kind);
            }
            "veto_rebutted" => {
                let target_slot = payload_slot_index(&event.payload)
                    .or_else(|| {
                        self.active_vetos_by_slot
                            .iter()
                            .find_map(|(&s, v)| (v.epoch == event.epoch).then_some(s))
                    })
                    .unwrap_or(0);
                let count = self.rebuttals_by_epoch.entry(event.epoch).or_insert(0);
                *count = count.saturating_add(1);
                if let Some(veto) = self.active_vetos_by_slot.get_mut(&target_slot)
                    && veto.epoch == event.epoch
                {
                    veto.rebuttal_used = true;
                }
                self.sync_legacy_active_veto();
            }
            "force_pivot" => {
                let slot_key = payload_slot_index(&event.payload)
                    .or_else(|| self.pending_scout_slots.get(&event.epoch).copied())
                    .unwrap_or(0);
                let closed_veto = self
                    .active_vetos_by_slot
                    .get(&slot_key)
                    .filter(|v| v.epoch <= event.epoch || event.epoch == 0)
                    .cloned();
                let direction = event
                    .payload
                    .get("direction")
                    .or_else(|| event.payload.get("technique_summary"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        closed_veto
                            .as_ref()
                            .map(|v| v.technique_summary.clone())
                            .filter(|s| !s.trim().is_empty())
                    })
                    .or_else(|| self.pending_scout_epochs.get(&event.epoch).cloned())
                    .unwrap_or_default();
                let reason = event
                    .payload
                    .get("reason")
                    .or_else(|| event.payload.get("summary"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        closed_veto
                            .as_ref()
                            .map(|v| v.reason.clone())
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| String::from("force_pivot"));
                self.pending_scout_epochs.remove(&event.epoch);
                self.pending_scout_slots.remove(&event.epoch);
                if closed_veto.is_some() {
                    self.active_vetos_by_slot.remove(&slot_key);
                }
                self.sync_legacy_active_veto();
                if self
                    .active_epochs_by_slot
                    .get(&slot_key)
                    .copied()
                    .is_some_and(|ep| ep <= event.epoch)
                {
                    self.active_epochs_by_slot.remove(&slot_key);
                }
                let next_epoch = event
                    .payload
                    .get("next_epoch")
                    .and_then(Value::as_u64)
                    .filter(|&e| e > self.current_epoch)
                    .unwrap_or_else(|| self.current_epoch.max(event.epoch).saturating_add(1));
                self.current_epoch = next_epoch;
                if self.pending_scout_epochs.is_empty() {
                    self.current_technique = None;
                }
                let kind = event
                    .payload
                    .get("kind")
                    .and_then(Value::as_str)
                    .and_then(DisprovedKind::parse_str);
                self.push_disproved_direction(direction, reason, Some(slot_key), event.seq, kind);
            }
            "surface_claim" => {
                let slot_key = payload_slot_index(&event.payload).unwrap_or(0);
                let released = event
                    .payload
                    .get("released")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if released {
                    self.active_claims_by_slot.remove(&slot_key);
                } else {
                    let surface = event
                        .payload
                        .get("surface")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let attack_class = event
                        .payload
                        .get("attack_class")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let summary = event
                        .payload
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if !surface.is_empty() {
                        self.active_claims_by_slot.insert(
                            slot_key,
                            SurfaceClaimRecord {
                                slot_index: slot_key,
                                actor: event.actor.clone(),
                                surface,
                                attack_class,
                                summary,
                                seq: event.seq,
                            },
                        );
                    }
                }
            }
            "dead_end" => {
                let direction = event
                    .payload
                    .get("hypothesis")
                    .or_else(|| event.payload.get("direction"))
                    .or_else(|| event.payload.get("summary"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let reason = event
                    .payload
                    .get("reason")
                    .or_else(|| event.payload.get("evidence"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let kind = event
                    .payload
                    .get("kind")
                    .and_then(Value::as_str)
                    .and_then(DisprovedKind::parse_str);
                self.push_disproved_direction(
                    direction,
                    reason,
                    payload_slot_index(&event.payload),
                    event.seq,
                    kind,
                );
            }
            "verified_fact" | "stage_witness_verified" => {
                let fact = event
                    .payload
                    .get("fact")
                    .or_else(|| event.payload.get("summary"))
                    .or_else(|| event.payload.get("verdict_reason"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                if !fact.is_empty() {
                    self.recent_facts.push(BusFactRecord {
                        actor: event.actor.clone(),
                        slot_index: payload_slot_index(&event.payload),
                        fact,
                        seq: event.seq,
                    });
                    if self.recent_facts.len() > 64 {
                        let drop_n = self.recent_facts.len().saturating_sub(64);
                        self.recent_facts.drain(..drop_n);
                    }
                }
            }
            _ => {}
        }
        self.events.push(event);
    }

    pub fn collect_bus_hints(
        &self,
        since_seq: u64,
        exclude_actor: Option<&str>,
        slot_index: Option<usize>,
    ) -> BusHints {
        let mut dead_ends: Vec<String> = Vec::new();
        let mut claims: Vec<String> = Vec::new();
        let mut facts: Vec<String> = Vec::new();
        let mut verdicts: Vec<String> = Vec::new();

        for ev in self.events.iter().rev() {
            if ev.seq <= since_seq {
                break;
            }
            if exclude_actor.is_some_and(|a| !a.is_empty() && ev.actor == a) {
                continue;
            }
            match ev.kind.as_str() {
                "dead_end" => {
                    let h = ev
                        .payload
                        .get("hypothesis")
                        .or_else(|| ev.payload.get("direction"))
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or("direction");
                    let r = ev
                        .payload
                        .get("reason")
                        .or_else(|| ev.payload.get("evidence"))
                        .and_then(Value::as_str)
                        .unwrap_or("disproved");
                    let kind_opt = ev
                        .payload
                        .get("kind")
                        .and_then(Value::as_str)
                        .and_then(DisprovedKind::parse_str);
                    if let Some(k) = kind_opt {
                        dead_ends.push(format!("[dead_end:{}] {h}: {r}", k.as_str()));
                    } else {
                        dead_ends.push(format!("[dead_end] {h}: {r}"));
                    }
                }
                "force_pivot" => {
                    let detail = ev
                        .payload
                        .get("reason")
                        .or_else(|| ev.payload.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or("pivot");
                    let pivot = clean_optional_text(
                        ev.payload.get("suggested_pivot").and_then(Value::as_str),
                    );
                    match pivot {
                        Some(p) => dead_ends.push(format!(
                            "[force_pivot ep={}] {detail} (suggested_pivot: {p})",
                            ev.epoch
                        )),
                        None => dead_ends.push(format!("[force_pivot ep={}] {detail}", ev.epoch)),
                    }
                }
                "surface_claim" => {
                    let ev_slot = payload_slot_index(&ev.payload).unwrap_or(0);
                    let is_active = self
                        .active_claims_by_slot
                        .get(&ev_slot)
                        .is_some_and(|c| c.seq == ev.seq);
                    let same_slot = slot_index.is_some_and(|s| s == ev_slot);
                    if is_active && !same_slot {
                        let s = ev
                            .payload
                            .get("surface")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let c = ev
                            .payload
                            .get("attack_class")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if !s.is_empty() {
                            claims.push(format!("[peer_claim {}] {s}/{c}", ev.actor));
                        }
                    }
                }
                "verified_fact" | "stage_witness_verified" => {
                    if let Some(fact) = ev
                        .payload
                        .get("fact")
                        .or_else(|| ev.payload.get("summary"))
                        .or_else(|| ev.payload.get("verdict_reason"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let tag = if ev.kind == "stage_witness_verified" {
                            "witness"
                        } else {
                            "fact"
                        };
                        facts.push(format!("[{tag} {}] {fact}", ev.actor));
                    }
                }
                "scout_verdict" => {
                    let parsed = BusVetoEventPayload::from_value(&ev.payload);
                    let ok = parsed.feasible.unwrap_or(false);
                    let tag = if ok { "scout_approved" } else { "scout_veto" };
                    match parsed.suggested_pivot {
                        Some(pivot) => verdicts.push(format!(
                            "[{tag} ep={}] {} (suggested_pivot: {pivot})",
                            ev.epoch, parsed.reason
                        )),
                        None => verdicts.push(format!("[{tag} ep={}] {}", ev.epoch, parsed.reason)),
                    }
                }
                "veto_issued" => {
                    let parsed = BusVetoEventPayload::from_value(&ev.payload);
                    match parsed.suggested_pivot {
                        Some(pivot) => verdicts.push(format!(
                            "[veto_issued ep={}] {} (suggested_pivot: {pivot})",
                            ev.epoch, parsed.reason
                        )),
                        None => {
                            verdicts.push(format!("[veto_issued ep={}] {}", ev.epoch, parsed.reason))
                        }
                    }
                }
                _ => {}
            }
        }

        let mut peer_delta = Vec::new();
        let mut total_chars = 0usize;
        for bucket in [dead_ends, verdicts, claims, facts] {
            for line in bucket {
                let line_chars = line.chars().count();
                if peer_delta.len() >= MAX_INLINE_PEER_DELTA_ITEMS
                    || total_chars.saturating_add(line_chars) > MAX_INLINE_PEER_DELTA_CHARS
                {
                    break;
                }
                total_chars = total_chars.saturating_add(line_chars);
                peer_delta.push(line);
            }
            if peer_delta.len() >= MAX_INLINE_PEER_DELTA_ITEMS
                || total_chars >= MAX_INLINE_PEER_DELTA_CHARS
            {
                break;
            }
        }

        BusHints {
            latest_seq: self.last_seq,
            current_epoch: self.current_epoch,
            urgent_veto: self.pending_veto_for_slot(slot_index),
            peer_delta,
        }
    }

    pub fn propose_technique(
        &mut self,
        params: &ProposeTechniqueParams,
        now_unix: i64,
    ) -> CtfResult<(TechniqueProposalResult, BotBusEvent)> {
        let summary = params.technique_summary.trim();
        if summary.is_empty() {
            return Err(CtfError::validation(
                "technique_summary",
                "technique_summary must be non-empty",
            ));
        }
        let next_epoch = self.current_epoch.saturating_add(1);
        let next_seq = self.last_seq.saturating_add(1);
        let summary_owned = summary.to_owned();
        let actor = params
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or("worker")
            .to_owned();
        let mut payload = json!({
            "technique_summary": summary_owned,
            "expected_complexity": params.expected_complexity,
            "estimated_seconds": params.estimated_seconds,
        });
        if let Some(slot) = params.slot_index
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("slot_index"), json!(slot));
        }
        let event = BotBusEvent {
            seq: next_seq,
            epoch: next_epoch,
            challenge_id: params.challenge_id.clone(),
            kind: String::from("technique_proposed"),
            actor,
            timestamp_unix: now_unix,
            payload,
        };
        self.apply_event(event.clone());
        Ok((
            TechniqueProposalResult {
                challenge_id: params.challenge_id.clone(),
                epoch: next_epoch,
                seq: next_seq,
                technique_summary: summary_owned,
                expected_complexity: params.expected_complexity.clone(),
                estimated_seconds: params.estimated_seconds,
            },
            event,
        ))
    }

    pub fn submit_scout_verdict(
        &mut self,
        params: &SubmitScoutVerdictParams,
        now_unix: i64,
    ) -> CtfResult<(
        ScoutVerdictResult,
        Option<BotBusEvent>,
        Option<DisprovedHypothesis>,
    )> {
        let reason = params.reason.trim();
        if reason.is_empty() {
            return Err(CtfError::validation("reason", "reason must be non-empty"));
        }
        let evidence = params.evidence.trim();
        if evidence.is_empty() {
            return Err(CtfError::validation(
                "evidence",
                "evidence must be non-empty",
            ));
        }

        if !self.is_epoch_active(params.epoch) {
            return Ok((
                ScoutVerdictResult {
                    challenge_id: params.challenge_id.clone(),
                    epoch: params.epoch,
                    current_epoch: self.current_epoch,
                    accepted_verdict: false,
                    stale_epoch: true,
                    feasible: params.feasible,
                    veto_issued: false,
                    seq: None,
                    current_technique: self.current_technique.clone(),
                },
                None,
                None,
            ));
        }

        let next_seq = self.last_seq.saturating_add(1);
        let technique_summary = self
            .pending_scout_epochs
            .get(&params.epoch)
            .cloned()
            .or_else(|| self.current_technique.clone())
            .unwrap_or_else(|| format!("epoch-{}", params.epoch));
        let suggested_pivot = params
            .suggested_pivot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let resolved_slot = params
            .slot_index
            .or_else(|| self.pending_scout_slots.get(&params.epoch).copied());
        let actor = params
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or("scout")
            .to_owned();
        let mut payload = json!({
            "feasible": params.feasible,
            "estimated_seconds": params.estimated_seconds,
            "technique_summary": technique_summary,
            "reason": reason,
            "evidence": evidence,
            "suggested_pivot": suggested_pivot,
            "vetoed": !params.feasible,
        });
        if let Some(slot) = resolved_slot
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("slot_index"), json!(slot));
        }
        let event = BotBusEvent {
            seq: next_seq,
            epoch: params.epoch,
            challenge_id: params.challenge_id.clone(),
            kind: String::from("scout_verdict"),
            actor,
            timestamp_unix: now_unix,
            payload,
        };
        self.apply_event(event.clone());
        let disproved = if !params.feasible {
            Some(DisprovedHypothesis {
                hypothesis: technique_summary,
                evidence: format!("{reason}: {evidence}"),
            })
        } else {
            None
        };
        Ok((
            ScoutVerdictResult {
                challenge_id: params.challenge_id.clone(),
                epoch: params.epoch,
                current_epoch: self.current_epoch,
                accepted_verdict: true,
                stale_epoch: false,
                feasible: params.feasible,
                veto_issued: !params.feasible,
                seq: Some(next_seq),
                current_technique: None,
            },
            Some(event),
            disproved,
        ))
    }

    pub fn poll_bus(&self, since_seq: u64) -> Vec<BotBusEvent> {
        self.events
            .iter()
            .filter(|ev| ev.seq > since_seq)
            .cloned()
            .collect()
    }

    pub fn respond_veto(
        &mut self,
        params: &RespondVetoParams,
        now_unix: i64,
    ) -> CtfResult<(VetoResponseResult, Vec<BotBusEvent>)> {
        let trimmed_proof = params
            .proof
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if !params.accepted && trimmed_proof.is_none() {
            return Err(CtfError::validation(
                "proof",
                "non-empty proof is required when rejecting a veto (accepted=false)",
            ));
        }

        let matched_slot = match params.slot_index {
            Some(slot) => self.active_vetos_by_slot.get(&slot).map(|v| (slot, v.clone())),
            None => match params.epoch {
                Some(req_epoch) => self
                    .active_vetos_by_slot
                    .iter()
                    .find(|(_, v)| v.epoch == req_epoch)
                    .map(|(&s, v)| (s, v.clone()))
                    .or_else(|| self.active_veto_for_slot(None).map(|v| (0usize, v))),
                None => self
                    .active_vetos_by_slot
                    .get(&0)
                    .map(|v| (0usize, v.clone()))
                    .or_else(|| {
                        self.active_vetos_by_slot
                            .iter()
                            .next()
                            .map(|(&s, v)| (s, v.clone()))
                    })
                    .or_else(|| self.active_veto.clone().map(|v| (0usize, v))),
            },
        };
        let Some((target_slot, active)) = matched_slot else {
            return Err(CtfError::validation(
                "epoch",
                format!("no active veto for challenge `{}`", params.challenge_id),
            ));
        };
        let target_epoch = params.epoch.unwrap_or(active.epoch);
        if active.epoch != target_epoch {
            return Err(CtfError::validation(
                "epoch",
                format!(
                    "veto epoch mismatch: active veto is epoch {}, got {}",
                    active.epoch, target_epoch
                ),
            ));
        }

        let existing_rebuttals = self
            .rebuttals_by_epoch
            .get(&target_epoch)
            .copied()
            .unwrap_or(0);
        if !params.accepted && existing_rebuttals >= 1 {
            return Err(CtfError::validation(
                "epoch",
                format!(
                    "rebuttal limit exceeded for epoch {}: at most 1 rebuttal is allowed per epoch",
                    target_epoch
                ),
            ));
        }

        let next_tech = params
            .next_technique
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let next_rebuttal_count = if params.accepted {
            existing_rebuttals
        } else {
            existing_rebuttals.saturating_add(1)
        };
        let seq = self.last_seq.saturating_add(1);
        let actor = params
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or("worker")
            .to_owned();
        let mut payload = json!({
            "accepted": params.accepted,
            "proof": trimmed_proof,
            "next_technique": next_tech,
            "veto_cleared": params.accepted,
            "rebuttal_count": next_rebuttal_count,
        });
        let stamped_slot = params.slot_index.or(Some(target_slot));
        if let Some(slot) = stamped_slot
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("slot_index"), json!(slot));
        }
        let veto_event = BotBusEvent {
            seq,
            epoch: target_epoch,
            challenge_id: params.challenge_id.clone(),
            kind: String::from("veto_response"),
            actor,
            timestamp_unix: now_unix,
            payload,
        };
        self.apply_event(veto_event.clone());

        let mut emitted = vec![veto_event];
        let mut next_epoch = None;
        if params.accepted
            && let Some(ref tech) = next_tech
        {
            let prop_params = ProposeTechniqueParams {
                challenge_id: params.challenge_id.clone(),
                technique_summary: tech.clone(),
                expected_complexity: None,
                estimated_seconds: None,
                slot_index: params.slot_index.or(Some(target_slot)),
                actor: params.actor.clone(),
            };
            let (prop_res, prop_event) = self.propose_technique(&prop_params, now_unix)?;
            next_epoch = Some(prop_res.epoch);
            emitted.push(prop_event);
        }

        Ok((
            VetoResponseResult {
                challenge_id: params.challenge_id.clone(),
                epoch: target_epoch,
                accepted: params.accepted,
                veto_cleared: params.accepted,
                rebuttal_count: next_rebuttal_count,
                seq,
                next_epoch,
            },
            emitted,
        ))
    }
}

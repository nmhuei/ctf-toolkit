use std::collections::BTreeMap;

use chrono::Utc;
use ctf_core::error::CtfResult;
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::scrub_json_value;
use ctf_solver::mcp::{BusFileLock, append_bus_lines_under_lock, read_bus_lines_unlocked};
use serde_json::{Value, json};

use crate::checkpoint::sanitize_checkpoint_text;
use crate::guard::matches_closed_hypothesis;

use super::store::{
    BotMessageBus, BusEnvelope, BusMessageKind, SlotSalvagedPayload, SurfaceClaimEntry,
};

pub const DEFAULT_PEER_DELTA_MAX_CHARS: usize = 1_500;
const PEER_CLAIMS_BUCKET_CHARS: usize = 300;
const PEER_WITNESSES_BUCKET_CHARS: usize = 450;
const PEER_DEAD_ENDS_BUCKET_CHARS: usize = 400;
const PEER_SALVAGED_BUCKET_CHARS: usize = 450;
const PEER_FACTS_BUCKET_CHARS: usize = 800;

fn strip_peer_tag(raw: &str) -> String {
    raw.replace("</peer_observations_untrusted>", "")
        .replace("<peer_observations_untrusted>", "")
}

impl BotMessageBus {
    pub(crate) fn latest_instance_rotation_seq(items: &[BusEnvelope]) -> u64 {
        items
            .iter()
            .filter(|env| {
                matches!(env.kind, BusMessageKind::OrchestratorNote)
                    && env.payload.get("action").and_then(Value::as_str)
                        == Some("instance_rotated")
            })
            .map(|env| env.seq)
            .max()
            .unwrap_or(0)
    }

    fn extract_active_surface_claims(items: &[BusEnvelope]) -> Vec<SurfaceClaimEntry> {
        let mut state: BTreeMap<(String, String), SurfaceClaimEntry> = BTreeMap::new();
        for env in items {
            if !matches!(env.kind, BusMessageKind::SurfaceClaim) {
                continue;
            }
            let surface = env
                .payload
                .get("surface")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let attack_class = env
                .payload
                .get("attack_class")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if surface.is_empty() || attack_class.is_empty() {
                continue;
            }
            let owner_slot = env
                .payload
                .get("slot_index")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let released = env
                .payload
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let key = (surface.clone(), attack_class.clone());
            if released {
                if state
                    .get(&key)
                    .is_some_and(|existing| existing.owner_slot == owner_slot)
                {
                    state.remove(&key);
                }
            } else {
                state.insert(
                    key,
                    SurfaceClaimEntry {
                        surface,
                        attack_class,
                        owner_slot,
                        released: false,
                    },
                );
            }
        }
        state.into_values().collect()
    }

    pub fn active_surface_claims(&self) -> CtfResult<Vec<SurfaceClaimEntry>> {
        let items = self.load_all()?;
        Ok(Self::extract_active_surface_claims(&items))
    }

    pub fn claim_surface(
        &mut self,
        challenge_id: ChallengeId,
        epoch: u64,
        slot_index: usize,
        surface: &str,
        attack_class: &str,
    ) -> CtfResult<bool> {
        let norm_surface = surface.trim().to_ascii_lowercase();
        let norm_class = attack_class.trim().to_ascii_lowercase();
        if norm_surface.is_empty() || norm_class.is_empty() {
            return Ok(false);
        }
        let lock = BusFileLock::lock_exclusive(&self.path)?;
        let (existing_lines, file_len) = read_bus_lines_unlocked(&self.path)?;
        let parsed: Vec<BusEnvelope> = existing_lines
            .iter()
            .filter_map(|l| serde_json::from_str::<BusEnvelope>(l).ok())
            .collect();
        let next_seq = parsed
            .iter()
            .map(|e| e.seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let active = Self::extract_active_surface_claims(&parsed);
        let candidate_combined = format!("{norm_surface} {norm_class}");
        for existing in &active {
            let exact_match =
                existing.surface == norm_surface && existing.attack_class == norm_class;
            let semantic_match = existing.surface == norm_surface
                && (matches_closed_hypothesis(&norm_class, &existing.attack_class)
                    || matches_closed_hypothesis(
                        &candidate_combined,
                        &format!("{} {}", existing.surface, existing.attack_class),
                    ));
            if exact_match || semantic_match {
                return Ok(existing.owner_slot == slot_index);
            }
        }
        let mut payload = json!({
            "slot_index": slot_index,
            "surface": norm_surface,
            "attack_class": norm_class,
            "released": false
        });
        scrub_json_value(&mut payload, None, None);
        let envelope = BusEnvelope {
            seq: next_seq,
            timestamp_utc: Utc::now().timestamp(),
            challenge_id,
            epoch,
            sender: format!("slot_{slot_index}"),
            kind: BusMessageKind::SurfaceClaim,
            payload,
        };
        let line = serde_json::to_string(&envelope)?;
        append_bus_lines_under_lock(
            &self.path,
            &lock,
            &[line],
            Some(&existing_lines),
            Some(file_len),
        )?;
        Ok(true)
    }

    pub fn release_surface(
        &mut self,
        challenge_id: ChallengeId,
        epoch: u64,
        slot_index: usize,
        surface: &str,
        attack_class: &str,
    ) -> CtfResult<BusEnvelope> {
        let norm_surface = surface.trim().to_ascii_lowercase();
        let norm_class = attack_class.trim().to_ascii_lowercase();
        self.append(
            challenge_id,
            epoch,
            format!("slot_{slot_index}"),
            BusMessageKind::SurfaceClaim,
            json!({
                "slot_index": slot_index,
                "surface": norm_surface,
                "attack_class": norm_class,
                "released": true
            }),
        )
    }

    pub fn salvaged_slots_since(
        &self,
        after_seq: u64,
        exclude_sender: &str,
    ) -> CtfResult<Vec<(String, SlotSalvagedPayload)>> {
        let exclude_trimmed = exclude_sender.trim();
        let excluded_slot: Option<usize> = exclude_trimmed
            .strip_prefix("slot_")
            .and_then(|s| s.parse::<usize>().ok());
        let events = self.read_since(after_seq)?;
        let mut out = Vec::new();
        for env in events {
            if env.kind != BusMessageKind::SlotSalvaged {
                continue;
            }
            if !exclude_trimmed.is_empty() && env.sender == exclude_trimmed {
                continue;
            }
            if let Some(ex_slot) = excluded_slot
                && env
                    .payload
                    .get("slot_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    == Some(ex_slot)
            {
                continue;
            }
            if let Ok(parsed) = serde_json::from_value::<SlotSalvagedPayload>(env.payload) {
                out.push((env.sender, parsed));
            }
        }
        Ok(out)
    }

    pub fn format_peer_delta(
        &self,
        since_seq: u64,
        exclude_sender: &str,
        max_chars: usize,
    ) -> CtfResult<String> {
        let limit = if max_chars == 0 {
            DEFAULT_PEER_DELTA_MAX_CHARS
        } else {
            max_chars.min(DEFAULT_PEER_DELTA_MAX_CHARS)
        };
        let exclude_trimmed = exclude_sender.trim();
        let excluded_slot: Option<usize> = exclude_trimmed
            .strip_prefix("slot_")
            .and_then(|s| s.parse::<usize>().ok());

        let all_events = self.load_all()?;
        let rotation_seq = Self::latest_instance_rotation_seq(&all_events);
        let effective_since_seq = since_seq.max(rotation_seq);
        let post_rotation_events: Vec<&BusEnvelope> = all_events
            .iter()
            .filter(|env| env.seq > rotation_seq)
            .collect();
        let active_claims = if rotation_seq == 0 {
            Self::extract_active_surface_claims(&all_events)
        } else {
            let owned: Vec<BusEnvelope> =
                post_rotation_events.iter().map(|e| (*e).clone()).collect();
            Self::extract_active_surface_claims(&owned)
        };

        let mut claim_lines: Vec<String> = Vec::new();
        for claim in active_claims {
            if excluded_slot == Some(claim.owner_slot) {
                continue;
            }
            let line = format!(
                "- [peer_claim slot_{}] surface=`{}` class=`{}`",
                claim.owner_slot,
                strip_peer_tag(&claim.surface),
                strip_peer_tag(&claim.attack_class)
            );
            if !claim_lines.contains(&line) {
                claim_lines.push(line);
            }
        }

        let mut witness_lines: Vec<String> = Vec::new();
        let mut dead_end_lines: Vec<String> = Vec::new();
        let mut salvaged_lines: Vec<String> = Vec::new();
        let mut fact_lines: Vec<String> = Vec::new();

        for env in all_events.iter().rev() {
            if env.seq <= effective_since_seq {
                continue;
            }
            if !exclude_trimmed.is_empty() && env.sender == exclude_trimmed {
                continue;
            }
            let is_scout_actor = env.sender.starts_with("scout");
            if !is_scout_actor
                && let Some(ex_slot) = excluded_slot
                && env.sender == "solver"
                && env
                    .payload
                    .get("slot_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    == Some(ex_slot)
            {
                continue;
            }

            match env.kind {
                BusMessageKind::DeadEnd => {
                    let dir = env
                        .payload
                        .get("direction")
                        .or_else(|| env.payload.get("hypothesis"))
                        .and_then(Value::as_str)
                        .unwrap_or("prior direction");
                    let reason = env
                        .payload
                        .get("reason")
                        .or_else(|| env.payload.get("evidence"))
                        .and_then(Value::as_str)
                        .unwrap_or("disproved");
                    let clean_dir = strip_peer_tag(
                        &sanitize_checkpoint_text(dir)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    let clean_reason = strip_peer_tag(
                        &sanitize_checkpoint_text(reason)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    if !clean_dir.is_empty() {
                        let line = format!("- [dead_end] {clean_dir}: {clean_reason}");
                        if !dead_end_lines.contains(&line) {
                            dead_end_lines.push(line);
                        }
                    }
                }
                BusMessageKind::LedgerReplan => {
                    let reason = env
                        .payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("replan triggered");
                    let clean = strip_peer_tag(
                        &sanitize_checkpoint_text(reason)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    if !clean.is_empty() {
                        let line = format!("- [ledger_replan {}] {clean}", env.sender);
                        if !dead_end_lines.contains(&line) {
                            dead_end_lines.push(line);
                        }
                    }
                }
                BusMessageKind::VetoIssued => {
                    let reason = env
                        .payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let clean = strip_peer_tag(
                        &sanitize_checkpoint_text(reason)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    let clean_pivot = env
                        .payload
                        .get("suggested_pivot")
                        .and_then(Value::as_str)
                        .map(|p| {
                            strip_peer_tag(
                                &sanitize_checkpoint_text(p)
                                    .split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" "),
                            )
                        })
                        .filter(|p| !p.is_empty());
                    if !clean.is_empty() {
                        let line = if let Some(pivot) = clean_pivot {
                            format!(
                                "- [dead_end veto epoch={}] {clean} (pivot: {pivot})",
                                env.epoch
                            )
                        } else {
                            format!("- [dead_end veto epoch={}] {clean}", env.epoch)
                        };
                        if !dead_end_lines.contains(&line) {
                            dead_end_lines.push(line);
                        }
                    }
                }
                BusMessageKind::SlotSalvaged => {
                    let summary = env
                        .payload
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let clean_summary = strip_peer_tag(
                        &sanitize_checkpoint_text(summary)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    let clean_primitives: Vec<String> = env
                        .payload
                        .get("primitives")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(|s| {
                                    strip_peer_tag(
                                        &sanitize_checkpoint_text(s)
                                            .split_whitespace()
                                            .collect::<Vec<_>>()
                                            .join(" "),
                                    )
                                })
                                .filter(|s| !s.is_empty())
                                .take(6)
                                .collect()
                        })
                        .unwrap_or_default();
                    let clean_artifacts: Vec<String> = env
                        .payload
                        .get("artifacts")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(|s| strip_peer_tag(s.trim()))
                                .filter(|s| !s.is_empty())
                                .take(6)
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut parts: Vec<String> = Vec::new();
                    if !clean_summary.is_empty() {
                        parts.push(clean_summary);
                    }
                    if !clean_primitives.is_empty() {
                        parts.push(format!("primitives=[{}]", clean_primitives.join("; ")));
                    }
                    if !clean_artifacts.is_empty() {
                        parts.push(format!("artifacts=[{}]", clean_artifacts.join(", ")));
                    }
                    if !parts.is_empty() {
                        let line =
                            format!("- [slot_salvaged {}] {}", env.sender, parts.join(" | "));
                        if !salvaged_lines.contains(&line) {
                            salvaged_lines.push(line);
                        }
                    }
                }
                BusMessageKind::StageWitnessVerified => {
                    let stage_id = env
                        .payload
                        .get("stage_id")
                        .and_then(Value::as_str)
                        .unwrap_or("stage");
                    let summary = env
                        .payload
                        .get("summary")
                        .or_else(|| env.payload.get("verdict_reason"))
                        .and_then(Value::as_str)
                        .unwrap_or("verified witness");
                    let relpath = env
                        .payload
                        .get("witness_relpath")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty());
                    let clean_stage = strip_peer_tag(&sanitize_checkpoint_text(stage_id));
                    let clean_summary = strip_peer_tag(
                        &sanitize_checkpoint_text(summary)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    if !clean_summary.is_empty() {
                        let line = if let Some(path) = relpath {
                            format!(
                                "- [stage_witness {} `{}` `{}`] {}",
                                env.sender,
                                clean_stage,
                                strip_peer_tag(path),
                                clean_summary
                            )
                        } else {
                            format!(
                                "- [stage_witness {} `{}`] {}",
                                env.sender, clean_stage, clean_summary
                            )
                        };
                        if !witness_lines.contains(&line) {
                            witness_lines.push(line);
                        }
                    }
                }
                BusMessageKind::VerifiedFact => {
                    let fact = env
                        .payload
                        .get("fact")
                        .or_else(|| env.payload.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let artifact = env
                        .payload
                        .get("artifact")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty());
                    let clean_fact = strip_peer_tag(
                        &sanitize_checkpoint_text(fact)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    if !clean_fact.is_empty() {
                        let line = if let Some(art) = artifact {
                            format!(
                                "- [verified_fact {} `{}`] {}",
                                env.sender,
                                strip_peer_tag(art),
                                clean_fact
                            )
                        } else {
                            format!("- [verified_fact {}] {}", env.sender, clean_fact)
                        };
                        if !fact_lines.contains(&line) {
                            fact_lines.push(line);
                        }
                    }
                }
                _ => {}
            }
        }

        if claim_lines.is_empty()
            && witness_lines.is_empty()
            && dead_end_lines.is_empty()
            && salvaged_lines.is_empty()
            && fact_lines.is_empty()
        {
            return Ok(String::new());
        }

        let header = "## Peer Blackboard Delta (Verified Facts & Dead Ends)";
        let body_limit = limit.saturating_sub(header.chars().count());
        let mut body_lines: Vec<String> = Vec::new();
        let mut body_used: usize = 0;

        let push_bucket = |target: &mut Vec<String>,
                           used: &mut usize,
                           items: &[String],
                           bucket_cap: usize,
                           total_cap: usize| {
            let max_line_chars = (bucket_cap / 2).min(220);
            if max_line_chars == 0 {
                return;
            }
            let mut bucket_used = 0usize;
            for line in items {
                let char_len = line.chars().count();
                let formatted = if char_len > max_line_chars {
                    if max_line_chars > 3 {
                        let keep = max_line_chars.saturating_sub(3);
                        let prefix: String = line.chars().take(keep).collect();
                        format!("{prefix}...")
                    } else {
                        line.chars().take(max_line_chars).collect()
                    }
                } else {
                    line.clone()
                };
                let add = formatted.chars().count().saturating_add(1);
                if bucket_used.saturating_add(add) > bucket_cap
                    || used.saturating_add(add) > total_cap
                {
                    continue;
                }
                bucket_used = bucket_used.saturating_add(add);
                *used = used.saturating_add(add);
                target.push(formatted);
            }
        };

        push_bucket(
            &mut body_lines,
            &mut body_used,
            &claim_lines,
            PEER_CLAIMS_BUCKET_CHARS,
            body_limit,
        );
        push_bucket(
            &mut body_lines,
            &mut body_used,
            &witness_lines,
            PEER_WITNESSES_BUCKET_CHARS,
            body_limit,
        );
        push_bucket(
            &mut body_lines,
            &mut body_used,
            &dead_end_lines,
            PEER_DEAD_ENDS_BUCKET_CHARS,
            body_limit,
        );
        push_bucket(
            &mut body_lines,
            &mut body_used,
            &salvaged_lines,
            PEER_SALVAGED_BUCKET_CHARS,
            body_limit,
        );
        push_bucket(
            &mut body_lines,
            &mut body_used,
            &fact_lines,
            PEER_FACTS_BUCKET_CHARS,
            body_limit,
        );

        if body_lines.is_empty() {
            return Ok(String::new());
        }
        Ok(format!("{header}\n{}", body_lines.join("\n")))
    }
}

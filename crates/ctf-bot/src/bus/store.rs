use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use ctf_core::sanitize::scrub_json_value;
use ctf_solver::mcp::{
    BusCursor, BusFileLock, append_bus_lines_under_lock, read_bus_lines_from_cursor,
    read_bus_lines_from_offset, read_bus_lines_locked, read_bus_lines_unlocked,
};
use ctf_storage::atomic::{MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const TAIL_SEQ_SCAN_WINDOW_BYTES: u64 = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BusMessageKind {
    TechniqueProposed,
    ScoutVerdict,
    VetoIssued,
    VetoAccepted,
    VetoRebutted,
    VetoResponse,
    ForcePivot,
    ScoutUnavailable,
    AutoScoutTriggered,
    SolverVerified,
    OrchestratorNote,
    VerifiedFact,
    DeadEnd,
    SurfaceClaim,
    ProgressSnapshot,
    LedgerReplan,
    StagePlanned,
    StageFormalized,
    StageEscalated,
    StageWitnessVerified,
    StageFailed,
    SlotSalvaged,
    FlagAuditVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct VetoIssuedPayload {
    pub reason: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub suggested_pivot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SlotSalvagedPayload {
    pub summary: String,
    #[serde(default)]
    pub primitives: Vec<String>,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SurfaceClaimEntry {
    pub surface: String,
    pub attack_class: String,
    pub owner_slot: usize,
    pub released: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusEnvelope {
    pub seq: u64,
    #[serde(rename = "timestamp_unix", alias = "timestamp_utc")]
    pub timestamp_utc: i64,
    pub challenge_id: ChallengeId,
    pub epoch: u64,
    #[serde(rename = "actor", alias = "sender")]
    pub sender: String,
    pub kind: BusMessageKind,
    pub payload: Value,
}

fn read_tail_latest_seq_unlocked(bus_path: &Path) -> CtfResult<(u64, u64, Option<Vec<String>>)> {
    let mut file = match File::open(bus_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0, None)),
        Err(err) => {
            return Err(CtfError::io(
                format!("opening bus file {}", bus_path.display()),
                err,
            ));
        }
    };
    let file_len = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus file {}", bus_path.display()), e))?
        .len();
    if file_len == 0 {
        return Ok((0, 0, None));
    }

    let start = file_len.saturating_sub(TAIL_SEQ_SCAN_WINDOW_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| CtfError::io(format!("seeking bus tail {}", bus_path.display()), e))?;
    let mut tail_bytes = Vec::new();
    file.read_to_end(&mut tail_bytes)
        .map_err(|e| CtfError::io(format!("reading bus tail {}", bus_path.display()), e))?;

    let tail_text = String::from_utf8_lossy(&tail_bytes);
    let mut lines_iter = tail_text.lines();
    if start > 0 {
        let _ = lines_iter.next();
    }
    let mut max_seq: Option<u64> = None;
    for line in lines_iter {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(env) = serde_json::from_str::<BusEnvelope>(trimmed) {
            max_seq = Some(max_seq.map_or(env.seq, |cur| cur.max(env.seq)));
        }
    }
    if let Some(seq) = max_seq {
        return Ok((seq, file_len, None));
    }

    let (existing_lines, full_len) = read_bus_lines_unlocked(bus_path)?;
    let full_max = existing_lines
        .iter()
        .filter_map(|l| serde_json::from_str::<BusEnvelope>(l).ok())
        .map(|e| e.seq)
        .max()
        .unwrap_or(0);
    Ok((full_max, full_len, Some(existing_lines)))
}

#[derive(Debug, Clone)]
pub struct BotMessageBus {
    pub(super) path: PathBuf,
}

impl BotMessageBus {
    pub fn open(path: PathBuf) -> CtfResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_mode(parent, MODE_DIR_PRIVATE)?;
        }
        let _lock = BusFileLock::lock_exclusive(&path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(MODE_PRIVATE);
        }
        let _ = opts
            .open(&path)
            .map_err(|e| CtfError::io(format!("creating bus {}", path.display()), e))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn parse_lines(lines: Vec<String>) -> Vec<BusEnvelope> {
        let mut out = Vec::with_capacity(lines.len());
        for line in lines {
            if let Ok(env) = serde_json::from_str::<BusEnvelope>(&line) {
                out.push(env);
            }
        }
        out
    }

    pub(crate) fn load_all(&self) -> CtfResult<Vec<BusEnvelope>> {
        let lines = read_bus_lines_locked(&self.path)?;
        Ok(Self::parse_lines(lines))
    }

    pub fn latest_seq(&self) -> CtfResult<u64> {
        let _lock = BusFileLock::lock_shared(&self.path)?;
        let (max_seq, _, _) = read_tail_latest_seq_unlocked(&self.path)?;
        Ok(max_seq)
    }

    pub fn latest_epoch(&self) -> CtfResult<u64> {
        let items = self.load_all()?;
        Ok(items.iter().map(|e| e.epoch).max().unwrap_or(0))
    }

    pub fn read_since(&self, after_seq: u64) -> CtfResult<Vec<BusEnvelope>> {
        let items = self.load_all()?;
        Ok(items
            .into_iter()
            .filter(|env| env.seq > after_seq)
            .collect())
    }

    pub fn read_since_cursor(
        &self,
        after_seq: u64,
        cursor: &mut BusCursor,
    ) -> CtfResult<Vec<BusEnvelope>> {
        let lines = read_bus_lines_from_cursor(&self.path, cursor)?;
        if lines.is_empty() {
            return Ok(Vec::new());
        }
        Ok(Self::parse_lines(lines)
            .into_iter()
            .filter(|env| env.seq > after_seq)
            .collect())
    }

    pub fn read_since_incremental(
        &self,
        after_seq: u64,
        offset: &mut u64,
    ) -> CtfResult<Vec<BusEnvelope>> {
        let lines = read_bus_lines_from_offset(&self.path, offset)?;
        if lines.is_empty() {
            return Ok(Vec::new());
        }
        Ok(Self::parse_lines(lines)
            .into_iter()
            .filter(|env| env.seq > after_seq)
            .collect())
    }

    pub fn append(
        &mut self,
        challenge_id: ChallengeId,
        epoch: u64,
        sender: impl Into<String>,
        kind: BusMessageKind,
        mut payload: Value,
    ) -> CtfResult<BusEnvelope> {
        scrub_json_value(&mut payload, None, None);
        let lock = BusFileLock::lock_exclusive(&self.path)?;
        let (max_seq, file_len, existing_opt) = read_tail_latest_seq_unlocked(&self.path)?;
        let next_seq = max_seq.saturating_add(1);
        let envelope = BusEnvelope {
            seq: next_seq,
            timestamp_utc: Utc::now().timestamp(),
            challenge_id,
            epoch,
            sender: sender.into(),
            kind,
            payload,
        };
        let line = serde_json::to_string(&envelope)?;
        append_bus_lines_under_lock(
            &self.path,
            &lock,
            &[line],
            existing_opt.as_deref(),
            Some(file_len),
        )?;
        Ok(envelope)
    }

    pub fn append_veto_issued(
        &mut self,
        challenge_id: ChallengeId,
        epoch: u64,
        sender: impl Into<String>,
        reason: String,
        evidence: String,
        suggested_pivot: Option<String>,
    ) -> CtfResult<BusEnvelope> {
        let clean_pivot = suggested_pivot
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut payload = json!({
            "reason": reason,
            "evidence": evidence,
        });
        if let Some(pivot) = clean_pivot
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(String::from("suggested_pivot"), Value::String(pivot));
        }
        self.append(
            challenge_id,
            epoch,
            sender,
            BusMessageKind::VetoIssued,
            payload,
        )
    }

    pub fn append_slot_salvaged(
        &mut self,
        challenge_id: ChallengeId,
        epoch: u64,
        slot_index: usize,
        summary: String,
        primitives: Vec<String>,
        artifacts: Vec<String>,
    ) -> CtfResult<BusEnvelope> {
        let payload = json!({
            "slot_index": slot_index,
            "summary": summary,
            "primitives": primitives,
            "artifacts": artifacts,
        });
        self.append(
            challenge_id,
            epoch,
            format!("slot_{slot_index}"),
            BusMessageKind::SlotSalvaged,
            payload,
        )
    }
}

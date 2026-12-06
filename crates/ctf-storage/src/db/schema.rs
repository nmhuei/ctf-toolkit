use super::{ImmediateTxGuard, WorkspaceDb};
use super::solver_records::{
    HoardedFlagRecord, SolverFindingRecord, SolverHypothesisRecord, SolverPlaybookRecord,
    SolverRunRecord, SolverSessionRecord, SubmitHistoryRecord,
};
use super::watch_state::KeepaliveRecord;
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, ContainerInfo, FlagState, SolveState, Verdict};
use ctf_core::secret::SecretString;
use rusqlite::Row;
use serde::Serialize;
use std::time::Duration;

pub const DB_SCHEMA_VERSION: i64 = 4;
pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 10_000;

pub(super) const FILE_PRAGMAS_SQL: &str = "
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -16384;
PRAGMA mmap_size = 67108864;
PRAGMA secure_delete = ON;
PRAGMA wal_autocheckpoint = 2000;
PRAGMA journal_size_limit = 67108864;
";

pub(super) const MEMORY_PRAGMAS_SQL: &str = "
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -8192;
PRAGMA secure_delete = ON;
";

pub(super) const READ_ONLY_PRAGMAS_SQL: &str = "
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -16384;
PRAGMA mmap_size = 67108864;
PRAGMA query_only = ON;
";

const SCHEMA_V1_SQL: &str = "
CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    canonical_category TEXT NOT NULL,
    points INTEGER NOT NULL DEFAULT 0,
    solves_count INTEGER,
    description TEXT NOT NULL DEFAULT '',
    connection_info TEXT,
    author TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '',
    hints_json TEXT NOT NULL DEFAULT '[]',
    solve_state TEXT NOT NULL DEFAULT 'unsolved',
    flag_state TEXT NOT NULL DEFAULT 'none',
    container_json TEXT,
    local_dir TEXT,
    notes TEXT NOT NULL DEFAULT '',
    writeup_text TEXT NOT NULL DEFAULT '',
    triage_json TEXT,
    raw_json TEXT,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenges_category ON challenges(canonical_category);
CREATE INDEX IF NOT EXISTS idx_challenges_name_lower ON challenges(lower(name));

CREATE VIRTUAL TABLE IF NOT EXISTS challenges_fts USING fts5(
    name,
    category,
    description,
    notes,
    writeup_text,
    tags,
    content='challenges',
    content_rowid='rowid',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS challenges_ai AFTER INSERT ON challenges BEGIN
    INSERT INTO challenges_fts(rowid, name, category, description, notes, writeup_text, tags)
    VALUES (new.rowid, new.name, new.category, new.description, new.notes, new.writeup_text, new.tags);
END;

CREATE TRIGGER IF NOT EXISTS challenges_ad AFTER DELETE ON challenges BEGIN
    INSERT INTO challenges_fts(challenges_fts, rowid, name, category, description, notes, writeup_text, tags)
    VALUES ('delete', old.rowid, old.name, old.category, old.description, old.notes, old.writeup_text, old.tags);
END;

CREATE TRIGGER IF NOT EXISTS challenges_au AFTER UPDATE OF name, category, description, notes, writeup_text, tags ON challenges BEGIN
    INSERT INTO challenges_fts(challenges_fts, rowid, name, category, description, notes, writeup_text, tags)
    VALUES ('delete', old.rowid, old.name, old.category, old.description, old.notes, old.writeup_text, old.tags);
    INSERT INTO challenges_fts(rowid, name, category, description, notes, writeup_text, tags)
    VALUES (new.rowid, new.name, new.category, new.description, new.notes, new.writeup_text, new.tags);
END;

CREATE TABLE IF NOT EXISTS challenge_attachments (
    challenge_id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    size_bytes INTEGER,
    local_path TEXT,
    blake3_hex TEXT,
    PRIMARY KEY (challenge_id, name),
    FOREIGN KEY (challenge_id) REFERENCES challenges(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS submit_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id TEXT NOT NULL,
    flag_digest TEXT NOT NULL,
    flag_preview TEXT NOT NULL,
    verdict TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submit_history_lookup
    ON submit_history(challenge_id, flag_digest, created_at DESC);

CREATE TABLE IF NOT EXISTS hoarded_flags (
    challenge_id TEXT PRIMARY KEY,
    flag_value TEXT NOT NULL,
    flag_digest TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_state (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS keepalive_trackers (
    challenge_id TEXT PRIMARY KEY,
    state_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS writeup_cache (
    rel_path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    size INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    flag_hash TEXT NOT NULL,
    template_fp TEXT NOT NULL,
    state TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    assessment_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pack_entries (
    orig_rel TEXT PRIMARY KEY,
    comp_rel TEXT NOT NULL,
    codec TEXT NOT NULL,
    orig_size INTEGER NOT NULL,
    comp_size INTEGER NOT NULL,
    blake3_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS solver_sessions (
    challenge_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    session_id TEXT NOT NULL,
    status TEXT NOT NULL,
    poisoned INTEGER NOT NULL DEFAULT 0,
    poison_reason TEXT,
    continuation_count INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (challenge_id, engine)
);

CREATE TABLE IF NOT EXISTS solver_runs (
    run_id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    session_id TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    metrics_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_solver_runs_challenge
    ON solver_runs(challenge_id, started_at DESC);

CREATE TABLE IF NOT EXISTS solver_artifacts (
    blake3_hex TEXT PRIMARY KEY,
    file_name TEXT NOT NULL,
    mime_type TEXT,
    size_bytes INTEGER NOT NULL,
    kind TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS challenge_artifacts (
    challenge_id TEXT NOT NULL,
    artifact_blake3 TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    linked_at INTEGER NOT NULL,
    PRIMARY KEY (challenge_id, artifact_blake3, rel_path),
    FOREIGN KEY (artifact_blake3) REFERENCES solver_artifacts(blake3_hex) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_challenge_artifacts_hash
    ON challenge_artifacts(artifact_blake3);

CREATE TABLE IF NOT EXISTS solver_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id TEXT NOT NULL,
    artifact_blake3 TEXT,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    confidence TEXT NOT NULL DEFAULT 'medium',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_solver_findings_challenge ON solver_findings(challenge_id);
CREATE INDEX IF NOT EXISTS idx_solver_findings_artifact ON solver_findings(artifact_blake3);

CREATE TABLE IF NOT EXISTS solver_hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_solver_hypotheses_challenge ON solver_hypotheses(challenge_id);

CREATE TABLE IF NOT EXISTS verification_receipts (
    challenge_id TEXT PRIMARY KEY,
    solver_script_blake3 TEXT NOT NULL,
    verified INTEGER NOT NULL,
    canary_passed INTEGER NOT NULL,
    ast_clean INTEGER NOT NULL,
    offline_passed INTEGER NOT NULL,
    flag_digest TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    verified_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS solver_playbooks (
    key TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    success_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
";

const SCHEMA_V2_UPGRADE_SQL: &str = "
DROP TRIGGER IF EXISTS challenges_au;
CREATE TRIGGER IF NOT EXISTS challenges_au AFTER UPDATE OF name, category, description, notes, writeup_text, tags ON challenges BEGIN
    INSERT INTO challenges_fts(challenges_fts, rowid, name, category, description, notes, writeup_text, tags)
    VALUES ('delete', old.rowid, old.name, old.category, old.description, old.notes, old.writeup_text, old.tags);
    INSERT INTO challenges_fts(rowid, name, category, description, notes, writeup_text, tags)
    VALUES (new.rowid, new.name, new.category, new.description, new.notes, new.writeup_text, new.tags);
END;
";

const SCHEMA_V3_UPGRADE_SQL: &str = "
CREATE TABLE IF NOT EXISTS escalate_stage_plans (
    challenge_id TEXT NOT NULL,
    slot_scope TEXT NOT NULL DEFAULT 'shared',
    plan_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (challenge_id, slot_scope)
);

CREATE TABLE IF NOT EXISTS escalate_stage_witnesses (
    challenge_id TEXT NOT NULL,
    slot_scope TEXT NOT NULL DEFAULT 'shared',
    stage_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    verified INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (challenge_id, slot_scope, stage_id)
);
";

const STAGE_PLANS_ADD_SLOT_SCOPE_SQL: &str = "
CREATE TABLE escalate_stage_plans_v3s (
    challenge_id TEXT NOT NULL,
    slot_scope TEXT NOT NULL DEFAULT 'shared',
    plan_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (challenge_id, slot_scope)
);
INSERT INTO escalate_stage_plans_v3s (challenge_id, slot_scope, plan_json, updated_at)
SELECT challenge_id, 'shared', plan_json, updated_at FROM escalate_stage_plans;
DROP TABLE escalate_stage_plans;
ALTER TABLE escalate_stage_plans_v3s RENAME TO escalate_stage_plans;
";

const STAGE_WITNESSES_ADD_SLOT_SCOPE_SQL: &str = "
CREATE TABLE escalate_stage_witnesses_v3s (
    challenge_id TEXT NOT NULL,
    slot_scope TEXT NOT NULL DEFAULT 'shared',
    stage_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    verified INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (challenge_id, slot_scope, stage_id)
);
INSERT INTO escalate_stage_witnesses_v3s (challenge_id, slot_scope, stage_id, record_json, verified, updated_at)
SELECT challenge_id, 'shared', stage_id, record_json, verified, updated_at FROM escalate_stage_witnesses;
DROP TABLE escalate_stage_witnesses;
ALTER TABLE escalate_stage_witnesses_v3s RENAME TO escalate_stage_witnesses;
";

const SCHEMA_V4_UPGRADE_SQL: &str = "
DROP TRIGGER IF EXISTS challenges_ai;
DROP TRIGGER IF EXISTS challenges_ad;
DROP TRIGGER IF EXISTS challenges_au;
DROP TABLE IF EXISTS challenges_fts;

CREATE VIRTUAL TABLE IF NOT EXISTS challenges_fts USING fts5(
    name,
    category,
    canonical_category,
    description,
    notes,
    writeup_text,
    tags,
    hints_json,
    content='challenges',
    content_rowid='rowid',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS challenges_ai AFTER INSERT ON challenges BEGIN
    INSERT INTO challenges_fts(rowid, name, category, canonical_category, description, notes, writeup_text, tags, hints_json)
    VALUES (new.rowid, new.name, new.category, new.canonical_category, new.description, new.notes, new.writeup_text, new.tags, new.hints_json);
END;

CREATE TRIGGER IF NOT EXISTS challenges_ad AFTER DELETE ON challenges BEGIN
    INSERT INTO challenges_fts(challenges_fts, rowid, name, category, canonical_category, description, notes, writeup_text, tags, hints_json)
    VALUES ('delete', old.rowid, old.name, old.category, old.canonical_category, old.description, old.notes, old.writeup_text, old.tags, old.hints_json);
END;

CREATE TRIGGER IF NOT EXISTS challenges_au AFTER UPDATE OF name, category, canonical_category, description, notes, writeup_text, tags, hints_json ON challenges BEGIN
    INSERT INTO challenges_fts(challenges_fts, rowid, name, category, canonical_category, description, notes, writeup_text, tags, hints_json)
    VALUES ('delete', old.rowid, old.name, old.category, old.canonical_category, old.description, old.notes, old.writeup_text, old.tags, old.hints_json);
    INSERT INTO challenges_fts(rowid, name, category, canonical_category, description, notes, writeup_text, tags, hints_json)
    VALUES (new.rowid, new.name, new.category, new.canonical_category, new.description, new.notes, new.writeup_text, new.tags, new.hints_json);
END;

INSERT INTO challenges_fts(challenges_fts) VALUES('rebuild');

CREATE INDEX IF NOT EXISTS idx_solver_playbooks_category_rank
    ON solver_playbooks(category, success_count DESC, key ASC);
CREATE INDEX IF NOT EXISTS idx_solver_hypotheses_challenge_status_title
    ON solver_hypotheses(challenge_id, status, title);
CREATE INDEX IF NOT EXISTS idx_solver_hypotheses_challenge_updated
    ON solver_hypotheses(challenge_id, updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_solver_findings_challenge_created
    ON solver_findings(challenge_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_solver_findings_artifact_challenge_created
    ON solver_findings(artifact_blake3, challenge_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_solver_sessions_engine_updated
    ON solver_sessions(engine, updated_at DESC);
";

fn table_has_column(conn: &rusqlite::Connection, table: &str, col: &str) -> CtfResult<bool> {
    let sql = match table {
        "escalate_stage_plans" => "PRAGMA table_info(escalate_stage_plans)",
        "escalate_stage_witnesses" => "PRAGMA table_info(escalate_stage_witnesses)",
        _ => return Ok(false),
    };
    let mut stmt = conn
        .prepare(sql)
        .map_err(map_db_err("inspecting sqlite table columns"))?;
    let iter = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(map_db_err("reading sqlite table columns"))?;
    for name_res in iter {
        let name = name_res.map_err(map_db_err("reading sqlite column name"))?;
        if name.eq_ignore_ascii_case(col) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_stage_slot_scope_columns_on_conn(conn: &rusqlite::Connection) -> CtfResult<()> {
    if !table_has_column(conn, "escalate_stage_plans", "slot_scope")? {
        conn.execute_batch(STAGE_PLANS_ADD_SLOT_SCOPE_SQL)
            .map_err(map_db_err("migrating escalate_stage_plans slot_scope"))?;
    }
    if !table_has_column(conn, "escalate_stage_witnesses", "slot_scope")? {
        conn.execute_batch(STAGE_WITNESSES_ADD_SLOT_SCOPE_SQL)
            .map_err(map_db_err("migrating escalate_stage_witnesses slot_scope"))?;
    }
    Ok(())
}

impl WorkspaceDb {
    pub(super) fn configure_and_migrate(&mut self, timeout_ms: u64) -> CtfResult<()> {
        let clamped_timeout_ms = timeout_ms.min(i32::MAX as u64);
        let timeout_dur = Duration::from_millis(clamped_timeout_ms);
        self.busy_timeout = timeout_dur;
        self.conn
            .busy_timeout(timeout_dur)
            .map_err(map_db_err("configuring sqlite busy_timeout"))?;
        if self.path.is_some() {
            let mode: String = self
                .retry_busy(timeout_dur, "reading sqlite journal_mode", |c| {
                    c.query_row("PRAGMA journal_mode", [], |r| r.get(0))
                })
                .unwrap_or_default();
            if !mode.eq_ignore_ascii_case("wal") {
                self.retry_busy(timeout_dur, "enabling WAL mode", |c| {
                    c.execute_batch("PRAGMA journal_mode = WAL;")
                })?;
            }
            self.retry_busy(timeout_dur, "applying file sqlite pragmas", |c| {
                c.execute_batch(FILE_PRAGMAS_SQL)
            })?;
        } else {
            self.conn
                .execute_batch(MEMORY_PRAGMAS_SQL)
                .map_err(map_db_err("applying memory sqlite pragmas"))?;
        }

        let current: i64 = self.retry_busy(timeout_dur, "reading sqlite user_version", |c| {
            c.query_row("PRAGMA user_version", [], |row| row.get(0))
        })?;

        if current > DB_SCHEMA_VERSION {
            return Err(CtfError::storage(format!(
                "unsupported sqlite schema version {current}; max supported is {DB_SCHEMA_VERSION}"
            )));
        }

        if current < DB_SCHEMA_VERSION {
            let guard = ImmediateTxGuard::begin(&self.conn, timeout_dur, "ctf_schema_migrate")?;
            let tx_current: i64 = self
                .conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(map_db_err("re-checking sqlite user_version"))?;
            if tx_current > DB_SCHEMA_VERSION {
                return Err(CtfError::storage(format!(
                    "unsupported sqlite schema version {tx_current}; max supported is {DB_SCHEMA_VERSION}"
                )));
            }
            if tx_current < 1 {
                self.conn
                    .execute_batch(SCHEMA_V1_SQL)
                    .map_err(map_db_err("applying v1 schema migration"))?;
            } else if tx_current < 2 {
                self.conn
                    .execute_batch(SCHEMA_V2_UPGRADE_SQL)
                    .map_err(map_db_err("applying v2 schema migration"))?;
            }
            if tx_current < 3 {
                self.conn
                    .execute_batch(SCHEMA_V3_UPGRADE_SQL)
                    .map_err(map_db_err("applying v3 schema migration"))?;
            }
            ensure_stage_slot_scope_columns_on_conn(&self.conn)?;
            if tx_current < 4 {
                self.conn
                    .execute_batch(SCHEMA_V4_UPGRADE_SQL)
                    .map_err(map_db_err("applying v4 schema migration"))?;
            }
            if tx_current < DB_SCHEMA_VERSION {
                self.conn
                    .execute_batch(&format!("PRAGMA user_version = {DB_SCHEMA_VERSION};"))
                    .map_err(map_db_err("updating sqlite user_version"))?;
            }
            guard.commit()?;
        }
        Ok(())
    }
}

pub(super) fn encode_db_json<T: Serialize + ?Sized>(
    value: &T,
    label: &'static str,
) -> CtfResult<String> {
    serde_json::to_string(value)
        .map_err(|err| CtfError::storage(format!("encoding sqlite JSON ({label}): {err}")))
}

pub(super) fn decode_db_json<T: serde::de::DeserializeOwned>(
    raw: &str,
    label: &'static str,
) -> CtfResult<T> {
    serde_json::from_str(raw)
        .map_err(|err| CtfError::storage(format!("decoding sqlite JSON ({label}): {err}")))
}

pub(super) fn row_to_challenge(row: &Row<'_>) -> rusqlite::Result<Challenge> {
    let points_raw: i64 = row.get(4)?;
    let solves_raw: Option<i64> = row.get(5)?;
    let tags_json: String = row.get(9)?;
    let hints_json: String = row.get(10)?;
    let solve_raw: String = row.get(11)?;
    let flag_raw: String = row.get(12)?;
    let container_raw: Option<String> = row.get(13)?;

    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let hints: Vec<String> = serde_json::from_str(&hints_json).unwrap_or_default();
    let container: Option<ContainerInfo> = container_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok());

    Ok(Challenge {
        id: ChallengeId::from(row.get::<_, String>(0)?),
        name: row.get(1)?,
        category: row.get(2)?,
        canonical_category: row.get(3)?,
        points: u32::try_from(points_raw).unwrap_or(0),
        solves_count: solves_raw.and_then(|v| u32::try_from(v).ok()),
        description: row.get(6)?,
        connection_info: row.get(7)?,
        author: row.get(8)?,
        tags,
        hints,
        files: Vec::new(),
        solve_state: parse_solve_state(&solve_raw),
        flag_state: parse_flag_state(&flag_raw),
        container,
        local_dir: row.get(14)?,
        raw_json: row.get(15)?,
    })
}

pub(super) fn row_to_submit_history(row: &Row<'_>) -> rusqlite::Result<SubmitHistoryRecord> {
    let verdict_raw: String = row.get(4)?;
    Ok(SubmitHistoryRecord {
        id: row.get(0)?,
        challenge_id: ChallengeId::from(row.get::<_, String>(1)?),
        flag_digest: row.get(2)?,
        flag_preview: row.get(3)?,
        verdict: parse_verdict(&verdict_raw),
        message: row.get(5)?,
        created_at: row.get(6)?,
    })
}

pub(super) fn row_to_hoarded_flag(row: &Row<'_>) -> rusqlite::Result<HoardedFlagRecord> {
    let flag_plain: String = row.get(1)?;
    Ok(HoardedFlagRecord {
        challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
        flag: SecretString::new(flag_plain),
        flag_digest: row.get(2)?,
        updated_at: row.get(3)?,
    })
}

pub(super) fn row_to_keepalive(row: &Row<'_>) -> rusqlite::Result<KeepaliveRecord> {
    Ok(KeepaliveRecord {
        challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
        state_json: row.get(1)?,
        updated_at: row.get(2)?,
    })
}

pub(super) fn row_to_solver_session(row: &Row<'_>) -> rusqlite::Result<SolverSessionRecord> {
    let cont_raw: i64 = row.get(6)?;
    Ok(SolverSessionRecord {
        challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
        engine: row.get(1)?,
        session_id: row.get(2)?,
        status: row.get(3)?,
        poisoned: row.get::<_, i64>(4)? != 0,
        poison_reason: row.get(5)?,
        continuation_count: u32::try_from(cont_raw).unwrap_or(0),
        metadata_json: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

pub(super) fn row_to_solver_finding(row: &Row<'_>) -> rusqlite::Result<SolverFindingRecord> {
    Ok(SolverFindingRecord {
        id: row.get(0)?,
        challenge_id: ChallengeId::from(row.get::<_, String>(1)?),
        artifact_blake3: row.get(2)?,
        kind: row.get(3)?,
        summary: row.get(4)?,
        detail_json: row.get(5)?,
        confidence: row.get(6)?,
        created_at: row.get(7)?,
    })
}

pub(super) fn row_to_solver_run(row: &Row<'_>) -> rusqlite::Result<SolverRunRecord> {
    Ok(SolverRunRecord {
        run_id: row.get(0)?,
        challenge_id: ChallengeId::from(row.get::<_, String>(1)?),
        engine: row.get(2)?,
        session_id: row.get(3)?,
        status: row.get(4)?,
        exit_code: row.get(5)?,
        started_at: row.get(6)?,
        finished_at: row.get(7)?,
        summary: row.get(8)?,
        metrics_json: row.get(9)?,
    })
}

pub(super) fn row_to_solver_hypothesis(row: &Row<'_>) -> rusqlite::Result<SolverHypothesisRecord> {
    Ok(SolverHypothesisRecord {
        id: row.get(0)?,
        challenge_id: ChallengeId::from(row.get::<_, String>(1)?),
        title: row.get(2)?,
        status: row.get(3)?,
        evidence: row.get(4)?,
        detail_json: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

pub(super) fn row_to_playbook(row: &Row<'_>) -> rusqlite::Result<SolverPlaybookRecord> {
    let tags_json: String = row.get(4)?;
    let count_raw: i64 = row.get(5)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(SolverPlaybookRecord {
        key: row.get(0)?,
        category: row.get(1)?,
        title: row.get(2)?,
        body: row.get(3)?,
        tags,
        success_count: u32::try_from(count_raw).unwrap_or(0),
        updated_at: row.get(6)?,
    })
}

pub(super) fn solve_state_to_str(state: SolveState) -> &'static str {
    match state {
        SolveState::Unsolved => "unsolved",
        SolveState::SolvedByTeam => "solved_by_team",
        SolveState::SolvedByMe => "solved_by_me",
    }
}

fn parse_solve_state(raw: &str) -> SolveState {
    match raw {
        "solved_by_me" => SolveState::SolvedByMe,
        "solved_by_team" => SolveState::SolvedByTeam,
        _ => SolveState::Unsolved,
    }
}

pub(super) fn flag_state_to_str(state: FlagState) -> &'static str {
    match state {
        FlagState::None => "none",
        FlagState::FoundUnverified => "found_unverified",
        FlagState::Hoarded => "hoarded",
        FlagState::SubmittedWrong => "submitted_wrong",
        FlagState::SubmittedCorrect => "submitted_correct",
    }
}

fn parse_flag_state(raw: &str) -> FlagState {
    match raw {
        "found_unverified" => FlagState::FoundUnverified,
        "hoarded" => FlagState::Hoarded,
        "submitted_wrong" => FlagState::SubmittedWrong,
        "submitted_correct" => FlagState::SubmittedCorrect,
        _ => FlagState::None,
    }
}

fn parse_verdict(raw: &str) -> Verdict {
    match raw {
        "correct" => Verdict::Correct,
        "already_solved" => Verdict::AlreadySolved,
        "incorrect" => Verdict::Incorrect,
        "rate_limited" => Verdict::RateLimited,
        "event_not_started" => Verdict::EventNotStarted,
        "event_paused" => Verdict::EventPaused,
        "event_closed" => Verdict::EventClosed,
        "auth_failed" => Verdict::AuthFailed,
        "cheat_detected" => Verdict::CheatDetected,
        "challenge_not_found" => Verdict::ChallengeNotFound,
        _ => Verdict::Unknown,
    }
}

pub(super) fn collect_rows<T, I>(iter: I, ctx: &'static str) -> CtfResult<Vec<T>>
where
    I: Iterator<Item = rusqlite::Result<T>>,
{
    let mut out = Vec::new();
    for item in iter {
        out.push(item.map_err(map_db_err(ctx))?);
    }
    Ok(out)
}

pub(super) fn is_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked,
                ..
            },
            _,
        )
    )
}

pub(super) fn map_db_err(context: &'static str) -> impl FnOnce(rusqlite::Error) -> CtfError {
    move |err| {
        let msg = format!("sqlite error ({context}): {err}");
        if is_busy_or_locked(&err) {
            CtfError::storage_retryable(msg).with_hint(
                "SQLite database is busy or locked by another worker; retry or increase sqlite_busy_timeout_ms.",
            )
        } else {
            CtfError::storage(msg)
        }
    }
}

pub(super) fn now_unix() -> i64 {
    Utc::now().timestamp()
}

pub(super) fn u64_to_sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) fn to_sql_limit(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

pub(super) const fn bool_to_int(v: bool) -> i64 {
    if v { 1 } else { 0 }
}

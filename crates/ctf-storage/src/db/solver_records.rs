use super::WorkspaceDb;
use super::schema::{
    bool_to_int, collect_rows, encode_db_json, map_db_err, now_unix, row_to_hoarded_flag,
    row_to_playbook, row_to_solver_finding, row_to_solver_hypothesis, row_to_solver_run,
    row_to_solver_session, row_to_submit_history, to_sql_limit,
};
use chrono::Utc;
use ctf_core::error::CtfResult;
use ctf_core::models::{ChallengeId, Verdict};
use ctf_core::secret::SecretString;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitHistoryRecord {
    pub id: i64,
    pub challenge_id: ChallengeId,
    pub flag_digest: String,
    pub flag_preview: String,
    pub verdict: Verdict,
    pub message: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoardedFlagRecord {
    pub challenge_id: ChallengeId,
    pub flag: SecretString,
    pub flag_digest: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoardedFlagWithMeta {
    pub challenge_id: ChallengeId,
    pub challenge_name: Option<String>,
    pub canonical_category: Option<String>,
    pub flag: SecretString,
    pub flag_digest: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverSessionRecord {
    pub challenge_id: ChallengeId,
    pub engine: String,
    pub session_id: String,
    pub status: String,
    pub poisoned: bool,
    pub poison_reason: Option<String>,
    pub continuation_count: u32,
    pub metadata_json: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverRunRecord {
    pub run_id: String,
    pub challenge_id: ChallengeId,
    pub engine: String,
    pub session_id: Option<String>,
    pub status: String,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub summary: String,
    pub metrics_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSolverFinding {
    pub challenge_id: ChallengeId,
    pub artifact_blake3: Option<String>,
    pub kind: String,
    pub summary: String,
    pub detail_json: String,
    pub confidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverFindingRecord {
    pub id: i64,
    pub challenge_id: ChallengeId,
    pub artifact_blake3: Option<String>,
    pub kind: String,
    pub summary: String,
    pub detail_json: String,
    pub confidence: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedArtifactFinding {
    pub finding: SolverFindingRecord,
    pub artifact_blake3: String,
    pub source_challenge_id: ChallengeId,
    pub target_rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSolverHypothesis {
    pub challenge_id: ChallengeId,
    pub title: String,
    pub status: String,
    pub evidence: String,
    pub detail_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverHypothesisRecord {
    pub id: i64,
    pub challenge_id: ChallengeId,
    pub title: String,
    pub status: String,
    pub evidence: String,
    pub detail_json: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReceiptRecord {
    pub challenge_id: ChallengeId,
    pub solver_script_blake3: String,
    pub verified: bool,
    pub canary_passed: bool,
    pub ast_clean: bool,
    pub offline_passed: bool,
    pub flag_digest: Option<String>,
    pub detail_json: String,
    pub verified_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverPlaybookRecord {
    pub key: String,
    pub category: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub success_count: u32,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalateStageWitnessRow {
    pub challenge_id: ChallengeId,
    pub stage_id: String,
    pub record_json: String,
    pub verified: bool,
    pub updated_at: String,
}

pub fn digest_flag(flag: &str) -> String {
    blake3::hash(flag.trim().as_bytes()).to_hex().to_string()
}

pub fn preview_flag(flag: &str) -> String {
    let sanitized = ctf_core::sanitize::sanitize_terminal_text(flag);
    ctf_core::sanitize::redact_flag_preview(&sanitized)
}

pub fn stage_slot_scope(slot_index: Option<usize>) -> String {
    match slot_index {
        Some(idx) => format!("slot_{idx}"),
        None => String::from("shared"),
    }
}

impl WorkspaceDb {
    pub fn has_disproved_hypothesis(
        &self,
        challenge_id: &ChallengeId,
        title: &str,
    ) -> CtfResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM solver_hypotheses
                     WHERE challenge_id = ?1 AND status = 'disproved' AND title = ?2
                 )",
            )
            .map_err(map_db_err("preparing has_disproved_hypothesis"))?;
        let exists: i64 = stmt
            .query_row(params![challenge_id.as_str(), title], |r| r.get(0))
            .map_err(map_db_err("checking disproved hypothesis"))?;
        Ok(exists != 0)
    }

    pub fn record_submit(
        &self,
        challenge_id: &ChallengeId,
        flag_digest: &str,
        flag_preview: &str,
        verdict: Verdict,
        message: &str,
    ) -> CtfResult<i64> {
        let now = now_unix();
        let scrubbed_message = ctf_core::sanitize::scrub_log_line(message);
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO submit_history (challenge_id, flag_digest, flag_preview, verdict, message, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(map_db_err("preparing record_submit"))?;
        stmt.execute(params![
            challenge_id.as_str(),
            flag_digest,
            flag_preview,
            verdict.as_str(),
            scrubbed_message,
            now
        ])
        .map_err(map_db_err("recording submit history"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn check_submit_history(
        &self,
        challenge_id: &ChallengeId,
        flag_digest: &str,
    ) -> CtfResult<Option<SubmitHistoryRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, challenge_id, flag_digest, flag_preview, verdict, message, created_at
                 FROM submit_history
                 WHERE challenge_id = ?1 AND flag_digest = ?2
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1",
            )
            .map_err(map_db_err("preparing check_submit_history"))?;
        stmt.query_row(
            params![challenge_id.as_str(), flag_digest],
            row_to_submit_history,
        )
        .optional()
        .map_err(map_db_err("checking submit history"))
    }

    pub fn list_submit_history(
        &self,
        challenge_id: Option<&ChallengeId>,
        limit: usize,
    ) -> CtfResult<Vec<SubmitHistoryRecord>> {
        let lim = to_sql_limit(limit);
        match challenge_id {
            Some(cid) => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT id, challenge_id, flag_digest, flag_preview, verdict, message, created_at
                         FROM submit_history
                         WHERE challenge_id = ?1
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?2",
                    )
                    .map_err(map_db_err("preparing filtered submit history"))?;
                let iter = stmt
                    .query_map(params![cid.as_str(), lim], row_to_submit_history)
                    .map_err(map_db_err("querying filtered submit history"))?;
                collect_rows(iter, "reading filtered submit history")
            }
            None => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT id, challenge_id, flag_digest, flag_preview, verdict, message, created_at
                         FROM submit_history
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?1",
                    )
                    .map_err(map_db_err("preparing submit history"))?;
                let iter = stmt
                    .query_map(params![lim], row_to_submit_history)
                    .map_err(map_db_err("querying submit history"))?;
                collect_rows(iter, "reading submit history")
            }
        }
    }

    pub fn set_hoarded_flag(
        &self,
        challenge_id: &ChallengeId,
        flag: &SecretString,
        flag_digest: &str,
    ) -> CtfResult<()> {
        let now = now_unix();
        self.conn
            .execute(
                "INSERT INTO hoarded_flags (challenge_id, flag_value, flag_digest, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(challenge_id) DO UPDATE SET
                     flag_value = excluded.flag_value,
                     flag_digest = excluded.flag_digest,
                     updated_at = excluded.updated_at",
                params![challenge_id.as_str(), flag.expose_secret(), flag_digest, now],
            )
            .map_err(map_db_err("storing hoarded flag"))?;
        Ok(())
    }

    pub fn get_hoarded_flag(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<HoardedFlagRecord>> {
        self.conn
            .query_row(
                "SELECT challenge_id, flag_value, flag_digest, updated_at
                 FROM hoarded_flags WHERE challenge_id = ?1",
                params![challenge_id.as_str()],
                row_to_hoarded_flag,
            )
            .optional()
            .map_err(map_db_err("getting hoarded flag"))
    }

    pub fn remove_hoarded_flag(&self, challenge_id: &ChallengeId) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "DELETE FROM hoarded_flags WHERE challenge_id = ?1",
                params![challenge_id.as_str()],
            )
            .map_err(map_db_err("removing hoarded flag"))?;
        Ok(rows > 0)
    }

    pub fn list_hoarded_flags(&self) -> CtfResult<Vec<HoardedFlagRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT challenge_id, flag_value, flag_digest, updated_at
                 FROM hoarded_flags
                 ORDER BY updated_at DESC, challenge_id ASC",
            )
            .map_err(map_db_err("preparing list_hoarded_flags"))?;
        let iter = stmt
            .query_map([], row_to_hoarded_flag)
            .map_err(map_db_err("querying hoarded flags"))?;
        collect_rows(iter, "reading hoarded flags")
    }

    pub fn list_hoarded_flags_with_challenge_meta(&self) -> CtfResult<Vec<HoardedFlagWithMeta>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT h.challenge_id, c.name, c.canonical_category,
                        h.flag_value, h.flag_digest, h.updated_at
                 FROM hoarded_flags h
                 LEFT JOIN challenges c ON c.id = h.challenge_id
                 ORDER BY h.updated_at DESC, h.challenge_id ASC",
            )
            .map_err(map_db_err("preparing list_hoarded_flags_with_challenge_meta"))?;
        let iter = stmt
            .query_map([], |row| {
                let flag_plain: String = row.get(3)?;
                Ok(HoardedFlagWithMeta {
                    challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
                    challenge_name: row.get(1)?,
                    canonical_category: row.get(2)?,
                    flag: SecretString::new(flag_plain),
                    flag_digest: row.get(4)?,
                    updated_at: row.get(5)?,
                })
            })
            .map_err(map_db_err("querying hoarded flags with challenge meta"))?;
        collect_rows(iter, "reading hoarded flags with challenge meta")
    }

    pub fn upsert_solver_session(&self, session: &SolverSessionRecord) -> CtfResult<()> {
        self.conn
            .execute(
                "INSERT INTO solver_sessions (
                     challenge_id, engine, session_id, status, poisoned, poison_reason,
                     continuation_count, metadata_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(challenge_id, engine) DO UPDATE SET
                     session_id = excluded.session_id,
                     status = excluded.status,
                     poisoned = excluded.poisoned,
                     poison_reason = excluded.poison_reason,
                     continuation_count = excluded.continuation_count,
                     metadata_json = excluded.metadata_json,
                     updated_at = excluded.updated_at",
                params![
                    session.challenge_id.as_str(),
                    session.engine,
                    session.session_id,
                    session.status,
                    bool_to_int(session.poisoned),
                    session.poison_reason,
                    i64::from(session.continuation_count),
                    session.metadata_json,
                    session.created_at,
                    session.updated_at
                ],
            )
            .map_err(map_db_err("upserting solver_session"))?;
        Ok(())
    }

    pub fn get_solver_session(
        &self,
        challenge_id: &ChallengeId,
        engine: &str,
    ) -> CtfResult<Option<SolverSessionRecord>> {
        self.conn
            .query_row(
                "SELECT challenge_id, engine, session_id, status, poisoned, poison_reason,
                        continuation_count, metadata_json, created_at, updated_at
                 FROM solver_sessions
                 WHERE challenge_id = ?1 AND engine = ?2",
                params![challenge_id.as_str(), engine],
                row_to_solver_session,
            )
            .optional()
            .map_err(map_db_err("getting solver_session"))
    }

    pub fn list_solver_sessions(
        &self,
        engine: Option<&str>,
    ) -> CtfResult<Vec<SolverSessionRecord>> {
        match engine {
            Some(eng) => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT challenge_id, engine, session_id, status, poisoned, poison_reason,
                                continuation_count, metadata_json, created_at, updated_at
                         FROM solver_sessions
                         WHERE engine = ?1
                         ORDER BY updated_at DESC",
                    )
                    .map_err(map_db_err("preparing list_solver_sessions by engine"))?;
                let iter = stmt
                    .query_map(params![eng], row_to_solver_session)
                    .map_err(map_db_err("querying solver_sessions by engine"))?;
                collect_rows(iter, "reading solver_sessions")
            }
            None => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT challenge_id, engine, session_id, status, poisoned, poison_reason,
                                continuation_count, metadata_json, created_at, updated_at
                         FROM solver_sessions
                         ORDER BY updated_at DESC",
                    )
                    .map_err(map_db_err("preparing list_solver_sessions"))?;
                let iter = stmt
                    .query_map([], row_to_solver_session)
                    .map_err(map_db_err("querying solver_sessions"))?;
                collect_rows(iter, "reading solver_sessions")
            }
        }
    }

    pub fn poison_solver_session(
        &self,
        challenge_id: &ChallengeId,
        engine: &str,
        reason: &str,
    ) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE solver_sessions
                 SET poisoned = 1, poison_reason = ?1, status = 'poisoned', updated_at = ?2
                 WHERE challenge_id = ?3 AND engine = ?4",
                params![reason, now_unix(), challenge_id.as_str(), engine],
            )
            .map_err(map_db_err("poisoning solver_session"))?;
        Ok(rows > 0)
    }

    pub fn record_solver_run(&self, run: &SolverRunRecord) -> CtfResult<()> {
        self.conn
            .execute(
                "INSERT INTO solver_runs (
                     run_id, challenge_id, engine, session_id, status, exit_code,
                     started_at, finished_at, summary, metrics_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(run_id) DO UPDATE SET
                     status = excluded.status,
                     exit_code = excluded.exit_code,
                     finished_at = excluded.finished_at,
                     summary = excluded.summary,
                     metrics_json = excluded.metrics_json",
                params![
                    run.run_id,
                    run.challenge_id.as_str(),
                    run.engine,
                    run.session_id,
                    run.status,
                    run.exit_code,
                    run.started_at,
                    run.finished_at,
                    run.summary,
                    run.metrics_json
                ],
            )
            .map_err(map_db_err("recording solver_run"))?;
        Ok(())
    }

    pub fn list_solver_runs(
        &self,
        challenge_id: &ChallengeId,
        limit: usize,
    ) -> CtfResult<Vec<SolverRunRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT run_id, challenge_id, engine, session_id, status, exit_code,
                        started_at, finished_at, summary, metrics_json
                 FROM solver_runs
                 WHERE challenge_id = ?1
                 ORDER BY started_at DESC
                 LIMIT ?2",
            )
            .map_err(map_db_err("preparing list_solver_runs"))?;
        let iter = stmt
            .query_map(
                params![challenge_id.as_str(), to_sql_limit(limit)],
                row_to_solver_run,
            )
            .map_err(map_db_err("querying solver_runs"))?;
        collect_rows(iter, "reading solver_runs")
    }

    pub fn record_finding(&self, finding: &NewSolverFinding) -> CtfResult<i64> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO solver_findings (
                     challenge_id, artifact_blake3, kind, summary, detail_json, confidence, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(map_db_err("preparing record_finding"))?;
        stmt.execute(params![
            finding.challenge_id.as_str(),
            finding.artifact_blake3,
            finding.kind,
            finding.summary,
            finding.detail_json,
            finding.confidence,
            now_unix()
        ])
        .map_err(map_db_err("recording solver_finding"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_findings(&self, challenge_id: &ChallengeId) -> CtfResult<Vec<SolverFindingRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, challenge_id, artifact_blake3, kind, summary, detail_json, confidence, created_at
                 FROM solver_findings
                 WHERE challenge_id = ?1
                 ORDER BY created_at DESC, id DESC",
            )
            .map_err(map_db_err("preparing list_findings"))?;
        let iter = stmt
            .query_map(params![challenge_id.as_str()], row_to_solver_finding)
            .map_err(map_db_err("querying solver_findings"))?;
        collect_rows(iter, "reading solver_findings")
    }

    pub fn find_shared_artifact_findings(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<SharedArtifactFinding>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT f.id, f.challenge_id, f.artifact_blake3, f.kind, f.summary,
                        f.detail_json, f.confidence, f.created_at,
                        ca.artifact_blake3, ca.rel_path
                 FROM challenge_artifacts ca
                 JOIN solver_findings f ON f.artifact_blake3 = ca.artifact_blake3
                 WHERE ca.challenge_id = ?1
                   AND f.challenge_id != ?1
                 ORDER BY f.created_at DESC, f.id DESC",
            )
            .map_err(map_db_err("preparing find_shared_artifact_findings"))?;
        let iter = stmt
            .query_map(params![challenge_id.as_str()], |row| {
                let finding = row_to_solver_finding(row)?;
                let artifact_blake3: String = row.get(8)?;
                let target_rel_path: String = row.get(9)?;
                let source_challenge_id = finding.challenge_id.clone();
                Ok(SharedArtifactFinding {
                    finding,
                    artifact_blake3,
                    source_challenge_id,
                    target_rel_path,
                })
            })
            .map_err(map_db_err("querying shared artifact findings"))?;
        collect_rows(iter, "reading shared artifact findings")
    }

    pub fn record_hypothesis(&self, hypothesis: &NewSolverHypothesis) -> CtfResult<i64> {
        let now = now_unix();
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO solver_hypotheses (
                     challenge_id, title, status, evidence, detail_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(map_db_err("preparing record_hypothesis"))?;
        stmt.execute(params![
            hypothesis.challenge_id.as_str(),
            hypothesis.title,
            hypothesis.status,
            hypothesis.evidence,
            hypothesis.detail_json,
            now,
            now
        ])
        .map_err(map_db_err("recording solver_hypothesis"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn update_hypothesis_status(
        &self,
        hypothesis_id: i64,
        status: &str,
        evidence: &str,
    ) -> CtfResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "UPDATE solver_hypotheses
                 SET status = ?1, evidence = ?2, updated_at = ?3
                 WHERE id = ?4",
            )
            .map_err(map_db_err("preparing update_hypothesis_status"))?;
        let rows = stmt
            .execute(params![status, evidence, now_unix(), hypothesis_id])
            .map_err(map_db_err("updating solver_hypothesis"))?;
        Ok(rows > 0)
    }

    pub fn list_hypotheses(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<SolverHypothesisRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, challenge_id, title, status, evidence, detail_json, created_at, updated_at
                 FROM solver_hypotheses
                 WHERE challenge_id = ?1
                 ORDER BY updated_at DESC, id DESC",
            )
            .map_err(map_db_err("preparing list_hypotheses"))?;
        let iter = stmt
            .query_map(params![challenge_id.as_str()], row_to_solver_hypothesis)
            .map_err(map_db_err("querying solver_hypotheses"))?;
        collect_rows(iter, "reading solver_hypotheses")
    }

    pub fn save_verification_receipt(&self, receipt: &VerificationReceiptRecord) -> CtfResult<()> {
        self.conn
            .execute(
                "INSERT INTO verification_receipts (
                     challenge_id, solver_script_blake3, verified, canary_passed, ast_clean,
                     offline_passed, flag_digest, detail_json, verified_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(challenge_id) DO UPDATE SET
                     solver_script_blake3 = excluded.solver_script_blake3,
                     verified = excluded.verified,
                     canary_passed = excluded.canary_passed,
                     ast_clean = excluded.ast_clean,
                     offline_passed = excluded.offline_passed,
                     flag_digest = excluded.flag_digest,
                     detail_json = excluded.detail_json,
                     verified_at = excluded.verified_at",
                params![
                    receipt.challenge_id.as_str(),
                    receipt.solver_script_blake3,
                    bool_to_int(receipt.verified),
                    bool_to_int(receipt.canary_passed),
                    bool_to_int(receipt.ast_clean),
                    bool_to_int(receipt.offline_passed),
                    receipt.flag_digest,
                    receipt.detail_json,
                    receipt.verified_at
                ],
            )
            .map_err(map_db_err("saving verification_receipt"))?;
        Ok(())
    }

    pub fn get_verification_receipt(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Option<VerificationReceiptRecord>> {
        self.conn
            .query_row(
                "SELECT challenge_id, solver_script_blake3, verified, canary_passed, ast_clean,
                        offline_passed, flag_digest, detail_json, verified_at
                 FROM verification_receipts
                 WHERE challenge_id = ?1",
                params![challenge_id.as_str()],
                |row| {
                    Ok(VerificationReceiptRecord {
                        challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
                        solver_script_blake3: row.get(1)?,
                        verified: row.get::<_, i64>(2)? != 0,
                        canary_passed: row.get::<_, i64>(3)? != 0,
                        ast_clean: row.get::<_, i64>(4)? != 0,
                        offline_passed: row.get::<_, i64>(5)? != 0,
                        flag_digest: row.get(6)?,
                        detail_json: row.get(7)?,
                        verified_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(map_db_err("getting verification_receipt"))
    }

    pub fn upsert_playbook(&self, playbook: &SolverPlaybookRecord) -> CtfResult<()> {
        let tags_json = encode_db_json(&playbook.tags, "playbook tags")?;
        self.conn
            .execute(
                "INSERT INTO solver_playbooks (
                     key, category, title, body, tags_json, success_count, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(key) DO UPDATE SET
                     category = excluded.category,
                     title = excluded.title,
                     body = excluded.body,
                     tags_json = excluded.tags_json,
                     success_count = excluded.success_count,
                     updated_at = excluded.updated_at",
                params![
                    playbook.key,
                    playbook.category,
                    playbook.title,
                    playbook.body,
                    tags_json,
                    i64::from(playbook.success_count),
                    playbook.updated_at
                ],
            )
            .map_err(map_db_err("upserting solver_playbook"))?;
        Ok(())
    }

    pub fn get_playbook(&self, key: &str) -> CtfResult<Option<SolverPlaybookRecord>> {
        self.conn
            .query_row(
                "SELECT key, category, title, body, tags_json, success_count, updated_at
                 FROM solver_playbooks
                 WHERE key = ?1",
                params![key],
                row_to_playbook,
            )
            .optional()
            .map_err(map_db_err("getting solver_playbook"))
    }

    pub fn list_playbooks(
        &self,
        category: Option<&str>,
    ) -> CtfResult<Vec<SolverPlaybookRecord>> {
        match category {
            Some(cat) => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT key, category, title, body, tags_json, success_count, updated_at
                         FROM solver_playbooks
                         WHERE category = ?1
                         ORDER BY success_count DESC, key ASC",
                    )
                    .map_err(map_db_err("preparing filtered list_playbooks"))?;
                let iter = stmt
                    .query_map(params![cat], row_to_playbook)
                    .map_err(map_db_err("querying filtered playbooks"))?;
                collect_rows(iter, "reading filtered playbooks")
            }
            None => {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT key, category, title, body, tags_json, success_count, updated_at
                         FROM solver_playbooks
                         ORDER BY success_count DESC, key ASC",
                    )
                    .map_err(map_db_err("preparing list_playbooks"))?;
                let iter = stmt
                    .query_map([], row_to_playbook)
                    .map_err(map_db_err("querying playbooks"))?;
                collect_rows(iter, "reading playbooks")
            }
        }
    }

    pub fn save_stage_plan(&self, challenge_id: &ChallengeId, plan_json: &str) -> CtfResult<()> {
        self.save_stage_plan_for_slot(challenge_id, None, plan_json)
    }

    pub fn save_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        plan_json: &str,
    ) -> CtfResult<()> {
        let now = Utc::now().to_rfc3339();
        let scope = stage_slot_scope(slot_index);
        self.conn
            .execute(
                "INSERT INTO escalate_stage_plans (challenge_id, slot_scope, plan_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(challenge_id, slot_scope) DO UPDATE SET
                     plan_json = excluded.plan_json,
                     updated_at = excluded.updated_at",
                params![challenge_id.as_str(), scope, plan_json, now],
            )
            .map_err(map_db_err("saving escalate_stage_plan"))?;
        Ok(())
    }

    pub fn get_stage_plan(&self, challenge_id: &ChallengeId) -> CtfResult<Option<String>> {
        self.get_stage_plan_for_slot(challenge_id, None)
    }

    pub fn get_stage_plan_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Option<String>> {
        let scope = stage_slot_scope(slot_index);
        let primary = self
            .conn
            .query_row(
                "SELECT plan_json FROM escalate_stage_plans
                 WHERE challenge_id = ?1 AND slot_scope = ?2",
                params![challenge_id.as_str(), scope],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(map_db_err("getting escalate_stage_plan"))?;
        if primary.is_some() || slot_index.is_none() {
            return Ok(primary);
        }
        self.conn
            .query_row(
                "SELECT plan_json FROM escalate_stage_plans
                 WHERE challenge_id = ?1 AND slot_scope = 'shared'",
                params![challenge_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(map_db_err("getting shared escalate_stage_plan"))
    }

    pub fn record_stage_witness(
        &self,
        challenge_id: &ChallengeId,
        stage_id: &str,
        record_json: &str,
        verified: bool,
    ) -> CtfResult<()> {
        self.record_stage_witness_for_slot(challenge_id, None, stage_id, record_json, verified)
    }

    pub fn record_stage_witness_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
        stage_id: &str,
        record_json: &str,
        verified: bool,
    ) -> CtfResult<()> {
        let now = Utc::now().to_rfc3339();
        let scope = stage_slot_scope(slot_index);
        self.conn
            .execute(
                "INSERT INTO escalate_stage_witnesses (
                     challenge_id, slot_scope, stage_id, record_json, verified, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(challenge_id, slot_scope, stage_id) DO UPDATE SET
                     record_json = excluded.record_json,
                     verified = excluded.verified,
                     updated_at = excluded.updated_at
                 WHERE escalate_stage_witnesses.verified = 0 OR excluded.verified = 1",
                params![
                    challenge_id.as_str(),
                    scope,
                    stage_id,
                    record_json,
                    bool_to_int(verified),
                    now
                ],
            )
            .map_err(map_db_err("recording escalate_stage_witness"))?;
        Ok(())
    }

    pub fn list_stage_witnesses(
        &self,
        challenge_id: &ChallengeId,
    ) -> CtfResult<Vec<EscalateStageWitnessRow>> {
        self.list_stage_witnesses_for_slot(challenge_id, None)
    }

    pub fn list_stage_witnesses_for_slot(
        &self,
        challenge_id: &ChallengeId,
        slot_index: Option<usize>,
    ) -> CtfResult<Vec<EscalateStageWitnessRow>> {
        let scope = stage_slot_scope(slot_index);
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT challenge_id, stage_id, record_json, verified, updated_at
                 FROM escalate_stage_witnesses
                 WHERE challenge_id = ?1 AND slot_scope = ?2
                 ORDER BY stage_id ASC",
            )
            .map_err(map_db_err("preparing list_stage_witnesses"))?;
        let iter = stmt
            .query_map(params![challenge_id.as_str(), scope], |row| {
                Ok(EscalateStageWitnessRow {
                    challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
                    stage_id: row.get(1)?,
                    record_json: row.get(2)?,
                    verified: row.get::<_, i64>(3)? != 0,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(map_db_err("querying escalate_stage_witnesses"))?;
        collect_rows(iter, "reading escalate_stage_witnesses")
    }
}

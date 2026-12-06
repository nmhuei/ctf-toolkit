use super::WorkspaceDb;
use super::schema::{collect_rows, map_db_err, now_unix, row_to_keepalive, u64_to_sql};
use ctf_core::error::CtfResult;
use ctf_core::models::ChallengeId;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchStateRecord {
    pub key: String,
    pub value_json: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepaliveRecord {
    pub challenge_id: ChallengeId,
    pub state_json: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEntry {
    pub orig_rel: String,
    pub comp_rel: String,
    pub codec: String,
    pub orig_size: u64,
    pub comp_size: u64,
    pub blake3_hex: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteupCacheEntry {
    pub rel_path: String,
    pub mtime_ns: i64,
    pub size: u64,
    pub inode: u64,
    pub flag_hash: String,
    pub template_fp: String,
    pub state: String,
    pub score: u8,
    pub assessment_json: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverArtifactRecord {
    pub blake3_hex: String,
    pub file_name: String,
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    pub kind: String,
    pub metadata_json: String,
    pub created_at: i64,
}

impl WorkspaceDb {
    pub fn set_meta(&self, key: &str, value: &str) -> CtfResult<()> {
        let now = now_unix();
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO workspace_meta (key, value, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )
            .map_err(map_db_err("preparing set_meta"))?;
        stmt.execute(params![key, value, now])
            .map_err(map_db_err("setting workspace_meta"))?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> CtfResult<Option<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT value FROM workspace_meta WHERE key = ?1")
            .map_err(map_db_err("preparing get_meta"))?;
        stmt.query_row(params![key], |row| row.get(0))
            .optional()
            .map_err(map_db_err("getting workspace_meta"))
    }

    pub fn delete_meta(&self, key: &str) -> CtfResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM workspace_meta WHERE key = ?1")
            .map_err(map_db_err("preparing delete_meta"))?;
        let rows = stmt
            .execute(params![key])
            .map_err(map_db_err("deleting workspace_meta"))?;
        Ok(rows > 0)
    }

    pub fn list_meta(&self) -> CtfResult<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT key, value FROM workspace_meta ORDER BY key ASC")
            .map_err(map_db_err("preparing list_meta"))?;
        let iter = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(map_db_err("querying workspace_meta"))?;
        collect_rows(iter, "reading workspace_meta")
    }

    pub fn set_note(&self, challenge_id: &ChallengeId, note: &str) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET notes = ?1, updated_at = ?2 WHERE id = ?3",
                params![note, now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating challenge notes"))?;
        Ok(rows > 0)
    }

    pub fn get_note(&self, challenge_id: &ChallengeId) -> CtfResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT notes FROM challenges WHERE id = ?1",
                params![challenge_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_db_err("getting challenge notes"))
    }

    pub fn set_writeup_text(&self, challenge_id: &ChallengeId, text: &str) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET writeup_text = ?1, updated_at = ?2 WHERE id = ?3",
                params![text, now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating challenge writeup_text"))?;
        Ok(rows > 0)
    }

    pub fn get_writeup_text(&self, challenge_id: &ChallengeId) -> CtfResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT writeup_text FROM challenges WHERE id = ?1",
                params![challenge_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_db_err("getting challenge writeup_text"))
    }

    pub fn save_watch_state(&self, key: &str, value_json: &str) -> CtfResult<()> {
        let now = now_unix();
        self.conn
            .execute(
                "INSERT INTO watch_state (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     updated_at = excluded.updated_at",
                params![key, value_json, now],
            )
            .map_err(map_db_err("saving watch_state"))?;
        Ok(())
    }

    pub fn load_watch_state(&self, key: &str) -> CtfResult<Option<WatchStateRecord>> {
        self.conn
            .query_row(
                "SELECT key, value_json, updated_at FROM watch_state WHERE key = ?1",
                params![key],
                |row| {
                    Ok(WatchStateRecord {
                        key: row.get(0)?,
                        value_json: row.get(1)?,
                        updated_at: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(map_db_err("loading watch_state"))
    }

    pub fn save_keepalive(&self, challenge_id: &ChallengeId, state_json: &str) -> CtfResult<()> {
        let now = now_unix();
        self.conn
            .execute(
                "INSERT INTO keepalive_trackers (challenge_id, state_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(challenge_id) DO UPDATE SET
                     state_json = excluded.state_json,
                     updated_at = excluded.updated_at",
                params![challenge_id.as_str(), state_json, now],
            )
            .map_err(map_db_err("saving keepalive tracker"))?;
        Ok(())
    }

    pub fn load_keepalive(&self, challenge_id: &ChallengeId) -> CtfResult<Option<KeepaliveRecord>> {
        self.conn
            .query_row(
                "SELECT challenge_id, state_json, updated_at
                 FROM keepalive_trackers WHERE challenge_id = ?1",
                params![challenge_id.as_str()],
                row_to_keepalive,
            )
            .optional()
            .map_err(map_db_err("loading keepalive tracker"))
    }

    pub fn list_keepalives(&self) -> CtfResult<Vec<KeepaliveRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT challenge_id, state_json, updated_at
                 FROM keepalive_trackers
                 ORDER BY updated_at DESC, challenge_id ASC",
            )
            .map_err(map_db_err("preparing list_keepalives"))?;
        let iter = stmt
            .query_map([], row_to_keepalive)
            .map_err(map_db_err("querying keepalives"))?;
        collect_rows(iter, "reading keepalives")
    }

    pub fn delete_keepalive(&self, challenge_id: &ChallengeId) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "DELETE FROM keepalive_trackers WHERE challenge_id = ?1",
                params![challenge_id.as_str()],
            )
            .map_err(map_db_err("deleting keepalive tracker"))?;
        Ok(rows > 0)
    }

    pub fn upsert_pack_entry(&self, entry: &PackEntry) -> CtfResult<()> {
        self.conn
            .execute(
                "INSERT INTO pack_entries (orig_rel, comp_rel, codec, orig_size, comp_size, blake3_hex, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(orig_rel) DO UPDATE SET
                     comp_rel = excluded.comp_rel,
                     codec = excluded.codec,
                     orig_size = excluded.orig_size,
                     comp_size = excluded.comp_size,
                     blake3_hex = excluded.blake3_hex,
                     created_at = excluded.created_at",
                params![
                    entry.orig_rel,
                    entry.comp_rel,
                    entry.codec,
                    u64_to_sql(entry.orig_size),
                    u64_to_sql(entry.comp_size),
                    entry.blake3_hex,
                    entry.created_at
                ],
            )
            .map_err(map_db_err("upserting pack entry"))?;
        Ok(())
    }

    pub fn list_pack_entries(&self) -> CtfResult<Vec<PackEntry>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT orig_rel, comp_rel, codec, orig_size, comp_size, blake3_hex, created_at
                 FROM pack_entries
                 ORDER BY orig_rel ASC",
            )
            .map_err(map_db_err("preparing list_pack_entries"))?;
        let iter = stmt
            .query_map([], |row| {
                let orig_raw: i64 = row.get(3)?;
                let comp_raw: i64 = row.get(4)?;
                Ok(PackEntry {
                    orig_rel: row.get(0)?,
                    comp_rel: row.get(1)?,
                    codec: row.get(2)?,
                    orig_size: u64::try_from(orig_raw).unwrap_or(0),
                    comp_size: u64::try_from(comp_raw).unwrap_or(0),
                    blake3_hex: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(map_db_err("querying pack entries"))?;
        collect_rows(iter, "reading pack entries")
    }

    pub fn delete_pack_entry(&self, orig_rel: &str) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "DELETE FROM pack_entries WHERE orig_rel = ?1",
                params![orig_rel],
            )
            .map_err(map_db_err("deleting pack entry"))?;
        Ok(rows > 0)
    }

    pub fn get_writeup_cache(&self, rel_path: &str) -> CtfResult<Option<WriteupCacheEntry>> {
        self.conn
            .query_row(
                "SELECT rel_path, mtime_ns, size, inode, flag_hash, template_fp, state, score, assessment_json, updated_at
                 FROM writeup_cache WHERE rel_path = ?1",
                params![rel_path],
                |row| {
                    let size_raw: i64 = row.get(2)?;
                    let inode_raw: i64 = row.get(3)?;
                    let score_raw: i64 = row.get(7)?;
                    Ok(WriteupCacheEntry {
                        rel_path: row.get(0)?,
                        mtime_ns: row.get(1)?,
                        size: u64::try_from(size_raw).unwrap_or(0),
                        inode: u64::from_ne_bytes(inode_raw.to_ne_bytes()),
                        flag_hash: row.get(4)?,
                        template_fp: row.get(5)?,
                        state: row.get(6)?,
                        score: u8::try_from(score_raw).unwrap_or(0),
                        assessment_json: row.get(8)?,
                        updated_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(map_db_err("getting writeup_cache"))
    }

    pub fn put_writeup_cache(&self, entry: &WriteupCacheEntry) -> CtfResult<()> {
        self.conn
            .execute(
                "INSERT INTO writeup_cache (rel_path, mtime_ns, size, inode, flag_hash, template_fp, state, score, assessment_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(rel_path) DO UPDATE SET
                     mtime_ns = excluded.mtime_ns,
                     size = excluded.size,
                     inode = excluded.inode,
                     flag_hash = excluded.flag_hash,
                     template_fp = excluded.template_fp,
                     state = excluded.state,
                     score = excluded.score,
                     assessment_json = excluded.assessment_json,
                     updated_at = excluded.updated_at",
                params![
                    entry.rel_path,
                    entry.mtime_ns,
                    u64_to_sql(entry.size),
                    i64::from_ne_bytes(entry.inode.to_ne_bytes()),
                    entry.flag_hash,
                    entry.template_fp,
                    entry.state,
                    i64::from(entry.score),
                    entry.assessment_json,
                    entry.updated_at
                ],
            )
            .map_err(map_db_err("putting writeup_cache"))?;
        Ok(())
    }

    pub fn delete_writeup_cache(&self, rel_path: &str) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "DELETE FROM writeup_cache WHERE rel_path = ?1",
                params![rel_path],
            )
            .map_err(map_db_err("deleting writeup_cache"))?;
        Ok(rows > 0)
    }

    pub fn record_artifact(&self, artifact: &SolverArtifactRecord) -> CtfResult<()> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO solver_artifacts (
                     blake3_hex, file_name, mime_type, size_bytes, kind, metadata_json, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(blake3_hex) DO UPDATE SET
                     file_name = excluded.file_name,
                     mime_type = COALESCE(excluded.mime_type, solver_artifacts.mime_type),
                     size_bytes = excluded.size_bytes,
                     kind = excluded.kind,
                     metadata_json = excluded.metadata_json",
            )
            .map_err(map_db_err("preparing record_artifact"))?;
        stmt.execute(params![
            artifact.blake3_hex,
            artifact.file_name,
            artifact.mime_type,
            u64_to_sql(artifact.size_bytes),
            artifact.kind,
            artifact.metadata_json,
            artifact.created_at
        ])
        .map_err(map_db_err("recording solver_artifact"))?;
        Ok(())
    }

    pub fn link_challenge_artifact(
        &self,
        challenge_id: &ChallengeId,
        artifact_blake3: &str,
        rel_path: &str,
    ) -> CtfResult<()> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO challenge_artifacts (challenge_id, artifact_blake3, rel_path, linked_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(challenge_id, artifact_blake3, rel_path) DO UPDATE SET
                     linked_at = excluded.linked_at",
            )
            .map_err(map_db_err("preparing link_challenge_artifact"))?;
        stmt.execute(params![
            challenge_id.as_str(),
            artifact_blake3,
            rel_path,
            now_unix()
        ])
        .map_err(map_db_err("linking challenge_artifact"))?;
        Ok(())
    }
}

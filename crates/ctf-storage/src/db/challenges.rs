use super::WorkspaceDb;
use super::schema::{
    collect_rows, decode_db_json, encode_db_json, flag_state_to_str, map_db_err, now_unix,
    row_to_challenge, solve_state_to_str, u64_to_sql,
};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, ContainerInfo, FlagState, SolveState, TriageReport,
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use std::collections::{HashMap, HashSet};

const ATTACHMENT_BATCH_CHUNK: usize = 500;

const CHALLENGE_SELECT_BASE_SQL: &str = "
SELECT id, name, category, canonical_category, points, solves_count, description,
       connection_info, author, tags_json, hints_json, solve_state, flag_state,
       container_json, local_dir, raw_json
FROM challenges
";

const CHALLENGE_SELECT_BY_ID_SQL: &str = "
SELECT id, name, category, canonical_category, points, solves_count, description,
       connection_info, author, tags_json, hints_json, solve_state, flag_state,
       container_json, local_dir, raw_json
FROM challenges
WHERE id = ?1
";

const CHALLENGE_SELECT_ALL_SQL: &str = "
SELECT id, name, category, canonical_category, points, solves_count, description,
       connection_info, author, tags_json, hints_json, solve_state, flag_state,
       container_json, local_dir, raw_json
FROM challenges
ORDER BY canonical_category ASC, points ASC, name ASC, id ASC
";

const CHALLENGE_SELECT_BY_CAT_SQL: &str = "
SELECT id, name, category, canonical_category, points, solves_count, description,
       connection_info, author, tags_json, hints_json, solve_state, flag_state,
       container_json, local_dir, raw_json
FROM challenges
WHERE canonical_category = ?1
ORDER BY points ASC, name ASC, id ASC
";

impl WorkspaceDb {
    pub fn upsert_challenge(&self, challenge: &Challenge) -> CtfResult<()> {
        self.with_immediate_tx("ctf_upsert_challenge", |conn| {
            upsert_challenge_on_conn(conn, challenge)
        })
    }

    pub fn upsert_challenges_batch(&self, challenges: &[Challenge]) -> CtfResult<usize> {
        self.with_immediate_tx("ctf_upsert_challenges_batch", |conn| {
            for challenge in challenges {
                upsert_challenge_on_conn(conn, challenge)?;
            }
            Ok(challenges.len())
        })
    }

    pub fn upsert_challenges_batch_refs(&self, challenges: &[&Challenge]) -> CtfResult<usize> {
        self.with_immediate_tx("ctf_upsert_challenges_batch_refs", |conn| {
            for challenge in challenges {
                upsert_challenge_on_conn(conn, challenge)?;
            }
            Ok(challenges.len())
        })
    }

    pub fn get_challenge(&self, challenge_id: &ChallengeId) -> CtfResult<Option<Challenge>> {
        let mut stmt = self
            .conn
            .prepare_cached(CHALLENGE_SELECT_BY_ID_SQL)
            .map_err(map_db_err("preparing get_challenge"))?;
        let mut challenge = stmt
            .query_row(params![challenge_id.as_str()], row_to_challenge)
            .optional()
            .map_err(map_db_err("querying challenge by id"))?;
        if let Some(ref mut c) = challenge {
            c.files = self.load_attachments(&c.id)?;
        }
        Ok(challenge)
    }

    pub fn list_challenges(&self) -> CtfResult<Vec<Challenge>> {
        let mut stmt = self
            .conn
            .prepare_cached(CHALLENGE_SELECT_ALL_SQL)
            .map_err(map_db_err("preparing list_challenges"))?;
        let iter = stmt
            .query_map([], row_to_challenge)
            .map_err(map_db_err("querying list_challenges"))?;
        let mut items = collect_rows(iter, "reading challenges")?;
        self.attach_files_batch(&mut items)?;
        Ok(items)
    }

    pub fn list_challenges_by_category(&self, canonical_category: &str) -> CtfResult<Vec<Challenge>> {
        let mut stmt = self
            .conn
            .prepare_cached(CHALLENGE_SELECT_BY_CAT_SQL)
            .map_err(map_db_err("preparing list_challenges_by_category"))?;
        let iter = stmt
            .query_map(params![canonical_category], row_to_challenge)
            .map_err(map_db_err("querying challenges by category"))?;
        let mut items = collect_rows(iter, "reading category challenges")?;
        self.attach_files_batch(&mut items)?;
        Ok(items)
    }

    pub fn find_challenge(&self, query: &str) -> CtfResult<Challenge> {
        let needle = query.trim();
        if needle.is_empty() {
            return Err(CtfError::not_found("challenge", query));
        }

        if let Some(exact_id) = self.get_challenge(&ChallengeId::from(needle))? {
            return Ok(exact_id);
        }

        let exact_name_matches = self.query_challenges_where(
            "WHERE name = ?1 ORDER BY name ASC, id ASC",
            params![needle],
        )?;
        if let Some(resolved) = resolve_unique_challenge(exact_name_matches)? {
            return Ok(resolved);
        }

        let exact_ci_matches = self.query_challenges_where(
            "WHERE lower(name) = lower(?1) ORDER BY name ASC, id ASC",
            params![needle],
        )?;
        if let Some(resolved) = resolve_unique_challenge(exact_ci_matches)? {
            return Ok(resolved);
        }

        let sub_matches = self.query_challenges_where(
            "WHERE instr(lower(name), lower(?1)) > 0 OR instr(lower(id), lower(?1)) > 0 ORDER BY name ASC, id ASC",
            params![needle],
        )?;
        match resolve_unique_challenge(sub_matches)? {
            Some(found) => Ok(found),
            None => Err(CtfError::not_found("challenge", needle)),
        }
    }

    pub fn set_solve_state(&self, challenge_id: &ChallengeId, state: SolveState) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET solve_state = ?1, updated_at = ?2 WHERE id = ?3",
                params![solve_state_to_str(state), now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating solve_state"))?;
        Ok(rows > 0)
    }

    pub fn set_flag_state(&self, challenge_id: &ChallengeId, state: FlagState) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET flag_state = ?1, updated_at = ?2 WHERE id = ?3",
                params![flag_state_to_str(state), now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating flag_state"))?;
        Ok(rows > 0)
    }

    pub fn set_container_info(
        &self,
        challenge_id: &ChallengeId,
        container: Option<&ContainerInfo>,
    ) -> CtfResult<bool> {
        let encoded = match container {
            Some(info) => Some(encode_db_json(info, "container_info")?),
            None => None,
        };
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET container_json = ?1, updated_at = ?2 WHERE id = ?3",
                params![encoded, now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating container_info"))?;
        Ok(rows > 0)
    }

    pub fn set_tags(&self, challenge_id: &ChallengeId, tags: &[String]) -> CtfResult<bool> {
        let tags_json = encode_db_json(tags, "challenge tags")?;
        let tags_fts = tags.join(" ");
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET tags_json = ?1, tags = ?2, updated_at = ?3 WHERE id = ?4",
                params![tags_json, tags_fts, now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating challenge tags"))?;
        Ok(rows > 0)
    }

    pub fn set_local_dir(&self, challenge_id: &ChallengeId, local_dir: &str) -> CtfResult<bool> {
        let rows = self
            .conn
            .execute(
                "UPDATE challenges SET local_dir = ?1, updated_at = ?2 WHERE id = ?3",
                params![local_dir, now_unix(), challenge_id.as_str()],
            )
            .map_err(map_db_err("updating challenge local_dir"))?;
        Ok(rows > 0)
    }

    pub fn delete_challenge(&self, challenge_id: &ChallengeId) -> CtfResult<bool> {
        let cid = challenge_id.as_str();
        self.with_immediate_tx("ctf_delete_challenge", |conn| {
            let rows = conn
                .execute("DELETE FROM challenges WHERE id = ?1", params![cid])
                .map_err(map_db_err("deleting challenge"))?;
            for (table, ctx) in [
                ("submit_history", "cleaning submit_history for challenge"),
                ("hoarded_flags", "cleaning hoarded_flags for challenge"),
                ("keepalive_trackers", "cleaning keepalive_trackers for challenge"),
                ("solver_sessions", "cleaning solver_sessions for challenge"),
                ("solver_runs", "cleaning solver_runs for challenge"),
                ("challenge_artifacts", "cleaning challenge_artifacts for challenge"),
                ("solver_findings", "cleaning solver_findings for challenge"),
                ("solver_hypotheses", "cleaning solver_hypotheses for challenge"),
                ("verification_receipts", "cleaning verification_receipts for challenge"),
                ("escalate_stage_plans", "cleaning escalate_stage_plans for challenge"),
                ("escalate_stage_witnesses", "cleaning escalate_stage_witnesses for challenge"),
            ] {
                let sql = format!("DELETE FROM {table} WHERE challenge_id = ?1");
                conn.execute(&sql, params![cid]).map_err(map_db_err(ctx))?;
            }
            Ok(rows > 0)
        })
    }

    pub fn set_connection_info(
        &self,
        challenge_id: &ChallengeId,
        connection_info: Option<&str>,
    ) -> CtfResult<bool> {
        let cleaned = connection_info
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut stmt = self
            .conn
            .prepare_cached(
                "UPDATE challenges SET connection_info = ?1, updated_at = ?2 WHERE id = ?3",
            )
            .map_err(map_db_err("preparing set_connection_info"))?;
        let rows = stmt
            .execute(params![cleaned, now_unix(), challenge_id.as_str()])
            .map_err(map_db_err("updating challenge connection_info"))?;
        Ok(rows > 0)
    }

    pub fn record_triage(
        &self,
        challenge_id: &ChallengeId,
        report: &TriageReport,
    ) -> CtfResult<bool> {
        let encoded = encode_db_json(report, "triage report")?;
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE challenges SET triage_json = ?1, updated_at = ?2 WHERE id = ?3")
            .map_err(map_db_err("preparing record_triage"))?;
        let rows = stmt
            .execute(params![encoded, now_unix(), challenge_id.as_str()])
            .map_err(map_db_err("recording triage report"))?;
        Ok(rows > 0)
    }

    pub fn get_triage(&self, challenge_id: &ChallengeId) -> CtfResult<Option<TriageReport>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT triage_json FROM challenges WHERE id = ?1")
            .map_err(map_db_err("preparing get_triage"))?;
        let raw: Option<Option<String>> = stmt
            .query_row(params![challenge_id.as_str()], |row| row.get(0))
            .optional()
            .map_err(map_db_err("getting triage report"))?;
        match raw.flatten() {
            Some(json) => Ok(Some(decode_db_json(&json, "triage_json")?)),
            None => Ok(None),
        }
    }

    pub fn set_attachment_local_info(
        &self,
        challenge_id: &ChallengeId,
        name: &str,
        local_path: &str,
        blake3_hex: &str,
    ) -> CtfResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "INSERT INTO challenge_attachments (challenge_id, name, url, local_path, blake3_hex)
                 VALUES (?1, ?2, '', ?3, ?4)
                 ON CONFLICT(challenge_id, name) DO UPDATE SET
                     local_path = excluded.local_path,
                     blake3_hex = excluded.blake3_hex",
            )
            .map_err(map_db_err("preparing set_attachment_local_info"))?;
        let rows = stmt
            .execute(params![challenge_id.as_str(), name, local_path, blake3_hex])
            .map_err(map_db_err("upserting attachment local info"))?;
        Ok(rows > 0)
    }

    fn load_attachments(&self, challenge_id: &ChallengeId) -> CtfResult<Vec<AttachmentRef>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT name, url, size_bytes
                 FROM challenge_attachments
                 WHERE challenge_id = ?1
                 ORDER BY name ASC",
            )
            .map_err(map_db_err("preparing load_attachments"))?;
        let iter = stmt
            .query_map(params![challenge_id.as_str()], |row| {
                let size_opt: Option<i64> = row.get(2)?;
                Ok(AttachmentRef {
                    name: row.get(0)?,
                    url: row.get(1)?,
                    size_bytes: size_opt.and_then(|v| u64::try_from(v).ok()),
                })
            })
            .map_err(map_db_err("querying challenge attachments"))?;
        collect_rows(iter, "reading challenge attachments")
    }

    fn attach_files_batch(&self, items: &mut [Challenge]) -> CtfResult<()> {
        if items.is_empty() {
            return Ok(());
        }
        if let [single] = items {
            single.files = self.load_attachments(&single.id)?;
            return Ok(());
        }

        let mut by_id: HashMap<String, Vec<AttachmentRef>> = HashMap::new();
        for chunk in items.chunks(ATTACHMENT_BATCH_CHUNK) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT challenge_id, name, url, size_bytes
                 FROM challenge_attachments
                 WHERE challenge_id IN ({placeholders})
                 ORDER BY challenge_id ASC, name ASC"
            );
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(map_db_err("preparing batch load_attachments"))?;
            let id_params = chunk.iter().map(|c| c.id.as_str());
            let iter = stmt
                .query_map(params_from_iter(id_params), |row| {
                    let cid: String = row.get(0)?;
                    let size_opt: Option<i64> = row.get(3)?;
                    Ok((
                        cid,
                        AttachmentRef {
                            name: row.get(1)?,
                            url: row.get(2)?,
                            size_bytes: size_opt.and_then(|v| u64::try_from(v).ok()),
                        },
                    ))
                })
                .map_err(map_db_err("querying batch challenge attachments"))?;
            for row_res in iter {
                let (cid, att) =
                    row_res.map_err(map_db_err("reading batch challenge attachments"))?;
                by_id.entry(cid).or_default().push(att);
            }
        }

        for item in items {
            item.files = by_id.remove(item.id.as_str()).unwrap_or_default();
        }
        Ok(())
    }

    fn query_challenges_where<P: rusqlite::Params>(
        &self,
        where_clause: &str,
        params: P,
    ) -> CtfResult<Vec<Challenge>> {
        let sql = format!("{CHALLENGE_SELECT_BASE_SQL} {where_clause}");
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(map_db_err("preparing challenge lookup"))?;
        let iter = stmt
            .query_map(params, row_to_challenge)
            .map_err(map_db_err("querying challenge lookup"))?;
        let mut items = collect_rows(iter, "reading challenge lookup")?;
        self.attach_files_batch(&mut items)?;
        Ok(items)
    }
}

fn upsert_challenge_on_conn(conn: &Connection, challenge: &Challenge) -> CtfResult<()> {
    let tags_json = encode_db_json(&challenge.tags, "challenge tags")?;
    let tags_fts = challenge.tags.join(" ");
    let hints_json = encode_db_json(&challenge.hints, "challenge hints")?;
    let container_json = match &challenge.container {
        Some(info) => Some(encode_db_json(info, "challenge container")?),
        None => None,
    };
    let now = now_unix();

    let mut upsert_stmt = conn
        .prepare_cached(
            "INSERT INTO challenges (
                 id, name, category, canonical_category, points, solves_count, description,
                 connection_info, author, tags_json, tags, hints_json, solve_state, flag_state,
                 container_json, local_dir, raw_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 category = excluded.category,
                 canonical_category = excluded.canonical_category,
                 points = excluded.points,
                 solves_count = excluded.solves_count,
                 description = excluded.description,
                 connection_info = excluded.connection_info,
                 author = excluded.author,
                 tags_json = excluded.tags_json,
                 tags = excluded.tags,
                 hints_json = excluded.hints_json,
                 solve_state = CASE
                     WHEN excluded.solve_state = 'unsolved' AND challenges.solve_state = 'solved_by_me'
                         THEN challenges.solve_state
                     ELSE excluded.solve_state
                 END,
                 flag_state = CASE
                     WHEN excluded.flag_state = 'none' THEN challenges.flag_state
                     ELSE excluded.flag_state
                 END,
                 container_json = COALESCE(excluded.container_json, challenges.container_json),
                 local_dir = COALESCE(excluded.local_dir, challenges.local_dir),
                 raw_json = COALESCE(excluded.raw_json, challenges.raw_json),
                 updated_at = excluded.updated_at
             WHERE challenges.name IS NOT excluded.name
                OR challenges.category IS NOT excluded.category
                OR challenges.canonical_category IS NOT excluded.canonical_category
                OR challenges.points IS NOT excluded.points
                OR challenges.solves_count IS NOT excluded.solves_count
                OR challenges.description IS NOT excluded.description
                OR challenges.connection_info IS NOT excluded.connection_info
                OR challenges.author IS NOT excluded.author
                OR challenges.tags_json IS NOT excluded.tags_json
                OR challenges.tags IS NOT excluded.tags
                OR challenges.hints_json IS NOT excluded.hints_json
                OR challenges.solve_state IS NOT (CASE
                    WHEN excluded.solve_state = 'unsolved' AND challenges.solve_state = 'solved_by_me'
                        THEN challenges.solve_state
                    ELSE excluded.solve_state
                END)
                OR challenges.flag_state IS NOT (CASE
                    WHEN excluded.flag_state = 'none' THEN challenges.flag_state
                    ELSE excluded.flag_state
                END)
                OR challenges.container_json IS NOT COALESCE(excluded.container_json, challenges.container_json)
                OR challenges.local_dir IS NOT COALESCE(excluded.local_dir, challenges.local_dir)
                OR challenges.raw_json IS NOT COALESCE(excluded.raw_json, challenges.raw_json)",
        )
        .map_err(map_db_err("preparing upsert_challenge"))?;
    upsert_stmt
        .execute(params![
            challenge.id.as_str(),
            challenge.name,
            challenge.category,
            challenge.canonical_category,
            i64::from(challenge.points),
            challenge.solves_count.map(i64::from),
            challenge.description,
            challenge.connection_info,
            challenge.author,
            tags_json,
            tags_fts,
            hints_json,
            solve_state_to_str(challenge.solve_state),
            flag_state_to_str(challenge.flag_state),
            container_json,
            challenge.local_dir,
            challenge.raw_json,
            now
        ])
        .map_err(map_db_err("upserting challenge"))?;

    let mut current_names: HashSet<&str> = HashSet::with_capacity(challenge.files.len());
    if !challenge.files.is_empty() {
        let mut att_stmt = conn
            .prepare_cached(
                "INSERT INTO challenge_attachments (challenge_id, name, url, size_bytes)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(challenge_id, name) DO UPDATE SET
                     url = excluded.url,
                     size_bytes = COALESCE(excluded.size_bytes, challenge_attachments.size_bytes)
                 WHERE challenge_attachments.url IS NOT excluded.url
                    OR challenge_attachments.size_bytes IS NOT COALESCE(excluded.size_bytes, challenge_attachments.size_bytes)",
            )
            .map_err(map_db_err("preparing upsert_challenge_attachment"))?;
        for file in &challenge.files {
            current_names.insert(file.name.as_str());
            att_stmt
                .execute(params![
                    challenge.id.as_str(),
                    file.name,
                    file.url,
                    file.size_bytes.map(u64_to_sql)
                ])
                .map_err(map_db_err("upserting challenge attachment"))?;
        }
    }

    let mut existing_stmt = conn
        .prepare_cached("SELECT name FROM challenge_attachments WHERE challenge_id = ?1")
        .map_err(map_db_err("listing existing challenge attachments"))?;
    let existing_iter = existing_stmt
        .query_map(params![challenge.id.as_str()], |row| row.get::<_, String>(0))
        .map_err(map_db_err("querying existing challenge attachments"))?;
    let existing_names = collect_rows(existing_iter, "reading existing attachment names")?;
    for old_name in existing_names {
        if !current_names.contains(old_name.as_str()) {
            let mut del_stmt = conn
                .prepare_cached(
                    "DELETE FROM challenge_attachments WHERE challenge_id = ?1 AND name = ?2",
                )
                .map_err(map_db_err("preparing prune challenge attachment"))?;
            del_stmt
                .execute(params![challenge.id.as_str(), old_name])
                .map_err(map_db_err("pruning removed challenge attachment"))?;
        }
    }

    Ok(())
}

fn resolve_unique_challenge(mut matches: Vec<Challenge>) -> CtfResult<Option<Challenge>> {
    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.pop()),
        _ => {
            let candidates = matches
                .into_iter()
                .map(|c| format!("{} ({})", c.name, c.id))
                .collect();
            Err(CtfError::ambiguous("challenge", candidates))
        }
    }
}

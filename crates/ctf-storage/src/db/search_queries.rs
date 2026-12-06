use super::WorkspaceDb;
use super::schema::{
    collect_rows, map_db_err, row_to_solver_finding, row_to_solver_hypothesis, row_to_solver_run,
    to_sql_limit,
};
use super::solver_records::{SolverFindingRecord, SolverHypothesisRecord, SolverRunRecord};
use ctf_core::error::CtfResult;
use ctf_core::models::{ChallengeId, TriageReport};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_FTS_QUERY_TOKENS: usize = 32;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FtsMatch {
    pub challenge_id: ChallengeId,
    pub name: String,
    pub category: String,
    pub canonical_category: String,
    pub rank: f64,
    pub snippet: String,
}

pub type FtsSearchHit = FtsMatch;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchableChallengeMeta {
    pub id: ChallengeId,
    pub name: String,
    pub category: String,
    pub canonical_category: String,
    pub description: String,
    pub tags: String,
    pub notes: String,
    pub writeup_text: String,
}

impl WorkspaceDb {
    pub fn challenge_counts(&self) -> CtfResult<(usize, usize, usize)> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN solve_state != 'unsolved' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN flag_state = 'hoarded' THEN 1 ELSE 0 END), 0)
                 FROM challenges",
            )
            .map_err(map_db_err("preparing challenge_counts"))?;
        stmt.query_row([], |row| {
            Ok((
                usize::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                usize::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                usize::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
            ))
        })
        .map_err(map_db_err("querying challenge_counts"))
    }

    pub fn list_all_triages(&self) -> CtfResult<HashMap<String, TriageReport>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, triage_json FROM challenges WHERE triage_json IS NOT NULL")
            .map_err(map_db_err("preparing list_all_triages"))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(map_db_err("querying list_all_triages"))?;
        let mut out = HashMap::new();
        for item in iter {
            let (id, raw) = item.map_err(map_db_err("reading triage row"))?;
            if let Ok(rep) = serde_json::from_str::<TriageReport>(&raw) {
                out.insert(id, rep);
            }
        }
        Ok(out)
    }

    pub fn latest_solver_runs_by_challenge(&self) -> CtfResult<HashMap<String, SolverRunRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT run_id, challenge_id, engine, session_id, status, exit_code,
                        started_at, finished_at, summary, metrics_json
                 FROM (
                     SELECT run_id, challenge_id, engine, session_id, status, exit_code,
                            started_at, finished_at, summary, metrics_json,
                            ROW_NUMBER() OVER (PARTITION BY challenge_id ORDER BY started_at DESC, rowid DESC) AS rn
                     FROM solver_runs
                 )
                 WHERE rn = 1",
            )
            .map_err(map_db_err("preparing latest_solver_runs_by_challenge"))?;
        let iter = stmt
            .query_map([], row_to_solver_run)
            .map_err(map_db_err("querying latest_solver_runs_by_challenge"))?;
        let mut out = HashMap::new();
        for item in iter {
            let rec = item.map_err(map_db_err("reading latest solver run row"))?;
            out.insert(rec.challenge_id.as_str().to_owned(), rec);
        }
        Ok(out)
    }

    pub fn list_all_findings_grouped(&self) -> CtfResult<HashMap<String, Vec<SolverFindingRecord>>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, challenge_id, artifact_blake3, kind, summary, detail_json, confidence, created_at
                 FROM solver_findings
                 ORDER BY created_at DESC, id DESC",
            )
            .map_err(map_db_err("preparing list_all_findings_grouped"))?;
        let iter = stmt
            .query_map([], row_to_solver_finding)
            .map_err(map_db_err("querying list_all_findings_grouped"))?;
        let mut out: HashMap<String, Vec<SolverFindingRecord>> = HashMap::new();
        for item in iter {
            let rec = item.map_err(map_db_err("reading grouped solver_finding"))?;
            out.entry(rec.challenge_id.as_str().to_owned())
                .or_default()
                .push(rec);
        }
        Ok(out)
    }

    pub fn list_all_hypotheses_grouped(
        &self,
    ) -> CtfResult<HashMap<String, Vec<SolverHypothesisRecord>>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, challenge_id, title, status, evidence, detail_json, created_at, updated_at
                 FROM solver_hypotheses
                 ORDER BY updated_at DESC, id DESC",
            )
            .map_err(map_db_err("preparing list_all_hypotheses_grouped"))?;
        let iter = stmt
            .query_map([], row_to_solver_hypothesis)
            .map_err(map_db_err("querying list_all_hypotheses_grouped"))?;
        let mut out: HashMap<String, Vec<SolverHypothesisRecord>> = HashMap::new();
        for item in iter {
            let rec = item.map_err(map_db_err("reading grouped solver_hypothesis"))?;
            out.entry(rec.challenge_id.as_str().to_owned())
                .or_default()
                .push(rec);
        }
        Ok(out)
    }

    pub fn list_searchable_meta(
        &self,
        category_filter: Option<&str>,
    ) -> CtfResult<Vec<SearchableChallengeMeta>> {
        let cat_norm = category_filter
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT id, name, category, canonical_category, description, tags, notes, writeup_text
                 FROM challenges
                 WHERE (?1 IS NULL OR lower(category) = ?1 OR lower(canonical_category) = ?1)
                 ORDER BY canonical_category ASC, name ASC, id ASC",
            )
            .map_err(map_db_err("preparing list_searchable_meta"))?;
        let iter = stmt
            .query_map(params![cat_norm], |row| {
                Ok(SearchableChallengeMeta {
                    id: ChallengeId::from(row.get::<_, String>(0)?),
                    name: row.get(1)?,
                    category: row.get(2)?,
                    canonical_category: row.get(3)?,
                    description: row.get(4)?,
                    tags: row.get(5)?,
                    notes: row.get(6)?,
                    writeup_text: row.get(7)?,
                })
            })
            .map_err(map_db_err("querying list_searchable_meta"))?;
        collect_rows(iter, "reading searchable challenge meta")
    }

    pub fn list_challenges_with_notes_for_search(
        &self,
        category_filter: Option<&str>,
    ) -> CtfResult<Vec<SearchableChallengeMeta>> {
        self.list_searchable_meta(category_filter)
    }

    pub fn search_fts(&self, query: &str, limit: usize) -> CtfResult<Vec<FtsMatch>> {
        self.search_fts_filtered(query, None, limit)
    }

    pub fn search_fts_filtered(
        &self,
        query: &str,
        category_filter: Option<&str>,
        limit: usize,
    ) -> CtfResult<Vec<FtsSearchHit>> {
        let trimmed = query.trim();
        if trimmed.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let Some((exact_expr, prefix_expr)) = build_fts_queries(trimmed) else {
            return Ok(Vec::new());
        };
        let cat_norm = category_filter
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());
        let lim_sql = to_sql_limit(limit);
        let mut hits = self.run_fts_query(&exact_expr, cat_norm.as_deref(), lim_sql)?;
        if hits.len() < limit && !prefix_expr.is_empty() {
            let prefix_hits = self.run_fts_query(&prefix_expr, cat_norm.as_deref(), lim_sql)?;
            let mut seen: HashSet<String> = hits
                .iter()
                .map(|hit| hit.challenge_id.as_str().to_owned())
                .collect();
            for candidate in prefix_hits {
                if hits.len() >= limit {
                    break;
                }
                if seen.insert(candidate.challenge_id.as_str().to_owned()) {
                    hits.push(candidate);
                }
            }
        }
        Ok(hits)
    }

    fn run_fts_query(
        &self,
        fts_expr: &str,
        category_filter: Option<&str>,
        lim: i64,
    ) -> CtfResult<Vec<FtsMatch>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT c.id, c.name, c.category, c.canonical_category,
                        bm25(challenges_fts, 4.0, 2.0, 2.0, 1.5, 2.0, 1.5, 2.5, 1.5) AS rank,
                        snippet(challenges_fts, -1, '[', ']', '...', 16) AS snip
                 FROM challenges_fts
                 JOIN challenges c ON c.rowid = challenges_fts.rowid
                 WHERE challenges_fts MATCH ?1
                   AND (?2 IS NULL OR lower(c.category) = ?2 OR lower(c.canonical_category) = ?2)
                 ORDER BY rank ASC, c.id ASC
                 LIMIT ?3",
            )
            .map_err(map_db_err("preparing search_fts"))?;
        let iter = stmt
            .query_map(params![fts_expr, category_filter, lim], |row| {
                Ok(FtsMatch {
                    challenge_id: ChallengeId::from(row.get::<_, String>(0)?),
                    name: row.get(1)?,
                    category: row.get(2)?,
                    canonical_category: row.get(3)?,
                    rank: row.get(4)?,
                    snippet: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                })
            })
            .map_err(map_db_err("executing search_fts"))?;
        collect_rows(iter, "reading search_fts results")
    }
}

fn build_fts_queries(raw: &str) -> Option<(String, String)> {
    let mut exact_tokens: Vec<String> = Vec::new();
    let mut prefix_tokens: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for word in raw.split_whitespace() {
        let cleaned: String = word
            .chars()
            .filter(|c| !c.is_control() && *c != '\0')
            .collect();
        let trimmed = cleaned.trim_matches(|c: char| !c.is_alphanumeric());
        if trimmed.is_empty() {
            continue;
        }
        let dedup_key = trimmed.to_ascii_lowercase();
        if !seen.insert(dedup_key) {
            continue;
        }
        let escaped = trimmed.replace('"', "\"\"");
        exact_tokens.push(format!("\"{escaped}\""));
        prefix_tokens.push(format!("\"{escaped}\"*"));
        if exact_tokens.len() >= MAX_FTS_QUERY_TOKENS {
            break;
        }
    }

    if exact_tokens.is_empty() {
        return None;
    }
    Some((exact_tokens.join(" "), prefix_tokens.join(" ")))
}

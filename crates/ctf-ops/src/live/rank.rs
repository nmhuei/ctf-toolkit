use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ScoreboardEntry;
use ctf_core::sanitize::sanitize_terminal_text;
use ctf_platform::traits::{CtfPlatform, ScoreboardPage};
use ctf_storage::atomic::{AtomicFile, MODE_PUBLIC};
use ctf_storage::db::WorkspaceDb;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) const WATCH_KEY_RANK_ETAG: &str = "rank_etag";
pub(crate) const WATCH_KEY_RANK_SNAPSHOT: &str = "rank_snapshot";
pub(crate) const WATCH_KEY_SCOREBOARD: &str = "scoreboard";
const DEFAULT_TOP_RENDER_ROWS: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankingReport {
    pub title: String,
    pub generated_at_utc: String,
    pub total_teams: usize,
    pub my_rank: Option<u32>,
    pub my_score: Option<u64>,
    pub my_team: Option<String>,
    pub top_score: u64,
    pub gap_to_top: Option<u64>,
    pub standings: Vec<ScoreboardEntry>,
    pub ranking_md_path: Option<PathBuf>,
    pub etag: Option<String>,
    pub not_modified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedScoreboardSnapshot {
    pub(crate) title: String,
    pub(crate) total_teams: usize,
    pub(crate) standings: Vec<ScoreboardEntry>,
}

pub(crate) fn persist_scoreboard_state(
    db: &WorkspaceDb,
    snapshot: &CachedScoreboardSnapshot,
    etag: Option<&str>,
) {
    if let Ok(snap_json) = serde_json::to_string(snapshot) {
        let _ = db.save_watch_state(WATCH_KEY_RANK_SNAPSHOT, &snap_json);
    }
    if let Ok(entries_json) = serde_json::to_string(&snapshot.standings) {
        let _ = db.save_watch_state(WATCH_KEY_SCOREBOARD, &entries_json);
    }
    if let Some(tag) = etag
        && !tag.trim().is_empty()
        && let Ok(etag_json) = serde_json::to_string(tag)
    {
        let _ = db.save_watch_state(WATCH_KEY_RANK_ETAG, &etag_json);
    }
}

pub struct RankService;

impl RankService {
    pub async fn fetch_and_render(
        platform: &dyn CtfPlatform,
        db: Option<&WorkspaceDb>,
        workspace_dir: Option<&Path>,
        top_n: usize,
        write_docs: bool,
    ) -> CtfResult<RankingReport> {
        let info = platform.info();
        let _ = platform.authenticate().await;

        let cached_snapshot = db
            .and_then(|d| d.load_watch_state(WATCH_KEY_RANK_SNAPSHOT).ok().flatten())
            .and_then(|rec| serde_json::from_str::<CachedScoreboardSnapshot>(&rec.value_json).ok());

        let prior_etag = if cached_snapshot.is_some() {
            db.and_then(|d| d.load_watch_state(WATCH_KEY_RANK_ETAG).ok().flatten())
                .and_then(|rec| serde_json::from_str::<String>(&rec.value_json).ok())
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };

        let page = platform.fetch_scoreboard(prior_etag.as_deref()).await?;
        let report = Self::build_report_from_page(
            &info.display_name,
            page,
            db,
            prior_etag,
            cached_snapshot,
        )?;

        let mut report = report;
        if write_docs
            && let Some(ws) = workspace_dir
        {
            let md = Self::render_ranking_markdown(&report, top_n);
            AtomicFile::write_atomic_contained(
                ws,
                Path::new("RANKING.md"),
                md.as_bytes(),
                MODE_PUBLIC,
            )?;
            report.ranking_md_path = Some(ws.join("RANKING.md"));
        }

        Ok(report)
    }

    fn build_report_from_page(
        fallback_title: &str,
        page: ScoreboardPage,
        db: Option<&WorkspaceDb>,
        prior_etag: Option<String>,
        cached_snapshot: Option<CachedScoreboardSnapshot>,
    ) -> CtfResult<RankingReport> {
        if page.http_status == 429 {
            return Err(CtfError::rate_limited(
                page.retry_after_secs,
                "scoreboard endpoint returned HTTP 429",
            ));
        }
        if page.http_status >= 400 {
            return Err(CtfError::network(
                format!("scoreboard endpoint returned HTTP {}", page.http_status),
                Some(page.http_status),
                page.http_status >= 500,
            ));
        }

        let (title, total_teams, standings, effective_etag, not_modified) = if page.not_modified {
            let cached = cached_snapshot.ok_or_else(|| {
                CtfError::storage(
                    "scoreboard returned 304 Not Modified without a cached snapshot",
                )
            })?;
            let etag = page.etag.or(prior_etag);
            if let Some(database) = db {
                persist_scoreboard_state(database, &cached, etag.as_deref());
            }
            (
                cached.title,
                cached.total_teams,
                cached.standings,
                etag,
                true,
            )
        } else {
            let clean_title = page
                .title
                .as_deref()
                .map(sanitize_terminal_text)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let fb = sanitize_terminal_text(fallback_title);
                    if fb.trim().is_empty() {
                        String::from("CTF Competition")
                    } else {
                        fb
                    }
                });
            let total = if page.total_teams > 0 {
                page.total_teams
            } else {
                page.entries.len()
            };
            let snapshot = CachedScoreboardSnapshot {
                title: clean_title.clone(),
                total_teams: total,
                standings: page.entries.clone(),
            };
            if let Some(database) = db {
                persist_scoreboard_state(database, &snapshot, page.etag.as_deref());
            }
            (clean_title, total, page.entries, page.etag, false)
        };

        let top_score = standings.iter().map(|s| s.score).max().unwrap_or(0);
        let me = standings.iter().find(|s| s.is_me);
        let my_rank = me.map(|s| s.rank);
        let my_score = me.map(|s| s.score);
        let my_team = me.map(|s| sanitize_terminal_text(&s.team_name));
        let gap_to_top = my_score.map(|sc| top_score.saturating_sub(sc));

        Ok(RankingReport {
            title,
            generated_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            total_teams,
            my_rank,
            my_score,
            my_team,
            top_score,
            gap_to_top,
            standings,
            ranking_md_path: None,
            etag: effective_etag,
            not_modified,
        })
    }

    pub fn render_ranking_markdown(report: &RankingReport, top_n: usize) -> String {
        let limit = if top_n == 0 {
            DEFAULT_TOP_RENDER_ROWS
        } else {
            top_n
        };
        let title_heading = sanitize_inline_text(&report.title);
        let team_inline = sanitize_inline_text(report.my_team.as_deref().unwrap_or("-"));
        let rank_cell = report
            .my_rank
            .map(|r| format!("#{r}"))
            .unwrap_or_else(|| String::from("-"));
        let teams_cell = format!("{} teams", report.total_teams);
        let points_cell = report
            .my_score
            .map(|s| format!("{s} pts"))
            .unwrap_or_else(|| String::from("-"));

        let mut lines = Vec::new();
        lines.push(format!("# Live Ranking & Scoreboard: {title_heading}"));
        lines.push(String::new());
        lines.push(format!("- **Last Updated**: {}", md_code_span(&report.generated_at_utc)));
        lines.push(format!("- **Team**: {}", md_code_span(&team_inline)));
        lines.push(format!(
            "- **Current Rank**: {} / {}",
            md_code_span(&rank_cell),
            md_code_span(&teams_cell)
        ));
        lines.push(format!("- **Total Points**: {}", md_code_span(&points_cell)));
        if let Some(gap) = report.gap_to_top {
            lines.push(format!(
                "- **Gap To Top**: {}",
                md_code_span(&format!("{gap} pts"))
            ));
        }
        lines.push(String::new());
        lines.push(String::from("## Top Standings"));
        lines.push(String::new());
        lines.push(String::from("| Rank | Team / Player | Points | Gap |"));
        lines.push(String::from("| :---: | :--- | :---: | :---: |"));

        for entry in report.standings.iter().take(limit) {
            let name_cell = md_cell(&entry.team_name);
            let gap = report.top_score.saturating_sub(entry.score);
            let gap_cell = if gap == 0 {
                String::from("-")
            } else {
                format!("-{gap} pts")
            };
            if entry.is_me {
                lines.push(format!(
                    "| **#{}** | **{name_cell} (You)** | **{}** | **{}** |",
                    entry.rank, entry.score, gap_cell
                ));
            } else {
                lines.push(format!(
                    "| #{} | {name_cell} | {} | {} |",
                    entry.rank, entry.score, gap_cell
                ));
            }
        }

        lines.push(String::new());
        lines.join("\n")
    }
}

fn sanitize_inline_text(raw: &str) -> String {
    let flattened: String = raw
        .chars()
        .map(|ch| {
            if matches!(ch, '\r' | '\n' | '\t') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    sanitize_terminal_text(&flattened).trim().to_owned()
}

pub fn md_cell(raw: &str) -> String {
    let clean = sanitize_inline_text(raw);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if ch == '|' {
            out.push_str("\\|");
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn md_code_span(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if matches!(ch, '\r' | '\n' | '\t') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in cleaned.chars() {
        if ch == '`' {
            cur_run = cur_run.saturating_add(1);
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    let delim: String = std::iter::repeat_n('`', max_run.saturating_add(1)).collect();
    let pad = if cleaned.starts_with('`') || cleaned.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{delim}{pad}{cleaned}{pad}{delim}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md_helpers_escape_pipes_ansi_and_backticks() {
        assert_eq!(md_cell("team|\x1b[31mred\x1b[0m\ninject"), "team\\|red inject");
        assert_eq!(md_code_span("plain"), "`plain`");
        assert_eq!(md_code_span("we`rt`eam"), "``we`rt`eam``");
        assert_eq!(md_code_span("`edge`"), "`` `edge` ``");
    }

    #[test]
    fn render_ranking_markdown_highlights_own_team_and_computes_gap() {
        let report = RankingReport {
            title: String::from("Demo CTF"),
            generated_at_utc: String::from("2026-12-04 12:00:00 UTC"),
            total_teams: 2,
            my_rank: Some(2),
            my_score: Some(800),
            my_team: Some(String::from("ExOdia`Team")),
            top_score: 1000,
            gap_to_top: Some(200),
            standings: vec![
                ScoreboardEntry {
                    rank: 1,
                    team_id: Some(String::from("1")),
                    team_name: String::from("Leader"),
                    score: 1000,
                    solves: Some(5),
                    is_me: false,
                },
                ScoreboardEntry {
                    rank: 2,
                    team_id: Some(String::from("2")),
                    team_name: String::from("ExOdia`Team"),
                    score: 800,
                    solves: Some(4),
                    is_me: true,
                },
            ],
            ranking_md_path: None,
            etag: Some(String::from("\"abc\"")),
            not_modified: false,
        };

        let md = RankService::render_ranking_markdown(&report, 10);
        assert!(md.contains("``ExOdia`Team``"));
        assert!(md.contains("| **#2** | **ExOdia`Team (You)** | **800** | **-200 pts** |"));
        assert!(md.contains("| #1 | Leader | 1000 | - |"));
    }

    struct MockRankPlatform {
        return_304: bool,
    }

    impl CtfPlatform for MockRankPlatform {
        fn info(&self) -> ctf_core::models::PlatformInfo {
            ctf_core::models::PlatformInfo {
                platform_key: String::from("mock"),
                display_name: String::from("Mock CTF"),
                base_url: String::from("https://mock.ctf.example"),
                ..ctf_core::models::PlatformInfo::default()
            }
        }

        fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_challenges(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<ctf_core::models::Challenge>>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_flag<'a>(
            &'a self,
            _challenge_id: &'a ctf_core::models::ChallengeId,
            _flag: &'a str,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
            Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
        }

        fn fetch_scoreboard<'a>(
            &'a self,
            if_none_match: Option<&'a str>,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ScoreboardPage>> {
            let return_304 = self.return_304 && if_none_match == Some("\"v1\"");
            Box::pin(async move {
                if return_304 {
                    Ok(ScoreboardPage {
                        title: None,
                        entries: Vec::new(),
                        total_teams: 0,
                        etag: Some(String::from("\"v1\"")),
                        not_modified: true,
                        retry_after_secs: None,
                        http_status: 304,
                    })
                } else {
                    Ok(ScoreboardPage {
                        title: Some(String::from("Spring CTF")),
                        entries: vec![ScoreboardEntry {
                            rank: 1,
                            team_id: Some(String::from("9")),
                            team_name: String::from("UCS_ExOdia"),
                            score: 1200,
                            solves: Some(6),
                            is_me: true,
                        }],
                        total_teams: 1,
                        etag: Some(String::from("\"v1\"")),
                        not_modified: false,
                        retry_after_secs: None,
                        http_status: 200,
                    })
                }
            })
        }
    }

    #[tokio::test]
    async fn rank_service_persists_etag_handles_304_and_writes_ranking_md() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let fresh_plat = MockRankPlatform { return_304: false };
        let first =
            RankService::fetch_and_render(&fresh_plat, Some(&db), Some(ws.path()), 15, true)
                .await?;
        assert!(!first.not_modified);
        assert_eq!(first.my_rank, Some(1));
        assert!(ws.path().join("RANKING.md").exists());

        let cached_plat = MockRankPlatform { return_304: true };
        let second =
            RankService::fetch_and_render(&cached_plat, Some(&db), Some(ws.path()), 15, false)
                .await?;
        assert!(second.not_modified);
        assert_eq!(second.my_rank, Some(1));
        assert_eq!(second.my_team.as_deref(), Some("UCS_ExOdia"));

        let sb_rec = db
            .load_watch_state(WATCH_KEY_SCOREBOARD)?
            .ok_or_else(|| CtfError::internal("missing scoreboard watch_state"))?;
        let entries: Vec<ScoreboardEntry> = serde_json::from_str(&sb_rec.value_json)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries.first().map(|e| e.team_name.as_str()), Some("UCS_ExOdia"));
        Ok(())
    }

    #[tokio::test]
    async fn rank_service_omits_etag_when_snapshot_missing_or_corrupt() -> CtfResult<()> {
        let db = WorkspaceDb::open_in_memory()?;
        db.save_watch_state(WATCH_KEY_RANK_ETAG, "\"v1\"")?;
        db.save_watch_state(WATCH_KEY_RANK_SNAPSHOT, "{corrupt json")?;

        let plat = MockRankPlatform { return_304: true };
        let report = RankService::fetch_and_render(&plat, Some(&db), None, 10, false).await?;
        assert!(!report.not_modified);
        assert_eq!(report.my_rank, Some(1));
        assert_eq!(report.my_team.as_deref(), Some("UCS_ExOdia"));
        Ok(())
    }

    #[test]
    fn render_ranking_markdown_does_not_double_escape_pipe_in_code_span() {
        let report = RankingReport {
            title: String::from("Pipe | CTF"),
            generated_at_utc: String::from("2026-12-04 12:00:00 UTC"),
            total_teams: 1,
            my_rank: Some(1),
            my_score: Some(500),
            my_team: Some(String::from("Alpha|Beta")),
            top_score: 500,
            gap_to_top: Some(0),
            standings: vec![ScoreboardEntry {
                rank: 1,
                team_id: Some(String::from("1")),
                team_name: String::from("Alpha|Beta"),
                score: 500,
                solves: Some(2),
                is_me: true,
            }],
            ranking_md_path: None,
            etag: None,
            not_modified: false,
        };
        let md = RankService::render_ranking_markdown(&report, 10);
        assert!(md.contains("- **Team**: `Alpha|Beta`"));
        assert!(!md.contains("`Alpha\\|Beta`"));
        assert!(md.contains("| **#1** | **Alpha\\|Beta (You)** | **500** | **-** |"));
    }
}

use crate::repo::storage::is_stripped_secret_path;
use ctf_core::error::{CtfError, CtfResult};
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use ctf_storage::db::WorkspaceDb;
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkMatch};
use ignore::WalkBuilder;
use rayon::prelude::*;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

const DEFAULT_MAX_HITS: usize = 200;
const DEFAULT_MAX_HITS_PER_FILE: usize = 20;
const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SNIPPET_CHARS: usize = 240;
const SEARCH_BATCH_SIZE: usize = 64;

const SEARCH_SKIP_DIRS: [&str; 13] = [
    ".git",
    ".ctf",
    ".ctf-bot",
    ".agents",
    "_archives",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "gdown_venv",
    "forensic_venv",
    "__pycache__",
    ".pytest_cache",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    Meta,
    Files,
    #[default]
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub pattern: String,
    pub mode: SearchMode,
    pub regex: bool,
    pub case_insensitive: bool,
    pub max_hits: usize,
    pub max_hits_per_file: usize,
    pub max_file_bytes: u64,
    pub category: Option<String>,
}

impl SearchQuery {
    pub fn new(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            ..Self::default()
        }
    }
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            mode: SearchMode::Both,
            regex: false,
            case_insensitive: true,
            max_hits: DEFAULT_MAX_HITS,
            max_hits_per_file: DEFAULT_MAX_HITS_PER_FILE,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            category: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchHitSource {
    Meta,
    File,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub source: SearchHitSource,
    pub challenge_id: Option<String>,
    pub challenge_name: Option<String>,
    pub category: Option<String>,
    pub rel_path: Option<String>,
    pub line_number: Option<u64>,
    pub snippet: String,
    pub score: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchOutcome {
    pub hits: Vec<SearchHit>,
    pub truncated: bool,
    pub files_scanned: usize,
}

#[derive(Debug, Clone, Default)]
pub struct SearchService;

impl SearchService {
    pub fn new() -> Self {
        Self
    }

    pub fn search(
        &self,
        workspace: &Path,
        query: &SearchQuery,
        db: Option<&WorkspaceDb>,
    ) -> CtfResult<SearchOutcome> {
        let trimmed = query.pattern.trim();
        if trimmed.is_empty() {
            return Err(CtfError::validation(
                "pattern",
                "search pattern must not be empty",
            ));
        }
        if query.max_hits == 0 {
            return Ok(SearchOutcome {
                hits: Vec::new(),
                truncated: false,
                files_scanned: 0,
            });
        }

        let mut hits = Vec::new();
        let mut truncated = false;
        let mut files_scanned = 0usize;

        if matches!(query.mode, SearchMode::Meta | SearchMode::Both) {
            let (meta_hits, meta_trunc) = self.search_meta(workspace, query, db)?;
            hits.extend(meta_hits);
            if meta_trunc {
                truncated = true;
            }
        }

        if matches!(query.mode, SearchMode::Files | SearchMode::Both) && !truncated {
            let remaining = query.max_hits.saturating_sub(hits.len());
            let (file_hits, file_trunc, scanned) =
                self.search_files(workspace, query, remaining)?;
            hits.extend(file_hits);
            truncated = truncated || file_trunc;
            files_scanned = scanned;
        }

        Ok(SearchOutcome {
            hits,
            truncated,
            files_scanned,
        })
    }

    fn search_meta(
        &self,
        workspace: &Path,
        query: &SearchQuery,
        db: Option<&WorkspaceDb>,
    ) -> CtfResult<(Vec<SearchHit>, bool)> {
        let compiled_regex = if query.regex {
            Some(
                RegexBuilder::new(query.pattern.trim())
                    .case_insensitive(query.case_insensitive)
                    .build()
                    .map_err(|err| {
                        CtfError::validation("pattern", format!("invalid search pattern: {err}"))
                    })?,
            )
        } else {
            None
        };

        let owned_db = if db.is_none() {
            let db_path = workspace.join(".ctf").join("workspace.db");
            if db_path.is_file() {
                Some(WorkspaceDb::open_read_only(&db_path)?)
            } else {
                None
            }
        } else {
            None
        };

        let Some(active_db) = db.or(owned_db.as_ref()) else {
            return Ok((Vec::new(), false));
        };

        let cat_filter = query
            .category
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());

        if let Some(re) = compiled_regex {
            let challenges = active_db.list_challenges_with_notes_for_search(cat_filter.as_deref())?;
            let mut hits = Vec::new();
            let mut truncated = false;
            for ch in challenges {
                let fields = [
                    ch.name.as_str(),
                    ch.category.as_str(),
                    ch.description.as_str(),
                    ch.tags.as_str(),
                    ch.notes.as_str(),
                    ch.writeup_text.as_str(),
                ];
                let mut found_snippet = None;
                for field in fields {
                    if let Some(mat) = re.find(field) {
                        found_snippet = Some(regex_match_snippet(field, mat));
                        break;
                    }
                }
                if let Some(snippet) = found_snippet {
                    if hits.len() >= query.max_hits {
                        truncated = true;
                        break;
                    }
                    hits.push(SearchHit {
                        source: SearchHitSource::Meta,
                        challenge_id: Some(ch.id.as_str().to_string()),
                        challenge_name: Some(ch.name),
                        category: Some(ch.canonical_category),
                        rel_path: None,
                        line_number: None,
                        snippet,
                        score: None,
                    });
                }
            }
            return Ok((hits, truncated));
        }

        let trimmed_pattern = query.pattern.trim();
        if trimmed_pattern.is_empty() {
            return Ok((Vec::new(), false));
        }

        let fetch_limit = query.max_hits.saturating_add(1);
        let matches =
            active_db.search_fts_filtered(trimmed_pattern, cat_filter.as_deref(), fetch_limit)?;

        let mut hits = Vec::new();
        let mut truncated = false;
        for m in matches {
            if hits.len() >= query.max_hits {
                truncated = true;
                break;
            }
            hits.push(SearchHit {
                source: SearchHitSource::Meta,
                challenge_id: Some(m.challenge_id.as_str().to_string()),
                challenge_name: Some(m.name),
                category: Some(m.canonical_category),
                rel_path: None,
                line_number: None,
                snippet: truncate_snippet(&m.snippet, MAX_SNIPPET_CHARS),
                score: Some(m.rank),
            });
        }
        Ok((hits, truncated))
    }

    fn search_files(
        &self,
        workspace: &Path,
        query: &SearchQuery,
        remaining_budget: usize,
    ) -> CtfResult<(Vec<SearchHit>, bool, usize)> {
        if !workspace.is_dir() {
            return Err(CtfError::not_found(
                "workspace",
                workspace.display().to_string(),
            ));
        }

        let ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let matcher = RegexMatcherBuilder::new()
            .fixed_strings(!query.regex)
            .case_insensitive(query.case_insensitive)
            .build(query.pattern.trim())
            .map_err(|err| CtfError::validation("pattern", format!("invalid search pattern: {err}")))?;

        let cat_filter = query
            .category
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());

        let cat_for_filter = cat_filter.clone();
        let walker = WalkBuilder::new(&ws)
            .standard_filters(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .hidden(false)
            .follow_links(false)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                if is_extracted_metadata_or_staging(name.as_ref()) {
                    return false;
                }
                if entry.file_type().is_none_or(|ft| ft.is_dir())
                    && SEARCH_SKIP_DIRS.contains(&name.as_ref())
                {
                    return false;
                }
                if entry.depth() == 1
                    && let Some(ref wanted) = cat_for_filter
                {
                    return name.eq_ignore_ascii_case(wanted);
                }
                true
            })
            .build();

        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry in walker.flatten() {
            let Some(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() || ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let Ok(rel) = path.strip_prefix(&ws) else {
                continue;
            };
            let rel_posix = path_to_posix(rel);
            if rel_posix.is_empty() || is_stripped_secret_path(&rel_posix) {
                continue;
            }
            if let Some(ref wanted_cat) = cat_filter {
                let first_seg = rel_posix
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if first_seg != *wanted_cat {
                    continue;
                }
            }
            if let Ok(meta) = entry.metadata()
                && meta.len() > query.max_file_bytes
            {
                continue;
            }
            candidates.push((rel_posix, path.to_path_buf()));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let per_file_cap = query.max_hits_per_file.max(1);
        let mut hits = Vec::new();
        let mut truncated = false;
        let mut files_scanned = 0usize;

        for chunk in candidates.chunks(SEARCH_BATCH_SIZE) {
            let remaining = remaining_budget.saturating_sub(hits.len());
            if remaining == 0 && truncated {
                break;
            }
            let batch_cap = remaining.min(per_file_cap);
            let batch_results: Vec<(Vec<SearchHit>, bool)> = chunk
                .par_iter()
                .map_init(
                    || {
                        SearcherBuilder::new()
                            .binary_detection(BinaryDetection::quit(b'\x00'))
                            .line_number(true)
                            .build()
                    },
                    |local_searcher, (rel_posix, fpath)| {
                        let mut segs = rel_posix.split('/');
                        let category = segs.next().filter(|s| !s.is_empty()).map(str::to_owned);
                        let challenge_name =
                            segs.next().filter(|s| !s.is_empty()).map(str::to_owned);
                        let mut sink = FileHitSink {
                            rel_path: rel_posix.clone(),
                            category,
                            challenge_name,
                            hits: Vec::new(),
                            cap: batch_cap,
                            has_more_in_file: false,
                        };
                        let _ = local_searcher.search_path(&matcher, fpath, &mut sink);
                        (sink.hits, sink.has_more_in_file)
                    },
                )
                .collect();

            for (file_hits, has_more) in batch_results {
                files_scanned = files_scanned.saturating_add(1);
                let rem = remaining_budget.saturating_sub(hits.len());
                if has_more || file_hits.len() > rem {
                    truncated = true;
                }
                hits.extend(file_hits.into_iter().take(rem));
                if hits.len() >= remaining_budget && truncated {
                    break;
                }
            }
        }

        Ok((hits, truncated, files_scanned))
    }
}

struct FileHitSink {
    rel_path: String,
    category: Option<String>,
    challenge_name: Option<String>,
    hits: Vec<SearchHit>,
    cap: usize,
    has_more_in_file: bool,
}

impl Sink for FileHitSink {
    type Error = io::Error;

    fn matched(&mut self, _searcher: &Searcher, mat: &SinkMatch<'_>) -> Result<bool, Self::Error> {
        if self.hits.len() >= self.cap {
            self.has_more_in_file = true;
            return Ok(false);
        }
        let line_raw = String::from_utf8_lossy(mat.bytes());
        let line_clean = line_raw.trim_end_matches(['\r', '\n']);
        self.hits.push(SearchHit {
            source: SearchHitSource::File,
            challenge_id: None,
            challenge_name: self.challenge_name.clone(),
            category: self.category.clone(),
            rel_path: Some(self.rel_path.clone()),
            line_number: mat.line_number(),
            snippet: truncate_snippet(line_clean, MAX_SNIPPET_CHARS),
            score: None,
        });
        Ok(true)
    }
}

fn regex_match_snippet(field: &str, mat: regex::Match<'_>) -> String {
    let line_start = field
        .get(..mat.start())
        .and_then(|prefix| prefix.rfind('\n'))
        .map(|idx| idx.saturating_add(1))
        .unwrap_or(0);
    let line_end = field
        .get(mat.end()..)
        .and_then(|suffix| suffix.find('\n'))
        .map(|off| mat.end().saturating_add(off))
        .unwrap_or(field.len());
    let line = field.get(line_start..line_end).unwrap_or(mat.as_str());
    truncate_snippet(line, MAX_SNIPPET_CHARS)
}

fn truncate_snippet(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::models::{Challenge, ChallengeId, FlagState, SolveState};

    #[test]
    fn streaming_ripgrep_search_excludes_secrets_and_binaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = tmp.path();
        let chall = ws.join("crypto/rsa_baby/challenge");
        let solver = ws.join("crypto/rsa_baby/solver");
        let ctf_dir = ws.join(".ctf");
        fs::create_dir_all(&chall)?;
        fs::create_dir_all(&solver)?;
        fs::create_dir_all(&ctf_dir)?;

        fs::write(
            solver.join("solve.py"),
            "from Crypto.Util.number import inverse\nprint('wiener_attack_target')\n",
        )?;
        fs::write(
            chall.join("binary.elf"),
            b"\x7fELF\x00\x00\x00wiener_attack_target\x00\x00",
        )?;
        fs::write(ws.join("crypto/rsa_baby/flag.txt"), "wiener_attack_target\n")?;
        fs::write(ws.join(".env"), "SECRET=wiener_attack_target\n")?;
        fs::write(ctf_dir.join("secrets.vault"), "wiener_attack_target\n")?;
        fs::write(ctf_dir.join("workspace.db"), "wiener_attack_target\n")?;
        fs::write(ctf_dir.join("workspace.db-wal"), "wiener_attack_target\n")?;

        let service = SearchService::new();
        let query = SearchQuery {
            pattern: String::from("wiener_attack_target"),
            mode: SearchMode::Files,
            ..SearchQuery::default()
        };
        let out = service.search(ws, &query, None)?;
        assert_eq!(out.hits.len(), 1);
        let hit = out.hits.first().ok_or("missing expected hit")?;
        assert_eq!(hit.source, SearchHitSource::File);
        assert_eq!(
            hit.rel_path.as_deref(),
            Some("crypto/rsa_baby/solver/solve.py")
        );
        assert_eq!(hit.line_number, Some(2));
        Ok(())
    }

    #[test]
    fn meta_and_both_modes_query_sqlite_fts5_and_files() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = tmp.path();
        fs::create_dir_all(ws.join("pwn/heap_note/writeup"))?;
        fs::write(
            ws.join("pwn/heap_note/writeup/README.md"),
            "We abuse tcache poisoning to get arbitrary write.\n",
        )?;

        let db = WorkspaceDb::open(ws)?;
        let ch = Challenge {
            id: ChallengeId::from("77"),
            name: String::from("Heap Note"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            points: 500,
            solves_count: Some(3),
            description: String::from("Classic glibc tcache poisoning heap challenge."),
            connection_info: None,
            author: None,
            tags: vec![String::from("heap"), String::from("tcache")],
            hints: Vec::new(),
            files: Vec::new(),
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::None,
            container: None,
            local_dir: Some(String::from("pwn/heap_note")),
            raw_json: None,
        };
        db.upsert_challenge(&ch)?;

        let service = SearchService::new();
        let meta_out = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("tcache"),
                mode: SearchMode::Meta,
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(meta_out.hits.len(), 1);
        let meta_hit = meta_out.hits.first().ok_or("missing meta hit")?;
        assert_eq!(meta_hit.source, SearchHitSource::Meta);
        assert_eq!(meta_hit.challenge_id.as_deref(), Some("77"));

        let both_out = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("tcache"),
                mode: SearchMode::Both,
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(both_out.hits.len(), 2);
        assert!(!both_out.truncated);
        assert!(both_out.hits.iter().any(|h| h.source == SearchHitSource::Meta));
        assert!(both_out.hits.iter().any(|h| h.source == SearchHitSource::File));
        Ok(())
    }

    #[test]
    fn regex_meta_search_literal_fts_and_skip_ctf_bot_dirs()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = tmp.path();
        fs::create_dir_all(ws.join(".ctf-bot"))?;
        fs::create_dir_all(ws.join(".ctf"))?;
        fs::write(ws.join(".ctf-bot/transcript.log"), "regex_target_999\n")?;
        fs::write(ws.join(".ctf/meta_note.txt"), "regex_target_999\n")?;

        let db = WorkspaceDb::open(ws)?;
        let ch = Challenge {
            id: ChallengeId::from("10"),
            name: String::from("foo-bar Challenge"),
            category: String::from("Crypto"),
            canonical_category: String::from("crypto"),
            points: 300,
            solves_count: Some(1),
            description: String::from("Exploit rsa_1337 with lattice reduction"),
            connection_info: None,
            author: None,
            tags: vec![String::from("rsa")],
            hints: Vec::new(),
            files: Vec::new(),
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::None,
            container: None,
            local_dir: None,
            raw_json: None,
        };
        db.upsert_challenge(&ch)?;
        db.set_note(&ChallengeId::from("10"), "regex_target_999 in note")?;

        let service = SearchService::new();
        let regex_out = service.search(
            ws,
            &SearchQuery {
                pattern: String::from(r"rsa_[0-9]{4}\s+with\s+lat+ice"),
                mode: SearchMode::Meta,
                regex: true,
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(regex_out.hits.len(), 1);
        assert!(!regex_out.truncated);

        let note_regex = service.search(
            ws,
            &SearchQuery {
                pattern: String::from(r"regex_target_\d{3}"),
                mode: SearchMode::Both,
                regex: true,
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(note_regex.hits.len(), 1);
        assert_eq!(
            note_regex.hits.first().map(|h| h.source),
            Some(SearchHitSource::Meta)
        );

        let hyphen_out = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("foo-bar"),
                mode: SearchMode::Meta,
                regex: false,
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(hyphen_out.hits.len(), 1);
        Ok(())
    }

    #[test]
    fn truncation_accuracy_across_exact_cap_per_file_both_and_category_filter()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = tmp.path();
        fs::create_dir_all(ws.join("pwn/a/writeup"))?;
        fs::write(ws.join("pwn/a/writeup/a.md"), "needle 1\nneedle 2\n")?;
        fs::write(ws.join("pwn/a/writeup/b.md"), "no match here\n")?;

        let service = SearchService::new();
        let exact_file = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("needle"),
                mode: SearchMode::Files,
                max_hits: 2,
                max_hits_per_file: 2,
                ..SearchQuery::default()
            },
            None,
        )?;
        assert_eq!(exact_file.hits.len(), 2);
        assert!(!exact_file.truncated);

        fs::write(ws.join("pwn/a/writeup/a.md"), "needle 1\nneedle 2\nneedle 3\n")?;
        let per_file_trunc = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("needle"),
                mode: SearchMode::Files,
                max_hits: 100,
                max_hits_per_file: 2,
                ..SearchQuery::default()
            },
            None,
        )?;
        assert_eq!(per_file_trunc.hits.len(), 2);
        assert!(per_file_trunc.truncated);

        let db = WorkspaceDb::open(ws)?;
        for i in 0..70 {
            let is_crypto = i >= 65;
            let ch = Challenge {
                id: ChallengeId::from(format!("id_{i}")),
                name: format!("Chall {i}"),
                category: if is_crypto {
                    String::from("Crypto")
                } else {
                    String::from("Misc")
                },
                canonical_category: if is_crypto {
                    String::from("crypto")
                } else {
                    String::from("misc")
                },
                points: 100,
                solves_count: Some(0),
                description: String::from("shared_cat_needle description"),
                connection_info: None,
                author: None,
                tags: Vec::new(),
                hints: Vec::new(),
                files: Vec::new(),
                solve_state: SolveState::Unsolved,
                flag_state: FlagState::None,
                container: None,
                local_dir: None,
                raw_json: None,
            };
            db.upsert_challenge(&ch)?;
        }

        let cat_exact = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("shared_cat_needle"),
                mode: SearchMode::Meta,
                max_hits: 5,
                category: Some(String::from("crypto")),
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(cat_exact.hits.len(), 5);
        assert!(!cat_exact.truncated);

        let cat_trunc = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("shared_cat_needle"),
                mode: SearchMode::Meta,
                max_hits: 4,
                category: Some(String::from("crypto")),
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(cat_trunc.hits.len(), 4);
        assert!(cat_trunc.truncated);

        fs::write(ws.join("pwn/a/writeup/c.md"), "shared_cat_needle in file\n")?;
        let both_exact_trunc = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("shared_cat_needle"),
                mode: SearchMode::Both,
                max_hits: 5,
                category: Some(String::from("crypto")),
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(both_exact_trunc.hits.len(), 5);
        assert!(!both_exact_trunc.truncated);

        fs::create_dir_all(ws.join("crypto/c1/writeup"))?;
        fs::write(ws.join("crypto/c1/writeup/w.md"), "shared_cat_needle in crypto file\n")?;
        let both_file_overflow = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("shared_cat_needle"),
                mode: SearchMode::Both,
                max_hits: 5,
                category: Some(String::from("crypto")),
                ..SearchQuery::default()
            },
            Some(&db),
        )?;
        assert_eq!(both_file_overflow.hits.len(), 5);
        assert!(both_file_overflow.truncated);
        Ok(())
    }

    #[test]
    fn parallel_batch_search_preserves_order_skips_expanded_dirs_and_prunes_category()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = tmp.path();
        fs::create_dir_all(ws.join("_archives"))?;
        fs::create_dir_all(ws.join("target/debug"))?;
        fs::create_dir_all(ws.join(".agents"))?;
        fs::write(ws.join("_archives/old.txt"), "parallel_marker\n")?;
        fs::write(ws.join("target/debug/out.txt"), "parallel_marker\n")?;
        fs::write(ws.join(".agents/notes.txt"), "parallel_marker\n")?;
        fs::create_dir_all(ws.join("misc/other/challenge"))?;
        fs::write(ws.join("misc/other/challenge/a.txt"), "parallel_marker\n")?;
        for idx in 0..80usize {
            let dir = ws.join(format!("crypto/c{idx:03}/solver"));
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("solve.py"), format!("parallel_marker_{idx:03}\n"))?;
        }

        let service = SearchService::new();
        let out = service.search(
            ws,
            &SearchQuery {
                pattern: String::from("parallel_marker"),
                mode: SearchMode::Files,
                max_hits: 100,
                category: Some(String::from("crypto")),
                ..SearchQuery::default()
            },
            None,
        )?;
        assert_eq!(out.hits.len(), 80);
        assert!(!out.truncated);
        let paths: Vec<&str> = out
            .hits
            .iter()
            .filter_map(|h| h.rel_path.as_deref())
            .collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted);
        assert_eq!(out.hits.first().and_then(|h| h.category.as_deref()), Some("crypto"));
        assert_eq!(out.hits.first().and_then(|h| h.challenge_name.as_deref()), Some("c000"));
        Ok(())
    }
}

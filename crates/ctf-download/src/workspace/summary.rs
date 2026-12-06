use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ctf_core::error::CtfResult;
use ctf_core::models::{Challenge, PlatformInfo};
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PUBLIC, MODE_PUBLIC, SyncPolicy, ensure_dir_mode};
use minijinja::context;
use minijinja::value::Serde;
use serde::Serialize;

use super::builder::{WorkspaceBuilder, format_solve_state, path_to_posix_rel};
use crate::extract_archive::{
    extracted_dirs_set, is_extracted_metadata_or_staging, is_path_in_extracted_dirs,
};

const MAX_SUMMARY_SCAN_DEPTH: usize = 8;
const MAX_SUMMARY_SCAN_ENTRIES: usize = 4_096;
const SUMMARY_SKIP_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
];

static SHARED_BUILDER: LazyLock<WorkspaceBuilder> = LazyLock::new(WorkspaceBuilder::new);

#[derive(Debug, Clone)]
pub struct SummaryChallengeEntry {
    pub challenge: Challenge,
    pub challenge_dir: PathBuf,
    pub artifact_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct SummaryCategoryGroup {
    name: String,
    count: usize,
    points: u64,
    items: Vec<SummaryRowView>,
}

#[derive(Debug, Clone, Serialize)]
struct SummaryRowView {
    name: String,
    category_badge: String,
    points: u32,
    solves: String,
    artifacts: String,
    status: String,
    dir_rel: String,
    writeup_rel: String,
}

impl WorkspaceBuilder {
    pub fn build_summary_entries(
        workspace_dir: &Path,
        challenges: &[Challenge],
    ) -> Vec<SummaryChallengeEntry> {
        challenges
            .iter()
            .map(|ch| {
                let challenge_dir = resolve_stored_challenge_dir(workspace_dir, ch);
                let artifact_count =
                    count_challenge_artifacts_on_disk(&challenge_dir.join("challenge"));
                SummaryChallengeEntry {
                    challenge: ch.clone(),
                    challenge_dir,
                    artifact_count,
                }
            })
            .collect()
    }

    pub fn refresh_summary_from_db(
        workspace_dir: &Path,
        platform_name: Option<&str>,
        platform_url: Option<&str>,
        challenges: &[Challenge],
    ) -> CtfResult<PathBuf> {
        let clean_name = platform_name.map(str::trim).filter(|s| !s.is_empty());
        let clean_url = platform_url.map(str::trim).filter(|s| !s.is_empty());
        let fallback_title = workspace_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("CTF Workspace");
        let title = clean_name.unwrap_or(fallback_title);

        let platform_info = if clean_name.is_some() || clean_url.is_some() {
            Some(PlatformInfo {
                display_name: clean_name.unwrap_or_default().to_owned(),
                base_url: clean_url.unwrap_or_default().to_owned(),
                ..PlatformInfo::default()
            })
        } else {
            None
        };

        let entries = Self::build_summary_entries(workspace_dir, challenges);
        SHARED_BUILDER.write_summary(workspace_dir, title, platform_info.as_ref(), &entries)
    }

    pub fn write_summary(
        &self,
        base_output_dir: &Path,
        title: &str,
        platform: Option<&PlatformInfo>,
        entries: &[SummaryChallengeEntry],
    ) -> CtfResult<PathBuf> {
        ensure_dir_mode(base_output_dir, MODE_DIR_PUBLIC)?;

        let mut grouped: BTreeMap<String, Vec<&SummaryChallengeEntry>> = BTreeMap::new();
        let mut total_points: u64 = 0;
        let mut total_artifacts: usize = 0;

        for entry in entries {
            let cat = if !entry.challenge.canonical_category.trim().is_empty() {
                entry.challenge.canonical_category.trim().to_owned()
            } else if !entry.challenge.category.trim().is_empty() {
                entry.challenge.category.trim().to_owned()
            } else {
                String::from("general")
            };
            total_points = total_points.saturating_add(u64::from(entry.challenge.points));
            total_artifacts = total_artifacts.saturating_add(entry.artifact_count);
            grouped.entry(cat).or_default().push(entry);
        }

        let mut categories = Vec::with_capacity(grouped.len());
        for (cat_name, mut items) in grouped {
            items.sort_by(|a, b| {
                a.challenge
                    .name
                    .cmp(&b.challenge.name)
                    .then_with(|| a.challenge.id.cmp(&b.challenge.id))
            });
            let cat_points: u64 = items.iter().fold(0u64, |acc, item| {
                acc.saturating_add(u64::from(item.challenge.points))
            });
            let rows: Vec<SummaryRowView> = items
                .into_iter()
                .map(|item| {
                    let rel = item
                        .challenge_dir
                        .strip_prefix(base_output_dir)
                        .unwrap_or(&item.challenge_dir)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let writeup_rel = format!("{rel}/writeup/README.md");
                    let solves = item
                        .challenge
                        .solves_count
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| String::from("-"));
                    let artifacts = if item.artifact_count > 0 {
                        format!("{}", item.artifact_count)
                    } else {
                        String::from("-")
                    };
                    let raw_cat = item.challenge.category.trim();
                    let category_badge =
                        if !raw_cat.is_empty() && !raw_cat.eq_ignore_ascii_case(&cat_name) {
                            raw_cat.to_owned()
                        } else {
                            String::new()
                        };
                    SummaryRowView {
                        name: item.challenge.name.clone(),
                        category_badge,
                        points: item.challenge.points,
                        solves,
                        artifacts,
                        status: format_solve_state(item.challenge.solve_state).to_owned(),
                        dir_rel: rel,
                        writeup_rel,
                    }
                })
                .collect();
            categories.push(SummaryCategoryGroup {
                name: cat_name,
                count: rows.len(),
                points: cat_points,
                items: rows,
            });
        }

        let base_url = platform.map(|p| p.base_url.as_str()).unwrap_or("");
        let platform_name = platform.map(|p| p.display_name.as_str()).unwrap_or("");
        let item_count = entries.len().saturating_add(categories.len());

        let rendered = self.render_template_with_fuel(
            "summary_md",
            context!(
                title => title,
                base_url => base_url,
                platform_name => platform_name,
                total_challenges => entries.len(),
                total_points => total_points,
                total_artifacts => total_artifacts,
                categories => Serde(&categories),
            ),
            item_count,
        )?;

        let summary_path = base_output_dir.join("SUMMARY.md");
        AtomicFile::write_atomic_contained_with_policy(
            base_output_dir,
            Path::new("SUMMARY.md"),
            rendered.as_bytes(),
            MODE_PUBLIC,
            SyncPolicy::AtomicNoSync,
        )?;

        Ok(summary_path)
    }
}

fn resolve_stored_challenge_dir(workspace_dir: &Path, challenge: &Challenge) -> PathBuf {
    if let Some(local_dir) = challenge
        .local_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let rel = Path::new(local_dir);
        if path_to_posix_rel(rel).is_some() {
            return workspace_dir.join(rel);
        }
    }
    WorkspaceBuilder::resolve_challenge_dir(workspace_dir, challenge)
}

pub(super) fn count_challenge_artifacts_on_disk(challenge_sub: &Path) -> usize {
    if !challenge_sub.is_dir() {
        return 0;
    }
    let extracted_dirs = extracted_dirs_set(challenge_sub);
    let mut count = 0usize;
    let mut visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(challenge_sub.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SUMMARY_SCAN_DEPTH || visited >= MAX_SUMMARY_SCAN_ENTRIES {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited = visited.saturating_add(1);
            if visited > MAX_SUMMARY_SCAN_ENTRIES {
                return count;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_extracted_metadata_or_staging(name) || name.starts_with(".ctf_tmp_") {
                continue;
            }
            if meta.is_dir() {
                if SUMMARY_SKIP_DIRS.contains(&name) {
                    continue;
                }
                if let Ok(stripped) = path.strip_prefix(challenge_sub)
                    && let Some(rel) = path_to_posix_rel(stripped)
                    && is_path_in_extracted_dirs(&rel, &extracted_dirs)
                {
                    continue;
                }
                stack.push((path, depth.saturating_add(1)));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if depth == 0 && (name == "README.md" || name == "triage.json") {
                continue;
            }
            if name.starts_with('.') && name.ends_with(".part") {
                continue;
            }
            count = count.saturating_add(1);
        }
    }
    count
}

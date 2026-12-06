use crate::live::submit::{
    DEFAULT_RATE_LIMIT_COOLDOWN_SECS, OriginCooldownGate, sleep_cancelable,
};
use chrono::Utc;
use ctf_core::category::CategoryRegistry;
use ctf_core::config::default_config_dir;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    BinaryFormat, Challenge, ChallengeId, EventWindow, PlatformInfo, TriageReport,
};
use ctf_core::sanitize::{
    DEFAULT_MAX_FILENAME_BYTES, extract_flag_format, sanitize_dir_name, sanitize_filename,
    validate_contained_rel_path,
};
use ctf_core::secret::SecretString;
use ctf_download::extract::{ConnectionExtractor, LinkExtractor};
use ctf_download::extract_archive::{
    ExtractConfig, auto_extract_dir, extracted_dirs_set, is_extracted_metadata_or_staging,
    is_path_in_extracted_dirs,
};
use ctf_download::providers::{DownloadUrlOptions, DownloaderRegistry};
use ctf_download::range::{
    CachedArtifactMeta, DownloadScheduler, DownloadedArtifact, RangeDownloadConfig,
    RangeDownloadEngine, VerifyMode, canonical_url_key, compute_file_blake3,
};
use ctf_download::triage::AutoTriageEngine;
use ctf_download::workspace::WorkspaceBuilder;
use ctf_net::client::CtfHttpClient;
use ctf_platform::detector::{DetectionOptions, DetectionOutcome, PlatformDetector, WafReport};
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::{SolverArtifactRecord, WalCheckpointMode, WorkspaceDb};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

pub const DEFAULT_PULL_CONCURRENCY: usize = 6;
const MAX_LOCAL_SCAN_DEPTH: usize = 8;
const COMPOUND_EXTENSIONS: &[&str] = &[
    ".tar.gz",
    ".tar.xz",
    ".tar.bz2",
    ".tar.zst",
    ".tar.lz4",
    ".tar.lzma",
    ".tar.br",
    ".tar.zstd",
];

#[derive(Debug, Clone)]
pub struct PullOptions {
    pub url: String,
    pub workspace_dir: PathBuf,
    pub platform_hint: Option<String>,
    pub token: Option<SecretString>,
    pub concurrency: usize,
    pub skip_downloads: bool,
    pub skip_triage: bool,
    pub auto_extract: bool,
    pub verify_mode: VerifyMode,
    pub category_filter: Option<Vec<String>>,
    pub name_filter: Option<String>,
    pub flag_format_override: Option<String>,
    pub title_override: Option<String>,
}

impl PullOptions {
    pub fn new(url: impl Into<String>, workspace_dir: PathBuf) -> Self {
        Self {
            url: url.into(),
            workspace_dir,
            platform_hint: None,
            token: None,
            concurrency: DEFAULT_PULL_CONCURRENCY,
            skip_downloads: false,
            skip_triage: false,
            auto_extract: true,
            verify_mode: VerifyMode::Fast,
            category_filter: None,
            name_filter: None,
            flag_format_override: None,
            title_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentFailure {
    pub challenge_id: ChallengeId,
    pub challenge_name: String,
    pub url: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullSummary {
    pub platform: PlatformInfo,
    pub workspace_dir: PathBuf,
    pub total_challenges: usize,
    pub upserted_challenges: usize,
    pub downloaded_files: usize,
    pub failed_attachments: Vec<AttachmentFailure>,
    pub triaged_challenges: usize,
    pub summary_path: PathBuf,
    pub flag_format: Option<String>,
    pub elapsed_ms: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum PullOutcome {
    Completed(PullSummary),
    BlockedByWaf(WafReport),
}

#[derive(Debug, Clone)]
struct KgArtifactLink {
    blake3_hex: String,
    file_name: String,
    rel_path: String,
    size_bytes: u64,
    kind: String,
    metadata_json: String,
}

struct ChallengeProcessOutput {
    challenge: Challenge,
    downloaded_count: usize,
    failed_attachments: Vec<AttachmentFailure>,
    triaged: bool,
    triage_dirty: bool,
    triage_report: Option<TriageReport>,
    attachment_updates: Vec<(String, String, String)>,
    kg_artifacts: Vec<KgArtifactLink>,
    warnings: Vec<String>,
}

struct PullWorkerContext {
    client: CtfHttpClient,
    base_url: Url,
    workspace_dir: PathBuf,
    skip_downloads: bool,
    skip_triage: bool,
    auto_extract: bool,
    engine: Arc<RangeDownloadEngine>,
    registry: Arc<DownloaderRegistry>,
    builder: Arc<WorkspaceBuilder>,
    triage_engine: Arc<AutoTriageEngine>,
    cancel: CancellationToken,
}

#[derive(Debug, Deserialize)]
struct PriorMetadataFile {
    #[serde(default)]
    artifacts: Vec<DownloadedArtifact>,
}

pub struct PullService;

impl PullService {
    pub async fn pull(
        client: &CtfHttpClient,
        options: &PullOptions,
        cancel: CancellationToken,
    ) -> CtfResult<PullOutcome> {
        let started = Instant::now();
        let base_url = Url::parse(&options.url)?;

        let global_specs_dir = default_config_dir().join("platforms");
        let workspace_specs_dir = options.workspace_dir.join(".ctf").join("platforms");
        let detector = PlatformDetector::with_overrides(
            Arc::new(client.clone()),
            Some(&global_specs_dir),
            Some(&workspace_specs_dir),
        )?;
        let det_opts = DetectionOptions {
            force_platform: options.platform_hint.clone(),
            token: options.token.clone(),
            global_specs_dir: Some(global_specs_dir),
            workspace_specs_dir: Some(workspace_specs_dir),
            ..DetectionOptions::default()
        };
        let (platform, info) = match detector.detect(base_url.as_str(), &det_opts).await? {
            DetectionOutcome::Detected { platform, info, .. } => (platform, info),
            DetectionOutcome::Blocked(waf_report) => {
                return Ok(PullOutcome::BlockedByWaf(waf_report));
            }
            DetectionOutcome::AuthRequiredHint {
                status,
                hinted_platform,
                signals,
                ..
            } => {
                let hint = hinted_platform
                    .or_else(|| signals.first().cloned())
                    .unwrap_or_else(|| format!("HTTP {status}"));
                return Err(CtfError::auth_with_hint(
                    format!("authentication required to inspect platform: {hint}"),
                    "Supply session cookies (-c) or API token (-t) and retry.",
                ));
            }
            DetectionOutcome::Unknown { signals, .. } => {
                let reason = if signals.is_empty() {
                    String::from("no platform fingerprint matched")
                } else {
                    signals.join("; ")
                };
                return Err(CtfError::platform(
                    "unknown",
                    format!("could not detect CTF platform: {reason}"),
                ));
            }
        };

        let mut warnings = Vec::new();
        match platform.authenticate().await {
            Ok(true) => {}
            Ok(false) => {
                warnings.push(String::from(
                    "authentication returned false; continuing with current session",
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "authentication warning ({err}); continuing with current session"
                ));
            }
        }

        fs::create_dir_all(&options.workspace_dir).map_err(|err| {
            CtfError::io(
                format!("creating workspace dir {}", options.workspace_dir.display()),
                err,
            )
        })?;

        let db = WorkspaceDb::open(&options.workspace_dir)?;
        let cooldown_gate = OriginCooldownGate::new(&options.workspace_dir, &info.base_url);
        let active_cd = cooldown_gate.remaining_wait();
        if !active_cd.is_zero() {
            sleep_cancelable(active_cd, Some(&cancel)).await?;
        }

        let explicit_flag_format = options
            .flag_format_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let cached_flag_format = if explicit_flag_format.is_some() {
            explicit_flag_format.clone()
        } else {
            db.get_meta("flag_format")?
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };

        let (event_window_opt, mut resolved_flag_format, mut challenges) =
            match fetch_pull_metadata_concurrently(
                platform.as_ref(),
                cached_flag_format,
                &cancel,
            )
            .await
            {
                Ok(out) => out,
                Err(err @ CtfError::RateLimited {
                    retry_after_secs, ..
                }) => {
                    let _ = cooldown_gate
                        .record_rate_limit_async(
                            retry_after_secs,
                            DEFAULT_RATE_LIMIT_COOLDOWN_SECS,
                        )
                        .await;
                    return Err(err);
                }
                Err(err) => return Err(err),
            };

        if resolved_flag_format.is_none()
            && let Some(fmt) = infer_flag_format_from_challenges(&challenges)
        {
            resolved_flag_format = Some(fmt);
        }

        let categories = CategoryRegistry::with_builtins();
        for ch in &mut challenges {
            if ch.canonical_category.trim().is_empty() {
                ch.canonical_category = categories.normalize_key(&ch.category).to_owned();
            }
        }

        let existing_db_challenges = db.list_challenges()?;
        let mut existing_triages = if options.skip_triage {
            HashMap::new()
        } else {
            db.list_all_triages().unwrap_or_default()
        };
        allocate_challenge_dirs(&options.workspace_dir, &existing_db_challenges, &mut challenges);

        let filtered = filter_challenges(
            challenges,
            options.category_filter.as_deref(),
            options.name_filter.as_deref(),
        );

        let (upserted_challenges, meta_warnings) = db.transaction(|tx_db| {
            let mut tx_warnings = Vec::new();
            tx_db.set_meta("platform_url", &info.base_url)?;
            tx_db.set_meta("platform_key", &info.platform_key)?;
            tx_db.set_meta("platform_name", &info.display_name)?;
            if let Some(window) = event_window_opt {
                if let Some(start) = window.start_utc
                    && let Err(err) = tx_db.set_meta("event_start_utc", &start.to_string())
                {
                    tx_warnings.push(format!("failed to persist event_start_utc: {err}"));
                }
                if let Some(end) = window.end_utc
                    && let Err(err) = tx_db.set_meta("event_end_utc", &end.to_string())
                {
                    tx_warnings.push(format!("failed to persist event_end_utc: {err}"));
                }
            }
            if let Some(ref fmt) = resolved_flag_format
                && let Err(err) = tx_db.set_meta("flag_format", fmt)
            {
                tx_warnings.push(format!("failed to persist flag_format: {err}"));
            }
            let count = tx_db.upsert_challenges_batch(&filtered)?;
            Ok((count, tx_warnings))
        })?;
        warnings.extend(meta_warnings);

        let concurrency = options.concurrency.clamp(1, 16);
        let sem = Arc::new(Semaphore::new(concurrency));
        let dl_config = RangeDownloadConfig {
            verify_mode: options.verify_mode,
            ..RangeDownloadConfig::default()
        };
        let engine = Arc::new(RangeDownloadEngine::new(
            Arc::new(DownloadScheduler::new(concurrency, 4)),
            dl_config,
        ));
        let registry = Arc::new(DownloaderRegistry::new());
        let builder = Arc::new(WorkspaceBuilder::new());
        let triage_engine = Arc::new(AutoTriageEngine::new());

        let mut join_set: JoinSet<CtfResult<ChallengeProcessOutput>> = JoinSet::new();

        for ch in filtered {
            if cancel.is_cancelled() {
                break;
            }
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| CtfError::cancelled("pull concurrency semaphore closed"))?;
            let cached_triage = existing_triages.remove(ch.id.as_str());
            let ctx = PullWorkerContext {
                client: client.clone(),
                base_url: base_url.clone(),
                workspace_dir: options.workspace_dir.clone(),
                skip_downloads: options.skip_downloads,
                skip_triage: options.skip_triage,
                auto_extract: options.auto_extract,
                engine: Arc::clone(&engine),
                registry: Arc::clone(&registry),
                builder: Arc::clone(&builder),
                triage_engine: Arc::clone(&triage_engine),
                cancel: cancel.clone(),
            };

            join_set.spawn(async move {
                let _permit = permit;
                process_single_challenge(ch, cached_triage, &ctx).await
            });
        }

        let mut processed_challenges = 0usize;
        let mut downloaded_files = 0usize;
        let mut failed_attachments = Vec::new();
        let mut triaged_challenges = 0usize;
        let mut completed_outputs: Vec<ChallengeProcessOutput> = Vec::new();

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(mut out)) => {
                    processed_challenges = processed_challenges.saturating_add(1);
                    downloaded_files = downloaded_files.saturating_add(out.downloaded_count);
                    failed_attachments.append(&mut out.failed_attachments);
                    warnings.append(&mut out.warnings);
                    if out.triaged {
                        triaged_challenges = triaged_challenges.saturating_add(1);
                    }
                    completed_outputs.push(out);
                }
                Ok(Err(err)) => {
                    warnings.push(format!("challenge processing warning: {err}"));
                }
                Err(join_err) => {
                    warnings.push(format!("challenge worker task error: {join_err}"));
                }
            }
        }

        let explicit_title = options
            .title_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let persist_warnings =
            persist_pull_outputs_in_tx(&db, &completed_outputs, explicit_title)?;
        warnings.extend(persist_warnings);

        let all_db_challenges = db.list_challenges()?;

        let summary_path = if let Some(title) = explicit_title {
            let entries =
                WorkspaceBuilder::build_summary_entries(&options.workspace_dir, &all_db_challenges);
            builder.write_summary(&options.workspace_dir, title, Some(&info), &entries)?
        } else {
            WorkspaceBuilder::refresh_summary_from_db(
                &options.workspace_dir,
                Some(&info.display_name),
                Some(&info.base_url),
                &all_db_challenges,
            )?
        };

        let _ = db.checkpoint_wal_mode(WalCheckpointMode::Passive);

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(PullOutcome::Completed(PullSummary {
            platform: info,
            workspace_dir: options.workspace_dir.clone(),
            total_challenges: processed_challenges,
            upserted_challenges,
            downloaded_files,
            failed_attachments,
            triaged_challenges,
            summary_path,
            flag_format: resolved_flag_format,
            elapsed_ms,
            warnings,
        }))
    }
}

async fn fetch_pull_metadata_concurrently(
    platform: &dyn CtfPlatform,
    cached_flag_format: Option<String>,
    cancel: &CancellationToken,
) -> CtfResult<(Option<EventWindow>, Option<String>, Vec<Challenge>)> {
    let need_rules = cached_flag_format.is_none();
    let times_fut = async { platform.fetch_event_times().await.ok().flatten() };
    let rules_fut = async {
        if need_rules {
            platform.fetch_rules().await.ok().flatten()
        } else {
            None
        }
    };
    let challenges_fut = platform.fetch_challenges();

    let (event_window_opt, rules_opt, challenges_res) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(CtfError::cancelled("pull cancelled while fetching metadata"));
        }
        res = async { tokio::join!(times_fut, rules_fut, challenges_fut) } => res,
    };

    let challenges = challenges_res?;
    let resolved_flag_format = cached_flag_format.or_else(|| {
        rules_opt
            .as_deref()
            .and_then(extract_flag_format)
    });
    Ok((event_window_opt, resolved_flag_format, challenges))
}

fn persist_pull_outputs_in_tx(
    db: &WorkspaceDb,
    outputs: &[ChallengeProcessOutput],
    explicit_title: Option<&str>,
) -> CtfResult<Vec<String>> {
    if outputs.is_empty() && explicit_title.is_none() {
        return Ok(Vec::new());
    }
    db.transaction(|tx_db| {
        let mut tx_warnings = Vec::new();
        if let Some(title) = explicit_title
            && let Err(err) = tx_db.set_meta("summary_title", title)
        {
            tx_warnings.push(format!("failed to persist summary_title: {err}"));
        }
        for out in outputs {
            if out.triage_dirty
                && let Some(ref triage_rep) = out.triage_report
                && let Err(err) = tx_db.record_triage(&out.challenge.id, triage_rep)
            {
                tx_warnings.push(format!(
                    "failed to persist triage for '{}': {err}",
                    out.challenge.name
                ));
            }
            for (att_name, local_rel, blake3_hex) in &out.attachment_updates {
                if let Err(err) = tx_db.set_attachment_local_info(
                    &out.challenge.id,
                    att_name,
                    local_rel,
                    blake3_hex,
                ) {
                    tx_warnings.push(format!(
                        "failed to persist attachment '{}' for '{}': {err}",
                        att_name, out.challenge.name
                    ));
                }
            }
            tx_warnings.extend(record_kg_artifacts(
                tx_db,
                &out.challenge.id,
                &out.kg_artifacts,
            ));
        }
        Ok(tx_warnings)
    })
}

fn allocate_challenge_dirs(
    workspace_dir: &Path,
    existing_challenges: &[Challenge],
    fetched_challenges: &mut [Challenge],
) {
    let mut existing_by_id: HashMap<String, String> = HashMap::new();
    let mut claimed_dirs: HashMap<String, String> = HashMap::new();

    for ch in existing_challenges {
        if let Some(rel) = ch
            .local_dir
            .as_deref()
            .and_then(normalize_clean_rel_dir)
        {
            let key = rel.to_ascii_lowercase();
            existing_by_id.insert(ch.id.as_str().to_owned(), rel);
            claimed_dirs.insert(key, ch.id.as_str().to_owned());
        }
    }

    for ch in fetched_challenges.iter_mut() {
        if let Some(saved) = existing_by_id.get(ch.id.as_str()) {
            let key = saved.to_ascii_lowercase();
            let owner_ok = claimed_dirs
                .get(&key)
                .is_none_or(|owner| owner == ch.id.as_str());
            if owner_ok {
                claimed_dirs.insert(key, ch.id.as_str().to_owned());
                ch.local_dir = Some(saved.clone());
                continue;
            }
        }
        ch.local_dir = None;
    }

    let mut unallocated: Vec<(String, usize)> = fetched_challenges
        .iter()
        .enumerate()
        .filter(|(_, ch)| ch.local_dir.is_none())
        .map(|(idx, ch)| (ch.id.as_str().to_owned(), idx))
        .collect();
    unallocated.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    for (_, idx) in unallocated {
        let Some(ch) = fetched_challenges.get_mut(idx) else {
            continue;
        };
        let raw_cat = if !ch.canonical_category.trim().is_empty() {
            ch.canonical_category.as_str()
        } else if !ch.category.trim().is_empty() {
            ch.category.as_str()
        } else {
            "general"
        };
        let clean_cat = sanitize_dir_name(raw_cat);
        let raw_name = if ch.name.trim().is_empty() {
            format!("chall_{}", ch.id)
        } else {
            ch.name.clone()
        };
        let clean_name = sanitize_dir_name(&raw_name);
        let id_slug = sanitize_dir_name(ch.id.as_str());

        let base_candidate = format!("{clean_cat}/{clean_name}");
        let chosen = if is_dir_available(workspace_dir, &claimed_dirs, &base_candidate, ch.id.as_str())
        {
            base_candidate
        } else {
            let id_candidate = format!("{clean_cat}/{clean_name}-{id_slug}");
            if is_dir_available(workspace_dir, &claimed_dirs, &id_candidate, ch.id.as_str()) {
                id_candidate
            } else {
                let mut found = None;
                for suffix in 2u32..=10_000 {
                    let next = format!("{clean_cat}/{clean_name}-{id_slug}-{suffix}");
                    if is_dir_available(workspace_dir, &claimed_dirs, &next, ch.id.as_str()) {
                        found = Some(next);
                        break;
                    }
                }
                found.unwrap_or_else(|| {
                    let digest = blake3::hash(ch.id.as_str().as_bytes()).to_hex();
                    let short = digest.as_str().get(..8).unwrap_or("00000000");
                    format!("{clean_cat}/{clean_name}-{short}")
                })
            }
        };

        claimed_dirs.insert(chosen.to_ascii_lowercase(), ch.id.as_str().to_owned());
        ch.local_dir = Some(chosen);
    }
}

fn is_dir_available(
    workspace_dir: &Path,
    claimed_dirs: &HashMap<String, String>,
    rel_dir: &str,
    challenge_id: &str,
) -> bool {
    let key = rel_dir.to_ascii_lowercase();
    if let Some(owner) = claimed_dirs.get(&key)
        && owner != challenge_id
    {
        return false;
    }
    let disk_dir = workspace_dir.join(rel_dir);
    if disk_dir.is_dir()
        && let Some(existing_id) = read_disk_owner_id(&disk_dir)
        && existing_id != challenge_id
    {
        return false;
    }
    true
}

fn read_disk_owner_id(challenge_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(challenge_dir.join("metadata.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let id = val.get("id")?;
    if let Some(s) = id.as_str() {
        return Some(s.to_owned());
    }
    if let Some(n) = id.as_i64() {
        return Some(n.to_string());
    }
    id.as_u64().map(|n| n.to_string())
}

fn normalize_clean_rel_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return None;
    }
    path_to_posix_rel(Path::new(&trimmed))
}

fn path_to_posix_rel(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if !s.is_empty() {
                    parts.push(s.into_owned());
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn split_filename_ext(name: &str) -> (&str, &str) {
    let lower = name.to_ascii_lowercase();
    for ext in COMPOUND_EXTENSIONS {
        if lower.ends_with(ext) && name.len() > ext.len() {
            let split_at = name.len().saturating_sub(ext.len());
            if let (Some(stem), Some(actual_ext)) = (name.get(..split_at), name.get(split_at..))
                && !stem.is_empty()
                && !stem.chars().all(|c| c == '.')
            {
                return (stem, actual_ext);
            }
        }
    }
    if let Some(dot_idx) = name.rfind('.')
        && dot_idx > 0
        && let (Some(stem), Some(ext)) = (name.get(..dot_idx), name.get(dot_idx..))
        && let Some(ext_body) = ext.strip_prefix('.')
        && !ext_body.is_empty()
        && ext_body.len() <= 16
        && ext_body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !stem.chars().all(|c| c == '.')
    {
        return (stem, ext);
    }
    (name, "")
}

fn disambiguate_rel_path(rel: &str, used_lower: &HashSet<String>) -> String {
    if !used_lower.contains(&rel.to_ascii_lowercase()) {
        return rel.to_owned();
    }

    let (parent, leaf) = match rel.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", rel),
    };
    let (stem, ext) = split_filename_ext(leaf);

    for idx in 2u32..=10_000 {
        let candidate_leaf =
            sanitize_filename(&format!("{stem}_{idx}{ext}"), DEFAULT_MAX_FILENAME_BYTES);
        let candidate = if parent.is_empty() {
            candidate_leaf
        } else {
            format!("{parent}/{candidate_leaf}")
        };
        if !used_lower.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }

    let hash = blake3::hash(rel.as_bytes()).to_hex();
    let short = hash.as_str().get(..8).unwrap_or("00000000");
    let fallback_leaf =
        sanitize_filename(&format!("{stem}_{short}{ext}"), DEFAULT_MAX_FILENAME_BYTES);
    if parent.is_empty() {
        fallback_leaf
    } else {
        format!("{parent}/{fallback_leaf}")
    }
}

fn infer_url_filename_candidate(url: &Url) -> Option<String> {
    let seg = url.path_segments()?.next_back()?.trim();
    if seg.is_empty() || !seg.contains('.') {
        return None;
    }
    Some(sanitize_filename(seg, DEFAULT_MAX_FILENAME_BYTES))
}

struct PriorArtifactsIndex {
    by_rel_lower: HashMap<String, DownloadedArtifact>,
    by_canonical_url: HashMap<String, DownloadedArtifact>,
}

fn load_prior_metadata_artifacts(
    challenge_dir: &Path,
    challenge_files_dir: &Path,
) -> PriorArtifactsIndex {
    let mut by_rel_lower = HashMap::new();
    let mut by_canonical_url = HashMap::new();
    let Ok(raw) = fs::read_to_string(challenge_dir.join("metadata.json")) else {
        return PriorArtifactsIndex {
            by_rel_lower,
            by_canonical_url,
        };
    };
    let Ok(parsed) = serde_json::from_str::<PriorMetadataFile>(&raw) else {
        return PriorArtifactsIndex {
            by_rel_lower,
            by_canonical_url,
        };
    };
    for art in parsed.artifacts {
        if !art.canonical_url_key.is_empty() {
            by_canonical_url
                .entry(art.canonical_url_key.clone())
                .or_insert_with(|| art.clone());
        }
        if let Ok(stripped) = art.path.strip_prefix(challenge_files_dir)
            && let Some(posix) = path_to_posix_rel(stripped)
        {
            by_rel_lower.insert(posix.to_ascii_lowercase(), art);
            continue;
        }
        if let Some(name) = art.path.file_name().and_then(|n| n.to_str()) {
            by_rel_lower.entry(name.to_ascii_lowercase()).or_insert(art);
        }
    }
    PriorArtifactsIndex {
        by_rel_lower,
        by_canonical_url,
    }
}

fn merge_existing_local_artifacts(
    challenge_files_dir: &Path,
    artifacts: &mut Vec<DownloadedArtifact>,
    prior_meta: &HashMap<String, DownloadedArtifact>,
) {
    let extracted_dirs = extracted_dirs_set(challenge_files_dir);
    let mut recorded: HashSet<String> = HashSet::new();
    for art in artifacts.iter() {
        if let Ok(stripped) = art.path.strip_prefix(challenge_files_dir)
            && let Some(posix) = path_to_posix_rel(stripped)
        {
            recorded.insert(posix.to_ascii_lowercase());
        }
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(challenge_files_dir.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_LOCAL_SCAN_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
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
            if name.starts_with(".ctf_tmp_") || is_extracted_metadata_or_staging(name) {
                continue;
            }
            if meta.is_dir() {
                if let Ok(stripped) = path.strip_prefix(challenge_files_dir)
                    && let Some(rel_dir) = path_to_posix_rel(stripped)
                    && is_path_in_extracted_dirs(&rel_dir, &extracted_dirs)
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

            let Ok(stripped) = path.strip_prefix(challenge_files_dir) else {
                continue;
            };
            let Some(rel_posix) = path_to_posix_rel(stripped) else {
                continue;
            };
            let rel_key = rel_posix.to_ascii_lowercase();
            if recorded.contains(&rel_key) {
                continue;
            }

            let Ok(blake3_hex) = compute_file_blake3(&path) else {
                continue;
            };
            let prior = prior_meta
                .get(&rel_key)
                .or_else(|| prior_meta.get(&name.to_ascii_lowercase()));

            artifacts.push(DownloadedArtifact {
                path,
                canonical_url_key: prior.map(|p| p.canonical_url_key.clone()).unwrap_or_default(),
                final_url: prior.map(|p| p.final_url.clone()).unwrap_or_default(),
                size: meta.len(),
                blake3_hex,
                etag: prior.and_then(|p| p.etag.clone()),
                last_modified: prior.and_then(|p| p.last_modified.clone()),
                verified_from_cache: true,
            });
            recorded.insert(rel_key);
        }
    }

    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
}

fn classify_artifact_kind(
    rel_in_challenge: &str,
    file_name: &str,
    triage: Option<&TriageReport>,
) -> String {
    if let Some(report) = triage
        && let Some(bin) = report
            .binaries
            .iter()
            .find(|b| b.path == rel_in_challenge || b.path == file_name)
    {
        let fmt = match bin.format {
            BinaryFormat::Elf => "elf",
            BinaryFormat::Pe => "pe",
            BinaryFormat::MachO => "macho",
            BinaryFormat::Wasm => "wasm",
            BinaryFormat::Archive => "archive",
            BinaryFormat::Unknown => "binary",
        };
        return fmt.to_owned();
    }

    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".xz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".zst")
        || lower.ends_with(".7z")
        || lower.ends_with(".rar")
    {
        String::from("archive")
    } else if lower.ends_with(".so")
        || lower.contains(".so.")
        || lower.ends_with(".dll")
        || lower.ends_with(".dylib")
    {
        String::from("shared_lib")
    } else if lower.ends_with(".py")
        || lower.ends_with(".c")
        || lower.ends_with(".cpp")
        || lower.ends_with(".h")
        || lower.ends_with(".rs")
        || lower.ends_with(".go")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
        || lower.ends_with(".php")
        || lower.ends_with(".rb")
        || lower.ends_with(".sh")
        || lower.ends_with(".java")
    {
        String::from("source")
    } else if lower.ends_with(".pcap") || lower.ends_with(".pcapng") || lower.ends_with(".cap") {
        String::from("pcap")
    } else if lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") {
        String::from("database")
    } else {
        String::from("attachment")
    }
}

fn build_kg_artifact_links(
    workspace_dir: &Path,
    challenge_files_dir: &Path,
    artifacts: &[DownloadedArtifact],
    triage: Option<&TriageReport>,
) -> Vec<KgArtifactLink> {
    let mut links = Vec::with_capacity(artifacts.len());
    for art in artifacts {
        if art.blake3_hex.is_empty() {
            continue;
        }
        let file_name = art
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment")
            .to_owned();
        let rel_in_challenge = art
            .path
            .strip_prefix(challenge_files_dir)
            .ok()
            .and_then(path_to_posix_rel)
            .unwrap_or_else(|| file_name.clone());
        let rel_path = art
            .path
            .strip_prefix(workspace_dir)
            .ok()
            .and_then(path_to_posix_rel)
            .unwrap_or_else(|| rel_in_challenge.clone());
        let kind = classify_artifact_kind(&rel_in_challenge, &file_name, triage);
        let metadata_json = serde_json::json!({
            "final_url": art.final_url,
            "canonical_url_key": art.canonical_url_key,
            "verified_from_cache": art.verified_from_cache,
        })
        .to_string();
        links.push(KgArtifactLink {
            blake3_hex: art.blake3_hex.clone(),
            file_name,
            rel_path,
            size_bytes: art.size,
            kind,
            metadata_json,
        });
    }
    links
}

fn record_kg_artifacts(
    db: &WorkspaceDb,
    challenge_id: &ChallengeId,
    links: &[KgArtifactLink],
) -> Vec<String> {
    let mut warnings = Vec::new();
    let now_unix = Utc::now().timestamp();
    for kg in links {
        if kg.blake3_hex.is_empty() {
            continue;
        }
        let rec = SolverArtifactRecord {
            blake3_hex: kg.blake3_hex.clone(),
            file_name: kg.file_name.clone(),
            mime_type: None,
            size_bytes: kg.size_bytes,
            kind: kg.kind.clone(),
            metadata_json: kg.metadata_json.clone(),
            created_at: now_unix,
        };
        match db.record_artifact(&rec) {
            Ok(()) => {
                if let Err(err) =
                    db.link_challenge_artifact(challenge_id, &kg.blake3_hex, &kg.rel_path)
                {
                    warnings.push(format!(
                        "failed to link artifact '{}' to challenge '{}': {err}",
                        kg.file_name, challenge_id
                    ));
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "failed to record artifact '{}' for challenge '{}': {err}",
                    kg.file_name, challenge_id
                ));
            }
        }
    }
    warnings
}

fn move_staged_artifact_into_challenge_dir(
    staging_dir: &Path,
    challenge_files_dir: &Path,
    art: &mut DownloadedArtifact,
    used_rel_paths: &mut HashSet<String>,
) -> CtfResult<()> {
    let rel_from_stage = art
        .path
        .strip_prefix(staging_dir)
        .ok()
        .and_then(path_to_posix_rel)
        .unwrap_or_else(|| {
            let raw = art
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment");
            sanitize_filename(raw, DEFAULT_MAX_FILENAME_BYTES)
        });
    let dest_rel = disambiguate_rel_path(&rel_from_stage, used_rel_paths);
    let dest_path = validate_contained_rel_path(challenge_files_dir, Path::new(&dest_rel))?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| CtfError::io(format!("creating {}", parent.display()), err))?;
    }
    fs::rename(&art.path, &dest_path).map_err(|err| {
        CtfError::io(
            format!("moving {} to {}", art.path.display(), dest_path.display()),
            err,
        )
    })?;
    art.path = dest_path;
    used_rel_paths.insert(dest_rel.to_ascii_lowercase());
    Ok(())
}

async fn process_single_challenge(
    challenge: Challenge,
    cached_triage: Option<TriageReport>,
    ctx: &PullWorkerContext,
) -> CtfResult<ChallengeProcessOutput> {
    let challenge_dir = match challenge
        .local_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(rel) => validate_contained_rel_path(&ctx.workspace_dir, Path::new(rel))?,
        None => WorkspaceBuilder::resolve_challenge_dir(&ctx.workspace_dir, &challenge),
    };
    let challenge_files_dir = challenge_dir.join("challenge");
    fs::create_dir_all(&challenge_files_dir).map_err(|err| {
        CtfError::io(
            format!("creating challenge dir {}", challenge_files_dir.display()),
            err,
        )
    })?;

    let prior_artifacts = load_prior_metadata_artifacts(&challenge_dir, &challenge_files_dir);

    let links = LinkExtractor::extract(&challenge.description, Some(&ctx.base_url), &ctx.registry);
    let connections = ConnectionExtractor::extract(
        challenge.connection_info.as_deref(),
        &challenge.description,
    );

    let mut artifacts: Vec<DownloadedArtifact> = Vec::new();
    let mut newly_downloaded_count = 0usize;
    let mut failed_attachments = Vec::new();
    let mut attachment_updates = Vec::new();
    let mut warnings = Vec::new();

    if !ctx.skip_downloads {
        let mut seen_urls: HashSet<String> = HashSet::new();
        let mut queue: Vec<(String, Option<String>)> = Vec::new();

        for att in &challenge.files {
            if let Ok(resolved) = resolve_attachment_url(&ctx.base_url, &att.url) {
                let key = resolved.as_str().to_owned();
                if seen_urls.insert(key.clone()) {
                    let hint = if att.name.trim().is_empty() {
                        None
                    } else {
                        Some(att.name.clone())
                    };
                    queue.push((key, hint));
                }
            }
        }

        for link in &links {
            if link.is_downloadable && seen_urls.insert(link.url.clone()) {
                queue.push((link.url.clone(), link.filename_hint.clone()));
            }
        }

        let mut used_rel_paths: HashSet<String> = HashSet::new();

        for (raw_url, filename_hint) in queue {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let Ok(target_url) = Url::parse(&raw_url) else {
                failed_attachments.push(AttachmentFailure {
                    challenge_id: challenge.id.clone(),
                    challenge_name: challenge.name.clone(),
                    url: raw_url,
                    reason: String::from("invalid attachment URL"),
                });
                continue;
            };

            let explicit_hint = filename_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let clean = sanitize_filename(s, DEFAULT_MAX_FILENAME_BYTES);
                    disambiguate_rel_path(&clean, &used_rel_paths)
                });

            let url_collision_hint = if explicit_hint.is_none() {
                infer_url_filename_candidate(&target_url).and_then(|cand| {
                    if used_rel_paths.contains(&cand.to_ascii_lowercase()) {
                        Some(disambiguate_rel_path(&cand, &used_rel_paths))
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            let effective_hint = explicit_hint.or(url_collision_hint);
            let use_staging = effective_hint.is_none() && !used_rel_paths.is_empty();

            let staging_guard = if use_staging {
                match tempfile::Builder::new()
                    .prefix(".ctf_tmp_")
                    .tempdir_in(&challenge_files_dir)
                {
                    Ok(dir) => Some(dir),
                    Err(err) => {
                        failed_attachments.push(AttachmentFailure {
                            challenge_id: challenge.id.clone(),
                            challenge_name: challenge.name.clone(),
                            url: raw_url,
                            reason: format!("staging dir error: {err}"),
                        });
                        continue;
                    }
                }
            } else {
                None
            };

            let dl_dest = staging_guard
                .as_ref()
                .map_or(challenge_files_dir.as_path(), tempfile::TempDir::path);

            let url_key = canonical_url_key(&target_url);
            let cached_meta = if use_staging {
                None
            } else {
                prior_artifacts
                    .by_canonical_url
                    .get(&url_key)
                    .or_else(|| {
                        effective_hint.as_deref().and_then(|h| {
                            prior_artifacts.by_rel_lower.get(&h.to_ascii_lowercase())
                        })
                    })
                    .map(|prior| CachedArtifactMeta {
                        size: prior.size,
                        blake3_hex: (!prior.blake3_hex.is_empty())
                            .then(|| prior.blake3_hex.clone()),
                        etag: prior.etag.clone(),
                        last_modified: prior.last_modified.clone(),
                        cached_path: Some(prior.path.clone()),
                    })
            };

            let dl_res = ctx
                .registry
                .download_url_cached(
                    &ctx.client,
                    &ctx.engine,
                    &target_url,
                    dl_dest,
                    DownloadUrlOptions {
                        filename_override: effective_hint.as_deref(),
                        cached: cached_meta.as_ref(),
                    },
                    &ctx.cancel,
                )
                .await;

            match dl_res {
                Ok(mut downloaded) => {
                    for mut art in downloaded.drain(..) {
                        if let Some(ref stage) = staging_guard {
                            if let Err(err) = move_staged_artifact_into_challenge_dir(
                                stage.path(),
                                &challenge_files_dir,
                                &mut art,
                                &mut used_rel_paths,
                            ) {
                                failed_attachments.push(AttachmentFailure {
                                    challenge_id: challenge.id.clone(),
                                    challenge_name: challenge.name.clone(),
                                    url: raw_url.clone(),
                                    reason: err.to_string(),
                                });
                                continue;
                            }
                        } else if let Ok(stripped) = art.path.strip_prefix(&challenge_files_dir)
                            && let Some(posix) = path_to_posix_rel(stripped)
                        {
                            used_rel_paths.insert(posix.to_ascii_lowercase());
                        }

                        let att_name = filename_hint
                            .clone()
                            .or_else(|| {
                                art.path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| String::from("attachment"));
                        let local_rel = art
                            .path
                            .strip_prefix(&ctx.workspace_dir)
                            .unwrap_or(&art.path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        attachment_updates.push((att_name, local_rel, art.blake3_hex.clone()));
                        newly_downloaded_count = newly_downloaded_count.saturating_add(1);
                        artifacts.push(art);
                    }
                }
                Err(err) => {
                    failed_attachments.push(AttachmentFailure {
                        challenge_id: challenge.id.clone(),
                        challenge_name: challenge.name.clone(),
                        url: raw_url,
                        reason: err.to_string(),
                    });
                }
            }
        }
    }

    let workspace_dir = ctx.workspace_dir.clone();
    let skip_triage = ctx.skip_triage;
    let auto_extract = ctx.auto_extract;
    let triage_engine = Arc::clone(&ctx.triage_engine);
    let builder = Arc::clone(&ctx.builder);
    let prior_by_rel = prior_artifacts.by_rel_lower;
    let downloads_clean = failed_attachments.is_empty();

    let (challenge, triage_report, triage_dirty, kg_artifacts, blocking_warnings) =
        tokio::task::spawn_blocking(move || -> CtfResult<_> {
            let mut local_warnings = Vec::new();
            merge_existing_local_artifacts(&challenge_files_dir, &mut artifacts, &prior_by_rel);

            let mut newly_extracted = false;
            if auto_extract {
                match auto_extract_dir(&challenge_files_dir, &ExtractConfig::default()) {
                    Ok(extract_rep) => {
                        newly_extracted = extract_rep.newly_extracted > 0;
                        local_warnings.extend(extract_rep.warnings);
                    }
                    Err(err) => {
                        local_warnings.push(format!(
                            "auto-extract skipped for '{}': {err}",
                            challenge.name
                        ));
                    }
                }
            }

            let can_reuse_cached_triage = downloads_clean
                && !newly_extracted
                && cached_triage.is_some()
                && artifacts.len() == prior_by_rel.len()
                && artifacts.iter().all(|a| {
                    a.verified_from_cache
                        && !a.blake3_hex.is_empty()
                        && prior_by_rel.values().any(|p| {
                            p.path == a.path && p.blake3_hex == a.blake3_hex
                        })
                });

            let (triage_report, triage_dirty) = if skip_triage {
                (None, false)
            } else if can_reuse_cached_triage {
                (cached_triage, false)
            } else {
                match triage_engine.triage_dir(&challenge_files_dir, Some(challenge.id.clone())) {
                    Ok(rep) => (Some(rep), true),
                    Err(err) => {
                        local_warnings
                            .push(format!("triage skipped for '{}': {err}", challenge.name));
                        (None, false)
                    }
                }
            };

            let kg_artifacts = build_kg_artifact_links(
                &workspace_dir,
                &challenge_files_dir,
                &artifacts,
                triage_report.as_ref(),
            );

            let _build_res = builder.build_challenge_workspace(
                &ctf_download::WorkspaceBuildRequest {
                    base_output_dir: &workspace_dir,
                    challenge: &challenge,
                    links: &links,
                    connections: &connections,
                    artifacts: &artifacts,
                    triage: triage_report.as_ref(),
                    challenge_dir_override: Some(&challenge_dir),
                },
            )?;

            Ok((challenge, triage_report, triage_dirty, kg_artifacts, local_warnings))
        })
        .await
        .map_err(|err| {
            CtfError::internal(format!("challenge post-processing worker failed: {err}"))
        })??;
    warnings.extend(blocking_warnings);

    Ok(ChallengeProcessOutput {
        challenge,
        downloaded_count: newly_downloaded_count,
        failed_attachments,
        triaged: triage_report.is_some(),
        triage_dirty,
        triage_report,
        attachment_updates,
        kg_artifacts,
        warnings,
    })
}

fn resolve_attachment_url(base_url: &Url, raw: &str) -> CtfResult<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation("url", "attachment URL is empty"));
    }
    if let Ok(abs) = Url::parse(trimmed) {
        return Ok(abs);
    }
    base_url.join(trimmed).map_err(CtfError::from)
}

fn infer_flag_format_from_challenges(challenges: &[Challenge]) -> Option<String> {
    challenges
        .iter()
        .find_map(|c| extract_flag_format(&c.description))
}

fn filter_challenges(
    challenges: Vec<Challenge>,
    categories: Option<&[String]>,
    name_filter: Option<&str>,
) -> Vec<Challenge> {
    let cat_set: Option<HashSet<String>> = categories
        .filter(|list| !list.is_empty())
        .map(|list| list.iter().map(|c| c.trim().to_ascii_lowercase()).collect());
    let name_needle = name_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    challenges
        .into_iter()
        .filter(|ch| {
            let cat_ok = match &cat_set {
                None => true,
                Some(set) => {
                    set.contains(&ch.canonical_category.to_ascii_lowercase())
                        || set.contains(&ch.category.to_ascii_lowercase())
                }
            };
            let name_ok = match &name_needle {
                None => true,
                Some(needle) => ch.name.to_ascii_lowercase().contains(needle),
            };
            cat_ok && name_ok
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_storage::db::NewSolverFinding;

    #[test]
    fn pull_options_defaults_to_fast_verify_mode() {
        let opts = PullOptions::new("https://ctf.example", PathBuf::from("/tmp/ws"));
        assert_eq!(opts.verify_mode, VerifyMode::Fast);
        assert!(opts.auto_extract);
    }

    #[test]
    fn merge_existing_local_artifacts_ignores_extracted_subtree_for_idempotent_repull()
    -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let files_dir = ws.path().join("pwn").join("AutoEx").join("challenge");
        fs::create_dir_all(&files_dir)?;

        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "pkg/vuln", b"ABCD".as_slice())?;
            tb.finish()?;
        }
        let archive_path = files_dir.join("dist.tar");
        fs::write(&archive_path, &tar_buf)?;
        fs::create_dir_all(files_dir.join(".ctf_tmp_extract_stale"))?;
        fs::write(files_dir.join(".ctf_tmp_extract_stale/junk"), b"tmp")?;

        let rep1 = auto_extract_dir(&files_dir, &ExtractConfig::default())?;
        assert_eq!(rep1.newly_extracted, 1);
        assert!(files_dir.join("extracted/dist/vuln").is_file());

        let mut pull1_artifacts = Vec::new();
        merge_existing_local_artifacts(&files_dir, &mut pull1_artifacts, &HashMap::new());
        assert_eq!(pull1_artifacts.len(), 1);
        assert_eq!(
            pull1_artifacts.first().map(|a| a.path.clone()),
            Some(archive_path.clone())
        );

        let rep2 = auto_extract_dir(&files_dir, &ExtractConfig::default())?;
        assert_eq!(rep2.newly_extracted, 0);
        assert_eq!(rep2.already_extracted, 1);

        let mut pull2_artifacts = Vec::new();
        merge_existing_local_artifacts(&files_dir, &mut pull2_artifacts, &HashMap::new());
        assert_eq!(pull2_artifacts.len(), 1);
        assert_eq!(pull1_artifacts.first().map(|a| &a.path), pull2_artifacts.first().map(|a| &a.path));
        Ok(())
    }

    #[test]
    fn filter_challenges_matches_canonical_category_and_name_substring() {
        let items = vec![
            Challenge {
                id: ChallengeId::from("1"),
                name: String::from("Baby Heap"),
                category: String::from("Pwn / Baby"),
                canonical_category: String::from("pwn"),
                ..Challenge::default()
            },
            Challenge {
                id: ChallengeId::from("2"),
                name: String::from("RSA Baby"),
                category: String::from("Crypto"),
                canonical_category: String::from("crypto"),
                ..Challenge::default()
            },
        ];

        let filtered = filter_challenges(items, Some(&[String::from("pwn")]), Some("heap"));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered.first().map(|c| c.id.as_str()), Some("1"));
    }

    #[test]
    fn infer_flag_format_from_challenges_falls_back_to_descriptions() {
        let items = vec![
            Challenge {
                id: ChallengeId::from("1"),
                name: String::from("Intro"),
                description: String::from("Inspect the binary and recover the secret."),
                ..Challenge::default()
            },
            Challenge {
                id: ChallengeId::from("2"),
                name: String::from("Welcome"),
                description: String::from("The flag format is `KCSC{...}` for all tasks."),
                ..Challenge::default()
            },
        ];

        assert_eq!(
            infer_flag_format_from_challenges(&items),
            Some(String::from(r"^KCSC\{.+\}$"))
        );

        let none_items = vec![Challenge {
            id: ChallengeId::from("3"),
            name: String::from("NoHint"),
            description: String::from("Plain description with no pattern."),
            ..Challenge::default()
        }];
        assert_eq!(infer_flag_format_from_challenges(&none_items), None);
    }

    #[test]
    fn allocate_challenge_dirs_disambiguates_batch_and_db_collisions() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let existing = vec![Challenge {
            id: ChallengeId::from("10"),
            name: String::from("Warmup"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            local_dir: Some(String::from("pwn/Warmup")),
            ..Challenge::default()
        }];

        let mut fetched = vec![
            Challenge {
                id: ChallengeId::from("20"),
                name: String::from("Warmup"),
                category: String::from("Pwn"),
                canonical_category: String::from("pwn"),
                ..Challenge::default()
            },
            Challenge {
                id: ChallengeId::from("10"),
                name: String::from("Warmup"),
                category: String::from("Pwn"),
                canonical_category: String::from("pwn"),
                ..Challenge::default()
            },
            Challenge {
                id: ChallengeId::from("30"),
                name: String::from("warmup"),
                category: String::from("Pwn"),
                canonical_category: String::from("pwn"),
                ..Challenge::default()
            },
        ];

        allocate_challenge_dirs(ws.path(), &existing, &mut fetched);

        let d20 = fetched.first().and_then(|c| c.local_dir.as_deref());
        let d10 = fetched.get(1).and_then(|c| c.local_dir.as_deref());
        let d30 = fetched.get(2).and_then(|c| c.local_dir.as_deref());
        assert_eq!(d10, Some("pwn/Warmup"));
        assert_eq!(d20, Some("pwn/Warmup-20"));
        assert_eq!(d30, Some("pwn/warmup-30"));

        let unique: HashSet<String> = fetched
            .iter()
            .filter_map(|c| c.local_dir.as_ref().map(|d| d.to_ascii_lowercase()))
            .collect();
        assert_eq!(unique.len(), 3);
        Ok(())
    }

    #[test]
    fn disambiguate_rel_path_preserves_extensions_and_nested_dirs() {
        let mut used = HashSet::new();
        let first = disambiguate_rel_path("foo.zip", &used);
        assert_eq!(first, "foo.zip");
        used.insert(first.to_ascii_lowercase());

        let second = disambiguate_rel_path("foo.zip", &used);
        assert_eq!(second, "foo_2.zip");
        used.insert(second.to_ascii_lowercase());

        let third = disambiguate_rel_path("FOO.ZIP", &used);
        assert_eq!(third, "FOO_3.ZIP");

        let mut tar_used = HashSet::new();
        tar_used.insert(String::from("dist/chall.tar.gz"));
        assert_eq!(
            disambiguate_rel_path("dist/chall.tar.gz", &tar_used),
            "dist/chall_2.tar.gz"
        );
    }

    #[test]
    fn merge_existing_local_artifacts_preserves_files_on_skipped_or_failed_pull() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let chall_dir = ws.path().join("pwn").join("KeepMe");
        let files_dir = chall_dir.join("challenge");
        let nested_dir = files_dir.join("sub");
        fs::create_dir_all(&nested_dir)?;

        let existing_file = files_dir.join("vuln");
        fs::write(&existing_file, b"ELF_BYTES")?;
        let nested_file = nested_dir.join("helper.py");
        fs::write(&nested_file, b"print(1)\n")?;
        fs::write(files_dir.join("README.md"), b"readme")?;
        fs::write(files_dir.join("triage.json"), b"{}")?;
        fs::write(files_dir.join(".vuln.123.1.part"), b"partial")?;

        let mut prior = HashMap::new();
        prior.insert(
            String::from("vuln"),
            DownloadedArtifact {
                path: existing_file.clone(),
                canonical_url_key: String::from("https://ctf.example/files/vuln"),
                final_url: String::from("https://ctf.example/files/vuln"),
                size: 9,
                blake3_hex: compute_file_blake3(&existing_file)?,
                etag: Some(String::from("\"v1\"")),
                last_modified: None,
                verified_from_cache: false,
            },
        );

        let mut artifacts = Vec::new();
        merge_existing_local_artifacts(&files_dir, &mut artifacts, &prior);

        assert_eq!(artifacts.len(), 2);
        let vuln_art = artifacts
            .iter()
            .find(|a| a.path == existing_file)
            .ok_or_else(|| CtfError::internal("missing preserved vuln"))?;
        assert_eq!(vuln_art.final_url, "https://ctf.example/files/vuln");
        assert_eq!(vuln_art.etag.as_deref(), Some("\"v1\""));
        assert!(vuln_art.verified_from_cache);

        let nested_art = artifacts
            .iter()
            .find(|a| a.path == nested_file)
            .ok_or_else(|| CtfError::internal("missing preserved nested file"))?;
        assert_eq!(nested_art.size, 9);
        assert!(!nested_art.blake3_hex.is_empty());
        Ok(())
    }

    #[test]
    fn shared_artifact_kg_links_identical_files_across_challenges() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let c1 = Challenge {
            id: ChallengeId::from("1"),
            name: String::from("Heap One"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            local_dir: Some(String::from("pwn/Heap_One")),
            ..Challenge::default()
        };
        let c2 = Challenge {
            id: ChallengeId::from("2"),
            name: String::from("Heap Two"),
            category: String::from("Pwn"),
            canonical_category: String::from("pwn"),
            local_dir: Some(String::from("pwn/Heap_Two")),
            ..Challenge::default()
        };
        db.upsert_challenge(&c1)?;
        db.upsert_challenge(&c2)?;

        let shared_hash = blake3::hash(b"shared_libc_binary").to_hex().to_string();
        let f1 = ws.path().join("pwn/Heap_One/challenge/libc.so.6");
        let f2 = ws.path().join("pwn/Heap_Two/challenge/libc.so.6");
        let art1 = vec![DownloadedArtifact {
            path: f1,
            canonical_url_key: String::from("https://ctf.example/1/libc.so.6"),
            final_url: String::from("https://ctf.example/1/libc.so.6"),
            size: 18,
            blake3_hex: shared_hash.clone(),
            etag: None,
            last_modified: None,
            verified_from_cache: false,
        }];
        let art2 = vec![DownloadedArtifact {
            path: f2,
            canonical_url_key: String::from("https://ctf.example/2/libc.so.6"),
            final_url: String::from("https://ctf.example/2/libc.so.6"),
            size: 18,
            blake3_hex: shared_hash.clone(),
            etag: None,
            last_modified: None,
            verified_from_cache: false,
        }];

        let kg1 = build_kg_artifact_links(
            ws.path(),
            &ws.path().join("pwn/Heap_One/challenge"),
            &art1,
            None,
        );
        let kg2 = build_kg_artifact_links(
            ws.path(),
            &ws.path().join("pwn/Heap_Two/challenge"),
            &art2,
            None,
        );
        assert!(record_kg_artifacts(&db, &c1.id, &kg1).is_empty());
        assert!(record_kg_artifacts(&db, &c2.id, &kg2).is_empty());

        db.record_finding(&NewSolverFinding {
            challenge_id: c1.id.clone(),
            artifact_blake3: Some(shared_hash),
            kind: String::from("one_gadget"),
            summary: String::from("glibc 2.39 one_gadget"),
            detail_json: String::from("{}"),
            confidence: String::from("high"),
        })?;

        let shared = db.find_shared_artifact_findings(&c2.id)?;
        assert_eq!(shared.len(), 1);
        Ok(())
    }

    struct ConcurrentPullMetaPlatform {
        barrier: Option<Arc<tokio::sync::Barrier>>,
        rules_calls: Arc<std::sync::atomic::AtomicU32>,
        times_calls: Arc<std::sync::atomic::AtomicU32>,
        challenges_calls: Arc<std::sync::atomic::AtomicU32>,
    }

    impl CtfPlatform for ConcurrentPullMetaPlatform {
        fn info(&self) -> PlatformInfo {
            PlatformInfo {
                platform_key: String::from("mock"),
                display_name: String::from("Mock Pull"),
                base_url: String::from("https://mock-pull.ctf.example"),
                ..PlatformInfo::default()
            }
        }

        fn authenticate(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<bool>> {
            Box::pin(async { Ok(true) })
        }

        fn fetch_event_times(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Option<EventWindow>>> {
            let calls = Arc::clone(&self.times_calls);
            let barrier = self.barrier.clone();
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(b) = barrier {
                    let _ = b.wait().await;
                }
                Ok(Some(EventWindow {
                    start_utc: Some(1_700_000_000),
                    end_utc: Some(1_700_086_400),
                }))
            })
        }

        fn fetch_rules(&self) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Option<String>>> {
            let calls = Arc::clone(&self.rules_calls);
            let barrier = self.barrier.clone();
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(b) = barrier {
                    let _ = b.wait().await;
                }
                Ok(Some(String::from("Flag format: JOINCTF{example}")))
            })
        }

        fn fetch_challenges(
            &self,
        ) -> ctf_platform::traits::BoxFuture<'_, CtfResult<Vec<Challenge>>> {
            let calls = Arc::clone(&self.challenges_calls);
            let barrier = self.barrier.clone();
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(b) = barrier {
                    let _ = b.wait().await;
                }
                Ok(vec![Challenge {
                    id: ChallengeId::from("p1"),
                    name: String::from("Warmup"),
                    category: String::from("Pwn"),
                    canonical_category: String::from("pwn"),
                    ..Challenge::default()
                }])
            })
        }

        fn submit_flag<'a>(
            &'a self,
            _challenge_id: &'a ChallengeId,
            _flag: &'a str,
        ) -> ctf_platform::traits::BoxFuture<'a, CtfResult<ctf_core::models::SubmitResult>> {
            Box::pin(async { Ok(ctf_core::models::SubmitResult::default()) })
        }
    }

    #[tokio::test]
    async fn fetch_pull_metadata_runs_concurrently_and_skips_rules_when_cached() -> CtfResult<()> {
        let cancel = CancellationToken::new();

        let cached_plat = ConcurrentPullMetaPlatform {
            barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
            rules_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            times_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            challenges_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        };
        let (window, fmt, challs) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fetch_pull_metadata_concurrently(
                &cached_plat,
                Some(String::from(r"^CACHED\{.+\}$")),
                &cancel,
            ),
        )
        .await
        .map_err(|_| CtfError::internal("cached metadata fetch timed out"))??;
        assert!(window.is_some());
        assert_eq!(fmt.as_deref(), Some(r"^CACHED\{.+\}$"));
        assert_eq!(challs.len(), 1);
        assert_eq!(
            cached_plat
                .rules_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        let cold_plat = ConcurrentPullMetaPlatform {
            barrier: Some(Arc::new(tokio::sync::Barrier::new(3))),
            rules_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            times_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            challenges_calls: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        };
        let (_window2, fmt2, challs2) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fetch_pull_metadata_concurrently(&cold_plat, None, &cancel),
        )
        .await
        .map_err(|_| CtfError::internal("3-way concurrent join deadlocked"))??;
        assert_eq!(fmt2.as_deref(), Some(r"^JOINCTF\{.+\}$"));
        assert_eq!(challs2.len(), 1);
        assert_eq!(
            cold_plat
                .rules_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            cold_plat
                .times_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            cold_plat
                .challenges_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        Ok(())
    }

    #[test]
    fn persist_pull_outputs_in_tx_commits_triage_and_artifacts_atomically() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let cid = ChallengeId::from("tx1");
        let ch = Challenge {
            id: cid.clone(),
            name: String::from("Tx Chall"),
            category: String::from("Rev"),
            canonical_category: String::from("reverse"),
            files: vec![ctf_core::models::AttachmentRef {
                name: String::from("chall.bin"),
                url: String::from("https://ctf.example/files/chall.bin"),
                ..ctf_core::models::AttachmentRef::default()
            }],
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;

        let hash = blake3::hash(b"tx_payload").to_hex().to_string();
        let output = ChallengeProcessOutput {
            challenge: ch,
            downloaded_count: 1,
            failed_attachments: Vec::new(),
            triaged: true,
            triage_dirty: true,
            triage_report: Some(TriageReport {
                challenge_id: Some(cid.clone()),
                ..TriageReport::default()
            }),
            attachment_updates: vec![(
                String::from("chall.bin"),
                String::from("reverse/Tx_Chall/challenge/chall.bin"),
                hash.clone(),
            )],
            kg_artifacts: vec![KgArtifactLink {
                blake3_hex: hash.clone(),
                file_name: String::from("chall.bin"),
                rel_path: String::from("reverse/Tx_Chall/challenge/chall.bin"),
                size_bytes: 10,
                kind: String::from("elf"),
                metadata_json: String::from("{}"),
            }],
            warnings: Vec::new(),
        };

        let tx_warnings = persist_pull_outputs_in_tx(&db, &[output], Some("Custom CTF Title"))?;
        assert!(tx_warnings.is_empty());
        assert!(db.get_triage(&cid)?.is_some());
        assert_eq!(
            db.get_meta("summary_title")?.as_deref(),
            Some("Custom CTF Title")
        );
        Ok(())
    }

    #[test]
    fn persist_pull_outputs_in_tx_surfaces_db_errors_as_warnings() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        let db = WorkspaceDb::open(ws.path())?;
        let cid = ChallengeId::from("tx_warn");
        let ch = Challenge {
            id: cid.clone(),
            name: String::from("Warn Chall"),
            category: String::from("Misc"),
            canonical_category: String::from("misc"),
            ..Challenge::default()
        };
        db.upsert_challenge(&ch)?;
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_artifact_insert BEFORE INSERT ON solver_artifacts \
                 BEGIN SELECT RAISE(ABORT, 'simulated_artifact_failure'); END;",
            )
            .map_err(|err| CtfError::storage(err.to_string()))?;

        let hash = blake3::hash(b"warn_payload").to_hex().to_string();
        let output = ChallengeProcessOutput {
            challenge: ch,
            downloaded_count: 1,
            failed_attachments: Vec::new(),
            triaged: false,
            triage_dirty: false,
            triage_report: None,
            attachment_updates: Vec::new(),
            kg_artifacts: vec![KgArtifactLink {
                blake3_hex: hash,
                file_name: String::from("item.bin"),
                rel_path: String::from("misc/Warn_Chall/challenge/item.bin"),
                size_bytes: 12,
                kind: String::from("attachment"),
                metadata_json: String::from("{}"),
            }],
            warnings: Vec::new(),
        };

        let warnings = persist_pull_outputs_in_tx(&db, &[output], None)?;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("failed to record artifact") && w.contains("item.bin"))
        );
        Ok(())
    }

    #[test]
    fn platform_detector_dot_ctf_platforms_ignores_workspace_root_cargo_toml() -> CtfResult<()> {
        let ws = tempfile::tempdir()?;
        fs::write(
            ws.path().join("Cargo.toml"),
            "[package]\nname = \"not-a-platform\"\nversion = \"0.1.0\"\n",
        )?;
        let client = Arc::new(CtfHttpClient::new(ctf_net::client::ClientConfig::default())?);
        let ws_specs = ws.path().join(".ctf").join("platforms");
        let detector = PlatformDetector::with_overrides(client, None, Some(&ws_specs))?;
        assert!(!detector.declarative_specs().is_empty());
        Ok(())
    }
}

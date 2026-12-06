use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult};
use ctf_core::sanitize::{DEFAULT_MAX_FILENAME_BYTES, sanitize_filename};
use ctf_net::client::{
    CtfHttpClient, RedirectPolicy, SafeRequest, equal_jitter_delay, retry_after_with_jitter,
};
use ctf_net::waf::parse_retry_after;
use http::header::{
    ACCEPT_ENCODING, CONTENT_RANGE, ETAG, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    LAST_MODIFIED, RANGE,
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::hasher::{
    BoundedStreamingHasher, PartFileGuard, Stream200Outcome, Stream200Params,
    create_part_file_async, finalize_part_file_async, inferred_dest_path_from_url, make_part_path,
    stream_http_200_to_file, verify_cached_disk_file_async, write_empty_artifact_async,
};
use super::headers::{
    ContentRange, RangeValidator, ResponseContentEncoding, SignedUrlInspector, SignedUrlStatus,
    canonical_url_key, classify_content_encoding, extract_filename_from_headers,
    has_non_identity_content_encoding, header_string, parse_content_length,
};
use super::scheduler::{
    AttemptFailure, DownloadScheduler, MIN_SEGMENT_SIZE_BYTES, SegmentFetchParams, SegmentSink,
    compute_adaptive_segment_size, fetch_range_segment, next_segment_range, stream_segment_bytes,
};
use super::{CachedArtifactMeta, DownloadedArtifact, RangeDownloadConfig, VerifyMode};

const MAX_ETAG_RESTARTS: u32 = 1;

struct AttemptContext<'a> {
    client: &'a CtfHttpClient,
    url: &'a Url,
    canonical_key: &'a str,
    dest_dir: &'a Path,
    fixed_dest_path: Option<&'a Path>,
    cached_disk_path: Option<&'a Path>,
    cached: Option<&'a CachedArtifactMeta>,
    cancel: &'a CancellationToken,
}

pub struct RangeDownloadEngine {
    scheduler: Arc<DownloadScheduler>,
    config: RangeDownloadConfig,
}

impl RangeDownloadEngine {
    pub fn new(scheduler: Arc<DownloadScheduler>, mut config: RangeDownloadConfig) -> Self {
        config.segment_size_bytes = config.segment_size_bytes.max(MIN_SEGMENT_SIZE_BYTES);
        Self { scheduler, config }
    }

    pub fn with_defaults() -> Self {
        Self::new(
            Arc::new(DownloadScheduler::default()),
            RangeDownloadConfig::default(),
        )
    }

    pub fn scheduler(&self) -> &Arc<DownloadScheduler> {
        &self.scheduler
    }

    pub fn config(&self) -> &RangeDownloadConfig {
        &self.config
    }

    pub async fn download_to_dir(
        &self,
        client: &CtfHttpClient,
        url: &Url,
        dest_dir: &Path,
        filename_override: Option<&str>,
        cached: Option<&CachedArtifactMeta>,
        cancel: &CancellationToken,
    ) -> CtfResult<DownloadedArtifact> {
        fs::create_dir_all(dest_dir)
            .map_err(|e| CtfError::io(format!("creating download dir {}", dest_dir.display()), e))?;

        let explicit_name = filename_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_filename(s, DEFAULT_MAX_FILENAME_BYTES));

        if let Some(name) = explicit_name {
            let dest_path = dest_dir.join(name);
            return self
                .download_to_path(client, url, &dest_path, cached, cancel)
                .await;
        }

        self.download_internal(client, url, dest_dir, None, cached, cancel)
            .await
    }

    pub async fn download_to_path(
        &self,
        client: &CtfHttpClient,
        url: &Url,
        dest_path: &Path,
        cached: Option<&CachedArtifactMeta>,
        cancel: &CancellationToken,
    ) -> CtfResult<DownloadedArtifact> {
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| CtfError::io(format!("creating parent dir {}", parent.display()), e))?;
        self.download_internal(client, url, parent, Some(dest_path), cached, cancel)
            .await
    }

    async fn download_internal(
        &self,
        client: &CtfHttpClient,
        url: &Url,
        dest_dir: &Path,
        fixed_dest_path: Option<&Path>,
        cached: Option<&CachedArtifactMeta>,
        cancel: &CancellationToken,
    ) -> CtfResult<DownloadedArtifact> {
        let canonical_key = canonical_url_key(url);
        let cached_disk_path = fixed_dest_path
            .map(Path::to_path_buf)
            .or_else(|| cached.and_then(|meta| meta.cached_path.clone()))
            .or_else(|| cached.and_then(|_| inferred_dest_path_from_url(dest_dir, url)));

        if let (Some(cand_path), Some(meta)) = (cached_disk_path.as_deref(), cached)
            && self.config.verify_mode == VerifyMode::Fast
            && let Some(art) = verify_cached_disk_file_async(
                cand_path.to_path_buf(),
                canonical_key.clone(),
                url.as_str().to_owned(),
                meta.clone(),
                VerifyMode::Fast,
            )
            .await?
        {
            return Ok(art);
        }

        if let SignedUrlStatus::Expired {
            provider,
            expires_at_unix,
            expired_secs_ago,
        } = SignedUrlInspector::inspect(url)
        {
            if let (Some(cand_path), Some(meta)) = (cached_disk_path.as_deref(), cached)
                && let Some(art) = verify_cached_disk_file_async(
                    cand_path.to_path_buf(),
                    canonical_key.clone(),
                    url.as_str().to_owned(),
                    meta.clone(),
                    VerifyMode::Strict,
                )
                .await?
            {
                return Ok(art);
            }
            return Err(CtfError::download(
                url.as_str(),
                format!(
                    "signed URL ({provider:?}) expired {expired_secs_ago}s ago at unix {expires_at_unix}; refresh attachment URL"
                ),
                false,
            ));
        }

        for restart_idx in 0..=MAX_ETAG_RESTARTS {
            let attempt_ctx = AttemptContext {
                client,
                url,
                canonical_key: &canonical_key,
                dest_dir,
                fixed_dest_path,
                cached_disk_path: cached_disk_path.as_deref(),
                cached,
                cancel,
            };
            match self.download_single_attempt(&attempt_ctx).await {
                Ok(artifact) => return Ok(artifact),
                Err(AttemptFailure::EtagMismatch) if restart_idx < MAX_ETAG_RESTARTS => {
                    continue;
                }
                Err(AttemptFailure::EtagMismatch | AttemptFailure::FallbackPlain) => {
                    return self
                        .download_plain_full_stream(
                            client,
                            url,
                            &canonical_key,
                            dest_dir,
                            fixed_dest_path,
                            cancel,
                        )
                        .await;
                }
                Err(AttemptFailure::Fatal(err)) => return Err(err),
            }
        }

        Err(CtfError::download(
            url.as_str(),
            "download retries exhausted",
            true,
        ))
    }

    async fn download_single_attempt(
        &self,
        ctx: &AttemptContext<'_>,
    ) -> Result<DownloadedArtifact, AttemptFailure> {
        let client = ctx.client;
        let url = ctx.url;
        let canonical_key = ctx.canonical_key;
        let dest_dir = ctx.dest_dir;
        let fixed_dest_path = ctx.fixed_dest_path;
        let cached_disk_path = ctx.cached_disk_path;
        let cached = ctx.cached;
        let cancel = ctx.cancel;

        let host = url.host_str().unwrap_or("unknown").to_ascii_lowercase();
        let seg_size = self.config.segment_size_bytes.max(MIN_SEGMENT_SIZE_BYTES);
        let seg0_end = seg_size.saturating_sub(1);

        let mut initial_resp_opt = None;
        let mut initial_permit_opt = None;

        for attempt in 0..=self.config.max_retries_per_segment {
            let permit = self
                .scheduler
                .acquire(&host, cancel)
                .await
                .map_err(AttemptFailure::Fatal)?;

            let mut req = SafeRequest::get(url.clone())
                .with_redirect_policy(RedirectPolicy::default())
                .with_max_retries(0)
                .with_header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

            if let Ok(range_val) = HeaderValue::from_str(&format!("bytes=0-{seg0_end}")) {
                req = req.with_header(RANGE, range_val);
            }

            if let (Some(dest_path), Some(meta)) = (cached_disk_path, cached)
                && dest_path.is_file()
            {
                if let Some(etag) = meta.etag.as_deref() {
                    if let Ok(val) = HeaderValue::from_str(etag) {
                        req = req.with_header(IF_NONE_MATCH, val);
                    }
                } else if let Some(lm) = meta.last_modified.as_deref()
                    && let Ok(val) = HeaderValue::from_str(lm)
                {
                    req = req.with_header(IF_MODIFIED_SINCE, val);
                }
            }

            let resp_res = client.send_stream(req).await;
            match resp_res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if status == 429 && attempt < self.config.max_retries_per_segment {
                        let wait = retry_after_with_jitter(parse_retry_after(resp.headers()), 2, 30);
                        drop(resp);
                        self.scheduler.record_rate_limit(&host, wait);
                        drop(permit);
                        self.scheduler
                            .sleep_backoff(wait, cancel)
                            .await
                            .map_err(AttemptFailure::Fatal)?;
                        continue;
                    }
                    if matches!(status, 500 | 502 | 503 | 504)
                        && attempt < self.config.max_retries_per_segment
                    {
                        drop(resp);
                        drop(permit);
                        let backoff = equal_jitter_delay(attempt, 250, 4_000);
                        self.scheduler
                            .sleep_backoff(backoff, cancel)
                            .await
                            .map_err(AttemptFailure::Fatal)?;
                        continue;
                    }
                    initial_resp_opt = Some(resp);
                    initial_permit_opt = Some(permit);
                    break;
                }
                Err(err) => {
                    drop(permit);
                    if err.retryable() && attempt < self.config.max_retries_per_segment {
                        let backoff = equal_jitter_delay(attempt, 250, 4_000);
                        self.scheduler
                            .sleep_backoff(backoff, cancel)
                            .await
                            .map_err(AttemptFailure::Fatal)?;
                        continue;
                    }
                    return Err(AttemptFailure::Fatal(err));
                }
            }
        }

        let Some(initial_resp) = initial_resp_opt else {
            return Err(AttemptFailure::Fatal(CtfError::download(
                url.as_str(),
                "failed to open initial download stream",
                true,
            )));
        };
        let initial_permit = initial_permit_opt;

        let status = initial_resp.status().as_u16();
        let headers = initial_resp.headers().clone();
        let final_url = initial_resp.url().clone();

        if status == 304 {
            drop(initial_resp);
            drop(initial_permit);
            if let (Some(dest_path), Some(meta)) = (cached_disk_path, cached)
                && let Some(art) = verify_cached_disk_file_async(
                    dest_path.to_path_buf(),
                    canonical_key.to_owned(),
                    final_url.as_str().to_owned(),
                    meta.clone(),
                    self.config.verify_mode,
                )
                .await
                .map_err(AttemptFailure::Fatal)?
            {
                return Ok(art);
            }
            return self
                .download_plain_full_stream(
                    client,
                    &final_url,
                    canonical_key,
                    dest_dir,
                    fixed_dest_path,
                    cancel,
                )
                .await
                .map_err(AttemptFailure::Fatal);
        }

        let dest_path = match fixed_dest_path {
            Some(p) => p.to_path_buf(),
            None => dest_dir.join(extract_filename_from_headers(&headers, &final_url)),
        };

        if status == 416 {
            let cr_hdr = headers
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            drop(initial_resp);
            drop(initial_permit);
            if let Ok(ContentRange::Unsatisfied { total: 0 }) = ContentRange::parse(cr_hdr) {
                return write_empty_artifact_async(
                    dest_path,
                    canonical_key.to_owned(),
                    final_url.as_str().to_owned(),
                    headers,
                )
                .await
                .map_err(AttemptFailure::Fatal);
            }
            return self
                .download_plain_full_stream(
                    client,
                    &final_url,
                    canonical_key,
                    dest_dir,
                    Some(&dest_path),
                    cancel,
                )
                .await
                .map_err(AttemptFailure::Fatal);
        }

        if status == 200 {
            let encoding = classify_content_encoding(&headers);
            let expected_len = parse_content_length(&headers);
            if encoding == ResponseContentEncoding::Identity
                && let Some(len) = expected_len
                && len > self.config.max_file_size_bytes
            {
                return Err(AttemptFailure::Fatal(CtfError::download(
                    final_url.as_str(),
                    format!(
                        "file size {len} exceeds maximum limit {}",
                        self.config.max_file_size_bytes
                    ),
                    false,
                )));
            }

            let part_path = make_part_path(&dest_path);
            let mut guard = PartFileGuard::new(part_path.clone());
            let file = Arc::new(
                create_part_file_async(part_path.clone(), None)
                    .await
                    .map_err(AttemptFailure::Fatal)?,
            );
            let hasher = Arc::new(Mutex::new(BoundedStreamingHasher::new(
                self.config.hasher_queue_budget_bytes,
            )));

            let stream_out = stream_http_200_to_file(
                Box::pin(initial_resp.bytes_stream()),
                &file,
                &hasher,
                &Stream200Params {
                    url_str: final_url.as_str(),
                    encoding,
                    max_file_size_bytes: self.config.max_file_size_bytes,
                },
                cancel,
            )
            .await
            .map_err(AttemptFailure::Fatal)?;

            drop(initial_permit);

            let (written_bytes, wire_bytes) = match stream_out {
                Stream200Outcome::Completed {
                    written_bytes,
                    wire_bytes,
                } => (written_bytes, wire_bytes),
                Stream200Outcome::StreamError(err) => {
                    if !matches!(err, CtfError::Cancelled { .. }) && err.retryable() {
                        return Err(AttemptFailure::FallbackPlain);
                    }
                    return Err(AttemptFailure::Fatal(err));
                }
            };

            if let Some(exp) = expected_len
                && wire_bytes != exp
            {
                return Err(AttemptFailure::FallbackPlain);
            }

            let blake3_hex = finalize_part_file_async(
                file,
                hasher,
                false,
                written_bytes,
                part_path,
                dest_path.clone(),
            )
            .await
            .map_err(AttemptFailure::Fatal)?;
            guard.disarm();

            return Ok(DownloadedArtifact {
                path: dest_path,
                canonical_url_key: canonical_key.to_owned(),
                final_url: final_url.as_str().to_owned(),
                size: written_bytes,
                blake3_hex,
                etag: header_string(&headers, ETAG),
                last_modified: header_string(&headers, LAST_MODIFIED),
                verified_from_cache: false,
            });
        }

        if status != 206 {
            return Err(AttemptFailure::Fatal(CtfError::download(
                final_url.as_str(),
                format!("unexpected HTTP status {status}"),
                matches!(status, 408 | 429 | 500..=599),
            )));
        }

        if has_non_identity_content_encoding(&headers) {
            drop(initial_resp);
            drop(initial_permit);
            return self
                .download_plain_full_stream(
                    client,
                    &final_url,
                    canonical_key,
                    dest_dir,
                    Some(&dest_path),
                    cancel,
                )
                .await
                .map_err(AttemptFailure::Fatal);
        }

        let cr_raw = headers
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                AttemptFailure::Fatal(CtfError::download(
                    final_url.as_str(),
                    "HTTP 206 response missing Content-Range header",
                    false,
                ))
            })?;

        let cr = ContentRange::parse(cr_raw).map_err(AttemptFailure::Fatal)?;
        let (seg0_start, seg0_actual_end, total_size) = match cr {
            ContentRange::Satisfied {
                start: 0,
                end,
                total: Some(total),
            } => (0u64, end, total),
            ContentRange::Satisfied {
                start: 0,
                total: None,
                ..
            } => {
                drop(initial_resp);
                drop(initial_permit);
                return self
                    .download_plain_full_stream(
                        client,
                        &final_url,
                        canonical_key,
                        dest_dir,
                        Some(&dest_path),
                        cancel,
                    )
                    .await
                    .map_err(AttemptFailure::Fatal);
            }
            _ => {
                return Err(AttemptFailure::Fatal(CtfError::download(
                    final_url.as_str(),
                    format!("invalid initial HTTP 206 Content-Range '{cr_raw}'"),
                    false,
                )));
            }
        };

        if total_size > self.config.max_file_size_bytes {
            return Err(AttemptFailure::Fatal(CtfError::download(
                final_url.as_str(),
                format!(
                    "file size {total_size} exceeds maximum limit {}",
                    self.config.max_file_size_bytes
                ),
                false,
            )));
        }

        let validator = RangeValidator::from_headers(&headers);
        let seg0_expected_len = cr.slice_len().ok_or_else(|| {
            AttemptFailure::Fatal(CtfError::download(
                final_url.as_str(),
                "invalid initial 206 slice length",
                false,
            ))
        })?;

        let is_complete_in_seg0 = seg0_actual_end.saturating_add(1) == total_size;
        if !is_complete_in_seg0 && !validator.is_strong_for_range() {
            drop(initial_resp);
            drop(initial_permit);
            return self
                .download_plain_full_stream(
                    client,
                    &final_url,
                    canonical_key,
                    dest_dir,
                    Some(&dest_path),
                    cancel,
                )
                .await
                .map_err(AttemptFailure::Fatal);
        }

        let part_path = make_part_path(&dest_path);
        let mut guard = PartFileGuard::new(part_path.clone());
        let file = create_part_file_async(part_path.clone(), Some(total_size))
            .await
            .map_err(AttemptFailure::Fatal)?;

        let shared_file = Arc::new(file);
        let shared_hasher = Arc::new(Mutex::new(BoundedStreamingHasher::new(
            self.config.hasher_queue_budget_bytes,
        )));
        let needs_full_rehash = Arc::new(AtomicBool::new(false));
        let seg_sink = SegmentSink {
            file: shared_file.clone(),
            hasher: shared_hasher.clone(),
            needs_full_rehash: needs_full_rehash.clone(),
        };

        let attempt_cancel = cancel.child_token();
        let etag_mismatch = Arc::new(AtomicBool::new(false));
        let fallback_plain = Arc::new(AtomicBool::new(false));
        let mut next_seg_cursor = if is_complete_in_seg0 {
            total_size
        } else {
            seg0_actual_end.saturating_add(1)
        };
        let has_remaining = next_seg_cursor < total_size;
        let use_parallel = has_remaining && total_size >= self.config.min_parallel_size_bytes;
        let max_in_flight = self.config.max_parallel_segments.max(1);
        let effective_seg_size = compute_adaptive_segment_size(
            total_size.saturating_sub(next_seg_cursor),
            seg_size,
            max_in_flight,
        );

        if !use_parallel {
            let seg0_res = stream_segment_bytes(
                Box::pin(initial_resp.bytes_stream()),
                final_url.as_str(),
                &seg_sink,
                seg0_start,
                seg0_expected_len,
                &attempt_cancel,
            )
            .await;
            drop(initial_permit);

            if let Err(err) = seg0_res {
                if fallback_plain.load(Ordering::SeqCst) {
                    return Err(AttemptFailure::FallbackPlain);
                }
                if etag_mismatch.load(Ordering::SeqCst) {
                    return Err(AttemptFailure::EtagMismatch);
                }
                if matches!(err, CtfError::Cancelled { .. }) || !err.retryable() {
                    return Err(AttemptFailure::Fatal(err));
                }
                fetch_range_segment(SegmentFetchParams {
                    client: client.clone(),
                    url: final_url.clone(),
                    scheduler: self.scheduler.clone(),
                    sink: seg_sink.clone(),
                    validator: validator.clone(),
                    start: seg0_start,
                    end: seg0_actual_end,
                    total_size,
                    max_retries: self.config.max_retries_per_segment,
                    cancel: attempt_cancel.clone(),
                    etag_mismatch: etag_mismatch.clone(),
                    fallback_plain: fallback_plain.clone(),
                })
                .await?;
            }

            while let Some((s_start, s_end)) =
                next_segment_range(&mut next_seg_cursor, total_size, effective_seg_size)
            {
                fetch_range_segment(SegmentFetchParams {
                    client: client.clone(),
                    url: final_url.clone(),
                    scheduler: self.scheduler.clone(),
                    sink: seg_sink.clone(),
                    validator: validator.clone(),
                    start: s_start,
                    end: s_end,
                    total_size,
                    max_retries: self.config.max_retries_per_segment,
                    cancel: attempt_cancel.clone(),
                    etag_mismatch: etag_mismatch.clone(),
                    fallback_plain: fallback_plain.clone(),
                })
                .await?;
            }
        } else {
            let mut join_set: JoinSet<Result<(), AttemptFailure>> = JoinSet::new();

            let seg0_client = client.clone();
            let seg0_url = final_url.clone();
            let seg0_scheduler = self.scheduler.clone();
            let seg0_sink = seg_sink.clone();
            let seg0_validator = validator.clone();
            let seg0_max_retries = self.config.max_retries_per_segment;
            let seg0_cancel = attempt_cancel.clone();
            let seg0_etag = etag_mismatch.clone();
            let seg0_fallback = fallback_plain.clone();
            join_set.spawn(async move {
                let res = stream_segment_bytes(
                    Box::pin(initial_resp.bytes_stream()),
                    seg0_url.as_str(),
                    &seg0_sink,
                    seg0_start,
                    seg0_expected_len,
                    &seg0_cancel,
                )
                .await;
                drop(initial_permit);
                match res {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        if seg0_fallback.load(Ordering::SeqCst) {
                            return Err(AttemptFailure::FallbackPlain);
                        }
                        if seg0_etag.load(Ordering::SeqCst) {
                            return Err(AttemptFailure::EtagMismatch);
                        }
                        if matches!(err, CtfError::Cancelled { .. }) || !err.retryable() {
                            return Err(AttemptFailure::Fatal(err));
                        }
                        fetch_range_segment(SegmentFetchParams {
                            client: seg0_client,
                            url: seg0_url,
                            scheduler: seg0_scheduler,
                            sink: seg0_sink,
                            validator: seg0_validator,
                            start: seg0_start,
                            end: seg0_actual_end,
                            total_size,
                            max_retries: seg0_max_retries,
                            cancel: seg0_cancel,
                            etag_mismatch: seg0_etag,
                            fallback_plain: seg0_fallback,
                        })
                        .await
                    }
                }
            });

            while join_set.len() < max_in_flight
                && let Some((s_start, s_end)) =
                    next_segment_range(&mut next_seg_cursor, total_size, effective_seg_size)
            {
                let params = SegmentFetchParams {
                    client: client.clone(),
                    url: final_url.clone(),
                    scheduler: self.scheduler.clone(),
                    sink: seg_sink.clone(),
                    validator: validator.clone(),
                    start: s_start,
                    end: s_end,
                    total_size,
                    max_retries: self.config.max_retries_per_segment,
                    cancel: attempt_cancel.clone(),
                    etag_mismatch: etag_mismatch.clone(),
                    fallback_plain: fallback_plain.clone(),
                };
                join_set.spawn(async move { fetch_range_segment(params).await });
            }

            let mut first_failure: Option<AttemptFailure> = None;
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(Ok(())) => {
                        if first_failure.is_none()
                            && !attempt_cancel.is_cancelled()
                            && !fallback_plain.load(Ordering::SeqCst)
                            && !etag_mismatch.load(Ordering::SeqCst)
                            && let Some((s_start, s_end)) = next_segment_range(
                                &mut next_seg_cursor,
                                total_size,
                                effective_seg_size,
                            )
                        {
                            let params = SegmentFetchParams {
                                client: client.clone(),
                                url: final_url.clone(),
                                scheduler: self.scheduler.clone(),
                                sink: seg_sink.clone(),
                                validator: validator.clone(),
                                start: s_start,
                                end: s_end,
                                total_size,
                                max_retries: self.config.max_retries_per_segment,
                                cancel: attempt_cancel.clone(),
                                etag_mismatch: etag_mismatch.clone(),
                                fallback_plain: fallback_plain.clone(),
                            };
                            join_set.spawn(async move { fetch_range_segment(params).await });
                        }
                    }
                    Ok(Err(fail)) => {
                        if first_failure.is_none() {
                            first_failure = Some(fail);
                        }
                        attempt_cancel.cancel();
                    }
                    Err(join_err) => {
                        if first_failure.is_none() {
                            first_failure = Some(AttemptFailure::Fatal(CtfError::internal(
                                format!("segment task join error: {join_err}"),
                            )));
                        }
                        attempt_cancel.cancel();
                    }
                }
            }
            if fallback_plain.load(Ordering::SeqCst) {
                return Err(AttemptFailure::FallbackPlain);
            }
            if etag_mismatch.load(Ordering::SeqCst) {
                return Err(AttemptFailure::EtagMismatch);
            }
            if let Some(fail) = first_failure {
                return Err(fail);
            }
        }

        drop(seg_sink);
        let rehash_needed = needs_full_rehash.load(Ordering::SeqCst);
        let blake3_hex = finalize_part_file_async(
            shared_file,
            shared_hasher,
            rehash_needed,
            total_size,
            part_path,
            dest_path.clone(),
        )
        .await
        .map_err(AttemptFailure::Fatal)?;
        guard.disarm();

        Ok(DownloadedArtifact {
            path: dest_path,
            canonical_url_key: canonical_key.to_owned(),
            final_url: final_url.as_str().to_owned(),
            size: total_size,
            blake3_hex,
            etag: header_string(&headers, ETAG),
            last_modified: header_string(&headers, LAST_MODIFIED),
            verified_from_cache: false,
        })
    }

    async fn download_plain_full_stream(
        &self,
        client: &CtfHttpClient,
        url: &Url,
        canonical_key: &str,
        dest_dir: &Path,
        fixed_dest_path: Option<&Path>,
        cancel: &CancellationToken,
    ) -> CtfResult<DownloadedArtifact> {
        let host = url.host_str().unwrap_or("unknown").to_ascii_lowercase();
        let mut last_err: Option<CtfError> = None;

        for attempt in 0..=self.config.max_retries_per_segment {
            let permit = self.scheduler.acquire(&host, cancel).await?;
            let req = SafeRequest::get(url.clone())
                .with_redirect_policy(RedirectPolicy::default())
                .with_max_retries(0)
                .with_header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

            let resp = match client.send_stream(req).await {
                Ok(r) => r,
                Err(err) => {
                    drop(permit);
                    if err.retryable() && attempt < self.config.max_retries_per_segment {
                        let backoff = equal_jitter_delay(attempt, 250, 4_000);
                        self.scheduler.sleep_backoff(backoff, cancel).await?;
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            };

            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let final_url = resp.url().clone();

            if status == 429 && attempt < self.config.max_retries_per_segment {
                let wait = retry_after_with_jitter(parse_retry_after(&headers), 2, 30);
                drop(resp);
                self.scheduler.record_rate_limit(&host, wait);
                drop(permit);
                self.scheduler.sleep_backoff(wait, cancel).await?;
                continue;
            }

            if matches!(status, 500 | 502 | 503 | 504)
                && attempt < self.config.max_retries_per_segment
            {
                drop(resp);
                drop(permit);
                let backoff = equal_jitter_delay(attempt, 250, 4_000);
                self.scheduler.sleep_backoff(backoff, cancel).await?;
                continue;
            }

            if status != 200 {
                return Err(CtfError::download(
                    final_url.as_str(),
                    format!("unexpected HTTP status {status} on full GET"),
                    false,
                ));
            }

            let dest_path = match fixed_dest_path {
                Some(p) => p.to_path_buf(),
                None => dest_dir.join(extract_filename_from_headers(&headers, &final_url)),
            };

            let encoding = classify_content_encoding(&headers);
            let expected_len = parse_content_length(&headers);
            if encoding == ResponseContentEncoding::Identity
                && let Some(len) = expected_len
                && len > self.config.max_file_size_bytes
            {
                return Err(CtfError::download(
                    final_url.as_str(),
                    format!(
                        "file size {len} exceeds maximum limit {}",
                        self.config.max_file_size_bytes
                    ),
                    false,
                ));
            }

            let part_path = make_part_path(&dest_path);
            let mut guard = PartFileGuard::new(part_path.clone());
            let file = Arc::new(create_part_file_async(part_path.clone(), None).await?);
            let hasher = Arc::new(Mutex::new(BoundedStreamingHasher::new(
                self.config.hasher_queue_budget_bytes,
            )));

            let stream_out = stream_http_200_to_file(
                Box::pin(resp.bytes_stream()),
                &file,
                &hasher,
                &Stream200Params {
                    url_str: final_url.as_str(),
                    encoding,
                    max_file_size_bytes: self.config.max_file_size_bytes,
                },
                cancel,
            )
            .await?;

            drop(permit);

            let (written_bytes, wire_bytes) = match stream_out {
                Stream200Outcome::Completed {
                    written_bytes,
                    wire_bytes,
                } => (written_bytes, wire_bytes),
                Stream200Outcome::StreamError(err) => {
                    if matches!(err, CtfError::Cancelled { .. }) {
                        return Err(err);
                    }
                    last_err = Some(err);
                    if attempt < self.config.max_retries_per_segment {
                        let backoff = equal_jitter_delay(attempt, 250, 4_000);
                        self.scheduler.sleep_backoff(backoff, cancel).await?;
                        continue;
                    }
                    return Err(last_err.unwrap_or_else(|| {
                        CtfError::download(final_url.as_str(), "stream interrupted", true)
                    }));
                }
            };

            if let Some(exp) = expected_len
                && wire_bytes != exp
            {
                if attempt < self.config.max_retries_per_segment {
                    let backoff = equal_jitter_delay(attempt, 250, 4_000);
                    self.scheduler.sleep_backoff(backoff, cancel).await?;
                    continue;
                }
                return Err(CtfError::download(
                    final_url.as_str(),
                    format!("truncated full download: got {wire_bytes} of {exp} bytes"),
                    true,
                ));
            }

            let blake3_hex = finalize_part_file_async(
                file,
                hasher,
                false,
                written_bytes,
                part_path,
                dest_path.clone(),
            )
            .await?;
            guard.disarm();

            return Ok(DownloadedArtifact {
                path: dest_path,
                canonical_url_key: canonical_key.to_owned(),
                final_url: final_url.as_str().to_owned(),
                size: written_bytes,
                blake3_hex,
                etag: header_string(&headers, ETAG),
                last_modified: header_string(&headers, LAST_MODIFIED),
                verified_from_cache: false,
            });
        }

        Err(last_err.unwrap_or_else(|| {
            CtfError::download(url.as_str(), "full stream download retries exhausted", true)
        }))
    }
}

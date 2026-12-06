use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult};
use ctf_net::client::{
    CtfHttpClient, RedirectPolicy, SafeRequest, equal_jitter_delay, retry_after_with_jitter,
};
use ctf_net::waf::parse_retry_after;
use dashmap::DashMap;
use futures_util::{Stream, StreamExt};
use http::header::{ACCEPT_ENCODING, CONTENT_RANGE, HeaderValue, IF_RANGE, RANGE};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::hasher::{BoundedStreamingHasher, write_all_at_file};
use super::headers::{ContentRange, RangeValidator, has_non_identity_content_encoding};

pub const MIN_SEGMENT_SIZE_BYTES: u64 = 64 * 1024;
pub const DEFAULT_SEGMENT_SIZE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_GLOBAL_CONCURRENCY: usize = 16;
pub const DEFAULT_PER_HOST_CONCURRENCY: usize = 4;
pub(super) const WRITE_COALESCE_BYTES: usize = 256 * 1024;
pub(super) const MAX_ADAPTIVE_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

struct HostGate {
    permits: Arc<Semaphore>,
    cooldown_until: Mutex<Option<Instant>>,
}

#[derive(Debug)]
pub struct DownloadPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    _host: tokio::sync::OwnedSemaphorePermit,
}

pub struct DownloadScheduler {
    global_permits: Arc<Semaphore>,
    per_host_limit: usize,
    host_gates: DashMap<String, Arc<HostGate>>,
}

impl Default for DownloadScheduler {
    fn default() -> Self {
        Self::new(DEFAULT_GLOBAL_CONCURRENCY, DEFAULT_PER_HOST_CONCURRENCY)
    }
}

impl DownloadScheduler {
    pub fn new(global_limit: usize, per_host_limit: usize) -> Self {
        Self {
            global_permits: Arc::new(Semaphore::new(global_limit.max(1))),
            per_host_limit: per_host_limit.max(1),
            host_gates: DashMap::new(),
        }
    }

    fn host_gate(&self, host: &str) -> Arc<HostGate> {
        let key = host.to_ascii_lowercase();
        self.host_gates
            .entry(key)
            .or_insert_with(|| {
                Arc::new(HostGate {
                    permits: Arc::new(Semaphore::new(self.per_host_limit)),
                    cooldown_until: Mutex::new(None),
                })
            })
            .clone()
    }

    pub fn record_rate_limit(&self, host: &str, delay: Duration) {
        let gate = self.host_gate(host);
        let now = Instant::now();
        let clamped_delay = delay.min(Duration::from_secs(3600));
        let Some(target) = now.checked_add(clamped_delay) else {
            return;
        };
        let mut guard = gate
            .cooldown_until
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let next = match *guard {
            Some(existing) if existing > target => existing,
            _ => target,
        };
        *guard = Some(next);
    }

    fn remaining_cooldown_for_gate(gate: &HostGate) -> Option<Duration> {
        let guard = gate
            .cooldown_until
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let deadline = (*guard)?;
        let now = Instant::now();
        if deadline > now {
            Some(deadline.saturating_duration_since(now))
        } else {
            None
        }
    }

    pub fn remaining_cooldown(&self, host: &str) -> Option<Duration> {
        let gate = self.host_gate(host);
        Self::remaining_cooldown_for_gate(&gate)
    }

    pub async fn sleep_backoff(
        &self,
        delay: Duration,
        cancel: &CancellationToken,
    ) -> CtfResult<()> {
        if delay.is_zero() {
            return Ok(());
        }
        tokio::select! {
            _ = cancel.cancelled() => Err(CtfError::cancelled("download cancelled during backoff")),
            _ = tokio::time::sleep(delay) => Ok(()),
        }
    }

    pub async fn acquire(
        &self,
        host: &str,
        cancel: &CancellationToken,
    ) -> CtfResult<DownloadPermit> {
        let gate = self.host_gate(host);

        loop {
            if let Some(wait) = Self::remaining_cooldown_for_gate(&gate) {
                self.sleep_backoff(wait, cancel).await?;
                continue;
            }

            let host_permit = tokio::select! {
                _ = cancel.cancelled() => return Err(CtfError::cancelled("download cancelled while waiting for host gate")),
                res = gate.permits.clone().acquire_owned() => {
                    res.map_err(|_| CtfError::internal("host download semaphore closed"))?
                }
            };

            let global_permit = tokio::select! {
                _ = cancel.cancelled() => return Err(CtfError::cancelled("download cancelled while waiting for global gate")),
                res = self.global_permits.clone().acquire_owned() => {
                    res.map_err(|_| CtfError::internal("global download semaphore closed"))?
                }
            };

            if let Some(wait) = Self::remaining_cooldown_for_gate(&gate) {
                drop(global_permit);
                drop(host_permit);
                self.sleep_backoff(wait, cancel).await?;
                continue;
            }

            return Ok(DownloadPermit {
                _global: global_permit,
                _host: host_permit,
            });
        }
    }
}

#[derive(Clone)]
pub(super) struct SegmentSink {
    pub(super) file: Arc<File>,
    pub(super) hasher: Arc<Mutex<BoundedStreamingHasher>>,
    pub(super) needs_full_rehash: Arc<AtomicBool>,
}

pub(super) struct SegmentFetchParams {
    pub(super) client: CtfHttpClient,
    pub(super) url: Url,
    pub(super) scheduler: Arc<DownloadScheduler>,
    pub(super) sink: SegmentSink,
    pub(super) validator: RangeValidator,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) total_size: u64,
    pub(super) max_retries: u32,
    pub(super) cancel: CancellationToken,
    pub(super) etag_mismatch: Arc<AtomicBool>,
    pub(super) fallback_plain: Arc<AtomicBool>,
}

pub(super) enum AttemptFailure {
    EtagMismatch,
    FallbackPlain,
    Fatal(CtfError),
}

pub(super) fn compute_adaptive_segment_size(
    remaining: u64,
    base_seg_size: u64,
    max_in_flight: usize,
) -> u64 {
    let seg_size = base_seg_size.max(MIN_SEGMENT_SIZE_BYTES);
    let target_max_segs = (max_in_flight.saturating_mul(8)).max(32) as u64;
    if remaining / seg_size > target_max_segs {
        remaining
            .div_ceil(target_max_segs)
            .next_power_of_two()
            .clamp(seg_size, MAX_ADAPTIVE_SEGMENT_BYTES)
    } else {
        seg_size
    }
}

pub(super) fn next_segment_range(
    cursor: &mut u64,
    total_size: u64,
    seg_size: u64,
) -> Option<(u64, u64)> {
    if *cursor >= total_size || total_size == 0 {
        return None;
    }
    let start = *cursor;
    let last_byte = total_size.saturating_sub(1);
    let end = start
        .saturating_add(seg_size.saturating_sub(1))
        .min(last_byte);
    *cursor = if end >= last_byte {
        total_size
    } else {
        end.saturating_add(1)
    };
    Some((start, end))
}

pub(super) async fn fetch_range_segment(params: SegmentFetchParams) -> Result<(), AttemptFailure> {
    let client = &params.client;
    let url = &params.url;
    let scheduler = &params.scheduler;
    let sink = &params.sink;
    let validator = &params.validator;
    let start = params.start;
    let end = params.end;
    let total_size = params.total_size;
    let max_retries = params.max_retries;
    let cancel = &params.cancel;
    let etag_mismatch = &params.etag_mismatch;
    let fallback_plain = &params.fallback_plain;

    let host = url.host_str().unwrap_or("unknown").to_ascii_lowercase();
    let expected_slice = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| AttemptFailure::Fatal(CtfError::internal("segment range overflow")))?;

    for attempt in 0..=max_retries {
        if cancel.is_cancelled() {
            if fallback_plain.load(Ordering::SeqCst) {
                return Err(AttemptFailure::FallbackPlain);
            }
            if etag_mismatch.load(Ordering::SeqCst) {
                return Err(AttemptFailure::EtagMismatch);
            }
            return Err(AttemptFailure::Fatal(CtfError::cancelled("segment cancelled")));
        }

        let permit = scheduler
            .acquire(&host, cancel)
            .await
            .map_err(AttemptFailure::Fatal)?;

        let mut req = SafeRequest::get(url.clone())
            .with_redirect_policy(RedirectPolicy::default())
            .with_max_retries(0)
            .with_header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

        if let Ok(val) = HeaderValue::from_str(&format!("bytes={start}-{end}")) {
            req = req.with_header(RANGE, val);
        }
        if let Some(if_range) = validator.if_range_value()
            && let Ok(val) = HeaderValue::from_str(if_range)
        {
            req = req.with_header(IF_RANGE, val);
        }

        let resp = match client.send_stream(req).await {
            Ok(r) => r,
            Err(err) => {
                drop(permit);
                if err.retryable() && attempt < max_retries {
                    let backoff = equal_jitter_delay(attempt, 250, 4_000);
                    scheduler
                        .sleep_backoff(backoff, cancel)
                        .await
                        .map_err(AttemptFailure::Fatal)?;
                    continue;
                }
                return Err(AttemptFailure::Fatal(err));
            }
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();

        if status == 429 && attempt < max_retries {
            let wait = retry_after_with_jitter(parse_retry_after(&headers), 2, 30);
            drop(resp);
            scheduler.record_rate_limit(&host, wait);
            drop(permit);
            scheduler
                .sleep_backoff(wait, cancel)
                .await
                .map_err(AttemptFailure::Fatal)?;
            continue;
        }

        if matches!(status, 500 | 502 | 503 | 504) && attempt < max_retries {
            drop(resp);
            drop(permit);
            let backoff = equal_jitter_delay(attempt, 250, 4_000);
            scheduler
                .sleep_backoff(backoff, cancel)
                .await
                .map_err(AttemptFailure::Fatal)?;
            continue;
        }

        if status == 200 || !validator.matches_response(&headers) {
            drop(resp);
            drop(permit);
            etag_mismatch.store(true, Ordering::SeqCst);
            cancel.cancel();
            return Err(AttemptFailure::EtagMismatch);
        }

        if status != 206 {
            return Err(AttemptFailure::Fatal(CtfError::download(
                url.as_str(),
                format!("segment {start}-{end} received unexpected HTTP {status}"),
                false,
            )));
        }

        if has_non_identity_content_encoding(&headers) {
            drop(resp);
            drop(permit);
            fallback_plain.store(true, Ordering::SeqCst);
            cancel.cancel();
            return Err(AttemptFailure::FallbackPlain);
        }

        let cr_raw = headers
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let cr = ContentRange::parse(cr_raw).map_err(AttemptFailure::Fatal)?;
        if !cr.matches_slice(start, end, Some(total_size)) {
            if cr.total_len() != Some(total_size) {
                drop(resp);
                drop(permit);
                etag_mismatch.store(true, Ordering::SeqCst);
                cancel.cancel();
                return Err(AttemptFailure::EtagMismatch);
            }
            return Err(AttemptFailure::Fatal(CtfError::download(
                url.as_str(),
                format!("segment {start}-{end} Content-Range mismatch: '{cr_raw}'"),
                false,
            )));
        }

        let stream_res = stream_segment_bytes(
            Box::pin(resp.bytes_stream()),
            url.as_str(),
            sink,
            start,
            expected_slice,
            cancel,
        )
        .await;
        drop(permit);

        match stream_res {
            Ok(()) => return Ok(()),
            Err(err) => {
                if fallback_plain.load(Ordering::SeqCst) {
                    return Err(AttemptFailure::FallbackPlain);
                }
                if etag_mismatch.load(Ordering::SeqCst) {
                    return Err(AttemptFailure::EtagMismatch);
                }
                if err.retryable() && attempt < max_retries {
                    let backoff = equal_jitter_delay(attempt, 250, 4_000);
                    scheduler
                        .sleep_backoff(backoff, cancel)
                        .await
                        .map_err(AttemptFailure::Fatal)?;
                    continue;
                }
                return Err(AttemptFailure::Fatal(err));
            }
        }
    }

    Err(AttemptFailure::Fatal(CtfError::download(
        url.as_str(),
        format!("segment {start}-{end} exhausted retries"),
        true,
    )))
}

async fn flush_segment_batch(sink: &SegmentSink, write_offset: u64, data: Bytes) -> CtfResult<()> {
    let file_cl = sink.file.clone();
    let hasher_cl = sink.hasher.clone();
    let needs_rehash_cl = sink.needs_full_rehash.clone();
    tokio::task::spawn_blocking(move || -> CtfResult<()> {
        write_all_at_file(&file_cl, write_offset, &data)?;
        if !needs_rehash_cl.load(Ordering::Acquire) {
            let mut hasher = hasher_cl.lock().unwrap_or_else(|p| p.into_inner());
            hasher.push_chunk(write_offset, data, Some(&file_cl))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| CtfError::internal(format!("segment write worker failed: {e}")))?
}

pub(super) async fn stream_segment_bytes<S, E>(
    stream: S,
    url_str: &str,
    sink: &SegmentSink,
    seg_start: u64,
    expected_slice: u64,
    cancel: &CancellationToken,
) -> CtfResult<()>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let mut stream = stream;
    let mut bytes_written_this_resp = 0u64;
    let mut pending = BytesMut::with_capacity(
        usize::try_from(expected_slice)
            .unwrap_or(WRITE_COALESCE_BYTES)
            .min(WRITE_COALESCE_BYTES),
    );
    let mut pending_offset = seg_start;

    loop {
        let chunk = match next_stream_chunk(&mut stream, cancel).await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(err) => {
                if bytes_written_this_resp > 0 {
                    sink.needs_full_rehash.store(true, Ordering::SeqCst);
                }
                return Err(err);
            }
        };
        let next_written = bytes_written_this_resp.saturating_add(chunk.len() as u64);
        if next_written > expected_slice {
            if bytes_written_this_resp > 0 {
                sink.needs_full_rehash.store(true, Ordering::SeqCst);
            }
            return Err(CtfError::download(
                url_str,
                format!(
                    "HTTP 206 overflow: received {next_written} bytes for expected {expected_slice} byte slice"
                ),
                false,
            ));
        }
        if pending.is_empty() {
            pending_offset = seg_start.saturating_add(bytes_written_this_resp);
        }
        pending.extend_from_slice(&chunk);
        bytes_written_this_resp = next_written;
        if pending.len() >= WRITE_COALESCE_BYTES {
            flush_segment_batch(sink, pending_offset, pending.split().freeze()).await?;
            pending_offset = seg_start.saturating_add(bytes_written_this_resp);
        }
    }

    if bytes_written_this_resp != expected_slice {
        if bytes_written_this_resp > 0 {
            sink.needs_full_rehash.store(true, Ordering::SeqCst);
        }
        return Err(CtfError::download(
            url_str,
            format!(
                "incomplete HTTP 206 segment: wrote {bytes_written_this_resp} of {expected_slice} bytes"
            ),
            true,
        ));
    }

    if !pending.is_empty() {
        flush_segment_batch(sink, pending_offset, pending.split().freeze()).await?;
    }

    Ok(())
}

pub(super) async fn next_stream_chunk<S, E>(
    stream: &mut S,
    cancel: &CancellationToken,
) -> CtfResult<Option<Bytes>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    tokio::select! {
        _ = cancel.cancelled() => Err(CtfError::cancelled("download stream cancelled")),
        next_item = stream.next() => match next_item {
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(err)) => Err(CtfError::network(format!("stream read error: {err}"), None, true)),
            None => Ok(None),
        }
    }
}

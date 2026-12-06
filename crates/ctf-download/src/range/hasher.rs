use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{DEFAULT_MAX_FILENAME_BYTES, sanitize_filename};
use ctf_storage::atomic::{AtomicFile, MODE_PUBLIC, SyncPolicy};
use flate2::write::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use futures_util::Stream;
use http::HeaderMap;
use http::header::{ETAG, LAST_MODIFIED};
use tokio_util::sync::CancellationToken;
use url::Url;

#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
#[cfg(all(not(unix), not(windows)))]
use std::io::{Read, Seek, SeekFrom, Write};

use super::headers::{ResponseContentEncoding, header_string, percent_decode_utf8};
use super::scheduler::{WRITE_COALESCE_BYTES, next_stream_chunk};
use super::{CachedArtifactMeta, DownloadedArtifact, VerifyMode};

pub const DEFAULT_HASH_QUEUE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const PREAD_CHUNK_BYTES: usize = 64 * 1024;
pub(super) const MAX_PART_FILENAME_BYTES: usize = 255;

static PART_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(all(not(unix), not(windows)))]
static FALLBACK_IO_LOCK: Mutex<()> = Mutex::new(());

pub struct BoundedStreamingHasher {
    hasher: blake3::Hasher,
    hashed_until: u64,
    reorder_queue: BTreeMap<u64, Bytes>,
    queued_bytes: usize,
    queue_budget_bytes: usize,
    disk_completed_spans: BTreeMap<u64, u64>,
    pread_buf: Vec<u8>,
}

impl Default for BoundedStreamingHasher {
    fn default() -> Self {
        Self::new(DEFAULT_HASH_QUEUE_BUDGET_BYTES)
    }
}

impl BoundedStreamingHasher {
    pub fn new(queue_budget_bytes: usize) -> Self {
        Self {
            hasher: blake3::Hasher::new(),
            hashed_until: 0,
            reorder_queue: BTreeMap::new(),
            queued_bytes: 0,
            queue_budget_bytes,
            disk_completed_spans: BTreeMap::new(),
            pread_buf: Vec::new(),
        }
    }

    pub const fn hashed_until(&self) -> u64 {
        self.hashed_until
    }

    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub const fn queue_budget_bytes(&self) -> usize {
        self.queue_budget_bytes
    }

    pub fn spilled_span_count(&self) -> usize {
        self.disk_completed_spans.len()
    }

    pub fn push_in_order_slice(
        &mut self,
        offset: u64,
        data: &[u8],
        part_file: Option<&File>,
    ) -> CtfResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if offset == self.hashed_until {
            self.hasher.update(data);
            self.hashed_until = offset.saturating_add(data.len() as u64);
            self.drain_ready(part_file)?;
            return Ok(());
        }
        self.push_chunk(offset, Bytes::copy_from_slice(data), part_file)
    }

    pub fn push_chunk(
        &mut self,
        offset: u64,
        data: Bytes,
        part_file: Option<&File>,
    ) -> CtfResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| CtfError::internal("chunk offset overflow in streaming hasher"))?;

        if end <= self.hashed_until {
            return Ok(());
        }

        let (eff_offset, eff_data) = if offset < self.hashed_until {
            let skip = usize::try_from(self.hashed_until - offset)
                .map_err(|_| CtfError::internal("chunk slice offset overflow"))?;
            if skip >= data.len() {
                return Ok(());
            }
            (self.hashed_until, data.slice(skip..))
        } else {
            (offset, data)
        };

        if eff_offset == self.hashed_until {
            self.hasher.update(&eff_data);
            self.hashed_until = eff_offset.saturating_add(eff_data.len() as u64);
            self.drain_ready(part_file)?;
            return Ok(());
        }

        if eff_data.len() <= self.queue_budget_bytes {
            self.insert_queued_chunk(eff_offset, eff_data);
        } else {
            let eff_end = eff_offset.saturating_add(eff_data.len() as u64);
            self.record_disk_span(eff_offset, eff_end);
        }

        while self.queued_bytes > self.queue_budget_bytes {
            let Some((far_offset, far_bytes)) = self.reorder_queue.pop_last() else {
                break;
            };
            self.queued_bytes = self.queued_bytes.saturating_sub(far_bytes.len());
            let far_end = far_offset.saturating_add(far_bytes.len() as u64);
            self.record_disk_span(far_offset, far_end);
        }

        self.drain_ready(part_file)
    }

    pub fn finalize(
        &mut self,
        expected_size: Option<u64>,
        part_file: Option<&File>,
    ) -> CtfResult<String> {
        self.drain_ready(part_file)?;
        if let Some(expected) = expected_size
            && self.hashed_until != expected
        {
            return Err(CtfError::internal(format!(
                "streaming hasher incomplete: hashed {} of {} bytes",
                self.hashed_until, expected
            )));
        }
        Ok(self.hasher.finalize().to_hex().to_string())
    }

    fn insert_queued_chunk(&mut self, offset: u64, data: Bytes) {
        if let Some(existing) = self.reorder_queue.get(&offset) {
            if existing.len() >= data.len() {
                return;
            }
            let old_len = existing.len();
            self.queued_bytes = self.queued_bytes.saturating_sub(old_len);
        }
        self.queued_bytes = self.queued_bytes.saturating_add(data.len());
        self.reorder_queue.insert(offset, data);
    }

    fn record_disk_span(&mut self, mut start: u64, mut end: u64) {
        if end <= start {
            return;
        }
        if let Some((&prev_start, &prev_end)) = self.disk_completed_spans.range(..=start).next_back()
            && prev_end >= start
        {
            start = prev_start;
            if prev_end > end {
                end = prev_end;
            }
            self.disk_completed_spans.remove(&prev_start);
        }

        let to_merge: Vec<(u64, u64)> = self
            .disk_completed_spans
            .range(start..=end)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in to_merge {
            self.disk_completed_spans.remove(&s);
            if e > end {
                end = e;
            }
        }

        self.disk_completed_spans.insert(start, end);
    }

    fn drain_ready(&mut self, part_file: Option<&File>) -> CtfResult<()> {
        loop {
            let next_mem = self.reorder_queue.first_key_value().map(|(&k, _)| k);
            if let Some(start) = next_mem
                && start <= self.hashed_until
                && let Some((_, chunk)) = self.reorder_queue.pop_first()
            {
                self.queued_bytes = self.queued_bytes.saturating_sub(chunk.len());
                let end = start.saturating_add(chunk.len() as u64);
                if end > self.hashed_until {
                    let skip = usize::try_from(self.hashed_until - start)
                        .map_err(|_| CtfError::internal("mem drain skip overflow"))?;
                    if let Some(slice) = chunk.get(skip..) {
                        self.hasher.update(slice);
                        self.hashed_until = end;
                    }
                }
                continue;
            }

            let next_disk = self
                .disk_completed_spans
                .first_key_value()
                .map(|(&s, &e)| (s, e));
            if let Some((start, end)) = next_disk
                && start <= self.hashed_until
            {
                if end <= self.hashed_until {
                    self.disk_completed_spans.remove(&start);
                    continue;
                }
                let Some(file) = part_file else {
                    break;
                };
                self.disk_completed_spans.remove(&start);
                let mut cursor = self.hashed_until;
                if self.pread_buf.len() < PREAD_CHUNK_BYTES {
                    self.pread_buf.resize(PREAD_CHUNK_BYTES, 0);
                }
                while cursor < end {
                    let remain = usize::try_from(end - cursor)
                        .unwrap_or(PREAD_CHUNK_BYTES)
                        .min(self.pread_buf.len());
                    let Some(slice) = self.pread_buf.get_mut(..remain) else {
                        break;
                    };
                    read_exact_at_file(file, cursor, slice)?;
                    self.hasher.update(slice);
                    cursor = cursor.saturating_add(remain as u64);
                }
                self.hashed_until = end;
                continue;
            }

            break;
        }
        Ok(())
    }
}

pub(super) struct PartFileGuard {
    path: PathBuf,
    armed: bool,
}

impl PartFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) struct Stream200Params<'a> {
    pub(super) url_str: &'a str,
    pub(super) encoding: ResponseContentEncoding,
    pub(super) max_file_size_bytes: u64,
}

pub(super) enum Stream200Outcome {
    Completed {
        written_bytes: u64,
        wire_bytes: u64,
    },
    StreamError(CtfError),
}

struct BoundedPartSink {
    file: Arc<File>,
    hasher: Arc<Mutex<BoundedStreamingHasher>>,
    offset: u64,
    max_size: u64,
    url_str: String,
    limit_exceeded: bool,
}

impl io::Write for BoundedPartSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let next_offset = self.offset.saturating_add(buf.len() as u64);
        if next_offset > self.max_size {
            self.limit_exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "stream for {} exceeded maximum file size limit {}",
                    self.url_str, self.max_size
                ),
            ));
        }
        write_all_at_file(&self.file, self.offset, buf)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut hasher = self.hasher.lock().unwrap_or_else(|p| p.into_inner());
        hasher
            .push_in_order_slice(self.offset, buf, Some(&self.file))
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.offset = next_offset;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) async fn create_part_file_async(
    part_path: PathBuf,
    prealloc_size: Option<u64>,
) -> CtfResult<File> {
    tokio::task::spawn_blocking(move || -> CtfResult<File> {
        let file = create_part_file(&part_path)?;
        if let Some(total) = prealloc_size {
            file.set_len(total)
                .map_err(|e| CtfError::io("preallocating .part file", e))?;
        }
        Ok(file)
    })
    .await
    .map_err(|e| CtfError::internal(format!("part file create worker failed: {e}")))?
}

pub(super) async fn finalize_part_file_async(
    file: Arc<File>,
    hasher: Arc<Mutex<BoundedStreamingHasher>>,
    needs_full_rehash: bool,
    expected_size: u64,
    part_path: PathBuf,
    dest_path: PathBuf,
) -> CtfResult<String> {
    tokio::task::spawn_blocking(move || -> CtfResult<String> {
        let hex = if needs_full_rehash {
            drop(file);
            compute_file_blake3(&part_path)?
        } else {
            let mut guard_hasher = hasher.lock().unwrap_or_else(|p| p.into_inner());
            let computed = guard_hasher.finalize(Some(expected_size), Some(&file))?;
            drop(guard_hasher);
            drop(file);
            computed
        };
        commit_part_file(&part_path, &dest_path)?;
        Ok(hex)
    })
    .await
    .map_err(|e| CtfError::internal(format!("part file finalize worker failed: {e}")))?
}

pub(super) async fn verify_cached_disk_file_async(
    dest_path: PathBuf,
    canonical_key: String,
    final_url: String,
    meta: CachedArtifactMeta,
    verify_mode: VerifyMode,
) -> CtfResult<Option<DownloadedArtifact>> {
    tokio::task::spawn_blocking(move || {
        verify_cached_disk_file(&dest_path, &canonical_key, &final_url, &meta, verify_mode)
    })
    .await
    .map_err(|e| CtfError::internal(format!("cache verify worker failed: {e}")))?
}

pub(super) async fn write_empty_artifact_async(
    dest_path: PathBuf,
    canonical_key: String,
    final_url: String,
    headers: HeaderMap,
) -> CtfResult<DownloadedArtifact> {
    tokio::task::spawn_blocking(move || {
        write_empty_artifact(&dest_path, &canonical_key, &final_url, &headers)
    })
    .await
    .map_err(|e| CtfError::internal(format!("empty artifact worker failed: {e}")))?
}

pub(super) async fn stream_http_200_to_file<S, E>(
    mut stream: S,
    file: &Arc<File>,
    hasher: &Arc<Mutex<BoundedStreamingHasher>>,
    params: &Stream200Params<'_>,
    cancel: &CancellationToken,
) -> CtfResult<Stream200Outcome>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    match &params.encoding {
        ResponseContentEncoding::Unsupported(enc) => Err(CtfError::download(
            params.url_str,
            format!(
                "server returned unsupported Content-Encoding '{enc}' despite Accept-Encoding: identity"
            ),
            false,
        )),
        ResponseContentEncoding::Identity => {
            let mut offset = 0u64;
            let mut pending = BytesMut::with_capacity(WRITE_COALESCE_BYTES);
            let mut pending_offset = 0u64;
            loop {
                let chunk = match next_stream_chunk(&mut stream, cancel).await {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        if !pending.is_empty() {
                            flush_http_200_batch(
                                file,
                                hasher,
                                pending_offset,
                                pending.split().freeze(),
                            )
                            .await?;
                        }
                        return Ok(Stream200Outcome::Completed {
                            written_bytes: offset,
                            wire_bytes: offset,
                        });
                    }
                    Err(err) => return Ok(Stream200Outcome::StreamError(err)),
                };
                let next_offset = offset.saturating_add(chunk.len() as u64);
                if next_offset > params.max_file_size_bytes {
                    return Err(CtfError::download(
                        params.url_str,
                        format!(
                            "stream exceeded maximum file size limit {}",
                            params.max_file_size_bytes
                        ),
                        false,
                    ));
                }
                if pending.is_empty() {
                    pending_offset = offset;
                }
                pending.extend_from_slice(&chunk);
                offset = next_offset;
                if pending.len() >= WRITE_COALESCE_BYTES {
                    flush_http_200_batch(file, hasher, pending_offset, pending.split().freeze())
                        .await?;
                    pending_offset = offset;
                }
            }
        }
        ResponseContentEncoding::Gzip => {
            let sink = BoundedPartSink {
                file: file.clone(),
                hasher: hasher.clone(),
                offset: 0,
                max_size: params.max_file_size_bytes,
                url_str: params.url_str.to_owned(),
                limit_exceeded: false,
            };
            let mut decoder = MultiGzDecoder::new(sink);
            let wire_cap = params.max_file_size_bytes.saturating_add(1024 * 1024);
            let mut wire_bytes = 0u64;
            let mut pending = BytesMut::with_capacity(WRITE_COALESCE_BYTES);
            loop {
                let maybe_chunk = match next_stream_chunk(&mut stream, cancel).await {
                    Ok(c) => c,
                    Err(err) => return Ok(Stream200Outcome::StreamError(err)),
                };
                if let Some(ref chunk) = maybe_chunk {
                    wire_bytes = wire_bytes.saturating_add(chunk.len() as u64);
                    if wire_bytes > wire_cap {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "encoded stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    pending.extend_from_slice(chunk);
                    if pending.len() < WRITE_COALESCE_BYTES {
                        continue;
                    }
                } else if pending.is_empty() {
                    break;
                }
                let batch = pending.split().freeze();
                let (returned_decoder, write_res) = tokio::task::spawn_blocking(move || {
                    let res = io::Write::write_all(&mut decoder, &batch);
                    (decoder, res)
                })
                .await
                .map_err(|e| CtfError::internal(format!("gzip decode worker failed: {e}")))?;
                decoder = returned_decoder;
                if let Err(err) = write_res {
                    if decoder.get_ref().limit_exceeded {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    return Err(CtfError::download(
                        params.url_str,
                        format!("failed decoding gzip response stream: {err}"),
                        false,
                    ));
                }
                if maybe_chunk.is_none() {
                    break;
                }
            }
            let finished = tokio::task::spawn_blocking(move || decoder.finish())
                .await
                .map_err(|e| CtfError::internal(format!("gzip finish worker failed: {e}")))?
                .map_err(|err| {
                    CtfError::download(
                        params.url_str,
                        format!("failed finalizing gzip response stream: {err}"),
                        false,
                    )
                })?;
            Ok(Stream200Outcome::Completed {
                written_bytes: finished.offset,
                wire_bytes,
            })
        }
        ResponseContentEncoding::Deflate => {
            enum DeflateWriter {
                Zlib(ZlibDecoder<BoundedPartSink>),
                Raw(DeflateDecoder<BoundedPartSink>),
            }

            let make_sink = || BoundedPartSink {
                file: file.clone(),
                hasher: hasher.clone(),
                offset: 0,
                max_size: params.max_file_size_bytes,
                url_str: params.url_str.to_owned(),
                limit_exceeded: false,
            };
            let mut decoder = DeflateWriter::Zlib(ZlibDecoder::new(make_sink()));
            let wire_cap = params.max_file_size_bytes.saturating_add(1024 * 1024);
            let mut wire_bytes = 0u64;
            let mut pending = BytesMut::with_capacity(WRITE_COALESCE_BYTES);
            let mut first_batch = true;
            loop {
                let maybe_chunk = match next_stream_chunk(&mut stream, cancel).await {
                    Ok(c) => c,
                    Err(err) => return Ok(Stream200Outcome::StreamError(err)),
                };
                if let Some(ref chunk) = maybe_chunk {
                    wire_bytes = wire_bytes.saturating_add(chunk.len() as u64);
                    if wire_bytes > wire_cap {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "encoded stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    pending.extend_from_slice(chunk);
                    if pending.len() < WRITE_COALESCE_BYTES {
                        continue;
                    }
                } else if pending.is_empty() {
                    break;
                }
                let batch = pending.split().freeze();
                let allow_raw_fallback = first_batch;
                first_batch = false;
                let fallback_sink = if allow_raw_fallback {
                    Some(make_sink())
                } else {
                    None
                };
                let (returned_decoder, write_res) = tokio::task::spawn_blocking(move || match decoder {
                    DeflateWriter::Zlib(mut dec) => {
                        let res = io::Write::write_all(&mut dec, &batch);
                        if res.is_err()
                            && allow_raw_fallback
                            && !dec.get_ref().limit_exceeded
                            && dec.get_ref().offset == 0
                            && let Some(raw_sink) = fallback_sink
                        {
                            let mut raw_dec = DeflateDecoder::new(raw_sink);
                            let raw_res = io::Write::write_all(&mut raw_dec, &batch);
                            return (DeflateWriter::Raw(raw_dec), raw_res);
                        }
                        (DeflateWriter::Zlib(dec), res)
                    }
                    DeflateWriter::Raw(mut dec) => {
                        let res = io::Write::write_all(&mut dec, &batch);
                        (DeflateWriter::Raw(dec), res)
                    }
                })
                .await
                .map_err(|e| CtfError::internal(format!("deflate decode worker failed: {e}")))?;
                decoder = returned_decoder;
                if let Err(err) = write_res {
                    let exceeded = match &decoder {
                        DeflateWriter::Zlib(dec) => dec.get_ref().limit_exceeded,
                        DeflateWriter::Raw(dec) => dec.get_ref().limit_exceeded,
                    };
                    if exceeded {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    return Err(CtfError::download(
                        params.url_str,
                        format!("failed decoding deflate response stream: {err}"),
                        false,
                    ));
                }
                if maybe_chunk.is_none() {
                    break;
                }
            }
            let finished = tokio::task::spawn_blocking(move || match decoder {
                DeflateWriter::Zlib(dec) => dec.finish(),
                DeflateWriter::Raw(dec) => dec.finish(),
            })
            .await
            .map_err(|e| CtfError::internal(format!("deflate finish worker failed: {e}")))?
            .map_err(|err| {
                CtfError::download(
                    params.url_str,
                    format!("failed finalizing deflate response stream: {err}"),
                    false,
                )
            })?;
            Ok(Stream200Outcome::Completed {
                written_bytes: finished.offset,
                wire_bytes,
            })
        }
        ResponseContentEncoding::Zstd => {
            let sink = BoundedPartSink {
                file: file.clone(),
                hasher: hasher.clone(),
                offset: 0,
                max_size: params.max_file_size_bytes,
                url_str: params.url_str.to_owned(),
                limit_exceeded: false,
            };
            let mut decoder = zstd::stream::write::Decoder::new(sink).map_err(|err| {
                CtfError::download(
                    params.url_str,
                    format!("initializing zstd response decoder: {err}"),
                    false,
                )
            })?;
            let _ = decoder.window_log_max(27);
            let wire_cap = params.max_file_size_bytes.saturating_add(1024 * 1024);
            let mut wire_bytes = 0u64;
            let mut pending = BytesMut::with_capacity(WRITE_COALESCE_BYTES);
            loop {
                let maybe_chunk = match next_stream_chunk(&mut stream, cancel).await {
                    Ok(c) => c,
                    Err(err) => return Ok(Stream200Outcome::StreamError(err)),
                };
                if let Some(ref chunk) = maybe_chunk {
                    wire_bytes = wire_bytes.saturating_add(chunk.len() as u64);
                    if wire_bytes > wire_cap {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "encoded stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    pending.extend_from_slice(chunk);
                    if pending.len() < WRITE_COALESCE_BYTES {
                        continue;
                    }
                } else if pending.is_empty() {
                    break;
                }
                let batch = pending.split().freeze();
                let (returned_decoder, write_res) = tokio::task::spawn_blocking(move || {
                    let res = io::Write::write_all(&mut decoder, &batch);
                    (decoder, res)
                })
                .await
                .map_err(|e| CtfError::internal(format!("zstd decode worker failed: {e}")))?;
                decoder = returned_decoder;
                if let Err(err) = write_res {
                    if decoder.get_ref().limit_exceeded {
                        return Err(CtfError::download(
                            params.url_str,
                            format!(
                                "stream exceeded maximum file size limit {}",
                                params.max_file_size_bytes
                            ),
                            false,
                        ));
                    }
                    return Err(CtfError::download(
                        params.url_str,
                        format!("failed decoding zstd response stream: {err}"),
                        false,
                    ));
                }
                if maybe_chunk.is_none() {
                    break;
                }
            }
            let finished = tokio::task::spawn_blocking(move || decoder.finish())
                .await
                .map_err(|e| CtfError::internal(format!("zstd finish worker failed: {e}")))?
                .map_err(|err| {
                    CtfError::download(
                        params.url_str,
                        format!("failed finalizing zstd response stream: {err}"),
                        false,
                    )
                })?;
            Ok(Stream200Outcome::Completed {
                written_bytes: finished.offset,
                wire_bytes,
            })
        }
    }
}

async fn flush_http_200_batch(
    file: &Arc<File>,
    hasher: &Arc<Mutex<BoundedStreamingHasher>>,
    write_offset: u64,
    data: Bytes,
) -> CtfResult<()> {
    let file_cl = file.clone();
    let hasher_cl = hasher.clone();
    tokio::task::spawn_blocking(move || -> CtfResult<()> {
        write_all_at_file(&file_cl, write_offset, &data)?;
        let mut h = hasher_cl.lock().unwrap_or_else(|p| p.into_inner());
        h.push_chunk(write_offset, data, Some(&file_cl))?;
        Ok(())
    })
    .await
    .map_err(|e| CtfError::internal(format!("http 200 write worker failed: {e}")))?
}

fn verify_cached_disk_file(
    dest_path: &Path,
    canonical_key: &str,
    final_url: &str,
    meta: &CachedArtifactMeta,
    verify_mode: VerifyMode,
) -> CtfResult<Option<DownloadedArtifact>> {
    let disk_meta = match fs::metadata(dest_path) {
        Ok(m) if m.is_file() => m,
        _ => return Ok(None),
    };
    if disk_meta.len() != meta.size {
        return Ok(None);
    }

    let blake3_hex = match (verify_mode, meta.blake3_hex.as_deref()) {
        (VerifyMode::Strict, expected) => {
            let computed = compute_file_blake3(dest_path)?;
            if let Some(exp) = expected
                && !computed.eq_ignore_ascii_case(exp)
            {
                return Ok(None);
            }
            computed
        }
        (_, Some(existing)) => existing.to_owned(),
        (_, None) => compute_file_blake3(dest_path)?,
    };

    Ok(Some(DownloadedArtifact {
        path: dest_path.to_path_buf(),
        canonical_url_key: canonical_key.to_owned(),
        final_url: final_url.to_owned(),
        size: meta.size,
        blake3_hex,
        etag: meta.etag.clone(),
        last_modified: meta.last_modified.clone(),
        verified_from_cache: true,
    }))
}

pub fn compute_file_blake3(path: &Path) -> CtfResult<String> {
    let mut file = File::open(path)
        .map_err(|e| CtfError::io(format!("opening {} for blake3", path.display()), e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = io::Read::read(&mut file, &mut buf)
            .map_err(|e| CtfError::io(format!("reading {} for blake3", path.display()), e))?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn write_empty_artifact(
    dest_path: &Path,
    canonical_key: &str,
    final_url: &str,
    headers: &HeaderMap,
) -> CtfResult<DownloadedArtifact> {
    AtomicFile::write_atomic_with_policy(dest_path, b"", MODE_PUBLIC, SyncPolicy::AtomicNoSync)?;
    Ok(DownloadedArtifact {
        path: dest_path.to_path_buf(),
        canonical_url_key: canonical_key.to_owned(),
        final_url: final_url.to_owned(),
        size: 0,
        blake3_hex: blake3::hash(b"").to_hex().to_string(),
        etag: header_string(headers, ETAG),
        last_modified: header_string(headers, LAST_MODIFIED),
        verified_from_cache: false,
    })
}

pub(super) fn inferred_dest_path_from_url(dest_dir: &Path, url: &Url) -> Option<PathBuf> {
    let seg = url
        .path_segments()
        .and_then(|mut segs| segs.next_back())
        .filter(|s| !s.is_empty())?;
    let decoded = percent_decode_utf8(seg);
    let clean = sanitize_filename(&decoded, DEFAULT_MAX_FILENAME_BYTES);
    if clean.is_empty() {
        None
    } else {
        Some(dest_dir.join(clean))
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

pub(super) fn make_part_path(dest_path: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = PART_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let suffix = format!(".{pid}.{nonce}.{seq}.part");
    let raw_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    let max_prefix_bytes = MAX_PART_FILENAME_BYTES.saturating_sub(1 + suffix.len());
    let truncated = truncate_utf8_bytes(raw_name, max_prefix_bytes);
    let prefix = if truncated.is_empty() {
        "dl"
    } else {
        truncated
    };
    let part_name = format!(".{prefix}{suffix}");
    dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(part_name)
}

pub(super) fn create_part_file(part_path: &Path) -> CtfResult<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(part_path)
        .map_err(|e| CtfError::io(format!("creating .part file {}", part_path.display()), e))
}

fn commit_part_file(part_path: &Path, dest_path: &Path) -> CtfResult<()> {
    fs::rename(part_path, dest_path).map_err(|e| {
        CtfError::io(
            format!(
                "renaming {} to {}",
                part_path.display(),
                dest_path.display()
            ),
            e,
        )
    })
}

#[cfg(unix)]
pub(super) fn write_all_at_file(file: &File, offset: u64, data: &[u8]) -> CtfResult<()> {
    file.write_all_at(data, offset)
        .map_err(|e| CtfError::io(format!("pwrite at offset {offset}"), e))
}

#[cfg(windows)]
pub(super) fn write_all_at_file(file: &File, mut offset: u64, mut data: &[u8]) -> CtfResult<()> {
    while !data.is_empty() {
        match file.seek_write(data, offset) {
            Ok(0) => {
                return Err(CtfError::io(
                    format!("short seek_write at offset {offset}"),
                    io::Error::new(io::ErrorKind::WriteZero, "failed to write whole buffer"),
                ));
            }
            Ok(n) => {
                offset = offset.saturating_add(n as u64);
                data = data.get(n..).unwrap_or(&[]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CtfError::io(format!("seek_write at offset {offset}"), e)),
        }
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
pub(super) fn write_all_at_file(file: &File, offset: u64, data: &[u8]) -> CtfResult<()> {
    let _guard = FALLBACK_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let mut handle = file
        .try_clone()
        .map_err(|e| CtfError::io("cloning file handle for positioned write", e))?;
    handle
        .seek(SeekFrom::Start(offset))
        .map_err(|e| CtfError::io(format!("seeking to offset {offset}"), e))?;
    handle
        .write_all(data)
        .map_err(|e| CtfError::io(format!("writing at offset {offset}"), e))
}

#[cfg(unix)]
fn read_exact_at_file(file: &File, offset: u64, buf: &mut [u8]) -> CtfResult<()> {
    file.read_exact_at(buf, offset)
        .map_err(|e| CtfError::io(format!("pread at offset {offset}"), e))
}

#[cfg(windows)]
fn read_exact_at_file(file: &File, mut offset: u64, mut buf: &mut [u8]) -> CtfResult<()> {
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(CtfError::io(
                    format!("unexpected EOF during seek_read at offset {offset}"),
                    io::Error::new(io::ErrorKind::UnexpectedEof, "failed to fill whole buffer"),
                ));
            }
            Ok(n) => {
                offset = offset.saturating_add(n as u64);
                let Some(rest) = buf.get_mut(n..) else {
                    break;
                };
                buf = rest;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CtfError::io(format!("seek_read at offset {offset}"), e)),
        }
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
fn read_exact_at_file(file: &File, offset: u64, buf: &mut [u8]) -> CtfResult<()> {
    let _guard = FALLBACK_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let mut handle = file
        .try_clone()
        .map_err(|e| CtfError::io("cloning file handle for positioned read", e))?;
    handle
        .seek(SeekFrom::Start(offset))
        .map_err(|e| CtfError::io(format!("seeking to offset {offset}"), e))?;
    handle
        .read_exact(buf)
        .map_err(|e| CtfError::io(format!("reading at offset {offset}"), e))
}

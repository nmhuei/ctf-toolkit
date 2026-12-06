use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::panic::{self, AssertUnwindSafe};

use ctf_core::models::{ArchiveEntryMeta, ArchiveTriage};
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use zip::ZipArchive;

use super::binary::looks_like_binary;
use super::engine::{AutoTriageEngine, FileTriageOutcome, merge_outcome};
use super::media::is_media_inspectable;
use super::web_crypto::is_text_inspectable;
use crate::extract_archive::is_non_archive_zip_container;

const XZ_MEM_LIMIT_KB: u32 = 32 * 1024;
const ZSTD_TRIAGE_WINDOW_LOG_MAX: u32 = 27;
const ZIP_EOCD_TAIL_WINDOW: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArchiveKind {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarZst,
}

impl ArchiveKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
        }
    }
}

impl AutoTriageEngine {
    pub(super) fn peek_archive(
        &self,
        file: File,
        archive_rel: &str,
        archive_size: u64,
        kind: ArchiveKind,
        outcome: &mut FileTriageOutcome,
    ) {
        if archive_size > self.config.max_archive_bytes {
            outcome.truncated = true;
            outcome.warnings.push(format!(
                "skipped archive peek for {archive_rel}: size {archive_size} exceeds {} byte cap",
                self.config.max_archive_bytes
            ));
            return;
        }

        let result = panic::catch_unwind(AssertUnwindSafe(|| match kind {
            ArchiveKind::Zip => self.peek_zip(archive_rel, archive_size, file),
            ArchiveKind::Tar => self.peek_tar_reader(
                archive_rel,
                kind.as_str(),
                archive_size,
                BufReader::with_capacity(64 * 1024, file),
            ),
            ArchiveKind::TarGz => self.peek_tar_reader(
                archive_rel,
                kind.as_str(),
                archive_size,
                MultiGzDecoder::new(BufReader::with_capacity(64 * 1024, file)),
            ),
            ArchiveKind::TarXz => self.peek_tar_reader(
                archive_rel,
                kind.as_str(),
                archive_size,
                XzReader::new_mem_limit(
                    BufReader::with_capacity(64 * 1024, file),
                    true,
                    XZ_MEM_LIMIT_KB,
                ),
            ),
            ArchiveKind::TarZst => {
                match zstd::stream::read::Decoder::new(BufReader::with_capacity(64 * 1024, file)) {
                    Ok(mut dec) => {
                        if let Err(err) = dec.window_log_max(ZSTD_TRIAGE_WINDOW_LOG_MAX) {
                            let mut out = FileTriageOutcome::default();
                            out.warnings.push(format!(
                                "failed setting zstd window limit for {archive_rel}: {err}"
                            ));
                            out
                        } else {
                            self.peek_tar_reader(archive_rel, kind.as_str(), archive_size, dec)
                        }
                    }
                    Err(err) => {
                        let mut out = FileTriageOutcome::default();
                        out.warnings
                            .push(format!("invalid zstd archive {archive_rel}: {err}"));
                        out
                    }
                }
            }
        }));

        match result {
            Ok(inner) => merge_outcome(outcome, inner),
            Err(_) => {
                outcome.warnings.push(format!(
                    "archive parser panicked while peeking {archive_rel}"
                ));
            }
        }
    }

    pub(super) fn peek_zip_metadata_only(
        &self,
        file: File,
        archive_rel: &str,
        archive_size: u64,
        outcome: &mut FileTriageOutcome,
    ) {
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            self.peek_zip_meta(archive_rel, archive_size, file)
        }));

        match result {
            Ok(inner) => merge_outcome(outcome, inner),
            Err(_) => {
                outcome.warnings.push(format!(
                    "archive metadata parser panicked while peeking {archive_rel}"
                ));
            }
        }
    }

    fn peek_zip_meta<R: Read + Seek>(
        &self,
        archive_rel: &str,
        archive_size: u64,
        reader: R,
    ) -> FileTriageOutcome {
        let mut outcome = FileTriageOutcome::default();
        let mut archive = match ZipArchive::new(reader) {
            Ok(a) => a,
            Err(err) => {
                outcome
                    .warnings
                    .push(format!("invalid zip archive {archive_rel}: {err}"));
                return outcome;
            }
        };

        let total_entries = archive.len();
        let mut archive_triage = ArchiveTriage {
            path: archive_rel.to_owned(),
            kind: String::from("zip"),
            entry_count: total_entries,
            ..ArchiveTriage::default()
        };
        let mut header_checks: Vec<(String, u64, u64)> = Vec::new();
        let limit = total_entries.min(self.config.max_archive_entries);

        for idx in 0..limit {
            let raw_meta = match archive.by_index_raw(idx) {
                Ok(raw) => {
                    if raw.is_dir() || raw.is_symlink() {
                        continue;
                    }
                    let enclosed = raw
                        .enclosed_name()
                        .map(|p| p.to_string_lossy().replace('\\', "/"));
                    let fallback_name = raw
                        .name()
                        .map(|n| n.into_owned())
                        .unwrap_or_else(|_| format!("entry_{idx}"));
                    (
                        enclosed.unwrap_or(fallback_name),
                        raw.size(),
                        raw.compressed_size(),
                        raw.crc32(),
                        raw.encrypted(),
                        raw.compression().to_string(),
                        raw.header_start(),
                        raw.central_header_start(),
                    )
                }
                Err(err) => {
                    outcome.warnings.push(format!(
                        "zip entry {idx} in {archive_rel} unreadable: {err}"
                    ));
                    continue;
                }
            };

            let (
                meta_name,
                declared_size,
                compressed_size,
                crc32,
                encrypted,
                compression,
                header_start,
                central_header_start,
            ) = raw_meta;

            let crc32_invertible_hint = encrypted && declared_size > 0 && declared_size <= 6;
            if encrypted {
                archive_triage.encrypted_count = archive_triage.encrypted_count.saturating_add(1);
                outcome.signals.push(String::from("zip_encrypted"));
                if crc32_invertible_hint {
                    outcome
                        .signals
                        .push(String::from("zip_crc32_small_encrypted"));
                }
            }
            archive_triage.entries.push(ArchiveEntryMeta {
                name: meta_name.clone(),
                size: declared_size,
                compressed_size,
                crc32_hex: format!("{crc32:08x}"),
                encrypted,
                compression,
                crc32_invertible_hint,
            });
            header_checks.push((meta_name, header_start, central_header_start));
        }

        let central_dir_start = archive.central_directory_start();
        let archive_offset = archive.offset();
        if archive_offset > 0 {
            archive_triage
                .header_anomalies
                .push(format!("prepended_bytes_before_zip:{archive_offset}"));
        }

        let mut reader = archive.into_inner();
        let trailing =
            detect_zip_eocd_trailing(&mut reader, archive_size, central_dir_start, archive_offset);
        archive_triage.trailing_bytes_after_eocd = trailing;
        if trailing > 0 {
            archive_triage
                .header_anomalies
                .push(format!("trailing_bytes_after_eocd:{trailing}"));
            outcome.signals.push(String::from("zip_trailing_bytes"));
        }

        for (entry_name, local_off, central_off) in header_checks {
            if let Some((local_enc, central_enc)) =
                check_zip_encryption_bit_mismatch(&mut reader, local_off, central_off)
            {
                archive_triage.header_anomalies.push(format!(
                    "fake_encryption_flag_mismatch:{entry_name}:local={local_enc}:central={central_enc}"
                ));
                outcome.signals.push(String::from("zip_fake_encryption"));
            }
        }

        outcome.archives.push(archive_triage);
        outcome
    }

    fn peek_zip<R: Read + Seek>(
        &self,
        archive_rel: &str,
        archive_size: u64,
        reader: R,
    ) -> FileTriageOutcome {
        let mut outcome = FileTriageOutcome::default();
        let mut archive = match ZipArchive::new(reader) {
            Ok(a) => a,
            Err(err) => {
                outcome
                    .warnings
                    .push(format!("invalid zip archive {archive_rel}: {err}"));
                return outcome;
            }
        };

        let total_entries = archive.len();
        if total_entries > self.config.max_archive_entries {
            outcome.truncated = true;
            outcome.warnings.push(format!(
                "archive {archive_rel} has {total_entries} entries; peeking first {}",
                self.config.max_archive_entries
            ));
        }

        let mut archive_triage = ArchiveTriage {
            path: archive_rel.to_owned(),
            kind: String::from("zip"),
            entry_count: total_entries,
            ..ArchiveTriage::default()
        };
        let mut header_checks: Vec<(String, u64, u64)> = Vec::new();

        let archive_ratio_cap = archive_size
            .saturating_mul(self.config.max_compression_ratio)
            .max(1024 * 1024)
            .min(self.config.max_archive_bytes);
        let limit = total_entries.min(self.config.max_archive_entries);
        let mut total_decompressed: u64 = 0;

        for idx in 0..limit {
            let raw_meta = match archive.by_index_raw(idx) {
                Ok(raw) => {
                    if raw.is_dir() || raw.is_symlink() {
                        continue;
                    }
                    let enclosed = raw
                        .enclosed_name()
                        .map(|p| p.to_string_lossy().replace('\\', "/"));
                    let fallback_name = raw
                        .name()
                        .map(|n| n.into_owned())
                        .unwrap_or_else(|_| format!("entry_{idx}"));
                    (
                        enclosed,
                        fallback_name,
                        raw.size(),
                        raw.compressed_size(),
                        raw.crc32(),
                        raw.encrypted(),
                        raw.compression().to_string(),
                        raw.header_start(),
                        raw.central_header_start(),
                    )
                }
                Err(err) => {
                    outcome.warnings.push(format!(
                        "zip entry {idx} in {archive_rel} unreadable: {err}"
                    ));
                    continue;
                }
            };

            let (
                enclosed,
                fallback_name,
                declared_size,
                compressed_size,
                crc32,
                encrypted,
                compression,
                header_start,
                central_header_start,
            ) = raw_meta;

            let meta_name = enclosed.clone().unwrap_or(fallback_name);
            let crc32_invertible_hint = encrypted && declared_size > 0 && declared_size <= 6;
            if encrypted {
                archive_triage.encrypted_count = archive_triage.encrypted_count.saturating_add(1);
                outcome.signals.push(String::from("zip_encrypted"));
                if crc32_invertible_hint {
                    outcome
                        .signals
                        .push(String::from("zip_crc32_small_encrypted"));
                }
            }
            archive_triage.entries.push(ArchiveEntryMeta {
                name: meta_name.clone(),
                size: declared_size,
                compressed_size,
                crc32_hex: format!("{crc32:08x}"),
                encrypted,
                compression,
                crc32_invertible_hint,
            });
            header_checks.push((meta_name, header_start, central_header_start));

            let Some(entry_name) = enclosed else {
                outcome.warnings.push(format!(
                    "skipped unsafe zip path at index {idx} in {archive_rel}"
                ));
                continue;
            };

            if encrypted {
                continue;
            }

            if is_compression_bomb(
                declared_size,
                compressed_size,
                self.config.max_compression_ratio,
            ) {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "compression bomb guard triggered for {archive_rel}!{entry_name} ({declared_size} vs {compressed_size} bytes)"
                ));
                break;
            }

            let remaining = archive_ratio_cap.saturating_sub(total_decompressed);
            if remaining == 0 {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "compression bomb or archive peek budget exhausted for {archive_rel}"
                ));
                break;
            }

            let mut entry = match archive.by_index(idx) {
                Ok(e) => e,
                Err(err) => {
                    outcome.warnings.push(format!(
                        "zip entry {idx} in {archive_rel} unreadable: {err}"
                    ));
                    continue;
                }
            };

            let entry_cap = remaining.min(self.config.max_binary_bytes);
            let bomb_cap = compressed_size
                .saturating_mul(self.config.max_compression_ratio)
                .max(1024 * 1024);
            let read_limit = entry_cap.min(bomb_cap);
            let read_limit_usize = usize::try_from(read_limit).unwrap_or(usize::MAX);
            let probe_limit = 8192usize.min(read_limit_usize);

            let (mut buf, more_after_probe) = match read_up_to(&mut entry, probe_limit) {
                Ok(res) => res,
                Err(err) => {
                    outcome.warnings.push(format!(
                        "failed reading {archive_rel}!{entry_name}: {err}"
                    ));
                    continue;
                }
            };

            if more_after_probe {
                if probe_limit == read_limit_usize {
                    total_decompressed = total_decompressed.saturating_add(buf.len() as u64);
                    outcome.truncated = true;
                    outcome.warnings.push(format!(
                        "truncated archive entry {archive_rel}!{entry_name} at {read_limit} bytes"
                    ));
                    if (buf.len() as u64) >= bomb_cap || total_decompressed >= archive_ratio_cap {
                        outcome.warnings.push(format!(
                            "compression bomb guard triggered while streaming {archive_rel}!{entry_name}"
                        ));
                        break;
                    }
                    continue;
                }

                let is_bin = looks_like_binary(&buf);
                let is_media = !is_bin && is_media_inspectable(&entry_name, &buf);
                let is_txt = !is_bin && !is_media && is_text_inspectable(&entry_name, &buf);
                let desired_cap = if is_bin || is_media {
                    if declared_size > self.config.max_binary_bytes {
                        total_decompressed = total_decompressed.saturating_add(buf.len() as u64);
                        outcome.truncated = true;
                        outcome.warnings.push(format!(
                            "skipped oversized archive binary {archive_rel}!{entry_name} ({declared_size} bytes)"
                        ));
                        continue;
                    }
                    read_limit_usize
                } else if is_txt {
                    read_limit_usize.min(self.config.max_text_bytes)
                } else {
                    buf.len()
                };

                if desired_cap > buf.len() {
                    let extra_cap = desired_cap.saturating_sub(buf.len());
                    let (tail, hit_limit) = match read_up_to(&mut entry, extra_cap) {
                        Ok(res) => res,
                        Err(err) => {
                            total_decompressed =
                                total_decompressed.saturating_add(buf.len() as u64);
                            outcome.warnings.push(format!(
                                "failed reading {archive_rel}!{entry_name}: {err}"
                            ));
                            continue;
                        }
                    };
                    buf.extend_from_slice(&tail);
                    total_decompressed = total_decompressed.saturating_add(buf.len() as u64);

                    if hit_limit {
                        let hit_hard_cap = desired_cap == read_limit_usize;
                        if is_bin || is_media || hit_hard_cap {
                            outcome.truncated = true;
                            outcome.warnings.push(format!(
                                "truncated archive entry {archive_rel}!{entry_name} at {desired_cap} bytes"
                            ));
                            if (buf.len() as u64) >= bomb_cap
                                || total_decompressed >= archive_ratio_cap
                            {
                                outcome.warnings.push(format!(
                                    "compression bomb guard triggered while streaming {archive_rel}!{entry_name}"
                                ));
                                break;
                            }
                            if is_bin {
                                continue;
                            }
                        }
                    }
                } else {
                    total_decompressed = total_decompressed.saturating_add(buf.len() as u64);
                }
            } else {
                total_decompressed = total_decompressed.saturating_add(buf.len() as u64);
            }

            let virtual_path = format!("{archive_rel}!{entry_name}");
            self.inspect_in_memory_entry(&virtual_path, &buf, &mut outcome);
        }

        let central_dir_start = archive.central_directory_start();
        let archive_offset = archive.offset();
        if archive_offset > 0 {
            archive_triage
                .header_anomalies
                .push(format!("prepended_bytes_before_zip:{archive_offset}"));
        }

        let mut reader = archive.into_inner();
        let trailing =
            detect_zip_eocd_trailing(&mut reader, archive_size, central_dir_start, archive_offset);
        archive_triage.trailing_bytes_after_eocd = trailing;
        if trailing > 0 {
            archive_triage
                .header_anomalies
                .push(format!("trailing_bytes_after_eocd:{trailing}"));
            outcome.signals.push(String::from("zip_trailing_bytes"));
        }

        for (entry_name, local_off, central_off) in header_checks {
            if let Some((local_enc, central_enc)) =
                check_zip_encryption_bit_mismatch(&mut reader, local_off, central_off)
            {
                archive_triage.header_anomalies.push(format!(
                    "fake_encryption_flag_mismatch:{entry_name}:local={local_enc}:central={central_enc}"
                ));
                outcome.signals.push(String::from("zip_fake_encryption"));
            }
        }

        outcome.archives.push(archive_triage);
        outcome
    }

    fn peek_tar_reader<R: Read>(
        &self,
        archive_rel: &str,
        kind_label: &str,
        compressed_len: u64,
        reader: R,
    ) -> FileTriageOutcome {
        let mut outcome = FileTriageOutcome::default();
        let bomb_total_cap = compressed_len
            .saturating_mul(self.config.max_compression_ratio)
            .max(1024 * 1024)
            .min(self.config.max_archive_bytes);

        let bounded_stream = StreamLimitReader::new(reader, bomb_total_cap);
        let mut tar_archive = tar::Archive::new(bounded_stream);

        let entries = match tar_archive.entries() {
            Ok(e) => e,
            Err(err) => {
                outcome
                    .warnings
                    .push(format!("invalid tar archive {archive_rel}: {err}"));
                return outcome;
            }
        };

        let mut archive_triage = ArchiveTriage {
            path: archive_rel.to_owned(),
            kind: kind_label.to_owned(),
            ..ArchiveTriage::default()
        };

        let max_headers = self.config.max_archive_entries.saturating_mul(4).max(1);
        let mut headers_seen = 0usize;
        let mut inspected = 0usize;
        let mut total_bytes = 0u64;

        for entry_res in entries {
            if headers_seen >= max_headers {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "tar archive {archive_rel} peek capped at {max_headers} headers"
                ));
                break;
            }
            headers_seen = headers_seen.saturating_add(1);

            if inspected >= self.config.max_archive_entries {
                outcome.truncated = true;
                outcome.warnings.push(format!(
                    "tar archive {archive_rel} peek capped at {} entries",
                    self.config.max_archive_entries
                ));
                break;
            }

            let mut entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::InvalidData {
                        outcome.truncated = true;
                        outcome.warnings.push(format!(
                            "compression bomb or size cap triggered for {archive_rel}: {err}"
                        ));
                    } else {
                        outcome.warnings.push(format!(
                            "tar entry error in {archive_rel}: {err}"
                        ));
                    }
                    break;
                }
            };

            let entry_type = entry.header().entry_type();
            if !entry_type.is_file() {
                continue;
            }

            let declared_size = entry.header().size().unwrap_or(0);
            let entry_path = match entry.path() {
                Ok(p) => p.to_string_lossy().replace('\\', "/"),
                Err(err) => {
                    outcome.warnings.push(format!(
                        "invalid tar entry path in {archive_rel}: {err}"
                    ));
                    continue;
                }
            };

            if has_traversal_component(&entry_path) {
                outcome.warnings.push(format!(
                    "skipped unsafe tar path {entry_path} in {archive_rel}"
                ));
                continue;
            }

            archive_triage.entry_count = archive_triage.entry_count.saturating_add(1);
            archive_triage.entries.push(ArchiveEntryMeta {
                name: entry_path.clone(),
                size: declared_size,
                compressed_size: 0,
                crc32_hex: String::new(),
                encrypted: false,
                compression: String::from(kind_label),
                crc32_invertible_hint: false,
            });

            let remaining = bomb_total_cap.saturating_sub(total_bytes);
            if remaining == 0 {
                outcome.truncated = true;
                outcome
                    .warnings
                    .push(format!("archive peek budget exhausted for {archive_rel}"));
                break;
            }

            let read_limit = remaining.min(self.config.max_binary_bytes);
            let read_limit_usize = usize::try_from(read_limit).unwrap_or(usize::MAX);
            let probe_limit = 8192usize.min(read_limit_usize);
            let (mut buf, more_after_probe) = match read_up_to(&mut entry, probe_limit) {
                Ok(res) => res,
                Err(err) => {
                    outcome.truncated = true;
                    outcome.warnings.push(format!(
                        "tar entry read error for {archive_rel}!{entry_path}: {err}"
                    ));
                    break;
                }
            };

            inspected += 1;

            if more_after_probe {
                if probe_limit == read_limit_usize {
                    total_bytes = total_bytes.saturating_add(buf.len() as u64);
                    outcome.truncated = true;
                    outcome.warnings.push(format!(
                        "truncated tar entry {archive_rel}!{entry_path} at {read_limit} bytes"
                    ));
                    continue;
                }

                let is_bin = looks_like_binary(&buf);
                let is_media = !is_bin && is_media_inspectable(&entry_path, &buf);
                let is_txt = !is_bin && !is_media && is_text_inspectable(&entry_path, &buf);
                let desired_cap = if is_bin || is_media {
                    if declared_size > self.config.max_binary_bytes {
                        total_bytes = total_bytes.saturating_add(buf.len() as u64);
                        outcome.truncated = true;
                        outcome.warnings.push(format!(
                            "skipped oversized tar binary {archive_rel}!{entry_path} ({declared_size} bytes)"
                        ));
                        continue;
                    }
                    read_limit_usize
                } else if is_txt {
                    read_limit_usize.min(self.config.max_text_bytes)
                } else {
                    buf.len()
                };

                if desired_cap > buf.len() {
                    let extra_cap = desired_cap.saturating_sub(buf.len());
                    let (tail, hit_limit) = match read_up_to(&mut entry, extra_cap) {
                        Ok(res) => res,
                        Err(err) => {
                            outcome.truncated = true;
                            outcome.warnings.push(format!(
                                "tar entry read error for {archive_rel}!{entry_path}: {err}"
                            ));
                            break;
                        }
                    };
                    buf.extend_from_slice(&tail);
                    total_bytes = total_bytes.saturating_add(buf.len() as u64);

                    if hit_limit && is_bin {
                        outcome.truncated = true;
                        outcome.warnings.push(format!(
                            "truncated tar entry {archive_rel}!{entry_path} at {desired_cap} bytes"
                        ));
                        continue;
                    }
                } else {
                    total_bytes = total_bytes.saturating_add(buf.len() as u64);
                }
            } else {
                total_bytes = total_bytes.saturating_add(buf.len() as u64);
            }

            let virtual_path = format!("{archive_rel}!{entry_path}");
            self.inspect_in_memory_entry(&virtual_path, &buf, &mut outcome);
        }

        outcome.archives.push(archive_triage);
        outcome
    }
}

fn detect_zip_eocd_trailing<R: Read + Seek>(
    reader: &mut R,
    archive_size: u64,
    central_dir_start: u64,
    archive_offset: u64,
) -> u64 {
    if archive_size < 22 {
        return 0;
    }
    let tail_start = archive_size.saturating_sub(ZIP_EOCD_TAIL_WINDOW);
    if reader.seek(SeekFrom::Start(tail_start)).is_err() {
        return 0;
    }
    let max_read = usize::try_from(archive_size.saturating_sub(tail_start)).unwrap_or(0);
    let mut tail = Vec::with_capacity(max_read.min(64 * 1024));
    if reader
        .by_ref()
        .take(ZIP_EOCD_TAIL_WINDOW)
        .read_to_end(&mut tail)
        .is_err()
    {
        return 0;
    }
    if tail.len() < 22 {
        return 0;
    }

    let last_possible = tail.len().saturating_sub(22);
    for pos in (0..=last_possible).rev() {
        if tail.get(pos..pos.saturating_add(4)) != Some(b"PK\x05\x06") {
            continue;
        }
        let Some(cd_offset) = read_le_u32(&tail, pos.saturating_add(16)) else {
            continue;
        };
        let Some(comment_len) = read_le_u16(&tail, pos.saturating_add(20)) else {
            continue;
        };
        let Some(eocd_end) = pos
            .checked_add(22)
            .and_then(|v| v.checked_add(usize::from(comment_len)))
        else {
            continue;
        };
        if eocd_end > tail.len() {
            continue;
        }
        if cd_offset != u32::MAX
            && u64::from(cd_offset).saturating_add(archive_offset) != central_dir_start
        {
            continue;
        }
        return tail.len().saturating_sub(eocd_end) as u64;
    }
    0
}

fn check_zip_encryption_bit_mismatch<R: Read + Seek>(
    reader: &mut R,
    local_off: u64,
    central_off: u64,
) -> Option<(bool, bool)> {
    let mut local_hdr = [0u8; 8];
    reader.seek(SeekFrom::Start(local_off)).ok()?;
    reader.read_exact(&mut local_hdr).ok()?;
    if local_hdr.get(0..4) != Some(b"PK\x03\x04") {
        return None;
    }
    let local_flags = read_le_u16(&local_hdr, 6)?;
    let local_enc = (local_flags & 1) != 0;

    let mut central_hdr = [0u8; 10];
    reader.seek(SeekFrom::Start(central_off)).ok()?;
    reader.read_exact(&mut central_hdr).ok()?;
    if central_hdr.get(0..4) != Some(b"PK\x01\x02") {
        return None;
    }
    let central_flags = read_le_u16(&central_hdr, 8)?;
    let central_enc = (central_flags & 1) != 0;

    if local_enc != central_enc {
        Some((local_enc, central_enc))
    } else {
        None
    }
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

struct StreamLimitReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> StreamLimitReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for StreamLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "archive decompressed stream exceeded safety limit",
                ));
            }
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(buf.len());
        let Some(slice) = buf.get_mut(..max_read) else {
            return Ok(0);
        };
        let n = self.inner.read(slice)?;
        self.remaining = self.remaining.saturating_sub(n as u64);
        Ok(n)
    }
}

pub(super) fn detect_archive_kind(rel_path: &str, header: &[u8]) -> Option<ArchiveKind> {
    let lower = rel_path.to_ascii_lowercase();
    if is_non_archive_zip_container(&lower) {
        return None;
    }
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        return Some(ArchiveKind::TarZst);
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Some(ArchiveKind::TarGz);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        return Some(ArchiveKind::TarXz);
    }
    if lower.ends_with(".tar") {
        return Some(ArchiveKind::Tar);
    }
    if lower.ends_with(".zip") {
        return Some(ArchiveKind::Zip);
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return Some(ArchiveKind::Zip);
    }
    if is_tar_ustar_header(header) {
        return Some(ArchiveKind::Tar);
    }
    None
}

fn is_tar_ustar_header(header: &[u8]) -> bool {
    matches!(header.get(257..262), Some(b"ustar"))
}

pub(super) fn is_compression_bomb(uncompressed: u64, compressed: u64, max_ratio: u64) -> bool {
    if uncompressed <= 64 * 1024 {
        return false;
    }
    if compressed == 0 {
        return true;
    }
    uncompressed / compressed > max_ratio
}

pub(super) fn has_traversal_component(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return true;
    }
    let bytes = path.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':') {
        return true;
    }
    path.split(['/', '\\']).any(|seg| {
        seg == ".."
            || (seg.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && seg.as_bytes().get(1) == Some(&b':'))
    })
}

fn read_up_to<R: Read>(reader: &mut R, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(buf.len());
        let to_read = if remaining == 0 {
            1
        } else {
            remaining.min(chunk.len())
        };
        let Some(slice) = chunk.get_mut(..to_read) else {
            break;
        };
        let n = reader.read(slice)?;
        if n == 0 {
            return Ok((buf, false));
        }
        if remaining == 0 {
            return Ok((buf, true));
        }
        if let Some(read_bytes) = slice.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    }
    Ok((buf, false))
}

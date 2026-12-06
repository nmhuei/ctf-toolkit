use super::{
    ARCHIVE_DIR_NAME, ARCHIVE_EXCLUDE_DIRS, ArchiveOutcome, STREAM_CHUNK_BYTES,
    is_archive_default_excluded, open_verified_regular_file, path_to_posix,
    validate_dest_outside_src,
};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use ctf_storage::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

fn build_strip_globset(patterns: &[String]) -> CtfResult<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let pat = raw.trim().trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        let g1 = GlobBuilder::new(pat)
            .literal_separator(false)
            .build()
            .map_err(|err| CtfError::validation("strip_patterns", err.to_string()))?;
        builder.add(g1);
        let dir_glob = format!("{pat}/**");
        let g2 = GlobBuilder::new(&dir_glob)
            .literal_separator(false)
            .build()
            .map_err(|err| CtfError::validation("strip_patterns", err.to_string()))?;
        builder.add(g2);
    }
    let set = builder
        .build()
        .map_err(|err| CtfError::validation("strip_patterns", err.to_string()))?;
    Ok(Some(set))
}

pub fn archive_workspace(
    ws_path: &Path,
    out_dir: Option<&Path>,
    strip_patterns: &[String],
) -> CtfResult<ArchiveOutcome> {
    let raw_meta = fs::symlink_metadata(ws_path)
        .map_err(|err| CtfError::io(format!("stat {}", ws_path.display()), err))?;
    if raw_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "workspace",
            format!("refusing to archive symlink workspace: {}", ws_path.display()),
        ));
    }
    let src = fs::canonicalize(ws_path)
        .map_err(|err| CtfError::io(format!("canonicalizing {}", ws_path.display()), err))?;
    if !src.is_dir() {
        return Err(CtfError::not_found("workspace", src.display().to_string()));
    }

    let dest_raw = match out_dir {
        Some(dir) => dir.to_path_buf(),
        None => src
            .parent()
            .ok_or_else(|| CtfError::storage("workspace has no parent directory"))?
            .join(ARCHIVE_DIR_NAME),
    };
    validate_dest_outside_src(
        &src,
        &dest_raw,
        "out_dir",
        "archive destination must lie outside the source workspace",
    )?;
    ensure_dir_mode(&dest_raw, MODE_DIR_PRIVATE)?;
    let dest = fs::canonicalize(&dest_raw)
        .map_err(|err| CtfError::storage(format!("cannot resolve archive dir: {err}")))?;
    if dest == src || dest.starts_with(&src) {
        return Err(CtfError::validation(
            "out_dir",
            "archive destination must lie outside the source workspace",
        ));
    }

    let strip_set = build_strip_globset(strip_patterns)?;
    let ws_name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("workspace"));
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let archive_path = dest.join(format!("{ws_name}_{stamp}.tar.zst"));

    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    let walker = WalkBuilder::new(&src)
        .standard_filters(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .hidden(false)
        .follow_links(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if is_extracted_metadata_or_staging(name.as_ref()) {
                return false;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !ARCHIVE_EXCLUDE_DIRS.contains(&name.as_ref());
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(&src) else {
            continue;
        };
        let rel_posix = path_to_posix(rel);
        if rel_posix.is_empty() || is_archive_default_excluded(&rel_posix) {
            continue;
        }
        if let Some(ref set) = strip_set
            && set.is_match(&rel_posix)
        {
            continue;
        }
        rel_files.push((rel_posix, path.to_path_buf()));
    }
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut original_bytes = 0u64;
    let mut files_count = 0u64;

    let mut atomic = AtomicFile::create(&archive_path, MODE_PRIVATE)?;
    {
        let out_file = atomic.as_file_mut()?;
        let buf_writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_file);
        let mut zstd_enc = zstd::stream::write::Encoder::new(buf_writer, 6)
            .map_err(|err| CtfError::archive(format!("zstd init failed: {err}")))?;
        let workers = std::thread::available_parallelism()
            .map(|p| u32::try_from(p.get()).unwrap_or(4).min(4))
            .unwrap_or(1);
        if workers > 1 {
            zstd_enc
                .multithread(workers)
                .map_err(|err| CtfError::archive(format!("zstd multithread failed: {err}")))?;
        }
        zstd_enc
            .long_distance_matching(true)
            .map_err(|err| CtfError::archive(format!("zstd LDM option failed: {err}")))?;
        zstd_enc
            .include_checksum(true)
            .map_err(|err| CtfError::archive(format!("zstd checksum option failed: {err}")))?;
        let mut tar_builder = tar::Builder::new(zstd_enc);

        for (rel_posix, fpath) in &rel_files {
            let Some((mut file, meta)) = open_verified_regular_file(&src, fpath) else {
                continue;
            };
            let size = meta.len();
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            #[cfg(unix)]
            {
                header.set_mode(meta.mode() & 0o777);
            }
            #[cfg(not(unix))]
            {
                header.set_mode(0o644);
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            header.set_mtime(mtime);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();

            let mut bounded = (&mut file).take(size);
            tar_builder
                .append_data(&mut header, rel_posix, &mut bounded)
                .map_err(|err| {
                    CtfError::archive(format!("appending {rel_posix} to tar.zst failed: {err}"))
                })?;

            original_bytes = original_bytes.saturating_add(size);
            files_count = files_count.saturating_add(1);
        }

        let zstd_enc = tar_builder
            .into_inner()
            .map_err(|err| CtfError::archive(format!("finalizing tar archive failed: {err}")))?;
        let mut buf_writer = zstd_enc
            .finish()
            .map_err(|err| CtfError::archive(format!("finalizing zstd archive failed: {err}")))?;
        buf_writer
            .flush()
            .map_err(|err| CtfError::io("flushing archive buffer", err))?;
    }
    atomic.commit()?;

    let archived_bytes = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);
    let ratio = if original_bytes > 0 {
        ((archived_bytes as f64 / original_bytes as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };

    Ok(ArchiveOutcome {
        archive_path,
        original_bytes,
        archived_bytes,
        files_count,
        ratio,
    })
}

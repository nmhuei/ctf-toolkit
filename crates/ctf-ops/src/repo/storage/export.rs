use super::{
    ARCHIVE_DIR_NAME, ARCHIVE_EXCLUDE_DIRS, ExportOptions, ExportOutcome, FlagRedactor,
    JSON_AST_MAX_BYTES, STREAM_CHUNK_BYTES, is_archive_default_excluded, is_stripped_secret_path,
    open_verified_regular_file, path_to_posix, redact_json_value, validate_dest_outside_src,
};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_download::extract_archive::is_extracted_metadata_or_staging;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, MODE_PUBLIC, ensure_dir_mode,
};
use ignore::WalkBuilder;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const MAX_STREAM_LINE_BYTES: usize = 1024 * 1024;
const STREAM_LINE_OVERLAP_BYTES: usize = 512;

pub(super) const REDACTABLE_TEXT_EXTS: [&str; 38] = [
    "md", "markdown", "txt", "py", "sh", "bash", "zsh", "ps1", "log", "toml", "yaml", "yml",
    "tex", "cfg", "ini", "conf", "c", "cpp", "cc", "h", "hpp", "rs", "js", "ts", "rb", "go",
    "java", "kt", "php", "sql", "sage", "csv", "html", "xml", "ipynb", "jsonl", "ndjson", "http",
];

const PRECOMPRESSED_ZIP_EXTS: [&str; 22] = [
    "zst", "xz", "gz", "bz2", "zip", "7z", "rar", "lzma", "lz4", "br", "tgz", "txz", "tzst",
    "png", "jpg", "jpeg", "webp", "mp4", "mp3", "ogg", "pdf", "woff2",
];

pub(super) fn is_redactable_text_path(rel_posix: &str) -> bool {
    let path = Path::new(rel_posix);
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = fname.to_ascii_lowercase();

    if lower.starts_with("readme")
        || lower.starts_with("solver")
        || (lower.starts_with("solve") && lower.ends_with(".py"))
    {
        return true;
    }

    if let Some(ext) = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        && REDACTABLE_TEXT_EXTS.contains(&ext.as_str())
    {
        return true;
    }

    if let Some(parent) = path.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp
                && matches!(seg.to_str(), Some("writeup" | "solver" | "script"))
            {
                return true;
            }
        }
    }

    false
}

fn zip_method_for_path(rel_posix: &str) -> CompressionMethod {
    let ext = Path::new(rel_posix)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if PRECOMPRESSED_ZIP_EXTS.contains(&ext.as_str()) {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    }
}

fn stream_copy_256k<R: Read, W: Write>(reader: &mut R, writer: &mut W, buf: &mut [u8]) -> io::Result<()> {
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            writer.write_all(slice)?;
        }
    }
    Ok(())
}

fn redact_line_bytes<W: Write>(
    line: &[u8],
    writer: &mut W,
    redactor: &FlagRedactor,
) -> io::Result<usize> {
    match std::str::from_utf8(line) {
        Ok(text) => {
            let (redacted, added) = redactor.redact_text(text);
            writer.write_all(redacted.as_bytes())?;
            Ok(added)
        }
        Err(_) => {
            let lossy = String::from_utf8_lossy(line);
            let (redacted, added) = redactor.redact_text(&lossy);
            if added > 0 {
                writer.write_all(redacted.as_bytes())?;
            } else {
                writer.write_all(line)?;
            }
            Ok(added)
        }
    }
}

fn find_safe_chunk_split(buf: &[u8]) -> usize {
    let upper = buf.len().saturating_sub(STREAM_LINE_OVERLAP_BYTES);
    let lower = upper.saturating_sub(STREAM_LINE_OVERLAP_BYTES);
    let mut i = upper;
    while i > lower {
        if let Some(&b) = buf.get(i.saturating_sub(1))
            && matches!(b, b'\n' | b'}' | b',' | b' ' | b'\t')
        {
            return i;
        }
        i = i.saturating_sub(1);
    }
    let mut split = upper;
    while split > 0 && split < buf.len() {
        if let Some(&b) = buf.get(split)
            && (b & 0b1100_0000) != 0b1000_0000
        {
            break;
        }
        split = split.saturating_sub(1);
    }
    if split == 0 {
        buf.len()
    } else {
        split
    }
}

fn stream_redact_text_reader<R: Read, W: Write>(
    input: R,
    writer: &mut W,
    redactor: &FlagRedactor,
    buf: &mut [u8],
    force_text: bool,
) -> io::Result<usize> {
    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, input);
    if !force_text {
        let initial = reader.fill_buf()?;
        let nul_count = initial.iter().filter(|&&b| b == 0).count();
        if !initial.is_empty() && nul_count.saturating_mul(10) > initial.len() {
            stream_copy_256k(&mut reader, writer, buf)?;
            return Ok(0);
        }
    }

    let mut total_redacted = 0usize;
    let mut line_buf: Vec<u8> = Vec::new();
    loop {
        let before_len = line_buf.len();
        let cap = MAX_STREAM_LINE_BYTES.saturating_sub(before_len);
        let n = reader
            .by_ref()
            .take(cap as u64)
            .read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            if !line_buf.is_empty() {
                let added = redact_line_bytes(&line_buf, writer, redactor)?;
                total_redacted = total_redacted.saturating_add(added);
                line_buf.clear();
            }
            break;
        }
        let ended_with_nl = line_buf.last().copied() == Some(b'\n');
        if ended_with_nl || line_buf.len() < MAX_STREAM_LINE_BYTES {
            let added = redact_line_bytes(&line_buf, writer, redactor)?;
            total_redacted = total_redacted.saturating_add(added);
            line_buf.clear();
        } else {
            let split = find_safe_chunk_split(&line_buf);
            if let Some(head) = line_buf.get(..split) {
                let added = redact_line_bytes(head, writer, redactor)?;
                total_redacted = total_redacted.saturating_add(added);
            }
            line_buf.drain(..split);
        }
    }
    Ok(total_redacted)
}

fn stream_redact_text_file<W: Write>(
    file: File,
    writer: &mut W,
    redactor: &FlagRedactor,
    buf: &mut [u8],
) -> io::Result<usize> {
    stream_redact_text_reader(file, writer, redactor, buf, false)
}

pub(super) fn normalize_parent_dir(path: &Path) -> CtfResult<PathBuf> {
    match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Ok(PathBuf::from(".")),
        Some(p) => Ok(p.to_path_buf()),
        None => Err(CtfError::validation(
            "out_path",
            "export path has no parent directory",
        )),
    }
}

pub fn export_workspace(
    ws_path: &Path,
    out_path: Option<&Path>,
    opts: &ExportOptions,
) -> CtfResult<ExportOutcome> {
    let raw_meta = fs::symlink_metadata(ws_path)
        .map_err(|err| CtfError::io(format!("stat {}", ws_path.display()), err))?;
    if raw_meta.file_type().is_symlink() {
        return Err(CtfError::validation(
            "workspace",
            format!("refusing to export symlink workspace: {}", ws_path.display()),
        ));
    }
    let src = fs::canonicalize(ws_path)
        .map_err(|err| CtfError::io(format!("canonicalizing {}", ws_path.display()), err))?;
    if !src.is_dir() {
        return Err(CtfError::not_found("workspace", src.display().to_string()));
    }

    let ws_name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("workspace"));
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let default_name = format!("{ws_name}_export_{stamp}.zip");

    let zip_path_raw = match out_path {
        None => src
            .parent()
            .ok_or_else(|| CtfError::storage("workspace has no parent directory"))?
            .join(ARCHIVE_DIR_NAME)
            .join(&default_name),
        Some(p) if p.is_dir() => p.join(&default_name),
        Some(p) => p.to_path_buf(),
    };

    let zip_parent_raw = normalize_parent_dir(&zip_path_raw)?;
    validate_dest_outside_src(
        &src,
        &zip_parent_raw,
        "out_path",
        "export zip destination must lie outside the source workspace",
    )?;
    let file_mode = if opts.strip_secrets {
        MODE_PUBLIC
    } else {
        MODE_PRIVATE
    };
    if out_path.is_none() || !opts.strip_secrets {
        ensure_dir_mode(&zip_parent_raw, MODE_DIR_PRIVATE)?;
    } else {
        fs::create_dir_all(&zip_parent_raw)
            .map_err(|err| CtfError::storage(format!("cannot prepare export dir: {err}")))?;
    }
    let zip_parent = fs::canonicalize(&zip_parent_raw)
        .map_err(|err| CtfError::storage(format!("cannot resolve export dir: {err}")))?;
    if zip_parent == src || zip_parent.starts_with(&src) {
        return Err(CtfError::validation(
            "out_path",
            "export zip destination must lie outside the source workspace",
        ));
    }
    let zip_file_name = zip_path_raw
        .file_name()
        .ok_or_else(|| CtfError::validation("out_path", "export path has no filename"))?;
    let zip_path = zip_parent.join(zip_file_name);

    let redactor = if opts.strip_secrets {
        Some(FlagRedactor::from_workspace(
            &src,
            opts.flag_format.as_deref(),
            &opts.extra_flags,
            opts.smart_redaction,
        ))
    } else {
        None
    };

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
        if rel_posix.is_empty() {
            continue;
        }
        if !opts.strip_secrets && is_archive_default_excluded(&rel_posix) {
            continue;
        }
        rel_files.push((rel_posix, path.to_path_buf()));
    }
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files_count = 0u64;
    let mut stripped_count = 0usize;
    let mut io_buf = vec![0u8; STREAM_CHUNK_BYTES];

    let mut atomic = AtomicFile::create(&zip_path, file_mode)?;
    {
        let out_file = atomic.as_file_mut()?;
        let buf_writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_file);
        let mut zip_writer = ZipWriter::new(buf_writer);

        for (rel_posix, fpath) in &rel_files {
            if opts.strip_secrets && is_stripped_secret_path(rel_posix) {
                stripped_count = stripped_count.saturating_add(1);
                continue;
            }
            if is_archive_default_excluded(rel_posix) {
                continue;
            }

            let Some((mut file, meta)) = open_verified_regular_file(&src, fpath) else {
                continue;
            };
            let size = meta.len();
            let method = zip_method_for_path(rel_posix);
            let mut file_opts = SimpleFileOptions::default()
                .compression_method(method)
                .large_file(size >= 0xFFFF_FFFF);
            #[cfg(unix)]
            {
                file_opts = file_opts.unix_permissions(meta.mode() & 0o777);
            }

            zip_writer
                .start_file(rel_posix, file_opts)
                .map_err(|err| CtfError::archive(format!("zip start_file {rel_posix}: {err}")))?;

            if let Some(ref red) = redactor {
                let is_json = rel_posix.to_ascii_lowercase().ends_with(".json");
                if is_json {
                    if size <= JSON_AST_MAX_BYTES {
                        let mut raw = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
                        Read::by_ref(&mut file)
                            .take(JSON_AST_MAX_BYTES.saturating_add(1))
                            .read_to_end(&mut raw)
                            .map_err(|err| {
                                CtfError::io(format!("reading json {rel_posix}"), err)
                            })?;
                        if (raw.len() as u64) > JSON_AST_MAX_BYTES {
                            file.seek(SeekFrom::Start(0)).map_err(|err| {
                                CtfError::io(format!("seeking oversized json {rel_posix}"), err)
                            })?;
                            let added = stream_redact_text_reader(
                                file,
                                &mut zip_writer,
                                red,
                                &mut io_buf,
                                true,
                            )
                            .map_err(|err| {
                                CtfError::io(
                                    format!("streaming redacted json {rel_posix}"),
                                    err,
                                )
                            })?;
                            stripped_count = stripped_count.saturating_add(added);
                        } else {
                            let stripped_bom = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                            match serde_json::from_slice::<Value>(stripped_bom) {
                                Ok(mut parsed) => {
                                    let added = redact_json_value(&mut parsed, red);
                                    if added > 0 {
                                        stripped_count = stripped_count.saturating_add(added);
                                        let mut rendered = serde_json::to_vec_pretty(&parsed)?;
                                        rendered.push(b'\n');
                                        zip_writer.write_all(&rendered).map_err(|err| {
                                            CtfError::io(format!("writing json {rel_posix}"), err)
                                        })?;
                                    } else {
                                        zip_writer.write_all(&raw).map_err(|err| {
                                            CtfError::io(format!("writing json {rel_posix}"), err)
                                        })?;
                                    }
                                }
                                Err(_) => {
                                    let added = stream_redact_text_reader(
                                        Cursor::new(raw),
                                        &mut zip_writer,
                                        red,
                                        &mut io_buf,
                                        true,
                                    )
                                    .map_err(|err| {
                                        CtfError::io(
                                            format!(
                                                "streaming redacted malformed json {rel_posix}"
                                            ),
                                            err,
                                        )
                                    })?;
                                    stripped_count = stripped_count.saturating_add(added);
                                }
                            }
                        }
                    } else {
                        let added = stream_redact_text_reader(
                            file,
                            &mut zip_writer,
                            red,
                            &mut io_buf,
                            true,
                        )
                        .map_err(|err| {
                            CtfError::io(
                                format!("streaming redacted oversized json {rel_posix}"),
                                err,
                            )
                        })?;
                        stripped_count = stripped_count.saturating_add(added);
                    }
                } else if is_redactable_text_path(rel_posix) {
                    let added = stream_redact_text_file(file, &mut zip_writer, red, &mut io_buf)
                        .map_err(|err| {
                            CtfError::io(format!("streaming redacted text {rel_posix}"), err)
                        })?;
                    stripped_count = stripped_count.saturating_add(added);
                } else {
                    stream_copy_256k(&mut file, &mut zip_writer, &mut io_buf).map_err(|err| {
                        CtfError::io(format!("streaming binary {rel_posix}"), err)
                    })?;
                }
            } else {
                stream_copy_256k(&mut file, &mut zip_writer, &mut io_buf).map_err(|err| {
                    CtfError::io(format!("streaming file {rel_posix}"), err)
                })?;
            }

            files_count = files_count.saturating_add(1);
        }

        let mut buf_writer = zip_writer
            .finish()
            .map_err(|err| CtfError::archive(format!("finalizing export zip: {err}")))?;
        buf_writer
            .flush()
            .map_err(|err| CtfError::io("flushing export zip", err))?;
    }
    atomic.commit()?;

    Ok(ExportOutcome {
        zip_path,
        files_count,
        stripped_count,
    })
}

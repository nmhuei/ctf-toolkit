use ctf_core::sanitize::{
    is_placeholder_body, sanitize_terminal_text, scrub_sensitive_text, validate_contained_rel_path,
};
use ctf_core::secret::SecretString;
use regex::Regex;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const LOG_INITIAL_TAIL_BYTES: u64 = 64 * 1024;
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;
const TRUNCATED_LINE_SUFFIX: &[u8] = " …[truncated]".as_bytes();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTailMsg {
    pub generation: u64,
    pub line: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScrubContext {
    pub hoarded_flags: Vec<SecretString>,
    pub flag_regex: Option<Regex>,
}

pub fn validate_challenge_log_id(cid: &str) -> bool {
    if cid.is_empty() || cid.len() > 128 {
        return false;
    }
    if cid.contains("..") || cid.starts_with('.') {
        return false;
    }
    cid.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn redact_log_flag_strict(raw_flag: &str) -> String {
    let trimmed = raw_flag.trim();
    if trimmed.is_empty() {
        return String::from("••••••");
    }
    if let Some(open_idx) = trimmed.find('{') {
        let prefix: String = trimmed
            .get(..open_idx)
            .unwrap_or_default()
            .chars()
            .take(6)
            .collect();
        if !prefix.is_empty() && trimmed.ends_with('}') {
            return format!("{prefix}{{••••••}}");
        }
    }
    let head: String = trimmed.chars().take(2).collect();
    if head.is_empty() {
        String::from("••••••")
    } else {
        format!("{head}••••••")
    }
}

pub fn compile_flag_scrub_regex(raw: &str) -> Option<Regex> {
    let mut body = raw.trim();
    if body.is_empty() {
        return None;
    }
    if let Some(stripped) = body.strip_prefix('^') {
        body = stripped;
    }
    if let Some(stripped) = body.strip_suffix('$') {
        body = stripped;
    }
    let normalized = if let Some(prefix) = body.strip_suffix("{...}") {
        format!(r"{}\{{[^{{}}\r\n]{{1,200}}?\}}", regex::escape(prefix))
    } else {
        body.replace(r"\{(.+)\}", r"\{[^{}\r\n]{1,200}?\}")
            .replace(r"\{(.*)\}", r"\{[^{}\r\n]{1,200}?\}")
            .replace(r"\{.+\}", r"\{[^{}\r\n]{1,200}?\}")
            .replace(r"\{.*\}", r"\{[^{}\r\n]{1,200}?\}")
            .replace("{.+}", r"\{[^{}\r\n]{1,200}?\}")
            .replace("{.*}", r"\{[^{}\r\n]{1,200}?\}")
            .replace(r"\{[^}]+\}", r"\{[^{}\r\n]{1,200}?\}")
    };
    let re = Regex::new(&normalized).ok()?;
    if re.is_match("") {
        return None;
    }
    Some(re)
}

static GENERIC_FLAG_CANDIDATE_RE: OnceLock<Option<Regex>> = OnceLock::new();

fn generic_flag_candidate_regex() -> Option<&'static Regex> {
    GENERIC_FLAG_CANDIDATE_RE
        .get_or_init(|| Regex::new(r"(?i)\b[a-z0-9][a-z0-9_-]{1,23}\{([^\s\{\}]{6,160})\}").ok())
        .as_ref()
}

pub fn scrub_log_line(
    line: &str,
    hoarded_flags: &[SecretString],
    flag_regex: Option<&Regex>,
) -> String {
    let mut out = sanitize_terminal_text(line);
    let mut ordered: Vec<&str> = hoarded_flags
        .iter()
        .map(|s| s.expose_secret().trim())
        .filter(|s| !s.is_empty())
        .collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));

    for raw in ordered {
        if out.contains(raw) {
            let preview = redact_log_flag_strict(raw);
            out = out.replace(raw, &preview);
        }
    }

    if let Some(re) = flag_regex {
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let matched = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
                redact_log_flag_strict(matched)
            })
            .into_owned();
    } else if let Some(re) = generic_flag_candidate_regex() {
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or_default();
                let body = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
                if is_placeholder_body(body) {
                    full.to_owned()
                } else {
                    String::from("[REDACTED_FLAG]")
                }
            })
            .into_owned();
    }

    let scrubbed = scrub_sensitive_text(&out, flag_regex, None);
    sanitize_terminal_text(&scrubbed)
}

pub(super) fn scrub_bot_text(text: &str, scrub: &ScrubContext) -> String {
    scrub_log_line(text, &scrub.hoarded_flags, scrub.flag_regex.as_ref())
}

pub(super) fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn validate_allowed_log_path(workspace: &Path, path: &Path) -> Option<PathBuf> {
    let roots = [
        workspace.join(".ctf").join("logs"),
        workspace.join(".ctf-bot").join("workers"),
    ];
    for root in roots {
        if let Ok(rel) = path.strip_prefix(&root)
            && let Ok(safe) = validate_contained_rel_path(&root, rel)
            && is_regular_non_symlink(&safe)
        {
            return Some(safe);
        }
    }
    None
}

async fn drain_until_newline<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<bool> {
    let mut discarded_payload = false;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(discarded_payload);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if avail
                .get(..pos)
                .is_some_and(|prefix| prefix.iter().any(|&b| b != b'\r'))
            {
                discarded_payload = true;
            }
            let consume_len = pos.saturating_add(1);
            reader.consume(consume_len);
            return Ok(discarded_payload);
        }
        if avail.iter().any(|&b| b != b'\r') {
            discarded_payload = true;
        }
        let len = avail.len();
        reader.consume(len);
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let n = (&mut *reader).take(limit).read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(0);
    }
    if n >= max_bytes && buf.last() != Some(&b'\n') {
        let drained = drain_until_newline(reader).await?;
        if drained {
            buf.extend_from_slice(TRUNCATED_LINE_SUFFIX);
        }
    }
    Ok(n)
}

pub(super) fn spawn_log_tail_with_scrub(
    workspace: PathBuf,
    path: PathBuf,
    generation: u64,
    tx: mpsc::Sender<LogTailMsg>,
    scrub_rx: watch::Receiver<Arc<ScrubContext>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ws_v = workspace.clone();
        let path_v = path.clone();
        let safe_path =
            tokio::task::spawn_blocking(move || validate_allowed_log_path(&ws_v, &path_v))
                .await
                .ok()
                .flatten();
        let Some(safe_path) = safe_path else {
            let _ = tx
                .send(LogTailMsg {
                    generation,
                    line: String::from("Blocked unsafe log file path"),
                })
                .await;
            return;
        };
        let Ok(mut file) = File::open(&safe_path).await else {
            let _ = tx
                .send(LogTailMsg {
                    generation,
                    line: format!("Unable to open log file {}", safe_path.display()),
                })
                .await;
            return;
        };
        let Ok(meta) = file.metadata().await else {
            let _ = tx
                .send(LogTailMsg {
                    generation,
                    line: String::from("Unable to stat log file"),
                })
                .await;
            return;
        };
        if !meta.is_file() {
            let _ = tx
                .send(LogTailMsg {
                    generation,
                    line: String::from("Refused non-regular log file"),
                })
                .await;
            return;
        }

        let mut discard_first_partial = false;
        if meta.len() > LOG_INITIAL_TAIL_BYTES {
            let target = meta.len().saturating_sub(LOG_INITIAL_TAIL_BYTES);
            let seek_pos = target.saturating_sub(1);
            if file.seek(SeekFrom::Start(seek_pos)).await.is_ok() && target > 0 {
                discard_first_partial = true;
            }
        }

        let mut reader = BufReader::new(file);
        if discard_first_partial && drain_until_newline(&mut reader).await.is_err() {
            return;
        }

        let mut raw_buf = Vec::with_capacity(1024);
        loop {
            match read_bounded_line(&mut reader, &mut raw_buf, MAX_LOG_LINE_BYTES).await {
                Ok(0) => {
                    if tx.is_closed() {
                        break;
                    }
                    if let Ok(cur_pos) = reader.stream_position().await
                        && let Ok(cur_meta) = reader.get_ref().metadata().await
                        && cur_meta.len() < cur_pos
                    {
                        let _ = reader.seek(SeekFrom::Start(0)).await;
                        continue;
                    }
                    tokio::select! {
                        () = tx.closed() => break,
                        () = tokio::time::sleep(Duration::from_millis(150)) => {}
                    }
                }
                Ok(_) => {
                    while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
                        let _ = raw_buf.pop();
                    }
                    let decoded = String::from_utf8_lossy(&raw_buf);
                    let ctx = Arc::clone(&scrub_rx.borrow());
                    let scrubbed =
                        scrub_log_line(&decoded, &ctx.hoarded_flags, ctx.flag_regex.as_ref());
                    if tx
                        .send(LogTailMsg {
                            generation,
                            line: scrubbed,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

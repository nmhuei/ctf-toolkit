use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader as StdBufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::bus_state::{BotBusState, payload_slot_index};
use super::protocol::BotBusEvent;

pub const BUS_MAX_BYTES: u64 = 4 * 1024 * 1024;
pub const BUS_MAX_EVENTS: usize = 2_000;
pub const BUS_COMPACT_KEEP_EVENTS: usize = 1_000;
pub const BUS_MAX_LINE_BYTES: usize = 256 * 1024;
const BUS_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const BUS_MAX_PRESERVED_DEAD_ENDS: usize = 128;

pub fn bus_lock_path(bus_path: &Path) -> PathBuf {
    let mut os = bus_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn ensure_private_dir(dir: &Path) -> CtfResult<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| CtfError::io(format!("creating bus directory {}", dir.display()), e))
}

#[cfg(unix)]
fn verify_and_tighten_private_file(file: &File, path: &Path) -> CtfResult<std::fs::Metadata> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "bus_path",
            format!("{} is not a regular file", path.display()),
        ));
    }
    if (meta.mode() & 0o7777) != 0o600 {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(meta)
}

#[cfg(not(unix))]
fn verify_and_tighten_private_file(file: &File, path: &Path) -> CtfResult<std::fs::Metadata> {
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "bus_path",
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(meta)
}

#[cfg(unix)]
fn file_inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

pub struct BusFileLock {
    file: File,
}

impl BusFileLock {
    fn open_lock_file(bus_path: &Path) -> CtfResult<File> {
        let lock_path = bus_lock_path(bus_path);
        if let Some(parent) = lock_path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| CtfError::io(format!("opening bus lock {}", lock_path.display()), e))?;
        let _ = verify_and_tighten_private_file(&file, &lock_path)?;
        Ok(file)
    }

    fn lock_with_timeout(bus_path: &Path, exclusive: bool, timeout: Duration) -> CtfResult<Self> {
        let file = Self::open_lock_file(bus_path)?;
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff_ms = 2u64;
        loop {
            let attempt = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match attempt {
                Ok(()) => return Ok(Self { file }),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(err)) => {
                    return Err(CtfError::io(
                        format!("locking bus {}", bus_path.display()),
                        err,
                    ));
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                return Err(CtfError::storage_retryable(format!(
                    "timed out waiting for bus lock on {} after {}ms",
                    bus_path.display(),
                    timeout.as_millis()
                )));
            }
            let jitter_span = (backoff_ms / 2).max(1);
            let jitter = u64::from(rand::random::<u8>()) % jitter_span;
            let sleep_ms = backoff_ms.saturating_add(jitter).min(50);
            let sleep_dur = match deadline {
                Some(d) => Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now)),
                None => Duration::from_millis(sleep_ms),
            };
            std::thread::sleep(sleep_dur);
            backoff_ms = backoff_ms.saturating_mul(2).min(50);
        }
    }

    pub fn lock_shared(bus_path: &Path) -> CtfResult<Self> {
        Self::lock_with_timeout(bus_path, false, BUS_LOCK_TIMEOUT)
    }

    pub fn lock_exclusive(bus_path: &Path) -> CtfResult<Self> {
        Self::lock_with_timeout(bus_path, true, BUS_LOCK_TIMEOUT)
    }
}

impl Drop for BusFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusCursor {
    pub inode: u64,
    pub offset: u64,
}

struct TempUnlinkGuard {
    path: Option<PathBuf>,
}

impl TempUnlinkGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempUnlinkGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn write_atomic_nosync_private(target_path: &Path, bytes: &[u8]) -> CtfResult<()> {
    let parent = match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_private_dir(parent)?;
    let pid = std::process::id();
    let mut created: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        rand::fill(&mut rnd);
        let temp_name = format!(".bus.tmp.{pid}.{}", hex::encode(rnd));
        let candidate = parent.join(temp_name);
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CtfError::io(
                    format!("creating compacted bus temp file {}", candidate.display()),
                    err,
                ));
            }
        }
    }
    let Some((temp_path, mut file)) = created else {
        return Err(CtfError::storage(
            "failed to allocate unique temp file for bus compaction",
        ));
    };
    let mut guard = TempUnlinkGuard::new(temp_path.clone());
    let _ = verify_and_tighten_private_file(&file, &temp_path)?;
    file.write_all(bytes).map_err(|e| {
        CtfError::io(
            format!("writing compacted bus temp file {}", temp_path.display()),
            e,
        )
    })?;
    file.flush().map_err(|e| {
        CtfError::io(
            format!("flushing compacted bus temp file {}", temp_path.display()),
            e,
        )
    })?;
    drop(file);
    std::fs::rename(&temp_path, target_path).map_err(|e| {
        CtfError::io(
            format!("renaming compacted bus to {}", target_path.display()),
            e,
        )
    })?;
    guard.disarm();
    Ok(())
}

fn build_ndjson_buf(lines: &[String]) -> Vec<u8> {
    let cap: usize = lines.iter().map(|l| l.len().saturating_add(1)).sum();
    let mut buf = Vec::with_capacity(cap);
    for line in lines {
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    buf
}

fn count_bus_newlines(bus_path: &Path) -> CtfResult<(usize, u64)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(bus_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            return Err(CtfError::io(
                format!("opening bus file {}", bus_path.display()),
                err,
            ));
        }
    };
    let len = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus file {}", bus_path.display()), e))?
        .len();
    let mut count = 0usize;
    let mut buf = [0u8; 8192];
    let mut last_byte = b'\n';
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CtfError::io(format!("counting bus lines {}", bus_path.display()), e))?;
        if n == 0 {
            break;
        }
        let slice = buf.get(..n).unwrap_or_default();
        for &b in slice {
            if b == b'\n' {
                count = count.saturating_add(1);
            }
            last_byte = b;
        }
    }
    if len > 0 && last_byte != b'\n' {
        count = count.saturating_add(1);
    }
    Ok((count, len))
}

fn compact_bus_lines_preserving_state(combined: Vec<String>) -> Vec<String> {
    let start_idx = combined.len().saturating_sub(BUS_COMPACT_KEEP_EVENTS);
    let mut latest_claim_by_slot: HashMap<usize, (usize, bool)> = HashMap::new();
    let mut early_dead_ends: Vec<usize> = Vec::new();
    let mut seen_dead_ends: HashSet<String> = HashSet::new();

    for (idx, line) in combined.iter().enumerate() {
        let Ok(ev) = serde_json::from_str::<BotBusEvent>(line) else {
            continue;
        };
        if ev.kind == "surface_claim" {
            let slot_key = payload_slot_index(&ev.payload).unwrap_or(0);
            let released = ev
                .payload
                .get("released")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            latest_claim_by_slot.insert(slot_key, (idx, released));
        } else if ev.kind == "dead_end" && idx < start_idx && seen_dead_ends.insert(line.clone()) {
            early_dead_ends.push(idx);
        }
    }

    let mut preserved_indices: Vec<usize> = latest_claim_by_slot
        .into_values()
        .filter_map(|(idx, released)| (!released && idx < start_idx).then_some(idx))
        .collect();
    if early_dead_ends.len() > BUS_MAX_PRESERVED_DEAD_ENDS {
        let drop_n = early_dead_ends
            .len()
            .saturating_sub(BUS_MAX_PRESERVED_DEAD_ENDS);
        early_dead_ends.drain(..drop_n);
    }
    preserved_indices.extend(early_dead_ends);
    preserved_indices.sort_unstable();
    preserved_indices.dedup();

    let preserved_count = preserved_indices.len();
    let mut kept: Vec<String> = Vec::with_capacity(
        preserved_count.saturating_add(combined.len().saturating_sub(start_idx)),
    );
    for idx in preserved_indices {
        if let Some(line) = combined.get(idx) {
            kept.push(line.clone());
        }
    }
    kept.extend(combined.into_iter().skip(start_idx));

    let mut kept_bytes: u64 = kept
        .iter()
        .map(|l| u64::try_from(l.len()).unwrap_or(0).saturating_add(1))
        .sum();
    let mut tail_start = preserved_count;
    while kept.len() > 1 && kept_bytes > BUS_MAX_BYTES {
        let remove_idx = if tail_start < kept.len() && kept.len().saturating_sub(tail_start) > 1 {
            tail_start
        } else {
            tail_start = tail_start.saturating_sub(1);
            0
        };
        let removed = kept.remove(remove_idx);
        kept_bytes = kept_bytes
            .saturating_sub(u64::try_from(removed.len()).unwrap_or(0).saturating_add(1));
    }
    kept
}

pub fn read_bounded_utf8_lossy_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<(String, bool)>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut saw_any = false;
    let mut truncated = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        saw_any = true;

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, consume_len, found_nl) = match newline_pos {
            Some(pos) => (
                available.get(..pos).unwrap_or_default(),
                pos.saturating_add(1),
                true,
            ),
            None => (available, available.len(), false),
        };

        if !truncated {
            let remaining = max_bytes.saturating_sub(buf.len());
            if chunk.len() <= remaining {
                buf.extend_from_slice(chunk);
            } else {
                if remaining > 0
                    && let Some(head) = chunk.get(..remaining)
                {
                    buf.extend_from_slice(head);
                }
                truncated = true;
            }
        }

        reader.consume(consume_len);
        if found_nl {
            break;
        }
    }

    if !truncated && buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some((String::from_utf8_lossy(&buf).into_owned(), truncated)))
}

fn open_bus_file_read_nofollow(bus_path: &Path) -> CtfResult<Option<(File, std::fs::Metadata)>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(bus_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "bus_path",
                    format!("refusing symlink bus file {}", bus_path.display()),
                ));
            }
            return Err(CtfError::io(
                format!("opening bus file {}", bus_path.display()),
                err,
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus file {}", bus_path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "bus_path",
            format!("bus file {} is not a regular file", bus_path.display()),
        ));
    }
    Ok(Some((file, meta)))
}

pub fn read_bus_lines_unlocked(bus_path: &Path) -> CtfResult<(Vec<String>, u64)> {
    let Some((file, meta)) = open_bus_file_read_nofollow(bus_path)? else {
        return Ok((Vec::new(), 0));
    };
    let file_len = meta.len();
    let mut reader = StdBufReader::new(file);
    let mut lines = Vec::new();
    let max_total_bytes =
        BUS_MAX_BYTES.saturating_add(u64::try_from(BUS_MAX_LINE_BYTES).unwrap_or(0));
    let mut total_read: u64 = 0;

    while let Some((line, _)) = read_bounded_utf8_lossy_line(&mut reader, BUS_MAX_LINE_BYTES)
        .map_err(|e| CtfError::io(format!("reading bus file {}", bus_path.display()), e))?
    {
        total_read = total_read
            .saturating_add(u64::try_from(line.len()).unwrap_or(0))
            .saturating_add(1);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
        if total_read >= max_total_bytes {
            break;
        }
    }
    Ok((lines, file_len))
}

pub fn read_bus_lines_from_cursor(bus_path: &Path, cursor: &mut BusCursor) -> CtfResult<Vec<String>> {
    let _lock = BusFileLock::lock_shared(bus_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(bus_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            cursor.inode = 0;
            cursor.offset = 0;
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("opening bus file {}", bus_path.display()),
                err,
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat bus file {}", bus_path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "bus_path",
            format!("bus file {} is not a regular file", bus_path.display()),
        ));
    }
    let file_len = meta.len();
    let file_ino = file_inode(&meta);
    if (file_ino != 0 && cursor.inode != file_ino) || file_len < cursor.offset {
        cursor.inode = file_ino;
        cursor.offset = 0;
    }
    if file_len == cursor.offset {
        cursor.inode = file_ino;
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(cursor.offset))
        .map_err(|e| CtfError::io(format!("seeking bus file {}", bus_path.display()), e))?;
    let mut reader = StdBufReader::new(file);
    let mut lines = Vec::new();
    let max_total_bytes =
        BUS_MAX_BYTES.saturating_add(u64::try_from(BUS_MAX_LINE_BYTES).unwrap_or(0));
    let mut total_read: u64 = 0;

    while let Some((line, _)) = read_bounded_utf8_lossy_line(&mut reader, BUS_MAX_LINE_BYTES)
        .map_err(|e| CtfError::io(format!("reading bus file {}", bus_path.display()), e))?
    {
        total_read = total_read
            .saturating_add(u64::try_from(line.len()).unwrap_or(0))
            .saturating_add(1);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
        if total_read >= max_total_bytes {
            break;
        }
    }
    cursor.offset = reader.stream_position().unwrap_or(file_len);
    cursor.inode = file_ino;
    Ok(lines)
}

pub fn read_bus_lines_from_offset(bus_path: &Path, offset: &mut u64) -> CtfResult<Vec<String>> {
    let _lock = BusFileLock::lock_shared(bus_path)?;
    let Some((mut file, meta)) = open_bus_file_read_nofollow(bus_path)? else {
        *offset = 0;
        return Ok(Vec::new());
    };
    let file_len = meta.len();
    if file_len < *offset {
        *offset = 0;
    }
    if file_len == *offset {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(*offset))
        .map_err(|e| CtfError::io(format!("seeking bus file {}", bus_path.display()), e))?;
    let mut reader = StdBufReader::new(file);
    let mut lines = Vec::new();
    let max_total_bytes =
        BUS_MAX_BYTES.saturating_add(u64::try_from(BUS_MAX_LINE_BYTES).unwrap_or(0));
    let mut total_read: u64 = 0;

    while let Some((line, _)) = read_bounded_utf8_lossy_line(&mut reader, BUS_MAX_LINE_BYTES)
        .map_err(|e| CtfError::io(format!("reading bus file {}", bus_path.display()), e))?
    {
        total_read = total_read
            .saturating_add(u64::try_from(line.len()).unwrap_or(0))
            .saturating_add(1);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
        if total_read >= max_total_bytes {
            break;
        }
    }
    *offset = reader.stream_position().unwrap_or(file_len);
    Ok(lines)
}

pub fn read_bus_lines_locked(bus_path: &Path) -> CtfResult<Vec<String>> {
    let mut cursor = BusCursor::default();
    read_bus_lines_from_cursor(bus_path, &mut cursor)
}

pub fn load_bus_state_locked(bus_path: &Path) -> CtfResult<BotBusState> {
    let lines = read_bus_lines_locked(bus_path)?;
    let mut state = BotBusState::default();
    for line in lines {
        if let Ok(event) = serde_json::from_str::<BotBusEvent>(&line) {
            state.apply_event(event);
        }
    }
    Ok(state)
}

pub fn append_bus_lines_under_lock(
    bus_path: &Path,
    _lock: &BusFileLock,
    lines: &[String],
    existing_lines: Option<&[String]>,
    existing_len: Option<u64>,
) -> CtfResult<()> {
    if lines.is_empty() {
        return Ok(());
    }
    if let Some(parent) = bus_path.parent() {
        ensure_private_dir(parent)?;
    }

    let added_bytes: u64 = lines
        .iter()
        .map(|l| u64::try_from(l.len()).unwrap_or(0).saturating_add(1))
        .sum();
    let (existing_count, current_len) = match (existing_lines, existing_len) {
        (Some(ex), Some(len)) => (ex.len(), len),
        (Some(ex), None) => {
            let len = std::fs::metadata(bus_path).map(|m| m.len()).unwrap_or(0);
            (ex.len(), len)
        }
        (None, _) => count_bus_newlines(bus_path)?,
    };
    let total_count = existing_count.saturating_add(lines.len());
    let needs_compact =
        current_len.saturating_add(added_bytes) > BUS_MAX_BYTES || total_count > BUS_MAX_EVENTS;

    if !needs_compact {
        let buf = build_ndjson_buf(lines);
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(bus_path)
            .map_err(|e| CtfError::io(format!("opening bus file {}", bus_path.display()), e))?;
        let pre_len = verify_and_tighten_private_file(&file, bus_path)?.len();
        if let Err(err) = file.write_all(&buf) {
            let _ = file.set_len(pre_len);
            return Err(CtfError::io(
                format!("appending bus file {}", bus_path.display()),
                err,
            ));
        }
        file.flush()
            .map_err(|e| CtfError::io(format!("flushing bus file {}", bus_path.display()), e))?;
        return Ok(());
    }

    let mut combined: Vec<String> = if let Some(ex) = existing_lines {
        let mut v = Vec::with_capacity(ex.len().saturating_add(lines.len()));
        v.extend(ex.iter().cloned());
        v
    } else {
        read_bus_lines_unlocked(bus_path)?.0
    };
    combined.extend(lines.iter().cloned());

    let kept = compact_bus_lines_preserving_state(combined);
    let compacted = build_ndjson_buf(&kept);
    write_atomic_nosync_private(bus_path, &compacted)
}

pub fn append_bus_lines_locked(bus_path: &Path, lines: &[String]) -> CtfResult<()> {
    let lock = BusFileLock::lock_exclusive(bus_path)?;
    append_bus_lines_under_lock(bus_path, &lock, lines, None, None)
}

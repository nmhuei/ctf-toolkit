use crate::atomic::{
    MODE_DIR_PRIVATE, MODE_PRIVATE, SyncPolicy, ensure_dir_mode, write_atomic_with_policy,
};
use crate::locks::{LockKind, ProcessLockManager};
use chrono::Utc;
use ctf_core::binary_cache::{
    BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome, normalize_blake3_hex, validate_blake3_hex,
};
use ctf_core::error::{CtfError, CtfResult};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 256;
pub const DEFAULT_MAX_CACHE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_CACHE_TTL_SECS: u64 = 30 * 86_400;

const CACHE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CACHE_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
const HASH_BUFFER_BYTES: usize = 64 * 1024;
const CACHE_LOCK_SHARDS: u8 = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCachePruneReport {
    pub removed_expired: usize,
    pub removed_corrupt: usize,
    pub removed_evicted: usize,
    pub remaining_entries: usize,
    pub remaining_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct AnalysisCacheStore {
    root_dir: PathBuf,
}

fn shard_lock_kind(normalized_blake3: &str) -> LockKind {
    let first_byte = normalized_blake3
        .get(..2)
        .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        .unwrap_or(0);
    let shard = first_byte % CACHE_LOCK_SHARDS;
    LockKind::OriginGate(format!("analysis_cache:shard_{shard:02x}"))
}

fn prune_lock_kind() -> LockKind {
    LockKind::OriginGate(String::from("analysis_cache:prune"))
}

struct LiveCacheItem {
    path: PathBuf,
    blake3: String,
    updated_at_unix: u64,
    size_bytes: u64,
}

impl AnalysisCacheStore {
    pub fn for_workspace(workspace_root: &Path) -> Self {
        Self {
            root_dir: workspace_root.join(".ctf-bot").join("analysis_cache"),
        }
    }

    pub fn from_dir(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn hash_file_blake3(path: &Path) -> CtfResult<String> {
        hash_file_blake3(path)
    }

    fn lock_manager(&self) -> ProcessLockManager {
        let locks_dir = self.root_dir.join(".locks");
        ProcessLockManager::from_dirs(locks_dir.clone(), locks_dir)
    }

    fn entry_path(&self, blake3: &str) -> CtfResult<(String, PathBuf)> {
        let normalized = normalize_blake3_hex(blake3).ok_or_else(|| {
            CtfError::validation(
                "blake3",
                "invalid BLAKE3 digest: expected 64 hexadecimal characters",
            )
        })?;
        let path = self.root_dir.join(format!("{normalized}.json"));
        Ok((normalized, path))
    }

    pub fn get(&self, blake3: &str) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
        let (normalized, path) = self.entry_path(blake3)?;
        read_entry_at(&path, &normalized)
    }

    pub fn get_fresh(
        &self,
        blake3: &str,
        max_age_secs: u64,
    ) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
        let Some(entry) = self.get(blake3)? else {
            return Ok(None);
        };
        let now_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        if now_unix.saturating_sub(entry.updated_at_unix) > max_age_secs {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    pub fn put_merge(
        &self,
        entry: &BinaryAnalysisCacheEntry,
    ) -> CtfResult<(BinaryAnalysisCacheEntry, BinaryCacheMergeOutcome)> {
        let (normalized, path) = self.entry_path(&entry.blake3)?;
        ensure_dir_mode(&self.root_dir, MODE_DIR_PRIVATE)?;

        let lock_mgr = self.lock_manager();
        let lock_kind = shard_lock_kind(&normalized);
        let _guard = lock_mgr.acquire_with_timeout(
            &lock_kind,
            "analysis_cache_put_merge",
            CACHE_LOCK_TIMEOUT,
        )?;

        let now_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        let mut incoming = entry.clone();
        incoming.blake3 = normalized.clone();
        incoming.sanitize();

        let existing_opt = match read_entry_at(&path, &normalized) {
            Ok(opt) => opt,
            Err(CtfError::Storage { .. }) => None,
            Err(err) => return Err(err),
        };

        let (merged, outcome) = match existing_opt {
            Some(mut existing) => {
                let merge_out = existing.merge_from(&incoming);
                existing.updated_at_unix = existing.updated_at_unix.max(now_unix);
                (existing, merge_out)
            }
            None => {
                incoming.updated_at_unix = incoming.updated_at_unix.max(now_unix);
                let created_out = BinaryCacheMergeOutcome {
                    created: true,
                    symbols_added: incoming.symbols.len(),
                    gadgets_added: incoming.gadgets.len(),
                    strings_added: incoming.interesting_strings.len(),
                    seccomp_added: incoming.seccomp_rules.len(),
                    notes_added: incoming.notes.len(),
                };
                (incoming, created_out)
            }
        };

        let payload = serde_json::to_vec_pretty(&merged)
            .map_err(|err| CtfError::storage(format!("encoding analysis cache entry: {err}")))?;
        if (payload.len() as u64) > MAX_CACHE_ENTRY_BYTES {
            return Err(CtfError::storage(format!(
                "encoded analysis cache entry exceeds {} byte limit ({} bytes)",
                MAX_CACHE_ENTRY_BYTES,
                payload.len()
            )));
        }
        write_atomic_with_policy(&path, &payload, MODE_PRIVATE, SyncPolicy::AtomicNoSync)?;
        Ok((merged, outcome))
    }

    pub fn prune(
        &self,
        max_entries: usize,
        max_total_bytes: u64,
        max_age_secs: u64,
    ) -> CtfResult<AnalysisCachePruneReport> {
        if !self.root_dir.exists() {
            return Ok(AnalysisCachePruneReport::default());
        }
        let lock_mgr = self.lock_manager();
        let prune_kind = prune_lock_kind();
        let _prune_guard = lock_mgr.acquire_with_timeout(
            &prune_kind,
            "analysis_cache_prune",
            CACHE_LOCK_TIMEOUT,
        )?;

        let read_dir = fs::read_dir(&self.root_dir).map_err(|err| {
            CtfError::io(
                format!("reading analysis cache dir {}", self.root_dir.display()),
                err,
            )
        })?;

        let now_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        let mut report = AnalysisCachePruneReport::default();
        let mut live: Vec<LiveCacheItem> = Vec::new();

        for item in read_dir {
            let Ok(dir_entry) = item else {
                continue;
            };
            let path = dir_entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            if !validate_blake3_hex(stem) {
                continue;
            }
            let normalized = stem.to_ascii_lowercase();
            let file_size = meta.len();

            match read_entry_at(&path, &normalized) {
                Ok(Some(parsed)) => {
                    if now_unix.saturating_sub(parsed.updated_at_unix) > max_age_secs {
                        let shard = shard_lock_kind(&normalized);
                        let _shard_guard = lock_mgr.acquire_with_timeout(
                            &shard,
                            "analysis_cache_prune_expired",
                            CACHE_LOCK_TIMEOUT,
                        )?;
                        if remove_file_if_present(&path)? {
                            report.removed_expired = report.removed_expired.saturating_add(1);
                        }
                    } else {
                        live.push(LiveCacheItem {
                            path,
                            blake3: normalized,
                            updated_at_unix: parsed.updated_at_unix,
                            size_bytes: file_size,
                        });
                    }
                }
                Ok(None) => {}
                Err(CtfError::Storage { .. }) => {
                    let shard = shard_lock_kind(&normalized);
                    let _shard_guard = lock_mgr.acquire_with_timeout(
                        &shard,
                        "analysis_cache_prune_corrupt",
                        CACHE_LOCK_TIMEOUT,
                    )?;
                    if remove_file_if_present(&path)? {
                        report.removed_corrupt = report.removed_corrupt.saturating_add(1);
                    }
                }
                Err(_) => {}
            }
        }

        live.sort_by(|a, b| {
            a.updated_at_unix
                .cmp(&b.updated_at_unix)
                .then_with(|| a.blake3.cmp(&b.blake3))
        });

        let mut remaining_entries = live.len();
        let mut remaining_bytes: u64 = live.iter().map(|item| item.size_bytes).sum();

        for item in &live {
            if remaining_entries <= max_entries && remaining_bytes <= max_total_bytes {
                break;
            }
            let shard = shard_lock_kind(&item.blake3);
            let _shard_guard = lock_mgr.acquire_with_timeout(
                &shard,
                "analysis_cache_prune_evict",
                CACHE_LOCK_TIMEOUT,
            )?;
            if remove_file_if_present(&item.path)? {
                report.removed_evicted = report.removed_evicted.saturating_add(1);
                remaining_entries = remaining_entries.saturating_sub(1);
                remaining_bytes = remaining_bytes.saturating_sub(item.size_bytes);
            }
        }

        report.remaining_entries = remaining_entries;
        report.remaining_bytes = remaining_bytes;
        Ok(report)
    }

    pub fn list_entries(&self) -> CtfResult<Vec<BinaryAnalysisCacheEntry>> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        let read_dir = fs::read_dir(&self.root_dir).map_err(|err| {
            CtfError::io(
                format!("reading analysis cache dir {}", self.root_dir.display()),
                err,
            )
        })?;

        let mut entries = Vec::new();
        for item in read_dir {
            let Ok(dir_entry) = item else {
                continue;
            };
            let path = dir_entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            if !validate_blake3_hex(stem) {
                continue;
            }
            if let Ok(Some(parsed)) = read_entry_at(&path, stem) {
                entries.push(parsed);
            }
        }
        entries.sort_by(|a, b| a.blake3.cmp(&b.blake3));
        Ok(entries)
    }
}

pub fn hash_file_blake3(path: &Path) -> CtfResult<String> {
    let mut file = File::open(path)
        .map_err(|err| CtfError::io(format!("opening {} for blake3", path.display()), err))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; HASH_BUFFER_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| CtfError::io(format!("reading {} for blake3", path.display()), err))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn remove_file_if_present(path: &Path) -> CtfResult<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CtfError::io(
            format!("removing analysis cache entry {}", path.display()),
            err,
        )),
    }
}

fn read_entry_at(path: &Path, expected_blake3: &str) -> CtfResult<Option<BinaryAnalysisCacheEntry>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CtfError::io(
                format!("opening analysis cache entry {}", path.display()),
                err,
            ));
        }
    };
    let meta = file.metadata().map_err(|err| {
        CtfError::io(
            format!("stat analysis cache entry {}", path.display()),
            err,
        )
    })?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "analysis_cache",
            format!("cache entry path is not a regular file: {}", path.display()),
        ));
    }
    if meta.len() > MAX_CACHE_ENTRY_BYTES {
        return Err(CtfError::storage(format!(
            "analysis cache entry {} exceeds {} byte limit",
            path.display(),
            MAX_CACHE_ENTRY_BYTES
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_CACHE_ENTRY_BYTES)
        .read_to_end(&mut buf)
        .map_err(|err| {
            CtfError::io(
                format!("reading analysis cache entry {}", path.display()),
                err,
            )
        })?;
    let mut parsed: BinaryAnalysisCacheEntry = serde_json::from_slice(&buf).map_err(|err| {
        CtfError::storage(format!(
            "corrupt analysis cache JSON at {}: {err}",
            path.display()
        ))
    })?;
    parsed.blake3 = expected_blake3.to_ascii_lowercase();
    parsed.sanitize();
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::binary_cache::{BinaryGadgetEntry, BinarySymbolEntry};
    use std::sync::Arc;
    use std::thread;
    use tempfile::tempdir;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn get_put_merge_and_invalid_hash_rejection() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = AnalysisCacheStore::for_workspace(dir.path());
        assert_eq!(
            store.root_dir(),
            dir.path().join(".ctf-bot").join("analysis_cache")
        );

        assert!(store.get("short_hash").is_err());
        let bad_entry = BinaryAnalysisCacheEntry::new("not_valid_hex", "bad");
        assert!(store.put_merge(&bad_entry).is_err());

        let hash = "0123456789abcdef".repeat(4);
        assert!(store.get(&hash)?.is_none());

        let mut first = BinaryAnalysisCacheEntry::new(hash.to_ascii_uppercase(), "vuln");
        first.arch = Some(String::from("x86_64"));
        first.symbols.push(BinarySymbolEntry {
            name: String::from("main"),
            address: String::from("0x401120"),
            kind: String::from("func"),
        });
        first.interesting_strings.push(String::from("/bin/sh"));

        let (saved_first, out_first) = store.put_merge(&first)?;
        assert!(out_first.created);
        assert_eq!(out_first.symbols_added, 1);
        assert_eq!(out_first.strings_added, 1);
        assert_eq!(saved_first.blake3, hash);

        #[cfg(unix)]
        {
            let file_path = store.root_dir().join(format!("{hash}.json"));
            let mode = fs::metadata(&file_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut second = BinaryAnalysisCacheEntry::new(hash.clone(), "vuln");
        second.format = Some(String::from("elf"));
        second.gadgets.push(BinaryGadgetEntry {
            address: String::from("0x401337"),
            instruction: String::from("pop rdi; ret"),
        });
        second.seccomp_rules.push(String::from("kill execve"));
        second.notes.push(String::from("stack pivot works"));

        let (saved_second, out_second) = store.put_merge(&second)?;
        assert!(!out_second.created);
        assert_eq!(out_second.symbols_added, 0);
        assert_eq!(out_second.gadgets_added, 1);
        assert_eq!(out_second.seccomp_added, 1);
        assert_eq!(out_second.notes_added, 1);
        assert_eq!(saved_second.arch.as_deref(), Some("x86_64"));
        assert_eq!(saved_second.format.as_deref(), Some("elf"));
        assert_eq!(saved_second.symbols.len(), 1);
        assert_eq!(saved_second.gadgets.len(), 1);
        assert_eq!(saved_second.seccomp_rules.len(), 1);
        assert_eq!(saved_second.notes.len(), 1);

        let loaded = store
            .get(&hash)?
            .ok_or_else(|| CtfError::internal("missing stored cache entry"))?;
        assert_eq!(loaded, saved_second);

        let listed = store.list_entries()?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed.first().map(|e| e.blake3.as_str()), Some(hash.as_str()));
        Ok(())
    }

    #[test]
    fn concurrent_put_merge_preserves_all_writers_additively() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = Arc::new(AnalysisCacheStore::from_dir(dir.path().join("cache")));
        let hash = "fedcba9876543210".repeat(4);

        let mut handles = Vec::new();
        for idx in 0..8usize {
            let store_cl = Arc::clone(&store);
            let hash_cl = hash.clone();
            handles.push(thread::spawn(move || {
                let mut entry = BinaryAnalysisCacheEntry::new(hash_cl, "shared_bin");
                entry.symbols.push(BinarySymbolEntry {
                    name: format!("fn_{idx}"),
                    address: format!("0x40{idx:04x}"),
                    kind: String::from("func"),
                });
                entry.notes.push(format!("worker_note_{idx}"));
                entry.sources.push(format!("worker_{idx}"));
                store_cl.put_merge(&entry)
            }));
        }

        for handle in handles {
            handle
                .join()
                .map_err(|_| CtfError::internal("concurrent cache writer panicked"))??;
        }

        let final_entry = store
            .get(&hash)?
            .ok_or_else(|| CtfError::internal("missing concurrently merged entry"))?;
        assert_eq!(final_entry.symbols.len(), 8);
        assert_eq!(final_entry.notes.len(), 8);
        assert_eq!(final_entry.sources.len(), 8);
        for idx in 0..8usize {
            let expected_sym = format!("fn_{idx}");
            assert!(final_entry.symbols.iter().any(|s| s.name == expected_sym));
            let expected_note = format!("worker_note_{idx}");
            assert!(final_entry.notes.iter().any(|n| n == &expected_note));
        }
        Ok(())
    }

    #[test]
    fn hash_file_blake3_streams_multi_chunk_file() -> CtfResult<()> {
        let dir = tempdir()?;
        let path = dir.path().join("payload.bin");
        let data: Vec<u8> = (0u32..150_000).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data)?;

        let expected = blake3::hash(&data).to_hex().to_string();
        let actual = hash_file_blake3(&path)?;
        assert_eq!(actual, expected);
        assert_eq!(AnalysisCacheStore::hash_file_blake3(&path)?, expected);
        Ok(())
    }

    #[test]
    fn put_merge_recovers_from_corrupt_json_and_get_fresh_and_prune_work() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = AnalysisCacheStore::from_dir(dir.path().join("cache"));
        fs::create_dir_all(store.root_dir())?;

        let h_corrupt = "1111111111111111".repeat(4);
        let h_old = "2222222222222222".repeat(4);
        let h_mid = "3333333333333333".repeat(4);
        let h_new = "4444444444444444".repeat(4);
        let h_bad_prune = "5555555555555555".repeat(4);

        fs::write(store.root_dir().join(format!("{h_corrupt}.json")), b"{corrupt json")?;
        let mut recovery = BinaryAnalysisCacheEntry::new(h_corrupt.clone(), "recovered");
        recovery.notes.push(String::from("rebuilt"));
        let (saved, outcome) = store.put_merge(&recovery)?;
        assert!(outcome.created);
        assert_eq!(saved.notes, vec![String::from("rebuilt")]);

        let now_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        let mut expired = BinaryAnalysisCacheEntry::new(h_old.clone(), "old_bin");
        expired.updated_at_unix = now_unix.saturating_sub(7200);
        let expired_bytes = serde_json::to_vec(&expired)
            .map_err(|e| CtfError::storage(format!("encode expired: {e}")))?;
        fs::write(store.root_dir().join(format!("{h_old}.json")), expired_bytes)?;

        assert!(store.get(&h_old)?.is_some());
        assert!(store.get_fresh(&h_old, 60)?.is_none());
        assert!(store.get_fresh(&h_corrupt, 60)?.is_some());

        let mut mid = BinaryAnalysisCacheEntry::new(h_mid.clone(), "mid_bin");
        mid.updated_at_unix = now_unix.saturating_sub(30);
        let mid_bytes = serde_json::to_vec(&mid)
            .map_err(|e| CtfError::storage(format!("encode mid: {e}")))?;
        fs::write(store.root_dir().join(format!("{h_mid}.json")), mid_bytes)?;

        let mut newest = BinaryAnalysisCacheEntry::new(h_new.clone(), "new_bin");
        newest.updated_at_unix = now_unix.saturating_add(10);
        let _ = store.put_merge(&newest)?;

        fs::write(
            store.root_dir().join(format!("{h_bad_prune}.json")),
            b"not-valid-json",
        )?;

        let report = store.prune(2, DEFAULT_MAX_CACHE_TOTAL_BYTES, 3600)?;
        assert_eq!(report.removed_expired, 1);
        assert_eq!(report.removed_corrupt, 1);
        assert_eq!(report.removed_evicted, 1);
        assert_eq!(report.remaining_entries, 2);
        assert!(report.remaining_bytes > 0);
        assert!(store.get(&h_old)?.is_none());
        assert!(store.get(&h_bad_prune)?.is_none());
        assert!(store.get(&h_mid)?.is_none());
        assert!(store.get(&h_new)?.is_some());
        Ok(())
    }
}

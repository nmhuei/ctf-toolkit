use crate::atomic::{AtomicFile, MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::secret::SecretString;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const VAULT_AAD: &[u8] = b"ctf-vault-v1";
const VAULT_MAGIC: [u8; 4] = *b"CTFV";
const VAULT_VERSION: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 4 + 1 + NONCE_LEN;
const SECRET_TOOL_SERVICE: &str = "ctf-toolkit";
const MAX_KEY_FILE_BYTES: u64 = 64;
const MAX_VAULT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const VAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const SECRET_TOOL_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_BASE_BACKOFF_MS: u64 = 10;
const LOCK_MAX_BACKOFF_MS: u64 = 200;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthBundle {
    pub cookie: Option<SecretString>,
    pub token: Option<SecretString>,
    pub user_agent: Option<String>,
    pub updated_at: i64,
}

impl AuthBundle {
    pub fn new(
        cookie: Option<SecretString>,
        token: Option<SecretString>,
        user_agent: Option<String>,
    ) -> Self {
        Self {
            cookie,
            token,
            user_agent,
            updated_at: Utc::now().timestamp(),
        }
    }

    pub fn is_empty(&self) -> bool {
        let no_cookie = self.cookie.as_ref().is_none_or(SecretString::is_empty);
        let no_token = self.token.as_ref().is_none_or(SecretString::is_empty);
        let no_ua = self
            .user_agent
            .as_deref()
            .is_none_or(|ua| ua.trim().is_empty());
        no_cookie && no_token && no_ua
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretScope {
    Origin(String),
    Workspace(String),
}

impl SecretScope {
    pub fn to_vault_key(&self) -> String {
        match self {
            Self::Origin(origin) => format!("origin:{}", normalize_scope_value(origin)),
            Self::Workspace(ws) => format!("workspace:{}", normalize_scope_value(ws)),
        }
    }

    pub fn from_vault_key(key: &str) -> Option<Self> {
        if let Some(rest) = key.strip_prefix("origin:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(Self::Origin(trimmed.to_owned()));
            }
        } else if let Some(rest) = key.strip_prefix("workspace:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(Self::Workspace(trimmed.to_owned()));
            }
        }
        None
    }
}

#[derive(Serialize, Deserialize)]
struct StoredAuthBundle {
    cookie: Option<String>,
    token: Option<String>,
    user_agent: Option<String>,
    updated_at: i64,
}

impl Drop for StoredAuthBundle {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.cookie {
            c.zeroize();
        }
        if let Some(ref mut t) = self.token {
            t.zeroize();
        }
    }
}

impl From<&AuthBundle> for StoredAuthBundle {
    fn from(bundle: &AuthBundle) -> Self {
        Self {
            cookie: bundle
                .cookie
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
            token: bundle.token.as_ref().map(|s| s.expose_secret().to_owned()),
            user_agent: bundle.user_agent.clone(),
            updated_at: bundle.updated_at,
        }
    }
}

impl From<StoredAuthBundle> for AuthBundle {
    fn from(mut stored: StoredAuthBundle) -> Self {
        let cookie = stored.cookie.take().map(SecretString::new);
        let token = stored.token.take().map(SecretString::new);
        let user_agent = stored.user_agent.take();
        let updated_at = stored.updated_at;
        Self {
            cookie,
            token,
            user_agent,
            updated_at,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    version: u8,
    entries: BTreeMap<String, StoredAuthBundle>,
}

struct VaultFileLock {
    file: Option<File>,
}

impl Drop for VaultFileLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecretStore {
    config_dir: PathBuf,
    vault_path: PathBuf,
    key_path: PathBuf,
    lock_path: PathBuf,
    use_secret_tool: bool,
}

impl SecretStore {
    pub fn new(config_dir: PathBuf) -> CtfResult<Self> {
        ensure_dir_mode(&config_dir, MODE_DIR_PRIVATE)?;
        let vault_path = config_dir.join("secrets.vault");
        let key_path = config_dir.join("vault.key");
        let lock_path = config_dir.join("vault.lock");
        Ok(Self {
            config_dir,
            vault_path,
            key_path,
            lock_path,
            use_secret_tool: false,
        })
    }

    pub fn default_location() -> CtfResult<Self> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| p.join("ctf_toolkit"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .map(|p| p.join(".config").join("ctf_toolkit"))
            })
            .ok_or_else(|| {
                CtfError::config(
                    "unable to determine config directory: neither XDG_CONFIG_HOME nor HOME is set",
                )
            })?;
        Self::new(base)
    }

    pub const fn with_secret_tool(mut self, enabled: bool) -> Self {
        self.use_secret_tool = enabled;
        self
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn probe_secret_tool() -> bool {
        resolve_secret_tool_path().is_some()
    }

    pub fn get(&self, scope: &SecretScope) -> CtfResult<Option<AuthBundle>> {
        let vault_key = validate_scope_key(scope)?;
        let _lock = self.lock_shared()?;
        let mut payload = self.load_vault_unlocked()?;
        if let Some(entry) = payload.entries.remove(&vault_key) {
            return Ok(Some(AuthBundle::from(entry)));
        }
        if self.use_secret_tool && Self::probe_secret_tool() {
            return self.lookup_secret_tool(scope);
        }
        Ok(None)
    }

    pub fn set(&self, scope: &SecretScope, bundle: &AuthBundle) -> CtfResult<()> {
        let vault_key = validate_scope_key(scope)?;
        let _lock = self.lock_exclusive()?;
        let mut payload = self.load_vault_unlocked()?;
        payload
            .entries
            .insert(vault_key, StoredAuthBundle::from(bundle));
        self.save_vault_unlocked(&payload)?;

        if self.use_secret_tool && Self::probe_secret_tool() {
            let _ = self.store_secret_tool(scope, bundle);
        }
        Ok(())
    }

    pub fn remove(&self, scope: &SecretScope) -> CtfResult<bool> {
        let vault_key = validate_scope_key(scope)?;
        let _lock = self.lock_exclusive()?;
        let mut payload = self.load_vault_unlocked()?;
        let existed = payload.entries.remove(&vault_key).is_some();
        if existed {
            self.save_vault_unlocked(&payload)?;
        }

        if self.use_secret_tool && Self::probe_secret_tool() {
            let cleared = self.clear_secret_tool(scope)?;
            if !cleared {
                return Err(CtfError::storage(format!(
                    "failed to clear OS keyring entry for scope '{vault_key}'"
                )));
            }
        }
        Ok(existed)
    }

    pub fn list_scopes(&self) -> CtfResult<Vec<SecretScope>> {
        let _lock = self.lock_shared()?;
        let payload = self.load_vault_unlocked()?;
        let scopes = payload
            .entries
            .keys()
            .filter_map(|k| SecretScope::from_vault_key(k))
            .collect();
        Ok(scopes)
    }

    pub fn resolve(
        &self,
        workspace_key: Option<&str>,
        origin: Option<&str>,
    ) -> CtfResult<Option<AuthBundle>> {
        let ws_scope = workspace_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| SecretScope::Workspace(s.to_owned()));
        let origin_scope = origin
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| SecretScope::Origin(s.to_owned()));

        if ws_scope.is_none() && origin_scope.is_none() {
            return Ok(None);
        }

        let ws_key = match &ws_scope {
            Some(scope) => Some(validate_scope_key(scope)?),
            None => None,
        };
        let origin_key = match &origin_scope {
            Some(scope) => Some(validate_scope_key(scope)?),
            None => None,
        };

        {
            let _lock = self.lock_shared()?;
            let mut payload = self.load_vault_unlocked()?;
            if let Some(ref key) = ws_key
                && let Some(entry) = payload.entries.remove(key)
            {
                return Ok(Some(AuthBundle::from(entry)));
            }
            if let Some(ref key) = origin_key
                && let Some(entry) = payload.entries.remove(key)
            {
                return Ok(Some(AuthBundle::from(entry)));
            }
        }

        if self.use_secret_tool && Self::probe_secret_tool() {
            if let Some(ref scope) = ws_scope
                && let Some(bundle) = self.lookup_secret_tool(scope)?
            {
                return Ok(Some(bundle));
            }
            if let Some(ref scope) = origin_scope
                && let Some(bundle) = self.lookup_secret_tool(scope)?
            {
                return Ok(Some(bundle));
            }
        }

        Ok(None)
    }

    pub fn lookup_secret_tool(&self, scope: &SecretScope) -> CtfResult<Option<AuthBundle>> {
        let scope_key = validate_scope_key(scope)?;
        let Some(bin) = resolve_secret_tool_path() else {
            return Ok(None);
        };
        let mut child = Command::new(bin)
            .args([
                "lookup",
                "service",
                SECRET_TOOL_SERVICE,
                "scope",
                &scope_key,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| CtfError::io("spawning secret-tool lookup", err))?;

        let stdout_pipe = child.stdout.take();
        let (status, stdout_res) = std::thread::scope(|s| {
            let reader = s.spawn(move || -> io::Result<Vec<u8>> {
                let mut buf = Vec::new();
                if let Some(pipe) = stdout_pipe {
                    pipe.take(MAX_VAULT_FILE_BYTES.saturating_add(1))
                        .read_to_end(&mut buf)?;
                }
                Ok(buf)
            });
            let wait_res =
                wait_child_with_timeout(&mut child, SECRET_TOOL_TIMEOUT, "secret-tool lookup");
            let read_res = reader
                .join()
                .map_err(|_| CtfError::internal("secret-tool stdout reader panicked"));
            (wait_res, read_res)
        });

        let status = status?;
        let raw_bytes = stdout_res?
            .map_err(|err| CtfError::io("reading secret-tool lookup stdout", err))?;
        let raw = Zeroizing::new(raw_bytes);
        if (raw.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(CtfError::storage("secret-tool lookup payload exceeds size limit"));
        }
        if !status.success() || raw.is_empty() {
            return Ok(None);
        }

        let parsed: StoredAuthBundle = serde_json::from_slice(raw.as_slice()).map_err(|err| {
            CtfError::storage(format!("parsing secret-tool payload: {err}"))
        })?;
        Ok(Some(AuthBundle::from(parsed)))
    }

    pub fn store_secret_tool(&self, scope: &SecretScope, bundle: &AuthBundle) -> CtfResult<bool> {
        let scope_key = validate_scope_key(scope)?;
        let Some(bin) = resolve_secret_tool_path() else {
            return Ok(false);
        };
        let label = format!("ctf-toolkit {scope_key}");
        let stored = StoredAuthBundle::from(bundle);
        let payload = Zeroizing::new(
            serde_json::to_vec(&stored)
                .map_err(|err| CtfError::storage(format!("encoding secret-tool payload: {err}")))?,
        );

        let mut child = Command::new(bin)
            .args([
                "store",
                "--label",
                &label,
                "service",
                SECRET_TOOL_SERVICE,
                "scope",
                &scope_key,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| CtfError::io("spawning secret-tool store", err))?;

        let status = run_child_with_stdin_and_timeout(
            &mut child,
            payload.as_slice(),
            SECRET_TOOL_TIMEOUT,
            "secret-tool store",
        )?;
        Ok(status.success())
    }

    pub fn clear_secret_tool(&self, scope: &SecretScope) -> CtfResult<bool> {
        let scope_key = validate_scope_key(scope)?;
        let Some(bin) = resolve_secret_tool_path() else {
            return Ok(false);
        };
        let mut child = Command::new(bin)
            .args([
                "clear",
                "service",
                SECRET_TOOL_SERVICE,
                "scope",
                &scope_key,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| CtfError::io("spawning secret-tool clear", err))?;
        let status = wait_child_with_timeout(&mut child, SECRET_TOOL_TIMEOUT, "secret-tool clear")?;
        Ok(status.success())
    }

    fn open_lock_file(&self) -> CtfResult<File> {
        ensure_dir_mode(&self.config_dir, MODE_DIR_PRIVATE)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            opts.mode(MODE_PRIVATE);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&self.lock_path).map_err(|err| {
            CtfError::io(format!("opening vault lock {}", self.lock_path.display()), err)
        })?;
        let meta = file.metadata().map_err(|err| {
            CtfError::io(format!("stat vault lock {}", self.lock_path.display()), err)
        })?;
        if !meta.is_file() {
            return Err(CtfError::validation(
                "vault_lock",
                format!("vault lock path is not a regular file: {}", self.lock_path.display()),
            ));
        }
        #[cfg(unix)]
        {
            if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
                file.set_permissions(fs::Permissions::from_mode(MODE_PRIVATE))
                    .map_err(|err| {
                        CtfError::io(
                            format!("tightening permissions to 0600 on {}", self.lock_path.display()),
                            err,
                        )
                    })?;
            }
        }
        Ok(file)
    }

    fn lock_with_timeout(&self, exclusive: bool, timeout: Duration) -> CtfResult<VaultFileLock> {
        let file = self.open_lock_file()?;
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff_ms = LOCK_BASE_BACKOFF_MS;
        let mut rng = rand::rng();
        let kind_label = if exclusive { "exclusive" } else { "shared" };

        loop {
            let attempt = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match attempt {
                Ok(()) => return Ok(VaultFileLock { file: Some(file) }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(err)) => {
                    return Err(CtfError::io(
                        format!("acquiring {kind_label} vault lock {}", self.lock_path.display()),
                        err,
                    ));
                }
            }
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                return Err(CtfError::storage_retryable(format!(
                    "timed out waiting for {kind_label} vault lock {} after {}ms",
                    self.lock_path.display(),
                    timeout.as_millis()
                )));
            }
            let jitter_upper = (backoff_ms / 2).saturating_add(5);
            let jitter = rng.random_range(0..=jitter_upper);
            let sleep_ms = backoff_ms.saturating_add(jitter).min(LOCK_MAX_BACKOFF_MS);
            let sleep_dur = match deadline {
                Some(d) => Duration::from_millis(sleep_ms).min(d.saturating_duration_since(now)),
                None => Duration::from_millis(sleep_ms),
            };
            std::thread::sleep(sleep_dur);
            backoff_ms = backoff_ms.saturating_mul(2).min(LOCK_MAX_BACKOFF_MS);
        }
    }

    fn lock_exclusive(&self) -> CtfResult<VaultFileLock> {
        self.lock_with_timeout(true, VAULT_LOCK_TIMEOUT)
    }

    fn lock_shared(&self) -> CtfResult<VaultFileLock> {
        self.lock_with_timeout(false, VAULT_LOCK_TIMEOUT)
    }

    fn load_or_create_key_unlocked(&self, create_if_missing: bool) -> CtfResult<XChaCha20Poly1305> {
        match read_bounded_regular_file(&self.key_path, MAX_KEY_FILE_BYTES, "vault key")? {
            Some(raw) => {
                let raw = Zeroizing::new(raw);
                if raw.len() != KEY_LEN {
                    return Err(CtfError::storage(format!(
                        "invalid vault key length in {}: expected {KEY_LEN} bytes, got {}",
                        self.key_path.display(),
                        raw.len()
                    )));
                }
                let mut key = Key::try_from(raw.as_slice()).map_err(|_| {
                    CtfError::storage(format!(
                        "malformed vault key material in {}",
                        self.key_path.display()
                    ))
                })?;
                let cipher = XChaCha20Poly1305::new(&key);
                key.as_mut_slice().zeroize();
                Ok(cipher)
            }
            None => {
                if !create_if_missing {
                    return Err(CtfError::storage(format!(
                        "vault key missing at {} while vault file exists",
                        self.key_path.display()
                    )));
                }
                let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
                {
                    let mut generated = Key::generate();
                    key_bytes.copy_from_slice(generated.as_slice());
                    generated.as_mut_slice().zeroize();
                }
                AtomicFile::write_atomic(&self.key_path, key_bytes.as_slice(), MODE_PRIVATE)?;
                let mut key = Key::try_from(key_bytes.as_slice()).map_err(|_| {
                    CtfError::storage("failed to construct cipher key from generated key bytes")
                })?;
                let cipher = XChaCha20Poly1305::new(&key);
                key.as_mut_slice().zeroize();
                Ok(cipher)
            }
        }
    }

    fn load_vault_unlocked(&self) -> CtfResult<VaultPayload> {
        let Some(envelope) =
            read_bounded_regular_file(&self.vault_path, MAX_VAULT_FILE_BYTES, "secrets vault")?
        else {
            return Ok(VaultPayload {
                version: VAULT_VERSION,
                entries: BTreeMap::new(),
            });
        };

        if envelope.len() < HEADER_LEN + 16 {
            return Err(CtfError::storage(format!(
                "corrupted secrets vault {}: truncated envelope",
                self.vault_path.display()
            )));
        }

        let Some(magic) = envelope.get(0..4) else {
            return Err(CtfError::storage("corrupted secrets vault: missing magic"));
        };
        if magic != VAULT_MAGIC {
            return Err(CtfError::storage(format!(
                "corrupted secrets vault {}: invalid magic header",
                self.vault_path.display()
            )));
        }

        let Some(&version) = envelope.get(4) else {
            return Err(CtfError::storage("corrupted secrets vault: missing version"));
        };
        if version != VAULT_VERSION {
            return Err(CtfError::storage(format!(
                "unsupported secrets vault version {version} in {}",
                self.vault_path.display()
            )));
        }

        let Some(nonce_bytes) = envelope.get(5..HEADER_LEN) else {
            return Err(CtfError::storage("corrupted secrets vault: missing nonce"));
        };
        let Some(ciphertext) = envelope.get(HEADER_LEN..) else {
            return Err(CtfError::storage(
                "corrupted secrets vault: missing ciphertext",
            ));
        };

        let nonce = XNonce::try_from(nonce_bytes).map_err(|_| {
            CtfError::storage("corrupted secrets vault: invalid XChaCha20 nonce length")
        })?;
        let cipher = self.load_or_create_key_unlocked(false)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: VAULT_AAD,
                    },
                )
                .map_err(|_| {
                    CtfError::storage(
                        "failed to decrypt secrets vault: authentication tag mismatch or wrong key",
                    )
                })?,
        );

        let payload: VaultPayload = serde_json::from_slice(plaintext.as_slice()).map_err(|err| {
            CtfError::storage(format!("failed to decode decrypted vault JSON: {err}"))
        })?;
        Ok(payload)
    }

    fn save_vault_unlocked(&self, payload: &VaultPayload) -> CtfResult<()> {
        let cipher = self.load_or_create_key_unlocked(true)?;
        let plaintext = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|err| CtfError::storage(format!("encoding secrets vault JSON: {err}")))?,
        );
        let nonce = XNonce::generate();
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| CtfError::storage("failed to encrypt secrets vault"))?;

        let mut envelope = Vec::with_capacity(HEADER_LEN.saturating_add(ciphertext.len()));
        envelope.extend_from_slice(&VAULT_MAGIC);
        envelope.push(VAULT_VERSION);
        envelope.extend_from_slice(nonce.as_slice());
        envelope.extend_from_slice(&ciphertext);

        AtomicFile::write_atomic(&self.vault_path, &envelope, MODE_PRIVATE)
    }
}

fn resolve_secret_tool_path_in(path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("secret-tool");
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode();
            if (mode & 0o111) == 0 || (mode & 0o002) != 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}

fn resolve_secret_tool_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    resolve_secret_tool_path_in(&path_var)
}

fn normalize_scope_value(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn validate_scope_key(scope: &SecretScope) -> CtfResult<String> {
    let raw = match scope {
        SecretScope::Origin(v) | SecretScope::Workspace(v) => v.as_str(),
    };
    if raw.trim().is_empty() {
        return Err(CtfError::validation(
            "secret_scope",
            "secret scope identifier must not be empty or whitespace-only",
        ));
    }
    Ok(scope.to_vault_key())
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    context: &str,
) -> CtfResult<Option<Vec<u8>>> {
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
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing to read symlink for {context}: {}", path.display()),
                ));
            }
            return Err(CtfError::io(
                format!("opening {context} {}", path.display()),
                err,
            ));
        }
    };
    let meta = file.metadata().map_err(|err| {
        CtfError::io(format!("stat {context} {}", path.display()), err)
    })?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "path",
            format!("{context} is not a regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        if (meta.permissions().mode() & 0o7777) != MODE_PRIVATE {
            file.set_permissions(fs::Permissions::from_mode(MODE_PRIVATE))
                .map_err(|err| {
                    CtfError::io(
                        format!("tightening permissions to 0600 on {}", path.display()),
                        err,
                    )
                })?;
        }
    }
    if meta.len() > max_bytes {
        return Err(CtfError::storage(format!(
            "{context} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CtfError::io(format!("reading {context} {}", path.display()), err))?;
    if (buf.len() as u64) > max_bytes {
        return Err(CtfError::storage(format!(
            "{context} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(Some(buf))
}

fn run_child_with_stdin_and_timeout(
    child: &mut Child,
    payload: &[u8],
    timeout: Duration,
    context: &str,
) -> CtfResult<ExitStatus> {
    let stdin_pipe = child.stdin.take();
    let (wait_res, write_res) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> io::Result<()> {
            if let Some(mut pipe) = stdin_pipe {
                pipe.write_all(payload)?;
                pipe.flush()?;
            }
            Ok(())
        });
        let wait_res = wait_child_with_timeout(child, timeout, context);
        let write_res = writer
            .join()
            .map_err(|_| CtfError::internal(format!("{context} stdin writer panicked")));
        (wait_res, write_res)
    });

    let status = wait_res?;
    match write_res? {
        Ok(()) => Ok(status),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe && !status.success() => Ok(status),
        Err(err) => Err(CtfError::io(format!("writing {context} stdin"), err)),
    }
}

fn wait_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
    context: &str,
) -> CtfResult<ExitStatus> {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CtfError::io(format!("polling {context}"), err));
            }
        }
        let now = Instant::now();
        if deadline.is_some_and(|d| now >= d) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CtfError::storage(format!(
                "{context} timed out after {}ms",
                timeout.as_millis()
            )));
        }
        let sleep_dur = match deadline {
            Some(d) => CHILD_POLL_INTERVAL.min(d.saturating_duration_since(now)),
            None => CHILD_POLL_INTERVAL,
        };
        std::thread::sleep(sleep_dur);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn xchacha20_vault_roundtrip_permissions_and_tamper_detection() -> CtfResult<()> {
        let dir = tempdir()?;
        let cfg_dir = dir.path().join("cfg");
        let store = SecretStore::new(cfg_dir.clone())?;

        let origin_scope = SecretScope::Origin(String::from("ctf.example:443"));
        let ws_scope = SecretScope::Workspace(String::from("ws-alpha"));

        let origin_bundle = AuthBundle::new(
            Some(SecretString::new("session=origin_secret_cookie")),
            Some(SecretString::new("tok_origin_123")),
            Some(String::from("Mozilla/5.0 TestAgent")),
        );
        let ws_bundle = AuthBundle::new(
            Some(SecretString::new("session=ws_override_cookie")),
            None,
            Some(String::from("CustomAgent/1.0")),
        );

        assert!(!format!("{origin_bundle:?}").contains("origin_secret_cookie"));

        store.set(&origin_scope, &origin_bundle)?;
        store.set(&ws_scope, &ws_bundle)?;

        #[cfg(unix)]
        {
            assert_eq!(fs::metadata(&cfg_dir)?.permissions().mode() & 0o777, 0o700);
            assert_eq!(
                fs::metadata(store.key_path())?.permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(store.vault_path())?.permissions().mode() & 0o777,
                0o600
            );
        }

        let raw_vault = fs::read(store.vault_path())?;
        assert!(!raw_vault.windows(6).any(|w| w == b"origin"));
        assert!(!raw_vault.windows(6).any(|w| w == b"cookie"));

        let loaded_origin = store.get(&origin_scope)?;
        assert_eq!(loaded_origin.as_ref(), Some(&origin_bundle));

        let resolved_ws = store.resolve(Some("ws-alpha"), Some("ctf.example:443"))?;
        assert_eq!(resolved_ws.as_ref(), Some(&ws_bundle));

        let resolved_fallback = store.resolve(Some("missing-ws"), Some("ctf.example:443"))?;
        assert_eq!(resolved_fallback.as_ref(), Some(&origin_bundle));

        assert_eq!(store.list_scopes()?.len(), 2);

        let mut tampered = raw_vault;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        AtomicFile::write_atomic(store.vault_path(), &tampered, MODE_PRIVATE)?;
        assert!(store.get(&origin_scope).is_err());

        Ok(())
    }

    #[test]
    fn remove_scope_and_empty_vault_behavior() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = SecretStore::new(dir.path().join("vault_empty"))?;
        let scope = SecretScope::Origin(String::from("empty.example:443"));

        assert!(store.get(&scope)?.is_none());
        assert!(store.list_scopes()?.is_empty());

        let bundle = AuthBundle::new(Some(SecretString::new("a=1")), None, None);
        store.set(&scope, &bundle)?;
        assert!(store.remove(&scope)?);
        assert!(!store.remove(&scope)?);
        assert!(store.get(&scope)?.is_none());
        Ok(())
    }

    #[test]
    fn corrupted_envelopes_missing_key_and_concurrent_updates() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = SecretStore::new(dir.path().join("vault_edge"))?;

        AtomicFile::write_atomic(store.vault_path(), b"short", MODE_PRIVATE)?;
        assert!(store.get(&SecretScope::Origin(String::from("a"))).is_err());

        let mut bad_magic = vec![0u8; HEADER_LEN + 24];
        if let Some(hdr) = bad_magic.get_mut(0..4) {
            hdr.copy_from_slice(b"BAD!");
        }
        AtomicFile::write_atomic(store.vault_path(), &bad_magic, MODE_PRIVATE)?;
        assert!(store.get(&SecretScope::Origin(String::from("a"))).is_err());

        let mut bad_ver = vec![0u8; HEADER_LEN + 24];
        if let Some(hdr) = bad_ver.get_mut(0..4) {
            hdr.copy_from_slice(&VAULT_MAGIC);
        }
        if let Some(ver) = bad_ver.get_mut(4) {
            *ver = 99;
        }
        AtomicFile::write_atomic(store.vault_path(), &bad_ver, MODE_PRIVATE)?;
        assert!(store.get(&SecretScope::Origin(String::from("a"))).is_err());

        fs::remove_file(store.vault_path())?;
        let s1 = store.clone();
        let s2 = store.clone();
        let t1 = std::thread::spawn(move || {
            s1.set(
                &SecretScope::Origin(String::from("one.example:443")),
                &AuthBundle::new(Some(SecretString::new("c=1")), None, None),
            )
        });
        let t2 = std::thread::spawn(move || {
            s2.set(
                &SecretScope::Origin(String::from("two.example:443")),
                &AuthBundle::new(Some(SecretString::new("c=2")), None, None),
            )
        });
        t1.join()
            .map_err(|_| CtfError::internal("t1 panicked"))??;
        t2.join()
            .map_err(|_| CtfError::internal("t2 panicked"))??;

        assert_eq!(store.list_scopes()?.len(), 2);

        fs::remove_file(store.key_path())?;
        assert!(
            store
                .get(&SecretScope::Origin(String::from("one.example:443")))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_whitespace_scope_oversized_key_symlinks_and_times_out_lock() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = SecretStore::new(dir.path().join("vault_hardened"))?;
        let bundle = AuthBundle::new(Some(SecretString::new("s=1")), None, None);

        assert!(matches!(
            store.set(&SecretScope::Origin(String::from("   ")), &bundle),
            Err(CtfError::Validation { .. })
        ));
        assert!(matches!(
            store.get(&SecretScope::Workspace(String::from("\t\n"))),
            Err(CtfError::Validation { .. })
        ));
        assert!(matches!(
            store.remove(&SecretScope::Origin(String::new())),
            Err(CtfError::Validation { .. })
        ));
        assert!(SecretScope::from_vault_key("origin:   ").is_none());

        let held_lock = store.lock_exclusive()?;
        let timed_out = store.lock_with_timeout(true, Duration::from_millis(60));
        assert!(timed_out.is_err());
        drop(held_lock);

        AtomicFile::write_atomic(store.key_path(), &[0xAAu8; 128], MODE_PRIVATE)?;
        AtomicFile::write_atomic(store.vault_path(), &[0u8; HEADER_LEN + 32], MODE_PRIVATE)?;
        let mut fake = vec![0u8; HEADER_LEN + 32];
        if let Some(hdr) = fake.get_mut(0..4) {
            hdr.copy_from_slice(&VAULT_MAGIC);
        }
        if let Some(ver) = fake.get_mut(4) {
            *ver = VAULT_VERSION;
        }
        AtomicFile::write_atomic(store.vault_path(), &fake, MODE_PRIVATE)?;
        assert!(
            store
                .get(&SecretScope::Origin(String::from("oversized.example")))
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempdir()?;
            let outside_key = outside.path().join("decoy.key");
            fs::write(&outside_key, [1u8; KEY_LEN])?;
            fs::remove_file(store.key_path())?;
            symlink(&outside_key, store.key_path())?;
            assert!(
                store
                    .get(&SecretScope::Origin(String::from("symlink.example")))
                    .is_err()
            );

            let mut sleeper = Command::new("sleep")
                .arg("5")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let timeout_res =
                wait_child_with_timeout(&mut sleeper, Duration::from_millis(80), "test-sleep");
            assert!(timeout_res.is_err());
        }

        Ok(())
    }

    #[test]
    fn lock_and_child_wait_accept_duration_max_without_panicking() -> CtfResult<()> {
        let dir = tempdir()?;
        let store = SecretStore::new(dir.path().join("vault_max_dur"))?;
        let held = store.lock_with_timeout(true, Duration::MAX)?;
        drop(held);

        #[cfg(unix)]
        {
            let mut fast = Command::new("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let status = wait_child_with_timeout(&mut fast, Duration::MAX, "test-true")?;
            assert!(status.success());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn child_stdin_runner_handles_large_payload_broken_pipe_and_timeout_without_zombie()
    -> CtfResult<()> {
        let large_payload = vec![b'A'; 196 * 1024];

        let mut reader_child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let ok_status = run_child_with_stdin_and_timeout(
            &mut reader_child,
            &large_payload,
            Duration::from_secs(2),
            "test-cat-large",
        )?;
        assert!(ok_status.success());

        let mut failing_child = Command::new("false")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let fail_status = run_child_with_stdin_and_timeout(
            &mut failing_child,
            &large_payload,
            Duration::from_secs(2),
            "test-false-broken-pipe",
        )?;
        assert!(!fail_status.success());
        assert!(failing_child.try_wait()?.is_some());

        let mut hanging_child = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let timeout_res = run_child_with_stdin_and_timeout(
            &mut hanging_child,
            &large_payload,
            Duration::from_millis(80),
            "test-sleep-large-stdin",
        );
        assert!(timeout_res.is_err());
        assert!(hanging_child.try_wait()?.is_some());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn secret_tool_path_rejects_relative_and_world_writable_and_vault_tightens_perms()
    -> CtfResult<()> {
        let dir = tempdir()?;
        let safe_bin_dir = dir.path().join("safe_bin");
        let unsafe_bin_dir = dir.path().join("unsafe_bin");
        fs::create_dir_all(&safe_bin_dir)?;
        fs::create_dir_all(&unsafe_bin_dir)?;

        let unsafe_tool = unsafe_bin_dir.join("secret-tool");
        fs::write(&unsafe_tool, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&unsafe_tool, fs::Permissions::from_mode(0o777))?;

        let safe_tool = safe_bin_dir.join("secret-tool");
        fs::write(&safe_tool, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&safe_tool, fs::Permissions::from_mode(0o755))?;

        let rel_path = std::env::join_paths([Path::new("."), Path::new("")])
            .map_err(|e| CtfError::internal(format!("join_paths: {e}")))?;
        assert_eq!(resolve_secret_tool_path_in(&rel_path), None);

        let mixed_path = std::env::join_paths([
            Path::new("."),
            unsafe_bin_dir.as_path(),
            safe_bin_dir.as_path(),
        ])
        .map_err(|e| CtfError::internal(format!("join_paths: {e}")))?;
        assert_eq!(resolve_secret_tool_path_in(&mixed_path), Some(safe_tool));

        let store = SecretStore::new(dir.path().join("cfg"))?;
        let orig_bundle = AuthBundle::new(
            Some(SecretString::new("sid=orig")),
            None,
            None,
        );
        let ws_bundle = AuthBundle::new(
            Some(SecretString::new("sid=ws")),
            None,
            None,
        );
        store.set(&SecretScope::Origin(String::from("ctf.example")), &orig_bundle)?;
        store.set(&SecretScope::Workspace(String::from("ws-1")), &ws_bundle)?;

        fs::set_permissions(store.key_path(), fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(store.vault_path(), fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(&store.lock_path, fs::Permissions::from_mode(0o644))?;

        let resolved_ws = store.resolve(Some("ws-1"), Some("ctf.example"))?;
        assert_eq!(
            resolved_ws
                .as_ref()
                .and_then(|b| b.cookie.as_ref())
                .map(SecretString::expose_secret),
            Some("sid=ws")
        );
        let resolved_orig = store.resolve(Some("missing-ws"), Some("ctf.example"))?;
        assert_eq!(
            resolved_orig
                .as_ref()
                .and_then(|b| b.cookie.as_ref())
                .map(SecretString::expose_secret),
            Some("sid=orig")
        );

        assert_eq!(
            fs::metadata(store.key_path())?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(store.vault_path())?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&store.lock_path)?.permissions().mode() & 0o777,
            0o600
        );
        Ok(())
    }
}

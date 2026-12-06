use crate::adapters::{CooperativeRateGate, check_http_status_err, fetch_detail_with_gate};
use crate::cache::{AttributionCache, AttributionFetchOutcome};
use crate::traits::{
    BoxFuture, ContainerPolicy, CtfPlatform, RegisterOutcome, RegisterParams, ScoreboardPage,
};
use crate::util::{
    canonical_category, extract_filename_from_url, json_value_to_i64, json_value_to_string,
    json_value_to_u32, json_value_to_u64, normalize_epoch_to_utc_secs, percent_encode_segment,
    resolve_origin_url,
};
use crate::verdict::VerdictEvaluator;
use aes_gcm::aead::{Aead, Generate, Key, KeyInit, Nonce};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, ContainerInfo, ContainerStatus, EventWindow,
    FlagState, PlatformCapabilities, PlatformInfo, ScoreboardEntry, SolveAttribution, SolveState,
    SubmitResult, Verdict,
};
use ctf_core::secret::SecretString;
use ctf_net::client::{CtfHttpClient, MutationRequest, SafeRequest};
use futures_util::stream::{self, StreamExt};
use http::header::{ACCEPT, ETAG, HeaderValue, IF_NONE_MATCH};
use http::HeaderMap;
use rayon::prelude::*;
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use url::Url;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

pub const DEFAULT_POW_MAX_DIFFICULTY_BITS: u32 = 28;
pub const DEFAULT_POW_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashPowConfig {
    pub max_difficulty_bits: u32,
    pub timeout: Duration,
}

impl Default for HashPowConfig {
    fn default() -> Self {
        Self {
            max_difficulty_bits: DEFAULT_POW_MAX_DIFFICULTY_BITS,
            timeout: Duration::from_secs(DEFAULT_POW_TIMEOUT_SECS),
        }
    }
}

pub fn encrypt_api_data(plaintext: &str, public_key_b64: Option<&str>) -> CtfResult<String> {
    let Some(raw_b64) = public_key_b64.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(plaintext.to_owned());
    };
    let recipient_pub = decode_x25519_public_key(raw_b64)?;
    let ephemeral = EphemeralSecret::random();
    let eph_pub = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&recipient_pub);
    if !shared.was_contributory() {
        return Err(CtfError::validation(
            "gzctf_public_key",
            "rejected non-contributory X25519 public key (all-zero shared secret)",
        ));
    }
    let nonce = Nonce::<Aes256Gcm>::generate();
    encrypt_with_shared_secret(plaintext, eph_pub.as_bytes(), shared.as_bytes(), &nonce)
}

pub fn encrypt_api_data_deterministic(
    plaintext: &str,
    public_key_b64: &str,
    ephemeral_secret: &StaticSecret,
    iv: [u8; 12],
) -> CtfResult<String> {
    let recipient_pub = decode_x25519_public_key(public_key_b64)?;
    let eph_pub = PublicKey::from(ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(&recipient_pub);
    if !shared.was_contributory() {
        return Err(CtfError::validation(
            "gzctf_public_key",
            "rejected non-contributory X25519 public key (all-zero shared secret)",
        ));
    }
    let nonce = Nonce::<Aes256Gcm>::from(iv);
    encrypt_with_shared_secret(plaintext, eph_pub.as_bytes(), shared.as_bytes(), &nonce)
}

pub fn decrypt_api_data(frame_b64: &str, recipient_secret: &StaticSecret) -> CtfResult<String> {
    let frame = STANDARD
        .decode(frame_b64.trim())
        .map_err(|e| CtfError::validation("gzctf_ciphertext", format!("invalid base64: {e}")))?;
    if frame.len() < 32 + 12 + 16 {
        return Err(CtfError::validation(
            "gzctf_ciphertext",
            format!("frame too short: {} bytes", frame.len()),
        ));
    }
    let Some(eph_slice) = frame.get(..32) else {
        return Err(CtfError::validation("gzctf_ciphertext", "missing ephemeral public key"));
    };
    let Some(iv_slice) = frame.get(32..44) else {
        return Err(CtfError::validation("gzctf_ciphertext", "missing AES-GCM nonce"));
    };
    let Some(ct_slice) = frame.get(44..) else {
        return Err(CtfError::validation("gzctf_ciphertext", "missing ciphertext"));
    };

    let mut eph_bytes = [0u8; 32];
    eph_bytes.copy_from_slice(eph_slice);
    let mut iv_bytes = [0u8; 12];
    iv_bytes.copy_from_slice(iv_slice);

    let eph_pub = PublicKey::from(eph_bytes);
    let shared = recipient_secret.diffie_hellman(&eph_pub);
    if !shared.was_contributory() {
        return Err(CtfError::validation(
            "gzctf_ciphertext",
            "rejected non-contributory X25519 ephemeral key (all-zero shared secret)",
        ));
    }

    let digest = Sha256::digest(shared.as_bytes());
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(digest.as_slice());
    let key = Key::<Aes256Gcm>::from(key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::<Aes256Gcm>::from(iv_bytes);

    let plaintext = cipher
        .decrypt(&nonce, ct_slice)
        .map_err(|_| CtfError::validation("gzctf_ciphertext", "AES-256-GCM authentication failed"))?;
    String::from_utf8(plaintext)
        .map_err(|e| CtfError::validation("gzctf_ciphertext", format!("decrypted payload is not UTF-8: {e}")))
}

fn decode_x25519_public_key(raw_b64: &str) -> CtfResult<PublicKey> {
    let raw = STANDARD
        .decode(raw_b64.trim())
        .map_err(|e| CtfError::validation("gzctf_public_key", format!("invalid base64: {e}")))?;
    if raw.len() != 32 {
        return Err(CtfError::validation(
            "gzctf_public_key",
            format!("expected 32-byte X25519 public key, got {} bytes", raw.len()),
        ));
    }
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&raw);
    Ok(PublicKey::from(key_arr))
}

fn encrypt_with_shared_secret(
    plaintext: &str,
    eph_pub: &[u8; 32],
    shared_secret: &[u8; 32],
    nonce: &Nonce<Aes256Gcm>,
) -> CtfResult<String> {
    let digest = Sha256::digest(shared_secret);
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(digest.as_slice());
    let key = Key::<Aes256Gcm>::from(key_bytes);
    let cipher = Aes256Gcm::new(&key);

    let ct_and_tag = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| CtfError::platform("gzctf", "AES-256-GCM encryption failed"))?;

    let mut frame = Vec::with_capacity(32 + 12 + ct_and_tag.len());
    frame.extend_from_slice(eph_pub);
    frame.extend_from_slice(nonce.as_slice());
    frame.extend_from_slice(&ct_and_tag);
    Ok(STANDARD.encode(&frame))
}

pub fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut bits = 0u32;
    for &b in bytes {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros());
            break;
        }
    }
    bits
}

fn decode_pow_prefix(challenge_hex: &str) -> Vec<u8> {
    hex::decode(challenge_hex.trim()).unwrap_or_else(|_| challenge_hex.as_bytes().to_vec())
}

pub fn verify_hash_pow(challenge_hex: &str, answer_hex: &str, difficulty: u32) -> bool {
    let Ok(answer_bytes) = hex::decode(answer_hex.trim()) else {
        return false;
    };
    if answer_bytes.len() != 8 {
        return false;
    }
    if difficulty == 0 {
        return true;
    }
    let prefix = decode_pow_prefix(challenge_hex);
    let mut hasher = Sha256::new();
    hasher.update(&prefix);
    hasher.update(&answer_bytes);
    let digest = hasher.finalize();
    leading_zero_bits(digest.as_slice()) >= difficulty
}

pub fn solve_hash_pow(
    challenge_hex: &str,
    difficulty: u32,
    config: &HashPowConfig,
) -> CtfResult<String> {
    if difficulty > config.max_difficulty_bits {
        return Err(CtfError::platform(
            "gzctf",
            format!(
                "HashPoW difficulty {difficulty} exceeds safety cap of {} bits",
                config.max_difficulty_bits
            ),
        ));
    }
    if difficulty == 0 {
        return Ok(String::from("0000000000000000"));
    }

    let prefix = decode_pow_prefix(challenge_hex);
    let deadline = Instant::now().checked_add(config.timeout);
    let found = AtomicBool::new(false);
    let winner: Mutex<Option<u64>> = Mutex::new(None);
    let num_workers = rayon::current_num_threads().max(1);
    let batch_size: u64 = 65_536;

    (0..num_workers).into_par_iter().for_each(|worker_idx| {
        let mut base_hasher = Sha256::new();
        base_hasher.update(&prefix);
        let mut round: u64 = 0;

        while !found.load(Ordering::Relaxed) && deadline.is_none_or(|dl| Instant::now() < dl) {
            let start = round
                .saturating_mul(num_workers as u64)
                .saturating_add(worker_idx as u64)
                .saturating_mul(batch_size);
            let end = start.saturating_add(batch_size);
            let mut nonce = start;

            while nonce < end {
                if (nonce & 0x0fff) == 0
                    && (found.load(Ordering::Relaxed)
                        || deadline.is_some_and(|dl| Instant::now() >= dl))
                {
                    return;
                }
                let mut h = base_hasher.clone();
                h.update(nonce.to_be_bytes());
                let digest = h.finalize();
                if leading_zero_bits(digest.as_slice()) >= difficulty {
                    if let Ok(mut guard) = winner.lock()
                        && guard.is_none()
                    {
                        *guard = Some(nonce);
                    }
                    found.store(true, Ordering::Release);
                    return;
                }
                nonce = nonce.saturating_add(1);
            }
            round = round.saturating_add(1);
            if round > 1_000_000 {
                break;
            }
        }
    });

    let solved_nonce = winner
        .lock()
        .ok()
        .and_then(|g| *g)
        .ok_or_else(|| {
            CtfError::platform(
                "gzctf",
                format!(
                    "HashPoW solver timed out after {}s for difficulty {difficulty}",
                    config.timeout.as_secs()
                ),
            )
        })?;
    Ok(hex::encode(solved_nonce.to_be_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzctfAnswerResult {
    Accepted,
    WrongAnswer,
    CheatDetected,
    FlagSubmitted,
    NotFound,
    Unknown,
}

impl GzctfAnswerResult {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim().trim_matches('"').trim();
        match trimmed {
            "0" => return Self::FlagSubmitted,
            "1" => return Self::Accepted,
            "2" => return Self::WrongAnswer,
            "3" => return Self::CheatDetected,
            "4" | "-1" => return Self::NotFound,
            _ => {}
        }
        let cleaned = trimmed
            .to_ascii_lowercase()
            .replace(['_', '-', ' '], "");
        match cleaned.as_str() {
            "accepted" | "correct" => Self::Accepted,
            "wronganswer" | "incorrect" | "wrong" => Self::WrongAnswer,
            "cheatdetected" | "cheating" => Self::CheatDetected,
            "flagsubmitted" | "pending" | "queued" => Self::FlagSubmitted,
            "notfound" => Self::NotFound,
            _ => Self::Unknown,
        }
    }
}

pub fn extract_game_id_from_url(url: &Url) -> Option<u64> {
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("gid")
            && let Ok(id) = v.trim().parse::<u64>()
        {
            return Some(id);
        }
    }
    static GAME_PATH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = GAME_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)/games?/(\d+)").ok())
        .as_ref()?;
    let caps = re.captures(url.path())?;
    caps.get(1)?.as_str().parse::<u64>().ok()
}

fn gz_get<'a>(obj: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let map = obj.as_object()?;
    for name in names {
        if let Some(v) = map.get(*name)
            && !v.is_null()
        {
            return Some(v);
        }
    }
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        if names.iter().any(|n| k.eq_ignore_ascii_case(n)) {
            return Some(v);
        }
    }
    None
}

#[derive(Debug, Default)]
struct GzctfRuntimeState {
    user_name: Option<String>,
    team_name: Option<String>,
    identity_loaded: bool,
    client_config: Option<(Value, Instant)>,
}

pub struct GzctfAdapter {
    origin_url: Url,
    game_id: Option<u64>,
    client: Arc<CtfHttpClient>,
    pow_config: HashPowConfig,
    info: RwLock<PlatformInfo>,
    state: RwLock<GzctfRuntimeState>,
    attribution_cache: AttributionCache,
}

impl GzctfAdapter {
    pub fn new(
        base_url: Url,
        client: Arc<CtfHttpClient>,
        confidence: Confidence,
        explicit_game_id: Option<u64>,
    ) -> Self {
        let game_id = explicit_game_id.or_else(|| extract_game_id_from_url(&base_url));
        let mut origin_url = base_url.clone();
        origin_url.set_path("/");
        origin_url.set_query(None);
        origin_url.set_fragment(None);

        let info = PlatformInfo {
            platform_key: String::from("gzctf"),
            display_name: String::from("GZ::CTF"),
            base_url: origin_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: true,
                scoreboard: true,
                rules_via_api: true,
                notices: false,
                register: true,
            },
        };
        Self {
            origin_url,
            game_id,
            client,
            pow_config: HashPowConfig::default(),
            info: RwLock::new(info),
            state: RwLock::new(GzctfRuntimeState::default()),
            attribution_cache: AttributionCache::with_default_ttl(),
        }
    }

    pub fn with_pow_config(mut self, config: HashPowConfig) -> Self {
        self.pow_config = config;
        self
    }

    pub fn game_id(&self) -> Option<u64> {
        self.game_id
    }

    async fn fetch_client_config(&self) -> CtfResult<Value> {
        {
            let st = self.state.read().unwrap_or_else(|p| p.into_inner());
            if let Some((cfg, fetched_at)) = &st.client_config
                && fetched_at.elapsed() < Duration::from_secs(300)
            {
                return Ok(cfg.clone());
            }
        }
        let url = resolve_origin_url(&self.origin_url, "/api/config")?;
        let resp = self
            .client
            .send_safe(
                SafeRequest::get(url)
                    .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                    .with_timeout(Duration::from_secs(15)),
            )
            .await?;
        if let Some(err) = check_http_status_err("gzctf", "fetch_client_config", &resp) {
            return Err(err);
        }
        if resp.status != 200 {
            return Err(CtfError::platform(
                "gzctf",
                format!("GET /api/config failed (HTTP {})", resp.status),
            ));
        }
        let val: Value = resp.json()?;
        if !val.is_object() {
            return Err(CtfError::platform("gzctf", "/api/config returned non-object JSON"));
        }
        {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.client_config = Some((val.clone(), Instant::now()));
        }
        Ok(val)
    }

    fn require_game_id(&self) -> CtfResult<u64> {
        self.game_id.ok_or_else(|| {
            CtfError::config_with_hint(
                "GZCTF game_id is missing from the target URL",
                "Provide the game URL such as https://host/games/<id>/challenges",
            )
        })
    }

    fn is_container_type(raw_type: &str) -> bool {
        let trimmed = raw_type.trim();
        trimmed.eq_ignore_ascii_case("DynamicContainer")
            || trimmed.eq_ignore_ascii_case("StaticContainer")
            || trimmed == "1"
            || trimmed == "3"
    }

    fn parse_challenge(
        &self,
        item: &Value,
        detail: Option<&Value>,
        fallback_id: Option<&str>,
        fallback_category: Option<&str>,
        solved_ids: &HashSet<String>,
    ) -> Option<Challenge> {
        let src = detail.unwrap_or(item);
        let cid = item
            .get("id")
            .or_else(|| src.get("id"))
            .and_then(json_value_to_string)
            .or_else(|| fallback_id.map(str::to_owned))?;
        let title = src
            .get("title")
            .or_else(|| item.get("title"))
            .and_then(json_value_to_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Challenge_{cid}"));
        let category = fallback_category
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                src.get("category")
                    .or_else(|| item.get("category"))
                    .and_then(json_value_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| String::from("Misc"));
        let points = item
            .get("score")
            .or_else(|| src.get("score"))
            .and_then(json_value_to_u32)
            .unwrap_or(0);
        let solves_count = item
            .get("solved")
            .or_else(|| src.get("solved"))
            .and_then(json_value_to_u32);
        let description = src
            .get("content")
            .or_else(|| item.get("content"))
            .and_then(json_value_to_string)
            .unwrap_or_default();
        let chall_type = src
            .get("type")
            .or_else(|| item.get("type"))
            .and_then(json_value_to_string)
            .unwrap_or_else(|| String::from("Standard"));
        let hints = src
            .get("hints")
            .or_else(|| item.get("hints"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| {
                        h.as_str()
                            .map(str::to_owned)
                            .or_else(|| h.get("content").and_then(json_value_to_string))
                    })
                    .filter(|s| !s.trim().is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let mut files = Vec::new();
        let mut seen_urls = HashSet::new();
        for candidate in [src, item] {
            if let Some(ctx) = candidate.get("context").and_then(Value::as_object)
                && let Some(raw_url) = ctx.get("url").and_then(json_value_to_string)
                && !raw_url.trim().is_empty()
                && let Ok(resolved) = resolve_origin_url(&self.origin_url, &raw_url)
            {
                let u_str = resolved.to_string();
                if seen_urls.insert(u_str.clone()) {
                    files.push(AttachmentRef {
                        name: extract_filename_from_url(&u_str),
                        url: u_str,
                        size_bytes: None,
                    });
                }
            }
        }

        let mut tags = Vec::new();
        if !chall_type.trim().is_empty() {
            tags.push(chall_type.clone());
        }
        for tag_src in [item.get("tags"), src.get("tags")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
        {
            for t in tag_src {
                if let Some(s) = json_value_to_string(t) {
                    let clean = s.trim().to_owned();
                    if !clean.is_empty() && !tags.contains(&clean) {
                        tags.push(clean);
                    }
                }
            }
        }
        if let Some(tag) = src
            .get("tag")
            .or_else(|| item.get("tag"))
            .and_then(json_value_to_string)
        {
            let clean = tag.trim().to_owned();
            if !clean.is_empty() && !tags.contains(&clean) {
                tags.push(clean);
            }
        }

        let is_container = Self::is_container_type(&chall_type);
        let container = if is_container {
            Some(Self::parse_instance_payload(src))
        } else {
            None
        };

        let is_solved = solved_ids.contains(&cid)
            || item
                .get("solvedByMe")
                .or_else(|| item.get("isSolved"))
                .or_else(|| src.get("solvedByMe"))
                .or_else(|| src.get("isSolved"))
                .and_then(Value::as_bool)
                .unwrap_or(false);

        Some(Challenge {
            id: ChallengeId::from(cid),
            name: title,
            category: category.clone(),
            canonical_category: canonical_category(&category),
            points,
            solves_count,
            description,
            connection_info: container.as_ref().and_then(|c| c.endpoint.clone()),
            author: None,
            tags,
            hints,
            files,
            solve_state: if is_solved {
                SolveState::SolvedByTeam
            } else {
                SolveState::Unsolved
            },
            flag_state: FlagState::None,
            container,
            local_dir: None,
            raw_json: serde_json::to_string(src).ok(),
        })
    }

    fn parse_instance_payload(data: &Value) -> ContainerInfo {
        let nested = data.get("data").filter(|v| v.is_object()).unwrap_or(data);
        let ctx = nested
            .get("context")
            .filter(|v| v.is_object())
            .or_else(|| data.get("context").filter(|v| v.is_object()));

        let find_first = |names: &[&str]| -> Option<&Value> {
            gz_get(nested, names)
                .or_else(|| ctx.and_then(|c| gz_get(c, names)))
                .or_else(|| gz_get(data, names))
        };

        let endpoint = find_first(&[
            "entry",
            "instanceEntry",
            "instance_entry",
            "user_access",
            "domain",
        ])
        .and_then(json_value_to_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

        let expires_at_unix = find_first(&[
            "closeTime",
            "close_time",
            "expectStopAt",
            "expect_stop_at",
        ])
        .and_then(normalize_epoch_to_utc_secs);

        let explicit_rem = find_first(&["time_left", "remaining_time", "remainingTime"])
            .and_then(json_value_to_i64)
            .map(|r| r.max(0));

        let remaining_secs = explicit_rem.or_else(|| {
            expires_at_unix.map(|exp| exp.saturating_sub(Utc::now().timestamp()).max(0))
        });

        let status = if endpoint.is_some() {
            ContainerStatus::Running
        } else {
            ContainerStatus::Stopped
        };

        ContainerInfo {
            status,
            endpoint,
            expires_at_unix,
            remaining_secs,
            renew_count: 0,
        }
    }

    async fn acquire_captcha_ticket(&self) -> CtfResult<Option<String>> {
        let cfg = self.fetch_client_config().await?;
        let provider = gz_get(&cfg, &["captchaProvider", "CaptchaProvider"])
            .and_then(json_value_to_string)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !provider.is_empty() && !matches!(provider.as_str(), "none" | "hashpow" | "pow") {
            return Err(CtfError::platform(
                "gzctf",
                format!("GZCTF captcha provider '{provider}' requires manual registration"),
            ));
        }
        for site_key in [
            "TurnstileSiteKey",
            "turnstileSiteKey",
            "RecaptchaSiteKey",
            "recaptchaSiteKey",
            "HCaptchaSiteKey",
            "hCaptchaSiteKey",
        ] {
            if gz_get(&cfg, &[site_key])
                .and_then(json_value_to_string)
                .is_some_and(|s| !s.trim().is_empty())
            {
                return Err(CtfError::platform(
                    "gzctf",
                    "GZCTF interactive captcha site-key is enabled; register manually",
                ));
            }
        }

        let cap_url = resolve_origin_url(&self.origin_url, "/api/captcha")?;
        let cap_resp = self
            .client
            .send_safe(
                SafeRequest::get(cap_url)
                    .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                    .with_timeout(Duration::from_secs(15)),
            )
            .await?;
        if matches!(cap_resp.status, 404 | 204) {
            return Ok(None);
        }
        if let Some(err) = check_http_status_err("gzctf", "acquire_captcha_ticket", &cap_resp) {
            return Err(err);
        }
        if cap_resp.status != 200 {
            return Err(CtfError::platform(
                "gzctf",
                format!("GET /api/captcha returned HTTP {}", cap_resp.status),
            ));
        }
        let cap_json: Value = cap_resp.json()?;
        let Some(cap_map) = cap_json.as_object() else {
            return Err(CtfError::platform("gzctf", "GET /api/captcha returned non-object JSON"));
        };
        if cap_map.is_empty() {
            return Ok(None);
        }
        let ctype = gz_get(&cap_json, &["type", "captchaType"])
            .and_then(json_value_to_string)
            .unwrap_or_default();
        let ctype_low = ctype.trim().to_ascii_lowercase();
        let site_key = gz_get(&cap_json, &["siteKey"])
            .and_then(json_value_to_string)
            .unwrap_or_default();
        if (ctype_low.is_empty() || ctype_low == "none") && site_key.trim().is_empty() {
            return Ok(None);
        }
        if ctype_low.contains("turnstile")
            || ctype_low.contains("recaptcha")
            || ctype_low.contains("hcaptcha")
            || !site_key.trim().is_empty()
        {
            return Err(CtfError::platform(
                "gzctf",
                format!("GZCTF requires interactive captcha ({ctype}); register manually"),
            ));
        }
        if !ctype_low.contains("pow") {
            return Err(CtfError::platform(
                "gzctf",
                format!("unrecognized GZCTF captcha type '{ctype}'"),
            ));
        }

        let chal_url = resolve_origin_url(&self.origin_url, "/api/captcha/PowChallenge")?;
        let chal_resp = self
            .client
            .send_safe(
                SafeRequest::get(chal_url)
                    .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                    .with_timeout(Duration::from_secs(15)),
            )
            .await?;
        if let Some(err) = check_http_status_err("gzctf", "pow_challenge", &chal_resp) {
            return Err(err);
        }
        if chal_resp.status != 200 {
            return Err(CtfError::platform(
                "gzctf",
                format!("GET /api/captcha/PowChallenge failed (HTTP {})", chal_resp.status),
            ));
        }
        let chal_json: Value = chal_resp.json()?;
        let chal_id = gz_get(&chal_json, &["id", "Id"])
            .and_then(json_value_to_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| CtfError::platform("gzctf", "PowChallenge missing id"))?;
        let challenge = gz_get(&chal_json, &["challenge", "Challenge"])
            .and_then(json_value_to_string)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| chal_id.clone());
        let difficulty = gz_get(&chal_json, &["difficulty", "Difficulty"])
            .and_then(json_value_to_u32)
            .ok_or_else(|| CtfError::platform("gzctf", "PowChallenge has invalid difficulty"))?;

        let pow_cfg = self.pow_config;
        let answer = tokio::task::spawn_blocking(move || solve_hash_pow(&challenge, difficulty, &pow_cfg))
            .await
            .map_err(|e| CtfError::internal(format!("HashPoW worker join error: {e}")))??;

        Ok(Some(format!("{chal_id}:{answer}")))
    }

    async fn ensure_identity_loaded(&self) {
        {
            let st = self.state.read().unwrap_or_else(|p| p.into_inner());
            if st.identity_loaded {
                return;
            }
        }
        if let Ok(prof_url) = resolve_origin_url(&self.origin_url, "/api/account/profile")
            && let Ok(resp) = self
                .client
                .send_safe(
                    SafeRequest::get(prof_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await
            && resp.status == 200
            && let Ok(user_data) = resp.json::<Value>()
        {
            let uname = gz_get(&user_data, &["userName", "realName"]).and_then(json_value_to_string);
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            if st.user_name.is_none() {
                st.user_name = uname;
            }
        }
        if let Some(gid) = self.game_id
            && let Ok(game_url) = resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}"))
            && let Ok(g_resp) = self
                .client
                .send_safe(
                    SafeRequest::get(game_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await
            && g_resp.status == 200
            && let Ok(g_data) = g_resp.json::<Value>()
        {
            if let Some(title) = gz_get(&g_data, &["title"]).and_then(json_value_to_string)
                && !title.trim().is_empty()
            {
                let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
                info.display_name = title;
            }
            if let Some(team) = gz_get(&g_data, &["teamName"]).and_then(json_value_to_string) {
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                if st.team_name.is_none() {
                    st.team_name = Some(team);
                }
            }
        }
        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
        st.identity_loaded = true;
    }

    async fn fetch_team_members(&self, team_id: &str) -> Option<Vec<String>> {
        let encoded = percent_encode_segment(team_id);
        let url = resolve_origin_url(&self.origin_url, &format!("/api/team/{encoded}")).ok()?;
        for _ in 0..2 {
            if let Ok(resp) = self
                .client
                .send_safe(
                    SafeRequest::get(url.clone())
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await
                && resp.status == 200
                && let Ok(val) = resp.json::<Value>()
                && let Some(members) = val.get("members").and_then(Value::as_array)
            {
                let names = members
                    .iter()
                    .filter_map(|m| m.get("userName").and_then(json_value_to_string))
                    .filter(|s| !s.is_empty())
                    .collect();
                return Some(names);
            }
        }
        None
    }
}

impl CtfPlatform for GzctfAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            let prof_url = resolve_origin_url(&self.origin_url, "/api/account/profile")?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(prof_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(false);
            }
            if let Ok(user_data) = resp.json::<Value>() {
                let uname = gz_get(&user_data, &["userName", "realName"])
                    .and_then(json_value_to_string);
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                st.user_name = uname;
            }
            if let Some(gid) = self.game_id {
                let game_url = resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}"))?;
                if let Ok(g_resp) = self
                    .client
                    .send_safe(
                        SafeRequest::get(game_url)
                            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                            .with_timeout(Duration::from_secs(15)),
                    )
                    .await
                    && g_resp.status == 200
                    && let Ok(g_data) = g_resp.json::<Value>()
                {
                    if let Some(title) = gz_get(&g_data, &["title"]).and_then(json_value_to_string)
                        && !title.trim().is_empty()
                    {
                        let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
                        info.display_name = title;
                    }
                    if let Some(team) = gz_get(&g_data, &["teamName"]).and_then(json_value_to_string) {
                        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                        st.team_name = Some(team);
                    }
                }
            }
            {
                let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
                st.identity_loaded = true;
            }
            Ok(true)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            self.ensure_identity_loaded().await;
            let details_url =
                resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}/details"))?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(details_url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            if let Some(err) = check_http_status_err("gzctf", "fetch_challenges", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "gzctf",
                    format!("failed to fetch game {gid} details (HTTP {})", resp.status),
                ));
            }
            let payload: Value = resp.json()?;
            let mut raw_entries: Vec<(String, Value)> = Vec::new();
            if let Some(map) = payload.get("challenges").and_then(Value::as_object) {
                for (cat_name, list) in map {
                    if let Some(arr) = list.as_array() {
                        for item in arr {
                            raw_entries.push((cat_name.clone(), item.clone()));
                        }
                    }
                }
            } else if let Some(arr) = payload.as_array() {
                for cat_obj in arr {
                    let cat_name = cat_obj
                        .get("category")
                        .or_else(|| cat_obj.get("name"))
                        .and_then(json_value_to_string)
                        .unwrap_or_else(|| String::from("Misc"));
                    if let Some(challs) = cat_obj.get("challenges").and_then(Value::as_array) {
                        for item in challs {
                            raw_entries.push((cat_name.clone(), item.clone()));
                        }
                    }
                }
            }

            let mut solved_ids = HashSet::new();
            if let Ok(sb_url) =
                resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}/scoreboard"))
                && let Ok(sb_resp) = self
                    .client
                    .send_safe(
                        SafeRequest::get(sb_url)
                            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                            .with_timeout(Duration::from_secs(10)),
                    )
                    .await
                && sb_resp.status == 200
                && let Ok(sb_json) = sb_resp.json::<Value>()
            {
                let items = sb_json
                    .get("items")
                    .and_then(Value::as_array)
                    .or_else(|| sb_json.as_array());
                let (my_team, my_user) = {
                    let st = self.state.read().unwrap_or_else(|p| p.into_inner());
                    (st.team_name.clone(), st.user_name.clone())
                };
                if let Some(rows) = items {
                    for row in rows {
                        let row_name = row.get("name").and_then(json_value_to_string);
                        let sols = row.get("solvedChallenges").and_then(Value::as_array);
                        let matched = (my_team.is_some() && row_name == my_team)
                            || (my_user.is_some() && row_name == my_user)
                            || sols.is_some_and(|s| {
                                my_user.as_deref().is_some_and(|u| {
                                    s.iter().any(|x| {
                                        x.get("userName").and_then(Value::as_str) == Some(u)
                                    })
                                })
                            });
                        if matched {
                            if let Some(s) = sols {
                                for sol in s {
                                    if let Some(id_s) = sol.get("id").and_then(json_value_to_string) {
                                        solved_ids.insert(id_s);
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }

            let rate_gate = Arc::new(CooperativeRateGate::default());
            let origin = self.origin_url.clone();
            let client = Arc::clone(&self.client);

            let mut detail_stream = stream::iter(raw_entries.into_iter().enumerate())
                .map(|(idx, (cat, item))| {
                    let orig = origin.clone();
                    let cli = Arc::clone(&client);
                    let gate = Arc::clone(&rate_gate);
                    let cid = item.get("id").and_then(json_value_to_string);
                    async move {
                        let detail = if let Some(id_str) = cid {
                            let enc = percent_encode_segment(&id_str);
                            if let Ok(det_url) = resolve_origin_url(
                                &orig,
                                &format!("/api/game/{gid}/challenges/{enc}"),
                            ) {
                                let mut hdrs = HeaderMap::new();
                                hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
                                let resp_opt = fetch_detail_with_gate(
                                    &cli,
                                    &gate,
                                    "gzctf",
                                    det_url,
                                    hdrs,
                                    Duration::from_secs(15),
                                )
                                .await?;
                                resp_opt.and_then(|r| r.json::<Value>().ok())
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        Ok::<_, CtfError>((idx, cat, item, detail))
                    }
                })
                .buffer_unordered(6);

            let mut fetched: BTreeMap<usize, (String, Value, Option<Value>)> = BTreeMap::new();
            while let Some(res) = detail_stream.next().await {
                let (idx, cat, item, detail) = res?;
                fetched.insert(idx, (cat, item, detail));
            }

            let mut challenges = Vec::with_capacity(fetched.len());
            for (cat_name, item, detail_opt) in fetched.values() {
                if let Some(ch) = self.parse_challenge(
                    item,
                    detail_opt.as_ref(),
                    None,
                    Some(cat_name.as_str()),
                    &solved_ids,
                ) {
                    challenges.push(ch);
                }
            }
            Ok(challenges)
        })
    }

    fn fetch_challenge_detail<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<Challenge>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_origin_url(
                &self.origin_url,
                &format!("/api/game/{gid}/challenges/{enc}"),
            )?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if let Some(err) = check_http_status_err("gzctf", "fetch_challenge_detail", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::not_found("GZCTF challenge", challenge_id.as_str()));
            }
            let src: Value = resp.json()?;
            let empty_solves = HashSet::new();
            self.parse_challenge(
                &src,
                Some(&src),
                Some(challenge_id.as_str()),
                None,
                &empty_solves,
            )
            .ok_or_else(|| CtfError::not_found("GZCTF challenge", challenge_id.as_str()))
        })
    }

    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            let cfg = self.fetch_client_config().await?;
            let pubkey = gz_get(&cfg, &["apiPublicKey", "ApiPublicKey"])
                .and_then(json_value_to_string);
            let wire_flag = encrypt_api_data(flag.trim(), pubkey.as_deref())?;

            let enc = percent_encode_segment(challenge_id.as_str());
            let submit_path = format!("/api/game/{gid}/challenges/{enc}");
            let submit_url = resolve_origin_url(&self.origin_url, &submit_path)?;
            let req = MutationRequest::post(submit_url)
                .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                .with_json(&json!({ "flag": wire_flag }))?
                .with_timeout(Duration::from_secs(15));
            let resp = self.client.send_mutation(req).await?;
            let retry_after_secs = VerdictEvaluator::parse_retry_after(&resp.headers);

            if resp.status == 200 {
                let sub_id = resp
                    .text_lossy()
                    .trim()
                    .trim_matches('"')
                    .trim()
                    .to_owned();
                if sub_id.is_empty() {
                    return Ok(SubmitResult {
                        verdict: Verdict::Unknown,
                        message: String::from("GZCTF returned empty submission ID"),
                        retry_after_secs,
                        http_status: 200,
                        csrf_expired: false,
                    });
                }
                let status_path = format!(
                    "{submit_path}/Status/{}",
                    percent_encode_segment(&sub_id)
                );
                let status_url = resolve_origin_url(&self.origin_url, &status_path)?;

                for attempt in 0..6u8 {
                    if let Ok(st_resp) = self
                        .client
                        .send_safe(
                            SafeRequest::get(status_url.clone())
                                .with_timeout(Duration::from_secs(10)),
                        )
                        .await
                    {
                        if matches!(st_resp.status, 401 | 403) {
                            return Ok(VerdictEvaluator::evaluate(
                                st_resp.status,
                                &st_resp.headers,
                                &st_resp.text_lossy(),
                            ));
                        }
                        if st_resp.status == 404 {
                            return Ok(SubmitResult {
                                verdict: Verdict::ChallengeNotFound,
                                message: format!("submission not found ({sub_id})"),
                                retry_after_secs: None,
                                http_status: 404,
                                csrf_expired: false,
                            });
                        }
                        if st_resp.status == 429 {
                            return Ok(SubmitResult {
                                verdict: Verdict::RateLimited,
                                message: String::from("rate limited while polling GZCTF submission"),
                                retry_after_secs: VerdictEvaluator::parse_retry_after(&st_resp.headers),
                                http_status: 429,
                                csrf_expired: false,
                            });
                        }
                        if st_resp.status == 200 {
                            let raw_status = st_resp.text_lossy();
                            let parsed = GzctfAnswerResult::parse(&raw_status);
                            match parsed {
                                GzctfAnswerResult::Accepted => {
                                    let solver = self
                                        .state
                                        .read()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .user_name
                                        .clone();
                                    self.attribution_cache
                                        .mark_solved_and_invalidate(
                                            challenge_id.clone(),
                                            solver,
                                            None,
                                        )
                                        .await;
                                    return Ok(SubmitResult {
                                        verdict: Verdict::Correct,
                                        message: format!("flag accepted (submission {sub_id})"),
                                        retry_after_secs: None,
                                        http_status: 200,
                                        csrf_expired: false,
                                    });
                                }
                                GzctfAnswerResult::WrongAnswer => {
                                    return Ok(SubmitResult {
                                        verdict: Verdict::Incorrect,
                                        message: format!("wrong answer (submission {sub_id})"),
                                        retry_after_secs: None,
                                        http_status: 200,
                                        csrf_expired: false,
                                    });
                                }
                                GzctfAnswerResult::CheatDetected => {
                                    return Ok(SubmitResult {
                                        verdict: Verdict::CheatDetected,
                                        message: format!(
                                            "cheat detected by GZCTF (submission {sub_id})"
                                        ),
                                        retry_after_secs: None,
                                        http_status: 200,
                                        csrf_expired: false,
                                    });
                                }
                                GzctfAnswerResult::NotFound => {
                                    return Ok(SubmitResult {
                                        verdict: Verdict::ChallengeNotFound,
                                        message: format!("submission not found ({sub_id})"),
                                        retry_after_secs: None,
                                        http_status: 200,
                                        csrf_expired: false,
                                    });
                                }
                                GzctfAnswerResult::FlagSubmitted | GzctfAnswerResult::Unknown => {}
                            }
                        }
                    }
                    if attempt < 5 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                return Ok(SubmitResult {
                    verdict: Verdict::Unknown,
                    message: format!("submission {sub_id} still pending after polling"),
                    retry_after_secs: None,
                    http_status: 200,
                    csrf_expired: false,
                });
            }

            let body = resp.text_lossy();
            if resp.status == 403 {
                let low = body.to_ascii_lowercase();
                if low.contains("not started") || low.contains("notstarted") {
                    return Ok(SubmitResult {
                        verdict: Verdict::EventNotStarted,
                        message: String::from("event has not started"),
                        retry_after_secs,
                        http_status: 403,
                        csrf_expired: false,
                    });
                }
                if low.contains("ended") || low.contains("closed") {
                    return Ok(SubmitResult {
                        verdict: Verdict::EventClosed,
                        message: String::from("event has ended"),
                        retry_after_secs,
                        http_status: 403,
                        csrf_expired: false,
                    });
                }
            }
            if resp.status == 400 && body.to_ascii_lowercase().contains("cheat") {
                return Ok(SubmitResult {
                    verdict: Verdict::CheatDetected,
                    message: body.trim().to_owned(),
                    retry_after_secs,
                    http_status: 400,
                    csrf_expired: false,
                });
            }
            Ok(VerdictEvaluator::evaluate(resp.status, &resp.headers, &body))
        })
    }

    fn fetch_scoreboard<'a>(
        &'a self,
        if_none_match: Option<&'a str>,
    ) -> BoxFuture<'a, CtfResult<ScoreboardPage>> {
        Box::pin(async move {
            let Some(gid) = self.game_id else {
                return Ok(ScoreboardPage::default());
            };
            self.ensure_identity_loaded().await;
            let url = resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}/scoreboard"))?;
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            if let Some(etag) = if_none_match
                && let Ok(hv) = HeaderValue::from_str(etag)
            {
                headers.insert(IF_NONE_MATCH, hv);
            }
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_headers(headers)
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            let etag = resp
                .headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .or_else(|| if_none_match.map(str::to_owned));
            let retry_after_secs = VerdictEvaluator::parse_retry_after(&resp.headers);
            let title = Some(self.info().display_name);

            if resp.status == 304 {
                return Ok(ScoreboardPage {
                    title,
                    entries: Vec::new(),
                    total_teams: 0,
                    etag,
                    not_modified: true,
                    retry_after_secs,
                    http_status: 304,
                });
            }
            if resp.status != 200 {
                return Ok(ScoreboardPage {
                    title,
                    entries: Vec::new(),
                    total_teams: 0,
                    etag,
                    not_modified: false,
                    retry_after_secs,
                    http_status: resp.status,
                });
            }
            let json: Value = resp.json()?;
            let items = json
                .get("items")
                .and_then(Value::as_array)
                .or_else(|| json.as_array())
                .cloned()
                .unwrap_or_default();
            let (my_team, my_user) = {
                let st = self.state.read().unwrap_or_else(|p| p.into_inner());
                (st.team_name.clone(), st.user_name.clone())
            };
            let mut entries = Vec::with_capacity(items.len());
            for (idx, row) in items.iter().enumerate() {
                let team_name = row
                    .get("name")
                    .or_else(|| row.get("teamName"))
                    .or_else(|| row.get("userName"))
                    .and_then(json_value_to_string)
                    .unwrap_or_else(|| format!("Team_{}", idx + 1));
                let rank = row
                    .get("rank")
                    .and_then(json_value_to_u32)
                    .unwrap_or((idx + 1) as u32);
                let score = row
                    .get("score")
                    .or_else(|| row.get("totalScore"))
                    .and_then(json_value_to_u64)
                    .unwrap_or(0);
                let solves = row
                    .get("solvedChallenges")
                    .and_then(Value::as_array)
                    .map(|a| a.len() as u32);
                let has_my_user = my_user.as_deref().is_some_and(|u| {
                    row.get("solvedChallenges")
                        .and_then(Value::as_array)
                        .is_some_and(|a| {
                            a.iter()
                                .any(|s| s.get("userName").and_then(Value::as_str) == Some(u))
                        })
                });
                let is_me = my_team.as_deref() == Some(team_name.as_str())
                    || my_user.as_deref() == Some(team_name.as_str())
                    || has_my_user;
                entries.push(ScoreboardEntry {
                    rank,
                    team_id: row.get("id").and_then(json_value_to_string),
                    team_name,
                    score,
                    solves,
                    is_me,
                });
            }
            let total_teams = entries.len();
            Ok(ScoreboardPage {
                title,
                entries,
                total_teams,
                etag,
                not_modified: false,
                retry_after_secs,
                http_status: 200,
            })
        })
    }

    fn fetch_rules(&self) -> BoxFuture<'_, CtfResult<Option<String>>> {
        Box::pin(async move {
            let Some(gid) = self.game_id else {
                return Ok(None);
            };
            let url = resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}"))?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(15)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(None);
            }
            let json: Value = resp.json()?;
            Ok(json
                .get("content")
                .and_then(json_value_to_string)
                .filter(|s| !s.trim().is_empty()))
        })
    }

    fn fetch_event_times(&self) -> BoxFuture<'_, CtfResult<Option<EventWindow>>> {
        Box::pin(async move {
            let Some(gid) = self.game_id else {
                return Ok(None);
            };
            let url = resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}"))?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(None);
            }
            let json: Value = resp.json()?;
            let start_utc = json.get("start").and_then(normalize_epoch_to_utc_secs);
            let end_utc = json.get("end").and_then(normalize_epoch_to_utc_secs);
            if start_utc.is_none() && end_utc.is_none() {
                Ok(None)
            } else {
                Ok(Some(EventWindow { start_utc, end_utc }))
            }
        })
    }

    fn fetch_solve_attribution<'a>(
        &'a self,
        challenge_ids: &'a [ChallengeId],
    ) -> BoxFuture<'a, CtfResult<HashMap<ChallengeId, SolveAttribution>>> {
        Box::pin(async move {
            let Some(gid) = self.game_id else {
                return Ok(HashMap::new());
            };
            self.ensure_identity_loaded().await;
            self.attribution_cache
                .get_or_refresh(challenge_ids, |etag_opt| async move {
                    let sb_url =
                        resolve_origin_url(&self.origin_url, &format!("/api/game/{gid}/scoreboard"))?;
                    let mut headers = HeaderMap::new();
                    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
                    if let Some(etag) = etag_opt.as_deref()
                        && let Ok(hv) = HeaderValue::from_str(etag)
                    {
                        headers.insert(IF_NONE_MATCH, hv);
                    }
                    let resp = self
                        .client
                        .send_safe(
                            SafeRequest::get(sb_url)
                                .with_headers(headers)
                                .with_timeout(Duration::from_secs(10)),
                        )
                        .await?;
                    let resp_etag = resp
                        .headers
                        .get(ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if resp.status == 304 {
                        return Ok(AttributionFetchOutcome::NotModified { etag: resp_etag });
                    }
                    if let Some(err) =
                        check_http_status_err("gzctf", "fetch_solve_attribution", &resp)
                    {
                        return Err(err);
                    }
                    if resp.status != 200 {
                        return Err(CtfError::platform(
                            "gzctf",
                            format!("GET /api/game/{gid}/scoreboard failed (HTTP {})", resp.status),
                        ));
                    }

                    let json: Value = resp.json()?;
                    let (profile, team_name) = {
                        let st = self.state.read().unwrap_or_else(|p| p.into_inner());
                        (st.user_name.clone(), st.team_name.clone())
                    };
                    let mut entries = HashMap::new();

                    let items = json
                        .get("items")
                        .and_then(Value::as_array)
                        .or_else(|| json.as_array())
                        .cloned()
                        .unwrap_or_default();

                    let mut my_item: Option<Value> = None;
                    let mut confirmed_by_user = false;
                    for item in items {
                        let sols = item
                            .get("solvedChallenges")
                            .and_then(Value::as_array);
                        if let (Some(u), Some(s_arr)) = (profile.as_deref(), sols)
                            && s_arr.iter().any(|s| {
                                s.get("userName").and_then(Value::as_str) == Some(u)
                            })
                        {
                            my_item = Some(item);
                            confirmed_by_user = true;
                            break;
                        }
                        if team_name.is_some()
                            && item.get("name").and_then(json_value_to_string) == team_name
                        {
                            my_item = Some(item);
                            break;
                        }
                    }

                    if let Some(candidate) = &my_item
                        && !confirmed_by_user
                        && let Some(u) = profile.as_deref()
                    {
                        let verified = match candidate.get("id").and_then(json_value_to_string) {
                            Some(tid) => self
                                .fetch_team_members(&tid)
                                .await
                                .is_some_and(|members| members.iter().any(|m| m == u)),
                            None => false,
                        };
                        if !verified {
                            my_item = None;
                        }
                    }

                    if let Some(team_row) = my_item
                        && let Some(sols) =
                            team_row.get("solvedChallenges").and_then(Value::as_array)
                    {
                        for sol in sols {
                            let Some(cid) = sol.get("id").and_then(json_value_to_string) else {
                                continue;
                            };
                            let uname = sol.get("userName").and_then(json_value_to_string);
                            let by_me = profile.is_some() && uname == profile;
                            entries.insert(
                                ChallengeId::from(cid),
                                SolveAttribution {
                                    by_me,
                                    by_team: true,
                                    solver_names: uname.into_iter().collect(),
                                    first_blood: sol
                                        .get("firstBlood")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false),
                                    solved_at_unix: sol
                                        .get("time")
                                        .or_else(|| sol.get("date"))
                                        .and_then(normalize_epoch_to_utc_secs),
                                    progress: None,
                                },
                            );
                        }
                    }

                    Ok(AttributionFetchOutcome::Fresh {
                        entries,
                        etag: resp_etag,
                    })
                })
                .await
        })
    }

    fn container_policy(&self) -> ContainerPolicy {
        ContainerPolicy {
            min_op_gap_secs: 0,
            max_renews: None,
            restart_rotates_flag: false,
            supports_extend: true,
            supports_status: true,
        }
    }

    fn start_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_origin_url(
                &self.origin_url,
                &format!("/api/game/{gid}/container/{enc}"),
            )?;
            let resp = self
                .client
                .send_mutation(MutationRequest::post(url).with_timeout(Duration::from_secs(20)))
                .await?;
            if let Some(err) = check_http_status_err("gzctf", "start_instance", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "gzctf",
                    format!("container start failed (HTTP {})", resp.status),
                ));
            }
            let val: Value = resp.json()?;
            let info = Self::parse_instance_payload(&val);
            if info.endpoint.is_some() {
                return Ok(info);
            }
            self.instance_status(challenge_id).await
        })
    }

    fn stop_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<String>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_origin_url(
                &self.origin_url,
                &format!("/api/game/{gid}/container/{enc}"),
            )?;
            let resp = self
                .client
                .send_mutation(MutationRequest::delete(url).with_timeout(Duration::from_secs(15)))
                .await?;
            if let Some(err) = check_http_status_err("gzctf", "stop_instance", &resp) {
                return Err(err);
            }
            if matches!(resp.status, 200 | 204) {
                Ok(String::from("container stopped"))
            } else {
                Err(CtfError::platform(
                    "gzctf",
                    format!("container stop failed (HTTP {})", resp.status),
                ))
            }
        })
    }

    fn extend_instance<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let gid = self.require_game_id()?;
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_origin_url(
                &self.origin_url,
                &format!("/api/game/{gid}/container/{enc}/extend"),
            )?;
            let resp = self
                .client
                .send_mutation(MutationRequest::post(url).with_timeout(Duration::from_secs(15)))
                .await?;
            if let Some(err) = check_http_status_err("gzctf", "extend_instance", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "gzctf",
                    format!("container renew failed (HTTP {})", resp.status),
                ));
            }
            if let Ok(val) = resp.json::<Value>() {
                let info = Self::parse_instance_payload(&val);
                if info.endpoint.is_some() || info.remaining_secs.is_some() {
                    return Ok(info);
                }
            }
            self.instance_status(challenge_id).await
        })
    }

    fn instance_status<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
    ) -> BoxFuture<'a, CtfResult<ContainerInfo>> {
        Box::pin(async move {
            let Some(gid) = self.game_id else {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                });
            };
            let enc = percent_encode_segment(challenge_id.as_str());
            let url = resolve_origin_url(
                &self.origin_url,
                &format!("/api/game/{gid}/challenges/{enc}"),
            )?;
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(url)
                        .with_header(ACCEPT, HeaderValue::from_static("application/json"))
                        .with_timeout(Duration::from_secs(10)),
                )
                .await?;
            if resp.status == 404 {
                return Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                });
            }
            if let Some(err) = check_http_status_err("gzctf", "instance_status", &resp) {
                return Err(err);
            }
            if resp.status != 200 {
                return Err(CtfError::platform(
                    "gzctf",
                    format!("instance status failed (HTTP {})", resp.status),
                ));
            }
            match resp.json::<Value>() {
                Ok(val) => Ok(Self::parse_instance_payload(&val)),
                Err(_) => Ok(ContainerInfo {
                    status: ContainerStatus::Unknown,
                    ..ContainerInfo::default()
                }),
            }
        })
    }

    fn register<'a>(
        &'a self,
        params: &'a RegisterParams,
    ) -> BoxFuture<'a, CtfResult<RegisterOutcome>> {
        Box::pin(async move {
            let cfg = self.fetch_client_config().await?;
            let pubkey = gz_get(&cfg, &["apiPublicKey", "ApiPublicKey"])
                .and_then(json_value_to_string);
            let wire_password = encrypt_api_data(params.password.expose_secret(), pubkey.as_deref())?;

            let mut payload = json!({
                "userName": params.username,
                "email": params.email,
                "password": wire_password,
            });
            if let Some(ticket) = self.acquire_captcha_ticket().await?
                && let Some(map) = payload.as_object_mut()
            {
                map.insert(String::from("challenge"), Value::String(ticket));
            }

            let reg_url = resolve_origin_url(&self.origin_url, "/api/account/register")?;
            let resp = self
                .client
                .send_mutation(
                    MutationRequest::post(reg_url)
                        .with_json(&payload)?
                        .with_timeout(Duration::from_secs(20)),
                )
                .await?;
            if resp.status != 200 {
                return Ok(RegisterOutcome {
                    ok: false,
                    message: format!("GZCTF register failed (HTTP {})", resp.status),
                    ..RegisterOutcome::default()
                });
            }

            let body = resp.json::<Value>().unwrap_or(Value::Null);
            let reg_status = gz_get(&body, &["data", "Data"]).and_then(json_value_to_string);
            let message = gz_get(&body, &["title", "Title"])
                .and_then(json_value_to_string)
                .unwrap_or_else(|| String::from("registered"));

            let mut outcome = RegisterOutcome {
                ok: true,
                message,
                user_name: Some(params.username.clone()),
                register_status: reg_status.clone(),
                ..RegisterOutcome::default()
            };

            match reg_status.as_deref() {
                Some("LoggedIn") => {
                    outcome.email_verified = true;
                }
                Some("AdminConfirmationRequired") => {
                    outcome.pending_admin_confirmation = true;
                    return Ok(outcome);
                }
                Some("EmailConfirmationRequired") => {
                    outcome.pending_email_verification = true;
                    return Ok(outcome);
                }
                _ => {
                    let fresh_pw =
                        encrypt_api_data(params.password.expose_secret(), pubkey.as_deref())?;
                    let mut login_body = json!({
                        "userName": params.username,
                        "password": fresh_pw,
                    });
                    if let Some(login_ticket) = self.acquire_captcha_ticket().await?
                        && let Some(map) = login_body.as_object_mut()
                    {
                        map.insert(String::from("challenge"), Value::String(login_ticket));
                    }
                    let login_url = resolve_origin_url(&self.origin_url, "/api/account/login")?;
                    let login_resp = self
                        .client
                        .send_mutation(
                            MutationRequest::post(login_url)
                                .with_json(&login_body)?
                                .with_timeout(Duration::from_secs(20)),
                        )
                        .await?;
                    if login_resp.status != 200 {
                        return Ok(RegisterOutcome {
                            ok: false,
                            message: format!(
                                "GZCTF registered account but auto-login failed (HTTP {})",
                                login_resp.status
                            ),
                            user_name: Some(params.username.clone()),
                            register_status: reg_status,
                            ..RegisterOutcome::default()
                        });
                    }
                }
            }

            let cookies = self.client.cookie_store().cookies_for(&self.origin_url);
            if let Some((_, tok)) = cookies.iter().find(|(k, _)| k == "GZCTF_Token") {
                outcome.token = Some(SecretString::new(tok.clone()));
            }
            outcome.cookies = cookies
                .into_iter()
                .map(|(k, v)| (k, SecretString::new(v)))
                .collect();
            Ok(outcome)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_aes_gcm_roundtrip_and_fresh_ephemeral_keys() -> CtfResult<()> {
        let server_secret = StaticSecret::from([7u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let server_pub_b64 = STANDARD.encode(server_pub.as_bytes());

        let ct1 = encrypt_api_data("flag{gzctf_x25519_test}", Some(&server_pub_b64))?;
        let ct2 = encrypt_api_data("flag{gzctf_x25519_test}", Some(&server_pub_b64))?;
        assert_ne!(ct1, ct2);

        let pt1 = decrypt_api_data(&ct1, &server_secret)?;
        let pt2 = decrypt_api_data(&ct2, &server_secret)?;
        assert_eq!(pt1, "flag{gzctf_x25519_test}");
        assert_eq!(pt2, "flag{gzctf_x25519_test}");

        let passthrough = encrypt_api_data("plaintext_mode", None)?;
        assert_eq!(passthrough, "plaintext_mode");
        Ok(())
    }

    #[test]
    fn x25519_rejects_all_zero_non_contributory_public_key() {
        let zero_pub_b64 = STANDARD.encode([0u8; 32]);
        let err = encrypt_api_data("secret", Some(&zero_pub_b64));
        assert!(err.is_err());

        let mut low_order = [0u8; 32];
        if let Some(first) = low_order.first_mut() {
            *first = 1;
        }
        let low_order_b64 = STANDARD.encode(low_order);
        let err_low = encrypt_api_data("secret", Some(&low_order_b64));
        assert!(err_low.is_err());
    }

    #[test]
    fn hash_pow_solver_finds_valid_answer_and_enforces_difficulty_cap() -> CtfResult<()> {
        let cfg = HashPowConfig {
            max_difficulty_bits: 24,
            timeout: Duration::from_secs(10),
        };
        let challenge = "0123456789abcdef";

        let zero_ans = solve_hash_pow(challenge, 0, &cfg)?;
        assert_eq!(zero_ans, "0000000000000000");
        assert!(verify_hash_pow(challenge, &zero_ans, 0));

        let ans = solve_hash_pow(challenge, 12, &cfg)?;
        assert_eq!(ans.len(), 16);
        assert!(verify_hash_pow(challenge, &ans, 12));

        let over_cap = solve_hash_pow(challenge, 29, &cfg);
        assert!(over_cap.is_err());
        Ok(())
    }

    #[test]
    fn answer_result_enum_parses_upstream_variants() {
        assert_eq!(
            GzctfAnswerResult::parse("\"Accepted\""),
            GzctfAnswerResult::Accepted
        );
        assert_eq!(
            GzctfAnswerResult::parse("\"WrongAnswer\""),
            GzctfAnswerResult::WrongAnswer
        );
        assert_eq!(
            GzctfAnswerResult::parse("CheatDetected"),
            GzctfAnswerResult::CheatDetected
        );
        assert_eq!(
            GzctfAnswerResult::parse("FlagSubmitted"),
            GzctfAnswerResult::FlagSubmitted
        );
        assert_eq!(GzctfAnswerResult::parse("0"), GzctfAnswerResult::FlagSubmitted);
        assert_eq!(GzctfAnswerResult::parse("1"), GzctfAnswerResult::Accepted);
        assert_eq!(GzctfAnswerResult::parse("2"), GzctfAnswerResult::WrongAnswer);
        assert_eq!(GzctfAnswerResult::parse("3"), GzctfAnswerResult::CheatDetected);
        assert_eq!(GzctfAnswerResult::parse("4"), GzctfAnswerResult::NotFound);
        assert_eq!(GzctfAnswerResult::parse("-1"), GzctfAnswerResult::NotFound);
    }

    #[tokio::test]
    async fn gzctf_lazy_identity_numeric_poll_status_and_register_login_error() -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind gzctf mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;

        let server = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, body) = if first_line.starts_with("GET /api/config ") {
                        ("HTTP/1.1 200 OK", r#"{"title":"Demo","captchaProvider":"None"}"#)
                    } else if first_line.starts_with("GET /api/captcha ") {
                        ("HTTP/1.1 404 Not Found", "")
                    } else if first_line.starts_with("GET /api/account/profile ") {
                        ("HTTP/1.1 200 OK", r#"{"userName":"alice"}"#)
                    } else if first_line.starts_with("GET /api/game/7 ") {
                        ("HTTP/1.1 200 OK", r#"{"title":"G7","teamName":"TeamA"}"#)
                    } else if first_line.starts_with("GET /api/game/7/scoreboard ") {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"items":[{"id":1,"name":"TeamA","solvedChallenges":[{"id":10,"userName":"alice","firstBlood":true}]}]}"#,
                        )
                    } else if first_line.starts_with("POST /api/game/7/challenges/10 ") {
                        ("HTTP/1.1 200 OK", "99")
                    } else if first_line.starts_with("GET /api/game/7/challenges/10/Status/99 ") {
                        ("HTTP/1.1 200 OK", "1")
                    } else if first_line.starts_with("POST /api/game/7/challenges/11 ") {
                        ("HTTP/1.1 200 OK", "100")
                    } else if first_line.starts_with("GET /api/game/7/challenges/11/Status/100 ") {
                        ("HTTP/1.1 401 Unauthorized", r#"{"title":"Unauthorized"}"#)
                    } else if first_line.starts_with("POST /api/account/register ") {
                        ("HTTP/1.1 200 OK", r#"{"title":"ok","data":"Registered"}"#)
                    } else if first_line.starts_with("POST /api/account/login ") {
                        ("HTTP/1.1 401 Unauthorized", r#"{"title":"bad creds"}"#)
                    } else {
                        ("HTTP/1.1 404 Not Found", "{}")
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/games/7/challenges"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = GzctfAdapter::new(base, client, Confidence::High, Some(7));

        let attrs = adapter
            .fetch_solve_attribution(&[ChallengeId::from("10")])
            .await?;
        let attr10 = attrs
            .get(&ChallengeId::from("10"))
            .ok_or_else(|| CtfError::internal("expected lazily attributed solve"))?;
        assert!(attr10.by_me);
        assert!(attr10.first_blood);

        let accepted = adapter.submit_flag(&ChallengeId::from("10"), "flag{1}").await?;
        assert_eq!(accepted.verdict, Verdict::Correct);

        let auth_fail = adapter.submit_flag(&ChallengeId::from("11"), "flag{2}").await?;
        assert_eq!(auth_fail.verdict, Verdict::AuthFailed);

        let reg = adapter
            .register(&RegisterParams {
                username: String::from("alice"),
                email: String::from("alice@example.com"),
                password: SecretString::new("Password123!"),
            })
            .await?;
        assert!(!reg.ok);
        assert!(reg.message.contains("auto-login failed"));

        server.abort();
        Ok(())
    }

    #[test]
    fn solve_hash_pow_handles_duration_max_timeout_without_panic() -> CtfResult<()> {
        let cfg = HashPowConfig {
            timeout: Duration::MAX,
            ..HashPowConfig::default()
        };
        let solution = solve_hash_pow("deadbeef", 8, &cfg)?;
        assert!(verify_hash_pow("deadbeef", &solution, 8));
        Ok(())
    }

    #[tokio::test]
    async fn gzctf_container_types_shared_detail_parser_and_stale_cache_preservation()
    -> CtfResult<()> {
        use ctf_net::client::ClientConfig;
        use ctf_net::origin::SsrfPolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert!(GzctfAdapter::is_container_type("DynamicContainer"));
        assert!(GzctfAdapter::is_container_type("StaticContainer"));
        assert!(GzctfAdapter::is_container_type("1"));
        assert!(GzctfAdapter::is_container_type("3"));
        assert!(!GzctfAdapter::is_container_type("StaticAttachment"));
        assert!(!GzctfAdapter::is_container_type("0"));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind gzctf detail mock", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let sb_hits = Arc::new(AtomicUsize::new(0));
        let sb_hits_srv = Arc::clone(&sb_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let sbh = Arc::clone(&sb_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let first_line = req.lines().next().unwrap_or("");
                    let (status_line, extra_hdr, body) =
                        if first_line.starts_with("GET /api/account/profile ") {
                            ("HTTP/1.1 200 OK", "", r#"{"userName":"alice"}"#)
                        } else if first_line.starts_with("GET /api/game/9 ") {
                            ("HTTP/1.1 200 OK", "", r#"{"title":"G9","teamName":"TeamA"}"#)
                        } else if first_line.starts_with("GET /api/game/9/scoreboard ") {
                            let hit = sbh.fetch_add(1, Ordering::SeqCst);
                            if hit == 0 {
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    r#"{"items":[{"id":1,"name":"TeamA","solvedChallenges":[{"id":5,"userName":"alice","firstBlood":true}]}]}"#,
                                )
                            } else {
                                (
                                    "HTTP/1.1 429 Too Many Requests",
                                    "Retry-After: 30\r\n",
                                    r#"{"title":"rate limited"}"#,
                                )
                            }
                        } else if first_line.starts_with("GET /api/game/9/challenges/5 ") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                r#"{"id":5,"title":"StaticBox","category":"Pwn","type":1,"score":400,"content":"pwn me","hints":["check stack"],"context":{"url":"/assets/pwn.zip","entry":"10.0.0.5:1337"}}"#,
                            )
                        } else if first_line.starts_with("GET /api/game/9/challenges/404 ") {
                            ("HTTP/1.1 404 Not Found", "", "{}")
                        } else if first_line.starts_with("GET /api/game/9/challenges/429 ") {
                            (
                                "HTTP/1.1 429 Too Many Requests",
                                "Retry-After: 25\r\n",
                                r#"{"title":"slow down"}"#,
                            )
                        } else {
                            ("HTTP/1.1 404 Not Found", "", "{}")
                        };
                    let resp = format!(
                        "{status_line}\r\n{extra_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = Url::parse(&format!("http://{addr}/games/9/challenges"))?;
        let client = Arc::new(CtfHttpClient::new(ClientConfig {
            base_url: Some(base.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?);
        let adapter = GzctfAdapter::new(base, client, Confidence::High, Some(9));

        let detail = adapter.fetch_challenge_detail(&ChallengeId::from("5")).await?;
        assert_eq!(detail.name, "StaticBox");
        assert!(detail.container.is_some());
        assert_eq!(
            detail.container.as_ref().and_then(|c| c.endpoint.as_deref()),
            Some("10.0.0.5:1337")
        );
        assert_eq!(detail.files.len(), 1);
        assert_eq!(detail.hints, vec![String::from("check stack")]);
        assert!(detail.tags.contains(&String::from("1")));

        let st_404 = adapter.instance_status(&ChallengeId::from("404")).await?;
        assert_eq!(st_404.status, ContainerStatus::Unknown);

        let st_429 = adapter.instance_status(&ChallengeId::from("429")).await;
        assert!(matches!(
            st_429,
            Err(CtfError::RateLimited {
                retry_after_secs: Some(25),
                ..
            })
        ));

        let attrs1 = adapter
            .fetch_solve_attribution(&[ChallengeId::from("5")])
            .await?;
        assert!(attrs1.contains_key(&ChallengeId::from("5")));

        adapter.attribution_cache.invalidate().await;
        let attrs2 = adapter
            .fetch_solve_attribution(&[ChallengeId::from("5")])
            .await?;
        assert!(attrs2.contains_key(&ChallengeId::from("5")));

        server.abort();
        Ok(())
    }
}


pub mod ctfd;
pub mod custom_rest;
pub mod generic_html;
pub mod gzctf;
pub mod rctf;
pub mod traboda;

pub use ctfd::{CtfdAdapter, CtfdWindowInit, parse_window_init};
pub use custom_rest::{
    CustomRestAdapter, extract_custom_rest_challenge_list, looks_like_challenge_object,
    validate_custom_rest_challenges_payload,
};
pub use generic_html::{GenericHtmlAdapter, scrape_challenges_from_html};
pub use gzctf::{
    DEFAULT_POW_MAX_DIFFICULTY_BITS, DEFAULT_POW_TIMEOUT_SECS, GzctfAdapter, GzctfAnswerResult,
    HashPowConfig, decrypt_api_data, encrypt_api_data, encrypt_api_data_deterministic,
    extract_game_id_from_url, solve_hash_pow, verify_hash_pow,
};
pub use rctf::{RctfAdapter, decode_rctf_team_token, looks_like_jwt, parse_rctf_meta_config};
pub use traboda::{
    TRABODA_LIST_CHALLENGES_QUERY_ID, TRABODA_ME_QUERY_ID, TrabodaAdapter,
    format_traboda_endpoint, parse_submit_result, parse_traboda_challenge,
    parse_traboda_scoreboard,
};

use crate::verdict::VerdictEvaluator;
use ctf_core::error::{CtfError, CtfResult};
use ctf_net::bridge::BridgeClient;
use ctf_net::client::{CtfHttpClient, HttpResponse, SafeRequest, exp_backoff_equal_jitter};
use ctf_net::waf::{WafVendor, WafVerdict};
use http::HeaderMap;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::Url;

pub(crate) const MAX_DETAIL_429_RETRIES: u8 = 2;
const MAX_DETAIL_COOLDOWN_SECS: u64 = 15;

pub(crate) fn check_http_status_err(
    platform: &str,
    op: &str,
    resp: &HttpResponse,
) -> Option<CtfError> {
    if matches!(
        resp.waf,
        WafVerdict::InteractiveChallenge { .. }
            | WafVerdict::HardBlock { .. }
            | WafVerdict::BotOrWafBlock { .. }
    ) {
        let vendor_name = resp.waf.vendor().unwrap_or(WafVendor::Generic).as_str();
        return Some(CtfError::waf_blocked(
            vendor_name,
            resp.final_url.as_str(),
            resp.status,
        ));
    }
    if resp.status == 429 || matches!(resp.waf, WafVerdict::RateLimited { .. }) {
        let waf_retry = match resp.waf {
            WafVerdict::RateLimited {
                retry_after_secs, ..
            } => retry_after_secs,
            _ => None,
        };
        let retry_after = VerdictEvaluator::parse_retry_after(&resp.headers).or(waf_retry);
        return Some(CtfError::rate_limited(
            retry_after,
            format!("{platform} {op} rate limited (HTTP {})", resp.status),
        ));
    }
    if matches!(resp.status, 401 | 403) {
        return Some(CtfError::auth(format!(
            "{platform} {op} requires authentication (HTTP {})",
            resp.status
        )));
    }
    if resp.status >= 500 {
        return Some(CtfError::network(
            format!("{platform} {op} server error (HTTP {})", resp.status),
            Some(resp.status),
            true,
        ));
    }
    None
}

#[derive(Debug, Default)]
pub(crate) struct CooperativeRateGate {
    until: Mutex<Option<Instant>>,
}

impl CooperativeRateGate {
    pub(crate) async fn wait_if_cooling(&self) {
        let sleep_for = {
            let guard = self.until.lock().await;
            guard.and_then(|deadline| deadline.checked_duration_since(Instant::now()))
        };
        if let Some(dur) = sleep_for {
            tokio::time::sleep(dur).await;
        }
    }

    pub(crate) async fn notify_rate_limit(&self, retry_after_secs: Option<u64>) {
        let dur = match retry_after_secs {
            Some(0) => Duration::from_millis(50),
            Some(secs) => Duration::from_secs(secs.clamp(1, 30)),
            None => Duration::from_secs(2),
        };
        let Some(new_deadline) = Instant::now().checked_add(dur) else {
            return;
        };
        let mut guard = self.until.lock().await;
        match *guard {
            Some(existing) if existing >= new_deadline => {}
            _ => *guard = Some(new_deadline),
        }
    }
}

pub(crate) async fn fetch_detail_with_gate(
    client: &CtfHttpClient,
    gate: &CooperativeRateGate,
    platform: &str,
    url: Url,
    headers: HeaderMap,
    timeout: Duration,
) -> CtfResult<Option<HttpResponse>> {
    let mut transport_retries: u8 = 0;
    let mut rate_limit_retries: u8 = 0;
    let prefer_bridge = AtomicBool::new(false);

    loop {
        gate.wait_if_cooling().await;
        let req = SafeRequest::get(url.clone())
            .with_headers(headers.clone())
            .with_timeout(timeout)
            .with_max_retries(0);
        match BridgeClient::send_safe_with_fallback(client, req, &prefer_bridge, false).await {
            Ok(resp) if resp.status == 200 => {
                if let Some(err) = check_http_status_err(platform, "fetch_challenge_detail", &resp)
                {
                    return Err(err);
                }
                return Ok(Some(resp));
            }
            Ok(resp) if resp.status == 429 => {
                if matches!(
                    resp.waf,
                    WafVerdict::InteractiveChallenge { .. }
                        | WafVerdict::HardBlock { .. }
                        | WafVerdict::BotOrWafBlock { .. }
                ) {
                    let vendor_name = resp.waf.vendor().unwrap_or(WafVendor::Generic).as_str();
                    return Err(CtfError::waf_blocked(
                        vendor_name,
                        resp.final_url.as_str(),
                        resp.status,
                    ));
                }
                let ra = VerdictEvaluator::parse_retry_after(&resp.headers);
                if ra.is_some_and(|s| s > MAX_DETAIL_COOLDOWN_SECS)
                    || rate_limit_retries >= MAX_DETAIL_429_RETRIES
                {
                    return Err(CtfError::rate_limited(
                        ra,
                        format!("{platform} challenge detail fetch rate limited (HTTP 429)"),
                    ));
                }
                rate_limit_retries = rate_limit_retries.saturating_add(1);
                gate.notify_rate_limit(ra).await;
            }
            Ok(resp) if matches!(resp.status, 408 | 502..=504 | 520..=524) => {
                if matches!(
                    resp.waf,
                    WafVerdict::InteractiveChallenge { .. }
                        | WafVerdict::HardBlock { .. }
                        | WafVerdict::BotOrWafBlock { .. }
                ) {
                    let vendor_name = resp.waf.vendor().unwrap_or(WafVendor::Generic).as_str();
                    return Err(CtfError::waf_blocked(
                        vendor_name,
                        resp.final_url.as_str(),
                        resp.status,
                    ));
                }
                if transport_retries < 1 {
                    transport_retries = transport_retries.saturating_add(1);
                    tokio::time::sleep(exp_backoff_equal_jitter(
                        u32::from(transport_retries),
                        250,
                        2_000,
                    ))
                    .await;
                    continue;
                }
                if let Some(err) = check_http_status_err(platform, "fetch_challenge_detail", &resp)
                {
                    return Err(err);
                }
                return Ok(None);
            }
            Ok(resp) => {
                if let Some(err) = check_http_status_err(platform, "fetch_challenge_detail", &resp)
                {
                    return Err(err);
                }
                return Ok(None);
            }
            Err(err) => {
                let retryable_net = matches!(
                    err,
                    CtfError::Network {
                        retryable: true,
                        ..
                    }
                );
                if retryable_net && transport_retries < 1 {
                    transport_retries = transport_retries.saturating_add(1);
                    tokio::time::sleep(exp_backoff_equal_jitter(
                        u32::from(transport_retries),
                        250,
                        2_000,
                    ))
                    .await;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

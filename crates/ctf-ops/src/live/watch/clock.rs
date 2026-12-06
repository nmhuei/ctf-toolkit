use super::{CLOCK_SKEW_WARN_MS, MAX_TRUSTED_SKEW_MS};
use chrono::{DateTime, NaiveDateTime, Utc};
use ctf_core::error::CtfResult;
use ctf_net::client::{CtfHttpClient, RedirectPolicy, SafeRequest};
use http::header::{CACHE_CONTROL, HeaderValue};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSample {
    pub date_header: String,
    pub age_header: Option<String>,
    pub rtt: Duration,
    pub captured_wall_ms: i64,
    pub captured_instant: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockSampleOutcome {
    Applied {
        server_utc_ms: i64,
        offset_ms: i64,
        rtt_ms: u64,
    },
    SkippedCdnCached {
        age_secs: u64,
    },
    RejectedExcessiveSkew {
        skew_ms: i64,
    },
    UnparseableDate,
}

#[derive(Debug, Clone)]
pub struct ServerClock {
    anchor_instant: Instant,
    anchor_utc_ms: i64,
    offset_ms: i64,
    last_rtt_ms: Option<u64>,
    sample_count: u32,
    cdn_age_skipped: u32,
    skew_warned: bool,
}

impl Default for ServerClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerClock {
    pub fn new() -> Self {
        let now_instant = Instant::now();
        let now_utc_ms = system_unix_ms();
        Self {
            anchor_instant: now_instant,
            anchor_utc_ms: now_utc_ms,
            offset_ms: 0,
            last_rtt_ms: None,
            sample_count: 0,
            cdn_age_skipped: 0,
            skew_warned: false,
        }
    }

    pub fn from_anchor(anchor_instant: Instant, anchor_utc_ms: i64) -> Self {
        let local_ms = system_unix_ms();
        Self {
            anchor_instant,
            anchor_utc_ms,
            offset_ms: anchor_utc_ms.saturating_sub(local_ms),
            last_rtt_ms: None,
            sample_count: 0,
            cdn_age_skipped: 0,
            skew_warned: false,
        }
    }

    pub fn now_utc_ms(&self) -> i64 {
        let elapsed_ms = i64::try_from(self.anchor_instant.elapsed().as_millis()).unwrap_or(i64::MAX);
        self.anchor_utc_ms.saturating_add(elapsed_ms)
    }

    pub fn now_utc_secs(&self) -> i64 {
        self.now_utc_ms().div_euclid(1000)
    }

    pub fn now_utc(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.now_utc_ms()).unwrap_or(DateTime::UNIX_EPOCH)
    }

    pub fn offset_ms(&self) -> i64 {
        self.offset_ms
    }

    pub fn last_rtt_ms(&self) -> Option<u64> {
        self.last_rtt_ms
    }

    pub fn sample_count(&self) -> u32 {
        self.sample_count
    }

    pub fn cdn_age_skipped(&self) -> u32 {
        self.cdn_age_skipped
    }

    pub fn skew_warned(&self) -> bool {
        self.skew_warned
    }

    pub fn duration_until_utc_ms(&self, target_utc_ms: i64) -> Duration {
        let diff = target_utc_ms.saturating_sub(self.now_utc_ms());
        if diff <= 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(u64::try_from(diff).unwrap_or(u64::MAX))
        }
    }

    pub fn parse_http_date_ms(header: &str) -> Option<i64> {
        let trimmed = header.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
            return Some(dt.timestamp_millis());
        }
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%a, %d %b %Y %H:%M:%S GMT") {
            return Some(naive.and_utc().timestamp_millis());
        }
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%A, %d-%b-%y %H:%M:%S GMT") {
            return Some(naive.and_utc().timestamp_millis());
        }
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%a %b %e %H:%M:%S %Y") {
            return Some(naive.and_utc().timestamp_millis());
        }
        None
    }

    pub fn parse_age_secs(header: &str) -> Option<u64> {
        header.trim().parse::<u64>().ok()
    }

    pub fn apply_http_date_sample(
        &mut self,
        date_header: &str,
        age_header: Option<&str>,
        rtt: Duration,
    ) -> ClockSampleOutcome {
        self.apply_http_date_sample_at(date_header, age_header, rtt, system_unix_ms(), Instant::now())
    }

    pub fn apply_http_date_sample_at(
        &mut self,
        date_header: &str,
        age_header: Option<&str>,
        rtt: Duration,
        local_wall_ms: i64,
        now_instant: Instant,
    ) -> ClockSampleOutcome {
        self.apply_http_date_sample_with_midpoint_at(
            date_header,
            age_header,
            rtt,
            local_wall_ms,
            now_instant,
            0,
        )
    }

    pub fn apply_http_date_sample_with_midpoint_at(
        &mut self,
        date_header: &str,
        age_header: Option<&str>,
        rtt: Duration,
        local_wall_ms: i64,
        now_instant: Instant,
        midpoint_compensation_ms: i64,
    ) -> ClockSampleOutcome {
        if let Some(raw_age) = age_header
            && let Some(age_secs) = Self::parse_age_secs(raw_age)
            && age_secs > 0
        {
            self.cdn_age_skipped = self.cdn_age_skipped.saturating_add(1);
            return ClockSampleOutcome::SkippedCdnCached { age_secs };
        }

        let Some(date_ms) = Self::parse_http_date_ms(date_header) else {
            return ClockSampleOutcome::UnparseableDate;
        };

        let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        let half_rtt_ms = i64::try_from(rtt_ms / 2).unwrap_or(0);
        let server_utc_ms = date_ms
            .saturating_add(midpoint_compensation_ms.clamp(0, 999))
            .saturating_add(half_rtt_ms);
        let skew_ms = server_utc_ms.saturating_sub(local_wall_ms);

        if skew_ms.unsigned_abs() > u64::try_from(MAX_TRUSTED_SKEW_MS).unwrap_or(u64::MAX) {
            return ClockSampleOutcome::RejectedExcessiveSkew { skew_ms };
        }

        if skew_ms.unsigned_abs() >= u64::try_from(CLOCK_SKEW_WARN_MS).unwrap_or(u64::MAX) {
            self.skew_warned = true;
        }

        self.anchor_instant = now_instant;
        self.anchor_utc_ms = server_utc_ms;
        self.offset_ms = skew_ms;
        self.last_rtt_ms = Some(rtt_ms);
        self.sample_count = self.sample_count.saturating_add(1);

        ClockSampleOutcome::Applied {
            server_utc_ms,
            offset_ms: skew_ms,
            rtt_ms,
        }
    }

    pub fn apply_best_samples(&mut self, samples: &[ClockSample]) -> Option<ClockSampleOutcome> {
        self.apply_best_samples_with_midpoint(samples, 0)
    }

    pub fn apply_best_samples_with_midpoint(
        &mut self,
        samples: &[ClockSample],
        midpoint_compensation_ms: i64,
    ) -> Option<ClockSampleOutcome> {
        let mut best_sample: Option<&ClockSample> = None;
        let mut last_non_applied: Option<ClockSampleOutcome> = None;

        for sample in samples {
            if let Some(raw_age) = sample.age_header.as_deref()
                && let Some(age_secs) = Self::parse_age_secs(raw_age)
                && age_secs > 0
            {
                self.cdn_age_skipped = self.cdn_age_skipped.saturating_add(1);
                last_non_applied = Some(ClockSampleOutcome::SkippedCdnCached { age_secs });
                continue;
            }

            if Self::parse_http_date_ms(&sample.date_header).is_none() {
                last_non_applied = Some(ClockSampleOutcome::UnparseableDate);
                continue;
            }

            match best_sample {
                None => best_sample = Some(sample),
                Some(prev) => {
                    if sample.rtt < prev.rtt {
                        best_sample = Some(sample);
                    }
                }
            }
        }

        if let Some(best) = best_sample {
            Some(self.apply_http_date_sample_with_midpoint_at(
                &best.date_header,
                best.age_header.as_deref(),
                best.rtt,
                best.captured_wall_ms,
                best.captured_instant,
                midpoint_compensation_ms,
            ))
        } else {
            last_non_applied
        }
    }

    pub async fn sample_head_clock(
        client: &CtfHttpClient,
        url: &Url,
        sample_count: usize,
        per_probe_timeout: Duration,
    ) -> Vec<ClockSample> {
        let count = sample_count.clamp(1, 5);
        let probe_timeout = per_probe_timeout.max(Duration::from_millis(100));
        let mut samples = Vec::with_capacity(count);
        let mut use_get_fallback = false;

        for _ in 0..count {
            let started = Instant::now();
            let req = if use_get_fallback {
                SafeRequest::get(url.clone())
            } else {
                SafeRequest::head(url.clone())
            }
            .with_header(CACHE_CONTROL, HeaderValue::from_static("no-cache"))
            .with_redirect_policy(RedirectPolicy::None)
            .with_timeout(probe_timeout)
            .with_max_retries(0);

            let resp = match client.send_safe(req).await {
                Ok(r) if !use_get_fallback && matches!(r.status, 405 | 501) => {
                    use_get_fallback = true;
                    let started_get = Instant::now();
                    let get_req = SafeRequest::get(url.clone())
                        .with_header(CACHE_CONTROL, HeaderValue::from_static("no-cache"))
                        .with_redirect_policy(RedirectPolicy::None)
                        .with_timeout(probe_timeout)
                        .with_max_retries(0);
                    match client.send_safe(get_req).await {
                        Ok(gr) => Some((gr, started_get)),
                        Err(_) => None,
                    }
                }
                Ok(r) => Some((r, started)),
                Err(_) => None,
            };

            if let Some((resp, probe_started)) = resp {
                let captured_instant = Instant::now();
                let captured_wall_ms = system_unix_ms();
                let rtt = captured_instant.saturating_duration_since(probe_started);
                let date_header = resp
                    .headers
                    .get(http::header::DATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let age_header = resp
                    .headers
                    .get(http::header::AGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if let Some(date) = date_header {
                    samples.push(ClockSample {
                        date_header: date,
                        age_header,
                        rtt,
                        captured_wall_ms,
                        captured_instant,
                    });
                }
            }
        }

        samples
    }

    pub async fn calibrate_from_head(
        &mut self,
        client: &CtfHttpClient,
        url: &Url,
        sample_count: usize,
    ) -> CtfResult<Option<ClockSampleOutcome>> {
        self.calibrate_from_head_bounded(client, url, sample_count, Duration::from_secs(5), 0)
            .await
    }

    pub async fn calibrate_from_head_bounded(
        &mut self,
        client: &CtfHttpClient,
        url: &Url,
        sample_count: usize,
        per_probe_timeout: Duration,
        midpoint_compensation_ms: i64,
    ) -> CtfResult<Option<ClockSampleOutcome>> {
        let samples =
            Self::sample_head_clock(client, url, sample_count, per_probe_timeout).await;
        Ok(self.apply_best_samples_with_midpoint(&samples, midpoint_compensation_ms))
    }
}

pub(crate) fn system_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn system_unix_secs() -> i64 {
    system_unix_ms().div_euclid(1000)
}

use crate::util::parse_timestamp_str;
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::EventWindow;
use ctf_net::client::{CtfHttpClient, SafeRequest};
use http::header::{ACCEPT, USER_AGENT};
use http::HeaderValue;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const CTFTIME_API_BASE: &str = "https://ctftime.org/api/v1";
pub const CTFTIME_USER_AGENT: &str = "ctf-toolkit/4.0 (+https://github.com/nmhuei/ctf-toolkit)";
pub const TITLE_SCORE_SCALE: u32 = 10_000;
pub const MIN_TITLE_SCORE: u32 = 6_000;
pub const AMBIGUOUS_TITLE_GAP: u32 = 1_500;
pub const MAX_CANDIDATES: usize = 5;

const STOPWORDS: &[&str] = &[
    "ctf", "quals", "finals", "final", "open", "online", "season", "edition", "ctftime",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct CtftimeMatchKey {
    pub domain_tier: u8,
    pub title_score: u32,
    pub time_proximity: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CtftimeEvent {
    pub id: Option<u64>,
    pub title: String,
    pub url: Option<String>,
    pub website: Option<String>,
    pub live_feed: Option<String>,
    pub ctftime_url: Option<String>,
    pub start: Option<String>,
    pub finish: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtftimeCandidate {
    pub key: CtftimeMatchKey,
    pub event: CtftimeEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtftimeResolution {
    Selected {
        window: EventWindow,
        event: Box<CtftimeEvent>,
        candidates: Vec<CtftimeCandidate>,
    },
    Ambiguous {
        candidates: Vec<CtftimeCandidate>,
    },
    NotFound,
}

fn year_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:19|20)\d{2}\b").ok())
        .as_ref()
}

pub fn normalize_title(title: &str) -> String {
    let lower = title.to_ascii_lowercase();
    let without_year = match year_regex() {
        Some(re) => re.replace_all(&lower, " ").into_owned(),
        None => lower,
    };
    let tokens = without_year
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty() && !STOPWORDS.contains(tok))
        .collect::<Vec<_>>();
    tokens.join(" ")
}

pub fn jaccard_tokens(a: &str, b: &str) -> f64 {
    let ta: HashSet<&str> = a.split_whitespace().collect();
    let tb: HashSet<&str> = b.split_whitespace().collect();
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count();
    let union = ta.union(&tb).count();
    if union == 0 {
        0.0
    } else {
        (inter as f64 / union as f64).clamp(0.0, 1.0)
    }
}

pub fn sequence_ratio(a: &str, b: &str) -> f64 {
    let ac: Vec<char> = a.chars().take(256).collect();
    let bc: Vec<char> = b.chars().take(256).collect();
    let total = ac.len() + bc.len();
    if total == 0 {
        return 0.0;
    }
    if ac == bc {
        return 1.0;
    }
    let mut prev = vec![0usize; bc.len() + 1];
    let mut curr = vec![0usize; bc.len() + 1];
    for &ca in &ac {
        if let Some(slot) = curr.first_mut() {
            *slot = 0;
        }
        for (j, &cb) in bc.iter().enumerate() {
            let best = if ca == cb {
                prev.get(j).copied().unwrap_or(0).saturating_add(1)
            } else {
                let up = prev.get(j + 1).copied().unwrap_or(0);
                let left = curr.get(j).copied().unwrap_or(0);
                up.max(left)
            };
            if let Some(slot) = curr.get_mut(j + 1) {
                *slot = best;
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let lcs = prev.last().copied().unwrap_or(0);
    ((2.0 * lcs as f64) / total as f64).clamp(0.0, 1.0)
}

pub fn title_similarity(a: &str, b: &str) -> f64 {
    let na = normalize_title(a);
    let nb = normalize_title(b);
    if na.is_empty() || nb.is_empty() {
        return 0.0;
    }
    let ratio = sequence_ratio(&na, &nb);
    let jaccard = jaccard_tokens(&na, &nb);
    ratio.max(0.4 * ratio + 0.6 * jaccard).clamp(0.0, 1.0)
}

pub fn extract_normalized_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(host.strip_prefix("www.").unwrap_or(&host).to_owned())
}

pub fn domain_match_tier(hint_url: Option<&str>, event: &CtftimeEvent) -> u8 {
    let Some(hint_host) = hint_url.and_then(extract_normalized_host) else {
        return 0;
    };
    let hint_etld1 = psl::domain_str(&hint_host).map(str::to_ascii_lowercase);
    let mut best_tier = 0u8;

    for raw in [
        event.url.as_deref(),
        event.website.as_deref(),
        event.live_feed.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let Some(ev_host) = extract_normalized_host(raw) else {
            continue;
        };
        if ev_host == hint_host {
            return 3;
        }
        if let (Some(h_dom), Some(e_dom)) = (
            hint_etld1.as_deref(),
            psl::domain_str(&ev_host).map(str::to_ascii_lowercase),
        ) && h_dom == e_dom
        {
            best_tier = best_tier.max(2);
            continue;
        }
        if ev_host.ends_with(&format!(".{hint_host}"))
            || hint_host.ends_with(&format!(".{ev_host}"))
        {
            best_tier = best_tier.max(1);
        }
    }
    best_tier
}

pub fn compute_time_proximity(event: &CtftimeEvent, reference_unix: i64) -> u32 {
    let start = event.start.as_deref().and_then(parse_timestamp_str);
    let end = event.finish.as_deref().and_then(parse_timestamp_str);
    let delta: u64 = match (start, end) {
        (Some(s), Some(e)) => {
            if reference_unix >= s && reference_unix <= e {
                0
            } else if reference_unix < s {
                s.saturating_sub(reference_unix) as u64
            } else {
                reference_unix.saturating_sub(e) as u64
            }
        }
        (Some(s), None) => reference_unix.abs_diff(s),
        (None, Some(e)) => reference_unix.abs_diff(e),
        (None, None) => return 0,
    };
    let clamped = u32::try_from(delta.min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
    u32::MAX.saturating_sub(clamped)
}

pub struct CtftimeResolver;

impl CtftimeResolver {
    pub fn score_event(
        event: &CtftimeEvent,
        title_hint: &str,
        url_hint: Option<&str>,
        reference_unix: i64,
    ) -> CtftimeMatchKey {
        let domain_tier = domain_match_tier(url_hint, event);
        let sim = title_similarity(title_hint, &event.title);
        let scaled = (sim * f64::from(TITLE_SCORE_SCALE)).round();
        let title_score = if !scaled.is_finite() || scaled <= 0.0 {
            0
        } else {
            (scaled as u32).min(TITLE_SCORE_SCALE)
        };
        let time_proximity = compute_time_proximity(event, reference_unix);
        CtftimeMatchKey {
            domain_tier,
            title_score,
            time_proximity,
        }
    }

    pub fn rank_candidates(
        title_hint: &str,
        url_hint: Option<&str>,
        events: &[CtftimeEvent],
        reference_unix: i64,
    ) -> Vec<CtftimeCandidate> {
        let mut matched: Vec<CtftimeCandidate> = events
            .iter()
            .filter_map(|event| {
                let key = Self::score_event(event, title_hint, url_hint, reference_unix);
                if key.domain_tier >= 2 || key.title_score >= MIN_TITLE_SCORE {
                    Some(CtftimeCandidate {
                        key,
                        event: event.clone(),
                    })
                } else {
                    None
                }
            })
            .collect();

        matched.sort_by(|a, b| {
            b.key
                .cmp(&a.key)
                .then_with(|| a.event.title.cmp(&b.event.title))
        });
        matched.truncate(MAX_CANDIDATES);
        matched
    }

    pub fn is_ambiguous(candidates: &[CtftimeCandidate]) -> bool {
        let (Some(first), Some(second)) = (candidates.first(), candidates.get(1)) else {
            return false;
        };
        if first.key.domain_tier > second.key.domain_tier {
            return false;
        }
        first
            .key
            .title_score
            .saturating_sub(second.key.title_score)
            < AMBIGUOUS_TITLE_GAP
    }

    pub fn event_window_from(event: &CtftimeEvent) -> Option<EventWindow> {
        let start_utc = event.start.as_deref().and_then(parse_timestamp_str);
        let end_utc = event.finish.as_deref().and_then(parse_timestamp_str);
        if start_utc.is_none() && end_utc.is_none() {
            return None;
        }
        Some(EventWindow { start_utc, end_utc })
    }

    pub fn resolve_from_events(
        title_hint: &str,
        url_hint: Option<&str>,
        events: &[CtftimeEvent],
        reference_unix: Option<i64>,
    ) -> CtftimeResolution {
        let now = reference_unix.unwrap_or_else(|| Utc::now().timestamp());
        let candidates = Self::rank_candidates(title_hint, url_hint, events, now);
        if candidates.is_empty() {
            return CtftimeResolution::NotFound;
        }
        if Self::is_ambiguous(&candidates) {
            return CtftimeResolution::Ambiguous { candidates };
        }
        if let Some(best) = candidates.first()
            && let Some(window) = Self::event_window_from(&best.event)
        {
            return CtftimeResolution::Selected {
                window,
                event: Box::new(best.event.clone()),
                candidates,
            };
        }
        CtftimeResolution::NotFound
    }

    pub async fn fetch_window(
        client: &CtfHttpClient,
        days_back: i64,
        days_ahead: i64,
    ) -> CtfResult<Vec<CtftimeEvent>> {
        let anon = client.anonymous_client()?;
        let now = Utc::now().timestamp();
        let start = now.saturating_sub(days_back.max(0).saturating_mul(86_400));
        let finish = now.saturating_add(days_ahead.max(0).saturating_mul(86_400));
        let url_str = format!(
            "{CTFTIME_API_BASE}/events/?limit=200&start={start}&finish={finish}"
        );
        let url = Url::parse(&url_str).map_err(CtfError::from)?;
        let req = SafeRequest::get(url)
            .with_header(USER_AGENT, HeaderValue::from_static(CTFTIME_USER_AGENT))
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_timeout(Duration::from_secs(15));
        let resp = anon.send_safe(req).await?;
        if resp.status != 200 {
            return Ok(Vec::new());
        }
        let val: Value = match resp.json() {
            Ok(v) => v,
            Err(_) => return Ok(Vec::new()),
        };
        if let Value::Array(arr) = val {
            let events = arr
                .into_iter()
                .filter_map(|item| serde_json::from_value::<CtftimeEvent>(item).ok())
                .collect();
            return Ok(events);
        }
        if let Some(arr) = val.get("results").and_then(Value::as_array) {
            let events = arr
                .iter()
                .filter_map(|item| serde_json::from_value::<CtftimeEvent>(item.clone()).ok())
                .collect();
            return Ok(events);
        }
        Ok(Vec::new())
    }

    pub async fn get_event(
        client: &CtfHttpClient,
        ctftime_id: u64,
    ) -> CtfResult<Option<CtftimeEvent>> {
        let anon = client.anonymous_client()?;
        let url = Url::parse(&format!("{CTFTIME_API_BASE}/events/{ctftime_id}/"))
            .map_err(CtfError::from)?;
        let req = SafeRequest::get(url)
            .with_header(USER_AGENT, HeaderValue::from_static(CTFTIME_USER_AGENT))
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_timeout(Duration::from_secs(15));
        let resp = anon.send_safe(req).await?;
        if resp.status != 200 {
            return Ok(None);
        }
        Ok(resp.json::<CtftimeEvent>().ok())
    }

    pub async fn resolve_event_times(
        client: &CtfHttpClient,
        title_hint: &str,
        url_hint: Option<&str>,
    ) -> CtfResult<CtftimeResolution> {
        let events = Self::fetch_window(client, 7, 30).await?;
        Ok(Self::resolve_from_events(title_hint, url_hint, &events, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_key_domain_tier_always_beats_perfect_title_no_overflow() {
        let now = 1_777_000_000_i64;
        let domain_event = CtftimeEvent {
            id: Some(1),
            title: String::from("Acme Autumn Edition"),
            url: Some(String::from("https://ctf.acmesec.org")),
            start: Some(String::from("2026-04-20T00:00:00Z")),
            finish: Some(String::from("2026-04-22T00:00:00Z")),
            ..CtftimeEvent::default()
        };
        let title_only_event = CtftimeEvent {
            id: Some(2),
            title: String::from("Super CTF 2026"),
            url: Some(String::from("https://unrelated.example.net")),
            start: Some(String::from("2026-04-20T00:00:00Z")),
            finish: Some(String::from("2026-04-22T00:00:00Z")),
            ..CtftimeEvent::default()
        };

        let k_domain = CtftimeResolver::score_event(
            &domain_event,
            "Super CTF 2026",
            Some("https://ctf.acmesec.org"),
            now,
        );
        let k_title = CtftimeResolver::score_event(
            &title_only_event,
            "Super CTF 2026",
            Some("https://ctf.acmesec.org"),
            now,
        );

        assert_eq!(k_domain.domain_tier, 3);
        assert_eq!(k_title.domain_tier, 0);
        assert!(k_title.title_score <= TITLE_SCORE_SCALE);
        assert!(k_domain > k_title);

        let ranked = CtftimeResolver::rank_candidates(
            "Super CTF 2026",
            Some("https://ctf.acmesec.org"),
            &[title_only_event, domain_event],
            now,
        );
        assert_eq!(ranked.first().and_then(|c| c.event.id), Some(1));
        assert!(!CtftimeResolver::is_ambiguous(&ranked));
    }

    #[test]
    fn etld_plus_one_ranks_below_exact_host_and_above_title_only() {
        let now = 1_777_000_000_i64;
        let exact = CtftimeEvent {
            id: Some(10),
            title: String::from("Foo"),
            url: Some(String::from("https://play.foo.co.uk")),
            ..CtftimeEvent::default()
        };
        let sibling_sub = CtftimeEvent {
            id: Some(11),
            title: String::from("Foo"),
            url: Some(String::from("https://portal.foo.co.uk")),
            ..CtftimeEvent::default()
        };
        let unrelated = CtftimeEvent {
            id: Some(12),
            title: String::from("Foo"),
            url: Some(String::from("https://other.co.uk")),
            ..CtftimeEvent::default()
        };

        let k1 = CtftimeResolver::score_event(&exact, "Foo", Some("https://play.foo.co.uk"), now);
        let k2 =
            CtftimeResolver::score_event(&sibling_sub, "Foo", Some("https://play.foo.co.uk"), now);
        let k3 =
            CtftimeResolver::score_event(&unrelated, "Foo", Some("https://play.foo.co.uk"), now);
        assert_eq!(k1.domain_tier, 3);
        assert_eq!(k2.domain_tier, 2);
        assert_eq!(k3.domain_tier, 0);
        assert!(k1 > k2);
        assert!(k2 > k3);
    }

    #[test]
    fn time_proximity_breaks_ties_favoring_active_or_closer_event() {
        let now = 1_777_636_800_i64;
        let active = CtftimeEvent {
            id: Some(100),
            title: String::from("Alpha CTF"),
            start: Some(String::from("2026-04-30T00:00:00Z")),
            finish: Some(String::from("2026-05-02T00:00:00Z")),
            ..CtftimeEvent::default()
        };
        let far_future = CtftimeEvent {
            id: Some(101),
            title: String::from("Alpha CTF"),
            start: Some(String::from("2026-10-01T00:00:00Z")),
            finish: Some(String::from("2026-10-03T00:00:00Z")),
            ..CtftimeEvent::default()
        };

        let ka = CtftimeResolver::score_event(&active, "Alpha CTF", None, now);
        let kf = CtftimeResolver::score_event(&far_future, "Alpha CTF", None, now);
        assert_eq!(ka.title_score, kf.title_score);
        assert!(ka.time_proximity > kf.time_proximity);
        assert!(ka > kf);
    }
}

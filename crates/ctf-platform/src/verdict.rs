use ctf_core::models::{SubmitResult, Verdict};
use http::HeaderMap;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

#[derive(Debug, Clone, Default)]
pub struct VerdictHint<'a> {
    pub status_expr: Option<&'a str>,
    pub success_expr: Option<&'a str>,
    pub message_expr: Option<&'a str>,
    pub success_http_statuses: &'a [u16],
    pub incorrect_http_statuses: &'a [u16],
}

pub struct VerdictEvaluator;

fn cached_regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn negation_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(?:incorrect|invalid|wrong|unsolved|unsuccessful|failed|bad\s+flag|try\s+again|better\s+luck|not\s+quite|(?:cannot|can['’]?t|could\s+not|couldn['’]?t)\s+be\s+accepted|(?:not|isn['’]?t|is\s+not|wasn['’]?t|was\s+not|aren['’]?t|are\s+not|never)\s+(?:a\s+|the\s+|your\s+)?(?:correct|right|valid|accepted|solved|matching)(?:\s+flag)?)\b",
    )
}

fn affirmation_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?i)\b(correct|accepted|flag\s+accepted)\b")
}

fn already_solved_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(already\s+solved|already\s+submitted|already\s+completed|duplicate\s+submission)\b",
    )
}

fn cheat_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(cheat\s*detected|cheating|stolen\s+flag|flag\s+sharing)\b",
    )
}

fn rate_limit_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)(?:\b(?:rate\s*limit(?:ed)?|too\s+many\s+(?:requests|attempts|submissions)|slow\s+down|cooldown|submit(?:ting)?\s+too\s+fast|too\s+frequent(?:ly)?)\b|提交过于频繁)",
    )
}

fn csrf_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(?:(?:invalid|expired|missing|bad|failed|incorrect|mismatch(?:ed)?|verification\s+failed|check\s+failed|validation\s+failed)\s+(?:csrf|xsrf)(?:\s+(?:token|cookie|nonce))?|(?:csrf|xsrf)(?:\s+(?:token|cookie|nonce))?(?:\s+(?:is|was|has|have|are|been|seems|appears|from\s+(?:the\s+)?[a-z0-9_-]+(?:\s+[a-z0-9_-]+){0,3}|missing\s+or|verification|validation|check)){0,3}\s+(?:invalid|expired|missing|incorrect|mismatch(?:ed)?|failed|error|required|not\s+found|not\s+valid|does\s+not\s+match|did\s+not\s+match|rejected)|nonce\s+(?:(?:is|was|has)\s+)?(?:invalid|expired|mismatch|missing|incorrect)|(?:invalid|expired|missing|incorrect)\s+nonce|token\s+mismatch)\b",
    )
}

fn auth_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(unauthorized|unauthenticated|login\s+required|session\s+expired|not\s+logged\s+in|invalid\s+token)\b",
    )
}

fn event_not_started_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(not\s+started|has\s+not\s+started|event\s+not\s+started|competition\s+not\s+started)\b",
    )
}

fn event_paused_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?i)\b(paused|event\s+paused|ctf\s+is\s+paused)\b")
}

fn event_closed_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(event\s+ended|event\s+closed|competition\s+ended|ctf\s+has\s+ended|contest\s+is\s+over)\b",
    )
}

fn not_found_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(
        &RE,
        r"(?i)\b(challenge\s+not\s+found|no\s+such\s+challenge|unknown\s+challenge)\b",
    )
}

fn truncate_message(raw: &str, max_chars: usize) -> String {
    let cleaned = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for (idx, ch) in cleaned.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn lookup_simple_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Some(value);
    }
    let mut cur = value;
    for part in trimmed.split('.') {
        let seg = part.trim();
        if seg.is_empty() {
            continue;
        }
        match cur {
            Value::Object(map) => {
                cur = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn extract_json_message(value: &Value, custom_expr: Option<&str>) -> Option<String> {
    if let Some(expr) = custom_expr
        && let Some(found) = eval_message_expr(value, expr)
    {
        return Some(found);
    }
    let candidates = [
        "data.message",
        "message",
        "error.message",
        "error",
        "detail",
        "errors.answer.0",
        "errors.submission.0",
        "errors.flag.0",
        "data.status",
        "status",
        "kind",
    ];
    for path in candidates {
        if let Some(v) = lookup_simple_path(value, path)
            && let Some(s) = value_to_nonempty_str(v)
        {
            return Some(s);
        }
    }
    None
}

fn eval_message_expr(value: &Value, expr: &str) -> Option<String> {
    let trimmed = expr.trim();
    if let Some(inner) = trimmed
        .strip_prefix("coalesce(")
        .and_then(|s| s.strip_suffix(')'))
    {
        for part in inner.split(',') {
            if let Some(v) = lookup_simple_path(value, part.trim())
                && let Some(s) = value_to_nonempty_str(v)
            {
                return Some(s);
            }
        }
        return None;
    }
    lookup_simple_path(value, trimmed).and_then(value_to_nonempty_str)
}

fn value_to_nonempty_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_owned())
            }
        }
        Value::Array(arr) => arr.first().and_then(value_to_nonempty_str),
        _ => None,
    }
}

fn is_csrf_text(text: &str) -> bool {
    csrf_regex().is_some_and(|re| re.is_match(text))
}

fn compute_csrf_expired(http_status: u16, verdict: Verdict, body: &str, message: &str) -> bool {
    if http_status == 419 {
        return true;
    }
    let is_non_2xx = !(200..300).contains(&http_status);
    if !is_non_2xx && verdict != Verdict::AuthFailed {
        return false;
    }
    is_csrf_text(message) || is_csrf_text(body)
}

fn refine_status_token_verdict(raw_tok: &str, verdict: Verdict, message: &str) -> Verdict {
    let normalized = raw_tok
        .trim()
        .to_ascii_lowercase()
        .replace(['-', ' '], "_");
    if verdict == Verdict::Incorrect
        && matches!(normalized.as_str(), "failed" | "rejected" | "invalid")
    {
        return refine_negative_verdict(message);
    }
    verdict
}

impl VerdictEvaluator {
    pub fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
        ctf_net::waf::parse_retry_after(headers)
    }

    pub fn classify_status_token(raw: &str) -> Option<Verdict> {
        let normalized = raw
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_");
        match normalized.as_str() {
            "correct" | "accepted" | "goodflag" | "good_flag" | "solved" | "right" => {
                Some(Verdict::Correct)
            }
            "already_solved"
            | "alreadysolved"
            | "badalreadysolvedchallenge"
            | "bad_already_solved_challenge"
            | "duplicate"
            | "already_submitted" => Some(Verdict::AlreadySolved),
            "incorrect" | "wrong" | "wrong_answer" | "wronganswer" | "badflag" | "bad_flag"
            | "invalid" | "rejected" | "failed" => Some(Verdict::Incorrect),
            "ratelimited" | "rate_limited" | "badratelimit" | "bad_rate_limit" | "throttled" => {
                Some(Verdict::RateLimited)
            }
            "not_started"
            | "notstarted"
            | "badstarted"
            | "bad_started"
            | "badnotstarted"
            | "bad_not_started"
            | "event_not_started" => Some(Verdict::EventNotStarted),
            "paused" | "event_paused" | "frozen" => Some(Verdict::EventPaused),
            "ended" | "closed" | "badended" | "bad_ended" | "event_closed" | "event_ended" => {
                Some(Verdict::EventClosed)
            }
            "unauthorized"
            | "unauthenticated"
            | "badtoken"
            | "bad_token"
            | "badtokenverification"
            | "bad_token_verification"
            | "badnotoken"
            | "bad_no_token"
            | "auth_failed" => Some(Verdict::AuthFailed),
            "cheatdetected" | "cheat_detected" | "cheating" => Some(Verdict::CheatDetected),
            "badchallenge"
            | "bad_challenge"
            | "badunknownchallenge"
            | "bad_unknown_challenge"
            | "not_found"
            | "challenge_not_found" => Some(Verdict::ChallengeNotFound),
            _ => None,
        }
    }

    pub fn classify_text(text: &str) -> Verdict {
        if text.trim().is_empty() {
            return Verdict::Unknown;
        }
        if cheat_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::CheatDetected;
        }
        if already_solved_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::AlreadySolved;
        }
        if rate_limit_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::RateLimited;
        }
        if csrf_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::AuthFailed;
        }
        if auth_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::AuthFailed;
        }
        if event_not_started_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::EventNotStarted;
        }
        if event_paused_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::EventPaused;
        }
        if event_closed_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::EventClosed;
        }
        if not_found_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::ChallengeNotFound;
        }
        if negation_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::Incorrect;
        }
        if affirmation_regex().is_some_and(|re| re.is_match(text)) {
            return Verdict::Correct;
        }
        Verdict::Unknown
    }

    pub fn evaluate(http_status: u16, headers: &HeaderMap, body: &str) -> SubmitResult {
        Self::evaluate_with_hint(http_status, headers, body, &VerdictHint::default())
    }

    pub fn evaluate_with_hint(
        http_status: u16,
        headers: &HeaderMap,
        body: &str,
        hint: &VerdictHint<'_>,
    ) -> SubmitResult {
        let retry_after_secs = Self::parse_retry_after(headers);

        if (300..=399).contains(&http_status) {
            let location = headers
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let msg = if location.is_empty() {
                format!("unexpected redirect (HTTP {http_status}); authentication required")
            } else {
                format!("unexpected redirect to {location} (HTTP {http_status}); authentication required")
            };
            return SubmitResult {
                verdict: Verdict::AuthFailed,
                message: truncate_message(&msg, 256),
                retry_after_secs,
                http_status,
                csrf_expired: false,
            };
        }

        if matches!(http_status, 401 | 419) {
            let parsed_msg = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| extract_json_message(&v, hint.message_expr));
            let msg = parsed_msg.unwrap_or_else(|| {
                if http_status == 419 {
                    String::from("CSRF token expired (HTTP 419)")
                } else {
                    format!("authentication or authorization failed (HTTP {http_status})")
                }
            });
            return SubmitResult {
                verdict: Verdict::AuthFailed,
                message: truncate_message(&msg, 256),
                retry_after_secs,
                http_status,
                csrf_expired: compute_csrf_expired(http_status, Verdict::AuthFailed, body, &msg),
            };
        }

        if http_status == 403 {
            let parsed_json = serde_json::from_str::<Value>(body).ok();
            let parsed_msg = parsed_json
                .as_ref()
                .and_then(|v| extract_json_message(v, hint.message_expr));
            let msg_for_classify = parsed_msg.as_deref().unwrap_or(body);

            let mut specific_verdict: Option<Verdict> = None;
            if let Some(json) = parsed_json.as_ref() {
                if let Some(status_expr) = hint.status_expr
                    && let Some(tok) = lookup_simple_path(json, status_expr).and_then(Value::as_str)
                    && let Some(v) = Self::classify_status_token(tok)
                {
                    specific_verdict = Some(refine_status_token_verdict(tok, v, msg_for_classify));
                }
                if specific_verdict.is_none() {
                    for path in ["data.status", "status", "kind", "result", "verdict"] {
                        if let Some(tok) = lookup_simple_path(json, path).and_then(Value::as_str)
                            && let Some(v) = Self::classify_status_token(tok)
                        {
                            specific_verdict =
                                Some(refine_status_token_verdict(tok, v, msg_for_classify));
                            break;
                        }
                    }
                }
            }
            if specific_verdict.is_none() {
                let tv = Self::classify_text(msg_for_classify);
                if tv != Verdict::Unknown {
                    specific_verdict = Some(tv);
                }
            }

            if let Some(v) = specific_verdict
                && matches!(
                    v,
                    Verdict::EventPaused
                        | Verdict::EventNotStarted
                        | Verdict::EventClosed
                        | Verdict::RateLimited
                        | Verdict::AlreadySolved
                        | Verdict::CheatDetected
                )
            {
                let display_msg = parsed_msg.unwrap_or_else(|| truncate_message(body, 256));
                return SubmitResult {
                    verdict: v,
                    message: truncate_message(&display_msg, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: false,
                };
            }

            let msg = parsed_msg.unwrap_or_else(|| {
                format!("authentication or authorization failed (HTTP {http_status})")
            });
            return SubmitResult {
                verdict: Verdict::AuthFailed,
                message: truncate_message(&msg, 256),
                retry_after_secs,
                http_status,
                csrf_expired: compute_csrf_expired(http_status, Verdict::AuthFailed, body, &msg),
            };
        }

        if http_status == 429 {
            let parsed_msg = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| extract_json_message(&v, hint.message_expr));
            let msg = parsed_msg.unwrap_or_else(|| String::from("rate limited (HTTP 429)"));
            return SubmitResult {
                verdict: Verdict::RateLimited,
                message: truncate_message(&msg, 256),
                retry_after_secs,
                http_status,
                csrf_expired: false,
            };
        }

        if http_status >= 500 {
            return SubmitResult {
                verdict: Verdict::Unknown,
                message: format!("server error (HTTP {http_status})"),
                retry_after_secs,
                http_status,
                csrf_expired: false,
            };
        }

        if let Ok(json) = serde_json::from_str::<Value>(body) {
            let message = extract_json_message(&json, hint.message_expr)
                .unwrap_or_else(|| truncate_message(body, 200));

            if let Some(status_expr) = hint.status_expr
                && let Some(val) = lookup_simple_path(&json, status_expr)
                && let Some(tok) = val.as_str()
                && let Some(raw_verdict) = Self::classify_status_token(tok)
            {
                let verdict = refine_status_token_verdict(tok, raw_verdict, &message);
                return SubmitResult {
                    verdict,
                    message: truncate_message(&message, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: compute_csrf_expired(http_status, verdict, body, &message),
                };
            }

            if let Some(success_expr) = hint.success_expr
                && let Some(verdict) = evaluate_success_expr(&json, success_expr, &message, http_status)
            {
                return SubmitResult {
                    verdict,
                    message: truncate_message(&message, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: compute_csrf_expired(http_status, verdict, body, &message),
                };
            }

            for path in ["data.status", "status", "kind", "result", "verdict"] {
                if let Some(val) = lookup_simple_path(&json, path)
                    && let Some(tok) = val.as_str()
                    && let Some(raw_verdict) = Self::classify_status_token(tok)
                {
                    let verdict = refine_status_token_verdict(tok, raw_verdict, &message);
                    return SubmitResult {
                        verdict,
                        message: truncate_message(&message, 256),
                        retry_after_secs,
                        http_status,
                        csrf_expired: compute_csrf_expired(http_status, verdict, body, &message),
                    };
                }
            }

            if hint.incorrect_http_statuses.contains(&http_status) {
                let text_v = Self::classify_text(&message);
                let verdict = match text_v {
                    Verdict::AuthFailed
                    | Verdict::RateLimited
                    | Verdict::CheatDetected
                    | Verdict::AlreadySolved
                    | Verdict::EventClosed
                    | Verdict::EventPaused
                    | Verdict::EventNotStarted => text_v,
                    _ => Verdict::Incorrect,
                };
                return SubmitResult {
                    verdict,
                    message: truncate_message(&message, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: compute_csrf_expired(http_status, verdict, body, &message),
                };
            }

            if let Some(verdict) = classify_json_booleans(&json, &message, http_status) {
                return SubmitResult {
                    verdict,
                    message: truncate_message(&message, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: compute_csrf_expired(http_status, verdict, body, &message),
                };
            }

            let text_verdict = Self::classify_text(&message);
            if text_verdict != Verdict::Unknown {
                return SubmitResult {
                    verdict: text_verdict,
                    message: truncate_message(&message, 256),
                    retry_after_secs,
                    http_status,
                    csrf_expired: compute_csrf_expired(http_status, text_verdict, body, &message),
                };
            }

            if hint.success_http_statuses.contains(&http_status) {
                return SubmitResult {
                    verdict: Verdict::Correct,
                    message: if message.is_empty() {
                        String::from("flag accepted")
                    } else {
                        truncate_message(&message, 256)
                    },
                    retry_after_secs,
                    http_status,
                    csrf_expired: false,
                };
            }

            let fallback = match http_status {
                404 => Verdict::ChallengeNotFound,
                400 | 422
                    if hint.incorrect_http_statuses.contains(&http_status)
                        || negation_regex()
                            .is_some_and(|re| re.is_match(&message) || re.is_match(body)) =>
                {
                    Verdict::Incorrect
                }
                _ => Verdict::Unknown,
            };
            return SubmitResult {
                verdict: fallback,
                message: truncate_message(&message, 256),
                retry_after_secs,
                http_status,
                csrf_expired: compute_csrf_expired(http_status, fallback, body, &message),
            };
        }

        let text_verdict = Self::classify_text(body);
        if text_verdict != Verdict::Unknown {
            return SubmitResult {
                verdict: text_verdict,
                message: truncate_message(body, 256),
                retry_after_secs,
                http_status,
                csrf_expired: compute_csrf_expired(http_status, text_verdict, body, body),
            };
        }

        if hint.incorrect_http_statuses.contains(&http_status) {
            return SubmitResult {
                verdict: Verdict::Incorrect,
                message: truncate_message(body, 256),
                retry_after_secs,
                http_status,
                csrf_expired: compute_csrf_expired(http_status, Verdict::Incorrect, body, body),
            };
        }

        if hint.success_http_statuses.contains(&http_status) {
            return SubmitResult {
                verdict: Verdict::Correct,
                message: if body.trim().is_empty() {
                    String::from("flag accepted")
                } else {
                    truncate_message(body, 256)
                },
                retry_after_secs,
                http_status,
                csrf_expired: false,
            };
        }

        let fallback = match http_status {
            404 => Verdict::ChallengeNotFound,
            _ => Verdict::Unknown,
        };
        SubmitResult {
            verdict: fallback,
            message: if body.trim().is_empty() {
                format!("HTTP {http_status}")
            } else {
                truncate_message(body, 256)
            },
            retry_after_secs,
            http_status,
            csrf_expired: compute_csrf_expired(http_status, fallback, body, body),
        }
    }
}

fn evaluate_success_expr(
    json: &Value,
    expr: &str,
    message: &str,
    http_status: u16,
) -> Option<Verdict> {
    let trimmed = expr.trim();
    if let Some((path, expected)) = trimmed.split_once("!=") {
        let val = lookup_simple_path(json, path)?;
        let matches_expected = value_matches_literal(val, expected.trim());
        return Some(if !matches_expected && (200..300).contains(&http_status) {
            refine_positive_verdict(message)
        } else {
            refine_negative_verdict(message)
        });
    }
    if let Some((path, expected)) = trimmed
        .split_once("==")
        .or_else(|| trimmed.split_once(':'))
        .or_else(|| trimmed.split_once('='))
    {
        let val = lookup_simple_path(json, path)?;
        let matches_expected = value_matches_literal(val, expected.trim());
        return Some(if matches_expected && (200..300).contains(&http_status) {
            refine_positive_verdict(message)
        } else {
            refine_negative_verdict(message)
        });
    }
    let val = lookup_simple_path(json, trimmed)?;
    match val {
        Value::Bool(true) if (200..300).contains(&http_status) => {
            Some(refine_positive_verdict(message))
        }
        Value::Bool(false) => Some(refine_negative_verdict(message)),
        Value::String(s) => VerdictEvaluator::classify_status_token(s),
        _ => None,
    }
}

fn refine_positive_verdict(message: &str) -> Verdict {
    let tv = VerdictEvaluator::classify_text(message);
    if matches!(
        tv,
        Verdict::Incorrect
            | Verdict::AlreadySolved
            | Verdict::RateLimited
            | Verdict::AuthFailed
            | Verdict::CheatDetected
            | Verdict::EventNotStarted
            | Verdict::EventPaused
            | Verdict::EventClosed
    ) {
        tv
    } else {
        Verdict::Correct
    }
}

fn value_matches_literal(val: &Value, expected: &str) -> bool {
    let exp_clean = expected.trim().trim_matches('"').trim_matches('\'');
    match val {
        Value::Bool(b) => {
            (exp_clean.eq_ignore_ascii_case("true") && *b)
                || (exp_clean.eq_ignore_ascii_case("false") && !*b)
        }
        Value::String(s) => s.trim().eq_ignore_ascii_case(exp_clean),
        Value::Number(n) => {
            if let Ok(exp_i) = exp_clean.parse::<i64>()
                && let Some(actual_i) = n.as_i64()
            {
                return actual_i == exp_i;
            }
            if let Ok(exp_f) = exp_clean.parse::<f64>()
                && let Some(actual_f) = n.as_f64()
            {
                return (actual_f - exp_f).abs() < f64::EPSILON;
            }
            false
        }
        _ => false,
    }
}

fn classify_json_booleans(json: &Value, message: &str, http_status: u16) -> Option<Verdict> {
    for path in ["data.correct", "correct", "ok", "solved", "success"] {
        if let Some(Value::Bool(flag)) = lookup_simple_path(json, path) {
            if *flag {
                if !(200..300).contains(&http_status) {
                    return None;
                }
                let tv = VerdictEvaluator::classify_text(message);
                if matches!(
                    tv,
                    Verdict::Incorrect
                        | Verdict::AlreadySolved
                        | Verdict::RateLimited
                        | Verdict::AuthFailed
                        | Verdict::CheatDetected
                        | Verdict::EventNotStarted
                        | Verdict::EventPaused
                        | Verdict::EventClosed
                ) {
                    return Some(tv);
                }
                if path == "success" {
                    if tv != Verdict::Unknown {
                        return Some(tv);
                    }
                    return None;
                }
                return Some(Verdict::Correct);
            } else {
                return Some(refine_negative_verdict(message));
            }
        }
    }
    None
}

fn refine_negative_verdict(message: &str) -> Verdict {
    let tv = VerdictEvaluator::classify_text(message);
    match tv {
        Verdict::AlreadySolved
        | Verdict::RateLimited
        | Verdict::AuthFailed
        | Verdict::CheatDetected
        | Verdict::EventNotStarted
        | Verdict::EventPaused
        | Verdict::EventClosed
        | Verdict::ChallengeNotFound => tv,
        _ => Verdict::Incorrect,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{LOCATION, RETRY_AFTER};
    use http::HeaderValue;

    #[test]
    fn negation_beats_affirmation_without_substring_bugs() {
        assert_eq!(
            VerdictEvaluator::classify_text("Your flag is incorrect"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Invalid flag provided"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Flag not accepted"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Submission unsuccessful, challenge remains unsolved"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Bad flag!"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Flag accepted!"),
            Verdict::Correct
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Correct flag!"),
            Verdict::Correct
        );
    }

    #[test]
    fn status_first_handles_redirects_auth_ratelimit_and_5xx() -> Result<(), Box<dyn std::error::Error>> {
        let mut redir_headers = HeaderMap::new();
        redir_headers.insert(LOCATION, HeaderValue::from_static("/login"));
        let res302 = VerdictEvaluator::evaluate(302, &redir_headers, "Correct");
        assert_eq!(res302.verdict, Verdict::AuthFailed);
        assert_eq!(res302.http_status, 302);

        let res401 = VerdictEvaluator::evaluate(401, &HeaderMap::new(), r#"{"message":"Correct"}"#);
        assert_eq!(res401.verdict, Verdict::AuthFailed);

        let res403 = VerdictEvaluator::evaluate(403, &HeaderMap::new(), "CSRF token invalid");
        assert_eq!(res403.verdict, Verdict::AuthFailed);
        assert!(res403.csrf_expired);

        let res419 = VerdictEvaluator::evaluate(419, &HeaderMap::new(), "Page Expired");
        assert_eq!(res419.verdict, Verdict::AuthFailed);
        assert!(res419.csrf_expired);

        let mut rl_headers = HeaderMap::new();
        rl_headers.insert(RETRY_AFTER, HeaderValue::from_static("45"));
        let res429 = VerdictEvaluator::evaluate(429, &rl_headers, "Slow down");
        assert_eq!(res429.verdict, Verdict::RateLimited);
        assert_eq!(res429.retry_after_secs, Some(45));

        let res502 = VerdictEvaluator::evaluate(502, &HeaderMap::new(), "Bad Gateway");
        assert_eq!(res502.verdict, Verdict::Unknown);
        Ok(())
    }

    #[test]
    fn json_ctfd_incorrect_does_not_get_fooled_by_envelope_success_true() {
        let body = r#"{"success":true,"data":{"status":"incorrect","message":"Incorrect"}}"#;
        let res = VerdictEvaluator::evaluate(200, &HeaderMap::new(), body);
        assert_eq!(res.verdict, Verdict::Incorrect);

        let body_ok = r#"{"success":true,"data":{"status":"correct","message":"Correct"}}"#;
        let res_ok = VerdictEvaluator::evaluate(200, &HeaderMap::new(), body_ok);
        assert_eq!(res_ok.verdict, Verdict::Correct);

        let body_dup =
            r#"{"success":true,"data":{"status":"already_solved","message":"You already solved this"}}"#;
        let res_dup = VerdictEvaluator::evaluate(200, &HeaderMap::new(), body_dup);
        assert_eq!(res_dup.verdict, Verdict::AlreadySolved);
    }

    #[test]
    fn json_hint_handles_asis_422_and_tfc_ok() {
        let asis_hint = VerdictHint {
            status_expr: None,
            success_expr: None,
            message_expr: Some("coalesce(errors.answer.0, message)"),
            success_http_statuses: &[200],
            incorrect_http_statuses: &[422],
        };
        let res = VerdictEvaluator::evaluate_with_hint(
            422,
            &HeaderMap::new(),
            r#"{"errors":{"answer":["Wrong answer"]}}"#,
            &asis_hint,
        );
        assert_eq!(res.verdict, Verdict::Incorrect);
        assert_eq!(res.message, "Wrong answer");

        let tfc_hint = VerdictHint {
            status_expr: None,
            success_expr: Some("ok"),
            message_expr: Some("coalesce(error, message)"),
            success_http_statuses: &[],
            incorrect_http_statuses: &[],
        };
        let res_tfc_bad = VerdictEvaluator::evaluate_with_hint(
            200,
            &HeaderMap::new(),
            r#"{"ok":false,"error":"Invalid flag"}"#,
            &tfc_hint,
        );
        assert_eq!(res_tfc_bad.verdict, Verdict::Incorrect);

        let res_tfc_ok = VerdictEvaluator::evaluate_with_hint(
            200,
            &HeaderMap::new(),
            r#"{"ok":true,"message":"Nice!"}"#,
            &tfc_hint,
        );
        assert_eq!(res_tfc_ok.verdict, Verdict::Correct);
    }

    #[test]
    fn negations_csrf_context_403_refinement_and_success_envelope_safety() {
        assert_eq!(
            VerdictEvaluator::classify_text("That is not correct"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Sorry, not the correct flag"),
            Verdict::Incorrect
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Flag isn't accepted"),
            Verdict::Incorrect
        );

        let csrf_chal = VerdictEvaluator::evaluate(
            200,
            &HeaderMap::new(),
            r#"{"success":true,"data":{"status":"correct","message":"Correct! Solved CSRF 101"}}"#,
        );
        assert_eq!(csrf_chal.verdict, Verdict::Correct);
        assert!(!csrf_chal.csrf_expired);

        let paused_403 = VerdictEvaluator::evaluate(
            403,
            &HeaderMap::new(),
            r#"{"message":"CTF is paused"}"#,
        );
        assert_eq!(paused_403.verdict, Verdict::EventPaused);
        assert!(!paused_403.csrf_expired);

        let not_started_403 = VerdictEvaluator::evaluate(
            403,
            &HeaderMap::new(),
            r#"{"message":"Event has not started yet"}"#,
        );
        assert_eq!(not_started_403.verdict, Verdict::EventNotStarted);

        let ended_403 = VerdictEvaluator::evaluate(
            403,
            &HeaderMap::new(),
            r#"{"message":"Competition ended"}"#,
        );
        assert_eq!(ended_403.verdict, Verdict::EventClosed);

        let dup_403 = VerdictEvaluator::evaluate(
            403,
            &HeaderMap::new(),
            r#"{"message":"Already solved"}"#,
        );
        assert_eq!(dup_403.verdict, Verdict::AlreadySolved);

        let rl_403 = VerdictEvaluator::evaluate(
            403,
            &HeaderMap::new(),
            r#"{"message":"Too many submissions, slow down"}"#,
        );
        assert_eq!(rl_403.verdict, Verdict::RateLimited);

        let failed_dup = VerdictEvaluator::evaluate(
            200,
            &HeaderMap::new(),
            r#"{"status":"failed","message":"You already solved this challenge"}"#,
        );
        assert_eq!(failed_dup.verdict, Verdict::AlreadySolved);

        let try_again = VerdictEvaluator::evaluate(
            200,
            &HeaderMap::new(),
            r#"{"success":true,"message":"Try again!"}"#,
        );
        assert_eq!(try_again.verdict, Verdict::Incorrect);

        let opaque_success = VerdictEvaluator::evaluate(
            200,
            &HeaderMap::new(),
            r#"{"success":true,"message":"Hmm..."}"#,
        );
        assert_eq!(opaque_success.verdict, Verdict::Unknown);

        let hint = VerdictHint {
            status_expr: None,
            success_expr: Some("ok"),
            message_expr: Some("message"),
            success_http_statuses: &[],
            incorrect_http_statuses: &[],
        };
        let hint_wins = VerdictEvaluator::evaluate_with_hint(
            200,
            &HeaderMap::new(),
            r#"{"ok":false,"status":"solved","message":"Wrong flag"}"#,
            &hint,
        );
        assert_eq!(hint_wins.verdict, Verdict::Incorrect);
    }

    #[test]
    fn broadened_csrf_rate_limit_safe_400_and_success_expr_overrides() {
        for phrase in [
            "The CSRF token is invalid",
            "CSRF token has expired",
            "CSRF token from the session is incorrect",
            "CSRF token from the form incorrect",
        ] {
            let res = VerdictEvaluator::evaluate(
                403,
                &HeaderMap::new(),
                &format!(r#"{{"message":"{phrase}"}}"#),
            );
            assert_eq!(res.verdict, Verdict::AuthFailed);
            assert!(res.csrf_expired);
        }

        assert_eq!(
            VerdictEvaluator::classify_text("You submit too fast, wait a moment"),
            Verdict::RateLimited
        );
        assert_eq!(
            VerdictEvaluator::classify_text("Submissions are too frequent"),
            Verdict::RateLimited
        );
        assert_eq!(
            VerdictEvaluator::classify_text("您的提交过于频繁，请稍后再试"),
            Verdict::RateLimited
        );

        let unknown_400 = VerdictEvaluator::evaluate(
            400,
            &HeaderMap::new(),
            r#"{"error":"Missing required field foo"}"#,
        );
        assert_eq!(unknown_400.verdict, Verdict::Unknown);

        let unknown_422 = VerdictEvaluator::evaluate(
            422,
            &HeaderMap::new(),
            r#"{"detail":"schema validation error"}"#,
        );
        assert_eq!(unknown_422.verdict, Verdict::Unknown);

        let wrong_400 = VerdictEvaluator::evaluate(
            400,
            &HeaderMap::new(),
            r#"{"message":"That flag is wrong"}"#,
        );
        assert_eq!(wrong_400.verdict, Verdict::Incorrect);

        let eq_hint = VerdictHint {
            status_expr: None,
            success_expr: Some("code == 0"),
            message_expr: Some("message"),
            success_http_statuses: &[],
            incorrect_http_statuses: &[],
        };
        let eq_dup = VerdictEvaluator::evaluate_with_hint(
            200,
            &HeaderMap::new(),
            r#"{"code":0,"message":"You already solved this challenge"}"#,
            &eq_hint,
        );
        assert_eq!(eq_dup.verdict, Verdict::AlreadySolved);

        let neq_hint = VerdictHint {
            status_expr: None,
            success_expr: Some("error != true"),
            message_expr: Some("message"),
            success_http_statuses: &[],
            incorrect_http_statuses: &[],
        };
        let neq_wrong = VerdictEvaluator::evaluate_with_hint(
            200,
            &HeaderMap::new(),
            r#"{"error":false,"message":"Incorrect flag"}"#,
            &neq_hint,
        );
        assert_eq!(neq_wrong.verdict, Verdict::Incorrect);
    }
}

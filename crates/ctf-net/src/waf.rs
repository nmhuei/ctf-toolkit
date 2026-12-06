use std::fmt;

use chrono::{DateTime, NaiveDateTime, Utc};
use http::HeaderMap;
use serde::{Deserialize, Serialize};

const MAX_BODY_INSPECT_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WafVendor {
    Cloudflare,
    AwsWaf,
    Akamai,
    DdosGuard,
    Imperva,
    Generic,
}

impl WafVendor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::AwsWaf => "AWS WAF",
            Self::Akamai => "Akamai",
            Self::DdosGuard => "DDoS-Guard",
            Self::Imperva => "Imperva",
            Self::Generic => "WAF",
        }
    }
}

impl fmt::Display for WafVendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WafVerdict {
    None,
    PassiveEdge {
        vendor: WafVendor,
    },
    RateLimited {
        vendor: WafVendor,
        retry_after_secs: Option<u64>,
    },
    BotOrWafBlock {
        vendor: WafVendor,
        status: u16,
    },
    InteractiveChallenge {
        vendor: WafVendor,
        status: u16,
    },
    HardBlock {
        vendor: WafVendor,
        status: u16,
        code: Option<String>,
    },
}

impl WafVerdict {
    pub const fn is_blocking(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. }
                | Self::BotOrWafBlock { .. }
                | Self::InteractiveChallenge { .. }
                | Self::HardBlock { .. }
        )
    }

    pub const fn is_challenge(&self) -> bool {
        matches!(self, Self::InteractiveChallenge { .. })
    }

    pub const fn vendor(&self) -> Option<WafVendor> {
        match self {
            Self::None => None,
            Self::PassiveEdge { vendor }
            | Self::RateLimited { vendor, .. }
            | Self::BotOrWafBlock { vendor, .. }
            | Self::InteractiveChallenge { vendor, .. }
            | Self::HardBlock { vendor, .. } => Some(*vendor),
        }
    }
}

fn parse_http_date_unix(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return Some(dt.timestamp());
    }
    for fmt in ["%A, %d-%b-%y %H:%M:%S GMT", "%a %b %e %H:%M:%S %Y"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(naive.and_utc().timestamp());
        }
    }
    None
}

pub fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(http::header::RETRY_AFTER)?.to_str().ok()?;
    let now_unix = headers
        .get(http::header::DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date_unix)
        .unwrap_or_else(|| Utc::now().timestamp());
    parse_retry_after_value(raw, now_unix)
}

pub fn parse_retry_after_value(raw: &str, now_unix: i64) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }

    if let Ok(float_secs) = trimmed.parse::<f64>() {
        if !float_secs.is_finite() {
            return None;
        }
        if float_secs <= 0.0 {
            return Some(0);
        }
        let ceiled = float_secs.ceil();
        if ceiled >= u64::MAX as f64 {
            return Some(u64::MAX);
        }
        return Some(ceiled as u64);
    }

    if let Some(target_unix) = parse_http_date_unix(trimmed) {
        let delta = target_unix.saturating_sub(now_unix);
        return Some(delta.max(0) as u64);
    }

    None
}

fn header_values_lower(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .collect()
}

fn has_header(headers: &HeaderMap, name: &str) -> bool {
    headers.contains_key(name)
}

fn detect_vendor_from_headers(headers: &HeaderMap) -> Option<WafVendor> {
    let servers = header_values_lower(headers, "server");
    let set_cookies = header_values_lower(headers, "set-cookie");

    if has_header(headers, "x-amzn-waf-action")
        || header_values_lower(headers, "x-amzn-errortype")
            .iter()
            .any(|v| v.contains("waf"))
    {
        return Some(WafVendor::AwsWaf);
    }

    if has_header(headers, "cf-ray")
        || has_header(headers, "cf-mitigated")
        || has_header(headers, "cf-chl-bypass")
        || servers.iter().any(|s| s.contains("cloudflare"))
    {
        return Some(WafVendor::Cloudflare);
    }

    if has_header(headers, "x-akamai-transformed")
        || has_header(headers, "akamai-grn")
        || has_header(headers, "x-akamai-request-id")
        || servers
            .iter()
            .any(|s| s.contains("akamaighost") || s.contains("akamai"))
    {
        return Some(WafVendor::Akamai);
    }

    if servers.iter().any(|s| s.contains("ddos-guard"))
        || set_cookies
            .iter()
            .any(|c| c.contains("__ddg1") || c.contains("__ddg2") || c.contains("__ddgid"))
    {
        return Some(WafVendor::DdosGuard);
    }

    if has_header(headers, "x-iinfo")
        || header_values_lower(headers, "x-cdn")
            .iter()
            .any(|v| v.contains("imperva") || v.contains("incapsula"))
        || set_cookies
            .iter()
            .any(|c| c.contains("incap_ses_") || c.contains("visid_incap_"))
    {
        return Some(WafVendor::Imperva);
    }

    None
}

fn is_json_response(headers: &HeaderMap, trimmed_body: &str) -> bool {
    let content_types = header_values_lower(headers, "content-type");
    if content_types
        .iter()
        .any(|ct| ct.contains("application/json") || ct.contains("+json"))
    {
        return true;
    }

    let is_html = content_types
        .iter()
        .any(|ct| ct.contains("text/html") || ct.contains("application/xhtml"));
    if !is_html && (trimmed_body.starts_with('{') || trimmed_body.starts_with('[')) {
        return true;
    }

    false
}

fn is_html_response(headers: &HeaderMap, trimmed_body: &str) -> bool {
    let content_types = header_values_lower(headers, "content-type");
    if content_types
        .iter()
        .any(|ct| ct.contains("text/html") || ct.contains("application/xhtml"))
    {
        return true;
    }
    trimmed_body.starts_with('<')
}

fn detect_cloudflare_error_code(lower_body: &str) -> Option<String> {
    for code in ["1020", "1015", "1012", "1010", "1009", "1008", "1007", "1006"] {
        let marker_a = format!("error {code}");
        let marker_b = format!("error code {code}");
        let marker_c = format!("cf-error-code\">{code}<");
        if lower_body.contains(&marker_a)
            || lower_body.contains(&marker_b)
            || lower_body.contains(&marker_c)
        {
            return Some(code.to_string());
        }
    }
    None
}

pub fn classify_waf(status: u16, headers: &HeaderMap, body_prefix: &str) -> WafVerdict {
    let vendor_hint = detect_vendor_from_headers(headers);

    for action in header_values_lower(headers, "x-amzn-waf-action") {
        if action == "challenge" || action == "captcha" {
            return WafVerdict::InteractiveChallenge {
                vendor: WafVendor::AwsWaf,
                status,
            };
        }
        if action == "block" {
            return WafVerdict::HardBlock {
                vendor: WafVendor::AwsWaf,
                status,
                code: Some("aws-waf-block".to_string()),
            };
        }
    }

    if header_values_lower(headers, "cf-mitigated")
        .iter()
        .any(|v| v.contains("challenge"))
    {
        return WafVerdict::InteractiveChallenge {
            vendor: WafVendor::Cloudflare,
            status,
        };
    }

    let inspect_end = body_prefix.floor_char_boundary(MAX_BODY_INSPECT_BYTES);
    let bounded = body_prefix.get(..inspect_end).unwrap_or(body_prefix);
    let trimmed = bounded.trim_start();

    if (200..400).contains(&status) {
        if status == 200
            && !is_json_response(headers, trimmed)
            && is_html_response(headers, trimmed)
        {
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("_incapsula_resource") {
                return WafVerdict::InteractiveChallenge {
                    vendor: WafVendor::Imperva,
                    status,
                };
            }
        }
        return match vendor_hint {
            Some(vendor) => WafVerdict::PassiveEdge { vendor },
            None => WafVerdict::None,
        };
    }

    if status != 429 && is_json_response(headers, trimmed) {
        return match vendor_hint {
            Some(vendor) => WafVerdict::PassiveEdge { vendor },
            None => WafVerdict::None,
        };
    }

    let lower = trimmed.to_ascii_lowercase();

    if status == 429 {
        let retry_after_secs = parse_retry_after(headers);
        let vendor = vendor_hint.unwrap_or_else(|| {
            if lower.contains("cloudflare") || lower.contains("error 1015") {
                WafVendor::Cloudflare
            } else {
                WafVendor::Generic
            }
        });
        return WafVerdict::RateLimited {
            vendor,
            retry_after_secs,
        };
    }

    let cf_challenge_marker = lower.contains("challenges.cloudflare.com/turnstile")
        || lower.contains("cf-turnstile")
        || lower.contains("_cf_chl_opt")
        || lower.contains("cf-chl-")
        || lower.contains("/cdn-cgi/challenge-platform/")
        || lower.contains("just a moment...")
        || lower.contains("enable javascript and cookies to continue")
        || lower.contains("checking your browser before accessing");

    if cf_challenge_marker {
        return WafVerdict::InteractiveChallenge {
            vendor: WafVendor::Cloudflare,
            status,
        };
    }

    let is_cf_context = vendor_hint == Some(WafVendor::Cloudflare)
        || lower.contains("cloudflare ray id")
        || lower.contains("attention required! | cloudflare")
        || lower.contains("performance & security by cloudflare");

    if is_cf_context {
        if let Some(code) = detect_cloudflare_error_code(&lower) {
            if code == "1015" {
                return WafVerdict::RateLimited {
                    vendor: WafVendor::Cloudflare,
                    retry_after_secs: parse_retry_after(headers),
                };
            }
            return WafVerdict::HardBlock {
                vendor: WafVendor::Cloudflare,
                status,
                code: Some(code),
            };
        }
        if lower.contains("sorry, you have been blocked")
            || (lower.contains("attention required! | cloudflare")
                && lower.contains("you have been blocked"))
        {
            return WafVerdict::HardBlock {
                vendor: WafVendor::Cloudflare,
                status,
                code: None,
            };
        }
        if lower.contains("attention required! | cloudflare")
            || lower.contains("please complete the security check")
        {
            return WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Cloudflare,
                status,
            };
        }
    }

    if lower.contains("captcha.awswaf.com")
        || lower.contains("challenge.awswaf.com")
        || lower.contains("awswafintegration")
        || lower.contains("gokuprops")
        || lower.contains("aws-waf-captcha")
    {
        return WafVerdict::InteractiveChallenge {
            vendor: WafVendor::AwsWaf,
            status,
        };
    }

    if lower.contains("reference #18.")
        || lower.contains("reference&#32;#18.")
        || (lower.contains("access denied") && lower.contains("errors.edgesuite.net"))
    {
        return WafVerdict::BotOrWafBlock {
            vendor: WafVendor::Akamai,
            status,
        };
    }

    if vendor_hint == Some(WafVendor::Akamai)
        && (lower.contains("bm-verify") || lower.contains("sec-cpt"))
    {
        return WafVerdict::InteractiveChallenge {
            vendor: WafVendor::Akamai,
            status,
        };
    }

    let has_ddg_body = lower.contains("check.ddos-guard.net")
        || lower.contains("ddos-guard")
        || lower.contains("ddos protection by")
        || lower.contains("ddg_l10n")
        || lower.contains("__ddg");
    if vendor_hint == Some(WafVendor::DdosGuard) || has_ddg_body {
        if lower.contains("checking your browser") || lower.contains("check.ddos-guard.net") {
            return WafVerdict::InteractiveChallenge {
                vendor: WafVendor::DdosGuard,
                status,
            };
        }
        if matches!(status, 403 | 503) && has_ddg_body {
            return WafVerdict::BotOrWafBlock {
                vendor: WafVendor::DdosGuard,
                status,
            };
        }
    }

    if vendor_hint == Some(WafVendor::Imperva)
        || lower.contains("incapsula incident id")
        || lower.contains("_incapsula_resource")
        || lower.contains("request unsuccessful. incapsula")
    {
        if lower.contains("_incapsula_resource") || lower.contains("captcha") {
            return WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Imperva,
                status,
            };
        }
        if lower.contains("incapsula") || lower.contains("imperva") {
            return WafVerdict::BotOrWafBlock {
                vendor: WafVendor::Imperva,
                status,
            };
        }
    }

    if matches!(status, 403 | 405 | 503)
        && (lower.contains("hcaptcha.com/1/api.js")
            || lower.contains("verify you are human")
            || lower.contains("please verify you are a human"))
    {
        return WafVerdict::InteractiveChallenge {
            vendor: vendor_hint.unwrap_or(WafVendor::Generic),
            status,
        };
    }

    if matches!(status, 403 | 406)
        && (lower.contains("mod_security")
            || lower.contains("modsecurity")
            || lower.contains("blocked by web application firewall"))
    {
        return WafVerdict::BotOrWafBlock {
            vendor: vendor_hint.unwrap_or(WafVendor::Generic),
            status,
        };
    }

    match vendor_hint {
        Some(vendor) => WafVerdict::PassiveEdge { vendor },
        None => WafVerdict::None,
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn passive_edge_on_200_with_cf_ray_never_blocks() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert("cf-ray", HeaderValue::from_static("8abc1234-SJC"));
        headers.insert("server", HeaderValue::from_static("cloudflare"));

        let verdict = classify_waf(200, &headers, "<html><body>Challenges</body></html>");
        assert_eq!(
            verdict,
            WafVerdict::PassiveEdge {
                vendor: WafVendor::Cloudflare
            }
        );
        assert!(!verdict.is_blocking());
        Ok(())
    }

    #[test]
    fn json_403_never_false_triggers_waf() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert("cf-ray", HeaderValue::from_static("8abc1234-SJC"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        let verdict = classify_waf(403, &headers, r#"{"success":false,"error":"forbidden"}"#);
        assert_eq!(
            verdict,
            WafVerdict::PassiveEdge {
                vendor: WafVendor::Cloudflare
            }
        );
        assert!(!verdict.is_blocking());

        let empty_headers = HeaderMap::new();
        assert_eq!(
            classify_waf(403, &empty_headers, r#"{"message":"not authorized"}"#),
            WafVerdict::None
        );
        Ok(())
    }

    #[test]
    fn detects_cloudflare_challenge_turnstile_1020_and_1015() {
        let mut cf_hdr = HeaderMap::new();
        cf_hdr.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        cf_hdr.insert("cf-ray", HeaderValue::from_static("8abc-LAX"));
        assert_eq!(
            classify_waf(403, &cf_hdr, ""),
            WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Cloudflare,
                status: 403
            }
        );

        let mut plain_cf = HeaderMap::new();
        plain_cf.insert("cf-ray", HeaderValue::from_static("8abc-LAX"));
        assert_eq!(
            classify_waf(
                403,
                &plain_cf,
                "<script src=\"https://challenges.cloudflare.com/turnstile/v0/api.js\"></script>"
            ),
            WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Cloudflare,
                status: 403
            }
        );

        assert_eq!(
            classify_waf(
                403,
                &plain_cf,
                "<title>Access denied | Error 1020</title><p>Cloudflare Ray ID: 8abc</p>"
            ),
            WafVerdict::HardBlock {
                vendor: WafVendor::Cloudflare,
                status: 403,
                code: Some("1020".to_string())
            }
        );

        let mut rl_cf = plain_cf.clone();
        rl_cf.insert("retry-after", HeaderValue::from_static("45"));
        assert_eq!(
            classify_waf(
                429,
                &rl_cf,
                "<title>Error 1015 | You are being rate limited</title>"
            ),
            WafVerdict::RateLimited {
                vendor: WafVendor::Cloudflare,
                retry_after_secs: Some(45)
            }
        );
    }

    #[test]
    fn detects_aws_waf_202_405_and_akamai_reference_18() {
        let mut aws_202 = HeaderMap::new();
        aws_202.insert("x-amzn-waf-action", HeaderValue::from_static("challenge"));
        assert_eq!(
            classify_waf(202, &aws_202, ""),
            WafVerdict::InteractiveChallenge {
                vendor: WafVendor::AwsWaf,
                status: 202
            }
        );

        let mut aws_405 = HeaderMap::new();
        aws_405.insert("x-amzn-waf-action", HeaderValue::from_static("captcha"));
        assert_eq!(
            classify_waf(405, &aws_405, ""),
            WafVerdict::InteractiveChallenge {
                vendor: WafVendor::AwsWaf,
                status: 405
            }
        );

        let empty = HeaderMap::new();
        assert_eq!(
            classify_waf(
                403,
                &empty,
                "<h1>Access Denied</h1><p>Reference #18.9f12c817.1700000000.1a2b3c</p>"
            ),
            WafVerdict::BotOrWafBlock {
                vendor: WafVendor::Akamai,
                status: 403
            }
        );
    }

    #[test]
    fn parses_retry_after_numeric_and_http_date() {
        assert_eq!(parse_retry_after_value("120", 1000), Some(120));
        assert_eq!(parse_retry_after_value("1.2", 1000), Some(2));
        assert_eq!(parse_retry_after_value("-5", 1000), Some(0));
        assert_eq!(parse_retry_after_value("NaN", 1000), None);
        assert_eq!(
            parse_retry_after_value("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_420),
            Some(60)
        );

        let mut skewed_headers = HeaderMap::new();
        skewed_headers.insert(
            http::header::DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:27:00 GMT"),
        );
        skewed_headers.insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(parse_retry_after(&skewed_headers), Some(60));
    }

    #[test]
    fn detects_incapsula_200_interstitial_and_requires_ddos_guard_body_markers() {
        let mut html_headers = HeaderMap::new();
        html_headers.insert("content-type", HeaderValue::from_static("text/html"));
        assert_eq!(
            classify_waf(
                200,
                &html_headers,
                "<html><body><iframe src=\"/_Incapsula_Resource?SWUDNSAI=31\"></iframe></body></html>"
            ),
            WafVerdict::InteractiveChallenge {
                vendor: WafVendor::Imperva,
                status: 200
            }
        );

        let mut json_headers = HeaderMap::new();
        json_headers.insert("content-type", HeaderValue::from_static("application/json"));
        assert_eq!(
            classify_waf(
                200,
                &json_headers,
                r#"{"note":"_Incapsula_Resource"}"#
            ),
            WafVerdict::None
        );

        let mut ddg_headers = HeaderMap::new();
        ddg_headers.insert("server", HeaderValue::from_static("ddos-guard"));
        ddg_headers.insert("content-type", HeaderValue::from_static("text/html"));
        let plain_403 = classify_waf(
            403,
            &ddg_headers,
            "<html><body><h1>Forbidden</h1><p>Please sign in</p></body></html>",
        );
        assert_eq!(
            plain_403,
            WafVerdict::PassiveEdge {
                vendor: WafVendor::DdosGuard
            }
        );
        assert!(!plain_403.is_blocking());

        let real_ddg_403 = classify_waf(
            403,
            &ddg_headers,
            "<html><title>DDOS-GUARD</title><body>Access denied by DDoS-Guard</body></html>",
        );
        assert_eq!(
            real_ddg_403,
            WafVerdict::BotOrWafBlock {
                vendor: WafVendor::DdosGuard,
                status: 403
            }
        );
    }
}

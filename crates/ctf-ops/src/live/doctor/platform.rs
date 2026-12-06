use super::{DoctorReport, DoctorService};
use crate::live::watch::{CLOCK_SKEW_WARN_MS, ClockSampleOutcome, ServerClock};
use chrono::{DateTime, Utc};
use ctf_core::config::default_config_dir;
use ctf_core::sanitize::{extract_flag_format, redact_url_credentials, sanitize_terminal_text};
use ctf_core::secret::SecretString;
use ctf_net::client::{CtfHttpClient, RedirectPolicy, SafeRequest};
use ctf_net::waf::WafVerdict;
use ctf_platform::detector::{DetectionOptions, DetectionOutcome, PlatformDetector};
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::WorkspaceDb;
use regex::Regex;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const WEAK_PLATFORMS: [&str; 2] = ["unknown", "generic_html"];

impl DoctorService {
    pub async fn check_platform(
        url: &str,
        client: &CtfHttpClient,
        platform_hint: Option<&str>,
        workspace: Option<&Path>,
    ) -> DoctorReport {
        Self::check_platform_with_token(url, client, platform_hint, None, workspace).await
    }

    pub async fn check_platform_with_token(
        url: &str,
        client: &CtfHttpClient,
        platform_hint: Option<&str>,
        token: Option<SecretString>,
        workspace: Option<&Path>,
    ) -> DoctorReport {
        let mut report = DoctorReport::new(url);

        let parsed_url = match Url::parse(url) {
            Ok(u) => u,
            Err(err) => {
                report.add(
                    "URL alive",
                    false,
                    format!("invalid URL: {err}"),
                    "Pass a valid http:// or https:// CTF platform URL.",
                );
                report.add("Platform detect", false, "skipped - invalid URL", "");
                report.add("Auth valid", false, "skipped - invalid URL", "");
                report.add("Capabilities", false, "skipped - invalid URL", "");
                report.add("Event window", false, "skipped - invalid URL", "");
                report.add("Flag format", false, "skipped - invalid URL", "");
                return report;
            }
        };

        let mut server_clock = ServerClock::new();
        check_url_alive(&mut report, &parsed_url, client, &mut server_clock).await;

        let detected_platform = check_platform_detect(
            &mut report,
            &parsed_url,
            client,
            platform_hint,
            token,
            workspace,
        )
        .await;

        check_auth_valid(&mut report, detected_platform.as_deref()).await;
        check_capabilities(&mut report);
        check_event_window(
            &mut report,
            detected_platform.as_deref(),
            server_clock.now_utc_secs(),
        )
        .await;
        check_flag_format(&mut report, detected_platform.as_deref(), workspace).await;

        report
    }
}

async fn check_url_alive(
    report: &mut DoctorReport,
    url: &Url,
    client: &CtfHttpClient,
    clock: &mut ServerClock,
) {
    let started = Instant::now();
    let req = SafeRequest::get(url.clone())
        .with_redirect_policy(RedirectPolicy::FollowSafe { max_hops: 5 })
        .with_timeout(Duration::from_secs(8))
        .with_max_retries(0);

    match client.send_safe(req).await {
        Ok(resp) => {
            let rtt = started.elapsed();
            let date_hdr = resp
                .headers
                .get(http::header::DATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let age_hdr = resp
                .headers
                .get(http::header::AGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            match &resp.waf {
                WafVerdict::InteractiveChallenge { vendor, status } => {
                    report.waf_blocked = true;
                    report.add(
                        "URL alive",
                        false,
                        format!("HTTP {status} - {vendor} interactive challenge blocking automated client"),
                        "Open the site in browser and import matching cookies + User-Agent, or use the browser bridge.",
                    );
                }
                WafVerdict::BotOrWafBlock { vendor, status } => {
                    report.waf_blocked = true;
                    report.add(
                        "URL alive",
                        false,
                        format!("HTTP {status} - blocked by {vendor}"),
                        "Refresh browser cookies and User-Agent or route through browser bridge.",
                    );
                }
                WafVerdict::HardBlock {
                    vendor,
                    status,
                    code,
                } => {
                    report.waf_blocked = true;
                    let code_str = code.as_deref().unwrap_or("hard-block");
                    report.add(
                        "URL alive",
                        false,
                        format!("HTTP {status} - {vendor} hard block ({code_str})"),
                        "Verify IP/region access and browser session.",
                    );
                }
                WafVerdict::RateLimited {
                    vendor,
                    retry_after_secs,
                } => {
                    let ra = retry_after_secs
                        .map(|s| format!(" (Retry-After={s}s)"))
                        .unwrap_or_default();
                    report.add(
                        "URL alive",
                        false,
                        format!("HTTP {} - rate limited by {vendor}{ra}", resp.status),
                        "Wait for the cooldown window before retrying.",
                    );
                }
                WafVerdict::None | WafVerdict::PassiveEdge { .. } => {
                    let ok = resp.status >= 200 && resp.status < 400;
                    let detail = if ok {
                        format!("HTTP {}", resp.status)
                    } else {
                        format!("HTTP {} (server returned error)", resp.status)
                    };
                    let fix = if ok {
                        ""
                    } else {
                        "Verify URL, credentials, and server availability."
                    };
                    report.add("URL alive", ok, detail, fix);
                }
            }

            if let Some(ref date) = date_hdr {
                match clock.apply_http_date_sample(date, age_hdr.as_deref(), rtt) {
                    ClockSampleOutcome::Applied {
                        offset_ms, rtt_ms, ..
                    } => {
                        let abs_ms = offset_ms.unsigned_abs();
                        let warn_ms = u64::try_from(CLOCK_SKEW_WARN_MS).unwrap_or(120_000);
                        let ok = abs_ms < warn_ms;
                        let detail = format!("offset {offset_ms:+}ms (rtt {rtt_ms}ms)");
                        let fix = if ok {
                            ""
                        } else {
                            "Host clock skew exceeds 2 minutes; synchronize system clock with NTP before running 'ctf watch' or keepalive."
                        };
                        report.add("Server clock skew", ok, detail, fix);
                    }
                    ClockSampleOutcome::SkippedCdnCached { age_secs } => {
                        report.add(
                            "Server clock skew",
                            true,
                            format!("HTTP Date cached by CDN (Age={age_secs}s); live probe deferred"),
                            "",
                        );
                    }
                    ClockSampleOutcome::RejectedExcessiveSkew { skew_ms } => {
                        report.add(
                            "Server clock skew",
                            false,
                            format!("excessive host clock skew ({skew_ms:+}ms)"),
                            "Synchronize host clock with NTP before running 'ctf watch' or keepalive.",
                        );
                    }
                    ClockSampleOutcome::UnparseableDate => {}
                }
            }
        }
        Err(err) => {
            report.add(
                "URL alive",
                false,
                format!("connection failed: {err}"),
                "Check DNS, network connectivity, proxy configuration, and URL scheme.",
            );
        }
    }
}

async fn check_platform_detect(
    report: &mut DoctorReport,
    url: &Url,
    client: &CtfHttpClient,
    platform_hint: Option<&str>,
    token: Option<SecretString>,
    workspace: Option<&Path>,
) -> Option<Arc<dyn CtfPlatform>> {
    let global_specs_dir = default_config_dir().join("platforms");
    let ws_specs_dir = workspace.map(|w| w.join(".ctf").join("platforms"));
    let detector = match PlatformDetector::with_overrides(
        Arc::new(client.clone()),
        Some(&global_specs_dir),
        ws_specs_dir.as_deref(),
    ) {
        Ok(det) => det,
        Err(err) => {
            report.add(
                "Platform detect",
                false,
                format!("detector initialization error: {err}"),
                "Check workspace declarative platform specifications.",
            );
            return None;
        }
    };
    let opts = DetectionOptions {
        force_platform: platform_hint.map(str::to_owned),
        token,
        global_specs_dir: Some(global_specs_dir),
        workspace_specs_dir: ws_specs_dir,
        ..DetectionOptions::default()
    };
    match detector.detect(url.as_str(), &opts).await {
        Ok(DetectionOutcome::Detected {
            platform,
            mut info,
            ..
        }) => {
            info.base_url = redact_url_credentials(&info.base_url);
            info.display_name = sanitize_terminal_text(&info.display_name);
            let weak = WEAK_PLATFORMS.contains(&info.platform_key.as_str());
            let detail = format!(
                "{} ({}, confidence: {:?})",
                info.display_name, info.platform_key, info.confidence
            );
            let fix = if weak {
                "Pass --platform <key> or add a declarative platform TOML spec under .ctf/platforms/."
            } else {
                ""
            };
            report.platform_info = Some(info);
            report.add("Platform detect", !weak, detail, fix);
            Some(platform)
        }
        Ok(DetectionOutcome::Blocked(waf_report)) => {
            report.waf_blocked = true;
            report.add(
                "Platform detect",
                false,
                format!(
                    "blocked by WAF ({:?}, HTTP {})",
                    waf_report.verdict, waf_report.status
                ),
                "Provide fresh browser cookies + User-Agent or enable the browser bridge.",
            );
            None
        }
        Ok(DetectionOutcome::AuthRequiredHint {
            status,
            hinted_platform,
            signals,
            ..
        }) => {
            let detail_hint = hinted_platform
                .or_else(|| signals.first().cloned())
                .unwrap_or_else(|| format!("HTTP {status}"));
            report.add(
                "Platform detect",
                false,
                format!("authentication required before detection: {detail_hint}"),
                "Supply session cookies (-c) or API token (-t) and retry.",
            );
            None
        }
        Ok(DetectionOutcome::Unknown { signals, .. }) => {
            let reason = if signals.is_empty() {
                String::from("no platform fingerprint matched")
            } else {
                signals.join("; ")
            };
            report.add(
                "Platform detect",
                false,
                format!("unable to identify CTF platform: {reason}"),
                "Pass --platform <key> or check that the URL points to the CTF root.",
            );
            None
        }
        Err(err) => {
            report.add(
                "Platform detect",
                false,
                format!("detection error: {err}"),
                "Verify platform URL and network connectivity.",
            );
            None
        }
    }
}

async fn check_auth_valid(report: &mut DoctorReport, platform: Option<&dyn CtfPlatform>) {
    let Some(plat) = platform else {
        report.add(
            "Auth valid",
            false,
            "skipped - platform adapter unavailable",
            "Resolve platform detection or WAF block first.",
        );
        return;
    };

    match plat.authenticate().await {
        Ok(true) => {
            report.add("Auth valid", true, "session authenticated", "");
        }
        Ok(false) => {
            report.add(
                "Auth valid",
                false,
                "authentication failed or session expired",
                "Supply fresh browser cookies (-c) or API token (-t) with 'ctf pull' / 'ctf doctor', or run 'ctf bridge start'.",
            );
        }
        Err(err) => {
            report.add(
                "Auth valid",
                false,
                format!("authentication error: {err}"),
                "Verify cookies, token, and matching User-Agent.",
            );
        }
    }
}

fn check_capabilities(report: &mut DoctorReport) {
    let Some(info) = report.platform_info.as_ref() else {
        report.add(
            "Capabilities",
            false,
            "skipped - platform info unavailable",
            "",
        );
        return;
    };
    let weak = WEAK_PLATFORMS.contains(&info.platform_key.as_str());
    if weak {
        report.add(
            "Capabilities",
            false,
            "capabilities unavailable for unrecognized platform",
            "",
        );
        return;
    }
    let caps = info.capabilities;
    let items = vec![
        (String::from("dynamic_container"), caps.dynamic_container),
        (String::from("scoreboard"), caps.scoreboard),
        (String::from("rules_via_api"), caps.rules_via_api),
        (String::from("notices"), caps.notices),
        (String::from("register"), caps.register),
    ];
    let enabled: Vec<&str> = items
        .iter()
        .filter(|(_, on)| *on)
        .map(|(k, _)| k.as_str())
        .collect();
    let detail = if enabled.is_empty() {
        String::from("basic challenge sync only")
    } else {
        enabled.join(", ")
    };
    report.add_with_capabilities("Capabilities", true, detail, items);
}

async fn check_event_window(
    report: &mut DoctorReport,
    platform: Option<&dyn CtfPlatform>,
    now_unix: i64,
) {
    let Some(plat) = platform else {
        report.add(
            "Event window",
            false,
            "skipped - platform adapter unavailable",
            "",
        );
        return;
    };

    let window = match plat.fetch_event_times().await {
        Ok(Some(w)) => w,
        Ok(None) => {
            report.add(
                "Event window",
                false,
                "platform did not publish event start/end window",
                "'ctf watch' will poll normally; enable watch.practice_mode via 'ctf config set' if needed.",
            );
            return;
        }
        Err(err) => {
            report.add(
                "Event window",
                false,
                format!("failed to fetch event window: {err}"),
                "Check platform connectivity or configure watch.practice_mode via 'ctf config set'.",
            );
            return;
        }
    };

    if window.start_utc.is_none() && window.end_utc.is_none() {
        report.add(
            "Event window",
            false,
            "event window returned empty start and end timestamps",
            "",
        );
        return;
    }

    if let (Some(start), Some(end)) = (window.start_utc, window.end_utc)
        && start > end {
            report.add(
                "Event window",
                false,
                format!(
                    "invalid event window: start {} > end {}",
                    fmt_unix_utc(Some(start)),
                    fmt_unix_utc(Some(end))
                ),
                "",
            );
            return;
        }

    let now = if now_unix > 0 {
        now_unix
    } else {
        Utc::now().timestamp()
    };
    let (status_label, ended) = match (window.start_utc, window.end_utc) {
        (Some(start), _) if now < start => {
            let rem = start.saturating_sub(now);
            let h = rem / 3600;
            let m = (rem % 3600) / 60;
            let s = rem % 60;
            (format!("NOT STARTED (T-{h}h{m:02}m{s:02}s)"), false)
        }
        (_, Some(end)) if now > end => (String::from("ENDED"), true),
        _ => (String::from("LIVE"), false),
    };

    report.event_window = Some(window);
    let detail = format!(
        "start {} - end {} -> {status_label}",
        fmt_unix_utc(window.start_utc),
        fmt_unix_utc(window.end_utc)
    );
    let fix = if ended {
        "Event has ended; verify URL points to an active competition."
    } else {
        ""
    };
    report.add("Event window", !ended, detail, fix);
}

pub(super) async fn check_flag_format(
    report: &mut DoctorReport,
    platform: Option<&dyn CtfPlatform>,
    workspace: Option<&Path>,
) {
    let Some(plat) = platform else {
        report.add(
            "Flag format",
            false,
            "skipped - platform adapter unavailable",
            "",
        );
        return;
    };

    let rules = plat.fetch_rules().await.ok().flatten();
    let from_rules = rules
        .as_deref()
        .and_then(extract_flag_format)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && Regex::new(s).is_ok());

    if let Some(fmt) = from_rules {
        report.flag_format = Some(fmt.clone());
        report.add("Flag format", true, format!("detected from rules: {fmt}"), "");
        return;
    }

    let local_fmt = workspace
        .map(|ws| ws.join(".ctf").join("workspace.db"))
        .filter(|db_path| db_path.is_file())
        .and_then(|db_path| WorkspaceDb::open_read_only(&db_path).ok())
        .and_then(|db| db.get_meta("flag_format").ok().flatten())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && Regex::new(s).is_ok());

    if let Some(fmt) = local_fmt {
        report.flag_format = Some(fmt.clone());
        report.add(
            "Flag format",
            true,
            format!("using validated workspace baseline: {fmt}"),
            "",
        );
    } else if rules.is_some() {
        report.add(
            "Flag format",
            false,
            "rules retrieved but no flag format pattern was inferred",
            "Set explicitly via --flag-format '^FLAG\\{.+\\}$'.",
        );
    } else {
        report.add(
            "Flag format",
            false,
            "unable to fetch rules or infer flag format",
            "Set explicitly via --flag-format '^FLAG\\{.+\\}$'.",
        );
    }
}

fn fmt_unix_utc(ts: Option<i64>) -> String {
    match ts.and_then(|s| DateTime::from_timestamp(s, 0)) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M UTC").to_string(),
        None => String::from("?"),
    }
}

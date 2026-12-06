use crate::traits::{BoxFuture, CtfPlatform};
use crate::util::{
    canonical_category, extract_connection_info_from_text, extract_filename_from_url,
    extract_html_title, has_downloadable_extension, resolve_platform_url,
};
use ctf_core::error::CtfResult;
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, Confidence, FlagState, PlatformCapabilities,
    PlatformInfo, SolveState, SubmitResult, Verdict,
};
use ctf_net::client::{CtfHttpClient, SafeRequest};
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;
use url::Url;

fn points_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(\d{1,5})\s*(?:pts|points|pt)\b").ok())
        .as_ref()
}

pub fn scrape_challenges_from_html(html: &str, base_url: &Url) -> Vec<Challenge> {
    let doc = Html::parse_document(html);
    let primary_selectors = [
        ".challenge-card",
        ".chall-card",
        ".challenge_item",
        ".card-challenge",
        "[data-challenge-id]",
        ".challenge",
    ];
    let fallback_selectors = ["article.card", "section.card", "div.card"];

    let mut nodes: Vec<ElementRef<'_>> = Vec::new();
    for sel_str in primary_selectors {
        if let Ok(sel) = Selector::parse(sel_str) {
            let found: Vec<ElementRef<'_>> = doc.select(&sel).collect();
            if !found.is_empty() {
                nodes = found;
                break;
            }
        }
    }
    if nodes.is_empty() {
        for sel_str in fallback_selectors {
            if let Ok(sel) = Selector::parse(sel_str) {
                let found: Vec<ElementRef<'_>> = doc.select(&sel).collect();
                if !found.is_empty() {
                    nodes = found;
                    break;
                }
            }
        }
    }

    let heading_sel = Selector::parse("h1, h2, h3, h4, h5, .title, .challenge-title, strong, a").ok();
    let cat_sel = Selector::parse(".category, .badge, .tag, .type").ok();
    let desc_sel = Selector::parse(".description, .desc, .content, .card-body, p").ok();
    let link_sel = Selector::parse("a[href]").ok();

    let mut challenges = Vec::new();
    for (idx, elem) in nodes.into_iter().enumerate() {
        let name = heading_sel
            .as_ref()
            .and_then(|s| elem.select(s).next())
            .map(|e| {
                e.text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Challenge_{}", idx + 1));

        let category = cat_sel
            .as_ref()
            .and_then(|s| elem.select(s).next())
            .map(|e| e.text().collect::<String>().trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("General"));

        let description = desc_sel
            .as_ref()
            .and_then(|s| elem.select(s).next())
            .map(|e| {
                e.text()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                elem.text()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            });

        let full_text = elem.text().collect::<String>();
        let points = points_regex()
            .and_then(|re| re.captures(&full_text))
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0);

        let mut files = Vec::new();
        let mut seen = HashSet::new();
        if let Some(sel) = &link_sel {
            for anchor in elem.select(sel) {
                let Some(href) = anchor.attr("href").map(str::trim) else {
                    continue;
                };
                if href.is_empty()
                    || href.starts_with('#')
                    || href.starts_with("javascript:")
                {
                    continue;
                }
                let low = href.to_ascii_lowercase();
                if !(anchor.attr("download").is_some() || has_downloadable_extension(&low)) {
                    continue;
                }
                if let Ok(resolved) = resolve_platform_url(base_url, href) {
                    let r_str = resolved.to_string();
                    if seen.insert(r_str.clone()) {
                        let fname = extract_filename_from_url(&r_str);
                        files.push(AttachmentRef {
                            name: fname,
                            url: r_str,
                            size_bytes: None,
                        });
                    }
                }
            }
        }

        let id = elem
            .attr("data-challenge-id")
            .or_else(|| elem.attr("id"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ChallengeId::from)
            .unwrap_or_else(|| ChallengeId::from((idx + 1) as u64));

        let connection_info = extract_connection_info_from_text(&description);

        challenges.push(Challenge {
            id,
            name,
            category: category.clone(),
            canonical_category: canonical_category(&category),
            points,
            solves_count: None,
            description,
            connection_info,
            author: None,
            tags: Vec::new(),
            hints: Vec::new(),
            files,
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::None,
            container: None,
            local_dir: None,
            raw_json: None,
        });
    }

    challenges
}

pub struct GenericHtmlAdapter {
    base_url: Url,
    client: Arc<CtfHttpClient>,
    info: RwLock<PlatformInfo>,
}

impl GenericHtmlAdapter {
    pub fn new(base_url: Url, client: Arc<CtfHttpClient>, confidence: Confidence) -> Self {
        let info = PlatformInfo {
            platform_key: String::from("generic_html"),
            display_name: String::from("Generic HTML"),
            base_url: base_url.to_string(),
            confidence,
            capabilities: PlatformCapabilities {
                dynamic_container: false,
                scoreboard: false,
                rules_via_api: false,
                notices: false,
                register: false,
            },
        };
        Self {
            base_url,
            client,
            info: RwLock::new(info),
        }
    }

    pub fn ingest_root_html(&self, html: &str) {
        if let Some(title) = extract_html_title(html)
            && !title.trim().is_empty()
        {
            let mut info = self.info.write().unwrap_or_else(|p| p.into_inner());
            info.display_name = title;
        }
    }
}

impl CtfPlatform for GenericHtmlAdapter {
    fn info(&self) -> PlatformInfo {
        self.info
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>> {
        Box::pin(async move {
            let resp = self
                .client
                .send_safe(
                    SafeRequest::get(self.base_url.clone()).with_timeout(Duration::from_secs(15)),
                )
                .await?;
            Ok(resp.status == 200)
        })
    }

    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>> {
        Box::pin(async move {
            for path in ["/challenges", "/challenge", "/challs", "/"] {
                let url = resolve_platform_url(&self.base_url, path)?;
                let Ok(resp) = self
                    .client
                    .send_safe(SafeRequest::get(url).with_timeout(Duration::from_secs(15)))
                    .await
                else {
                    continue;
                };
                if resp.status != 200 {
                    continue;
                }
                let html = resp.text_lossy();
                let low = html.to_ascii_lowercase();
                if !low.contains("challenge") && !low.contains("flag") {
                    continue;
                }
                let parsed = scrape_challenges_from_html(&html, &self.base_url);
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
            Ok(Vec::new())
        })
    }

    fn submit_flag<'a>(
        &'a self,
        _challenge_id: &'a ChallengeId,
        _flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>> {
        Box::pin(async {
            Ok(SubmitResult {
                verdict: Verdict::Unknown,
                message: String::from(
                    "automated flag submission is not supported for generic HTML scraper",
                ),
                retry_after_secs: None,
                http_status: 0,
                csrf_expired: false,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::error::CtfError;

    #[test]
    fn scrapes_html_challenge_cards_with_css3_selectors() -> CtfResult<()> {
        let html = r#"
<html><body>
  <div class="challenge-card" data-challenge-id="pwn-1">
    <h3>Stack Smash</h3>
    <span class="badge">Pwn</span>
    <span class="pts">500 pts</span>
    <div class="desc">Connect via nc pwn.ctf.local 1337 <a href="/files/vuln.elf">binary</a></div>
  </div>
</body></html>
"#;
        let base = Url::parse("https://ctf.local/event2026")?;
        let challs = scrape_challenges_from_html(html, &base);
        assert_eq!(challs.len(), 1);
        let first = challs.first().ok_or_else(|| CtfError::internal("missing item"))?;
        assert_eq!(first.id.as_str(), "pwn-1");
        assert_eq!(first.name, "Stack Smash");
        assert_eq!(first.canonical_category, "pwn");
        assert_eq!(first.points, 500);
        assert_eq!(
            first.connection_info.as_deref(),
            Some("nc pwn.ctf.local 1337")
        );
        assert_eq!(
            first.files.first().map(|f| f.url.as_str()),
            Some("https://ctf.local/event2026/files/vuln.elf")
        );
        Ok(())
    }
}

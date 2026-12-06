use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD,
};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::sanitize::{DEFAULT_MAX_FILENAME_BYTES, sanitize_filename};
use ctf_net::client::{CtfHttpClient, RedirectPolicy, SafeRequest};
use futures_util::StreamExt;
use http::header::CONTENT_TYPE;
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::classify::{
    DownloadTarget, MAX_FOLDER_FILES, MAX_INTERSTITIAL_HTML_BYTES, cap_utf8_prefix, compile_regex,
    host_matches_domain,
};
use crate::range::{DownloadedArtifact, RangeDownloadEngine};

const GDRIVE_QUOTA_MARKERS: &[&str] = &[
    "quota exceeded",
    "downloadquotaexceeded",
    "too many users have viewed or downloaded",
    "can't download this file",
    "couldn't download this file",
    "permission denied",
];

pub struct GDriveProvider;

impl GDriveProvider {
    pub fn is_valid_google_host(url: &Url) -> bool {
        if url.scheme() != "https" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        host_matches_domain(host, "drive.google.com")
            || host_matches_domain(host, "docs.google.com")
            || host_matches_domain(host, "drive.usercontent.google.com")
            || host_matches_domain(host, "googleusercontent.com")
    }

    pub fn extract_resource_key(url: &Url) -> Option<String> {
        url.query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case("resourcekey"))
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
    }

    pub fn extract_folder_id(url: &Url) -> Option<String> {
        let path = url.path();
        static FOLDER_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = compile_regex(&FOLDER_RE, r"/folders/([A-Za-z0-9_-]{10,})")
            && let Some(caps) = re.captures(path)
            && let Some(m) = caps.get(1)
        {
            return Some(m.as_str().to_owned());
        }
        if path.contains("folderview") {
            return url
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.into_owned())
                .filter(|v| is_valid_gdrive_id(v));
        }
        None
    }

    pub fn extract_file_id(url: &Url) -> Option<String> {
        let path = url.path();
        static FILE_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = compile_regex(
            &FILE_RE,
            r"/(?:file|document|spreadsheets|presentation)/(?:u/[0-9]+/)?d/([A-Za-z0-9_-]{10,})",
        ) && let Some(caps) = re.captures(path)
            && let Some(m) = caps.get(1)
        {
            return Some(m.as_str().to_owned());
        }
        if path.ends_with("/open") || path.ends_with("/uc") || path.ends_with("/download") {
            return url
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.into_owned())
                .filter(|v| is_valid_gdrive_id(v));
        }
        None
    }

    pub fn build_direct_download_url(
        file_id: &str,
        resource_key: Option<&str>,
        confirm: &str,
    ) -> CtfResult<Url> {
        let mut out = Url::parse("https://drive.usercontent.google.com/download")?;
        {
            let mut q = out.query_pairs_mut();
            q.append_pair("id", file_id);
            q.append_pair("export", "download");
            q.append_pair("authuser", "0");
            q.append_pair("confirm", confirm);
            if let Some(rk) = resource_key {
                q.append_pair("resourcekey", rk);
            }
        }
        Ok(out)
    }

    pub fn parse_download_form(
        html: &str,
        base_url: &Url,
        resource_key: Option<&str>,
    ) -> Option<Url> {
        if !Self::is_valid_google_host(base_url) {
            return None;
        }
        let capped = cap_utf8_prefix(html, MAX_INTERSTITIAL_HTML_BYTES);
        let doc = Html::parse_document(capped);
        let input_sel = Selector::parse("input[name]").ok()?;

        if let Some(form) = Selector::parse("form#download-form")
            .ok()
            .and_then(|sel| doc.select(&sel).next())
        {
            return extract_gdrive_form_url(form, &input_sel, base_url, resource_key, true);
        }

        let form_sel = Selector::parse("form").ok()?;
        for form in doc.select(&form_sel) {
            if let Some(url) =
                extract_gdrive_form_url(form, &input_sel, base_url, resource_key, false)
            {
                return Some(url);
            }
        }
        None
    }

    pub fn parse_folder_file_urls(html: &str, folder_rk: Option<&str>) -> Vec<Url> {
        let capped = cap_utf8_prefix(html, MAX_INTERSTITIAL_HTML_BYTES);
        let doc = Html::parse_document(capped);
        let Ok(sel) = Selector::parse("a[href]") else {
            return Vec::new();
        };

        let mut seen = BTreeMap::new();
        for a in doc.select(&sel) {
            if seen.len() >= MAX_FOLDER_FILES {
                break;
            }
            let Some(href) = a.value().attr("href") else {
                continue;
            };
            let Ok(parsed) = Url::parse(href)
                .or_else(|_| Url::parse("https://drive.google.com").and_then(|b| b.join(href)))
            else {
                continue;
            };
            if !Self::is_valid_google_host(&parsed) {
                continue;
            }
            if let Some(fid) = Self::extract_file_id(&parsed) {
                let rk = Self::extract_resource_key(&parsed)
                    .or_else(|| folder_rk.map(ToOwned::to_owned));
                let mut clean =
                    match Url::parse(&format!("https://drive.google.com/file/d/{fid}/view")) {
                        Ok(u) => u,
                        Err(_) => continue,
                    };
                if let Some(rk_val) = rk {
                    clean.query_pairs_mut().append_pair("resourcekey", &rk_val);
                }
                seen.entry(fid).or_insert(clean);
            }
        }

        seen.into_values().collect()
    }

    pub async fn download(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        dest_dir: &Path,
        filename_override: Option<&str>,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let target = DownloadTarget {
            dest_dir,
            filename_override,
            cached: None,
            cancel,
        };
        Self::download_with_target(anon_client, engine, url, &target).await
    }

    pub(super) async fn download_with_target(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        target: &DownloadTarget<'_>,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        if !Self::is_valid_google_host(url) {
            return Err(CtfError::validation(
                "gdrive_url",
                format!("rejected non-Google Drive URL: {url}"),
            ));
        }

        let resource_key = Self::extract_resource_key(url);

        if let Some(folder_id) = Self::extract_folder_id(url) {
            return Self::download_folder(
                anon_client,
                engine,
                &folder_id,
                resource_key.as_deref(),
                target.dest_dir,
                target.cancel,
            )
            .await;
        }

        let file_id = Self::extract_file_id(url).ok_or_else(|| {
            CtfError::download(
                url.as_str(),
                "could not extract Google Drive file ID from URL",
                false,
            )
        })?;

        let art = Self::download_single_file(
            anon_client,
            engine,
            &file_id,
            resource_key.as_deref(),
            target,
        )
        .await?;
        Ok(vec![art])
    }

    async fn download_folder(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        folder_id: &str,
        resource_key: Option<&str>,
        dest_dir: &Path,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let mut view_url = Url::parse("https://drive.google.com/embeddedfolderview")?;
        {
            let mut q = view_url.query_pairs_mut();
            q.append_pair("id", folder_id);
            if let Some(rk) = resource_key {
                q.append_pair("resourcekey", rk);
            }
        }
        view_url.set_fragment(Some("list"));

        let resp = anon_client
            .send_safe(SafeRequest::get(view_url).with_redirect_policy(RedirectPolicy::default()))
            .await?;

        if !Self::is_valid_google_host(&resp.final_url) {
            return Err(CtfError::download(
                resp.final_url.as_str(),
                "Google Drive folder redirected to sign-in or non-Drive host; folder may not be public",
                false,
            ));
        }

        if !resp.is_success() {
            return Err(CtfError::download(
                resp.final_url.as_str(),
                format!("Google Drive folder view returned HTTP {}", resp.status),
                false,
            ));
        }

        let html = String::from_utf8_lossy(
            resp.body
                .get(..resp.body.len().min(MAX_INTERSTITIAL_HTML_BYTES))
                .unwrap_or(&resp.body),
        );
        let child_urls = Self::parse_folder_file_urls(&html, resource_key);
        if child_urls.is_empty() {
            return Err(CtfError::download(
                resp.final_url.as_str(),
                "no public downloadable files found in Google Drive folder",
                false,
            ));
        }

        let mut artifacts = Vec::with_capacity(child_urls.len());
        for child_url in child_urls {
            if cancel.is_cancelled() {
                return Err(CtfError::cancelled("Google Drive folder download cancelled"));
            }
            if let Some(fid) = Self::extract_file_id(&child_url) {
                let child_rk = Self::extract_resource_key(&child_url);
                let child_target = DownloadTarget {
                    dest_dir,
                    filename_override: None,
                    cached: None,
                    cancel,
                };
                let art = Self::download_single_file(
                    anon_client,
                    engine,
                    &fid,
                    child_rk.as_deref().or(resource_key),
                    &child_target,
                )
                .await?;
                artifacts.push(art);
            }
        }
        Ok(artifacts)
    }

    async fn download_single_file(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        file_id: &str,
        resource_key: Option<&str>,
        target: &DownloadTarget<'_>,
    ) -> CtfResult<DownloadedArtifact> {
        let initial_url = Self::build_direct_download_url(file_id, resource_key, "t")?;
        let probe = anon_client
            .send_safe(
                SafeRequest::head(initial_url.clone())
                    .with_redirect_policy(RedirectPolicy::default()),
            )
            .await;

        let direct_from_head = probe.as_ref().ok().and_then(|r| {
            let is_html = r
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
            if r.is_success() && !is_html && Self::is_valid_google_host(&r.final_url) {
                Some(r.final_url.clone())
            } else {
                None
            }
        });

        let download_url = if let Some(ready_url) = direct_from_head {
            ready_url
        } else {
            let stream_resp = anon_client
                .send_stream(
                    SafeRequest::get(initial_url.clone())
                        .with_redirect_policy(RedirectPolicy::default()),
                )
                .await?;
            let status = stream_resp.status().as_u16();
            let final_url = stream_resp.url().clone();

            if !Self::is_valid_google_host(&final_url) {
                drop(stream_resp);
                return Err(CtfError::download(
                    final_url.as_str(),
                    "Google Drive redirected to sign-in or non-Drive host; file may not be publicly shared",
                    false,
                ));
            }

            let ct = stream_resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();

            if ct.contains("text/html") {
                let body = read_bounded_stream_bytes(
                    Box::pin(stream_resp.bytes_stream()),
                    MAX_INTERSTITIAL_HTML_BYTES,
                    target.cancel,
                )
                .await?;
                let html = String::from_utf8_lossy(&body);
                if let Some(form_url) = Self::parse_download_form(&html, &final_url, resource_key) {
                    form_url
                } else if let Some(tok) = extract_gdrive_confirm_token(&html) {
                    Self::build_direct_download_url(file_id, resource_key, &tok)?
                } else if looks_like_gdrive_quota_html(&html) {
                    return Err(CtfError::download(
                        initial_url.as_str(),
                        "Google Drive quota exceeded or permission denied",
                        false,
                    ));
                } else {
                    return Err(CtfError::download(
                        initial_url.as_str(),
                        "Google Drive returned HTML interstitial without download form or confirm token",
                        false,
                    ));
                }
            } else {
                drop(stream_resp);
                if !(200..300).contains(&status) {
                    return Err(CtfError::download(
                        final_url.as_str(),
                        format!("Google Drive returned HTTP {status}"),
                        matches!(status, 408 | 429 | 500..=599),
                    ));
                }
                final_url
            }
        };

        if !Self::is_valid_google_host(&download_url) {
            return Err(CtfError::validation(
                "gdrive_url",
                format!("refusing to download from non-Google host: {download_url}"),
            ));
        }

        engine
            .download_to_dir(
                anon_client,
                &download_url,
                target.dest_dir,
                target.filename_override,
                target.cached,
                target.cancel,
            )
            .await
    }
}

fn extract_gdrive_form_url(
    form: ElementRef<'_>,
    input_sel: &Selector,
    base_url: &Url,
    resource_key: Option<&str>,
    is_explicit_download_form: bool,
) -> Option<Url> {
    if !is_explicit_download_form
        && let Some(method) = form.value().attr("method")
        && !method.trim().is_empty()
        && !method.trim().eq_ignore_ascii_case("get")
    {
        return None;
    }

    let action = form.value().attr("action")?.trim();
    let mut target = base_url.join(action).ok()?;
    if !GDriveProvider::is_valid_google_host(&target) {
        return None;
    }

    let mut params: Vec<(String, String)> = Vec::new();
    let mut has_rk = false;
    let mut has_download_param = false;
    for inp in form.select(input_sel) {
        if let Some(name) = inp.value().attr("name") {
            if name.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case("resourcekey") {
                has_rk = true;
            }
            if name.eq_ignore_ascii_case("id")
                || name.eq_ignore_ascii_case("confirm")
                || name.eq_ignore_ascii_case("export")
            {
                has_download_param = true;
            }
            let val = inp.value().attr("value").unwrap_or("").to_owned();
            params.push((name.to_owned(), val));
        }
    }

    if params.is_empty() {
        return None;
    }

    if !is_explicit_download_form {
        let path_lower = target.path().to_ascii_lowercase();
        let looks_like_download_action =
            path_lower.contains("/download") || path_lower.ends_with("/uc");
        if !looks_like_download_action || !has_download_param {
            return None;
        }
    }

    if let Some(rk) = resource_key
        && !has_rk
    {
        params.push((String::from("resourcekey"), rk.to_owned()));
    }

    target.set_query(None);
    {
        let mut q = target.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(&k, &v);
        }
    }

    if GDriveProvider::is_valid_google_host(&target) {
        Some(target)
    } else {
        None
    }
}

async fn read_bounded_stream_bytes<S, E>(
    mut stream: S,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> CtfResult<Vec<u8>>
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let mut out = Vec::new();
    while out.len() < max_bytes {
        let next_item = tokio::select! {
            _ = cancel.cancelled() => return Err(CtfError::cancelled("download cancelled while reading interstitial")),
            item = stream.next() => item,
        };
        let Some(chunk_res) = next_item else {
            break;
        };
        let chunk = chunk_res.map_err(|e| {
            CtfError::network(format!("interstitial stream read error: {e}"), None, true)
        })?;
        let remaining = max_bytes.saturating_sub(out.len());
        let take = chunk.len().min(remaining);
        if let Some(slice) = chunk.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

fn is_valid_gdrive_id(id: &str) -> bool {
    id.len() >= 10
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn extract_gdrive_confirm_token(html: &str) -> Option<String> {
    static CONFIRM_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = compile_regex(&CONFIRM_RE, r"confirm=([0-9A-Za-z_-]{1,64})")?;
    re.captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
}

fn looks_like_gdrive_quota_html(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    GDRIVE_QUOTA_MARKERS.iter().any(|m| lower.contains(m))
}

pub struct MediafireProvider;

impl MediafireProvider {
    pub fn extract_quick_key(url: &Url) -> Option<String> {
        let path = url.path();
        static FILE_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = compile_regex(
            &FILE_RE,
            r"^/(?:file|file_premium|download)/([A-Za-z0-9]{8,32})(?:/|$)",
        ) && let Some(caps) = re.captures(path)
            && let Some(m) = caps.get(1)
        {
            return Some(m.as_str().to_owned());
        }
        if path == "/"
            && let Some(q) = url.query()
        {
            let first = q.split('&').next().unwrap_or("");
            if !first.contains('=')
                && first.len() >= 8
                && first.len() <= 32
                && first.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Some(first.to_owned());
            }
        }
        None
    }

    pub fn extract_folder_key(url: &Url) -> Option<String> {
        static FOLDER_RE: OnceLock<Option<Regex>> = OnceLock::new();
        let re = compile_regex(&FOLDER_RE, r"^/folder/([A-Za-z0-9]{8,32})(?:/|$)")?;
        re.captures(url.path())
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
    }

    pub fn is_valid_mediafire_host(url: &Url) -> bool {
        if url.scheme() != "https" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        host_matches_domain(host, "mediafire.com")
    }

    pub fn is_valid_download_host(url: &Url) -> bool {
        if url.scheme() != "https" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        static DL_HOST_RE: OnceLock<Option<Regex>> = OnceLock::new();
        let Some(re) = compile_regex(&DL_HOST_RE, r"^download[0-9]+\.mediafire\.com$") else {
            return false;
        };
        re.is_match(&host.to_ascii_lowercase())
    }

    pub fn parse_size_bytes(raw: &str) -> Option<u64> {
        static SIZE_RE: OnceLock<Option<Regex>> = OnceLock::new();
        let re = compile_regex(
            &SIZE_RE,
            r"(?i)^\s*([0-9][0-9,]*(?:\.[0-9]+)?)\s*(TB|GB|MB|KB|B)\s*$",
        )?;
        let caps = re.captures(raw)?;
        let num_str = caps.get(1)?.as_str().replace(',', "");
        let unit = caps.get(2)?.as_str().to_ascii_lowercase();
        let value = num_str.parse::<f64>().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let mult: f64 = match unit.as_str() {
            "b" => 1.0,
            "kb" => 1024.0,
            "mb" => 1024.0 * 1024.0,
            "gb" => 1024.0 * 1024.0 * 1024.0,
            "tb" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
            _ => return None,
        };
        let bytes = (value * mult).round();
        if !bytes.is_finite() || bytes < 0.0 || bytes > (u64::MAX as f64) {
            return None;
        }
        Some(bytes as u64)
    }

    pub fn extract_direct_url_from_html(html: &str) -> Option<Url> {
        let capped = cap_utf8_prefix(html, MAX_INTERSTITIAL_HTML_BYTES);
        let doc = Html::parse_document(capped);

        if let Ok(sel) = Selector::parse("a#downloadButton, a[aria-label]") {
            for el in doc.select(&sel) {
                if is_hidden_html_element(el) {
                    continue;
                }
                if let Some(scrambled) = el.value().attr("data-scrambled-url")
                    && let Some(decoded) = decode_scrambled_mediafire_url(scrambled)
                    && Self::is_valid_download_host(&decoded)
                {
                    return Some(decoded);
                }
                if let Some(href) = el.value().attr("href")
                    && let Ok(parsed) = Url::parse(href.trim())
                    && Self::is_valid_download_host(&parsed)
                {
                    return Some(parsed);
                }
            }
        }

        static SCRAMBLED_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = compile_regex(
            &SCRAMBLED_RE,
            r#"data-scrambled-url\s*=\s*["']([A-Za-z0-9+/=_-]+)["']"#,
        ) {
            for caps in re.captures_iter(capped) {
                if let Some(m) = caps.get(1)
                    && let Some(decoded) = decode_scrambled_mediafire_url(m.as_str())
                    && Self::is_valid_download_host(&decoded)
                {
                    return Some(decoded);
                }
            }
        }

        static DIRECT_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = compile_regex(
            &DIRECT_RE,
            r#"https://download[0-9]+\.mediafire\.com/[^\s"'<>]+"#,
        ) {
            for m in re.find_iter(capped) {
                let decoded_amp = m.as_str().replace("&amp;", "&");
                if let Ok(parsed) = Url::parse(&decoded_amp)
                    && Self::is_valid_download_host(&parsed)
                {
                    return Some(parsed);
                }
            }
        }

        None
    }

    pub async fn download(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        dest_dir: &Path,
        filename_override: Option<&str>,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let target = DownloadTarget {
            dest_dir,
            filename_override,
            cached: None,
            cancel,
        };
        Self::download_with_target(anon_client, engine, url, &target).await
    }

    pub(super) async fn download_with_target(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        target: &DownloadTarget<'_>,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        if !Self::is_valid_mediafire_host(url) {
            return Err(CtfError::validation(
                "mediafire_url",
                format!("rejected non-HTTPS or non-MediaFire URL: {url}"),
            ));
        }

        if let Some(folder_key) = Self::extract_folder_key(url) {
            return Self::download_folder(
                anon_client,
                engine,
                &folder_key,
                target.dest_dir,
                target.cancel,
            )
            .await;
        }

        let art = Self::download_single_file(anon_client, engine, url, target).await?;
        Ok(vec![art])
    }

    async fn download_folder(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        folder_key: &str,
        dest_dir: &Path,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        if !is_valid_mediafire_key(folder_key) {
            return Err(CtfError::validation(
                "mediafire_folder_key",
                format!("rejected invalid MediaFire folder key '{folder_key}'"),
            ));
        }

        let mut api_url =
            Url::parse("https://www.mediafire.com/api/1.5/folder/get_content.php")?;
        {
            let mut q = api_url.query_pairs_mut();
            q.append_pair("folder_key", folder_key);
            q.append_pair("content_type", "files");
            q.append_pair("response_format", "json");
        }

        let resp = anon_client
            .send_safe(SafeRequest::get(api_url).with_redirect_policy(RedirectPolicy::default()))
            .await?;

        if !Self::is_valid_mediafire_host(&resp.final_url) {
            return Err(CtfError::validation(
                "mediafire_url",
                format!(
                    "MediaFire folder API redirected to disallowed host: {}",
                    resp.final_url
                ),
            ));
        }

        if !resp.is_success() {
            return Err(CtfError::download(
                resp.final_url.as_str(),
                format!("MediaFire folder API returned HTTP {}", resp.status),
                false,
            ));
        }

        let json: serde_json::Value = resp.json()?;
        let files = json
            .pointer("/response/folder_content/files")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CtfError::download(
                    resp.final_url.as_str(),
                    "MediaFire folder API response missing files array",
                    false,
                )
            })?;

        let mut artifacts = Vec::new();
        for item in files.iter().take(MAX_FOLDER_FILES) {
            if cancel.is_cancelled() {
                return Err(CtfError::cancelled("MediaFire folder download cancelled"));
            }
            let file_url = item
                .pointer("/links/normal_download")
                .and_then(|v| v.as_str())
                .and_then(|u| Url::parse(u.trim()).ok())
                .filter(Self::is_valid_mediafire_host)
                .or_else(|| {
                    item.get("quickkey")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|qk| is_valid_mediafire_key(qk))
                        .and_then(|qk| {
                            Url::parse(&format!("https://www.mediafire.com/file/{qk}/file")).ok()
                        })
                });
            let Some(file_url) = file_url else {
                continue;
            };
            let fname = item.get("filename").and_then(|v| v.as_str());
            let child_target = DownloadTarget {
                dest_dir,
                filename_override: fname,
                cached: None,
                cancel,
            };
            let art =
                Self::download_single_file(anon_client, engine, &file_url, &child_target).await?;
            artifacts.push(art);
        }

        Ok(artifacts)
    }

    async fn download_single_file(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        target: &DownloadTarget<'_>,
    ) -> CtfResult<DownloadedArtifact> {
        if !Self::is_valid_mediafire_host(url) {
            return Err(CtfError::validation(
                "mediafire_url",
                format!("rejected non-HTTPS or non-MediaFire URL: {url}"),
            ));
        }

        let mut api_filename: Option<String> = None;

        if let Some(quick_key) = Self::extract_quick_key(url)
            && is_valid_mediafire_key(&quick_key)
            && let Ok(mut api_url) =
                Url::parse("https://www.mediafire.com/api/1.5/file/get_info.php")
        {
            api_url
                .query_pairs_mut()
                .append_pair("quick_key", &quick_key)
                .append_pair("response_format", "json");
            if let Ok(api_resp) = anon_client
                .send_safe(
                    SafeRequest::get(api_url).with_redirect_policy(RedirectPolicy::default()),
                )
                .await
                && api_resp.is_success()
                && Self::is_valid_mediafire_host(&api_resp.final_url)
                && let Ok(val) = api_resp.json::<serde_json::Value>()
            {
                api_filename = val
                    .pointer("/response/file_info/filename")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
            }
        }

        let page_resp = anon_client
            .send_safe(
                SafeRequest::get(url.clone()).with_redirect_policy(RedirectPolicy::default()),
            )
            .await?;

        if !Self::is_valid_mediafire_host(&page_resp.final_url) {
            return Err(CtfError::validation(
                "mediafire_url",
                format!(
                    "MediaFire page redirected to disallowed host: {}",
                    page_resp.final_url
                ),
            ));
        }

        if !page_resp.is_success() {
            return Err(CtfError::download(
                url.as_str(),
                format!("MediaFire page returned HTTP {}", page_resp.status),
                false,
            ));
        }

        let html = String::from_utf8_lossy(
            page_resp
                .body
                .get(..page_resp.body.len().min(MAX_INTERSTITIAL_HTML_BYTES))
                .unwrap_or(&page_resp.body),
        );

        let direct_url = Self::extract_direct_url_from_html(&html).ok_or_else(|| {
            CtfError::download(
                url.as_str(),
                "could not resolve validated download[0-9]+.mediafire.com direct URL",
                false,
            )
        })?;

        let chosen_name = target.filename_override.or(api_filename.as_deref());
        engine
            .download_to_dir(
                anon_client,
                &direct_url,
                target.dest_dir,
                chosen_name,
                target.cached,
                target.cancel,
            )
            .await
    }
}

pub(super) fn is_valid_mediafire_key(key: &str) -> bool {
    key.len() >= 8
        && key.len() <= 32
        && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn decode_scrambled_mediafire_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| BASE64_NO_PAD.decode(trimmed))
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    Url::parse(text.trim()).ok()
}

fn is_hidden_html_element(el: ElementRef<'_>) -> bool {
    if el.value().attr("hidden").is_some() {
        return true;
    }
    if let Some(style) = el.value().attr("style") {
        let compact: String = style
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("display:none") || compact.contains("visibility:hidden") {
            return true;
        }
    }
    false
}

pub struct DropboxProvider;

impl DropboxProvider {
    pub fn is_folder_url(url: &Url) -> bool {
        let path = url.path().to_ascii_lowercase();
        path.starts_with("/scl/fo/") || path.starts_with("/sh/")
    }

    pub fn build_direct_url(url: &Url) -> CtfResult<Url> {
        if url.scheme() != "https" {
            return Err(CtfError::validation(
                "dropbox_url",
                format!("Dropbox URL must use https scheme: {url}"),
            ));
        }
        let host = url.host_str().unwrap_or("");
        if !host_matches_domain(host, "dropbox.com")
            && !host_matches_domain(host, "dl.dropboxusercontent.com")
        {
            return Err(CtfError::validation(
                "dropbox_url",
                format!("rejected non-Dropbox URL: {url}"),
            ));
        }

        let mut direct = url.clone();
        let kept: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("dl") && !k.eq_ignore_ascii_case("raw"))
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        direct.set_query(None);
        {
            let mut q = direct.query_pairs_mut();
            for (k, v) in kept {
                q.append_pair(&k, &v);
            }
            q.append_pair("dl", "1");
        }
        Ok(direct)
    }

    pub fn folder_archive_name(url: &Url) -> Option<String> {
        if !Self::is_folder_url(url) {
            return None;
        }
        let segs: Vec<&str> = url
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        let slug_opt = if segs.first().is_some_and(|s| s.eq_ignore_ascii_case("scl"))
            && segs.get(1).is_some_and(|s| s.eq_ignore_ascii_case("fo"))
        {
            segs.get(2).copied()
        } else if segs.first().is_some_and(|s| s.eq_ignore_ascii_case("sh")) {
            segs.get(1).copied()
        } else {
            None
        };
        let fallback_hash;
        let slug = match slug_opt {
            Some(s) if !s.is_empty() => s,
            _ => {
                let hex = blake3::hash(url.as_str().as_bytes()).to_hex().to_string();
                fallback_hash = hex.get(..12).unwrap_or("folder").to_owned();
                fallback_hash.as_str()
            }
        };
        Some(sanitize_filename(
            &format!("dropbox_{slug}.zip"),
            DEFAULT_MAX_FILENAME_BYTES,
        ))
    }

    pub async fn download(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        dest_dir: &Path,
        filename_override: Option<&str>,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let target = DownloadTarget {
            dest_dir,
            filename_override,
            cached: None,
            cancel,
        };
        Self::download_with_target(anon_client, engine, url, &target).await
    }

    pub(super) async fn download_with_target(
        anon_client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        target: &DownloadTarget<'_>,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let direct_url = Self::build_direct_url(url)?;
        let fallback_name = if target.filename_override.is_none() {
            Self::folder_archive_name(url)
        } else {
            None
        };

        let chosen = target.filename_override.or(fallback_name.as_deref());
        let art = engine
            .download_to_dir(
                anon_client,
                &direct_url,
                target.dest_dir,
                chosen,
                target.cached,
                target.cancel,
            )
            .await?;
        Ok(vec![art])
    }
}

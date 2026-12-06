use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use htmd::HtmlToMarkdown;
use regex::Regex;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::providers::{DownloaderRegistry, is_known_file_extension};

const ALLOWED_HTML5_TAGS: &[&str] = &[
    "a",
    "abbr",
    "article",
    "aside",
    "audio",
    "b",
    "blockquote",
    "body",
    "br",
    "button",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "details",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "font",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "i",
    "iframe",
    "img",
    "input",
    "ins",
    "kbd",
    "label",
    "li",
    "main",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "script",
    "section",
    "small",
    "source",
    "span",
    "strong",
    "style",
    "sub",
    "summary",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "tt",
    "u",
    "ul",
    "var",
    "video",
];

const NON_CHALLENGE_HTTP_DOMAINS: &[&str] = &[
    "drive.google.com",
    "docs.google.com",
    "drive.usercontent.google.com",
    "dropbox.com",
    "dl.dropboxusercontent.com",
    "mediafire.com",
    "mega.nz",
    "mega.co.nz",
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "discord.gg",
    "discord.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "wikipedia.org",
    "ctftime.org",
    "pastebin.com",
    "t.me",
    "reddit.com",
    "stackoverflow.com",
    "npmjs.com",
    "pypi.org",
    "crates.io",
    "docs.rs",
    "hub.docker.com",
];

const SSH_HOST_STOPWORDS: &[&str] = &[
    "key",
    "keys",
    "server",
    "service",
    "into",
    "to",
    "the",
    "a",
    "an",
    "port",
    "config",
    "agent",
    "tunnel",
    "client",
    "daemon",
    "login",
    "access",
    "password",
    "credentials",
    "connection",
    "session",
    "shell",
    "host",
    "user",
    "file",
    "id_rsa",
    "id_ed25519",
    "command",
    "private",
    "public",
    "auth",
    "forwarding",
    "proxy",
    "with",
    "from",
    "using",
    "via",
    "and",
    "or",
    "is",
    "on",
    "in",
    "at",
    "for",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkSourceKind {
    HtmlAnchor,
    HtmlImage,
    MarkdownLink,
    BareUrl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    pub url: String,
    pub provider_key: String,
    pub link_type: String,
    pub filename_hint: Option<String>,
    pub title: Option<String>,
    pub is_downloadable: bool,
    pub source_kind: LinkSourceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnProvenance {
    ExplicitConnectionField,
    CodeBlock,
    DescriptionText,
    ContainerConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnProto {
    Nc,
    Socat,
    Openssl,
    Ssh,
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedConnection {
    pub proto: ConnProto,
    pub host: String,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub url: Option<String>,
    pub raw_command: String,
    pub provenance: ConnProvenance,
}

pub fn html_to_markdown(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let prefix = choose_unique_mask_prefix(raw);
    let (masked, spans) = mask_protected_spans(raw, &prefix);

    if !contains_allowlisted_html_tag(&masked) {
        return raw.to_owned();
    }

    static HTML_CONVERTER: OnceLock<HtmlToMarkdown> = OnceLock::new();
    let converter = HTML_CONVERTER.get_or_init(|| {
        HtmlToMarkdown::builder()
            .skip_tags(vec!["script", "style"])
            .build()
    });

    let converted = match converter.convert(&masked) {
        Ok(md) => md,
        Err(_) => return raw.to_owned(),
    };

    let collapsed = collapse_excess_newlines(&converted);
    unmask_protected_spans(&collapsed, &spans)
}

fn choose_unique_mask_prefix(raw: &str) -> String {
    let mut prefix = String::from("CTFMASK");
    while raw.contains(prefix.as_str()) {
        prefix.push('X');
    }
    prefix
}

fn mask_protected_spans(raw: &str, prefix: &str) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(raw.len());
    let mut spans: Vec<(String, String)> = Vec::new();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let at_line_start = i == 0 || bytes.get(i.saturating_sub(1)) == Some(&b'\n');
        if at_line_start
            && let Some(end) = match_fenced_code_block(raw, i)
                && let Some(slice) = raw.get(i..end) {
                    let token = format!("{prefix}{:06}END", spans.len());
                    spans.push((token.clone(), slice.to_owned()));
                    out.push_str(&token);
                    i = end;
                    continue;
                }

        if bytes.get(i) == Some(&b'`')
            && let Some(end) = match_inline_code(raw, i)
                && let Some(slice) = raw.get(i..end) {
                    let token = format!("{prefix}{:06}END", spans.len());
                    spans.push((token.clone(), slice.to_owned()));
                    out.push_str(&token);
                    i = end;
                    continue;
                }

        if bytes.get(i) == Some(&b'$') && !is_escaped_at(bytes, i) {
            if bytes.get(i + 1) == Some(&b'$') {
                if let Some(end) = match_display_latex(raw, i)
                    && let Some(slice) = raw.get(i..end) {
                        let token = format!("{prefix}{:06}END", spans.len());
                        spans.push((token.clone(), slice.to_owned()));
                        out.push_str(&token);
                        i = end;
                        continue;
                    }
            } else if let Some(end) = match_inline_latex(raw, i)
                && let Some(slice) = raw.get(i..end) {
                    let token = format!("{prefix}{:06}END", spans.len());
                    spans.push((token.clone(), slice.to_owned()));
                    out.push_str(&token);
                    i = end;
                    continue;
                }
        }

        if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, spans)
}

fn unmask_protected_spans(text: &str, spans: &[(String, String)]) -> String {
    let mut out = text.to_owned();
    for (token, original) in spans {
        out = out.replace(token.as_str(), original.as_str());
    }
    out
}

fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut pos = idx;
    while pos > 0 {
        pos -= 1;
        if bytes.get(pos) == Some(&b'\\') {
            backslashes += 1;
        } else {
            break;
        }
    }
    backslashes % 2 == 1
}

fn match_fenced_code_block(raw: &str, start: usize) -> Option<usize> {
    let rest = raw.get(start..)?;
    let leading_spaces = rest.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let after_spaces = rest.get(leading_spaces..)?;
    let fence_byte = *after_spaces.as_bytes().first()?;
    if fence_byte != b'`' && fence_byte != b'~' {
        return None;
    }
    let fence_len = after_spaces
        .bytes()
        .take_while(|&b| b == fence_byte)
        .count();
    if fence_len < 3 {
        return None;
    }

    let first_line_end = after_spaces.find('\n').map(|n| n + 1).unwrap_or(after_spaces.len());
    let info_str = after_spaces.get(fence_len..first_line_end).unwrap_or("");
    if fence_byte == b'`' && info_str.contains('`') {
        return None;
    }

    let mut cursor = start + leading_spaces + first_line_end;
    while cursor < raw.len() {
        let line_rest = raw.get(cursor..)?;
        let line_len = line_rest.find('\n').map(|n| n + 1).unwrap_or(line_rest.len());
        let line = line_rest.get(..line_len).unwrap_or("");
        let trimmed_end = line.trim_end_matches(['\r', '\n']);
        let lead = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        if lead <= 3 {
            let body = trimmed_end.get(lead..).unwrap_or("");
            let run = body.bytes().take_while(|&b| b == fence_byte).count();
            if run >= fence_len && body.get(run..).is_some_and(|tail| tail.trim().is_empty()) {
                return Some(cursor + line_len);
            }
        }
        cursor += line_len;
    }

    Some(raw.len())
}

fn is_paragraph_break_at(bytes: &[u8], idx: usize) -> bool {
    if bytes.get(idx) == Some(&b'\n') {
        if bytes.get(idx + 1) == Some(&b'\n') {
            return true;
        }
        if bytes.get(idx + 1) == Some(&b'\r') && bytes.get(idx + 2) == Some(&b'\n') {
            return true;
        }
    }
    if bytes.get(idx) == Some(&b'\r') && bytes.get(idx + 1) == Some(&b'\n') {
        if bytes.get(idx + 2) == Some(&b'\r') && bytes.get(idx + 3) == Some(&b'\n') {
            return true;
        }
        if bytes.get(idx + 2) == Some(&b'\n') {
            return true;
        }
    }
    false
}

fn match_inline_code(raw: &str, start: usize) -> Option<usize> {
    let rest = raw.get(start..)?;
    let ticks = rest.bytes().take_while(|&b| b == b'`').count();
    if ticks == 0 {
        return None;
    }
    let search = rest.get(ticks..)?;
    let bytes = search.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_paragraph_break_at(bytes, i) {
            return None;
        }
        if bytes.get(i) == Some(&b'`') {
            let run = bytes
                .get(i..)
                .map(|s| s.iter().take_while(|&&b| b == b'`').count())
                .unwrap_or(0);
            if run == ticks {
                return Some(start + ticks + i + run);
            }
            i += run;
            continue;
        }
        i += 1;
    }
    None
}

fn match_display_latex(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    if bytes.get(start) != Some(&b'$') || bytes.get(start + 1) != Some(&b'$') {
        return None;
    }
    let mut i = start + 2;
    while i + 1 < bytes.len() {
        if bytes.get(i) == Some(&b'$')
            && bytes.get(i + 1) == Some(&b'$')
            && !is_escaped_at(bytes, i)
        {
            if i > start + 2 {
                return Some(i + 2);
            }
            return None;
        }
        i += 1;
    }
    None
}

fn match_inline_latex(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    if bytes.get(start) != Some(&b'$') || bytes.get(start + 1) == Some(&b'$') {
        return None;
    }
    let first_inner = *bytes.get(start + 1)?;
    if first_inner.is_ascii_whitespace() {
        return None;
    }

    let mut i = start + 1;
    while i < bytes.len() {
        if is_paragraph_break_at(bytes, i) {
            return None;
        }
        if bytes.get(i) == Some(&b'$') && !is_escaped_at(bytes, i) {
            if bytes.get(i + 1) == Some(&b'$') {
                return None;
            }
            let prev = *bytes.get(i.saturating_sub(1))?;
            if prev.is_ascii_whitespace() {
                return None;
            }
            if bytes
                .get(i + 1)
                .is_some_and(|next| next.is_ascii_digit())
            {
                return None;
            }
            if i > start + 1 {
                return Some(i + 1);
            }
            return None;
        }
        i += 1;
    }
    None
}

fn contains_allowlisted_html_tag(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if bytes.get(i) != Some(&b'<') {
            i += 1;
            continue;
        }

        let mut pos = i + 1;
        let is_closing = bytes.get(pos) == Some(&b'/');
        if is_closing {
            pos += 1;
        }

        let name_start = pos;
        while let Some(&b) = bytes.get(pos) {
            if b.is_ascii_alphanumeric() {
                pos += 1;
            } else {
                break;
            }
        }

        if pos == name_start {
            i += 1;
            continue;
        }

        let Some(tag_raw) = text.get(name_start..pos) else {
            i += 1;
            continue;
        };
        let tag_lower = tag_raw.to_ascii_lowercase();
        if !ALLOWED_HTML5_TAGS.contains(&tag_lower.as_str()) {
            i += 1;
            continue;
        }

        let next_byte = bytes.get(pos).copied();
        let valid_delim = matches!(
            next_byte,
            Some(b'>') | Some(b'/') | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        );
        if !valid_delim {
            i += 1;
            continue;
        }

        if let Some(gt_rel) = text.get(pos..).and_then(|s| s.find('>')) {
            let inside = text.get(pos..pos + gt_rel).unwrap_or("");
            if is_closing {
                if inside.trim().is_empty() {
                    return true;
                }
            } else if looks_like_html_attributes(inside) {
                return true;
            }
        }

        i += 1;
    }

    false
}

fn looks_like_html_attributes(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('/').trim();
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let first = match bytes.get(i) {
            Some(&b) => b,
            None => break,
        };
        if !first.is_ascii_alphabetic() && first != b'_' && first != b':' {
            return false;
        }
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        {
            i += 1;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if bytes.get(i) == Some(&b'=') {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            match bytes.get(i) {
                Some(&q @ (b'"' | b'\'')) => {
                    i += 1;
                    while bytes.get(i).is_some_and(|&b| b != q) {
                        i += 1;
                    }
                    if bytes.get(i) != Some(&q) {
                        return false;
                    }
                    i += 1;
                }
                Some(_) => {
                    while bytes.get(i).is_some_and(|&b| {
                        !b.is_ascii_whitespace() && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`')
                    }) {
                        i += 1;
                    }
                }
                None => return false,
            }
        }
    }
    true
}

fn collapse_excess_newlines(s: &str) -> String {
    static MULTI_NL: OnceLock<Option<Regex>> = OnceLock::new();
    let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
    if let Some(re) = compile_regex(&MULTI_NL, r"\n{3,}") {
        re.replace_all(&normalized, "\n\n").trim().to_owned()
    } else {
        normalized.trim().to_owned()
    }
}

pub struct LinkExtractor;

impl LinkExtractor {
    pub fn extract(
        text: &str,
        base_url: Option<&Url>,
        registry: &DownloaderRegistry,
    ) -> Vec<ExtractedLink> {
        if text.is_empty() {
            return Vec::new();
        }

        let mut raw_candidates: Vec<(String, Option<String>, LinkSourceKind)> = Vec::new();
        let mut working = mask_code_spans(text);

        if contains_allowlisted_html_tag(&working) {
            let doc = Html::parse_fragment(&working);
            if let Ok(a_sel) = Selector::parse("a[href]") {
                for el in doc.select(&a_sel) {
                    if let Some(href) = el.value().attr("href") {
                        let href_trimmed = href.trim();
                        if !href_trimmed.is_empty() {
                            let label: String = el.text().collect::<Vec<_>>().join(" ");
                            let clean_label = label.split_whitespace().collect::<Vec<_>>().join(" ");
                            let title = if clean_label.is_empty() {
                                None
                            } else {
                                Some(clean_label)
                            };
                            raw_candidates.push((
                                href_trimmed.to_owned(),
                                title,
                                LinkSourceKind::HtmlAnchor,
                            ));
                        }
                    }
                }
            }
            if let Ok(img_sel) = Selector::parse("img[src]") {
                for el in doc.select(&img_sel) {
                    if let Some(src) = el.value().attr("src") {
                        let src_trimmed = src.trim();
                        if !src_trimmed.is_empty() {
                            let alt = el
                                .value()
                                .attr("alt")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned);
                            raw_candidates.push((
                                src_trimmed.to_owned(),
                                alt,
                                LinkSourceKind::HtmlImage,
                            ));
                        }
                    }
                }
            }
            working = mask_html_tags(&working);
        }

        let (md_links, after_md) = extract_and_mask_markdown_links(&working);
        for (url, label) in md_links {
            raw_candidates.push((decode_basic_entities(&url), label, LinkSourceKind::MarkdownLink));
        }

        let (ref_links, after_refs) = extract_and_mask_markdown_ref_links(&after_md);
        for (url, label) in ref_links {
            raw_candidates.push((decode_basic_entities(&url), label, LinkSourceKind::MarkdownLink));
        }

        for bare in extract_bare_urls(&after_refs) {
            raw_candidates.push((decode_basic_entities(&bare), None, LinkSourceKind::BareUrl));
        }

        let mut ordered: Vec<ExtractedLink> = Vec::new();
        let mut seen: HashMap<String, usize> = HashMap::new();

        for (raw_url, title, source_kind) in raw_candidates {
            let Some(resolved) = resolve_http_url(&raw_url, base_url) else {
                continue;
            };
            let key = resolved.as_str().to_owned();
            if let Some(&idx) = seen.get(&key) {
                if let Some(existing) = ordered.get_mut(idx) {
                    if existing.title.is_none() && title.is_some() {
                        existing.title = title.clone();
                    }
                    if existing.filename_hint.is_none() {
                        existing.filename_hint = infer_filename_hint(&resolved, title.as_deref());
                    }
                }
                continue;
            }

            let cls = registry.classify_url(&resolved);
            let filename_hint = infer_filename_hint(&resolved, title.as_deref());
            let idx = ordered.len();
            seen.insert(key.clone(), idx);
            ordered.push(ExtractedLink {
                url: key,
                provider_key: cls.provider_key,
                link_type: cls.link_type,
                filename_hint,
                title,
                is_downloadable: cls.is_downloadable,
                source_kind,
            });
        }

        ordered
    }

    pub fn extract_with_default_registry(text: &str, base_url: Option<&Url>) -> Vec<ExtractedLink> {
        let registry = DownloaderRegistry::new();
        Self::extract(text, base_url, &registry)
    }

    pub fn classify(
        url: &Url,
        title: Option<String>,
        registry: &DownloaderRegistry,
    ) -> ExtractedLink {
        let cls = registry.classify_url(url);
        let filename_hint = infer_filename_hint(url, title.as_deref());
        ExtractedLink {
            url: url.as_str().to_owned(),
            provider_key: cls.provider_key,
            link_type: cls.link_type,
            filename_hint,
            title,
            is_downloadable: cls.is_downloadable,
            source_kind: LinkSourceKind::BareUrl,
        }
    }
}

fn mask_code_spans(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let at_line_start = i == 0 || bytes.get(i.saturating_sub(1)) == Some(&b'\n');
        if at_line_start
            && let Some(end) = match_fenced_code_block(raw, i)
            && let Some(slice) = raw.get(i..end)
        {
            for ch in slice.chars() {
                if ch == '\n' || ch == '\r' {
                    out.push(ch);
                } else {
                    out.push(' ');
                }
            }
            i = end;
            continue;
        }

        if bytes.get(i) == Some(&b'`')
            && let Some(end) = match_inline_code(raw, i)
            && let Some(slice) = raw.get(i..end)
        {
            for ch in slice.chars() {
                if ch == '\n' || ch == '\r' {
                    out.push(ch);
                } else {
                    out.push(' ');
                }
            }
            i = end;
            continue;
        }

        if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn mask_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'<')
            && let Some(end_rel) = find_html_tag_end(input, i) {
                let tag_slice = input.get(i..end_rel).unwrap_or("");
                if contains_allowlisted_html_tag(tag_slice) {
                    for _ in 0..tag_slice.len() {
                        out.push(' ');
                    }
                    i = end_rel;
                    continue;
                }
            }
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn find_html_tag_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i + 1);
                } else if b == b'<' {
                    return None;
                }
            }
        }
        i += 1;
    }
    None
}

fn extract_and_mask_markdown_links(input: &str) -> (Vec<(String, Option<String>)>, String) {
    let mut results = Vec::new();
    let mut masked = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let is_img = bytes.get(i) == Some(&b'!') && bytes.get(i + 1) == Some(&b'[');
        let bracket_start = if is_img { i + 1 } else { i };

        if bytes.get(bracket_start) == Some(&b'[')
            && let Some((label, after_bracket)) = scan_markdown_label(input, bracket_start)
                && bytes.get(after_bracket) == Some(&b'(')
                    && let Some((raw_target, end_idx, is_angle)) = scan_markdown_dest(input, after_bracket) {
                        let clean_target = if is_angle {
                            raw_target.trim().replace(' ', "%20")
                        } else {
                            strip_markdown_title(&raw_target)
                        };
                        if !clean_target.is_empty() {
                            let clean_label = label.trim().to_owned();
                            let opt_label = if clean_label.is_empty() {
                                None
                            } else {
                                Some(clean_label)
                            };
                            results.push((clean_target, opt_label));
                            for _ in i..end_idx {
                                masked.push(' ');
                            }
                            i = end_idx;
                            continue;
                        }
                    }

        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            masked.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (results, masked)
}

fn scan_markdown_label(input: &str, open_bracket: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    let mut i = open_bracket + 1;
    let mut depth = 1usize;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b == b'\\' {
            i += 2;
            continue;
        }
        if is_paragraph_break_at(bytes, i) {
            return None;
        }
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                let label = input.get(open_bracket + 1..i)?.to_owned();
                return Some((label, i + 1));
            }
        }
        i += 1;
    }
    None
}

fn scan_markdown_dest(input: &str, open_paren: usize) -> Option<(String, usize, bool)> {
    let bytes = input.as_bytes();
    let mut i = open_paren + 1;
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    if bytes.get(i) == Some(&b'<') {
        let start = i + 1;
        let tail = input.get(start..)?;
        let rel_gt = tail.find('>')?;
        let url_slice = tail.get(..rel_gt)?;
        if url_slice.contains('\n') || url_slice.contains('\r') {
            return None;
        }
        let url_part = url_slice.trim().to_owned();
        let after_gt = start + rel_gt + 1;
        let rel_close = input.get(after_gt..)?.find(')')?;
        return Some((url_part, after_gt + rel_close + 1, true));
    }

    let content_start = i;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'\n' {
            return None;
        }
        if b == b'(' {
            paren_depth += 1;
        } else if b == b')' {
            if paren_depth == 0 {
                let content = input.get(content_start..i)?.trim().to_owned();
                return Some((content, i + 1, false));
            }
            paren_depth -= 1;
        }
        i += 1;
    }
    None
}

fn extract_and_mask_markdown_ref_links(input: &str) -> (Vec<(String, Option<String>)>, String) {
    static REF_DEF_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(def_re) = compile_regex(
        &REF_DEF_RE,
        r#"(?m)^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>\r\n]+)>|([^\s\r\n]+))"#,
    ) else {
        return (Vec::new(), input.to_owned());
    };

    let mut defs: HashMap<String, String> = HashMap::new();
    let mut def_spans: Vec<(usize, usize)> = Vec::new();
    for caps in def_re.captures_iter(input) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(id_m) = caps.get(1) else {
            continue;
        };
        let key = normalize_ref_label(id_m.as_str());
        if key.is_empty() {
            continue;
        }
        let url = if let Some(angle_m) = caps.get(2) {
            angle_m.as_str().trim().replace(' ', "%20")
        } else if let Some(plain_m) = caps.get(3) {
            plain_m.as_str().trim().to_owned()
        } else {
            continue;
        };
        if !url.is_empty() {
            defs.entry(key).or_insert(url);
            def_spans.push((full.start(), full.end()));
        }
    }

    if defs.is_empty() {
        return (Vec::new(), input.to_owned());
    }

    let mut masked_chars: Vec<u8> = input.as_bytes().to_vec();
    for (s, e) in &def_spans {
        if let Some(slice) = masked_chars.get_mut(*s..*e) {
            for b in slice.iter_mut() {
                if *b != b'\n' && *b != b'\r' {
                    *b = b' ';
                }
            }
        }
    }
    let body_without_defs = String::from_utf8_lossy(&masked_chars).into_owned();

    let mut results: Vec<(String, Option<String>)> = Vec::new();
    let mut used_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let bytes = body_without_defs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'[')
            && let Some((label, after_first)) = scan_markdown_label(&body_without_defs, i)
        {
            if bytes.get(after_first) == Some(&b'[')
                && let Some((ref_id, after_second)) =
                    scan_markdown_label(&body_without_defs, after_first)
            {
                let lookup = if ref_id.trim().is_empty() {
                    normalize_ref_label(&label)
                } else {
                    normalize_ref_label(&ref_id)
                };
                if let Some(target_url) = defs.get(&lookup) {
                    used_keys.insert(lookup);
                    let opt_label = Some(label.trim().to_owned()).filter(|s| !s.is_empty());
                    results.push((target_url.clone(), opt_label));
                    i = after_second;
                    continue;
                }
            } else {
                let lookup = normalize_ref_label(&label);
                if let Some(target_url) = defs.get(&lookup) {
                    used_keys.insert(lookup);
                    let opt_label = Some(label.trim().to_owned()).filter(|s| !s.is_empty());
                    results.push((target_url.clone(), opt_label));
                    i = after_first;
                    continue;
                }
            }
        }
        i = i.saturating_add(1);
    }

    for (key, url) in &defs {
        if !used_keys.contains(key) {
            results.push((url.clone(), Some(key.clone())));
        }
    }

    (results, body_without_defs)
}

fn normalize_ref_label(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn strip_markdown_title(dest: &str) -> String {
    let trimmed = dest.trim();
    if let Some(ws_idx) = trimmed.find(char::is_whitespace) {
        trimmed.get(..ws_idx).unwrap_or(trimmed).to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn extract_bare_urls(input: &str) -> Vec<String> {
    static BARE_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(&BARE_URL_RE, r#"https?://[^\s<>'"`]+"#) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        let cleaned = trim_balanced_url(m.as_str());
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

pub fn trim_balanced_url(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(last) = s.chars().last() {
        let should_trim = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"' | '`' | '>' => true,
            ')' => count_char(s, ')') > count_char(s, '('),
            ']' => count_char(s, ']') > count_char(s, '['),
            '}' => count_char(s, '}') > count_char(s, '{'),
            _ => false,
        };
        if !should_trim {
            break;
        }
        let next_len = s.len().saturating_sub(last.len_utf8());
        s = s.get(..next_len).unwrap_or("");
    }
    s.to_owned()
}

fn count_char(s: &str, needle: char) -> usize {
    s.chars().filter(|&c| c == needle).count()
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn resolve_http_url(raw: &str, base_url: Option<&Url>) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Url::parse(trimmed).ok()?
    } else if let Some(base) = base_url {
        base.join(trimmed).ok()?
    } else {
        return None;
    };

    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Some(parsed)
    } else {
        None
    }
}

fn infer_filename_hint(url: &Url, title: Option<&str>) -> Option<String> {
    if let Some(seg) = url
        .path_segments()
        .and_then(|mut segs| segs.next_back())
        .filter(|s| !s.is_empty() && s.contains('.'))
    {
        return Some(seg.to_owned());
    }
    title
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .map(ToOwned::to_owned)
}

pub struct ConnectionExtractor;

impl ConnectionExtractor {
    pub fn extract(
        connection_info: Option<&str>,
        description: &str,
    ) -> Vec<ExtractedConnection> {
        let mut all: Vec<ExtractedConnection> = Vec::new();

        if let Some(conn_field) = connection_info {
            extract_from_segment(
                conn_field,
                ConnProvenance::ExplicitConnectionField,
                true,
                &mut all,
            );
        }

        let (code_segments, prose_segments) = split_code_and_prose(description);
        for seg in code_segments {
            let single_token = !seg.trim().contains(char::is_whitespace);
            extract_from_segment(&seg, ConnProvenance::CodeBlock, single_token, &mut all);
        }
        for seg in prose_segments {
            extract_from_segment(&seg, ConnProvenance::DescriptionText, false, &mut all);
        }

        dedup_connections(all)
    }

    pub fn extract_from_text(text: &str) -> Vec<ExtractedConnection> {
        Self::extract(None, text)
    }
}

fn split_code_and_prose(text: &str) -> (Vec<String>, Vec<String>) {
    let mut code = Vec::new();
    let mut prose = Vec::new();
    let mut current_prose = String::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let at_line_start = i == 0 || bytes.get(i.saturating_sub(1)) == Some(&b'\n');
        if at_line_start
            && let Some(end) = match_fenced_code_block(text, i) {
                if !current_prose.trim().is_empty() {
                    prose.push(std::mem::take(&mut current_prose));
                }
                if let Some(block) = text.get(i..end) {
                    code.push(block.to_owned());
                }
                i = end;
                continue;
            }
        if bytes.get(i) == Some(&b'`')
            && let Some(end) = match_inline_code(text, i) {
                if !current_prose.trim().is_empty() {
                    prose.push(std::mem::take(&mut current_prose));
                }
                if let Some(span) = text.get(i..end) {
                    let inner = span.trim_matches('`').trim();
                    if !inner.is_empty() {
                        code.push(inner.to_owned());
                    }
                }
                i = end;
                continue;
            }
        if let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) {
            current_prose.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if !current_prose.trim().is_empty() {
        prose.push(current_prose);
    }

    (code, prose)
}

fn extract_from_segment(
    text: &str,
    provenance: ConnProvenance,
    allow_bare_host_port: bool,
    out: &mut Vec<ExtractedConnection>,
) {
    let before = out.len();
    extract_nc_connections(text, provenance, out);
    extract_socat_connections(text, provenance, out);
    extract_openssl_connections(text, provenance, out);
    extract_ssh_connections(text, provenance, out);
    extract_http_connections(text, provenance, out);

    if allow_bare_host_port && out.len() == before {
        extract_bare_host_port(text, provenance, out);
    }
}

fn extract_nc_connections(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    static NC_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(
        &NC_RE,
        r"(?i)\b(?:nc|ncat|netcat)\s+((?:-[a-zA-Z0-9-]+(?:\s+[^\s;|&]+)?\s+)*)([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\])(?:\s+|:)([0-9]{1,5})\b",
    ) else {
        return;
    };

    for caps in re.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(host_m) = caps.get(2) else {
            continue;
        };
        let Some(port_m) = caps.get(3) else {
            continue;
        };
        let host = host_m.as_str().trim_matches(['[', ']']);
        let Ok(port) = port_m.as_str().parse::<u16>() else {
            continue;
        };
        if port == 0 || !is_plausible_host(host) {
            continue;
        }
        out.push(ExtractedConnection {
            proto: ConnProto::Nc,
            host: host.to_owned(),
            port: Some(port),
            user: None,
            url: None,
            raw_command: full.as_str().trim().to_owned(),
            provenance,
        });
    }
}

fn extract_socat_connections(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    static SOCAT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(
        &SOCAT_RE,
        r"(?i)\bsocat\b[^\n;|&]*?\b(?:TCP|TCP4|TCP6|TCP-CONNECT|TCP4-CONNECT|TCP6-CONNECT|UDP|UDP4|UDP6|UDP-CONNECT|UDP4-CONNECT|UDP6-CONNECT|TLS|TLS-CONNECT|OPENSSL|OPENSSL-CONNECT|SSL):([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})\b[^\n;|&]*",
    ) else {
        return;
    };

    for caps in re.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(host_m) = caps.get(1) else {
            continue;
        };
        let Some(port_m) = caps.get(2) else {
            continue;
        };
        let host = host_m.as_str().trim_matches(['[', ']']);
        let Ok(port) = port_m.as_str().parse::<u16>() else {
            continue;
        };
        if port == 0 || !is_plausible_host(host) {
            continue;
        }
        out.push(ExtractedConnection {
            proto: ConnProto::Socat,
            host: host.to_owned(),
            port: Some(port),
            user: None,
            url: None,
            raw_command: full.as_str().trim().to_owned(),
            provenance,
        });
    }
}

fn extract_openssl_connections(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    static OPENSSL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(
        &OPENSSL_RE,
        r"(?i)\bopenssl\s+s_client\b[^\n;|&]*?-connect(?:=|\s+)([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})\b[^\n;|&]*",
    ) else {
        return;
    };

    for caps in re.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(host_m) = caps.get(1) else {
            continue;
        };
        let Some(port_m) = caps.get(2) else {
            continue;
        };
        let host = host_m.as_str().trim_matches(['[', ']']);
        let Ok(port) = port_m.as_str().parse::<u16>() else {
            continue;
        };
        if port == 0 || !is_plausible_host(host) {
            continue;
        }
        out.push(ExtractedConnection {
            proto: ConnProto::Openssl,
            host: host.to_owned(),
            port: Some(port),
            user: None,
            url: None,
            raw_command: full.as_str().trim().to_owned(),
            provenance,
        });
    }
}

fn extract_ssh_connections(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    static SSH_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(url_re) = compile_regex(&SSH_URL_RE, r"(?i)\bssh://[^\s<>'`\x22;|&)]+") {
        for m in url_re.find_iter(text) {
            let raw = m
                .as_str()
                .trim_end_matches([',', '.', ';', ')', ']', '"', '\'']);
            if let Ok(parsed) = Url::parse(raw)
                && parsed.scheme().eq_ignore_ascii_case("ssh")
                && let Some(h) = parsed.host_str()
            {
                let clean_host = h.trim_matches(['[', ']']);
                if is_strict_ssh_host(clean_host) {
                    let user = Some(parsed.username().to_owned()).filter(|u| !u.is_empty());
                    let port = parsed.port().unwrap_or(22);
                    out.push(ExtractedConnection {
                        proto: ConnProto::Ssh,
                        host: clean_host.to_owned(),
                        port: Some(port),
                        user,
                        url: Some(parsed.as_str().to_owned()),
                        raw_command: raw.to_owned(),
                        provenance,
                    });
                }
            }
        }
    }

    static SSH_LINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(&SSH_LINE_RE, r"(?i)\bssh\s+([^\n;|&`]+)") else {
        return;
    };

    for caps in re.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(args_m) = caps.get(1) else {
            continue;
        };
        let tokens: Vec<&str> = args_m.as_str().split_whitespace().collect();
        let mut idx = 0usize;
        let mut port: Option<u16> = None;
        let mut user: Option<String> = None;
        let mut host: Option<String> = None;
        let mut has_strong_flag = false;

        while let Some(&raw_tok) = tokens.get(idx) {
            let tok = raw_tok.trim_matches([',', '.', ';', ')', ']', '"', '\'']);
            if tok == "-p" {
                if let Some(&port_tok) = tokens.get(idx + 1) {
                    let cleaned = port_tok.trim_matches([',', '.', ';', ')', ']', '"', '\'']);
                    if let Ok(p) = cleaned.parse::<u16>()
                        && p > 0 {
                            port = Some(p);
                            has_strong_flag = true;
                        }
                    idx += 2;
                    continue;
                }
            } else if let Some(rest) = tok.strip_prefix("-p") {
                if !rest.is_empty() {
                    if let Ok(p) = rest.parse::<u16>()
                        && p > 0 {
                            port = Some(p);
                            has_strong_flag = true;
                        }
                    idx += 1;
                    continue;
                }
            } else if tok == "-l" {
                if let Some(&user_tok) = tokens.get(idx + 1) {
                    user = Some(user_tok.to_owned());
                    has_strong_flag = true;
                    idx += 2;
                    continue;
                }
            } else if let Some(rest) = tok.strip_prefix("-l")
                && !rest.is_empty()
            {
                user = Some(rest.to_owned());
                has_strong_flag = true;
                idx += 1;
                continue;
            } else if matches!(tok, "-i" | "-o" | "-L" | "-R" | "-D" | "-J" | "-F" | "-c" | "-b" | "-W") {
                has_strong_flag = true;
                idx += 2;
                continue;
            } else if tok.len() > 2
                && matches!(
                    tok.get(..2),
                    Some("-i" | "-o" | "-L" | "-R" | "-D" | "-J" | "-F" | "-c" | "-b" | "-W")
                )
            {
                has_strong_flag = true;
                idx += 1;
                continue;
            } else if tok.starts_with('-') {
                idx += 1;
                continue;
            } else if host.is_none() {
                if tok.to_ascii_lowercase().starts_with("ssh://")
                    && let Ok(parsed) = Url::parse(tok)
                    && let Some(h) = parsed.host_str()
                {
                    let clean_host = h.trim_matches(['[', ']']);
                    if is_strict_ssh_host(clean_host) {
                        if user.is_none() && !parsed.username().is_empty() {
                            user = Some(parsed.username().to_owned());
                        }
                        if port.is_none() {
                            port = parsed.port();
                        }
                        host = Some(clean_host.to_owned());
                        has_strong_flag = true;
                        idx += 1;
                        continue;
                    }
                }
                if let Some((u, h)) = tok.split_once('@') {
                    if !u.is_empty()
                        && u.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                        && is_strict_ssh_host(h)
                    {
                        user = Some(u.to_owned());
                        host = Some(h.trim_matches(['[', ']']).to_owned());
                        has_strong_flag = true;
                    } else {
                        break;
                    }
                } else if is_strict_ssh_host(tok) {
                    host = Some(tok.trim_matches(['[', ']']).to_owned());
                } else {
                    break;
                }
            }
            idx += 1;
        }

        if let Some(h) = host
            && has_strong_flag {
                out.push(ExtractedConnection {
                    proto: ConnProto::Ssh,
                    host: h,
                    port: Some(port.unwrap_or(22)),
                    user,
                    url: None,
                    raw_command: full.as_str().trim().to_owned(),
                    provenance,
                });
            }
    }
}

fn is_strict_ssh_host(raw: &str) -> bool {
    let candidate = raw.trim_matches(['[', ']']);
    let lower = candidate.to_ascii_lowercase();
    if lower.is_empty() || SSH_HOST_STOPWORDS.contains(&lower.as_str()) {
        return false;
    }
    if lower == "localhost" || candidate.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_plausible_domain(candidate)
}

fn is_plausible_host(raw: &str) -> bool {
    let candidate = raw.trim_matches(['[', ']']);
    if candidate.is_empty() || candidate.len() > 253 {
        return false;
    }
    if candidate.eq_ignore_ascii_case("localhost") || candidate.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_plausible_domain(candidate)
}

fn is_plausible_domain(candidate: &str) -> bool {
    if !candidate.contains('.') || candidate.starts_with('.') || candidate.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = candidate.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn extract_http_connections(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    for raw_url in extract_bare_urls(text) {
        let decoded = decode_basic_entities(&raw_url);
        let Ok(parsed) = Url::parse(&decoded) else {
            continue;
        };
        let proto = match parsed.scheme() {
            "http" => ConnProto::Http,
            "https" => ConnProto::Https,
            _ => continue,
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        if is_non_challenge_http_host(host) {
            continue;
        }
        if is_known_file_extension(parsed.path()) {
            continue;
        }
        let port = parsed.port_or_known_default();
        out.push(ExtractedConnection {
            proto,
            host: host.to_ascii_lowercase(),
            port,
            user: None,
            url: Some(parsed.as_str().to_owned()),
            raw_command: parsed.as_str().to_owned(),
            provenance,
        });
    }
}

fn extract_bare_host_port(
    text: &str,
    provenance: ConnProvenance,
    out: &mut Vec<ExtractedConnection>,
) {
    static HOST_PORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = compile_regex(
        &HOST_PORT_RE,
        r#"(?:^|[\s(,`'"<])(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+|localhost):([0-9]{1,5})\b"#,
    ) else {
        return;
    };
    for caps in re.captures_iter(text) {
        let Some(host_m) = caps.get(1) else {
            continue;
        };
        let Some(port_m) = caps.get(2) else {
            continue;
        };
        let host = host_m.as_str().trim_matches(['[', ']']);
        let Ok(port) = port_m.as_str().parse::<u16>() else {
            continue;
        };
        if port == 0 || !is_plausible_host(host) {
            continue;
        }
        out.push(ExtractedConnection {
            proto: ConnProto::Nc,
            host: host.to_owned(),
            port: Some(port),
            user: None,
            url: None,
            raw_command: format!("nc {host} {port}"),
            provenance,
        });
    }
}

fn is_non_challenge_http_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    NON_CHALLENGE_HTTP_DOMAINS
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
}

fn dedup_connections(items: Vec<ExtractedConnection>) -> Vec<ExtractedConnection> {
    let mut best: Vec<ExtractedConnection> = Vec::new();
    let mut index: HashMap<(ConnProto, String, Option<u16>, Option<String>), usize> =
        HashMap::new();

    for conn in items {
        let key = (
            conn.proto,
            conn.host.to_ascii_lowercase(),
            conn.port,
            conn.url.clone(),
        );
        if let Some(&idx) = index.get(&key) {
            if let Some(existing) = best.get_mut(idx)
                && conn.provenance < existing.provenance {
                    *existing = conn;
                }
        } else {
            let idx = best.len();
            index.insert(key, idx);
            best.push(conn);
        }
    }

    best
}

fn compile_regex(slot: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    slot.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_to_markdown_preserves_math_and_c_headers_verbatim() {
        let math = "Given 0 < x < p and a < b && b > c, recover x.";
        assert_eq!(html_to_markdown(math), math);

        let c_code = "#include <stdio.h>\nint main() { return 0; }";
        assert_eq!(html_to_markdown(c_code), c_code);

        let generics = "Implement Vec<u8> and Result<T, E> for <flag>.";
        assert_eq!(html_to_markdown(generics), generics);
    }

    #[test]
    fn html_to_markdown_protects_code_fences_inline_code_and_latex() {
        let mixed = "<p>Solve for $0 < x < p$ using `a < b`.</p>\n```c\n#include <stdio.h>\nint main() { return 0; }\n```\n<p>Also check $$\\sum_{i=0}^{n} x_i < p$$.</p>";
        let md = html_to_markdown(mixed);
        assert!(md.contains("$0 < x < p$"));
        assert!(md.contains("`a < b`"));
        assert!(md.contains("#include <stdio.h>"));
        assert!(md.contains("$$\\sum_{i=0}^{n} x_i < p$$"));
        assert!(!md.contains("<p>"));

        let html_with_math = "<p>Solve 0 < x < p</p>";
        let md_math = html_to_markdown(html_with_math);
        assert!(md_math.contains("0 < x < p"));
    }

    #[test]
    fn link_extractor_entity_safe_no_amp_duplicates_and_balanced_delims() {
        let html = r#"<p>Download <a href="https://ctf.example/dl?id=7&amp;token=abc">dist.zip</a></p>
Check [wiki](https://en.wikipedia.org/wiki/RSA_(cryptosystem)) and (https://drive.google.com/file/d/1AbCdEf/view?usp=sharing)."#;
        let links = LinkExtractor::extract_with_default_registry(html, None);

        let dl_links: Vec<&ExtractedLink> = links
            .iter()
            .filter(|l| l.url.contains("ctf.example/dl"))
            .collect();
        assert_eq!(dl_links.len(), 1);
        assert_eq!(
            dl_links.first().map(|l| l.url.as_str()),
            Some("https://ctf.example/dl?id=7&token=abc")
        );
        assert!(!links.iter().any(|l| l.url.contains("&amp;")));

        assert!(links
            .iter()
            .any(|l| l.url == "https://en.wikipedia.org/wiki/RSA_(cryptosystem)"));

        let gd = links.iter().find(|l| l.provider_key == "gdrive");
        assert!(gd.is_some());
        assert_eq!(
            gd.map(|l| l.url.as_str()),
            Some("https://drive.google.com/file/d/1AbCdEf/view?usp=sharing")
        );
    }

    #[test]
    fn connection_extractor_parses_all_protocols_and_rejects_ssh_prose() {
        let desc = "You need an ssh key to enter the ssh server.\n\
            Connect with `nc -v pwn.ctf.org 1337` or `socat -,raw,echo=0 TCP:socat.ctf.org:4444`.\n\
            TLS target: `openssl s_client -connect tls.ctf.org:8443`.\n\
            Real SSH: `ssh ctf@ssh.ctf.org -p 2222`.\n\
            Web target: https://web.ctf.org:5000/login\n\
            Attachment: https://web.ctf.org/files/dist.tar.gz\n\
            Mirror: https://drive.google.com/file/d/abc/view";

        let conns = ConnectionExtractor::extract(Some("nc explicit.ctf.org 9001"), desc);

        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Nc
                && c.host == "explicit.ctf.org"
                && c.port == Some(9001)
                && c.provenance == ConnProvenance::ExplicitConnectionField
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Nc
                && c.host == "pwn.ctf.org"
                && c.port == Some(1337)
                && c.provenance == ConnProvenance::CodeBlock
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Socat && c.host == "socat.ctf.org" && c.port == Some(4444)
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Openssl && c.host == "tls.ctf.org" && c.port == Some(8443)
        }));

        let ssh_conns: Vec<&ExtractedConnection> = conns
            .iter()
            .filter(|c| c.proto == ConnProto::Ssh)
            .collect();
        assert_eq!(ssh_conns.len(), 1);
        assert_eq!(ssh_conns.first().map(|c| c.host.as_str()), Some("ssh.ctf.org"));
        assert_eq!(ssh_conns.first().and_then(|c| c.port), Some(2222));
        assert_eq!(
            ssh_conns.first().and_then(|c| c.user.as_deref()),
            Some("ctf")
        );

        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Https && c.host == "web.ctf.org" && c.port == Some(5000)
        }));
        assert!(!conns.iter().any(|c| c.raw_command.contains("dist.tar.gz")));
        assert!(!conns.iter().any(|c| c.host.contains("drive.google.com")));
    }

    #[test]
    fn crlf_paragraph_breaks_stop_inline_code_and_latex_spans() {
        let crlf_code = "Unclosed `tick\r\n\r\n<p>Second `para`</p>";
        assert!(match_inline_code(crlf_code, 9).is_none());
        let md_code = html_to_markdown(crlf_code);
        assert!(!md_code.contains("<p>"));
        assert!(md_code.contains("`para`"));

        let crlf_latex = "Price $5\r\n\r\n<p>And $10</p>";
        assert!(match_inline_latex(crlf_latex, 6).is_none());
        let md_latex = html_to_markdown(crlf_latex);
        assert!(!md_latex.contains("<p>"));
    }

    #[test]
    fn link_extractor_masks_fenced_and_inline_code_before_html_extraction() {
        let desc = concat!(
            "Example HTML snippet:\r\n",
            "```html\r\n",
            "<a href=\"https://evil.example/fake_fence.zip\">fake</a>\r\n",
            "<img src=\"https://evil.example/fake_img.png\">\r\n",
            "```\r\n",
            "Inline example: `<a href=\"https://evil.example/fake_inline.zip\">inline</a>` ",
            "and `https://evil.example/fake_bare.tar.gz` and `[md](https://evil.example/fake_md.zip)`.\r\n",
            "Real download: <a href=\"https://ctf.example/files/real.zip\">real.zip</a>\r\n",
            "And markdown: [backup](https://ctf.example/files/backup.tar.gz)"
        );

        let links = LinkExtractor::extract_with_default_registry(desc, None);
        assert!(!links.iter().any(|l| l.url.contains("evil.example")));
        assert!(links.iter().any(|l| l.url == "https://ctf.example/files/real.zip"));
        assert!(links.iter().any(|l| l.url == "https://ctf.example/files/backup.tar.gz"));
    }

    #[test]
    fn extract_handles_angle_markdown_refs_socat_tls_ssh_attached_and_ipv6() {
        let desc = concat!(
            "Download [chall](<https://ctf.example/files/my chall.zip>) and [ref file][r1].\n",
            "[r1]: https://ctf.example/files/ref_dist.tar.zst\n",
            "Connect via `socat - TCP-CONNECT:socat2.ctf.org:5555` or `socat -,raw TLS:tls2.ctf.org:4443`.\n",
            "SSH: `ssh -p2222 -lctf -i/tmp/k ssh2.ctf.org` or `ssh://player@ssh3.ctf.org:2200`.\n",
            "IPv6: `nc [2001:db8::1] 1337` and `[::1]:31337`.\n"
        );
        let links = LinkExtractor::extract_with_default_registry(desc, None);
        assert!(
            links
                .iter()
                .any(|l| l.url == "https://ctf.example/files/my%20chall.zip")
        );
        assert!(
            links
                .iter()
                .any(|l| l.url == "https://ctf.example/files/ref_dist.tar.zst")
        );

        let conns = ConnectionExtractor::extract(None, desc);
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Socat && c.host == "socat2.ctf.org" && c.port == Some(5555)
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Socat && c.host == "tls2.ctf.org" && c.port == Some(4443)
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Ssh
                && c.host == "ssh2.ctf.org"
                && c.port == Some(2222)
                && c.user.as_deref() == Some("ctf")
        }));
        assert!(conns.iter().any(|c| {
            c.proto == ConnProto::Ssh
                && c.host == "ssh3.ctf.org"
                && c.port == Some(2200)
                && c.user.as_deref() == Some("player")
        }));
        assert!(conns.iter().any(|c| {
            c.host == "2001:db8::1" && c.port == Some(1337)
        }));
        assert!(conns.iter().any(|c| {
            c.host == "::1" && c.port == Some(31337)
        }));
    }
}

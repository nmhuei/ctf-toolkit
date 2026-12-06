use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use ctf_core::models::{ContainerTriage, CryptoTriage, WebTriage};
use regex::Regex;

use super::binary::detect_glibc_hint;
use super::engine::{FileTriageOutcome, merge_container, merge_crypto, merge_web};

const MAX_HOST_LIBC_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONFIG_SUMMARY_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedLibc {
    Musl,
    Glibc(u32, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeTopSection {
    None,
    Services,
    Networks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeSubSection {
    None,
    Ports,
    Environment,
    Links,
    DependsOn,
    Networks,
    Dns,
    ExtraHosts,
}

pub(super) fn is_text_inspectable(rel_path: &str, header: &[u8]) -> bool {
    let file_name = rel_path
        .rsplit(['/', '!'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();

    let name_match = is_dockerfile_name(&file_name)
        || is_compose_name(&file_name)
        || file_name == "package.json"
        || file_name == "requirements.txt"
        || file_name == "pyproject.toml"
        || file_name == "gemfile"
        || file_name == "composer.json"
        || file_name == "go.mod"
        || file_name == "cargo.toml"
        || file_name == "pom.xml"
        || file_name == "nginx.conf"
        || file_name == "caddyfile"
        || file_name.ends_with(".py")
        || file_name.ends_with(".sage")
        || file_name.ends_with(".js")
        || file_name.ends_with(".ts")
        || file_name.ends_with(".mjs")
        || file_name.ends_with(".cjs")
        || file_name.ends_with(".php")
        || file_name.ends_with(".go")
        || file_name.ends_with(".rs")
        || file_name.ends_with(".rb")
        || file_name.ends_with(".java")
        || file_name.ends_with(".c")
        || file_name.ends_with(".cpp")
        || file_name.ends_with(".h")
        || file_name.ends_with(".txt")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".pub")
        || file_name.ends_with(".crt")
        || file_name.ends_with(".cer")
        || file_name.ends_with(".key")
        || file_name.ends_with(".sql")
        || file_name.ends_with(".yml")
        || file_name.ends_with(".yaml")
        || file_name.ends_with(".toml")
        || file_name.ends_with(".json")
        || file_name.ends_with(".html")
        || file_name.ends_with(".htm")
        || file_name.ends_with(".conf")
        || file_name.ends_with(".cfg")
        || file_name.ends_with(".ini")
        || file_name.ends_with(".ejs")
        || file_name.ends_with(".hbs")
        || file_name.ends_with(".pug")
        || file_name.ends_with(".jinja")
        || file_name.ends_with(".jinja2")
        || file_name.ends_with(".xml")
        || file_name.ends_with(".svg")
        || file_name.ends_with(".sh")
        || file_name.ends_with(".tf")
        || file_name.ends_with(".tfvars")
        || file_name.ends_with(".sol")
        || file_name.ends_with(".vy")
        || file_name.ends_with(".qasm")
        || file_name.ends_with(".smt2")
        || file_name.ends_with(".proto")
        || file_name.ends_with(".csv");

    if !name_match {
        return false;
    }

    let sample = header.get(..header.len().min(512)).unwrap_or(header);
    !sample.contains(&0)
}

fn is_dockerfile_name(file_name: &str) -> bool {
    file_name == "dockerfile"
        || file_name.starts_with("dockerfile.")
        || file_name.ends_with(".dockerfile")
}

fn is_compose_name(file_name: &str) -> bool {
    file_name == "docker-compose.yml"
        || file_name == "docker-compose.yaml"
        || file_name == "compose.yml"
        || file_name == "compose.yaml"
        || file_name == "podman-compose.yml"
        || file_name == "podman-compose.yaml"
        || ((file_name.starts_with("docker-compose.")
            || file_name.starts_with("compose.")
            || file_name.starts_with("podman-compose."))
            && (file_name.ends_with(".yml") || file_name.ends_with(".yaml")))
}

pub(super) fn inspect_text_content(rel_path: &str, bytes: &[u8], outcome: &mut FileTriageOutcome) {
    let text = String::from_utf8_lossy(bytes);
    let file_name = rel_path
        .rsplit(['/', '!'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();

    if is_dockerfile_name(&file_name) {
        let c = parse_dockerfile(&text);
        if let Some(existing) = outcome.container.as_mut() {
            merge_container(existing, c);
        } else {
            outcome.container = Some(c);
        }
    }

    if is_compose_name(&file_name) {
        let c = parse_compose(&text);
        if let Some(existing) = outcome.container.as_mut() {
            merge_container(existing, c);
        } else {
            outcome.container = Some(c);
        }
    }

    if let Some((w, web_signals)) = parse_web_signals(rel_path, &file_name, &text) {
        outcome.signals.extend(web_signals);
        if let Some(existing) = outcome.web.as_mut() {
            merge_web(existing, w);
        } else {
            outcome.web = Some(w);
        }
    }

    if let Some(cr) = parse_crypto_signals(rel_path, &file_name, &text) {
        if let Some(existing) = outcome.crypto.as_mut() {
            merge_crypto(existing, cr);
        } else {
            outcome.crypto = Some(cr);
        }
    }
}

pub fn infer_libc_from_image(image: &str) -> Option<String> {
    let trimmed = image.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return None;
    }
    let without_digest = trimmed.split('@').next().unwrap_or(trimmed).trim();
    let lower = without_digest.to_ascii_lowercase();

    let last_slash = lower.rfind('/');
    let last_colon = lower.rfind(':');
    let (repo_full, tag) = match (last_colon, last_slash) {
        (Some(c), Some(s)) if c > s => (
            lower.get(..c).unwrap_or(""),
            lower.get(c.saturating_add(1)..).unwrap_or(""),
        ),
        (Some(c), None) => (
            lower.get(..c).unwrap_or(""),
            lower.get(c.saturating_add(1)..).unwrap_or(""),
        ),
        _ => (lower.as_str(), ""),
    };
    let repo_leaf = repo_full.rsplit('/').next().unwrap_or(repo_full);

    if repo_leaf == "alpine" || tag_has_alpine(tag) {
        return Some(String::from("musl"));
    }

    if repo_leaf == "ubuntu" {
        if tag_matches_prefix(tag, "24.04") || tag_has_token(tag, "noble") {
            return Some(String::from("glibc 2.39"));
        }
        if tag_matches_prefix(tag, "22.04") || tag_has_token(tag, "jammy") {
            return Some(String::from("glibc 2.35"));
        }
        if tag_matches_prefix(tag, "20.04") || tag_has_token(tag, "focal") {
            return Some(String::from("glibc 2.31"));
        }
        if tag_matches_prefix(tag, "18.04") || tag_has_token(tag, "bionic") {
            return Some(String::from("glibc 2.27"));
        }
        if tag_matches_prefix(tag, "16.04") || tag_has_token(tag, "xenial") {
            return Some(String::from("glibc 2.23"));
        }
    }

    if repo_leaf == "debian" {
        if tag_matches_prefix(tag, "13") || tag_has_token(tag, "trixie") {
            return Some(String::from("glibc 2.41"));
        }
        if tag_matches_prefix(tag, "12") || tag_has_token(tag, "bookworm") {
            return Some(String::from("glibc 2.36"));
        }
        if tag_matches_prefix(tag, "11") || tag_has_token(tag, "bullseye") {
            return Some(String::from("glibc 2.31"));
        }
        if tag_matches_prefix(tag, "10") || tag_has_token(tag, "buster") {
            return Some(String::from("glibc 2.28"));
        }
    }

    if tag_has_token(tag, "trixie") {
        return Some(String::from("glibc 2.41"));
    }
    if tag_has_token(tag, "bookworm") {
        return Some(String::from("glibc 2.36"));
    }
    if tag_has_token(tag, "bullseye") {
        return Some(String::from("glibc 2.31"));
    }
    if tag_has_token(tag, "buster") {
        return Some(String::from("glibc 2.28"));
    }
    if tag_has_token(tag, "noble") {
        return Some(String::from("glibc 2.39"));
    }
    if tag_has_token(tag, "jammy") {
        return Some(String::from("glibc 2.35"));
    }
    if tag_has_token(tag, "focal") {
        return Some(String::from("glibc 2.31"));
    }
    if tag_has_token(tag, "bionic") {
        return Some(String::from("glibc 2.27"));
    }

    None
}

fn tag_matches_prefix(tag: &str, prefix: &str) -> bool {
    if tag == prefix {
        return true;
    }
    if let Some(rest) = tag.strip_prefix(prefix) {
        rest.starts_with('-') || rest.starts_with('.') || rest.starts_with('_')
    } else {
        false
    }
}

fn tag_has_token(tag: &str, needle: &str) -> bool {
    tag.split(['-', '_', '.']).any(|tok| tok == needle)
}

fn tag_has_alpine(tag: &str) -> bool {
    tag.split(['-', '_']).any(|tok| {
        tok == "alpine"
            || tok
                .strip_prefix("alpine")
                .is_some_and(|rest| rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    })
}

pub fn detect_host_libc() -> Option<String> {
    static HOST_LIBC: OnceLock<Option<String>> = OnceLock::new();
    HOST_LIBC.get_or_init(detect_host_libc_uncached).clone()
}

fn detect_host_libc_uncached() -> Option<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let mut libc_candidates: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();

    for line in maps.lines() {
        let Some(path_start) = line.find('/') else {
            continue;
        };
        let raw_path = line.get(path_start..).unwrap_or("").trim();
        let clean_path = raw_path
            .strip_suffix(" (deleted)")
            .unwrap_or(raw_path)
            .trim();
        if clean_path.is_empty() {
            continue;
        }
        let file_name = clean_path.rsplit('/').next().unwrap_or("");
        let lower = file_name.to_ascii_lowercase();
        if lower.starts_with("ld-musl") || lower.contains("libc.musl") {
            return Some(String::from("musl"));
        }
        if (lower == "libc.so.6"
            || lower.starts_with("libc.so.")
            || (lower.starts_with("libc-2.") && lower.contains(".so")))
            && seen.insert(clean_path.to_owned())
        {
            libc_candidates.push(clean_path.to_owned());
        }
    }

    for candidate in libc_candidates {
        if let Some(ver) = parse_libc_version_from_filename(&candidate) {
            return Some(format!("glibc {ver}"));
        }
        let Ok(file) = File::open(&candidate) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_HOST_LIBC_READ_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if let Some(raw_ver) = detect_glibc_hint(&buf)
            && let Some(maj_min) = normalize_major_minor(&raw_ver)
        {
            return Some(format!("glibc {maj_min}"));
        }
    }

    None
}

fn parse_libc_version_from_filename(path: &str) -> Option<String> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let lower = file_name.to_ascii_lowercase();
    let rest = lower.strip_prefix("libc-")?;
    let ver_part = rest.strip_suffix(".so")?;
    normalize_major_minor(ver_part)
}

fn normalize_major_minor(raw: &str) -> Option<String> {
    let mut parts = raw.trim().split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next()?.parse::<u32>().ok()?;
    Some(format!("{maj}.{min}"))
}

fn parse_libc_kind(label: &str) -> Option<ParsedLibc> {
    let lower = label.trim().to_ascii_lowercase();
    if lower == "musl" || lower.starts_with("musl ") {
        return Some(ParsedLibc::Musl);
    }
    let ver_str = lower
        .strip_prefix("glibc")
        .map(str::trim)
        .unwrap_or(lower.as_str());
    let mut parts = ver_str.split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min_tok = parts.next()?;
    let min_digits: String = min_tok
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let min = min_digits.parse::<u32>().ok()?;
    Some(ParsedLibc::Glibc(maj, min))
}

pub(super) fn libc_versions_mismatch(container_libc: &str, host_libc: &str) -> bool {
    match (parse_libc_kind(container_libc), parse_libc_kind(host_libc)) {
        (Some(c), Some(h)) => c != h,
        _ => false,
    }
}

fn parse_dockerfile(text: &str) -> ContainerTriage {
    let mut info = ContainerTriage {
        has_dockerfile: true,
        ..ContainerTriage::default()
    };
    let mut stage_aliases: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        let upper = keyword.to_ascii_uppercase();
        if upper == "FROM" {
            let mut image_tok: Option<&str> = None;
            let mut alias_tok: Option<&str> = None;
            let mut saw_as = false;
            for tok in parts {
                if image_tok.is_none() {
                    if tok.starts_with("--") {
                        continue;
                    }
                    image_tok = Some(tok);
                } else if !saw_as {
                    if tok.eq_ignore_ascii_case("AS") {
                        saw_as = true;
                    }
                } else {
                    alias_tok = Some(tok);
                    break;
                }
            }
            if let Some(raw_img) = image_tok {
                let raw_lower = raw_img.to_ascii_lowercase();
                let resolved = stage_aliases
                    .get(&raw_lower)
                    .cloned()
                    .unwrap_or_else(|| raw_img.to_owned());
                if !stage_aliases.contains_key(&raw_lower) {
                    info.base_images.push(raw_img.to_owned());
                }
                if let Some(alias) = alias_tok {
                    stage_aliases.insert(alias.to_ascii_lowercase(), resolved.clone());
                }
                info.runtime_base_image = Some(resolved);
            }
        } else if upper == "EXPOSE" {
            for tok in parts {
                if tok.starts_with('#') {
                    break;
                }
                let port_str = tok.split('/').next().unwrap_or(tok);
                if let Ok(port) = port_str.parse::<u16>()
                    && port > 0
                {
                    info.exposed_ports.push(port);
                }
            }
        } else if upper == "ENV"
            && let Some(first) = parts.next()
        {
            let key = first.split('=').next().unwrap_or(first);
            if is_valid_env_key(key) {
                info.env_keys.push(key.to_owned());
            }
        }
    }

    info.inferred_libc = info
        .runtime_base_image
        .as_deref()
        .and_then(infer_libc_from_image);

    info
}

fn strip_yaml_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_is_ws = true;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_is_ws = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_is_ws = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_is_ws = false;
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                prev_is_ws = false;
            }
            '\'' => {
                in_single = true;
                prev_is_ws = false;
            }
            '#' if prev_is_ws => {
                return line.get(..idx).unwrap_or("").trim_end();
            }
            c => {
                prev_is_ws = c.is_ascii_whitespace();
            }
        }
    }
    line.trim_end()
}

fn parse_inline_yaml_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    inner
        .split(',')
        .map(|item| item.trim().trim_matches(['"', '\'']).to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_compose(text: &str) -> ContainerTriage {
    let mut info = ContainerTriage {
        has_compose: true,
        ..ContainerTriage::default()
    };

    let mut top_section = ComposeTopSection::None;
    let mut service_indent: Option<usize> = None;
    let mut top_network_indent: Option<usize> = None;
    let mut current_service: Option<String> = None;
    let mut sub_section = ComposeSubSection::None;
    let mut section_indent = 0usize;
    let mut sub_item_indent: Option<usize> = None;
    let mut in_aliases = false;
    let mut aliases_indent = 0usize;

    for raw_line in text.lines() {
        let stripped = strip_yaml_inline_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped.len().saturating_sub(stripped.trim_start().len());

        if indent == 0 {
            top_section = if trimmed == "services:" || trimmed.starts_with("services:") {
                ComposeTopSection::Services
            } else if trimmed == "networks:" || trimmed.starts_with("networks:") {
                ComposeTopSection::Networks
            } else {
                ComposeTopSection::None
            };
            service_indent = None;
            top_network_indent = None;
            current_service = None;
            sub_section = ComposeSubSection::None;
            sub_item_indent = None;
            in_aliases = false;
            continue;
        }

        if top_section == ComposeTopSection::Networks {
            if (top_network_indent.is_none() || top_network_indent == Some(indent))
                && let Some((key, _)) = trimmed.split_once(':')
            {
                let clean = key.trim().trim_matches(['"', '\'']);
                if !clean.is_empty() && !clean.contains(' ') {
                    top_network_indent = Some(indent);
                    info.networks.push(clean.to_owned());
                }
            }
            continue;
        }

        if top_section != ComposeTopSection::Services {
            continue;
        }

        if let Some(si) = service_indent
            && indent <= si
        {
            sub_section = ComposeSubSection::None;
            sub_item_indent = None;
            in_aliases = false;
        }

        if (service_indent.is_none() || service_indent == Some(indent))
            && let Some(name) = trimmed.strip_suffix(':')
        {
            let clean = name.trim().trim_matches(['"', '\'']);
            if !clean.is_empty() && !clean.contains(' ') {
                service_indent = Some(indent);
                current_service = Some(clean.to_owned());
                info.services.push(clean.to_owned());
                sub_section = ComposeSubSection::None;
                sub_item_indent = None;
                in_aliases = false;
                continue;
            }
        }

        if let Some(si) = service_indent
            && indent > si
            && (sub_section == ComposeSubSection::None
                || indent < section_indent
                || (indent == section_indent && !trimmed.starts_with('-')))
        {
            sub_section = ComposeSubSection::None;
            sub_item_indent = None;
            in_aliases = false;

            if let Some(img) = trimmed.strip_prefix("image:") {
                let val = img.trim().trim_matches(['"', '\'']);
                if !val.is_empty() {
                    info.base_images.push(val.to_owned());
                }
                continue;
            }
            if trimmed == "ports:" {
                sub_section = ComposeSubSection::Ports;
                section_indent = indent;
                continue;
            }
            if trimmed == "environment:" {
                sub_section = ComposeSubSection::Environment;
                section_indent = indent;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("links:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    sub_section = ComposeSubSection::Links;
                    section_indent = indent;
                } else {
                    for item in parse_inline_yaml_list(rest) {
                        push_service_link(&mut info.links, current_service.as_deref(), &item);
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("depends_on:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    sub_section = ComposeSubSection::DependsOn;
                    section_indent = indent;
                } else {
                    for item in parse_inline_yaml_list(rest) {
                        push_service_link(&mut info.links, current_service.as_deref(), &item);
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("networks:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    sub_section = ComposeSubSection::Networks;
                    section_indent = indent;
                } else {
                    for item in parse_inline_yaml_list(rest) {
                        info.networks.push(item);
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("dns:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    sub_section = ComposeSubSection::Dns;
                    section_indent = indent;
                } else if rest.starts_with('[') {
                    for item in parse_inline_yaml_list(rest) {
                        info.dns_servers.push(item);
                    }
                } else {
                    let clean = rest.trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        info.dns_servers.push(clean.to_owned());
                    }
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("extra_hosts:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    sub_section = ComposeSubSection::ExtraHosts;
                    section_indent = indent;
                } else {
                    for item in parse_inline_yaml_list(rest) {
                        info.extra_hosts.push(item);
                    }
                }
                continue;
            }
        }

        if indent < section_indent || (indent == section_indent && !trimmed.starts_with('-')) {
            sub_section = ComposeSubSection::None;
            sub_item_indent = None;
            in_aliases = false;
            continue;
        }

        match sub_section {
            ComposeSubSection::Ports => {
                extract_compose_ports(trimmed, &mut info.exposed_ports);
            }
            ComposeSubSection::Environment => {
                extract_compose_env_key(trimmed, &mut info.env_keys);
            }
            ComposeSubSection::Links => {
                if let Some(raw) = trimmed.strip_prefix('-') {
                    let clean = raw.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        push_service_link(&mut info.links, current_service.as_deref(), clean);
                    }
                }
            }
            ComposeSubSection::DependsOn => {
                if let Some(raw) = trimmed.strip_prefix('-') {
                    let clean = raw.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        push_service_link(&mut info.links, current_service.as_deref(), clean);
                    }
                } else if (sub_item_indent.is_none() || sub_item_indent == Some(indent))
                    && let Some((dep, _)) = trimmed.split_once(':')
                {
                    let clean = dep.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() && !clean.contains(' ') {
                        sub_item_indent = Some(indent);
                        push_service_link(&mut info.links, current_service.as_deref(), clean);
                    }
                }
            }
            ComposeSubSection::Networks => {
                if in_aliases {
                    if indent < aliases_indent
                        || (indent == aliases_indent && !trimmed.starts_with('-'))
                    {
                        in_aliases = false;
                    } else if let Some(raw) = trimmed.strip_prefix('-') {
                        let clean = raw.trim().trim_matches(['"', '\'']);
                        if !clean.is_empty() {
                            info.aliases.push(clean.to_owned());
                        }
                        continue;
                    }
                }
                if let Some(rest) = trimmed.strip_prefix("aliases:") {
                    let rest = rest.trim();
                    if rest.is_empty() {
                        in_aliases = true;
                        aliases_indent = indent;
                    } else {
                        for item in parse_inline_yaml_list(rest) {
                            info.aliases.push(item);
                        }
                    }
                } else if let Some(raw) = trimmed.strip_prefix('-') {
                    let clean = raw.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        info.networks.push(clean.to_owned());
                    }
                } else if (sub_item_indent.is_none() || sub_item_indent == Some(indent))
                    && let Some((net, _)) = trimmed.split_once(':')
                {
                    let clean = net.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() && !clean.contains(' ') {
                        sub_item_indent = Some(indent);
                        info.networks.push(clean.to_owned());
                    }
                }
            }
            ComposeSubSection::Dns => {
                if let Some(raw) = trimmed.strip_prefix('-') {
                    let clean = raw.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        info.dns_servers.push(clean.to_owned());
                    }
                }
            }
            ComposeSubSection::ExtraHosts => {
                if let Some(raw) = trimmed.strip_prefix('-') {
                    let clean = raw.trim().trim_matches(['"', '\'']);
                    if !clean.is_empty() {
                        info.extra_hosts.push(clean.to_owned());
                    }
                } else if let Some((host, ip)) = trimmed.split_once(':') {
                    let clean_h = host.trim().trim_matches(['"', '\'']);
                    let clean_ip = ip.trim().trim_matches(['"', '\'']);
                    if !clean_h.is_empty() && !clean_ip.is_empty() {
                        info.extra_hosts.push(format!("{clean_h}:{clean_ip}"));
                    }
                }
            }
            ComposeSubSection::None => {}
        }
    }

    info
}

fn push_service_link(links: &mut Vec<String>, current_service: Option<&str>, target: &str) {
    let clean_target = target.trim();
    if clean_target.is_empty() {
        return;
    }
    if let Some(svc) = current_service {
        links.push(format!("{svc}->{clean_target}"));
    } else {
        links.push(clean_target.to_owned());
    }
}

fn extract_compose_ports(trimmed: &str, ports: &mut Vec<u16>) {
    let without_dash = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();

    if let Some(rest) = without_dash
        .strip_prefix("published:")
        .or_else(|| without_dash.strip_prefix("target:"))
    {
        let cleaned = rest.trim().trim_matches(['"', '\'']);
        if let Ok(p) = cleaned.parse::<u16>()
            && p > 0
        {
            ports.push(p);
        }
        return;
    }

    let val = without_dash.trim_matches(['"', '\'']);
    let without_proto = val.split('/').next().unwrap_or(val);

    let segments: Vec<&str> = without_proto.split(':').collect();
    match segments.as_slice() {
        [single] => {
            if let Ok(p) = single.parse::<u16>()
                && p > 0
            {
                ports.push(p);
            }
        }
        [host_port, _container_port] => {
            if let Ok(p) = host_port.parse::<u16>()
                && p > 0
            {
                ports.push(p);
            }
        }
        [_, host_port, _container_port] => {
            if let Ok(p) = host_port.parse::<u16>()
                && p > 0
            {
                ports.push(p);
            }
        }
        _ => {}
    }
}

fn extract_compose_env_key(trimmed: &str, env_keys: &mut Vec<String>) {
    let cleaned = trimmed
        .strip_prefix('-')
        .unwrap_or(trimmed)
        .trim()
        .trim_matches(['"', '\'']);
    let key = cleaned
        .split(['=', ':'])
        .next()
        .unwrap_or("")
        .trim();
    if is_valid_env_key(key) {
        env_keys.push(key.to_owned());
    }
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
}

struct IndexedSignalMatcher {
    ac: AhoCorasick,
    labels: Vec<&'static str>,
    pattern_label_idx: Vec<usize>,
}

impl IndexedSignalMatcher {
    fn build(groups: &[(&'static str, &[&'static str])]) -> Option<Self> {
        let mut labels = Vec::with_capacity(groups.len());
        let mut patterns = Vec::new();
        let mut pattern_label_idx = Vec::new();
        for (label_idx, (label, markers)) in groups.iter().enumerate() {
            labels.push(*label);
            for marker in *markers {
                patterns.push(*marker);
                pattern_label_idx.push(label_idx);
            }
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .ok()?;
        Some(Self {
            ac,
            labels,
            pattern_label_idx,
        })
    }

    fn collect_matches(&self, text: &str, out: &mut Vec<String>) {
        let mut mask = 0u64;
        for m in self.ac.find_overlapping_iter(text.as_bytes()) {
            if let Some(&label_idx) = self.pattern_label_idx.get(m.pattern().as_usize())
                && label_idx < 64
            {
                mask |= 1u64 << label_idx;
            }
        }
        if mask == 0 {
            return;
        }
        for (idx, label) in self.labels.iter().enumerate() {
            if idx < 64 && (mask & (1u64 << idx)) != 0 {
                out.push((*label).to_owned());
            }
        }
    }
}

fn web_framework_matcher() -> Option<&'static IndexedSignalMatcher> {
    static MATCHER: OnceLock<Option<IndexedSignalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            IndexedSignalMatcher::build(&[
                ("flask", &["from flask import", "import flask", "\"flask\"", "flask=="]),
                ("fastapi", &["from fastapi import", "import fastapi", "fastapi("]),
                ("django", &["from django", "django.conf", "django=="]),
                (
                    "express",
                    &[
                        "require('express')",
                        "require(\"express\")",
                        "from 'express'",
                        "\"express\"",
                    ],
                ),
                ("nextjs", &["\"next\"", "next/server", "next/app"]),
                ("nestjs", &["@nestjs/core", "@nestjs/common"]),
                ("fastify", &["require('fastify')", "from 'fastify'", "\"fastify\""]),
                ("koa", &["require('koa')", "from 'koa'", "\"koa\""]),
                ("gin", &["github.com/gin-gonic/gin"]),
                ("echo", &["github.com/labstack/echo"]),
                ("fiber", &["github.com/gofiber/fiber"]),
                ("axum", &["use axum::", "axum ="]),
                ("actix-web", &["actix_web", "actix-web"]),
                ("laravel", &["illuminate\\http", "laravel/framework"]),
                ("spring-boot", &["org.springframework.boot", "spring-boot-starter"]),
                ("rails", &["rails::application", "gem 'rails'", "gem \"rails\""]),
                ("graphql", &["graphql", "apollo-server"]),
                ("nginx", &["proxy_pass", "server_name", "location /"]),
            ])
        })
        .as_ref()
}

fn dom_sink_matcher() -> Option<&'static IndexedSignalMatcher> {
    static MATCHER: OnceLock<Option<IndexedSignalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            IndexedSignalMatcher::build(&[
                ("innerHTML", &["innerhtml"]),
                ("outerHTML", &["outerhtml"]),
                ("srcdoc", &["srcdoc"]),
                ("insertAdjacentHTML", &["insertadjacenthtml"]),
                ("document.write", &["document.write"]),
                ("postMessage", &["postmessage"]),
                ("RegExp.escape", &["regexp.escape"]),
                ("DOMPurify", &["dompurify"]),
                ("dangerouslySetInnerHTML", &["dangerouslysetinnerhtml"]),
            ])
        })
        .as_ref()
}

fn bot_marker_matcher() -> Option<&'static IndexedSignalMatcher> {
    static MATCHER: OnceLock<Option<IndexedSignalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            IndexedSignalMatcher::build(&[
                ("normalizeUrl", &["normalizeurl", "normalize_url"]),
                ("HttpsOnlyMode", &["httpsonlymode"]),
                ("Fetch.enable", &["fetch.enable"]),
                ("RequestPaused", &["requestpaused"]),
                ("--ignore-certificate-errors", &["--ignore-certificate-errors"]),
            ])
        })
        .as_ref()
}

fn crypto_library_matcher() -> Option<&'static IndexedSignalMatcher> {
    static MATCHER: OnceLock<Option<IndexedSignalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            IndexedSignalMatcher::build(&[
                ("pycryptodome", &["from crypto.", "import crypto.", "pycryptodome"]),
                ("cryptography", &["from cryptography.", "import cryptography"]),
                ("sympy", &["import sympy", "from sympy"]),
                ("gmpy2", &["import gmpy2", "from gmpy2"]),
                ("z3", &["from z3 import", "import z3"]),
                ("sagemath", &["from sage.all", "polynomialring(", "ellipticcurve("]),
                ("ecdsa", &["import ecdsa", "from ecdsa"]),
            ])
        })
        .as_ref()
}

fn crypto_primitive_matcher() -> Option<&'static IndexedSignalMatcher> {
    static MATCHER: OnceLock<Option<IndexedSignalMatcher>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            IndexedSignalMatcher::build(&[
                (
                    "RSA",
                    &[
                        "getprime(",
                        "bytes_to_long",
                        "pkcs1_oaep",
                        "rsa.generate",
                        "pow(m, e, n)",
                        "pow(pt, e, n)",
                        "-----begin rsa",
                        "-----begin public key",
                    ],
                ),
                ("AES-ECB", &["mode_ecb", "aes-128-ecb", "aes-256-ecb"]),
                ("AES-CBC", &["mode_cbc", "aes-128-cbc", "aes-256-cbc"]),
                ("AES-GCM", &["mode_gcm", "aesgcm", "aes-256-gcm"]),
                ("AES-CTR", &["mode_ctr", "aes-128-ctr", "aes-256-ctr"]),
                ("AES", &["aes.new(", "crypto.cipher import aes", "from crypto.cipher"]),
                (
                    "ECC",
                    &["ellipticcurve(", "secp256k1", "nist256p", "p-256", "ecdsa", "ed25519"],
                ),
                (
                    "Lattice/LWE",
                    &[
                        "lll(",
                        "bkz(",
                        "babai",
                        "short_vectors",
                        "lwe",
                        "rlwe",
                        "coppersmith",
                        "small_roots(",
                    ],
                ),
                ("LFSR", &["lfsr", "berlekamp"]),
                ("PRNG/MT19937", &["getrandbits(32)", "mt19937", "mersenne"]),
                ("Diffie-Hellman", &["diffie", "dh_params", "discrete_log"]),
                ("ChaCha20", &["chacha20", "poly1305"]),
                ("Paillier", &["paillier"]),
            ])
        })
        .as_ref()
}

pub(super) fn append_config_summary(slot: &mut Option<String>, piece: &str) {
    let trimmed = piece.trim();
    if trimmed.is_empty() {
        return;
    }
    match slot {
        Some(existing) => {
            if existing.split("; ").any(|seg| seg == trimmed) {
                return;
            }
            if existing.len().saturating_add(trimmed.len()).saturating_add(2)
                <= MAX_CONFIG_SUMMARY_CHARS
            {
                existing.push_str("; ");
                existing.push_str(trimmed);
            }
        }
        None => {
            let bounded: String = trimmed.chars().take(MAX_CONFIG_SUMMARY_CHARS).collect();
            if !bounded.is_empty() {
                *slot = Some(bounded);
            }
        }
    }
}

fn is_tls_cert_or_key_file(rel_path: &str, file_name: &str, text: &str) -> bool {
    if matches!(
        file_name,
        "server.pem"
            | "cert.pem"
            | "key.pem"
            | "fullchain.pem"
            | "privkey.pem"
            | "chain.pem"
            | "ca.pem"
            | "rootca.pem"
            | "tls.pem"
            | "ssl.pem"
            | "server.crt"
            | "server.key"
            | "tls.crt"
            | "tls.key"
    ) || file_name.ends_with(".crt")
        || file_name.ends_with(".cer")
    {
        return true;
    }

    let is_pem_like = file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".pub");
    if is_pem_like {
        let lower_path = rel_path.to_ascii_lowercase();
        let parts: Vec<&str> = lower_path.split(['/', '\\', '!']).collect();
        let dir_parts = parts.len().saturating_sub(1);
        let in_tls_dir = parts.iter().take(dir_parts).any(|seg| {
            matches!(
                *seg,
                "nginx" | "tls" | "ssl" | "certs" | "cert" | "pki" | "haproxy" | "caddy"
            )
        });
        if in_tls_dir {
            return true;
        }
    }

    text.to_ascii_uppercase()
        .contains("-----BEGIN CERTIFICATE-----")
}

fn parse_web_signals(
    rel_path: &str,
    file_name: &str,
    text: &str,
) -> Option<(WebTriage, Vec<String>)> {
    let mut web = WebTriage::default();
    let mut signals = Vec::new();

    if file_name.ends_with(".py") {
        web.languages.push(String::from("python"));
    } else if file_name.ends_with(".js")
        || file_name.ends_with(".mjs")
        || file_name.ends_with(".cjs")
    {
        web.languages.push(String::from("javascript"));
    } else if file_name.ends_with(".ts") {
        web.languages.push(String::from("typescript"));
    } else if file_name.ends_with(".php") {
        web.languages.push(String::from("php"));
        web.frameworks.push(String::from("php"));
    } else if file_name.ends_with(".go") {
        web.languages.push(String::from("go"));
    } else if file_name.ends_with(".rs") {
        web.languages.push(String::from("rust"));
    } else if file_name.ends_with(".rb") {
        web.languages.push(String::from("ruby"));
    } else if file_name.ends_with(".java") {
        web.languages.push(String::from("java"));
    } else if file_name.ends_with(".html") || file_name.ends_with(".htm") {
        web.languages.push(String::from("html"));
    }

    if let Some(matcher) = web_framework_matcher() {
        matcher.collect_matches(text, &mut web.frameworks);
    }

    extract_code_routes_and_endpoints(text, &mut web.routes, &mut web.endpoints);

    if is_nginx_config(file_name, text) {
        parse_nginx_config(rel_path, text, &mut web);
    }

    if file_name.ends_with(".py") {
        parse_python_dns_resolver(rel_path, text, &mut web, &mut signals);
    }

    if is_tls_cert_or_key_file(rel_path, file_name, text) {
        append_config_summary(&mut web.tls_config, &format!("tls_file={rel_path}"));
    }

    extract_security_headers(text, &mut web.security_headers);
    extract_cookie_flags(text, &mut web.cookie_flags);
    extract_bot_constraints(text, &mut web.bot_constraints);
    if let Some(matcher) = dom_sink_matcher() {
        matcher.collect_matches(text, &mut web.dom_sinks);
    }
    extract_cdn_origins(text, &mut web.cdn_origins);
    extract_runtime_env_hints(text, &mut web.runtime_env_hints);

    let is_interesting_web_file = matches!(
        file_name,
        "app.py"
            | "main.py"
            | "server.py"
            | "server.js"
            | "index.js"
            | "app.js"
            | "index.php"
            | "package.json"
            | "requirements.txt"
            | "nginx.conf"
            | "caddyfile"
            | "schema.sql"
            | "bot.js"
            | "bot.py"
            | "admin.js"
            | "index.html"
            | "default.conf"
            | "shop.js"
            | "cdn.js"
    );

    if is_interesting_web_file {
        web.interesting_files.push(rel_path.to_owned());
    }

    if web.frameworks.is_empty()
        && web.routes.is_empty()
        && web.endpoints.is_empty()
        && web.interesting_files.is_empty()
        && web.security_headers.is_empty()
        && web.cookie_flags.is_empty()
        && web.bot_constraints.is_empty()
        && web.dom_sinks.is_empty()
        && web.cdn_origins.is_empty()
        && web.runtime_env_hints.is_empty()
        && web.tls_config.is_none()
        && web.dns_config.is_none()
    {
        return None;
    }

    Some((web, signals))
}

fn extract_code_routes_and_endpoints(
    text: &str,
    routes: &mut Vec<String>,
    endpoints: &mut Vec<String>,
) {
    static ROUTE_METHOD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = compile_regex(
        &ROUTE_METHOD_RE,
        r#"(?:@(?:app|router|bp)\.(route|get|post|put|delete|patch|options|head)|\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|use|all)|(HandleFunc|Handle)|\.(GET|POST|PUT|DELETE|PATCH|Any))\s*\(\s*["'](/[^"'\s]{0,120})["']"#,
    ) {
        for caps in re.captures_iter(text) {
            if routes.len() >= 32 && endpoints.len() >= 48 {
                break;
            }
            let Some(path_m) = caps.get(5) else {
                continue;
            };
            let path = path_m.as_str();
            if routes.len() < 32 {
                routes.push(path.to_owned());
            }
            if endpoints.len() < 48 {
                let raw_method = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str());
                let endpoint = match raw_method {
                    Some(m)
                        if matches!(
                            m.to_ascii_lowercase().as_str(),
                            "get" | "post" | "put" | "delete" | "patch" | "options" | "head"
                        ) =>
                    {
                        format!("{} {path}", m.to_ascii_uppercase())
                    }
                    _ => path.to_owned(),
                };
                endpoints.push(endpoint);
            }
        }
    }
}

fn is_nginx_config(file_name: &str, text: &str) -> bool {
    if file_name == "nginx.conf" {
        return true;
    }
    if !file_name.ends_with(".conf") {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("proxy_pass")
        || lower.contains("server_name")
        || lower.contains("ssl_certificate")
        || lower.contains("location ")
        || (lower.contains("server") && lower.contains("listen "))
        || (lower.contains("resolver ") && lower.contains(';'))
}

fn split_nginx_tokens(line: &str) -> Vec<(String, bool, bool)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double {
            cur.push(ch);
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '{' => {
                out.push((cur.trim().to_owned(), true, false));
                cur.clear();
            }
            '}' => {
                if !cur.trim().is_empty() {
                    out.push((cur.trim().to_owned(), false, false));
                    cur.clear();
                }
                out.push((String::new(), false, true));
            }
            ';' => {
                if !cur.trim().is_empty() {
                    out.push((cur.trim().to_owned(), false, false));
                    cur.clear();
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.trim().is_empty() {
        out.push((cur.trim().to_owned(), false, false));
    }
    out
}

fn parse_nginx_config(rel_path: &str, text: &str, web: &mut WebTriage) {
    web.frameworks.push(String::from("nginx"));
    web.interesting_files.push(rel_path.to_owned());

    let mut listens: Vec<(String, bool)> = Vec::new();
    let mut server_names: Vec<String> = Vec::new();
    let mut brace_depth = 0usize;
    let mut current_location: Option<(String, usize, bool)> = None;

    for raw_line in text.lines() {
        let stripped = strip_yaml_inline_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        for (stmt, opens_brace, closes_brace) in split_nginx_tokens(trimmed) {
            if !stmt.is_empty() {
                let mut tokens = stmt.split_whitespace();
                if let Some(directive) = tokens.next() {
                    let dir_lower = directive.to_ascii_lowercase();
                    match dir_lower.as_str() {
                        "listen" => {
                            let rest: Vec<&str> = tokens.collect();
                            if let Some(first) = rest.first() {
                                let is_ssl = rest.iter().any(|t| t.eq_ignore_ascii_case("ssl"));
                                let port = first
                                    .rsplit(':')
                                    .next()
                                    .unwrap_or(first)
                                    .trim_end_matches(';');
                                listens.push((port.to_owned(), is_ssl));
                                if is_ssl {
                                    append_config_summary(
                                        &mut web.tls_config,
                                        &format!("nginx listen={}", rest.join(" ")),
                                    );
                                }
                            }
                        }
                        "server_name" => {
                            for tok in tokens {
                                let clean = tok.trim_end_matches(';');
                                if !clean.is_empty() && clean != "_" {
                                    server_names.push(clean.to_owned());
                                }
                            }
                        }
                        "location" => {
                            let loc_tokens: Vec<&str> = tokens.collect();
                            let loc_path = match loc_tokens.as_slice() {
                                [modifier, path, ..]
                                    if matches!(*modifier, "=" | "~" | "~*" | "^~") =>
                                {
                                    Some(*path)
                                }
                                [path, ..] => Some(*path),
                                _ => None,
                            };
                            if let Some(path) = loc_path {
                                let clean = path.trim();
                                if !clean.is_empty() {
                                    if clean.starts_with('/') && web.routes.len() < 32 {
                                        web.routes.push(clean.to_owned());
                                    }
                                    let target_depth = brace_depth.saturating_add(usize::from(opens_brace));
                                    current_location = Some((clean.to_owned(), target_depth, false));
                                }
                            }
                        }
                        "proxy_pass" => {
                            if let Some(upstream) = tokens.next() {
                                let clean_up = upstream.trim_end_matches(';');
                                if !clean_up.is_empty() && web.endpoints.len() < 48 {
                                    if let Some((ref loc, _, ref mut had_proxy)) = current_location {
                                        *had_proxy = true;
                                        web.endpoints.push(format!("{loc} -> {clean_up}"));
                                    } else {
                                        web.endpoints.push(clean_up.to_owned());
                                    }
                                }
                            }
                        }
                        "resolver" => {
                            let args: Vec<&str> = tokens.collect();
                            if !args.is_empty() {
                                append_config_summary(
                                    &mut web.dns_config,
                                    &format!("nginx resolver={}", args.join(" ")),
                                );
                            }
                        }
                        "ssl_certificate" | "ssl_certificate_key" | "ssl_protocols" => {
                            let args: Vec<&str> = tokens.collect();
                            if !args.is_empty() {
                                append_config_summary(
                                    &mut web.tls_config,
                                    &format!("{dir_lower}={}", args.join(" ")),
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }

            if opens_brace {
                brace_depth = brace_depth.saturating_add(1);
            }
            if closes_brace {
                brace_depth = brace_depth.saturating_sub(1);
                if let Some((loc, loc_depth, had_proxy)) = current_location.as_ref()
                    && brace_depth < *loc_depth
                {
                    if !*had_proxy && web.endpoints.len() < 48 {
                        web.endpoints.push(loc.clone());
                    }
                    current_location = None;
                }
            }
        }
    }

    if let Some((loc, _, had_proxy)) = current_location
        && !had_proxy
        && web.endpoints.len() < 48
    {
        web.endpoints.push(loc);
    }

    for name in &server_names {
        if listens.is_empty() {
            if web.endpoints.len() < 48 {
                web.endpoints.push(format!("http://{name}"));
            }
        } else {
            for (port, is_ssl) in &listens {
                if web.endpoints.len() >= 48 {
                    break;
                }
                let scheme = if *is_ssl || port == "443" {
                    "https"
                } else {
                    "http"
                };
                web.endpoints.push(format!("{scheme}://{name}:{port}"));
            }
        }
    }
}

fn parse_python_dns_resolver(
    rel_path: &str,
    text: &str,
    web: &mut WebTriage,
    signals: &mut Vec<String>,
) {
    let lower = text.to_ascii_lowercase();
    let mut markers: Vec<&'static str> = Vec::new();

    if lower.contains("dnslib")
        || lower.contains("dnsserver(")
        || lower.contains("baseresolver")
        || lower.contains("dnsrecord")
    {
        markers.push("dnslib");
    }
    if text.contains("DNSResolver") || lower.contains("class dnsresolver") {
        markers.push("DNSResolver");
    }

    static UDP_PORT_53_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let has_udp_server =
        lower.contains("udpserver") || lower.contains("threadingudpserver") || lower.contains("sock_dgram");
    let has_port_53 = compile_regex(
        &UDP_PORT_53_RE,
        r#"(?i)(?:,\s*53\s*\)|\bport\s*=\s*53\b|\bdns_port\s*=\s*53\b|:\s*53\b)"#,
    )
    .is_some_and(|re| re.is_match(text));
    if has_udp_server && has_port_53 {
        markers.push("UDPServer:53");
    }

    if markers.is_empty() {
        return;
    }

    append_config_summary(
        &mut web.dns_config,
        &format!("python_dns ({rel_path}): {}", markers.join(", ")),
    );
    web.interesting_files.push(rel_path.to_owned());
    signals.push(String::from("custom_dns_resolver"));
}

fn extract_security_headers(text: &str, out: &mut Vec<String>) {
    static META_CSP_RE_1: OnceLock<Option<Regex>> = OnceLock::new();
    static META_CSP_RE_2: OnceLock<Option<Regex>> = OnceLock::new();
    static HEADER_NAME_RE: OnceLock<Option<Regex>> = OnceLock::new();

    if let Some(re) = compile_regex(
        &META_CSP_RE_1,
        r#"(?i)<meta\b[^>]{0,300}\bhttp-equiv\s*=\s*["']content-security-policy(?:-report-only)?["'][^>]{0,300}\bcontent\s*=\s*(?:"([^"]{1,240})"|'([^']{1,240})')"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 32 {
                return;
            }
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                let val = m.as_str().trim();
                if !val.is_empty() {
                    out.push(format!("Content-Security-Policy (meta): {val}"));
                }
            }
        }
    }

    if let Some(re) = compile_regex(
        &META_CSP_RE_2,
        r#"(?i)<meta\b[^>]{0,300}\bcontent\s*=\s*(?:"([^"]{1,240})"|'([^']{1,240})')[^>]{0,300}\bhttp-equiv\s*=\s*["']content-security-policy(?:-report-only)?["']"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 32 {
                return;
            }
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                let val = m.as_str().trim();
                if !val.is_empty() {
                    out.push(format!("Content-Security-Policy (meta): {val}"));
                }
            }
        }
    }

    let Some(header_re) = compile_regex(
        &HEADER_NAME_RE,
        r#"(?i)\b(Content-Security-Policy(?:-Report-Only)?|Strict-Transport-Security|X-Frame-Options|Cross-Origin-Opener-Policy|Cross-Origin-Embedder-Policy|Cross-Origin-Resource-Policy|Access-Control-Allow-Origin|Access-Control-Allow-Credentials)\b"#,
    ) else {
        return;
    };

    for line in text.lines() {
        if out.len() >= 32 {
            break;
        }
        let lower_line = line.to_ascii_lowercase();
        if lower_line.contains("<meta") && lower_line.contains("http-equiv") {
            continue;
        }
        let Some(m) = header_re.find(line) else {
            continue;
        };
        let header_name = canonical_security_header_name(m.as_str());
        let pre_quote = m
            .start()
            .checked_sub(1)
            .and_then(|idx| line.as_bytes().get(idx).copied())
            .filter(|&b| b == b'\'' || b == b'"' || b == b'`');
        let tail = line.get(m.end()..).unwrap_or("");
        let is_directive_line =
            lower_line.contains("add_header") || lower_line.contains("header ");
        if let Some(val) = extract_header_value_from_tail(tail, pre_quote, is_directive_line) {
            out.push(format!("{header_name}: {val}"));
        }
    }
}

fn canonical_security_header_name(raw: &str) -> &'static str {
    if raw.eq_ignore_ascii_case("content-security-policy-report-only") {
        "Content-Security-Policy-Report-Only"
    } else if raw.eq_ignore_ascii_case("content-security-policy") {
        "Content-Security-Policy"
    } else if raw.eq_ignore_ascii_case("strict-transport-security") {
        "Strict-Transport-Security"
    } else if raw.eq_ignore_ascii_case("x-frame-options") {
        "X-Frame-Options"
    } else if raw.eq_ignore_ascii_case("cross-origin-opener-policy") {
        "Cross-Origin-Opener-Policy"
    } else if raw.eq_ignore_ascii_case("cross-origin-embedder-policy") {
        "Cross-Origin-Embedder-Policy"
    } else if raw.eq_ignore_ascii_case("cross-origin-resource-policy") {
        "Cross-Origin-Resource-Policy"
    } else if raw.eq_ignore_ascii_case("access-control-allow-origin") {
        "Access-Control-Allow-Origin"
    } else {
        "Access-Control-Allow-Credentials"
    }
}

fn extract_header_value_from_tail(
    tail: &str,
    pre_quote: Option<u8>,
    is_directive_line: bool,
) -> Option<String> {
    let mut rest = tail;
    if let Some(q) = pre_quote
        && rest.as_bytes().first() == Some(&q)
    {
        rest = rest.get(1..).unwrap_or("");
    }
    rest = rest.trim_start();
    if let Some(after_bracket) = rest.strip_prefix(']') {
        rest = after_bracket.trim_start();
    }

    let has_separator = matches!(rest.as_bytes().first(), Some(b':' | b'=' | b','));
    if has_separator {
        rest = rest.get(1..).unwrap_or("").trim_start();
    } else if !is_directive_line {
        return None;
    }

    let first_byte = rest.as_bytes().first().copied()?;
    let extracted = if first_byte == b'"' || first_byte == b'\'' || first_byte == b'`' {
        let quote_char = char::from(first_byte);
        let inner = rest.get(1..).unwrap_or("");
        let end = inner.find(quote_char)?;
        inner.get(..end).unwrap_or("").trim()
    } else {
        let end = rest
            .find([';', ')', ',', '\r', '\n'])
            .unwrap_or(rest.len());
        let candidate = rest.get(..end).unwrap_or("").trim();
        candidate
            .strip_suffix(" always")
            .unwrap_or(candidate)
            .trim()
    };

    if extracted.is_empty() {
        return None;
    }
    let truncated: String = extracted.chars().take(180).collect();
    Some(truncated)
}

fn extract_cookie_flags(text: &str, out: &mut Vec<String>) {
    static SAMESITE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HTTPONLY_KV_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SECURE_KV_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SESSION_COOKIE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SET_COOKIE_HTTPONLY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SET_COOKIE_SECURE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let samesite_re = compile_regex(
        &SAMESITE_RE,
        r#"(?i)\bsamesite\s*[:=]\s*["']?(strict|lax|none)["']?"#,
    );
    let httponly_kv_re = compile_regex(
        &HTTPONLY_KV_RE,
        r#"(?i)\bhttponly\s*[:=]\s*(true|false|1|0)\b"#,
    );
    let secure_kv_re = compile_regex(
        &SECURE_KV_RE,
        r#"(?i)\bsecure\s*[:=]\s*(true|false|1|0)\b"#,
    );
    let session_cookie_re = compile_regex(
        &SESSION_COOKIE_RE,
        r#"(?i)\bSESSION_COOKIE_(HTTPONLY|SECURE|SAMESITE)\s*=\s*["']?(true|false|strict|lax|none)["']?"#,
    );
    let set_cookie_httponly_re = compile_regex(&SET_COOKIE_HTTPONLY_RE, r#"(?i);\s*httponly\b"#);
    let set_cookie_secure_re = compile_regex(&SET_COOKIE_SECURE_RE, r#"(?i);\s*secure\b"#);

    let mut active_window = 0usize;
    for line in text.lines() {
        if out.len() >= 24 {
            break;
        }
        let lower = line.to_ascii_lowercase();
        let is_set_cookie_header = lower.contains("set-cookie");
        let triggers_cookie_ctx = is_set_cookie_header
            || lower.contains("setcookie")
            || lower.contains("set_cookie")
            || lower.contains(".cookie(")
            || lower.contains("cookies.set")
            || lower.contains("session_cookie_")
            || lower.contains("cookie:")
            || lower.contains("cookie =");

        if triggers_cookie_ctx {
            active_window = 8;
        } else if active_window > 0 {
            active_window = active_window.saturating_sub(1);
        } else {
            continue;
        }

        if let Some(re) = session_cookie_re {
            for caps in re.captures_iter(line) {
                if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
                    let key = k.as_str().to_ascii_lowercase();
                    let val = v.as_str().to_ascii_lowercase();
                    out.push(format!("{key}={val}"));
                }
            }
        }
        if let Some(re) = samesite_re {
            for caps in re.captures_iter(line) {
                if let Some(v) = caps.get(1) {
                    out.push(format!("SameSite={}", v.as_str().to_ascii_lowercase()));
                }
            }
        }
        if let Some(re) = httponly_kv_re {
            for caps in re.captures_iter(line) {
                if let Some(v) = caps.get(1) {
                    out.push(format!("HttpOnly={}", v.as_str().to_ascii_lowercase()));
                }
            }
        }
        if let Some(re) = secure_kv_re {
            for caps in re.captures_iter(line) {
                if let Some(v) = caps.get(1) {
                    out.push(format!("Secure={}", v.as_str().to_ascii_lowercase()));
                }
            }
        }
        if is_set_cookie_header {
            if set_cookie_httponly_re.is_some_and(|re| re.is_match(line)) {
                out.push(String::from("HttpOnly"));
            }
            if set_cookie_secure_re.is_some_and(|re| re.is_match(line)) {
                out.push(String::from("Secure"));
            }
        }
    }
}

fn extract_bot_constraints(text: &str, out: &mut Vec<String>) {
    if let Some(matcher) = bot_marker_matcher() {
        matcher.collect_matches(text, out);
    }

    static VISIT_TIME_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = compile_regex(
        &VISIT_TIME_RE,
        r#"\b(VISIT_TIME[A-Z0-9_]*)(?:\s*[:=]\s*["']?([A-Za-z0-9_./:-]{1,32})["']?)?"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 24 {
                break;
            }
            if let Some(key) = caps.get(1) {
                if let Some(val) = caps.get(2)
                    && !val.as_str().starts_with("process.")
                    && !val.as_str().starts_with("os.")
                    && !val.as_str().starts_with("env.")
                {
                    out.push(format!("{}={}", key.as_str(), val.as_str()));
                } else {
                    out.push(key.as_str().to_owned());
                }
            }
        }
    }

    static RATE_LIMIT_429_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RATE_LIMIT_429_RE,
        r#"(?i)(?:(?:status|writehead|sendstatus|statuscode)\s*[(=:]\s*429\b|limit_req_status\s+429\b|\b429\s+too\s+many|\breturn\b[^\r\n]{0,60},\s*429\b)"#,
    ) && re.is_match(text)
    {
        out.push(String::from("rate_limit_429"));
    }
}

fn extract_cdn_origins(text: &str, out: &mut Vec<String>) {
    static TAG_ORIGIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static URL_ORIGIN_RE: OnceLock<Option<Regex>> = OnceLock::new();

    if let Some(re) = compile_regex(
        &TAG_ORIGIN_RE,
        r#"(?i)<(?:script|link|iframe)\b[^>]{0,300}\b(?:src|href)\s*=\s*["'](https?://[A-Za-z0-9.-]+(?::\d{1,5})?)"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 16 {
                return;
            }
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_ascii_lowercase());
            }
        }
    }

    if let Some(re) = compile_regex(
        &URL_ORIGIN_RE,
        r#"(?i)\b(https?://[A-Za-z0-9.-]+(?::\d{1,5})?)"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 16 {
                break;
            }
            if let Some(m) = caps.get(1) {
                let origin = m.as_str().to_ascii_lowercase();
                if is_cdn_like_origin(&origin) {
                    out.push(origin);
                }
            }
        }
    }
}

fn is_cdn_like_origin(origin: &str) -> bool {
    let host_port = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.contains("cdn")
        || host.contains("jsdelivr")
        || host.contains("unpkg")
        || host.contains("cloudflare")
        || host.contains("googleapis")
        || host.contains("bootstrapcdn")
        || host.contains("jquery")
        || host.contains("gstatic")
        || host.contains("esm.sh")
        || host.contains("skypack")
        || host.starts_with("static.")
        || host.starts_with("assets.")
}

fn extract_runtime_env_hints(text: &str, out: &mut Vec<String>) {
    static ENV_ASSIGN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ENV_DEFAULT_RE: OnceLock<Option<Regex>> = OnceLock::new();

    if let Some(re) = compile_regex(
        &ENV_ASSIGN_RE,
        r#"(?m)(?:^|[\s,(])(?:export\s+|ENV\s+|-\s+)?["']?([A-Z][A-Z0-9_]{1,48})["']?\s*[:=]\s*["']?([^\s"'`,;)\r\n#]{1,120})["']?"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 24 {
                return;
            }
            if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
                let key = k.as_str();
                let val = v.as_str();
                if is_safe_runtime_env_hint(key, val) {
                    out.push(format!("{key}={val}"));
                }
            }
        }
    }

    if let Some(re) = compile_regex(
        &ENV_DEFAULT_RE,
        r#"(?:process\.env\.([A-Z][A-Z0-9_]{1,48})\s*(?:\|\||\?\?)\s*(?:["']([^"'\r\n]{1,120})["']|([0-9]{1,12})\b)|(?:os\.environ\.get|os\.getenv)\(\s*["']([A-Z][A-Z0-9_]{1,48})["']\s*,\s*["']?([^"'\r\n,)]{1,120})["']?\s*\))"#,
    ) {
        for caps in re.captures_iter(text) {
            if out.len() >= 24 {
                break;
            }
            let pair = if let Some(k) = caps.get(1) {
                caps.get(2)
                    .or_else(|| caps.get(3))
                    .map(|v| (k.as_str(), v.as_str()))
            } else if let (Some(k), Some(v)) = (caps.get(4), caps.get(5)) {
                Some((k.as_str(), v.as_str()))
            } else {
                None
            };
            if let Some((key, val)) = pair
                && is_safe_runtime_env_hint(key, val)
            {
                out.push(format!("{key}={val}"));
            }
        }
    }
}

fn is_safe_runtime_env_hint(key: &str, val: &str) -> bool {
    if key.is_empty()
        || val.is_empty()
        || val.starts_with('$')
        || val.starts_with("process.")
        || val.starts_with("os.")
        || val.starts_with("env.")
        || val.contains('(')
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    for forbidden in [
        "FLAG", "SECRET", "KEY", "PASS", "TOKEN", "COOKIE", "AUTH", "CRED", "PRIVATE", "PWD",
        "SESSION",
    ] {
        if upper.contains(forbidden) {
            return false;
        }
    }
    let val_lower = val.to_ascii_lowercase();
    if val_lower.contains("flag{") || val_lower.contains("ctf{") {
        return false;
    }
    upper.starts_with("VISIT_TIME")
        || upper == "WEB_URL"
        || upper.ends_with("_WEB_URL")
        || upper == "CHALLENGE_URL"
        || upper == "CHALL_URL"
        || upper == "BASE_URL"
        || upper == "APP_URL"
        || upper == "TARGET_URL"
        || upper == "BOT_URL"
        || upper == "CDN_URL"
        || upper == "DOMAIN"
        || upper.ends_with("_DOMAIN")
        || upper == "PORT"
        || upper.ends_with("_PORT")
}

fn parse_crypto_signals(rel_path: &str, file_name: &str, text: &str) -> Option<CryptoTriage> {
    if is_tls_cert_or_key_file(rel_path, file_name, text) {
        return None;
    }

    let mut crypto = CryptoTriage::default();

    if file_name.ends_with(".sage") {
        crypto.sage_or_math_files.push(rel_path.to_owned());
        crypto.libraries.push(String::from("sagemath"));
    }

    if let Some(matcher) = crypto_library_matcher() {
        matcher.collect_matches(text, &mut crypto.libraries);
    }

    if let Some(matcher) = crypto_primitive_matcher() {
        matcher.collect_matches(text, &mut crypto.primitives);
    }

    static PARAM_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = compile_regex(
        &PARAM_RE,
        r"(?m)^\s*(n|e|c|p|q|g|iv|ct|ciphertext|modulus|pubkey)\s*[:=]\s*(?:0x[0-9a-fA-F]{16,}|[0-9]{20,}|[0-9a-fA-F]{32,})",
    ) {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                crypto.parameters_detected.push(m.as_str().to_owned());
            }
        }
    }

    if crypto.primitives.is_empty()
        && crypto.libraries.is_empty()
        && crypto.parameters_detected.is_empty()
        && crypto.sage_or_math_files.is_empty()
    {
        return None;
    }

    Some(crypto)
}

fn compile_regex(slot: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    slot.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

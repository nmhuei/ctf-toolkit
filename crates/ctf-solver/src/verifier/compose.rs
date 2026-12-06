use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::Duration;

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command as TokioCommand;
use tokio::time::Instant;
use uuid::Uuid;

use crate::sandbox::{ProcessGroupDropGuard, run_probe_with_timeout};

const COMPOSE_BUILD_TIMEOUT_SECS: u64 = 180;
const COMPOSE_UP_TIMEOUT_SECS: u64 = 60;
const COMPOSE_PORT_TIMEOUT_SECS: u64 = 15;
const COMPOSE_DOWN_TIMEOUT_SECS: u64 = 30;
const COMPOSE_DROP_TIMEOUT_SECS: u64 = 12;
const COMPOSE_READINESS_TIMEOUT_SECS: u64 = 20;
const COMPOSE_READINESS_BACKOFF_MS: u64 = 250;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ComposeServicePort {
    pub service: String,
    pub host_port: u16,
    pub container_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComposeEngine {
    DockerCompose,
    PodmanCompose,
}

impl ComposeEngine {
    pub const fn program(self) -> &'static str {
        match self {
            Self::DockerCompose => "docker",
            Self::PodmanCompose => "podman",
        }
    }
}

#[derive(Debug)]
pub struct CanaryComposeSession {
    pub engine: ComposeEngine,
    pub compose_file: PathBuf,
    pub override_file: PathBuf,
    pub canary_flag_file: Option<PathBuf>,
    pub project_name: String,
    pub canary_flag: String,
    pub service_ports: BTreeMap<String, u16>,
    published_ports: Vec<ComposeServicePort>,
    project_directory: Option<PathBuf>,
    canary_dir: Option<PathBuf>,
    extra_cleanup_dir: Option<PathBuf>,
    active: bool,
}

fn remove_canary_paths(
    override_file: &Path,
    canary_flag_file: Option<&Path>,
    canary_dir: Option<&Path>,
    extra_cleanup_dir: Option<&Path>,
) {
    let _ = std::fs::remove_file(override_file);
    if let Some(ff) = canary_flag_file {
        let _ = std::fs::remove_file(ff);
    }
    if let Some(dir) = canary_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
    if let Some(extra) = extra_cleanup_dir {
        let _ = std::fs::remove_dir_all(extra);
    }
}

fn normalize_env_service_key(service: &str) -> String {
    let mut out = String::with_capacity(service.len());
    for ch in service.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

impl CanaryComposeSession {
    pub fn primary_port(&self) -> Option<u16> {
        self.published_ports
            .first()
            .map(|p| p.host_port)
            .or_else(|| self.service_ports.values().next().copied())
    }

    pub fn service_ports(&self) -> &[ComposeServicePort] {
        &self.published_ports
    }

    pub fn project_name(&self) -> &str {
        &self.project_name
    }

    pub fn canary_flag(&self) -> &str {
        &self.canary_flag
    }

    pub fn primary_url(&self) -> Option<String> {
        self.primary_port().map(|p| format!("http://127.0.0.1:{p}"))
    }

    pub fn target_env_map(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        if let Some(port) = self.primary_port() {
            let target_url = format!("http://127.0.0.1:{port}");
            let port_str = port.to_string();
            env.insert(String::from("HOST"), String::from("127.0.0.1"));
            env.insert(String::from("PORT"), port_str.clone());
            env.insert(String::from("TARGET_URL"), target_url.clone());
            env.insert(String::from("URL"), target_url.clone());
            env.insert(String::from("CTF_HOST"), String::from("127.0.0.1"));
            env.insert(String::from("CTF_PORT"), port_str);
            env.insert(String::from("CTF_TARGET_URL"), target_url.clone());
            env.insert(String::from("CTF_URL"), target_url);
        }
        let mut svc_counts: HashMap<&str, usize> = HashMap::new();
        for entry in &self.published_ports {
            let count = svc_counts.entry(entry.service.as_str()).or_insert(0);
            *count = count.saturating_add(1);
            let svc_key = normalize_env_service_key(&entry.service);
            if svc_key.is_empty() {
                continue;
            }
            let port_str = entry.host_port.to_string();
            let url = format!("http://127.0.0.1:{}", entry.host_port);
            if *count == 1 {
                env.insert(format!("CTF_SERVICE_{svc_key}_HOST"), String::from("127.0.0.1"));
                env.insert(format!("CTF_SERVICE_{svc_key}_PORT"), port_str.clone());
                env.insert(format!("CTF_SERVICE_{svc_key}_URL"), url.clone());
            }
            env.insert(
                format!("CTF_SERVICE_{svc_key}_{}_PORT", entry.container_port),
                port_str,
            );
            env.insert(
                format!("CTF_SERVICE_{svc_key}_{}_URL", entry.container_port),
                url,
            );
        }
        env
    }

    fn cleanup_files(&self) {
        remove_canary_paths(
            &self.override_file,
            self.canary_flag_file.as_deref(),
            self.canary_dir.as_deref(),
            self.extra_cleanup_dir.as_deref(),
        );
    }

    #[cfg(test)]
    pub(super) fn test_session_with_ports(
        project_name: &str,
        canary_flag: &str,
        ports: Vec<ComposeServicePort>,
    ) -> Self {
        let mut service_ports = BTreeMap::new();
        for entry in &ports {
            service_ports
                .entry(entry.service.clone())
                .or_insert(entry.host_port);
        }
        Self {
            engine: ComposeEngine::DockerCompose,
            compose_file: PathBuf::new(),
            override_file: PathBuf::new(),
            canary_flag_file: None,
            project_name: project_name.to_owned(),
            canary_flag: canary_flag.to_owned(),
            service_ports,
            published_ports: ports,
            project_directory: None,
            canary_dir: None,
            extra_cleanup_dir: None,
            active: false,
        }
    }
}

fn build_compose_base_args(
    project_name: &str,
    compose_file: &Path,
    override_file: &Path,
    project_directory: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![String::from("compose")];
    if let Some(dir) = project_directory {
        args.push(String::from("--project-directory"));
        args.push(dir.to_string_lossy().into_owned());
    }
    args.push(String::from("-p"));
    args.push(project_name.to_owned());
    args.push(String::from("-f"));
    args.push(compose_file.to_string_lossy().into_owned());
    args.push(String::from("-f"));
    args.push(override_file.to_string_lossy().into_owned());
    args
}

fn sync_compose_hard_cleanup(program: &str, project_name: &str) {
    let filter = format!("label=com.docker.compose.project={project_name}");
    if let Ok(out) = StdCommand::new(program)
        .args(["ps", "-aq", "--filter", &filter])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if !ids.is_empty() {
            let mut rm_args = vec![String::from("rm"), String::from("-f"), String::from("-v")];
            rm_args.extend(ids);
            let _ = run_probe_with_timeout(program, &rm_args, Duration::from_secs(5));
        }
    }
    let net_filter = format!("name={project_name}");
    let mut net_names: Vec<String> = vec![format!("{project_name}_default")];
    if let Ok(out) = StdCommand::new(program)
        .args(["network", "ls", "-q", "--filter", &net_filter])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        for id in String::from_utf8_lossy(&out.stdout).split_whitespace() {
            if !id.is_empty() && !net_names.iter().any(|n| n == id) {
                net_names.push(id.to_owned());
            }
        }
    }
    for net in net_names {
        let net_args = vec![String::from("network"), String::from("rm"), net];
        let _ = run_probe_with_timeout(program, &net_args, Duration::from_secs(3));
    }
    let img_filter = format!("reference={project_name}*");
    if let Ok(out) = StdCommand::new(program)
        .args(["images", "-q", "--filter", &img_filter])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let img_ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if !img_ids.is_empty() {
            let mut rmi_args = vec![String::from("rmi"), String::from("-f")];
            rmi_args.extend(img_ids);
            let _ = run_probe_with_timeout(program, &rmi_args, Duration::from_secs(5));
        }
    }
}

impl Drop for CanaryComposeSession {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let program = self.engine.program();
        let project_name = self.project_name.clone();
        let compose_file = self.compose_file.clone();
        let override_file = self.override_file.clone();
        let canary_flag_file = self.canary_flag_file.clone();
        let project_directory = self.project_directory.clone();
        let canary_dir = self.canary_dir.clone();
        let extra_cleanup_dir = self.extra_cleanup_dir.clone();
        let cleanup = move || {
            let mut down_args = build_compose_base_args(
                &project_name,
                &compose_file,
                &override_file,
                project_directory.as_deref(),
            );
            down_args.extend([
                String::from("down"),
                String::from("-v"),
                String::from("--remove-orphans"),
                String::from("--timeout"),
                String::from("2"),
                String::from("--rmi"),
                String::from("local"),
            ]);
            let down_ok = run_probe_with_timeout(
                program,
                &down_args,
                Duration::from_secs(COMPOSE_DROP_TIMEOUT_SECS),
            );
            if !down_ok {
                sync_compose_hard_cleanup(program, &project_name);
            }
            remove_canary_paths(
                &override_file,
                canary_flag_file.as_deref(),
                canary_dir.as_deref(),
                extra_cleanup_dir.as_deref(),
            );
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            let spawn_res = std::thread::Builder::new()
                .name(String::from("canary-compose-cleanup"))
                .spawn(cleanup);
            if spawn_res.is_err() {
                self.cleanup_files();
            }
        } else {
            cleanup();
        }
    }
}

fn yaml_double_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_safe_key(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        raw.to_owned()
    } else {
        yaml_double_quote(raw)
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        if in_double && ch == '\\' {
            prev_escape = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t.get(1..t.len().saturating_sub(1)).unwrap_or(t)
    } else {
        t
    }
}

fn expand_compose_env_defaults(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("${") {
        if let Some(before) = rest.get(..open) {
            out.push_str(before);
        }
        let after_open = rest.get(open.saturating_add(2)..).unwrap_or("");
        if let Some(close) = after_open.find('}') {
            let expr = after_open.get(..close).unwrap_or("");
            if let Some((_, def)) = expr.split_once(":-") {
                out.push_str(def);
            } else if let Some((_, def)) = expr.split_once('-') {
                out.push_str(def);
            } else if let Some((var_part, _)) = expr.split_once(":?").or_else(|| expr.split_once('?'))
            {
                out.push_str("${");
                out.push_str(var_part);
                out.push('}');
            } else {
                out.push_str("${");
                out.push_str(expr);
                out.push('}');
            }
            rest = after_open.get(close.saturating_add(1)..).unwrap_or("");
        } else {
            out.push_str("${");
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

fn parse_port_number(raw: &str) -> Option<u16> {
    let port_str = raw.split('-').next().unwrap_or(raw);
    port_str.trim().parse::<u16>().ok().filter(|&p| p > 0)
}

fn parse_compose_port_spec(raw: &str) -> Option<u16> {
    let unquoted = unquote_yaml_scalar(raw);
    if unquoted.is_empty() {
        return None;
    }
    let expanded = expand_compose_env_defaults(unquoted);
    let clean = expanded.trim();
    if clean.is_empty() {
        return None;
    }
    let without_proto = clean.split('/').next().unwrap_or(clean);
    let container_part = without_proto.rsplit(':').next().unwrap_or(without_proto);
    parse_port_number(container_part)
}

fn parse_compose_short_port_pair(raw: &str) -> Option<(u16, u16)> {
    let unquoted = unquote_yaml_scalar(raw);
    if unquoted.is_empty() {
        return None;
    }
    let expanded = expand_compose_env_defaults(unquoted);
    let clean = expanded.trim();
    if clean.is_empty() {
        return None;
    }
    let without_proto = clean.split('/').next().unwrap_or(clean);
    let parts: Vec<&str> = without_proto.split(':').collect();
    let container_part = parts.last().copied()?;
    let container_port = parse_port_number(container_part)?;
    let host_port = parts
        .len()
        .checked_sub(2)
        .and_then(|idx| parts.get(idx).copied())
        .and_then(parse_port_number)
        .unwrap_or(container_port);
    Some((host_port, container_port))
}

fn parse_yaml_flow_list_port_pairs(val: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return out;
    };
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == ',' && !in_single && !in_double {
            if let Some(part) = inner.get(start..idx)
                && let Some(pair) = parse_compose_short_port_pair(part)
            {
                out.push(pair);
            }
            start = idx.saturating_add(1);
        }
    }
    if let Some(tail) = inner.get(start..)
        && let Some(pair) = parse_compose_short_port_pair(tail)
    {
        out.push(pair);
    }
    out
}

fn is_yaml_service_header_val(val: &str) -> bool {
    let t = val.trim();
    t.is_empty() || (t.starts_with('&') && t.len() > 1 && !t.chars().any(char::is_whitespace))
}

fn is_infra_backing_service_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "db" | "database"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "mariadb"
            | "redis"
            | "memcached"
            | "mongo"
            | "mongodb"
            | "bot"
            | "admin-bot"
            | "admin_bot"
            | "adminbot"
            | "xssbot"
            | "xss-bot"
            | "xss_bot"
            | "worker"
            | "celery"
            | "browser"
            | "chrome"
            | "chromium"
            | "playwright"
            | "selenium"
            | "puppeteer"
            | "headless"
    ) || lower.ends_with("-bot")
        || lower.ends_with("_bot")
        || lower.starts_with("bot-")
        || lower.starts_with("bot_")
        || lower.ends_with("-worker")
        || lower.ends_with("_worker")
        || lower.starts_with("worker-")
        || lower.starts_with("worker_")
}

pub fn strip_compose_ports_yaml(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len());
    let mut in_services = false;
    let mut services_indent: usize = 0;
    let mut service_level_indent: Option<usize> = None;
    let mut in_service = false;
    let mut skip_ports_indent: Option<usize> = None;

    for raw_line in yaml.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        let indent = stripped
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .count();

        if let Some(p_indent) = skip_ports_indent {
            if trimmed.is_empty() || indent > p_indent {
                continue;
            }
            skip_ports_indent = None;
        }

        if !trimmed.is_empty() {
            if !in_services {
                if let Some(rest) = trimmed.strip_prefix("services:")
                    && rest.trim().is_empty()
                {
                    in_services = true;
                    services_indent = indent;
                }
            } else if indent <= services_indent {
                in_services = false;
                in_service = false;
            } else {
                let is_service_header = match service_level_indent {
                    None => true,
                    Some(lvl) => indent == lvl,
                };
                if is_service_header
                    && let Some((key, val)) = trimmed.split_once(':')
                    && is_yaml_service_header_val(val)
                {
                    let svc = unquote_yaml_scalar(key);
                    if !svc.is_empty()
                        && svc
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    {
                        service_level_indent = Some(indent);
                        in_service = true;
                        out.push_str(raw_line);
                        out.push('\n');
                        continue;
                    }
                }
                if in_service
                    && let Some(lvl) = service_level_indent
                    && indent > lvl
                    && let Some(rest) = trimmed.strip_prefix("ports:")
                {
                    let rest_t = rest.trim();
                    if rest_t.is_empty() || (rest_t.starts_with('!') && !rest_t.contains('[')) {
                        skip_ports_indent = Some(indent);
                    }
                    continue;
                }
            }
        }

        out.push_str(raw_line);
        out.push('\n');
    }
    out
}

struct ParsedPortEntry {
    host_port: Option<u16>,
    container_port: Option<u16>,
    from_long_syntax: bool,
}

impl ParsedPortEntry {
    fn primary_port(&self) -> Option<u16> {
        if self.from_long_syntax {
            self.host_port.or(self.container_port)
        } else {
            self.container_port.or(self.host_port)
        }
    }

    fn to_service_port(&self, service: &str) -> Option<ComposeServicePort> {
        let container_port = self.container_port.or(self.host_port)?;
        let host_port = self.host_port.unwrap_or(container_port);
        Some(ComposeServicePort {
            service: service.to_owned(),
            host_port,
            container_port,
        })
    }
}

struct ParsedComposeService {
    name: String,
    ports: Vec<ParsedPortEntry>,
}

fn is_long_port_aux_key(item: &str) -> bool {
    item.starts_with("protocol:")
        || item.starts_with("mode:")
        || item.starts_with("host_ip:")
        || item.starts_with("app_protocol:")
        || item.starts_with("name:")
}

fn parse_compose_services_detailed(yaml: &str) -> Vec<ParsedComposeService> {
    let mut in_services = false;
    let mut services_indent: usize = 0;
    let mut service_level_indent: Option<usize> = None;
    let mut current_service: Option<String> = None;
    let mut active_section: Option<(&'static str, usize)> = None;
    let mut in_long_port_item = false;
    let mut services: Vec<ParsedComposeService> = Vec::new();

    for raw_line in yaml.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .count();

        if !in_services {
            if let Some(rest) = trimmed.strip_prefix("services:")
                && rest.trim().is_empty()
            {
                in_services = true;
                services_indent = indent;
            }
            continue;
        }

        if indent <= services_indent {
            break;
        }

        let is_service_header = match service_level_indent {
            None => true,
            Some(lvl) => indent == lvl,
        };

        if is_service_header
            && let Some((key, val)) = trimmed.split_once(':')
            && is_yaml_service_header_val(val)
        {
            let svc = unquote_yaml_scalar(key);
            if !svc.is_empty()
                && svc
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                service_level_indent = Some(indent);
                current_service = Some(svc.to_owned());
                active_section = None;
                in_long_port_item = false;
                services.push(ParsedComposeService {
                    name: svc.to_owned(),
                    ports: Vec::new(),
                });
                continue;
            }
        }

        if current_service.is_none() {
            continue;
        }
        if let Some(lvl) = service_level_indent
            && indent <= lvl
        {
            current_service = None;
            active_section = None;
            in_long_port_item = false;
            continue;
        }

        if let Some((sec_name, sec_indent)) = active_section {
            if indent <= sec_indent {
                active_section = None;
                in_long_port_item = false;
            } else if let Some(svc) = services.last_mut() {
                if let Some(item_rest) = trimmed.strip_prefix('-') {
                    let item = item_rest.trim();
                    if sec_name == "ports" {
                        if let Some(pub_rest) = item.strip_prefix("published:") {
                            svc.ports.push(ParsedPortEntry {
                                host_port: parse_compose_port_spec(pub_rest),
                                container_port: None,
                                from_long_syntax: true,
                            });
                            in_long_port_item = true;
                        } else if let Some(target_rest) = item.strip_prefix("target:") {
                            svc.ports.push(ParsedPortEntry {
                                host_port: None,
                                container_port: parse_compose_port_spec(target_rest),
                                from_long_syntax: true,
                            });
                            in_long_port_item = true;
                        } else if is_long_port_aux_key(item) {
                            svc.ports.push(ParsedPortEntry {
                                host_port: None,
                                container_port: None,
                                from_long_syntax: true,
                            });
                            in_long_port_item = true;
                        } else {
                            in_long_port_item = false;
                            if let Some((hport, cport)) = parse_compose_short_port_pair(item) {
                                svc.ports.push(ParsedPortEntry {
                                    host_port: Some(hport),
                                    container_port: Some(cport),
                                    from_long_syntax: false,
                                });
                            }
                        }
                    } else if sec_name == "expose" {
                        in_long_port_item = false;
                        if let Some(cport) = parse_compose_port_spec(item) {
                            svc.ports.push(ParsedPortEntry {
                                host_port: Some(cport),
                                container_port: Some(cport),
                                from_long_syntax: false,
                            });
                        }
                    }
                } else if sec_name == "ports" {
                    if let Some(pub_rest) = trimmed.strip_prefix("published:") {
                        let parsed = parse_compose_port_spec(pub_rest);
                        if in_long_port_item
                            && let Some(entry) = svc.ports.last_mut()
                        {
                            entry.host_port = parsed.or(entry.host_port);
                            entry.from_long_syntax = true;
                        } else {
                            svc.ports.push(ParsedPortEntry {
                                host_port: parsed,
                                container_port: None,
                                from_long_syntax: true,
                            });
                            in_long_port_item = true;
                        }
                    } else if let Some(target_rest) = trimmed.strip_prefix("target:") {
                        let parsed = parse_compose_port_spec(target_rest);
                        if in_long_port_item
                            && let Some(entry) = svc.ports.last_mut()
                        {
                            entry.container_port = parsed.or(entry.container_port);
                            entry.from_long_syntax = true;
                        } else {
                            svc.ports.push(ParsedPortEntry {
                                host_port: None,
                                container_port: parsed,
                                from_long_syntax: true,
                            });
                            in_long_port_item = true;
                        }
                    }
                }
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("ports:") {
            let rest_t = rest.trim();
            in_long_port_item = false;
            if rest_t.is_empty() {
                active_section = Some(("ports", indent));
            } else if let Some(svc) = services.last_mut() {
                for (hport, cport) in parse_yaml_flow_list_port_pairs(rest_t) {
                    svc.ports.push(ParsedPortEntry {
                        host_port: Some(hport),
                        container_port: Some(cport),
                        from_long_syntax: false,
                    });
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("expose:") {
            let rest_t = rest.trim();
            in_long_port_item = false;
            if rest_t.is_empty() {
                active_section = Some(("expose", indent));
            } else if let Some(svc) = services.last_mut() {
                for (_, cport) in parse_yaml_flow_list_port_pairs(rest_t) {
                    svc.ports.push(ParsedPortEntry {
                        host_port: Some(cport),
                        container_port: Some(cport),
                        from_long_syntax: false,
                    });
                }
            }
        }
    }

    services
}

pub fn parse_compose_service_ports(yaml: &str) -> Vec<ComposeServicePort> {
    let services = parse_compose_services_detailed(yaml);
    let mut primary_group: Vec<ComposeServicePort> = Vec::new();
    let mut backing_group: Vec<ComposeServicePort> = Vec::new();
    let mut seen: HashSet<(String, u16, u16)> = HashSet::new();

    for svc in &services {
        let is_backing = is_infra_backing_service_name(&svc.name);
        for entry in &svc.ports {
            let Some(sp) = entry.to_service_port(&svc.name) else {
                continue;
            };
            if seen.insert((sp.service.clone(), sp.host_port, sp.container_port)) {
                if is_backing {
                    backing_group.push(sp);
                } else {
                    primary_group.push(sp);
                }
            }
        }
    }
    primary_group.extend(backing_group);
    primary_group
}

pub fn parse_compose_services_and_primary_port(yaml: &str) -> (Vec<String>, String, u16) {
    let services = parse_compose_services_detailed(yaml);
    if services.is_empty() {
        return (vec![String::from("app")], String::from("app"), 8000);
    }

    let summary: Vec<(String, Option<u16>)> = services
        .iter()
        .map(|svc| {
            let first_port = svc.ports.iter().find_map(ParsedPortEntry::primary_port);
            (svc.name.clone(), first_port)
        })
        .collect();

    let all_names: Vec<String> = summary.iter().map(|(n, _)| n.clone()).collect();
    let preferred = summary
        .iter()
        .find(|(n, p)| p.is_some() && !is_infra_backing_service_name(n))
        .or_else(|| summary.iter().find(|(_, p)| p.is_some()))
        .or_else(|| {
            summary
                .iter()
                .find(|(n, _)| !is_infra_backing_service_name(n))
        })
        .or_else(|| summary.first());
    let (primary_name, primary_port) = match preferred {
        Some((n, p)) => (n.clone(), p.unwrap_or(8000)),
        None => (String::from("app"), 8000),
    };
    (all_names, primary_name, primary_port)
}

pub fn parse_primary_compose_service_and_port(yaml: &str) -> (String, u16) {
    let (_, primary, port) = parse_compose_services_and_primary_port(yaml);
    (primary, port)
}

pub fn parse_dockerfile_exposed_ports(dockerfile_content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in dockerfile_content.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        let Some(first_ws) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let Some(directive) = trimmed.get(..first_ws) else {
            continue;
        };
        if !directive.eq_ignore_ascii_case("EXPOSE") {
            continue;
        }
        let Some(rest) = trimmed.get(first_ws..) else {
            continue;
        };
        for tok in rest.split_whitespace() {
            let expanded = expand_compose_env_defaults(tok);
            let clean = expanded.trim();
            let without_proto = clean.split('/').next().unwrap_or(clean);
            if let Some(port) = parse_port_number(without_proto)
                && seen.insert(port)
            {
                ports.push(port);
            }
        }
    }
    ports
}

pub fn render_dockerfile_compose_yaml(
    build_context: &Path,
    dockerfile_name: &str,
    exposed_ports: &[u16],
) -> String {
    let ctx_quoted = yaml_double_quote(&build_context.to_string_lossy());
    let df_quoted = yaml_double_quote(dockerfile_name);
    let mut yaml = String::from("services:\n  app:\n    build:\n");
    yaml.push_str(&format!("      context: {ctx_quoted}\n"));
    yaml.push_str(&format!("      dockerfile: {df_quoted}\n"));
    yaml.push_str("    ports:\n");
    if exposed_ports.is_empty() {
        yaml.push_str("      - \"127.0.0.1:0:8000\"\n");
    } else {
        for port in exposed_ports {
            let spec = yaml_double_quote(&format!("127.0.0.1:0:{port}"));
            yaml.push_str(&format!("      - {spec}\n"));
        }
    }
    yaml
}

fn create_tempdir_respecting_tmpdir(
    prefix: &str,
    anchor: Option<&Path>,
) -> std::io::Result<tempfile::TempDir> {
    if let Some(raw_tmp) = std::env::var_os("TMPDIR")
        && !raw_tmp.is_empty()
    {
        let base = PathBuf::from(raw_tmp);
        if (base.is_dir() || std::fs::create_dir_all(&base).is_ok())
            && let Ok(td) = tempfile::Builder::new().prefix(prefix).tempdir_in(&base)
        {
            return Ok(td);
        }
    }
    crate::sandbox::create_ssd_tempdir(prefix, anchor)
}

pub fn synthesize_dockerfile_compose(
    dockerfile: &Path,
) -> CtfResult<(tempfile::TempDir, PathBuf, Vec<u16>)> {
    let raw = std::fs::read_to_string(dockerfile)
        .map_err(|e| CtfError::io("read Dockerfile for canary compose synthesis", e))?;
    let mut ports = parse_dockerfile_exposed_ports(&raw);
    if ports.is_empty() {
        ports.push(8000);
    }
    let parent = dockerfile.parent().unwrap_or_else(|| Path::new("."));
    let build_context = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let dockerfile_name = dockerfile
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Dockerfile");
    let tempdir = create_tempdir_respecting_tmpdir("ctf-dockerfile-compose-", Some(&build_context))
        .map_err(|e| CtfError::io("create ephemeral Dockerfile compose dir", e))?;
    let compose_path = tempdir.path().join("compose.yml");
    let yaml = render_dockerfile_compose_yaml(&build_context, dockerfile_name, &ports);
    std::fs::write(&compose_path, yaml)
        .map_err(|e| CtfError::io("write synthesized Dockerfile compose.yml", e))?;
    Ok((tempdir, compose_path, ports))
}

fn collect_dockerfile_extracted_subdirs(
    extracted_root: &Path,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
) {
    let Ok(rd) = std::fs::read_dir(extracted_root) else {
        return;
    };
    let mut entries: Vec<std::fs::DirEntry> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if name.to_str().is_none_or(|s| s.starts_with('.')) {
            continue;
        }
        let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            out.push(path.clone());
        }
        if let Ok(inner_rd) = std::fs::read_dir(&path) {
            let mut inner: Vec<PathBuf> = inner_rd
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let n = e.file_name();
                    let ok = n
                        .to_str()
                        .is_some_and(|s| !s.starts_with('.') && !s.eq_ignore_ascii_case("__MACOSX"));
                    (ok && p.is_dir()).then_some(p)
                })
                .collect();
            inner.sort();
            if inner.len() == 1
                && let Some(only) = inner.into_iter().next()
            {
                let inner_key = std::fs::canonicalize(&only).unwrap_or_else(|_| only.clone());
                if seen.insert(inner_key) {
                    out.push(only);
                }
            }
        }
    }
}

pub fn find_dockerfile(challenge_dir: &Path) -> Option<PathBuf> {
    let mut subdirs = vec![
        challenge_dir.to_path_buf(),
        challenge_dir.join("challenge"),
        challenge_dir.join("chall"),
    ];
    let mut seen: HashSet<PathBuf> = subdirs
        .iter()
        .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone()))
        .collect();
    collect_dockerfile_extracted_subdirs(
        &challenge_dir.join("challenge").join("extracted"),
        &mut subdirs,
        &mut seen,
    );
    collect_dockerfile_extracted_subdirs(
        &challenge_dir.join("extracted"),
        &mut subdirs,
        &mut seen,
    );
    let filenames = ["Dockerfile", "dockerfile", "Containerfile"];
    for dir in subdirs {
        for name in filenames {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

async fn probe_port_ready(port: &ComposeServicePort) -> bool {
    let addr = ("127.0.0.1", port.host_port);
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(addr)).await
    else {
        return false;
    };
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_millis(40), stream.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return false,
        Ok(Ok(_)) => return true,
        Err(_) => {}
    }
    let http_probe = b"HEAD / HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if tokio::time::timeout(Duration::from_millis(250), stream.write_all(http_probe))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return false;
    }
    match tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => false,
        Ok(Ok(_)) | Err(_) => true,
    }
}

pub async fn wait_for_service_readiness(
    ports: &[ComposeServicePort],
    timeout: Duration,
) -> bool {
    if ports.is_empty() {
        return true;
    }
    let deadline = Instant::now() + timeout;
    let mut ready_flags = vec![false; ports.len()];
    loop {
        let mut all_ready = true;
        for (idx, port) in ports.iter().enumerate() {
            if ready_flags.get(idx).copied().unwrap_or(false) {
                continue;
            }
            if probe_port_ready(port).await {
                if let Some(slot) = ready_flags.get_mut(idx) {
                    *slot = true;
                }
            } else {
                all_ready = false;
            }
        }
        if all_ready {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(Duration::from_millis(COMPOSE_READINESS_BACKOFF_MS).min(remaining)).await;
    }
}

#[derive(Debug, Clone, Default)]
pub struct ComposeCliRunner {
    pub preferred_engine: Option<ComposeEngine>,
}

impl ComposeCliRunner {
    pub fn detect_engine(&self) -> Option<ComposeEngine> {
        if let Some(eng) = self.preferred_engine {
            return Some(eng);
        }
        let version_args = vec![String::from("compose"), String::from("version")];
        let info_args = vec![String::from("info")];
        for engine in [ComposeEngine::DockerCompose, ComposeEngine::PodmanCompose] {
            let prog = engine.program();
            if run_probe_with_timeout(prog, &version_args, Duration::from_secs(3))
                && run_probe_with_timeout(prog, &info_args, Duration::from_secs(3))
            {
                return Some(engine);
            }
        }
        None
    }

    pub async fn detect_engine_async(&self) -> Option<ComposeEngine> {
        if let Some(eng) = self.preferred_engine {
            return Some(eng);
        }
        for engine in [ComposeEngine::DockerCompose, ComposeEngine::PodmanCompose] {
            let prog = engine.program();
            let ver_ok = tokio::time::timeout(
                Duration::from_secs(3),
                TokioCommand::new(prog)
                    .args(["compose", "version"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|s| s.success());
            if !ver_ok {
                continue;
            }
            let info_ok = tokio::time::timeout(
                Duration::from_secs(3),
                TokioCommand::new(prog)
                    .args(["info"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|s| s.success());
            if info_ok {
                return Some(engine);
            }
        }
        None
    }

    pub fn generate_canary_flag() -> String {
        let mut bytes = [0u8; 16];
        rand::fill(&mut bytes);
        format!("VERIFY_CANARY{{{}}}", hex::encode(bytes))
    }

    pub fn render_override_yaml(
        engine: ComposeEngine,
        services: &[String],
        container_ports: &[(String, u16)],
        canary_flag: &str,
        flag_file_mount: Option<&Path>,
    ) -> String {
        let mut yaml = String::from("services:\n");
        let mut port_map: HashMap<&str, Vec<u16>> = HashMap::new();
        for (svc, port) in container_ports {
            let entry = port_map.entry(svc.as_str()).or_default();
            if !entry.contains(port) {
                entry.push(*port);
            }
        }
        let quoted_flag = yaml_double_quote(canary_flag);
        let owner_pid = std::process::id();
        let created_at = Utc::now().timestamp();

        for svc in services {
            let safe_svc = yaml_safe_key(svc);
            let mapped_ports = port_map.get(svc.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            yaml.push_str(&format!("  {safe_svc}:\n"));
            yaml.push_str("    restart: \"no\"\n");
            yaml.push_str("    mem_limit: \"1024m\"\n");
            if engine == ComposeEngine::DockerCompose {
                yaml.push_str("    memswap_limit: \"1024m\"\n");
            }
            yaml.push_str("    shm_size: \"128m\"\n");
            yaml.push_str("    cpus: 1.0\n");
            yaml.push_str("    pids_limit: 256\n");
            if engine == ComposeEngine::PodmanCompose
                || mapped_ports.iter().any(|&p| p < 1024)
            {
                yaml.push_str("    sysctls:\n");
                yaml.push_str("      net.ipv4.ip_unprivileged_port_start: 0\n");
            }
            yaml.push_str("    security_opt:\n");
            yaml.push_str("      - \"no-new-privileges:true\"\n");
            yaml.push_str("    labels:\n");
            yaml.push_str("      ctf-toolkit.canary: \"true\"\n");
            yaml.push_str(&format!("      ctf-toolkit.owner_pid: \"{owner_pid}\"\n"));
            yaml.push_str(&format!("      ctf-toolkit.created_at: \"{created_at}\"\n"));
            yaml.push_str("    environment:\n");
            yaml.push_str(&format!("      FLAG: {quoted_flag}\n"));
            yaml.push_str(&format!("      CTF_FLAG: {quoted_flag}\n"));
            match (engine, mapped_ports.is_empty()) {
                (ComposeEngine::DockerCompose, false) => {
                    yaml.push_str("    ports: !override\n");
                    for cport in mapped_ports {
                        let port_spec = yaml_double_quote(&format!("127.0.0.1:0:{cport}"));
                        yaml.push_str(&format!("      - {port_spec}\n"));
                    }
                }
                (ComposeEngine::DockerCompose, true) => {
                    yaml.push_str("    ports: !reset []\n");
                }
                (ComposeEngine::PodmanCompose, false) => {
                    yaml.push_str("    ports:\n");
                    for cport in mapped_ports {
                        let port_spec = yaml_double_quote(&format!("127.0.0.1:0:{cport}"));
                        yaml.push_str(&format!("      - {port_spec}\n"));
                    }
                }
                (ComposeEngine::PodmanCompose, true) => {}
            }
            if let Some(host_flag_file) = flag_file_mount {
                yaml.push_str("    volumes:\n");
                let vol_spec =
                    yaml_double_quote(&format!("{}:/flag.txt:ro", host_flag_file.to_string_lossy()));
                yaml.push_str(&format!("      - {vol_spec}\n"));
            }
        }
        yaml
    }

    async fn run_compose_step_with_pg(
        program: &str,
        args: &[String],
        tmpdir: &Path,
        timeout_secs: u64,
        io_ctx: &'static str,
        timeout_msg: &'static str,
    ) -> CtfResult<std::process::Output> {
        let mut cmd = TokioCommand::new(program);
        cmd.args(args)
            .env("TMPDIR", tmpdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let child = cmd.spawn().map_err(|e| CtfError::io(io_ctx, e))?;
        let mut pg_guard = ProcessGroupDropGuard::new(child.id(), None);
        let res =
            tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output()).await;
        match res {
            Ok(Ok(out)) => {
                pg_guard.disarm();
                Ok(out)
            }
            Ok(Err(e)) => {
                drop(pg_guard);
                Err(CtfError::io(io_ctx, e))
            }
            Err(_) => {
                drop(pg_guard);
                Err(CtfError::verifier(timeout_msg))
            }
        }
    }

    async fn cleanup_project_networks_and_images(program: &str, project_name: &str) {
        let net_filter = format!("name={project_name}");
        let mut nets = vec![format!("{project_name}_default")];
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(5),
            TokioCommand::new(program)
                .args(["network", "ls", "-q", "--filter", &net_filter])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
            && out.status.success()
        {
            for id in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                if !id.is_empty() && !nets.iter().any(|n| n == id) {
                    nets.push(id.to_owned());
                }
            }
        }
        for net in nets {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                TokioCommand::new(program)
                    .args(["network", "rm", &net])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await;
        }
        let img_filter = format!("reference={project_name}*");
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(5),
            TokioCommand::new(program)
                .args(["images", "-q", "--filter", &img_filter])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
            && out.status.success()
        {
            let img_ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !img_ids.is_empty() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    TokioCommand::new(program)
                        .args(["rmi", "-f"])
                        .args(&img_ids)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true)
                        .status(),
                )
                .await;
            }
        }
    }

    pub async fn start_canary_harness(
        &self,
        compose_file: &Path,
        services: &[String],
        container_ports: &[(String, u16)],
    ) -> CtfResult<CanaryComposeSession> {
        let engine = self.detect_engine_async().await.ok_or_else(|| {
            CtfError::verifier("neither docker compose nor podman compose is available")
        })?;
        if services.is_empty() {
            return Err(CtfError::validation(
                "services",
                "at least one compose service is required for canary verification",
            ));
        }

        let canary_flag = Self::generate_canary_flag();
        let short_id = Uuid::new_v4().simple().to_string();
        let prefix = short_id.get(..12).unwrap_or("canary");
        let project_name = format!("ctf-verify-{prefix}");

        let private_dir = crate::sandbox::create_ssd_tempdir(
            &format!("{project_name}-"),
            compose_file.parent(),
        )
        .map_err(|e| CtfError::io("create private canary dir", e))?;
        let canary_dir = private_dir.keep();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&canary_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| CtfError::io("chmod 0700 private canary dir", e))?;
        }

        let override_file = canary_dir.join(format!("{project_name}-override.yml"));
        let canary_flag_file = canary_dir.join(format!("{project_name}-flag.txt"));

        if let Err(err) = std::fs::write(&canary_flag_file, format!("{canary_flag}\n")) {
            remove_canary_paths(
                &override_file,
                Some(&canary_flag_file),
                Some(&canary_dir),
                None,
            );
            return Err(CtfError::io("write canary flag file", err));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &canary_flag_file,
                std::fs::Permissions::from_mode(0o644),
            );
        }

        let (effective_compose_file, project_directory) = if engine == ComposeEngine::PodmanCompose
        {
            let orig_raw = match std::fs::read_to_string(compose_file) {
                Ok(raw) => raw,
                Err(err) => {
                    remove_canary_paths(
                        &override_file,
                        Some(&canary_flag_file),
                        Some(&canary_dir),
                        None,
                    );
                    return Err(CtfError::io("read base compose file for podman", err));
                }
            };
            let stripped = strip_compose_ports_yaml(&orig_raw);
            let stripped_path = canary_dir.join(format!("{project_name}-base.yml"));
            if let Err(err) = std::fs::write(&stripped_path, stripped) {
                remove_canary_paths(
                    &override_file,
                    Some(&canary_flag_file),
                    Some(&canary_dir),
                    None,
                );
                return Err(CtfError::io("write stripped compose file for podman", err));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &stripped_path,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            let proj_dir = compose_file
                .parent()
                .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
            (stripped_path, proj_dir)
        } else {
            (compose_file.to_path_buf(), None)
        };

        let override_yaml = Self::render_override_yaml(
            engine,
            services,
            container_ports,
            &canary_flag,
            Some(&canary_flag_file),
        );
        if let Err(err) = std::fs::write(&override_file, override_yaml) {
            remove_canary_paths(
                &override_file,
                Some(&canary_flag_file),
                Some(&canary_dir),
                None,
            );
            return Err(CtfError::io("write compose override file", err));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&override_file, std::fs::Permissions::from_mode(0o600));
        }

        let mut session = CanaryComposeSession {
            engine,
            compose_file: effective_compose_file.clone(),
            override_file: override_file.clone(),
            canary_flag_file: Some(canary_flag_file),
            project_name: project_name.clone(),
            canary_flag,
            service_ports: BTreeMap::new(),
            published_ports: Vec::new(),
            project_directory: project_directory.clone(),
            canary_dir: Some(canary_dir.clone()),
            extra_cleanup_dir: None,
            active: true,
        };

        let base_args = build_compose_base_args(
            &project_name,
            &effective_compose_file,
            &override_file,
            project_directory.as_deref(),
        );

        let mut build_args = base_args.clone();
        build_args.push(String::from("build"));
        let build_out = match Self::run_compose_step_with_pg(
            engine.program(),
            &build_args,
            &canary_dir,
            COMPOSE_BUILD_TIMEOUT_SECS,
            "build compose canary harness",
            "compose canary build timed out",
        )
        .await
        {
            Ok(out) => out,
            Err(err) => {
                let _ = Self::teardown(&mut session).await;
                return Err(err);
            }
        };
        if !build_out.status.success() {
            let stderr = String::from_utf8_lossy(&build_out.stderr).trim().to_owned();
            let _ = Self::teardown(&mut session).await;
            return Err(CtfError::verifier(format!(
                "compose canary build failed: {stderr}"
            )));
        }

        let mut up_args = base_args.clone();
        up_args.extend([
            String::from("up"),
            String::from("-d"),
            String::from("--no-build"),
        ]);
        if engine == ComposeEngine::DockerCompose {
            up_args.extend([
                String::from("--wait"),
                String::from("--wait-timeout"),
                String::from("45"),
            ]);
        }
        let status = match Self::run_compose_step_with_pg(
            engine.program(),
            &up_args,
            &canary_dir,
            COMPOSE_UP_TIMEOUT_SECS,
            "launch compose canary harness",
            "compose canary up timed out",
        )
        .await
        {
            Ok(out) => out,
            Err(err) => {
                let _ = Self::teardown(&mut session).await;
                return Err(err);
            }
        };

        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr).trim().to_owned();
            let _ = Self::teardown(&mut session).await;
            return Err(CtfError::verifier(format!(
                "compose canary up failed: {stderr}"
            )));
        }

        for (svc, cport) in container_ports {
            let mut port_args = base_args.clone();
            port_args.extend([String::from("port"), svc.clone(), cport.to_string()]);
            let mut port_cmd = TokioCommand::new(engine.program());
            port_cmd
                .args(&port_args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);

            let port_res = tokio::time::timeout(
                Duration::from_secs(COMPOSE_PORT_TIMEOUT_SECS),
                port_cmd.output(),
            )
            .await;
            let port_out = match port_res {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    let _ = Self::teardown(&mut session).await;
                    return Err(CtfError::io("query compose ephemeral port", e));
                }
                Err(_) => {
                    let _ = Self::teardown(&mut session).await;
                    return Err(CtfError::verifier("query compose ephemeral port timed out"));
                }
            };
            if port_out.status.success() {
                let text = String::from_utf8_lossy(&port_out.stdout);
                for line in text.lines() {
                    if let Some(host_port) = line
                        .trim()
                        .rsplit(':')
                        .next()
                        .and_then(|p| p.parse::<u16>().ok())
                        .filter(|&p| p > 0)
                    {
                        session.service_ports.entry(svc.clone()).or_insert(host_port);
                        let entry = ComposeServicePort {
                            service: svc.clone(),
                            host_port,
                            container_port: *cport,
                        };
                        if !session.published_ports.contains(&entry) {
                            session.published_ports.push(entry);
                        }
                    }
                }
            }
        }

        if engine == ComposeEngine::PodmanCompose && !session.published_ports.is_empty() {
            let _ = wait_for_service_readiness(
                &session.published_ports,
                Duration::from_secs(COMPOSE_READINESS_TIMEOUT_SECS),
            )
            .await;
        }

        Ok(session)
    }

    pub async fn start_dockerfile_canary_harness(
        &self,
        dockerfile: &Path,
    ) -> CtfResult<CanaryComposeSession> {
        let (tempdir, compose_path, ports) = synthesize_dockerfile_compose(dockerfile)?;
        let services = vec![String::from("app")];
        let container_ports: Vec<(String, u16)> = ports
            .into_iter()
            .map(|p| (String::from("app"), p))
            .collect();
        let mut session = self
            .start_canary_harness(&compose_path, &services, &container_ports)
            .await?;
        session.extra_cleanup_dir = Some(tempdir.keep());
        Ok(session)
    }

    pub async fn teardown(session: &mut CanaryComposeSession) -> CtfResult<()> {
        if !session.active {
            return Ok(());
        }
        session.active = false;
        let program = session.engine.program();
        let mut down_args = build_compose_base_args(
            &session.project_name,
            &session.compose_file,
            &session.override_file,
            session.project_directory.as_deref(),
        );
        down_args.extend([
            String::from("down"),
            String::from("-v"),
            String::from("--remove-orphans"),
            String::from("--timeout"),
            String::from("2"),
            String::from("--rmi"),
            String::from("local"),
        ]);
        let mut down_cmd = TokioCommand::new(program);
        down_cmd
            .args(&down_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let down_ok = tokio::time::timeout(
            Duration::from_secs(COMPOSE_DOWN_TIMEOUT_SECS),
            down_cmd.status(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|s| s.success());
        if !down_ok {
            let filter = format!("label=com.docker.compose.project={}", session.project_name);
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(5),
                TokioCommand::new(program)
                    .args(["ps", "-aq", "--filter", &filter])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
                && out.status.success()
            {
                let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if !ids.is_empty() {
                    let mut rm_cmd = TokioCommand::new(program);
                    rm_cmd
                        .args(["rm", "-f", "-v"])
                        .args(&ids)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    let _ = tokio::time::timeout(Duration::from_secs(10), rm_cmd.status()).await;
                }
            }
        }
        Self::cleanup_project_networks_and_images(program, &session.project_name).await;
        session.cleanup_files();
        Ok(())
    }

    async fn reap_orphan_canaries_for_engine(engine: ComposeEngine) -> usize {
        let prog = engine.program();
        let Ok(Ok(ps_out)) = tokio::time::timeout(
            Duration::from_secs(5),
            TokioCommand::new(prog)
                .args(["ps", "-aq", "--filter", "label=ctf-toolkit.canary=true"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        else {
            return 0;
        };
        if !ps_out.status.success() {
            return 0;
        }
        let ids: Vec<String> = String::from_utf8_lossy(&ps_out.stdout)
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if ids.is_empty() {
            return 0;
        }
        let Ok(Ok(insp_out)) = tokio::time::timeout(
            Duration::from_secs(10),
            TokioCommand::new(prog)
                .arg("inspect")
                .args(&ids)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        else {
            return 0;
        };
        if !insp_out.status.success() {
            return 0;
        }
        let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&insp_out.stdout) else {
            return 0;
        };
        let now = Utc::now().timestamp();
        let mut stale_ids: Vec<String> = Vec::new();
        let mut stale_projects: HashSet<String> = HashSet::new();
        let mut live_projects: HashSet<String> = HashSet::new();
        for item in &items {
            let Some(cid) = item.get("Id").and_then(Value::as_str) else {
                continue;
            };
            let labels = item
                .get("Config")
                .and_then(|c| c.get("Labels"))
                .and_then(Value::as_object);
            let owner_pid = labels
                .and_then(|l| l.get("ctf-toolkit.owner_pid"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u32>().ok());
            let created_at = labels
                .and_then(|l| l.get("ctf-toolkit.created_at"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok());
            let project = labels
                .and_then(|l| l.get("com.docker.compose.project"))
                .and_then(Value::as_str)
                .filter(|p| p.starts_with("ctf-verify-"));
            let owner_dead = owner_pid.is_some_and(|p| {
                #[cfg(target_os = "linux")]
                {
                    !Path::new(&format!("/proc/{p}")).exists()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = p;
                    false
                }
            });
            let expired = created_at.is_some_and(|ts| now.saturating_sub(ts) > 3600);
            if owner_dead || expired {
                stale_ids.push(cid.to_owned());
                if let Some(proj) = project {
                    stale_projects.insert(proj.to_owned());
                }
            } else if let Some(proj) = project {
                live_projects.insert(proj.to_owned());
            }
        }
        if stale_ids.is_empty() {
            return 0;
        }
        let count = stale_ids.len();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            TokioCommand::new(prog)
                .args(["rm", "-f", "-v"])
                .args(&stale_ids)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await;
        for proj in stale_projects {
            if !live_projects.contains(&proj) {
                Self::cleanup_project_networks_and_images(prog, &proj).await;
            }
        }
        count
    }

    pub async fn reap_orphan_canaries(&self) -> usize {
        let mut total = 0usize;
        for engine in [ComposeEngine::DockerCompose, ComposeEngine::PodmanCompose] {
            total = total.saturating_add(Self::reap_orphan_canaries_for_engine(engine).await);
        }
        total
    }
}

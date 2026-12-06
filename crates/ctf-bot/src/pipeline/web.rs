use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::strategy::ToolchainInventory;

use super::{
    Stage0Finding, is_noise_or_secret_rel, remaining_ms, resolve_tool, run_tool_bounded,
};

#[derive(Default)]
struct ComposeServiceInfo {
    ports: Vec<String>,
    links: Vec<String>,
    depends_on: Vec<String>,
    env_keys: Vec<String>,
}

fn parse_compose_services(content: &str) -> BTreeMap<String, ComposeServiceInfo> {
    let mut services: BTreeMap<String, ComposeServiceInfo> = BTreeMap::new();
    let mut in_services = false;
    let mut current_service: Option<String> = None;
    let mut current_section: Option<&'static str> = None;
    let mut service_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
        if indent == 0 {
            in_services = trimmed == "services:";
            current_service = None;
            current_section = None;
            service_indent = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if service_indent.is_none() && trimmed.ends_with(':') && !trimmed.starts_with('-') {
            service_indent = Some(indent);
        }
        if Some(indent) == service_indent && trimmed.ends_with(':') && !trimmed.starts_with('-') {
            let svc = trimmed.trim_end_matches(':').trim().to_owned();
            if !svc.is_empty() {
                services.entry(svc.clone()).or_default();
                current_service = Some(svc);
                current_section = None;
            }
            continue;
        }
        let Some(ref svc_name) = current_service else {
            continue;
        };
        let Some(info) = services.get_mut(svc_name) else {
            continue;
        };
        if !trimmed.starts_with('-') && trimmed.ends_with(':') {
            let sec = trimmed.trim_end_matches(':').trim();
            current_section = match sec {
                "ports" => Some("ports"),
                "links" => Some("links"),
                "depends_on" => Some("depends_on"),
                "environment" => Some("environment"),
                _ => None,
            };
            continue;
        }
        match current_section {
            Some("ports") if trimmed.starts_with('-') => {
                let item = trimmed
                    .trim_start_matches('-')
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if !item.is_empty() && info.ports.len() < 8 {
                    info.ports.push(item.to_owned());
                }
            }
            Some("links") if trimmed.starts_with('-') => {
                let item = trimmed
                    .trim_start_matches('-')
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if !item.is_empty() && info.links.len() < 8 {
                    info.links.push(item.to_owned());
                }
            }
            Some("depends_on") => {
                let item = if let Some(rest) = trimmed.strip_prefix('-') {
                    rest.trim().trim_matches(|c| c == '"' || c == '\'')
                } else if trimmed.ends_with(':') {
                    trimmed.trim_end_matches(':').trim()
                } else {
                    ""
                };
                if !item.is_empty() && info.depends_on.len() < 8 {
                    info.depends_on.push(item.to_owned());
                }
            }
            Some("environment") => {
                let raw = trimmed.trim_start_matches('-').trim();
                let key = raw
                    .split_once('=')
                    .or_else(|| raw.split_once(':'))
                    .map_or(raw, |(k, _)| k)
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if !key.is_empty()
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && info.env_keys.len() < 12
                {
                    info.env_keys.push(key.to_owned());
                }
            }
            _ => {}
        }
    }
    services
}

fn parse_proxy_routes(content: &str) -> Vec<String> {
    let mut routes = Vec::new();
    let mut current_loc: Option<String> = None;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("location ") {
            let loc = rest.trim_end_matches('{').trim();
            if !loc.is_empty() {
                current_loc = Some(loc.to_owned());
            }
        } else if let Some(rest) = trimmed.strip_prefix("proxy_pass ") {
            let target = rest.trim_end_matches(';').trim();
            if !target.is_empty() {
                let entry = match current_loc.as_deref() {
                    Some(loc) => format!("{loc} -> {target}"),
                    None => format!("proxy_pass -> {target}"),
                };
                if routes.len() < 12 && !routes.contains(&entry) {
                    routes.push(entry);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("reverse_proxy ") {
            let target = rest.trim();
            if !target.is_empty() && routes.len() < 12 {
                routes.push(format!("reverse_proxy -> {target}"));
            }
        } else if trimmed == "}" {
            current_loc = None;
        }
    }
    routes
}

pub(super) fn run_web_stage0(
    challenge_dir: &Path,
    literal_files: &[String],
    toolchain: &ToolchainInventory,
    budget_ms: u64,
) -> (Vec<Stage0Finding>, Option<Value>) {
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut findings = Vec::new();
    let mut services_json = serde_json::Map::new();
    let mut proxy_routes: Vec<String> = Vec::new();
    let mut backend_routes: Vec<String> = Vec::new();

    for rel in literal_files {
        if is_noise_or_secret_rel(rel) {
            continue;
        }
        let low = rel.replace('\\', "/").to_ascii_lowercase();
        let name = low.rsplit('/').next().unwrap_or(low.as_str());
        let full = challenge_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }

        if matches!(
            name,
            "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
        ) && let Ok(content) = fs::read_to_string(&full)
        {
            let parsed = parse_compose_services(&content);
            if !parsed.is_empty() {
                let mut svc_summaries = Vec::new();
                for (svc, info) in parsed {
                    let mut desc = svc.clone();
                    if !info.ports.is_empty() {
                        desc.push_str(&format!("(ports:{})", info.ports.join(",")));
                    }
                    if !info.links.is_empty() {
                        desc.push_str(&format!("(links:{})", info.links.join(",")));
                    }
                    svc_summaries.push(desc);
                    services_json.insert(
                        svc,
                        json!({
                            "ports": info.ports,
                            "links": info.links,
                            "depends_on": info.depends_on,
                            "env_keys": info.env_keys,
                        }),
                    );
                }
                findings.push(Stage0Finding {
                    domain: String::from("web_audit"),
                    kind: String::from("compose_topology"),
                    summary: format!(
                        "Compose `{rel}` services: {}",
                        svc_summaries.join(", ")
                    ),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
            }
        } else if (name == "nginx.conf" || name == "caddyfile" || low.ends_with(".conf"))
            && let Ok(content) = fs::read_to_string(&full)
        {
            let routes = parse_proxy_routes(&content);
            if !routes.is_empty() {
                findings.push(Stage0Finding {
                    domain: String::from("web_audit"),
                    kind: String::from("proxy_routes"),
                    summary: format!("Proxy `{rel}` routes: {}", routes.join(" ; ")),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
                for r in routes {
                    if !proxy_routes.contains(&r) {
                        proxy_routes.push(r);
                    }
                }
            }
        }
    }

    if remaining_ms(deadline) >= 150
        && let Some(rg) = resolve_tool(toolchain, "rg")
    {
        let rg_budget = remaining_ms(deadline).min(600);
        let args = vec![
            String::from("--json"),
            String::from("--max-count"),
            String::from("20"),
            String::from("--max-columns"),
            String::from("180"),
            String::from("-g"),
            String::from("!node_modules/**"),
            String::from("-g"),
            String::from("!*.min.*"),
            String::from("-g"),
            String::from("!*lock*"),
            String::from("-g"),
            String::from("!dist/**"),
            String::from("-g"),
            String::from("!build/**"),
            String::from("-g"),
            String::from("!.git/**"),
            String::from(
                r#"(@\w+\.(route|get|post|put|delete)\s*\(|(app|router|fastify|server)\.(get|post|put|delete|all|use)\s*\(\s*['"/]|http\.HandleFunc\s*\(|Route::(get|post|put|delete)\s*\()"#,
            ),
            String::from("."),
        ];
        if let Some(out) = run_tool_bounded(
            &rg,
            &args,
            challenge_dir,
            &[],
            rg_budget,
            48 * 1024,
        ) && !out.timed_out
            && out.exit_code == 0
        {
            for line in out.stdout.lines() {
                if backend_routes.len() >= 20 {
                    break;
                }
                let Ok(ev) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                if ev.get("type").and_then(Value::as_str) != Some("match") {
                    continue;
                }
                let Some(data) = ev.get("data") else {
                    continue;
                };
                let rel_path = data
                    .pointer("/path/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim_start_matches("./");
                let line_num = data
                    .get("line_number")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let text = data
                    .pointer("/lines/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if !rel_path.is_empty() && !text.is_empty() && !is_noise_or_secret_rel(rel_path) {
                    let snippet: String = text.chars().take(90).collect();
                    let entry = format!("{rel_path}:{line_num} {snippet}");
                    if !backend_routes.contains(&entry) {
                        backend_routes.push(entry);
                    }
                }
            }
            if !backend_routes.is_empty() {
                let preview: Vec<String> = backend_routes.iter().take(6).cloned().collect();
                findings.push(Stage0Finding {
                    domain: String::from("web_audit"),
                    kind: String::from("route_inventory"),
                    summary: format!(
                        "Static route inventory ({} hits): {}",
                        backend_routes.len(),
                        preview.join(" | ")
                    ),
                    artifact: None,
                    verified: true,
                });
            }
        }
    }

    let arch_json = if !services_json.is_empty()
        || !proxy_routes.is_empty()
        || !backend_routes.is_empty()
    {
        Some(json!({
            "services": services_json,
            "proxy_routes": proxy_routes,
            "backend_routes": backend_routes,
        }))
    } else {
        None
    };

    (findings, arch_json)
}

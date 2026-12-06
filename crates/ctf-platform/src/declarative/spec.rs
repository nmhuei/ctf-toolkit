use std::collections::BTreeMap;
use std::path::Path;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::extension::{ExtensionKey, ExtensionLayer, ExtensionRegistry};
use ctf_core::models::PlatformCapabilities;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::traits::ContainerPolicy;
use crate::util::percent_decode;

pub const BUILTIN_ASISCTF_TOML: &str = include_str!("../../platforms/asisctf.toml");
pub const BUILTIN_CYLAB_TOML: &str = include_str!("../../platforms/cylab.toml");
pub const BUILTIN_TFCCTF_TOML: &str = include_str!("../../platforms/tfcctf.toml");
pub const BUILTIN_NOCTF_TOML: &str = include_str!("../../platforms/noctf.toml");
pub const BUILTIN_PICOCTF_TOML: &str = include_str!("../../platforms/picoctf.toml");
pub const BUILTIN_HTBCTF_TOML: &str = include_str!("../../platforms/htbctf.toml");

pub const DEFAULT_MAX_PAGES: usize = 50;
pub const DEFAULT_MAX_ITEMS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CsrfFromCookie {
    pub cookie_name: String,
    pub header_name: String,
    pub url_decode: bool,
}

impl CsrfFromCookie {
    pub fn build_header(&self, cookie_value: &str) -> Option<(String, String)> {
        let trimmed = cookie_value.trim();
        if trimmed.is_empty() || self.header_name.trim().is_empty() {
            return None;
        }
        let val = if self.url_decode {
            percent_decode(trimmed)
        } else {
            trimmed.to_owned()
        };
        Some((self.header_name.clone(), val))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ApiRoutingSpec {
    pub host_contains: Option<String>,
    pub api_base_url: Option<String>,
    pub manager_base_url: Option<String>,
    pub instance_domain: Option<String>,
    pub scoreboard_prefix_to_api_dash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProbeSpec {
    pub path: String,
    pub expect_json_array: bool,
    pub required_item_keys: Vec<String>,
    pub required_keys: Vec<String>,
    pub any_keys: Vec<String>,
    pub allowed_statuses: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EndpointsSpec {
    pub auth_check: Option<String>,
    pub challenges: Option<String>,
    pub challenge_detail: Option<String>,
    pub submit: Option<String>,
    pub scoreboard: Option<String>,
    pub rules: Option<String>,
    pub event_times: Option<String>,
    pub notices: Option<String>,
    pub instance_start: Option<String>,
    pub instance_stop: Option<String>,
    pub instance_extend: Option<String>,
    pub instance_status: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PaginationKind {
    #[default]
    None,
    DrfPage,
    OffsetLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PaginationSpec {
    pub kind: PaginationKind,
    pub page_param: String,
    pub page_size_param: String,
    pub page_size: usize,
    pub next_expr: Option<String>,
    pub total_expr: Option<String>,
    pub max_pages: Option<usize>,
    pub max_items: Option<usize>,
}

impl Default for PaginationSpec {
    fn default() -> Self {
        Self {
            kind: PaginationKind::None,
            page_param: String::from("page"),
            page_size_param: String::from("page_size"),
            page_size: 100,
            next_expr: Some(String::from("next")),
            total_expr: Some(String::from("count")),
            max_pages: Some(DEFAULT_MAX_PAGES),
            max_items: Some(DEFAULT_MAX_ITEMS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MappingSpec {
    pub challenges_root: String,
    pub categories_map_root: Option<String>,
    pub detail_root: Option<String>,
    pub id: String,
    pub name: String,
    pub category: String,
    pub tags: Option<String>,
    pub points: String,
    pub description: String,
    pub author: Option<String>,
    pub solved: Option<String>,
    pub solves_count: Option<String>,
    pub connection_info: Option<String>,
    pub files: Option<String>,
    pub file_url_expr: Option<String>,
    pub file_name_expr: Option<String>,
    pub hints: Option<String>,
    pub extract_links_from_description: bool,
}

impl Default for MappingSpec {
    fn default() -> Self {
        Self {
            challenges_root: String::from("data"),
            categories_map_root: None,
            detail_root: None,
            id: String::from("id"),
            name: String::from("name"),
            category: String::from("category"),
            tags: None,
            points: String::from("points"),
            description: String::from("description"),
            author: None,
            solved: None,
            solves_count: None,
            connection_info: None,
            files: None,
            file_url_expr: None,
            file_name_expr: None,
            hints: None,
            extract_links_from_description: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubmitSpec {
    pub method: String,
    pub content_type: String,
    pub flag_param: String,
    pub id_param: Option<String>,
    pub id_as_int: bool,
    pub status_expr: Option<String>,
    pub success_expr: Option<String>,
    pub message_expr: Option<String>,
    pub success_http_statuses: Vec<u16>,
    pub incorrect_http_statuses: Vec<u16>,
}

impl Default for SubmitSpec {
    fn default() -> Self {
        Self {
            method: String::from("POST"),
            content_type: String::from("json"),
            flag_param: String::from("flag"),
            id_param: None,
            id_as_int: false,
            status_expr: None,
            success_expr: None,
            message_expr: None,
            success_http_statuses: Vec::new(),
            incorrect_http_statuses: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScoreboardMode {
    #[default]
    Json,
    HtmlTable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ScoreboardSpec {
    pub mode: ScoreboardMode,
    pub root_expr: Option<String>,
    pub rank_expr: Option<String>,
    pub team_id_expr: Option<String>,
    pub team_expr: Option<String>,
    pub score_expr: Option<String>,
    pub solves_expr: Option<String>,
    pub table_selector: Option<String>,
    pub row_selector: Option<String>,
    pub skip_header_rows: usize,
    pub rank_col: usize,
    pub team_col: usize,
    pub score_col: usize,
    pub me_row_class: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RulesMode {
    #[default]
    Json,
    Html,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RulesSpec {
    pub mode: RulesMode,
    pub expr: Option<String>,
    pub selector: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EventTimesSpec {
    pub start_expr: Option<String>,
    pub end_expr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerSpec {
    pub start_method: String,
    pub stop_method: String,
    pub extend_method: Option<String>,
    pub start_body_id_field: Option<String>,
    #[serde(default)]
    pub start_body_id_as_int: bool,
    #[serde(default)]
    pub start_body_extra: BTreeMap<String, String>,
    pub status_expr: Option<String>,
    pub endpoint_expr: Option<String>,
    pub endpoint_host_expr: Option<String>,
    pub endpoint_port_expr: Option<String>,
    pub remaining_secs_expr: Option<String>,
    pub expires_at_expr: Option<String>,
    pub restart_rotates_flag: bool,
    pub min_op_gap_secs: u64,
    pub max_renews: Option<u32>,
}

impl Default for ContainerSpec {
    fn default() -> Self {
        Self {
            start_method: String::from("POST"),
            stop_method: String::from("DELETE"),
            extend_method: None,
            start_body_id_field: None,
            start_body_id_as_int: false,
            start_body_extra: BTreeMap::new(),
            status_expr: None,
            endpoint_expr: None,
            endpoint_host_expr: None,
            endpoint_port_expr: None,
            remaining_secs_expr: None,
            expires_at_expr: None,
            restart_rotates_flag: true,
            min_op_gap_secs: 0,
            max_renews: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeclarativeSpec {
    pub key: String,
    pub display_name: String,
    pub throttle_secs: f64,
    pub html_markers: Vec<String>,
    pub cookie_hints: Vec<String>,
    pub url_patterns: Vec<String>,
    pub capabilities: PlatformCapabilities,
    pub default_headers: BTreeMap<String, String>,
    pub csrf_from_cookie: Option<CsrfFromCookie>,
    pub api_routing: Option<ApiRoutingSpec>,
    pub probe: Option<ProbeSpec>,
    pub endpoints: EndpointsSpec,
    pub pagination: Option<PaginationSpec>,
    pub mapping: MappingSpec,
    pub submit: SubmitSpec,
    pub scoreboard: Option<ScoreboardSpec>,
    pub rules: Option<RulesSpec>,
    pub event_times: Option<EventTimesSpec>,
    pub container: Option<ContainerSpec>,
}

impl Default for DeclarativeSpec {
    fn default() -> Self {
        Self {
            key: String::new(),
            display_name: String::new(),
            throttle_secs: 2.0,
            html_markers: Vec::new(),
            cookie_hints: Vec::new(),
            url_patterns: Vec::new(),
            capabilities: PlatformCapabilities::default(),
            default_headers: BTreeMap::new(),
            csrf_from_cookie: None,
            api_routing: None,
            probe: None,
            endpoints: EndpointsSpec::default(),
            pagination: None,
            mapping: MappingSpec::default(),
            submit: SubmitSpec::default(),
            scoreboard: None,
            rules: None,
            event_times: None,
            container: None,
        }
    }
}

impl DeclarativeSpec {
    pub fn from_toml_str(src: &str) -> CtfResult<Self> {
        let mut spec: Self = toml::from_str(src)?;
        let valid_key = ExtensionKey::new(&spec.key)?;
        spec.key = valid_key.as_str().to_owned();
        if spec.display_name.trim().is_empty() {
            spec.display_name = spec.key.clone();
        }
        if !spec.throttle_secs.is_finite() || spec.throttle_secs <= 0.0 {
            spec.throttle_secs = 2.0;
        }
        Ok(spec)
    }

    pub fn container_policy(&self) -> ContainerPolicy {
        match &self.container {
            Some(c) => ContainerPolicy {
                min_op_gap_secs: c.min_op_gap_secs,
                max_renews: c.max_renews,
                restart_rotates_flag: c.restart_rotates_flag,
                supports_extend: self.endpoints.instance_extend.is_some(),
                supports_status: self.endpoints.instance_status.is_some(),
            },
            None => ContainerPolicy::default(),
        }
    }

    pub fn resolve_api_base(&self, base_url: &Url) -> CtfResult<Url> {
        if let Some(routing) = &self.api_routing {
            let host = base_url.host_str().unwrap_or("").to_ascii_lowercase();
            if let (Some(needle), Some(api_base)) =
                (&routing.host_contains, &routing.api_base_url)
                && host.contains(&needle.to_ascii_lowercase())
            {
                return Url::parse(api_base).map_err(CtfError::from);
            }
            if routing.scoreboard_prefix_to_api_dash
                && let Some(rest) = host.strip_prefix("scoreboard.")
            {
                let scheme = base_url.scheme();
                let rewritten = format!("{scheme}://api-{rest}");
                return Url::parse(&rewritten).map_err(CtfError::from);
            }
        }
        Ok(base_url.clone())
    }

    pub fn resolve_manager_base(&self, base_url: &Url) -> CtfResult<Url> {
        if let Some(routing) = &self.api_routing {
            let host = base_url.host_str().unwrap_or("").to_ascii_lowercase();
            if let (Some(needle), Some(mgr_base)) =
                (&routing.host_contains, &routing.manager_base_url)
                && host.contains(&needle.to_ascii_lowercase())
            {
                return Url::parse(mgr_base).map_err(CtfError::from);
            }
        }
        self.resolve_api_base(base_url)
    }
}

pub fn load_builtin_specs() -> CtfResult<Vec<DeclarativeSpec>> {
    let sources = [
        BUILTIN_ASISCTF_TOML,
        BUILTIN_CYLAB_TOML,
        BUILTIN_TFCCTF_TOML,
        BUILTIN_NOCTF_TOML,
        BUILTIN_PICOCTF_TOML,
        BUILTIN_HTBCTF_TOML,
    ];
    let mut specs = Vec::with_capacity(sources.len());
    for src in sources {
        specs.push(DeclarativeSpec::from_toml_str(src)?);
    }
    Ok(specs)
}

pub fn load_specs_registry(
    global_dir: Option<&Path>,
    workspace_dir: Option<&Path>,
) -> CtfResult<ExtensionRegistry<DeclarativeSpec>> {
    let mut registry = ExtensionRegistry::new();
    for spec in load_builtin_specs()? {
        let key = ExtensionKey::new(&spec.key)?;
        registry.register_builtin(key, spec, false)?;
    }
    if let Some(dir) = global_dir {
        load_specs_from_dir(dir, ExtensionLayer::Global, &mut registry)?;
    }
    if let Some(dir) = workspace_dir {
        load_specs_from_dir(dir, ExtensionLayer::Workspace, &mut registry)?;
    }
    Ok(registry)
}

fn load_specs_from_dir(
    dir: &Path,
    layer: ExtensionLayer,
    registry: &mut ExtensionRegistry<DeclarativeSpec>,
) -> CtfResult<()> {
    if !dir.exists() || !dir.is_dir() {
        return Ok(());
    }
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        })
        .collect();
    paths.sort();

    for path in paths {
        let content = std::fs::read_to_string(&path)
            .map_err(|e| CtfError::io(format!("reading platform spec {}", path.display()), e))?;
        let spec = DeclarativeSpec::from_toml_str(&content)?;
        let key = ExtensionKey::new(&spec.key)?;
        let _ = registry.register(key, layer, Some(path.display().to_string()), spec)?;
    }
    Ok(())
}

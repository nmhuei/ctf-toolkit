use std::collections::{HashMap, HashSet};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    AttachmentRef, Challenge, ChallengeId, ContainerInfo, ContainerStatus, FlagState,
    ScoreboardEntry, SolveState,
};
use scraper::{Html, Selector};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use super::spec::{DEFAULT_MAX_ITEMS, DEFAULT_MAX_PAGES, DeclarativeSpec, ScoreboardSpec};
use crate::util::{
    canonical_category, extract_connection_info_from_text, extract_filename_from_url,
    extract_links_from_html, json_value_to_bool, json_value_to_i64, json_value_to_string,
    json_value_to_u32, resolve_platform_url,
};

pub const MAX_EXPR_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSegment {
    Field(String),
    Index(usize),
    Wildcard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonExpr {
    Identity,
    Path(Vec<PathSegment>),
    Coalesce(Vec<JsonExpr>),
    Sum(Box<JsonExpr>),
    All(Box<JsonExpr>),
    Any(Box<JsonExpr>),
}

impl JsonExpr {
    pub fn parse(raw: &str) -> CtfResult<Self> {
        Self::parse_with_depth(raw, 0)
    }

    fn parse_with_depth(raw: &str, depth: usize) -> CtfResult<Self> {
        if depth > MAX_EXPR_DEPTH {
            return Err(CtfError::validation(
                "json_expr",
                format!("JSON expression nesting exceeds maximum depth of {MAX_EXPR_DEPTH}"),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::Identity);
        }
        if let Some(inner) = strip_call(trimmed, "coalesce") {
            let args = split_top_level_args(inner)?;
            if args.is_empty() {
                return Err(CtfError::validation(
                    "json_expr",
                    "coalesce() requires at least one argument",
                ));
            }
            let mut parsed = Vec::with_capacity(args.len());
            for arg in args {
                parsed.push(Self::parse_with_depth(arg, depth + 1)?);
            }
            return Ok(Self::Coalesce(parsed));
        }
        if let Some(inner) = strip_call(trimmed, "sum") {
            return Ok(Self::Sum(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_call(trimmed, "all") {
            return Ok(Self::All(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if let Some(inner) = strip_call(trimmed, "any") {
            return Ok(Self::Any(Box::new(Self::parse_with_depth(
                inner,
                depth + 1,
            )?)));
        }
        if trimmed.contains('(') || trimmed.contains(')') {
            return Err(CtfError::validation(
                "json_expr",
                format!("malformed call expression '{trimmed}'"),
            ));
        }
        let mut segments = Vec::new();
        for raw_seg in trimmed.split('.') {
            let seg = raw_seg.trim();
            if seg.is_empty() {
                continue;
            }
            if seg == "*" {
                segments.push(PathSegment::Wildcard);
            } else if let Ok(idx) = seg.parse::<usize>() {
                segments.push(PathSegment::Index(idx));
            } else {
                segments.push(PathSegment::Field(seg.to_owned()));
            }
        }
        if segments.is_empty() {
            Ok(Self::Identity)
        } else {
            Ok(Self::Path(segments))
        }
    }

    pub fn eval(&self, root: &Value) -> Option<Value> {
        match self {
            Self::Identity => Some(root.clone()),
            Self::Path(segments) => eval_path_segments(root, segments),
            Self::Coalesce(exprs) => {
                for expr in exprs {
                    if let Some(val) = expr.eval(root) {
                        if matches!(val, Value::Null) {
                            continue;
                        }
                        if let Value::String(ref s) = val
                            && s.trim().is_empty()
                        {
                            continue;
                        }
                        if let Value::Array(ref arr) = val
                            && arr.is_empty()
                        {
                            continue;
                        }
                        return Some(val);
                    }
                }
                None
            }
            Self::Sum(inner) => {
                let val = inner.eval(root)?;
                let Value::Array(items) = val else {
                    return json_value_to_i64(&val).map(Value::from);
                };
                if items.is_empty() {
                    return None;
                }
                let mut total: i64 = 0;
                let mut found_any = false;
                for item in &items {
                    if let Some(n) = json_value_to_i64(item) {
                        total = total.saturating_add(n);
                        found_any = true;
                    }
                }
                if found_any {
                    Some(Value::from(total))
                } else {
                    None
                }
            }
            Self::All(inner) => {
                let val = inner.eval(root)?;
                let Value::Array(items) = val else {
                    return json_value_to_bool(&val).map(Value::Bool);
                };
                if items.is_empty() {
                    return None;
                }
                Some(Value::Bool(items.iter().all(value_is_truthy)))
            }
            Self::Any(inner) => {
                let val = inner.eval(root)?;
                let Value::Array(items) = val else {
                    return json_value_to_bool(&val).map(Value::Bool);
                };
                if items.is_empty() {
                    return None;
                }
                Some(Value::Bool(items.iter().any(value_is_truthy)))
            }
        }
    }

    pub fn eval_str(&self, root: &Value) -> Option<String> {
        self.eval(root).and_then(|v| json_value_to_string(&v))
    }

    pub fn eval_u32(&self, root: &Value) -> Option<u32> {
        self.eval(root).and_then(|v| json_value_to_u32(&v))
    }

    pub fn eval_bool(&self, root: &Value) -> Option<bool> {
        self.eval(root).and_then(|v| json_value_to_bool(&v))
    }

    pub fn eval_string_list(&self, root: &Value) -> Vec<String> {
        match self.eval(root) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(json_value_to_string)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split(',')
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn strip_call<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let rest = src.strip_prefix(name)?.trim_start();
    let after_open = rest.strip_prefix('(')?;
    let inner = after_open.strip_suffix(')')?;
    let mut depth: i32 = 1;
    for (idx, ch) in after_open.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return if idx + ch.len_utf8() == after_open.len() {
                        Some(inner)
                    } else {
                        None
                    };
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_args(src: &str) -> CtfResult<Vec<&str>> {
    let mut out = Vec::new();
    let mut depth: usize = 0;
    let mut start: usize = 0;
    for (idx, ch) in src.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(CtfError::validation("json_expr", "unmatched ')' in expression"));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                if let Some(slice) = src.get(start..idx) {
                    let trimmed = slice.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed);
                    }
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(CtfError::validation("json_expr", "unclosed '(' in expression"));
    }
    if let Some(tail) = src.get(start..) {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            out.push(trimmed);
        }
    }
    Ok(out)
}

fn eval_path_segments(cur: &Value, segments: &[PathSegment]) -> Option<Value> {
    let Some((head, tail)) = segments.split_first() else {
        return Some(cur.clone());
    };
    match head {
        PathSegment::Field(key) => {
            let next = cur.as_object()?.get(key)?;
            eval_path_segments(next, tail)
        }
        PathSegment::Index(idx) => {
            if let Some(arr) = cur.as_array() {
                let next = arr.get(*idx)?;
                eval_path_segments(next, tail)
            } else if let Some(obj) = cur.as_object() {
                let next = obj.get(&idx.to_string())?;
                eval_path_segments(next, tail)
            } else {
                None
            }
        }
        PathSegment::Wildcard => {
            let mut collected = Vec::new();
            match cur {
                Value::Array(arr) => {
                    for elem in arr {
                        if let Some(v) = eval_path_segments(elem, tail) {
                            match v {
                                Value::Array(sub) if tail.contains(&PathSegment::Wildcard) => {
                                    collected.extend(sub);
                                }
                                other => collected.push(other),
                            }
                        }
                    }
                }
                Value::Object(map) => {
                    for elem in map.values() {
                        if let Some(v) = eval_path_segments(elem, tail) {
                            match v {
                                Value::Array(sub) if tail.contains(&PathSegment::Wildcard) => {
                                    collected.extend(sub);
                                }
                                other => collected.push(other),
                            }
                        }
                    }
                }
                _ => return None,
            }
            Some(Value::Array(collected))
        }
    }
}

fn value_is_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => {
            let trimmed = s.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("false")
                && trimmed != "0"
                && !trimmed.eq_ignore_ascii_case("no")
        }
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaginationStopReason {
    Completed,
    EmptyPage,
    DuplicatePageCycle,
    DuplicateUrlCycle,
    MaxPagesReached,
    MaxItemsReached,
}

#[derive(Debug, Clone)]
pub struct PageAcceptResult {
    pub accepted: Vec<Value>,
    pub continue_paging: bool,
    pub stop_reason: Option<PaginationStopReason>,
}

#[derive(Debug, Clone)]
pub struct BoundedPaginator {
    pub max_pages: usize,
    pub max_items: usize,
    pub pages_fetched: usize,
    pub items_collected: usize,
    pub seen_ids: HashSet<String>,
    pub seen_page_hashes: HashSet<[u8; 32]>,
    pub seen_urls: HashSet<String>,
    pub truncated: bool,
    pub stop_reason: Option<PaginationStopReason>,
}

impl BoundedPaginator {
    pub fn new(max_pages: usize, max_items: usize) -> Self {
        Self {
            max_pages: max_pages.max(1),
            max_items: max_items.max(1),
            pages_fetched: 0,
            items_collected: 0,
            seen_ids: HashSet::new(),
            seen_page_hashes: HashSet::new(),
            seen_urls: HashSet::new(),
            truncated: false,
            stop_reason: None,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_PAGES, DEFAULT_MAX_ITEMS)
    }

    pub fn can_fetch_next(&self, next_url: &str) -> bool {
        if self.stop_reason.is_some() {
            return false;
        }
        if self.pages_fetched >= self.max_pages || self.items_collected >= self.max_items {
            return false;
        }
        !self.seen_urls.contains(next_url)
    }

    pub fn record_page(
        &mut self,
        page_url: &str,
        raw_body: &[u8],
        items: Vec<Value>,
        id_expr: &JsonExpr,
    ) -> PageAcceptResult {
        if !self.seen_urls.insert(page_url.to_owned()) {
            self.stop_reason = Some(PaginationStopReason::DuplicateUrlCycle);
            return PageAcceptResult {
                accepted: Vec::new(),
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        let mut hasher = Sha256::new();
        hasher.update(raw_body);
        let digest = hasher.finalize();
        let mut page_hash = [0u8; 32];
        page_hash.copy_from_slice(digest.as_slice());

        if !self.seen_page_hashes.insert(page_hash) {
            self.stop_reason = Some(PaginationStopReason::DuplicatePageCycle);
            return PageAcceptResult {
                accepted: Vec::new(),
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        self.pages_fetched = self.pages_fetched.saturating_add(1);

        if items.is_empty() {
            self.stop_reason = Some(PaginationStopReason::EmptyPage);
            return PageAcceptResult {
                accepted: Vec::new(),
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        let mut accepted = Vec::new();
        let mut had_any_id = false;
        let mut saw_new_id = false;

        for item in items {
            if let Some(id_str) = id_expr.eval_str(&item) {
                had_any_id = true;
                if self.seen_ids.contains(&id_str) {
                    continue;
                }
                if self.items_collected >= self.max_items {
                    self.truncated = true;
                    self.stop_reason = Some(PaginationStopReason::MaxItemsReached);
                    return PageAcceptResult {
                        accepted,
                        continue_paging: false,
                        stop_reason: self.stop_reason,
                    };
                }
                self.seen_ids.insert(id_str);
                saw_new_id = true;
            } else if self.items_collected >= self.max_items {
                self.truncated = true;
                self.stop_reason = Some(PaginationStopReason::MaxItemsReached);
                return PageAcceptResult {
                    accepted,
                    continue_paging: false,
                    stop_reason: self.stop_reason,
                };
            }
            self.items_collected = self.items_collected.saturating_add(1);
            accepted.push(item);
        }

        if had_any_id && !saw_new_id {
            self.items_collected = self.items_collected.saturating_sub(accepted.len());
            self.stop_reason = Some(PaginationStopReason::DuplicatePageCycle);
            return PageAcceptResult {
                accepted: Vec::new(),
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        if self.items_collected >= self.max_items {
            self.truncated = true;
            self.stop_reason = Some(PaginationStopReason::MaxItemsReached);
            return PageAcceptResult {
                accepted,
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        if self.pages_fetched >= self.max_pages {
            self.truncated = true;
            self.stop_reason = Some(PaginationStopReason::MaxPagesReached);
            return PageAcceptResult {
                accepted,
                continue_paging: false,
                stop_reason: self.stop_reason,
            };
        }

        PageAcceptResult {
            accepted,
            continue_paging: true,
            stop_reason: None,
        }
    }
}

pub fn parse_html_scoreboard(
    html: &str,
    spec: &ScoreboardSpec,
    my_team: Option<&str>,
) -> Vec<ScoreboardEntry> {
    let doc = Html::parse_document(html);
    let table_sel_str = spec.table_selector.as_deref().unwrap_or("table");
    let row_sel_str = spec.row_selector.as_deref().unwrap_or("tr");
    let Ok(table_sel) = Selector::parse(table_sel_str) else {
        return Vec::new();
    };
    let Ok(row_sel) = Selector::parse(row_sel_str) else {
        return Vec::new();
    };
    let Ok(cell_sel) = Selector::parse("td, th") else {
        return Vec::new();
    };
    let Some(table) = doc.select(&table_sel).next() else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for (row_idx, row) in table.select(&row_sel).skip(spec.skip_header_rows).enumerate() {
        let cells: Vec<String> = row
            .select(&cell_sel)
            .map(|c| {
                c.text()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();

        let Some(team_raw) = cells.get(spec.team_col) else {
            continue;
        };
        let team_name = team_raw.trim().to_owned();
        if team_name.is_empty() {
            continue;
        }
        let rank = cells
            .get(spec.rank_col)
            .and_then(|s| {
                let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
                digits.parse::<u32>().ok()
            })
            .unwrap_or((row_idx + 1) as u32);
        let score = cells
            .get(spec.score_col)
            .and_then(|s| s.replace([',', ' '], "").parse::<u64>().ok())
            .unwrap_or(0);

        let class_match = spec.me_row_class.as_deref().is_some_and(|cls| {
            row.attr("class")
                .is_some_and(|classes| classes.split_whitespace().any(|c| c == cls))
        });
        let name_match = my_team.is_some_and(|t| !t.is_empty() && t == team_name);
        entries.push(ScoreboardEntry {
            rank,
            team_id: None,
            team_name,
            score,
            solves: None,
            is_me: class_match || name_match,
        });
    }
    entries
}

pub fn extract_html_rules(html: &str, selector: Option<&str>) -> Option<String> {
    let doc = Html::parse_document(html);
    let sel_str = selector.unwrap_or("main, body");
    let sel = Selector::parse(sel_str).ok()?;
    let elem = doc.select(&sel).next()?;
    let lines: Vec<String> = elem
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

pub fn map_challenge_item(
    item: &Value,
    detail: Option<&Value>,
    spec: &DeclarativeSpec,
    base_url: &Url,
    category_map: &HashMap<String, String>,
) -> CtfResult<Option<Challenge>> {
    let id_expr = JsonExpr::parse(&spec.mapping.id)?;
    let Some(id_str) = id_expr.eval_str(item) else {
        return Ok(None);
    };
    let name_expr = JsonExpr::parse(&spec.mapping.name)?;
    let name = name_expr
        .eval_str(item)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Challenge_{id_str}"));

    let cat_expr = JsonExpr::parse(&spec.mapping.category)?;
    let cat_str_opt = cat_expr.eval_str(item).filter(|s| !s.trim().is_empty());
    let cat_list = if cat_str_opt.is_some() {
        Vec::new()
    } else {
        cat_expr.eval_string_list(item)
    };
    let raw_cat_val = cat_str_opt
        .or_else(|| cat_list.first().cloned())
        .unwrap_or_else(|| String::from("Misc"));
    let resolved_cat = category_map
        .get(&raw_cat_val)
        .cloned()
        .unwrap_or_else(|| {
            raw_cat_val
                .split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Misc")
                .to_owned()
        });
    let canonical = canonical_category(&resolved_cat);

    let points_expr = JsonExpr::parse(&spec.mapping.points)?;
    let points = points_expr.eval_u32(item).unwrap_or(0);

    let desc_expr = JsonExpr::parse(&spec.mapping.description)?;
    let description = detail
        .and_then(|d| desc_expr.eval_str(d))
        .or_else(|| desc_expr.eval_str(item))
        .unwrap_or_default();

    let author = match &spec.mapping.author {
        Some(expr_str) => {
            let e = JsonExpr::parse(expr_str)?;
            detail.and_then(|d| e.eval_str(d)).or_else(|| e.eval_str(item))
        }
        None => None,
    };

    let mut tags = match &spec.mapping.tags {
        Some(expr_str) => {
            let e = JsonExpr::parse(expr_str)?;
            e.eval_string_list(item)
        }
        None => Vec::new(),
    };
    if raw_cat_val.contains(',') {
        for piece in raw_cat_val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let owned = piece.to_owned();
            if !tags.contains(&owned) {
                tags.push(owned);
            }
        }
    }
    for extra_cat in &cat_list {
        if !tags.contains(extra_cat) {
            tags.push(extra_cat.clone());
        }
    }

    let solved = match &spec.mapping.solved {
        Some(expr_str) => JsonExpr::parse(expr_str)?.eval_bool(item).unwrap_or(false),
        None => false,
    };
    let solve_state = if solved {
        SolveState::SolvedByTeam
    } else {
        SolveState::Unsolved
    };

    let solves_count = match &spec.mapping.solves_count {
        Some(expr_str) => JsonExpr::parse(expr_str)?.eval_u32(item),
        None => None,
    };

    let mut connection_info = match &spec.mapping.connection_info {
        Some(expr_str) => {
            let e = JsonExpr::parse(expr_str)?;
            detail.and_then(|d| e.eval_str(d)).or_else(|| e.eval_str(item))
        }
        None => None,
    };
    if connection_info.as_deref().unwrap_or("").trim().is_empty() {
        connection_info = extract_connection_info_from_text(&description);
    }

    let hints = match &spec.mapping.hints {
        Some(expr_str) => {
            let e = JsonExpr::parse(expr_str)?;
            let from_detail = detail.map(|d| e.eval_string_list(d)).unwrap_or_default();
            if from_detail.is_empty() {
                e.eval_string_list(item)
            } else {
                from_detail
            }
        }
        None => Vec::new(),
    };

    let mut files = Vec::new();
    let mut seen_urls = HashSet::new();
    if let Some(files_expr_str) = &spec.mapping.files {
        let f_expr = JsonExpr::parse(files_expr_str)?;
        let url_expr = match &spec.mapping.file_url_expr {
            Some(u) => Some(JsonExpr::parse(u)?),
            None => None,
        };
        let name_expr = match &spec.mapping.file_name_expr {
            Some(n) => Some(JsonExpr::parse(n)?),
            None => None,
        };
        let raw_files_val = detail
            .and_then(|d| f_expr.eval(d))
            .or_else(|| f_expr.eval(item));
        if let Some(Value::Array(arr)) = raw_files_val {
            for f_item in &arr {
                let raw_url = match f_item {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(_) => url_expr
                        .as_ref()
                        .and_then(|ue| ue.eval_str(f_item))
                        .or_else(|| {
                            f_item
                                .get("url")
                                .or_else(|| f_item.get("location"))
                                .or_else(|| f_item.get("path"))
                                .and_then(json_value_to_string)
                        }),
                    _ => None,
                };
                if let Some(u_str) = raw_url
                    && let Ok(resolved) = resolve_platform_url(base_url, &u_str)
                {
                    let resolved_str = resolved.to_string();
                    if seen_urls.insert(resolved_str.clone()) {
                        let fname = name_expr
                            .as_ref()
                            .and_then(|ne| ne.eval_str(f_item))
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| extract_filename_from_url(&resolved_str));
                        files.push(AttachmentRef {
                            name: fname,
                            url: resolved_str,
                            size_bytes: None,
                        });
                    }
                }
            }
        }
    }

    if spec.mapping.extract_links_from_description && !description.is_empty() {
        for att in extract_links_from_html(&description, base_url) {
            if seen_urls.insert(att.url.clone()) {
                files.push(att);
            }
        }
    }

    let raw_json = serde_json::to_string(detail.unwrap_or(item)).ok();

    let container = if spec.capabilities.dynamic_container
        && (spec.container.is_some() || spec.endpoints.instance_start.is_some())
    {
        Some(ContainerInfo {
            status: ContainerStatus::Stopped,
            endpoint: None,
            expires_at_unix: None,
            remaining_secs: None,
            renew_count: 0,
        })
    } else {
        None
    };

    Ok(Some(Challenge {
        id: ChallengeId::from(id_str),
        name,
        category: resolved_cat,
        canonical_category: canonical,
        points,
        solves_count,
        description,
        connection_info,
        author,
        tags,
        hints,
        files,
        solve_state,
        flag_state: FlagState::None,
        container,
        local_dir: None,
        raw_json,
    }))
}

pub(super) fn resolve_next_page_url(
    api_base: &Url,
    current_url: &Url,
    raw_next: &str,
) -> CtfResult<Url> {
    let trimmed = raw_next.trim();
    if let Some(query) = trimmed.strip_prefix('?') {
        let mut out = current_url.clone();
        let clean_q = query.split('#').next().unwrap_or(query);
        out.set_query(if clean_q.is_empty() {
            None
        } else {
            Some(clean_q)
        });
        out.set_fragment(None);
        return Ok(out);
    }
    if trimmed.starts_with('/') || trimmed.starts_with("//") {
        return resolve_platform_url(api_base, trimmed);
    }
    if let Some((delim_idx, delim_byte)) = trimmed
        .bytes()
        .enumerate()
        .find(|(_, b)| matches!(*b, b':' | b'/' | b'?' | b'#'))
        && delim_byte == b':'
        && delim_idx > 0
    {
        return resolve_platform_url(api_base, trimmed);
    }
    let joined = current_url.join(trimmed).map_err(CtfError::from)?;
    if !matches!(joined.scheme(), "http" | "https") {
        return Err(CtfError::validation(
            "url",
            format!(
                "unsupported pagination URL scheme '{}'; expected http or https",
                joined.scheme()
            ),
        ));
    }
    Ok(joined)
}

pub(super) fn extract_category_map(
    json: &Value,
    expr: Option<&JsonExpr>,
    out: &mut HashMap<String, String>,
) {
    let Some(e) = expr else {
        return;
    };
    if let Some(Value::Array(cats)) = e.eval(json) {
        for cat in cats {
            if let (Some(id), Some(name)) = (
                cat.get("id").and_then(json_value_to_string),
                cat.get("name").and_then(json_value_to_string),
            ) {
                out.insert(id, name);
            }
        }
    }
}

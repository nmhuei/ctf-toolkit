use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::strategy::ToolchainInventory;

use super::{Stage0Finding, is_noise_or_secret_rel};

struct DbcMessageSummary {
    id: u32,
    name: String,
    dlc: u32,
    signals: Vec<String>,
}

fn parse_dbc_summary(content: &str) -> Vec<DbcMessageSummary> {
    let mut messages: Vec<DbcMessageSummary> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("BO_ ") {
            let mut parts = rest.split_whitespace();
            let Some(id_str) = parts.next() else {
                continue;
            };
            let Some(name_raw) = parts.next() else {
                continue;
            };
            let dlc_str = parts.next().unwrap_or("0");
            let Ok(id) = id_str.parse::<u32>() else {
                continue;
            };
            let dlc = dlc_str.parse::<u32>().unwrap_or(0);
            let name = name_raw.trim_end_matches(':').to_owned();
            messages.push(DbcMessageSummary {
                id,
                name,
                dlc,
                signals: Vec::new(),
            });
        } else if let Some(rest) = trimmed.strip_prefix("SG_ ")
            && let Some(cur) = messages.last_mut()
            && let Some(sig_name) = rest.split_whitespace().next()
            && !sig_name.is_empty()
            && cur.signals.len() < 12
        {
            cur.signals.push(sig_name.to_owned());
        }
    }
    messages
}

fn summarize_xy_points(points: &[(f64, f64)]) -> Option<String> {
    if points.len() < 8 {
        return None;
    }
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut length = 0.0f64;
    for (idx, &(x, y)) in points.iter().enumerate() {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
        if idx > 0
            && let Some(&(px, py)) = points.get(idx.saturating_sub(1))
        {
            length += (x - px).hypot(y - py);
        }
    }
    let closed_gap = match (points.first(), points.last()) {
        (Some(&(x0, y0)), Some(&(x1, y1))) => (x1 - x0).hypot(y1 - y0),
        _ => f64::INFINITY,
    };
    let closed = closed_gap <= (length / points.len() as f64) * 3.0;
    Some(format!(
        "points={} length={:.1}m closed={} bbox=[{:.1}..{:.1}, {:.1}..{:.1}]",
        points.len(),
        length,
        closed,
        min_x,
        max_x,
        min_y,
        max_y
    ))
}

fn extract_points_from_json_array(arr: &[Value]) -> Vec<(f64, f64)> {
    let mut pts = Vec::new();
    for item in arr.iter().take(4_096) {
        if let Some(pair) = item.as_array()
            && let (Some(x), Some(y)) = (
                pair.first().and_then(Value::as_f64),
                pair.get(1).and_then(Value::as_f64),
            )
        {
            pts.push((x, y));
        } else if let Some(obj) = item.as_object()
            && let (Some(x), Some(y)) = (
                obj.get("x").and_then(Value::as_f64),
                obj.get("y").and_then(Value::as_f64),
            )
        {
            pts.push((x, y));
        }
    }
    pts
}

fn try_summarize_track_json(content: &str) -> Option<String> {
    let val: Value = serde_json::from_str(content).ok()?;
    if let Some(arr) = val.as_array() {
        let pts = extract_points_from_json_array(arr);
        return summarize_xy_points(&pts);
    }
    let obj = val.as_object()?;
    for key in ["waypoints", "track", "points", "centerline", "path", "nodes"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            let pts = extract_points_from_json_array(arr);
            if let Some(summary) = summarize_xy_points(&pts) {
                return Some(format!("key={key} {summary}"));
            }
        }
    }
    None
}

fn try_summarize_track_csv(content: &str) -> Option<String> {
    let mut lines = content.lines();
    let header = lines.next()?.trim().to_ascii_lowercase();
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let x_idx = cols.iter().position(|c| *c == "x" || *c == "pos_x" || *c == "track_x")?;
    let y_idx = cols.iter().position(|c| *c == "y" || *c == "pos_y" || *c == "track_y")?;
    let mut pts = Vec::new();
    for line in lines.take(4_096) {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if let (Some(xs), Some(ys)) = (parts.get(x_idx), parts.get(y_idx))
            && let (Ok(x), Ok(y)) = (xs.parse::<f64>(), ys.parse::<f64>())
        {
            pts.push((x, y));
        }
    }
    summarize_xy_points(&pts)
}

pub(super) fn run_sim_stage0(
    challenge_dir: &Path,
    literal_files: &[String],
    toolchain: &ToolchainInventory,
) -> Vec<Stage0Finding> {
    let mut findings = Vec::new();
    let mut track_hits = 0usize;

    for rel in literal_files {
        if is_noise_or_secret_rel(rel) {
            continue;
        }
        let low = rel.replace('\\', "/").to_ascii_lowercase();
        let full = challenge_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 * 1024 {
            continue;
        }
        if low.ends_with(".dbc")
            && let Ok(content) = fs::read_to_string(&full)
        {
            let msgs = parse_dbc_summary(&content);
            if !msgs.is_empty() {
                let sig_total: usize = msgs.iter().map(|m| m.signals.len()).sum();
                let preview: Vec<String> = msgs
                    .iter()
                    .take(5)
                    .map(|m| {
                        format!(
                            "0x{:X} {}({}B:[{}])",
                            m.id,
                            m.name,
                            m.dlc,
                            m.signals.iter().take(4).cloned().collect::<Vec<_>>().join(",")
                        )
                    })
                    .collect();
                findings.push(Stage0Finding {
                    domain: String::from("sim_control"),
                    kind: String::from("dbc_schema"),
                    summary: format!(
                        "DBC `{rel}` parsed: {} messages, {} signals -> {}",
                        msgs.len(),
                        sig_total,
                        preview.join("; ")
                    ),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
            }
        } else if track_hits < 2
            && (low.ends_with(".json") || low.ends_with(".csv"))
            && let Ok(content) = fs::read_to_string(&full)
        {
            let geom = if low.ends_with(".json") {
                try_summarize_track_json(&content)
            } else {
                try_summarize_track_csv(&content)
            };
            if let Some(summary) = geom {
                track_hits = track_hits.saturating_add(1);
                findings.push(Stage0Finding {
                    domain: String::from("sim_control"),
                    kind: String::from("track_geometry"),
                    summary: format!("Track geometry `{rel}`: {summary}"),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
            }
        }
    }

    let mut engines = Vec::new();
    for bin in ["gcc", "clang", "rustc"] {
        if toolchain.has_binary(bin) {
            engines.push(bin);
        }
    }
    let mut py_libs = Vec::new();
    for lib in ["scipy", "numba", "numpy"] {
        if toolchain.has_python_module(lib) {
            py_libs.push(lib);
        }
    }
    if !engines.is_empty() || !py_libs.is_empty() {
        findings.push(Stage0Finding {
            domain: String::from("sim_control"),
            kind: String::from("sim_toolchain"),
            summary: format!(
                "Native surrogate compilers=[{}], py=[{}]: compile C -O3 ctypes kernel if >=15 rollouts",
                engines.join(","),
                py_libs.join(",")
            ),
            artifact: None,
            verified: true,
        });
    }

    findings
}

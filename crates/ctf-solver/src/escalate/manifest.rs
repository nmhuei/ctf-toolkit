use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use super::compose::{
    ComposePlan, InputPort, OutputPort, ReductionRole, ReframeMode, RepresentationKind,
    validate_compose_plan,
};
use super::local_witness::validate_contained_relpath_syntax;
use super::{EscalateTask, EscalateVerdict, PolicyMode, VerifierKind};

pub const ESCALATE_SCHEMA_VERSION: u32 = 2;

const MAX_HANDOFF_FILES: usize = 512;
const MAX_HANDOFF_FILE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_HANDOFF_DEPTH: usize = 16;

fn default_schema_version() -> u32 {
    ESCALATE_SCHEMA_VERSION
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn deserialize_opt_string_compat<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<Value> = Option::deserialize(deserializer)?;
    Ok(match opt {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(other) => Some(other.to_string()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EscalationMode {
    #[default]
    Candidate,
    Recipe,
    Automaton,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VarDecl {
    pub name: String,
    #[serde(default)]
    pub domain: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_compat"
    )]
    pub bounds: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FunctionContract {
    pub inputs: Vec<VarDecl>,
    pub outputs: Vec<VarDecl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_compat"
    )]
    pub modulus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signedness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordering: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TaskManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub id: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub mode: EscalationMode,
    #[serde(default)]
    pub policy: PolicyMode,
    pub kind: VerifierKind,
    #[serde(default)]
    pub spec: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<FunctionContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_mode_for_kind(kind: VerifierKind) -> EscalationMode {
    match kind {
        VerifierKind::PythonRecipe => EscalationMode::Recipe,
        VerifierKind::FiniteStateTrace => EscalationMode::Automaton,
        _ => EscalationMode::Candidate,
    }
}

fn parse_verifier_kind_value(val: &Value, field: &str) -> CtfResult<VerifierKind> {
    serde_json::from_value::<VerifierKind>(val.clone())
        .map_err(|e| CtfError::validation(field, format!("invalid verifier kind: {e}")))
}

fn parse_policy_mode_value(val: &Value) -> CtfResult<PolicyMode> {
    serde_json::from_value::<PolicyMode>(val.clone())
        .map_err(|e| CtfError::validation("policy", format!("invalid policy mode: {e}")))
}

fn parse_escalation_mode_value(val: &Value) -> CtfResult<EscalationMode> {
    serde_json::from_value::<EscalationMode>(val.clone())
        .map_err(|e| CtfError::validation("mode", format!("invalid escalation mode: {e}")))
}

fn upgrade_xor_sparse_rows(src: &Map<String, Value>) -> CtfResult<Option<(Value, Value, usize)>> {
    let Some(rows_val) = src.get("rows").or_else(|| src.get("equations")) else {
        return Ok(None);
    };
    let rows = rows_val
        .as_array()
        .ok_or_else(|| CtfError::validation("spec.rows", "expected JSON array of XOR rows"))?;
    if rows.is_empty() {
        return Err(CtfError::validation(
            "spec.rows",
            "XOR rows must be non-empty",
        ));
    }
    let explicit_n = src
        .get("num_vars")
        .or_else(|| src.get("cols"))
        .or_else(|| src.get("width"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());
    let mut max_var_plus_one = 0usize;
    for (r_idx, row_val) in rows.iter().enumerate() {
        let obj = row_val.as_object().ok_or_else(|| {
            CtfError::validation(format!("spec.rows[{r_idx}]"), "row must be a JSON object")
        })?;
        let vars = obj
            .get("vars")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CtfError::validation(
                    format!("spec.rows[{r_idx}].vars"),
                    "row missing vars array",
                )
            })?;
        for idx_val in vars {
            let idx = idx_val
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.rows[{r_idx}].vars"),
                        "variable index must be a non-negative integer",
                    )
                })?;
            max_var_plus_one = max_var_plus_one.max(idx.saturating_add(1));
        }
    }
    let num_vars = explicit_n.unwrap_or(max_var_plus_one);
    if num_vars == 0 || num_vars > 65_536 {
        return Err(CtfError::validation(
            "spec.num_vars",
            "num_vars must be between 1 and 65536",
        ));
    }
    if rows.len().saturating_mul(num_vars) > 1_000_000 {
        return Err(CtfError::validation(
            "spec.rows",
            "sparse XOR expansion rows * num_vars exceeds 1_000_000 cells",
        ));
    }
    let mut matrix_rows = Vec::with_capacity(rows.len());
    let mut rhs_bits = Vec::with_capacity(rows.len());
    for (r_idx, row_val) in rows.iter().enumerate() {
        let obj = row_val.as_object().ok_or_else(|| {
            CtfError::validation(format!("spec.rows[{r_idx}]"), "row must be a JSON object")
        })?;
        let vars = obj
            .get("vars")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CtfError::validation(
                    format!("spec.rows[{r_idx}].vars"),
                    "row missing vars array",
                )
            })?;
        let mut dense = vec![0u8; num_vars];
        for idx_val in vars {
            let idx = idx_val
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.rows[{r_idx}].vars"),
                        "variable index must be a non-negative integer",
                    )
                })?;
            let slot = dense.get_mut(idx).ok_or_else(|| {
                CtfError::validation(
                    format!("spec.rows[{r_idx}].vars"),
                    format!("variable index {idx} out of bounds for num_vars={num_vars}"),
                )
            })?;
            *slot ^= 1;
        }
        let rhs_val = obj.get("rhs").ok_or_else(|| {
            CtfError::validation(format!("spec.rows[{r_idx}].rhs"), "row missing rhs")
        })?;
        let rhs_bit = match rhs_val {
            Value::Bool(b) => u8::from(*b),
            Value::Number(n) => match n.as_u64() {
                Some(0) => 0,
                Some(1) => 1,
                _ => {
                    return Err(CtfError::validation(
                        format!("spec.rows[{r_idx}].rhs"),
                        "rhs must be 0 or 1",
                    ));
                }
            },
            Value::String(s) => match s.trim() {
                "0" => 0,
                "1" => 1,
                _ => {
                    return Err(CtfError::validation(
                        format!("spec.rows[{r_idx}].rhs"),
                        "rhs must be 0 or 1",
                    ));
                }
            },
            _ => {
                return Err(CtfError::validation(
                    format!("spec.rows[{r_idx}].rhs"),
                    "rhs must be 0 or 1",
                ));
            }
        };
        let row_json: Vec<Value> = dense.into_iter().map(Value::from).collect();
        matrix_rows.push(Value::Array(row_json));
        rhs_bits.push(Value::from(rhs_bit));
    }
    Ok(Some((
        Value::Array(matrix_rows),
        Value::Array(rhs_bits),
        num_vars,
    )))
}

pub fn normalize_spec_for_kind(kind: VerifierKind, raw_spec: &Value) -> CtfResult<Value> {
    let Some(obj) = raw_spec.as_object() else {
        return Err(CtfError::validation("spec", "task spec must be a JSON object"));
    };
    let mut out = obj.clone();
    match kind {
        VerifierKind::ModularLinear => {
            if !out.contains_key("modulus") && !out.contains_key("moduli")
                && let Some(q) = out
                    .get("q")
                    .or_else(|| out.get("p"))
                    .or_else(|| out.get("mod"))
                    .cloned()
            {
                out.insert(String::from("modulus"), q);
            }
            if !out.contains_key("matrix")
                && let Some(m) = out.get("A").or_else(|| out.get("a")).cloned()
            {
                out.insert(String::from("matrix"), m);
            }
            if !out.contains_key("rhs")
                && let Some(b) = out.get("b").or_else(|| out.get("vector")).cloned()
            {
                out.insert(String::from("rhs"), b);
            }
        }
        VerifierKind::IntegerLinear => {
            if !out.contains_key("eq_matrix")
                && !out.contains_key("ineq_matrix")
                && let Some(m) = out
                    .get("A")
                    .or_else(|| out.get("a"))
                    .or_else(|| out.get("matrix"))
                    .cloned()
            {
                out.insert(String::from("eq_matrix"), m);
            }
            if !out.contains_key("eq_rhs")
                && out.contains_key("eq_matrix")
                && let Some(b) = out
                    .get("b")
                    .or_else(|| out.get("vector"))
                    .or_else(|| out.get("rhs"))
                    .cloned()
            {
                out.insert(String::from("eq_rhs"), b);
            }
        }
        VerifierKind::XorSystem => {
            if !out.contains_key("matrix") {
                if let Some((matrix, rhs, cols)) = upgrade_xor_sparse_rows(&out)? {
                    out.insert(String::from("matrix"), matrix);
                    out.insert(String::from("rhs"), rhs);
                    out.entry(String::from("cols")).or_insert_with(|| json!(cols));
                } else if let Some(m) = out.get("A").or_else(|| out.get("a")).cloned() {
                    out.insert(String::from("matrix"), m);
                    if !out.contains_key("rhs")
                        && let Some(b) = out.get("b").or_else(|| out.get("vector")).cloned()
                    {
                        out.insert(String::from("rhs"), b);
                    }
                }
            }
        }
        VerifierKind::NegacyclicProduct => {
            if !out.contains_key("modulus")
                && let Some(q) = out
                    .get("q")
                    .or_else(|| out.get("p"))
                    .or_else(|| out.get("mod"))
                    .cloned()
            {
                out.insert(String::from("modulus"), q);
            }
            if !out.contains_key("a")
                && let Some(a) = out.get("A").cloned()
            {
                out.insert(String::from("a"), a);
            }
            if !out.contains_key("b")
                && let Some(b) = out.get("B").cloned()
            {
                out.insert(String::from("b"), b);
            }
        }
        VerifierKind::FiniteFieldSystem => {
            if !out.contains_key("matrix")
                && let Some(m) = out.get("A").cloned()
            {
                out.insert(String::from("matrix"), m);
            }
            if out.contains_key("matrix")
                && !out.contains_key("rhs")
                && let Some(b) = out.get("b").cloned()
            {
                out.insert(String::from("rhs"), b);
            }
        }
        VerifierKind::LocalCommandWitness => {
            if !out.contains_key("runner") {
                let raw_runner = out
                    .get("runtime")
                    .or_else(|| out.get("interpreter"))
                    .or_else(|| out.get("language"))
                    .or_else(|| out.get("lang"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .or_else(|| {
                        out.get("command")
                            .and_then(Value::as_str)
                            .and_then(|cmd| cmd.split_whitespace().next())
                    })
                    .or_else(|| {
                        out.get("harness_relpath")
                            .or_else(|| out.get("entrypoint"))
                            .and_then(Value::as_str)
                            .and_then(|path| {
                                if path.ends_with(".sage") {
                                    Some("sage")
                                } else if path.ends_with(".js") || path.ends_with(".mjs") {
                                    Some("node")
                                } else if path.ends_with(".py") {
                                    Some("python3")
                                } else {
                                    None
                                }
                            })
                    });
                if let Some(r) = raw_runner {
                    let base = r
                        .split_whitespace()
                        .next()
                        .unwrap_or(r)
                        .rsplit('/')
                        .next()
                        .unwrap_or(r);
                    let canonical = match base.to_ascii_lowercase().as_str() {
                        "python" | "python3" | "py" => Some("python3"),
                        "node" | "nodejs" | "js" => Some("node"),
                        "sage" | "sagemath" => Some("sage"),
                        _ => None,
                    };
                    if let Some(c) = canonical {
                        out.insert(String::from("runner"), Value::String(c.to_owned()));
                    }
                }
            } else if let Some(r) = out.get("runner").and_then(Value::as_str).map(str::trim) {
                let base = r
                    .split_whitespace()
                    .next()
                    .unwrap_or(r)
                    .rsplit('/')
                    .next()
                    .unwrap_or(r);
                let canonical = match base.to_ascii_lowercase().as_str() {
                    "python" | "python3" | "py" => Some("python3"),
                    "node" | "nodejs" | "js" => Some("node"),
                    "sage" | "sagemath" => Some("sage"),
                    _ => None,
                };
                if let Some(c) = canonical {
                    out.insert(String::from("runner"), Value::String(c.to_owned()));
                }
            }
            if !out.contains_key("timeout_secs")
                && let Some(ts) = out.get("timeout_seconds").cloned()
            {
                out.insert(String::from("timeout_secs"), ts);
            }
            if !out.contains_key("harness_relpath")
                && let Some(path) = out
                    .get("entrypoint")
                    .or_else(|| out.get("script"))
                    .or_else(|| out.get("harness"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                out.insert(String::from("harness_relpath"), Value::String(path.to_owned()));
            }
            if let Some(Value::Array(items)) = out.get_mut("assertions") {
                for item in items.iter_mut() {
                    if let Some(aobj) = item.as_object_mut() {
                        if let Some(p) = aobj
                            .get("path")
                            .and_then(Value::as_str)
                            .and_then(|s| s.trim().strip_prefix("$."))
                            .map(str::to_owned)
                        {
                            aobj.insert(String::from("path"), Value::String(p));
                        }
                        if !aobj.contains_key("op")
                            && let Some(k) = aobj
                                .get("kind")
                                .or_else(|| aobj.get("operator"))
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        {
                            aobj.insert(String::from("op"), Value::String(k));
                        }
                        if let Some(op_s) = aobj.get("op").and_then(Value::as_str) {
                            let mapped = match op_s.trim().to_ascii_lowercase().as_str() {
                                "equals" | "equal" | "==" | "=" => Some("eq"),
                                "not_equals" | "not_equal" | "!=" => Some("ne"),
                                ">" | "greater_than" => Some("gt"),
                                ">=" | "gte" | "greater_or_equal" => Some("ge"),
                                "<" | "less_than" => Some("lt"),
                                "<=" | "lte" | "less_or_equal" => Some("le"),
                                _ => None,
                            };
                            if let Some(m) = mapped {
                                aobj.insert(String::from("op"), Value::String(m.to_owned()));
                            }
                        }
                        if !aobj.contains_key("value")
                            && let Some(exp) = aobj.get("expected").cloned()
                        {
                            aobj.insert(String::from("value"), exp);
                        }
                    }
                }
            }
        }
        VerifierKind::PythonRecipe => {
            if out.get("test_vectors").is_some_and(|v| !v.is_null()) {
                if !out.contains_key("entrypoint")
                    && let Some(ep) = out
                        .get("entry")
                        .or_else(|| out.get("func"))
                        .or_else(|| out.get("function"))
                        .or_else(|| out.get("fn"))
                        .or_else(|| out.get("target"))
                        .or_else(|| out.get("entrypoint_name"))
                        .or_else(|| out.get("handler"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    out.insert(String::from("entrypoint"), Value::String(ep.to_owned()));
                }
                if let Some(Value::Array(vecs)) = out.get_mut("test_vectors") {
                    for vec_item in vecs.iter_mut() {
                        if let Some(vobj) = vec_item.as_object_mut()
                            && !vobj.contains_key("expected")
                            && !vobj.contains_key("output")
                            && let Some(exp) = vobj
                                .get("expected_output")
                                .or_else(|| vobj.get("expected_hex"))
                                .cloned()
                        {
                            vobj.insert(String::from("expected"), exp);
                        }
                    }
                }
            }
        }
        VerifierKind::FiniteStateTrace => {
            if !out.contains_key("start")
                && let Some(s) = out
                    .get("initial_state")
                    .or_else(|| out.get("start_state"))
                    .or_else(|| out.get("initial"))
                    .or_else(|| out.get("init"))
                    .cloned()
            {
                out.insert(String::from("start"), s);
            }
            if !out.contains_key("accepting")
                && let Some(a) = out
                    .get("accepting_states")
                    .or_else(|| out.get("accepted_states"))
                    .or_else(|| out.get("accept_states"))
                    .or_else(|| out.get("final_states"))
                    .or_else(|| out.get("finals"))
                    .cloned()
            {
                out.insert(String::from("accepting"), a);
            }
            if !out.contains_key("transitions")
                && let Some(edges) = out.get("edges").cloned()
            {
                out.insert(String::from("transitions"), edges);
            }
            if let Some(Value::Array(trs)) = out.get_mut("transitions") {
                for tr in trs.iter_mut() {
                    if let Some(tobj) = tr.as_object_mut() {
                        if !tobj.contains_key("from")
                            && let Some(v) = tobj
                                .get("src")
                                .or_else(|| tobj.get("source"))
                                .cloned()
                        {
                            tobj.insert(String::from("from"), v);
                        }
                        if !tobj.contains_key("to")
                            && let Some(v) = tobj
                                .get("dst")
                                .or_else(|| tobj.get("target"))
                                .cloned()
                        {
                            tobj.insert(String::from("to"), v);
                        }
                        if !tobj.contains_key("symbol")
                            && let Some(v) = tobj
                                .get("input")
                                .or_else(|| tobj.get("label"))
                                .cloned()
                        {
                            tobj.insert(String::from("symbol"), v);
                        }
                    }
                }
            }
        }
        VerifierKind::ByteConstraint => {
            for (alias, canonical) in [
                ("min_length", "min_len"),
                ("max_length", "max_len"),
                ("exact_length", "exact_len"),
                ("alignment", "align"),
            ] {
                if !out.contains_key(canonical)
                    && let Some(v) = out.get(alias).cloned()
                {
                    out.insert(String::from(canonical), v);
                }
            }
        }
        _ => {}
    }
    Ok(Value::Object(out))
}

pub fn merge_spec_patch_for_kind(
    kind: VerifierKind,
    base_spec: &Value,
    patch: &Value,
) -> CtfResult<Value> {
    let patch_obj = patch
        .as_object()
        .ok_or_else(|| CtfError::validation("spec_patch", "spec_patch must be a JSON object"))?;
    let mut merged = base_spec.as_object().cloned().unwrap_or_default();
    match kind {
        VerifierKind::ModularLinear => {
            if !patch_obj.contains_key("modulus")
                && (patch_obj.contains_key("q")
                    || patch_obj.contains_key("p")
                    || patch_obj.contains_key("mod"))
            {
                merged.remove("modulus");
                merged.remove("moduli");
            }
            if patch_obj.contains_key("modulus") {
                merged.remove("moduli");
                merged.remove("q");
                merged.remove("p");
                merged.remove("mod");
            }
            if patch_obj.contains_key("moduli") {
                merged.remove("modulus");
                merged.remove("q");
                merged.remove("p");
                merged.remove("mod");
            }
            if !patch_obj.contains_key("matrix")
                && (patch_obj.contains_key("A") || patch_obj.contains_key("a"))
            {
                merged.remove("matrix");
            }
            if patch_obj.contains_key("matrix") {
                merged.remove("A");
                merged.remove("a");
            }
            if !patch_obj.contains_key("rhs")
                && (patch_obj.contains_key("b") || patch_obj.contains_key("vector"))
            {
                merged.remove("rhs");
            }
            if patch_obj.contains_key("rhs") {
                merged.remove("b");
                merged.remove("vector");
            }
        }
        VerifierKind::IntegerLinear => {
            if !patch_obj.contains_key("eq_matrix")
                && (patch_obj.contains_key("A")
                    || patch_obj.contains_key("a")
                    || patch_obj.contains_key("matrix"))
            {
                merged.remove("eq_matrix");
            }
            if patch_obj.contains_key("eq_matrix") {
                merged.remove("A");
                merged.remove("a");
                merged.remove("matrix");
            }
            if !patch_obj.contains_key("eq_rhs")
                && (patch_obj.contains_key("b")
                    || patch_obj.contains_key("vector")
                    || patch_obj.contains_key("rhs"))
            {
                merged.remove("eq_rhs");
            }
            if patch_obj.contains_key("eq_rhs") {
                merged.remove("b");
                merged.remove("vector");
                merged.remove("rhs");
            }
        }
        VerifierKind::XorSystem => {
            if !patch_obj.contains_key("matrix")
                && (patch_obj.contains_key("rows") || patch_obj.contains_key("equations"))
            {
                merged.remove("matrix");
                merged.remove("rhs");
                merged.remove("cols");
                merged.remove("A");
                merged.remove("a");
            }
            if !patch_obj.contains_key("matrix")
                && (patch_obj.contains_key("A") || patch_obj.contains_key("a"))
            {
                merged.remove("matrix");
                merged.remove("rows");
                merged.remove("equations");
            }
            if patch_obj.contains_key("matrix") {
                merged.remove("rows");
                merged.remove("equations");
                merged.remove("A");
                merged.remove("a");
            }
            if !patch_obj.contains_key("rhs")
                && (patch_obj.contains_key("b") || patch_obj.contains_key("vector"))
            {
                merged.remove("rhs");
            }
            if patch_obj.contains_key("rhs") {
                merged.remove("b");
                merged.remove("vector");
            }
        }
        VerifierKind::NegacyclicProduct => {
            if !patch_obj.contains_key("modulus")
                && (patch_obj.contains_key("q")
                    || patch_obj.contains_key("p")
                    || patch_obj.contains_key("mod"))
            {
                merged.remove("modulus");
            }
            if patch_obj.contains_key("modulus") {
                merged.remove("q");
                merged.remove("p");
                merged.remove("mod");
            }
            if !patch_obj.contains_key("a") && patch_obj.contains_key("A") {
                merged.remove("a");
            }
            if patch_obj.contains_key("a") {
                merged.remove("A");
            }
            if !patch_obj.contains_key("b") && patch_obj.contains_key("B") {
                merged.remove("b");
            }
            if patch_obj.contains_key("b") {
                merged.remove("B");
            }
        }
        VerifierKind::LocalCommandWitness => {
            if !patch_obj.contains_key("harness_kind") && patch_obj.contains_key("mode") {
                merged.remove("harness_kind");
            }
            if patch_obj.contains_key("harness_kind") {
                merged.remove("mode");
            }
            if !patch_obj.contains_key("expected_harness_blake3")
                && patch_obj.contains_key("harness_blake3")
            {
                merged.remove("expected_harness_blake3");
            }
            if patch_obj.contains_key("expected_harness_blake3") {
                merged.remove("harness_blake3");
            }
        }
        VerifierKind::FiniteFieldSystem => {
            if !patch_obj.contains_key("irreducible_poly") && patch_obj.contains_key("modulus_poly") {
                merged.remove("irreducible_poly");
            }
            if patch_obj.contains_key("irreducible_poly") {
                merged.remove("modulus_poly");
            }
            if !patch_obj.contains_key("matrix") && patch_obj.contains_key("A") {
                merged.remove("matrix");
            }
            if patch_obj.contains_key("matrix") {
                merged.remove("A");
            }
            if !patch_obj.contains_key("rhs") && patch_obj.contains_key("b") {
                merged.remove("rhs");
            }
            if patch_obj.contains_key("rhs") {
                merged.remove("b");
            }
        }
        _ => {}
    }
    for (k, v) in patch_obj {
        merged.insert(k.clone(), v.clone());
    }
    Ok(Value::Object(merged))
}

fn parse_artifacts_compat(val: Option<&Value>) -> CtfResult<Vec<String>> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| {
                CtfError::validation(
                    format!("artifacts[{idx}]"),
                    "artifact entry must be a string",
                )
            })?;
            out.push(s.to_owned());
        }
        return Ok(out);
    }
    if let Some(obj) = v.as_object() {
        let mut keys: Vec<String> = obj.keys().cloned().collect();
        keys.sort();
        return Ok(keys);
    }
    Err(CtfError::validation(
        "artifacts",
        "artifacts must be a JSON array of filenames or an object map",
    ))
}

impl TaskManifest {
    pub fn from_value_compat(val: &Value) -> CtfResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            CtfError::validation("manifest", "task manifest must be a JSON object")
        })?;

        let raw_version = match obj.get("schema_version") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    CtfError::validation(
                        "schema_version",
                        "schema_version must be a positive integer",
                    )
                })?;
                let parsed = u32::try_from(n).map_err(|_| {
                    CtfError::validation(
                        "schema_version",
                        format!("schema_version {n} exceeds maximum supported {ESCALATE_SCHEMA_VERSION}"),
                    )
                })?;
                if parsed == 0 || parsed > ESCALATE_SCHEMA_VERSION {
                    return Err(CtfError::validation(
                        "schema_version",
                        format!(
                            "unsupported schema_version {parsed}; supported versions are 1..={ESCALATE_SCHEMA_VERSION}"
                        ),
                    ));
                }
                Some(parsed)
            }
        };

        let kind_val = obj
            .get("kind")
            .or_else(|| obj.get("type"))
            .ok_or_else(|| {
                CtfError::validation("kind", "missing verifier `kind` (or v1 `type`) field")
            })?;
        let kind = parse_verifier_kind_value(kind_val, "kind")?;

        let has_explicit_spec = obj.get("spec").is_some_and(|v| !v.is_null());
        let raw_spec = if has_explicit_spec {
            obj.get("spec").cloned().unwrap_or_else(|| json!({}))
        } else {
            let mut extracted = Map::new();
            for (k, v) in obj {
                if matches!(
                    k.as_str(),
                    "schema_version"
                        | "id"
                        | "domain"
                        | "mode"
                        | "policy"
                        | "kind"
                        | "type"
                        | "contract"
                        | "artifacts"
                        | "description"
                ) {
                    continue;
                }
                extracted.insert(k.clone(), v.clone());
            }
            Value::Object(extracted)
        };
        let spec = normalize_spec_for_kind(kind, &raw_spec)?;

        let id = match obj.get("id") {
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(CtfError::validation("id", "task id must be non-empty"));
                }
                trimmed.to_owned()
            }
            Some(Value::Null) | None => {
                if raw_version == Some(ESCALATE_SCHEMA_VERSION) {
                    return Err(CtfError::validation("id", "v2 task manifest requires non-empty id"));
                }
                format!("v1-{}", kind.as_str())
            }
            Some(_) => {
                return Err(CtfError::validation("id", "task id must be a string"));
            }
        };

        let domain = match obj.get("domain") {
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
            Some(Value::String(_)) | Some(Value::Null) | None => kind.as_str().to_owned(),
            Some(_) => {
                return Err(CtfError::validation("domain", "domain must be a string"));
            }
        };

        let mode = match obj.get("mode") {
            Some(v) if !v.is_null() => parse_escalation_mode_value(v)?,
            _ => default_mode_for_kind(kind),
        };

        let policy = match obj.get("policy") {
            Some(v) if !v.is_null() => parse_policy_mode_value(v)?,
            _ => PolicyMode::default(),
        };

        let contract = match obj.get("contract") {
            Some(v) if !v.is_null() => Some(
                serde_json::from_value::<FunctionContract>(v.clone())
                    .map_err(|e| CtfError::validation("contract", format!("invalid contract: {e}")))?,
            ),
            _ => None,
        };

        let artifacts = parse_artifacts_compat(obj.get("artifacts"))?;

        let description = match obj.get("description") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) | None => None,
            Some(_) => {
                return Err(CtfError::validation(
                    "description",
                    "description must be a string",
                ));
            }
        };

        Ok(Self {
            schema_version: ESCALATE_SCHEMA_VERSION,
            id,
            domain,
            mode,
            policy,
            kind,
            spec,
            contract,
            artifacts,
            description,
        })
    }

    pub fn from_escalate_task(task: &EscalateTask) -> Self {
        Self {
            schema_version: ESCALATE_SCHEMA_VERSION,
            id: task.id.clone(),
            domain: task.kind.as_str().to_owned(),
            mode: default_mode_for_kind(task.kind),
            policy: task.policy,
            kind: task.kind,
            spec: task.spec.clone(),
            contract: None,
            artifacts: Vec::new(),
            description: task.description.clone(),
        }
    }

    pub fn to_escalate_task(&self) -> EscalateTask {
        EscalateTask {
            id: self.id.clone(),
            kind: self.kind,
            policy: self.policy,
            spec: self.spec.clone(),
            description: self.description.clone(),
        }
    }

    pub fn spec_blake3(&self) -> String {
        let envelope = json!({
            "kind": self.kind,
            "policy": self.policy,
            "spec": self.spec,
        });
        canonical_blake3_hex(&envelope)
    }
}

pub fn normalize_candidate_compat(kind: VerifierKind, candidate: &Value) -> Value {
    let inner = candidate
        .as_object()
        .and_then(|o| {
            if o.contains_key("candidate")
                && (o.contains_key("status") || o.contains_key("problem_type"))
            {
                o.get("candidate")
            } else {
                None
            }
        })
        .unwrap_or(candidate);

    let Some(obj) = inner.as_object() else {
        return inner.clone();
    };

    match kind {
        VerifierKind::ModularLinear
        | VerifierKind::IntegerLinear
        | VerifierKind::NegacyclicProduct => {
            if !obj.contains_key("x")
                && let Some(ints) = obj.get("integers").filter(|v| v.is_array())
            {
                return json!({ "x": ints });
            }
        }
        VerifierKind::XorSystem => {
            if !obj.contains_key("x") {
                if let Some(bools) = obj
                    .get("booleans")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty())
                {
                    let bits: Vec<Value> = bools
                        .iter()
                        .map(|v| match v {
                            Value::Bool(b) => Value::from(u8::from(*b)),
                            other => other.clone(),
                        })
                        .collect();
                    return json!({ "x": bits });
                }
                if let Some(ints) = obj.get("integers").filter(|v| v.is_array()) {
                    return json!({ "x": ints });
                }
            }
        }
        VerifierKind::BooleanCnf => {
            if !obj.contains_key("assignment") && !obj.contains_key("model") {
                if let Some(bools) = obj
                    .get("booleans")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty())
                {
                    return json!({ "assignment": bools });
                }
                if let Some(ints) = obj.get("integers").filter(|v| v.is_array()) {
                    return json!({ "assignment": ints });
                }
            }
        }
        VerifierKind::FiniteStateTrace => {
            if !obj.contains_key("inputs")
                && !obj.contains_key("trace")
                && let Some(syms) = obj.get("symbols").filter(|v| v.is_array())
            {
                return json!({ "inputs": syms });
            }
        }
        VerifierKind::ByteConstraint => {
            if !obj.contains_key("hex")
                && !obj.contains_key("bytes")
                && let Some(hex_v) = obj
                    .get("payload_hex")
                    .or_else(|| obj.get("raw_hex"))
                    .cloned()
            {
                let mut cloned = obj.clone();
                cloned.insert(String::from("hex"), hex_v);
                return Value::Object(cloned);
            }
        }
        VerifierKind::ChecksumPreimage => {
            if !obj.contains_key("preimages_hex")
                && !obj.contains_key("preimage_hex")
                && let Some(hex_v) = obj
                    .get("candidate_hex")
                    .or_else(|| obj.get("hex"))
                    .cloned()
            {
                let mut cloned = obj.clone();
                cloned.insert(String::from("preimage_hex"), hex_v);
                return Value::Object(cloned);
            }
        }
        VerifierKind::ForwardParity => {
            if let Some(probes) = obj.get("probes").and_then(Value::as_array) {
                let mut changed = false;
                let mut updated = Vec::with_capacity(probes.len());
                for item in probes {
                    if let Some(p_obj) = item.as_object()
                        && !p_obj.contains_key("model_output_hex")
                        && let Some(out_v) = p_obj.get("output_hex").cloned()
                    {
                        let mut p_clone = p_obj.clone();
                        p_clone.insert(String::from("model_output_hex"), out_v);
                        updated.push(Value::Object(p_clone));
                        changed = true;
                    } else {
                        updated.push(item.clone());
                    }
                }
                if changed {
                    let mut cloned = obj.clone();
                    cloned.insert(String::from("probes"), Value::Array(updated));
                    return Value::Object(cloned);
                }
            }
        }
        _ => {}
    }
    inner.clone()
}

pub fn expected_spec_and_candidate_hint(kind: VerifierKind) -> &'static str {
    match kind {
        VerifierKind::ModularLinear => {
            "spec: {modulus|moduli, matrix, rhs, bounds?, residual_max_linf?, residual_max_l2_sq?}; candidate: {x: [int,...]}"
        }
        VerifierKind::IntegerLinear => {
            "spec: {eq_matrix?, eq_rhs?, ineq_matrix?, ineq_rhs?, min?, max?, bounds?}; candidate: {x: [int,...]}"
        }
        VerifierKind::XorSystem => {
            "spec: {matrix: [[0|1]|bitstr|0xhex], rhs, cols?, require_nonzero?}; candidate: {x: [0|1]|bitstr|0xhex}"
        }
        VerifierKind::BooleanCnf => {
            "spec: {num_vars?, clauses: [[lit,...]]}; candidate: {assignment: [0|1|bool|signed_lit,...]}"
        }
        VerifierKind::NegacyclicProduct => {
            "spec: {modulus, a, b, ring?: negacyclic|cyclic, quotient_poly?, max_linf?, max_l2_sq?, residual_max_linf?, residual_max_l2_sq?}; candidate: {x: [int,...]}"
        }
        VerifierKind::FiniteStateTrace => {
            "spec: {start, accepting: [str], transitions: [{from, symbol, to, output?}], expected_output?, max_steps?}; candidate: {inputs: [str]}"
        }
        VerifierKind::UnivariateModularRoot => {
            "spec: {modulus, coeffs: [c0,c1,...], allow_nontrivial_gcd?, min?, max?}; candidate: {x: int}"
        }
        VerifierKind::PartialFactor => {
            "spec: {n, require_complete?, require_prime_check?, min_nontrivial_factors?}; candidate: {factors: [int|{prime, exp?}]}"
        }
        VerifierKind::RecurrenceTrace => {
            "spec: {kind: lcg|lfsr|mt19937|xorshift32|xorshift64|xorshift128plus, outputs, ...}; candidate: {seed|state, modulus?, a?, c?, taps?, index?}"
        }
        VerifierKind::BitvectorSystem => {
            "spec: {width: 1..=4096, lets?: [{name, expr}], constraints: [{op, ...}]}; candidate: {vars: {name: int|0xhex}}"
        }
        VerifierKind::LatticeCvpSvp => {
            "spec: {basis: [[int]], basis_layout?: rows|columns, target?, weights?, max_l2_sq?, max_linf?, require_nonzero?, bounds?, residual_bounds?}; candidate: {coeffs: [int], vector?}"
        }
        VerifierKind::EccDlog => {
            "spec: {p, curve_form?: short_weierstrass|twisted_edwards|montgomery, a?, b?, d?, g|generators, q: [x,y]|null, allow_zero_scalar?, min?, max?}; candidate: {k: int|scalars: [int]}"
        }
        VerifierKind::ModularPowerDlog => {
            "spec: {modulus, g|bases|e, h|c, require_nonzero_exponent?, min?, max?}; candidate: {x|k|exponents}"
        }
        VerifierKind::MultivariateModularPoly => {
            "spec: {modulus?, exact_integer?, vars?, terms|polynomials, rhs?, allow_nontrivial_gcd?, bounds?}; candidate: {x: [int]|vars: {name: int}}"
        }
        VerifierKind::PythonRecipe => {
            "spec: {allowed_imports?, entrypoint?, timeout_secs?: 1..=30, test_vectors?: [{args|input, kwargs?, expected}]}; candidate: {code: str}"
        }
        VerifierKind::ByteConstraint => {
            "spec: {min_len?, max_len?, exact_len?, align?, allowed_bytes?, allowed_ranges?, forbidden_bytes?, required_subsequences?, forbidden_subsequences?, bytes_at?, fields?, expected_blake3?, expected_sha256?}; candidate: {hex|bytes, claimed_blake3?, claimed_sha256?}"
        }
        VerifierKind::ForwardParity => {
            "spec: {probes: [{input_hex, oracle_output_hex}], min_probes?, require_high_bit_probe?, require_inverse_roundtrip?, artifact_blake3?}; candidate: {probes: [{input_hex, model_output_hex, inverse_hex?}], artifact_blake3?}"
        }
        VerifierKind::ChecksumPreimage => {
            "spec: {algo: crc16_custom|crc32_ieee|crc32_custom|crc64_custom|adler32|sha256|sha512|keccak256|sha3_256|blake3|hmac_sha256, target_hex?|leading_zero_bits?|entries, prefix_hex?, suffix_hex?, key_hex?, min_len?, max_len?, min_byte?, max_byte?, alphabet_hex?}; candidate: {preimage_hex|preimages_hex}"
        }
        VerifierKind::PermutationInverse => {
            "spec: {n?, forward?, inverse?, sample_pairs?: [[x,y]], forbid_fixed_points?}; candidate: {inverse|forward|inverse_pairs: [[y,x]]}"
        }
        VerifierKind::SpanReassembly => {
            "spec: {mode: carve_map|stream_reassembly, container_size?, forbid_overlap?, expected_magic_hex?, expected_trailer_hex?, require_zero_trailing_gap?, expected_reassembled_len?, expected_magic_prefix_hex?, expected_blake3?, expected_sha256?}; candidate: {spans|segments, payload_hex?, reassembled_len?}"
        }
        VerifierKind::LocalCommandWitness => {
            "spec: {runner: python3|node|sage, harness_relpath?, harness_kind?, timeout_secs?, cwd_mode?: challenge|worker, ro_files?, args?, stdin_hex?, expected_exit_code?, assertions: [{path, op, value?}]}; candidate: {harness_relpath?, harness_blake3?} (must execute via verify_task_in_workspace)"
        }
        VerifierKind::FiniteFieldSystem => {
            "spec: {degree?: 1..=2048, irreducible_poly: int|hex|[exps], bit_order?: lsb|gcm_msb, (matrix+rhs)|(coeffs+rhs?)|(terms|polynomials+rhs?), vars?, require_nonzero?}; candidate: {x|vars}"
        }
    }
}

pub fn canonical_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, v)| (k, canonical_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json_value).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json_string(val: &Value) -> String {
    let canon = canonical_json_value(val);
    serde_json::to_string(&canon).unwrap_or_else(|_| String::from("null"))
}

pub fn canonical_blake3_hex(val: &Value) -> String {
    let encoded = canonical_json_string(val);
    blake3::hash(encoded.as_bytes()).to_hex().to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LocalExecExpectation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness_relpath: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_artifacts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExecutionWitnessReceipt {
    pub runner: String,
    pub harness_relpath: String,
    pub harness_blake3: String,
    pub stdout_blake3: String,
    pub sandbox_backend: String,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub artifact_digests: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solver_blake3: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StageNode {
    pub stage_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub shared_vars: Vec<String>,
    #[serde(default, alias = "exports", skip_serializing_if = "Vec::is_empty")]
    pub produces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_witness: Option<LocalExecExpectation>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub isolated_dispatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_ports: Vec<InputPort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_ports: Vec<OutputPort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduction: Option<ReductionRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<String>,
    pub task: EscalateTask,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StagePlan {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub plan_id: String,
    #[serde(default)]
    pub policy: PolicyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<RepresentationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reframe_mode: Option<ReframeMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<ComposePlan>,
    pub stages: Vec<StageNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct SharedVarEdge {
    pub from_stage: String,
    pub to_stage: String,
    pub variable: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StagePlanAnalysis {
    pub valid: bool,
    pub topo_order: Vec<String>,
    pub components: Vec<Vec<String>>,
    pub shared_var_edges: Vec<SharedVarEdge>,
    pub errors: Vec<String>,
}

fn parse_string_list_compat(val: Option<&Value>, field: &str) -> CtfResult<Vec<String>> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected JSON array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            CtfError::validation(format!("{field}[{idx}]"), "expected string element")
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

impl StagePlan {
    pub fn from_value_compat(value: &Value) -> CtfResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| CtfError::validation("plan", "StagePlan must be a JSON object"))?;

        let schema_version = match obj.get("schema_version") {
            None | Some(Value::Null) => ESCALATE_SCHEMA_VERSION,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    CtfError::validation(
                        "schema_version",
                        "schema_version must be a positive integer",
                    )
                })?;
                let parsed = u32::try_from(n).map_err(|_| {
                    CtfError::validation(
                        "schema_version",
                        format!(
                            "schema_version {n} exceeds maximum supported {ESCALATE_SCHEMA_VERSION}"
                        ),
                    )
                })?;
                if parsed == 0 || parsed > ESCALATE_SCHEMA_VERSION {
                    return Err(CtfError::validation(
                        "schema_version",
                        format!(
                            "unsupported schema_version {parsed}; supported versions are 1..={ESCALATE_SCHEMA_VERSION}"
                        ),
                    ));
                }
                parsed
            }
        };

        let plan_id = match obj.get("plan_id") {
            None | Some(Value::Null) => String::from("plan-1"),
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(CtfError::validation("plan_id", "plan_id must be non-empty"));
                }
                trimmed.to_owned()
            }
            Some(_) => {
                return Err(CtfError::validation("plan_id", "plan_id must be a string"));
            }
        };

        let policy = match obj.get("policy") {
            Some(v) if !v.is_null() => parse_policy_mode_value(v)?,
            _ => PolicyMode::default(),
        };

        let representation = match obj.get("representation").filter(|v| !v.is_null()) {
            Some(v) => Some(serde_json::from_value::<RepresentationKind>(v.clone()).map_err(
                |e| CtfError::validation("representation", format!("invalid representation: {e}")),
            )?),
            None => None,
        };
        let reframe_mode = match obj.get("reframe_mode").filter(|v| !v.is_null()) {
            Some(v) => Some(serde_json::from_value::<ReframeMode>(v.clone()).map_err(|e| {
                CtfError::validation("reframe_mode", format!("invalid reframe_mode: {e}"))
            })?),
            None => None,
        };
        let compose = match obj.get("compose").filter(|v| !v.is_null()) {
            Some(v) => Some(serde_json::from_value::<ComposePlan>(v.clone()).map_err(|e| {
                CtfError::validation("compose", format!("invalid compose plan: {e}"))
            })?),
            None => None,
        };

        let stages_arr = obj
            .get("stages")
            .and_then(Value::as_array)
            .ok_or_else(|| CtfError::validation("stages", "StagePlan requires a stages array"))?;

        let mut stages = Vec::with_capacity(stages_arr.len());
        for (idx, stage_val) in stages_arr.iter().enumerate() {
            let s_field = format!("stages[{idx}]");
            let s_obj = stage_val.as_object().ok_or_else(|| {
                CtfError::validation(&s_field, "stage entry must be a JSON object")
            })?;

            let stage_id = s_obj
                .get("stage_id")
                .or_else(|| s_obj.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CtfError::validation(
                        format!("{s_field}.stage_id"),
                        "stage requires non-empty stage_id",
                    )
                })?
                .to_owned();

            let label = match s_obj.get("label") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => String::new(),
                Some(_) => {
                    return Err(CtfError::validation(
                        format!("{s_field}.label"),
                        "label must be a string",
                    ));
                }
            };

            let depends_on =
                parse_string_list_compat(s_obj.get("depends_on"), &format!("{s_field}.depends_on"))?;
            let shared_vars = parse_string_list_compat(
                s_obj.get("shared_vars"),
                &format!("{s_field}.shared_vars"),
            )?;
            let produces = parse_string_list_compat(
                s_obj.get("produces").or_else(|| s_obj.get("exports")),
                &format!("{s_field}.produces"),
            )?;
            let consumes =
                parse_string_list_compat(s_obj.get("consumes"), &format!("{s_field}.consumes"))?;

            let artifact_blake3 = match s_obj.get("artifact_blake3") {
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                Some(Value::String(_)) | Some(Value::Null) | None => None,
                Some(_) => {
                    return Err(CtfError::validation(
                        format!("{s_field}.artifact_blake3"),
                        "artifact_blake3 must be a string",
                    ));
                }
            };

            let exec_witness = match s_obj.get("exec_witness").filter(|v| !v.is_null()) {
                Some(v) => Some(serde_json::from_value::<LocalExecExpectation>(v.clone()).map_err(
                    |e| {
                        CtfError::validation(
                            format!("{s_field}.exec_witness"),
                            format!("invalid exec_witness: {e}"),
                        )
                    },
                )?),
                None => None,
            };

            let isolated_dispatch = match s_obj.get("isolated_dispatch") {
                Some(Value::Bool(b)) => *b,
                Some(Value::Null) | None => false,
                Some(_) => {
                    return Err(CtfError::validation(
                        format!("{s_field}.isolated_dispatch"),
                        "isolated_dispatch must be a boolean",
                    ));
                }
            };
            let input_ports = match s_obj.get("input_ports").filter(|v| !v.is_null()) {
                Some(v) => serde_json::from_value::<Vec<InputPort>>(v.clone()).map_err(|e| {
                    CtfError::validation(
                        format!("{s_field}.input_ports"),
                        format!("invalid input_ports: {e}"),
                    )
                })?,
                None => Vec::new(),
            };
            let output_ports = match s_obj.get("output_ports").filter(|v| !v.is_null()) {
                Some(v) => serde_json::from_value::<Vec<OutputPort>>(v.clone()).map_err(|e| {
                    CtfError::validation(
                        format!("{s_field}.output_ports"),
                        format!("invalid output_ports: {e}"),
                    )
                })?,
                None => Vec::new(),
            };
            let reduction = match s_obj.get("reduction").filter(|v| !v.is_null()) {
                Some(v) => Some(serde_json::from_value::<ReductionRole>(v.clone()).map_err(|e| {
                    CtfError::validation(
                        format!("{s_field}.reduction"),
                        format!("invalid reduction: {e}"),
                    )
                })?),
                None => None,
            };
            let assumes = parse_string_list_compat(
                s_obj.get("assumes"),
                &format!("{s_field}.assumes"),
            )?;

            let task = if let Some(task_val) = s_obj.get("task").filter(|v| !v.is_null()) {
                let t_obj = task_val.as_object().ok_or_else(|| {
                    CtfError::validation(format!("{s_field}.task"), "task must be a JSON object")
                })?;
                let kind_val = t_obj
                    .get("kind")
                    .or_else(|| t_obj.get("type"))
                    .ok_or_else(|| {
                        CtfError::validation(
                            format!("{s_field}.task.kind"),
                            "stage task missing verifier `kind`",
                        )
                    })?;
                let kind = parse_verifier_kind_value(kind_val, &format!("{s_field}.task.kind"))?;
                let task_id = match t_obj.get("id") {
                    Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
                    Some(Value::String(_)) | Some(Value::Null) | None => stage_id.clone(),
                    Some(_) => {
                        return Err(CtfError::validation(
                            format!("{s_field}.task.id"),
                            "task id must be a string",
                        ));
                    }
                };
                let task_policy = match t_obj.get("policy") {
                    Some(v) if !v.is_null() => parse_policy_mode_value(v)?,
                    _ => policy,
                };
                let description = match t_obj.get("description") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(_) => {
                        return Err(CtfError::validation(
                            format!("{s_field}.task.description"),
                            "task description must be a string",
                        ));
                    }
                };
                let raw_spec = if let Some(sp) = t_obj.get("spec").filter(|v| !v.is_null()) {
                    sp.clone()
                } else {
                    let mut extracted = Map::new();
                    for (k, v) in t_obj {
                        if matches!(
                            k.as_str(),
                            "schema_version"
                                | "id"
                                | "domain"
                                | "mode"
                                | "policy"
                                | "kind"
                                | "type"
                                | "contract"
                                | "artifacts"
                                | "description"
                        ) {
                            continue;
                        }
                        extracted.insert(k.clone(), v.clone());
                    }
                    Value::Object(extracted)
                };
                let spec = normalize_spec_for_kind(kind, &raw_spec)?;
                EscalateTask {
                    id: task_id,
                    kind,
                    policy: task_policy,
                    spec,
                    description,
                }
            } else if let Some(kind_val) = s_obj.get("kind").or_else(|| s_obj.get("type")) {
                let kind = parse_verifier_kind_value(kind_val, &format!("{s_field}.kind"))?;
                let task_policy = match s_obj.get("policy") {
                    Some(v) if !v.is_null() => parse_policy_mode_value(v)?,
                    _ => policy,
                };
                let description = match s_obj.get("description") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(_) => {
                        return Err(CtfError::validation(
                            format!("{s_field}.description"),
                            "description must be a string",
                        ));
                    }
                };
                let raw_spec = if let Some(sp) = s_obj.get("spec").filter(|v| !v.is_null()) {
                    sp.clone()
                } else {
                    let mut extracted = Map::new();
                    for (k, v) in s_obj {
                        if matches!(
                            k.as_str(),
                            "stage_id"
                                | "id"
                                | "label"
                                | "depends_on"
                                | "shared_vars"
                                | "produces"
                                | "exports"
                                | "consumes"
                                | "artifact_blake3"
                                | "exec_witness"
                                | "isolated_dispatch"
                                | "input_ports"
                                | "output_ports"
                                | "reduction"
                                | "assumes"
                                | "policy"
                                | "kind"
                                | "type"
                                | "description"
                                | "task"
                        ) {
                            continue;
                        }
                        extracted.insert(k.clone(), v.clone());
                    }
                    Value::Object(extracted)
                };
                let spec = normalize_spec_for_kind(kind, &raw_spec)?;
                EscalateTask {
                    id: stage_id.clone(),
                    kind,
                    policy: task_policy,
                    spec,
                    description,
                }
            } else {
                return Err(CtfError::validation(
                    format!("{s_field}.task"),
                    "stage requires either a `task` object or flat `kind` + `spec` fields",
                ));
            };

            stages.push(StageNode {
                stage_id,
                label,
                depends_on,
                shared_vars,
                produces,
                consumes,
                artifact_blake3,
                exec_witness,
                isolated_dispatch,
                input_ports,
                output_ports,
                reduction,
                assumes,
                task,
            });
        }

        Ok(Self {
            schema_version,
            plan_id,
            policy,
            representation,
            reframe_mode,
            compose,
            stages,
        })
    }

    pub fn validate_dag(&self) -> StagePlanAnalysis {
        let mut errors = Vec::new();
        if self.plan_id.trim().is_empty() {
            errors.push(String::from("plan_id must be non-empty"));
        }
        if self.stages.is_empty() {
            errors.push(String::from("stage plan must contain at least one stage"));
            return StagePlanAnalysis {
                valid: false,
                topo_order: Vec::new(),
                components: Vec::new(),
                shared_var_edges: Vec::new(),
                errors,
            };
        }

        let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();
        let mut order_ids: Vec<String> = Vec::new();
        for (idx, stage) in self.stages.iter().enumerate() {
            let sid = stage.stage_id.trim();
            if sid.is_empty() {
                errors.push(format!("stage at index {idx} has empty stage_id"));
                continue;
            }
            if index_by_id.contains_key(sid) {
                errors.push(format!("duplicate stage_id `{sid}`"));
                continue;
            }
            index_by_id.insert(sid.to_owned(), order_ids.len());
            order_ids.push(sid.to_owned());
        }

        let n = order_ids.len();
        let mut indegree: Vec<usize> = vec![0; n];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut parents: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut undirected: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        let mut var_to_stages: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut stage_provides: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];

        for stage in &self.stages {
            let sid = stage.stage_id.trim();
            let Some(&u) = index_by_id.get(sid) else {
                continue;
            };
            let mut seen_deps: BTreeSet<String> = BTreeSet::new();
            for raw_dep in &stage.depends_on {
                let dep = raw_dep.trim();
                if dep.is_empty() {
                    errors.push(format!("stage `{sid}` contains empty depends_on entry"));
                    continue;
                }
                if dep == sid {
                    errors.push(format!("stage `{sid}` depends on itself"));
                    continue;
                }
                if !seen_deps.insert(dep.to_owned()) {
                    continue;
                }
                match index_by_id.get(dep) {
                    Some(&dep_idx) => {
                        if let Some(children) = adj.get_mut(dep_idx) {
                            children.push(u);
                        }
                        if let Some(ps) = parents.get_mut(u) {
                            ps.push(dep_idx);
                        }
                        if let Some(deg) = indegree.get_mut(u) {
                            *deg = deg.saturating_add(1);
                        }
                        if let Some(set) = undirected.get_mut(dep_idx) {
                            set.insert(u);
                        }
                        if let Some(set) = undirected.get_mut(u) {
                            set.insert(dep_idx);
                        }
                    }
                    None => {
                        errors.push(format!(
                            "stage `{sid}` depends on missing stage `{dep}`"
                        ));
                    }
                }
            }
            let mut seen_vars: BTreeSet<String> = BTreeSet::new();
            for raw_var in &stage.shared_vars {
                let var = raw_var.trim();
                if !var.is_empty() && seen_vars.insert(var.to_owned()) {
                    var_to_stages.entry(var.to_owned()).or_default().push(u);
                    if let Some(prov) = stage_provides.get_mut(u) {
                        prov.insert(var.to_owned());
                    }
                }
            }
            for raw_prod in &stage.produces {
                let prod = raw_prod.trim();
                if prod.is_empty() {
                    errors.push(format!("stage `{sid}` contains empty produces entry"));
                } else if let Some(prov) = stage_provides.get_mut(u) {
                    prov.insert(prod.to_owned());
                }
            }
            if let Some(ref ew) = stage.exec_witness {
                if let Some(ref r) = ew.runner {
                    let rt = r.trim();
                    if !matches!(rt, "python3" | "node" | "sage") {
                        errors.push(format!(
                            "stage `{sid}` exec_witness runner `{rt}` must be `python3`, `node`, or `sage`"
                        ));
                    }
                }
                if let Some(ref h) = ew.harness_relpath
                    && let Err(e) = validate_contained_relpath_syntax(
                        h,
                        "exec_witness.harness_relpath",
                        &["scratch", "stages"],
                    )
                {
                    errors.push(format!("stage `{sid}` invalid exec_witness.harness_relpath: {e}"));
                }
                for (a_idx, art) in ew.required_artifacts.iter().enumerate() {
                    if let Err(e) = validate_contained_relpath_syntax(
                        art,
                        &format!("exec_witness.required_artifacts[{a_idx}]"),
                        &["scratch"],
                    ) {
                        errors.push(format!(
                            "stage `{sid}` invalid exec_witness.required_artifacts[{a_idx}]: {e}"
                        ));
                    }
                }
            }
        }

        for stage in &self.stages {
            if stage.consumes.is_empty() {
                continue;
            }
            let sid = stage.stage_id.trim();
            let Some(&u) = index_by_id.get(sid) else {
                continue;
            };
            let mut visited_anc: BTreeSet<usize> = BTreeSet::new();
            let mut queue: VecDeque<usize> = VecDeque::new();
            if let Some(direct_parents) = parents.get(u) {
                for &p in direct_parents {
                    if p != u && visited_anc.insert(p) {
                        queue.push_back(p);
                    }
                }
            }
            while let Some(cur) = queue.pop_front() {
                if let Some(anc_parents) = parents.get(cur) {
                    for &p in anc_parents {
                        if p != u && visited_anc.insert(p) {
                            queue.push_back(p);
                        }
                    }
                }
            }
            let mut available: BTreeSet<String> = BTreeSet::new();
            for anc in visited_anc {
                if let Some(prov) = stage_provides.get(anc) {
                    for name in prov {
                        available.insert(name.clone());
                    }
                }
            }
            for raw_cons in &stage.consumes {
                let cons = raw_cons.trim();
                if cons.is_empty() {
                    errors.push(format!("stage `{sid}` contains empty consumes entry"));
                } else if !available.contains(cons) {
                    errors.push(format!(
                        "stage `{sid}` consumes `{cons}`, which is not produced or shared by any ancestor stage"
                    ));
                }
            }
        }

        let mut shared_var_edges_set: BTreeSet<SharedVarEdge> = BTreeSet::new();
        for (variable, stage_indices) in var_to_stages {
            if stage_indices.len() < 2 {
                continue;
            }
            for i in 0..stage_indices.len() {
                for j in i.saturating_add(1)..stage_indices.len() {
                    if let (Some(&a), Some(&b)) = (stage_indices.get(i), stage_indices.get(j))
                        && let (Some(a_id), Some(b_id)) = (order_ids.get(a), order_ids.get(b))
                    {
                        shared_var_edges_set.insert(SharedVarEdge {
                            from_stage: a_id.clone(),
                            to_stage: b_id.clone(),
                            variable: variable.clone(),
                        });
                        if let Some(set) = undirected.get_mut(a) {
                            set.insert(b);
                        }
                        if let Some(set) = undirected.get_mut(b) {
                            set.insert(a);
                        }
                    }
                }
            }
        }
        let shared_var_edges: Vec<SharedVarEdge> = shared_var_edges_set.into_iter().collect();

        let mut ready: BTreeSet<usize> = BTreeSet::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.insert(idx);
            }
        }

        let mut topo_order: Vec<String> = Vec::with_capacity(n);
        while let Some(u) = ready.pop_first() {
            if let Some(sid) = order_ids.get(u) {
                topo_order.push(sid.clone());
            }
            if let Some(children) = adj.get(u) {
                for &v in children {
                    if let Some(deg) = indegree.get_mut(v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(v);
                        }
                    }
                }
            }
        }

        if topo_order.len() < n {
            let cyclic: Vec<String> = indegree
                .iter()
                .enumerate()
                .filter_map(|(idx, &deg)| {
                    if deg > 0 {
                        order_ids.get(idx).cloned()
                    } else {
                        None
                    }
                })
                .collect();
            errors.push(format!(
                "dependency cycle detected involving stages: {}",
                cyclic.join(", ")
            ));
            topo_order.clear();
        }

        let mut visited: Vec<bool> = vec![false; n];
        let mut components: Vec<Vec<String>> = Vec::new();
        for start in 0..n {
            if visited.get(start).copied().unwrap_or(true) {
                continue;
            }
            let mut queue = VecDeque::new();
            let mut comp_indices = Vec::new();
            if let Some(slot) = visited.get_mut(start) {
                *slot = true;
            }
            queue.push_back(start);
            while let Some(u) = queue.pop_front() {
                comp_indices.push(u);
                if let Some(neighbors) = undirected.get(u) {
                    for &v in neighbors {
                        if !visited.get(v).copied().unwrap_or(true) {
                            if let Some(slot) = visited.get_mut(v) {
                                *slot = true;
                            }
                            queue.push_back(v);
                        }
                    }
                }
            }
            comp_indices.sort_unstable();
            let comp_ids: Vec<String> = comp_indices
                .into_iter()
                .filter_map(|idx| order_ids.get(idx).cloned())
                .collect();
            if !comp_ids.is_empty() {
                components.push(comp_ids);
            }
        }

        errors.extend(validate_compose_plan(self));
        let valid = errors.is_empty();
        StagePlanAnalysis {
            valid,
            topo_order,
            components,
            shared_var_edges,
            errors,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StageWitnessRecord {
    pub stage_id: String,
    pub plan_id: String,
    pub task_id: String,
    pub kind: VerifierKind,
    pub policy: PolicyMode,
    pub verified: bool,
    pub checked_constraints: usize,
    pub reason: String,
    pub witness_blake3: String,
    pub witness: Value,
    #[serde(default)]
    pub metrics: BTreeMap<String, String>,
    pub verified_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_receipt: Option<ExecutionWitnessReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    SchemaInvalid,
    PreflightRejected,
    ConstraintMismatch,
    BoundsViolation,
    DependencyUnverified,
    UnverifiedExecution,
    Timeout,
    Refusal,
    ComposeTypeMismatch,
    ScaleInvariantBroken,
    LiftDivergence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TelemetryFeedback {
    pub schema_version: u32,
    pub turn: u32,
    pub stage_id: String,
    pub failure_class: FailureClass,
    pub broken_invariant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_delta: Option<String>,
    pub suggested_adjustment: String,
}

impl TelemetryFeedback {
    pub fn from_verdict(
        turn: u32,
        stage_id: impl Into<String>,
        verdict: &EscalateVerdict,
    ) -> Self {
        let lower = verdict.reason.to_ascii_lowercase();
        let failure_class = if lower.contains("compose_type_mismatch")
            || lower.contains("output_port")
            || lower.contains("boundary check failed")
        {
            FailureClass::ComposeTypeMismatch
        } else if lower.contains("scale_invariant_broken") || lower.contains("target_invariants_ok")
        {
            FailureClass::ScaleInvariantBroken
        } else if lower.contains("lift_divergence") || lower.contains("diverged from pinned toy") {
            FailureClass::LiftDivergence
        } else if lower.contains("unverified execution")
            || lower.contains("requires live sandboxed execution")
        {
            FailureClass::UnverifiedExecution
        } else if lower.contains("timed out") {
            FailureClass::Timeout
        } else if lower.contains("bound")
            || lower.contains("max_linf")
            || lower.contains("max_l2")
            || lower.contains("below global min")
            || lower.contains("exceeds global max")
        {
            FailureClass::BoundsViolation
        } else if lower.contains("policy") || lower.contains("strict_math_only") {
            FailureClass::PreflightRejected
        } else {
            FailureClass::ConstraintMismatch
        };

        let observed_delta = if verdict.metrics.is_empty() {
            None
        } else {
            let pairs: Vec<String> = verdict
                .metrics
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            Some(pairs.join(", "))
        };

        let suggested_adjustment = match failure_class {
            FailureClass::UnverifiedExecution => String::from(
                "Execute the harness live inside the offline sandbox via verify_task_in_workspace rather than submitting unexecuted observed JSON.",
            ),
            FailureClass::Timeout => String::from(
                "Optimize the harness or reduce probe work so execution completes within the sandbox timeout.",
            ),
            FailureClass::BoundsViolation => String::from(
                "Recheck variable bounds, signedness, and norm limits before retrying.",
            ),
            FailureClass::PreflightRejected => String::from(
                "Replace disallowed verifier mode or switch policy only when authorized.",
            ),
            FailureClass::ComposeTypeMismatch => String::from(
                "Align upstream output_ports, conventions, and exported JSON keys with downstream input_ports before retrying.",
            ),
            FailureClass::ScaleInvariantBroken => String::from(
                "The assumed structural invariant failed on the real target instance; falsify the assumption and pivot representation.",
            ),
            FailureClass::LiftDivergence => String::from(
                "Execute the exact solver_blake3-pinned implementation verified in the reduce_toy stage without rewriting its core logic.",
            ),
            _ => format!(
                "Inspect checked_constraints={} and reconcile the mathematical model with `{}`.",
                verdict.checked_constraints, verdict.reason
            ),
        };

        Self {
            schema_version: ESCALATE_SCHEMA_VERSION,
            turn,
            stage_id: stage_id.into(),
            failure_class,
            broken_invariant: verdict.reason.clone(),
            observed_delta,
            suggested_adjustment,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VerifiedHandoff {
    pub schema_version: u32,
    pub verified: bool,
    pub policy: PolicyMode,
    pub workspace_digest: String,
    pub artifacts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    pub verdict: EscalateVerdict,
    pub witness_blake3: String,
    pub witness: Value,
    pub created_at_unix: i64,
}

fn resolve_target_path_without_creating(path: &Path) -> CtfResult<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CtfError::io("reading current directory", e))?
            .join(path)
    };

    if let Ok(meta) = fs::symlink_metadata(&abs) {
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "output",
                format!("refusing symlink handoff output path: {}", path.display()),
            ));
        }
        if meta.is_dir() {
            return Err(CtfError::validation(
                "output",
                format!("handoff output path is a directory: {}", path.display()),
            ));
        }
    }

    let mut existing = abs.clone();
    let mut tail: Vec<Component<'_>> = Vec::new();
    while !existing.exists() {
        let Some(parent) = existing.parent() else {
            break;
        };
        if parent == existing {
            break;
        }
        existing = parent.to_path_buf();
    }
    if let Ok(rem) = abs.strip_prefix(&existing) {
        for comp in rem.components() {
            tail.push(comp);
        }
    }

    let mut resolved = fs::canonicalize(&existing).unwrap_or(existing);
    for comp in tail {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(seg) => resolved.push(seg),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

fn sha256_regular_file_nofollow(path: &Path) -> CtfResult<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file: File = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return CtfError::validation(
                "workspace",
                format!("symlink forbidden in formal workspace: {}", path.display()),
            );
        }
        CtfError::io(format!("opening formal workspace file {}", path.display()), e)
    })?;
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat formal workspace file {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(CtfError::validation(
            "workspace",
            format!("non-regular file in formal workspace: {}", path.display()),
        ));
    }
    if meta.len() > MAX_HANDOFF_FILE_BYTES {
        return Err(CtfError::validation(
            "workspace",
            format!(
                "formal workspace file exceeds size limit ({} bytes): {}",
                MAX_HANDOFF_FILE_BYTES,
                path.display()
            ),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CtfError::io(format!("reading {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > MAX_HANDOFF_FILE_BYTES {
            return Err(CtfError::validation(
                "workspace",
                format!("formal workspace file exceeded size cap while reading: {}", path.display()),
            ));
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn digest_workspace_artifacts(canon_workspace: &Path) -> CtfResult<(String, BTreeMap<String, String>)> {
    let mut artifacts: BTreeMap<String, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_workspace.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_HANDOFF_DEPTH {
            return Err(CtfError::validation(
                "workspace",
                "formal workspace directory nesting exceeds depth limit",
            ));
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| CtfError::io(format!("reading workspace dir {}", dir.display()), e))?;
        let mut child_paths: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            let entry = entry_res
                .map_err(|e| CtfError::io(format!("iterating workspace dir {}", dir.display()), e))?;
            child_paths.push(entry.path());
        }
        child_paths.sort();

        for path in child_paths {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
            if meta.file_type().is_symlink() {
                return Err(CtfError::validation(
                    "workspace",
                    format!("symlink forbidden in formal workspace: {}", path.display()),
                ));
            }
            if meta.is_dir() {
                stack.push((path, depth.saturating_add(1)));
            } else if meta.is_file() {
                if artifacts.len() >= MAX_HANDOFF_FILES {
                    return Err(CtfError::validation(
                        "workspace",
                        format!("formal workspace exceeds maximum file count ({MAX_HANDOFF_FILES})"),
                    ));
                }
                let rel = path.strip_prefix(canon_workspace).map_err(|_| {
                    CtfError::validation("workspace", "failed to compute relative artifact path")
                })?;
                let rel_key = rel.to_string_lossy().replace('\\', "/");
                let digest = sha256_regular_file_nofollow(&path)?;
                artifacts.insert(rel_key, digest);
            } else {
                return Err(CtfError::validation(
                    "workspace",
                    format!("non-regular entry in formal workspace: {}", path.display()),
                ));
            }
        }
    }

    let mut ws_hasher = Sha256::new();
    for (rel, digest) in &artifacts {
        ws_hasher.update(rel.as_bytes());
        ws_hasher.update([0u8]);
        ws_hasher.update(digest.as_bytes());
        ws_hasher.update(b"\n");
    }
    let workspace_digest = format!("sha256:{}", hex::encode(ws_hasher.finalize()));
    Ok((workspace_digest, artifacts))
}

impl VerifiedHandoff {
    pub fn write_atomic_outside(
        workspace: &Path,
        output: &Path,
        stage_id: Option<String>,
        verdict: EscalateVerdict,
        witness: Value,
    ) -> CtfResult<Self> {
        if !verdict.verified {
            return Err(CtfError::validation(
                "verdict",
                "cannot emit verified handoff for an unverified verdict",
            ));
        }

        let ws_meta = fs::symlink_metadata(workspace).map_err(|e| {
            CtfError::io(format!("inspecting formal workspace {}", workspace.display()), e)
        })?;
        if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
            return Err(CtfError::validation(
                "workspace",
                format!(
                    "formal workspace must be a regular non-symlink directory: {}",
                    workspace.display()
                ),
            ));
        }
        let canon_workspace = fs::canonicalize(workspace).map_err(|e| {
            CtfError::io(format!("canonicalizing formal workspace {}", workspace.display()), e)
        })?;

        let resolved_output = resolve_target_path_without_creating(output)?;
        if resolved_output == canon_workspace
            || resolved_output.starts_with(&canon_workspace)
            || canon_workspace.starts_with(&resolved_output)
        {
            return Err(CtfError::validation(
                "output",
                format!(
                    "handoff output `{}` must be written strictly outside formal workspace `{}`",
                    output.display(),
                    workspace.display()
                ),
            ));
        }

        let out_parent = resolved_output.parent().ok_or_else(|| {
            CtfError::validation("output", "handoff output path has no parent directory")
        })?;
        fs::create_dir_all(out_parent).map_err(|e| {
            CtfError::io(
                format!("creating handoff parent directory {}", out_parent.display()),
                e,
            )
        })?;
        let canon_parent = fs::canonicalize(out_parent).map_err(|e| {
            CtfError::io(
                format!("canonicalizing handoff parent {}", out_parent.display()),
                e,
            )
        })?;
        if canon_parent == canon_workspace || canon_parent.starts_with(&canon_workspace) {
            return Err(CtfError::validation(
                "output",
                "handoff output parent resolves inside formal workspace",
            ));
        }

        let (workspace_digest, artifacts) = digest_workspace_artifacts(&canon_workspace)?;
        let witness_blake3 = canonical_blake3_hex(&witness);

        let handoff = Self {
            schema_version: ESCALATE_SCHEMA_VERSION,
            verified: true,
            policy: verdict.policy,
            workspace_digest,
            artifacts,
            stage_id,
            verdict,
            witness_blake3,
            witness,
            created_at_unix: Utc::now().timestamp(),
        };

        let bytes = serde_json::to_vec_pretty(&handoff)?;
        let mut tmp = NamedTempFile::new_in(&canon_parent).map_err(|e| {
            CtfError::io(
                format!("creating temporary handoff in {}", canon_parent.display()),
                e,
            )
        })?;
        tmp.write_all(&bytes)
            .map_err(|e| CtfError::io("writing temporary handoff", e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| CtfError::io("syncing temporary handoff", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| CtfError::io("setting handoff permissions", e))?;
        }
        tmp.persist(&resolved_output).map_err(|e| {
            CtfError::io(
                format!("atomically persisting handoff to {}", resolved_output.display()),
                e.error,
            )
        })?;

        Ok(handoff)
    }
}

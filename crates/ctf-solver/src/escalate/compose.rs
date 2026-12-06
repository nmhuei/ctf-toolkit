use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::manifest::{FailureClass, StageNode, StagePlan};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ByteEncoding {
    Hex,
    RawFile,
    Base64,
    Utf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolyRing {
    Cyclic,
    Negacyclic,
    General,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PortType {
    Int {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bits: Option<u32>,
        #[serde(default)]
        signed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modulus: Option<String>,
    },
    Bytes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exact_len: Option<usize>,
        encoding: ByteEncoding,
    },
    VecOf {
        element: Box<PortType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exact_len: Option<usize>,
    },
    Poly {
        degree: usize,
        modulus: String,
        ring: PolyRing,
    },
    PyCallable {
        module_relpath: String,
        symbol: String,
        arity: usize,
    },
    ArtifactFile {
        media_kind: String,
        #[serde(default)]
        require_blake3: bool,
    },
    JsonObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BitOrder {
    LsbFirst,
    MsbFirst,
    GcmMsb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModRep {
    CanonicalZeroToQ,
    CenteredSigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OffsetFrame {
    ZeroBased,
    OneBased,
    FileOffset,
    VAddrBase(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoeffOrder {
    Ascending,
    Descending,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ConventionInvariant {
    Endianness(Endian),
    BitOrder(BitOrder),
    ModulusRep(ModRep),
    OffsetFrame(OffsetFrame),
    PolyOrder(CoeffOrder),
    UnitTag(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InputPort {
    pub port: String,
    pub expected_type: PortType,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_conventions: BTreeSet<ConventionInvariant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutputPort {
    pub port: String,
    pub value_type: PortType,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub conventions: BTreeSet<ConventionInvariant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BoundaryEdge {
    pub from_stage: String,
    pub to_stage: String,
    pub from_port: String,
    pub to_port: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ComposePlan {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<BoundaryEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub synthesis_inputs: Vec<InputPort>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReductionKind {
    ScaleDown,
    QuotientFiber,
    InvariantPin,
    SurrogateOracle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LiftOp {
    DirectParametric,
    CrtRecompose,
    HenselLift,
    FiberMerge,
    LiveTargetReplay,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum ReductionRole {
    ReduceToy {
        kind: ReductionKind,
        #[serde(default)]
        scale_ladder: Vec<Value>,
        #[serde(default)]
        invariant_exprs: Vec<String>,
    },
    LiftTarget {
        toy_stage_id: String,
        lift_op: LiftOp,
        #[serde(default)]
        pin_solver_blake3: bool,
    },
    SurrogateOracle {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_blake3: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RepresentationKind {
    DirectStaticAlgebra,
    ConstraintSystem,
    LatticeLinearDual,
    BlackBoxSurrogate,
    StateGraphReachability,
    NumericOptimization,
}

impl RepresentationKind {
    pub const ALL: &'static [Self] = &[
        Self::DirectStaticAlgebra,
        Self::ConstraintSystem,
        Self::LatticeLinearDual,
        Self::BlackBoxSurrogate,
        Self::StateGraphReachability,
        Self::NumericOptimization,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectStaticAlgebra => "direct_static_algebra",
            Self::ConstraintSystem => "constraint_system",
            Self::LatticeLinearDual => "lattice_linear_dual",
            Self::BlackBoxSurrogate => "black_box_surrogate",
            Self::StateGraphReachability => "state_graph_reachability",
            Self::NumericOptimization => "numeric_optimization",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReframeMode {
    InvertGoal,
    DomainDual,
    BlackBoxSurrogate,
    ConstraintSolve,
    ToyLift,
    SubproblemIsolation,
}

impl ReframeMode {
    pub const ALL: &'static [Self] = &[
        Self::InvertGoal,
        Self::DomainDual,
        Self::BlackBoxSurrogate,
        Self::ConstraintSolve,
        Self::ToyLift,
        Self::SubproblemIsolation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvertGoal => "invert_goal",
            Self::DomainDual => "domain_dual",
            Self::BlackBoxSurrogate => "black_box_surrogate",
            Self::ConstraintSolve => "constraint_solve",
            Self::ToyLift => "toy_lift",
            Self::SubproblemIsolation => "subproblem_isolation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FrameSignature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<RepresentationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reframe_mode: Option<ReframeMode>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub proof_kinds: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub target_surfaces: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub objective_shingles: BTreeSet<String>,
}

pub fn port_types_compatible(produced: &PortType, expected: &PortType) -> bool {
    match (produced, expected) {
        (
            PortType::Int {
                bits: p_bits,
                signed: p_signed,
                modulus: p_mod,
            },
            PortType::Int {
                bits: e_bits,
                signed: e_signed,
                modulus: e_mod,
            },
        ) => {
            p_signed == e_signed
                && (e_bits.is_none() || p_bits == e_bits)
                && (e_mod.is_none() || p_mod == e_mod)
        }
        (
            PortType::Bytes {
                exact_len: p_len,
                encoding: p_enc,
            },
            PortType::Bytes {
                exact_len: e_len,
                encoding: e_enc,
            },
        ) => p_enc == e_enc && (e_len.is_none() || p_len == e_len),
        (
            PortType::VecOf {
                element: p_el,
                exact_len: p_len,
            },
            PortType::VecOf {
                element: e_el,
                exact_len: e_len,
            },
        ) => port_types_compatible(p_el, e_el) && (e_len.is_none() || p_len == e_len),
        (
            PortType::Poly {
                degree: p_deg,
                modulus: p_mod,
                ring: p_ring,
            },
            PortType::Poly {
                degree: e_deg,
                modulus: e_mod,
                ring: e_ring,
            },
        ) => p_deg == e_deg && p_mod == e_mod && p_ring == e_ring,
        (
            PortType::PyCallable {
                module_relpath: p_mod,
                symbol: p_sym,
                arity: p_ar,
            },
            PortType::PyCallable {
                module_relpath: e_mod,
                symbol: e_sym,
                arity: e_ar,
            },
        ) => p_mod == e_mod && p_sym == e_sym && p_ar == e_ar,
        (
            PortType::ArtifactFile {
                media_kind: p_mk,
                require_blake3: p_b3,
            },
            PortType::ArtifactFile {
                media_kind: e_mk,
                require_blake3: e_b3,
            },
        ) => p_mk == e_mk && (!*e_b3 || *p_b3),
        (PortType::JsonObject, PortType::JsonObject) => true,
        _ => false,
    }
}

pub fn validate_compose_plan(plan: &StagePlan) -> Vec<String> {
    let mut errors = Vec::new();
    let stage_map: BTreeMap<&str, &StageNode> = plan
        .stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();

    for stage in &plan.stages {
        if let Some(ReductionRole::LiftTarget { toy_stage_id, .. }) = &stage.reduction {
            let toy_id = toy_stage_id.trim();
            if toy_id.is_empty() {
                errors.push(format!(
                    "stage `{}` lift_target requires non-empty toy_stage_id",
                    stage.stage_id
                ));
            } else {
                if !stage.depends_on.iter().any(|d| d.trim() == toy_id) {
                    errors.push(format!(
                        "stage `{}` lift_target must list toy_stage_id `{toy_id}` in depends_on",
                        stage.stage_id
                    ));
                }
                match stage_map.get(toy_id) {
                    None => {
                        errors.push(format!(
                            "stage `{}` lift_target references missing toy_stage_id `{toy_id}`",
                            stage.stage_id
                        ));
                    }
                    Some(toy_node) => {
                        if !matches!(toy_node.reduction, Some(ReductionRole::ReduceToy { .. })) {
                            errors.push(format!(
                                "stage `{}` lift_target references `{toy_id}` which is not a reduce_toy stage",
                                stage.stage_id
                            ));
                        }
                    }
                }
            }
        }
        if let Some(ReductionRole::ReduceToy { scale_ladder, .. }) = &stage.reduction
            && scale_ladder.len() < 2
        {
            errors.push(format!(
                "stage `{}` reduce_toy requires at least 2 entries in scale_ladder",
                stage.stage_id
            ));
        }

        for inp in &stage.input_ports {
            let matching_outputs: Vec<(&StageNode, &OutputPort)> = stage
                .depends_on
                .iter()
                .filter_map(|dep| stage_map.get(dep.trim()).copied())
                .filter_map(|dep_node| {
                    dep_node
                        .output_ports
                        .iter()
                        .find(|o| o.port == inp.port)
                        .map(|o| (dep_node, o))
                })
                .collect();
            if matching_outputs.is_empty() {
                continue;
            }
            for (dep_node, out) in matching_outputs {
                let has_adapter = plan.compose.as_ref().is_some_and(|c| {
                    c.edges.iter().any(|e| {
                        e.from_stage == dep_node.stage_id
                            && e.to_stage == stage.stage_id
                            && e.from_port == out.port
                            && e.to_port == inp.port
                            && e.adapter.as_ref().is_some_and(|a| !a.trim().is_empty())
                    })
                });
                if has_adapter {
                    continue;
                }
                if !port_types_compatible(&out.value_type, &inp.expected_type) {
                    errors.push(format!(
                        "compose_type_mismatch: `{}.{}` type incompatible with `{}.{}`",
                        dep_node.stage_id, out.port, stage.stage_id, inp.port
                    ));
                }
                for req in &inp.required_conventions {
                    if !out.conventions.contains(req) {
                        errors.push(format!(
                            "compose_type_mismatch: `{}.{}` missing required convention {:?} for `{}.{}`",
                            dep_node.stage_id, out.port, req, stage.stage_id, inp.port
                        ));
                    }
                }
            }
        }
    }

    if let Some(compose) = &plan.compose {
        for edge in &compose.edges {
            let Some(from_node) = stage_map.get(edge.from_stage.as_str()) else {
                errors.push(format!(
                    "compose edge references missing from_stage `{}`",
                    edge.from_stage
                ));
                continue;
            };
            let from_out = from_node.output_ports.iter().find(|o| o.port == edge.from_port);
            let Some(out_port) = from_out else {
                errors.push(format!(
                    "compose edge references missing output port `{}.{}`",
                    edge.from_stage, edge.from_port
                ));
                continue;
            };
            if edge.to_stage == "__synthesize__" {
                if let Some(syn_inp) = compose
                    .synthesis_inputs
                    .iter()
                    .find(|i| i.port == edge.to_port)
                    && edge.adapter.as_ref().is_none_or(|a| a.trim().is_empty())
                {
                    if !port_types_compatible(&out_port.value_type, &syn_inp.expected_type) {
                        errors.push(format!(
                            "compose_type_mismatch: `{}.{}` incompatible with synthesis input `{}`",
                            edge.from_stage, edge.from_port, edge.to_port
                        ));
                    }
                    for req in &syn_inp.required_conventions {
                        if !out_port.conventions.contains(req) {
                            errors.push(format!(
                                "compose_type_mismatch: `{}.{}` missing convention {:?} for synthesis input `{}`",
                                edge.from_stage, edge.from_port, req, edge.to_port
                            ));
                        }
                    }
                }
                continue;
            }
            let Some(to_node) = stage_map.get(edge.to_stage.as_str()) else {
                errors.push(format!(
                    "compose edge references missing to_stage `{}`",
                    edge.to_stage
                ));
                continue;
            };
            if let Some(inp_port) = to_node.input_ports.iter().find(|i| i.port == edge.to_port)
                && edge.adapter.as_ref().is_none_or(|a| a.trim().is_empty())
            {
                if !port_types_compatible(&out_port.value_type, &inp_port.expected_type) {
                    errors.push(format!(
                        "compose_type_mismatch: `{}.{}` incompatible with `{}.{}`",
                        edge.from_stage, edge.from_port, edge.to_stage, edge.to_port
                    ));
                }
                for req in &inp_port.required_conventions {
                    if !out_port.conventions.contains(req) {
                        errors.push(format!(
                            "compose_type_mismatch: `{}.{}` missing convention {:?} for `{}.{}`",
                            edge.from_stage, edge.from_port, req, edge.to_stage, edge.to_port
                        ));
                    }
                }
            }
        }
    }

    errors
}

fn value_matches_port_type(val: &Value, expected: &PortType) -> bool {
    match expected {
        PortType::Int { signed, .. } => match val {
            Value::Number(n) => {
                if *signed {
                    n.as_i64().is_some()
                } else {
                    n.as_u64().is_some() || n.as_i64().is_some_and(|v| v >= 0)
                }
            }
            Value::String(s) => {
                let t = s.trim();
                let digits = t.strip_prefix('-').unwrap_or(t);
                if t.starts_with('-') && !*signed {
                    return false;
                }
                if let Some(hex_body) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
                    !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                }
            }
            _ => false,
        },
        PortType::Bytes { exact_len, encoding } => {
            let Some(s) = val.as_str() else {
                return false;
            };
            match encoding {
                ByteEncoding::Hex => {
                    let h = s.trim().strip_prefix("0x").unwrap_or(s.trim());
                    h.len().is_multiple_of(2)
                        && h.bytes().all(|b| b.is_ascii_hexdigit())
                        && exact_len.is_none_or(|n| h.len() / 2 == n)
                }
                ByteEncoding::Utf8 | ByteEncoding::Base64 | ByteEncoding::RawFile => {
                    !s.is_empty() && exact_len.is_none_or(|n| s.len() == n)
                }
            }
        }
        PortType::VecOf { element, exact_len } => val.as_array().is_some_and(|arr| {
            exact_len.is_none_or(|n| arr.len() == n)
                && arr.iter().all(|item| value_matches_port_type(item, element))
        }),
        PortType::Poly { .. } => val.is_array() || val.is_object() || val.is_string(),
        PortType::PyCallable { .. } => val.is_string() || val.is_object(),
        PortType::ArtifactFile { require_blake3, .. } => match val {
            Value::String(s) => !s.trim().is_empty() && !*require_blake3,
            Value::Object(map) => {
                let has_path = map
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let b3_ok = !*require_blake3
                    || map
                        .get("blake3")
                        .and_then(Value::as_str)
                        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                has_path && b3_ok
            }
            _ => false,
        },
        PortType::JsonObject => val.is_object(),
    }
}

fn lookup_export_key<'a>(observed_exports: &'a Value, candidate: &'a Value, key: &str) -> Option<&'a Value> {
    observed_exports
        .as_object()
        .and_then(|m| m.get(key))
        .filter(|v| !v.is_null())
        .or_else(|| {
            observed_exports
                .as_object()
                .and_then(|m| m.get("exports"))
                .and_then(Value::as_object)
                .and_then(|m| m.get(key))
                .filter(|v| !v.is_null())
        })
        .or_else(|| {
            candidate
                .as_object()
                .and_then(|m| m.get(key))
                .filter(|v| !v.is_null())
        })
        .or_else(|| {
            candidate
                .as_object()
                .and_then(|m| m.get("exports"))
                .and_then(Value::as_object)
                .and_then(|m| m.get(key))
                .filter(|v| !v.is_null())
        })
}

pub fn extract_solver_blake3(observed_exports: &Value, candidate: &Value) -> Option<String> {
    lookup_export_key(observed_exports, candidate, "solver_blake3")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

pub fn verify_output_fulfillment(
    node: &StageNode,
    observed_exports: &Value,
    candidate: &Value,
    expected_toy_solver_blake3: Option<&str>,
) -> Result<(), (FailureClass, String)> {
    for out in &node.output_ports {
        let Some(val) = lookup_export_key(observed_exports, candidate, &out.port) else {
            return Err((
                FailureClass::ComposeTypeMismatch,
                format!(
                    "stage `{}` verified without emitting required output_port `{}`",
                    node.stage_id, out.port
                ),
            ));
        };
        if !value_matches_port_type(val, &out.value_type) {
            return Err((
                FailureClass::ComposeTypeMismatch,
                format!(
                    "stage `{}` output_port `{}` value does not match declared {:?}",
                    node.stage_id, out.port, out.value_type
                ),
            ));
        }
    }

    if let Some(ReductionRole::LiftTarget {
        toy_stage_id,
        pin_solver_blake3: true,
        ..
    }) = &node.reduction
    {
        let Some(expected_hash) = expected_toy_solver_blake3 else {
            return Err((
                FailureClass::LiftDivergence,
                format!(
                    "stage `{}` lift_target requires verified toy stage `{toy_stage_id}` solver_blake3 pin",
                    node.stage_id
                ),
            ));
        };
        let Some(actual_hash) = extract_solver_blake3(observed_exports, candidate) else {
            return Err((
                FailureClass::LiftDivergence,
                format!(
                    "stage `{}` lift_target omitted solver_blake3 required to match toy stage `{toy_stage_id}`",
                    node.stage_id
                ),
            ));
        };
        if !actual_hash.eq_ignore_ascii_case(expected_hash) {
            return Err((
                FailureClass::LiftDivergence,
                format!(
                    "stage `{}` lift_target solver_blake3 `{actual_hash}` diverged from pinned toy stage `{toy_stage_id}` (`{expected_hash}`)",
                    node.stage_id
                ),
            ));
        }
    }

    Ok(())
}

pub fn check_boundary_compatibility(
    upstream_exports: &BTreeMap<String, Value>,
    downstream_node: &StageNode,
) -> Result<(), (FailureClass, String)> {
    for inp in &downstream_node.input_ports {
        let mut found: Option<&Value> = None;
        for dep in &downstream_node.depends_on {
            if let Some(up) = upstream_exports.get(dep.trim())
                && let Some(val) = lookup_export_key(up, &Value::Null, &inp.port)
            {
                found = Some(val);
                break;
            }
        }
        let Some(val) = found else {
            return Err((
                FailureClass::ComposeTypeMismatch,
                format!(
                    "boundary check failed for `{}`: missing upstream export `{}`",
                    downstream_node.stage_id, inp.port
                ),
            ));
        };
        if !value_matches_port_type(val, &inp.expected_type) {
            return Err((
                FailureClass::ComposeTypeMismatch,
                format!(
                    "boundary check failed for `{}`: upstream export `{}` does not match {:?}",
                    downstream_node.stage_id, inp.port, inp.expected_type
                ),
            ));
        }
    }
    Ok(())
}

pub fn render_verified_exports_python(exports_by_stage: &BTreeMap<String, Value>) -> String {
    let encoded = serde_json::to_string_pretty(exports_by_stage)
        .unwrap_or_else(|_| String::from("{}"));
    let escaped = serde_json::to_string(&encoded).unwrap_or_else(|_| String::from("\"{}\""));
    format!(
        "import json\n\n_RAW_EXPORTS_JSON = {escaped}\nEXPORTS = json.loads(_RAW_EXPORTS_JSON)\n\n\ndef get_export(stage_id, key=None, default=None):\n    stage = EXPORTS.get(stage_id)\n    if key is None:\n        return stage if stage is not None else default\n    if isinstance(stage, dict):\n        if key in stage:\n            return stage[key]\n        nested = stage.get(\"exports\")\n        if isinstance(nested, dict) and key in nested:\n            return nested[key]\n    return default\n"
    )
}

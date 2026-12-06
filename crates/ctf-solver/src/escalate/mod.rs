mod artifacts;
mod bitvec;
mod bytes;
pub mod compose;
mod finite_field;
mod linear;
pub mod local_witness;
pub mod manifest;
mod number_theory;
pub mod preflight;
mod recipe;
mod recurrence;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::ops::{BitTest, UnsignedAbs};
use dashu_int::{IBig, UBig};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use bytes::MAX_BYTE_CONSTRAINT_LEN;
pub use compose::{
    BitOrder, BoundaryEdge, ByteEncoding, CoeffOrder, ComposePlan, ConventionInvariant, Endian,
    FrameSignature, InputPort, LiftOp, ModRep, OffsetFrame, OutputPort, PolyRing, PortType,
    ReductionKind, ReductionRole, ReframeMode, RepresentationKind, check_boundary_compatibility,
    extract_solver_blake3, port_types_compatible, render_verified_exports_python,
    validate_compose_plan, verify_output_fulfillment,
};
pub use local_witness::{
    ASSERT_OP_SCHEMA_NAMES, LocalWitnessContext, MAX_WITNESS_STDOUT_BYTES,
    MAX_WITNESS_TIMEOUT_SECS, MIN_WITNESS_TIMEOUT_SECS, build_exec_receipt_from_verdict,
    validate_local_witness_spec, verify_task_in_workspace,
};
pub use manifest::{
    ESCALATE_SCHEMA_VERSION, EscalationMode, ExecutionWitnessReceipt, FailureClass,
    FunctionContract, LocalExecExpectation, SharedVarEdge, StageNode, StagePlan, StagePlanAnalysis,
    StageWitnessRecord, TaskManifest, TelemetryFeedback, VarDecl, VerifiedHandoff,
    canonical_blake3_hex, canonical_json_string, canonical_json_value,
    expected_spec_and_candidate_hint, merge_spec_patch_for_kind, normalize_candidate_compat,
    normalize_spec_for_kind,
};
pub use number_theory::MAX_PRIMALITY_CHECK_BITS;
pub use preflight::{
    MAX_FORMAL_FILE_BYTES, MAX_FORMAL_FILES, MAX_FORMAL_TOTAL_BYTES, PreflightFinding,
    PreflightReport, PreflightSeverity, preflight_formal_workspace, preflight_stage_plan,
    preflight_task_manifest,
};
pub use recipe::audit_python_recipe_ast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    #[default]
    TruthfulQuarantine,
    StrictMathOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifierKind {
    ModularLinear,
    IntegerLinear,
    XorSystem,
    BooleanCnf,
    NegacyclicProduct,
    FiniteStateTrace,
    UnivariateModularRoot,
    PartialFactor,
    RecurrenceTrace,
    BitvectorSystem,
    LatticeCvpSvp,
    EccDlog,
    ModularPowerDlog,
    MultivariateModularPoly,
    PythonRecipe,
    ByteConstraint,
    ForwardParity,
    ChecksumPreimage,
    PermutationInverse,
    SpanReassembly,
    LocalCommandWitness,
    FiniteFieldSystem,
}

impl VerifierKind {
    pub const ALL: &'static [Self] = &[
        Self::ModularLinear,
        Self::IntegerLinear,
        Self::XorSystem,
        Self::BooleanCnf,
        Self::NegacyclicProduct,
        Self::FiniteStateTrace,
        Self::UnivariateModularRoot,
        Self::PartialFactor,
        Self::RecurrenceTrace,
        Self::BitvectorSystem,
        Self::LatticeCvpSvp,
        Self::EccDlog,
        Self::ModularPowerDlog,
        Self::MultivariateModularPoly,
        Self::PythonRecipe,
        Self::ByteConstraint,
        Self::ForwardParity,
        Self::ChecksumPreimage,
        Self::PermutationInverse,
        Self::SpanReassembly,
        Self::LocalCommandWitness,
        Self::FiniteFieldSystem,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModularLinear => "modular_linear",
            Self::IntegerLinear => "integer_linear",
            Self::XorSystem => "xor_system",
            Self::BooleanCnf => "boolean_cnf",
            Self::NegacyclicProduct => "negacyclic_product",
            Self::FiniteStateTrace => "finite_state_trace",
            Self::UnivariateModularRoot => "univariate_modular_root",
            Self::PartialFactor => "partial_factor",
            Self::RecurrenceTrace => "recurrence_trace",
            Self::BitvectorSystem => "bitvector_system",
            Self::LatticeCvpSvp => "lattice_cvp_svp",
            Self::EccDlog => "ecc_dlog",
            Self::ModularPowerDlog => "modular_power_dlog",
            Self::MultivariateModularPoly => "multivariate_modular_poly",
            Self::PythonRecipe => "python_recipe",
            Self::ByteConstraint => "byte_constraint",
            Self::ForwardParity => "forward_parity",
            Self::ChecksumPreimage => "checksum_preimage",
            Self::PermutationInverse => "permutation_inverse",
            Self::SpanReassembly => "span_reassembly",
            Self::LocalCommandWitness => "local_command_witness",
            Self::FiniteFieldSystem => "finite_field_system",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::ModularLinear => "Modular linear congruences A*x = b (mod q) with optional bounds",
            Self::IntegerLinear => "Exact integer linear equalities and inequalities with optional bounds",
            Self::XorSystem => "GF(2) linear XOR equation system over bits",
            Self::BooleanCnf => "DIMACS-style Boolean CNF clause satisfiability",
            Self::NegacyclicProduct => "Polynomial multiplication in Z_q[x]/(x^n +/- 1) or custom quotient ring",
            Self::FiniteStateTrace => "Deterministic/labeled finite-state automaton trace and output check",
            Self::UnivariateModularRoot => "Univariate polynomial root or nontrivial gcd modulo N",
            Self::PartialFactor => "Exact partial or complete integer factorization with optional primality check",
            Self::RecurrenceTrace => "LCG, LFSR, xorshift, or MT19937 recurrence state trace check",
            Self::BitvectorSystem => "Fixed-width bit-vector arithmetic and bitwise constraint system",
            Self::LatticeCvpSvp => "Lattice shortest/closest vector norm and basis combination check",
            Self::EccDlog => "Short Weierstrass, Twisted Edwards, or Montgomery elliptic-curve scalar multiplication check",
            Self::ModularPowerDlog => "Modular discrete logarithm and RSA e-th root check",
            Self::MultivariateModularPoly => "Multivariate modular or exact integer polynomial equation system check",
            Self::PythonRecipe => "Strict AST-allowlisted pure-math Python recipe audit with optional sandboxed vectors",
            Self::ByteConstraint => "Deterministic byte-level length, alphabet, subsequence, field, and digest constraint check",
            Self::ForwardParity => "Synthetic probe forward I/O parity and optional inverse roundtrip check",
            Self::ChecksumPreimage => "CRC16/32/64, Adler32, SHA-256/512, Keccak/SHA3-256, BLAKE3, HMAC-SHA256, or PoW preimage check",
            Self::PermutationInverse => "Full or sparse permutation bijection and inverse verification over 0..n",
            Self::SpanReassembly => "Carve-map span containment/PNG CRC32 and TCP/timestamp stream reassembly check",
            Self::LocalCommandWitness => "Offline sandboxed Python/Node/Sage harness witness with anti-tautology JSON assertions",
            Self::FiniteFieldSystem => "GF(2^m) binary extension field linear and polynomial equation system check",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EscalateTask {
    pub id: String,
    pub kind: VerifierKind,
    #[serde(default)]
    pub policy: PolicyMode,
    pub spec: Value,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EscalateVerdict {
    pub verified: bool,
    pub kind: VerifierKind,
    pub policy: PolicyMode,
    pub reason: String,
    pub checked_constraints: usize,
    pub metrics: BTreeMap<String, String>,
}

const MAX_BIGINT_DIGITS: usize = 20_000;
pub(super) const MAX_BIGINT_BITS: usize = 65_536;

fn parse_ibig_str(raw: &str, field: &str) -> CtfResult<IBig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation(field, "empty integer string"));
    }
    if trimmed.len() > MAX_BIGINT_BITS.saturating_add(32) {
        return Err(CtfError::validation(
            field,
            format!("integer string exceeds maximum length ({MAX_BIGINT_BITS} bits)"),
        ));
    }
    let (negative, rest) = if let Some(s) = trimmed.strip_prefix('-') {
        (true, s.trim())
    } else if let Some(s) = trimmed.strip_prefix('+') {
        (false, s.trim())
    } else {
        (false, trimmed)
    };
    let cleaned: String = rest.chars().filter(|c| *c != '_').collect();
    let mag = if let Some(hex_s) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        if hex_s.len() > MAX_BIGINT_BITS / 4 {
            return Err(CtfError::validation(
                field,
                format!("hex integer exceeds {MAX_BIGINT_BITS}-bit limit"),
            ));
        }
        UBig::from_str_radix(hex_s, 16)
    } else if let Some(bin_s) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        if bin_s.len() > MAX_BIGINT_BITS {
            return Err(CtfError::validation(
                field,
                format!("binary integer exceeds {MAX_BIGINT_BITS}-bit limit"),
            ));
        }
        UBig::from_str_radix(bin_s, 2)
    } else {
        if cleaned.len() > MAX_BIGINT_DIGITS {
            return Err(CtfError::validation(
                field,
                format!("decimal integer exceeds {MAX_BIGINT_DIGITS}-digit limit"),
            ));
        }
        UBig::from_str_radix(&cleaned, 10)
    }
    .map_err(|e| CtfError::validation(field, format!("invalid big integer `{raw}`: {e}")))?;

    if mag.bit_len() > MAX_BIGINT_BITS {
        return Err(CtfError::validation(
            field,
            format!("integer exceeds {MAX_BIGINT_BITS}-bit limit"),
        ));
    }

    let signed = IBig::from(mag);
    Ok(if negative { -signed } else { signed })
}

pub(super) fn parse_ibig(val: &Value, field: &str) -> CtfResult<IBig> {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(IBig::from(i))
            } else if let Some(u) = n.as_u64() {
                Ok(IBig::from(u))
            } else {
                parse_ibig_str(&n.to_string(), field)
            }
        }
        Value::String(s) => parse_ibig_str(s, field),
        _ => Err(CtfError::validation(
            field,
            "expected integer or numeric string",
        )),
    }
}

pub(super) fn parse_ubig(val: &Value, field: &str) -> CtfResult<UBig> {
    let signed = parse_ibig(val, field)?;
    if signed < IBig::ZERO {
        return Err(CtfError::validation(
            field,
            "expected non-negative big integer",
        ));
    }
    Ok(signed.unsigned_abs())
}

pub(super) fn parse_ibig_vec(val: &Value, field: &str) -> CtfResult<Vec<IBig>> {
    let arr = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_ibig(item, &format!("{field}[{idx}]"))?);
    }
    Ok(out)
}

pub(super) fn parse_ibig_matrix(val: &Value, field: &str) -> CtfResult<Vec<Vec<IBig>>> {
    let rows = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected 2D JSON matrix"))?;
    let mut out = Vec::with_capacity(rows.len());
    for (r, row) in rows.iter().enumerate() {
        out.push(parse_ibig_vec(row, &format!("{field}[{r}]"))?);
    }
    Ok(out)
}

pub(super) fn parse_bit(val: &Value, field: &str) -> CtfResult<u8> {
    match val {
        Value::Bool(b) => Ok(u8::from(*b)),
        Value::Number(n) => match n.as_u64() {
            Some(0) => Ok(0),
            Some(1) => Ok(1),
            _ => Err(CtfError::validation(field, "expected GF(2) bit 0 or 1")),
        },
        Value::String(s) => match s.trim() {
            "0" => Ok(0),
            "1" => Ok(1),
            _ => Err(CtfError::validation(field, "expected GF(2) bit 0 or 1")),
        },
        _ => Err(CtfError::validation(field, "expected GF(2) bit")),
    }
}

pub(super) fn check_optional_bounds(spec: &Value, x: &[IBig]) -> CtfResult<Option<String>> {
    if let Some(min_v) = spec.get("min").filter(|v| !v.is_null()) {
        let min_b = parse_ibig(min_v, "spec.min")?;
        for (idx, xi) in x.iter().enumerate() {
            if xi < &min_b {
                return Ok(Some(format!("x[{idx}] below global min bound")));
            }
        }
    }
    if let Some(max_v) = spec.get("max").filter(|v| !v.is_null()) {
        let max_b = parse_ibig(max_v, "spec.max")?;
        for (idx, xi) in x.iter().enumerate() {
            if xi > &max_b {
                return Ok(Some(format!("x[{idx}] exceeds global max bound")));
            }
        }
    }
    if let Some(bounds_arr) = spec.get("bounds").and_then(Value::as_array) {
        if bounds_arr.len() != x.len() {
            return Err(CtfError::validation(
                "spec.bounds",
                "bounds length must match variable vector length",
            ));
        }
        for (idx, (bound, xi)) in bounds_arr.iter().zip(x.iter()).enumerate() {
            if bound.is_null() {
                continue;
            }
            if let Some(lo) = bound.get("min").filter(|v| !v.is_null()) {
                let lo_val = parse_ibig(lo, "spec.bounds.min")?;
                if xi < &lo_val {
                    return Ok(Some(format!("x[{idx}] violates lower bound")));
                }
            }
            if let Some(hi) = bound.get("max").filter(|v| !v.is_null()) {
                let hi_val = parse_ibig(hi, "spec.bounds.max")?;
                if xi > &hi_val {
                    return Ok(Some(format!("x[{idx}] violates upper bound")));
                }
            }
        }
    }
    Ok(None)
}

pub(super) fn fail_verdict(
    task: &EscalateTask,
    reason: impl Into<String>,
    checked: usize,
    metrics: BTreeMap<String, String>,
) -> EscalateVerdict {
    EscalateVerdict {
        verified: false,
        kind: task.kind,
        policy: task.policy,
        reason: reason.into(),
        checked_constraints: checked,
        metrics,
    }
}

pub(super) fn ok_verdict(
    task: &EscalateTask,
    reason: impl Into<String>,
    checked: usize,
    metrics: BTreeMap<String, String>,
) -> EscalateVerdict {
    EscalateVerdict {
        verified: true,
        kind: task.kind,
        policy: task.policy,
        reason: reason.into(),
        checked_constraints: checked,
        metrics,
    }
}

pub fn verify_math_task(task: &EscalateTask, candidate: &Value) -> CtfResult<EscalateVerdict> {
    match task.kind {
        VerifierKind::ModularLinear => linear::verify_modular_linear(task, candidate),
        VerifierKind::IntegerLinear => linear::verify_integer_linear(task, candidate),
        VerifierKind::XorSystem => linear::verify_xor_system(task, candidate),
        VerifierKind::BooleanCnf => bitvec::verify_boolean_cnf(task, candidate),
        VerifierKind::NegacyclicProduct => linear::verify_negacyclic_product(task, candidate),
        VerifierKind::FiniteStateTrace => recurrence::verify_finite_state_trace(task, candidate),
        VerifierKind::UnivariateModularRoot => {
            number_theory::verify_univariate_modular_root(task, candidate)
        }
        VerifierKind::PartialFactor => number_theory::verify_partial_factor(task, candidate),
        VerifierKind::RecurrenceTrace => recurrence::verify_recurrence_trace(task, candidate),
        VerifierKind::BitvectorSystem => bitvec::verify_bitvector_system(task, candidate),
        VerifierKind::LatticeCvpSvp => linear::verify_lattice_cvp_svp(task, candidate),
        VerifierKind::EccDlog => number_theory::verify_ecc_dlog(task, candidate),
        VerifierKind::ModularPowerDlog => {
            number_theory::verify_modular_power_dlog(task, candidate)
        }
        VerifierKind::MultivariateModularPoly => {
            number_theory::verify_multivariate_modular_poly(task, candidate)
        }
        VerifierKind::PythonRecipe => recipe::verify_python_recipe(task, candidate),
        VerifierKind::ByteConstraint => bytes::verify_byte_constraint(task, candidate),
        VerifierKind::ForwardParity => artifacts::verify_forward_parity(task, candidate),
        VerifierKind::ChecksumPreimage => artifacts::verify_checksum_preimage(task, candidate),
        VerifierKind::PermutationInverse => artifacts::verify_permutation_inverse(task, candidate),
        VerifierKind::SpanReassembly => artifacts::verify_span_reassembly(task, candidate),
        VerifierKind::LocalCommandWitness => {
            local_witness::verify_local_command_witness_pure(task, candidate)
        }
        VerifierKind::FiniteFieldSystem => finite_field::verify_finite_field_system(task, candidate),
    }
}

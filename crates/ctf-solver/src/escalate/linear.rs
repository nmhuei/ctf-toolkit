use std::collections::BTreeMap;

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::fast_div::ConstDivisor;
use dashu_int::ops::{RemEuclid, UnsignedAbs};
use dashu_int::{IBig, UBig};
use serde_json::Value;

use super::{
    EscalateTask, EscalateVerdict, MAX_BIGINT_BITS, check_optional_bounds, fail_verdict,
    ok_verdict, parse_bit, parse_ibig, parse_ibig_matrix, parse_ibig_vec, parse_ubig,
};

const MAX_MATRIX_CELLS: usize = 1_000_000;
const MAX_POLY_DEGREE: usize = 8_192;

fn check_matrix_cell_cap(matrix: &[Vec<IBig>], field: &str) -> CtfResult<()> {
    let total_cells = matrix
        .iter()
        .try_fold(0usize, |acc, row| acc.checked_add(row.len()))
        .unwrap_or(usize::MAX);
    if total_cells > MAX_MATRIX_CELLS {
        return Err(CtfError::validation(
            field,
            format!("matrix exceeds {MAX_MATRIX_CELLS}-cell limit"),
        ));
    }
    Ok(())
}

fn centered_residue_abs(rem: &UBig, q: &UBig) -> UBig {
    let complement = q - rem;
    if rem <= &complement {
        rem.clone()
    } else {
        complement
    }
}

pub(super) fn verify_modular_linear(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let matrix = parse_ibig_matrix(
        task.spec
            .get("matrix")
            .ok_or_else(|| CtfError::validation("spec.matrix", "missing matrix"))?,
        "spec.matrix",
    )?;
    let rhs = parse_ibig_vec(
        task.spec
            .get("rhs")
            .ok_or_else(|| CtfError::validation("spec.rhs", "missing rhs"))?,
        "spec.rhs",
    )?;
    if matrix.is_empty() {
        return Err(CtfError::validation(
            "spec.matrix",
            "matrix must be non-empty",
        ));
    }
    if matrix.len() != rhs.len() {
        return Err(CtfError::validation(
            "spec.matrix",
            "matrix row count must equal rhs length",
        ));
    }
    check_matrix_cell_cap(&matrix, "spec.matrix")?;

    type ModulusPair = (IBig, UBig);
    let (single_modulus, per_row_moduli): (Option<ModulusPair>, Option<Vec<ModulusPair>>) =
        if let Some(moduli_val) = task.spec.get("moduli").filter(|v| !v.is_null()) {
            let arr = moduli_val
                .as_array()
                .ok_or_else(|| CtfError::validation("spec.moduli", "expected JSON array"))?;
            if arr.len() != matrix.len() {
                return Err(CtfError::validation(
                    "spec.moduli",
                    "moduli length must equal matrix row count",
                ));
            }
            let mut qs = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let qi = parse_ubig(item, &format!("spec.moduli[{idx}]"))?;
                if qi <= UBig::ONE {
                    return Err(CtfError::validation(
                        format!("spec.moduli[{idx}]"),
                        "modulus must be > 1",
                    ));
                }
                qs.push((IBig::from(qi.clone()), qi));
            }
            (None, Some(qs))
        } else {
            let q_val = task
                .spec
                .get("modulus")
                .ok_or_else(|| CtfError::validation("spec.modulus", "missing modulus"))?;
            let q = parse_ubig(q_val, "spec.modulus")?;
            if q <= UBig::ONE {
                return Err(CtfError::validation("spec.modulus", "modulus must be > 1"));
            }
            (Some((IBig::from(q.clone()), q)), None)
        };

    let residual_max_linf = match task.spec.get("residual_max_linf").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_ubig(v, "spec.residual_max_linf")?),
        None => None,
    };
    let residual_max_l2_sq = match task.spec.get("residual_max_l2_sq").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_ubig(v, "spec.residual_max_l2_sq")?),
        None => None,
    };
    let approx_mode = residual_max_linf.is_some() || residual_max_l2_sq.is_some();

    let x_val = candidate.get("x").unwrap_or(candidate);
    let x = parse_ibig_vec(x_val, "candidate.x")?;

    if let Some(msg) = check_optional_bounds(&task.spec, &x)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }
    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_nonzero && x.iter().all(|xi| xi == &IBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "zero vector rejected (require_nonzero=true)",
            0,
            BTreeMap::new(),
        ));
    }

    let mut checked = 0usize;
    let mut res_linf = UBig::ZERO;
    let mut res_l2_sq = UBig::ZERO;
    for (row_idx, (row, b_i)) in matrix.iter().zip(rhs.iter()).enumerate() {
        if row.len() != x.len() {
            return Ok(fail_verdict(
                task,
                format!("dimension mismatch at row {row_idx}"),
                checked,
                BTreeMap::new(),
            ));
        }
        let (q_signed, q_unsigned) = match (&per_row_moduli, &single_modulus) {
            (Some(qs), _) => qs
                .get(row_idx)
                .ok_or_else(|| CtfError::validation("spec.moduli", "modulus index out of range"))?,
            (None, Some(pair)) => pair,
            (None, None) => {
                return Err(CtfError::validation("spec.modulus", "missing modulus"));
            }
        };
        let mut acc = IBig::ZERO;
        for (a_ij, x_j) in row.iter().zip(x.iter()) {
            acc += a_ij * x_j;
        }
        let diff = (acc.clone() - b_i).rem_euclid(q_signed);
        if approx_mode {
            let res_abs = centered_residue_abs(&diff, q_unsigned);
            if res_abs > res_linf {
                res_linf = res_abs.clone();
            }
            res_l2_sq += &res_abs * &res_abs;
        } else if diff != UBig::ZERO {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("failed_row"), row_idx.to_string());
            metrics.insert(
                String::from("observed"),
                acc.rem_euclid(q_signed).to_string(),
            );
            metrics.insert(
                String::from("expected"),
                b_i.rem_euclid(q_signed).to_string(),
            );
            metrics.insert(String::from("residual"), diff.to_string());
            return Ok(fail_verdict(
                task,
                format!("modular congruence failed at row {row_idx}"),
                checked,
                metrics,
            ));
        }
        checked = checked.saturating_add(1);
    }

    let mut metrics = BTreeMap::new();
    if let Some((q, _)) = single_modulus {
        metrics.insert(String::from("modulus"), q.to_string());
    } else {
        metrics.insert(String::from("moduli_count"), checked.to_string());
    }
    metrics.insert(String::from("equations"), checked.to_string());

    if approx_mode {
        metrics.insert(String::from("residual_linf"), res_linf.to_string());
        metrics.insert(String::from("residual_l2_sq"), res_l2_sq.to_string());
        if let Some(max_linf) = residual_max_linf
            && res_linf > max_linf
        {
            return Ok(fail_verdict(
                task,
                "modular linear residual exceeds residual_max_linf bound",
                checked,
                metrics,
            ));
        }
        if let Some(max_l2) = residual_max_l2_sq
            && res_l2_sq > max_l2
        {
            return Ok(fail_verdict(
                task,
                "modular linear residual exceeds residual_max_l2_sq bound",
                checked,
                metrics,
            ));
        }
        return Ok(ok_verdict(
            task,
            "modular linear residual bounds verified",
            checked,
            metrics,
        ));
    }

    Ok(ok_verdict(
        task,
        "all modular linear equations satisfied",
        checked,
        metrics,
    ))
}

pub(super) fn verify_integer_linear(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let x_val = candidate.get("x").unwrap_or(candidate);
    let x = parse_ibig_vec(x_val, "candidate.x")?;

    if let Some(msg) = check_optional_bounds(&task.spec, &x)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }
    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_nonzero && x.iter().all(|xi| xi == &IBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "zero vector rejected (require_nonzero=true)",
            0,
            BTreeMap::new(),
        ));
    }

    let mut checked = 0usize;

    if let Some(eq_mat_val) = task.spec.get("eq_matrix").filter(|v| !v.is_null()) {
        let eq_mat = parse_ibig_matrix(eq_mat_val, "spec.eq_matrix")?;
        check_matrix_cell_cap(&eq_mat, "spec.eq_matrix")?;
        let eq_rhs = parse_ibig_vec(
            task.spec
                .get("eq_rhs")
                .filter(|v| !v.is_null())
                .ok_or_else(|| CtfError::validation("spec.eq_rhs", "missing eq_rhs"))?,
            "spec.eq_rhs",
        )?;
        if eq_mat.len() != eq_rhs.len() {
            return Err(CtfError::validation(
                "spec.eq_matrix",
                "eq_matrix rows must match eq_rhs",
            ));
        }
        for (idx, (row, b_i)) in eq_mat.iter().zip(eq_rhs.iter()).enumerate() {
            if row.len() != x.len() {
                return Ok(fail_verdict(
                    task,
                    format!("equality dimension mismatch at row {idx}"),
                    checked,
                    BTreeMap::new(),
                ));
            }
            let mut acc = IBig::ZERO;
            for (a_ij, x_j) in row.iter().zip(x.iter()) {
                acc += a_ij * x_j;
            }
            if acc != *b_i {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_row"), idx.to_string());
                metrics.insert(String::from("observed"), acc.to_string());
                metrics.insert(String::from("expected"), b_i.to_string());
                metrics.insert(String::from("residual"), (&acc - b_i).to_string());
                return Ok(fail_verdict(
                    task,
                    format!("integer equality failed at row {idx}"),
                    checked,
                    metrics,
                ));
            }
            checked = checked.saturating_add(1);
        }
    }

    if let Some(ineq_mat_val) = task.spec.get("ineq_matrix").filter(|v| !v.is_null()) {
        let ineq_mat = parse_ibig_matrix(ineq_mat_val, "spec.ineq_matrix")?;
        check_matrix_cell_cap(&ineq_mat, "spec.ineq_matrix")?;
        let ineq_rhs = parse_ibig_vec(
            task.spec
                .get("ineq_rhs")
                .filter(|v| !v.is_null())
                .ok_or_else(|| CtfError::validation("spec.ineq_rhs", "missing ineq_rhs"))?,
            "spec.ineq_rhs",
        )?;
        if ineq_mat.len() != ineq_rhs.len() {
            return Err(CtfError::validation(
                "spec.ineq_matrix",
                "ineq_matrix rows must match ineq_rhs",
            ));
        }
        for (idx, (row, d_i)) in ineq_mat.iter().zip(ineq_rhs.iter()).enumerate() {
            if row.len() != x.len() {
                return Ok(fail_verdict(
                    task,
                    format!("inequality dimension mismatch at row {idx}"),
                    checked,
                    BTreeMap::new(),
                ));
            }
            let mut acc = IBig::ZERO;
            for (c_ij, x_j) in row.iter().zip(x.iter()) {
                acc += c_ij * x_j;
            }
            if acc > *d_i {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_row"), idx.to_string());
                metrics.insert(String::from("observed"), acc.to_string());
                metrics.insert(String::from("expected"), d_i.to_string());
                metrics.insert(String::from("residual"), (&acc - d_i).to_string());
                return Ok(fail_verdict(
                    task,
                    format!("integer inequality failed at row {idx}"),
                    checked,
                    metrics,
                ));
            }
            checked = checked.saturating_add(1);
        }
    }

    if checked == 0 {
        return Err(CtfError::validation(
            "spec",
            "integer linear task requires eq_matrix or ineq_matrix",
        ));
    }

    Ok(ok_verdict(
        task,
        "all integer linear constraints satisfied",
        checked,
        BTreeMap::new(),
    ))
}

fn parse_compact_bit_row(
    val: &Value,
    expected_len: Option<usize>,
    field: &str,
) -> CtfResult<Vec<u8>> {
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            out.push(parse_bit(item, &format!("{field}[{idx}]"))?);
        }
        return Ok(out);
    }
    let raw = val.as_str().ok_or_else(|| {
        CtfError::validation(field, "expected bit array, bitstring, or 0x hex string")
    })?;
    let trimmed = raw.trim();
    if let Some(hex_raw) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let cleaned: String = hex_raw
            .chars()
            .filter(|c| *c != '_' && !c.is_whitespace())
            .collect();
        if cleaned.is_empty() {
            return Err(CtfError::validation(field, "empty hex bit row"));
        }
        if cleaned.len() > MAX_BIGINT_BITS / 4 {
            return Err(CtfError::validation(
                field,
                format!("hex bit row exceeds {MAX_BIGINT_BITS}-bit limit"),
            ));
        }
        let mut bits = Vec::with_capacity(cleaned.len().saturating_mul(4));
        for ch in cleaned.chars() {
            let nibble = ch.to_digit(16).ok_or_else(|| {
                CtfError::validation(field, format!("invalid hex digit `{ch}` in bit row"))
            })?;
            bits.push(u8::from((nibble & 8) != 0));
            bits.push(u8::from((nibble & 4) != 0));
            bits.push(u8::from((nibble & 2) != 0));
            bits.push(u8::from((nibble & 1) != 0));
        }
        if let Some(target_len) = expected_len {
            if bits.len() < target_len {
                let mut padded = vec![0u8; target_len - bits.len()];
                padded.extend_from_slice(&bits);
                return Ok(padded);
            }
            if bits.len() > target_len {
                let excess = bits.len() - target_len;
                let leading_zero = bits
                    .get(..excess)
                    .is_some_and(|prefix| prefix.iter().all(|&b| b == 0));
                if leading_zero && let Some(tail) = bits.get(excess..) {
                    return Ok(tail.to_vec());
                }
            }
        }
        return Ok(bits);
    }
    let bit_raw = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
        .unwrap_or(trimmed);
    let cleaned: String = bit_raw
        .chars()
        .filter(|c| *c != '_' && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err(CtfError::validation(field, "empty bitstring"));
    }
    if cleaned.len() > MAX_BIGINT_BITS {
        return Err(CtfError::validation(
            field,
            format!("bitstring exceeds {MAX_BIGINT_BITS}-bit limit"),
        ));
    }
    let mut bits = Vec::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '0' => bits.push(0),
            '1' => bits.push(1),
            _ => {
                return Err(CtfError::validation(
                    field,
                    format!("invalid bit character `{ch}`"),
                ));
            }
        }
    }
    Ok(bits)
}

pub(super) fn verify_xor_system(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let rows = task
        .spec
        .get("matrix")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.matrix", "missing GF(2) matrix"))?;
    let rhs_val = task
        .spec
        .get("rhs")
        .ok_or_else(|| CtfError::validation("spec.rhs", "missing GF(2) rhs"))?;
    let rhs = parse_compact_bit_row(rhs_val, Some(rows.len()), "spec.rhs")?;
    if rows.is_empty() {
        return Err(CtfError::validation(
            "spec.matrix",
            "GF(2) matrix must be non-empty",
        ));
    }
    if rows.len() != rhs.len() {
        return Err(CtfError::validation(
            "spec.matrix",
            "GF(2) matrix rows must match rhs length",
        ));
    }

    let explicit_cols = task
        .spec
        .get("cols")
        .or_else(|| task.spec.get("width"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v > 0);
    let inferred_cols = explicit_cols.or_else(|| {
        rows.first().and_then(|first_row| {
            if let Some(arr) = first_row.as_array() {
                Some(arr.len())
            } else if let Some(s) = first_row.as_str() {
                let t = s.trim();
                if t.starts_with("0x") || t.starts_with("0X") {
                    None
                } else {
                    let b = t
                        .strip_prefix("0b")
                        .or_else(|| t.strip_prefix("0B"))
                        .unwrap_or(t);
                    Some(b.chars().filter(|c| *c == '0' || *c == '1').count())
                }
            } else {
                None
            }
        })
    });

    let x_val = candidate.get("x").unwrap_or(candidate);
    let x = parse_compact_bit_row(x_val, inferred_cols, "candidate.x")?;
    let cols = explicit_cols.unwrap_or(x.len());
    if rows.len().saturating_mul(cols) > MAX_MATRIX_CELLS {
        return Err(CtfError::validation(
            "spec.matrix",
            format!("GF(2) matrix exceeds {MAX_MATRIX_CELLS}-cell limit"),
        ));
    }

    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_nonzero && x.iter().all(|&b| b == 0) {
        return Ok(fail_verdict(
            task,
            "zero GF(2) vector rejected (require_nonzero=true)",
            0,
            BTreeMap::new(),
        ));
    }

    let mut checked = 0usize;
    for (r_idx, (row_val, &target)) in rows.iter().zip(rhs.iter()).enumerate() {
        let row_bits =
            parse_compact_bit_row(row_val, Some(cols), &format!("spec.matrix[{r_idx}]"))?;
        if row_bits.len() != x.len() {
            return Ok(fail_verdict(
                task,
                format!("GF(2) dimension mismatch at row {r_idx}"),
                checked,
                BTreeMap::new(),
            ));
        }
        let mut parity = 0u8;
        for (&a_bit, &x_bit) in row_bits.iter().zip(x.iter()) {
            parity ^= a_bit & x_bit;
        }
        if parity != target {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("failed_row"), r_idx.to_string());
            metrics.insert(String::from("observed"), parity.to_string());
            metrics.insert(String::from("expected"), target.to_string());
            return Ok(fail_verdict(
                task,
                format!("GF(2) parity mismatch at row {r_idx}"),
                checked,
                metrics,
            ));
        }
        checked = checked.saturating_add(1);
    }

    Ok(ok_verdict(
        task,
        "all GF(2) linear equations satisfied",
        checked,
        BTreeMap::new(),
    ))
}

pub(super) fn verify_negacyclic_product(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let q = parse_ubig(
        task.spec
            .get("modulus")
            .ok_or_else(|| CtfError::validation("spec.modulus", "missing modulus"))?,
        "spec.modulus",
    )?;
    if q <= UBig::ONE {
        return Err(CtfError::validation("spec.modulus", "modulus must be > 1"));
    }
    let q_signed = IBig::from(q.clone());

    let a = parse_ibig_vec(
        task.spec
            .get("a")
            .ok_or_else(|| CtfError::validation("spec.a", "missing polynomial a"))?,
        "spec.a",
    )?;
    let b = parse_ibig_vec(
        task.spec
            .get("b")
            .ok_or_else(|| CtfError::validation("spec.b", "missing polynomial b"))?,
        "spec.b",
    )?;
    let x = parse_ibig_vec(candidate.get("x").unwrap_or(candidate), "candidate.x")?;

    let n = a.len();
    if n > MAX_POLY_DEGREE {
        return Err(CtfError::validation(
            "spec.a",
            format!("polynomial degree {n} exceeds {MAX_POLY_DEGREE}-term limit"),
        ));
    }
    if n == 0 || b.len() != n || x.len() != n {
        return Ok(fail_verdict(
            task,
            "polynomial degree mismatch for quotient polynomial ring",
            0,
            BTreeMap::new(),
        ));
    }

    if let Some(msg) = check_optional_bounds(&task.spec, &x)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }
    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_nonzero && x.iter().all(|xi| xi == &IBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "zero polynomial rejected (require_nonzero=true)",
            0,
            BTreeMap::new(),
        ));
    }

    let quotient_poly = match task.spec.get("quotient_poly").filter(|v| !v.is_null()) {
        Some(qp_val) => {
            let qp = parse_ibig_vec(qp_val, "spec.quotient_poly")?;
            if qp.len() != n.saturating_add(1) {
                return Err(CtfError::validation(
                    "spec.quotient_poly",
                    "quotient_poly length must equal n + 1",
                ));
            }
            Some(qp)
        }
        None => None,
    };

    let ring_mode = task
        .spec
        .get("ring")
        .and_then(Value::as_str)
        .unwrap_or("negacyclic");
    if quotient_poly.is_none() && !matches!(ring_mode, "negacyclic" | "cyclic") {
        return Err(CtfError::validation(
            "spec.ring",
            format!("unsupported polynomial ring mode `{ring_mode}`"),
        ));
    }

    let prod: Vec<IBig> = if let Some(qp) = &quotient_poly {
        let mut full: Vec<IBig> = vec![IBig::ZERO; 2 * n - 1];
        for (i, ai) in a.iter().enumerate() {
            for (j, xj) in x.iter().enumerate() {
                if let Some(slot) = full.get_mut(i + j) {
                    *slot += ai * xj;
                }
            }
        }
        if q == UBig::ONE {
            vec![IBig::ZERO; n]
        } else {
            let lead = qp.get(n).cloned().unwrap_or(IBig::ZERO);
            let lead_mod = lead.rem_euclid(&q_signed);
            let ring = ConstDivisor::new(q.clone());
            let lead_inv = ring
                .reduce(lead_mod)
                .inv()
                .ok_or_else(|| {
                    CtfError::validation(
                        "spec.quotient_poly",
                        "leading coefficient of quotient_poly must be invertible mod modulus",
                    )
                })?
                .residue();
            let lead_inv_signed = IBig::from(lead_inv);
            for deg in (n..full.len()).rev() {
                let c_deg = full
                    .get(deg)
                    .map(|v| v.rem_euclid(&q_signed))
                    .unwrap_or(UBig::ZERO);
                if c_deg == UBig::ZERO {
                    continue;
                }
                let factor =
                    IBig::from((IBig::from(c_deg) * &lead_inv_signed).rem_euclid(&q_signed));
                let shift = deg - n;
                for (k, qk) in qp.iter().enumerate() {
                    if let Some(slot) = full.get_mut(shift + k) {
                        *slot -= &factor * qk;
                    }
                }
            }
            full.into_iter().take(n).collect()
        }
    } else {
        let is_cyclic = ring_mode == "cyclic";
        let mut p_vec: Vec<IBig> = vec![IBig::ZERO; n];
        for (i, ai) in a.iter().enumerate() {
            for (j, xj) in x.iter().enumerate() {
                let term = ai * xj;
                if i + j < n {
                    if let Some(slot) = p_vec.get_mut(i + j) {
                        *slot += term;
                    }
                } else if let Some(slot) = p_vec.get_mut(i + j - n) {
                    if is_cyclic {
                        *slot += term;
                    } else {
                        *slot -= term;
                    }
                }
            }
        }
        p_vec
    };

    let residual_max_linf = match task.spec.get("residual_max_linf").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_ubig(v, "spec.residual_max_linf")?),
        None => None,
    };
    let residual_max_l2_sq = match task.spec.get("residual_max_l2_sq").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_ubig(v, "spec.residual_max_l2_sq")?),
        None => None,
    };
    let approx_mode = residual_max_linf.is_some() || residual_max_l2_sq.is_some();

    let mut res_linf = UBig::ZERO;
    let mut res_l2_sq = UBig::ZERO;
    for (k, (ck, bk)) in prod.iter().zip(b.iter()).enumerate() {
        let diff = (ck - bk).rem_euclid(&q_signed);
        if approx_mode {
            let res_abs = centered_residue_abs(&diff, &q);
            if res_abs > res_linf {
                res_linf = res_abs.clone();
            }
            res_l2_sq += &res_abs * &res_abs;
        } else if diff != UBig::ZERO {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("failed_row"), k.to_string());
            metrics.insert(
                String::from("observed"),
                ck.rem_euclid(&q_signed).to_string(),
            );
            metrics.insert(
                String::from("expected"),
                bk.rem_euclid(&q_signed).to_string(),
            );
            metrics.insert(String::from("residual"), diff.to_string());
            return Ok(fail_verdict(
                task,
                format!("polynomial ring coefficient mismatch at index {k}"),
                k,
                metrics,
            ));
        }
    }

    let mut linf = UBig::ZERO;
    let mut l2_sq = UBig::ZERO;
    for xi in &x {
        let mag = xi.unsigned_abs();
        if mag > linf {
            linf = mag.clone();
        }
        l2_sq += &mag * &mag;
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("linf"), linf.to_string());
    metrics.insert(String::from("l2_sq"), l2_sq.to_string());
    if approx_mode {
        metrics.insert(String::from("residual_linf"), res_linf.to_string());
        metrics.insert(String::from("residual_l2_sq"), res_l2_sq.to_string());
    }

    if let Some(max_linf_v) = task.spec.get("max_linf").filter(|v| !v.is_null()) {
        let max_linf = parse_ubig(max_linf_v, "spec.max_linf")?;
        if linf > max_linf {
            return Ok(fail_verdict(
                task,
                "candidate exceeds max_linf bound",
                n,
                metrics,
            ));
        }
    }
    if let Some(max_l2_v) = task.spec.get("max_l2_sq").filter(|v| !v.is_null()) {
        let max_l2 = parse_ubig(max_l2_v, "spec.max_l2_sq")?;
        if l2_sq > max_l2 {
            return Ok(fail_verdict(
                task,
                "candidate exceeds max_l2_sq bound",
                n,
                metrics,
            ));
        }
    }
    if let Some(max_res_linf) = residual_max_linf
        && res_linf > max_res_linf
    {
        return Ok(fail_verdict(
            task,
            "polynomial ring residual exceeds residual_max_linf bound",
            n,
            metrics,
        ));
    }
    if let Some(max_res_l2) = residual_max_l2_sq
        && res_l2_sq > max_res_l2
    {
        return Ok(fail_verdict(
            task,
            "polynomial ring residual exceeds residual_max_l2_sq bound",
            n,
            metrics,
        ));
    }

    Ok(ok_verdict(
        task,
        if approx_mode {
            "polynomial ring product, residual, and norm bounds verified"
        } else {
            "polynomial ring product and norm bounds verified"
        },
        n,
        metrics,
    ))
}

pub(super) fn verify_lattice_cvp_svp(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let raw_basis = parse_ibig_matrix(
        task.spec
            .get("basis")
            .ok_or_else(|| CtfError::validation("spec.basis", "missing lattice basis"))?,
        "spec.basis",
    )?;
    if raw_basis.is_empty() {
        return Err(CtfError::validation("spec.basis", "empty lattice basis"));
    }
    check_matrix_cell_cap(&raw_basis, "spec.basis")?;
    let raw_cols = raw_basis.first().map_or(0, Vec::len);
    if raw_cols == 0 || raw_basis.iter().any(|row| row.len() != raw_cols) {
        return Err(CtfError::validation(
            "spec.basis",
            "inconsistent lattice basis row dimensions",
        ));
    }

    let basis_layout = task
        .spec
        .get("basis_layout")
        .filter(|v| !v.is_null())
        .and_then(Value::as_str)
        .unwrap_or("rows");
    let basis: Vec<Vec<IBig>> = match basis_layout {
        "rows" => raw_basis,
        "columns" => {
            let dim = raw_basis.len();
            let mut transposed = vec![Vec::with_capacity(dim); raw_cols];
            for row in &raw_basis {
                for (col_idx, entry) in row.iter().enumerate() {
                    if let Some(col_vec) = transposed.get_mut(col_idx) {
                        col_vec.push(entry.clone());
                    }
                }
            }
            transposed
        }
        other => {
            return Err(CtfError::validation(
                "spec.basis_layout",
                format!("unsupported basis_layout `{other}`; expected `rows` or `columns`"),
            ));
        }
    };
    let dim = basis.first().map_or(0, Vec::len);

    let has_max_l2 = task.spec.get("max_l2_sq").is_some_and(|v| !v.is_null());
    let has_max_linf = task.spec.get("max_linf").is_some_and(|v| !v.is_null());
    let has_min = task.spec.get("min").is_some_and(|v| !v.is_null());
    let has_max = task.spec.get("max").is_some_and(|v| !v.is_null());
    let has_bounds = task
        .spec
        .get("bounds")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|b| !b.is_null()));
    let residual_bounds_arr = match task.spec.get("residual_bounds").filter(|v| !v.is_null()) {
        Some(rb_val) => {
            let arr = rb_val.as_array().ok_or_else(|| {
                CtfError::validation("spec.residual_bounds", "residual_bounds must be an array")
            })?;
            if arr.len() != dim {
                return Err(CtfError::validation(
                    "spec.residual_bounds",
                    "residual_bounds length must equal basis dimension",
                ));
            }
            Some(arr)
        }
        None => None,
    };
    let has_residual_bounds =
        residual_bounds_arr.is_some_and(|arr| arr.iter().any(|b| !b.is_null()));

    if !(has_max_l2 || has_max_linf || has_min || has_max || has_bounds || has_residual_bounds) {
        return Err(CtfError::validation(
            "spec",
            "lattice_cvp_svp requires at least one norm or bound rule (max_l2_sq, max_linf, min, max, bounds, or residual_bounds)",
        ));
    }

    let coeffs = parse_ibig_vec(
        candidate
            .get("coeffs")
            .or_else(|| candidate.get("z"))
            .ok_or_else(|| CtfError::validation("candidate.coeffs", "missing integer coeffs z"))?,
        "candidate.coeffs",
    )?;
    if coeffs.len() != basis.len() {
        return Ok(fail_verdict(
            task,
            "coefficient vector length must equal number of basis vectors",
            0,
            BTreeMap::new(),
        ));
    }

    let mut v: Vec<IBig> = vec![IBig::ZERO; dim];
    for (z_i, row) in coeffs.iter().zip(basis.iter()) {
        for (slot, b_ij) in v.iter_mut().zip(row.iter()) {
            *slot += z_i * b_ij;
        }
    }

    if let Some(claimed_v) = candidate.get("vector").filter(|v| !v.is_null()) {
        let expected_v = parse_ibig_vec(claimed_v, "candidate.vector")?;
        if expected_v != v {
            return Ok(fail_verdict(
                task,
                "claimed lattice vector does not equal z * B",
                1,
                BTreeMap::new(),
            ));
        }
    }

    if let Some(msg) = check_optional_bounds(&task.spec, &v)? {
        return Ok(fail_verdict(task, msg, 1, BTreeMap::new()));
    }

    let target = match task.spec.get("target").filter(|t| !t.is_null()) {
        Some(t_val) => {
            let t = parse_ibig_vec(t_val, "spec.target")?;
            if t.len() != dim {
                return Err(CtfError::validation(
                    "spec.target",
                    "target dimension must equal basis dimension",
                ));
            }
            Some(t)
        }
        None => None,
    };

    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(target.is_none());

    if require_nonzero && v.iter().all(|c| c == &IBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "zero lattice vector rejected for SVP",
            1,
            BTreeMap::new(),
        ));
    }

    let weights = match task.spec.get("weights").filter(|v| !v.is_null()) {
        Some(w_val) => {
            let arr = w_val
                .as_array()
                .ok_or_else(|| CtfError::validation("spec.weights", "weights must be an array"))?;
            if arr.len() != dim {
                return Err(CtfError::validation(
                    "spec.weights",
                    "weights length must equal basis dimension",
                ));
            }
            let mut ws = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                ws.push(parse_ubig(item, &format!("spec.weights[{idx}]"))?);
            }
            if ws.iter().all(|w| w == &UBig::ZERO) {
                return Err(CtfError::validation(
                    "spec.weights",
                    "at least one lattice weight must be > 0",
                ));
            }
            Some(ws)
        }
        None => None,
    };

    let mut l2_sq = UBig::ZERO;
    let mut linf = UBig::ZERO;
    let mut diffs: Vec<IBig> = Vec::with_capacity(dim);
    for (idx, vi) in v.iter().enumerate() {
        let diff = match target.as_ref().and_then(|t| t.get(idx)) {
            Some(ti) => vi - ti,
            None => vi.clone(),
        };
        let raw_mag = diff.clone().unsigned_abs();
        diffs.push(diff);
        let mag = match weights.as_ref().and_then(|ws| ws.get(idx)) {
            Some(w) => &raw_mag * w,
            None => raw_mag,
        };
        if mag > linf {
            linf = mag.clone();
        }
        l2_sq += &mag * &mag;
    }

    if let Some(rb_arr) = residual_bounds_arr {
        for (idx, (bound, di)) in rb_arr.iter().zip(diffs.iter()).enumerate() {
            if bound.is_null() {
                continue;
            }
            if bound.is_object() {
                let lo_opt = bound.get("min").filter(|v| !v.is_null());
                let hi_opt = bound.get("max").filter(|v| !v.is_null());
                if lo_opt.is_none() && hi_opt.is_none() {
                    return Err(CtfError::validation(
                        "spec.residual_bounds",
                        format!("residual_bounds[{idx}] object must specify min and/or max"),
                    ));
                }
                if let Some(lo) = lo_opt {
                    let lo_val = parse_ibig(lo, "spec.residual_bounds.min")?;
                    if di < &lo_val {
                        let mut metrics = BTreeMap::new();
                        metrics.insert(String::from("failed_row"), idx.to_string());
                        metrics.insert(String::from("residual"), di.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("residual[{idx}] violates lower residual_bounds"),
                            1,
                            metrics,
                        ));
                    }
                }
                if let Some(hi) = hi_opt {
                    let hi_val = parse_ibig(hi, "spec.residual_bounds.max")?;
                    if di > &hi_val {
                        let mut metrics = BTreeMap::new();
                        metrics.insert(String::from("failed_row"), idx.to_string());
                        metrics.insert(String::from("residual"), di.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("residual[{idx}] violates upper residual_bounds"),
                            1,
                            metrics,
                        ));
                    }
                }
            } else {
                let max_abs = parse_ubig(bound, &format!("spec.residual_bounds[{idx}]"))?;
                if di.clone().unsigned_abs() > max_abs {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_row"), idx.to_string());
                    metrics.insert(String::from("residual"), di.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("residual[{idx}] exceeds symmetric residual_bounds"),
                        1,
                        metrics,
                    ));
                }
            }
        }
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("l2_sq"), l2_sq.to_string());
    metrics.insert(String::from("linf"), linf.to_string());
    if weights.is_some() {
        metrics.insert(String::from("weighted"), String::from("true"));
    }

    if let Some(max_l2_v) = task.spec.get("max_l2_sq").filter(|v| !v.is_null()) {
        let max_l2 = parse_ubig(max_l2_v, "spec.max_l2_sq")?;
        if l2_sq > max_l2 {
            return Ok(fail_verdict(
                task,
                "lattice vector exceeds max_l2_sq bound",
                1,
                metrics,
            ));
        }
    }
    if let Some(max_linf_v) = task.spec.get("max_linf").filter(|v| !v.is_null()) {
        let max_linf = parse_ubig(max_linf_v, "spec.max_linf")?;
        if linf > max_linf {
            return Ok(fail_verdict(
                task,
                "lattice vector exceeds max_linf bound",
                1,
                metrics,
            ));
        }
    }

    Ok(ok_verdict(
        task,
        "lattice membership v = z*B and norm bounds verified",
        dim,
        metrics,
    ))
}

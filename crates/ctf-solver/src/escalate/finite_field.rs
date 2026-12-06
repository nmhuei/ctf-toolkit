use std::collections::{BTreeMap, HashMap};

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::UBig;
use dashu_int::ops::BitTest;
use serde_json::Value;

use super::{EscalateTask, EscalateVerdict, fail_verdict, ok_verdict, parse_ubig};

const MAX_GF2_DEGREE: usize = 2_048;
const MAX_GF2_MATRIX_CELLS: usize = 1_000_000;
const MAX_GF2_POLY_TERMS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BitOrder {
    Lsb,
    GcmMsb,
}

fn parse_bit_order(spec: &Value) -> CtfResult<BitOrder> {
    match spec
        .get("bit_order")
        .filter(|v| !v.is_null())
        .and_then(Value::as_str)
    {
        None | Some("lsb") => Ok(BitOrder::Lsb),
        Some("gcm_msb") => Ok(BitOrder::GcmMsb),
        Some(other) => Err(CtfError::validation(
            "spec.bit_order",
            format!("unsupported bit_order `{other}`; expected `lsb` or `gcm_msb`"),
        )),
    }
}

fn gf2_bit_reverse(val: &UBig, degree: usize) -> UBig {
    let mut out = UBig::ZERO;
    for i in 0..degree {
        if val.bit(i) {
            out |= UBig::ONE << (degree - 1 - i);
        }
    }
    out
}

fn gf2_clmul(a: &UBig, b: &UBig) -> UBig {
    if *a == UBig::ZERO || *b == UBig::ZERO {
        return UBig::ZERO;
    }
    let (lo, hi) = if a.bit_len() <= b.bit_len() {
        (a, b)
    } else {
        (b, a)
    };
    let mut acc = UBig::ZERO;
    for i in 0..lo.bit_len() {
        if lo.bit(i) {
            acc ^= hi << i;
        }
    }
    acc
}

fn gf2_reduce(mut val: UBig, poly: &UBig, degree: usize) -> UBig {
    while val.bit_len() > degree {
        let shift = val.bit_len() - degree - 1;
        val ^= poly << shift;
    }
    val
}

fn gf2_mul(a: &UBig, b: &UBig, poly: &UBig, degree: usize) -> UBig {
    gf2_reduce(gf2_clmul(a, b), poly, degree)
}

fn gf2_pow(base: &UBig, exp: &UBig, poly: &UBig, degree: usize) -> UBig {
    if *exp == UBig::ZERO {
        return UBig::ONE;
    }
    let mut result = UBig::ONE;
    let mut cur = base.clone();
    let bits = exp.bit_len();
    for i in 0..bits {
        if exp.bit(i) {
            result = gf2_mul(&result, &cur, poly, degree);
        }
        if i + 1 < bits {
            cur = gf2_mul(&cur, &cur, poly, degree);
        }
    }
    result
}

fn format_gf2_elem(val: &UBig, degree: usize, bit_order: BitOrder) -> String {
    let external = match bit_order {
        BitOrder::Lsb => val.clone(),
        BitOrder::GcmMsb => gf2_bit_reverse(val, degree),
    };
    format!("0x{:x}", external)
}

fn parse_irreducible_poly(spec: &Value) -> CtfResult<(usize, UBig)> {
    let poly_val = spec
        .get("irreducible_poly")
        .or_else(|| spec.get("modulus_poly"))
        .filter(|v| !v.is_null())
        .ok_or_else(|| CtfError::validation("spec.irreducible_poly", "missing irreducible_poly"))?;

    let poly = if let Some(exps) = poly_val.as_array() {
        if exps.is_empty() {
            return Err(CtfError::validation(
                "spec.irreducible_poly",
                "exponent array must be non-empty",
            ));
        }
        let mut acc = UBig::ZERO;
        for (idx, item) in exps.iter().enumerate() {
            let e_u64 = item.as_u64().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.irreducible_poly[{idx}]"),
                    "exponent must be non-negative integer",
                )
            })?;
            let e = usize::try_from(e_u64).unwrap_or(usize::MAX);
            if e > MAX_GF2_DEGREE {
                return Err(CtfError::validation(
                    format!("spec.irreducible_poly[{idx}]"),
                    format!("polynomial degree exceeds {MAX_GF2_DEGREE}"),
                ));
            }
            if acc.bit(e) {
                return Err(CtfError::validation(
                    format!("spec.irreducible_poly[{idx}]"),
                    format!("duplicate exponent {e} in irreducible_poly"),
                ));
            }
            acc |= UBig::ONE << e;
        }
        acc
    } else {
        parse_ubig(poly_val, "spec.irreducible_poly")?
    };

    let inferred_degree = poly.bit_len().checked_sub(1).ok_or_else(|| {
        CtfError::validation(
            "spec.irreducible_poly",
            "irreducible_poly must be non-zero",
        )
    })?;

    let degree = match spec.get("degree").filter(|v| !v.is_null()) {
        Some(deg_val) => {
            let d_u64 = deg_val.as_u64().ok_or_else(|| {
                CtfError::validation("spec.degree", "degree must be positive integer")
            })?;
            let d = usize::try_from(d_u64).unwrap_or(usize::MAX);
            if d == 0 || d > MAX_GF2_DEGREE {
                return Err(CtfError::validation(
                    "spec.degree",
                    format!("degree must be in 1..={MAX_GF2_DEGREE}"),
                ));
            }
            if d != inferred_degree {
                return Err(CtfError::validation(
                    "spec.irreducible_poly",
                    format!(
                        "irreducible_poly degree ({inferred_degree}) does not match spec.degree ({d})"
                    ),
                ));
            }
            d
        }
        None => {
            if inferred_degree == 0 || inferred_degree > MAX_GF2_DEGREE {
                return Err(CtfError::validation(
                    "spec.irreducible_poly",
                    format!("inferred degree must be in 1..={MAX_GF2_DEGREE}"),
                ));
            }
            inferred_degree
        }
    };

    if !poly.bit(degree) || (degree > 1 && !poly.bit(0)) {
        return Err(CtfError::validation(
            "spec.irreducible_poly",
            "irreducible_poly must have degree bit set and constant term 1 for degree > 1",
        ));
    }

    Ok((degree, poly))
}

fn parse_gf2_elem(
    val: &Value,
    field: &str,
    degree: usize,
    bit_order: BitOrder,
) -> CtfResult<UBig> {
    let raw = parse_ubig(val, field)?;
    if raw.bit_len() > degree {
        return Err(CtfError::validation(
            field,
            format!("GF(2^{degree}) element exceeds {degree}-bit field width"),
        ));
    }
    Ok(match bit_order {
        BitOrder::Lsb => raw,
        BitOrder::GcmMsb => gf2_bit_reverse(&raw, degree),
    })
}

fn parse_gf2_vec(
    val: &Value,
    field: &str,
    degree: usize,
    bit_order: BitOrder,
) -> CtfResult<Vec<UBig>> {
    let arr = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_gf2_elem(
            item,
            &format!("{field}[{idx}]"),
            degree,
            bit_order,
        )?);
    }
    Ok(out)
}

fn eval_gf2_sparse_poly(
    terms: &[Value],
    poly: &UBig,
    degree: usize,
    bit_order: BitOrder,
    indexed_vars: &[UBig],
    named_vars: &HashMap<String, UBig>,
    var_name_to_idx: &HashMap<String, usize>,
) -> CtfResult<UBig> {
    let max_exp_bits = degree.saturating_mul(2).saturating_add(64);
    let mut sum = UBig::ZERO;
    for (t_idx, term_val) in terms.iter().enumerate() {
        let obj = term_val.as_object().ok_or_else(|| {
            CtfError::validation(
                format!("spec.terms[{t_idx}]"),
                "polynomial term must be an object with coeff and optional powers",
            )
        })?;
        let coeff_val = obj.get("coeff").ok_or_else(|| {
            CtfError::validation(format!("spec.terms[{t_idx}].coeff"), "missing coeff")
        })?;
        let coeff = parse_gf2_elem(
            coeff_val,
            &format!("spec.terms[{t_idx}].coeff"),
            degree,
            bit_order,
        )?;
        let mut prod = coeff;
        if let Some(powers_val) = obj.get("powers").filter(|v| !v.is_null()) {
            let powers = powers_val.as_array().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.terms[{t_idx}].powers"),
                    "powers must be an array of [var, exp] pairs",
                )
            })?;
            for (p_idx, pair_val) in powers.iter().enumerate() {
                let pair = pair_val.as_array().ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.terms[{t_idx}].powers[{p_idx}]"),
                        "power entry must be [var, exp]",
                    )
                })?;
                let (Some(var_ref), Some(exp_val)) = (pair.first(), pair.get(1)) else {
                    return Err(CtfError::validation(
                        format!("spec.terms[{t_idx}].powers[{p_idx}]"),
                        "power entry must contain [var, exp]",
                    ));
                };
                if pair.len() != 2 {
                    return Err(CtfError::validation(
                        format!("spec.terms[{t_idx}].powers[{p_idx}]"),
                        "power entry must contain exactly 2 elements",
                    ));
                }
                let exp = parse_ubig(
                    exp_val,
                    &format!("spec.terms[{t_idx}].powers[{p_idx}][1]"),
                )?;
                if exp.bit_len() > max_exp_bits {
                    return Err(CtfError::validation(
                        format!("spec.terms[{t_idx}].powers[{p_idx}][1]"),
                        format!("exponent exceeds {max_exp_bits}-bit limit"),
                    ));
                }
                let var_u = if let Some(u_idx) = var_ref.as_u64() {
                    let idx = usize::try_from(u_idx).unwrap_or(usize::MAX);
                    indexed_vars.get(idx).cloned().ok_or_else(|| {
                        CtfError::validation(
                            "candidate",
                            format!("variable index {u_idx} out of range"),
                        )
                    })?
                } else if let Some(name) = var_ref.as_str() {
                    if let Some(v) = named_vars.get(name) {
                        v.clone()
                    } else if let Some(&idx) = var_name_to_idx.get(name)
                        && let Some(v) = indexed_vars.get(idx)
                    {
                        v.clone()
                    } else {
                        return Err(CtfError::validation(
                            "candidate",
                            format!("missing variable `{name}`"),
                        ));
                    }
                } else {
                    return Err(CtfError::validation(
                        format!("spec.terms[{t_idx}].powers[{p_idx}][0]"),
                        "variable reference must be index integer or string name",
                    ));
                };
                if exp != UBig::ZERO {
                    let powered = gf2_pow(&var_u, &exp, poly, degree);
                    prod = gf2_mul(&prod, &powered, poly, degree);
                }
            }
        }
        sum ^= prod;
    }
    Ok(sum)
}

pub(super) fn verify_finite_field_system(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let (degree, poly) = parse_irreducible_poly(&task.spec)?;
    let bit_order = parse_bit_order(&task.spec)?;
    let require_nonzero = task
        .spec
        .get("require_nonzero")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(matrix_val) = task.spec.get("matrix").filter(|v| !v.is_null()) {
        let rows_arr = matrix_val
            .as_array()
            .ok_or_else(|| CtfError::validation("spec.matrix", "expected 2D matrix"))?;
        if rows_arr.is_empty() {
            return Err(CtfError::validation(
                "spec.matrix",
                "matrix must be non-empty",
            ));
        }
        let rhs_val = task
            .spec
            .get("rhs")
            .or_else(|| task.spec.get("b"))
            .filter(|v| !v.is_null())
            .ok_or_else(|| CtfError::validation("spec.rhs", "missing rhs vector"))?;
        let rhs = parse_gf2_vec(rhs_val, "spec.rhs", degree, bit_order)?;
        if rows_arr.len() != rhs.len() {
            return Err(CtfError::validation(
                "spec.rhs",
                "rhs length must match matrix row count",
            ));
        }
        let mut matrix: Vec<Vec<UBig>> = Vec::with_capacity(rows_arr.len());
        let mut expected_cols: Option<usize> = None;
        for (r, row_val) in rows_arr.iter().enumerate() {
            let row = parse_gf2_vec(row_val, &format!("spec.matrix[{r}]"), degree, bit_order)?;
            match expected_cols {
                None => {
                    if row.is_empty() {
                        return Err(CtfError::validation(
                            "spec.matrix",
                            "matrix rows must be non-empty",
                        ));
                    }
                    if rows_arr.len().saturating_mul(row.len()) > MAX_GF2_MATRIX_CELLS {
                        return Err(CtfError::validation(
                            "spec.matrix",
                            format!("matrix exceeds {MAX_GF2_MATRIX_CELLS} cells"),
                        ));
                    }
                    expected_cols = Some(row.len());
                }
                Some(cols) => {
                    if row.len() != cols {
                        return Err(CtfError::validation(
                            format!("spec.matrix[{r}]"),
                            "all matrix rows must have identical length",
                        ));
                    }
                }
            }
            matrix.push(row);
        }
        let cols = expected_cols.unwrap_or(0);

        let x_val = candidate
            .get("x")
            .or_else(|| candidate.get("solution"))
            .unwrap_or(candidate);
        let x = parse_gf2_vec(x_val, "candidate.x", degree, bit_order)?;
        if x.len() != cols {
            return Ok(fail_verdict(
                task,
                format!("candidate length {} does not match {} columns", x.len(), cols),
                0,
                BTreeMap::new(),
            ));
        }
        if require_nonzero && x.iter().all(|v| *v == UBig::ZERO) {
            return Ok(fail_verdict(
                task,
                "zero vector rejected by spec.require_nonzero",
                0,
                BTreeMap::new(),
            ));
        }

        let mut checked = 0usize;
        for (r, (row, expected)) in matrix.iter().zip(rhs.iter()).enumerate() {
            let mut acc = UBig::ZERO;
            for (a, xi) in row.iter().zip(x.iter()) {
                acc ^= gf2_mul(a, xi, &poly, degree);
            }
            if acc != *expected {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_row"), r.to_string());
                metrics.insert(
                    String::from("observed"),
                    format_gf2_elem(&acc, degree, bit_order),
                );
                metrics.insert(
                    String::from("expected"),
                    format_gf2_elem(expected, degree, bit_order),
                );
                return Ok(fail_verdict(
                    task,
                    format!("GF(2^{degree}) linear row {r} mismatch"),
                    checked,
                    metrics,
                ));
            }
            checked = checked.saturating_add(1);
        }

        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("degree"), degree.to_string());
        metrics.insert(String::from("rows_checked"), checked.to_string());
        return Ok(ok_verdict(
            task,
            format!("all {checked} GF(2^{degree}) linear equations satisfied"),
            checked,
            metrics,
        ));
    }

    if let Some(coeffs_val) = task.spec.get("coeffs").filter(|v| !v.is_null()) {
        let coeffs = parse_gf2_vec(coeffs_val, "spec.coeffs", degree, bit_order)?;
        if coeffs.is_empty() || coeffs.len() > MAX_GF2_POLY_TERMS {
            return Err(CtfError::validation(
                "spec.coeffs",
                format!("coeffs length must be in 1..={MAX_GF2_POLY_TERMS}"),
            ));
        }
        let rhs = match task.spec.get("rhs").filter(|v| !v.is_null()) {
            Some(rv) => parse_gf2_elem(rv, "spec.rhs", degree, bit_order)?,
            None => UBig::ZERO,
        };
        let x_val = candidate
            .get("x")
            .or_else(|| candidate.get("root"))
            .unwrap_or(candidate);
        let x = parse_gf2_elem(x_val, "candidate.x", degree, bit_order)?;
        if require_nonzero && x == UBig::ZERO {
            return Ok(fail_verdict(
                task,
                "zero root rejected by spec.require_nonzero",
                0,
                BTreeMap::new(),
            ));
        }

        let mut acc = UBig::ZERO;
        for c in coeffs.iter().rev() {
            acc = gf2_mul(&acc, &x, &poly, degree) ^ c;
        }
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("degree"), degree.to_string());
        metrics.insert(
            String::from("observed"),
            format_gf2_elem(&acc, degree, bit_order),
        );
        metrics.insert(
            String::from("expected"),
            format_gf2_elem(&rhs, degree, bit_order),
        );
        return if acc == rhs {
            Ok(ok_verdict(
                task,
                format!("GF(2^{degree}) univariate polynomial equation verified"),
                1,
                metrics,
            ))
        } else {
            Ok(fail_verdict(
                task,
                format!("GF(2^{degree}) univariate polynomial mismatch"),
                1,
                metrics,
            ))
        };
    }

    let var_names: Vec<String> = match task.spec.get("vars").filter(|v| !v.is_null()) {
        Some(vs) => {
            let arr = vs
                .as_array()
                .ok_or_else(|| CtfError::validation("spec.vars", "vars must be string array"))?;
            let mut names = Vec::with_capacity(arr.len());
            for (i, v) in arr.iter().enumerate() {
                let s = v.as_str().ok_or_else(|| {
                    CtfError::validation(format!("spec.vars[{i}]"), "var name must be string")
                })?;
                names.push(s.to_owned());
            }
            names
        }
        None => Vec::new(),
    };
    let mut var_name_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, name) in var_names.iter().enumerate() {
        var_name_to_idx.insert(name.clone(), idx);
    }

    let mut indexed_vars: Vec<UBig> = Vec::new();
    let mut named_vars: HashMap<String, UBig> = HashMap::new();
    if let Some(arr) = candidate
        .get("x")
        .or_else(|| candidate.get("values"))
        .and_then(Value::as_array)
    {
        for (idx, v) in arr.iter().enumerate() {
            let elem = parse_gf2_elem(v, &format!("candidate.x[{idx}]"), degree, bit_order)?;
            if let Some(name) = var_names.get(idx) {
                named_vars.insert(name.clone(), elem.clone());
            }
            indexed_vars.push(elem);
        }
    } else if let Some(obj) = candidate
        .get("vars")
        .and_then(Value::as_object)
        .or_else(|| candidate.as_object())
    {
        if !var_names.is_empty() {
            for name in &var_names {
                let val = obj.get(name).ok_or_else(|| {
                    CtfError::validation("candidate.vars", format!("missing variable `{name}`"))
                })?;
                let elem = parse_gf2_elem(val, &format!("candidate.vars.{name}"), degree, bit_order)?;
                indexed_vars.push(elem.clone());
                named_vars.insert(name.clone(), elem);
            }
        } else {
            let mut sorted_keys: Vec<&String> = obj.keys().collect();
            sorted_keys.sort();
            for k in sorted_keys {
                if let Some(val) = obj.get(k) {
                    let elem = parse_gf2_elem(val, &format!("candidate.vars.{k}"), degree, bit_order)?;
                    indexed_vars.push(elem.clone());
                    named_vars.insert(k.clone(), elem);
                }
            }
        }
    } else {
        return Err(CtfError::validation(
            "candidate",
            "expected array candidate.x or object candidate.vars",
        ));
    }

    if require_nonzero && indexed_vars.iter().all(|v| *v == UBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "all-zero candidate rejected by spec.require_nonzero",
            0,
            BTreeMap::new(),
        ));
    }

    if let Some(polys_val) = task.spec.get("polynomials").filter(|v| !v.is_null()) {
        let polys = polys_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.polynomials", "polynomials must be an array")
        })?;
        if polys.is_empty() {
            return Err(CtfError::validation(
                "spec.polynomials",
                "polynomials array must be non-empty",
            ));
        }
        let mut total_terms = 0usize;
        let mut checked = 0usize;
        for (p_idx, poly_val) in polys.iter().enumerate() {
            let (terms, rhs_elem) = if let Some(arr) = poly_val.as_array() {
                (arr.as_slice(), UBig::ZERO)
            } else if let Some(obj) = poly_val.as_object() {
                let t = obj
                    .get("terms")
                    .or_else(|| obj.get("monomials"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        CtfError::validation(
                            format!("spec.polynomials[{p_idx}].terms"),
                            "missing terms array",
                        )
                    })?;
                let r = match obj.get("rhs").filter(|v| !v.is_null()) {
                    Some(rv) => parse_gf2_elem(
                        rv,
                        &format!("spec.polynomials[{p_idx}].rhs"),
                        degree,
                        bit_order,
                    )?,
                    None => UBig::ZERO,
                };
                (t.as_slice(), r)
            } else {
                return Err(CtfError::validation(
                    format!("spec.polynomials[{p_idx}]"),
                    "polynomial entry must be a terms array or object",
                ));
            };
            total_terms = total_terms.saturating_add(terms.len());
            if total_terms > MAX_GF2_POLY_TERMS {
                return Err(CtfError::validation(
                    "spec.polynomials",
                    format!("total monomial count exceeds {MAX_GF2_POLY_TERMS}"),
                ));
            }
            let val = eval_gf2_sparse_poly(
                terms,
                &poly,
                degree,
                bit_order,
                &indexed_vars,
                &named_vars,
                &var_name_to_idx,
            )?;
            if val != rhs_elem {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_poly_index"), p_idx.to_string());
                metrics.insert(
                    String::from("observed"),
                    format_gf2_elem(&val, degree, bit_order),
                );
                metrics.insert(
                    String::from("expected"),
                    format_gf2_elem(&rhs_elem, degree, bit_order),
                );
                return Ok(fail_verdict(
                    task,
                    format!("GF(2^{degree}) polynomial {p_idx} mismatch"),
                    checked,
                    metrics,
                ));
            }
            checked = checked.saturating_add(1);
        }
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("degree"), degree.to_string());
        metrics.insert(String::from("polynomials_checked"), checked.to_string());
        return Ok(ok_verdict(
            task,
            format!("all {checked} GF(2^{degree}) polynomials satisfied"),
            checked,
            metrics,
        ));
    }

    let terms = task
        .spec
        .get("terms")
        .or_else(|| task.spec.get("monomials"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CtfError::validation(
                "spec",
                "expected matrix+rhs, coeffs, terms/monomials, or polynomials",
            )
        })?;
    if terms.is_empty() || terms.len() > MAX_GF2_POLY_TERMS {
        return Err(CtfError::validation(
            "spec.terms",
            format!("terms length must be in 1..={MAX_GF2_POLY_TERMS}"),
        ));
    }
    let rhs = match task.spec.get("rhs").filter(|v| !v.is_null()) {
        Some(rv) => parse_gf2_elem(rv, "spec.rhs", degree, bit_order)?,
        None => UBig::ZERO,
    };
    let val = eval_gf2_sparse_poly(
        terms,
        &poly,
        degree,
        bit_order,
        &indexed_vars,
        &named_vars,
        &var_name_to_idx,
    )?;
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("degree"), degree.to_string());
    metrics.insert(
        String::from("observed"),
        format_gf2_elem(&val, degree, bit_order),
    );
    metrics.insert(
        String::from("expected"),
        format_gf2_elem(&rhs, degree, bit_order),
    );
    if val == rhs {
        Ok(ok_verdict(
            task,
            format!("GF(2^{degree}) multivariate polynomial equation verified"),
            1,
            metrics,
        ))
    } else {
        Ok(fail_verdict(
            task,
            format!("GF(2^{degree}) multivariate polynomial mismatch"),
            1,
            metrics,
        ))
    }
}

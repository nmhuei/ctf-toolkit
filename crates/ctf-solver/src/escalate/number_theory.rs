use std::collections::{BTreeMap, HashMap, HashSet};

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::fast_div::ConstDivisor;
use dashu_int::ops::{BitTest, Gcd, RemEuclid, UnsignedAbs};
use dashu_int::{IBig, UBig};
use serde_json::Value;

use super::{
    EscalateTask, EscalateVerdict, MAX_BIGINT_BITS, check_optional_bounds, fail_verdict,
    ok_verdict, parse_ibig, parse_ibig_vec, parse_ubig,
};

pub const MAX_PRIMALITY_CHECK_BITS: usize = 8_192;

pub(super) fn verify_univariate_modular_root(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let modulus = parse_ubig(
        task.spec
            .get("modulus")
            .ok_or_else(|| CtfError::validation("spec.modulus", "missing modulus"))?,
        "spec.modulus",
    )?;
    if modulus <= UBig::ONE {
        return Err(CtfError::validation("spec.modulus", "modulus must be > 1"));
    }
    let mod_signed = IBig::from(modulus.clone());

    let coeffs = parse_ibig_vec(
        task.spec
            .get("coeffs")
            .ok_or_else(|| CtfError::validation("spec.coeffs", "missing coeffs"))?,
        "spec.coeffs",
    )?;
    if coeffs.is_empty() {
        return Err(CtfError::validation(
            "spec.coeffs",
            "polynomial must have at least one coefficient",
        ));
    }

    let x0 = parse_ibig(candidate.get("x").unwrap_or(candidate), "candidate.x")?;
    if let Some(msg) = check_optional_bounds(&task.spec, std::slice::from_ref(&x0))? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }

    let x_mod = IBig::from(x0.rem_euclid(&mod_signed));
    let mut acc = UBig::ZERO;
    for coeff in coeffs.iter().rev() {
        acc = (IBig::from(acc) * &x_mod + coeff).rem_euclid(&mod_signed);
    }

    let fx_u = acc;
    let g = fx_u.clone().gcd(&modulus);
    let allow_gcd = task
        .spec
        .get("allow_nontrivial_gcd")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("fx_mod_n"), fx_u.to_string());
    metrics.insert(String::from("gcd"), g.to_string());

    if fx_u == UBig::ZERO {
        return Ok(ok_verdict(
            task,
            "exact modular root f(x0) == 0 (mod N) verified",
            1,
            metrics,
        ));
    }
    if allow_gcd && g > UBig::ONE && g < modulus {
        return Ok(ok_verdict(
            task,
            "non-trivial gcd(f(x0), N) verified",
            1,
            metrics,
        ));
    }

    Ok(fail_verdict(
        task,
        "candidate is neither a root nor an allowed non-trivial gcd",
        1,
        metrics,
    ))
}

fn is_probable_prime(n: &UBig) -> bool {
    if n < &UBig::from(2u8) || n.bit_len() > MAX_PRIMALITY_CHECK_BITS {
        return false;
    }
    let small_primes: [u64; 25] = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97,
    ];
    for p in small_primes {
        let p_big = UBig::from(p);
        if n == &p_big {
            return true;
        }
        if n % &p_big == UBig::ZERO {
            return false;
        }
    }

    let n_minus_1 = n - UBig::ONE;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while !d.bit(0) {
        d >>= 1usize;
        s = s.saturating_add(1);
    }

    let ring = ConstDivisor::new(n.clone());
    let one_r = ring.reduce(UBig::ONE);
    let neg_one_r = ring.reduce(n_minus_1);

    let passes_base = |a_big: UBig| -> bool {
        if a_big < UBig::from(2u8) || &a_big >= n {
            return true;
        }
        let mut x = ring.reduce(a_big).pow(&d);
        if x == one_r || x == neg_one_r {
            return true;
        }
        for _ in 1..s {
            x = &x * &x;
            if x == neg_one_r {
                return true;
            }
        }
        false
    };

    for a in small_primes {
        if !passes_base(UBig::from(a)) {
            return false;
        }
    }

    if n.bit_len() > 64 {
        let span = n - UBig::from(3u8);
        let n_bytes = n.to_le_bytes();
        for round in 0u32..20 {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&n_bytes);
            hasher.update(&round.to_le_bytes());
            let digest = hasher.finalize();
            let base = (UBig::from_le_bytes(digest.as_bytes()) % &span) + UBig::from(2u8);
            if !passes_base(base) {
                return false;
            }
        }
        for _ in 0..16 {
            let mut buf = [0u8; 32];
            rand::fill(&mut buf);
            let base = (UBig::from_le_bytes(&buf) % &span) + UBig::from(2u8);
            if !passes_base(base) {
                return false;
            }
        }
    }
    true
}

pub(super) fn verify_partial_factor(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let n = parse_ubig(
        task.spec
            .get("n")
            .or_else(|| task.spec.get("modulus"))
            .ok_or_else(|| CtfError::validation("spec.n", "missing integer N"))?,
        "spec.n",
    )?;
    if n <= UBig::ONE {
        return Err(CtfError::validation("spec.n", "N must be > 1"));
    }

    let require_complete = task
        .spec
        .get("require_complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_prime_check = task
        .spec
        .get("require_prime_check")
        .and_then(Value::as_bool)
        .unwrap_or(require_complete);
    let min_factors = task
        .spec
        .get("min_nontrivial_factors")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1);

    let factors_arr = candidate
        .get("factors")
        .unwrap_or(candidate)
        .as_array()
        .ok_or_else(|| CtfError::validation("candidate.factors", "expected factors array"))?;

    if u64::try_from(factors_arr.len()).unwrap_or(0) < min_factors {
        return Ok(fail_verdict(
            task,
            "insufficient number of factors supplied",
            0,
            BTreeMap::new(),
        ));
    }

    let mut rem = n.clone();
    let mut product = UBig::ONE;
    let mut seen_primes: HashSet<UBig> = HashSet::new();
    let mut checked = 0usize;
    for (idx, item) in factors_arr.iter().enumerate() {
        let (p, exp): (UBig, usize) = if let Some(obj) = item.as_object() {
            let p_val = obj
                .get("prime")
                .or_else(|| obj.get("factor"))
                .ok_or_else(|| CtfError::validation("candidate.factors", "missing prime field"))?;
            let p = parse_ubig(p_val, "candidate.factors.prime")?;
            let e = match obj.get("exp") {
                None => 1usize,
                Some(ev) => {
                    let Some(raw_e) = ev.as_u64() else {
                        return Ok(fail_verdict(
                            task,
                            format!("invalid non-integer or negative exponent at index {idx}"),
                            checked,
                            BTreeMap::new(),
                        ));
                    };
                    if raw_e == 0 || raw_e > 4096 {
                        return Ok(fail_verdict(
                            task,
                            format!("invalid exponent {raw_e} at index {idx}"),
                            checked,
                            BTreeMap::new(),
                        ));
                    }
                    usize::try_from(raw_e).unwrap_or(0)
                }
            };
            (p, e)
        } else {
            (parse_ubig(item, &format!("candidate.factors[{idx}]"))?, 1usize)
        };

        if p <= UBig::ONE {
            return Ok(fail_verdict(
                task,
                format!("trivial factor <= 1 at index {idx}"),
                checked,
                BTreeMap::new(),
            ));
        }
        if p > n {
            return Ok(fail_verdict(
                task,
                format!("factor exceeds N at index {idx}"),
                checked,
                BTreeMap::new(),
            ));
        }
        if !require_complete && p == n {
            return Ok(fail_verdict(
                task,
                "trivial factor equal to N is not a partial factorization",
                checked,
                BTreeMap::new(),
            ));
        }
        if require_complete && p == n && (p.bit_len() > MAX_PRIMALITY_CHECK_BITS || !is_probable_prime(&p)) {
            return Ok(fail_verdict(
                task,
                "trivial factor equal to composite or oversized N rejected for complete factorization",
                checked,
                BTreeMap::new(),
            ));
        }
        if (&n % &p) != UBig::ZERO {
            return Ok(fail_verdict(
                task,
                format!("factor at index {idx} does not divide N"),
                checked,
                BTreeMap::new(),
            ));
        }
        if exp == 0 || exp > 4096 {
            return Ok(fail_verdict(
                task,
                format!("invalid exponent {exp} at index {idx}"),
                checked,
                BTreeMap::new(),
            ));
        }
        if require_prime_check {
            if p.bit_len() > MAX_PRIMALITY_CHECK_BITS {
                return Ok(fail_verdict(
                    task,
                    format!(
                        "factor at index {idx} exceeds maximum primality check bit length ({} > {MAX_PRIMALITY_CHECK_BITS})",
                        p.bit_len()
                    ),
                    checked,
                    BTreeMap::new(),
                ));
            }
            if !is_probable_prime(&p) {
                return Ok(fail_verdict(
                    task,
                    format!("factor at index {idx} failed primality check"),
                    checked,
                    BTreeMap::new(),
                ));
            }
        }

        seen_primes.insert(p.clone());
        for _ in 0..exp {
            if (&rem % &p) != UBig::ZERO {
                return Ok(fail_verdict(
                    task,
                    format!("factor multiplicity exceeds valuation in N at index {idx}"),
                    checked,
                    BTreeMap::new(),
                ));
            }
            rem /= &p;
            product *= &p;
        }
        checked = checked.saturating_add(1);
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("product"), product.to_string());
    metrics.insert(
        String::from("distinct_factors"),
        seen_primes.len().to_string(),
    );

    if u64::try_from(seen_primes.len()).unwrap_or(0) < min_factors {
        return Ok(fail_verdict(
            task,
            format!(
                "insufficient distinct nontrivial factors supplied ({} < {min_factors})",
                seen_primes.len()
            ),
            checked,
            metrics,
        ));
    }

    if product <= UBig::ONE || (&n % &product) != UBig::ZERO {
        return Ok(fail_verdict(
            task,
            "product of supplied factors does not divide N",
            checked,
            metrics,
        ));
    }
    if require_complete && rem != UBig::ONE {
        return Ok(fail_verdict(
            task,
            "complete factorization required, but product != N",
            checked,
            metrics,
        ));
    }

    Ok(ok_verdict(
        task,
        if product == n {
            "complete factorization verified"
        } else {
            "partial factorization divides N"
        },
        checked,
        metrics,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EcPoint {
    Infinity,
    Affine(UBig, UBig),
}

enum CurveForm {
    ShortWeierstrass { a: UBig, b: UBig },
    TwistedEdwards { a: UBig, d: UBig },
    Montgomery { a: UBig, b: UBig },
}

fn mod_reduce_ibig(val: &IBig, p: &UBig) -> UBig {
    let p_signed = IBig::from(p.clone());
    val.rem_euclid(&p_signed)
}

fn ec_identity(form: &CurveForm) -> EcPoint {
    match form {
        CurveForm::ShortWeierstrass { .. } | CurveForm::Montgomery { .. } => EcPoint::Infinity,
        CurveForm::TwistedEdwards { .. } => EcPoint::Affine(UBig::ZERO, UBig::ONE),
    }
}

fn ec_normalize_point(pt: EcPoint, form: &CurveForm) -> EcPoint {
    match (form, pt) {
        (CurveForm::TwistedEdwards { .. }, EcPoint::Infinity) => {
            EcPoint::Affine(UBig::ZERO, UBig::ONE)
        }
        (_, other) => other,
    }
}

fn ec_is_identity(pt: &EcPoint, form: &CurveForm) -> bool {
    match (form, pt) {
        (CurveForm::ShortWeierstrass { .. } | CurveForm::Montgomery { .. }, EcPoint::Infinity) => {
            true
        }
        (CurveForm::TwistedEdwards { .. }, EcPoint::Infinity) => true,
        (CurveForm::TwistedEdwards { .. }, EcPoint::Affine(x, y)) => {
            *x == UBig::ZERO && *y == UBig::ONE
        }
        _ => false,
    }
}

fn ec_is_on_curve(pt: &EcPoint, ring: &ConstDivisor, form: &CurveForm) -> bool {
    match (form, pt) {
        (_, EcPoint::Infinity) => true,
        (CurveForm::ShortWeierstrass { a, b }, EcPoint::Affine(x, y)) => {
            let xr = ring.reduce(x.clone());
            let yr = ring.reduce(y.clone());
            let ar = ring.reduce(a.clone());
            let br = ring.reduce(b.clone());
            let lhs = &yr * &yr;
            let rhs = &xr * &xr * &xr + &ar * &xr + br;
            lhs == rhs
        }
        (CurveForm::TwistedEdwards { a, d }, EcPoint::Affine(x, y)) => {
            let xr = ring.reduce(x.clone());
            let yr = ring.reduce(y.clone());
            let ar = ring.reduce(a.clone());
            let dr = ring.reduce(d.clone());
            let x2 = &xr * &xr;
            let y2 = &yr * &yr;
            let one = ring.reduce(UBig::ONE);
            let lhs = &ar * &x2 + y2.clone();
            let rhs = one + &dr * &x2 * &y2;
            lhs == rhs
        }
        (CurveForm::Montgomery { a, b }, EcPoint::Affine(x, y)) => {
            let xr = ring.reduce(x.clone());
            let yr = ring.reduce(y.clone());
            let ar = ring.reduce(a.clone());
            let br = ring.reduce(b.clone());
            let lhs = &br * &yr * &yr;
            let rhs = &xr * &xr * &xr + &ar * &xr * &xr + xr;
            lhs == rhs
        }
    }
}

fn ec_add(p1: &EcPoint, p2: &EcPoint, ring: &ConstDivisor, form: &CurveForm) -> CtfResult<EcPoint> {
    match form {
        CurveForm::ShortWeierstrass { a, .. } => match (p1, p2) {
            (EcPoint::Infinity, q) => Ok(q.clone()),
            (q, EcPoint::Infinity) => Ok(q.clone()),
            (EcPoint::Affine(x1, y1), EcPoint::Affine(x2, y2)) => {
                let x1r = ring.reduce(x1.clone());
                let y1r = ring.reduce(y1.clone());
                let x2r = ring.reduce(x2.clone());
                let y2r = ring.reduce(y2.clone());

                let lambda = if x1r == x2r {
                    if (&y1r + &y2r).residue() == UBig::ZERO {
                        return Ok(EcPoint::Infinity);
                    }
                    let three = ring.reduce(UBig::from(3u8));
                    let two = ring.reduce(UBig::from(2u8));
                    let ar = ring.reduce(a.clone());
                    let num = three * &x1r * &x1r + ar;
                    let den = two * &y1r;
                    let inv = den.inv().ok_or_else(|| {
                        CtfError::validation("spec.p", "non-invertible denominator on curve")
                    })?;
                    num * inv
                } else {
                    let num = &y2r - &y1r;
                    let den = &x2r - &x1r;
                    let inv = den.inv().ok_or_else(|| {
                        CtfError::validation("spec.p", "non-invertible denominator on curve")
                    })?;
                    num * inv
                };

                let x3 = &lambda * &lambda - &x1r - &x2r;
                let y3 = lambda * (&x1r - &x3) - &y1r;
                Ok(EcPoint::Affine(x3.residue(), y3.residue()))
            }
        },
        CurveForm::TwistedEdwards { a, d } => {
            let p1n = ec_normalize_point(p1.clone(), form);
            let p2n = ec_normalize_point(p2.clone(), form);
            let (EcPoint::Affine(x1, y1), EcPoint::Affine(x2, y2)) = (p1n, p2n) else {
                return Ok(ec_identity(form));
            };
            let x1r = ring.reduce(x1);
            let y1r = ring.reduce(y1);
            let x2r = ring.reduce(x2);
            let y2r = ring.reduce(y2);
            let ar = ring.reduce(a.clone());
            let dr = ring.reduce(d.clone());
            let one = ring.reduce(UBig::ONE);
            let x1y2 = &x1r * &y2r;
            let y1x2 = &y1r * &x2r;
            let y1y2 = &y1r * &y2r;
            let x1x2 = &x1r * &x2r;
            let d_prod = &dr * &x1x2 * &y1y2;
            let num_x = &x1y2 + &y1x2;
            let den_x = &one + &d_prod;
            let inv_x = den_x.inv().ok_or_else(|| {
                CtfError::validation("spec.p", "non-invertible denominator on twisted Edwards curve")
            })?;
            let num_y = y1y2 - (&ar * &x1x2);
            let den_y = &one - &d_prod;
            let inv_y = den_y.inv().ok_or_else(|| {
                CtfError::validation("spec.p", "non-invertible denominator on twisted Edwards curve")
            })?;
            let x3 = num_x * inv_x;
            let y3 = num_y * inv_y;
            Ok(EcPoint::Affine(x3.residue(), y3.residue()))
        }
        CurveForm::Montgomery { a, b } => match (p1, p2) {
            (EcPoint::Infinity, q) => Ok(q.clone()),
            (q, EcPoint::Infinity) => Ok(q.clone()),
            (EcPoint::Affine(x1, y1), EcPoint::Affine(x2, y2)) => {
                let x1r = ring.reduce(x1.clone());
                let y1r = ring.reduce(y1.clone());
                let x2r = ring.reduce(x2.clone());
                let y2r = ring.reduce(y2.clone());
                let ar = ring.reduce(a.clone());
                let br = ring.reduce(b.clone());
                let lambda = if x1r == x2r {
                    if (&y1r + &y2r).residue() == UBig::ZERO {
                        return Ok(EcPoint::Infinity);
                    }
                    let three = ring.reduce(UBig::from(3u8));
                    let two = ring.reduce(UBig::from(2u8));
                    let one = ring.reduce(UBig::ONE);
                    let num = three * &x1r * &x1r + &two * &ar * &x1r + one;
                    let den = two * &br * &y1r;
                    let inv = den.inv().ok_or_else(|| {
                        CtfError::validation("spec.p", "non-invertible denominator on Montgomery curve")
                    })?;
                    num * inv
                } else {
                    let num = &y2r - &y1r;
                    let den = &x2r - &x1r;
                    let inv = den.inv().ok_or_else(|| {
                        CtfError::validation("spec.p", "non-invertible denominator on Montgomery curve")
                    })?;
                    num * inv
                };
                let x3 = &br * &lambda * &lambda - &ar - &x1r - &x2r;
                let y3 = lambda * (&x1r - &x3) - &y1r;
                Ok(EcPoint::Affine(x3.residue(), y3.residue()))
            }
        },
    }
}

fn ec_neg(pt: &EcPoint, p: &UBig, form: &CurveForm) -> EcPoint {
    match (form, pt) {
        (_, EcPoint::Infinity) => ec_identity(form),
        (CurveForm::TwistedEdwards { .. }, EcPoint::Affine(x, y)) => {
            if x == &UBig::ZERO {
                EcPoint::Affine(UBig::ZERO, y.clone())
            } else {
                EcPoint::Affine(p - x, y.clone())
            }
        }
        (CurveForm::ShortWeierstrass { .. } | CurveForm::Montgomery { .. }, EcPoint::Affine(x, y)) => {
            if y == &UBig::ZERO {
                EcPoint::Affine(x.clone(), UBig::ZERO)
            } else {
                EcPoint::Affine(x.clone(), p - y)
            }
        }
    }
}

fn ec_scalar_mul(
    k: &IBig,
    g: &EcPoint,
    p: &UBig,
    ring: &ConstDivisor,
    form: &CurveForm,
) -> CtfResult<EcPoint> {
    if k == &IBig::ZERO || ec_is_identity(g, form) {
        return Ok(ec_identity(form));
    }
    let base = if k < &IBig::ZERO {
        ec_neg(g, p, form)
    } else {
        ec_normalize_point(g.clone(), form)
    };
    let mag = k.unsigned_abs();
    let bits = mag.bit_len();
    let mut acc = ec_identity(form);
    for bit_idx in (0..bits).rev() {
        acc = ec_add(&acc, &acc, ring, form)?;
        if mag.bit(bit_idx) {
            acc = ec_add(&acc, &base, ring, form)?;
        }
    }
    Ok(acc)
}

fn parse_ec_point(val: &Value, p: &UBig, field: &str) -> CtfResult<EcPoint> {
    if val.is_null() {
        return Ok(EcPoint::Infinity);
    }
    if let Some(s) = val.as_str()
        && s.eq_ignore_ascii_case("infinity")
    {
        return Ok(EcPoint::Infinity);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected [x, y] or null for EC point"))?;
    let (Some(xv), Some(yv)) = (arr.first(), arr.get(1)) else {
        return Err(CtfError::validation(field, "EC point must have 2 coordinates"));
    };
    let x = mod_reduce_ibig(&parse_ibig(xv, field)?, p);
    let y = mod_reduce_ibig(&parse_ibig(yv, field)?, p);
    Ok(EcPoint::Affine(x, y))
}

pub(super) fn verify_ecc_dlog(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let p = parse_ubig(
        task.spec
            .get("p")
            .ok_or_else(|| CtfError::validation("spec.p", "missing field prime p"))?,
        "spec.p",
    )?;
    if p <= UBig::from(3u8) {
        return Err(CtfError::validation("spec.p", "prime p must be > 3"));
    }
    if p.bit_len() > 4096 {
        return Err(CtfError::validation(
            "spec.p",
            "field prime p exceeds 4096-bit limit",
        ));
    }
    if !is_probable_prime(&p) {
        return Err(CtfError::validation(
            "spec.p",
            "field modulus p must be prime",
        ));
    }
    let ring = ConstDivisor::new(p.clone());
    let curve_form_str = task
        .spec
        .get("curve_form")
        .filter(|v| !v.is_null())
        .and_then(Value::as_str)
        .unwrap_or("short_weierstrass");

    let form = match curve_form_str {
        "short_weierstrass" => {
            let a = mod_reduce_ibig(
                &parse_ibig(
                    task.spec
                        .get("a")
                        .ok_or_else(|| CtfError::validation("spec.a", "missing curve coefficient a"))?,
                    "spec.a",
                )?,
                &p,
            );
            let b = mod_reduce_ibig(
                &parse_ibig(
                    task.spec
                        .get("b")
                        .ok_or_else(|| CtfError::validation("spec.b", "missing curve coefficient b"))?,
                    "spec.b",
                )?,
                &p,
            );
            let ar = ring.reduce(a.clone());
            let br = ring.reduce(b.clone());
            let four = ring.reduce(UBig::from(4u8));
            let twenty_seven = ring.reduce(UBig::from(27u8));
            let disc = four * &ar * &ar * &ar + twenty_seven * &br * &br;
            if disc.residue() == UBig::ZERO {
                return Err(CtfError::validation(
                    "spec",
                    "singular elliptic curve (4a^3 + 27b^2 == 0 mod p)",
                ));
            }
            CurveForm::ShortWeierstrass { a, b }
        }
        "twisted_edwards" => {
            let a = match task.spec.get("a").filter(|v| !v.is_null()) {
                Some(av) => mod_reduce_ibig(&parse_ibig(av, "spec.a")?, &p),
                None => UBig::ONE,
            };
            let d = mod_reduce_ibig(
                &parse_ibig(
                    task.spec
                        .get("d")
                        .ok_or_else(|| CtfError::validation("spec.d", "missing twisted Edwards parameter d"))?,
                    "spec.d",
                )?,
                &p,
            );
            if a == UBig::ZERO || d == UBig::ZERO || a == d {
                return Err(CtfError::validation(
                    "spec",
                    "singular twisted Edwards curve (requires a != 0, d != 0, a != d mod p)",
                ));
            }
            CurveForm::TwistedEdwards { a, d }
        }
        "montgomery" => {
            let a = mod_reduce_ibig(
                &parse_ibig(
                    task.spec
                        .get("a")
                        .or_else(|| task.spec.get("A"))
                        .ok_or_else(|| CtfError::validation("spec.a", "missing Montgomery parameter A"))?,
                    "spec.a",
                )?,
                &p,
            );
            let b = match task
                .spec
                .get("b")
                .or_else(|| task.spec.get("B"))
                .filter(|v| !v.is_null())
            {
                Some(bv) => mod_reduce_ibig(&parse_ibig(bv, "spec.b")?, &p),
                None => UBig::ONE,
            };
            let ar = ring.reduce(a.clone());
            let four = ring.reduce(UBig::from(4u8));
            let disc = &ar * &ar - four;
            if b == UBig::ZERO || disc.residue() == UBig::ZERO {
                return Err(CtfError::validation(
                    "spec",
                    "singular Montgomery curve (requires B != 0 and A^2 != 4 mod p)",
                ));
            }
            CurveForm::Montgomery { a, b }
        }
        other => {
            return Err(CtfError::validation(
                "spec.curve_form",
                format!(
                    "unsupported curve_form `{other}`; expected short_weierstrass, twisted_edwards, or montgomery"
                ),
            ));
        }
    };

    let q_raw = parse_ec_point(
        task.spec
            .get("q")
            .ok_or_else(|| CtfError::validation("spec.q", "missing target point Q"))?,
        &p,
        "spec.q",
    )?;
    let q = ec_normalize_point(q_raw, &form);
    if !ec_is_on_curve(&q, &ring, &form) {
        return Err(CtfError::validation("spec.q", "target Q is not on curve"));
    }

    let allow_zero_scalar = task
        .spec
        .get("allow_zero_scalar")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_scalar_bits = p.bit_len().saturating_add(64);

    let (generators, scalars): (Vec<EcPoint>, Vec<IBig>) =
        if let Some(gens_val) = task.spec.get("generators").filter(|v| !v.is_null()) {
            let gens_arr = gens_val.as_array().ok_or_else(|| {
                CtfError::validation("spec.generators", "generators must be an array of points")
            })?;
            if gens_arr.is_empty() || gens_arr.len() > 4096 {
                return Err(CtfError::validation(
                    "spec.generators",
                    "generators length must be in 1..=4096",
                ));
            }
            let mut gens = Vec::with_capacity(gens_arr.len());
            for (idx, gv) in gens_arr.iter().enumerate() {
                let pt = ec_normalize_point(
                    parse_ec_point(gv, &p, &format!("spec.generators[{idx}]"))?,
                    &form,
                );
                if !ec_is_on_curve(&pt, &ring, &form) {
                    return Err(CtfError::validation(
                        format!("spec.generators[{idx}]"),
                        format!("generator[{idx}] is not on curve"),
                    ));
                }
                gens.push(pt);
            }
            let scalars_val = candidate
                .get("scalars")
                .or_else(|| candidate.get("k"))
                .unwrap_or(candidate);
            let ks = parse_ibig_vec(scalars_val, "candidate.scalars")?;
            if ks.len() != gens.len() {
                return Ok(fail_verdict(
                    task,
                    format!(
                        "scalar count {} does not match generator count {}",
                        ks.len(),
                        gens.len()
                    ),
                    0,
                    BTreeMap::new(),
                ));
            }
            (gens, ks)
        } else {
            let g_raw = parse_ec_point(
                task.spec
                    .get("g")
                    .ok_or_else(|| CtfError::validation("spec.g", "missing generator point G"))?,
                &p,
                "spec.g",
            )?;
            let g = ec_normalize_point(g_raw, &form);
            if !ec_is_on_curve(&g, &ring, &form) {
                return Err(CtfError::validation("spec.g", "generator G is not on curve"));
            }
            let k = parse_ibig(candidate.get("k").unwrap_or(candidate), "candidate.k")?;
            (vec![g], vec![k])
        };

    if let Some(msg) = check_optional_bounds(&task.spec, &scalars)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }
    for (idx, k) in scalars.iter().enumerate() {
        if k.unsigned_abs().bit_len() > max_scalar_bits {
            return Ok(fail_verdict(
                task,
                format!("scalar[{idx}] exceeds p.bit_len() + 64 limit"),
                0,
                BTreeMap::new(),
            ));
        }
    }

    if scalars.iter().all(|s| *s == IBig::ZERO) && ec_is_identity(&q, &form) && !allow_zero_scalar {
        return Ok(fail_verdict(
            task,
            "trivial all-zero scalar for identity target rejected",
            0,
            BTreeMap::new(),
        ));
    }

    let mut computed = ec_identity(&form);
    for (g_i, k_i) in generators.iter().zip(scalars.iter()) {
        let term = ec_scalar_mul(k_i, g_i, &p, &ring, &form)?;
        computed = ec_add(&computed, &term, &ring, &form)?;
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("curve_form"), String::from(curve_form_str));
    match &computed {
        EcPoint::Infinity => {
            metrics.insert(String::from("computed"), String::from("infinity"));
        }
        EcPoint::Affine(cx, cy) => {
            metrics.insert(String::from("computed_x"), cx.to_string());
            metrics.insert(String::from("computed_y"), cy.to_string());
        }
    }

    if computed == q {
        Ok(ok_verdict(
            task,
            if generators.len() == 1 {
                "elliptic curve scalar multiplication [k]G == Q verified"
            } else {
                "elliptic curve multi-scalar combination sum([k_i]G_i) == Q verified"
            },
            generators.len(),
            metrics,
        ))
    } else {
        Ok(fail_verdict(
            task,
            if generators.len() == 1 {
                "elliptic curve point mismatch: [k]G != Q"
            } else {
                "elliptic curve point mismatch: sum([k_i]G_i) != Q"
            },
            generators.len(),
            metrics,
        ))
    }
}

pub(super) fn verify_modular_power_dlog(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let modulus = parse_ubig(
        task.spec
            .get("modulus")
            .or_else(|| task.spec.get("n"))
            .or_else(|| task.spec.get("p"))
            .ok_or_else(|| CtfError::validation("spec.modulus", "missing modulus"))?,
        "spec.modulus",
    )?;
    if modulus <= UBig::ONE {
        return Err(CtfError::validation("spec.modulus", "modulus must be > 1"));
    }
    let target_val = task
        .spec
        .get("h")
        .or_else(|| task.spec.get("c"))
        .or_else(|| task.spec.get("target"))
        .ok_or_else(|| CtfError::validation("spec.target", "missing target h or c"))?;
    let target = mod_reduce_ibig(&parse_ibig(target_val, "spec.target")?, &modulus);
    let ring = ConstDivisor::new(modulus.clone());
    let max_exp_bits = modulus.bit_len().saturating_mul(4).saturating_add(64);

    let has_bases = task.spec.get("g").is_some_and(|v| !v.is_null())
        || task.spec.get("bases").is_some_and(|v| !v.is_null());

    if !has_bases
        && let Some(exp_val) = task
            .spec
            .get("e")
            .or_else(|| task.spec.get("exponent"))
            .filter(|v| !v.is_null())
    {
        let exponent = parse_ibig(exp_val, "spec.e")?;
        if exponent == IBig::ZERO {
            return Err(CtfError::validation(
                "spec.e",
                "exponent e must be non-zero in RSA root mode",
            ));
        }
        if (&exponent).unsigned_abs().bit_len() > max_exp_bits {
            return Err(CtfError::validation(
                "spec.e",
                format!("exponent exceeds {max_exp_bits}-bit limit"),
            ));
        }
        let x = parse_ibig(
            candidate
                .get("x")
                .or_else(|| candidate.get("m"))
                .unwrap_or(candidate),
            "candidate.x",
        )?;
        if let Some(msg) = check_optional_bounds(&task.spec, std::slice::from_ref(&x))? {
            return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
        }
        let base_mod = mod_reduce_ibig(&x, &modulus);
        let base_r = ring.reduce(base_mod);
        let computed = if exponent < IBig::ZERO {
            let Some(inv) = base_r.inv() else {
                return Ok(fail_verdict(
                    task,
                    "candidate base x is not invertible mod N for negative exponent",
                    1,
                    BTreeMap::new(),
                ));
            };
            inv.pow(&exponent.unsigned_abs()).residue()
        } else {
            base_r.pow(&exponent.unsigned_abs()).residue()
        };
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("computed"), computed.to_string());
        metrics.insert(String::from("target"), target.to_string());
        return if computed == target {
            Ok(ok_verdict(
                task,
                "modular root x^e == c (mod N) verified",
                1,
                metrics,
            ))
        } else {
            Ok(fail_verdict(
                task,
                "modular root mismatch: x^e != c (mod N)",
                1,
                metrics,
            ))
        };
    }

    let (bases, exponents): (Vec<IBig>, Vec<IBig>) =
        if let Some(bases_val) = task.spec.get("bases").filter(|v| !v.is_null()) {
            let bs = parse_ibig_vec(bases_val, "spec.bases")?;
            if bs.is_empty() {
                return Err(CtfError::validation(
                    "spec.bases",
                    "bases array must be non-empty",
                ));
            }
            let exps_val = candidate
                .get("exponents")
                .or_else(|| candidate.get("x"))
                .unwrap_or(candidate);
            let exps = parse_ibig_vec(exps_val, "candidate.exponents")?;
            if exps.len() != bs.len() {
                return Ok(fail_verdict(
                    task,
                    format!(
                        "exponent count {} does not match base count {}",
                        exps.len(),
                        bs.len()
                    ),
                    0,
                    BTreeMap::new(),
                ));
            }
            (bs, exps)
        } else if let Some(g_val) = task.spec.get("g").filter(|v| !v.is_null()) {
            let g = parse_ibig(g_val, "spec.g")?;
            let x = parse_ibig(
                candidate
                    .get("x")
                    .or_else(|| candidate.get("k"))
                    .unwrap_or(candidate),
                "candidate.x",
            )?;
            (vec![g], vec![x])
        } else {
            return Err(CtfError::validation(
                "spec",
                "modular_power_dlog requires spec.g, spec.bases, or spec.e",
            ));
        };

    if let Some(msg) = check_optional_bounds(&task.spec, &exponents)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }
    for (idx, exp_i) in exponents.iter().enumerate() {
        if exp_i.unsigned_abs().bit_len() > max_exp_bits {
            return Ok(fail_verdict(
                task,
                format!("exponent[{idx}] exceeds {max_exp_bits}-bit limit"),
                0,
                BTreeMap::new(),
            ));
        }
    }

    let require_nonzero = task
        .spec
        .get("require_nonzero_exponent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_nonzero && exponents.iter().all(|e| e == &IBig::ZERO) {
        return Ok(fail_verdict(
            task,
            "all-zero exponent vector rejected (require_nonzero_exponent=true)",
            0,
            BTreeMap::new(),
        ));
    }

    let mut acc = ring.reduce(UBig::ONE);
    for (idx, (g_i, x_i)) in bases.iter().zip(exponents.iter()).enumerate() {
        let g_mod = mod_reduce_ibig(g_i, &modulus);
        let base_r = ring.reduce(g_mod);
        let term = if x_i < &IBig::ZERO {
            let Some(inv) = base_r.inv() else {
                return Ok(fail_verdict(
                    task,
                    format!("base[{idx}] is not invertible mod N for negative exponent"),
                    idx,
                    BTreeMap::new(),
                ));
            };
            inv.pow(&x_i.unsigned_abs())
        } else {
            base_r.pow(&x_i.unsigned_abs())
        };
        acc *= term;
    }

    let computed = acc.residue();
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("computed"), computed.to_string());
    metrics.insert(String::from("target"), target.to_string());

    if computed == target {
        Ok(ok_verdict(
            task,
            "modular power discrete log relation verified",
            bases.len(),
            metrics,
        ))
    } else {
        Ok(fail_verdict(
            task,
            "modular power relation mismatch: prod(g_i^x_i) != h (mod N)",
            bases.len(),
            metrics,
        ))
    }
}

const MAX_MV_POLY_TERMS: usize = 100_000;

fn ibig_pow_bounded(base: &IBig, exp: &UBig, field: &str) -> CtfResult<IBig> {
    if exp == &UBig::ZERO {
        return Ok(IBig::ONE);
    }
    if base == &IBig::ZERO {
        return Ok(IBig::ZERO);
    }
    if base == &IBig::ONE {
        return Ok(IBig::ONE);
    }
    let neg_one = -IBig::ONE;
    if base == &neg_one {
        return Ok(if exp.bit(0) { neg_one } else { IBig::ONE });
    }
    let max_bits = MAX_BIGINT_BITS.saturating_mul(2);
    let exp_u64 = u64::try_from(exp).map_err(|_| {
        CtfError::validation(field, "exact integer exponent exceeds representable bound")
    })?;
    let exp_usize = usize::try_from(exp_u64).unwrap_or(usize::MAX);
    let base_bits = base.unsigned_abs().bit_len().max(1);
    if base_bits.saturating_mul(exp_usize) > max_bits {
        return Err(CtfError::validation(
            field,
            format!("exact integer power exceeds {max_bits}-bit safety limit"),
        ));
    }
    let mut acc = IBig::ONE;
    let mut cur = base.clone();
    let bits = exp.bit_len();
    for bit_idx in 0..bits {
        if exp.bit(bit_idx) {
            acc = &acc * &cur;
            if (&acc).unsigned_abs().bit_len() > max_bits {
                return Err(CtfError::validation(
                    field,
                    format!("exact integer intermediate exceeds {max_bits}-bit limit"),
                ));
            }
        }
        if bit_idx.saturating_add(1) < bits {
            cur = &cur * &cur;
            if (&cur).unsigned_abs().bit_len() > max_bits {
                return Err(CtfError::validation(
                    field,
                    format!("exact integer intermediate exceeds {max_bits}-bit limit"),
                ));
            }
        }
    }
    Ok(acc)
}

fn eval_sparse_exact_poly(
    terms: &[Value],
    indexed_vars: &[IBig],
    named_vars: &HashMap<String, IBig>,
    var_name_to_idx: &HashMap<String, usize>,
) -> CtfResult<IBig> {
    let max_bits = MAX_BIGINT_BITS.saturating_mul(2);
    let mut sum = IBig::ZERO;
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
        let mut prod = parse_ibig(coeff_val, &format!("spec.terms[{t_idx}].coeff"))?;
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
                let exp_field = format!("spec.terms[{t_idx}].powers[{p_idx}][1]");
                let exp = parse_ubig(exp_val, &exp_field)?;
                let var_v = if let Some(u_idx) = var_ref.as_u64() {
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
                    let pow_val = ibig_pow_bounded(&var_v, &exp, &exp_field)?;
                    prod = &prod * &pow_val;
                    if (&prod).unsigned_abs().bit_len() > max_bits {
                        return Err(CtfError::validation(
                            format!("spec.terms[{t_idx}]"),
                            format!("exact integer term product exceeds {max_bits}-bit limit"),
                        ));
                    }
                }
            }
        }
        sum += prod;
        if (&sum).unsigned_abs().bit_len() > max_bits {
            return Err(CtfError::validation(
                "spec.terms",
                format!("exact integer polynomial sum exceeds {max_bits}-bit limit"),
            ));
        }
    }
    Ok(sum)
}

fn eval_sparse_mod_poly(
    terms: &[Value],
    ring: &ConstDivisor,
    modulus: &UBig,
    indexed_vars: &[UBig],
    named_vars: &HashMap<String, UBig>,
    var_name_to_idx: &HashMap<String, usize>,
) -> CtfResult<UBig> {
    let mut sum = ring.reduce(UBig::ZERO);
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
        let coeff_mod = mod_reduce_ibig(
            &parse_ibig(coeff_val, &format!("spec.terms[{t_idx}].coeff"))?,
            modulus,
        );
        let mut prod = ring.reduce(coeff_mod);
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
                    prod *= ring.reduce(var_u).pow(&exp);
                }
            }
        }
        sum += prod;
    }
    Ok(sum.residue())
}

pub(super) fn verify_multivariate_modular_poly(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let exact_integer = task
        .spec
        .get("exact_integer")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let var_names: Vec<String> = match task.spec.get("vars").filter(|v| !v.is_null()) {
        Some(vs) => {
            let arr = vs
                .as_array()
                .ok_or_else(|| CtfError::validation("spec.vars", "vars must be string array"))?;
            let mut names = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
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

    let cand_root = candidate
        .get("x")
        .or_else(|| candidate.get("vars"))
        .unwrap_or(candidate);

    let mut ordered_signed: Vec<IBig> = Vec::new();
    let mut named_signed: HashMap<String, IBig> = HashMap::new();

    if let Some(arr) = cand_root.as_array() {
        ordered_signed.reserve(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let v = parse_ibig(item, &format!("candidate.x[{i}]"))?;
            if let Some(name) = var_names.get(i) {
                named_signed.insert(name.clone(), v.clone());
            }
            ordered_signed.push(v);
        }
    } else if let Some(obj) = cand_root.as_object() {
        if !var_names.is_empty() {
            for name in &var_names {
                let val = obj.get(name).ok_or_else(|| {
                    CtfError::validation("candidate.vars", format!("missing variable `{name}`"))
                })?;
                let v = parse_ibig(val, &format!("candidate.vars.{name}"))?;
                ordered_signed.push(v.clone());
                named_signed.insert(name.clone(), v);
            }
            for (k, val) in obj {
                if !named_signed.contains_key(k) {
                    let v = parse_ibig(val, &format!("candidate.vars.{k}"))?;
                    named_signed.insert(k.clone(), v);
                }
            }
        } else {
            let mut sorted_keys: Vec<&String> = obj.keys().collect();
            sorted_keys.sort();
            for k in sorted_keys {
                if let Some(val) = obj.get(k) {
                    let v = parse_ibig(val, &format!("candidate.vars.{k}"))?;
                    ordered_signed.push(v.clone());
                    named_signed.insert(k.clone(), v);
                }
            }
        }
    } else {
        return Err(CtfError::validation(
            "candidate",
            "expected array candidate.x or object candidate.vars",
        ));
    }

    if let Some(msg) = check_optional_bounds(&task.spec, &ordered_signed)? {
        return Ok(fail_verdict(task, msg, 0, BTreeMap::new()));
    }

    if exact_integer {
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
                let (terms, rhs_exact) = if let Some(arr) = poly_val.as_array() {
                    (arr.as_slice(), IBig::ZERO)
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
                        Some(rv) => parse_ibig(rv, &format!("spec.polynomials[{p_idx}].rhs"))?,
                        None => IBig::ZERO,
                    };
                    (t.as_slice(), r)
                } else {
                    return Err(CtfError::validation(
                        format!("spec.polynomials[{p_idx}]"),
                        "polynomial entry must be a terms array or object",
                    ));
                };
                total_terms = total_terms.saturating_add(terms.len());
                if total_terms > MAX_MV_POLY_TERMS {
                    return Err(CtfError::validation(
                        "spec.polynomials",
                        format!("total monomial count exceeds {MAX_MV_POLY_TERMS}"),
                    ));
                }
                let val = eval_sparse_exact_poly(
                    terms,
                    &ordered_signed,
                    &named_signed,
                    &var_name_to_idx,
                )?;
                let diff = &val - &rhs_exact;
                if diff != IBig::ZERO {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("exact_integer"), String::from("true"));
                    metrics.insert(String::from("failed_poly_index"), p_idx.to_string());
                    metrics.insert(String::from("evaluated"), val.to_string());
                    metrics.insert(String::from("rhs"), rhs_exact.to_string());
                    metrics.insert(String::from("residual"), diff.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("exact integer polynomial {p_idx} did not match rhs over Z"),
                        checked,
                        metrics,
                    ));
                }
                checked = checked.saturating_add(1);
            }
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("exact_integer"), String::from("true"));
            metrics.insert(String::from("polynomials_checked"), checked.to_string());
            return Ok(ok_verdict(
                task,
                "all exact integer multivariate polynomials satisfied",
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
                CtfError::validation("spec.terms", "missing terms, monomials, or polynomials")
            })?;
        if terms.is_empty() || terms.len() > MAX_MV_POLY_TERMS {
            return Err(CtfError::validation(
                "spec.terms",
                format!("terms length must be in 1..={MAX_MV_POLY_TERMS}"),
            ));
        }
        let rhs_exact = match task.spec.get("rhs").filter(|v| !v.is_null()) {
            Some(rv) => parse_ibig(rv, "spec.rhs")?,
            None => IBig::ZERO,
        };
        let val = eval_sparse_exact_poly(terms, &ordered_signed, &named_signed, &var_name_to_idx)?;
        let diff = &val - &rhs_exact;
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("exact_integer"), String::from("true"));
        metrics.insert(String::from("evaluated"), val.to_string());
        metrics.insert(String::from("rhs"), rhs_exact.to_string());
        metrics.insert(String::from("residual"), diff.to_string());
        return if diff == IBig::ZERO {
            Ok(ok_verdict(
                task,
                "exact integer multivariate polynomial equation verified",
                1,
                metrics,
            ))
        } else {
            Ok(fail_verdict(
                task,
                "exact integer multivariate polynomial did not match rhs over Z",
                1,
                metrics,
            ))
        };
    }

    let modulus = parse_ubig(
        task.spec
            .get("modulus")
            .or_else(|| task.spec.get("n"))
            .or_else(|| task.spec.get("q"))
            .ok_or_else(|| CtfError::validation("spec.modulus", "missing modulus"))?,
        "spec.modulus",
    )?;
    if modulus <= UBig::ONE {
        return Err(CtfError::validation("spec.modulus", "modulus must be > 1"));
    }

    let indexed_vars: Vec<UBig> = ordered_signed
        .iter()
        .map(|v| mod_reduce_ibig(v, &modulus))
        .collect();
    let named_vars: HashMap<String, UBig> = named_signed
        .iter()
        .map(|(k, v)| (k.clone(), mod_reduce_ibig(v, &modulus)))
        .collect();

    let ring = ConstDivisor::new(modulus.clone());
    let allow_gcd = task
        .spec
        .get("allow_nontrivial_gcd")
        .and_then(Value::as_bool)
        .unwrap_or(false);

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
        let mut nontrivial_gcd_hits = 0usize;
        let mut last_gcd: Option<UBig> = None;
        for (p_idx, poly_val) in polys.iter().enumerate() {
            let (terms, rhs_mod) = if let Some(arr) = poly_val.as_array() {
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
                    Some(rv) => mod_reduce_ibig(
                        &parse_ibig(rv, &format!("spec.polynomials[{p_idx}].rhs"))?,
                        &modulus,
                    ),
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
            if total_terms > MAX_MV_POLY_TERMS {
                return Err(CtfError::validation(
                    "spec.polynomials",
                    format!("total monomial count exceeds {MAX_MV_POLY_TERMS}"),
                ));
            }
            let val = eval_sparse_mod_poly(
                terms,
                &ring,
                &modulus,
                &indexed_vars,
                &named_vars,
                &var_name_to_idx,
            )?;
            let diff = (ring.reduce(val.clone()) - ring.reduce(rhs_mod.clone())).residue();
            let g = diff.clone().gcd(&modulus);
            let exact_ok = diff == UBig::ZERO;
            let gcd_ok = allow_gcd && g > UBig::ONE && g < modulus;
            if !exact_ok && !gcd_ok {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_poly_index"), p_idx.to_string());
                metrics.insert(String::from("fx_mod_n"), val.to_string());
                metrics.insert(String::from("rhs_mod_n"), rhs_mod.to_string());
                metrics.insert(String::from("residual"), diff.to_string());
                metrics.insert(String::from("gcd"), g.to_string());
                return Ok(fail_verdict(
                    task,
                    format!("multivariate polynomial {p_idx} did not match rhs mod N"),
                    checked,
                    metrics,
                ));
            }
            if gcd_ok && !exact_ok {
                nontrivial_gcd_hits = nontrivial_gcd_hits.saturating_add(1);
                last_gcd = Some(g);
            }
            checked = checked.saturating_add(1);
        }
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("polynomials_checked"), checked.to_string());
        if nontrivial_gcd_hits > 0 {
            metrics.insert(
                String::from("nontrivial_gcd_hits"),
                nontrivial_gcd_hits.to_string(),
            );
            if let Some(g) = last_gcd {
                metrics.insert(String::from("gcd"), g.to_string());
            }
        }
        return Ok(ok_verdict(
            task,
            if nontrivial_gcd_hits > 0 {
                "all multivariate modular polynomials satisfied (with non-trivial gcd)"
            } else {
                "all multivariate modular polynomials satisfied"
            },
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
            CtfError::validation("spec.terms", "missing terms, monomials, or polynomials")
        })?;
    if terms.is_empty() || terms.len() > MAX_MV_POLY_TERMS {
        return Err(CtfError::validation(
            "spec.terms",
            format!("terms length must be in 1..={MAX_MV_POLY_TERMS}"),
        ));
    }
    let rhs_mod = match task.spec.get("rhs").filter(|v| !v.is_null()) {
        Some(rv) => mod_reduce_ibig(&parse_ibig(rv, "spec.rhs")?, &modulus),
        None => UBig::ZERO,
    };

    let fx_u = eval_sparse_mod_poly(
        terms,
        &ring,
        &modulus,
        &indexed_vars,
        &named_vars,
        &var_name_to_idx,
    )?;
    let diff = (ring.reduce(fx_u.clone()) - ring.reduce(rhs_mod)).residue();
    let g = diff.clone().gcd(&modulus);

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("fx_mod_n"), fx_u.to_string());
    metrics.insert(String::from("residual"), diff.to_string());
    metrics.insert(String::from("gcd"), g.to_string());

    if diff == UBig::ZERO {
        return Ok(ok_verdict(
            task,
            "exact multivariate modular polynomial root verified",
            1,
            metrics,
        ));
    }
    if allow_gcd && g > UBig::ONE && g < modulus {
        return Ok(ok_verdict(
            task,
            "non-trivial gcd(f(x) - rhs, N) verified",
            1,
            metrics,
        ));
    }

    Ok(fail_verdict(
        task,
        "candidate is neither a multivariate modular root nor an allowed non-trivial gcd",
        1,
        metrics,
    ))
}

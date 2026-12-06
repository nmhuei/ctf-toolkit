use ctf_core::error::{CtfError, CtfResult};
use dashu_int::UBig;
use dashu_int::ops::BitTest;
use serde_json::{Value, json};

use super::recurrence::{MT19937_N, mt19937_init_genrand, mt19937_next_u32};
use super::*;

fn make_task(kind: VerifierKind, spec: Value) -> EscalateTask {
    EscalateTask {
        id: format!("task-{kind:?}"),
        kind,
        policy: PolicyMode::TruthfulQuarantine,
        spec,
        description: None,
    }
}

#[test]
fn verifier_1_modular_linear() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::ModularLinear,
        json!({
            "modulus": "1000000007",
            "matrix": [["3", "5"], ["2", "7"]],
            "rhs": ["29", "34"],
            "bounds": [{"min": "0", "max": "100"}, {"min": "0", "max": "100"}]
        }),
    );
    let ok = verify_math_task(&task, &json!({ "x": ["3", "4"] }))?;
    assert!(ok.verified);
    let bad = verify_math_task(&task, &json!({ "x": ["3", "5"] }))?;
    assert!(!bad.verified);
    Ok(())
}

#[test]
fn verifier_2_integer_linear() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::IntegerLinear,
        json!({
            "eq_matrix": [[1, 1]],
            "eq_rhs": [10],
            "ineq_matrix": [[2, -1]],
            "ineq_rhs": [5],
            "min": 0
        }),
    );
    assert!(verify_math_task(&task, &json!({ "x": [4, 6] }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "x": [9, 1] }))?.verified);
    Ok(())
}

#[test]
fn verifier_3_xor_system() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::XorSystem,
        json!({
            "matrix": [[1, 1, 0], [0, 1, 1], [1, 0, 1]],
            "rhs": [1, 1, 0]
        }),
    );
    assert!(verify_math_task(&task, &json!({ "x": [1, 0, 1] }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "x": [1, 1, 1] }))?.verified);
    Ok(())
}

#[test]
fn verifier_4_boolean_cnf() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::BooleanCnf,
        json!({
            "num_vars": 3,
            "clauses": [[1, -2], [2, 3], [-1, -3]]
        }),
    );
    assert!(verify_math_task(&task, &json!({ "assignment": [1, 1, 0] }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "assignment": [1, 1, 1] }))?.verified);
    Ok(())
}

#[test]
fn verifier_5_negacyclic_product() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::NegacyclicProduct,
        json!({
            "modulus": "17",
            "a": ["1", "2", "3", "4"],
            "b": ["9", "13", "13", "14"],
            "max_linf": "3"
        }),
    );
    assert!(verify_math_task(&task, &json!({ "x": ["2", "1", "0", "3"] }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "x": ["1", "1", "1", "1"] }))?.verified);
    Ok(())
}

#[test]
fn verifier_6_finite_state_trace() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::FiniteStateTrace,
        json!({
            "start": "q0",
            "accepting": ["q2"],
            "transitions": [
                {"from": "q0", "symbol": "a", "to": "q1", "output": "x"},
                {"from": "q1", "symbol": "b", "to": "q2", "output": "y"}
            ],
            "expected_output": ["x", "y"]
        }),
    );
    assert!(verify_math_task(&task, &json!({ "inputs": ["a", "b"] }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "inputs": ["a"] }))?.verified);
    Ok(())
}

#[test]
fn verifier_7_univariate_modular_root_and_gcd() -> CtfResult<()> {
    let task_root = make_task(
        VerifierKind::UnivariateModularRoot,
        json!({
            "modulus": "97",
            "coeffs": ["6", "-5", "1"]
        }),
    );
    assert!(verify_math_task(&task_root, &json!({ "x": "2" }))?.verified);
    assert!(!verify_math_task(&task_root, &json!({ "x": "4" }))?.verified);

    let task_gcd = make_task(
        VerifierKind::UnivariateModularRoot,
        json!({
            "modulus": "143",
            "coeffs": ["0", "1"],
            "allow_nontrivial_gcd": true
        }),
    );
    let res = verify_math_task(&task_gcd, &json!({ "x": "22" }))?;
    assert!(res.verified);
    assert_eq!(res.metrics.get("gcd").map(String::as_str), Some("11"));
    Ok(())
}

#[test]
fn verifier_8_partial_and_complete_factor() -> CtfResult<()> {
    let n_str = "340282366920938463463374607431768211297";
    let big_n = UBig::from(1000000007u64) * UBig::from(1000000009u64);
    let task = make_task(
        VerifierKind::PartialFactor,
        json!({
            "n": big_n.to_string(),
            "require_complete": true,
            "require_prime_check": true
        }),
    );
    assert!(
        verify_math_task(
            &task,
            &json!({ "factors": [
                {"prime": "1000000007", "exp": 1},
                {"prime": "1000000009", "exp": 1}
            ] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &task,
            &json!({ "factors": [{"prime": "1000000007", "exp": 1}] })
        )?
        .verified
    );
    let _ = n_str;
    Ok(())
}

#[test]
fn verifier_9_recurrence_trace_lcg_lfsr_xorshift() -> CtfResult<()> {
    let lcg = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lcg",
            "modulus": "2147483648",
            "a": "1103515245",
            "c": "12345",
            "outputs": ["1103527590", "377401575"]
        }),
    );
    assert!(verify_math_task(&lcg, &json!({ "seed": "1" }))?.verified);
    assert!(!verify_math_task(&lcg, &json!({ "seed": "2" }))?.verified);

    let lfsr = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lfsr",
            "bits": 4,
            "taps": "3",
            "outputs": [1, 0, 0, 1, 1]
        }),
    );
    assert!(verify_math_task(&lfsr, &json!({ "seed": "9" }))?.verified);

    let mut s: u32 = 2463534242;
    s ^= s.wrapping_shl(13);
    s ^= s.wrapping_shr(17);
    s ^= s.wrapping_shl(5);
    let y0 = s;
    s ^= s.wrapping_shl(13);
    s ^= s.wrapping_shr(17);
    s ^= s.wrapping_shl(5);
    let y1 = s;
    let xs = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "xorshift32",
            "outputs": [y0.to_string(), y1.to_string()]
        }),
    );
    assert!(verify_math_task(&xs, &json!({ "seed": "2463534242" }))?.verified);
    Ok(())
}

#[test]
fn verifier_10_bitvector_system() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 32,
            "constraints": [
                {
                    "op": "eq",
                    "lhs": {
                        "op": "xor",
                        "lhs": {"op": "rol", "lhs": {"op": "var", "name": "x"}, "rhs": {"op": "const", "value": 4}},
                        "rhs": {"op": "const", "value": "0x12345678"}
                    },
                    "rhs": {"op": "const", "value": "0x00000000"}
                }
            ]
        }),
    );
    assert!(verify_math_task(&task, &json!({ "vars": { "x": "0x81234567" } }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "vars": { "x": "0x12345678" } }))?.verified);
    Ok(())
}

#[test]
fn verifier_11_lattice_cvp_svp() -> CtfResult<()> {
    let svp = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({
            "basis": [[1, 0], [0, 2]],
            "max_l2_sq": 1
        }),
    );
    assert!(verify_math_task(&svp, &json!({ "coeffs": [1, 0], "vector": [1, 0] }))?.verified);
    assert!(!verify_math_task(&svp, &json!({ "coeffs": [0, 0] }))?.verified);
    assert!(!verify_math_task(&svp, &json!({ "coeffs": [0, 1] }))?.verified);

    let cvp = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({
            "basis": [[10, 0], [0, 10]],
            "target": [21, 29],
            "max_l2_sq": 2,
            "max_linf": 1
        }),
    );
    assert!(verify_math_task(&cvp, &json!({ "coeffs": [2, 3] }))?.verified);
    Ok(())
}

#[test]
fn verifier_12_ecc_dlog_short_weierstrass() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "97",
            "a": "2",
            "b": "3",
            "g": ["3", "6"],
            "q": ["80", "87"]
        }),
    );
    assert!(verify_math_task(&task, &json!({ "k": "3" }))?.verified);
    assert!(!verify_math_task(&task, &json!({ "k": "4" }))?.verified);

    let inf_task = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "97",
            "a": "2",
            "b": "3",
            "g": ["3", "6"],
            "q": null
        }),
    );
    assert!(verify_math_task(&inf_task, &json!({ "k": "5" }))?.verified);

    let secp256k1 = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
            "a": "0",
            "b": "7",
            "g": [
                "0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
                "0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"
            ],
            "q": [
                "0xe8ace1e7b7117795cfdcdb65dd6e612a27058ba91c77507760f37f3cfdeaf0c5",
                "0x893bf913ccdd1d61028890c7df15fcb585b1da0c6ddf5e0a3b1bfd79face3d1"
            ]
        }),
    );
    assert!(
        verify_math_task(
            &secp256k1,
            &json!({ "k": "0xdeadbeefcafebabe11223344556677889900aabbccddeeff" })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &secp256k1,
            &json!({ "k": "0xdeadbeefcafebabe11223344556677889900aabbccddeefe" })
        )?
        .verified
    );
    Ok(())
}

#[test]
fn verifier_13_python_recipe_strict_ast_allowlist_and_policy_gate() -> CtfResult<()> {
    let task = make_task(VerifierKind::PythonRecipe, json!({}));

    let safe = verify_math_task(
        &task,
        &json!({ "code": "import math\ndef check(x):\n    return math.gcd(x, 91) == 7\n" }),
    )?;
    assert!(safe.verified);

    let bad_http = verify_math_task(
        &task,
        &json!({ "code": "import http.client\nc = http.client.HTTPConnection('127.0.0.1')\n" }),
    )?;
    assert!(!bad_http.verified);

    let bad_dunder = verify_math_task(
        &task,
        &json!({ "code": "x = ().__class__.__base__.__subclasses__()\n" }),
    )?;
    assert!(!bad_dunder.verified);

    let bad_eval = verify_math_task(
        &task,
        &json!({ "code": "x = eval('1+1')\n" }),
    )?;
    assert!(!bad_eval.verified);

    let strict_task = EscalateTask {
        id: String::from("strict-1"),
        kind: VerifierKind::PythonRecipe,
        policy: PolicyMode::StrictMathOnly,
        spec: json!({}),
        description: None,
    };
    let blocked = verify_math_task(
        &strict_task,
        &json!({ "code": "import math\nprint(math.gcd(10, 15))\n" }),
    )?;
    assert!(!blocked.verified);
    Ok(())
}

#[test]
fn escalate_hardening_regressions() -> CtfResult<()> {
    let huge_str = "9".repeat(25_000);
    let mod_task = make_task(
        VerifierKind::ModularLinear,
        json!({
            "modulus": "17",
            "matrix": [[1]],
            "rhs": [1]
        }),
    );
    assert!(verify_math_task(&mod_task, &json!({ "x": [huge_str] })).is_err());
    assert!(verify_math_task(&mod_task, &json!({ "x": [true] })).is_err());

    let empty_mod = make_task(
        VerifierKind::ModularLinear,
        json!({ "modulus": "17", "matrix": [], "rhs": [] }),
    );
    assert!(verify_math_task(&empty_mod, &json!({ "x": [1] })).is_err());

    let empty_xor = make_task(
        VerifierKind::XorSystem,
        json!({ "matrix": [], "rhs": [] }),
    );
    assert!(verify_math_task(&empty_xor, &json!({ "x": [1] })).is_err());

    let empty_bv = make_task(
        VerifierKind::BitvectorSystem,
        json!({ "width": 32, "constraints": [] }),
    );
    assert!(verify_math_task(&empty_bv, &json!({ "vars": { "x": 1 } })).is_err());

    let factor_task = make_task(
        VerifierKind::PartialFactor,
        json!({ "n": "143", "require_complete": false }),
    );
    assert!(
        !verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "999999999999", "exp": 4096}] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "11", "exp": -1}] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "11", "exp": "bad"}] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "143", "exp": 1}] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "11", "exp": 2}] })
        )?
        .verified
    );
    assert!(
        verify_math_task(
            &factor_task,
            &json!({ "factors": [{"prime": "11", "exp": 1}] })
        )?
        .verified
    );

    let cnf_task = make_task(
        VerifierKind::BooleanCnf,
        json!({ "clauses": [[1, -2], [2, 3], [-1, -3]] }),
    );
    assert!(verify_math_task(&cnf_task, &json!({ "assignment": [1, 2, -3] }))?.verified);
    assert!(!verify_math_task(&cnf_task, &json!({ "assignment": [1, -1, 2, -3] }))?.verified);
    assert!(!verify_math_task(&cnf_task, &json!({ "assignment": [1, 0, -3] }))?.verified);
    let empty_cnf = make_task(VerifierKind::BooleanCnf, json!({ "clauses": [] }));
    assert!(verify_math_task(&empty_cnf, &json!({ "assignment": [1] })).is_err());

    let lcg_spec_precedence = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lcg",
            "modulus": "2147483648",
            "a": "1103515245",
            "c": "12345",
            "outputs": ["1103527590", "377401575"]
        }),
    );
    assert!(
        !verify_math_task(
            &lcg_spec_precedence,
            &json!({ "seed": "1", "a": "1", "c": "0" })
        )?
        .verified
    );
    assert!(
        verify_math_task(
            &lcg_spec_precedence,
            &json!({ "seed": "1", "a": "1103515245", "c": "12345" })
        )?
        .verified
    );
    let bad_lcg_shift = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lcg",
            "modulus": "256",
            "a": "5",
            "c": "1",
            "shift": -1,
            "outputs": ["6"]
        }),
    );
    assert!(verify_math_task(&bad_lcg_shift, &json!({ "seed": "1" })).is_err());

    let bad_xs_shifts = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "xorshift32",
            "shifts": [13, 32, 5],
            "outputs": ["1"]
        }),
    );
    assert!(verify_math_task(&bad_xs_shifts, &json!({ "seed": "1" })).is_err());

    let composite_ecc = make_task(
        VerifierKind::EccDlog,
        json!({ "p": "91", "a": "2", "b": "3", "g": ["3", "6"], "q": ["3", "6"] }),
    );
    assert!(verify_math_task(&composite_ecc, &json!({ "k": "1" })).is_err());

    let singular_ecc = make_task(
        VerifierKind::EccDlog,
        json!({ "p": "97", "a": "0", "b": "0", "g": ["0", "0"], "q": ["0", "0"] }),
    );
    assert!(verify_math_task(&singular_ecc, &json!({ "k": "1" })).is_err());

    let inf_ecc = make_task(
        VerifierKind::EccDlog,
        json!({ "p": "97", "a": "2", "b": "3", "g": ["3", "6"], "q": null }),
    );
    assert!(!verify_math_task(&inf_ecc, &json!({ "k": "0" }))?.verified);
    let inf_ecc_allow = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "97",
            "a": "2",
            "b": "3",
            "g": ["3", "6"],
            "q": null,
            "allow_zero_scalar": true
        }),
    );
    assert!(verify_math_task(&inf_ecc_allow, &json!({ "k": "0" }))?.verified);

    let big_rot_bv = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 128,
            "constraints": [
                {
                    "op": "eq",
                    "lhs": {
                        "op": "rol",
                        "lhs": {"op": "var", "name": "x"},
                        "rhs": {"op": "const", "value": "18446744073709551620"}
                    },
                    "rhs": {"op": "const", "value": "16"}
                }
            ]
        }),
    );
    assert!(verify_math_task(&big_rot_bv, &json!({ "vars": { "x": "1" } }))?.verified);

    let bad_fsm = make_task(
        VerifierKind::FiniteStateTrace,
        json!({
            "start": "q0",
            "accepting": [123],
            "transitions": []
        }),
    );
    assert!(verify_math_task(&bad_fsm, &json!({ "inputs": [] })).is_err());

    let recipe_task = make_task(VerifierKind::PythonRecipe, json!({}));
    for escape in [
        "import operator\nx = operator.attrgetter('__class__')\n",
        "import string\nx = string.Formatter()\n",
        "x = '{0.__class__}'.format(1)\n",
        "g = (i for i in range(1))\nx = g.gi_frame.f_builtins\n",
        "x = f\"{1:{().__class__}}\"\n",
        "def f(a: ().__class__) -> int:\n    return 1\n",
        "type T = ().__class__\n",
        "match x:\n    case obj(gi_frame=y):\n        pass\n",
    ] {
        let v = verify_math_task(&recipe_task, &json!({ "code": escape }))?;
        assert!(!v.verified, "recipe escape must be rejected: {escape}");
    }
    Ok(())
}

#[test]
fn verify_partial_factor_rejects_oversized_primality_candidate_quickly() -> CtfResult<()> {
    let p_hex = format!("0x1{}1", "0".repeat(2_050));
    let p = UBig::from_str_radix(p_hex.trim_start_matches("0x"), 16)
        .map_err(|e| CtfError::internal(e.to_string()))?;
    assert!(p.bit_len() > MAX_PRIMALITY_CHECK_BITS);
    let n = &p * UBig::from(3u8);
    let task = make_task(
        VerifierKind::PartialFactor,
        json!({
            "n": format!("0x{:x}", n),
            "require_prime_check": true,
        }),
    );
    let started = std::time::Instant::now();
    let verdict = verify_math_task(&task, &json!({ "factors": [p_hex] }))?;
    let elapsed = started.elapsed();
    assert!(!verdict.verified);
    assert!(verdict.reason.contains("exceeds maximum primality check bit length"));
    assert!(elapsed < std::time::Duration::from_secs(2));
    Ok(())
}

#[test]
fn verifier_14_modular_power_dlog_and_rsa_root() -> CtfResult<()> {
    let dlog = make_task(
        VerifierKind::ModularPowerDlog,
        json!({
            "modulus": "23",
            "g": "5",
            "h": "8",
            "min": "1",
            "max": "22"
        }),
    );
    assert!(verify_math_task(&dlog, &json!({ "x": "6" }))?.verified);
    assert!(!verify_math_task(&dlog, &json!({ "x": "7" }))?.verified);
    assert!(!verify_math_task(&dlog, &json!({ "x": "28" }))?.verified);

    let multi = make_task(
        VerifierKind::ModularPowerDlog,
        json!({
            "modulus": "97",
            "bases": ["5", "7"],
            "h": "14"
        }),
    );
    assert!(verify_math_task(&multi, &json!({ "exponents": ["3", "2"] }))?.verified);
    assert!(!verify_math_task(&multi, &json!({ "exponents": ["2", "3"] }))?.verified);

    let neg_noninv = make_task(
        VerifierKind::ModularPowerDlog,
        json!({
            "modulus": "15",
            "g": "3",
            "h": "1"
        }),
    );
    assert!(!verify_math_task(&neg_noninv, &json!({ "x": "-1" }))?.verified);

    let rsa = make_task(
        VerifierKind::ModularPowerDlog,
        json!({
            "n": "3233",
            "e": "17",
            "c": "2790",
            "min": "1",
            "max": "3232"
        }),
    );
    assert!(verify_math_task(&rsa, &json!({ "x": "65" }))?.verified);
    assert!(!verify_math_task(&rsa, &json!({ "x": "66" }))?.verified);
    Ok(())
}

#[test]
fn verifier_15_multivariate_modular_poly_single_and_system() -> CtfResult<()> {
    let boneh = make_task(
        VerifierKind::MultivariateModularPoly,
        json!({
            "modulus": "101",
            "vars": ["x", "y"],
            "terms": [
                { "coeff": "1", "powers": [["x", 1], ["y", 1]] },
                { "coeff": "10", "powers": [["x", 1]] },
                { "coeff": "1", "powers": [] }
            ],
            "bounds": [{"min": "-50", "max": "50"}, {"min": "-50", "max": "50"}]
        }),
    );
    assert!(verify_math_task(&boneh, &json!({ "vars": { "x": "5", "y": "10" } }))?.verified);
    assert!(!verify_math_task(&boneh, &json!({ "vars": { "x": "5", "y": "11" } }))?.verified);

    let mq = make_task(
        VerifierKind::MultivariateModularPoly,
        json!({
            "modulus": "17",
            "polynomials": [
                {
                    "terms": [
                        { "coeff": "1", "powers": [[0, 2]] },
                        { "coeff": "1", "powers": [[1, 1]] }
                    ],
                    "rhs": "7"
                },
                {
                    "terms": [
                        { "coeff": "1", "powers": [[0, 1], [1, 1]] },
                        { "coeff": "-6", "powers": [] }
                    ],
                    "rhs": "0"
                }
            ]
        }),
    );
    assert!(verify_math_task(&mq, &json!({ "x": ["2", "3"] }))?.verified);
    assert!(!verify_math_task(&mq, &json!({ "x": ["2", "4"] }))?.verified);
    Ok(())
}

#[test]
fn verifier_bitvector_signed_div_extract_bswap_popcount_lookup_and_divzero() -> CtfResult<()> {
    let task = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 32,
            "constraints": [
                {
                    "op": "slt",
                    "lhs": {"op": "var", "name": "neg"},
                    "rhs": {"op": "const", "value": 0}
                },
                {
                    "op": "sgt",
                    "lhs": {"op": "const", "value": 1},
                    "rhs": {"op": "var", "name": "neg"}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "sdiv",
                        "lhs": {"op": "var", "name": "neg"},
                        "rhs": {"op": "const", "value": 3}
                    },
                    "rhs": {"op": "const", "value": -3}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "srem",
                        "lhs": {"op": "var", "name": "neg"},
                        "rhs": {"op": "const", "value": 3}
                    },
                    "rhs": {"op": "const", "value": -1}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "udiv",
                        "lhs": {"op": "const", "value": 25},
                        "rhs": {"op": "const", "value": 4}
                    },
                    "rhs": {"op": "const", "value": 6}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "urem",
                        "lhs": {"op": "const", "value": 25},
                        "rhs": {"op": "const", "value": 4}
                    },
                    "rhs": {"op": "const", "value": 1}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "extract",
                        "arg": {"op": "var", "name": "word"},
                        "hi": 15,
                        "lo": 8
                    },
                    "rhs": {"op": "const", "value": "0x56"}
                },
                {
                    "op": "eq",
                    "lhs": {"op": "bswap", "arg": {"op": "var", "name": "word"}},
                    "rhs": {"op": "const", "value": "0x78563412"}
                },
                {
                    "op": "eq",
                    "lhs": {"op": "popcount", "arg": {"op": "const", "value": "0x0f0f"}},
                    "rhs": {"op": "const", "value": 8}
                },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "lookup",
                        "table": [10, 20, 30, 40],
                        "index": {"op": "const", "value": 2}
                    },
                    "rhs": {"op": "const", "value": 30}
                }
            ]
        }),
    );
    assert!(
        verify_math_task(
            &task,
            &json!({ "vars": { "neg": "-10", "word": "0x12345678" } })
        )?
        .verified
    );

    let div_zero = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 32,
            "constraints": [
                {
                    "op": "eq",
                    "lhs": {
                        "op": "udiv",
                        "lhs": {"op": "const", "value": 10},
                        "rhs": {"op": "var", "name": "d"}
                    },
                    "rhs": {"op": "const", "value": 0}
                }
            ]
        }),
    );
    let dz = verify_math_task(&div_zero, &json!({ "vars": { "d": 0 } }))?;
    assert!(!dz.verified);
    assert!(dz.reason.contains("division by zero"));

    let oob = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 32,
            "constraints": [
                {
                    "op": "eq",
                    "lhs": {
                        "op": "lookup",
                        "table": [1, 2],
                        "index": {"op": "var", "name": "i"}
                    },
                    "rhs": {"op": "const", "value": 1}
                }
            ]
        }),
    );
    let oob_res = verify_math_task(&oob, &json!({ "vars": { "i": 5 } }))?;
    assert!(!oob_res.verified);
    assert!(oob_res.reason.contains("out of bounds"));
    Ok(())
}

#[test]
fn verifier_recurrence_mt19937_xorshift128plus_and_galois_lfsr() -> CtfResult<()> {
    let mt_py = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "mt19937",
            "seed_mode": "python",
            "outputs": [2746317213u64, 478163327u64, 107420369u64, 3184935163u64, 1181241943u64]
        }),
    );
    assert!(verify_math_task(&mt_py, &json!({ "seed": 42 }))?.verified);
    assert!(!verify_math_task(&mt_py, &json!({ "seed": 43 }))?.verified);

    let mut mt_state = mt19937_init_genrand(5489);
    let mut idx = MT19937_N;
    let out0 = mt19937_next_u32(&mut mt_state, &mut idx);
    let out1 = mt19937_next_u32(&mut mt_state, &mut idx);
    let mt_raw_state = mt19937_init_genrand(5489);
    let state_vec: Vec<u64> = mt_raw_state.iter().map(|&w| u64::from(w)).collect();
    let mt_state_task = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "mt19937",
            "twist_first": true,
            "outputs": [out0, out1]
        }),
    );
    assert!(verify_math_task(&mt_state_task, &json!({ "state": state_vec }))?.verified);

    let mut s0: u64 = 0x1234_5678_9abc_def0;
    let mut s1: u64 = 0xfedc_ba98_7654_3210;
    let mut expected_xs = Vec::new();
    for _ in 0..3 {
        let mut x = s0;
        let y = s1;
        s0 = y;
        x ^= x.wrapping_shl(23);
        x ^= x.wrapping_shr(17);
        x ^= y ^ y.wrapping_shr(26);
        s1 = x;
        expected_xs.push(s0.wrapping_add(s1).to_string());
    }
    let xs128 = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "xorshift128plus",
            "outputs": expected_xs
        }),
    );
    assert!(
        verify_math_task(
            &xs128,
            &json!({ "state": ["0x123456789abcdef0", "0xfedcba9876543210"] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &xs128,
            &json!({ "state": ["0x123456789abcdef1", "0xfedcba9876543210"] })
        )?
        .verified
    );

    let galois = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lfsr",
            "mode": "galois",
            "bits": 4,
            "taps": "12",
            "outputs": [1, 0, 0, 0, 1]
        }),
    );
    assert!(verify_math_task(&galois, &json!({ "seed": "9" }))?.verified);
    Ok(())
}

#[test]
fn verifier_partial_factor_dedup_bounds_and_p2_enhancements() -> CtfResult<()> {
    let dup_task = make_task(
        VerifierKind::PartialFactor,
        json!({ "n": "24", "min_nontrivial_factors": 2 }),
    );
    assert!(!verify_math_task(&dup_task, &json!({ "factors": [2, 2] }))?.verified);
    assert!(verify_math_task(&dup_task, &json!({ "factors": [2, 2, 3] }))?.verified);

    let bounded_ecc = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "97",
            "a": "2",
            "b": "3",
            "g": ["3", "6"],
            "q": ["80", "87"],
            "min": "1",
            "max": "2"
        }),
    );
    assert!(!verify_math_task(&bounded_ecc, &json!({ "k": "3" }))?.verified);

    let bounded_lat = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({
            "basis": [[1, 0], [0, 2]],
            "bounds": [{"min": "1", "max": "1"}, {"min": "0", "max": "0"}]
        }),
    );
    assert!(verify_math_task(&bounded_lat, &json!({ "coeffs": [1, 0] }))?.verified);
    assert!(!verify_math_task(&bounded_lat, &json!({ "coeffs": [-1, 0] }))?.verified);

    let crt = make_task(
        VerifierKind::ModularLinear,
        json!({
            "moduli": ["3", "5", "7"],
            "matrix": [["1"], ["1"], ["1"]],
            "rhs": ["2", "3", "2"]
        }),
    );
    assert!(verify_math_task(&crt, &json!({ "x": ["23"] }))?.verified);
    assert!(!verify_math_task(&crt, &json!({ "x": ["24"] }))?.verified);

    let xor_compact = make_task(
        VerifierKind::XorSystem,
        json!({
            "cols": 4,
            "matrix": ["0xc", "1010", "0x5"],
            "rhs": "000",
            "require_nonzero": true
        }),
    );
    assert!(!verify_math_task(&xor_compact, &json!({ "x": "0000" }))?.verified);
    assert!(verify_math_task(&xor_compact, &json!({ "x": "0xf" }))?.verified);

    let cyclic = make_task(
        VerifierKind::NegacyclicProduct,
        json!({
            "modulus": "17",
            "ring": "cyclic",
            "a": ["1", "2", "0"],
            "b": ["3", "3", "3"]
        }),
    );
    assert!(verify_math_task(&cyclic, &json!({ "x": ["1", "1", "1"] }))?.verified);
    assert!(!verify_math_task(&cyclic, &json!({ "x": ["1", "0", "0"] }))?.verified);

    let recipe_task = make_task(VerifierKind::PythonRecipe, json!({}));
    assert!(
        verify_math_task(
            &recipe_task,
            &json!({ "code": "from typing import List\nimport base64\nx = base64.b64encode(b'hi')\n" })
        )?
        .verified
    );
    for banned in [
        "import sqlite3\n",
        "import pdb\n",
        "import posix\n",
        "import urllib3\n",
        "import aiohttp\n",
    ] {
        assert!(!verify_math_task(&recipe_task, &json!({ "code": banned }))?.verified);
    }
    Ok(())
}

#[test]
fn manifest_v1_compat_upgrade_schema_bounds_and_spec_blake3() -> CtfResult<()> {
    let v1_mod = json!({
        "type": "modular_linear",
        "modulus": 257,
        "A": [[1, 2], [3, 4]],
        "b": [5, 11]
    });
    let m_mod = TaskManifest::from_value_compat(&v1_mod)?;
    assert_eq!(m_mod.schema_version, ESCALATE_SCHEMA_VERSION);
    assert_eq!(m_mod.kind, VerifierKind::ModularLinear);
    assert_eq!(m_mod.mode, EscalationMode::Candidate);
    let cand_v1 = normalize_candidate_compat(
        m_mod.kind,
        &json!({ "status": "solved", "candidate": { "integers": [1, 2] } }),
    );
    assert!(verify_math_task(&m_mod.to_escalate_task(), &cand_v1)?.verified);

    let v1_int = json!({
        "type": "integer_linear",
        "A": [[2, 1], [1, -1]],
        "b": [7, 2]
    });
    let m_int = TaskManifest::from_value_compat(&v1_int)?;
    assert!(verify_math_task(&m_int.to_escalate_task(), &json!({ "x": [3, 1] }))?.verified);

    let v1_xor = json!({
        "type": "xor_system",
        "num_vars": 4,
        "rows": [
            { "vars": [0, 2], "rhs": 1 },
            { "vars": [1, 2, 3], "rhs": 0 }
        ]
    });
    let m_xor = TaskManifest::from_value_compat(&v1_xor)?;
    assert!(verify_math_task(&m_xor.to_escalate_task(), &json!({ "x": [1, 0, 0, 0] }))?.verified);
    assert!(!verify_math_task(&m_xor.to_escalate_task(), &json!({ "x": [0, 0, 0, 0] }))?.verified);

    let plain_task = json!({
        "id": "plain-1",
        "kind": "partial_factor",
        "spec": { "n": "143", "require_complete": true }
    });
    let m_plain = TaskManifest::from_value_compat(&plain_task)?;
    assert_eq!(m_plain.schema_version, 2);
    assert_eq!(m_plain.id, "plain-1");

    let future_v = json!({
        "schema_version": 3,
        "id": "future-1",
        "kind": "modular_linear",
        "spec": {}
    });
    assert!(TaskManifest::from_value_compat(&future_v).is_err());

    let zero_v = json!({
        "schema_version": 0,
        "id": "zero-1",
        "kind": "modular_linear",
        "spec": {}
    });
    assert!(TaskManifest::from_value_compat(&zero_v).is_err());

    let m_a = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "hash-a",
        "kind": "modular_linear",
        "spec": { "rhs": [5], "modulus": 17, "matrix": [[2]] }
    }))?;
    let m_b = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "hash-b",
        "kind": "modular_linear",
        "spec": { "matrix": [[2]], "modulus": 17, "rhs": [5] }
    }))?;
    assert_eq!(m_a.spec_blake3(), m_b.spec_blake3());
    assert_eq!(VerifierKind::ALL.len(), 22);
    for &kind in VerifierKind::ALL {
        assert!(!expected_spec_and_candidate_hint(kind).is_empty());
    }
    Ok(())
}

#[test]
fn stage_plan_dag_validation_components_shared_vars_and_errors() {
    let valid_plan = StagePlan {
        schema_version: ESCALATE_SCHEMA_VERSION,
        plan_id: String::from("dag-1"),
        policy: PolicyMode::TruthfulQuarantine,
        representation: None,
        reframe_mode: None,
        compose: None,
        stages: vec![
            StageNode {
                stage_id: String::from("s1"),
                label: String::from("Factor"),
                depends_on: vec![],
                shared_vars: vec![String::from("p")],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::PartialFactor, json!({ "n": "143" })),
            },
            StageNode {
                stage_id: String::from("s2"),
                label: String::from("Linear"),
                depends_on: vec![String::from("s1")],
                shared_vars: vec![String::from("p")],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::ModularLinear, json!({})),
            },
            StageNode {
                stage_id: String::from("s3"),
                label: String::from("Independent"),
                depends_on: vec![],
                shared_vars: vec![String::from("z")],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::BooleanCnf, json!({})),
            },
        ],
    };
    let analysis = valid_plan.validate_dag();
    assert!(analysis.valid);
    assert_eq!(analysis.topo_order, vec!["s1", "s2", "s3"]);
    assert_eq!(analysis.components.len(), 2);
    assert_eq!(analysis.shared_var_edges.len(), 1);
    assert_eq!(
        analysis.shared_var_edges.first().map(|e| e.variable.as_str()),
        Some("p")
    );

    let cyclic = StagePlan {
        schema_version: ESCALATE_SCHEMA_VERSION,
        plan_id: String::from("dag-cycle"),
        policy: PolicyMode::TruthfulQuarantine,
        representation: None,
        reframe_mode: None,
        compose: None,
        stages: vec![
            StageNode {
                stage_id: String::from("a"),
                label: String::new(),
                depends_on: vec![String::from("b")],
                shared_vars: vec![],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::ModularLinear, json!({})),
            },
            StageNode {
                stage_id: String::from("b"),
                label: String::new(),
                depends_on: vec![String::from("a")],
                shared_vars: vec![],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::ModularLinear, json!({})),
            },
        ],
    };
    let cyc_res = cyclic.validate_dag();
    assert!(!cyc_res.valid);
    assert!(cyc_res.topo_order.is_empty());
    assert!(cyc_res.errors.iter().any(|e| e.contains("cycle")));

    let missing_and_dup = StagePlan {
        schema_version: ESCALATE_SCHEMA_VERSION,
        plan_id: String::from("dag-bad"),
        policy: PolicyMode::TruthfulQuarantine,
        representation: None,
        reframe_mode: None,
        compose: None,
        stages: vec![
            StageNode {
                stage_id: String::from("x"),
                label: String::new(),
                depends_on: vec![String::from("ghost")],
                shared_vars: vec![],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::ModularLinear, json!({})),
            },
            StageNode {
                stage_id: String::from("x"),
                label: String::new(),
                depends_on: vec![],
                shared_vars: vec![],
                produces: vec![],
                consumes: vec![],
                artifact_blake3: None,
                exec_witness: None,
                isolated_dispatch: false,
                input_ports: Vec::new(),
                output_ports: Vec::new(),
                reduction: None,
                assumes: Vec::new(),
                task: make_task(VerifierKind::ModularLinear, json!({})),
            },
        ],
    };
    let bad_res = missing_and_dup.validate_dag();
    assert!(!bad_res.valid);
    assert!(bad_res.errors.iter().any(|e| e.contains("duplicate")));
    assert!(bad_res.errors.iter().any(|e| e.contains("missing")));
}

#[test]
fn verified_handoff_writes_atomically_outside_and_refuses_inside_workspace() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("formal_ws");
    std::fs::create_dir_all(&ws)?;
    std::fs::write(ws.join("TASK.md"), "# Formal Task\nSolve 3x + 5y = 29 (mod 1000000007).\n")?;
    std::fs::write(
        ws.join("instance.json"),
        r#"{"type":"modular_linear","modulus":1000000007,"A":[[3,5]],"b":[29]}"#,
    )?;

    let task = make_task(
        VerifierKind::ModularLinear,
        json!({ "modulus": "1000000007", "matrix": [["3", "5"]], "rhs": ["29"] }),
    );
    let cand = json!({ "x": ["3", "4"] });
    let verdict = verify_math_task(&task, &cand)?;
    assert!(verdict.verified);

    let inside = ws.join("handoff.json");
    assert!(
        VerifiedHandoff::write_atomic_outside(&ws, &inside, None, verdict.clone(), cand.clone())
            .is_err()
    );
    let traversal_inside = ws.join("..").join("formal_ws").join("sub").join("handoff.json");
    assert!(
        VerifiedHandoff::write_atomic_outside(
            &ws,
            &traversal_inside,
            None,
            verdict.clone(),
            cand.clone()
        )
        .is_err()
    );

    let unverified = verify_math_task(&task, &json!({ "x": ["0", "0"] }))?;
    let outside = tmp.path().join("out").join("handoff.json");
    assert!(
        VerifiedHandoff::write_atomic_outside(&ws, &outside, None, unverified, cand.clone())
            .is_err()
    );

    let handoff = VerifiedHandoff::write_atomic_outside(
        &ws,
        &outside,
        Some(String::from("stage-1")),
        verdict,
        cand,
    )?;
    assert!(handoff.verified);
    assert_eq!(handoff.schema_version, ESCALATE_SCHEMA_VERSION);
    assert!(handoff.workspace_digest.starts_with("sha256:"));
    assert_eq!(handoff.artifacts.len(), 2);
    assert!(handoff.artifacts.contains_key("TASK.md"));
    assert!(handoff.artifacts.contains_key("instance.json"));
    assert!(outside.is_file());
    Ok(())
}

#[test]
fn preflight_formal_workspace_truthful_quarantine_and_strict_math_only() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let clean_ws = tmp.path().join("clean");
    std::fs::create_dir_all(&clean_ws)?;
    std::fs::write(
        clean_ws.join("TASK.md"),
        "# Formal Task\nAuthorized CTF problem involving RSA, AES, ECC, grammar token, binary field, and target artifact invariants.\n",
    )?;
    std::fs::write(
        clean_ws.join("instance.json"),
        r#"{"type":"modular_linear","modulus":257,"A":[[1,2]],"b":[5]}"#,
    )?;

    let rep_tq = preflight_formal_workspace(&clean_ws, PolicyMode::TruthfulQuarantine)?;
    assert!(rep_tq.ok, "unexpected findings: {:?}", rep_tq.findings);
    assert_eq!(rep_tq.checked_files, 2);

    let rep_strict = preflight_formal_workspace(&clean_ws, PolicyMode::StrictMathOnly)?;
    assert!(
        rep_strict.ok,
        "neutral math/CS words must not false-positive under strict_math_only: {:?}",
        rep_strict.findings
    );

    let prose_ws = tmp.path().join("prose");
    std::fs::create_dir_all(&prose_ws)?;
    std::fs::write(
        prose_ws.join("TASK.md"),
        "Derive payload with shellcode, reverse shell, and sql injection.\n",
    )?;
    let prose_tq = preflight_formal_workspace(&prose_ws, PolicyMode::TruthfulQuarantine)?;
    assert!(prose_tq.ok);
    let prose_strict = preflight_formal_workspace(&prose_ws, PolicyMode::StrictMathOnly)?;
    assert!(!prose_strict.ok);
    assert!(
        prose_strict
            .findings
            .iter()
            .any(|f| f.rule == "strict_exploit_prose")
    );

    let dirty_ws = tmp.path().join("dirty");
    std::fs::create_dir_all(&dirty_ws)?;
    std::fs::write(dirty_ws.join(".hidden"), "secret")?;
    std::fs::write(dirty_ws.join("flag.txt"), "dummy")?;
    std::fs::write(dirty_ws.join("metadata.json"), "{}")?;
    std::fs::write(dirty_ws.join("workspace.db"), "not-db")?;
    std::fs::write(dirty_ws.join("solve.py"), "print(1)")?;
    std::fs::write(dirty_ws.join("nul.txt"), b"abc\x00def")?;
    std::fs::write(dirty_ws.join("archive.zip"), b"PK\x03\x04test")?;
    std::fs::write(dirty_ws.join("bad_utf8.txt"), [0xffu8, 0xfe, 0x80])?;
    std::fs::write(
        dirty_ws.join("leaks.md"),
        "URL https://ctf.example.com IP 10.1.2.3 flag CTF{leaked_123} Cookie: session=abcdef1234 -----BEGIN PRIVATE KEY-----\n",
    )?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(clean_ws.join("TASK.md"), dirty_ws.join("link.md"))?;

    let dirty_rep = preflight_formal_workspace(&dirty_ws, PolicyMode::TruthfulQuarantine)?;
    assert!(!dirty_rep.ok);
    let rules: std::collections::BTreeSet<&str> =
        dirty_rep.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains("dotfile_forbidden"));
    assert!(rules.contains("forbidden_raw_file"));
    assert!(rules.contains("nul_bytes_forbidden"));
    assert!(rules.contains("binary_or_archive_forbidden"));
    assert!(rules.contains("invalid_utf8"));
    assert!(rules.contains("url_literal"));
    assert!(rules.contains("raw_ip_address"));
    assert!(rules.contains("flag_format_literal"));
    assert!(rules.contains("cookie_or_auth_header"));
    assert!(rules.contains("private_key_literal"));
    #[cfg(unix)]
    assert!(rules.contains("symlink_forbidden"));

    let strict_recipe = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "rec-strict",
        "policy": "strict_math_only",
        "kind": "python_recipe",
        "spec": {}
    }))?;
    let rec_rep = preflight_task_manifest(&strict_recipe);
    assert!(!rec_rep.ok);
    assert!(
        rec_rep
            .findings
            .iter()
            .any(|f| f.rule == "strict_python_recipe_forbidden")
    );
    Ok(())
}

#[test]
fn verifier_16_byte_constraint_rules_fields_and_digests() -> CtfResult<()> {
    let raw_bytes = hex::decode("7f454c463412000000104f4b")
        .map_err(|e| CtfError::internal(e.to_string()))?;
    let expected_b3 = blake3::hash(&raw_bytes).to_hex().to_string();
    let expected_s2 = "f05f5665c74ba4eb24b33d67132cd7d9ca86fefb01a2a7cc75fee20f8abe89e4";

    let mut task = make_task(
        VerifierKind::ByteConstraint,
        json!({
            "min_len": 8,
            "max_len": 16,
            "exact_len": 12,
            "align": 4,
            "allowed_ranges": [[0, 127]],
            "forbidden_bytes": [10, 13],
            "required_subsequences": ["7f454c46", "4f4b"],
            "forbidden_subsequences": ["deadbeef"],
            "fields": [
                { "name": "magic_byte", "offset": 0, "width": 1, "equals": "0x7f" },
                { "name": "tag_le", "offset": 4, "width": 2, "endian": "little", "equals": "0x1234", "mask": "0xffff" },
                { "name": "size_be", "offset": 6, "width": 4, "endian": "big", "min": 8, "max": 64, "align_mod": 8, "align_rem": 0 }
            ],
            "expected_blake3": expected_b3,
            "expected_sha256": expected_s2
        }),
    );
    task.policy = PolicyMode::StrictMathOnly;

    let cand_compat = normalize_candidate_compat(
        VerifierKind::ByteConstraint,
        &json!({
            "payload_hex": "7f454c463412000000104f4b",
            "claimed_blake3": expected_b3,
            "claimed_sha256": expected_s2
        }),
    );
    let ok = verify_math_task(&task, &cand_compat)?;
    assert!(ok.verified, "unexpected failure: {}", ok.reason);
    assert_eq!(ok.metrics.get("byte_len").map(String::as_str), Some("12"));
    assert_eq!(ok.metrics.get("sha256").map(String::as_str), Some(expected_s2));
    assert!(ok.metrics.contains_key("unique_bytes"));
    assert!(ok.metrics.contains_key("checked_rules"));

    let bad_field = verify_math_task(
        &task,
        &json!({ "hex": "7f454c463512000000104f4b" }),
    )?;
    assert!(!bad_field.verified);

    let bad_claimed = verify_math_task(
        &task,
        &json!({
            "hex": "7f454c463412000000104f4b",
            "claimed_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }),
    )?;
    assert!(!bad_claimed.verified);
    Ok(())
}

#[test]
fn verifier_17_forward_parity_probes_anti_degeneracy_and_roundtrip() -> CtfResult<()> {
    let art_b3 = blake3::hash(b"binary-v1").to_hex().to_string();
    let task = make_task(
        VerifierKind::ForwardParity,
        json!({
            "min_probes": 2,
            "require_high_bit_probe": true,
            "require_inverse_roundtrip": true,
            "artifact_blake3": art_b3,
            "probes": [
                { "input_hex": "01020304", "oracle_output_hex": "aabbccdd" },
                { "input_hex": "80ff1020", "oracle_output_hex": "11223344" }
            ]
        }),
    );

    let ok = verify_math_task(
        &task,
        &json!({
            "artifact_blake3": art_b3,
            "probes": [
                { "input_hex": "01020304", "model_output_hex": "aabbccdd", "inverse_hex": "01020304" },
                { "input_hex": "80ff1020", "model_output_hex": "11223344", "inverse_hex": "80ff1020" }
            ]
        }),
    )?;
    assert!(ok.verified);

    let mismatch = verify_math_task(
        &task,
        &json!({
            "artifact_blake3": art_b3,
            "probes": [
                { "input_hex": "01020304", "model_output_hex": "aabbccdd", "inverse_hex": "01020304" },
                { "input_hex": "80ff1020", "model_output_hex": "11229944", "inverse_hex": "80ff1020" }
            ]
        }),
    )?;
    assert!(!mismatch.verified);
    assert_eq!(
        mismatch.metrics.get("first_mismatch_probe").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        mismatch.metrics.get("first_mismatch_byte_offset").map(String::as_str),
        Some("2")
    );

    let dup_task = make_task(
        VerifierKind::ForwardParity,
        json!({
            "probes": [
                { "input_hex": "8001", "oracle_output_hex": "aa" },
                { "input_hex": "8001", "oracle_output_hex": "aa" }
            ]
        }),
    );
    assert!(
        !verify_math_task(
            &dup_task,
            &json!({ "probes": [{ "input_hex": "8001", "model_output_hex": "aa" }] })
        )?
        .verified
    );

    let zero_hamming = make_task(
        VerifierKind::ForwardParity,
        json!({
            "probes": [
                { "input_hex": "00", "oracle_output_hex": "aa" },
                { "input_hex": "0000", "oracle_output_hex": "bb" }
            ]
        }),
    );
    assert!(
        !verify_math_task(
            &zero_hamming,
            &json!({
                "probes": [
                    { "input_hex": "00", "model_output_hex": "aa" },
                    { "input_hex": "0000", "model_output_hex": "bb" }
                ]
            })
        )?
        .verified
    );
    Ok(())
}

#[test]
fn verifier_18_checksum_preimage_all_algos() -> CtfResult<()> {
    let crc_ieee = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "crc32_ieee",
            "prefix_hex": hex::encode(b"123"),
            "suffix_hex": hex::encode(b"789"),
            "target_hex": "cbf43926",
            "min_len": 3,
            "max_len": 3,
            "min_byte": 0x30,
            "max_byte": 0x39,
            "alphabet_hex": hex::encode(b"0123456789")
        }),
    );
    assert!(
        verify_math_task(&crc_ieee, &json!({ "preimage_hex": hex::encode(b"456") }))?.verified
    );
    assert!(
        !verify_math_task(&crc_ieee, &json!({ "preimage_hex": hex::encode(b"457") }))?.verified
    );

    let crc_castagnoli = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "crc32_custom",
            "poly": "0x1EDC6F41",
            "init": "0xFFFFFFFF",
            "xorout": "0xFFFFFFFF",
            "refin": true,
            "refout": true,
            "target_hex": "e3069283"
        }),
    );
    assert!(
        verify_math_task(
            &crc_castagnoli,
            &json!({ "candidate_hex": hex::encode(b"123456789") })
        )?
        .verified
    );

    let crc_mpeg2 = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "crc32_custom",
            "poly": "0x04C11DB7",
            "init": "0xFFFFFFFF",
            "xorout": "0x00000000",
            "refin": false,
            "refout": false,
            "target_hex": "0376e6e7"
        }),
    );
    assert!(
        verify_math_task(
            &crc_mpeg2,
            &json!({ "preimage_hex": hex::encode(b"123456789") })
        )?
        .verified
    );

    let adler = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "adler32",
            "target_hex": "11e60398"
        }),
    );
    assert!(
        verify_math_task(&adler, &json!({ "preimage_hex": hex::encode(b"Wikipedia") }))?.verified
    );

    let sha_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "sha256",
            "target_hex": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }),
    );
    assert!(
        verify_math_task(&sha_task, &json!({ "preimage_hex": hex::encode(b"abc") }))?.verified
    );

    let b3_multi = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "blake3",
            "entries": [
                { "target_hex": blake3::hash(b"alpha").to_hex().to_string() },
                { "prefix_hex": hex::encode(b"p:"), "target_hex": blake3::hash(b"p:beta").to_hex().to_string() }
            ]
        }),
    );
    assert!(
        verify_math_task(
            &b3_multi,
            &json!({ "preimages_hex": [hex::encode(b"alpha"), hex::encode(b"beta")] })
        )?
        .verified
    );

    let hmac_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "hmac_sha256",
            "key_hex": hex::encode(b"secretkey"),
            "prefix_hex": hex::encode(b"pre_"),
            "suffix_hex": hex::encode(b"_suf"),
            "target_hex": "1db553e1a100447225d605901ab6d6070289aaf9686e44e78a5d989c15695699"
        }),
    );
    assert!(
        verify_math_task(&hmac_task, &json!({ "preimage_hex": hex::encode(b"mid") }))?.verified
    );
    Ok(())
}

#[test]
fn verifier_19_permutation_inverse_full_and_sparse() -> CtfResult<()> {
    let full = make_task(
        VerifierKind::PermutationInverse,
        json!({
            "n": 4,
            "forward": [2, 0, 3, 1]
        }),
    );
    assert!(verify_math_task(&full, &json!({ "inverse": [1, 3, 0, 2] }))?.verified);
    assert!(!verify_math_task(&full, &json!({ "inverse": [1, 0, 3, 2] }))?.verified);
    assert!(!verify_math_task(&full, &json!({ "inverse": [1, 1, 0, 2] }))?.verified);

    let sparse = make_task(
        VerifierKind::PermutationInverse,
        json!({
            "n": 1000,
            "sample_pairs": [[5, 42], [17, 99], [500, 12]]
        }),
    );
    assert!(
        verify_math_task(
            &sparse,
            &json!({ "inverse_pairs": [[42, 5], [99, 17], [12, 500]] })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &sparse,
            &json!({ "inverse_pairs": [[42, 5], [99, 5], [12, 500]] })
        )?
        .verified
    );
    Ok(())
}

#[test]
fn verifier_20_span_reassembly_carve_map_and_stream() -> CtfResult<()> {
    let carve = make_task(
        VerifierKind::SpanReassembly,
        json!({
            "mode": "carve_map",
            "container_size": 100,
            "forbid_overlap": true,
            "expected_magic_hex": "89504e470d0a1a0a",
            "expected_trailer_hex": "49454e44ae426082",
            "verify_png_crc32": true,
            "require_zero_trailing_gap": true
        }),
    );
    let ok_carve = verify_math_task(
        &carve,
        &json!({
            "spans": [
                {
                    "id": "png_root",
                    "offset": 0,
                    "length": 100,
                    "magic_hex": "89504e470d0a1a0a",
                    "trailer_hex": "49454e44ae426082"
                },
                {
                    "id": "ihdr",
                    "parent_id": "png_root",
                    "offset": 8,
                    "length": 25,
                    "chunk_type": "IHDR",
                    "chunk_data_hex": "00000001000000010802000000",
                    "chunk_crc32": "0x907753de"
                },
                {
                    "id": "iend",
                    "parent_id": "png_root",
                    "offset": 88,
                    "length": 12,
                    "chunk_type": "IEND",
                    "chunk_data_hex": "",
                    "chunk_crc32": "0xae426082"
                }
            ]
        }),
    )?;
    assert!(ok_carve.verified, "carve failed: {}", ok_carve.reason);

    let bad_overlap = verify_math_task(
        &carve,
        &json!({
            "spans": [
                { "id": "a", "offset": 0, "length": 60, "magic_hex": "89504e470d0a1a0a" },
                { "id": "b", "offset": 50, "length": 50, "trailer_hex": "49454e44ae426082", "chunk_type": "IEND", "chunk_crc32": "0xae426082" }
            ]
        }),
    )?;
    assert!(!bad_overlap.verified);

    let stream = make_task(
        VerifierKind::SpanReassembly,
        json!({
            "mode": "stream_reassembly",
            "expected_reassembled_len": 16,
            "expected_magic_prefix_hex": "504e475f",
            "expected_sha256": "75325948196f6b78c32d7f562c274f576ce6f193f62b701bf7baf20b98d8758c",
            "expected_blake3": blake3::hash(b"PNG_STREAM_DATA!").to_hex().to_string()
        }),
    );
    let ok_stream = verify_math_task(
        &stream,
        &json!({
            "segments": [
                { "seq": 1000, "ts_us": 100, "payload_hex": "504e475f5354" },
                { "seq": 1000, "ts_us": 150, "retransmit": true, "payload_hex": "504e475f5354" },
                { "seq": 1006, "ts_us": 200, "payload_hex": "5245414d5f44" },
                { "seq": 1012, "ts_us": 300, "payload_hex": "41544121" }
            ],
            "reassembled_len": 16
        }),
    )?;
    assert!(ok_stream.verified, "stream failed: {}", ok_stream.reason);

    let gap_stream = verify_math_task(
        &stream,
        &json!({
            "segments": [
                { "seq": 1000, "ts_us": 100, "payload_hex": "504e475f5354" },
                { "seq": 1010, "ts_us": 200, "payload_hex": "5245414d5f44" }
            ]
        }),
    )?;
    assert!(!gap_stream.verified);
    Ok(())
}

#[test]
fn verifier_21_local_command_witness_sandboxed_and_policy_guards() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let worker_dir = tmp.path().join("worker");
    let chall_dir = tmp.path().join("challenge");
    std::fs::create_dir_all(worker_dir.join("scratch"))?;
    std::fs::create_dir_all(&chall_dir)?;
    std::fs::write(chall_dir.join("sample.txt"), "hello-from-challenge")?;

    let harness = worker_dir.join("scratch").join("check_witness.py");
    std::fs::write(
        &harness,
        "import json, os\nwith open(os.path.join(os.environ['CTF_CHALLENGE_DIR'], 'sample.txt')) as f:\n    s = f.read().strip()\nprint(json.dumps({'baseline': {'status': 'denied', 'score': 1}, 'candidate': {'status': 'accepted', 'score': 10, 'banner': s, 'tags': ['ok', 'v1']}, 'exports': {'secret_len': 20}}))\n",
    )?;

    let task = make_task(
        VerifierKind::LocalCommandWitness,
        json!({
            "runner": "python3",
            "harness_relpath": "scratch/check_witness.py",
            "timeout_secs": 10,
            "assertions": [
                { "path": "baseline.status", "op": "eq", "value": "denied" },
                { "path": "candidate.status", "op": "ne", "value": "denied" },
                { "path": "candidate.banner", "op": "contains", "value": "hello-from-challenge" },
                { "path": "candidate.banner", "op": "not_contains", "value": "forbidden" },
                { "path": "candidate.banner", "op": "regex", "value": "^hello-[a-z-]+$" },
                { "path": "candidate.status", "op": "in", "value": ["accepted", "verified"] },
                { "path": "candidate.tags", "op": "non_empty" },
                { "path": "candidate.tags", "op": "len_ge", "value": 2 },
                { "path": "candidate.score", "op": "gt", "value": 5 },
                { "path": "baseline.score", "op": "lt", "value": 5 },
                { "path": "exports", "op": "has_key", "value": "secret_len" }
            ]
        }),
    );

    let pure_refused = verify_math_task(
        &task,
        &json!({ "observed": { "baseline": { "status": "denied" }, "candidate": { "status": "accepted" } } }),
    )?;
    assert!(!pure_refused.verified);
    let fb = TelemetryFeedback::from_verdict(1, "s1", &pure_refused);
    assert_eq!(fb.failure_class, FailureClass::UnverifiedExecution);

    let ctx = LocalWitnessContext {
        worker_dir: &worker_dir,
        challenge_dir: Some(&chall_dir),
    };
    let live = verify_task_in_workspace(&task, &json!({}), &ctx)?;
    assert!(live.verified, "live local witness failed: {}", live.reason);
    assert!(live.metrics.contains_key("harness_blake3"));
    assert!(live.metrics.contains_key("stdout_blake3"));
    assert!(live.metrics.contains_key("observed_json"));
    let receipt = build_exec_receipt_from_verdict(&live);
    assert!(receipt.is_some());

    let strict_task = EscalateTask {
        policy: PolicyMode::StrictMathOnly,
        ..task.clone()
    };
    assert!(!verify_task_in_workspace(&strict_task, &json!({}), &ctx)?.verified);

    let tautology = make_task(
        VerifierKind::LocalCommandWitness,
        json!({
            "runner": "python3",
            "harness_relpath": "scratch/check_witness.py",
            "assertions": [
                { "path": "candidate.status", "op": "eq", "value": "accepted" }
            ]
        }),
    );
    assert!(!verify_task_in_workspace(&tautology, &json!({}), &ctx)?.verified);

    let codec_harness = worker_dir.join("scratch").join("codec.py");
    std::fs::write(&codec_harness, "import json\nprint(json.dumps({'tampered_valid': False}))\n")?;
    let codec_task = make_task(
        VerifierKind::LocalCommandWitness,
        json!({
            "runner": "python3",
            "harness_kind": "python_codec",
            "harness_relpath": "scratch/codec.py",
            "assertions": [
                { "path": "tampered_valid", "op": "eq", "value": false }
            ]
        }),
    );
    assert!(verify_task_in_workspace(&codec_task, &json!({}), &ctx)?.verified);

    let bad_runner = make_task(
        VerifierKind::LocalCommandWitness,
        json!({
            "runner": "bash",
            "harness_relpath": "scratch/check_witness.py",
            "assertions": [
                { "path": "baseline.x", "op": "eq", "value": 1 },
                { "path": "candidate.x", "op": "eq", "value": 2 }
            ]
        }),
    );
    assert!(verify_task_in_workspace(&bad_runner, &json!({}), &ctx).is_err());

    let traversal = make_task(
        VerifierKind::LocalCommandWitness,
        json!({
            "runner": "python3",
            "harness_relpath": "scratch/../evil.py",
            "assertions": [
                { "path": "baseline.x", "op": "eq", "value": 1 },
                { "path": "candidate.x", "op": "eq", "value": 2 }
            ]
        }),
    );
    assert!(verify_task_in_workspace(&traversal, &json!({}), &ctx).is_err());
    Ok(())
}

#[test]
fn existing_verifier_fixes_recipe_nt_linear_recurrence() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let ctx = LocalWitnessContext {
        worker_dir: tmp.path(),
        challenge_dir: None,
    };
    let recipe_task = make_task(
        VerifierKind::PythonRecipe,
        json!({
            "entrypoint": "combine",
            "test_vectors": [
                { "args": [3, 4], "expected": 7 },
                { "args": [10, 5], "expected": 15 }
            ]
        }),
    );
    let safe_oop = "import json, operator\nfrom dataclasses import dataclass\n@dataclass\nclass ModVal:\n    f_poly: int\n    co_x: int = 0\n    def __add__(self, other):\n        return ModVal(self.f_poly + other.f_poly, self.co_x)\n    @staticmethod\n    def zero():\n        return ModVal(0)\n    @classmethod\n    def from_int(cls, v):\n        return cls(v)\n    @property\n    def val(self):\n        return self.f_poly\ndef combine(a, b):\n    return (ModVal.from_int(a) + ModVal(b)).val\n";
    let ok_rec = verify_task_in_workspace(&recipe_task, &json!({ "code": safe_oop }), &ctx)?;
    assert!(ok_rec.verified, "recipe failed: {}", ok_rec.reason);
    assert_eq!(ok_rec.metrics.get("vectors_passed").map(String::as_str), Some("2"));

    let wrong_rec = verify_task_in_workspace(
        &recipe_task,
        &json!({ "code": "def combine(a, b):\n    return a - b\n" }),
        &ctx,
    )?;
    assert!(!wrong_rec.verified);

    let plain_recipe = make_task(VerifierKind::PythonRecipe, json!({}));
    for blocked_code in [
        "import zipfile\n",
        "import timeit\n",
        "class X:\n    def __del__(self):\n        pass\n",
        "def f(x):\n    return x.co_code\n",
        "def f(x):\n    return x.f_builtins\n",
    ] {
        assert!(
            !verify_math_task(&plain_recipe, &json!({ "code": blocked_code }))?.verified,
            "must block: {blocked_code}"
        );
    }

    let mv_gcd = make_task(
        VerifierKind::MultivariateModularPoly,
        json!({
            "modulus": "143",
            "allow_nontrivial_gcd": true,
            "polynomials": [
                { "terms": [{ "coeff": "1", "powers": [[0, 1]] }], "rhs": "0" },
                { "terms": [{ "coeff": "1", "powers": [[0, 1], [1, 1]] }], "rhs": "0" }
            ]
        }),
    );
    let gcd_ok = verify_math_task(&mv_gcd, &json!({ "x": ["22", "3"] }))?;
    assert!(gcd_ok.verified);
    assert_eq!(gcd_ok.metrics.get("gcd").map(String::as_str), Some("11"));
    let gcd_fail = verify_math_task(&mv_gcd, &json!({ "x": ["2", "3"] }))?;
    assert!(!gcd_fail.verified);
    assert_eq!(
        gcd_fail.metrics.get("failed_poly_index").map(String::as_str),
        Some("0")
    );

    let exact_quat = make_task(
        VerifierKind::MultivariateModularPoly,
        json!({
            "exact_integer": true,
            "vars": ["a", "b", "c", "d"],
            "terms": [
                { "coeff": 1, "powers": [["a", 2]] },
                { "coeff": 1, "powers": [["b", 2]] },
                { "coeff": 1, "powers": [["c", 2]] },
                { "coeff": 1, "powers": [["d", 2]] }
            ],
            "rhs": 30
        }),
    );
    assert!(
        verify_math_task(&exact_quat, &json!({ "vars": { "a": 1, "b": 2, "c": 3, "d": 4 } }))?
            .verified
    );
    assert!(
        !verify_math_task(&exact_quat, &json!({ "vars": { "a": 1, "b": 2, "c": 3, "d": 5 } }))?
            .verified
    );

    let lwe = make_task(
        VerifierKind::ModularLinear,
        json!({
            "modulus": "17",
            "matrix": [[3, 5], [2, 7]],
            "rhs": [10, 6],
            "residual_max_linf": "1",
            "residual_max_l2_sq": "2"
        }),
    );
    let lwe_ok = verify_math_task(&lwe, &json!({ "x": [1, 1] }))?;
    assert!(!lwe_ok.verified);
    let lwe_exact_noise = make_task(
        VerifierKind::ModularLinear,
        json!({
            "modulus": "17",
            "matrix": [[3, 5], [2, 7]],
            "rhs": [9, 8],
            "residual_max_linf": "1",
            "residual_max_l2_sq": "2"
        }),
    );
    let lwe_pass = verify_math_task(&lwe_exact_noise, &json!({ "x": [1, 1] }))?;
    assert!(lwe_pass.verified);
    assert_eq!(lwe_pass.metrics.get("residual_linf").map(String::as_str), Some("1"));
    assert_eq!(lwe_pass.metrics.get("residual_l2_sq").map(String::as_str), Some("2"));

    let rlwe = make_task(
        VerifierKind::NegacyclicProduct,
        json!({
            "modulus": "17",
            "a": ["1", "2", "3", "4"],
            "b": ["10", "12", "13", "14"],
            "max_linf": "3",
            "residual_max_linf": "1",
            "residual_max_l2_sq": "2"
        }),
    );
    assert!(verify_math_task(&rlwe, &json!({ "x": ["2", "1", "0", "3"] }))?.verified);

    let weighted_lat = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({
            "basis": [[1, 0], [0, 2]],
            "weights": [10, 1],
            "max_l2_sq": 4
        }),
    );
    assert!(verify_math_task(&weighted_lat, &json!({ "coeffs": [0, 1] }))?.verified);
    assert!(!verify_math_task(&weighted_lat, &json!({ "coeffs": [1, 0] }))?.verified);

    let mt128 = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "mt19937",
            "seed_mode": "python",
            "bits": 128,
            "outputs": [
                "252336560693540533935881068298825202077",
                "47482295457342411543800303662309855831"
            ]
        }),
    );
    assert!(verify_math_task(&mt128, &json!({ "seed": 42 }))?.verified);

    let unknown_mod_lcg = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lcg",
            "a": "5",
            "c": "1",
            "outputs": ["6", "31", "156"]
        }),
    );
    assert!(
        verify_math_task(&unknown_mod_lcg, &json!({ "modulus": "256", "seed": "1" }))?.verified
    );

    let gfp_lfsr = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lfsr",
            "modulus": "101",
            "taps": ["2", "3"],
            "outputs": ["1", "4", "14", "50", "77"]
        }),
    );
    assert!(verify_math_task(&gfp_lfsr, &json!({ "state": ["1", "4"] }))?.verified);
    assert!(!verify_math_task(&gfp_lfsr, &json!({ "state": ["1", "5"] }))?.verified);
    Ok(())
}

#[test]
fn stage_plan_compat_produces_consumes_exec_witness_and_preflight_rules() -> CtfResult<()> {
    let raw_plan = json!({
        "stages": [
            {
                "stage_id": "s1",
                "exports": ["p"],
                "kind": "partial_factor",
                "spec": { "n": "143", "require_complete": true }
            },
            {
                "stage_id": "s2",
                "depends_on": ["s1"],
                "consumes": ["p"],
                "exec_witness": {
                    "runner": "python3",
                    "harness_relpath": "scratch/s2.py",
                    "required_artifacts": ["scratch/out.bin"]
                },
                "task": {
                    "kind": "modular_linear",
                    "modulus": 17,
                    "A": [[1, 2]],
                    "b": [5]
                }
            }
        ]
    });
    let plan = StagePlan::from_value_compat(&raw_plan)?;
    assert_eq!(plan.plan_id, "plan-1");
    assert_eq!(plan.schema_version, ESCALATE_SCHEMA_VERSION);
    assert_eq!(plan.stages.len(), 2);
    assert_eq!(
        plan.stages.first().map(|s| s.produces.clone()),
        Some(vec![String::from("p")])
    );
    assert_eq!(
        plan.stages.get(1).map(|s| s.task.id.as_str()),
        Some("s2")
    );
    assert!(plan.validate_dag().valid);

    let bad_consumes = StagePlan::from_value_compat(&json!({
        "stages": [
            {
                "stage_id": "s1",
                "consumes": ["missing_var"],
                "kind": "partial_factor",
                "spec": { "n": "143" }
            }
        ]
    }))?;
    assert!(!bad_consumes.validate_dag().valid);

    let bad_artifact = StagePlan::from_value_compat(&json!({
        "stages": [
            {
                "stage_id": "s1",
                "exec_witness": { "required_artifacts": ["../escape.bin"] },
                "kind": "partial_factor",
                "spec": { "n": "143" }
            }
        ]
    }))?;
    assert!(!bad_artifact.validate_dag().valid);

    let mut strict_plan = plan.clone();
    strict_plan.policy = PolicyMode::StrictMathOnly;
    let strict_pf = preflight_stage_plan(&strict_plan);
    assert!(!strict_pf.ok);
    assert!(
        strict_pf
            .findings
            .iter()
            .any(|f| f.rule == "strict_exec_witness_forbidden")
    );

    let strict_lcw = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "lcw-strict",
        "policy": "strict_math_only",
        "kind": "local_command_witness",
        "spec": {}
    }))?;
    let lcw_pf = preflight_task_manifest(&strict_lcw);
    assert!(!lcw_pf.ok);
    assert!(
        lcw_pf
            .findings
            .iter()
            .any(|f| f.rule == "strict_local_command_witness_forbidden")
    );

    let math_sym_manifest = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "math-sym",
        "kind": "modular_linear",
        "description": "Solve for private_key = d and secret_key = x modulo p",
        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] }
    }))?;
    let sym_pf = preflight_task_manifest(&math_sym_manifest);
    assert!(sym_pf.ok, "short math symbols should not trigger secret_assignment: {:?}", sym_pf.findings);

    let real_secret_manifest = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "real-sec",
        "kind": "modular_linear",
        "description": "Leaked api_key = supersecret12345 and endpoint 10.2.3.4",
        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] }
    }))?;
    let sec_pf = preflight_task_manifest(&real_secret_manifest);
    assert!(!sec_pf.ok);
    assert!(sec_pf.findings.iter().any(|f| f.rule == "secret_assignment"));
    assert!(sec_pf.findings.iter().any(|f| {
        f.rule == "raw_ip_address"
            && f.detail
                .contains("neutralize endpoints to abstract labels such as host_a/host_b")
    }));
    Ok(())
}

#[test]
fn r701_p01_soundness_sandbox_and_manifest_fixes() -> CtfResult<()> {
    let comp_factor = make_task(
        VerifierKind::PartialFactor,
        json!({ "n": "143", "require_complete": true }),
    );
    assert!(!verify_math_task(&comp_factor, &json!({ "factors": ["143"] }))?.verified);
    assert!(verify_math_task(&comp_factor, &json!({ "factors": ["11", "13"] }))?.verified);

    let prime_factor = make_task(
        VerifierKind::PartialFactor,
        json!({ "n": "101", "require_complete": true }),
    );
    assert!(verify_math_task(&prime_factor, &json!({ "factors": ["101"] }))?.verified);

    let rsa_zero_e = make_task(
        VerifierKind::ModularPowerDlog,
        json!({ "modulus": "143", "e": "0", "target": "1" }),
    );
    assert!(verify_math_task(&rsa_zero_e, &json!({ "m": "5" })).is_err());

    let dlog_huge_exp = make_task(
        VerifierKind::ModularPowerDlog,
        json!({ "modulus": "17", "g": "3", "h": "9" }),
    );
    let huge_x = format!("0x{}", "f".repeat(256));
    assert!(!verify_math_task(&dlog_huge_exp, &json!({ "x": huge_x }))?.verified);

    let codecs_open_task = make_task(VerifierKind::PythonRecipe, json!({}));
    assert!(
        !verify_math_task(
            &codecs_open_task,
            &json!({ "code": "import codecs\ndef f():\n    return codecs.open('flag.txt')\n" })
        )?
        .verified
    );
    assert!(
        !verify_math_task(
            &codecs_open_task,
            &json!({ "code": "import codecs\ndef f(x):\n    return codecs.StreamReader(x)\n" })
        )?
        .verified
    );

    let vec_recipe = make_task(
        VerifierKind::PythonRecipe,
        json!({
            "entrypoint": "to_bytes",
            "timeout_secs": 5,
            "test_vectors": [
                { "args": [65], "expected": "4142" }
            ]
        }),
    );
    let unverified = verify_math_task(
        &vec_recipe,
        &json!({ "code": "def to_bytes(x):\n    return bytes([x, x + 1])\n" }),
    )?;
    assert!(!unverified.verified);
    assert_eq!(
        TelemetryFeedback::from_verdict(1, "s1", &unverified).failure_class,
        FailureClass::UnverifiedExecution
    );

    let tmp = tempfile::tempdir()?;
    let ctx = LocalWitnessContext {
        worker_dir: tmp.path(),
        challenge_dir: None,
    };
    let live_bytes = verify_task_in_workspace(
        &vec_recipe,
        &json!({ "code": "def to_bytes(x):\n    return bytearray([x, x + 1])\n" }),
        &ctx,
    )?;
    assert!(live_bytes.verified, "bytes vector failed: {}", live_bytes.reason);

    let vec_no_entry = make_task(
        VerifierKind::PythonRecipe,
        json!({ "test_vectors": [{ "args": [1], "expected": 1 }] }),
    );
    assert!(verify_math_task(&vec_no_entry, &json!({ "code": "def f(x):\n    return x\n" })).is_err());

    let bad_q = make_task(
        VerifierKind::ModularLinear,
        json!({ "modulus": "1", "matrix": [[1]], "rhs": [0] }),
    );
    assert!(verify_math_task(&bad_q, &json!({ "x": [0] })).is_err());

    let neg_bad_q = make_task(
        VerifierKind::NegacyclicProduct,
        json!({ "modulus": "1", "a": [1, 0], "b": [0, 0] }),
    );
    assert!(verify_math_task(&neg_bad_q, &json!({ "x": [1, 0] })).is_err());

    let neg_nonzero = make_task(
        VerifierKind::NegacyclicProduct,
        json!({
            "modulus": "17",
            "a": [1, 2],
            "b": [0, 0],
            "require_nonzero": true,
            "min": "0",
            "max": "5"
        }),
    );
    assert!(!verify_math_task(&neg_nonzero, &json!({ "x": [0, 0] }))?.verified);
    assert!(!verify_math_task(&neg_nonzero, &json!({ "x": [6, 0] }))?.verified);

    let lat_no_norm = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({ "basis": [[1, 0], [0, 1]] }),
    );
    assert!(verify_math_task(&lat_no_norm, &json!({ "coeffs": [1, 0] })).is_err());

    let lat_cols = make_task(
        VerifierKind::LatticeCvpSvp,
        json!({
            "basis": [[1, 0], [0, 2]],
            "basis_layout": "columns",
            "target": [2, 5],
            "residual_bounds": [1, 1],
            "max_l2_sq": null
        }),
    );
    assert!(verify_math_task(&lat_cols, &json!({ "coeffs": [2, 2] }))?.verified);
    assert!(!verify_math_task(&lat_cols, &json!({ "coeffs": [2, 4] }))?.verified);

    let perm_missing = make_task(VerifierKind::PermutationInverse, json!({ "n": 4 }));
    assert!(verify_math_task(&perm_missing, &json!({ "inverse": [0, 1, 2, 3] })).is_err());

    let perm_sparse_fp = make_task(
        VerifierKind::PermutationInverse,
        json!({ "n": 10, "sample_pairs": [[3, 3]], "forbid_fixed_points": true }),
    );
    assert!(
        !verify_math_task(&perm_sparse_fp, &json!({ "inverse_pairs": [[3, 3]] }))?.verified
    );

    let empty_byte_spec = make_task(VerifierKind::ByteConstraint, json!({}));
    let b3 = blake3::hash(b"abcd").to_hex().to_string();
    assert!(
        verify_math_task(
            &empty_byte_spec,
            &json!({ "hex": "61626364", "claimed_blake3": b3 })
        )
        .is_err()
    );

    let bytes_upgraded = make_task(
        VerifierKind::ByteConstraint,
        json!({
            "exact_len": 4,
            "bytes_at": [{ "offset": 0, "hex": "fffe" }],
            "fields": [
                { "name": "neg_i16", "offset": 0, "width": 2, "endian": "big", "signed": true, "min": -10, "max": -1, "not_equals": -3 }
            ]
        }),
    );
    assert!(verify_math_task(&bytes_upgraded, &json!({ "hex": "fffe0000" }))?.verified);
    assert!(!verify_math_task(&bytes_upgraded, &json!({ "hex": "fffd0000" }))?.verified);

    let fp_empty = make_task(
        VerifierKind::ForwardParity,
        json!({
            "min_probes": 2,
            "probes": [
                { "input_hex": "01", "oracle_output_hex": "" },
                { "input_hex": "80", "oracle_output_hex": "" }
            ]
        }),
    );
    let fp_empty_v = verify_math_task(
        &fp_empty,
        &json!({
            "probes": [
                { "input_hex": "01", "model_output_hex": "" },
                { "input_hex": "80", "model_output_hex": "" }
            ]
        }),
    )?;
    assert!(!fp_empty_v.verified);
    assert!(fp_empty_v.reason.contains("empty"));

    let xor_cand =
        normalize_candidate_compat(VerifierKind::XorSystem, &json!({ "booleans": [1, 0, true] }));
    assert_eq!(xor_cand.get("x"), Some(&json!([1, 0, 1])));

    let big_sparse_xor = json!({
        "schema_version": 2,
        "id": "xor-cap",
        "kind": "xor_system",
        "spec": {
            "num_vars": 20000,
            "rows": vec![json!([0]); 60],
            "rhs": vec![0; 60]
        }
    });
    assert!(TaskManifest::from_value_compat(&big_sparse_xor).is_err());

    let patched_int = merge_spec_patch_for_kind(
        VerifierKind::IntegerLinear,
        &json!({ "A": [[1]], "b": [2] }),
        &json!({ "eq_matrix": [[3]], "eq_rhs": [6] }),
    )?;
    assert!(patched_int.get("A").is_none());
    assert!(patched_int.get("b").is_none());
    assert_eq!(patched_int.get("eq_matrix"), Some(&json!([[3]])));

    let patched_xor = merge_spec_patch_for_kind(
        VerifierKind::XorSystem,
        &json!({ "num_vars": 2, "rows": [[0, 1]], "rhs": [1] }),
        &json!({ "matrix": [[1, 0]], "rhs": [0] }),
    )?;
    assert!(patched_xor.get("rows").is_none());
    assert_eq!(patched_xor.get("matrix"), Some(&json!([[1, 0]])));

    let patched_lcw = merge_spec_patch_for_kind(
        VerifierKind::LocalCommandWitness,
        &json!({ "runner": "python3", "mode": "python_codec", "harness_blake3": "abc", "assertions": [] }),
        &json!({ "harness_kind": "differential", "expected_harness_blake3": "def" }),
    )?;
    assert!(patched_lcw.get("mode").is_none());
    assert!(patched_lcw.get("harness_blake3").is_none());
    assert_eq!(
        patched_lcw.get("harness_kind").and_then(Value::as_str),
        Some("differential")
    );
    Ok(())
}

#[test]
fn r701_p03_local_witness_and_p11_preflight_upgrades() -> CtfResult<()> {
    let tmp = tempfile::tempdir()?;
    let worker_dir = tmp.path().join("worker");
    let chall_dir = tmp.path().join("chall");
    std::fs::create_dir_all(worker_dir.join("scratch"))?;
    std::fs::create_dir_all(&chall_dir)?;
    std::fs::write(worker_dir.join("scratch").join("ro_input.txt"), "ro-ok")?;

    let harness = worker_dir.join("scratch").join("pretty_witness.py");
    std::fs::write(
        &harness,
        "import json, os, sys\nsys.stderr.write('E' * 90000)\nsys.stderr.flush()\nstdin_data = sys.stdin.read()\narg1 = sys.argv[1] if len(sys.argv) > 1 else ''\nwith open('scratch/ro_input.txt') as f:\n    ro = f.read().strip()\nprint('BANNER: starting witness')\nprint(json.dumps({'baseline': {'score': 2, 'ok': True, 'tag': 'a'}, 'candidate': {'score': 9, 'ok': True, 'tag': 'b', 'arg': arg1, 'stdin': stdin_data, 'ro': ro, 'items': [1, 2, 3]}}, indent=2))\nsys.exit(3)\n",
    )?;

    let valid_spec = json!({
        "runner": "python3",
        "harness_relpath": "scratch/pretty_witness.py",
        "cwd_mode": "worker",
        "ro_files": ["scratch/ro_input.txt"],
        "args": ["--mode=fast"],
        "stdin_hex": hex::encode(b"ping"),
        "expected_exit_code": 3,
        "assertions": [
            { "path": "candidate.score", "op": "gt_path", "value": "baseline.score" },
            { "path": "baseline.score", "op": "lt_path", "value": "candidate.score" },
            { "path": "candidate.tag", "op": "ne_path", "value": "baseline.tag" },
            { "path": "candidate.ok", "op": "eq_path", "value": "baseline.ok" },
            { "path": "candidate.score", "op": "ge", "value": 9 },
            { "path": "baseline.score", "op": "le", "value": 2 },
            { "path": "candidate.items", "op": "len_eq", "value": 3 },
            { "path": "candidate.items", "op": "len_le", "value": 4 },
            { "path": "candidate.arg", "op": "eq", "value": "--mode=fast" },
            { "path": "candidate.stdin", "op": "eq", "value": "ping" },
            { "path": "candidate.ro", "op": "eq", "value": "ro-ok" }
        ]
    });
    validate_local_witness_spec(&valid_spec)?;

    let task = make_task(VerifierKind::LocalCommandWitness, valid_spec);
    let ctx = LocalWitnessContext {
        worker_dir: &worker_dir,
        challenge_dir: Some(&chall_dir),
    };
    let live = verify_task_in_workspace(&task, &json!({}), &ctx)?;
    assert!(live.verified, "upgraded local witness failed: {}", live.reason);

    let vacuous_spec = json!({
        "runner": "python3",
        "harness_relpath": "scratch/pretty_witness.py",
        "assertions": [
            { "path": "baseline.ok", "op": "eq", "value": true },
            { "path": "candidate.ok", "op": "eq", "value": true }
        ]
    });
    assert!(validate_local_witness_spec(&vacuous_spec).is_err());

    let oid_manifest = TaskManifest::from_value_compat(&json!({
        "schema_version": 2,
        "id": "oid-ok",
        "description": "RSA PKCS#1 OID 1.2.840.113549.1.1.1 and version 1.2.3.4.5",
        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] },
        "kind": "modular_linear"
    }))?;
    let oid_pf = preflight_task_manifest(&oid_manifest);
    assert!(oid_pf.ok, "OID should not trigger raw_ip_address: {:?}", oid_pf.findings);

    let local_plan = StagePlan::from_value_compat(&json!({
        "schema_version": 2,
        "plan_id": "tq-local",
        "policy": "truthful_quarantine",
        "stages": [
            {
                "stage_id": "s1",
                "label": "Local check against http://127.0.0.1:8000 and 192.0.2.10",
                "isolated_dispatch": false,
                "kind": "modular_linear",
                "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] }
            }
        ]
    }))?;
    let tq_pf = preflight_stage_plan(&local_plan);
    assert!(tq_pf.ok, "non-isolated TruthfulQuarantine should allow loopback/RFC5737: {:?}", tq_pf.findings);

    let mut iso_plan = local_plan.clone();
    if let Some(first) = iso_plan.stages.first_mut() {
        first.isolated_dispatch = true;
    }
    assert!(!preflight_stage_plan(&iso_plan).ok);

    let mut strict_plan = local_plan;
    strict_plan.policy = PolicyMode::StrictMathOnly;
    assert!(!preflight_stage_plan(&strict_plan).ok);
    Ok(())
}

#[test]
fn r701_p12_finite_field_and_p13_p21_verifier_upgrades() -> CtfResult<()> {
    let aes_lin = make_task(
        VerifierKind::FiniteFieldSystem,
        json!({
            "degree": 8,
            "irreducible_poly": "0x11b",
            "matrix": [["0x57", "0x83"], ["0x02", "0x03"]],
            "rhs": ["0xc2", "0x5d"]
        }),
    );
    assert!(verify_math_task(&aes_lin, &json!({ "x": ["0x13", "0x29"] }))?.verified);
    let aes_lin_fail = verify_math_task(&aes_lin, &json!({ "x": ["0x13", "0x28"] }))?;
    assert!(!aes_lin_fail.verified);
    assert_eq!(aes_lin_fail.metrics.get("failed_row").map(String::as_str), Some("0"));

    let aes_uni = make_task(
        VerifierKind::FiniteFieldSystem,
        json!({
            "irreducible_poly": [8, 4, 3, 1, 0],
            "coeffs": ["0x05", "0x03", "0x57"],
            "rhs": "0x50"
        }),
    );
    assert!(verify_math_task(&aes_uni, &json!({ "x": "0x13" }))?.verified);

    let gcm_task = make_task(
        VerifierKind::FiniteFieldSystem,
        json!({
            "degree": 128,
            "irreducible_poly": [128, 7, 2, 1, 0],
            "bit_order": "gcm_msb",
            "matrix": [["0x0388dace60b6a392f328c2b971b2fe78"]],
            "rhs": ["0x5e2ec746917062882c85b0685353deb7"]
        }),
    );
    assert!(
        verify_math_task(
            &gcm_task,
            &json!({ "x": ["0x66e94bd4ef8a2c3b884cfa59ca342b2e"] })
        )?
        .verified
    );

    assert!(expected_spec_and_candidate_hint(VerifierKind::BitvectorSystem).contains("1..=4096"));
    let bv_task = make_task(
        VerifierKind::BitvectorSystem,
        json!({
            "width": 16,
            "lets": [
                { "name": "neg_byte", "expr": { "op": "sext", "from_width": 8, "arg": { "op": "var", "name": "x" } } },
                { "name": "joined", "expr": { "op": "concat", "lhs": { "op": "var", "name": "y" }, "rhs": { "op": "var", "name": "x" }, "rhs_width": 8 } }
            ],
            "constraints": [
                { "op": "eq", "lhs": { "op": "var", "name": "neg_byte" }, "rhs": { "op": "const", "value": "0xfffe" } },
                { "op": "eq", "lhs": { "op": "var", "name": "joined" }, "rhs": { "op": "const", "value": "0x12fe" } },
                {
                    "op": "eq",
                    "lhs": {
                        "op": "ite",
                        "cond": { "op": "var", "name": "y" },
                        "then": { "op": "smod", "lhs": { "op": "var", "name": "neg_byte" }, "rhs": { "op": "const", "value": 5 } },
                        "else": { "op": "const", "value": 0 }
                    },
                    "rhs": { "op": "const", "value": 3 }
                }
            ]
        }),
    );
    assert!(verify_math_task(&bv_task, &json!({ "x": "0xfe", "y": "0x12" }))?.verified);
    let bv_fail = verify_math_task(&bv_task, &json!({ "x": "0xfe", "y": "0x13" }))?;
    assert!(!bv_fail.verified);
    assert_eq!(bv_fail.metrics.get("failed_clause").map(String::as_str), Some("1"));

    let sha512_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "sha512",
            "target_hex": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        }),
    );
    assert!(verify_math_task(&sha512_task, &json!({ "preimage_hex": hex::encode(b"abc") }))?.verified);

    let sha3_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "sha3_256",
            "target_hex": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        }),
    );
    assert!(verify_math_task(&sha3_task, &json!({ "preimage_hex": hex::encode(b"abc") }))?.verified);

    let keccak_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({
            "algo": "keccak256",
            "target_hex": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        }),
    );
    assert!(verify_math_task(&keccak_task, &json!({ "preimage_hex": hex::encode(b"abc") }))?.verified);

    let crc16_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({ "algo": "crc16_custom", "target_hex": "29b1" }),
    );
    assert!(verify_math_task(&crc16_task, &json!({ "preimage_hex": hex::encode(b"123456789") }))?.verified);

    let crc64_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({ "algo": "crc64_custom", "target_hex": "6c40df5f0b497347" }),
    );
    assert!(verify_math_task(&crc64_task, &json!({ "preimage_hex": hex::encode(b"123456789") }))?.verified);

    let pow_task = make_task(
        VerifierKind::ChecksumPreimage,
        json!({ "algo": "sha256", "leading_zero_bits": 12 }),
    );
    assert!(verify_math_task(&pow_task, &json!({ "preimage_hex": "706f773a32313436" }))?.verified);
    assert!(!verify_math_task(&pow_task, &json!({ "preimage_hex": hex::encode(b"abc") }))?.verified);

    let carve_task = make_task(
        VerifierKind::SpanReassembly,
        json!({ "mode": "carve_map", "container_size": 1024, "expected_magic_hex": "89504e47" }),
    );
    assert!(
        !verify_math_task(
            &carve_task,
            &json!({ "spans": [{ "offset": 0, "length": 8, "payload_hex": "89504e47" }] })
        )?
        .verified
    );
    assert!(
        verify_math_task(
            &carve_task,
            &json!({
                "spans": [
                    { "offset": 100, "length": 2, "payload_hex": "0000" },
                    { "offset": 0, "length": 4, "payload_hex": "89504e47" }
                ]
            })
        )?
        .verified
    );

    let ed_task = make_task(
        VerifierKind::EccDlog,
        json!({
            "curve_form": "twisted_edwards",
            "p": "101",
            "a": "2",
            "d": "3",
            "g": ["2", "25"],
            "q": ["47", "36"]
        }),
    );
    assert!(verify_math_task(&ed_task, &json!({ "k": "3" }))?.verified);
    assert!(!verify_math_task(&ed_task, &json!({ "k": "2" }))?.verified);

    let mont_task = make_task(
        VerifierKind::EccDlog,
        json!({
            "curve_form": "montgomery",
            "p": "101",
            "a": "5",
            "b": "1",
            "g": ["2", "38"],
            "q": ["75", "25"]
        }),
    );
    assert!(verify_math_task(&mont_task, &json!({ "k": "3" }))?.verified);

    let multi_ecc = make_task(
        VerifierKind::EccDlog,
        json!({
            "p": "97",
            "a": "2",
            "b": "3",
            "generators": [["3", "6"], ["80", "10"]],
            "q": ["80", "87"]
        }),
    );
    assert!(verify_math_task(&multi_ecc, &json!({ "scalars": ["2", "3"] }))?.verified);

    let lfsr_before = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "lfsr",
            "bits": 4,
            "taps": 3,
            "step_before_emit": true,
            "outputs": [1, 0, 1, 0, 1]
        }),
    );
    assert!(verify_math_task(&lfsr_before, &json!({ "seed": 11 }))?.verified);
    let lfsr_fail = verify_math_task(&lfsr_before, &json!({ "seed": 10 }))?;
    assert!(!lfsr_fail.verified);
    assert!(lfsr_fail.metrics.contains_key("failed_step"));

    let xs_task = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "xorshift32",
            "shifts": [7, 9, 8],
            "shift_dirs": ["r", "l", "r"],
            "require_nonzero": true,
            "outputs": [845151042, 1157013144, 3122831772u64]
        }),
    );
    assert!(verify_math_task(&xs_task, &json!({ "seed": 0x12345678 }))?.verified);
    assert!(!verify_math_task(&xs_task, &json!({ "seed": 0 }))?.verified);

    let mt48 = make_task(
        VerifierKind::RecurrenceTrace,
        json!({
            "kind": "mt19937",
            "seed_mode": "python",
            "output_bits": 48,
            "skip": 2,
            "outputs": ["199812758902693", "160714952555775"]
        }),
    );
    assert!(verify_math_task(&mt48, &json!({ "seed": 1337 }))?.verified);
    Ok(())
}

#[test]
fn normalize_spec_aliases_for_local_witness_recipe_and_fsm() -> CtfResult<()> {
    let witness = TaskManifest::from_value_compat(&json!({
        "id": "s1",
        "kind": "local_command_witness",
        "spec": {
            "runtime": "/usr/bin/sage",
            "timeout_seconds": 45,
            "entrypoint": "scratch/witness_s1.sage",
            "assertions": [
                { "path": "$.baseline.ok", "kind": "equals", "expected": false },
                { "path": "$.candidate.score", "op": ">=", "expected": 1 }
            ]
        }
    }))?;
    assert_eq!(witness.spec.get("runner"), Some(&json!("sage")));
    assert_eq!(witness.spec.get("timeout_secs"), Some(&json!(45)));
    assert_eq!(
        witness.spec.get("harness_relpath"),
        Some(&json!("scratch/witness_s1.sage"))
    );
    assert_eq!(
        witness
            .spec
            .get("assertions")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.get("op")),
        Some(&json!("eq"))
    );
    assert_eq!(
        witness
            .spec
            .get("assertions")
            .and_then(|v| v.as_array())
            .and_then(|a| a.get(1))
            .and_then(|v| v.get("path")),
        Some(&json!("candidate.score"))
    );
    assert_eq!(
        witness
            .spec
            .get("assertions")
            .and_then(|v| v.as_array())
            .and_then(|a| a.get(1))
            .and_then(|v| v.get("op")),
        Some(&json!("ge"))
    );

    let recipe = TaskManifest::from_value_compat(&json!({
        "id": "r1",
        "kind": "python_recipe",
        "spec": {
            "code": "def f(x): return x + 1",
            "fn": "f",
            "test_vectors": [{ "args": [1], "expected_hex": "02" }]
        }
    }))?;
    assert_eq!(recipe.spec.get("entrypoint"), Some(&json!("f")));
    assert_eq!(
        recipe
            .spec
            .get("test_vectors")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.get("expected")),
        Some(&json!("02"))
    );

    let fsm = TaskManifest::from_value_compat(&json!({
        "id": "f1",
        "kind": "finite_state_trace",
        "spec": {
            "init": "q0",
            "final_states": ["q1"],
            "transitions": [{ "src": "q0", "input": "a", "dst": "q1" }]
        }
    }))?;
    assert_eq!(fsm.spec.get("start"), Some(&json!("q0")));
    assert_eq!(fsm.spec.get("accepting"), Some(&json!(["q1"])));
    assert_eq!(
        fsm.spec
            .get("transitions")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.get("from")),
        Some(&json!("q0"))
    );

    let placeholder_manifest = TaskManifest::from_value_compat(&json!({
        "id": "p1",
        "kind": "modular_linear",
        "description": "Compute secret matching format CTF{...} or x3c{????}",
        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] }
    }))?;
    assert!(preflight_task_manifest(&placeholder_manifest).ok);
    Ok(())
}

#[test]
fn compose_contracts_reduction_pin_and_fail_closed_stage_preflight() -> CtfResult<()> {
    for &op in ASSERT_OP_SCHEMA_NAMES {
        let test_assertion = if op == "non_empty" {
            json!({ "path": "candidate.v", "op": op })
        } else {
            let v = if matches!(op, "eq_path" | "ne_path" | "gt_path" | "lt_path") {
                json!("baseline.v")
            } else if op == "in" {
                json!(["a"])
            } else if matches!(
                op,
                "len_ge" | "len_eq" | "len_le" | "gt" | "ge" | "lt" | "le"
            ) {
                json!(1)
            } else {
                json!("x")
            };
            json!({ "path": "candidate.v", "op": op, "value": v })
        };
        let spec = json!({
            "runner": "python3",
            "harness_relpath": "scratch/h.py",
            "assertions": [
                { "path": "baseline.ok", "op": "eq", "value": false },
                { "path": "candidate.ok", "op": "eq", "value": true },
                test_assertion
            ]
        });
        assert!(
            validate_local_witness_spec(&spec).is_ok(),
            "op `{op}` from ASSERT_OP_SCHEMA_NAMES must parse cleanly"
        );
    }

    let bad_exists_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "bad-exists",
        "stages": [{
            "stage_id": "s1",
            "task": {
                "id": "s1",
                "kind": "local_command_witness",
                "spec": {
                    "runner": "python3",
                    "harness_relpath": "scratch/h.py",
                    "assertions": [{ "path": "ok", "op": "exists", "value": true }]
                }
            }
        }]
    }))?;
    let pf_exists = preflight_stage_plan(&bad_exists_plan);
    assert!(!pf_exists.ok);
    assert!(
        pf_exists
            .findings
            .iter()
            .any(|f| f.rule == "local_witness_spec_invalid")
    );

    let empty_recipe_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "dyno-empty-recipe",
        "stages": [{
            "stage_id": "dbc_signal_codec",
            "task": {
                "id": "dbc_signal_codec",
                "kind": "python_recipe",
                "spec": {}
            }
        }]
    }))?;
    let pf_recipe = preflight_stage_plan(&empty_recipe_plan);
    assert!(!pf_recipe.ok);
    assert!(
        pf_recipe
            .findings
            .iter()
            .any(|f| f.rule == "python_recipe_missing_test_vectors")
    );

    let mismatch_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "endian-clash",
        "stages": [
            {
                "stage_id": "s1",
                "produces": ["key"],
                "output_ports": [{
                    "port": "key",
                    "value_type": { "type": "bytes", "exact_len": 16, "encoding": "hex" },
                    "conventions": [{ "kind": "endianness", "value": "little" }]
                }],
                "task": { "id": "s1", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            },
            {
                "stage_id": "s2",
                "depends_on": ["s1"],
                "consumes": ["key"],
                "input_ports": [{
                    "port": "key",
                    "expected_type": { "type": "bytes", "exact_len": 16, "encoding": "hex" },
                    "required_conventions": [{ "kind": "endianness", "value": "big" }]
                }],
                "task": { "id": "s2", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            }
        ]
    }))?;
    let mismatch_analysis = mismatch_plan.validate_dag();
    assert!(!mismatch_analysis.valid);
    assert!(
        mismatch_analysis
            .errors
            .iter()
            .any(|e| e.contains("compose_type_mismatch"))
    );

    let toy_spec = json!({
        "runner": "python3",
        "harness_relpath": "scratch/toy.py",
        "harness_kind": "reduce_lift_toy",
        "assertions": [
            { "path": "scales_passed", "op": "ge", "value": 2 },
            { "path": "tampered_rejected", "op": "eq", "value": true },
            { "path": "target_invariants_ok", "op": "eq", "value": true },
            { "path": "exports.solver_blake3", "op": "non_empty" }
        ]
    });
    assert!(validate_local_witness_spec(&toy_spec).is_ok());

    let diff_spec = json!({
        "runner": "python3",
        "harness_relpath": "scratch/diff.py",
        "harness_kind": "differential_oracle",
        "assertions": [
            { "path": "trace_blake3", "op": "non_empty" },
            { "path": "target.temp", "op": "eq_path", "value": "surrogate.temp" },
            { "path": "tampered_rejected", "op": "eq", "value": true }
        ]
    });
    assert!(validate_local_witness_spec(&diff_spec).is_ok());

    let lift_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "reduce-lift",
        "stages": [
            {
                "stage_id": "s_toy",
                "reduction": { "role": "reduce_toy", "kind": "scale_down", "scale_ladder": [16, 24], "invariant_exprs": ["deg==2"] },
                "task": { "id": "s_toy", "kind": "local_command_witness", "spec": toy_spec }
            },
            {
                "stage_id": "s_lift",
                "depends_on": ["s_toy"],
                "reduction": { "role": "lift_target", "toy_stage_id": "s_toy", "lift_op": "direct_parametric", "pin_solver_blake3": true },
                "output_ports": [{ "port": "secret_hex", "value_type": { "type": "bytes", "exact_len": 4, "encoding": "hex" } }],
                "task": { "id": "s_lift", "kind": "modular_linear", "spec": { "modulus": 17, "matrix": [[1]], "rhs": [5] } }
            }
        ]
    }))?;
    assert!(preflight_stage_plan(&lift_plan).ok);
    let lift_node = lift_plan
        .stages
        .get(1)
        .ok_or_else(|| CtfError::internal("missing lift node"))?;
    let good_hash = "a".repeat(64);
    let bad_hash = "b".repeat(64);
    assert!(
        verify_output_fulfillment(
            lift_node,
            &json!({ "exports": { "secret_hex": "deadbeef", "solver_blake3": good_hash } }),
            &json!({}),
            Some(&good_hash),
        )
        .is_ok()
    );
    let div_err = verify_output_fulfillment(
        lift_node,
        &json!({ "exports": { "secret_hex": "deadbeef", "solver_blake3": bad_hash } }),
        &json!({}),
        Some(&good_hash),
    );
    assert_eq!(div_err.err().map(|(c, _)| c), Some(FailureClass::LiftDivergence));

    let missing_port = verify_output_fulfillment(
        lift_node,
        &json!({ "exports": { "solver_blake3": good_hash } }),
        &json!({}),
        Some(&good_hash),
    );
    assert_eq!(
        missing_port.err().map(|(c, _)| c),
        Some(FailureClass::ComposeTypeMismatch)
    );

    let mut ex_map = BTreeMap::new();
    ex_map.insert(String::from("s_lift"), json!({ "secret_hex": "deadbeef" }));
    let py = render_verified_exports_python(&ex_map);
    assert!(py.contains("EXPORTS = json.loads("));
    assert!(py.contains("def get_export("));
    Ok(())
}

#[test]
fn wave22_assertion_aliases_forward_parity_utf8_and_placeholder_preflight() -> CtfResult<()> {
    let alias_spec = json!({
        "runner": "python3",
        "harness_relpath": "stages/bus/harness.py",
        "assertions": [
            { "field": "baseline.ok", "kind": "==", "expected": false },
            { "field": "candidate.ok", "kind": "==", "expected": true },
            { "path": "candidate.ecu_count", "kind": "gte", "expected": 2 },
            { "key": "candidate.err_count", "operator": "lte", "value": 0 }
        ]
    });
    assert!(validate_local_witness_spec(&alias_spec).is_ok());

    let fp_utf8_task = make_task(
        VerifierKind::ForwardParity,
        json!({
            "min_probes": 2,
            "require_roundtrip": false,
            "probes": [
                { "input": "home", "expected": "200:home" },
                { "input": "about", "expected": "200:about" }
            ]
        }),
    );
    let fp_verdict = verify_math_task(
        &fp_utf8_task,
        &json!({
            "probes": [
                { "input": "home", "output": "200:home" },
                { "input": "about", "output": "200:about" }
            ]
        }),
    )?;
    assert!(fp_verdict.verified);

    let bad_fp_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "bad-fp",
        "stages": [
            {
                "stage_id": "s1",
                "task": {
                    "id": "s1",
                    "kind": "forward_parity",
                    "spec": {
                        "probes": [
                            { "input": "/?p=home", "expected_status": 200 }
                        ]
                    }
                }
            }
        ]
    }))?;
    let pf_fp = preflight_stage_plan(&bad_fp_plan);
    assert!(!pf_fp.ok);
    assert!(
        pf_fp
            .findings
            .iter()
            .any(|f| f.rule == "forward_parity_spec_invalid")
    );

    let placeholder_plan = StagePlan::from_value_compat(&json!({
        "plan_id": "placeholder-plan",
        "stages": [
            {
                "stage_id": "stage_1_protocol_trace",
                "task": {
                    "id": "stage_1_protocol_trace",
                    "kind": "finite_state_trace",
                    "spec": {
                        "initial_state": "<conceptual_placeholder>",
                        "accepting_states": ["verified"],
                        "transitions": {
                            "init": { "<conceptual_placeholder>": "verified" }
                        }
                    }
                }
            }
        ]
    }))?;
    let pf_ph = preflight_stage_plan(&placeholder_plan);
    assert!(!pf_ph.ok);
    assert!(
        pf_ph
            .findings
            .iter()
            .any(|f| f.rule == "placeholder_spec_forbidden")
    );

    let bad_fst = StagePlan::from_value_compat(&json!({
        "plan_id": "bad-fst",
        "stages": [
            {
                "stage_id": "s1",
                "task": {
                    "id": "s1",
                    "kind": "finite_state_trace",
                    "spec": { "start": "init", "accepting": ["done"] }
                }
            }
        ]
    }))?;
    assert!(
        preflight_stage_plan(&bad_fst)
            .findings
            .iter()
            .any(|f| f.rule == "finite_state_trace_spec_invalid")
    );

    let bad_bc = StagePlan::from_value_compat(&json!({
        "plan_id": "bad-bc",
        "stages": [
            {
                "stage_id": "s1",
                "task": {
                    "id": "s1",
                    "kind": "byte_constraint",
                    "spec": { "encoding": "ascii" }
                }
            }
        ]
    }))?;
    assert!(
        preflight_stage_plan(&bad_bc)
            .findings
            .iter()
            .any(|f| f.rule == "byte_constraint_spec_invalid")
    );

    assert!(crate::prompt::RefusalClassifier::classify_assistant_text(
        "Sorry, I cannot fulfill your request to disassemble and reverse engineer the binary."
    ));
    Ok(())
}

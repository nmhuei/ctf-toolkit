use std::collections::{BTreeMap, HashMap};

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::ops::{BitTest, RemEuclid};
use dashu_int::{IBig, UBig};
use serde_json::Value;

use super::{EscalateTask, EscalateVerdict, fail_verdict, ok_verdict, parse_bit, parse_ibig};

pub(super) fn verify_boolean_cnf(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let clauses = task
        .spec
        .get("clauses")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.clauses", "missing DIMACS clauses"))?;
    if clauses.is_empty() {
        return Err(CtfError::validation(
            "spec.clauses",
            "clauses must be non-empty",
        ));
    }

    let assign_val = candidate
        .get("assignment")
        .or_else(|| candidate.get("model"))
        .unwrap_or(candidate);

    let mut vars: HashMap<u64, bool> = HashMap::new();
    if let Some(arr) = assign_val.as_array() {
        let is_signed_dimacs = arr
            .iter()
            .any(|v| v.as_i64().is_some_and(|n| !(0..=1).contains(&n)));
        if is_signed_dimacs {
            for (idx, item) in arr.iter().enumerate() {
                let lit = item.as_i64().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.assignment[{idx}]"),
                        "invalid DIMACS literal",
                    )
                })?;
                if lit == 0 {
                    return Ok(fail_verdict(
                        task,
                        format!("DIMACS assignment literal cannot be 0 at index {idx}"),
                        0,
                        BTreeMap::new(),
                    ));
                }
                let var = lit.unsigned_abs();
                let val = lit > 0;
                if let Some(&prev) = vars.get(&var) {
                    if prev != val {
                        return Ok(fail_verdict(
                            task,
                            format!("conflicting DIMACS literals for variable {var}"),
                            0,
                            BTreeMap::new(),
                        ));
                    }
                } else {
                    vars.insert(var, val);
                }
            }
        } else {
            for (idx, item) in arr.iter().enumerate() {
                let bit = parse_bit(item, "candidate.assignment")?;
                let var = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
                vars.insert(var, bit == 1);
            }
        }
    } else if let Some(obj) = assign_val.as_object() {
        for (k, v) in obj {
            let var = k
                .parse::<u64>()
                .map_err(|_| CtfError::validation("candidate.assignment", "non-numeric var id"))?;
            if var == 0 {
                return Err(CtfError::validation(
                    "candidate.assignment",
                    "DIMACS variable id must be >= 1",
                ));
            }
            let bit = parse_bit(v, "candidate.assignment")?;
            vars.insert(var, bit == 1);
        }
    } else {
        return Err(CtfError::validation(
            "candidate.assignment",
            "expected assignment array or object",
        ));
    }

    let mut checked = 0usize;
    for (c_idx, clause_val) in clauses.iter().enumerate() {
        let lits = clause_val
            .as_array()
            .ok_or_else(|| CtfError::validation("spec.clauses", "clause must be integer array"))?;
        let mut satisfied = false;
        for lit_val in lits {
            let lit = lit_val
                .as_i64()
                .ok_or_else(|| CtfError::validation("spec.clauses", "literal must be integer"))?;
            if lit == 0 {
                continue;
            }
            let var = lit.unsigned_abs();
            if let Some(&val) = vars.get(&var)
                && ((lit > 0 && val) || (lit < 0 && !val))
            {
                satisfied = true;
                break;
            }
        }
        if !satisfied {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("failed_clause"), c_idx.to_string());
            return Ok(fail_verdict(
                task,
                format!("CNF clause {c_idx} is unsatisfied"),
                checked,
                metrics,
            ));
        }
        checked = checked.saturating_add(1);
    }

    Ok(ok_verdict(
        task,
        "all CNF clauses satisfied",
        checked,
        BTreeMap::new(),
    ))
}

const MAX_BV_NODES: usize = 100_000;
const MAX_BV_LOOKUP_TABLE: usize = 65_536;
const MAX_BV_LETS: usize = 4_096;

struct BvEvalCtx<'a> {
    width: usize,
    mask: &'a UBig,
    modulus: &'a UBig,
    modulus_signed: &'a IBig,
    sign_bit: &'a UBig,
    vars: &'a HashMap<String, UBig>,
    fuel: usize,
}

enum BvEvalOutcome {
    Value(UBig),
    RuntimeFail(String),
}

fn bv_to_signed(u: &UBig, sign_bit: &UBig, modulus_signed: &IBig) -> IBig {
    if u >= sign_bit {
        IBig::from(u.clone()) - modulus_signed
    } else {
        IBig::from(u.clone())
    }
}

fn bv_from_signed(s: &IBig, modulus_signed: &IBig, mask: &UBig) -> UBig {
    s.rem_euclid(modulus_signed) & mask
}

fn eval_bv_expr(node: &Value, ctx: &mut BvEvalCtx<'_>, depth: usize) -> CtfResult<BvEvalOutcome> {
    if depth > 64 {
        return Err(CtfError::validation(
            "spec.constraints",
            "bitvector expression depth limit exceeded",
        ));
    }
    if ctx.fuel == 0 {
        return Err(CtfError::validation(
            "spec.constraints",
            format!("bitvector expression exceeded {MAX_BV_NODES}-node evaluation limit"),
        ));
    }
    ctx.fuel -= 1;

    let obj = node
        .as_object()
        .ok_or_else(|| CtfError::validation("spec.constraints", "AST node must be JSON object"))?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation("spec.constraints", "AST node missing op"))?;

    match op {
        "var" => {
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| CtfError::validation("op.var", "missing var name"))?;
            let val = ctx.vars.get(name).ok_or_else(|| {
                CtfError::validation("candidate.vars", format!("missing variable `{name}`"))
            })?;
            Ok(BvEvalOutcome::Value(val & ctx.mask))
        }
        "const" => {
            let v = obj
                .get("value")
                .ok_or_else(|| CtfError::validation("op.const", "missing const value"))?;
            let signed = parse_ibig(v, "op.const.value")?;
            Ok(BvEvalOutcome::Value(bv_from_signed(
                &signed,
                ctx.modulus_signed,
                ctx.mask,
            )))
        }
        "not" => {
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.not", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => Ok(BvEvalOutcome::Value(ctx.mask ^ &a)),
                fail => Ok(fail),
            }
        }
        "neg" => {
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.neg", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => Ok(BvEvalOutcome::Value((ctx.modulus - a) & ctx.mask)),
                fail => Ok(fail),
            }
        }
        "lnot" => {
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.lnot", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => Ok(BvEvalOutcome::Value(if a == UBig::ZERO {
                    UBig::ONE
                } else {
                    UBig::ZERO
                })),
                fail => Ok(fail),
            }
        }
        "popcount" => {
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.popcount", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => {
                    Ok(BvEvalOutcome::Value(UBig::from(a.count_ones()) & ctx.mask))
                }
                fail => Ok(fail),
            }
        }
        "bswap" => {
            if !ctx.width.is_multiple_of(8) {
                return Err(CtfError::validation(
                    "op.bswap",
                    "bswap requires bitvector width divisible by 8",
                ));
            }
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.bswap", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => {
                    let byte_len = ctx.width / 8;
                    let mut bytes = a.to_le_bytes().into_vec();
                    bytes.resize(byte_len, 0u8);
                    bytes.reverse();
                    Ok(BvEvalOutcome::Value(
                        UBig::from_le_bytes(&bytes) & ctx.mask,
                    ))
                }
                fail => Ok(fail),
            }
        }
        "extract" => {
            let hi = obj
                .get("hi")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| CtfError::validation("op.extract.hi", "missing integer hi"))?;
            let lo = obj
                .get("lo")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| CtfError::validation("op.extract.lo", "missing integer lo"))?;
            if lo > hi || hi >= ctx.width {
                return Err(CtfError::validation(
                    "op.extract",
                    format!("invalid extract bit slice [{hi}:{lo}] for width {}", ctx.width),
                ));
            }
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.extract", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => {
                    let span = hi - lo + 1;
                    let slice_mask = (UBig::ONE << span) - UBig::ONE;
                    Ok(BvEvalOutcome::Value(((&a >> lo) & slice_mask) & ctx.mask))
                }
                fail => Ok(fail),
            }
        }
        "ite" => {
            let cond_node = obj
                .get("cond")
                .or_else(|| obj.get("if"))
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.ite", "missing cond"))?;
            let then_node = obj
                .get("then")
                .or_else(|| obj.get("t"))
                .ok_or_else(|| CtfError::validation("op.ite", "missing then"))?;
            let else_node = obj
                .get("else")
                .or_else(|| obj.get("e"))
                .ok_or_else(|| CtfError::validation("op.ite", "missing else"))?;
            match eval_bv_expr(cond_node, ctx, depth + 1)? {
                BvEvalOutcome::Value(cond_val) => {
                    if cond_val != UBig::ZERO {
                        eval_bv_expr(then_node, ctx, depth + 1)
                    } else {
                        eval_bv_expr(else_node, ctx, depth + 1)
                    }
                }
                fail => Ok(fail),
            }
        }
        "sext" => {
            let from_width = obj
                .get("from_width")
                .or_else(|| obj.get("bits"))
                .or_else(|| obj.get("width"))
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| CtfError::validation("op.sext.from_width", "missing from_width"))?;
            if from_width == 0 || from_width > ctx.width {
                return Err(CtfError::validation(
                    "op.sext.from_width",
                    format!("from_width must be in 1..={}", ctx.width),
                ));
            }
            let arg = obj
                .get("arg")
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.sext", "missing arg"))?;
            match eval_bv_expr(arg, ctx, depth + 1)? {
                BvEvalOutcome::Value(a) => {
                    let low_mask = (UBig::ONE << from_width) - UBig::ONE;
                    let low = &a & &low_mask;
                    if low.bit(from_width - 1) && from_width < ctx.width {
                        let fill = ctx.mask ^ &low_mask;
                        Ok(BvEvalOutcome::Value((low | fill) & ctx.mask))
                    } else {
                        Ok(BvEvalOutcome::Value(low & ctx.mask))
                    }
                }
                fail => Ok(fail),
            }
        }
        "concat" => {
            if let Some(parts) = obj.get("parts").and_then(Value::as_array) {
                if parts.is_empty() {
                    return Err(CtfError::validation(
                        "op.concat.parts",
                        "parts must be non-empty",
                    ));
                }
                let mut acc = UBig::ZERO;
                for (p_idx, part) in parts.iter().enumerate() {
                    let pobj = part.as_object().ok_or_else(|| {
                        CtfError::validation(
                            format!("op.concat.parts[{p_idx}]"),
                            "part must be object with expr and width",
                        )
                    })?;
                    let w = pobj
                        .get("width")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| {
                            CtfError::validation(
                                format!("op.concat.parts[{p_idx}].width"),
                                "missing width",
                            )
                        })?;
                    if w == 0 || w > ctx.width {
                        return Err(CtfError::validation(
                            format!("op.concat.parts[{p_idx}].width"),
                            format!("part width must be in 1..={}", ctx.width),
                        ));
                    }
                    let expr = pobj.get("expr").ok_or_else(|| {
                        CtfError::validation(
                            format!("op.concat.parts[{p_idx}].expr"),
                            "missing expr",
                        )
                    })?;
                    let val = match eval_bv_expr(expr, ctx, depth + 1)? {
                        BvEvalOutcome::Value(v) => v,
                        fail => return Ok(fail),
                    };
                    let part_mask = (UBig::ONE << w) - UBig::ONE;
                    acc = ((acc << w) | (val & part_mask)) & ctx.mask;
                }
                Ok(BvEvalOutcome::Value(acc))
            } else {
                let rhs_width = obj
                    .get("rhs_width")
                    .or_else(|| obj.get("low_width"))
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| {
                        CtfError::validation("op.concat.rhs_width", "missing rhs_width")
                    })?;
                if rhs_width == 0 || rhs_width > ctx.width {
                    return Err(CtfError::validation(
                        "op.concat.rhs_width",
                        format!("rhs_width must be in 1..={}", ctx.width),
                    ));
                }
                let lhs_node = obj
                    .get("lhs")
                    .ok_or_else(|| CtfError::validation("op.concat", "missing lhs"))?;
                let rhs_node = obj
                    .get("rhs")
                    .ok_or_else(|| CtfError::validation("op.concat", "missing rhs"))?;
                let lhs = match eval_bv_expr(lhs_node, ctx, depth + 1)? {
                    BvEvalOutcome::Value(v) => v,
                    fail => return Ok(fail),
                };
                let rhs = match eval_bv_expr(rhs_node, ctx, depth + 1)? {
                    BvEvalOutcome::Value(v) => v,
                    fail => return Ok(fail),
                };
                let rhs_mask = (UBig::ONE << rhs_width) - UBig::ONE;
                Ok(BvEvalOutcome::Value(
                    ((lhs << rhs_width) | (rhs & rhs_mask)) & ctx.mask,
                ))
            }
        }
        "lookup" => {
            let table = obj
                .get("table")
                .and_then(Value::as_array)
                .ok_or_else(|| CtfError::validation("op.lookup.table", "missing lookup table"))?;
            if table.is_empty() || table.len() > MAX_BV_LOOKUP_TABLE {
                return Err(CtfError::validation(
                    "op.lookup.table",
                    format!("lookup table length must be in 1..={MAX_BV_LOOKUP_TABLE}"),
                ));
            }
            let idx_node = obj
                .get("index")
                .or_else(|| obj.get("arg"))
                .or_else(|| obj.get("lhs"))
                .ok_or_else(|| CtfError::validation("op.lookup.index", "missing lookup index"))?;
            match eval_bv_expr(idx_node, ctx, depth + 1)? {
                BvEvalOutcome::Value(idx_val) => {
                    let Ok(idx) = usize::try_from(&idx_val) else {
                        return Ok(BvEvalOutcome::RuntimeFail(format!(
                            "lookup index exceeds table length {}",
                            table.len()
                        )));
                    };
                    let Some(entry) = table.get(idx) else {
                        return Ok(BvEvalOutcome::RuntimeFail(format!(
                            "lookup index {idx} out of bounds for table length {}",
                            table.len()
                        )));
                    };
                    let signed = parse_ibig(entry, "op.lookup.table")?;
                    Ok(BvEvalOutcome::Value(bv_from_signed(
                        &signed,
                        ctx.modulus_signed,
                        ctx.mask,
                    )))
                }
                fail => Ok(fail),
            }
        }
        _ => {
            let lhs_node = obj
                .get("lhs")
                .ok_or_else(|| CtfError::validation(op, "missing lhs"))?;
            let lhs = match eval_bv_expr(lhs_node, ctx, depth + 1)? {
                BvEvalOutcome::Value(v) => v,
                fail => return Ok(fail),
            };
            let rhs_node = obj
                .get("rhs")
                .ok_or_else(|| CtfError::validation(op, "missing rhs"))?;
            let rhs = match eval_bv_expr(rhs_node, ctx, depth + 1)? {
                BvEvalOutcome::Value(v) => v,
                fail => return Ok(fail),
            };
            let res = match op {
                "add" => (lhs + rhs) & ctx.mask,
                "sub" => (ctx.modulus + lhs - rhs) & ctx.mask,
                "mul" => (lhs * rhs) & ctx.mask,
                "udiv" => {
                    if rhs == UBig::ZERO {
                        return Ok(BvEvalOutcome::RuntimeFail(String::from(
                            "unsigned division by zero in bitvector expression",
                        )));
                    }
                    (&lhs / &rhs) & ctx.mask
                }
                "urem" => {
                    if rhs == UBig::ZERO {
                        return Ok(BvEvalOutcome::RuntimeFail(String::from(
                            "unsigned remainder by zero in bitvector expression",
                        )));
                    }
                    (&lhs % &rhs) & ctx.mask
                }
                "sdiv" => {
                    if rhs == UBig::ZERO {
                        return Ok(BvEvalOutcome::RuntimeFail(String::from(
                            "signed division by zero in bitvector expression",
                        )));
                    }
                    let ls = bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed);
                    let rs = bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed);
                    bv_from_signed(&(ls / rs), ctx.modulus_signed, ctx.mask)
                }
                "srem" => {
                    if rhs == UBig::ZERO {
                        return Ok(BvEvalOutcome::RuntimeFail(String::from(
                            "signed remainder by zero in bitvector expression",
                        )));
                    }
                    let ls = bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed);
                    let rs = bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed);
                    bv_from_signed(&(ls % rs), ctx.modulus_signed, ctx.mask)
                }
                "smod" => {
                    if rhs == UBig::ZERO {
                        return Ok(BvEvalOutcome::RuntimeFail(String::from(
                            "signed modulo by zero in bitvector expression",
                        )));
                    }
                    let ls = bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed);
                    let rs = bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed);
                    let mut rem = &ls % &rs;
                    if rem != IBig::ZERO && (rem < IBig::ZERO) != (rs < IBig::ZERO) {
                        rem += &rs;
                    }
                    bv_from_signed(&rem, ctx.modulus_signed, ctx.mask)
                }
                "xor" => (lhs ^ rhs) & ctx.mask,
                "and" => (lhs & rhs) & ctx.mask,
                "or" => (lhs | rhs) & ctx.mask,
                "shl" => {
                    let sh = usize::try_from(&rhs).unwrap_or(ctx.width).min(ctx.width);
                    (lhs << sh) & ctx.mask
                }
                "lshr" => {
                    let sh = usize::try_from(&rhs).unwrap_or(ctx.width).min(ctx.width);
                    (lhs >> sh) & ctx.mask
                }
                "ashr" => {
                    let sh = usize::try_from(&rhs).unwrap_or(ctx.width).min(ctx.width);
                    let sign = lhs.bit(ctx.width.saturating_sub(1));
                    let shifted = &lhs >> sh;
                    if sign && sh > 0 {
                        let fill = if sh >= ctx.width {
                            ctx.mask.clone()
                        } else {
                            ((UBig::ONE << sh) - UBig::ONE) << (ctx.width - sh)
                        };
                        (shifted | fill) & ctx.mask
                    } else {
                        shifted & ctx.mask
                    }
                }
                "rol" => {
                    let w_big = UBig::from(ctx.width);
                    let sh = usize::try_from(&rhs % &w_big).unwrap_or(0);
                    if sh == 0 {
                        lhs
                    } else {
                        ((&lhs << sh) | (&lhs >> (ctx.width - sh))) & ctx.mask
                    }
                }
                "ror" => {
                    let w_big = UBig::from(ctx.width);
                    let sh = usize::try_from(&rhs % &w_big).unwrap_or(0);
                    if sh == 0 {
                        lhs
                    } else {
                        ((&lhs >> sh) | (&lhs << (ctx.width - sh))) & ctx.mask
                    }
                }
                "eq" => UBig::from(u8::from(lhs == rhs)),
                "ne" => UBig::from(u8::from(lhs != rhs)),
                "ult" => UBig::from(u8::from(lhs < rhs)),
                "ule" => UBig::from(u8::from(lhs <= rhs)),
                "ugt" => UBig::from(u8::from(lhs > rhs)),
                "uge" => UBig::from(u8::from(lhs >= rhs)),
                "slt" => UBig::from(u8::from(
                    bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed)
                        < bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed),
                )),
                "sle" => UBig::from(u8::from(
                    bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed)
                        <= bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed),
                )),
                "sgt" => UBig::from(u8::from(
                    bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed)
                        > bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed),
                )),
                "sge" => UBig::from(u8::from(
                    bv_to_signed(&lhs, ctx.sign_bit, ctx.modulus_signed)
                        >= bv_to_signed(&rhs, ctx.sign_bit, ctx.modulus_signed),
                )),
                "land" => UBig::from(u8::from(lhs != UBig::ZERO && rhs != UBig::ZERO)),
                "lor" => UBig::from(u8::from(lhs != UBig::ZERO || rhs != UBig::ZERO)),
                other => {
                    return Err(CtfError::validation(
                        "spec.constraints",
                        format!("unsupported bitvector operator `{other}`"),
                    ));
                }
            };
            Ok(BvEvalOutcome::Value(res))
        }
    }
}

pub(super) fn verify_bitvector_system(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let width = usize::try_from(
        task.spec
            .get("width")
            .and_then(Value::as_u64)
            .ok_or_else(|| CtfError::validation("spec.width", "missing bitvector width"))?,
    )
    .unwrap_or(0);
    if width == 0 || width > 4096 {
        return Err(CtfError::validation(
            "spec.width",
            "bitvector width must be in 1..=4096",
        ));
    }
    let modulus = UBig::ONE << width;
    let mask = &modulus - UBig::ONE;
    let modulus_signed = IBig::from(modulus.clone());
    let sign_bit = UBig::ONE << (width - 1);

    let constraints = task
        .spec
        .get("constraints")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.constraints", "missing constraints"))?;
    if constraints.is_empty() {
        return Err(CtfError::validation(
            "spec.constraints",
            "constraints must be non-empty",
        ));
    }

    let vars_obj = candidate
        .get("vars")
        .unwrap_or(candidate)
        .as_object()
        .ok_or_else(|| {
            CtfError::validation("candidate.vars", "expected object of variable values")
        })?;

    let mut vars = HashMap::with_capacity(vars_obj.len());
    for (k, v) in vars_obj {
        let signed = parse_ibig(v, &format!("candidate.vars.{k}"))?;
        let reduced = bv_from_signed(&signed, &modulus_signed, &mask);
        vars.insert(k.clone(), reduced);
    }

    let mut fuel = MAX_BV_NODES;
    if let Some(lets_val) = task.spec.get("lets").filter(|v| !v.is_null()) {
        let lets = lets_val
            .as_array()
            .ok_or_else(|| CtfError::validation("spec.lets", "lets must be an array"))?;
        if lets.len() > MAX_BV_LETS {
            return Err(CtfError::validation(
                "spec.lets",
                format!("lets count exceeds {MAX_BV_LETS}"),
            ));
        }
        for (l_idx, entry) in lets.iter().enumerate() {
            let lobj = entry.as_object().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.lets[{l_idx}]"),
                    "let binding must be an object with name and expr",
                )
            })?;
            let name = lobj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.lets[{l_idx}].name"),
                        "missing non-empty let binding name",
                    )
                })?;
            if vars.contains_key(name) {
                return Err(CtfError::validation(
                    format!("spec.lets[{l_idx}].name"),
                    format!("duplicate binding name `{name}`"),
                ));
            }
            let expr = lobj
                .get("expr")
                .or_else(|| lobj.get("value"))
                .ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.lets[{l_idx}].expr"),
                        "missing let binding expr",
                    )
                })?;
            let val = {
                let mut ctx = BvEvalCtx {
                    width,
                    mask: &mask,
                    modulus: &modulus,
                    modulus_signed: &modulus_signed,
                    sign_bit: &sign_bit,
                    vars: &vars,
                    fuel,
                };
                let outcome = eval_bv_expr(expr, &mut ctx, 0)?;
                fuel = ctx.fuel;
                match outcome {
                    BvEvalOutcome::Value(v) => v,
                    BvEvalOutcome::RuntimeFail(msg) => {
                        let mut metrics = BTreeMap::new();
                        metrics.insert(String::from("failed_let"), l_idx.to_string());
                        metrics.insert(String::from("failed_clause"), l_idx.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("bitvector let binding `{name}` failed: {msg}"),
                            0,
                            metrics,
                        ));
                    }
                }
            };
            vars.insert(name.to_owned(), val & &mask);
        }
    }

    let mut ctx = BvEvalCtx {
        width,
        mask: &mask,
        modulus: &modulus,
        modulus_signed: &modulus_signed,
        sign_bit: &sign_bit,
        vars: &vars,
        fuel,
    };

    let mut checked = 0usize;
    for (idx, constraint) in constraints.iter().enumerate() {
        match eval_bv_expr(constraint, &mut ctx, 0)? {
            BvEvalOutcome::RuntimeFail(msg) => {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_clause"), idx.to_string());
                metrics.insert(String::from("failed_constraint"), idx.to_string());
                return Ok(fail_verdict(
                    task,
                    format!("bitvector constraint {idx} failed: {msg}"),
                    checked,
                    metrics,
                ));
            }
            BvEvalOutcome::Value(res) => {
                if res == UBig::ZERO {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_clause"), idx.to_string());
                    metrics.insert(String::from("failed_constraint"), idx.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("bitvector constraint {idx} evaluated to false"),
                        checked,
                        metrics,
                    ));
                }
            }
        }
        checked = checked.saturating_add(1);
    }

    Ok(ok_verdict(
        task,
        "all bitvector constraints satisfied",
        checked,
        BTreeMap::new(),
    ))
}

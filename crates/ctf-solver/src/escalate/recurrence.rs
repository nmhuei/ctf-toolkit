use std::collections::{BTreeMap, HashMap, HashSet};

use ctf_core::error::{CtfError, CtfResult};
use dashu_int::ops::{BitTest, RemEuclid, UnsignedAbs};
use dashu_int::{IBig, UBig};
use serde_json::Value;

use super::{
    EscalateTask, EscalateVerdict, fail_verdict, ok_verdict, parse_bit, parse_ibig,
    parse_ibig_vec, parse_ubig,
};

pub(crate) fn validate_finite_state_trace_spec(spec: &Value) -> CtfResult<()> {
    let start = spec
        .get("start")
        .or_else(|| spec.get("initial_state"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if start.is_none() {
        return Err(CtfError::validation("spec.start", "missing start state"));
    }
    let accepting_arr = spec
        .get("accepting")
        .or_else(|| spec.get("accept_states"))
        .or_else(|| spec.get("accepting_states"))
        .or_else(|| spec.get("accepted_states"))
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.accepting", "missing accepting states"))?;
    if accepting_arr.is_empty() {
        return Err(CtfError::validation(
            "spec.accepting",
            "accepting states must be non-empty",
        ));
    }
    let transitions_val = spec
        .get("transitions")
        .or_else(|| spec.get("edges"))
        .ok_or_else(|| CtfError::validation("spec.transitions", "missing transitions"))?;
    let has_transitions = match transitions_val {
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => false,
    };
    if !has_transitions {
        return Err(CtfError::validation(
            "spec.transitions",
            "transitions must be a non-empty array or object",
        ));
    }
    Ok(())
}

pub(super) fn verify_finite_state_trace(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let start = task
        .spec
        .get("start")
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation("spec.start", "missing start state"))?;
    let accepting_arr = task
        .spec
        .get("accepting")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.accepting", "missing accepting states"))?;
    if accepting_arr.is_empty() {
        return Err(CtfError::validation(
            "spec.accepting",
            "accepting states must be non-empty",
        ));
    }
    let mut accepting: HashSet<String> = HashSet::with_capacity(accepting_arr.len());
    for (idx, v) in accepting_arr.iter().enumerate() {
        let s = v.as_str().ok_or_else(|| {
            CtfError::validation(
                format!("spec.accepting[{idx}]"),
                "accepting state must be a string",
            )
        })?;
        accepting.insert(s.to_owned());
    }

    let transitions_arr = task
        .spec
        .get("transitions")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.transitions", "missing transitions"))?;

    let mut table: HashMap<(String, String), (String, Option<String>)> = HashMap::new();
    for tr in transitions_arr {
        let from = tr
            .get("from")
            .and_then(Value::as_str)
            .ok_or_else(|| CtfError::validation("spec.transitions.from", "missing from"))?;
        let sym = tr
            .get("symbol")
            .and_then(Value::as_str)
            .ok_or_else(|| CtfError::validation("spec.transitions.symbol", "missing symbol"))?;
        let to = tr
            .get("to")
            .and_then(Value::as_str)
            .ok_or_else(|| CtfError::validation("spec.transitions.to", "missing to"))?;
        let out = match tr.get("output").filter(|v| !v.is_null()) {
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        CtfError::validation(
                            "spec.transitions.output",
                            "transition output must be a string",
                        )
                    })?
                    .to_owned(),
            ),
            None => None,
        };
        table.insert((from.to_owned(), sym.to_owned()), (to.to_owned(), out));
    }

    let inputs_arr = candidate
        .get("inputs")
        .or_else(|| candidate.get("symbols"))
        .or_else(|| candidate.get("trace"))
        .unwrap_or(candidate)
        .as_array()
        .ok_or_else(|| CtfError::validation("candidate.inputs", "expected symbol array"))?;

    if let Some(max_steps) = task.spec.get("max_steps").and_then(Value::as_u64)
        && u64::try_from(inputs_arr.len()).unwrap_or(u64::MAX) > max_steps
    {
        return Ok(fail_verdict(
            task,
            "trace length exceeds max_steps",
            0,
            BTreeMap::new(),
        ));
    }

    let mut current = start.to_owned();
    let mut emitted: Vec<String> = Vec::new();
    let mut steps = 0usize;

    for (idx, sym_val) in inputs_arr.iter().enumerate() {
        let sym = sym_val
            .as_str()
            .ok_or_else(|| CtfError::validation("candidate.inputs", "symbol must be string"))?;
        let Some((next_state, maybe_out)) = table.get(&(current.clone(), sym.to_owned())) else {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("failed_step"), idx.to_string());
            metrics.insert(String::from("state"), current.clone());
            metrics.insert(String::from("symbol"), sym.to_owned());
            return Ok(fail_verdict(
                task,
                format!("invalid transition at step {idx} from `{current}` on `{sym}`"),
                steps,
                metrics,
            ));
        };
        current = next_state.clone();
        if let Some(o) = maybe_out {
            emitted.push(o.clone());
        }
        steps = steps.saturating_add(1);
    }

    if let Some(exp_val) = task.spec.get("expected_output").filter(|v| !v.is_null()) {
        let expected_arr = exp_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.expected_output", "expected_output must be string array")
        })?;
        let mut expected: Vec<String> = Vec::with_capacity(expected_arr.len());
        for (idx, v) in expected_arr.iter().enumerate() {
            let s = v.as_str().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.expected_output[{idx}]"),
                    "expected_output element must be a string",
                )
            })?;
            expected.push(s.to_owned());
        }
        if emitted != expected {
            return Ok(fail_verdict(
                task,
                "finite-state emitted output mismatch",
                steps,
                BTreeMap::new(),
            ));
        }
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("final_state"), current.clone());
    metrics.insert(String::from("steps"), steps.to_string());

    if !accepting.contains(&current) {
        return Ok(fail_verdict(
            task,
            format!("final state `{current}` is not accepting"),
            steps,
            metrics,
        ));
    }

    Ok(ok_verdict(
        task,
        "finite-state trace reached accepting state",
        steps,
        metrics,
    ))
}

pub(super) const MT19937_N: usize = 624;
const MT19937_M: usize = 397;
const MT19937_MATRIX_A: u32 = 0x9908_b0df;
const MT19937_UPPER_MASK: u32 = 0x8000_0000;
const MT19937_LOWER_MASK: u32 = 0x7fff_ffff;

pub(super) fn mt19937_init_genrand(seed: u32) -> [u32; MT19937_N] {
    let mut mt = [0u32; MT19937_N];
    if let Some(first) = mt.first_mut() {
        *first = seed;
    }
    for i in 1..MT19937_N {
        let prev = mt.get(i - 1).copied().unwrap_or(0);
        let i_u32 = u32::try_from(i).unwrap_or(0);
        let next = 1_812_433_253u32
            .wrapping_mul(prev ^ (prev >> 30))
            .wrapping_add(i_u32);
        if let Some(slot) = mt.get_mut(i) {
            *slot = next;
        }
    }
    mt
}

fn mt19937_init_by_array(init_key: &[u32]) -> [u32; MT19937_N] {
    let mut mt = mt19937_init_genrand(19_650_218u32);
    if init_key.is_empty() {
        return mt;
    }
    let mut i: usize = 1;
    let mut j: usize = 0;
    let key_len = init_key.len();
    let mut k = MT19937_N.max(key_len);
    while k > 0 {
        let prev = mt.get(i - 1).copied().unwrap_or(0);
        let cur = mt.get(i).copied().unwrap_or(0);
        let key_j = init_key.get(j).copied().unwrap_or(0);
        let j_u32 = u32::try_from(j).unwrap_or(0);
        let mixed = (cur ^ ((prev ^ (prev >> 30)).wrapping_mul(1_664_525u32)))
            .wrapping_add(key_j)
            .wrapping_add(j_u32);
        if let Some(slot) = mt.get_mut(i) {
            *slot = mixed;
        }
        i += 1;
        j += 1;
        if i >= MT19937_N {
            let last = mt.get(MT19937_N - 1).copied().unwrap_or(0);
            if let Some(first) = mt.first_mut() {
                *first = last;
            }
            i = 1;
        }
        if j >= key_len {
            j = 0;
        }
        k -= 1;
    }
    for _ in 0..(MT19937_N - 1) {
        let prev = mt.get(i - 1).copied().unwrap_or(0);
        let cur = mt.get(i).copied().unwrap_or(0);
        let i_u32 = u32::try_from(i).unwrap_or(0);
        let mixed = (cur ^ ((prev ^ (prev >> 30)).wrapping_mul(1_566_083_941u32)))
            .wrapping_sub(i_u32);
        if let Some(slot) = mt.get_mut(i) {
            *slot = mixed;
        }
        i += 1;
        if i >= MT19937_N {
            let last = mt.get(MT19937_N - 1).copied().unwrap_or(0);
            if let Some(first) = mt.first_mut() {
                *first = last;
            }
            i = 1;
        }
    }
    if let Some(first) = mt.first_mut() {
        *first = 0x8000_0000u32;
    }
    mt
}

fn mt19937_twist(mt: &mut [u32; MT19937_N]) {
    for kk in 0..MT19937_N {
        let a = mt.get(kk).copied().unwrap_or(0);
        let b = mt.get((kk + 1) % MT19937_N).copied().unwrap_or(0);
        let y = (a & MT19937_UPPER_MASK) | (b & MT19937_LOWER_MASK);
        let m_val = mt.get((kk + MT19937_M) % MT19937_N).copied().unwrap_or(0);
        let mag01 = if (y & 1) != 0 { MT19937_MATRIX_A } else { 0 };
        let next = m_val ^ (y >> 1) ^ mag01;
        if let Some(slot) = mt.get_mut(kk) {
            *slot = next;
        }
    }
}

fn mt19937_temper(mut y: u32) -> u32 {
    y ^= y >> 11;
    y ^= (y << 7) & 0x9d2c_5680;
    y ^= (y << 15) & 0xefc6_0000;
    y ^= y >> 18;
    y
}

pub(super) fn mt19937_next_u32(mt: &mut [u32; MT19937_N], index: &mut usize) -> u32 {
    if *index >= MT19937_N {
        mt19937_twist(mt);
        *index = 0;
    }
    let y = mt.get(*index).copied().unwrap_or(0);
    *index += 1;
    mt19937_temper(y)
}

fn parse_u32_word(val: &Value, field: &str) -> CtfResult<u32> {
    let u = parse_ubig(val, field)?;
    u32::try_from(&u).map_err(|_| CtfError::validation(field, "value must fit u32"))
}

fn parse_u64_word(val: &Value, field: &str) -> CtfResult<u64> {
    let u = parse_ubig(val, field)?;
    u64::try_from(&u).map_err(|_| CtfError::validation(field, "value must fit u64"))
}

fn parse_xorshift_shift(val: &Value, max_bit: u64) -> CtfResult<u32> {
    let raw = val
        .as_u64()
        .ok_or_else(|| CtfError::validation("spec.shifts", "xorshift shift must be an integer"))?;
    if raw == 0 || raw > max_bit {
        return Err(CtfError::validation(
            "spec.shifts",
            format!("xorshift shift {raw} must be in 1..={max_bit}"),
        ));
    }
    u32::try_from(raw)
        .map_err(|_| CtfError::validation("spec.shifts", "xorshift shift out of range"))
}

fn parse_xorshift_dir(val: &Value, idx: usize) -> CtfResult<bool> {
    let raw = val.as_str().ok_or_else(|| {
        CtfError::validation(
            format!("spec.shift_dirs[{idx}]"),
            "shift direction must be string (`l`/`left` or `r`/`right`)",
        )
    })?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "l" | "left" | "shl" | "<<" => Ok(true),
        "r" | "right" | "shr" | ">>" => Ok(false),
        other => Err(CtfError::validation(
            format!("spec.shift_dirs[{idx}]"),
            format!("unsupported shift direction `{other}`; expected `l` or `r`"),
        )),
    }
}

fn step_gf2_lfsr(
    state: &mut UBig,
    taps: &UBig,
    mask: &UBig,
    bits: usize,
    mode: &str,
    msb_first: bool,
) {
    let out_bit = if msb_first {
        u8::from(state.bit(bits - 1))
    } else {
        u8::from(state.bit(0))
    };
    if mode == "galois" {
        if msb_first {
            *state = (state.clone() << 1usize) & mask;
        } else {
            *state >>= 1usize;
        }
        if out_bit == 1 {
            *state = (state.clone() ^ taps) & mask;
        }
    } else {
        let feedback_bits = (&*state & taps).count_ones() & 1;
        if msb_first {
            *state = (state.clone() << 1usize) & mask;
            if feedback_bits == 1 {
                *state |= UBig::ONE;
            }
        } else {
            *state >>= 1usize;
            if feedback_bits == 1 {
                *state |= UBig::ONE << (bits - 1);
            }
        }
    }
}

fn step_gfp_lfsr(state: &mut [UBig], taps: &[UBig], p: &UBig, mode: &str, msb_first: bool) {
    let k = state.len();
    if k == 0 {
        return;
    }
    if mode == "galois" {
        let out = if msb_first {
            state.last().cloned().unwrap_or(UBig::ZERO)
        } else {
            state.first().cloned().unwrap_or(UBig::ZERO)
        };
        let mut next = vec![UBig::ZERO; k];
        if msb_first {
            if let (Some(slot), Some(t0)) = (next.first_mut(), taps.first()) {
                *slot = (&out * t0) % p;
            }
            for i in 1..k {
                let prev = state.get(i - 1).cloned().unwrap_or(UBig::ZERO);
                let ti = taps.get(i).cloned().unwrap_or(UBig::ZERO);
                if let Some(slot) = next.get_mut(i) {
                    *slot = (prev + (&out * &ti)) % p;
                }
            }
        } else {
            for i in 0..k.saturating_sub(1) {
                let next_s = state.get(i + 1).cloned().unwrap_or(UBig::ZERO);
                let ti = taps.get(i).cloned().unwrap_or(UBig::ZERO);
                if let Some(slot) = next.get_mut(i) {
                    *slot = (next_s + (&out * &ti)) % p;
                }
            }
            if let (Some(slot), Some(tk)) = (next.last_mut(), taps.last()) {
                *slot = (&out * tk) % p;
            }
        }
        state.clone_from_slice(&next);
    } else {
        let mut fb = UBig::ZERO;
        for (si, ti) in state.iter().zip(taps.iter()) {
            fb = (fb + (si * ti)) % p;
        }
        if msb_first {
            state.rotate_right(1);
            if let Some(first) = state.first_mut() {
                *first = fb;
            }
        } else {
            state.rotate_left(1);
            if let Some(last) = state.last_mut() {
                *last = fb;
            }
        }
    }
}

fn verify_gfp_lfsr(
    task: &EscalateTask,
    candidate: &Value,
    outputs_arr: &[Value],
    p: &UBig,
) -> CtfResult<EscalateVerdict> {
    let p_signed = IBig::from(p.clone());
    let reduce_vec = |raw: Vec<IBig>| -> Vec<UBig> {
        raw.into_iter().map(|v| v.rem_euclid(&p_signed)).collect()
    };

    let taps = match (
        task.spec.get("taps").filter(|v| !v.is_null()),
        candidate.get("taps").filter(|v| !v.is_null()),
    ) {
        (Some(st), Some(ct)) => {
            let spec_taps = reduce_vec(parse_ibig_vec(st, "spec.taps")?);
            let cand_taps = reduce_vec(parse_ibig_vec(ct, "candidate.taps")?);
            if cand_taps != spec_taps {
                return Ok(fail_verdict(
                    task,
                    "candidate GF(p) LFSR taps do not match spec.taps",
                    0,
                    BTreeMap::new(),
                ));
            }
            spec_taps
        }
        (Some(st), None) => reduce_vec(parse_ibig_vec(st, "spec.taps")?),
        (None, Some(ct)) => reduce_vec(parse_ibig_vec(ct, "candidate.taps")?),
        (None, None) => {
            return Err(CtfError::validation(
                "taps",
                "missing GF(p) LFSR taps coefficient array",
            ));
        }
    };

    if taps.is_empty() || taps.len() > 4096 {
        return Err(CtfError::validation(
            "taps",
            "GF(p) LFSR order must be in 1..=4096",
        ));
    }

    if let Some(order_val) = task
        .spec
        .get("order")
        .or_else(|| task.spec.get("degree"))
        .or_else(|| task.spec.get("bits"))
        .filter(|v| !v.is_null())
    {
        let order_u64 = order_val.as_u64().ok_or_else(|| {
            CtfError::validation("spec.order", "GF(p) LFSR order must be a positive integer")
        })?;
        let order = usize::try_from(order_u64).unwrap_or(0);
        if order != taps.len() {
            return Err(CtfError::validation(
                "spec.order",
                format!(
                    "GF(p) LFSR taps length {} does not match order {order}",
                    taps.len()
                ),
            ));
        }
    }

    let mode = task
        .spec
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("fibonacci");
    if !matches!(mode, "fibonacci" | "galois") {
        return Err(CtfError::validation(
            "spec.mode",
            format!("unsupported LFSR mode `{mode}`"),
        ));
    }
    let msb_first = task
        .spec
        .get("msb_first")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let step_before_emit = task
        .spec
        .get("step_before_emit")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let seed_val = candidate
        .get("seed")
        .or_else(|| candidate.get("state"))
        .ok_or_else(|| {
            CtfError::validation("candidate.state", "missing GF(p) LFSR state array")
        })?;
    let mut state = reduce_vec(parse_ibig_vec(seed_val, "candidate.state")?);
    if state.len() != taps.len() {
        return Ok(fail_verdict(
            task,
            format!(
                "GF(p) LFSR state length {} does not match taps order {}",
                state.len(),
                taps.len()
            ),
            0,
            BTreeMap::new(),
        ));
    }

    let mut checked = 0usize;
    for (idx, exp_val) in outputs_arr.iter().enumerate() {
        let expected = parse_ibig(exp_val, "spec.outputs")?.rem_euclid(&p_signed);
        if step_before_emit {
            step_gfp_lfsr(&mut state, &taps, p, mode, msb_first);
        }
        let observed = if msb_first {
            state.last().cloned().unwrap_or(UBig::ZERO)
        } else {
            state.first().cloned().unwrap_or(UBig::ZERO)
        };
        if observed != expected {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("modulus"), p.to_string());
            metrics.insert(String::from("failed_step"), idx.to_string());
            metrics.insert(String::from("observed"), observed.to_string());
            metrics.insert(String::from("expected"), expected.to_string());
            return Ok(fail_verdict(
                task,
                format!("GF(p) LFSR output mismatch at step {idx}"),
                checked,
                metrics,
            ));
        }
        if !step_before_emit {
            step_gfp_lfsr(&mut state, &taps, p, mode, msb_first);
        }
        checked = checked.saturating_add(1);
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("modulus"), p.to_string());
    metrics.insert(String::from("order"), taps.len().to_string());
    metrics.insert(String::from("mode"), mode.to_owned());
    Ok(ok_verdict(
        task,
        "GF(p) LFSR trace verified",
        checked,
        metrics,
    ))
}

pub(super) fn verify_recurrence_trace(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let kind = task
        .spec
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation("spec.kind", "missing recurrence kind"))?;
    let outputs_arr = task
        .spec
        .get("outputs")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.outputs", "missing expected outputs"))?;
    if outputs_arr.is_empty() {
        return Err(CtfError::validation(
            "spec.outputs",
            "outputs must be non-empty",
        ));
    }

    match kind {
        "lcg" => {
            let (m, modulus_from_candidate) = match (
                task.spec.get("modulus").filter(|v| !v.is_null()),
                candidate.get("modulus").filter(|v| !v.is_null()),
            ) {
                (Some(sm), Some(cm)) => {
                    let spec_m = parse_ubig(sm, "spec.modulus")?;
                    let cand_m = parse_ubig(cm, "candidate.modulus")?;
                    if cand_m != spec_m {
                        return Ok(fail_verdict(
                            task,
                            "candidate LCG modulus does not match spec.modulus",
                            0,
                            BTreeMap::new(),
                        ));
                    }
                    (spec_m, false)
                }
                (Some(sm), None) => (parse_ubig(sm, "spec.modulus")?, false),
                (None, Some(cm)) => (parse_ubig(cm, "candidate.modulus")?, true),
                (None, None) => {
                    return Err(CtfError::validation("modulus", "missing LCG modulus"));
                }
            };
            if m == UBig::ZERO {
                return Err(CtfError::validation("modulus", "LCG modulus must be > 0"));
            }
            if modulus_from_candidate && m <= UBig::ONE {
                return Ok(fail_verdict(
                    task,
                    "candidate LCG modulus must be > 1",
                    0,
                    BTreeMap::new(),
                ));
            }
            let a = match (
                task.spec.get("a").filter(|v| !v.is_null()),
                candidate.get("a").filter(|v| !v.is_null()),
            ) {
                (Some(sa), Some(ca)) => {
                    let spec_a = parse_ubig(sa, "spec.a")?;
                    let cand_a = parse_ubig(ca, "candidate.a")?;
                    if cand_a != spec_a {
                        return Ok(fail_verdict(
                            task,
                            "candidate LCG multiplier a does not match spec.a",
                            0,
                            BTreeMap::new(),
                        ));
                    }
                    spec_a
                }
                (Some(sa), None) => parse_ubig(sa, "spec.a")?,
                (None, Some(ca)) => parse_ubig(ca, "candidate.a")?,
                (None, None) => {
                    return Err(CtfError::validation("a", "missing LCG multiplier a"));
                }
            };
            let c = match (
                task.spec.get("c").filter(|v| !v.is_null()),
                candidate.get("c").filter(|v| !v.is_null()),
            ) {
                (Some(sc), Some(cc)) => {
                    let spec_c = parse_ubig(sc, "spec.c")?;
                    let cand_c = parse_ubig(cc, "candidate.c")?;
                    if cand_c != spec_c {
                        return Ok(fail_verdict(
                            task,
                            "candidate LCG increment c does not match spec.c",
                            0,
                            BTreeMap::new(),
                        ));
                    }
                    spec_c
                }
                (Some(sc), None) => parse_ubig(sc, "spec.c")?,
                (None, Some(cc)) => parse_ubig(cc, "candidate.c")?,
                (None, None) => {
                    return Err(CtfError::validation("c", "missing LCG increment c"));
                }
            };
            let mut state = parse_ubig(
                candidate
                    .get("seed")
                    .filter(|v| !v.is_null())
                    .or_else(|| candidate.get("state").filter(|v| !v.is_null()))
                    .ok_or_else(|| CtfError::validation("candidate.seed", "missing LCG seed"))?,
                "candidate.seed",
            )? % &m;
            let shift = match task.spec.get("shift").filter(|v| !v.is_null()) {
                None => 0usize,
                Some(sv) => {
                    let raw = sv.as_u64().ok_or_else(|| {
                        CtfError::validation(
                            "spec.shift",
                            "LCG shift must be a non-negative integer",
                        )
                    })?;
                    let sh = usize::try_from(raw).map_err(|_| {
                        CtfError::validation("spec.shift", "LCG shift out of range")
                    })?;
                    let max_shift = m.bit_len().max(1);
                    if sh > max_shift {
                        return Err(CtfError::validation(
                            "spec.shift",
                            format!("LCG shift {sh} exceeds modulus bit length {max_shift}"),
                        ));
                    }
                    sh
                }
            };
            let mask = match task.spec.get("mask").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_ubig(v, "spec.mask")?),
                None => None,
            };
            let step_before_emit = task
                .spec
                .get("step_before_emit")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let mut checked = 0usize;
            for (idx, exp_val) in outputs_arr.iter().enumerate() {
                let expected = parse_ubig(exp_val, "spec.outputs")?;
                if step_before_emit {
                    state = (&a * &state + &c) % &m;
                }
                let mut observed = &state >> shift;
                if let Some(msk) = &mask {
                    observed &= msk;
                }
                if observed != expected {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_step"), idx.to_string());
                    metrics.insert(String::from("observed"), observed.to_string());
                    metrics.insert(String::from("expected"), expected.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("LCG output mismatch at index {idx}"),
                        checked,
                        metrics,
                    ));
                }
                if !step_before_emit {
                    state = (&a * &state + &c) % &m;
                }
                checked = checked.saturating_add(1);
            }
            Ok(ok_verdict(task, "LCG trace verified", checked, BTreeMap::new()))
        }
        "lfsr" => {
            if let Some(mod_val) = task.spec.get("modulus").filter(|v| !v.is_null()) {
                let p = parse_ubig(mod_val, "spec.modulus")?;
                if p < UBig::from(2u8) {
                    return Err(CtfError::validation(
                        "spec.modulus",
                        "LFSR modulus must be >= 2",
                    ));
                }
                if p > UBig::from(2u8) {
                    return verify_gfp_lfsr(task, candidate, outputs_arr, &p);
                }
            }
            let bits_u64 = task
                .spec
                .get("bits")
                .and_then(Value::as_u64)
                .ok_or_else(|| CtfError::validation("spec.bits", "missing LFSR bit width"))?;
            let bits = usize::try_from(bits_u64).unwrap_or(0);
            if bits == 0 || bits > 4096 {
                return Err(CtfError::validation(
                    "spec.bits",
                    "LFSR bit width must be in 1..=4096",
                ));
            }
            let mask = (UBig::ONE << bits) - UBig::ONE;
            let taps = match (
                task.spec.get("taps").filter(|v| !v.is_null()),
                candidate.get("taps").filter(|v| !v.is_null()),
            ) {
                (Some(st), Some(ct)) => {
                    let spec_taps = parse_ubig(st, "spec.taps")?;
                    let cand_taps = parse_ubig(ct, "candidate.taps")?;
                    if cand_taps != spec_taps {
                        return Ok(fail_verdict(
                            task,
                            "candidate LFSR taps do not match spec.taps",
                            0,
                            BTreeMap::new(),
                        ));
                    }
                    spec_taps
                }
                (Some(st), None) => parse_ubig(st, "spec.taps")?,
                (None, Some(ct)) => parse_ubig(ct, "candidate.taps")?,
                (None, None) => {
                    return Err(CtfError::validation("taps", "missing LFSR taps mask"));
                }
            };
            let mode = task
                .spec
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("fibonacci");
            if !matches!(mode, "fibonacci" | "galois") {
                return Err(CtfError::validation(
                    "spec.mode",
                    format!("unsupported LFSR mode `{mode}`"),
                ));
            }
            let msb_first = task
                .spec
                .get("msb_first")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let step_before_emit = task
                .spec
                .get("step_before_emit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut state = parse_ubig(
                candidate
                    .get("seed")
                    .filter(|v| !v.is_null())
                    .or_else(|| candidate.get("state").filter(|v| !v.is_null()))
                    .ok_or_else(|| CtfError::validation("candidate.seed", "missing LFSR seed"))?,
                "candidate.seed",
            )? & &mask;

            let mut checked = 0usize;
            for (idx, exp_val) in outputs_arr.iter().enumerate() {
                let expected = parse_bit(exp_val, "spec.outputs")?;
                if step_before_emit {
                    step_gf2_lfsr(&mut state, &taps, &mask, bits, mode, msb_first);
                }
                let out_bit = if msb_first {
                    u8::from(state.bit(bits - 1))
                } else {
                    u8::from(state.bit(0))
                };
                if out_bit != expected {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_step"), idx.to_string());
                    metrics.insert(String::from("observed"), out_bit.to_string());
                    metrics.insert(String::from("expected"), expected.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("LFSR bit mismatch at step {idx}"),
                        checked,
                        metrics,
                    ));
                }
                if !step_before_emit {
                    step_gf2_lfsr(&mut state, &taps, &mask, bits, mode, msb_first);
                }
                checked = checked.saturating_add(1);
            }
            Ok(ok_verdict(task, "LFSR trace verified", checked, BTreeMap::new()))
        }
        "mt19937" => {
            let output_bits = match task
                .spec
                .get("bits")
                .or_else(|| task.spec.get("output_bits"))
                .filter(|v| !v.is_null())
            {
                None => 32usize,
                Some(bv) => {
                    let raw = bv.as_u64().ok_or_else(|| {
                        CtfError::validation("spec.bits", "MT19937 bits must be positive integer")
                    })?;
                    let b = usize::try_from(raw).unwrap_or(0);
                    if b == 0 || b > 1024 {
                        return Err(CtfError::validation(
                            "spec.bits",
                            "MT19937 bits must be in 1..=1024",
                        ));
                    }
                    b
                }
            };
            let skip_words = match task.spec.get("skip").filter(|v| !v.is_null()) {
                None => 0usize,
                Some(sv) => {
                    let raw = sv.as_u64().ok_or_else(|| {
                        CtfError::validation("spec.skip", "MT19937 skip must be non-negative integer")
                    })?;
                    let sk = usize::try_from(raw).unwrap_or(usize::MAX);
                    if sk > 1_000_000 {
                        return Err(CtfError::validation(
                            "spec.skip",
                            "MT19937 skip exceeds 1_000_000 word limit",
                        ));
                    }
                    sk
                }
            };
            let twist_first = task
                .spec
                .get("twist_first")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (mut mt, mut index): ([u32; MT19937_N], usize) =
                if let Some(state_val) = candidate.get("state").filter(|v| !v.is_null()) {
                    let arr = state_val.as_array().ok_or_else(|| {
                        CtfError::validation(
                            "candidate.state",
                            "MT19937 state must be a 624-element u32 array",
                        )
                    })?;
                    if arr.len() != MT19937_N {
                        return Ok(fail_verdict(
                            task,
                            format!(
                                "MT19937 state length mismatch: expected {MT19937_N}, got {}",
                                arr.len()
                            ),
                            0,
                            BTreeMap::new(),
                        ));
                    }
                    let mut words = [0u32; MT19937_N];
                    for (i, item) in arr.iter().enumerate() {
                        let w = parse_u32_word(item, &format!("candidate.state[{i}]"))?;
                        if let Some(slot) = words.get_mut(i) {
                            *slot = w;
                        }
                    }
                    let idx = match candidate.get("index").filter(|v| !v.is_null()) {
                        Some(iv) => {
                            let raw = iv.as_u64().ok_or_else(|| {
                                CtfError::validation(
                                    "candidate.index",
                                    "MT19937 index must be an integer in 0..=624",
                                )
                            })?;
                            let parsed = usize::try_from(raw).unwrap_or(usize::MAX);
                            if parsed > MT19937_N {
                                return Ok(fail_verdict(
                                    task,
                                    format!("MT19937 index {parsed} exceeds {MT19937_N}"),
                                    0,
                                    BTreeMap::new(),
                                ));
                            }
                            parsed
                        }
                        None => {
                            if twist_first {
                                MT19937_N
                            } else {
                                0usize
                            }
                        }
                    };
                    (words, idx)
                } else if let Some(seed_val) = candidate.get("seed").filter(|v| !v.is_null()) {
                    let seed_mode = task
                        .spec
                        .get("seed_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("c");
                    let words = if let Some(key_arr) = seed_val.as_array() {
                        let mut key = Vec::with_capacity(key_arr.len());
                        for (i, item) in key_arr.iter().enumerate() {
                            key.push(parse_u32_word(item, &format!("candidate.seed[{i}]"))?);
                        }
                        mt19937_init_by_array(&key)
                    } else if seed_mode == "python" {
                        let seed_big = parse_ibig(seed_val, "candidate.seed")?.unsigned_abs();
                        if seed_big == UBig::ZERO {
                            mt19937_init_by_array(&[0u32])
                        } else {
                            let le_bytes = seed_big.to_le_bytes();
                            let mut key = Vec::with_capacity(le_bytes.len().div_ceil(4));
                            for chunk in le_bytes.chunks(4) {
                                let mut buf = [0u8; 4];
                                for (dst, src) in buf.iter_mut().zip(chunk.iter()) {
                                    *dst = *src;
                                }
                                key.push(u32::from_le_bytes(buf));
                            }
                            mt19937_init_by_array(&key)
                        }
                    } else if seed_mode == "c" {
                        let seed_u32 = parse_u32_word(seed_val, "candidate.seed")?;
                        mt19937_init_genrand(seed_u32)
                    } else {
                        return Err(CtfError::validation(
                            "spec.seed_mode",
                            format!("unsupported MT19937 seed_mode `{seed_mode}`"),
                        ));
                    };
                    (words, MT19937_N)
                } else {
                    return Err(CtfError::validation(
                        "candidate",
                        "MT19937 requires candidate.state (624 u32 words) or candidate.seed",
                    ));
                };

            for _ in 0..skip_words {
                let _ = mt19937_next_u32(&mut mt, &mut index);
            }

            let mut checked = 0usize;
            for (idx, exp_val) in outputs_arr.iter().enumerate() {
                let expected = parse_ubig(exp_val, "spec.outputs")?;
                let observed = if output_bits > 32 {
                    let full_words = output_bits / 32;
                    let rem_bits = output_bits % 32;
                    let mut le_bytes = Vec::with_capacity(full_words.saturating_mul(4));
                    for _ in 0..full_words {
                        let w = mt19937_next_u32(&mut mt, &mut index);
                        le_bytes.extend_from_slice(&w.to_le_bytes());
                    }
                    let mut acc = UBig::from_le_bytes(&le_bytes);
                    if rem_bits > 0 {
                        let w = mt19937_next_u32(&mut mt, &mut index);
                        let shift = u32::try_from(32usize.saturating_sub(rem_bits)).unwrap_or(0);
                        acc |= UBig::from(w >> shift) << full_words.saturating_mul(32);
                    }
                    acc
                } else {
                    let word = mt19937_next_u32(&mut mt, &mut index);
                    let shift = u32::try_from(32usize.saturating_sub(output_bits)).unwrap_or(0);
                    UBig::from(word >> shift)
                };
                if observed != expected {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_step"), idx.to_string());
                    metrics.insert(String::from("observed"), observed.to_string());
                    metrics.insert(String::from("expected"), expected.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("MT19937 output mismatch at index {idx}"),
                        checked,
                        metrics,
                    ));
                }
                checked = checked.saturating_add(1);
            }
            Ok(ok_verdict(
                task,
                "MT19937 trace verified",
                checked,
                BTreeMap::new(),
            ))
        }
        "xorshift128plus" => {
            let (a, b, c) = match task.spec.get("shifts").filter(|v| !v.is_null()) {
                None => (23u32, 17u32, 26u32),
                Some(sv) => {
                    let arr = sv.as_array().ok_or_else(|| {
                        CtfError::validation(
                            "spec.shifts",
                            "xorshift128plus shifts must be a 3-element array",
                        )
                    })?;
                    let (Some(s0), Some(s1), Some(s2)) = (arr.first(), arr.get(1), arr.get(2))
                    else {
                        return Err(CtfError::validation(
                            "spec.shifts",
                            "xorshift128plus shifts must have exactly 3 elements",
                        ));
                    };
                    if arr.len() != 3 {
                        return Err(CtfError::validation(
                            "spec.shifts",
                            "xorshift128plus shifts must have exactly 3 elements",
                        ));
                    }
                    (
                        parse_xorshift_shift(s0, 63)?,
                        parse_xorshift_shift(s1, 63)?,
                        parse_xorshift_shift(s2, 63)?,
                    )
                }
            };
            let output_mode = task
                .spec
                .get("output_mode")
                .and_then(Value::as_str)
                .unwrap_or("add");
            if !matches!(output_mode, "add" | "v8_s0" | "v8_s1") {
                return Err(CtfError::validation(
                    "spec.output_mode",
                    format!("unsupported xorshift128plus output_mode `{output_mode}`"),
                ));
            }
            let shift = match task.spec.get("shift").filter(|v| !v.is_null()) {
                None => 0u32,
                Some(sv) => {
                    let raw = sv.as_u64().ok_or_else(|| {
                        CtfError::validation("spec.shift", "shift must be an integer in 0..=63")
                    })?;
                    if raw > 63 {
                        return Err(CtfError::validation(
                            "spec.shift",
                            "xorshift128plus shift must be in 0..=63",
                        ));
                    }
                    u32::try_from(raw).unwrap_or(0)
                }
            };
            let require_nonzero = task
                .spec
                .get("require_nonzero")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let (mut s0, mut s1) = if let Some(state_arr) = candidate
                .get("state")
                .filter(|v| !v.is_null())
                .and_then(Value::as_array)
            {
                let (Some(v0), Some(v1)) = (state_arr.first(), state_arr.get(1)) else {
                    return Err(CtfError::validation(
                        "candidate.state",
                        "xorshift128plus state must have 2 u64 words",
                    ));
                };
                if state_arr.len() != 2 {
                    return Err(CtfError::validation(
                        "candidate.state",
                        "xorshift128plus state must have exactly 2 u64 words",
                    ));
                }
                (
                    parse_u64_word(v0, "candidate.state[0]")?,
                    parse_u64_word(v1, "candidate.state[1]")?,
                )
            } else {
                let v0 = candidate
                    .get("s0")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| CtfError::validation("candidate.s0", "missing s0 or state"))?;
                let v1 = candidate
                    .get("s1")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| CtfError::validation("candidate.s1", "missing s1 or state"))?;
                (
                    parse_u64_word(v0, "candidate.s0")?,
                    parse_u64_word(v1, "candidate.s1")?,
                )
            };

            if require_nonzero && s0 == 0 && s1 == 0 {
                return Ok(fail_verdict(
                    task,
                    "zero xorshift128plus state rejected (require_nonzero=true)",
                    0,
                    BTreeMap::new(),
                ));
            }

            let mut checked = 0usize;
            for (idx, exp_val) in outputs_arr.iter().enumerate() {
                let expected = parse_ubig(exp_val, "spec.outputs")?;
                let mut x = s0;
                let y = s1;
                s0 = y;
                x ^= x.wrapping_shl(a);
                x ^= x.wrapping_shr(b);
                x ^= y ^ y.wrapping_shr(c);
                s1 = x;
                let raw_out = match output_mode {
                    "v8_s0" => s0,
                    "v8_s1" => s1,
                    _ => s0.wrapping_add(s1),
                };
                let observed = UBig::from(raw_out >> shift);
                if observed != expected {
                    let mut metrics = BTreeMap::new();
                    metrics.insert(String::from("failed_step"), idx.to_string());
                    metrics.insert(String::from("observed"), observed.to_string());
                    metrics.insert(String::from("expected"), expected.to_string());
                    return Ok(fail_verdict(
                        task,
                        format!("xorshift128plus output mismatch at index {idx}"),
                        checked,
                        metrics,
                    ));
                }
                checked = checked.saturating_add(1);
            }
            Ok(ok_verdict(
                task,
                "xorshift128plus trace verified",
                checked,
                BTreeMap::new(),
            ))
        }
        "xorshift32" | "xorshift64" => {
            let is_64 = kind == "xorshift64";
            let max_bit: u64 = if is_64 { 63 } else { 31 };
            let (a, b, c) = match task.spec.get("shifts").filter(|v| !v.is_null()) {
                None => {
                    if is_64 {
                        (13u32, 7u32, 17u32)
                    } else {
                        (13u32, 17u32, 5u32)
                    }
                }
                Some(sv) => {
                    let arr = sv.as_array().ok_or_else(|| {
                        CtfError::validation(
                            "spec.shifts",
                            "xorshift shifts must be a 3-element array",
                        )
                    })?;
                    let (Some(s0), Some(s1), Some(s2)) = (arr.first(), arr.get(1), arr.get(2))
                    else {
                        return Err(CtfError::validation(
                            "spec.shifts",
                            "xorshift shifts must have exactly 3 elements",
                        ));
                    };
                    if arr.len() != 3 {
                        return Err(CtfError::validation(
                            "spec.shifts",
                            "xorshift shifts must have exactly 3 elements",
                        ));
                    }
                    (
                        parse_xorshift_shift(s0, max_bit)?,
                        parse_xorshift_shift(s1, max_bit)?,
                        parse_xorshift_shift(s2, max_bit)?,
                    )
                }
            };
            let (dir_a, dir_b, dir_c) = match task.spec.get("shift_dirs").filter(|v| !v.is_null()) {
                None => (true, false, true),
                Some(dv) => {
                    let arr = dv.as_array().ok_or_else(|| {
                        CtfError::validation(
                            "spec.shift_dirs",
                            "xorshift shift_dirs must be a 3-element array",
                        )
                    })?;
                    let (Some(d0), Some(d1), Some(d2)) = (arr.first(), arr.get(1), arr.get(2))
                    else {
                        return Err(CtfError::validation(
                            "spec.shift_dirs",
                            "xorshift shift_dirs must have exactly 3 elements",
                        ));
                    };
                    if arr.len() != 3 {
                        return Err(CtfError::validation(
                            "spec.shift_dirs",
                            "xorshift shift_dirs must have exactly 3 elements",
                        ));
                    }
                    (
                        parse_xorshift_dir(d0, 0)?,
                        parse_xorshift_dir(d1, 1)?,
                        parse_xorshift_dir(d2, 2)?,
                    )
                }
            };
            let require_nonzero = task
                .spec
                .get("require_nonzero")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let seed = parse_ubig(
                candidate
                    .get("seed")
                    .filter(|v| !v.is_null())
                    .or_else(|| candidate.get("state").filter(|v| !v.is_null()))
                    .ok_or_else(|| CtfError::validation("candidate.seed", "missing xorshift seed"))?,
                "candidate.seed",
            )?;
            if require_nonzero && seed == UBig::ZERO {
                return Ok(fail_verdict(
                    task,
                    format!("zero {kind} seed rejected (require_nonzero=true)"),
                    0,
                    BTreeMap::new(),
                ));
            }

            let mut checked = 0usize;
            if is_64 {
                let mut s = u64::try_from(&seed).map_err(|_| {
                    CtfError::validation("candidate.seed", "xorshift64 seed must fit u64")
                })?;
                for (idx, exp_val) in outputs_arr.iter().enumerate() {
                    let expected = parse_ubig(exp_val, "spec.outputs")?;
                    s ^= if dir_a { s.wrapping_shl(a) } else { s.wrapping_shr(a) };
                    s ^= if dir_b { s.wrapping_shl(b) } else { s.wrapping_shr(b) };
                    s ^= if dir_c { s.wrapping_shl(c) } else { s.wrapping_shr(c) };
                    let observed = UBig::from(s);
                    if observed != expected {
                        let mut metrics = BTreeMap::new();
                        metrics.insert(String::from("failed_step"), idx.to_string());
                        metrics.insert(String::from("observed"), observed.to_string());
                        metrics.insert(String::from("expected"), expected.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("xorshift64 mismatch at index {idx}"),
                            checked,
                            metrics,
                        ));
                    }
                    checked = checked.saturating_add(1);
                }
            } else {
                let mut s = u32::try_from(&seed).map_err(|_| {
                    CtfError::validation("candidate.seed", "xorshift32 seed must fit u32")
                })?;
                for (idx, exp_val) in outputs_arr.iter().enumerate() {
                    let expected = parse_ubig(exp_val, "spec.outputs")?;
                    s ^= if dir_a { s.wrapping_shl(a) } else { s.wrapping_shr(a) };
                    s ^= if dir_b { s.wrapping_shl(b) } else { s.wrapping_shr(b) };
                    s ^= if dir_c { s.wrapping_shl(c) } else { s.wrapping_shr(c) };
                    let observed = UBig::from(s);
                    if observed != expected {
                        let mut metrics = BTreeMap::new();
                        metrics.insert(String::from("failed_step"), idx.to_string());
                        metrics.insert(String::from("observed"), observed.to_string());
                        metrics.insert(String::from("expected"), expected.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("xorshift32 mismatch at index {idx}"),
                            checked,
                            metrics,
                        ));
                    }
                    checked = checked.saturating_add(1);
                }
            }
            Ok(ok_verdict(
                task,
                format!("{kind} trace verified"),
                checked,
                BTreeMap::new(),
            ))
        }
        other => Err(CtfError::validation(
            "spec.kind",
            format!("unsupported recurrence kind `{other}`"),
        )),
    }
}

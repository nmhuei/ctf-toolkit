use std::collections::{BTreeMap, HashMap, HashSet};

use ctf_core::error::{CtfError, CtfResult};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

use super::bytes::{
    blake3_hex, parse_digest_hex, parse_hex_bytes, parse_u8_compat, parse_u32_compat,
    parse_u64_compat, parse_usize_compat, sha256_hex,
};
use super::{EscalateTask, EscalateVerdict, fail_verdict, ok_verdict};

type HmacSha256 = Hmac<Sha256>;

const MAX_FORWARD_PROBES: usize = 4_096;
const MAX_PROBE_BYTES: usize = 1_048_576;
const MAX_TOTAL_PROBE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PREIMAGE_ENTRIES: usize = 1_024;
const MAX_PREIMAGE_BYTES: usize = 1_048_576;
const MAX_PERMUTATION_N: usize = 1_048_576;
const MAX_SPANS: usize = 16_384;
const MAX_STREAM_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn crc16_custom(
    data: &[u8],
    poly: u16,
    init: u16,
    xorout: u16,
    refin: bool,
    refout: bool,
) -> u16 {
    let mut crc = init;
    for &byte in data {
        let b = if refin { byte.reverse_bits() } else { byte };
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if refout {
        crc = crc.reverse_bits();
    }
    crc ^ xorout
}

pub(super) fn crc64_custom(
    data: &[u8],
    poly: u64,
    init: u64,
    xorout: u64,
    refin: bool,
    refout: bool,
) -> u64 {
    let mut crc = init;
    for &byte in data {
        let b = if refin { byte.reverse_bits() } else { byte };
        crc ^= u64::from(b) << 56;
        for _ in 0..8 {
            if (crc & 0x8000_0000_0000_0000) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if refout {
        crc = crc.reverse_bits();
    }
    crc ^ xorout
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            let v = st.get(x).copied().unwrap_or(0)
                ^ st.get(x + 5).copied().unwrap_or(0)
                ^ st.get(x + 10).copied().unwrap_or(0)
                ^ st.get(x + 15).copied().unwrap_or(0)
                ^ st.get(x + 20).copied().unwrap_or(0);
            if let Some(slot) = c.get_mut(x) {
                *slot = v;
            }
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            let v = c.get((x + 4) % 5).copied().unwrap_or(0)
                ^ c.get((x + 1) % 5).copied().unwrap_or(0).rotate_left(1);
            if let Some(slot) = d.get_mut(x) {
                *slot = v;
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let dx = d.get(x).copied().unwrap_or(0);
                if let Some(slot) = st.get_mut(x + 5 * y) {
                    *slot ^= dx;
                }
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                let rot = KECCAK_RHO.get(idx).copied().unwrap_or(0);
                let val = st.get(idx).copied().unwrap_or(0).rotate_left(rot);
                if let Some(slot) = b.get_mut(nx + 5 * ny) {
                    *slot = val;
                }
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let b0 = b.get(x + 5 * y).copied().unwrap_or(0);
                let b1 = b.get((x + 1) % 5 + 5 * y).copied().unwrap_or(0);
                let b2 = b.get((x + 2) % 5 + 5 * y).copied().unwrap_or(0);
                if let Some(slot) = st.get_mut(x + 5 * y) {
                    *slot = b0 ^ ((!b1) & b2);
                }
            }
        }
        if let Some(first) = st.first_mut() {
            *first ^= rc;
        }
    }
}

fn keccak_sponge_256(msg: &[u8], domain_sep: u8) -> Vec<u8> {
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut padded = Vec::with_capacity(msg.len().saturating_add(RATE));
    padded.extend_from_slice(msg);
    padded.push(domain_sep);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for block in padded.chunks_exact(RATE) {
        for (lane_idx, chunk) in block.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            for (dst, src) in buf.iter_mut().zip(chunk.iter()) {
                *dst = *src;
            }
            if let Some(slot) = st.get_mut(lane_idx) {
                *slot ^= u64::from_le_bytes(buf);
            }
        }
        keccak_f1600(&mut st);
    }
    let mut out = Vec::with_capacity(32);
    for lane in st.iter().take(4) {
        out.extend_from_slice(&lane.to_le_bytes());
    }
    out
}

fn count_leading_zero_bits(bytes: &[u8]) -> usize {
    let mut total = 0usize;
    for &b in bytes {
        if b == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(usize::try_from(b.leading_zeros()).unwrap_or(0));
            break;
        }
    }
    total
}

fn parse_u16_compat(val: &Value, field: &str) -> CtfResult<u16> {
    let v = parse_u32_compat(val, field)?;
    u16::try_from(v).map_err(|_| CtfError::validation(field, "value must fit u16"))
}

pub(super) fn crc32_custom(
    data: &[u8],
    poly: u32,
    init: u32,
    xorout: u32,
    refin: bool,
    refout: bool,
) -> u32 {
    let mut crc = init;
    for &byte in data {
        let b = if refin { byte.reverse_bits() } else { byte };
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
        }
    }
    if refout {
        crc = crc.reverse_bits();
    }
    crc ^ xorout
}

pub(super) fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_custom(data, 0x04C1_1DB7, 0xFFFF_FFFF, 0xFFFF_FFFF, true, true)
}

pub(super) fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn first_byte_mismatch(expected: &[u8], actual: &[u8]) -> Option<usize> {
    expected
        .iter()
        .zip(actual.iter())
        .position(|(a, b)| a != b)
        .or_else(|| (expected.len() != actual.len()).then_some(expected.len().min(actual.len())))
}

struct SpecProbe {
    input: Vec<u8>,
    oracle_output: Vec<u8>,
}

struct CandProbe {
    model_output: Vec<u8>,
    inverse: Option<Vec<u8>>,
}

fn parse_probe_bytes_compat(
    obj: &serde_json::Map<String, Value>,
    hex_keys: &[&str],
    utf8_keys: &[&str],
    field: &str,
    missing_msg: &str,
    max_bytes: usize,
) -> CtfResult<Vec<u8>> {
    for &key in hex_keys {
        if let Some(raw) = obj.get(key).and_then(Value::as_str) {
            return parse_hex_bytes(raw, field, max_bytes);
        }
    }
    for &key in utf8_keys {
        if let Some(raw) = obj.get(key).and_then(Value::as_str) {
            let bytes = raw.as_bytes();
            if bytes.len() > max_bytes {
                return Err(CtfError::validation(
                    field,
                    format!("probe byte length exceeds {max_bytes}"),
                ));
            }
            return Ok(bytes.to_vec());
        }
    }
    Err(CtfError::validation(field, missing_msg))
}

pub(crate) fn validate_forward_parity_spec(spec_val: &Value) -> CtfResult<()> {
    let spec = spec_val
        .as_object()
        .ok_or_else(|| CtfError::validation("spec", "forward_parity spec must be a JSON object"))?;
    let probes_arr = spec
        .get("probes")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.probes", "missing probes array"))?;
    if probes_arr.is_empty() || probes_arr.len() > MAX_FORWARD_PROBES {
        return Err(CtfError::validation(
            "spec.probes",
            format!("probes length must be in 1..={MAX_FORWARD_PROBES}"),
        ));
    }
    for (idx, item) in probes_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CtfError::validation(format!("spec.probes[{idx}]"), "probe entry must be an object")
        })?;
        let _ = parse_probe_bytes_compat(
            obj,
            &["input_hex"],
            &["input_utf8", "input_text", "input"],
            &format!("spec.probes[{idx}].input_hex"),
            "missing input_hex",
            MAX_PROBE_BYTES,
        )?;
        let _ = parse_probe_bytes_compat(
            obj,
            &["oracle_output_hex", "expected_hex", "output_hex"],
            &["oracle_output", "expected_output", "expected", "expected_utf8"],
            &format!("spec.probes[{idx}].oracle_output_hex"),
            "missing oracle_output_hex",
            MAX_PROBE_BYTES,
        )?;
    }
    Ok(())
}

pub(super) fn verify_forward_parity(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let spec = task
        .spec
        .as_object()
        .ok_or_else(|| CtfError::validation("spec", "forward_parity spec must be a JSON object"))?;

    let probes_arr = spec
        .get("probes")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.probes", "missing probes array"))?;
    if probes_arr.is_empty() || probes_arr.len() > MAX_FORWARD_PROBES {
        return Err(CtfError::validation(
            "spec.probes",
            format!("probes length must be in 1..={MAX_FORWARD_PROBES}"),
        ));
    }

    let min_probes = match spec.get("min_probes").filter(|v| !v.is_null()) {
        Some(v) => {
            let n = parse_usize_compat(v, "spec.min_probes")?;
            if n == 0 || n > MAX_FORWARD_PROBES {
                return Err(CtfError::validation(
                    "spec.min_probes",
                    format!("min_probes must be in 1..={MAX_FORWARD_PROBES}"),
                ));
            }
            n
        }
        None => 2usize,
    };
    let require_high_bit = spec
        .get("require_high_bit_probe")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_inverse = spec
        .get("require_inverse_roundtrip")
        .or_else(|| spec.get("require_roundtrip"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let expected_artifact_b3 = match spec.get("artifact_blake3").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.artifact_blake3", "expected hex digest string")
            })?;
            Some(parse_digest_hex(raw, "spec.artifact_blake3", 32, "blake3:")?)
        }
        None => None,
    };

    if probes_arr.len() < min_probes {
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("probe_count"), probes_arr.len().to_string());
        metrics.insert(String::from("min_probes"), min_probes.to_string());
        return Ok(fail_verdict(
            task,
            format!(
                "insufficient synthetic probes: got {}, require at least {min_probes}",
                probes_arr.len()
            ),
            0,
            metrics,
        ));
    }

    let mut spec_probes: Vec<SpecProbe> = Vec::with_capacity(probes_arr.len());
    let mut seen_inputs: HashSet<Vec<u8>> = HashSet::with_capacity(probes_arr.len());
    let mut total_bytes: usize = 0;
    let mut total_set_bits: u64 = 0;
    let mut high_bit_probes: usize = 0;
    let mut total_input_bytes: usize = 0;
    let mut total_output_bytes: usize = 0;

    for (idx, item) in probes_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CtfError::validation(format!("spec.probes[{idx}]"), "probe entry must be an object")
        })?;
        let input = parse_probe_bytes_compat(
            obj,
            &["input_hex"],
            &["input_utf8", "input_text", "input"],
            &format!("spec.probes[{idx}].input_hex"),
            "missing input_hex",
            MAX_PROBE_BYTES,
        )?;
        let oracle_output = parse_probe_bytes_compat(
            obj,
            &["oracle_output_hex", "expected_hex", "output_hex"],
            &["oracle_output", "expected_output", "expected", "expected_utf8"],
            &format!("spec.probes[{idx}].oracle_output_hex"),
            "missing oracle_output_hex",
            MAX_PROBE_BYTES,
        )?;
        total_bytes = total_bytes
            .saturating_add(input.len())
            .saturating_add(oracle_output.len());
        if total_bytes > MAX_TOTAL_PROBE_BYTES {
            return Err(CtfError::validation(
                "spec.probes",
                format!("total probe byte volume exceeds {MAX_TOTAL_PROBE_BYTES} bytes"),
            ));
        }
        if !seen_inputs.insert(input.clone()) {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("first_mismatch_probe"), idx.to_string());
            metrics.insert(String::from("first_mismatch_byte_offset"), String::from("0"));
            return Ok(fail_verdict(
                task,
                format!("duplicate probe input at index {idx}"),
                0,
                metrics,
            ));
        }
        let mut probe_has_high_bit = false;
        for &b in &input {
            total_set_bits = total_set_bits.saturating_add(u64::from(b.count_ones()));
            if (b & 0x80) != 0 {
                probe_has_high_bit = true;
            }
        }
        if probe_has_high_bit {
            high_bit_probes = high_bit_probes.saturating_add(1);
        }
        total_input_bytes = total_input_bytes.saturating_add(input.len());
        total_output_bytes = total_output_bytes.saturating_add(oracle_output.len());
        spec_probes.push(SpecProbe {
            input,
            oracle_output,
        });
    }

    if total_set_bits == 0 {
        return Ok(fail_verdict(
            task,
            "zero-Hamming degenerate probe set: all probe inputs have zero set bits",
            0,
            BTreeMap::new(),
        ));
    }

    if total_output_bytes == 0 {
        return Ok(fail_verdict(
            task,
            "degenerate probe set: all oracle_output_hex values are empty",
            0,
            BTreeMap::new(),
        ));
    }

    if require_high_bit && high_bit_probes == 0 {
        return Ok(fail_verdict(
            task,
            "require_high_bit_probe failed: no probe input contains a byte >= 0x80",
            0,
            BTreeMap::new(),
        ));
    }

    if let Some(ref expected_b3) = expected_artifact_b3 {
        let cand_b3_raw = candidate
            .get("artifact_blake3")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CtfError::validation(
                    "candidate.artifact_blake3",
                    "missing candidate.artifact_blake3 required by spec",
                )
            })?;
        let cand_b3 = parse_digest_hex(cand_b3_raw, "candidate.artifact_blake3", 32, "blake3:")?;
        if &cand_b3 != expected_b3 {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("expected_artifact_blake3"), expected_b3.clone());
            metrics.insert(String::from("actual_artifact_blake3"), cand_b3);
            return Ok(fail_verdict(
                task,
                "candidate artifact_blake3 does not match spec.artifact_blake3",
                0,
                metrics,
            ));
        }
    }

    let cand_probes_arr = candidate
        .get("probes")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("candidate.probes", "missing candidate probes array"))?;
    if cand_probes_arr.is_empty() || cand_probes_arr.len() > MAX_FORWARD_PROBES {
        return Err(CtfError::validation(
            "candidate.probes",
            format!("candidate probes length must be in 1..={MAX_FORWARD_PROBES}"),
        ));
    }

    let mut cand_map: HashMap<Vec<u8>, CandProbe> = HashMap::with_capacity(cand_probes_arr.len());
    let mut cand_total_bytes: usize = 0;
    for (idx, item) in cand_probes_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CtfError::validation(
                format!("candidate.probes[{idx}]"),
                "candidate probe must be an object",
            )
        })?;
        let input = parse_probe_bytes_compat(
            obj,
            &["input_hex"],
            &["input_utf8", "input_text", "input"],
            &format!("candidate.probes[{idx}].input_hex"),
            "missing input_hex",
            MAX_PROBE_BYTES,
        )?;
        let model_output = parse_probe_bytes_compat(
            obj,
            &["model_output_hex", "output_hex"],
            &["model_output", "output", "output_utf8"],
            &format!("candidate.probes[{idx}].model_output_hex"),
            "missing model_output_hex",
            MAX_PROBE_BYTES,
        )?;
        let inverse = match obj.get("inverse_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.probes[{idx}].inverse_hex"),
                        "inverse_hex must be a hex string",
                    )
                })?;
                Some(parse_hex_bytes(
                    raw,
                    &format!("candidate.probes[{idx}].inverse_hex"),
                    MAX_PROBE_BYTES,
                )?)
            }
            None => None,
        };
        cand_total_bytes = cand_total_bytes
            .saturating_add(input.len())
            .saturating_add(model_output.len())
            .saturating_add(inverse.as_ref().map_or(0, Vec::len));
        if cand_total_bytes > MAX_TOTAL_PROBE_BYTES {
            return Err(CtfError::validation(
                "candidate.probes",
                format!("candidate probe volume exceeds {MAX_TOTAL_PROBE_BYTES} bytes"),
            ));
        }
        if cand_map
            .insert(
                input,
                CandProbe {
                    model_output,
                    inverse,
                },
            )
            .is_some()
        {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("first_mismatch_probe"), idx.to_string());
            metrics.insert(String::from("first_mismatch_byte_offset"), String::from("0"));
            return Ok(fail_verdict(
                task,
                format!("duplicate candidate probe input at index {idx}"),
                0,
                metrics,
            ));
        }
    }

    let mut checked = 0usize;
    let mut inverse_checked = 0usize;
    for (probe_idx, sp) in spec_probes.iter().enumerate() {
        let Some(cp) = cand_map.get(&sp.input) else {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("first_mismatch_probe"), probe_idx.to_string());
            metrics.insert(String::from("first_mismatch_byte_offset"), String::from("0"));
            return Ok(fail_verdict(
                task,
                format!("missing candidate probe for spec probe {probe_idx}"),
                checked,
                metrics,
            ));
        };
        if let Some(byte_off) = first_byte_mismatch(&sp.oracle_output, &cp.model_output) {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("first_mismatch_probe"), probe_idx.to_string());
            metrics.insert(
                String::from("first_mismatch_byte_offset"),
                byte_off.to_string(),
            );
            metrics.insert(
                String::from("expected_len"),
                sp.oracle_output.len().to_string(),
            );
            metrics.insert(
                String::from("actual_len"),
                cp.model_output.len().to_string(),
            );
            return Ok(fail_verdict(
                task,
                format!("forward parity mismatch at probe {probe_idx} byte offset {byte_off}"),
                checked,
                metrics,
            ));
        }
        if require_inverse || cp.inverse.is_some() {
            let Some(ref inv) = cp.inverse else {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("first_mismatch_probe"), probe_idx.to_string());
                metrics.insert(String::from("first_mismatch_byte_offset"), String::from("0"));
                return Ok(fail_verdict(
                    task,
                    format!("missing required inverse_hex for probe {probe_idx}"),
                    checked,
                    metrics,
                ));
            };
            if let Some(byte_off) = first_byte_mismatch(&sp.input, inv) {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("first_mismatch_probe"), probe_idx.to_string());
                metrics.insert(
                    String::from("first_mismatch_byte_offset"),
                    byte_off.to_string(),
                );
                return Ok(fail_verdict(
                    task,
                    format!("inverse roundtrip mismatch at probe {probe_idx} byte offset {byte_off}"),
                    checked,
                    metrics,
                ));
            }
            inverse_checked = inverse_checked.saturating_add(1);
        }
        checked = checked.saturating_add(1);
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("probes_verified"), checked.to_string());
    metrics.insert(String::from("high_bit_probes"), high_bit_probes.to_string());
    metrics.insert(
        String::from("inverse_roundtrip_checked"),
        inverse_checked.to_string(),
    );
    metrics.insert(
        String::from("total_input_bytes"),
        total_input_bytes.to_string(),
    );
    metrics.insert(
        String::from("total_output_bytes"),
        total_output_bytes.to_string(),
    );
    Ok(ok_verdict(
        task,
        "forward parity probes verified",
        checked,
        metrics,
    ))
}

#[derive(Clone, Copy)]
enum ChecksumAlgo {
    Crc16Custom {
        poly: u16,
        init: u16,
        xorout: u16,
        refin: bool,
        refout: bool,
        little_endian: bool,
    },
    Crc32Ieee {
        little_endian: bool,
    },
    Crc32Custom {
        poly: u32,
        init: u32,
        xorout: u32,
        refin: bool,
        refout: bool,
        little_endian: bool,
    },
    Crc64Custom {
        poly: u64,
        init: u64,
        xorout: u64,
        refin: bool,
        refout: bool,
        little_endian: bool,
    },
    Adler32 {
        little_endian: bool,
    },
    Sha256,
    Sha512,
    Keccak256,
    Sha3_256,
    Blake3,
    HmacSha256,
}

impl ChecksumAlgo {
    fn digest_len(self) -> usize {
        match self {
            Self::Crc16Custom { .. } => 2,
            Self::Crc32Ieee { .. } | Self::Crc32Custom { .. } | Self::Adler32 { .. } => 4,
            Self::Crc64Custom { .. } => 8,
            Self::Sha256 | Self::Keccak256 | Self::Sha3_256 | Self::Blake3 | Self::HmacSha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

struct PreimageEntry {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    target: Option<Vec<u8>>,
    leading_zero_bits: Option<usize>,
    min_len: Option<usize>,
    max_len: Option<usize>,
    min_byte: Option<u8>,
    max_byte: Option<u8>,
    alphabet: Option<[bool; 256]>,
    hmac_key: Option<Vec<u8>>,
}

fn parse_optional_key(obj: &serde_json::Map<String, Value>, field_prefix: &str) -> CtfResult<Option<Vec<u8>>> {
    if let Some(kh) = obj.get("key_hex").filter(|v| !v.is_null()) {
        let raw = kh
            .as_str()
            .ok_or_else(|| CtfError::validation(format!("{field_prefix}.key_hex"), "expected hex string"))?;
        return Ok(Some(parse_hex_bytes(
            raw,
            &format!("{field_prefix}.key_hex"),
            MAX_PREIMAGE_BYTES,
        )?));
    }
    if let Some(k) = obj.get("key").filter(|v| !v.is_null()) {
        let raw = k
            .as_str()
            .ok_or_else(|| CtfError::validation(format!("{field_prefix}.key"), "expected UTF-8 string"))?;
        return Ok(Some(raw.as_bytes().to_vec()));
    }
    Ok(None)
}

fn parse_preimage_entry(
    obj: &serde_json::Map<String, Value>,
    field_prefix: &str,
    algo: ChecksumAlgo,
    default_hmac_key: Option<&[u8]>,
    default_leading_zero_bits: Option<usize>,
    prefix_match: bool,
) -> CtfResult<PreimageEntry> {
    let prefix = match obj.get("prefix_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation(format!("{field_prefix}.prefix_hex"), "expected hex string")
            })?;
            parse_hex_bytes(raw, &format!("{field_prefix}.prefix_hex"), MAX_PREIMAGE_BYTES)?
        }
        None => Vec::new(),
    };
    let suffix = match obj.get("suffix_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation(format!("{field_prefix}.suffix_hex"), "expected hex string")
            })?;
            parse_hex_bytes(raw, &format!("{field_prefix}.suffix_hex"), MAX_PREIMAGE_BYTES)?
        }
        None => Vec::new(),
    };

    let leading_zero_bits = match obj.get("leading_zero_bits").filter(|v| !v.is_null()) {
        Some(v) => {
            let bits = parse_usize_compat(v, &format!("{field_prefix}.leading_zero_bits"))?;
            let max_bits = algo.digest_len().saturating_mul(8);
            if bits == 0 || bits > max_bits {
                return Err(CtfError::validation(
                    format!("{field_prefix}.leading_zero_bits"),
                    format!("leading_zero_bits must be in 1..={max_bits}"),
                ));
            }
            Some(bits)
        }
        None => default_leading_zero_bits,
    };

    let target = if let Some(th) = obj.get("target_hex").filter(|v| !v.is_null()) {
        let raw = th.as_str().ok_or_else(|| {
            CtfError::validation(format!("{field_prefix}.target_hex"), "expected hex string")
        })?;
        let bytes = parse_hex_bytes(raw, &format!("{field_prefix}.target_hex"), algo.digest_len())?;
        if prefix_match {
            if bytes.is_empty() || bytes.len() > algo.digest_len() {
                return Err(CtfError::validation(
                    format!("{field_prefix}.target_hex"),
                    format!("target_hex length must be in 1..={} bytes", algo.digest_len()),
                ));
            }
        } else if bytes.len() != algo.digest_len() {
            return Err(CtfError::validation(
                format!("{field_prefix}.target_hex"),
                format!(
                    "target_hex must be exactly {} bytes for selected algo",
                    algo.digest_len()
                ),
            ));
        }
        Some(bytes)
    } else if let Some(tv) = obj.get("target").filter(|v| !v.is_null()) {
        match algo {
            ChecksumAlgo::Crc16Custom { little_endian, .. } => {
                let u = parse_u16_compat(tv, &format!("{field_prefix}.target"))?;
                Some(if little_endian {
                    u.to_le_bytes().to_vec()
                } else {
                    u.to_be_bytes().to_vec()
                })
            }
            ChecksumAlgo::Crc32Ieee { little_endian }
            | ChecksumAlgo::Crc32Custom { little_endian, .. }
            | ChecksumAlgo::Adler32 { little_endian } => {
                let u = parse_u32_compat(tv, &format!("{field_prefix}.target"))?;
                Some(if little_endian {
                    u.to_le_bytes().to_vec()
                } else {
                    u.to_be_bytes().to_vec()
                })
            }
            ChecksumAlgo::Crc64Custom { little_endian, .. } => {
                let u = parse_u64_compat(tv, &format!("{field_prefix}.target"))?;
                Some(if little_endian {
                    u.to_le_bytes().to_vec()
                } else {
                    u.to_be_bytes().to_vec()
                })
            }
            _ => {
                return Err(CtfError::validation(
                    format!("{field_prefix}.target_hex"),
                    "integer target is only supported for CRC16/CRC32/Adler32/CRC64; supply target_hex",
                ));
            }
        }
    } else {
        None
    };

    if target.is_none() && leading_zero_bits.is_none() {
        return Err(CtfError::validation(
            format!("{field_prefix}.target_hex"),
            "missing target_hex or leading_zero_bits",
        ));
    }

    let min_len = match obj.get("min_len").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_usize_compat(v, &format!("{field_prefix}.min_len"))?),
        None => None,
    };
    let max_len = match obj.get("max_len").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_usize_compat(v, &format!("{field_prefix}.max_len"))?),
        None => None,
    };
    let min_byte = match obj.get("min_byte").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_u8_compat(v, &format!("{field_prefix}.min_byte"))?),
        None => None,
    };
    let max_byte = match obj.get("max_byte").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_u8_compat(v, &format!("{field_prefix}.max_byte"))?),
        None => None,
    };
    let alphabet = match obj.get("alphabet_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation(format!("{field_prefix}.alphabet_hex"), "expected hex string")
            })?;
            let alpha_bytes = parse_hex_bytes(raw, &format!("{field_prefix}.alphabet_hex"), 256)?;
            if alpha_bytes.is_empty() {
                return Err(CtfError::validation(
                    format!("{field_prefix}.alphabet_hex"),
                    "alphabet_hex must be non-empty",
                ));
            }
            let mut map = [false; 256];
            for b in alpha_bytes {
                if let Some(slot) = map.get_mut(usize::from(b)) {
                    *slot = true;
                }
            }
            Some(map)
        }
        None => None,
    };

    let entry_key = parse_optional_key(obj, field_prefix)?;
    let hmac_key = match algo {
        ChecksumAlgo::HmacSha256 => {
            let k = entry_key.or_else(|| default_hmac_key.map(<[u8]>::to_vec));
            if k.is_none() {
                return Err(CtfError::validation(
                    format!("{field_prefix}.key_hex"),
                    "hmac_sha256 requires key_hex (or key)",
                ));
            }
            k
        }
        _ => None,
    };

    Ok(PreimageEntry {
        prefix,
        suffix,
        target,
        leading_zero_bits,
        min_len,
        max_len,
        min_byte,
        max_byte,
        alphabet,
        hmac_key,
    })
}

fn compute_checksum_bytes(
    algo: ChecksumAlgo,
    msg: &[u8],
    hmac_key: Option<&[u8]>,
) -> CtfResult<Vec<u8>> {
    match algo {
        ChecksumAlgo::Crc16Custom {
            poly,
            init,
            xorout,
            refin,
            refout,
            little_endian,
        } => {
            let v = crc16_custom(msg, poly, init, xorout, refin, refout);
            Ok(if little_endian {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            })
        }
        ChecksumAlgo::Crc32Ieee { little_endian } => {
            let v = crc32_ieee(msg);
            Ok(if little_endian {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            })
        }
        ChecksumAlgo::Crc32Custom {
            poly,
            init,
            xorout,
            refin,
            refout,
            little_endian,
        } => {
            let v = crc32_custom(msg, poly, init, xorout, refin, refout);
            Ok(if little_endian {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            })
        }
        ChecksumAlgo::Crc64Custom {
            poly,
            init,
            xorout,
            refin,
            refout,
            little_endian,
        } => {
            let v = crc64_custom(msg, poly, init, xorout, refin, refout);
            Ok(if little_endian {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            })
        }
        ChecksumAlgo::Adler32 { little_endian } => {
            let v = adler32(msg);
            Ok(if little_endian {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            })
        }
        ChecksumAlgo::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(msg);
            Ok(hasher.finalize().to_vec())
        }
        ChecksumAlgo::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(msg);
            Ok(hasher.finalize().to_vec())
        }
        ChecksumAlgo::Keccak256 => Ok(keccak_sponge_256(msg, 0x01)),
        ChecksumAlgo::Sha3_256 => Ok(keccak_sponge_256(msg, 0x06)),
        ChecksumAlgo::Blake3 => Ok(blake3::hash(msg).as_bytes().to_vec()),
        ChecksumAlgo::HmacSha256 => {
            let key = hmac_key.ok_or_else(|| {
                CtfError::validation("spec.key_hex", "missing HMAC-SHA256 key")
            })?;
            let mut mac = HmacSha256::new_from_slice(key)
                .map_err(|e| CtfError::validation("spec.key_hex", format!("invalid HMAC key: {e}")))?;
            mac.update(msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

pub(super) fn verify_checksum_preimage(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let spec = task.spec.as_object().ok_or_else(|| {
        CtfError::validation("spec", "checksum_preimage spec must be a JSON object")
    })?;

    let algo_raw = spec
        .get("algo")
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation("spec.algo", "missing checksum algorithm"))?;
    let algo_name = algo_raw.trim().to_ascii_lowercase();
    let little_endian = match spec.get("endian").and_then(Value::as_str).unwrap_or("big") {
        "big" | "be" => false,
        "little" | "le" => true,
        other => {
            return Err(CtfError::validation(
                "spec.endian",
                format!("unsupported endian `{other}`; expected `big` or `little`"),
            ));
        }
    };
    let algo = match algo_name.as_str() {
        "crc16_custom" | "crc16" => {
            let poly = match spec.get("poly").filter(|v| !v.is_null()) {
                Some(v) => parse_u16_compat(v, "spec.poly")?,
                None => 0x1021,
            };
            let init = match spec.get("init").filter(|v| !v.is_null()) {
                Some(v) => parse_u16_compat(v, "spec.init")?,
                None => 0xFFFF,
            };
            let xorout = match spec.get("xorout").filter(|v| !v.is_null()) {
                Some(v) => parse_u16_compat(v, "spec.xorout")?,
                None => 0x0000,
            };
            let refin = spec.get("refin").and_then(Value::as_bool).unwrap_or(false);
            let refout = spec.get("refout").and_then(Value::as_bool).unwrap_or(false);
            ChecksumAlgo::Crc16Custom {
                poly,
                init,
                xorout,
                refin,
                refout,
                little_endian,
            }
        }
        "crc32_ieee" | "crc32" => ChecksumAlgo::Crc32Ieee { little_endian },
        "crc32_custom" => {
            let poly = match spec.get("poly").filter(|v| !v.is_null()) {
                Some(v) => parse_u32_compat(v, "spec.poly")?,
                None => 0x04C1_1DB7,
            };
            let init = match spec.get("init").filter(|v| !v.is_null()) {
                Some(v) => parse_u32_compat(v, "spec.init")?,
                None => 0xFFFF_FFFF,
            };
            let xorout = match spec.get("xorout").filter(|v| !v.is_null()) {
                Some(v) => parse_u32_compat(v, "spec.xorout")?,
                None => 0xFFFF_FFFF,
            };
            let refin = spec.get("refin").and_then(Value::as_bool).unwrap_or(true);
            let refout = spec.get("refout").and_then(Value::as_bool).unwrap_or(true);
            ChecksumAlgo::Crc32Custom {
                poly,
                init,
                xorout,
                refin,
                refout,
                little_endian,
            }
        }
        "crc64_custom" | "crc64" => {
            let poly = match spec.get("poly").filter(|v| !v.is_null()) {
                Some(v) => parse_u64_compat(v, "spec.poly")?,
                None => 0x42F0_E1EB_A9EA_3693,
            };
            let init = match spec.get("init").filter(|v| !v.is_null()) {
                Some(v) => parse_u64_compat(v, "spec.init")?,
                None => 0,
            };
            let xorout = match spec.get("xorout").filter(|v| !v.is_null()) {
                Some(v) => parse_u64_compat(v, "spec.xorout")?,
                None => 0,
            };
            let refin = spec.get("refin").and_then(Value::as_bool).unwrap_or(false);
            let refout = spec.get("refout").and_then(Value::as_bool).unwrap_or(false);
            ChecksumAlgo::Crc64Custom {
                poly,
                init,
                xorout,
                refin,
                refout,
                little_endian,
            }
        }
        "adler32" => ChecksumAlgo::Adler32 { little_endian },
        "sha256" => ChecksumAlgo::Sha256,
        "sha512" => ChecksumAlgo::Sha512,
        "keccak256" | "keccak-256" => ChecksumAlgo::Keccak256,
        "sha3_256" | "sha3-256" => ChecksumAlgo::Sha3_256,
        "blake3" => ChecksumAlgo::Blake3,
        "hmac_sha256" => ChecksumAlgo::HmacSha256,
        other => {
            return Err(CtfError::validation(
                "spec.algo",
                format!(
                    "unsupported checksum algo `{other}`; expected crc16_custom, crc32_ieee, crc32_custom, crc64_custom, adler32, sha256, sha512, keccak256, sha3_256, blake3, or hmac_sha256"
                ),
            ));
        }
    };

    let prefix_match = spec
        .get("prefix_match")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_hmac_key = parse_optional_key(spec, "spec")?;
    let default_leading_zero_bits = match spec.get("leading_zero_bits").filter(|v| !v.is_null()) {
        Some(v) => {
            let bits = parse_usize_compat(v, "spec.leading_zero_bits")?;
            let max_bits = algo.digest_len().saturating_mul(8);
            if bits == 0 || bits > max_bits {
                return Err(CtfError::validation(
                    "spec.leading_zero_bits",
                    format!("leading_zero_bits must be in 1..={max_bits}"),
                ));
            }
            Some(bits)
        }
        None => None,
    };

    let entries: Vec<PreimageEntry> = if let Some(arr_val) =
        spec.get("entries").filter(|v| !v.is_null())
    {
        let arr = arr_val
            .as_array()
            .ok_or_else(|| CtfError::validation("spec.entries", "entries must be an array"))?;
        if arr.is_empty() || arr.len() > MAX_PREIMAGE_ENTRIES {
            return Err(CtfError::validation(
                "spec.entries",
                format!("entries length must be in 1..={MAX_PREIMAGE_ENTRIES}"),
            ));
        }
        let mut parsed = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let e_obj = item.as_object().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.entries[{idx}]"),
                    "entry must be a JSON object",
                )
            })?;
            parsed.push(parse_preimage_entry(
                e_obj,
                &format!("spec.entries[{idx}]"),
                algo,
                default_hmac_key.as_deref(),
                default_leading_zero_bits,
                prefix_match,
            )?);
        }
        parsed
    } else {
        vec![parse_preimage_entry(
            spec,
            "spec",
            algo,
            default_hmac_key.as_deref(),
            default_leading_zero_bits,
            prefix_match,
        )?]
    };

    let preimages: Vec<Vec<u8>> = if let Some(arr_val) =
        candidate.get("preimages_hex").filter(|v| !v.is_null())
    {
        let arr = arr_val.as_array().ok_or_else(|| {
            CtfError::validation("candidate.preimages_hex", "expected array of hex strings")
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let raw = item.as_str().ok_or_else(|| {
                CtfError::validation(
                    format!("candidate.preimages_hex[{idx}]"),
                    "expected hex string",
                )
            })?;
            out.push(parse_hex_bytes(
                raw,
                &format!("candidate.preimages_hex[{idx}]"),
                MAX_PREIMAGE_BYTES,
            )?);
        }
        out
    } else if let Some(single) = candidate
        .get("preimage_hex")
        .or_else(|| candidate.get("candidate_hex"))
        .or_else(|| candidate.get("hex"))
        .filter(|v| !v.is_null())
    {
        let raw = single.as_str().ok_or_else(|| {
            CtfError::validation("candidate.preimage_hex", "expected hex string")
        })?;
        vec![parse_hex_bytes(
            raw,
            "candidate.preimage_hex",
            MAX_PREIMAGE_BYTES,
        )?]
    } else if let Some(raw) = candidate.as_str() {
        vec![parse_hex_bytes(raw, "candidate", MAX_PREIMAGE_BYTES)?]
    } else {
        return Err(CtfError::validation(
            "candidate",
            "checksum_preimage requires `preimages_hex`, `preimage_hex`, or `candidate_hex`",
        ));
    };

    if preimages.len() != entries.len() {
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("algo"), algo_name);
        metrics.insert(String::from("expected_entries"), entries.len().to_string());
        metrics.insert(String::from("supplied_preimages"), preimages.len().to_string());
        return Ok(fail_verdict(
            task,
            format!(
                "preimage count mismatch: expected {}, got {}",
                entries.len(),
                preimages.len()
            ),
            0,
            metrics,
        ));
    }

    let mut checked = 0usize;
    let mut total_msg_bytes = 0usize;
    for (idx, (entry, preimage)) in entries.iter().zip(preimages.iter()).enumerate() {
        if let Some(min_l) = entry.min_len
            && preimage.len() < min_l
        {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("algo"), algo_name);
            metrics.insert(String::from("failed_entry"), idx.to_string());
            return Ok(fail_verdict(
                task,
                format!("entry {idx} preimage length {} violates min_len bound {min_l}", preimage.len()),
                checked,
                metrics,
            ));
        }
        if let Some(max_l) = entry.max_len
            && preimage.len() > max_l
        {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("algo"), algo_name);
            metrics.insert(String::from("failed_entry"), idx.to_string());
            return Ok(fail_verdict(
                task,
                format!("entry {idx} preimage length {} violates max_len bound {max_l}", preimage.len()),
                checked,
                metrics,
            ));
        }
        for (byte_pos, &b) in preimage.iter().enumerate() {
            if let Some(min_b) = entry.min_byte
                && b < min_b
            {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("algo"), algo_name);
                metrics.insert(String::from("failed_entry"), idx.to_string());
                return Ok(fail_verdict(
                    task,
                    format!("entry {idx} byte 0x{b:02x} at offset {byte_pos} violates min_byte bound 0x{min_b:02x}"),
                    checked,
                    metrics,
                ));
            }
            if let Some(max_b) = entry.max_byte
                && b > max_b
            {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("algo"), algo_name);
                metrics.insert(String::from("failed_entry"), idx.to_string());
                return Ok(fail_verdict(
                    task,
                    format!("entry {idx} byte 0x{b:02x} at offset {byte_pos} violates max_byte bound 0x{max_b:02x}"),
                    checked,
                    metrics,
                ));
            }
            if let Some(ref alpha) = entry.alphabet
                && !alpha.get(usize::from(b)).copied().unwrap_or(false)
            {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("algo"), algo_name);
                metrics.insert(String::from("failed_entry"), idx.to_string());
                return Ok(fail_verdict(
                    task,
                    format!("entry {idx} byte 0x{b:02x} at offset {byte_pos} is outside alphabet_hex"),
                    checked,
                    metrics,
                ));
            }
        }

        let msg_len = entry
            .prefix
            .len()
            .saturating_add(preimage.len())
            .saturating_add(entry.suffix.len());
        if msg_len > MAX_PREIMAGE_BYTES {
            return Err(CtfError::validation(
                format!("candidate.preimages_hex[{idx}]"),
                format!("combined preimage exceeds {MAX_PREIMAGE_BYTES} bytes"),
            ));
        }
        total_msg_bytes = total_msg_bytes.saturating_add(msg_len);
        if total_msg_bytes > MAX_TOTAL_PROBE_BYTES {
            return Err(CtfError::validation(
                "candidate.preimages_hex",
                format!("total preimage volume exceeds {MAX_TOTAL_PROBE_BYTES} bytes"),
            ));
        }
        let mut msg = Vec::with_capacity(msg_len);
        msg.extend_from_slice(&entry.prefix);
        msg.extend_from_slice(preimage);
        msg.extend_from_slice(&entry.suffix);

        let computed = compute_checksum_bytes(algo, &msg, entry.hmac_key.as_deref())?;
        if let Some(ref target) = entry.target {
            let matches = if prefix_match {
                computed.starts_with(target)
            } else {
                computed == *target
            };
            if !matches {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("algo"), algo_name);
                metrics.insert(String::from("failed_entry"), idx.to_string());
                metrics.insert(String::from("computed_hex"), hex::encode(&computed));
                metrics.insert(String::from("expected_hex"), hex::encode(target));
                return Ok(fail_verdict(
                    task,
                    format!("checksum mismatch at entry {idx}"),
                    checked,
                    metrics,
                ));
            }
        }
        if let Some(req_lzb) = entry.leading_zero_bits {
            let actual_lzb = count_leading_zero_bits(&computed);
            if actual_lzb < req_lzb {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("algo"), algo_name);
                metrics.insert(String::from("failed_entry"), idx.to_string());
                metrics.insert(String::from("computed_hex"), hex::encode(&computed));
                metrics.insert(String::from("leading_zero_bits"), actual_lzb.to_string());
                metrics.insert(String::from("required_leading_zero_bits"), req_lzb.to_string());
                return Ok(fail_verdict(
                    task,
                    format!(
                        "entry {idx} digest has {actual_lzb} leading zero bits, expected at least {req_lzb}"
                    ),
                    checked,
                    metrics,
                ));
            }
        }
        checked = checked.saturating_add(1);
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("algo"), algo_name);
    metrics.insert(String::from("entries_checked"), checked.to_string());
    Ok(ok_verdict(
        task,
        "all checksum preimages verified",
        checked,
        metrics,
    ))
}

fn parse_usize_array(val: &Value, field: &str, max_len: usize) -> CtfResult<Vec<usize>> {
    let arr = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected JSON array of integers"))?;
    if arr.is_empty() || arr.len() > max_len {
        return Err(CtfError::validation(
            field,
            format!("array length must be in 1..={max_len}"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_usize_compat(item, &format!("{field}[{idx}]"))?);
    }
    Ok(out)
}

fn parse_u64_pair(
    val: &Value,
    field: &str,
    first_key: &str,
    second_key: &str,
) -> CtfResult<(u64, u64)> {
    if let Some(arr) = val.as_array() {
        let (Some(a), Some(b)) = (arr.first(), arr.get(1)) else {
            return Err(CtfError::validation(field, "pair must have 2 elements"));
        };
        if arr.len() != 2 {
            return Err(CtfError::validation(field, "pair must have exactly 2 elements"));
        }
        return Ok((
            parse_u64_compat(a, &format!("{field}[0]"))?,
            parse_u64_compat(b, &format!("{field}[1]"))?,
        ));
    }
    if let Some(obj) = val.as_object() {
        let a_val = obj
            .get(first_key)
            .or_else(|| obj.get("input"))
            .ok_or_else(|| CtfError::validation(field, format!("missing `{first_key}`")))?;
        let b_val = obj
            .get(second_key)
            .or_else(|| obj.get("output"))
            .ok_or_else(|| CtfError::validation(field, format!("missing `{second_key}`")))?;
        return Ok((
            parse_u64_compat(a_val, &format!("{field}.{first_key}"))?,
            parse_u64_compat(b_val, &format!("{field}.{second_key}"))?,
        ));
    }
    Err(CtfError::validation(
        field,
        "pair must be a 2-element array or object",
    ))
}

pub(super) fn verify_permutation_inverse(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let spec = task.spec.as_object().ok_or_else(|| {
        CtfError::validation("spec", "permutation_inverse spec must be a JSON object")
    })?;

    if let Some(sample_val) = spec.get("sample_pairs").filter(|v| !v.is_null()) {
        let n_opt = match spec.get("n").filter(|v| !v.is_null()) {
            Some(v) => {
                let n = parse_u64_compat(v, "spec.n")?;
                if n == 0 || n > u64::try_from(MAX_PERMUTATION_N).unwrap_or(u64::MAX) {
                    return Err(CtfError::validation(
                        "spec.n",
                        format!("n must be in 1..={MAX_PERMUTATION_N}"),
                    ));
                }
                Some(n)
            }
            None => None,
        };
        let samples_arr = sample_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.sample_pairs", "sample_pairs must be an array")
        })?;
        if samples_arr.is_empty() || samples_arr.len() > MAX_PERMUTATION_N {
            return Err(CtfError::validation(
                "spec.sample_pairs",
                format!("sample_pairs length must be in 1..={MAX_PERMUTATION_N}"),
            ));
        }

        let forbid_fixed = spec
            .get("forbid_fixed_points")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut fwd_map: HashMap<u64, u64> = HashMap::with_capacity(samples_arr.len());
        let mut rev_seen: HashMap<u64, u64> = HashMap::with_capacity(samples_arr.len());
        for (idx, item) in samples_arr.iter().enumerate() {
            let (x, y) = parse_u64_pair(item, &format!("spec.sample_pairs[{idx}]"), "x", "y")?;
            if forbid_fixed && x == y {
                return Ok(fail_verdict(
                    task,
                    format!("fixed point sample ({x}, {y}) at index {idx} forbidden"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(n) = n_opt
                && (x >= n || y >= n)
            {
                return Ok(fail_verdict(
                    task,
                    format!("sample pair ({x}, {y}) at index {idx} out of range 0..{n}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(&prev_y) = fwd_map.get(&x)
                && prev_y != y
            {
                return Ok(fail_verdict(
                    task,
                    format!("spec.sample_pairs not functional at x={x}: {prev_y} vs {y}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(&prev_x) = rev_seen.get(&y)
                && prev_x != x
            {
                return Ok(fail_verdict(
                    task,
                    format!("spec.sample_pairs not injective at y={y}: {prev_x} vs {x}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            fwd_map.insert(x, y);
            rev_seen.insert(y, x);
        }

        let inv_arr = candidate
            .get("inverse_pairs")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CtfError::validation(
                    "candidate.inverse_pairs",
                    "sparse permutation_inverse requires candidate.inverse_pairs",
                )
            })?;
        if inv_arr.is_empty() || inv_arr.len() > MAX_PERMUTATION_N {
            return Err(CtfError::validation(
                "candidate.inverse_pairs",
                format!("inverse_pairs length must be in 1..={MAX_PERMUTATION_N}"),
            ));
        }

        let mut inv_map: HashMap<u64, u64> = HashMap::with_capacity(inv_arr.len());
        let mut inv_outputs: HashMap<u64, u64> = HashMap::with_capacity(inv_arr.len());
        for (idx, item) in inv_arr.iter().enumerate() {
            let (y, x) =
                parse_u64_pair(item, &format!("candidate.inverse_pairs[{idx}]"), "y", "x")?;
            if forbid_fixed && x == y {
                return Ok(fail_verdict(
                    task,
                    format!("fixed point inverse pair ({y}, {x}) at index {idx} forbidden"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(n) = n_opt
                && (y >= n || x >= n)
            {
                return Ok(fail_verdict(
                    task,
                    format!("inverse pair ({y}, {x}) at index {idx} out of range 0..{n}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(&prev_x) = inv_map.get(&y)
                && prev_x != x
            {
                return Ok(fail_verdict(
                    task,
                    format!("inverse_pairs not functional at y={y}: {prev_x} vs {x}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            if let Some(&prev_y) = inv_outputs.get(&x)
                && prev_y != y
            {
                return Ok(fail_verdict(
                    task,
                    format!("inverse_pairs not injective at x={x}: {prev_y} vs {y}"),
                    0,
                    BTreeMap::new(),
                ));
            }
            inv_map.insert(y, x);
            inv_outputs.insert(x, y);
        }

        let mut checked = 0usize;
        for (&x, &y) in &fwd_map {
            match inv_map.get(&y) {
                Some(&inv_x) if inv_x == x => {
                    checked = checked.saturating_add(1);
                }
                Some(&inv_x) => {
                    return Ok(fail_verdict(
                        task,
                        format!("inverse mismatch for sample ({x} -> {y}): inverse({y}) = {inv_x}"),
                        checked,
                        BTreeMap::new(),
                    ));
                }
                None => {
                    return Ok(fail_verdict(
                        task,
                        format!("missing inverse pair for y={y} (expected inverse({y}) = {x})"),
                        checked,
                        BTreeMap::new(),
                    ));
                }
            }
        }

        for (&y, &x) in &inv_map {
            if let Some(&expected_y) = fwd_map.get(&x)
                && expected_y != y
            {
                return Ok(fail_verdict(
                    task,
                    format!("inverse pair ({y} -> {x}) contradicts forward({x}) = {expected_y}"),
                    checked,
                    BTreeMap::new(),
                ));
            }
        }

        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("mode"), String::from("sparse"));
        metrics.insert(String::from("sample_pairs"), fwd_map.len().to_string());
        metrics.insert(String::from("inverse_pairs"), inv_map.len().to_string());
        return Ok(ok_verdict(
            task,
            "sparse permutation bijection and inverse pairs verified",
            checked,
            metrics,
        ));
    }

    if spec.get("forward").filter(|v| !v.is_null()).is_none()
        && spec.get("inverse").filter(|v| !v.is_null()).is_none()
    {
        return Err(CtfError::validation(
            "spec",
            "full permutation_inverse requires spec.forward or spec.inverse (or spec.sample_pairs for sparse mode)",
        ));
    }

    let forward = match (
        spec.get("forward").filter(|v| !v.is_null()),
        candidate.get("forward").filter(|v| !v.is_null()),
    ) {
        (Some(sf), Some(cf)) => {
            let s_arr = parse_usize_array(sf, "spec.forward", MAX_PERMUTATION_N)?;
            let c_arr = parse_usize_array(cf, "candidate.forward", MAX_PERMUTATION_N)?;
            if s_arr != c_arr {
                return Ok(fail_verdict(
                    task,
                    "candidate.forward does not match spec.forward",
                    0,
                    BTreeMap::new(),
                ));
            }
            s_arr
        }
        (Some(sf), None) => parse_usize_array(sf, "spec.forward", MAX_PERMUTATION_N)?,
        (None, Some(cf)) => parse_usize_array(cf, "candidate.forward", MAX_PERMUTATION_N)?,
        (None, None) => {
            return Err(CtfError::validation(
                "forward",
                "full permutation_inverse requires `forward` array or `sample_pairs`",
            ));
        }
    };

    let inverse = match (
        spec.get("inverse").filter(|v| !v.is_null()),
        candidate.get("inverse").filter(|v| !v.is_null()),
    ) {
        (Some(si), Some(ci)) => {
            let s_arr = parse_usize_array(si, "spec.inverse", MAX_PERMUTATION_N)?;
            let c_arr = parse_usize_array(ci, "candidate.inverse", MAX_PERMUTATION_N)?;
            if s_arr != c_arr {
                return Ok(fail_verdict(
                    task,
                    "candidate.inverse does not match spec.inverse",
                    0,
                    BTreeMap::new(),
                ));
            }
            s_arr
        }
        (Some(si), None) => parse_usize_array(si, "spec.inverse", MAX_PERMUTATION_N)?,
        (None, Some(ci)) => parse_usize_array(ci, "candidate.inverse", MAX_PERMUTATION_N)?,
        (None, None) => {
            return Err(CtfError::validation(
                "inverse",
                "full permutation_inverse requires `inverse` array",
            ));
        }
    };

    let n = match spec.get("n").filter(|v| !v.is_null()) {
        Some(v) => {
            let parsed = parse_usize_compat(v, "spec.n")?;
            if parsed == 0 || parsed > MAX_PERMUTATION_N {
                return Err(CtfError::validation(
                    "spec.n",
                    format!("n must be in 1..={MAX_PERMUTATION_N}"),
                ));
            }
            parsed
        }
        None => forward.len(),
    };

    if forward.len() != n || inverse.len() != n {
        return Ok(fail_verdict(
            task,
            format!(
                "permutation length mismatch: n={n}, forward={}, inverse={}",
                forward.len(),
                inverse.len()
            ),
            0,
            BTreeMap::new(),
        ));
    }

    let mut seen_fwd = vec![false; n];
    for (i, &y) in forward.iter().enumerate() {
        let Some(slot) = seen_fwd.get_mut(y) else {
            return Ok(fail_verdict(
                task,
                format!("forward[{i}] = {y} is out of range 0..{n}"),
                0,
                BTreeMap::new(),
            ));
        };
        if *slot {
            return Ok(fail_verdict(
                task,
                format!("forward is not a bijection: duplicate value {y} at index {i}"),
                0,
                BTreeMap::new(),
            ));
        }
        *slot = true;
    }

    let mut seen_inv = vec![false; n];
    for (i, &x) in inverse.iter().enumerate() {
        let Some(slot) = seen_inv.get_mut(x) else {
            return Ok(fail_verdict(
                task,
                format!("inverse[{i}] = {x} is out of range 0..{n}"),
                0,
                BTreeMap::new(),
            ));
        };
        if *slot {
            return Ok(fail_verdict(
                task,
                format!("inverse is not a bijection: duplicate value {x} at index {i}"),
                0,
                BTreeMap::new(),
            ));
        }
        *slot = true;
    }

    let forbid_fixed = spec
        .get("forbid_fixed_points")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut checked = 0usize;
    for (i, &y) in forward.iter().enumerate() {
        if forbid_fixed && y == i {
            return Ok(fail_verdict(
                task,
                format!("fixed point forward[{i}] == {i} forbidden"),
                checked,
                BTreeMap::new(),
            ));
        }
        if inverse.get(y).copied() != Some(i) {
            return Ok(fail_verdict(
                task,
                format!("inverse[forward[{i}]] != {i} (forward[{i}] = {y})"),
                checked,
                BTreeMap::new(),
            ));
        }
        checked = checked.saturating_add(1);
    }

    for (i, &x) in inverse.iter().enumerate() {
        if forward.get(x).copied() != Some(i) {
            return Ok(fail_verdict(
                task,
                format!("forward[inverse[{i}]] != {i} (inverse[{i}] = {x})"),
                checked,
                BTreeMap::new(),
            ));
        }
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("mode"), String::from("full"));
    metrics.insert(String::from("n"), n.to_string());
    metrics.insert(String::from("checked_pairs"), checked.to_string());
    Ok(ok_verdict(
        task,
        "full permutation bijection and inverse verified",
        checked,
        metrics,
    ))
}

struct ParsedCarveSpan {
    id: Option<String>,
    parent_id: Option<String>,
    offset: u64,
    end: u64,
    magic: Option<Vec<u8>>,
    trailer: Option<Vec<u8>>,
    payload: Option<Vec<u8>>,
}

fn verify_carve_map(
    task: &EscalateTask,
    spec: &serde_json::Map<String, Value>,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let container_size = parse_u64_compat(
        spec.get("container_size")
            .ok_or_else(|| CtfError::validation("spec.container_size", "missing container_size"))?,
        "spec.container_size",
    )?;
    if container_size == 0 {
        return Err(CtfError::validation(
            "spec.container_size",
            "container_size must be > 0",
        ));
    }

    let forbid_overlap = spec
        .get("forbid_overlap")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_zero_trailing_gap = spec
        .get("require_zero_trailing_gap")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_png_crc = spec
        .get("verify_png_crc32")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let min_spans = match spec.get("min_spans").filter(|v| !v.is_null()) {
        Some(v) => parse_usize_compat(v, "spec.min_spans")?.max(1),
        None => 1usize,
    };
    let expected_magic = match spec.get("expected_magic_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_magic_hex", "expected hex string")
            })?;
            Some(parse_hex_bytes(raw, "spec.expected_magic_hex", 4_096)?)
        }
        None => None,
    };
    let expected_trailer = match spec.get("expected_trailer_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_trailer_hex", "expected hex string")
            })?;
            Some(parse_hex_bytes(raw, "spec.expected_trailer_hex", 4_096)?)
        }
        None => None,
    };

    let spans_arr = candidate
        .get("spans")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("candidate.spans", "carve_map requires candidate.spans"))?;
    if spans_arr.is_empty() || spans_arr.len() > MAX_SPANS {
        return Err(CtfError::validation(
            "candidate.spans",
            format!("spans length must be in 1..={MAX_SPANS}"),
        ));
    }
    if spans_arr.len() < min_spans {
        return Ok(fail_verdict(
            task,
            format!("span count {} is below min_spans {min_spans}", spans_arr.len()),
            0,
            BTreeMap::new(),
        ));
    }

    let mut parsed_spans: Vec<ParsedCarveSpan> = Vec::with_capacity(spans_arr.len());
    let mut id_to_idx: HashMap<String, usize> = HashMap::new();
    let mut max_end: u64 = 0;
    let mut png_chunks_verified: usize = 0;
    let mut checked: usize = 0;

    for (idx, item) in spans_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CtfError::validation(format!("candidate.spans[{idx}]"), "span must be an object")
        })?;
        let id = match obj.get("id").filter(|v| !v.is_null()) {
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    CtfError::validation(format!("candidate.spans[{idx}].id"), "id must be a string")
                })?;
                if s.trim().is_empty() {
                    return Err(CtfError::validation(
                        format!("candidate.spans[{idx}].id"),
                        "span id must be non-empty",
                    ));
                }
                if id_to_idx.insert(s.to_owned(), idx).is_some() {
                    return Ok(fail_verdict(
                        task,
                        format!("duplicate span id `{s}` at index {idx}"),
                        checked,
                        BTreeMap::new(),
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };
        let parent_id = match obj.get("parent_id").filter(|v| !v.is_null()) {
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].parent_id"),
                        "parent_id must be a string",
                    )
                })?;
                Some(s.to_owned())
            }
            None => None,
        };
        let offset = parse_u64_compat(
            obj.get("offset").ok_or_else(|| {
                CtfError::validation(format!("candidate.spans[{idx}].offset"), "missing offset")
            })?,
            &format!("candidate.spans[{idx}].offset"),
        )?;
        let length = parse_u64_compat(
            obj.get("length")
                .or_else(|| obj.get("len"))
                .ok_or_else(|| {
                    CtfError::validation(format!("candidate.spans[{idx}].length"), "missing length")
                })?,
            &format!("candidate.spans[{idx}].length"),
        )?;
        let Some(end) = offset.checked_add(length) else {
            return Ok(fail_verdict(
                task,
                format!("span {idx} offset + length overflows u64"),
                checked,
                BTreeMap::new(),
            ));
        };
        if end > container_size {
            return Ok(fail_verdict(
                task,
                format!("span {idx} end {end} exceeds container_size {container_size} bound"),
                checked,
                BTreeMap::new(),
            ));
        }
        max_end = max_end.max(end);

        let magic = match obj.get("magic_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].magic_hex"),
                        "expected hex string",
                    )
                })?;
                Some(parse_hex_bytes(
                    raw,
                    &format!("candidate.spans[{idx}].magic_hex"),
                    4_096,
                )?)
            }
            None => None,
        };
        let trailer = match obj.get("trailer_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].trailer_hex"),
                        "expected hex string",
                    )
                })?;
                Some(parse_hex_bytes(
                    raw,
                    &format!("candidate.spans[{idx}].trailer_hex"),
                    4_096,
                )?)
            }
            None => None,
        };
        let payload = match obj.get("payload_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].payload_hex"),
                        "expected hex string",
                    )
                })?;
                let bytes = parse_hex_bytes(
                    raw,
                    &format!("candidate.spans[{idx}].payload_hex"),
                    MAX_STREAM_PAYLOAD_BYTES,
                )?;
                if u64::try_from(bytes.len()) != Ok(length) {
                    return Ok(fail_verdict(
                        task,
                        format!(
                            "span {idx} payload_hex byte length {} does not match span length {length}",
                            bytes.len()
                        ),
                        checked,
                        BTreeMap::new(),
                    ));
                }
                Some(bytes)
            }
            None => None,
        };

        if let Some(crc_val) = obj.get("chunk_crc32").filter(|v| !v.is_null()) {
            let expected_crc = if let Some(s) = crc_val.as_str() {
                let stripped = s
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| s.trim().strip_prefix("0X"))
                    .unwrap_or(s.trim());
                u32::from_str_radix(stripped, 16).map_err(|_| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].chunk_crc32"),
                        "invalid hex u32 for chunk_crc32",
                    )
                })?
            } else {
                parse_u32_compat(crc_val, &format!("candidate.spans[{idx}].chunk_crc32"))?
            };
            let type_bytes = if let Some(ct_hex) =
                obj.get("chunk_type_hex").filter(|v| !v.is_null())
            {
                let raw = ct_hex.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("candidate.spans[{idx}].chunk_type_hex"),
                        "expected hex string",
                    )
                })?;
                let bs =
                    parse_hex_bytes(raw, &format!("candidate.spans[{idx}].chunk_type_hex"), 4)?;
                if bs.len() != 4 {
                    return Err(CtfError::validation(
                        format!("candidate.spans[{idx}].chunk_type_hex"),
                        "PNG chunk_type_hex must be exactly 4 bytes",
                    ));
                }
                bs
            } else if let Some(ct) = obj.get("chunk_type").and_then(Value::as_str) {
                let bs = ct.as_bytes().to_vec();
                if bs.len() != 4 {
                    return Err(CtfError::validation(
                        format!("candidate.spans[{idx}].chunk_type"),
                        "PNG chunk_type must be exactly 4 ASCII bytes",
                    ));
                }
                bs
            } else {
                return Err(CtfError::validation(
                    format!("candidate.spans[{idx}].chunk_type"),
                    "chunk_crc32 requires 4-byte chunk_type or chunk_type_hex",
                ));
            };
            let data_bytes = match obj.get("chunk_data_hex").filter(|v| !v.is_null()) {
                Some(dv) => {
                    let raw = dv.as_str().ok_or_else(|| {
                        CtfError::validation(
                            format!("candidate.spans[{idx}].chunk_data_hex"),
                            "expected hex string",
                        )
                    })?;
                    parse_hex_bytes(
                        raw,
                        &format!("candidate.spans[{idx}].chunk_data_hex"),
                        MAX_STREAM_PAYLOAD_BYTES,
                    )?
                }
                None => Vec::new(),
            };
            let expected_chunk_len = u64::try_from(data_bytes.len())
                .unwrap_or(u64::MAX)
                .saturating_add(12);
            if length != expected_chunk_len {
                return Ok(fail_verdict(
                    task,
                    format!(
                        "PNG chunk length mismatch at span {idx}: span length {length} != chunk_data.len() + 12 ({expected_chunk_len})"
                    ),
                    checked,
                    BTreeMap::new(),
                ));
            }
            let mut crc_input = Vec::with_capacity(type_bytes.len().saturating_add(data_bytes.len()));
            crc_input.extend_from_slice(&type_bytes);
            crc_input.extend_from_slice(&data_bytes);
            let computed_crc = crc32_ieee(&crc_input);
            if computed_crc != expected_crc {
                let mut metrics = BTreeMap::new();
                metrics.insert(String::from("failed_span"), idx.to_string());
                metrics.insert(String::from("computed_crc32"), format!("0x{computed_crc:08x}"));
                metrics.insert(String::from("expected_crc32"), format!("0x{expected_crc:08x}"));
                return Ok(fail_verdict(
                    task,
                    format!("PNG chunk CRC32 mismatch at span {idx}"),
                    checked,
                    metrics,
                ));
            }
            png_chunks_verified = png_chunks_verified.saturating_add(1);
        }

        parsed_spans.push(ParsedCarveSpan {
            id,
            parent_id,
            offset,
            end,
            magic,
            trailer,
            payload,
        });
        checked = checked.saturating_add(1);
    }

    for (idx, span) in parsed_spans.iter().enumerate() {
        let Some(ref pid) = span.parent_id else {
            continue;
        };
        if span.id.as_deref() == Some(pid.as_str()) {
            return Ok(fail_verdict(
                task,
                format!("span {idx} cannot reference itself as parent_id `{pid}`"),
                checked,
                BTreeMap::new(),
            ));
        }
        let Some(&p_idx) = id_to_idx.get(pid) else {
            return Ok(fail_verdict(
                task,
                format!("span {idx} references missing parent_id `{pid}`"),
                checked,
                BTreeMap::new(),
            ));
        };
        let Some(parent) = parsed_spans.get(p_idx) else {
            return Ok(fail_verdict(
                task,
                format!("span {idx} parent index out of bounds"),
                checked,
                BTreeMap::new(),
            ));
        };
        if span.offset < parent.offset || span.end > parent.end {
            return Ok(fail_verdict(
                task,
                format!(
                    "span {idx} [{}..{}) is not contained within parent `{pid}` [{}..{})",
                    span.offset, span.end, parent.offset, parent.end
                ),
                checked,
                BTreeMap::new(),
            ));
        }
        let mut cursor = p_idx;
        let mut hops = 0usize;
        while let Some(next_pid) = parsed_spans
            .get(cursor)
            .and_then(|s| s.parent_id.as_deref())
        {
            hops = hops.saturating_add(1);
            if hops > parsed_spans.len() {
                return Ok(fail_verdict(
                    task,
                    format!("parent_id cycle detected involving span {idx}"),
                    checked,
                    BTreeMap::new(),
                ));
            }
            if let Some(&next_idx) = id_to_idx.get(next_pid) {
                cursor = next_idx;
            } else {
                break;
            }
        }
    }

    if forbid_overlap {
        let mut groups: BTreeMap<Option<&str>, Vec<(u64, u64, usize)>> = BTreeMap::new();
        for (idx, span) in parsed_spans.iter().enumerate() {
            groups
                .entry(span.parent_id.as_deref())
                .or_default()
                .push((span.offset, span.end, idx));
        }
        for (_, mut spans_in_group) in groups {
            spans_in_group.sort_unstable_by_key(|&(start, end, idx)| (start, end, idx));
            let mut prev: Option<(u64, u64, usize)> = None;
            for cur in spans_in_group {
                if let Some((_p_start, p_end, p_idx)) = prev
                    && cur.0 < p_end
                {
                    return Ok(fail_verdict(
                        task,
                        format!(
                            "overlapping sibling spans {p_idx} (end {p_end}) and {} (offset {})",
                            cur.2, cur.0
                        ),
                        checked,
                        BTreeMap::new(),
                    ));
                }
                prev = Some(cur);
            }
        }
    }

    if let Some(ref exp_magic) = expected_magic {
        let top_magic = match candidate.get("magic_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation("candidate.magic_hex", "expected hex string")
                })?;
                Some(parse_hex_bytes(raw, "candidate.magic_hex", 4_096)?)
            }
            None => None,
        };
        let min_offset = parsed_spans.iter().map(|s| s.offset).min();
        let magic_matches_start_span = min_offset.is_some_and(|mo| {
            parsed_spans.iter().any(|s| {
                s.offset == mo
                    && s.magic
                        .as_ref()
                        .or(s.payload.as_ref())
                        .is_some_and(|obs| obs.starts_with(exp_magic))
            })
        });
        let ok_magic = top_magic
            .as_ref()
            .map_or(magic_matches_start_span, |obs| obs.starts_with(exp_magic));
        if !ok_magic {
            return Ok(fail_verdict(
                task,
                "carve_map magic header does not match expected_magic_hex",
                checked,
                BTreeMap::new(),
            ));
        }
        checked = checked.saturating_add(1);
    }

    if let Some(ref exp_trailer) = expected_trailer {
        let top_trailer = match candidate.get("trailer_hex").filter(|v| !v.is_null()) {
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| {
                    CtfError::validation("candidate.trailer_hex", "expected hex string")
                })?;
                Some(parse_hex_bytes(raw, "candidate.trailer_hex", 4_096)?)
            }
            None => None,
        };
        let max_end = parsed_spans.iter().map(|s| s.end).max();
        let trailer_matches_end_span = max_end.is_some_and(|me| {
            parsed_spans.iter().any(|s| {
                s.end == me
                    && s.trailer
                        .as_ref()
                        .or(s.payload.as_ref())
                        .is_some_and(|obs| obs.ends_with(exp_trailer))
            })
        });
        let ok_trailer = top_trailer
            .as_ref()
            .map_or(trailer_matches_end_span, |obs| obs.ends_with(exp_trailer));
        if !ok_trailer {
            return Ok(fail_verdict(
                task,
                "carve_map trailer does not match expected_trailer_hex",
                checked,
                BTreeMap::new(),
            ));
        }
        checked = checked.saturating_add(1);
    }

    if require_png_crc && png_chunks_verified == 0 {
        return Ok(fail_verdict(
            task,
            "verify_png_crc32 is enabled, but no span supplied chunk_crc32",
            checked,
            BTreeMap::new(),
        ));
    }

    let trailing_gap = container_size.saturating_sub(max_end);
    if require_zero_trailing_gap && trailing_gap != 0 {
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("max_end"), max_end.to_string());
        metrics.insert(String::from("trailing_gap"), trailing_gap.to_string());
        return Ok(fail_verdict(
            task,
            format!("non-zero trailing gap of {trailing_gap} bytes (require_zero_trailing_gap=true)"),
            checked,
            metrics,
        ));
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("mode"), String::from("carve_map"));
    metrics.insert(String::from("span_count"), parsed_spans.len().to_string());
    metrics.insert(String::from("container_size"), container_size.to_string());
    metrics.insert(String::from("max_end"), max_end.to_string());
    metrics.insert(String::from("trailing_gap"), trailing_gap.to_string());
    metrics.insert(
        String::from("png_chunks_verified"),
        png_chunks_verified.to_string(),
    );
    Ok(ok_verdict(
        task,
        "carve_map spans and invariants verified",
        checked,
        metrics,
    ))
}

fn verify_stream_reassembly(
    task: &EscalateTask,
    spec: &serde_json::Map<String, Value>,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let expected_len = match spec
        .get("expected_reassembled_len")
        .or_else(|| spec.get("reassembled_len"))
        .filter(|v| !v.is_null())
    {
        Some(v) => Some(parse_u64_compat(v, "spec.expected_reassembled_len")?),
        None => None,
    };
    let min_reassembled_len = match spec.get("min_reassembled_len").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_u64_compat(v, "spec.min_reassembled_len")?),
        None => None,
    };
    let expected_magic = match spec.get("expected_magic_prefix_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_magic_prefix_hex", "expected hex string")
            })?;
            Some(parse_hex_bytes(raw, "spec.expected_magic_prefix_hex", 4_096)?)
        }
        None => None,
    };
    let expected_blake3 = match spec.get("expected_blake3").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_blake3", "expected hex digest string")
            })?;
            Some(parse_digest_hex(raw, "spec.expected_blake3", 32, "blake3:")?)
        }
        None => None,
    };
    let expected_sha256 = match spec.get("expected_sha256").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_sha256", "expected hex digest string")
            })?;
            Some(parse_digest_hex(raw, "spec.expected_sha256", 32, "sha256:")?)
        }
        None => None,
    };
    let require_contiguous_seq = spec
        .get("require_contiguous_seq")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let segments_opt = candidate
        .get("segments")
        .or_else(|| candidate.get("packets"))
        .or_else(|| candidate.get("frames"))
        .or_else(|| candidate.get("chunks"))
        .filter(|v| !v.is_null());
    let top_payload = match candidate.get("payload_hex").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("candidate.payload_hex", "expected hex string")
            })?;
            Some(parse_hex_bytes(
                raw,
                "candidate.payload_hex",
                MAX_STREAM_PAYLOAD_BYTES,
            )?)
        }
        None => None,
    };

    if segments_opt.is_none() && top_payload.is_none() {
        return Err(CtfError::validation(
            "candidate",
            "stream_reassembly requires candidate.segments or candidate.payload_hex",
        ));
    }

    let mut checked = 0usize;
    let mut segment_count = 0usize;
    let mut retransmit_count = 0usize;
    let mut computed_len: u64 = 0;
    let mut assembled_payload: Vec<u8> = Vec::new();
    let mut saw_segment_payloads = false;
    let mut missing_segment_payload = false;

    if let Some(seg_val) = segments_opt {
        let seg_arr = seg_val.as_array().ok_or_else(|| {
            CtfError::validation("candidate.segments", "segments must be a JSON array")
        })?;
        if seg_arr.is_empty() || seg_arr.len() > MAX_SPANS {
            return Err(CtfError::validation(
                "candidate.segments",
                format!("segments length must be in 1..={MAX_SPANS}"),
            ));
        }
        let mut prev_ts: Option<u64> = None;
        let mut prev_seq: Option<u64> = None;
        let mut expected_next_seq: Option<u64> = None;

        for (idx, item) in seg_arr.iter().enumerate() {
            let obj = item.as_object().ok_or_else(|| {
                CtfError::validation(
                    format!("candidate.segments[{idx}]"),
                    "segment must be a JSON object",
                )
            })?;
            let seq = match obj.get("seq").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_u64_compat(v, &format!("candidate.segments[{idx}].seq"))?),
                None => None,
            };
            let ts_us = match obj.get("ts_us").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_u64_compat(
                    v,
                    &format!("candidate.segments[{idx}].ts_us"),
                )?),
                None => None,
            };
            let retransmit = obj
                .get("retransmit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let seg_payload = match obj.get("payload_hex").filter(|v| !v.is_null()) {
                Some(v) => {
                    let raw = v.as_str().ok_or_else(|| {
                        CtfError::validation(
                            format!("candidate.segments[{idx}].payload_hex"),
                            "expected hex string",
                        )
                    })?;
                    Some(parse_hex_bytes(
                        raw,
                        &format!("candidate.segments[{idx}].payload_hex"),
                        MAX_STREAM_PAYLOAD_BYTES,
                    )?)
                }
                None => None,
            };
            let explicit_len = match obj
                .get("len")
                .or_else(|| obj.get("length"))
                .filter(|v| !v.is_null())
            {
                Some(v) => Some(parse_u64_compat(
                    v,
                    &format!("candidate.segments[{idx}].len"),
                )?),
                None => None,
            };
            let seg_len = match (explicit_len, &seg_payload) {
                (Some(el), Some(p)) => {
                    let p_len = u64::try_from(p.len()).unwrap_or(u64::MAX);
                    if el != p_len {
                        return Ok(fail_verdict(
                            task,
                            format!("segment {idx} declared len {el} != payload length {p_len}"),
                            checked,
                            BTreeMap::new(),
                        ));
                    }
                    el
                }
                (Some(el), None) => el,
                (None, Some(p)) => u64::try_from(p.len()).unwrap_or(u64::MAX),
                (None, None) => {
                    return Err(CtfError::validation(
                        format!("candidate.segments[{idx}].len"),
                        "segment requires `len` or `payload_hex`",
                    ));
                }
            };

            if let Some(ts) = ts_us {
                if let Some(prev) = prev_ts
                    && ts < prev
                {
                    return Ok(fail_verdict(
                        task,
                        format!("non-monotonic ts_us at segment {idx}: {ts} < {prev}"),
                        checked,
                        BTreeMap::new(),
                    ));
                }
                prev_ts = Some(ts);
            }

            if let Some(s) = seq {
                if retransmit {
                    retransmit_count = retransmit_count.saturating_add(1);
                    if let Some(exp_next) = expected_next_seq
                        && s > exp_next
                    {
                        return Ok(fail_verdict(
                            task,
                            format!(
                                "retransmit segment {idx} seq {s} jumps past expected {exp_next}"
                            ),
                            checked,
                            BTreeMap::new(),
                        ));
                    }
                } else {
                    if let Some(ps) = prev_seq
                        && s < ps
                    {
                        return Ok(fail_verdict(
                            task,
                            format!("non-monotonic seq at segment {idx}: {s} < {ps}"),
                            checked,
                            BTreeMap::new(),
                        ));
                    }
                    if let Some(exp_next) = expected_next_seq {
                        if require_contiguous_seq && s > exp_next {
                            return Ok(fail_verdict(
                                task,
                                format!(
                                    "unaccounted TCP sequence gap at segment {idx}: expected {exp_next}, got {s}"
                                ),
                                checked,
                                BTreeMap::new(),
                            ));
                        }
                        if s < exp_next {
                            return Ok(fail_verdict(
                                task,
                                format!(
                                    "overlapping non-retransmit segment {idx}: seq {s} < expected {exp_next}"
                                ),
                                checked,
                                BTreeMap::new(),
                            ));
                        }
                    }
                    let Some(next_seq) = s.checked_add(seg_len) else {
                        return Ok(fail_verdict(
                            task,
                            format!("segment {idx} seq + len overflows u64"),
                            checked,
                            BTreeMap::new(),
                        ));
                    };
                    prev_seq = Some(s);
                    expected_next_seq = Some(next_seq);
                    computed_len = computed_len.saturating_add(seg_len);
                }
            } else if !retransmit {
                computed_len = computed_len.saturating_add(seg_len);
            } else {
                retransmit_count = retransmit_count.saturating_add(1);
            }

            if !retransmit {
                if let Some(ref p) = seg_payload {
                    saw_segment_payloads = true;
                    if assembled_payload.len().saturating_add(p.len()) > MAX_STREAM_PAYLOAD_BYTES {
                        return Err(CtfError::validation(
                            "candidate.segments",
                            format!(
                                "reassembled segment payload exceeds {MAX_STREAM_PAYLOAD_BYTES} bytes"
                            ),
                        ));
                    }
                    assembled_payload.extend_from_slice(p);
                } else {
                    missing_segment_payload = true;
                }
            }

            segment_count = segment_count.saturating_add(1);
            checked = checked.saturating_add(1);
        }
    }

    let final_payload: Option<Vec<u8>> = match (top_payload, saw_segment_payloads && !missing_segment_payload) {
        (Some(tp), true) => {
            if tp != assembled_payload {
                return Ok(fail_verdict(
                    task,
                    "candidate.payload_hex does not match concatenated non-retransmit segment payloads",
                    checked,
                    BTreeMap::new(),
                ));
            }
            Some(tp)
        }
        (Some(tp), false) => Some(tp),
        (None, true) => Some(assembled_payload),
        (None, false) => None,
    };

    if segments_opt.is_none()
        && let Some(ref p) = final_payload
    {
        computed_len = u64::try_from(p.len()).unwrap_or(u64::MAX);
    }

    if let Some(ref p) = final_payload {
        let p_len = u64::try_from(p.len()).unwrap_or(u64::MAX);
        if computed_len != p_len {
            return Ok(fail_verdict(
                task,
                format!("reassembled length {computed_len} disagrees with payload_hex length {p_len}"),
                checked,
                BTreeMap::new(),
            ));
        }
    }

    if let Some(claimed_len_val) = candidate.get("reassembled_len").filter(|v| !v.is_null()) {
        let claimed = parse_u64_compat(claimed_len_val, "candidate.reassembled_len")?;
        if claimed != computed_len {
            return Ok(fail_verdict(
                task,
                format!("candidate.reassembled_len {claimed} does not match computed length {computed_len}"),
                checked,
                BTreeMap::new(),
            ));
        }
    }

    if let Some(exp_len) = expected_len {
        checked = checked.saturating_add(1);
        if computed_len != exp_len {
            return Ok(fail_verdict(
                task,
                format!("reassembled_len {computed_len} != expected {exp_len}"),
                checked,
                BTreeMap::new(),
            ));
        }
    }
    if let Some(min_len) = min_reassembled_len {
        checked = checked.saturating_add(1);
        if computed_len < min_len {
            return Ok(fail_verdict(
                task,
                format!("reassembled_len {computed_len} violates min_reassembled_len bound {min_len}"),
                checked,
                BTreeMap::new(),
            ));
        }
    }

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("mode"), String::from("stream_reassembly"));
    metrics.insert(String::from("segment_count"), segment_count.to_string());
    metrics.insert(
        String::from("retransmit_count"),
        retransmit_count.to_string(),
    );
    metrics.insert(String::from("reassembled_len"), computed_len.to_string());

    if let Some(ref payload) = final_payload {
        let b3 = blake3_hex(payload);
        let s2 = sha256_hex(payload);
        metrics.insert(String::from("payload_len"), payload.len().to_string());
        metrics.insert(String::from("blake3"), b3.clone());
        metrics.insert(String::from("sha256"), s2.clone());

        if let Some(ref magic) = expected_magic {
            checked = checked.saturating_add(1);
            if !payload.starts_with(magic) {
                return Ok(fail_verdict(
                    task,
                    "reassembled stream does not start with expected_magic_prefix_hex",
                    checked,
                    metrics,
                ));
            }
        }
        if let Some(ref exp_b3) = expected_blake3 {
            checked = checked.saturating_add(1);
            if &b3 != exp_b3 {
                return Ok(fail_verdict(
                    task,
                    format!("reassembled stream blake3 mismatch: got {b3}, expected {exp_b3}"),
                    checked,
                    metrics,
                ));
            }
        }
        if let Some(ref exp_s2) = expected_sha256 {
            checked = checked.saturating_add(1);
            if &s2 != exp_s2 {
                return Ok(fail_verdict(
                    task,
                    format!("reassembled stream sha256 mismatch: got {s2}, expected {exp_s2}"),
                    checked,
                    metrics,
                ));
            }
        }
    } else if expected_magic.is_some() || expected_blake3.is_some() || expected_sha256.is_some() {
        return Ok(fail_verdict(
            task,
            "spec requires payload magic/digest verification, but candidate omitted payload_hex",
            checked,
            metrics,
        ));
    }

    Ok(ok_verdict(
        task,
        "stream reassembly invariants verified",
        checked,
        metrics,
    ))
}

pub(super) fn verify_span_reassembly(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let spec = task.spec.as_object().ok_or_else(|| {
        CtfError::validation("spec", "span_reassembly spec must be a JSON object")
    })?;
    let mode = spec
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation("spec.mode", "missing span_reassembly mode"))?;
    match mode {
        "carve_map" => verify_carve_map(task, spec, candidate),
        "stream_reassembly" => verify_stream_reassembly(task, spec, candidate),
        other => Err(CtfError::validation(
            "spec.mode",
            format!("unsupported span_reassembly mode `{other}`; expected `carve_map` or `stream_reassembly`"),
        )),
    }
}

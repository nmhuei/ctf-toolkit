use std::collections::BTreeMap;

use ctf_core::error::{CtfError, CtfResult};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{EscalateTask, EscalateVerdict, fail_verdict, ok_verdict, parse_ibig, parse_ubig};

pub const MAX_BYTE_CONSTRAINT_LEN: usize = 65_536;
const MAX_BYTE_FIELDS: usize = 1_024;
const MAX_BYTE_SUBSEQUENCES: usize = 256;

pub(super) fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub(super) fn parse_hex_bytes(raw: &str, field: &str, max_len: usize) -> CtfResult<Vec<u8>> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = without_prefix
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(CtfError::validation(
            field,
            format!("hex string must have even length (got {})", cleaned.len()),
        ));
    }
    let byte_len = cleaned.len() / 2;
    if byte_len > max_len {
        return Err(CtfError::validation(
            field,
            format!("hex payload exceeds maximum length ({byte_len} > {max_len} bytes)"),
        ));
    }
    hex::decode(&cleaned)
        .map_err(|e| CtfError::validation(field, format!("invalid hex string: {e}")))
}

pub(super) fn parse_digest_hex(
    raw: &str,
    field: &str,
    expected_bytes: usize,
    optional_prefix: &str,
) -> CtfResult<String> {
    let trimmed = raw.trim();
    let stripped = if !optional_prefix.is_empty() {
        trimmed
            .strip_prefix(optional_prefix)
            .or_else(|| {
                let lower_prefix = optional_prefix.to_ascii_lowercase();
                if trimmed.len() >= lower_prefix.len()
                    && trimmed
                        .get(..lower_prefix.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(&lower_prefix))
                {
                    trimmed.get(lower_prefix.len()..)
                } else {
                    None
                }
            })
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let bytes = parse_hex_bytes(stripped, field, expected_bytes)?;
    if bytes.len() != expected_bytes {
        return Err(CtfError::validation(
            field,
            format!(
                "expected {expected_bytes}-byte digest ({} hex chars), got {} bytes",
                expected_bytes.saturating_mul(2),
                bytes.len()
            ),
        ));
    }
    Ok(hex::encode(bytes))
}

pub(super) fn parse_u64_compat(val: &Value, field: &str) -> CtfResult<u64> {
    if let Some(u) = val.as_u64() {
        return Ok(u);
    }
    let big = parse_ubig(val, field)?;
    u64::try_from(&big).map_err(|_| CtfError::validation(field, "integer exceeds u64 range"))
}

pub(super) fn parse_u32_compat(val: &Value, field: &str) -> CtfResult<u32> {
    let u = parse_u64_compat(val, field)?;
    u32::try_from(u).map_err(|_| CtfError::validation(field, "integer exceeds u32 range"))
}

pub(super) fn parse_usize_compat(val: &Value, field: &str) -> CtfResult<usize> {
    let u = parse_u64_compat(val, field)?;
    usize::try_from(u).map_err(|_| CtfError::validation(field, "integer exceeds usize range"))
}

pub(super) fn parse_u8_compat(val: &Value, field: &str) -> CtfResult<u8> {
    let u = parse_u64_compat(val, field)?;
    u8::try_from(u).map_err(|_| CtfError::validation(field, "byte value must be in 0..=255"))
}

fn parse_byte_array(val: &Value, field: &str, max_len: usize) -> CtfResult<Vec<u8>> {
    let arr = val
        .as_array()
        .ok_or_else(|| CtfError::validation(field, "expected JSON array of byte integers"))?;
    if arr.len() > max_len {
        return Err(CtfError::validation(
            field,
            format!("byte array exceeds maximum length ({} > {max_len})", arr.len()),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_u8_compat(item, &format!("{field}[{idx}]"))?);
    }
    Ok(out)
}

fn extract_candidate_bytes(candidate: &Value) -> CtfResult<Vec<u8>> {
    let hex_field = candidate
        .get("hex")
        .or_else(|| candidate.get("payload_hex"))
        .or_else(|| candidate.get("raw_hex"))
        .filter(|v| !v.is_null());
    let bytes_field = candidate.get("bytes").filter(|v| !v.is_null());

    match (hex_field, bytes_field) {
        (Some(hv), Some(bv)) => {
            let h_str = hv
                .as_str()
                .ok_or_else(|| CtfError::validation("candidate.hex", "expected hex string"))?;
            let from_hex = parse_hex_bytes(h_str, "candidate.hex", MAX_BYTE_CONSTRAINT_LEN)?;
            let from_arr = parse_byte_array(bv, "candidate.bytes", MAX_BYTE_CONSTRAINT_LEN)?;
            if from_hex != from_arr {
                return Err(CtfError::validation(
                    "candidate",
                    "candidate.hex and candidate.bytes disagree",
                ));
            }
            Ok(from_hex)
        }
        (Some(hv), None) => {
            let h_str = hv
                .as_str()
                .ok_or_else(|| CtfError::validation("candidate.hex", "expected hex string"))?;
            parse_hex_bytes(h_str, "candidate.hex", MAX_BYTE_CONSTRAINT_LEN)
        }
        (None, Some(bv)) => parse_byte_array(bv, "candidate.bytes", MAX_BYTE_CONSTRAINT_LEN),
        (None, None) => {
            if let Some(raw_str) = candidate.as_str() {
                parse_hex_bytes(raw_str, "candidate", MAX_BYTE_CONSTRAINT_LEN)
            } else if candidate.is_array() {
                parse_byte_array(candidate, "candidate", MAX_BYTE_CONSTRAINT_LEN)
            } else {
                Err(CtfError::validation(
                    "candidate",
                    "byte_constraint candidate requires `hex` string or `bytes` array",
                ))
            }
        }
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn sign_extend_u64(val: u64, width: usize) -> i64 {
    let shift = 8usize.saturating_sub(width).saturating_mul(8);
    i64::from_ne_bytes((val << shift).to_ne_bytes()) >> shift
}

fn parse_i64_compat(val: &Value, field: &str) -> CtfResult<i64> {
    if let Some(i) = val.as_i64() {
        return Ok(i);
    }
    let big = parse_ibig(val, field)?;
    i64::try_from(&big).map_err(|_| CtfError::validation(field, "integer out of i64 range"))
}

fn read_uint_field(bytes: &[u8], offset: usize, width: usize, little_endian: bool) -> Option<u64> {
    let end = offset.checked_add(width)?;
    let slice = bytes.get(offset..end)?;
    let mut acc = 0u64;
    if little_endian {
        for (idx, &b) in slice.iter().enumerate() {
            let shift = u32::try_from(idx.saturating_mul(8)).ok()?;
            acc |= u64::from(b) << shift;
        }
    } else {
        for &b in slice {
            acc = (acc << 8) | u64::from(b);
        }
    }
    Some(acc)
}

fn build_byte_metrics(
    bytes: &[u8],
    digest_blake3: &str,
    digest_sha256: &str,
    checked_rules: usize,
) -> BTreeMap<String, String> {
    let mut seen = [false; 256];
    for &b in bytes {
        if let Some(slot) = seen.get_mut(usize::from(b)) {
            *slot = true;
        }
    }
    let unique_bytes = seen.iter().filter(|&&v| v).count();
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("byte_len"), bytes.len().to_string());
    metrics.insert(String::from("unique_bytes"), unique_bytes.to_string());
    metrics.insert(String::from("blake3"), digest_blake3.to_owned());
    metrics.insert(String::from("sha256"), digest_sha256.to_owned());
    metrics.insert(String::from("checked_rules"), checked_rules.to_string());
    metrics
}

const BYTE_CONSTRAINT_RULE_KEYS: &[&str] = &[
    "min_len",
    "min_length",
    "max_len",
    "max_length",
    "exact_len",
    "exact_length",
    "align",
    "alignment",
    "allowed_bytes",
    "allowed_ranges",
    "forbidden_bytes",
    "required_subsequences",
    "forbidden_subsequences",
    "bytes_at",
    "fields",
    "expected_blake3",
    "expected_sha256",
];

pub(crate) fn validate_byte_constraint_spec(spec_val: &Value) -> CtfResult<()> {
    let spec = spec_val
        .as_object()
        .ok_or_else(|| CtfError::validation("spec", "byte_constraint spec must be a JSON object"))?;
    let has_rule = BYTE_CONSTRAINT_RULE_KEYS
        .iter()
        .any(|k| spec.get(*k).is_some_and(|v| !v.is_null()));
    if !has_rule {
        return Err(CtfError::validation(
            "spec",
            "byte_constraint requires at least one spec constraint rule",
        ));
    }
    Ok(())
}

pub(super) fn verify_byte_constraint(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let spec = task
        .spec
        .as_object()
        .ok_or_else(|| CtfError::validation("spec", "byte_constraint spec must be a JSON object"))?;

    let bytes = extract_candidate_bytes(candidate)?;
    let actual_blake3 = blake3_hex(&bytes);
    let actual_sha256 = sha256_hex(&bytes);
    let mut candidate_checks: usize = 0;

    if let Some(claimed_b3) = candidate.get("claimed_blake3").filter(|v| !v.is_null()) {
        let raw = claimed_b3.as_str().ok_or_else(|| {
            CtfError::validation("candidate.claimed_blake3", "expected hex digest string")
        })?;
        let norm = parse_digest_hex(raw, "candidate.claimed_blake3", 32, "blake3:")?;
        candidate_checks = candidate_checks.saturating_add(1);
        if norm != actual_blake3 {
            let metrics =
                build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, candidate_checks);
            return Ok(fail_verdict(
                task,
                format!("candidate claimed_blake3 mismatch (actual {actual_blake3})"),
                candidate_checks,
                metrics,
            ));
        }
    }

    if let Some(claimed_s2) = candidate.get("claimed_sha256").filter(|v| !v.is_null()) {
        let raw = claimed_s2.as_str().ok_or_else(|| {
            CtfError::validation("candidate.claimed_sha256", "expected hex digest string")
        })?;
        let norm = parse_digest_hex(raw, "candidate.claimed_sha256", 32, "sha256:")?;
        candidate_checks = candidate_checks.saturating_add(1);
        if norm != actual_sha256 {
            let metrics =
                build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, candidate_checks);
            return Ok(fail_verdict(
                task,
                format!("candidate claimed_sha256 mismatch (actual {actual_sha256})"),
                candidate_checks,
                metrics,
            ));
        }
    }

    let mut checked_rules: usize = 0;

    if let Some(min_v) = spec.get("min_len").filter(|v| !v.is_null()) {
        let min_len = parse_usize_compat(min_v, "spec.min_len")?;
        if min_len > MAX_BYTE_CONSTRAINT_LEN {
            return Err(CtfError::validation(
                "spec.min_len",
                format!("min_len exceeds {MAX_BYTE_CONSTRAINT_LEN}"),
            ));
        }
        checked_rules = checked_rules.saturating_add(1);
        if bytes.len() < min_len {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("byte length {} is below min_len {min_len} bound", bytes.len()),
                checked_rules,
                metrics,
            ));
        }
    }

    if let Some(max_v) = spec.get("max_len").filter(|v| !v.is_null()) {
        let max_len = parse_usize_compat(max_v, "spec.max_len")?;
        if max_len > MAX_BYTE_CONSTRAINT_LEN {
            return Err(CtfError::validation(
                "spec.max_len",
                format!("max_len exceeds {MAX_BYTE_CONSTRAINT_LEN}"),
            ));
        }
        checked_rules = checked_rules.saturating_add(1);
        if bytes.len() > max_len {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("byte length {} exceeds max_len {max_len} bound", bytes.len()),
                checked_rules,
                metrics,
            ));
        }
    }

    if let Some(exact_v) = spec.get("exact_len").filter(|v| !v.is_null()) {
        let exact_len = parse_usize_compat(exact_v, "spec.exact_len")?;
        if exact_len > MAX_BYTE_CONSTRAINT_LEN {
            return Err(CtfError::validation(
                "spec.exact_len",
                format!("exact_len exceeds {MAX_BYTE_CONSTRAINT_LEN}"),
            ));
        }
        checked_rules = checked_rules.saturating_add(1);
        if bytes.len() != exact_len {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("byte length {} does not equal exact_len {exact_len}", bytes.len()),
                checked_rules,
                metrics,
            ));
        }
    }

    if let Some(align_v) = spec.get("align").filter(|v| !v.is_null()) {
        let align = parse_usize_compat(align_v, "spec.align")?;
        if align == 0 {
            return Err(CtfError::validation("spec.align", "align must be > 0"));
        }
        checked_rules = checked_rules.saturating_add(1);
        if !bytes.len().is_multiple_of(align) {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("byte length {} is not aligned to {align}", bytes.len()),
                checked_rules,
                metrics,
            ));
        }
    }

    let has_allowed_bytes = spec.get("allowed_bytes").is_some_and(|v| !v.is_null());
    let has_allowed_ranges = spec.get("allowed_ranges").is_some_and(|v| !v.is_null());
    if has_allowed_bytes || has_allowed_ranges {
        let mut allowed_map = [false; 256];
        if let Some(ab_val) = spec.get("allowed_bytes").filter(|v| !v.is_null()) {
            let arr = ab_val.as_array().ok_or_else(|| {
                CtfError::validation("spec.allowed_bytes", "expected array of u8 values")
            })?;
            for (idx, item) in arr.iter().enumerate() {
                let b = parse_u8_compat(item, &format!("spec.allowed_bytes[{idx}]"))?;
                if let Some(slot) = allowed_map.get_mut(usize::from(b)) {
                    *slot = true;
                }
            }
        }
        if let Some(ar_val) = spec.get("allowed_ranges").filter(|v| !v.is_null()) {
            let arr = ar_val.as_array().ok_or_else(|| {
                CtfError::validation("spec.allowed_ranges", "expected array of [lo, hi] pairs")
            })?;
            for (idx, pair_val) in arr.iter().enumerate() {
                let pair = pair_val.as_array().ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.allowed_ranges[{idx}]"),
                        "range entry must be [lo, hi]",
                    )
                })?;
                let (Some(lo_v), Some(hi_v)) = (pair.first(), pair.get(1)) else {
                    return Err(CtfError::validation(
                        format!("spec.allowed_ranges[{idx}]"),
                        "range entry must have exactly 2 byte endpoints",
                    ));
                };
                if pair.len() != 2 {
                    return Err(CtfError::validation(
                        format!("spec.allowed_ranges[{idx}]"),
                        "range entry must have exactly 2 byte endpoints",
                    ));
                }
                let lo = parse_u8_compat(lo_v, &format!("spec.allowed_ranges[{idx}][0]"))?;
                let hi = parse_u8_compat(hi_v, &format!("spec.allowed_ranges[{idx}][1]"))?;
                if lo > hi {
                    return Err(CtfError::validation(
                        format!("spec.allowed_ranges[{idx}]"),
                        format!("allowed range [{lo}, {hi}] has lo > hi"),
                    ));
                }
                for b in lo..=hi {
                    if let Some(slot) = allowed_map.get_mut(usize::from(b)) {
                        *slot = true;
                    }
                }
            }
        }
        checked_rules = checked_rules.saturating_add(1);
        for (offset, &b) in bytes.iter().enumerate() {
            if !allowed_map.get(usize::from(b)).copied().unwrap_or(false) {
                let mut metrics =
                    build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                metrics.insert(String::from("first_disallowed_offset"), offset.to_string());
                metrics.insert(String::from("first_disallowed_byte"), format!("0x{b:02x}"));
                return Ok(fail_verdict(
                    task,
                    format!("disallowed byte 0x{b:02x} at offset {offset}"),
                    checked_rules,
                    metrics,
                ));
            }
        }
    }

    if let Some(fb_val) = spec.get("forbidden_bytes").filter(|v| !v.is_null()) {
        let arr = fb_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.forbidden_bytes", "expected array of u8 values")
        })?;
        let mut forbidden_map = [false; 256];
        for (idx, item) in arr.iter().enumerate() {
            let b = parse_u8_compat(item, &format!("spec.forbidden_bytes[{idx}]"))?;
            if let Some(slot) = forbidden_map.get_mut(usize::from(b)) {
                *slot = true;
            }
        }
        checked_rules = checked_rules.saturating_add(1);
        for (offset, &b) in bytes.iter().enumerate() {
            if forbidden_map.get(usize::from(b)).copied().unwrap_or(false) {
                let mut metrics =
                    build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                metrics.insert(String::from("first_forbidden_offset"), offset.to_string());
                metrics.insert(String::from("first_forbidden_byte"), format!("0x{b:02x}"));
                return Ok(fail_verdict(
                    task,
                    format!("forbidden byte 0x{b:02x} found at offset {offset}"),
                    checked_rules,
                    metrics,
                ));
            }
        }
    }

    if let Some(req_val) = spec.get("required_subsequences").filter(|v| !v.is_null()) {
        let arr = req_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.required_subsequences", "expected array of hex strings")
        })?;
        if arr.len() > MAX_BYTE_SUBSEQUENCES {
            return Err(CtfError::validation(
                "spec.required_subsequences",
                format!("required_subsequences exceeds cap ({MAX_BYTE_SUBSEQUENCES})"),
            ));
        }
        for (idx, item) in arr.iter().enumerate() {
            let raw = item.as_str().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.required_subsequences[{idx}]"),
                    "subsequence must be a hex string",
                )
            })?;
            let sub = parse_hex_bytes(
                raw,
                &format!("spec.required_subsequences[{idx}]"),
                MAX_BYTE_CONSTRAINT_LEN,
            )?;
            if sub.is_empty() {
                return Err(CtfError::validation(
                    format!("spec.required_subsequences[{idx}]"),
                    "required subsequence must be non-empty",
                ));
            }
            checked_rules = checked_rules.saturating_add(1);
            if !contains_subsequence(&bytes, &sub) {
                let metrics =
                    build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                return Ok(fail_verdict(
                    task,
                    format!("missing required subsequence at index {idx}"),
                    checked_rules,
                    metrics,
                ));
            }
        }
    }

    if let Some(forb_val) = spec.get("forbidden_subsequences").filter(|v| !v.is_null()) {
        let arr = forb_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.forbidden_subsequences", "expected array of hex strings")
        })?;
        if arr.len() > MAX_BYTE_SUBSEQUENCES {
            return Err(CtfError::validation(
                "spec.forbidden_subsequences",
                format!("forbidden_subsequences exceeds cap ({MAX_BYTE_SUBSEQUENCES})"),
            ));
        }
        for (idx, item) in arr.iter().enumerate() {
            let raw = item.as_str().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.forbidden_subsequences[{idx}]"),
                    "subsequence must be a hex string",
                )
            })?;
            let sub = parse_hex_bytes(
                raw,
                &format!("spec.forbidden_subsequences[{idx}]"),
                MAX_BYTE_CONSTRAINT_LEN,
            )?;
            if sub.is_empty() {
                return Err(CtfError::validation(
                    format!("spec.forbidden_subsequences[{idx}]"),
                    "forbidden subsequence must be non-empty",
                ));
            }
            checked_rules = checked_rules.saturating_add(1);
            if contains_subsequence(&bytes, &sub) {
                let metrics =
                    build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                return Ok(fail_verdict(
                    task,
                    format!("forbidden subsequence matched at index {idx}"),
                    checked_rules,
                    metrics,
                ));
            }
        }
    }

    if let Some(bytes_at_val) = spec.get("bytes_at").filter(|v| !v.is_null()) {
        let entries = bytes_at_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.bytes_at", "expected array of {offset, hex} objects")
        })?;
        if entries.len() > MAX_BYTE_FIELDS {
            return Err(CtfError::validation(
                "spec.bytes_at",
                format!("bytes_at count exceeds cap ({MAX_BYTE_FIELDS})"),
            ));
        }
        for (idx, item) in entries.iter().enumerate() {
            let obj = item.as_object().ok_or_else(|| {
                CtfError::validation(
                    format!("spec.bytes_at[{idx}]"),
                    "bytes_at entry must be an object with offset and hex",
                )
            })?;
            let offset = parse_usize_compat(
                obj.get("offset").ok_or_else(|| {
                    CtfError::validation(format!("spec.bytes_at[{idx}].offset"), "missing offset")
                })?,
                &format!("spec.bytes_at[{idx}].offset"),
            )?;
            let hex_raw = obj
                .get("hex")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CtfError::validation(format!("spec.bytes_at[{idx}].hex"), "missing hex string")
                })?;
            let expected = parse_hex_bytes(
                hex_raw,
                &format!("spec.bytes_at[{idx}].hex"),
                MAX_BYTE_CONSTRAINT_LEN,
            )?;
            if expected.is_empty() {
                return Err(CtfError::validation(
                    format!("spec.bytes_at[{idx}].hex"),
                    "bytes_at hex must be non-empty",
                ));
            }
            checked_rules = checked_rules.saturating_add(1);
            let actual_slice = offset
                .checked_add(expected.len())
                .and_then(|end| bytes.get(offset..end));
            match actual_slice {
                None => {
                    let metrics =
                        build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                    return Ok(fail_verdict(
                        task,
                        format!(
                            "bytes_at[{idx}] at offset {offset} len {} exceeds byte length {}",
                            expected.len(),
                            bytes.len()
                        ),
                        checked_rules,
                        metrics,
                    ));
                }
                Some(slice) if slice != expected.as_slice() => {
                    let mut metrics =
                        build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                    metrics.insert(String::from("failed_offset"), offset.to_string());
                    metrics.insert(String::from("observed_hex"), hex::encode(slice));
                    metrics.insert(String::from("expected_hex"), hex::encode(&expected));
                    return Ok(fail_verdict(
                        task,
                        format!(
                            "bytes_at[{idx}] mismatch at offset {offset}: got {}, expected {}",
                            hex::encode(slice),
                            hex::encode(&expected)
                        ),
                        checked_rules,
                        metrics,
                    ));
                }
                Some(_) => {}
            }
        }
    }

    if let Some(fields_val) = spec.get("fields").filter(|v| !v.is_null()) {
        let fields = fields_val.as_array().ok_or_else(|| {
            CtfError::validation("spec.fields", "expected array of field constraint objects")
        })?;
        if fields.len() > MAX_BYTE_FIELDS {
            return Err(CtfError::validation(
                "spec.fields",
                format!("fields count exceeds cap ({MAX_BYTE_FIELDS})"),
            ));
        }
        for (idx, field_val) in fields.iter().enumerate() {
            let f_obj = field_val.as_object().ok_or_else(|| {
                CtfError::validation(format!("spec.fields[{idx}]"), "field entry must be an object")
            })?;
            let label = f_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("field[{idx}]"));
            let offset = parse_usize_compat(
                f_obj.get("offset").ok_or_else(|| {
                    CtfError::validation(format!("spec.fields[{idx}].offset"), "missing offset")
                })?,
                &format!("spec.fields[{idx}].offset"),
            )?;
            let width = parse_usize_compat(
                f_obj.get("width").ok_or_else(|| {
                    CtfError::validation(format!("spec.fields[{idx}].width"), "missing width")
                })?,
                &format!("spec.fields[{idx}].width"),
            )?;
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(CtfError::validation(
                    format!("spec.fields[{idx}].width"),
                    "field width must be 1, 2, 4, or 8",
                ));
            }
            let endian = f_obj
                .get("endian")
                .and_then(Value::as_str)
                .unwrap_or("little");
            let little_endian = match endian {
                "little" | "le" => true,
                "big" | "be" => false,
                other => {
                    return Err(CtfError::validation(
                        format!("spec.fields[{idx}].endian"),
                        format!("unsupported endian `{other}`; expected `little` or `big`"),
                    ));
                }
            };

            checked_rules = checked_rules.saturating_add(1);
            let Some(raw_val) = read_uint_field(&bytes, offset, width, little_endian) else {
                let metrics =
                    build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
                return Ok(fail_verdict(
                    task,
                    format!(
                        "field `{label}` at offset {offset} width {width} exceeds byte length {}",
                        bytes.len()
                    ),
                    checked_rules,
                    metrics,
                ));
            };
            let masked_val = match f_obj.get("mask").filter(|v| !v.is_null()) {
                Some(mv) => {
                    let mask = parse_u64_compat(mv, &format!("spec.fields[{idx}].mask"))?;
                    raw_val & mask
                }
                None => raw_val,
            };
            let is_signed = f_obj
                .get("signed")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if is_signed {
                let signed_val = sign_extend_u64(masked_val, width);
                if let Some(eq_v) = f_obj.get("equals").filter(|v| !v.is_null()) {
                    let expected = parse_i64_compat(eq_v, &format!("spec.fields[{idx}].equals"))?;
                    if signed_val != expected {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), signed_val.to_string());
                        metrics.insert(String::from("expected_value"), expected.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` signed value {signed_val} != expected {expected}"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(ne_v) = f_obj.get("not_equals").filter(|v| !v.is_null()) {
                    let forbidden_vals: Vec<i64> = if let Some(arr) = ne_v.as_array() {
                        let mut out = Vec::with_capacity(arr.len());
                        for (n_idx, item) in arr.iter().enumerate() {
                            out.push(parse_i64_compat(
                                item,
                                &format!("spec.fields[{idx}].not_equals[{n_idx}]"),
                            )?);
                        }
                        out
                    } else {
                        vec![parse_i64_compat(
                            ne_v,
                            &format!("spec.fields[{idx}].not_equals"),
                        )?]
                    };
                    if forbidden_vals.contains(&signed_val) {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), signed_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` signed value {signed_val} violates not_equals"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(min_v) = f_obj.get("min").filter(|v| !v.is_null()) {
                    let lo = parse_i64_compat(min_v, &format!("spec.fields[{idx}].min"))?;
                    if signed_val < lo {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), signed_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` signed value {signed_val} violates min bound {lo}"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(max_v) = f_obj.get("max").filter(|v| !v.is_null()) {
                    let hi = parse_i64_compat(max_v, &format!("spec.fields[{idx}].max"))?;
                    if signed_val > hi {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), signed_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` signed value {signed_val} violates max bound {hi}"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
            } else {
                if let Some(eq_v) = f_obj.get("equals").filter(|v| !v.is_null()) {
                    let expected = parse_u64_compat(eq_v, &format!("spec.fields[{idx}].equals"))?;
                    if masked_val != expected {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), format!("0x{masked_val:x}"));
                        metrics.insert(String::from("expected_value"), format!("0x{expected:x}"));
                        return Ok(fail_verdict(
                            task,
                            format!(
                                "field `{label}` value 0x{masked_val:x} != expected 0x{expected:x}"
                            ),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(ne_v) = f_obj.get("not_equals").filter(|v| !v.is_null()) {
                    let forbidden_vals: Vec<u64> = if let Some(arr) = ne_v.as_array() {
                        let mut out = Vec::with_capacity(arr.len());
                        for (n_idx, item) in arr.iter().enumerate() {
                            out.push(parse_u64_compat(
                                item,
                                &format!("spec.fields[{idx}].not_equals[{n_idx}]"),
                            )?);
                        }
                        out
                    } else {
                        vec![parse_u64_compat(
                            ne_v,
                            &format!("spec.fields[{idx}].not_equals"),
                        )?]
                    };
                    if forbidden_vals.contains(&masked_val) {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), format!("0x{masked_val:x}"));
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` value 0x{masked_val:x} violates not_equals"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(min_v) = f_obj.get("min").filter(|v| !v.is_null()) {
                    let lo = parse_u64_compat(min_v, &format!("spec.fields[{idx}].min"))?;
                    if masked_val < lo {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), masked_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` value {masked_val} violates min bound {lo}"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                if let Some(max_v) = f_obj.get("max").filter(|v| !v.is_null()) {
                    let hi = parse_u64_compat(max_v, &format!("spec.fields[{idx}].max"))?;
                    if masked_val > hi {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), masked_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!("field `{label}` value {masked_val} violates max bound {hi}"),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
            }
            match (
                f_obj.get("align_mod").filter(|v| !v.is_null()),
                f_obj.get("align_rem").filter(|v| !v.is_null()),
            ) {
                (Some(mod_v), rem_opt) => {
                    let align_mod =
                        parse_u64_compat(mod_v, &format!("spec.fields[{idx}].align_mod"))?;
                    if align_mod == 0 {
                        return Err(CtfError::validation(
                            format!("spec.fields[{idx}].align_mod"),
                            "align_mod must be > 0",
                        ));
                    }
                    let align_rem = match rem_opt {
                        Some(rv) => {
                            parse_u64_compat(rv, &format!("spec.fields[{idx}].align_rem"))?
                        }
                        None => 0u64,
                    };
                    if align_rem >= align_mod {
                        return Err(CtfError::validation(
                            format!("spec.fields[{idx}].align_rem"),
                            "align_rem must be strictly less than align_mod",
                        ));
                    }
                    if masked_val % align_mod != align_rem {
                        let mut metrics = build_byte_metrics(
                            &bytes,
                            &actual_blake3,
                            &actual_sha256,
                            checked_rules,
                        );
                        metrics.insert(String::from("failed_field"), label.clone());
                        metrics.insert(String::from("observed_value"), masked_val.to_string());
                        return Ok(fail_verdict(
                            task,
                            format!(
                                "field `{label}` value {masked_val} % {align_mod} != {align_rem}"
                            ),
                            checked_rules,
                            metrics,
                        ));
                    }
                }
                (None, Some(_)) => {
                    return Err(CtfError::validation(
                        format!("spec.fields[{idx}].align_rem"),
                        "align_rem requires align_mod",
                    ));
                }
                (None, None) => {}
            }
        }
    }

    if let Some(exp_b3) = spec.get("expected_blake3").filter(|v| !v.is_null()) {
        let raw = exp_b3.as_str().ok_or_else(|| {
            CtfError::validation("spec.expected_blake3", "expected hex digest string")
        })?;
        let norm = parse_digest_hex(raw, "spec.expected_blake3", 32, "blake3:")?;
        checked_rules = checked_rules.saturating_add(1);
        if actual_blake3 != norm {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("blake3 digest mismatch: got {actual_blake3}, expected {norm}"),
                checked_rules,
                metrics,
            ));
        }
    }

    if let Some(exp_s2) = spec.get("expected_sha256").filter(|v| !v.is_null()) {
        let raw = exp_s2.as_str().ok_or_else(|| {
            CtfError::validation("spec.expected_sha256", "expected hex digest string")
        })?;
        let norm = parse_digest_hex(raw, "spec.expected_sha256", 32, "sha256:")?;
        checked_rules = checked_rules.saturating_add(1);
        if actual_sha256 != norm {
            let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, checked_rules);
            return Ok(fail_verdict(
                task,
                format!("sha256 digest mismatch: got {actual_sha256}, expected {norm}"),
                checked_rules,
                metrics,
            ));
        }
    }

    let spec_rules = checked_rules;
    if spec_rules == 0 {
        return Err(CtfError::validation(
            "spec",
            "byte_constraint requires at least one spec constraint rule",
        ));
    }

    let total_checked = spec_rules.saturating_add(candidate_checks);
    let metrics = build_byte_metrics(&bytes, &actual_blake3, &actual_sha256, total_checked);
    Ok(ok_verdict(
        task,
        "all byte constraints satisfied",
        total_checked,
        metrics,
    ))
}

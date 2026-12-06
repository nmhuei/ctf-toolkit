use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};

use ctf_core::models::MlTriage;
use zip::ZipArchive;

use super::engine::FileTriageOutcome;

const MAX_PICKLE_SCAN_BYTES: usize = 1024 * 1024;
const MAX_PICKLE_OPS: usize = 50_000;
const MAX_ZIP_ML_MEMBERS: usize = 128;
const MAX_SAFETENSORS_HEADER_BYTES: usize = 256 * 1024;
const MAX_ONNX_SCAN_BYTES: usize = 256 * 1024;
const MAX_IPYNB_SCAN_BYTES: usize = 1024 * 1024;

const SUSPICIOUS_CALLABLE_PREFIXES: &[&str] = &[
    "os.system",
    "os.popen",
    "os.exec",
    "os.spawn",
    "posix.system",
    "posix.popen",
    "nt.system",
    "subprocess.",
    "builtins.eval",
    "builtins.exec",
    "builtins.__import__",
    "__builtin__.eval",
    "__builtin__.exec",
    "__builtin__.__import__",
    "importlib.import_module",
    "pty.spawn",
    "commands.getoutput",
    "commands.getstatusoutput",
    "runpy.run_module",
    "runpy.run_path",
    "webbrowser.open",
    "ctypes.",
    "sys.modules",
];

const SUSPICIOUS_BARE_CALLABLES: &[&str] = &["eval", "exec", "__import__"];

pub(super) fn is_ml_inspectable(rel_path: &str, header: &[u8]) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".pkl")
        || lower.ends_with(".pickle")
        || lower.ends_with(".joblib")
        || lower.ends_with(".pt")
        || lower.ends_with(".pth")
        || lower.ends_with(".ckpt")
        || lower.ends_with(".npy")
        || lower.ends_with(".npz")
        || lower.ends_with(".keras")
        || lower.ends_with(".safetensors")
        || lower.ends_with(".gguf")
        || lower.ends_with(".onnx")
        || lower.ends_with(".ipynb")
    {
        return true;
    }
    header.starts_with(b"\x93NUMPY") || header.starts_with(b"GGUF")
}

pub(super) fn inspect_ml_file(
    rel_path: &str,
    file: &mut File,
    size_bytes: u64,
    header: &[u8],
    outcome: &mut FileTriageOutcome,
) {
    let lower = rel_path.to_ascii_lowercase();
    let triage = if lower.ends_with(".gguf") || header.starts_with(b"GGUF") {
        inspect_gguf_reader(rel_path, file)
    } else if lower.ends_with(".safetensors") {
        inspect_safetensors_reader(rel_path, file, size_bytes)
    } else if lower.ends_with(".npy") || header.starts_with(b"\x93NUMPY") {
        inspect_npy_reader(rel_path, file)
    } else if lower.ends_with(".npz") {
        inspect_npz_reader(rel_path, file)
    } else if lower.ends_with(".keras") {
        inspect_keras_reader(rel_path, file)
    } else if lower.ends_with(".pt") || lower.ends_with(".pth") || lower.ends_with(".ckpt") {
        if header.starts_with(b"PK\x03\x04") {
            inspect_pytorch_zip_reader(rel_path, file)
        } else {
            inspect_raw_pickle_reader(rel_path, "pytorch_legacy_pickle", file)
        }
    } else if lower.ends_with(".pkl") || lower.ends_with(".pickle") || lower.ends_with(".joblib") {
        let kind = if lower.ends_with(".joblib") {
            "joblib"
        } else {
            "pickle"
        };
        inspect_raw_pickle_reader(rel_path, kind, file)
    } else if lower.ends_with(".onnx") {
        inspect_onnx_reader(rel_path, file)
    } else if lower.ends_with(".ipynb") {
        inspect_ipynb_reader(rel_path, file)
    } else {
        None
    };

    if let Some(ml) = triage {
        emit_ml_signals(&ml, outcome);
        outcome.ml.push(ml);
    }
}

pub(super) fn inspect_ml_bytes(rel_path: &str, bytes: &[u8], outcome: &mut FileTriageOutcome) {
    let lower = rel_path.to_ascii_lowercase();
    let mut cursor = Cursor::new(bytes);
    let triage = if lower.ends_with(".gguf") || bytes.starts_with(b"GGUF") {
        inspect_gguf_reader(rel_path, &mut cursor)
    } else if lower.ends_with(".safetensors") {
        inspect_safetensors_reader(rel_path, &mut cursor, bytes.len() as u64)
    } else if lower.ends_with(".npy") || bytes.starts_with(b"\x93NUMPY") {
        inspect_npy_reader(rel_path, &mut cursor)
    } else if lower.ends_with(".npz") {
        inspect_npz_reader(rel_path, &mut cursor)
    } else if lower.ends_with(".keras") {
        inspect_keras_reader(rel_path, &mut cursor)
    } else if lower.ends_with(".pt") || lower.ends_with(".pth") || lower.ends_with(".ckpt") {
        if bytes.starts_with(b"PK\x03\x04") {
            inspect_pytorch_zip_reader(rel_path, &mut cursor)
        } else {
            inspect_raw_pickle_reader(rel_path, "pytorch_legacy_pickle", &mut cursor)
        }
    } else if lower.ends_with(".pkl") || lower.ends_with(".pickle") || lower.ends_with(".joblib") {
        let kind = if lower.ends_with(".joblib") {
            "joblib"
        } else {
            "pickle"
        };
        inspect_raw_pickle_reader(rel_path, kind, &mut cursor)
    } else if lower.ends_with(".onnx") {
        inspect_onnx_reader(rel_path, &mut cursor)
    } else if lower.ends_with(".ipynb") {
        inspect_ipynb_reader(rel_path, &mut cursor)
    } else {
        None
    };

    if let Some(ml) = triage {
        emit_ml_signals(&ml, outcome);
        outcome.ml.push(ml);
    }
}

fn emit_ml_signals(ml: &MlTriage, outcome: &mut FileTriageOutcome) {
    outcome.signals.push(format!("ml_{}", ml.kind));
    if ml.unsafe_pickle {
        outcome.signals.push(String::from("ml_pickle_unsafe"));
    }
    if !ml.suspicious_callables.is_empty() {
        outcome
            .signals
            .push(String::from("ml_pickle_suspicious_opcodes"));
    }
    for w in &ml.warnings {
        outcome.warnings.push(format!("{}: {w}", ml.path));
    }
}

fn read_bounded_from_start<R: Read + Seek>(reader: &mut R, cap: usize) -> Option<Vec<u8>> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    reader.take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn inspect_raw_pickle_reader<R: Read + Seek>(
    rel_path: &str,
    kind: &str,
    reader: &mut R,
) -> Option<MlTriage> {
    let buf = read_bounded_from_start(reader, MAX_PICKLE_SCAN_BYTES)?;
    let scan = scan_pickle_bytes(&buf);
    let mut warnings = Vec::new();
    if !scan.suspicious_callables.is_empty() {
        warnings.push(format!(
            "suspicious pickle callables: {}",
            scan.suspicious_callables.join(", ")
        ));
    }
    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: kind.to_owned(),
        unsafe_pickle: scan.unsafe_pickle,
        suspicious_callables: scan.suspicious_callables,
        details: scan.details,
        warnings,
    })
}

fn inspect_pytorch_zip_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut archive = ZipArchive::new(reader).ok()?;
    let total_entries = archive.len();
    let mut details = vec![format!("zip_entries={total_entries}")];
    let mut warnings = Vec::new();
    let mut suspicious_set = BTreeSet::new();
    let mut unsafe_pickle = false;
    let mut pkl_scanned = 0usize;
    let mut tensor_entries = 0usize;

    let limit = total_entries.min(MAX_ZIP_ML_MEMBERS);
    for idx in 0..limit {
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.contains("/data/") {
            tensor_entries = tensor_entries.saturating_add(1);
        }
        if lower.ends_with("data.pkl") || lower.ends_with(".pkl") || lower.ends_with(".pickle") {
            let mut buf = Vec::new();
            if entry
                .by_ref()
                .take(MAX_PICKLE_SCAN_BYTES as u64)
                .read_to_end(&mut buf)
                .is_ok()
            {
                pkl_scanned = pkl_scanned.saturating_add(1);
                let scan = scan_pickle_bytes(&buf);
                if scan.unsafe_pickle {
                    unsafe_pickle = true;
                }
                for c in scan.suspicious_callables {
                    suspicious_set.insert(c);
                }
                for d in scan.details {
                    if details.len() < 16 {
                        details.push(format!("{name}:{d}"));
                    }
                }
            }
        }
    }

    if tensor_entries > 0 {
        details.push(format!("tensor_blobs={tensor_entries}"));
    }
    details.push(format!("pickle_members_scanned={pkl_scanned}"));
    let suspicious_callables: Vec<String> = suspicious_set.into_iter().collect();
    if !suspicious_callables.is_empty() {
        warnings.push(format!(
            "pytorch archive contains suspicious pickle callables: {}",
            suspicious_callables.join(", ")
        ));
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("pytorch_zip"),
        unsafe_pickle,
        suspicious_callables,
        details,
        warnings,
    })
}

fn inspect_npy_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    let buf = read_bounded_from_start(reader, MAX_PICKLE_SCAN_BYTES)?;
    if !buf.starts_with(b"\x93NUMPY") || buf.len() < 10 {
        return None;
    }
    let major = *buf.get(6)?;
    let minor = *buf.get(7)?;
    let (hdr_start, hdr_len) = if major == 1 {
        let len = read_le_u16(&buf, 8)? as usize;
        (10usize, len)
    } else {
        let len = read_le_u32(&buf, 8)? as usize;
        (12usize, len)
    };
    let hdr_end = hdr_start.checked_add(hdr_len)?.min(buf.len());
    let hdr_text = String::from_utf8_lossy(buf.get(hdr_start..hdr_end)?).into_owned();
    let mut details = vec![format!("npy_version={major}.{minor}")];
    let mut warnings = Vec::new();
    let mut unsafe_pickle = false;
    let mut suspicious_callables = Vec::new();

    if let Some(descr) = extract_py_dict_field(&hdr_text, "descr") {
        details.push(format!("dtype={descr}"));
        if is_numpy_object_dtype(&descr) {
            unsafe_pickle = true;
            warnings.push(String::from(
                "numpy object dtype ('O') deserializes embedded pickle data",
            ));
            if let Some(payload) = buf.get(hdr_end..) {
                let scan = scan_pickle_bytes(payload);
                suspicious_callables = scan.suspicious_callables;
                if !suspicious_callables.is_empty() {
                    warnings.push(format!(
                        "numpy object pickle suspicious callables: {}",
                        suspicious_callables.join(", ")
                    ));
                }
            }
        }
    }
    if let Some(shape) = extract_py_dict_tuple(&hdr_text, "shape") {
        details.push(format!("shape={shape}"));
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("numpy_npy"),
        unsafe_pickle,
        suspicious_callables,
        details,
        warnings,
    })
}

fn inspect_npz_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut archive = ZipArchive::new(reader).ok()?;
    let total = archive.len();
    let mut details = vec![format!("npz_arrays={total}")];
    let mut warnings = Vec::new();
    let mut unsafe_pickle = false;
    let mut suspicious_set = BTreeSet::new();

    let limit = total.min(MAX_ZIP_ML_MEMBERS);
    for idx in 0..limit {
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".npy") {
            continue;
        }
        let mut head = Vec::new();
        if entry.by_ref().take(4096).read_to_end(&mut head).is_err() {
            continue;
        }
        if !head.starts_with(b"\x93NUMPY") || head.len() < 10 {
            continue;
        }
        let major = head.get(6).copied().unwrap_or(1);
        let (hdr_start, hdr_len) = if major == 1 {
            (10usize, read_le_u16(&head, 8).unwrap_or(0) as usize)
        } else {
            (12usize, read_le_u32(&head, 8).unwrap_or(0) as usize)
        };
        let hdr_end = hdr_start.saturating_add(hdr_len).min(head.len());
        let hdr_text = String::from_utf8_lossy(head.get(hdr_start..hdr_end).unwrap_or(&[]));
        if let Some(descr) = extract_py_dict_field(&hdr_text, "descr")
            && is_numpy_object_dtype(&descr)
        {
            unsafe_pickle = true;
            warnings.push(format!("npz member {name} uses object dtype ('O') pickle"));
            let mut rest = Vec::new();
            let _ = entry
                .by_ref()
                .take(MAX_PICKLE_SCAN_BYTES as u64)
                .read_to_end(&mut rest);
            let mut full = head;
            full.extend_from_slice(&rest);
            if let Some(payload) = full.get(hdr_end..) {
                let scan = scan_pickle_bytes(payload);
                for c in scan.suspicious_callables {
                    suspicious_set.insert(c);
                }
            }
        }
        if details.len() < 12 {
            details.push(format!("member={name}"));
        }
    }

    let suspicious_callables: Vec<String> = suspicious_set.into_iter().collect();
    if !suspicious_callables.is_empty() {
        warnings.push(format!(
            "npz object pickle suspicious callables: {}",
            suspicious_callables.join(", ")
        ));
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("numpy_npz"),
        unsafe_pickle,
        suspicious_callables,
        details,
        warnings,
    })
}

fn inspect_keras_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut archive = ZipArchive::new(reader).ok()?;
    let mut details = vec![format!("keras_entries={}", archive.len())];
    let mut warnings = Vec::new();
    let mut unsafe_pickle = false;
    let mut suspicious_callables = Vec::new();

    if let Ok(mut cfg) = archive.by_name("config.json") {
        let mut raw = Vec::new();
        if cfg
            .by_ref()
            .take(MAX_PICKLE_SCAN_BYTES as u64)
            .read_to_end(&mut raw)
            .is_ok()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
        {
            if let Some(cls) = val.get("class_name").and_then(|v| v.as_str()) {
                details.push(format!("model_class={cls}"));
            }
            let mut lambda_count = 0usize;
            find_keras_lambda_layers(&val, &mut lambda_count);
            if lambda_count > 0 {
                unsafe_pickle = true;
                suspicious_callables.push(String::from("keras.layers.Lambda"));
                details.push(format!("lambda_layers={lambda_count}"));
                warnings.push(format!(
                    "keras model contains {lambda_count} Lambda layer(s) capable of arbitrary code execution"
                ));
            }
        }
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("keras"),
        unsafe_pickle,
        suspicious_callables,
        details,
        warnings,
    })
}

fn find_keras_lambda_layers(val: &serde_json::Value, count: &mut usize) {
    match val {
        serde_json::Value::Object(map) => {
            if map
                .get("class_name")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("Lambda"))
            {
                *count = count.saturating_add(1);
            }
            for child in map.values() {
                find_keras_lambda_layers(child, count);
            }
        }
        serde_json::Value::Array(arr) => {
            for child in arr {
                find_keras_lambda_layers(child, count);
            }
        }
        _ => {}
    }
}

fn inspect_safetensors_reader<R: Read + Seek>(
    rel_path: &str,
    reader: &mut R,
    size_bytes: u64,
) -> Option<MlTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf).ok()?;
    let header_len = u64::from_le_bytes(len_buf);
    if header_len == 0 || header_len > size_bytes || header_len > 64 * 1024 * 1024 {
        return None;
    }
    let mut details = vec![format!("header_bytes={header_len}")];
    let mut warnings = Vec::new();
    let to_read = usize::try_from(header_len)
        .unwrap_or(MAX_SAFETENSORS_HEADER_BYTES)
        .min(MAX_SAFETENSORS_HEADER_BYTES);
    let mut hdr_bytes = vec![0u8; to_read];
    if reader.read_exact(&mut hdr_bytes).is_ok() {
        if (to_read as u64) == header_len {
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&hdr_bytes) {
                let mut tensor_count = 0usize;
                let mut dtypes = BTreeSet::new();
                for (k, v) in &map {
                    if k == "__metadata__" {
                        if let Some(meta_obj) = v.as_object() {
                            let keys: Vec<String> =
                                meta_obj.keys().take(8).cloned().collect();
                            if !keys.is_empty() {
                                details.push(format!("metadata_keys={}", keys.join(",")));
                            }
                        }
                    } else {
                        tensor_count = tensor_count.saturating_add(1);
                        if let Some(dt) = v.get("dtype").and_then(|d| d.as_str()) {
                            dtypes.insert(dt.to_owned());
                        }
                    }
                }
                details.push(format!("tensors={tensor_count}"));
                if !dtypes.is_empty() {
                    let dt_list: Vec<String> = dtypes.into_iter().take(6).collect();
                    details.push(format!("dtypes={}", dt_list.join(",")));
                }
            } else {
                warnings.push(String::from("invalid safetensors JSON header"));
            }
        } else {
            details.push(String::from("header_truncated_for_triage"));
        }
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("safetensors"),
        unsafe_pickle: false,
        suspicious_callables: Vec::new(),
        details,
        warnings,
    })
}

fn inspect_gguf_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut hdr = [0u8; 24];
    reader.read_exact(&mut hdr).ok()?;
    if hdr.get(0..4) != Some(b"GGUF") {
        return None;
    }
    let version = read_le_u32(&hdr, 4)?;
    let tensor_count = read_le_u64(&hdr, 8)?;
    let kv_count = read_le_u64(&hdr, 16)?;
    let mut details = vec![
        format!("gguf_version={version}"),
        format!("tensors={tensor_count}"),
        format!("metadata_kv={kv_count}"),
    ];

    let mut kv_buf = Vec::new();
    if reader.take(64 * 1024).read_to_end(&mut kv_buf).is_ok() {
        parse_gguf_kv_preview(&kv_buf, kv_count.min(32) as usize, &mut details);
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("gguf"),
        unsafe_pickle: false,
        suspicious_callables: Vec::new(),
        details,
        warnings: Vec::new(),
    })
}

fn parse_gguf_kv_preview(buf: &[u8], max_entries: usize, details: &mut Vec<String>) {
    let mut pos = 0usize;
    for _ in 0..max_entries {
        let Some((key, next_pos)) = read_gguf_string(buf, pos) else {
            break;
        };
        pos = next_pos;
        let Some(vtype) = read_le_u32(buf, pos) else {
            break;
        };
        pos = pos.saturating_add(4);
        match vtype {
            0 | 1 | 7 => {
                pos = pos.saturating_add(1);
            }
            2 | 3 => {
                pos = pos.saturating_add(2);
            }
            4..=6 => {
                pos = pos.saturating_add(4);
            }
            8 => {
                let Some((val, after_val)) = read_gguf_string(buf, pos) else {
                    break;
                };
                pos = after_val;
                if matches!(
                    key.as_str(),
                    "general.architecture" | "general.name" | "general.file_type"
                ) && details.len() < 12
                {
                    let clean: String = val.chars().take(64).collect();
                    details.push(format!("{key}={clean}"));
                }
            }
            10..=12 => {
                pos = pos.saturating_add(8);
            }
            _ => break,
        }
        if pos > buf.len() {
            break;
        }
    }
}

fn read_gguf_string(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    let len = usize::try_from(read_le_u64(buf, offset)?).ok()?;
    if len > 4096 {
        return None;
    }
    let start = offset.checked_add(8)?;
    let end = start.checked_add(len)?;
    let slice = buf.get(start..end)?;
    let s = String::from_utf8_lossy(slice).into_owned();
    Some((s, end))
}

fn inspect_onnx_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    let buf = read_bounded_from_start(reader, MAX_ONNX_SCAN_BYTES)?;
    if buf.is_empty() {
        return None;
    }
    let mut details = Vec::new();
    let mut pos = 0usize;
    let mut steps = 0usize;
    let mut found_valid_field = false;

    while pos < buf.len() && steps < 512 {
        steps = steps.saturating_add(1);
        let Some((tag, after_tag)) = read_proto_varint(&buf, pos) else {
            break;
        };
        pos = after_tag;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 {
            break;
        }
        match wire_type {
            0 => {
                let Some((val, next_pos)) = read_proto_varint(&buf, pos) else {
                    break;
                };
                pos = next_pos;
                if field_num == 1 && val <= 100 {
                    found_valid_field = true;
                    details.push(format!("ir_version={val}"));
                } else if field_num == 5 {
                    details.push(format!("model_version={val}"));
                }
            }
            1 => {
                let Some(next_pos) = pos.checked_add(8) else {
                    break;
                };
                if next_pos > buf.len() {
                    break;
                }
                pos = next_pos;
            }
            2 => {
                let Some((len_u64, data_start)) = read_proto_varint(&buf, pos) else {
                    break;
                };
                let Ok(len) = usize::try_from(len_u64) else {
                    break;
                };
                let Some(data_end) = data_start.checked_add(len) else {
                    break;
                };
                if let Some(slice) = buf.get(data_start..data_end.min(buf.len())) {
                    match field_num {
                        2 => {
                            if let Ok(s) = std::str::from_utf8(slice)
                                && !s.is_empty()
                            {
                                found_valid_field = true;
                                details.push(format!("producer={}", s.chars().take(64).collect::<String>()));
                            }
                        }
                        3 => {
                            if let Ok(s) = std::str::from_utf8(slice)
                                && !s.is_empty()
                            {
                                details.push(format!("producer_version={}", s.chars().take(32).collect::<String>()));
                            }
                        }
                        4 => {
                            if let Ok(s) = std::str::from_utf8(slice)
                                && !s.is_empty()
                            {
                                details.push(format!("domain={}", s.chars().take(64).collect::<String>()));
                            }
                        }
                        7 => {
                            found_valid_field = true;
                            details.push(format!("graph_bytes={len}"));
                        }
                        _ => {}
                    }
                }
                if data_end > buf.len() {
                    break;
                }
                pos = data_end;
            }
            5 => {
                let Some(next_pos) = pos.checked_add(4) else {
                    break;
                };
                if next_pos > buf.len() {
                    break;
                }
                pos = next_pos;
            }
            _ => break,
        }
    }

    if !found_valid_field && details.is_empty() {
        return None;
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("onnx"),
        unsafe_pickle: false,
        suspicious_callables: Vec::new(),
        details,
        warnings: Vec::new(),
    })
}

fn inspect_ipynb_reader<R: Read + Seek>(rel_path: &str, reader: &mut R) -> Option<MlTriage> {
    let buf = read_bounded_from_start(reader, MAX_IPYNB_SCAN_BYTES)?;
    let val: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    let cells = val.get("cells").and_then(|c| c.as_array())?;
    let mut details = vec![format!("cells={}", cells.len())];
    let mut warnings = Vec::new();
    let mut code_cells = 0usize;
    let mut shell_escapes = 0usize;

    if let Some(lang) = val
        .get("metadata")
        .and_then(|m| m.get("kernelspec"))
        .and_then(|k| k.get("language"))
        .and_then(|l| l.as_str())
    {
        details.push(format!("kernel_language={lang}"));
    }

    for cell in cells.iter().take(512) {
        if cell.get("cell_type").and_then(|v| v.as_str()) == Some("code") {
            code_cells = code_cells.saturating_add(1);
            let source_text = match cell.get("source") {
                Some(serde_json::Value::Array(lines)) => lines
                    .iter()
                    .filter_map(|l| l.as_str())
                    .collect::<Vec<_>>()
                    .join(""),
                Some(serde_json::Value::String(s)) => s.clone(),
                _ => String::new(),
            };
            for line in source_text.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with('!')
                    || trimmed.starts_with("%%bash")
                    || trimmed.starts_with("%%sh")
                    || trimmed.contains("os.system(")
                    || trimmed.contains("subprocess.")
                {
                    shell_escapes = shell_escapes.saturating_add(1);
                }
            }
        }
    }

    details.push(format!("code_cells={code_cells}"));
    if shell_escapes > 0 {
        warnings.push(format!(
            "notebook contains {shell_escapes} shell/subprocess execution line(s)"
        ));
    }

    Some(MlTriage {
        path: rel_path.to_owned(),
        kind: String::from("jupyter_ipynb"),
        unsafe_pickle: false,
        suspicious_callables: Vec::new(),
        details,
        warnings,
    })
}

struct PickleScanResult {
    unsafe_pickle: bool,
    suspicious_callables: Vec<String>,
    details: Vec<String>,
}

fn scan_pickle_bytes(bytes: &[u8]) -> PickleScanResult {
    let slice = bytes.get(..bytes.len().min(MAX_PICKLE_SCAN_BYTES)).unwrap_or(bytes);
    let mut pos = 0usize;
    let mut ops = 0usize;
    let mut protocol: Option<u8> = None;
    let mut callables = BTreeSet::new();
    let mut suspicious = BTreeSet::new();
    let mut recent_strings: Vec<String> = Vec::new();
    let mut memo: BTreeMap<u32, String> = BTreeMap::new();
    let mut memo_next: u32 = 0;
    let mut has_reduce = false;

    let push_recent = |stack: &mut Vec<String>, s: String| {
        if stack.len() >= 16 {
            stack.remove(0);
        }
        stack.push(s);
    };

    while pos < slice.len() && ops < MAX_PICKLE_OPS {
        let Some(&op) = slice.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);
        ops = ops.saturating_add(1);

        match op {
            b'.' => break,
            0x80 => {
                let Some(&ver) = slice.get(pos) else {
                    break;
                };
                protocol = Some(ver);
                pos = pos.saturating_add(1);
            }
            0x95 => {
                if pos.saturating_add(8) > slice.len() {
                    break;
                }
                pos = pos.saturating_add(8);
            }
            b'c' | b'i' => {
                let Some((module, p1)) = read_ascii_line(slice, pos) else {
                    break;
                };
                let Some((name, p2)) = read_ascii_line(slice, p1) else {
                    break;
                };
                pos = p2;
                let full = format!("{module}.{name}");
                if is_suspicious_pickle_callable(&full) {
                    suspicious.insert(full.clone());
                }
                if callables.len() < 32 {
                    callables.insert(full);
                }
                if op == b'i' {
                    has_reduce = true;
                }
            }
            0x93 => {
                if recent_strings.len() >= 2 {
                    let name = recent_strings.pop().unwrap_or_default();
                    let module = recent_strings.pop().unwrap_or_default();
                    let full = format!("{module}.{name}");
                    if is_suspicious_pickle_callable(&full) {
                        suspicious.insert(full.clone());
                    }
                    if callables.len() < 32 {
                        callables.insert(full);
                    }
                }
            }
            b'R' | b'o' | 0x81 | 0x92 => {
                has_reduce = true;
            }
            0x8c | b'U' => {
                let Some(&len) = slice.get(pos) else {
                    break;
                };
                let start = pos.saturating_add(1);
                let end = start.saturating_add(usize::from(len));
                if end > slice.len() {
                    break;
                }
                if let Some(s_bytes) = slice.get(start..end) {
                    let s = String::from_utf8_lossy(s_bytes).into_owned();
                    push_recent(&mut recent_strings, s);
                }
                pos = end;
            }
            b'X' | b'T' => {
                let Some(len) = read_le_u32(slice, pos) else {
                    break;
                };
                let start = pos.saturating_add(4);
                let Some(end) = start.checked_add(len as usize) else {
                    break;
                };
                if end > slice.len() {
                    break;
                }
                if len <= 256
                    && let Some(s_bytes) = slice.get(start..end)
                {
                    let s = String::from_utf8_lossy(s_bytes).into_owned();
                    push_recent(&mut recent_strings, s);
                }
                pos = end;
            }
            0x8d | 0x8e => {
                let Some(len) = read_le_u64(slice, pos) else {
                    break;
                };
                let start = pos.saturating_add(8);
                let Ok(len_usize) = usize::try_from(len) else {
                    break;
                };
                let Some(end) = start.checked_add(len_usize) else {
                    break;
                };
                if end > slice.len() {
                    break;
                }
                if op == 0x8d
                    && len <= 256
                    && let Some(s_bytes) = slice.get(start..end)
                {
                    let s = String::from_utf8_lossy(s_bytes).into_owned();
                    push_recent(&mut recent_strings, s);
                }
                pos = end;
            }
            b'S' | b'V' => {
                let Some((line, next_pos)) = read_ascii_line(slice, pos) else {
                    break;
                };
                let clean = line
                    .trim()
                    .trim_matches(['\'', '"'])
                    .to_owned();
                push_recent(&mut recent_strings, clean);
                pos = next_pos;
            }
            b'I' | b'F' | b'L' | b'g' | b'p' => {
                let Some((line, next_pos)) = read_ascii_line(slice, pos) else {
                    break;
                };
                if op == b'p'
                    && let Ok(slot) = line.trim().parse::<u32>()
                    && let Some(last) = recent_strings.last()
                    && memo.len() < 256
                {
                    memo.insert(slot, last.clone());
                } else if op == b'g'
                    && let Ok(slot) = line.trim().parse::<u32>()
                    && let Some(val) = memo.get(&slot)
                {
                    push_recent(&mut recent_strings, val.clone());
                }
                pos = next_pos;
            }
            b'q' => {
                let Some(&slot) = slice.get(pos) else {
                    break;
                };
                if let Some(last) = recent_strings.last()
                    && memo.len() < 256
                {
                    memo.insert(u32::from(slot), last.clone());
                }
                pos = pos.saturating_add(1);
            }
            b'r' => {
                let Some(slot) = read_le_u32(slice, pos) else {
                    break;
                };
                if let Some(last) = recent_strings.last()
                    && memo.len() < 256
                {
                    memo.insert(slot, last.clone());
                }
                pos = pos.saturating_add(4);
            }
            0x94 => {
                if let Some(last) = recent_strings.last()
                    && memo.len() < 256
                {
                    memo.insert(memo_next, last.clone());
                }
                memo_next = memo_next.saturating_add(1);
            }
            b'h' => {
                let Some(&slot) = slice.get(pos) else {
                    break;
                };
                if let Some(val) = memo.get(&u32::from(slot)) {
                    push_recent(&mut recent_strings, val.clone());
                }
                pos = pos.saturating_add(1);
            }
            b'j' => {
                let Some(slot) = read_le_u32(slice, pos) else {
                    break;
                };
                if let Some(val) = memo.get(&slot) {
                    push_recent(&mut recent_strings, val.clone());
                }
                pos = pos.saturating_add(4);
            }
            b'K' => {
                pos = pos.saturating_add(1);
            }
            b'M' => {
                pos = pos.saturating_add(2);
            }
            b'J' => {
                pos = pos.saturating_add(4);
            }
            b'G' => {
                pos = pos.saturating_add(8);
            }
            b'C' | 0x8a => {
                let Some(&len) = slice.get(pos) else {
                    break;
                };
                let end = pos.saturating_add(1).saturating_add(usize::from(len));
                if end > slice.len() {
                    break;
                }
                pos = end;
            }
            b'B' | 0x8b => {
                let Some(len) = read_le_u32(slice, pos) else {
                    break;
                };
                let Some(end) = pos.checked_add(4).and_then(|v| v.checked_add(len as usize)) else {
                    break;
                };
                if end > slice.len() {
                    break;
                }
                pos = end;
            }
            b'(' | b')' | b']' | b'}' | b'a' | b'b' | b'd' | b'e' | b'l' | b's' | b't' | b'u'
            | b'0' | b'1' | b'2' | b'N' | 0x82..=0x89 | 0x8f..=0x91 | 0x96..=0x9b => {}
            _ => break,
        }
    }

    let mut details = Vec::new();
    if let Some(ver) = protocol {
        details.push(format!("pickle_protocol={ver}"));
    }
    details.push(format!("pickle_ops_scanned={ops}"));
    if has_reduce {
        details.push(String::from("pickle_uses_reduce"));
    }
    if !callables.is_empty() {
        let preview: Vec<String> = callables.iter().take(6).cloned().collect();
        details.push(format!("callables={}", preview.join(",")));
    }

    let suspicious_callables: Vec<String> = suspicious.into_iter().collect();
    let unsafe_pickle = !suspicious_callables.is_empty();
    PickleScanResult {
        unsafe_pickle,
        suspicious_callables,
        details,
    }
}

fn is_suspicious_pickle_callable(callable: &str) -> bool {
    let lower = callable.to_ascii_lowercase();
    if SUSPICIOUS_CALLABLE_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return true;
    }
    if let Some((_, name)) = lower.rsplit_once('.') {
        return SUSPICIOUS_BARE_CALLABLES.contains(&name);
    }
    SUSPICIOUS_BARE_CALLABLES.contains(&lower.as_str())
}

fn is_numpy_object_dtype(descr: &str) -> bool {
    let clean = descr.trim().trim_matches(['\'', '"']);
    clean == "O" || clean.ends_with('O')
}

fn extract_py_dict_field(dict_str: &str, key: &str) -> Option<String> {
    let single = format!("'{key}'");
    let double = format!("\"{key}\"");
    let key_pos = dict_str.find(&single).or_else(|| dict_str.find(&double))?;
    let after_key = dict_str.get(key_pos..)?;
    let colon = after_key.find(':')?;
    let rest = after_key.get(colon.saturating_add(1)..)?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let after_q = rest.get(1..)?;
    let end_q = after_q.find(quote)?;
    Some(after_q.get(..end_q)?.to_owned())
}

fn extract_py_dict_tuple(dict_str: &str, key: &str) -> Option<String> {
    let single = format!("'{key}'");
    let double = format!("\"{key}\"");
    let key_pos = dict_str.find(&single).or_else(|| dict_str.find(&double))?;
    let after_key = dict_str.get(key_pos..)?;
    let colon = after_key.find(':')?;
    let rest = after_key.get(colon.saturating_add(1)..)?.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let end = rest.find(')')?;
    Some(rest.get(..end.saturating_add(1))?.to_owned())
}

fn read_ascii_line(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let rest = bytes.get(start..)?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    let line_slice = rest.get(..nl)?;
    let trimmed = line_slice.strip_suffix(b"\r").unwrap_or(line_slice);
    let text = String::from_utf8_lossy(trimmed).into_owned();
    Some((text, start.saturating_add(nl).saturating_add(1)))
}

fn read_proto_varint(bytes: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut pos = start;
    for _ in 0..10 {
        let &b = bytes.get(pos)?;
        pos = pos.saturating_add(1);
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift = shift.saturating_add(7);
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

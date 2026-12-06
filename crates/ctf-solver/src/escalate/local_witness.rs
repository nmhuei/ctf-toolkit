use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ctf_core::error::{CtfError, CtfResult};
use regex::Regex;
use serde_json::{Value, json};

use super::bytes::{blake3_hex, parse_digest_hex, parse_hex_bytes, parse_usize_compat};
use super::manifest::{ExecutionWitnessReceipt, canonical_json_string};
use super::{
    EscalateTask, EscalateVerdict, PolicyMode, VerifierKind, fail_verdict, ok_verdict, recipe,
    verify_math_task,
};
use crate::sandbox::{
    EnvPolicy, PermissionProfile, ProcessGroupDropGuard, SandboxCommandSpec, SystemdScopeCaps,
    VerifierBackend, VerifierCommandOptions, VerifierSandbox, WorkerBackend, WorkerSandbox,
    WorkerSandboxRole, append_bwrap_masked_binds_for_dir, apply_ssd_temp_env,
    build_sanitized_env_with_policy, create_ssd_tempdir, is_broad_or_sensitive_host_dir,
    is_bwrap_masked_filename,
};

pub const MIN_WITNESS_TIMEOUT_SECS: u64 = 1;
pub const MAX_WITNESS_TIMEOUT_SECS: u64 = 45;
const DEFAULT_WITNESS_TIMEOUT_SECS: u64 = 15;
pub const MAX_WITNESS_STDOUT_BYTES: usize = 256 * 1024;
const MAX_WITNESS_STDERR_BYTES: usize = 64 * 1024;
const MAX_WITNESS_STDERR_DRAIN_BYTES: usize = 4 * 1024 * 1024;
const MAX_HARNESS_FILE_BYTES: u64 = 1024 * 1024;
const MAX_ASSERTIONS: usize = 256;
const MAX_WITNESS_RO_FILES: usize = 16;
const MAX_WITNESS_ARGS: usize = 16;
const MAX_WITNESS_ARG_LEN: usize = 4_096;
const MAX_WITNESS_STDIN_BYTES: usize = 64 * 1024;
const MAX_REGEX_PATTERN_LEN: usize = 4_096;
const MAX_OBSERVED_METRIC_BYTES: usize = 65_536;
const MIN_RECIPE_TEST_TIMEOUT_SECS: u64 = 1;
const DEFAULT_RECIPE_TEST_TIMEOUT_SECS: u64 = 5;
const MAX_RECIPE_TEST_TIMEOUT_SECS: u64 = 30;
const MAX_RECIPE_TEST_VECTORS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CwdMode {
    Challenge,
    Worker,
}

#[derive(Debug, Clone, Copy)]
pub struct LocalWitnessContext<'a> {
    pub worker_dir: &'a Path,
    pub challenge_dir: Option<&'a Path>,
}

pub const ASSERT_OP_SCHEMA_NAMES: &[&str] = &[
    "eq",
    "ne",
    "contains",
    "not_contains",
    "regex",
    "in",
    "non_empty",
    "len_ge",
    "len_eq",
    "len_le",
    "gt",
    "ge",
    "lt",
    "le",
    "has_key",
    "eq_path",
    "ne_path",
    "gt_path",
    "lt_path",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertOp {
    Eq,
    Ne,
    Contains,
    NotContains,
    Regex,
    In,
    NonEmpty,
    LenGe,
    LenEq,
    LenLe,
    Gt,
    Ge,
    Lt,
    Le,
    HasKey,
    EqPath,
    NePath,
    GtPath,
    LtPath,
}

impl AssertOp {
    fn parse(raw: &str, field: &str) -> CtfResult<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "eq" | "==" | "equal" | "equals" => Ok(Self::Eq),
            "ne" | "!=" | "neq" | "not_eq" | "not_equal" => Ok(Self::Ne),
            "contains" => Ok(Self::Contains),
            "not_contains" => Ok(Self::NotContains),
            "regex" => Ok(Self::Regex),
            "in" => Ok(Self::In),
            "non_empty" | "nonempty" | "not_empty" => Ok(Self::NonEmpty),
            "len_ge" | "len_gte" | "min_len" => Ok(Self::LenGe),
            "len_eq" => Ok(Self::LenEq),
            "len_le" | "len_lte" | "max_len" => Ok(Self::LenLe),
            "gt" | ">" => Ok(Self::Gt),
            "ge" | "gte" | ">=" => Ok(Self::Ge),
            "lt" | "<" => Ok(Self::Lt),
            "le" | "lte" | "<=" => Ok(Self::Le),
            "has_key" | "contains_key" => Ok(Self::HasKey),
            "eq_path" => Ok(Self::EqPath),
            "ne_path" => Ok(Self::NePath),
            "gt_path" => Ok(Self::GtPath),
            "lt_path" => Ok(Self::LtPath),
            other => Err(CtfError::validation(
                field,
                format!(
                    "unsupported assertion op `{other}`; expected one of eq, ne, contains, not_contains, regex, in, non_empty, len_ge, len_eq, len_le, gt, ge, lt, le, has_key, eq_path, ne_path, gt_path, lt_path"
                ),
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Contains => "contains",
            Self::NotContains => "not_contains",
            Self::Regex => "regex",
            Self::In => "in",
            Self::NonEmpty => "non_empty",
            Self::LenGe => "len_ge",
            Self::LenEq => "len_eq",
            Self::LenLe => "len_le",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::HasKey => "has_key",
            Self::EqPath => "eq_path",
            Self::NePath => "ne_path",
            Self::GtPath => "gt_path",
            Self::LtPath => "lt_path",
        }
    }
}

struct WitnessAssertion {
    path: String,
    op: AssertOp,
    value: Option<Value>,
}

struct ParsedWitnessSpec {
    runner: String,
    harness_relpath: Option<String>,
    harness_kind: Option<String>,
    timeout_secs: u64,
    expected_harness_blake3: Option<String>,
    cwd_mode: CwdMode,
    ro_files: Vec<String>,
    args: Vec<String>,
    stdin_bytes: Option<Vec<u8>>,
    expected_exit_code: i32,
    assertions: Vec<WitnessAssertion>,
}

struct SandboxedRun {
    timed_out: bool,
    exit_code: i32,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
    backend_name: String,
    duration_ms: u64,
}

pub(super) fn validate_contained_relpath_syntax(
    raw: &str,
    field: &str,
    allowed_roots: &[&str],
) -> CtfResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation(field, "relative path must be non-empty"));
    }
    if trimmed.contains('\0') {
        return Err(CtfError::validation(field, "path must not contain NUL bytes"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(CtfError::validation(
            field,
            format!("path `{trimmed}` must be relative"),
        ));
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    field,
                    format!("path traversal is forbidden in `{trimmed}`"),
                ));
            }
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    CtfError::validation(field, "path segment must be valid UTF-8")
                })?;
                if s.is_empty() || s.starts_with('.') {
                    return Err(CtfError::validation(
                        field,
                        format!("hidden dotfile segment `{s}` is forbidden in `{trimmed}`"),
                    ));
                }
                segments.push(s.to_owned());
            }
        }
    }
    if segments.len() < 2 {
        return Err(CtfError::validation(
            field,
            format!(
                "path `{trimmed}` must target a file inside one of [{}]",
                allowed_roots.join(", ")
            ),
        ));
    }
    let first = segments.first().map(String::as_str).unwrap_or("");
    if !allowed_roots.contains(&first) {
        return Err(CtfError::validation(
            field,
            format!(
                "path `{trimmed}` must stay under [{}]",
                allowed_roots.join(", ")
            ),
        ));
    }
    Ok(segments.join("/"))
}

fn open_and_hash_harness(worker_dir: &Path, normalized_rel: &str) -> CtfResult<(PathBuf, String)> {
    let root_meta = fs::symlink_metadata(worker_dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CtfError::not_found("worker_dir", worker_dir.display().to_string())
        } else {
            CtfError::io(format!("inspecting worker_dir {}", worker_dir.display()), e)
        }
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(CtfError::validation(
            "worker_dir",
            format!(
                "worker_dir must be a regular non-symlink directory: {}",
                worker_dir.display()
            ),
        ));
    }
    let canon_worker = fs::canonicalize(worker_dir)
        .map_err(|e| CtfError::io(format!("canonicalizing {}", worker_dir.display()), e))?;

    let parts: Vec<&str> = normalized_rel.split('/').collect();
    let mut current = worker_dir.to_path_buf();
    for (idx, seg) in parts.iter().enumerate() {
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CtfError::not_found("harness_relpath", normalized_rel)
            } else {
                CtfError::io(format!("stat harness component {}", current.display()), e)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "harness_relpath",
                format!("symlink forbidden along harness path `{normalized_rel}`"),
            ));
        }
        let is_last = idx.saturating_add(1) == parts.len();
        if is_last {
            if !meta.is_file() {
                return Err(CtfError::validation(
                    "harness_relpath",
                    format!("harness `{normalized_rel}` is not a regular file"),
                ));
            }
        } else if !meta.is_dir() {
            return Err(CtfError::validation(
                "harness_relpath",
                format!("harness parent component `{seg}` is not a directory"),
            ));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&current).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return CtfError::validation(
                "harness_relpath",
                format!("refusing symlink harness `{normalized_rel}`"),
            );
        }
        CtfError::io(format!("opening harness {}", current.display()), e)
    })?;
    let fmeta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat open harness {}", current.display()), e))?;
    if !fmeta.is_file() {
        return Err(CtfError::validation(
            "harness_relpath",
            format!("harness `{normalized_rel}` is not a regular file"),
        ));
    }
    if fmeta.len() > MAX_HARNESS_FILE_BYTES {
        return Err(CtfError::validation(
            "harness_relpath",
            format!("harness exceeds maximum size ({MAX_HARNESS_FILE_BYTES} bytes)"),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(MAX_HARNESS_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::io(format!("reading harness {}", current.display()), e))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_HARNESS_FILE_BYTES {
        return Err(CtfError::validation(
            "harness_relpath",
            format!("harness exceeded maximum size ({MAX_HARNESS_FILE_BYTES} bytes)"),
        ));
    }

    let canon_harness = fs::canonicalize(&current)
        .map_err(|e| CtfError::io(format!("canonicalizing harness {}", current.display()), e))?;
    if !canon_harness.starts_with(&canon_worker) {
        return Err(CtfError::validation(
            "harness_relpath",
            format!("harness `{normalized_rel}` escapes worker_dir"),
        ));
    }

    let digest = blake3_hex(&buf);
    Ok((canon_harness, digest))
}

fn parse_assertion(val: &Value, idx: usize) -> CtfResult<WitnessAssertion> {
    let field = format!("spec.assertions[{idx}]");
    let obj = val
        .as_object()
        .ok_or_else(|| CtfError::validation(&field, "assertion must be a JSON object"))?;
    let path = obj
        .get("path")
        .or_else(|| obj.get("field"))
        .or_else(|| obj.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CtfError::validation(format!("{field}.path"), "missing non-empty path"))?
        .to_owned();
    let op_str = obj
        .get("op")
        .or_else(|| obj.get("kind"))
        .or_else(|| obj.get("operator"))
        .or_else(|| obj.get("cmp"))
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .ok_or_else(|| CtfError::validation(format!("{field}.op"), "missing assertion op"))?;
    let op = AssertOp::parse(op_str, &format!("{field}.op"))?;
    let value = obj
        .get("value")
        .or_else(|| obj.get("expected"))
        .or_else(|| obj.get("other_path"))
        .cloned();

    match op {
        AssertOp::NonEmpty => {}
        AssertOp::Eq | AssertOp::Ne | AssertOp::Contains | AssertOp::NotContains => {
            if value.is_none() {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    format!("op `{}` requires `value`", op.as_str()),
                ));
            }
        }
        AssertOp::Regex => {
            let pat = value
                .as_ref()
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CtfError::validation(format!("{field}.value"), "regex op requires string pattern")
                })?;
            if pat.len() > MAX_REGEX_PATTERN_LEN {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    format!("regex pattern exceeds {MAX_REGEX_PATTERN_LEN} bytes"),
                ));
            }
            Regex::new(pat).map_err(|e| {
                CtfError::validation(format!("{field}.value"), format!("invalid regex: {e}"))
            })?;
        }
        AssertOp::In => {
            if !value.as_ref().is_some_and(Value::is_array) {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    "`in` op requires JSON array value",
                ));
            }
        }
        AssertOp::LenGe | AssertOp::LenEq | AssertOp::LenLe => {
            let v = value.as_ref().ok_or_else(|| {
                CtfError::validation(
                    format!("{field}.value"),
                    format!("op `{}` requires non-negative integer", op.as_str()),
                )
            })?;
            let _ = parse_usize_compat(v, &format!("{field}.value"))?;
        }
        AssertOp::Gt | AssertOp::Ge | AssertOp::Lt | AssertOp::Le => {
            if !value.as_ref().is_some_and(Value::is_number) {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    format!("op `{}` requires numeric value", op.as_str()),
                ));
            }
        }
        AssertOp::HasKey => {
            if !value.as_ref().is_some_and(Value::is_string) {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    "has_key op requires string key",
                ));
            }
        }
        AssertOp::EqPath | AssertOp::NePath | AssertOp::GtPath | AssertOp::LtPath => {
            let rhs_path = value
                .as_ref()
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if rhs_path.is_none() {
                return Err(CtfError::validation(
                    format!("{field}.value"),
                    format!("op `{}` requires non-empty JSON path string", op.as_str()),
                ));
            }
        }
    }

    Ok(WitnessAssertion { path, op, value })
}

fn is_baseline_path(path: &str) -> bool {
    path == "baseline" || path.starts_with("baseline.")
}

fn is_candidate_path(path: &str) -> bool {
    path == "candidate"
        || path.starts_with("candidate.")
        || path == "exports"
        || path.starts_with("exports.")
}

fn validate_worker_ro_relpath(raw: &str, field: &str) -> CtfResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtfError::validation(field, "ro_files path must be non-empty"));
    }
    if trimmed.contains('\0') {
        return Err(CtfError::validation(field, "path must not contain NUL bytes"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(CtfError::validation(
            field,
            format!("ro_files path `{trimmed}` must be relative"),
        ));
    }
    let mut segments: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtfError::validation(
                    field,
                    format!("path traversal is forbidden in `{trimmed}`"),
                ));
            }
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    CtfError::validation(field, "path segment must be valid UTF-8")
                })?;
                if s.is_empty() || s.starts_with('.') {
                    return Err(CtfError::validation(
                        field,
                        format!("hidden dotfile segment `{s}` is forbidden in `{trimmed}`"),
                    ));
                }
                segments.push(s.to_owned());
            }
        }
    }
    let Some(last) = segments.last() else {
        return Err(CtfError::validation(field, "ro_files path must name a file"));
    };
    if is_bwrap_masked_filename(last, segments.len() == 1) {
        return Err(CtfError::validation(
            field,
            format!("sensitive file `{trimmed}` cannot be mounted via ro_files"),
        ));
    }
    Ok(segments.join("/"))
}

fn resolve_worker_ro_file(worker_dir: &Path, normalized_rel: &str) -> CtfResult<PathBuf> {
    let canon_worker = fs::canonicalize(worker_dir)
        .map_err(|e| CtfError::io(format!("canonicalizing {}", worker_dir.display()), e))?;
    let parts: Vec<&str> = normalized_rel.split('/').collect();
    let mut current = worker_dir.to_path_buf();
    for (idx, seg) in parts.iter().enumerate() {
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CtfError::not_found("spec.ro_files", normalized_rel)
            } else {
                CtfError::io(format!("stat ro_file component {}", current.display()), e)
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(CtfError::validation(
                "spec.ro_files",
                format!("symlink forbidden along ro_files path `{normalized_rel}`"),
            ));
        }
        let is_last = idx.saturating_add(1) == parts.len();
        if is_last {
            if !meta.is_file() {
                return Err(CtfError::validation(
                    "spec.ro_files",
                    format!("ro_files entry `{normalized_rel}` is not a regular file"),
                ));
            }
        } else if !meta.is_dir() {
            return Err(CtfError::validation(
                "spec.ro_files",
                format!("ro_files parent component `{seg}` is not a directory"),
            ));
        }
    }
    let canon_file = fs::canonicalize(&current)
        .map_err(|e| CtfError::io(format!("canonicalizing ro_file {}", current.display()), e))?;
    if !canon_file.starts_with(&canon_worker) {
        return Err(CtfError::validation(
            "spec.ro_files",
            format!("ro_files entry `{normalized_rel}` escapes worker_dir"),
        ));
    }
    Ok(canon_file)
}

fn check_anti_tautology(assertions: &[WitnessAssertion], harness_kind: Option<&str>) -> bool {
    let has_cross_path_diff = assertions.iter().any(|a| {
        matches!(a.op, AssertOp::NePath | AssertOp::GtPath | AssertOp::LtPath)
            && a.value.as_ref().and_then(Value::as_str).is_some_and(|rhs| {
                let rhs = rhs.trim();
                (is_baseline_path(&a.path) && is_candidate_path(rhs))
                    || (is_candidate_path(&a.path) && is_baseline_path(rhs))
            })
    });
    if has_cross_path_diff {
        return true;
    }

    let b_substantive: Vec<&WitnessAssertion> = assertions
        .iter()
        .filter(|a| {
            is_baseline_path(&a.path) && !matches!(a.op, AssertOp::NonEmpty | AssertOp::HasKey)
        })
        .collect();
    let c_substantive: Vec<&WitnessAssertion> = assertions
        .iter()
        .filter(|a| {
            is_candidate_path(&a.path) && !matches!(a.op, AssertOp::NonEmpty | AssertOp::HasKey)
        })
        .collect();
    if !b_substantive.is_empty() && !c_substantive.is_empty() {
        let has_differentiating = b_substantive.iter().any(|b| {
            c_substantive.iter().any(|c| {
                b.op != c.op
                    || match (&b.value, &c.value) {
                        (Some(bv), Some(cv)) => !json_values_equal(bv, cv),
                        (None, None) => false,
                        _ => true,
                    }
            })
        });
        if has_differentiating {
            return true;
        }
    }

    let is_python_codec = harness_kind.is_some_and(|k| k.eq_ignore_ascii_case("python_codec"));
    if is_python_codec
        && assertions.iter().any(|a| {
            (a.path == "tampered_valid" || a.path.ends_with(".tampered_valid"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(false))
        })
    {
        return true;
    }
    let is_image_roundtrip =
        harness_kind.is_some_and(|k| k.eq_ignore_ascii_case("image_roundtrip"));
    if is_image_roundtrip {
        let has_reencoded_match = assertions.iter().any(|a| {
            (a.path == "reencoded_matches_input"
                || a.path.ends_with(".reencoded_matches_input"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(true))
        });
        let has_tampered_reject = assertions.iter().any(|a| {
            (a.path == "tampered_matches_input"
                || a.path.ends_with(".tampered_matches_input"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(false))
        });
        if has_reencoded_match && has_tampered_reject {
            return true;
        }
    }
    let is_archive_recovery =
        harness_kind.is_some_and(|k| k.eq_ignore_ascii_case("archive_recovery"));
    if is_archive_recovery {
        let zero = json!(0);
        let one = json!(1);
        let has_crc_positive = assertions.iter().any(|a| {
            let path_ok =
                a.path == "crc_matched_count" || a.path.ends_with(".crc_matched_count");
            if !path_ok {
                return false;
            }
            match a.op {
                AssertOp::Gt => a
                    .value
                    .as_ref()
                    .and_then(|v| json_number_cmp(v, &zero))
                    .is_some_and(|ord| matches!(ord, Ordering::Equal | Ordering::Greater)),
                AssertOp::Ge => a
                    .value
                    .as_ref()
                    .and_then(|v| json_number_cmp(v, &one))
                    .is_some_and(|ord| matches!(ord, Ordering::Equal | Ordering::Greater)),
                AssertOp::Eq => a
                    .value
                    .as_ref()
                    .and_then(|v| json_number_cmp(v, &zero))
                    .is_some_and(|ord| ord == Ordering::Greater),
                _ => false,
            }
        });
        let has_tampered_crc_reject = assertions.iter().any(|a| {
            (a.path == "tampered_crc_matched" || a.path.ends_with(".tampered_crc_matched"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(false))
        });
        if has_crc_positive && has_tampered_crc_reject {
            return true;
        }
    }
    let is_reduce_lift_toy =
        harness_kind.is_some_and(|k| k.eq_ignore_ascii_case("reduce_lift_toy"));
    if is_reduce_lift_toy {
        let two = json!(2);
        let one = json!(1);
        let has_multi_scale = assertions.iter().any(|a| {
            let path_ok = a.path == "scales_passed" || a.path.ends_with(".scales_passed");
            if !path_ok {
                return false;
            }
            match a.op {
                AssertOp::Ge | AssertOp::Eq => a
                    .value
                    .as_ref()
                    .and_then(|v| json_number_cmp(v, &two))
                    .is_some_and(|ord| matches!(ord, Ordering::Equal | Ordering::Greater)),
                AssertOp::Gt => a
                    .value
                    .as_ref()
                    .and_then(|v| json_number_cmp(v, &one))
                    .is_some_and(|ord| matches!(ord, Ordering::Equal | Ordering::Greater)),
                _ => false,
            }
        });
        let has_tampered = assertions.iter().any(|a| {
            (a.path == "tampered_rejected" || a.path.ends_with(".tampered_rejected"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(true))
        });
        let has_invariants = assertions.iter().any(|a| {
            (a.path == "target_invariants_ok" || a.path.ends_with(".target_invariants_ok"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(true))
        });
        let has_solver_pin = assertions.iter().any(|a| {
            (a.path == "exports.solver_blake3" || a.path == "solver_blake3")
                && matches!(a.op, AssertOp::NonEmpty | AssertOp::LenEq | AssertOp::Regex)
        });
        if has_multi_scale && has_tampered && has_invariants && has_solver_pin {
            return true;
        }
    }
    let is_diff_oracle =
        harness_kind.is_some_and(|k| k.eq_ignore_ascii_case("differential_oracle"));
    if is_diff_oracle {
        let has_trace = assertions.iter().any(|a| {
            (a.path == "trace_blake3" || a.path.ends_with(".trace_blake3"))
                && matches!(a.op, AssertOp::NonEmpty | AssertOp::Eq | AssertOp::LenEq)
        });
        let has_match = assertions.iter().any(|a| {
            ((a.path == "surrogate_matches" || a.path.ends_with(".surrogate_matches"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(true)))
                || (a.op == AssertOp::EqPath
                    && a.value.as_ref().and_then(Value::as_str).is_some_and(|rhs| {
                        (a.path.starts_with("target.") && rhs.trim().starts_with("surrogate."))
                            || (a.path.starts_with("surrogate.") && rhs.trim().starts_with("target."))
                    }))
        });
        let has_tampered = assertions.iter().any(|a| {
            (a.path == "tampered_rejected" || a.path.ends_with(".tampered_rejected"))
                && a.op == AssertOp::Eq
                && a.value == Some(Value::Bool(true))
        });
        if has_trace && has_match && has_tampered {
            return true;
        }
    }
    false
}

fn parse_witness_spec_value(spec_val: &Value) -> CtfResult<ParsedWitnessSpec> {
    let spec = spec_val.as_object().ok_or_else(|| {
        CtfError::validation("spec", "local_command_witness spec must be a JSON object")
    })?;
    let runner_raw = spec
        .get("runner")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CtfError::validation(
                "spec.runner",
                "missing runner (`python3`, `node`, `sage`, `gp`, or `sage_python`)",
            )
        })?
        .trim();
    if !matches!(runner_raw, "python3" | "node" | "sage" | "gp" | "sage_python") {
        return Err(CtfError::validation(
            "spec.runner",
            format!(
                "disallowed runner `{runner_raw}`; only `python3`, `node`, `sage`, `gp`, and `sage_python` are permitted"
            ),
        ));
    }

    let harness_relpath = match spec.get("harness_relpath").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.harness_relpath", "harness_relpath must be a string")
            })?;
            Some(validate_contained_relpath_syntax(
                raw,
                "spec.harness_relpath",
                &["scratch", "stages"],
            )?)
        }
        None => None,
    };

    let harness_kind = spec
        .get("harness_kind")
        .or_else(|| spec.get("mode"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let timeout_secs = match spec.get("timeout_secs").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                CtfError::validation("spec.timeout_secs", "timeout_secs must be an integer")
            })?;
            raw.clamp(MIN_WITNESS_TIMEOUT_SECS, MAX_WITNESS_TIMEOUT_SECS)
        }
        None => DEFAULT_WITNESS_TIMEOUT_SECS,
    };

    let expected_harness_blake3 = match spec
        .get("expected_harness_blake3")
        .or_else(|| spec.get("harness_blake3"))
        .filter(|v| !v.is_null())
    {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.expected_harness_blake3", "expected hex digest string")
            })?;
            Some(parse_digest_hex(
                raw,
                "spec.expected_harness_blake3",
                32,
                "blake3:",
            )?)
        }
        None => None,
    };

    let cwd_mode = match spec
        .get("cwd_mode")
        .filter(|v| !v.is_null())
        .and_then(Value::as_str)
    {
        None | Some("challenge") => CwdMode::Challenge,
        Some("worker") => CwdMode::Worker,
        Some(other) => {
            return Err(CtfError::validation(
                "spec.cwd_mode",
                format!("unsupported cwd_mode `{other}`; expected `challenge` or `worker`"),
            ));
        }
    };

    let ro_files = match spec.get("ro_files").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                CtfError::validation("spec.ro_files", "ro_files must be an array of relative paths")
            })?;
            if arr.len() > MAX_WITNESS_RO_FILES {
                return Err(CtfError::validation(
                    "spec.ro_files",
                    format!("ro_files exceeds cap ({MAX_WITNESS_RO_FILES})"),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    CtfError::validation(
                        format!("spec.ro_files[{idx}]"),
                        "ro_files entry must be a string",
                    )
                })?;
                out.push(validate_worker_ro_relpath(s, &format!("spec.ro_files[{idx}]"))?);
            }
            out
        }
    };

    let args = match spec.get("args").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                CtfError::validation("spec.args", "args must be an array of strings")
            })?;
            if arr.len() > MAX_WITNESS_ARGS {
                return Err(CtfError::validation(
                    "spec.args",
                    format!("args exceeds cap ({MAX_WITNESS_ARGS})"),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    CtfError::validation(format!("spec.args[{idx}]"), "arg must be a string")
                })?;
                if s.len() > MAX_WITNESS_ARG_LEN {
                    return Err(CtfError::validation(
                        format!("spec.args[{idx}]"),
                        format!("arg exceeds {MAX_WITNESS_ARG_LEN} bytes"),
                    ));
                }
                if s.contains('\0') {
                    return Err(CtfError::validation(
                        format!("spec.args[{idx}]"),
                        "arg must not contain NUL bytes",
                    ));
                }
                out.push(s.to_owned());
            }
            out
        }
    };

    let stdin_bytes = match spec.get("stdin_hex").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation("spec.stdin_hex", "stdin_hex must be a hex string")
            })?;
            Some(parse_hex_bytes(
                raw,
                "spec.stdin_hex",
                MAX_WITNESS_STDIN_BYTES,
            )?)
        }
    };

    let expected_exit_code = match spec.get("expected_exit_code").filter(|v| !v.is_null()) {
        None => 0i32,
        Some(v) => {
            let raw = v.as_i64().ok_or_else(|| {
                CtfError::validation(
                    "spec.expected_exit_code",
                    "expected_exit_code must be an integer",
                )
            })?;
            i32::try_from(raw).map_err(|_| {
                CtfError::validation(
                    "spec.expected_exit_code",
                    "expected_exit_code out of i32 range",
                )
            })?
        }
    };

    let assertions_arr = spec
        .get("assertions")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::validation("spec.assertions", "missing assertions array"))?;
    if assertions_arr.is_empty() || assertions_arr.len() > MAX_ASSERTIONS {
        return Err(CtfError::validation(
            "spec.assertions",
            format!("assertions count must be in 1..={MAX_ASSERTIONS}"),
        ));
    }
    let mut assertions = Vec::with_capacity(assertions_arr.len());
    for (idx, item) in assertions_arr.iter().enumerate() {
        assertions.push(parse_assertion(item, idx)?);
    }

    Ok(ParsedWitnessSpec {
        runner: runner_raw.to_owned(),
        harness_relpath,
        harness_kind,
        timeout_secs,
        expected_harness_blake3,
        cwd_mode,
        ro_files,
        args,
        stdin_bytes,
        expected_exit_code,
        assertions,
    })
}

fn parse_witness_spec(task: &EscalateTask) -> CtfResult<ParsedWitnessSpec> {
    parse_witness_spec_value(&task.spec)
}

pub fn validate_local_witness_spec(spec: &Value) -> CtfResult<()> {
    let parsed = parse_witness_spec_value(spec)?;
    if !check_anti_tautology(&parsed.assertions, parsed.harness_kind.as_deref()) {
        return Err(CtfError::validation(
            "spec.assertions",
            "anti-tautology check failed: local_command_witness requires non-vacuous differential `baseline.*` vs `candidate.*`/`exports.*` assertions (or mode-specific negative controls)",
        ));
    }
    Ok(())
}

fn resolve_harness_relpath(spec: &ParsedWitnessSpec, candidate: &Value) -> CtfResult<String> {
    if let Some(cand_runner) = candidate.get("runner").and_then(Value::as_str)
        && cand_runner.trim() != spec.runner
    {
        return Err(CtfError::validation(
            "candidate.runner",
            format!(
                "candidate.runner `{}` does not match spec.runner `{}`",
                cand_runner.trim(),
                spec.runner
            ),
        ));
    }

    let cand_rel = match candidate.get("harness_relpath").filter(|v| !v.is_null()) {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| {
                CtfError::validation(
                    "candidate.harness_relpath",
                    "harness_relpath must be a string",
                )
            })?;
            Some(validate_contained_relpath_syntax(
                raw,
                "candidate.harness_relpath",
                &["scratch", "stages"],
            )?)
        }
        None => None,
    };

    match (&spec.harness_relpath, cand_rel) {
        (Some(sr), Some(cr)) => {
            if sr != &cr {
                return Err(CtfError::validation(
                    "candidate.harness_relpath",
                    format!("candidate.harness_relpath `{cr}` disagrees with spec `{sr}`"),
                ));
            }
            Ok(cr)
        }
        (Some(sr), None) => Ok(sr.clone()),
        (None, Some(cr)) => Ok(cr),
        (None, None) => Err(CtfError::validation(
            "harness_relpath",
            "local_command_witness requires harness_relpath in spec or candidate",
        )),
    }
}

fn resolve_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for seg in path.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn json_number_cmp(a: &Value, b: &Value) -> Option<Ordering> {
    let to_i128 = |v: &Value| -> Option<i128> {
        if let Some(i) = v.as_i64() {
            Some(i128::from(i))
        } else {
            v.as_u64().map(i128::from)
        }
    };
    if let (Some(ai), Some(bi)) = (to_i128(a), to_i128(b)) {
        return Some(ai.cmp(&bi));
    }
    let af = a.as_f64()?;
    let bf = b.as_f64()?;
    if !af.is_finite() || !bf.is_finite() {
        return None;
    }
    af.partial_cmp(&bf)
}

fn json_values_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    if a.is_number() && b.is_number() {
        return json_number_cmp(a, b) == Some(Ordering::Equal);
    }
    false
}

fn evaluate_assertion(observed: &Value, assertion: &WitnessAssertion) -> Result<(), String> {
    let Some(actual) = resolve_json_path(observed, &assertion.path) else {
        return Err(format!("missing observed path `{}`", assertion.path));
    };
    match assertion.op {
        AssertOp::Eq => {
            let expected = assertion.value.as_ref().unwrap_or(&Value::Null);
            if json_values_equal(actual, expected) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` expected {} == {}",
                    assertion.path, actual, expected
                ))
            }
        }
        AssertOp::Ne => {
            let unexpected = assertion.value.as_ref().unwrap_or(&Value::Null);
            if !json_values_equal(actual, unexpected) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` expected {} != {}",
                    assertion.path, actual, unexpected
                ))
            }
        }
        AssertOp::Contains => {
            let needle = assertion.value.as_ref().unwrap_or(&Value::Null);
            let ok = match actual {
                Value::String(s) => needle.as_str().is_some_and(|n| s.contains(n)),
                Value::Array(arr) => arr.iter().any(|item| json_values_equal(item, needle)),
                Value::Object(map) => needle.as_str().is_some_and(|k| map.contains_key(k)),
                _ => false,
            };
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} does not contain {}",
                    assertion.path, actual, needle
                ))
            }
        }
        AssertOp::NotContains => {
            let needle = assertion.value.as_ref().unwrap_or(&Value::Null);
            let contains = match actual {
                Value::String(s) => needle.as_str().is_some_and(|n| s.contains(n)),
                Value::Array(arr) => arr.iter().any(|item| json_values_equal(item, needle)),
                Value::Object(map) => needle.as_str().is_some_and(|k| map.contains_key(k)),
                _ => {
                    return Err(format!(
                        "path `{}` is not string/array/object for not_contains",
                        assertion.path
                    ));
                }
            };
            if !contains {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` unexpectedly contains {}",
                    assertion.path, needle
                ))
            }
        }
        AssertOp::Regex => {
            let Some(pat) = assertion.value.as_ref().and_then(Value::as_str) else {
                return Err(format!("path `{}` invalid regex pattern", assertion.path));
            };
            let Some(s) = actual.as_str() else {
                return Err(format!(
                    "path `{}` expected string for regex match, got {}",
                    assertion.path, actual
                ));
            };
            let re = Regex::new(pat).map_err(|e| format!("regex compile error: {e}"))?;
            if re.is_match(s) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` string did not match regex `{pat}`",
                    assertion.path
                ))
            }
        }
        AssertOp::In => {
            let Some(arr) = assertion.value.as_ref().and_then(Value::as_array) else {
                return Err(format!("path `{}` invalid `in` array", assertion.path));
            };
            if arr.iter().any(|item| json_values_equal(actual, item)) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} not in allowed set",
                    assertion.path, actual
                ))
            }
        }
        AssertOp::NonEmpty => {
            let ok = match actual {
                Value::Null => false,
                Value::String(s) => !s.is_empty(),
                Value::Array(a) => !a.is_empty(),
                Value::Object(m) => !m.is_empty(),
                Value::Bool(_) | Value::Number(_) => true,
            };
            if ok {
                Ok(())
            } else {
                Err(format!("path `{}` is empty or null", assertion.path))
            }
        }
        AssertOp::LenGe | AssertOp::LenEq | AssertOp::LenLe => {
            let bound = assertion
                .value
                .as_ref()
                .and_then(|v| parse_usize_compat(v, assertion.op.as_str()).ok())
                .unwrap_or(0);
            let actual_len = match actual {
                Value::String(s) => Some(s.len()),
                Value::Array(a) => Some(a.len()),
                Value::Object(m) => Some(m.len()),
                _ => None,
            };
            match (actual_len, assertion.op) {
                (Some(len), AssertOp::LenGe) if len >= bound => Ok(()),
                (Some(len), AssertOp::LenEq) if len == bound => Ok(()),
                (Some(len), AssertOp::LenLe) if len <= bound => Ok(()),
                (Some(len), _) => Err(format!(
                    "path `{}` length {len} violates {} bound {bound}",
                    assertion.path,
                    assertion.op.as_str()
                )),
                (None, _) => Err(format!(
                    "path `{}` does not have a measurable length",
                    assertion.path
                )),
            }
        }
        AssertOp::Gt => {
            let rhs = assertion.value.as_ref().unwrap_or(&Value::Null);
            if json_number_cmp(actual, rhs) == Some(Ordering::Greater) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} is not > {} bound",
                    assertion.path, actual, rhs
                ))
            }
        }
        AssertOp::Ge => {
            let rhs = assertion.value.as_ref().unwrap_or(&Value::Null);
            if matches!(
                json_number_cmp(actual, rhs),
                Some(Ordering::Greater | Ordering::Equal)
            ) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} is not >= {} bound",
                    assertion.path, actual, rhs
                ))
            }
        }
        AssertOp::Lt => {
            let rhs = assertion.value.as_ref().unwrap_or(&Value::Null);
            if json_number_cmp(actual, rhs) == Some(Ordering::Less) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} is not < {} bound",
                    assertion.path, actual, rhs
                ))
            }
        }
        AssertOp::Le => {
            let rhs = assertion.value.as_ref().unwrap_or(&Value::Null);
            if matches!(
                json_number_cmp(actual, rhs),
                Some(Ordering::Less | Ordering::Equal)
            ) {
                Ok(())
            } else {
                Err(format!(
                    "path `{}` value {} is not <= {} bound",
                    assertion.path, actual, rhs
                ))
            }
        }
        AssertOp::HasKey => {
            let Some(key) = assertion.value.as_ref().and_then(Value::as_str) else {
                return Err(format!("path `{}` invalid has_key", assertion.path));
            };
            match actual.as_object() {
                Some(map) if map.contains_key(key) => Ok(()),
                Some(_) => Err(format!("path `{}` object missing key `{key}`", assertion.path)),
                None => Err(format!(
                    "path `{}` is not a JSON object for has_key `{key}`",
                    assertion.path
                )),
            }
        }
        AssertOp::EqPath | AssertOp::NePath | AssertOp::GtPath | AssertOp::LtPath => {
            let Some(rhs_path) = assertion
                .value
                .as_ref()
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(format!(
                    "path `{}` invalid rhs path for `{}`",
                    assertion.path,
                    assertion.op.as_str()
                ));
            };
            let Some(rhs_val) = resolve_json_path(observed, rhs_path) else {
                return Err(format!("missing rhs observed path `{rhs_path}`"));
            };
            match assertion.op {
                AssertOp::EqPath => {
                    if json_values_equal(actual, rhs_val) {
                        Ok(())
                    } else {
                        Err(format!(
                            "path `{}` ({actual}) != path `{rhs_path}` ({rhs_val})",
                            assertion.path
                        ))
                    }
                }
                AssertOp::NePath => {
                    if !json_values_equal(actual, rhs_val) {
                        Ok(())
                    } else {
                        Err(format!(
                            "path `{}` ({actual}) unexpectedly equals path `{rhs_path}` ({rhs_val})",
                            assertion.path
                        ))
                    }
                }
                AssertOp::GtPath => {
                    if json_number_cmp(actual, rhs_val) == Some(Ordering::Greater) {
                        Ok(())
                    } else {
                        Err(format!(
                            "path `{}` ({actual}) is not > path `{rhs_path}` ({rhs_val})",
                            assertion.path
                        ))
                    }
                }
                AssertOp::LtPath => {
                    if json_number_cmp(actual, rhs_val) == Some(Ordering::Less) {
                        Ok(())
                    } else {
                        Err(format!(
                            "path `{}` ({actual}) is not < path `{rhs_path}` ({rhs_val})",
                            assertion.path
                        ))
                    }
                }
                _ => Ok(()),
            }
        }
    }
}

fn read_stream_bounded<R: Read>(mut reader: R, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let mut buf = Vec::new();
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
    }
    Ok((buf, truncated))
}

fn read_stream_bounded_with_drain<R: Read>(
    mut reader: R,
    retain_cap: usize,
    drain_cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let limit = u64::try_from(retain_cap)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    let truncated = buf.len() > retain_cap;
    if truncated {
        buf.truncate(retain_cap);
        let mut drained = 0usize;
        let mut scratch = [0u8; 8_192];
        while drained < drain_cap {
            let want = scratch.len().min(drain_cap.saturating_sub(drained));
            let Some(slice) = scratch.get_mut(..want) else {
                break;
            };
            match reader.read(slice) {
                Ok(0) => break,
                Ok(n) => drained = drained.saturating_add(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    Ok((buf, truncated))
}

struct SandboxRunConfig<'a> {
    workdir: &'a Path,
    extra_ro_dirs: &'a [PathBuf],
    extra_ro_files: &'a [PathBuf],
    external_script: &'a Path,
    program: &'a str,
    args: &'a [String],
    stdin_bytes: Option<&'a [u8]>,
    extra_env: &'a BTreeMap<String, String>,
    timeout_secs: u64,
}

fn find_env_binary() -> Option<&'static str> {
    if Path::new("/usr/bin/env").is_file() {
        Some("/usr/bin/env")
    } else if Path::new("/bin/env").is_file() {
        Some("/bin/env")
    } else {
        None
    }
}

fn wrap_witness_command_with_systemd(
    canon_workdir: &Path,
    inner_spec: &SandboxCommandSpec,
    backend: VerifierBackend,
    timeout_secs: u64,
    caps: SystemdScopeCaps,
    env_bin: Option<&str>,
) -> (SandboxCommandSpec, Option<String>) {
    if !caps.supported {
        return (inner_spec.clone(), None);
    }
    let outer = WorkerSandbox::for_role(
        canon_workdir.to_path_buf(),
        PermissionProfile::ReadOnly,
        WorkerSandboxRole::Verifier,
    )
    .with_runtime_max_secs(Some(timeout_secs.saturating_add(15)));

    match backend {
        VerifierBackend::Bubblewrap => {
            let wrapped = outer.build_command_spec_with_caps(
                "witness",
                &inner_spec.program,
                &inner_spec.args,
                WorkerBackend::SystemdUserScope,
                caps,
            );
            let unit = wrapped.systemd_unit_name().map(str::to_owned);
            (wrapped, unit)
        }
        VerifierBackend::OfflineEnvFallback => {
            let Some(env_program) = env_bin else {
                return (inner_spec.clone(), None);
            };
            let mut env_args = Vec::with_capacity(inner_spec.args.len().saturating_add(6));
            env_args.extend([
                String::from("-u"),
                String::from("XDG_RUNTIME_DIR"),
                String::from("-u"),
                String::from("DBUS_SESSION_BUS_ADDRESS"),
                String::from("--"),
                inner_spec.program.clone(),
            ]);
            env_args.extend(inner_spec.args.iter().cloned());
            let wrapped = outer.build_command_spec_with_caps(
                "witness",
                env_program,
                &env_args,
                WorkerBackend::SystemdUserScope,
                caps,
            );
            let unit = wrapped.systemd_unit_name().map(str::to_owned);
            (wrapped, unit)
        }
        VerifierBackend::MacOsSandboxExec => (inner_spec.clone(), None),
    }
}

fn run_sandboxed_process(cfg: &SandboxRunConfig<'_>) -> CtfResult<SandboxedRun> {
    let canon_workdir = fs::canonicalize(cfg.workdir)
        .map_err(|e| CtfError::io(format!("canonicalizing workdir {}", cfg.workdir.display()), e))?;

    let sb = VerifierSandbox {
        read_only_workdir: true,
        share_network: false,
    };
    let backend = VerifierSandbox::probe_backend();
    let bwrap_tmp = if backend == VerifierBackend::Bubblewrap {
        create_ssd_tempdir("ctf-witness-bwrap-", Some(&canon_workdir)).ok()
    } else {
        None
    };
    let mut cmd_spec = sb.build_command_spec_with_scratch(
        &canon_workdir,
        VerifierCommandOptions {
            chdir_override: None,
            external_solver: Some(cfg.external_script),
            disk_tmp_dir: bwrap_tmp.as_ref().map(tempfile::TempDir::path),
        },
        cfg.program,
        cfg.args,
        backend,
    );

    if backend == VerifierBackend::Bubblewrap
        && (!cfg.extra_ro_dirs.is_empty() || !cfg.extra_ro_files.is_empty())
        && let Some(mut insert_pos) = cmd_spec.args.iter().position(|a| a == "--chdir")
    {
        let mut masked_targets: HashSet<PathBuf> = HashSet::new();
        for ro_dir in cfg.extra_ro_dirs {
            let Ok(canon_ro) = fs::canonicalize(ro_dir) else {
                continue;
            };
            if canon_ro.is_dir()
                && !canon_ro.starts_with(&canon_workdir)
                && !is_broad_or_sensitive_host_dir(&canon_ro)
            {
                let mut dir_binds = Vec::new();
                let s = canon_ro.to_string_lossy().into_owned();
                dir_binds.extend([String::from("--ro-bind"), s.clone(), s]);
                append_bwrap_masked_binds_for_dir(&mut dir_binds, &canon_ro, &mut masked_targets);
                for arg in dir_binds {
                    cmd_spec.args.insert(insert_pos, arg);
                    insert_pos = insert_pos.saturating_add(1);
                }
            }
        }
        for ro_file in cfg.extra_ro_files {
            let Ok(canon_file) = fs::canonicalize(ro_file) else {
                continue;
            };
            if canon_file.is_file()
                && !canon_file.starts_with(&canon_workdir)
                && !masked_targets.contains(&canon_file)
            {
                let s = canon_file.to_string_lossy().into_owned();
                cmd_spec.args.insert(insert_pos, String::from("--ro-bind"));
                cmd_spec.args.insert(insert_pos.saturating_add(1), s.clone());
                cmd_spec.args.insert(insert_pos.saturating_add(2), s);
                insert_pos = insert_pos.saturating_add(3);
            }
        }
    }

    let inner_backend_name = cmd_spec.backend_name.clone();
    let (final_spec, outer_systemd_unit) = wrap_witness_command_with_systemd(
        &canon_workdir,
        &cmd_spec,
        backend,
        cfg.timeout_secs,
        WorkerSandbox::probe_systemd_scope_caps(),
        find_env_binary(),
    );

    let private_home_guard = if backend != VerifierBackend::Bubblewrap {
        Some(
            create_ssd_tempdir("ctf-witness-home-", Some(&canon_workdir))
                .map_err(|e| CtfError::io("create private witness home", e))?,
        )
    } else {
        None
    };

    let source_env: BTreeMap<String, String> = std::env::vars().collect();
    let mut sanitized = build_sanitized_env_with_policy(
        &source_env,
        &EnvPolicy::verifier(),
        &canon_workdir,
        &[],
        cfg.extra_env,
    );
    sanitized.remove("XDG_RUNTIME_DIR");
    sanitized.remove("DBUS_SESSION_BUS_ADDRESS");
    if outer_systemd_unit.is_some() {
        if let Some(xdg) = source_env.get("XDG_RUNTIME_DIR") {
            sanitized.insert(String::from("XDG_RUNTIME_DIR"), xdg.clone());
        }
        if let Some(dbus) = source_env.get("DBUS_SESSION_BUS_ADDRESS") {
            sanitized.insert(String::from("DBUS_SESSION_BUS_ADDRESS"), dbus.clone());
        }
    }
    if let Some(ref home_dir) = private_home_guard {
        sanitized.insert(
            String::from("HOME"),
            home_dir.path().to_string_lossy().into_owned(),
        );
        apply_ssd_temp_env(&mut sanitized, home_dir.path());
    }
    for (k, v) in &cmd_spec.extra_env {
        sanitized.insert(k.clone(), v.clone());
    }
    sanitized
        .entry(String::from("PWNLIB_SILENT"))
        .or_insert_with(|| String::from("1"));
    if sanitized.contains_key("PYTHONUSERBASE") {
        sanitized.remove("PYTHONNOUSERSITE");
    }

    let mut std_cmd = Command::new(&final_spec.program);
    std_cmd
        .args(&final_spec.args)
        .current_dir(&canon_workdir)
        .env_clear()
        .envs(&sanitized)
        .stdin(if cfg.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let started = Instant::now();
    #[cfg(unix)]
    let mut child = WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, libc::SIGKILL, false)
        .map_err(|e| CtfError::io(format!("spawning sandboxed witness `{}`", cfg.program), e))?;
    #[cfg(not(unix))]
    let mut child = WorkerSandbox::spawn_std_on_immortal_thread(std_cmd, 0, false)
        .map_err(|e| CtfError::io(format!("spawning sandboxed witness `{}`", cfg.program), e))?;

    let child_pid = child.id();
    let cached_cgroup = outer_systemd_unit
        .as_deref()
        .and_then(|unit| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, unit));
    let mut pg_guard = ProcessGroupDropGuard::new(Some(child_pid), outer_systemd_unit)
        .with_cgroup_dir(cached_cgroup);

    let stdin_handle = if let (Some(bytes), Some(mut stdin_pipe)) =
        (cfg.stdin_bytes, child.stdin.take())
    {
        let payload = bytes.to_vec();
        Some(std::thread::spawn(move || {
            let _ = stdin_pipe.write_all(&payload);
            let _ = stdin_pipe.flush();
        }))
    } else {
        None
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || match stdout_pipe {
        Some(pipe) => read_stream_bounded(pipe, MAX_WITNESS_STDOUT_BYTES),
        None => Ok((Vec::new(), false)),
    });
    let stderr_handle = std::thread::spawn(move || match stderr_pipe {
        Some(pipe) => read_stream_bounded_with_drain(
            pipe,
            MAX_WITNESS_STDERR_BYTES,
            MAX_WITNESS_STDERR_DRAIN_BYTES,
        ),
        None => Ok((Vec::new(), false)),
    });

    let deadline = started + Duration::from_secs(cfg.timeout_secs);
    let poll_step = Duration::from_millis(15);
    let mut timed_out = false;
    let exit_code: i32;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code().unwrap_or(-1);
                break;
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
                    let unit_to_stop = pg_guard.take_systemd_unit();
                    let cg_to_stop = pg_guard.take_cgroup_dir();
                    if let Ok(pgid) = i32::try_from(child_pid) {
                        let _ = WorkerSandbox::kill_process_group_now(pgid);
                    }
                    if let Some(u) = unit_to_stop {
                        let resolved_cg = cg_to_stop
                            .or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u));
                        let _ = WorkerSandbox::stop_systemd_scope_fast(&u, resolved_cg.as_deref());
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    exit_code = -1;
                    break;
                }
                std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
            }
            Err(e) => {
                let unit_to_stop = pg_guard.take_systemd_unit();
                let cg_to_stop = pg_guard.take_cgroup_dir();
                if let Ok(pgid) = i32::try_from(child_pid) {
                    let _ = WorkerSandbox::kill_process_group_now(pgid);
                }
                if let Some(u) = unit_to_stop {
                    let resolved_cg = cg_to_stop
                        .or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u));
                    let _ = WorkerSandbox::stop_systemd_scope_fast(&u, resolved_cg.as_deref());
                }
                let _ = child.kill();
                let _ = child.wait();
                pg_guard.disarm();
                return Err(CtfError::io("waiting for sandboxed witness child", e));
            }
        }
    }

    let unit_to_stop = pg_guard.take_systemd_unit();
    let cg_to_stop = pg_guard.take_cgroup_dir();
    if let Some(u) = unit_to_stop {
        let resolved_cg =
            cg_to_stop.or_else(|| WorkerSandbox::resolve_cgroup_v2_dir(child_pid, &u));
        let _ = WorkerSandbox::stop_systemd_scope_fast(&u, resolved_cg.as_deref());
    }
    if let Ok(pgid) = i32::try_from(child_pid) {
        let _ = WorkerSandbox::kill_process_group_now(pgid);
    }
    pg_guard.disarm();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .unwrap_or_else(|_| Ok((Vec::new(), false)))
        .unwrap_or_else(|_| (Vec::new(), false));
    let (stderr, _stderr_truncated) = stderr_handle
        .join()
        .unwrap_or_else(|_| Ok((Vec::new(), false)))
        .unwrap_or_else(|_| (Vec::new(), false));
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    drop(pg_guard);
    drop(private_home_guard);
    drop(bwrap_tmp);

    Ok(SandboxedRun {
        timed_out,
        exit_code,
        stdout,
        stdout_truncated,
        stderr,
        backend_name: inner_backend_name,
        duration_ms,
    })
}

pub(super) fn verify_local_command_witness_pure(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    if matches!(task.policy, PolicyMode::StrictMathOnly) {
        return Ok(fail_verdict(
            task,
            "LocalCommandWitness is disallowed under StrictMathOnly policy",
            0,
            BTreeMap::new(),
        ));
    }

    let spec = parse_witness_spec(task)?;
    if !check_anti_tautology(&spec.assertions, spec.harness_kind.as_deref()) {
        return Ok(fail_verdict(
            task,
            "anti-tautology check failed: local_command_witness requires >= 1 `baseline.*` and >= 1 `candidate.*`/`exports.*` assertion (or mode-specific negative controls for `python_codec`, `image_roundtrip`, `archive_recovery`)",
            0,
            BTreeMap::new(),
        ));
    }
    let relpath = resolve_harness_relpath(&spec, candidate)?;

    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("runner"), spec.runner);
    metrics.insert(String::from("harness_relpath"), relpath);
    metrics.insert(String::from("executed"), String::from("false"));
    Ok(fail_verdict(
        task,
        "unverified execution: local_command_witness requires live sandboxed execution via verify_task_in_workspace; spoofed or pre-recorded observed output is rejected",
        0,
        metrics,
    ))
}

fn resolve_sage_python_program() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let sage_cand = dir.join("sage");
        if !sage_cand.is_file() {
            continue;
        }
        let resolved = fs::canonicalize(&sage_cand).unwrap_or(sage_cand);
        let Some(sage_dir) = resolved.parent() else {
            continue;
        };
        for cand_dir in [sage_dir.to_path_buf(), sage_dir.join("bin")] {
            for py_name in ["python3", "python"] {
                let py_path = cand_dir.join(py_name);
                if py_path.is_file() {
                    return Some(py_path);
                }
            }
        }
    }
    None
}

fn parse_witness_stdout_json(stdout_text: &str) -> Result<Value, serde_json::Error> {
    match serde_json::from_str::<Value>(stdout_text) {
        Ok(v) => Ok(v),
        Err(primary_err) => {
            for line in stdout_text.lines().rev() {
                let trimmed = line.trim();
                if trimmed.starts_with('{')
                    && trimmed.ends_with('}')
                    && let Ok(v) = serde_json::from_str::<Value>(trimmed)
                    && v.is_object()
                {
                    return Ok(v);
                }
            }
            let mut candidate_starts: Vec<usize> = Vec::new();
            let mut offset = 0usize;
            for line in stdout_text.split_inclusive('\n') {
                if line.trim_start().starts_with('{') {
                    let leading_ws = line.len().saturating_sub(line.trim_start().len());
                    candidate_starts.push(offset.saturating_add(leading_ws));
                }
                offset = offset.saturating_add(line.len());
            }
            for &start in candidate_starts.iter().rev() {
                if let Some(tail) = stdout_text.get(start..) {
                    if let Ok(v) = serde_json::from_str::<Value>(tail)
                        && v.is_object()
                    {
                        return Ok(v);
                    }
                    let mut stream =
                        serde_json::Deserializer::from_str(tail).into_iter::<Value>();
                    if let Some(Ok(v)) = stream.next()
                        && v.is_object()
                    {
                        return Ok(v);
                    }
                }
            }
            Err(primary_err)
        }
    }
}

fn verify_local_command_witness_in_workspace(
    task: &EscalateTask,
    candidate: &Value,
    ctx: &LocalWitnessContext<'_>,
) -> CtfResult<EscalateVerdict> {
    if matches!(task.policy, PolicyMode::StrictMathOnly) {
        return Ok(fail_verdict(
            task,
            "LocalCommandWitness is disallowed under StrictMathOnly policy",
            0,
            BTreeMap::new(),
        ));
    }

    let spec = parse_witness_spec(task)?;
    if !check_anti_tautology(&spec.assertions, spec.harness_kind.as_deref()) {
        return Ok(fail_verdict(
            task,
            "anti-tautology check failed: local_command_witness requires >= 1 `baseline.*` and >= 1 `candidate.*`/`exports.*` assertion (or mode-specific negative controls for `python_codec`, `image_roundtrip`, `archive_recovery`)",
            0,
            BTreeMap::new(),
        ));
    }

    let relpath = resolve_harness_relpath(&spec, candidate)?;
    let (harness_abs, harness_blake3) = open_and_hash_harness(ctx.worker_dir, &relpath)?;

    if let Some(ref exp_b3) = spec.expected_harness_blake3
        && exp_b3 != &harness_blake3
    {
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("harness_relpath"), relpath);
        metrics.insert(String::from("expected_harness_blake3"), exp_b3.clone());
        metrics.insert(String::from("harness_blake3"), harness_blake3);
        return Ok(fail_verdict(
            task,
            "harness_blake3 does not match spec.expected_harness_blake3",
            0,
            metrics,
        ));
    }

    if let Some(cand_b3_raw) = candidate
        .get("harness_blake3")
        .filter(|v| !v.is_null())
        .and_then(Value::as_str)
    {
        let cand_b3 = parse_digest_hex(cand_b3_raw, "candidate.harness_blake3", 32, "blake3:")?;
        if cand_b3 != harness_blake3 {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("harness_relpath"), relpath);
            metrics.insert(String::from("claimed_harness_blake3"), cand_b3);
            metrics.insert(String::from("harness_blake3"), harness_blake3);
            return Ok(fail_verdict(
                task,
                "candidate.harness_blake3 does not match on-disk harness digest",
                0,
                metrics,
            ));
        }
    }

    let mut extra_ro_files = Vec::with_capacity(spec.ro_files.len());
    for ro_rel in &spec.ro_files {
        extra_ro_files.push(resolve_worker_ro_file(ctx.worker_dir, ro_rel)?);
    }

    let (workdir, mut extra_ro_dirs) = match spec.cwd_mode {
        CwdMode::Challenge => {
            let wd = ctx.challenge_dir.unwrap_or(ctx.worker_dir);
            let mut dirs = Vec::new();
            if ctx.challenge_dir.is_some() {
                for sub in ["scratch", "stages"] {
                    let dir = ctx.worker_dir.join(sub);
                    if dir.is_dir() {
                        dirs.push(dir);
                    }
                }
            }
            (wd, dirs)
        }
        CwdMode::Worker => {
            let mut dirs = Vec::new();
            if let Some(ch_dir) = ctx.challenge_dir
                && ch_dir.is_dir()
            {
                dirs.push(ch_dir.to_path_buf());
            }
            (ctx.worker_dir, dirs)
        }
    };
    extra_ro_dirs.sort();
    extra_ro_dirs.dedup();

    let mut extra_env = BTreeMap::new();
    extra_env.insert(String::from("PWNLIB_SILENT"), String::from("1"));
    if let Ok(canon_worker) = fs::canonicalize(ctx.worker_dir) {
        extra_env.insert(
            String::from("CTF_WORKER_DIR"),
            canon_worker.to_string_lossy().into_owned(),
        );
    }
    if let Some(ch_dir) = ctx.challenge_dir
        && let Ok(canon_ch) = fs::canonicalize(ch_dir)
    {
        extra_env.insert(
            String::from("CTF_CHALLENGE_DIR"),
            canon_ch.to_string_lossy().into_owned(),
        );
    }

    let resolved_program: String = if spec.runner == "sage_python" {
        resolve_sage_python_program()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("python3"))
    } else {
        spec.runner.clone()
    };
    let mut cmd_args = Vec::with_capacity(spec.args.len().saturating_add(3));
    if spec.runner == "gp" {
        cmd_args.push(String::from("-q"));
        cmd_args.push(String::from("-f"));
    }
    cmd_args.push(harness_abs.to_string_lossy().into_owned());
    cmd_args.extend(spec.args.iter().cloned());
    let run = run_sandboxed_process(&SandboxRunConfig {
        workdir,
        extra_ro_dirs: &extra_ro_dirs,
        extra_ro_files: &extra_ro_files,
        external_script: &harness_abs,
        program: &resolved_program,
        args: &cmd_args,
        stdin_bytes: spec.stdin_bytes.as_deref(),
        extra_env: &extra_env,
        timeout_secs: spec.timeout_secs,
    })?;

    let stdout_blake3 = blake3_hex(&run.stdout);
    let mut metrics = BTreeMap::new();
    metrics.insert(String::from("runner"), spec.runner.clone());
    metrics.insert(String::from("harness_relpath"), relpath);
    metrics.insert(String::from("harness_blake3"), harness_blake3);
    metrics.insert(String::from("stdout_blake3"), stdout_blake3);
    metrics.insert(String::from("sandbox_backend"), run.backend_name);
    metrics.insert(String::from("exit_code"), run.exit_code.to_string());
    metrics.insert(
        String::from("expected_exit_code"),
        spec.expected_exit_code.to_string(),
    );
    metrics.insert(String::from("duration_ms"), run.duration_ms.to_string());

    if run.timed_out {
        return Ok(fail_verdict(
            task,
            format!("local witness timed out after {}s", spec.timeout_secs),
            0,
            metrics,
        ));
    }

    if run.stdout_truncated {
        return Ok(fail_verdict(
            task,
            format!("local witness stdout exceeded {MAX_WITNESS_STDOUT_BYTES}-byte cap"),
            0,
            metrics,
        ));
    }

    if run.exit_code != spec.expected_exit_code {
        let stderr_snippet: String = String::from_utf8_lossy(&run.stderr)
            .trim()
            .chars()
            .take(512)
            .collect();
        if !stderr_snippet.is_empty() {
            metrics.insert(String::from("stderr_excerpt"), stderr_snippet);
        }
        return Ok(fail_verdict(
            task,
            format!(
                "local witness exited with status {} (expected {})",
                run.exit_code, spec.expected_exit_code
            ),
            0,
            metrics,
        ));
    }

    let stdout_text = match std::str::from_utf8(&run.stdout) {
        Ok(s) => s.trim(),
        Err(_) => {
            return Ok(fail_verdict(
                task,
                "local witness stdout is not valid UTF-8 JSON",
                0,
                metrics,
            ));
        }
    };
    let observed: Value = match parse_witness_stdout_json(stdout_text) {
        Ok(v) => v,
        Err(e) => {
            return Ok(fail_verdict(
                task,
                format!("local witness stdout is not valid JSON: {e}"),
                0,
                metrics,
            ));
        }
    };
    if !observed.is_object() {
        return Ok(fail_verdict(
            task,
            "local witness stdout JSON root must be an object",
            0,
            metrics,
        ));
    }

    let canon_observed = canonical_json_string(&observed);
    if canon_observed.len() <= MAX_OBSERVED_METRIC_BYTES {
        metrics.insert(String::from("observed_json"), canon_observed);
    } else {
        let preview: String = canon_observed.chars().take(1024).collect();
        metrics.insert(
            String::from("observed_json_truncated"),
            format!("{preview}... (total {} bytes)", canon_observed.len()),
        );
    }

    let mut checked = 0usize;
    for (idx, assertion) in spec.assertions.iter().enumerate() {
        if let Err(msg) = evaluate_assertion(&observed, assertion) {
            metrics.insert(String::from("failed_assertion_index"), idx.to_string());
            metrics.insert(String::from("failed_assertion_path"), assertion.path.clone());
            return Ok(fail_verdict(
                task,
                format!("assertion {idx} failed: {msg}"),
                checked,
                metrics,
            ));
        }
        checked = checked.saturating_add(1);
    }

    Ok(ok_verdict(
        task,
        format!(
            "sandboxed local witness verified ({checked} assertion(s) passed under {})",
            metrics
                .get("sandbox_backend")
                .map(String::as_str)
                .unwrap_or("sandbox")
        ),
        checked,
        metrics,
    ))
}

fn is_valid_python_entrypoint(name: &str) -> bool {
    if name.is_empty() || name.starts_with("__") {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

const RECIPE_VECTOR_DRIVER_PY: &str = r#"
import io
import json
import os
import sys

def normalize_val(v):
    if isinstance(v, bool):
        return ("bool", v)
    if isinstance(v, int):
        return ("int", v)
    if isinstance(v, float):
        return ("float", v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return ("str", bytes(v).hex())
    if isinstance(v, str):
        return ("str", v)
    if v is None:
        return ("null", None)
    if isinstance(v, (list, tuple)):
        return ("list", [normalize_val(x) for x in v])
    if isinstance(v, dict):
        return ("dict", {str(k): normalize_val(val) for k, val in sorted(v.items())})
    return ("other", repr(v))

def emit(real_out, payload):
    real_out.write(json.dumps(payload) + "\n")
    real_out.flush()

def main():
    real_out = sys.stdout
    base = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(base, "recipe.py"), "r", encoding="utf-8") as fh:
        source = fh.read()
    with open(os.path.join(base, "vectors.json"), "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    entrypoint = cfg["entrypoint"]
    vectors = cfg["test_vectors"]
    ns = {}
    sys.stdout = io.StringIO()
    try:
        exec(compile(source, "recipe.py", "exec"), ns, ns)
    except Exception as exc:
        emit(real_out, {"ok": False, "passed": 0, "total": len(vectors), "error": f"load error: {type(exc).__name__}: {exc}"})
        return
    fn = ns.get(entrypoint)
    if not callable(fn):
        emit(real_out, {"ok": False, "passed": 0, "total": len(vectors), "error": f"entrypoint `{entrypoint}` is missing or not callable"})
        return
    passed = 0
    for idx, vec in enumerate(vectors):
        if "args" in vec and vec["args"] is not None:
            args = vec["args"]
        elif "inputs" in vec and vec["inputs"] is not None:
            args = vec["inputs"]
        elif "input" in vec:
            args = [vec["input"]]
        else:
            args = []
        kwargs = vec.get("kwargs") or {}
        expected = vec["expected"] if "expected" in vec else vec.get("output")
        try:
            actual = fn(*args, **kwargs)
        except Exception as exc:
            emit(real_out, {"ok": False, "passed": passed, "total": len(vectors), "failed_index": idx, "error": f"vector {idx} raised {type(exc).__name__}: {exc}"})
            return
        if normalize_val(actual) != normalize_val(expected):
            emit(real_out, {"ok": False, "passed": passed, "total": len(vectors), "failed_index": idx, "error": f"vector {idx} mismatch: got {actual!r}, expected {expected!r}"})
            return
        passed += 1
    emit(real_out, {"ok": True, "passed": passed, "total": len(vectors)})

if __name__ == "__main__":
    main()
"#;

fn verify_python_recipe_with_vectors(
    task: &EscalateTask,
    candidate: &Value,
    hint_dir: Option<&Path>,
) -> CtfResult<EscalateVerdict> {
    let ast_verdict = recipe::verify_python_recipe_ast_only(task, candidate)?;
    if !ast_verdict.verified {
        return Ok(ast_verdict);
    }

    let Some(vectors_val) = task.spec.get("test_vectors").filter(|v| !v.is_null()) else {
        return Ok(ast_verdict);
    };
    let entrypoint_raw = task
        .spec
        .get("entrypoint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CtfError::validation(
                "spec.entrypoint",
                "spec.entrypoint is required when spec.test_vectors is provided",
            )
        })?;

    if !is_valid_python_entrypoint(entrypoint_raw) {
        return Err(CtfError::validation(
            "spec.entrypoint",
            format!("invalid Python entrypoint identifier `{entrypoint_raw}`"),
        ));
    }

    let timeout_secs = match task.spec.get("timeout_secs").filter(|v| !v.is_null()) {
        None => DEFAULT_RECIPE_TEST_TIMEOUT_SECS,
        Some(tv) => {
            let raw = tv.as_u64().ok_or_else(|| {
                CtfError::validation("spec.timeout_secs", "timeout_secs must be an integer")
            })?;
            if !(MIN_RECIPE_TEST_TIMEOUT_SECS..=MAX_RECIPE_TEST_TIMEOUT_SECS).contains(&raw) {
                return Err(CtfError::validation(
                    "spec.timeout_secs",
                    format!(
                        "python_recipe timeout_secs must be in {MIN_RECIPE_TEST_TIMEOUT_SECS}..={MAX_RECIPE_TEST_TIMEOUT_SECS}"
                    ),
                ));
            }
            raw
        }
    };

    let vectors_arr = vectors_val.as_array().ok_or_else(|| {
        CtfError::validation("spec.test_vectors", "test_vectors must be a JSON array")
    })?;
    if vectors_arr.is_empty() || vectors_arr.len() > MAX_RECIPE_TEST_VECTORS {
        return Err(CtfError::validation(
            "spec.test_vectors",
            format!("test_vectors length must be in 1..={MAX_RECIPE_TEST_VECTORS}"),
        ));
    }
    for (idx, item) in vectors_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CtfError::validation(
                format!("spec.test_vectors[{idx}]"),
                "test vector must be a JSON object",
            )
        })?;
        if !obj.contains_key("expected") && !obj.contains_key("output") {
            return Err(CtfError::validation(
                format!("spec.test_vectors[{idx}].expected"),
                "test vector missing `expected` (or `output`) field",
            ));
        }
    }

    let code = candidate
        .get("code")
        .and_then(Value::as_str)
        .or_else(|| candidate.as_str())
        .ok_or_else(|| CtfError::validation("candidate.code", "missing python recipe code"))?;

    let sandbox_dir = create_ssd_tempdir("ctf-recipe-vec-", hint_dir)
        .map_err(|e| CtfError::io("create temporary recipe vector sandbox dir", e))?;
    let recipe_path = sandbox_dir.path().join("recipe.py");
    let vectors_path = sandbox_dir.path().join("vectors.json");
    let driver_path = sandbox_dir.path().join("driver.py");

    fs::write(&recipe_path, code)
        .map_err(|e| CtfError::io("writing recipe.py for vector check", e))?;
    let cfg_bytes = serde_json::to_vec(&json!({
        "entrypoint": entrypoint_raw,
        "test_vectors": vectors_arr,
    }))?;
    fs::write(&vectors_path, cfg_bytes)
        .map_err(|e| CtfError::io("writing vectors.json for vector check", e))?;
    fs::write(&driver_path, RECIPE_VECTOR_DRIVER_PY)
        .map_err(|e| CtfError::io("writing driver.py for vector check", e))?;

    let driver_arg = driver_path.to_string_lossy().into_owned();
    let run = run_sandboxed_process(&SandboxRunConfig {
        workdir: sandbox_dir.path(),
        extra_ro_dirs: &[],
        extra_ro_files: &[],
        external_script: &driver_path,
        program: "python3",
        args: &[driver_arg],
        stdin_bytes: None,
        extra_env: &BTreeMap::new(),
        timeout_secs,
    })?;

    let mut metrics = ast_verdict.metrics;
    metrics.insert(String::from("entrypoint"), entrypoint_raw.to_owned());
    metrics.insert(String::from("sandbox_backend"), run.backend_name);
    metrics.insert(String::from("duration_ms"), run.duration_ms.to_string());

    if run.timed_out {
        return Ok(fail_verdict(
            task,
            format!("python recipe test_vectors timed out after {timeout_secs}s"),
            1,
            metrics,
        ));
    }
    if run.stdout_truncated {
        return Ok(fail_verdict(
            task,
            "python recipe test_vectors stdout exceeded cap",
            1,
            metrics,
        ));
    }
    if run.exit_code != 0 {
        return Ok(fail_verdict(
            task,
            format!("python recipe runner exited with status {}", run.exit_code),
            1,
            metrics,
        ));
    }

    let stdout_str = std::str::from_utf8(&run.stdout).unwrap_or("").trim();
    let parsed: Value = match serde_json::from_str(stdout_str) {
        Ok(v) => v,
        Err(e) => {
            return Ok(fail_verdict(
                task,
                format!("python recipe runner emitted invalid JSON: {e}"),
                1,
                metrics,
            ));
        }
    };
    let passed = parsed
        .get("passed")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let total = parsed
        .get("total")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(vectors_arr.len());
    metrics.insert(String::from("vectors_passed"), passed.to_string());
    metrics.insert(String::from("vectors_total"), total.to_string());

    if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(ok_verdict(
            task,
            format!("python recipe passed AST audit and {passed}/{total} sandboxed test vector(s)"),
            1usize.saturating_add(passed),
            metrics,
        ))
    } else {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("python recipe test vector mismatch");
        if let Some(fi) = parsed.get("failed_index").and_then(Value::as_u64) {
            metrics.insert(String::from("failed_vector_index"), fi.to_string());
        }
        Ok(fail_verdict(
            task,
            err_msg,
            1usize.saturating_add(passed),
            metrics,
        ))
    }
}

pub fn build_exec_receipt_from_verdict(verdict: &EscalateVerdict) -> Option<ExecutionWitnessReceipt> {
    let runner = verdict.metrics.get("runner")?.clone();
    let harness_relpath = verdict.metrics.get("harness_relpath")?.clone();
    let harness_blake3 = verdict.metrics.get("harness_blake3")?.clone();
    let stdout_blake3 = verdict.metrics.get("stdout_blake3")?.clone();
    let sandbox_backend = verdict
        .metrics
        .get("sandbox_backend")
        .cloned()
        .unwrap_or_default();
    let exit_code = verdict
        .metrics
        .get("exit_code")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(-1);
    let duration_ms = verdict
        .metrics
        .get("duration_ms")
        .and_then(|s| s.parse::<u64>().ok());
    let observed_summary = verdict
        .metrics
        .get("observed_json")
        .or_else(|| verdict.metrics.get("observed_json_truncated"))
        .cloned();
    let solver_blake3 = verdict
        .metrics
        .get("observed_json")
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| super::compose::extract_solver_blake3(&v, &Value::Null));
    Some(ExecutionWitnessReceipt {
        runner,
        harness_relpath,
        harness_blake3,
        stdout_blake3,
        sandbox_backend,
        exit_code,
        duration_ms,
        artifact_digests: BTreeMap::new(),
        observed_summary,
        solver_blake3,
    })
}

pub fn verify_task_in_workspace(
    task: &EscalateTask,
    candidate: &Value,
    ctx: &LocalWitnessContext<'_>,
) -> CtfResult<EscalateVerdict> {
    match task.kind {
        VerifierKind::LocalCommandWitness => {
            verify_local_command_witness_in_workspace(task, candidate, ctx)
        }
        VerifierKind::PythonRecipe => {
            verify_python_recipe_with_vectors(task, candidate, Some(ctx.worker_dir))
        }
        _ => verify_math_task(task, candidate),
    }
}

#[cfg(test)]
mod witness_hardening_tests {
    use super::*;

    #[test]
    fn witness_timeout_constants_and_json_banner_fallback() -> CtfResult<()> {
        assert_eq!(DEFAULT_WITNESS_TIMEOUT_SECS, 15);
        assert_eq!(MAX_WITNESS_TIMEOUT_SECS, 45);

        let clean = parse_witness_stdout_json(r#"{"ok":true}"#)?;
        assert_eq!(clean.get("ok").and_then(Value::as_bool), Some(true));

        let with_banner =
            "[*] '/work/chall'\n    Arch: amd64-64-little\n{\"baseline\":{\"ok\":false},\"candidate\":{\"ok\":true}}\n";
        let parsed = parse_witness_stdout_json(with_banner)?;
        assert_eq!(
            parsed
                .pointer("/candidate/ok")
                .and_then(Value::as_bool),
            Some(true)
        );

        assert!(parse_witness_stdout_json("[*] only banner no json\n").is_err());
        Ok(())
    }

    #[test]
    fn anti_tautology_accepts_image_roundtrip_and_archive_recovery() -> CtfResult<()> {
        let img_ok = vec![
            parse_assertion(
                &json!({ "path": "reencoded_matches_input", "op": "eq", "value": true }),
                0,
            )?,
            parse_assertion(
                &json!({ "path": "tampered_matches_input", "op": "eq", "value": false }),
                1,
            )?,
        ];
        assert!(check_anti_tautology(&img_ok, Some("image_roundtrip")));
        assert!(!check_anti_tautology(&img_ok, None));

        let img_missing_neg = vec![parse_assertion(
            &json!({ "path": "reencoded_matches_input", "op": "eq", "value": true }),
            0,
        )?];
        assert!(!check_anti_tautology(
            &img_missing_neg,
            Some("image_roundtrip")
        ));

        let arc_ok_gt = vec![
            parse_assertion(
                &json!({ "path": "crc_matched_count", "op": "gt", "value": 0 }),
                0,
            )?,
            parse_assertion(
                &json!({ "path": "tampered_crc_matched", "op": "eq", "value": false }),
                1,
            )?,
        ];
        assert!(check_anti_tautology(&arc_ok_gt, Some("archive_recovery")));

        let arc_ok_eq = vec![
            parse_assertion(
                &json!({ "path": "crc_matched_count", "op": "eq", "value": 2 }),
                0,
            )?,
            parse_assertion(
                &json!({ "path": "tampered_crc_matched", "op": "eq", "value": false }),
                1,
            )?,
        ];
        assert!(check_anti_tautology(&arc_ok_eq, Some("archive_recovery")));

        let arc_bad_neg = vec![
            parse_assertion(
                &json!({ "path": "crc_matched_count", "op": "gt", "value": -1 }),
                0,
            )?,
            parse_assertion(
                &json!({ "path": "tampered_crc_matched", "op": "eq", "value": false }),
                1,
            )?,
        ];
        assert!(!check_anti_tautology(&arc_bad_neg, Some("archive_recovery")));

        let tmp = create_ssd_tempdir("ctf-witness-pwn-test-", None)
            .map_err(|e| CtfError::io("tempdir", e))?;
        let worker_dir = tmp.path().join("worker");
        fs::create_dir_all(worker_dir.join("scratch"))
            .map_err(|e| CtfError::io("mkdir scratch", e))?;
        fs::write(
            worker_dir.join("scratch").join("img_witness.py"),
            "import json, os\nprint('[*] pwntools banner')\nprint(json.dumps({'pwn_silent': os.environ.get('PWNLIB_SILENT'), 'reencoded_matches_input': True, 'tampered_matches_input': False}))\n",
        )
        .map_err(|e| CtfError::io("write witness", e))?;

        let task = EscalateTask {
            id: String::from("img-1"),
            kind: VerifierKind::LocalCommandWitness,
            policy: PolicyMode::TruthfulQuarantine,
            spec: json!({
                "runner": "python3",
                "harness_kind": "image_roundtrip",
                "harness_relpath": "scratch/img_witness.py",
                "assertions": [
                    { "path": "pwn_silent", "op": "eq", "value": "1" },
                    { "path": "reencoded_matches_input", "op": "eq", "value": true },
                    { "path": "tampered_matches_input", "op": "eq", "value": false }
                ]
            }),
            description: None,
        };
        let ctx = LocalWitnessContext {
            worker_dir: &worker_dir,
            challenge_dir: None,
        };
        let verdict = verify_task_in_workspace(&task, &json!({}), &ctx)?;
        assert!(verdict.verified, "witness failed: {}", verdict.reason);
        Ok(())
    }

    #[test]
    fn witness_systemd_wrapper_covers_bwrap_and_offline_env_fallback() {
        let caps = SystemdScopeCaps {
            supported: true,
            cpu_quota: true,
            runtime_max: true,
            slice: true,
        };
        let bwrap_spec = SandboxCommandSpec {
            program: String::from("bwrap"),
            args: vec![String::from("--"), String::from("python3"), String::from("w.py")],
            backend_name: String::from("bwrap"),
            create_process_group: true,
            extra_env: BTreeMap::new(),
        };
        let (wrapped_bwrap, bwrap_unit) = wrap_witness_command_with_systemd(
            Path::new("/work/c1"),
            &bwrap_spec,
            VerifierBackend::Bubblewrap,
            15,
            caps,
            Some("/usr/bin/env"),
        );
        assert_eq!(wrapped_bwrap.program, "systemd-run");
        assert!(wrapped_bwrap.args.contains(&String::from("RuntimeMaxSec=30s")));
        assert!(bwrap_unit.is_some());

        let fb_spec = SandboxCommandSpec {
            program: String::from("python3"),
            args: vec![String::from("w.py")],
            backend_name: String::from("offline_env_fallback"),
            create_process_group: true,
            extra_env: BTreeMap::new(),
        };
        let (wrapped_fb, fb_unit) = wrap_witness_command_with_systemd(
            Path::new("/work/c1"),
            &fb_spec,
            VerifierBackend::OfflineEnvFallback,
            15,
            caps,
            Some("/usr/bin/env"),
        );
        assert_eq!(wrapped_fb.program, "systemd-run");
        assert!(fb_unit.is_some());
        assert!(wrapped_fb.args.contains(&String::from("XDG_RUNTIME_DIR")));

        let (no_env, no_env_unit) = wrap_witness_command_with_systemd(
            Path::new("/work/c1"),
            &fb_spec,
            VerifierBackend::OfflineEnvFallback,
            15,
            caps,
            None,
        );
        assert_eq!(no_env.program, "python3");
        assert!(no_env_unit.is_none());
    }
}

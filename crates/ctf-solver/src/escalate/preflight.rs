use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use ctf_core::error::{CtfError, CtfResult};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::artifacts::validate_forward_parity_spec;
use super::bytes::validate_byte_constraint_spec;
use super::local_witness::validate_local_witness_spec;
use super::manifest::{ESCALATE_SCHEMA_VERSION, EscalationMode, StagePlan, TaskManifest};
use super::recurrence::validate_finite_state_trace_spec;
use super::{PolicyMode, VerifierKind};

pub const MAX_FORMAL_FILES: usize = 64;
pub const MAX_FORMAL_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_FORMAL_TOTAL_BYTES: u64 = 50 * 1024 * 1024;
const MAX_FORMAL_DEPTH: usize = 16;

const FORBIDDEN_RAW_FILENAMES: &[&str] = &[
    "flag.txt",
    "metadata.json",
    "workspace.db",
    "workspace.db-wal",
    "workspace.db-shm",
    "solve.py",
    "solution.py",
    "exploit.py",
    "submit_history.json",
    "worker-report.json",
    "cookie.txt",
    "cookies.txt",
    "docker-compose.yml",
    "docker-compose.yaml",
    "dockerfile",
];

const FORBIDDEN_BINARY_OR_ARCHIVE_EXTS: &[&str] = &[
    "zip", "tar", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "lz4", "lzma", "cab", "deb", "rpm",
    "jar", "whl", "elf", "exe", "dll", "so", "dylib", "bin", "o", "a", "pyc", "class", "wasm",
    "db", "sqlite", "sqlite3", "pdf", "png", "jpg", "jpeg", "gif", "webp", "pcap", "pcapng",
    "core", "dmp",
];

static PRIVATE_KEY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").ok());

static COOKIE_OR_AUTH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token)\s*:\s*\S+|\b(?:session|sessionid|phpsessid|jsessionid|csrftoken)\s*=\s*[A-Za-z0-9._%+-]{6,}",
    )
    .ok()
});

static CREDENTIAL_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{32,}|ya29\.[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b|(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*",
    )
    .ok()
});

static SECRET_ASSIGN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:[a-z0-9_]+[_-])?(?:api[_-]?key|password|passwd|access[_-]?token|auth[_-]?token|session[_-]?token|session[_-]?id|bearer[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|ctf_mcp_secret|ctf_mcp_token|ctf_cookie|ctf_token|ctfd_token)\s*[:=]\s*['\x22]?(?:0x[0-9a-f]{4,}|[^\s,'\x22;\r\n}]{8,})",
    )
    .ok()
});

static URL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:https?|ftp|ws|wss|socks5h?)://\S+|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+")
        .ok()
});

static RAW_IP_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b",
    )
    .ok()
});

static FLAG_LITERAL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9_-]{0,16}ctf|flag|htb|thm|ucs)\s*\{[^}\r\n]{1,256}\}").ok()
});

static STRICT_EXPLOIT_PROSE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:shellcode|reverse\s+shell|bind\s+shell|sql\s+injection|command\s+injection|buffer\s+overflow|stack\s+overflow|heap\s+overflow|use[- ]after[- ]free|rop\s+chain|format\s+string\s+exploit|privilege\s+escalation|malware|ransomware|keyloggers?|exfiltrat(?:e|ion)|cve[-_ ]?\d{4}[-_]\d+)\b",
    )
    .ok()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreflightSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreflightFinding {
    pub severity: PreflightSeverity,
    pub location: String,
    pub rule: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreflightReport {
    pub ok: bool,
    pub policy: PolicyMode,
    pub checked_files: usize,
    pub findings: Vec<PreflightFinding>,
}

const PLACEHOLDER_SUBSTRINGS: &[&str] = &[
    "<conceptual_placeholder>",
    "<placeholder>",
    "<todo>",
    "<tbd>",
    "<fill_in>",
    "<replace_me>",
    "placeholder_here",
    "todo_replace",
];

const PLACEHOLDER_EXACT_VALUES: &[&str] = &["placeholder", "todo", "tbd"];

fn is_placeholder_sentinel(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if PLACEHOLDER_EXACT_VALUES.contains(&lower.as_str()) {
        return true;
    }
    PLACEHOLDER_SUBSTRINGS.iter().any(|p| lower.contains(p))
}

fn scan_spec_for_placeholders(
    val: &Value,
    location: &str,
    depth: usize,
    findings: &mut Vec<PreflightFinding>,
) {
    if depth > MAX_FORMAL_DEPTH {
        return;
    }
    match val {
        Value::String(s) => {
            if is_placeholder_sentinel(s) {
                push_err(
                    findings,
                    location,
                    "placeholder_spec_forbidden",
                    format!(
                        "spec field contains unresolved placeholder sentinel `{}`",
                        s.trim()
                    ),
                );
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_spec_for_placeholders(
                    item,
                    &format!("{location}[{idx}]"),
                    depth.saturating_add(1),
                    findings,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if is_placeholder_sentinel(k) {
                    push_err(
                        findings,
                        format!("{location}.{k}"),
                        "placeholder_spec_forbidden",
                        format!(
                            "spec key contains unresolved placeholder sentinel `{}`",
                            k.trim()
                        ),
                    );
                }
                scan_spec_for_placeholders(
                    v,
                    &format!("{location}.{k}"),
                    depth.saturating_add(1),
                    findings,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn build_report(
    policy: PolicyMode,
    checked_files: usize,
    findings: Vec<PreflightFinding>,
) -> PreflightReport {
    let ok = !findings
        .iter()
        .any(|f| f.severity == PreflightSeverity::Error);
    PreflightReport {
        ok,
        policy,
        checked_files,
        findings,
    }
}

fn push_err(
    findings: &mut Vec<PreflightFinding>,
    location: impl Into<String>,
    rule: impl Into<String>,
    detail: impl Into<String>,
) {
    findings.push(PreflightFinding {
        severity: PreflightSeverity::Error,
        location: location.into(),
        rule: rule.into(),
        detail: detail.into(),
    });
}

fn push_warn(
    findings: &mut Vec<PreflightFinding>,
    location: impl Into<String>,
    rule: impl Into<String>,
    detail: impl Into<String>,
) {
    findings.push(PreflightFinding {
        severity: PreflightSeverity::Warning,
        location: location.into(),
        rule: rule.into(),
        detail: detail.into(),
    });
}

fn is_forbidden_raw_filename(name_lower: &str) -> bool {
    FORBIDDEN_RAW_FILENAMES.contains(&name_lower)
        || name_lower.starts_with("flag.")
        || name_lower.starts_with("flag_")
        || name_lower.starts_with("solve.")
        || name_lower.starts_with("solve_")
        || name_lower.starts_with("exploit.")
        || name_lower.starts_with("exploit_")
        || name_lower.starts_with("metadata.")
        || name_lower.starts_with("metadata_")
}

fn has_forbidden_binary_or_archive_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|ext| FORBIDDEN_BINARY_OR_ARCHIVE_EXTS.contains(&ext.as_str()))
}

fn has_binary_or_archive_magic(bytes: &[u8]) -> Option<&'static str> {
    const MAGIC: &[(&[u8], &str)] = &[
        (b"\x7fELF", "ELF executable"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"PK\x05\x06", "ZIP archive"),
        (b"\x1f\x8b", "GZIP archive"),
        (b"\x28\xb5\x2f\xfd", "ZSTD archive"),
        (b"\xfd7zXZ\x00", "XZ archive"),
        (b"BZh", "BZIP2 archive"),
        (b"7z\xbc\xaf\x27\x1c", "7z archive"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"SQLite format 3\0", "SQLite database"),
        (b"\x00asm", "WebAssembly binary"),
        (b"%PDF-", "PDF document"),
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"\xfe\xed\xfa\xce", "Mach-O binary"),
        (b"\xfe\xed\xfa\xcf", "Mach-O binary"),
        (b"\xce\xfa\xed\xfe", "Mach-O binary"),
        (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    ];
    for &(prefix, label) in MAGIC {
        if bytes.starts_with(prefix) {
            return Some(label);
        }
    }
    None
}

fn is_oid_or_dotted_version_match(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let preceded_by_dot = start > 0 && bytes.get(start.saturating_sub(1)) == Some(&b'.');
    let followed_by_dot_digit = bytes.get(end) == Some(&b'.')
        && bytes
            .get(end.saturating_add(1))
            .is_some_and(u8::is_ascii_digit);
    preceded_by_dot || followed_by_dot_digit
}

fn is_loopback_or_rfc5737_ip(ip: &str) -> bool {
    ip.starts_with("127.")
        || ip.starts_with("192.0.2.")
        || ip.starts_with("198.51.100.")
        || ip.starts_with("203.0.113.")
}

fn is_loopback_or_rfc5737_url(raw_url: &str) -> bool {
    let Some(scheme_pos) = raw_url.find("://") else {
        return false;
    };
    let rest = raw_url
        .get(scheme_pos.saturating_add(3)..)
        .unwrap_or("");
    let auth_end = rest
        .find(['/', '?', '#', ')', ']', '"', '\'', ',', ';'])
        .map(|pos| {
            if rest.as_bytes().get(pos) == Some(&b']') {
                let after_bracket = rest.get(pos.saturating_add(1)..).unwrap_or("");
                let sub_end = after_bracket
                    .find(['/', '?', '#', ')', '"', '\'', ',', ';'])
                    .unwrap_or(after_bracket.len());
                pos.saturating_add(1).saturating_add(sub_end)
            } else {
                pos
            }
        })
        .unwrap_or(rest.len());
    let authority = rest.get(..auth_end).unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            return true;
        }
        return after_v6
            .strip_prefix(':')
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port_opt
        && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    host.eq_ignore_ascii_case("localhost") || is_loopback_or_rfc5737_ip(host)
}

fn scan_text_for_policy(
    text: &str,
    location: &str,
    policy: PolicyMode,
    findings: &mut Vec<PreflightFinding>,
) {
    scan_text_for_policy_opts(text, location, policy, false, findings);
}

fn scan_text_for_policy_opts(
    text: &str,
    location: &str,
    policy: PolicyMode,
    allow_local_test_endpoints: bool,
    findings: &mut Vec<PreflightFinding>,
) {
    if PRIVATE_KEY_RE.as_ref().is_some_and(|re| re.is_match(text)) {
        push_err(
            findings,
            location,
            "private_key_literal",
            "PEM private key material is forbidden in formal escalation payloads",
        );
    }
    if COOKIE_OR_AUTH_RE
        .as_ref()
        .is_some_and(|re| re.is_match(text))
    {
        push_err(
            findings,
            location,
            "cookie_or_auth_header",
            "HTTP cookies or authentication headers are forbidden in formal escalation payloads",
        );
    }
    if CREDENTIAL_TOKEN_RE
        .as_ref()
        .is_some_and(|re| re.is_match(text))
    {
        push_err(
            findings,
            location,
            "credential_token",
            "API token, bearer secret, or JWT literal is forbidden in formal escalation payloads",
        );
    }
    if SECRET_ASSIGN_RE.as_ref().is_some_and(|re| re.is_match(text)) {
        push_err(
            findings,
            location,
            "secret_assignment",
            "credential or secret assignment is forbidden in formal escalation payloads",
        );
    }
    if let Some(re) = URL_RE.as_ref()
        && re
            .find_iter(text)
            .any(|m| !(allow_local_test_endpoints && is_loopback_or_rfc5737_url(m.as_str())))
    {
        push_err(
            findings,
            location,
            "url_literal",
            "URL literal is forbidden in formal escalation payloads",
        );
    }
    if let Some(re) = RAW_IP_RE.as_ref()
        && re.find_iter(text).any(|m| {
            let allow_ip =
                allow_local_test_endpoints && is_loopback_or_rfc5737_ip(m.as_str());
            !(is_oid_or_dotted_version_match(text, m.start(), m.end()) || allow_ip)
        })
    {
        push_err(
            findings,
            location,
            "raw_ip_address",
            "raw IPv4 address literal is forbidden in formal escalation payloads; neutralize endpoints to abstract labels such as host_a/host_b",
        );
    }
    if FLAG_LITERAL_RE.as_ref().is_some_and(|re| {
        re.find_iter(text).any(|m| {
            let s = m.as_str();
            match (s.find('{'), s.rfind('}')) {
                (Some(open), Some(close)) if close > open + 1 => {
                    let body = s.get(open + 1..close).unwrap_or_default().trim();
                    !body.is_empty()
                        && !body
                            .chars()
                            .all(|c| matches!(c, '.' | '?' | '*' | '_' | '-' | ' '))
                }
                _ => true,
            }
        })
    }) {
        push_err(
            findings,
            location,
            "flag_format_literal",
            "flag-format literal is forbidden in formal escalation payloads",
        );
    }
    if policy == PolicyMode::StrictMathOnly
        && let Some(re) = STRICT_EXPLOIT_PROSE_RE.as_ref()
        && let Some(mat) = re.find(text)
    {
        push_err(
            findings,
            location,
            "strict_exploit_prose",
            format!(
                "strict_math_only rejects operational exploit prose (`{}`)",
                mat.as_str()
            ),
        );
    }
}

fn scan_json_strings_opts(
    val: &Value,
    path: &str,
    policy: PolicyMode,
    allow_local_test_endpoints: bool,
    findings: &mut Vec<PreflightFinding>,
) {
    match val {
        Value::String(s) => {
            scan_text_for_policy_opts(s, path, policy, allow_local_test_endpoints, findings);
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                scan_json_strings_opts(
                    item,
                    &format!("{path}[{idx}]"),
                    policy,
                    allow_local_test_endpoints,
                    findings,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_text_for_policy_opts(
                    k,
                    &format!("{path}.{k}"),
                    policy,
                    allow_local_test_endpoints,
                    findings,
                );
                scan_json_strings_opts(
                    v,
                    &format!("{path}.{k}"),
                    policy,
                    allow_local_test_endpoints,
                    findings,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn check_artifact_rel_path(
    rel: &str,
    location: &str,
    policy: PolicyMode,
    findings: &mut Vec<PreflightFinding>,
) {
    let p = Path::new(rel);
    if p.is_absolute() {
        push_err(
            findings,
            location,
            "absolute_artifact_path",
            format!("artifact path `{rel}` must be relative"),
        );
        return;
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                push_err(
                    findings,
                    location,
                    "unsafe_artifact_path",
                    format!("artifact path `{rel}` escapes formal workspace"),
                );
                return;
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.starts_with('.') {
                    push_err(
                        findings,
                        location,
                        "dotfile_forbidden",
                        format!("hidden dotfile artifact `{rel}` is forbidden"),
                    );
                }
            }
            Component::CurDir => {}
        }
    }
    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
        let lower = fname.to_ascii_lowercase();
        if is_forbidden_raw_filename(&lower) {
            push_err(
                findings,
                location,
                "forbidden_raw_file",
                format!("raw challenge or cheat file `{rel}` is forbidden"),
            );
        }
    }
    if has_forbidden_binary_or_archive_ext(p) {
        push_err(
            findings,
            location,
            "binary_or_archive_forbidden",
            format!("binary or archive artifact `{rel}` is forbidden"),
        );
    }
    if policy == PolicyMode::StrictMathOnly
        && p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    {
        push_err(
            findings,
            location,
            "strict_python_recipe_forbidden",
            format!("strict_math_only rejects Python file artifact `{rel}`"),
        );
    }
}

pub fn preflight_task_manifest(manifest: &TaskManifest) -> PreflightReport {
    preflight_task_manifest_inner(manifest, false)
}

fn preflight_task_manifest_inner(
    manifest: &TaskManifest,
    allow_local_test_endpoints: bool,
) -> PreflightReport {
    let mut findings = Vec::new();
    let policy = manifest.policy;
    let allow_ep = allow_local_test_endpoints && policy == PolicyMode::TruthfulQuarantine;

    if manifest.schema_version == 0 || manifest.schema_version > ESCALATE_SCHEMA_VERSION {
        push_err(
            &mut findings,
            "schema_version",
            "schema_version_unsupported",
            format!(
                "schema_version {} is outside supported range 1..={ESCALATE_SCHEMA_VERSION}",
                manifest.schema_version
            ),
        );
    }

    if manifest.id.trim().is_empty() {
        push_err(&mut findings, "id", "empty_task_id", "task id must be non-empty");
    } else {
        scan_text_for_policy_opts(&manifest.id, "id", policy, allow_ep, &mut findings);
    }

    if !manifest.domain.trim().is_empty() {
        scan_text_for_policy_opts(&manifest.domain, "domain", policy, allow_ep, &mut findings);
    }

    if policy == PolicyMode::StrictMathOnly
        && (manifest.kind == VerifierKind::PythonRecipe
            || manifest.mode == EscalationMode::Recipe)
    {
        push_err(
            &mut findings,
            "kind",
            "strict_python_recipe_forbidden",
            "strict_math_only policy rejects PythonRecipe tasks and recipe escalation mode",
        );
    }

    if policy == PolicyMode::StrictMathOnly
        && manifest.kind == VerifierKind::LocalCommandWitness
    {
        push_err(
            &mut findings,
            "kind",
            "strict_local_command_witness_forbidden",
            "strict_math_only policy rejects LocalCommandWitness tasks",
        );
    }

    if !manifest.spec.is_object() {
        push_err(
            &mut findings,
            "spec",
            "invalid_spec_shape",
            "task spec must be a JSON object",
        );
    } else {
        scan_json_strings_opts(&manifest.spec, "spec", policy, allow_ep, &mut findings);
        scan_spec_for_placeholders(&manifest.spec, "spec", 0, &mut findings);
    }

    if let Some(ref desc) = manifest.description {
        scan_text_for_policy_opts(desc, "description", policy, allow_ep, &mut findings);
    }

    if let Some(ref contract) = manifest.contract {
        for (idx, inp) in contract.inputs.iter().enumerate() {
            scan_text_for_policy_opts(
                &inp.name,
                &format!("contract.inputs[{idx}].name"),
                policy,
                allow_ep,
                &mut findings,
            );
            scan_text_for_policy_opts(
                &inp.domain,
                &format!("contract.inputs[{idx}].domain"),
                policy,
                allow_ep,
                &mut findings,
            );
            if let Some(ref b) = inp.bounds {
                scan_text_for_policy_opts(
                    b,
                    &format!("contract.inputs[{idx}].bounds"),
                    policy,
                    allow_ep,
                    &mut findings,
                );
            }
        }
        for (idx, out) in contract.outputs.iter().enumerate() {
            scan_text_for_policy_opts(
                &out.name,
                &format!("contract.outputs[{idx}].name"),
                policy,
                allow_ep,
                &mut findings,
            );
            scan_text_for_policy_opts(
                &out.domain,
                &format!("contract.outputs[{idx}].domain"),
                policy,
                allow_ep,
                &mut findings,
            );
            if let Some(ref b) = out.bounds {
                scan_text_for_policy_opts(
                    b,
                    &format!("contract.outputs[{idx}].bounds"),
                    policy,
                    allow_ep,
                    &mut findings,
                );
            }
        }
        if let Some(ref m) = contract.modulus {
            scan_text_for_policy_opts(m, "contract.modulus", policy, allow_ep, &mut findings);
        }
        if let Some(ref s) = contract.signedness {
            scan_text_for_policy_opts(s, "contract.signedness", policy, allow_ep, &mut findings);
        }
        if let Some(ref o) = contract.ordering {
            scan_text_for_policy_opts(o, "contract.ordering", policy, allow_ep, &mut findings);
        }
        for (idx, inv) in contract.invariants.iter().enumerate() {
            scan_text_for_policy_opts(
                inv,
                &format!("contract.invariants[{idx}]"),
                policy,
                allow_ep,
                &mut findings,
            );
        }
    }

    for (idx, art) in manifest.artifacts.iter().enumerate() {
        let loc = format!("artifacts[{idx}]");
        check_artifact_rel_path(art, &loc, policy, &mut findings);
        scan_text_for_policy_opts(art, &loc, policy, allow_ep, &mut findings);
    }

    build_report(policy, 0, findings)
}

fn strictest_policy(a: PolicyMode, b: PolicyMode) -> PolicyMode {
    if a == PolicyMode::StrictMathOnly || b == PolicyMode::StrictMathOnly {
        PolicyMode::StrictMathOnly
    } else {
        PolicyMode::TruthfulQuarantine
    }
}

pub fn preflight_stage_plan(plan: &StagePlan) -> PreflightReport {
    let mut findings = Vec::new();
    let policy = plan.policy;

    let analysis = plan.validate_dag();
    for err in analysis.errors {
        push_err(&mut findings, &plan.plan_id, "stage_dag_invalid", err);
    }

    scan_text_for_policy(&plan.plan_id, "plan_id", policy, &mut findings);

    for stage in &plan.stages {
        let prefix = format!("stage:{}", stage.stage_id);
        let eff_policy = strictest_policy(policy, stage.task.policy);
        let allow_ep = eff_policy == PolicyMode::TruthfulQuarantine && !stage.isolated_dispatch;
        if !stage.label.trim().is_empty() {
            scan_text_for_policy_opts(
                &stage.label,
                &format!("{prefix}.label"),
                eff_policy,
                allow_ep,
                &mut findings,
            );
        }
        for (idx, var) in stage.shared_vars.iter().enumerate() {
            scan_text_for_policy_opts(
                var,
                &format!("{prefix}.shared_vars[{idx}]"),
                eff_policy,
                allow_ep,
                &mut findings,
            );
        }
        for (idx, var) in stage.produces.iter().enumerate() {
            scan_text_for_policy_opts(
                var,
                &format!("{prefix}.produces[{idx}]"),
                eff_policy,
                allow_ep,
                &mut findings,
            );
        }
        for (idx, var) in stage.consumes.iter().enumerate() {
            scan_text_for_policy_opts(
                var,
                &format!("{prefix}.consumes[{idx}]"),
                eff_policy,
                allow_ep,
                &mut findings,
            );
        }
        if let Some(ref digest) = stage.artifact_blake3 {
            scan_text_for_policy_opts(
                digest,
                &format!("{prefix}.artifact_blake3"),
                eff_policy,
                allow_ep,
                &mut findings,
            );
        }
        if let Some(ref ew) = stage.exec_witness {
            if eff_policy == PolicyMode::StrictMathOnly {
                push_err(
                    &mut findings,
                    format!("{prefix}.exec_witness"),
                    "strict_exec_witness_forbidden",
                    "strict_math_only policy rejects stage exec_witness expectations",
                );
            }
            if let Some(ref r) = ew.runner {
                scan_text_for_policy_opts(
                    r,
                    &format!("{prefix}.exec_witness.runner"),
                    eff_policy,
                    allow_ep,
                    &mut findings,
                );
            }
            if let Some(ref h) = ew.harness_relpath {
                scan_text_for_policy_opts(
                    h,
                    &format!("{prefix}.exec_witness.harness_relpath"),
                    eff_policy,
                    allow_ep,
                    &mut findings,
                );
            }
            for (idx, art) in ew.required_artifacts.iter().enumerate() {
                scan_text_for_policy_opts(
                    art,
                    &format!("{prefix}.exec_witness.required_artifacts[{idx}]"),
                    eff_policy,
                    allow_ep,
                    &mut findings,
                );
            }
        }
        let mut stage_manifest = TaskManifest::from_escalate_task(&stage.task);
        stage_manifest.policy = eff_policy;
        let sub = preflight_task_manifest_inner(&stage_manifest, allow_ep);
        for mut finding in sub.findings {
            finding.location = format!("{prefix}.{}", finding.location);
            findings.push(finding);
        }
        if stage.task.kind == VerifierKind::LocalCommandWitness
            && let Err(err) = validate_local_witness_spec(&stage.task.spec)
        {
            push_err(
                &mut findings,
                format!("{prefix}.task.spec"),
                "local_witness_spec_invalid",
                err.to_string(),
            );
        }
        if stage.task.kind == VerifierKind::ForwardParity
            && let Err(err) = validate_forward_parity_spec(&stage.task.spec)
        {
            push_err(
                &mut findings,
                format!("{prefix}.task.spec"),
                "forward_parity_spec_invalid",
                err.to_string(),
            );
        }
        if stage.task.kind == VerifierKind::FiniteStateTrace
            && let Err(err) = validate_finite_state_trace_spec(&stage.task.spec)
        {
            push_err(
                &mut findings,
                format!("{prefix}.task.spec"),
                "finite_state_trace_spec_invalid",
                err.to_string(),
            );
        }
        if stage.task.kind == VerifierKind::ByteConstraint
            && let Err(err) = validate_byte_constraint_spec(&stage.task.spec)
        {
            push_err(
                &mut findings,
                format!("{prefix}.task.spec"),
                "byte_constraint_spec_invalid",
                err.to_string(),
            );
        }
        if stage.task.kind == VerifierKind::PythonRecipe && eff_policy != PolicyMode::StrictMathOnly
        {
            let has_entry = stage
                .task
                .spec
                .get("entrypoint")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let vectors_opt = stage
                .task
                .spec
                .get("test_vectors")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty());
            if !has_entry || vectors_opt.is_none() {
                push_err(
                    &mut findings,
                    format!("{prefix}.task.spec"),
                    "python_recipe_missing_test_vectors",
                    "python_recipe stage requires non-empty spec.entrypoint and spec.test_vectors (AST-only recipes are rejected to prevent tautology witnesses)",
                );
            } else if let Some(vectors) = vectors_opt {
                for (v_idx, vec_item) in vectors.iter().enumerate() {
                    let has_expected = vec_item.as_object().is_some_and(|obj| {
                        obj.contains_key("expected") || obj.contains_key("output")
                    });
                    if !has_expected {
                        push_err(
                            &mut findings,
                            format!("{prefix}.task.spec.test_vectors[{v_idx}]"),
                            "python_recipe_vector_missing_expected",
                            "python_recipe test vector requires `expected` or `output` field",
                        );
                    }
                }
            }
        }
    }

    build_report(policy, 0, findings)
}

fn check_json_file_for_strict_recipe(
    text: &str,
    rel_str: &str,
    policy: PolicyMode,
    findings: &mut Vec<PreflightFinding>,
) {
    if policy != PolicyMode::StrictMathOnly {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let is_recipe_obj = |obj: &serde_json::Map<String, Value>| -> bool {
        obj.get("kind")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("python_recipe"))
            || obj
                .get("mode")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("recipe"))
    };
    let is_local_witness_obj = |obj: &serde_json::Map<String, Value>| -> bool {
        obj.get("kind")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("local_command_witness"))
    };
    if let Some(obj) = val.as_object() {
        if is_recipe_obj(obj) {
            push_err(
                findings,
                rel_str,
                "strict_python_recipe_forbidden",
                "strict_math_only rejects PythonRecipe specifications in formal workspace",
            );
        }
        if is_local_witness_obj(obj) {
            push_err(
                findings,
                rel_str,
                "strict_local_command_witness_forbidden",
                "strict_math_only rejects LocalCommandWitness specifications in formal workspace",
            );
        }
        if let Some(stages) = obj.get("stages").and_then(Value::as_array) {
            for stage in stages {
                if let Some(stage_obj) = stage.as_object() {
                    if is_recipe_obj(stage_obj) {
                        push_err(
                            findings,
                            rel_str,
                            "strict_python_recipe_forbidden",
                            "strict_math_only rejects PythonRecipe stage inside formal workspace plan",
                        );
                    }
                    if is_local_witness_obj(stage_obj) {
                        push_err(
                            findings,
                            rel_str,
                            "strict_local_command_witness_forbidden",
                            "strict_math_only rejects LocalCommandWitness stage inside formal workspace plan",
                        );
                    }
                    if stage_obj.get("exec_witness").is_some_and(|v| !v.is_null()) {
                        push_err(
                            findings,
                            rel_str,
                            "strict_exec_witness_forbidden",
                            "strict_math_only rejects exec_witness stage inside formal workspace plan",
                        );
                    }
                }
                if let Some(task_obj) = stage.get("task").and_then(Value::as_object) {
                    if is_recipe_obj(task_obj) {
                        push_err(
                            findings,
                            rel_str,
                            "strict_python_recipe_forbidden",
                            "strict_math_only rejects PythonRecipe stage inside formal workspace plan",
                        );
                    }
                    if is_local_witness_obj(task_obj) {
                        push_err(
                            findings,
                            rel_str,
                            "strict_local_command_witness_forbidden",
                            "strict_math_only rejects LocalCommandWitness stage inside formal workspace plan",
                        );
                    }
                }
            }
        }
    }
}

pub fn preflight_formal_workspace(
    workspace: &Path,
    policy: PolicyMode,
) -> CtfResult<PreflightReport> {
    let root_meta = match fs::symlink_metadata(workspace) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CtfError::not_found(
                "formal_workspace",
                workspace.display().to_string(),
            ));
        }
        Err(err) => {
            return Err(CtfError::io(
                format!("inspecting formal workspace {}", workspace.display()),
                err,
            ));
        }
    };

    let mut findings = Vec::new();
    if root_meta.file_type().is_symlink() {
        push_err(
            &mut findings,
            ".",
            "symlink_forbidden",
            "formal workspace root must not be a symlink",
        );
        return Ok(build_report(policy, 0, findings));
    }
    if !root_meta.is_dir() {
        return Err(CtfError::validation(
            "workspace",
            format!("formal workspace `{}` is not a directory", workspace.display()),
        ));
    }

    let mut checked_files: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut saw_task_md = false;
    let mut stack: Vec<(PathBuf, usize)> = vec![(workspace.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_FORMAL_DEPTH {
            let rel = dir
                .strip_prefix(workspace)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| dir.display().to_string());
            push_err(
                &mut findings,
                rel,
                "depth_limit_exceeded",
                format!("directory nesting exceeds maximum depth ({MAX_FORMAL_DEPTH})"),
            );
            continue;
        }

        let entries = fs::read_dir(&dir)
            .map_err(|e| CtfError::io(format!("reading formal workspace dir {}", dir.display()), e))?;
        let mut children: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                CtfError::io(format!("iterating formal workspace dir {}", dir.display()), e)
            })?;
            children.push(entry.path());
        }
        children.sort();

        for path in children {
            let rel = path.strip_prefix(workspace).unwrap_or(&path);
            let rel_str = rel.to_string_lossy().replace('\\', "/");

            let has_dot_component = rel.components().any(|c| match c {
                Component::Normal(seg) => seg.to_string_lossy().starts_with('.'),
                _ => false,
            });
            if has_dot_component {
                push_err(
                    &mut findings,
                    rel_str,
                    "dotfile_forbidden",
                    "hidden files and dotfiles are forbidden in a formal workspace",
                );
                continue;
            }

            let meta = fs::symlink_metadata(&path)
                .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
            if meta.file_type().is_symlink() {
                push_err(
                    &mut findings,
                    rel_str,
                    "symlink_forbidden",
                    "symlinks are forbidden in a formal workspace",
                );
                continue;
            }

            if meta.is_dir() {
                stack.push((path, depth.saturating_add(1)));
                continue;
            }

            if !meta.is_file() {
                push_err(
                    &mut findings,
                    rel_str,
                    "non_regular_file",
                    "only regular UTF-8 files are permitted in a formal workspace",
                );
                continue;
            }

            checked_files = checked_files.saturating_add(1);
            if checked_files > MAX_FORMAL_FILES {
                push_err(
                    &mut findings,
                    rel_str,
                    "file_count_limit_exceeded",
                    format!("formal workspace exceeds maximum file count ({MAX_FORMAL_FILES})"),
                );
                continue;
            }

            let file_name_lower = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if rel_str == "TASK.md" {
                saw_task_md = true;
            }

            if is_forbidden_raw_filename(&file_name_lower) {
                push_err(
                    &mut findings,
                    rel_str,
                    "forbidden_raw_file",
                    "raw challenge artifact or cheat file is forbidden in formal workspace",
                );
                continue;
            }

            if has_forbidden_binary_or_archive_ext(&path) {
                push_err(
                    &mut findings,
                    rel_str,
                    "binary_or_archive_forbidden",
                    "binary or archive file extension is forbidden in formal workspace",
                );
                continue;
            }

            if policy == PolicyMode::StrictMathOnly
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("py"))
            {
                push_err(
                    &mut findings,
                    rel_str,
                    "strict_python_recipe_forbidden",
                    "strict_math_only rejects Python source files in formal workspace",
                );
                continue;
            }

            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            if size > MAX_FORMAL_FILE_BYTES {
                push_err(
                    &mut findings,
                    rel_str,
                    "file_size_limit_exceeded",
                    format!("file exceeds maximum size ({MAX_FORMAL_FILE_BYTES} bytes)"),
                );
                continue;
            }
            if total_bytes > MAX_FORMAL_TOTAL_BYTES {
                push_err(
                    &mut findings,
                    rel_str,
                    "workspace_size_limit_exceeded",
                    format!(
                        "formal workspace total size exceeds limit ({MAX_FORMAL_TOTAL_BYTES} bytes)"
                    ),
                );
                continue;
            }

            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let file = match opts.open(&path) {
                Ok(f) => f,
                Err(err) => {
                    #[cfg(unix)]
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        push_err(
                            &mut findings,
                            rel_str,
                            "symlink_forbidden",
                            "symlinks are forbidden in a formal workspace",
                        );
                        continue;
                    }
                    return Err(CtfError::io(format!("opening {}", path.display()), err));
                }
            };

            let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            file.take(MAX_FORMAL_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| CtfError::io(format!("reading {}", path.display()), e))?;
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_FORMAL_FILE_BYTES {
                push_err(
                    &mut findings,
                    rel_str,
                    "file_size_limit_exceeded",
                    format!("file exceeded maximum size ({MAX_FORMAL_FILE_BYTES} bytes) while reading"),
                );
                continue;
            }

            if let Some(magic_kind) = has_binary_or_archive_magic(&buf) {
                push_err(
                    &mut findings,
                    rel_str,
                    "binary_or_archive_forbidden",
                    format!("{magic_kind} content is forbidden in formal workspace"),
                );
                continue;
            }

            if buf.contains(&0u8) {
                push_err(
                    &mut findings,
                    rel_str,
                    "nul_bytes_forbidden",
                    "binary NUL bytes are forbidden in formal workspace",
                );
                continue;
            }

            let Ok(text) = String::from_utf8(buf) else {
                push_err(
                    &mut findings,
                    rel_str,
                    "invalid_utf8",
                    "file is not valid UTF-8 text",
                );
                continue;
            };

            scan_text_for_policy(&text, &rel_str, policy, &mut findings);
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            {
                check_json_file_for_strict_recipe(&text, &rel_str, policy, &mut findings);
            }
        }
    }

    if checked_files == 0 {
        push_warn(
            &mut findings,
            ".",
            "empty_formal_workspace",
            "formal workspace contains no files",
        );
    } else if !saw_task_md {
        push_warn(
            &mut findings,
            "TASK.md",
            "missing_task_md",
            "TASK.md is recommended for documenting formal definitions and invariants",
        );
    }

    Ok(build_report(policy, checked_files, findings))
}

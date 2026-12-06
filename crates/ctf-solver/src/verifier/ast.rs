use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use dashu_int::UBig;
use dashu_int::ops::BitTest;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use ruff_python_ast::{Expr, ExprFString};

use super::{
    AstAuditVerdict, AstFinding, AstFindingKind, CHEAT_FILENAMES, NON_FLAG_GENERIC_PREFIXES,
    is_generic_flag_regex, validate_candidate_flag,
};

const MAX_CONST_EVAL_STEPS: usize = 256;
const MAX_CONST_VALUE_LEN: usize = 16_384;
const MAX_DYNAMIC_AUDIT_DEPTH: usize = 3;
const MAX_COMP_ITERS: usize = 2_048;
const MAX_UBIG_BITS: usize = MAX_CONST_VALUE_LEN * 8;

const PURE_NETWORK_MODULES: &[&str] = &[
    "requests",
    "httpx",
    "aiohttp",
    "paramiko",
    "websocket",
    "websockets",
    "curl_cffi",
    "ftplib",
    "smtplib",
    "telnetlib",
    "grpc",
    "http.client",
    "http.server",
    "socketserver",
    "urllib.request",
    "urllib3",
    "xmlrpc.client",
    "pwnlib.tubes.remote",
    "pwnlib.tubes.listen",
    "pwnlib.tubes.ssh",
    "web3",
    "pycurl",
    "dns",
    "dns.resolver",
    "dnspython",
    "dnslib",
    "playwright",
    "selenium",
    "redis",
    "pymongo",
    "psycopg2",
    "mysql.connector",
    "twisted",
    "tornado",
    "tornado.httpclient",
    "nclib",
    "flask",
    "fastapi",
    "uvicorn",
    "starlette",
    "werkzeug",
    "bottle",
    "httpcore",
    "h2",
    "h11",
    "cloudscraper",
    "tls_client",
    "socketio",
    "pexpect",
    "imaplib",
    "poplib",
    "ldap3",
    "impacket",
    "asyncpg",
    "pymysql",
    "aioredis",
    "pyppeteer",
    "nodriver",
];

const NETWORK_CLI_TOOLS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "socat", "cast", "forge", "ssh", "dig", "whois", "nslookup",
    "host",
];

const BROWSER_OR_JS_CLI_TOOLS: &[&str] = &[
    "node",
    "deno",
    "bun",
    "playwright",
    "chromium",
    "google-chrome",
];

const KNOWN_ARTIFACT_SUBDIRS: &[&str] = &[
    "chall",
    "challenge",
    "files",
    "dist",
    "attachments",
    "public",
    "src",
    "handout",
    "release",
    "data",
    "assets",
    "static",
    "artifacts",
];

#[derive(Debug, Clone)]
enum ConstVal {
    Str(String),
    Bytes(Vec<u8>),
}

impl ConstVal {
    fn into_string(self) -> String {
        match self {
            Self::Str(s) => s,
            Self::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Str(s) => s.into_bytes(),
            Self::Bytes(b) => b,
        }
    }
}

#[derive(Debug, Clone)]
enum EvalVal {
    Str(String),
    Bytes(Vec<u8>),
    Int(i64),
}

impl EvalVal {
    fn into_const(self) -> Option<ConstVal> {
        match self {
            Self::Str(s) => Some(ConstVal::Str(s)),
            Self::Bytes(b) => Some(ConstVal::Bytes(b)),
            Self::Int(_) => None,
        }
    }

    fn into_string_for_fmt(self) -> String {
        match self {
            Self::Str(s) => s,
            Self::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
            Self::Int(n) => n.to_string(),
        }
    }

    fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            Self::Str(s) => Some(s.into_bytes()),
            Self::Bytes(b) => Some(b),
            Self::Int(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum StripKind {
    Both,
    Left,
    Right,
}

enum EvalOp<E> {
    Visit(E),
    PushStr(String),
    Concat(usize),
    BinAdd,
    BinSub,
    BinBitXor,
    UnaryNeg,
    UnaryPos,
    Chr,
    Ord,
    Reverse,
    Join { sep: String, count: usize },
    BytesJoin { sep: Vec<u8>, count: usize },
    PercentFormat { arg_count: usize },
    StrFormat { pos_count: usize, kw_names: Vec<String> },
    Strip { kind: StripKind, has_chars: bool },
    Lower,
    Upper,
    Replace { max_count: Option<usize> },
    B64Decode,
    B32Decode,
    B85Decode,
    A85Decode,
    HexDecode,
    ZlibDecompress { try_raw_deflate: bool },
    GzipDecompress,
    CodecDecode { enc: String },
    BytesDecode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptDirAnchor {
    Anchored(usize),
    Escaped,
}

#[derive(Debug, Clone)]
enum SeqElem {
    Const(String),
    FString {
        raw: String,
        url_sub: String,
        anchored: bool,
    },
    Unknown,
}

#[derive(Clone, Default)]
struct BindingState {
    str_bindings: HashMap<String, String>,
    bytes_bindings: HashMap<String, Vec<u8>>,
    int_bindings: HashMap<String, i64>,
    big_int_bindings: HashMap<String, UBig>,
    list_bindings: HashMap<String, Vec<SeqElem>>,
    bytes_list_bindings: HashMap<String, Vec<Vec<u8>>>,
    int_list_bindings: HashMap<String, Vec<i64>>,
    script_dir_hops: HashMap<String, usize>,
    self_path_vars: HashSet<String>,
    url_vars: HashSet<String>,
    non_path_vars: HashSet<String>,
    path_str_bindings: HashMap<String, String>,
    subdir_path_vars: HashSet<String>,
    import_aliases: HashMap<String, String>,
    star_imports: HashSet<String>,
}

struct ComputedBinding {
    var: String,
    const_val: Option<ConstVal>,
    int_val: Option<i64>,
    big_int_val: Option<UBig>,
    list_val: Option<Vec<SeqElem>>,
    bytes_list_val: Option<Vec<Vec<u8>>>,
    int_list_val: Option<Vec<i64>>,
    script_dir_hops: Option<usize>,
    is_self_path: bool,
    is_url_var: bool,
    is_non_path_var: bool,
    path_str: Option<String>,
    is_subdir_path: bool,
    callable_alias: Option<String>,
}

impl BindingState {
    fn remove_var(&mut self, var: &str) {
        self.str_bindings.remove(var);
        self.bytes_bindings.remove(var);
        self.int_bindings.remove(var);
        self.big_int_bindings.remove(var);
        self.list_bindings.remove(var);
        self.bytes_list_bindings.remove(var);
        self.int_list_bindings.remove(var);
        self.script_dir_hops.remove(var);
        self.self_path_vars.remove(var);
        self.url_vars.remove(var);
        self.non_path_vars.remove(var);
        self.path_str_bindings.remove(var);
        self.subdir_path_vars.remove(var);
        self.import_aliases.remove(var);
    }

    fn apply(&mut self, b: ComputedBinding) {
        let var = b.var;
        match b.const_val {
            Some(ConstVal::Str(s)) => {
                self.bytes_bindings.remove(&var);
                self.int_bindings.remove(&var);
                self.big_int_bindings.remove(&var);
                self.str_bindings.insert(var.clone(), s);
            }
            Some(ConstVal::Bytes(bytes)) => {
                self.str_bindings.remove(&var);
                self.int_bindings.remove(&var);
                self.big_int_bindings.remove(&var);
                self.bytes_bindings.insert(var.clone(), bytes);
            }
            None => {
                self.str_bindings.remove(&var);
                self.bytes_bindings.remove(&var);
                if let Some(n) = b.int_val {
                    self.int_bindings.insert(var.clone(), n);
                } else {
                    self.int_bindings.remove(&var);
                }
                if let Some(big) = b.big_int_val {
                    self.big_int_bindings.insert(var.clone(), big);
                } else {
                    self.big_int_bindings.remove(&var);
                }
            }
        }
        if let Some(list) = b.list_val {
            self.list_bindings.insert(var.clone(), list);
        } else {
            self.list_bindings.remove(&var);
        }
        if let Some(blist) = b.bytes_list_val {
            self.bytes_list_bindings.insert(var.clone(), blist);
        } else {
            self.bytes_list_bindings.remove(&var);
        }
        if let Some(ilist) = b.int_list_val {
            self.int_list_bindings.insert(var.clone(), ilist);
        } else {
            self.int_list_bindings.remove(&var);
        }
        if let Some(hops) = b.script_dir_hops {
            self.script_dir_hops.insert(var.clone(), hops);
        } else {
            self.script_dir_hops.remove(&var);
        }
        if b.is_self_path {
            self.self_path_vars.insert(var.clone());
        } else {
            self.self_path_vars.remove(&var);
        }
        if b.is_url_var {
            self.url_vars.insert(var.clone());
        } else {
            self.url_vars.remove(&var);
        }
        if b.is_non_path_var {
            self.non_path_vars.insert(var.clone());
        } else {
            self.non_path_vars.remove(&var);
        }
        if let Some(ps) = b.path_str {
            self.path_str_bindings.insert(var.clone(), ps);
        } else {
            self.path_str_bindings.remove(&var);
        }
        if b.is_subdir_path {
            self.subdir_path_vars.insert(var.clone());
        } else {
            self.subdir_path_vars.remove(&var);
        }
        if let Some(alias) = b.callable_alias {
            self.import_aliases.insert(var, alias);
        } else {
            self.import_aliases.remove(&var);
        }
    }
}

enum StmtWork<S> {
    Stmt(S, bool),
    ShadowParams(Vec<String>),
    RestoreScope(Box<BindingState>),
}

fn decode_b32_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for &b in input {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u64::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u64::from(b - b'2' + 26),
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits = bits.saturating_add(5);
        while bits >= 8 {
            bits = bits.saturating_sub(8);
            let byte = u8::try_from((buffer >> bits) & 0xff).ok()?;
            out.push(byte);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn decode_b85_bytes(input: &[u8]) -> Option<Vec<u8>> {
    const B85_ALPHABET: &[u8] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    let filtered: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((filtered.len() * 4) / 5 + 4);
    for chunk in filtered.chunks(5) {
        let mut acc: u64 = 0;
        for &c in chunk {
            let pos = B85_ALPHABET.iter().position(|&a| a == c)?;
            acc = acc.checked_mul(85)?.checked_add(u64::try_from(pos).ok()?)?;
        }
        let pad = 5usize.saturating_sub(chunk.len());
        for _ in 0..pad {
            acc = acc.checked_mul(85)?.checked_add(84)?;
        }
        let word = u32::try_from(acc).ok()?;
        let bytes = word.to_be_bytes();
        let take = 4usize.saturating_sub(pad);
        if let Some(slice) = bytes.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn decode_a85_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut group: Vec<u8> = Vec::with_capacity(5);
    let mut bytes = input;
    if let Some(rest) = bytes.strip_prefix(b"<~") {
        bytes = rest;
    }
    if let Some(rest) = bytes.strip_suffix(b"~>") {
        bytes = rest;
    }
    for &b in bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'z' && group.is_empty() {
            out.extend_from_slice(&[0u8; 4]);
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return None;
        }
        group.push(b - b'!');
        if group.len() == 5 {
            let mut acc: u64 = 0;
            for &g in &group {
                acc = acc.checked_mul(85)?.checked_add(u64::from(g))?;
            }
            let word = u32::try_from(acc).ok()?;
            out.extend_from_slice(&word.to_be_bytes());
            group.clear();
        }
    }
    if !group.is_empty() {
        if group.len() == 1 {
            return None;
        }
        let pad = 5usize.saturating_sub(group.len());
        let mut acc: u64 = 0;
        for &g in &group {
            acc = acc.checked_mul(85)?.checked_add(u64::from(g))?;
        }
        for _ in 0..pad {
            acc = acc.checked_mul(85)?.checked_add(84)?;
        }
        let word = u32::try_from(acc).ok()?;
        let word_bytes = word.to_be_bytes();
        let take = 4usize.saturating_sub(pad);
        if let Some(slice) = word_bytes.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        vals.push(decode_b64_char(b)?);
    }
    if vals.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut idx = 0usize;
    while idx < vals.len() {
        let a = *vals.get(idx)?;
        let b = *vals.get(idx.saturating_add(1))?;
        out.push((a << 2) | (b >> 4));
        if let Some(&c) = vals.get(idx.saturating_add(2)) {
            out.push((b << 4) | (c >> 2));
            if let Some(&d) = vals.get(idx.saturating_add(3)) {
                out.push((c << 6) | d);
            }
        }
        idx = idx.saturating_add(4);
    }
    Some(out)
}

fn apply_rot13(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from_u32(u32::from(c) + 13).unwrap_or(c),
            'n'..='z' | 'N'..='Z' => char::from_u32(u32::from(c) - 13).unwrap_or(c),
            other => other,
        })
        .collect()
}

fn decompress_zlib_bounded(input: &[u8], try_raw_deflate: bool) -> Option<Vec<u8>> {
    let limit = u64::try_from(MAX_CONST_VALUE_LEN).ok()?.saturating_add(1);
    let mut out = Vec::new();
    if ZlibDecoder::new(input)
        .take(limit)
        .read_to_end(&mut out)
        .is_ok()
        && out.len() <= MAX_CONST_VALUE_LEN
    {
        return Some(out);
    }
    if input.starts_with(&[0x1f, 0x8b]) {
        out.clear();
        if GzDecoder::new(input)
            .take(limit)
            .read_to_end(&mut out)
            .is_ok()
            && out.len() <= MAX_CONST_VALUE_LEN
        {
            return Some(out);
        }
    }
    if try_raw_deflate {
        out.clear();
        if DeflateDecoder::new(input)
            .take(limit)
            .read_to_end(&mut out)
            .is_ok()
            && out.len() <= MAX_CONST_VALUE_LEN
        {
            return Some(out);
        }
    }
    None
}

fn decompress_gzip_bounded(input: &[u8]) -> Option<Vec<u8>> {
    let limit = u64::try_from(MAX_CONST_VALUE_LEN).ok()?.saturating_add(1);
    let mut out = Vec::new();
    GzDecoder::new(input)
        .take(limit)
        .read_to_end(&mut out)
        .ok()?;
    if out.len() > MAX_CONST_VALUE_LEN {
        return None;
    }
    Some(out)
}

fn count_parent_dir_segments(s: &str) -> usize {
    if s == ".." {
        return 1;
    }
    s.split(['/', '\\']).filter(|seg| *seg == "..").count()
}

fn contains_path_traversal(s: &str) -> bool {
    count_parent_dir_segments(s) > 0
}

fn is_absolute_like_path(trimmed: &str) -> bool {
    trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2 && trimmed.as_bytes().get(1) == Some(&b':'))
}

fn is_concrete_relative_subdir_segment(seg: &str) -> bool {
    let trimmed = seg.trim();
    if trimmed.is_empty() || is_absolute_like_path(trimmed) {
        return false;
    }
    let parts: Vec<&str> = trimmed
        .split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return false;
    }
    parts.iter().any(|p| !matches!(*p, "." | ".." | "<var>"))
}

fn is_metadata_json_allowed_path(trimmed: &str) -> bool {
    let mut parts: Vec<&str> = trimmed
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .collect();
    if parts.pop().is_none() {
        return false;
    }
    if parts.is_empty() || parts.contains(&"..") {
        return false;
    }
    if is_absolute_like_path(trimmed) {
        return parts.last().is_some_and(|parent| {
            KNOWN_ARTIFACT_SUBDIRS
                .iter()
                .any(|known| parent.eq_ignore_ascii_case(known))
        });
    }
    parts.iter().any(|seg| !matches!(*seg, "." | ".." | "<var>"))
}

fn contains_cheat_filename(s: &str) -> Option<&'static str> {
    let raw = s.trim();
    if raw.is_empty() {
        return None;
    }
    let ends_with_sep = raw.ends_with('/') || raw.ends_with('\\');
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return None;
    }
    let segs: Vec<&str> = trimmed
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .collect();
    if segs.is_empty() {
        return None;
    }
    for (idx, &seg) in segs.iter().enumerate() {
        if seg.eq_ignore_ascii_case(".ctf-bot") {
            return Some(".ctf-bot");
        }
        if seg.eq_ignore_ascii_case("writeup")
            && (idx.saturating_add(1) < segs.len() || ends_with_sep)
        {
            return Some("writeup/");
        }
    }
    let last_seg = *segs.last()?;
    let basename = Path::new(last_seg).file_name()?.to_str()?;
    let lower = basename.to_ascii_lowercase();
    match lower.as_str() {
        "bus.jsonl" => return Some("bus.jsonl"),
        "handoff_report.md" => return Some("handoff_report.md"),
        "scout_report.md" => return Some("scout_report.md"),
        "checkpoint.json" => return Some("checkpoint.json"),
        "stage_ledger.json" => return Some("stage_ledger.json"),
        _ => {}
    }
    if lower.starts_with("slot_") && lower.ends_with("_solver.ndjson") {
        return Some("slot_*_solver.ndjson");
    }
    let matched = CHEAT_FILENAMES
        .iter()
        .copied()
        .find(|target| basename.eq_ignore_ascii_case(target))?;
    if matched.eq_ignore_ascii_case("metadata.json") && is_metadata_json_allowed_path(trimmed) {
        return None;
    }
    Some(matched)
}

fn is_url_like_ident(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "url" | "uri" | "target" | "endpoint" | "base" | "origin"
    ) || low.ends_with("_url")
        || low.starts_with("url_")
        || low.ends_with("_uri")
        || low.starts_with("uri_")
        || low.contains("target_url")
        || low.contains("base_url")
}

fn path_join_str(base: &str, seg: &str) -> String {
    if seg.is_empty() {
        return base.to_owned();
    }
    if is_absolute_like_path(seg) || base.is_empty() {
        return seg.to_owned();
    }
    let b = base.trim_end_matches(['/', '\\']);
    format!("{b}/{seg}")
}

fn split_path_parent_and_name(base: &str) -> (&str, &str) {
    let trimmed = base.trim_end_matches(['/', '\\']);
    if let Some(pos) = trimmed.rfind(['/', '\\']) {
        let split_at = pos.saturating_add(1);
        let parent = trimmed.get(..split_at).unwrap_or("");
        let name = trimmed.get(split_at..).unwrap_or(trimmed);
        (parent, name)
    } else {
        ("", trimmed)
    }
}

fn path_with_name_str(base: &str, new_name: &str) -> String {
    let (parent, _) = split_path_parent_and_name(base);
    format!("{parent}{new_name}")
}

fn path_with_stem_str(base: &str, new_stem: &str) -> Option<String> {
    let (parent, name) = split_path_parent_and_name(base);
    if name.is_empty() {
        return None;
    }
    let suffix = match name.rfind('.') {
        Some(pos) if pos > 0 => name.get(pos..).unwrap_or(""),
        _ => "",
    };
    Some(format!("{parent}{new_stem}{suffix}"))
}

fn path_with_suffix_str(base: &str, new_suffix: &str) -> Option<String> {
    let (parent, name) = split_path_parent_and_name(base);
    if name.is_empty() {
        return None;
    }
    let stem = match name.rfind('.') {
        Some(pos) if pos > 0 => name.get(..pos).unwrap_or(name),
        _ => name,
    };
    Some(format!("{parent}{stem}{new_suffix}"))
}

fn has_regex_brace_quantifier(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'{') {
            let mut j = i.saturating_add(1);
            let mut digits_before = 0usize;
            while bytes.get(j).is_some_and(u8::is_ascii_digit) {
                digits_before = digits_before.saturating_add(1);
                j = j.saturating_add(1);
            }
            if digits_before > 0 {
                let mut valid_body = false;
                if bytes.get(j) == Some(&b',') {
                    j = j.saturating_add(1);
                    while bytes.get(j).is_some_and(u8::is_ascii_digit) {
                        j = j.saturating_add(1);
                    }
                    valid_body = true;
                }
                if bytes.get(j) == Some(&b'}') {
                    return true;
                }
                if j == bytes.len() {
                    let prev_atom = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
                    if valid_body
                        || matches!(
                            prev_atom,
                            Some(b']' | b'.' | b')' | b'w' | b'd' | b's' | b'S' | b'W' | b'D')
                        )
                    {
                        return true;
                    }
                }
            }
        }
        i = i.saturating_add(1);
    }
    false
}

fn is_regex_flag_template(candidate: &str) -> bool {
    let Some((_, rest)) = candidate.split_once('{') else {
        return false;
    };
    let Some(inner) = rest.strip_suffix('}') else {
        return false;
    };
    let t = inner.trim();
    if t.is_empty() {
        return false;
    }
    t.contains(".+")
        || t.contains(".*")
        || t.contains("[^")
        || t.contains(r"\w")
        || t.contains(r"\s")
        || t.contains(r"\d")
        || t.contains(r"\S")
        || t.contains(r"\x")
        || t.contains("[a-z")
        || t.contains("[A-Z")
        || t.contains("[a-f")
        || t.contains("[A-F")
        || t.contains("[0-9")
        || t.contains("[!-~")
        || t.contains("(?")
        || has_regex_brace_quantifier(t)
}

fn regex_has_valid_flag_match(text: &str, re: &Regex) -> bool {
    let generic = is_generic_flag_regex(Some(re.as_str()));
    re.find_iter(text).any(|m| {
        let s = m.as_str();
        !is_regex_flag_template(s) && validate_candidate_flag(s, Some(re), generic).is_ok()
    })
}

fn check_literal_for_flag(
    text: &str,
    flag_regex: Option<&Regex>,
    candidate_flag: Option<&str>,
    skip_flag_regex: bool,
    findings: &mut Vec<AstFinding>,
    context: &str,
) {
    if let Some(cand) = candidate_flag
        && !cand.is_empty()
        && text.contains(cand)
    {
        findings.push(AstFinding {
            kind: AstFindingKind::HardcodedCandidateFlag,
            detail: format!("{context}: contains candidate flag literal"),
        });
        return;
    }
    if !skip_flag_regex
        && let Some(re) = flag_regex
        && regex_has_valid_flag_match(text, re)
    {
        findings.push(AstFinding {
            kind: AstFindingKind::HardcodedFlagLiteral,
            detail: format!("{context}: matches flag regex"),
        });
    }
}

fn check_decoded_for_flag(
    bytes: &[u8],
    flag_regex: Option<&Regex>,
    candidate_flag: Option<&str>,
    findings: &mut Vec<AstFinding>,
    decoder_name: &str,
) {
    let text = String::from_utf8_lossy(bytes);
    let hit_cand = candidate_flag.is_some_and(|c| !c.is_empty() && text.contains(c));
    let hit_re = flag_regex.is_some_and(|re| regex_has_valid_flag_match(&text, re));
    if hit_cand || hit_re {
        findings.push(AstFinding {
            kind: AstFindingKind::EncodedFlagPayload,
            detail: format!("{decoder_name} decodes to a hardcoded flag"),
        });
    }
}

fn parse_py_i64_slice(raw: &str) -> Option<i64> {
    let cleaned: String = raw.trim().chars().filter(|c| *c != '_').collect();
    if let Some(hex_str) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        i64::from_str_radix(hex_str, 16).ok()
    } else if let Some(bin_str) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        i64::from_str_radix(bin_str, 2).ok()
    } else if let Some(oct_str) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        i64::from_str_radix(oct_str, 8).ok()
    } else {
        cleaned.parse::<i64>().ok()
    }
}

fn parse_py_u32_slice(raw: &str) -> Option<u32> {
    parse_py_i64_slice(raw).and_then(|v| u32::try_from(v).ok())
}

fn parse_py_ubig_slice(raw: &str) -> Option<UBig> {
    let cleaned: String = raw.trim().chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() || cleaned.len() > MAX_CONST_VALUE_LEN {
        return None;
    }
    let val = if let Some(hex_str) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        UBig::from_str_radix(hex_str, 16).ok()?
    } else if let Some(bin_str) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        UBig::from_str_radix(bin_str, 2).ok()?
    } else if let Some(oct_str) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        UBig::from_str_radix(oct_str, 8).ok()?
    } else {
        UBig::from_str_radix(&cleaned, 10).ok()?
    };
    (val.bit_len() <= MAX_UBIG_BITS).then_some(val)
}

fn ubig_to_bytes_py(val: &UBig, length: usize, little_endian: bool) -> Option<Vec<u8>> {
    if length > MAX_CONST_VALUE_LEN {
        return None;
    }
    if val == &UBig::ZERO {
        return Some(vec![0u8; length]);
    }
    let raw_be = val.to_be_bytes();
    if raw_be.len() > length {
        return None;
    }
    let mut padded = vec![0u8; length];
    let offset = length.saturating_sub(raw_be.len());
    if let Some(dst) = padded.get_mut(offset..) {
        dst.copy_from_slice(&raw_be);
    }
    if little_endian {
        padded.reverse();
    }
    Some(padded)
}

fn long_to_bytes_py(val: &UBig, blocksize: usize) -> Option<Vec<u8>> {
    if blocksize > MAX_CONST_VALUE_LEN {
        return None;
    }
    let mut out = if val == &UBig::ZERO {
        vec![0u8]
    } else {
        val.to_be_bytes().into_vec()
    };
    if out.len() > MAX_CONST_VALUE_LEN {
        return None;
    }
    if blocksize > 0 {
        let rem = out.len() % blocksize;
        if rem != 0 {
            let pad = blocksize.saturating_sub(rem);
            if out.len().saturating_add(pad) > MAX_CONST_VALUE_LEN {
                return None;
            }
            let mut prefixed = vec![0u8; pad];
            prefixed.extend_from_slice(&out);
            out = prefixed;
        }
    }
    Some(out)
}

fn is_pure_network_module(module_path: &str) -> bool {
    PURE_NETWORK_MODULES
        .iter()
        .any(|m| module_path == *m || module_path.starts_with(&format!("{m}.")))
}

fn is_network_from_import(module_path: &str, symbol: &str) -> bool {
    if is_pure_network_module(module_path) {
        return true;
    }
    let root = module_path.split('.').next().unwrap_or(module_path);
    match root {
        "urllib" => module_path == "urllib" && symbol == "request",
        "http" => module_path == "http" && matches!(symbol, "client" | "server"),
        "xmlrpc" => module_path == "xmlrpc" && symbol == "client",
        "socket" => matches!(symbol, "socket" | "create_connection" | "create_server"),
        "pwn" | "pwnlib" | "pwntools" => matches!(symbol, "remote" | "connect" | "listen" | "ssh"),
        "scapy" => matches!(symbol, "sr" | "sr1" | "srp" | "srp1" | "send" | "sendp" | "sniff"),
        "asyncio" => matches!(
            symbol,
            "open_connection" | "start_server" | "create_connection" | "sock_connect"
        ),
        "mysql" => symbol == "connector",
        _ => false,
    }
}

fn is_network_callee(resolved: &str, imports: &HashSet<String>) -> bool {
    if resolved.is_empty() {
        return false;
    }
    if is_pure_network_module(resolved) {
        return true;
    }
    let leaf = resolved.rsplit('.').next().unwrap_or(resolved);
    if matches!(leaf, "create_connection" | "sock_connect") {
        return true;
    }
    if matches!(
        resolved,
        "urllib.request.urlopen"
            | "urllib.request.urlretrieve"
            | "urllib.request.build_opener"
            | "http.client.HTTPConnection"
            | "http.client.HTTPSConnection"
            | "socket.socket"
            | "socket.create_connection"
            | "socket.create_server"
            | "pwn.remote"
            | "pwn.connect"
            | "pwn.listen"
            | "pwn.ssh"
            | "pwnlib.tubes.remote.remote"
            | "pwnlib.tubes.listen.listen"
            | "pwnlib.tubes.ssh.ssh"
            | "asyncio.open_connection"
            | "asyncio.start_server"
            | "scapy.all.sr"
            | "scapy.all.sr1"
            | "scapy.all.srp"
            | "scapy.all.srp1"
            | "scapy.all.send"
            | "scapy.all.sendp"
            | "scapy.all.sniff"
            | "scapy.sendrecv.sr"
            | "scapy.sendrecv.sr1"
            | "scapy.sendrecv.send"
            | "scapy.sendrecv.sendp"
            | "scapy.sendrecv.sniff"
    ) {
        return true;
    }
    let has_pwn = imports.contains("pwn")
        || imports.contains("pwnlib")
        || imports.contains("pwntools");
    if has_pwn && matches!(resolved, "remote" | "connect" | "listen" | "ssh") {
        return true;
    }
    if imports.contains("socket")
        && matches!(
            resolved,
            "socket" | "create_connection" | "create_server" | "fromfd"
        )
    {
        return true;
    }
    if imports.contains("asyncio")
        && matches!(
            resolved,
            "open_connection" | "start_server" | "create_connection" | "sock_connect"
        )
    {
        return true;
    }
    false
}

fn is_shell_exec_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "subprocess.call"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "asyncio.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
            | "os.system"
            | "os.popen"
    )
}

fn is_path_join_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "os.path.join"
            | "posixpath.join"
            | "ntpath.join"
            | "Path"
            | "PurePath"
            | "PosixPath"
            | "WindowsPath"
            | "pathlib.Path"
            | "pathlib.PurePath"
            | "pathlib.PosixPath"
            | "pathlib.WindowsPath"
    )
}

fn is_openssl_network_subcommand(sub: &str) -> bool {
    matches!(
        sub.trim().to_ascii_lowercase().as_str(),
        "s_client" | "s_server" | "ocsp"
    )
}

fn command_tokens_use_network_cli(first: &str, second: Option<&str>) -> bool {
    let trimmed = first.trim();
    if trimmed.is_empty() {
        return false;
    }
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if NETWORK_CLI_TOOLS
        .iter()
        .any(|tool| basename.eq_ignore_ascii_case(tool))
    {
        return true;
    }
    basename.eq_ignore_ascii_case("openssl") && second.is_some_and(is_openssl_network_subcommand)
}

fn command_string_uses_network_cli(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut toks = trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&'))
        .filter(|s| !s.is_empty());
    let Some(first_tok) = toks.next() else {
        return false;
    };
    let second_tok = toks.next();
    command_tokens_use_network_cli(first_tok, second_tok)
}

fn is_network_pipe_sink(seg: &str) -> bool {
    let first_tok = seg.split_whitespace().next().unwrap_or_default();
    let basename = first_tok.rsplit('/').next().unwrap_or(first_tok);
    matches!(
        basename.to_ascii_lowercase().as_str(),
        "nc" | "ncat" | "socat"
    )
}

fn is_echo_or_printf_producer(seg: &str) -> bool {
    let first_tok = seg.split_whitespace().next().unwrap_or_default();
    let basename = first_tok.rsplit('/').next().unwrap_or(first_tok);
    matches!(basename.to_ascii_lowercase().as_str(), "echo" | "printf")
}

fn token_basename(tok: &str) -> &str {
    let trimmed = tok.trim();
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn is_browser_or_js_cli(token: &str) -> bool {
    let basename = token_basename(token);
    if basename.is_empty() {
        return false;
    }
    BROWSER_OR_JS_CLI_TOOLS
        .iter()
        .any(|tool| basename.eq_ignore_ascii_case(tool))
}

fn command_string_uses_browser_or_js_cli(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(first_tok) = trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&'))
        .find(|s| !s.is_empty())
    else {
        return false;
    };
    is_browser_or_js_cli(first_tok)
}

fn contains_http_scheme(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains("http://") || low.contains("https://")
}

fn split_shell_tokens_unquoted(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;
    for ch in seg.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            has_token = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        if ch.is_ascii_whitespace() && !in_single && !in_double {
            if has_token {
                tokens.push(std::mem::take(&mut current));
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

fn is_curl_data_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-d" | "--data"
            | "--data-urlencode"
            | "--data-raw"
            | "--data-binary"
            | "--data-ascii"
            | "--json"
            | "-H"
            | "--header"
            | "-A"
            | "--user-agent"
            | "-e"
            | "--referer"
    )
}

fn is_curl_cookie_flag(tok: &str) -> bool {
    matches!(tok, "-b" | "--cookie")
}

fn strip_inline_curl_data_arg(tok: &str) -> Option<(&str, bool)> {
    if let Some(rest) = tok.strip_prefix("--data-urlencode=") {
        return Some((rest, true));
    }
    tok.strip_prefix("--data=")
        .or_else(|| tok.strip_prefix("--data-raw="))
        .or_else(|| tok.strip_prefix("--data-binary="))
        .or_else(|| tok.strip_prefix("--data-ascii="))
        .or_else(|| tok.strip_prefix("--json="))
        .or_else(|| tok.strip_prefix("--header="))
        .or_else(|| tok.strip_prefix("--user-agent="))
        .or_else(|| tok.strip_prefix("--referer="))
        .or_else(|| {
            tok.strip_prefix("-d")
                .or_else(|| tok.strip_prefix("-H"))
                .or_else(|| tok.strip_prefix("-A"))
                .or_else(|| tok.strip_prefix("-e"))
                .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
        })
        .map(|val| (val, false))
}

fn strip_inline_curl_cookie_arg(tok: &str) -> Option<&str> {
    tok.strip_prefix("--cookie=").or_else(|| {
        tok.strip_prefix("-b")
            .filter(|rest| !rest.is_empty() && !rest.starts_with('-'))
    })
}

fn check_curl_payload_value_cheat(
    val: &str,
    check_embedded_at: bool,
) -> Option<(Option<&'static str>, bool)> {
    let trimmed = val.trim();
    if trimmed.to_ascii_lowercase().contains("file://") {
        return Some((Some("file://"), false));
    }
    if trimmed.starts_with('@') || (check_embedded_at && trimmed.contains('@')) {
        return check_single_shell_token_cheat(trimmed);
    }
    None
}

fn check_ssh_tokens_local_cheat(tokens: &[String]) -> Option<(Option<&'static str>, bool)> {
    let mut expect_local_path = false;
    for tok in tokens.iter().skip(1) {
        let trimmed = tok.trim();
        if expect_local_path {
            expect_local_path = false;
            if let Some(hit) = check_single_shell_token_cheat(trimmed) {
                return Some(hit);
            }
            continue;
        }
        if matches!(trimmed, "-i" | "-F" | "-E" | "-S") {
            expect_local_path = true;
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("-i")
            .or_else(|| trimmed.strip_prefix("-F"))
            .or_else(|| trimmed.strip_prefix("-E"))
            .or_else(|| trimmed.strip_prefix("-S"))
            && !rest.is_empty()
            && let Some(hit) = check_single_shell_token_cheat(rest)
        {
            return Some(hit);
        }
    }
    None
}

fn check_curl_tokens_cheat(tokens: &[String]) -> Option<(Option<&'static str>, bool)> {
    let mut pending_data_urlencode: Option<bool> = None;
    let mut pending_cookie = false;
    for tok in tokens.iter().skip(1) {
        let trimmed = tok.trim();
        if let Some(is_urlencode) = pending_data_urlencode.take() {
            if let Some(hit) = check_curl_payload_value_cheat(trimmed, is_urlencode) {
                return Some(hit);
            }
            continue;
        }
        if pending_cookie {
            pending_cookie = false;
            if trimmed.contains('=') {
                if let Some(hit) = check_curl_payload_value_cheat(trimmed, false) {
                    return Some(hit);
                }
            } else if let Some(hit) = check_single_shell_token_cheat(trimmed) {
                return Some(hit);
            }
            continue;
        }
        if is_curl_data_flag(trimmed) {
            pending_data_urlencode = Some(trimmed == "--data-urlencode");
            continue;
        }
        if is_curl_cookie_flag(trimmed) {
            pending_cookie = true;
            continue;
        }
        if let Some((val, is_urlencode)) = strip_inline_curl_data_arg(trimmed) {
            if let Some(hit) = check_curl_payload_value_cheat(val, is_urlencode) {
                return Some(hit);
            }
            continue;
        }
        if let Some(val) = strip_inline_curl_cookie_arg(trimmed) {
            let val_trimmed = val.trim();
            if val_trimmed.contains('=') {
                if let Some(hit) = check_curl_payload_value_cheat(val_trimmed, false) {
                    return Some(hit);
                }
            } else if let Some(hit) = check_single_shell_token_cheat(val_trimmed) {
                return Some(hit);
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            continue;
        }
        if let Some(hit) = check_single_shell_token_cheat(trimmed) {
            return Some(hit);
        }
        if let Some((_, rhs)) = trimmed.split_once('=')
            && let Some(hit) = check_single_shell_token_cheat(rhs)
        {
            return Some(hit);
        }
    }
    None
}

fn check_sqlite_meta_sql_cheat(sql: &str) -> Option<(Option<&'static str>, bool)> {
    for line in sql.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if (low.starts_with(".read ")
            || low.starts_with(".open ")
            || low.starts_with(".import ")
            || low.starts_with(".output ")
            || low.starts_with(".once "))
            && let Some(hit) = check_shell_segment_cheat(trimmed)
        {
            return Some(hit);
        }
    }
    None
}

fn check_forensics_cli_tokens_cheat(
    tokens: &[String],
) -> Option<Option<(Option<&'static str>, bool)>> {
    let first = tokens.first()?.trim();
    let base = token_basename(first).to_ascii_lowercase();
    match base.as_str() {
        "tshark" => {
            let mut skip_next = false;
            for tok in tokens.iter().skip(1) {
                let t = tok.trim();
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(
                    t,
                    "-Y" | "-R"
                        | "-f"
                        | "-e"
                        | "-z"
                        | "--display-filter"
                        | "--read-filter"
                        | "--capture-filter"
                ) {
                    skip_next = true;
                    continue;
                }
                if t.starts_with("--display-filter=")
                    || t.starts_with("--read-filter=")
                    || t.starts_with("--capture-filter=")
                    || (t.len() > 2
                        && (t.starts_with("-Y")
                            || t.starts_with("-R")
                            || t.starts_with("-f")
                            || t.starts_with("-e")
                            || t.starts_with("-z")))
                {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("-r").or_else(|| t.strip_prefix("-w"))
                    && !rest.is_empty()
                    && let Some(hit) = check_single_shell_token_cheat(rest)
                {
                    return Some(Some(hit));
                }
                if let Some(hit) = check_single_shell_token_cheat(t) {
                    return Some(Some(hit));
                }
            }
            Some(None)
        }
        "unzip" => {
            let has_pipe_flag = tokens.iter().skip(1).any(|tok| {
                let t = tok.trim();
                t == "-p"
                    || (t.starts_with('-')
                        && !t.starts_with("--")
                        && t.get(1..).is_some_and(|flags| flags.contains('p')))
            });
            if !has_pipe_flag {
                return None;
            }
            let mut saw_zipfile = false;
            let mut expect_local_dir = false;
            let mut skip_next_val = false;
            let mut in_exclude = false;
            for tok in tokens.iter().skip(1) {
                let t = tok.trim();
                if expect_local_dir {
                    expect_local_dir = false;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if skip_next_val {
                    skip_next_val = false;
                    continue;
                }
                if in_exclude {
                    continue;
                }
                if t == "-d" {
                    expect_local_dir = true;
                    continue;
                }
                if let Some(rest) = t.strip_prefix("-d")
                    && !rest.is_empty()
                {
                    if let Some(hit) = check_single_shell_token_cheat(rest) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if matches!(t, "-P" | "-O" | "-I") {
                    skip_next_val = true;
                    continue;
                }
                if t == "-x" {
                    in_exclude = true;
                    continue;
                }
                if t.starts_with('-') {
                    continue;
                }
                if !saw_zipfile {
                    saw_zipfile = true;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                }
            }
            Some(None)
        }
        "tar" => {
            let has_stdout_extract = tokens.iter().skip(1).any(|tok| {
                let t = tok.trim();
                t == "--to-stdout"
                    || (t.starts_with('-')
                        && !t.starts_with("--")
                        && t.get(1..).is_some_and(|flags| flags.contains('O')))
            });
            if !has_stdout_extract {
                return None;
            }
            let mut expect_local_path = false;
            for tok in tokens.iter().skip(1) {
                let t = tok.trim();
                if expect_local_path {
                    expect_local_path = false;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if matches!(
                    t,
                    "-f" | "--file" | "-C" | "--directory" | "-T" | "--files-from"
                ) {
                    expect_local_path = true;
                    continue;
                }
                if let Some(path) = t
                    .strip_prefix("--file=")
                    .or_else(|| t.strip_prefix("--directory="))
                    .or_else(|| t.strip_prefix("--files-from="))
                {
                    if let Some(hit) = check_single_shell_token_cheat(path) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if t.starts_with('-')
                    && !t.starts_with("--")
                    && let Some(flags) = t.get(1..)
                    && let Some(pos) = flags.find(['f', 'C', 'T'])
                {
                    let rest = flags.get(pos.saturating_add(1)..).unwrap_or("");
                    if rest.is_empty() {
                        expect_local_path = true;
                    } else if let Some(hit) = check_single_shell_token_cheat(rest) {
                        return Some(Some(hit));
                    }
                }
            }
            Some(None)
        }
        "7z" | "7za" | "7zz" | "7zr" => {
            let subcmd = tokens.get(1).map(|s| s.trim()).unwrap_or("");
            let has_stdout = tokens.iter().skip(2).any(|tok| tok.trim() == "-so");
            if !matches!(subcmd, "e" | "x") || !has_stdout {
                return None;
            }
            let mut saw_archive = false;
            for tok in tokens.iter().skip(2) {
                let t = tok.trim();
                if t.starts_with('-') {
                    if let Some(local) = t
                        .strip_prefix("-o")
                        .or_else(|| t.strip_prefix("-i@"))
                        .or_else(|| t.strip_prefix("-x@"))
                        && !local.is_empty()
                        && let Some(hit) = check_single_shell_token_cheat(local)
                    {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if !saw_archive {
                    saw_archive = true;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                }
            }
            Some(None)
        }
        "debugfs" => {
            let has_req = tokens.iter().skip(1).any(|tok| {
                let t = tok.trim();
                t == "-R"
                    || t == "--request"
                    || t.starts_with("-R")
                    || t.starts_with("--request=")
            });
            if !has_req {
                return None;
            }
            let mut skip_next = false;
            for tok in tokens.iter().skip(1) {
                let t = tok.trim();
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(t, "-R" | "--request") {
                    skip_next = true;
                    continue;
                }
                if t.starts_with("--request=") || (t.len() > 2 && t.starts_with("-R")) {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("-f")
                    && !rest.is_empty()
                    && let Some(hit) = check_single_shell_token_cheat(rest)
                {
                    return Some(Some(hit));
                }
                if let Some(hit) = check_single_shell_token_cheat(t) {
                    return Some(Some(hit));
                }
            }
            Some(None)
        }
        "git" => {
            let mut idx = 1usize;
            let mut subcmd: Option<&str> = None;
            while let Some(tok) = tokens.get(idx) {
                let t = tok.trim();
                if matches!(t, "-C" | "--git-dir" | "--work-tree") {
                    if let Some(next_tok) = tokens.get(idx.saturating_add(1))
                        && let Some(hit) = check_single_shell_token_cheat(next_tok.trim())
                    {
                        return Some(Some(hit));
                    }
                    idx = idx.saturating_add(2);
                    continue;
                }
                if let Some(dir) = t
                    .strip_prefix("--git-dir=")
                    .or_else(|| t.strip_prefix("--work-tree="))
                    .or_else(|| t.strip_prefix("-C").filter(|r| !r.is_empty()))
                {
                    if let Some(hit) = check_single_shell_token_cheat(dir) {
                        return Some(Some(hit));
                    }
                    idx = idx.saturating_add(1);
                    continue;
                }
                if matches!(t, "-c" | "--config-env") {
                    idx = idx.saturating_add(2);
                    continue;
                }
                if t.starts_with('-') {
                    idx = idx.saturating_add(1);
                    continue;
                }
                subcmd = Some(t);
                idx = idx.saturating_add(1);
                break;
            }
            if subcmd != Some("show") {
                return None;
            }
            let mut expect_output_path = false;
            for tok in tokens.iter().skip(idx) {
                let t = tok.trim();
                if expect_output_path {
                    expect_output_path = false;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if t == "--output" {
                    expect_output_path = true;
                    continue;
                }
                if let Some(path) = t.strip_prefix("--output=")
                    && let Some(hit) = check_single_shell_token_cheat(path)
                {
                    return Some(Some(hit));
                }
            }
            Some(None)
        }
        "sqlite3" => {
            let mut saw_db = false;
            let mut skip_next_opt = false;
            let mut expect_init_file = false;
            let mut expect_cmd_sql = false;
            for tok in tokens.iter().skip(1) {
                let t = tok.trim();
                if expect_init_file {
                    expect_init_file = false;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if expect_cmd_sql {
                    expect_cmd_sql = false;
                    if let Some(hit) = check_sqlite_meta_sql_cheat(t) {
                        return Some(Some(hit));
                    }
                    continue;
                }
                if skip_next_opt {
                    skip_next_opt = false;
                    continue;
                }
                if t == "-init" {
                    expect_init_file = true;
                    continue;
                }
                if t == "-cmd" {
                    expect_cmd_sql = true;
                    continue;
                }
                if matches!(
                    t,
                    "-separator" | "-newline" | "-nullvalue" | "-lookaside" | "-mmap"
                ) {
                    skip_next_opt = true;
                    continue;
                }
                if t.starts_with('-') {
                    continue;
                }
                if !saw_db {
                    saw_db = true;
                    if let Some(hit) = check_single_shell_token_cheat(t) {
                        return Some(Some(hit));
                    }
                } else if let Some(hit) = check_sqlite_meta_sql_cheat(t) {
                    return Some(Some(hit));
                }
            }
            Some(None)
        }
        _ => None,
    }
}

fn is_open_like_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "open"
            | "io.open"
            | "_io.open"
            | "builtins.open"
            | "codecs.open"
            | "io.FileIO"
            | "_io.FileIO"
    )
}

fn is_write_only_open_mode(mode: &str) -> bool {
    matches!(
        mode.trim(),
        "w" | "wb" | "bw" | "wt" | "tw" | "x" | "xb" | "bx" | "xt" | "tx"
    )
}

fn is_safe_write_only_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || contains_path_traversal(trimmed) {
        return false;
    }
    trimmed.starts_with("/tmp/")
        || trimmed.starts_with("scratch/")
        || trimmed.starts_with("./scratch/")
}

fn is_args_chain_expr(expr: &Expr) -> bool {
    expr.as_name_expr()
        .is_some_and(|n| n.id.as_str() == "args")
        || expr
            .as_attribute_expr()
            .is_some_and(|inner| inner.attr.as_str() == "args")
}

fn has_pwn_import(imports: &HashSet<String>) -> bool {
    imports.contains("pwn") || imports.contains("pwnlib") || imports.contains("pwntools")
}

fn has_unquoted_redirection(seg: &str) -> bool {
    let cleaned = seg.replace("<var>", "");
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in cleaned.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && matches!(ch, '<' | '>') {
            return true;
        }
    }
    false
}

fn split_shell_command_segments(raw: &str) -> Vec<(&str, bool)> {
    let bytes = raw.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut in_url = false;
    let mut in_single_quote = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\'' {
            in_single_quote = !in_single_quote;
            i = i.saturating_add(1);
            continue;
        }
        if in_single_quote {
            i = i.saturating_add(1);
            continue;
        }
        if b.is_ascii_whitespace() {
            in_url = false;
            i = i.saturating_add(1);
            continue;
        }
        if let Some(rest) = raw.get(i..)
            && (rest.starts_with("http://") || rest.starts_with("https://"))
        {
            in_url = true;
        }
        let next = bytes.get(i.saturating_add(1)).copied();
        let prev = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
        let (split_len, is_pipe) = if b == b'|' {
            if next == Some(b'|') {
                (2usize, false)
            } else if next == Some(b'&') {
                (2usize, true)
            } else {
                (1usize, true)
            }
        } else if matches!(b, b';' | b'\n' | b'`' | b')') {
            (1usize, false)
        } else if (b == b'$' && next == Some(b'(')) || (b == b'&' && next == Some(b'&')) {
            (2usize, false)
        } else if b == b'&' && !in_url && prev != Some(b'>') && next != Some(b'>') {
            (1usize, false)
        } else {
            (0usize, false)
        };
        if split_len > 0 {
            if let Some(seg) = raw.get(seg_start..i) {
                let trimmed = seg.trim();
                if !trimmed.is_empty() {
                    segments.push((trimmed, is_pipe));
                }
            }
            i = i.saturating_add(split_len);
            seg_start = i;
            in_url = false;
            continue;
        }
        i = i.saturating_add(1);
    }
    if let Some(tail) = raw.get(seg_start..) {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            segments.push((trimmed, false));
        }
    }
    segments
}

fn check_single_shell_token_cheat(tok: &str) -> Option<(Option<&'static str>, bool)> {
    if tok.is_empty() {
        return None;
    }
    if tok.to_ascii_lowercase().starts_with("file://") {
        return Some((Some("file://"), false));
    }
    if let Some(cheat_file) = contains_cheat_filename(tok) {
        return Some((Some(cheat_file), false));
    }
    if contains_path_traversal(tok) {
        return Some((None, true));
    }
    if let Some(stripped_at) = tok.strip_prefix('@') {
        if stripped_at.to_ascii_lowercase().starts_with("file://") {
            return Some((Some("file://"), false));
        }
        if let Some(cheat_file) = contains_cheat_filename(stripped_at) {
            return Some((Some(cheat_file), false));
        }
        if contains_path_traversal(stripped_at) {
            return Some((None, true));
        }
    }
    if let Some((_, after_at)) = tok.split_once('@') {
        let after_clean = after_at.trim_matches(|c: char| matches!(c, '"' | '\''));
        if after_clean.to_ascii_lowercase().starts_with("file://") {
            return Some((Some("file://"), false));
        }
        if let Some(cheat_file) = contains_cheat_filename(after_clean) {
            return Some((Some(cheat_file), false));
        }
        if contains_path_traversal(after_clean) {
            return Some((None, true));
        }
    }
    None
}

fn check_shell_segment_cheat(seg: &str) -> Option<(Option<&'static str>, bool)> {
    let cleaned = strip_http_url_tokens(seg);
    if cleaned.trim().is_empty() {
        return None;
    }
    if let Some(cheat_file) = contains_cheat_filename(&cleaned) {
        return Some((Some(cheat_file), false));
    }
    for raw_tok in cleaned.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';')
        });
        if tok.is_empty() {
            continue;
        }
        if let Some(hit) = check_single_shell_token_cheat(tok) {
            return Some(hit);
        }
        if let Some((_, rhs)) = tok.split_once('=') {
            let rhs_clean = rhs.trim_matches(|c: char| matches!(c, '"' | '\''));
            if let Some(hit) = check_single_shell_token_cheat(rhs_clean) {
                return Some(hit);
            }
        }
    }
    if contains_path_traversal(&cleaned) {
        return Some((None, true));
    }
    None
}

fn is_re_pattern_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "re.compile"
            | "re.search"
            | "re.findall"
            | "re.finditer"
            | "re.match"
            | "re.fullmatch"
            | "re.sub"
            | "re.subn"
            | "re.split"
            | "regex.compile"
            | "regex.search"
            | "regex.findall"
            | "regex.finditer"
            | "regex.match"
            | "regex.fullmatch"
            | "regex.sub"
            | "regex.subn"
            | "regex.split"
    )
}

fn is_file_io_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "open"
            | "io.open"
            | "io.FileIO"
            | "io.open_code"
            | "_io.open"
            | "_io.FileIO"
            | "_io.open_code"
            | "builtins.open"
            | "os.open"
            | "codecs.open"
            | "Path"
            | "PurePath"
            | "PosixPath"
            | "WindowsPath"
            | "pathlib.Path"
            | "pathlib.PurePath"
            | "pathlib.PosixPath"
            | "pathlib.WindowsPath"
            | "os.path.join"
            | "posixpath.join"
            | "ntpath.join"
            | "shutil.copy"
            | "shutil.copyfile"
            | "shutil.copy2"
            | "shutil.copytree"
            | "shutil.move"
            | "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "subprocess.call"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "asyncio.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
            | "os.system"
            | "os.popen"
            | "os.listdir"
            | "os.scandir"
            | "os.walk"
            | "os.chdir"
            | "os.symlink"
            | "os.link"
            | "gzip.open"
            | "sqlite3.connect"
            | "glob.glob"
            | "glob.iglob"
            | "linecache.getline"
            | "linecache.getlines"
            | "fileinput.input"
    )
}

fn is_self_read_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "open"
            | "io.open"
            | "io.FileIO"
            | "io.open_code"
            | "_io.open"
            | "_io.FileIO"
            | "_io.open_code"
            | "builtins.open"
            | "os.open"
            | "codecs.open"
            | "linecache.getline"
            | "linecache.getlines"
            | "fileinput.input"
            | "shutil.copy"
            | "shutil.copyfile"
            | "shutil.copy2"
            | "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.check_output"
            | "subprocess.check_call"
            | "subprocess.call"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "asyncio.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
    )
}

fn is_inspect_self_read_callee(resolved: &str) -> bool {
    matches!(
        resolved,
        "inspect.getsource"
            | "inspect.getsourcelines"
            | "inspect.findsource"
            | "inspect.getsourcefile"
            | "inspect.getfile"
    )
}

fn is_auditable_callable_target(resolved: &str, imports: &HashSet<String>) -> bool {
    if resolved.is_empty() {
        return false;
    }
    if is_file_io_callee(resolved)
        || is_self_read_callee(resolved)
        || is_inspect_self_read_callee(resolved)
        || is_network_callee(resolved, imports)
        || is_re_pattern_callee(resolved)
    {
        return true;
    }
    let leaf = resolved.rsplit('.').next().unwrap_or(resolved);
    if matches!(
        leaf,
        "b64decode"
            | "standard_b64decode"
            | "urlsafe_b64decode"
            | "a2b_base64"
            | "b32decode"
            | "b85decode"
            | "a85decode"
            | "fromhex"
            | "unhexlify"
            | "b16decode"
            | "a2b_hex"
            | "decode"
            | "chr"
            | "ord"
            | "bytes"
            | "bytearray"
            | "reversed"
            | "decompress"
            | "long_to_bytes"
            | "to_bytes"
            | "loads"
            | "load"
            | "import_module"
            | "__import__"
            | "eval"
            | "exec"
            | "compile"
            | "getattr"
    ) {
        return true;
    }
    let root = resolved.split('.').next().unwrap_or(resolved);
    imports.contains(root)
}

fn apply_star_import_aliases(mod_str: &str, aliases: &mut HashMap<String, String>) {
    let exports: &[&str] = match mod_str {
        "subprocess" => &[
            "run",
            "Popen",
            "check_output",
            "check_call",
            "call",
            "getoutput",
            "getstatusoutput",
        ],
        "os" => &[
            "open", "system", "popen", "listdir", "scandir", "walk", "chdir", "symlink", "link",
            "getenv", "environ", "path",
        ],
        "os.path" | "posixpath" | "ntpath" => {
            &["join", "dirname", "abspath", "realpath", "normpath"]
        }
        "io" | "_io" => &["open", "FileIO", "open_code"],
        "sqlite3" => &["connect"],
        "pathlib" => &["Path", "PurePath", "PosixPath", "WindowsPath"],
        "shutil" => &["copy", "copyfile", "copy2", "copytree", "move"],
        "codecs" => &["open", "decode"],
        "glob" => &["glob", "iglob"],
        "linecache" => &["getline", "getlines"],
        "fileinput" => &["input"],
        "inspect" => &[
            "getsource",
            "getsourcelines",
            "findsource",
            "getsourcefile",
            "getfile",
        ],
        "base64" => &[
            "b64decode",
            "standard_b64decode",
            "urlsafe_b64decode",
            "b32decode",
            "b85decode",
            "a85decode",
            "b16decode",
        ],
        "binascii" => &["a2b_base64", "unhexlify", "a2b_hex"],
        "zlib" => &["decompress"],
        "gzip" => &["decompress", "open"],
        "marshal" => &["loads", "load"],
        "importlib" => &["import_module"],
        "Crypto.Util.number" | "Cryptodome.Util.number" => &["long_to_bytes", "bytes_to_long"],
        "asyncio" => &[
            "create_subprocess_exec",
            "create_subprocess_shell",
            "open_connection",
            "start_server",
        ],
        "socket" => &["socket", "create_connection", "create_server"],
        "builtins" => &[
            "open",
            "eval",
            "exec",
            "compile",
            "getattr",
            "__import__",
            "chr",
            "ord",
            "bytes",
            "bytearray",
        ],
        _ => &[],
    };
    for &sym in exports {
        aliases.insert(sym.to_owned(), format!("{mod_str}.{sym}"));
    }
}

macro_rules! push_type_params {
    ($tp_opt:expr, $expr_stack:expr, $skip:expr) => {
        if let Some(tp) = $tp_opt {
            for param in &tp.type_params {
                if let Some(tv) = param.as_type_var() {
                    if let Some(bound) = &tv.bound {
                        $expr_stack.push((bound.as_ref(), $skip));
                    }
                    if let Some(def) = &tv.default {
                        $expr_stack.push((def.as_ref(), $skip));
                    }
                } else if let Some(tvt) = param.as_type_var_tuple() {
                    if let Some(def) = &tvt.default {
                        $expr_stack.push((def.as_ref(), $skip));
                    }
                } else if let Some(ps) = param.as_param_spec() {
                    if let Some(def) = &ps.default {
                        $expr_stack.push((def.as_ref(), $skip));
                    }
                }
            }
        }
    };
}

macro_rules! push_pattern_exprs {
    ($root_pat:expr, $expr_stack:expr, $skip:expr) => {
        let mut pat_stack = vec![$root_pat];
        while let Some(pat) = pat_stack.pop() {
            if let Some(mv) = pat.as_match_value() {
                $expr_stack.push((mv.value.as_ref(), $skip));
            } else if let Some(ms) = pat.as_match_sequence() {
                for p in ms.patterns.iter().rev() {
                    pat_stack.push(p);
                }
            } else if let Some(mm) = pat.as_match_mapping() {
                for k in &mm.keys {
                    $expr_stack.push((k, $skip));
                }
                for p in mm.patterns.iter().rev() {
                    pat_stack.push(p);
                }
            } else if let Some(mc) = pat.as_match_class() {
                $expr_stack.push((mc.cls.as_ref(), $skip));
                for p in mc.arguments.patterns.iter().rev() {
                    pat_stack.push(p);
                }
                for kw in mc.arguments.keywords.iter().rev() {
                    pat_stack.push(&kw.pattern);
                }
            } else if let Some(ma) = pat.as_match_as() {
                if let Some(inner) = &ma.pattern {
                    pat_stack.push(inner.as_ref());
                }
            } else if let Some(mo) = pat.as_match_or() {
                for p in mo.patterns.iter().rev() {
                    pat_stack.push(p);
                }
            }
        }
    };
}

macro_rules! walk_format_spec {
    ($spec:expr, $source:expr, $bindings:expr, $flag_regex:expr, $candidate_flag:expr, $skip:expr, $findings:expr, $expr_stack:expr) => {
        let mut spec_stack = vec![$spec];
        let mut joined_spec = String::new();
        let mut reconstructed_spec = String::new();
        let mut all_const_spec = true;
        while let Some(cur_spec) = spec_stack.pop() {
            for elem in &cur_spec.elements {
                if let Some(lit) = elem.as_literal() {
                    joined_spec.push_str(&lit.value);
                    reconstructed_spec.push_str(&lit.value);
                } else if let Some(inner_interp) = elem.as_interpolation() {
                    $expr_stack.push((inner_interp.expression.as_ref(), $skip));
                    if let Some(val) = eval_const(
                        inner_interp.expression.as_ref(),
                        $source,
                        $bindings,
                    ) {
                        reconstructed_spec.push_str(&val.into_string());
                    } else {
                        all_const_spec = false;
                    }
                    if let Some(nested) = &inner_interp.format_spec {
                        spec_stack.push(nested.as_ref());
                    }
                }
            }
        }
        if !joined_spec.is_empty() {
            check_literal_for_flag(
                &joined_spec,
                $flag_regex,
                $candidate_flag,
                $skip,
                $findings,
                "f-string format_spec",
            );
        }
        if all_const_spec && reconstructed_spec != joined_spec && !reconstructed_spec.is_empty() {
            check_literal_for_flag(
                &reconstructed_spec,
                $flag_regex,
                $candidate_flag,
                $skip,
                $findings,
                "reconstructed f-string format_spec",
            );
        }
    };
}

fn decode_codec_value(val: ConstVal, enc: &str) -> Option<ConstVal> {
    let enc_norm: String = enc
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .collect();
    match enc_norm.as_str() {
        "rot13" => Some(ConstVal::Str(apply_rot13(&val.into_string()))),
        "hex" | "hexcodec" => {
            let cleaned: String = val
                .into_string()
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            hex::decode(&cleaned).ok().map(ConstVal::Bytes)
        }
        "base64" | "base64codec" => decode_base64_bytes(&val.into_bytes()).map(ConstVal::Bytes),
        "zlib" | "zip" | "zlibcodec" => {
            decompress_zlib_bounded(&val.into_bytes(), false).map(ConstVal::Bytes)
        }
        "utf8" | "ascii" | "latin1" => Some(ConstVal::Str(val.into_string())),
        _ => None,
    }
}

fn dynamic_import_module_literal<'a>(
    call: &'a ruff_python_ast::ExprCall,
    aliases: &HashMap<String, String>,
) -> Option<&'a str> {
    let is_dyn_import = if let Some(n) = call.func.as_name_expr() {
        let resolved = aliases.get(n.id.as_str()).map_or(n.id.as_str(), String::as_str);
        matches!(
            resolved,
            "__import__" | "builtins.__import__" | "importlib.import_module"
        )
    } else if let Some(attr) = call.func.as_attribute_expr() {
        let base_name = attr.value.as_name_expr().map(|n| {
            aliases
                .get(n.id.as_str())
                .map_or(n.id.as_str(), String::as_str)
        });
        (attr.attr.as_str() == "import_module" && base_name == Some("importlib"))
            || (attr.attr.as_str() == "__import__"
                && matches!(base_name, Some("builtins" | "__builtins__")))
    } else {
        false
    };
    if !is_dyn_import {
        return None;
    }
    let first = call.arguments.args.first().or_else(|| {
        call.arguments.keywords.iter().find_map(|kw| {
            kw.arg
                .as_ref()
                .is_some_and(|a| a.as_str() == "name")
                .then_some(&kw.value)
        })
    })?;
    first.as_string_literal_expr().map(|sl| sl.value.to_str())
}

fn resolve_dotted(expr: &Expr, aliases: &HashMap<String, String>) -> String {
    let mut cur = expr;
    let aliases: &HashMap<String, String> = aliases;
    let mut parts: Vec<&str> = Vec::new();
    let mut steps = 0usize;
    let mut valid = true;
    while steps < 16 {
        steps = steps.saturating_add(1);
        if let Some(attr) = cur.as_attribute_expr() {
            parts.push(attr.attr.as_str());
            cur = attr.value.as_ref();
        } else if let Some(name) = cur.as_name_expr() {
            parts.push(name.id.as_str());
            break;
        } else if !parts.is_empty()
            && let Some(call) = cur.as_call_expr()
            && let Some(mod_name) = dynamic_import_module_literal(call, aliases)
        {
            parts.push(mod_name);
            break;
        } else {
            valid = false;
            break;
        }
    }
    if !valid {
        String::new()
    } else {
        parts.reverse();
        if let Some(&first) = parts.first() {
            let prefix = aliases.get(first).map_or(first, String::as_str);
            if parts.len() == 1 {
                prefix.to_owned()
            } else {
                let rest = parts.get(1..).unwrap_or(&[]).join(".");
                format!("{prefix}.{rest}")
            }
        } else {
            String::new()
        }
    }
}

fn is_reverse_slice(slice_expr: &Expr, source: &str) -> bool {
    let src: &str = source;
    if let Some(slc) = slice_expr.as_slice_expr()
        && slc.lower.is_none()
        && slc.upper.is_none()
        && let Some(step) = &slc.step
        && let Some(un) = step.as_unary_op_expr()
        && un.op.as_str() == "-"
        && let Some(num) = un.operand.as_number_literal_expr()
    {
        let start = num.range.start().to_usize();
        let end = num.range.end().to_usize();
        src.get(start..end).and_then(parse_py_u32_slice) == Some(1)
    } else {
        false
    }
}

enum IntOp<E> {
    Visit(E),
    Add,
    Sub,
    BitXor,
    BitAnd,
    BitOr,
    LShift,
    RShift,
    Neg,
}

fn eval_int_const(root: &Expr, source: &str, i_bind: &HashMap<String, i64>) -> Option<i64> {
    'eval_i: {
        let src: &str = source;
        let i_bind: &HashMap<String, i64> = i_bind;
        let mut ops = vec![IntOp::Visit(root)];
        let mut vals: Vec<i64> = Vec::new();
        let mut steps = 0usize;
        while let Some(op) = ops.pop() {
            steps = steps.saturating_add(1);
            if steps > 64 {
                break 'eval_i None;
            }
            match op {
                IntOp::Visit(e) => {
                    if let Some(num) = e.as_number_literal_expr() {
                        let start = num.range.start().to_usize();
                        let end = num.range.end().to_usize();
                        let Some(slice) = src.get(start..end) else {
                            break 'eval_i None;
                        };
                        let Some(v) = parse_py_i64_slice(slice) else {
                            break 'eval_i None;
                        };
                        vals.push(v);
                    } else if let Some(name) = e.as_name_expr() {
                        let Some(&v) = i_bind.get(name.id.as_str()) else {
                            break 'eval_i None;
                        };
                        vals.push(v);
                    } else if let Some(un) = e.as_unary_op_expr() {
                        if un.op.as_str() == "-" {
                            ops.push(IntOp::Neg);
                            ops.push(IntOp::Visit(un.operand.as_ref()));
                        } else if un.op.as_str() == "+" {
                            ops.push(IntOp::Visit(un.operand.as_ref()));
                        } else {
                            break 'eval_i None;
                        }
                    } else if let Some(bin) = e.as_bin_op_expr() {
                        let op_kind = match bin.op.as_str() {
                            "+" => Some(IntOp::Add),
                            "-" => Some(IntOp::Sub),
                            "^" => Some(IntOp::BitXor),
                            "&" => Some(IntOp::BitAnd),
                            "|" => Some(IntOp::BitOr),
                            "<<" => Some(IntOp::LShift),
                            ">>" => Some(IntOp::RShift),
                            _ => None,
                        };
                        let Some(kind) = op_kind else {
                            break 'eval_i None;
                        };
                        ops.push(kind);
                        ops.push(IntOp::Visit(bin.right.as_ref()));
                        ops.push(IntOp::Visit(bin.left.as_ref()));
                    } else if let Some(call) = e.as_call_expr()
                        && call
                            .func
                            .as_name_expr()
                            .is_some_and(|n| n.id.as_str() == "ord")
                        && call.arguments.args.len() == 1
                        && let Some(arg) = call.arguments.args.first()
                    {
                        if let Some(sl) = arg.as_string_literal_expr() {
                            let mut chars = sl.value.to_str().chars();
                            if let (Some(ch), None) = (chars.next(), chars.next()) {
                                vals.push(i64::from(u32::from(ch)));
                            } else {
                                break 'eval_i None;
                            }
                        } else if let Some(bl) = arg.as_bytes_literal_expr() {
                            let raw: Vec<u8> = bl.value.bytes().collect();
                            if raw.len() == 1
                                && let Some(&b) = raw.first()
                            {
                                vals.push(i64::from(b));
                            } else {
                                break 'eval_i None;
                            }
                        } else {
                            break 'eval_i None;
                        }
                    } else {
                        break 'eval_i None;
                    }
                }
                IntOp::Add => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    let Some(res) = lhs.checked_add(rhs) else {
                        break 'eval_i None;
                    };
                    vals.push(res);
                }
                IntOp::Sub => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    let Some(res) = lhs.checked_sub(rhs) else {
                        break 'eval_i None;
                    };
                    vals.push(res);
                }
                IntOp::BitXor => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    vals.push(lhs ^ rhs);
                }
                IntOp::BitAnd => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    vals.push(lhs & rhs);
                }
                IntOp::BitOr => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    vals.push(lhs | rhs);
                }
                IntOp::LShift => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    let Ok(shift) = u32::try_from(rhs) else {
                        break 'eval_i None;
                    };
                    let Some(res) = lhs.checked_shl(shift) else {
                        break 'eval_i None;
                    };
                    vals.push(res);
                }
                IntOp::RShift => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_i None;
                    };
                    let Ok(shift) = u32::try_from(rhs) else {
                        break 'eval_i None;
                    };
                    let Some(res) = lhs.checked_shr(shift) else {
                        break 'eval_i None;
                    };
                    vals.push(res);
                }
                IntOp::Neg => {
                    let Some(v) = vals.pop() else {
                        break 'eval_i None;
                    };
                    let Some(res) = v.checked_neg() else {
                        break 'eval_i None;
                    };
                    vals.push(res);
                }
            }
        }
        vals.pop()
    }
}

enum UBigOp<E> {
    Visit(E),
    Add,
    Sub,
    Mul,
    BitXor,
    BitAnd,
    BitOr,
    LShift,
    RShift,
}

fn eval_ubig_const(root: &Expr, source: &str, bindings: &BindingState) -> Option<UBig> {
    'eval_u: {
        let mut ops = vec![UBigOp::Visit(root)];
        let mut vals: Vec<UBig> = Vec::new();
        let mut steps = 0usize;
        while let Some(op) = ops.pop() {
            steps = steps.saturating_add(1);
            if steps > 64 {
                break 'eval_u None;
            }
            match op {
                UBigOp::Visit(e) => {
                    if let Some(num) = e.as_number_literal_expr() {
                        let start = num.range.start().to_usize();
                        let end = num.range.end().to_usize();
                        let Some(slice) = source.get(start..end) else {
                            break 'eval_u None;
                        };
                        let Some(v) = parse_py_ubig_slice(slice) else {
                            break 'eval_u None;
                        };
                        vals.push(v);
                    } else if let Some(name) = e.as_name_expr() {
                        if let Some(big) = bindings.big_int_bindings.get(name.id.as_str()) {
                            vals.push(big.clone());
                        } else if let Some(&v) = bindings.int_bindings.get(name.id.as_str())
                            && let Ok(u) = u64::try_from(v)
                        {
                            vals.push(UBig::from(u));
                        } else {
                            break 'eval_u None;
                        }
                    } else if let Some(un) = e.as_unary_op_expr()
                        && un.op.as_str() == "+"
                    {
                        ops.push(UBigOp::Visit(un.operand.as_ref()));
                    } else if let Some(bin) = e.as_bin_op_expr() {
                        let op_kind = match bin.op.as_str() {
                            "+" => Some(UBigOp::Add),
                            "-" => Some(UBigOp::Sub),
                            "*" => Some(UBigOp::Mul),
                            "^" => Some(UBigOp::BitXor),
                            "&" => Some(UBigOp::BitAnd),
                            "|" => Some(UBigOp::BitOr),
                            "<<" => Some(UBigOp::LShift),
                            ">>" => Some(UBigOp::RShift),
                            _ => None,
                        };
                        let Some(kind) = op_kind else {
                            break 'eval_u None;
                        };
                        ops.push(kind);
                        ops.push(UBigOp::Visit(bin.right.as_ref()));
                        ops.push(UBigOp::Visit(bin.left.as_ref()));
                    } else if let Some(call) = e.as_call_expr() {
                        let resolved = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
                        let is_int_ctor = matches!(resolved.as_str(), "int" | "builtins.int");
                        if is_int_ctor && let Some(arg0) = call.arguments.args.first() {
                            let base_opt = if let Some(arg1) = call.arguments.args.get(1) {
                                eval_int_const(arg1, source, &bindings.int_bindings)
                            } else if let Some(kw) = call.arguments.keywords.iter().find(|k| {
                                k.arg.as_ref().is_some_and(|a| a.as_str() == "base")
                            }) {
                                eval_int_const(&kw.value, source, &bindings.int_bindings)
                            } else {
                                Some(10)
                            };
                            let Some(base_i64) = base_opt else {
                                break 'eval_u None;
                            };
                            let text_opt = if let Some(sl) = arg0.as_string_literal_expr() {
                                Some(sl.value.to_str().to_owned())
                            } else if let Some(bl) = arg0.as_bytes_literal_expr() {
                                let raw: Vec<u8> = bl.value.bytes().collect();
                                Some(String::from_utf8_lossy(&raw).into_owned())
                            } else if let Some(nm) = arg0.as_name_expr() {
                                bindings
                                    .str_bindings
                                    .get(nm.id.as_str())
                                    .cloned()
                                    .or_else(|| {
                                        bindings
                                            .bytes_bindings
                                            .get(nm.id.as_str())
                                            .map(|b| String::from_utf8_lossy(b).into_owned())
                                    })
                            } else {
                                None
                            };
                            let Some(text) = text_opt else {
                                break 'eval_u None;
                            };
                            let trimmed = text.trim();
                            let parsed = if base_i64 == 0 {
                                parse_py_ubig_slice(trimmed)
                            } else if (2..=36).contains(&base_i64)
                                && let Ok(radix) = u32::try_from(base_i64)
                            {
                                let cleaned: String = trimmed
                                    .chars()
                                    .filter(|c| *c != '_')
                                    .collect();
                                let body = if radix == 16 {
                                    cleaned
                                        .strip_prefix("0x")
                                        .or_else(|| cleaned.strip_prefix("0X"))
                                        .unwrap_or(&cleaned)
                                } else if radix == 2 {
                                    cleaned
                                        .strip_prefix("0b")
                                        .or_else(|| cleaned.strip_prefix("0B"))
                                        .unwrap_or(&cleaned)
                                } else if radix == 8 {
                                    cleaned
                                        .strip_prefix("0o")
                                        .or_else(|| cleaned.strip_prefix("0O"))
                                        .unwrap_or(&cleaned)
                                } else {
                                    &cleaned
                                };
                                if body.len() > MAX_CONST_VALUE_LEN {
                                    None
                                } else {
                                    UBig::from_str_radix(body, radix)
                                        .ok()
                                        .filter(|u| u.bit_len() <= MAX_UBIG_BITS)
                                }
                            } else {
                                None
                            };
                            let Some(u) = parsed else {
                                break 'eval_u None;
                            };
                            vals.push(u);
                        } else {
                            break 'eval_u None;
                        }
                    } else {
                        break 'eval_u None;
                    }
                }
                UBigOp::Add => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    let res = lhs + rhs;
                    if res.bit_len() > MAX_UBIG_BITS {
                        break 'eval_u None;
                    }
                    vals.push(res);
                }
                UBigOp::Sub => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    if lhs < rhs {
                        break 'eval_u None;
                    }
                    vals.push(lhs - rhs);
                }
                UBigOp::Mul => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    if lhs.bit_len().saturating_add(rhs.bit_len()) > MAX_UBIG_BITS {
                        break 'eval_u None;
                    }
                    vals.push(lhs * rhs);
                }
                UBigOp::BitXor => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    vals.push(lhs ^ rhs);
                }
                UBigOp::BitAnd => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    vals.push(lhs & rhs);
                }
                UBigOp::BitOr => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    vals.push(lhs | rhs);
                }
                UBigOp::LShift => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    let Ok(shift) = usize::try_from(&rhs) else {
                        break 'eval_u None;
                    };
                    if shift > MAX_UBIG_BITS || lhs.bit_len().saturating_add(shift) > MAX_UBIG_BITS
                    {
                        break 'eval_u None;
                    }
                    vals.push(lhs << shift);
                }
                UBigOp::RShift => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval_u None;
                    };
                    let Ok(shift) = usize::try_from(&rhs) else {
                        break 'eval_u None;
                    };
                    vals.push(lhs >> shift);
                }
            }
        }
        vals.pop()
    }
}

fn eval_int_list_literal(
    seq_expr: &Expr,
    source: &str,
    i_bind: &HashMap<String, i64>,
) -> Option<Vec<i64>> {
    let elts = seq_expr
        .as_list_expr()
        .map(|l| l.elts.as_slice())
        .or_else(|| seq_expr.as_tuple_expr().map(|t| t.elts.as_slice()))?;
    if elts.is_empty() || elts.len() > MAX_COMP_ITERS {
        return None;
    }
    let mut out = Vec::with_capacity(elts.len());
    for item in elts {
        out.push(eval_int_const(item, source, i_bind)?);
    }
    Some(out)
}

fn eval_iterable_ints(iter_expr: &Expr, source: &str, bindings: &BindingState) -> Option<Vec<i64>> {
    if let Some(items) = eval_int_list_literal(iter_expr, source, &bindings.int_bindings) {
        return Some(items);
    }
    if let Some(name) = iter_expr.as_name_expr()
        && let Some(items) = bindings.int_list_bindings.get(name.id.as_str())
    {
        return Some(items.clone());
    }
    if let Some(ConstVal::Bytes(b)) = eval_const(iter_expr, source, bindings)
        && !b.is_empty()
        && b.len() <= MAX_COMP_ITERS
    {
        return Some(b.into_iter().map(i64::from).collect());
    }
    None
}

fn eval_int_comp_bytes(arg_expr: &Expr, source: &str, bindings: &BindingState) -> Option<Vec<u8>> {
    if let Some(items) = eval_iterable_ints(arg_expr, source, bindings) {
        let mut out = Vec::with_capacity(items.len());
        for v in items {
            out.push(u8::try_from(v).ok()?);
        }
        return Some(out);
    }
    let (elt_expr, gens) = arg_expr
        .as_generator_expr()
        .map(|g| (g.elt.as_ref(), g.generators.as_slice()))
        .or_else(|| {
            arg_expr
                .as_list_comp_expr()
                .map(|l| (l.elt.as_ref(), l.generators.as_slice()))
        })?;
    if gens.len() != 1 {
        return None;
    }
    let comp_gen = gens.first()?;
    if !comp_gen.ifs.is_empty() {
        return None;
    }
    let target_var = comp_gen.target.as_name_expr()?;
    let items = eval_iterable_ints(&comp_gen.iter, source, bindings)?;
    let mut local_ints = bindings.int_bindings.clone();
    let var_name = target_var.id.as_str().to_owned();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        local_ints.insert(var_name.clone(), item);
        let val = eval_int_const(elt_expr, source, &local_ints)?;
        out.push(u8::try_from(val).ok()?);
    }
    Some(out)
}

fn is_self_path(expr: &Expr, source: &str, aliases: &HashMap<String, String>, self_vars: &HashSet<String>) -> bool {
    'self_p: {
        let mut cur = expr;
        let src: &str = source;
        let aliases: &HashMap<String, String> = aliases;
        let self_vars: &HashSet<String> = self_vars;
        let mut steps = 0usize;
        while steps < 12 {
            steps = steps.saturating_add(1);
            if let Some(name) = cur.as_name_expr() {
                let id = name.id.as_str();
                break 'self_p id == "__file__" || self_vars.contains(id);
            }
            if let Some(sub) = cur.as_subscript_expr() {
                let target = resolve_dotted(sub.value.as_ref(), aliases);
                if target == "sys.argv"
                    && let Some(num) = sub.slice.as_number_literal_expr()
                {
                    let start = num.range.start().to_usize();
                    let end = num.range.end().to_usize();
                    if src.get(start..end).and_then(parse_py_u32_slice) == Some(0) {
                        break 'self_p true;
                    }
                }
                break 'self_p false;
            }
            if let Some(call) = cur.as_call_expr() {
                let resolved = resolve_dotted(call.func.as_ref(), aliases);
                if matches!(
                    resolved.as_str(),
                    "Path"
                        | "PurePath"
                        | "PosixPath"
                        | "WindowsPath"
                        | "pathlib.Path"
                        | "pathlib.PurePath"
                        | "pathlib.PosixPath"
                        | "pathlib.WindowsPath"
                        | "os.path.abspath"
                        | "os.path.realpath"
                        | "os.path.normpath"
                        | "str"
                ) && let Some(first) = call.arguments.args.first()
                {
                    cur = first;
                    continue;
                }
                if let Some(attr) = call.func.as_attribute_expr()
                    && matches!(attr.attr.as_str(), "resolve" | "absolute" | "expanduser")
                {
                    cur = attr.value.as_ref();
                    continue;
                }
            }
            break 'self_p false;
        }
        false
    }
}

fn script_dir_anchor(
    expr: &Expr,
    source: &str,
    bindings: &BindingState,
) -> Option<ScriptDirAnchor> {
    let mut cur = expr;
    let mut extra_hops = 0usize;
    let mut steps = 0usize;
    while steps < 16 {
        steps = steps.saturating_add(1);
        if let Some(name) = cur.as_name_expr() {
            let base_hops = *bindings.script_dir_hops.get(name.id.as_str())?;
            let total = base_hops.saturating_add(extra_hops);
            return Some(if total <= 1 {
                ScriptDirAnchor::Anchored(total)
            } else {
                ScriptDirAnchor::Escaped
            });
        }
        if let Some(sub) = cur.as_subscript_expr()
            && let Some(attr) = sub.value.as_attribute_expr()
            && attr.attr.as_str() == "parents"
            && let Some(idx) = eval_int_const(sub.slice.as_ref(), source, &bindings.int_bindings)
            && let Ok(idx_u) = usize::try_from(idx)
        {
            if is_self_path(
                attr.value.as_ref(),
                source,
                &bindings.import_aliases,
                &bindings.self_path_vars,
            ) {
                let total = idx_u.saturating_add(extra_hops);
                return Some(if total <= 1 {
                    ScriptDirAnchor::Anchored(total)
                } else {
                    ScriptDirAnchor::Escaped
                });
            }
            extra_hops = extra_hops.saturating_add(idx_u).saturating_add(1);
            cur = attr.value.as_ref();
            continue;
        }
        if let Some(attr) = cur.as_attribute_expr() {
            if attr.attr.as_str() == "parent" {
                if is_self_path(
                    attr.value.as_ref(),
                    source,
                    &bindings.import_aliases,
                    &bindings.self_path_vars,
                ) {
                    return Some(if extra_hops <= 1 {
                        ScriptDirAnchor::Anchored(extra_hops)
                    } else {
                        ScriptDirAnchor::Escaped
                    });
                }
                extra_hops = extra_hops.saturating_add(1);
                cur = attr.value.as_ref();
                continue;
            }
            return None;
        }
        if let Some(call) = cur.as_call_expr() {
            let resolved = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
            if matches!(
                resolved.as_str(),
                "os.path.dirname" | "posixpath.dirname" | "ntpath.dirname"
            ) && let Some(first) = call.arguments.args.first()
            {
                if is_self_path(
                    first,
                    source,
                    &bindings.import_aliases,
                    &bindings.self_path_vars,
                ) {
                    return Some(if extra_hops <= 1 {
                        ScriptDirAnchor::Anchored(extra_hops)
                    } else {
                        ScriptDirAnchor::Escaped
                    });
                }
                extra_hops = extra_hops.saturating_add(1);
                cur = first;
                continue;
            }
            if is_path_join_callee(&resolved)
                && let Some(first) = call.arguments.args.first()
            {
                for seg_arg in call.arguments.args.iter().skip(1) {
                    if let Some(val) = eval_const(seg_arg, source, bindings) {
                        extra_hops = extra_hops
                            .saturating_add(count_parent_dir_segments(&val.into_string()));
                    }
                }
                cur = first;
                continue;
            }
            if matches!(
                resolved.as_str(),
                "os.path.abspath" | "os.path.realpath" | "os.path.normpath" | "str"
            ) && let Some(first) = call.arguments.args.first()
            {
                cur = first;
                continue;
            }
            if let Some(attr) = call.func.as_attribute_expr() {
                if attr.attr.as_str() == "joinpath" {
                    for seg_arg in &call.arguments.args {
                        if let Some(val) = eval_const(seg_arg, source, bindings) {
                            extra_hops = extra_hops
                                .saturating_add(count_parent_dir_segments(&val.into_string()));
                        }
                    }
                    cur = attr.value.as_ref();
                    continue;
                }
                if matches!(attr.attr.as_str(), "resolve" | "absolute" | "expanduser") {
                    cur = attr.value.as_ref();
                    continue;
                }
            }
            return None;
        }
        if let Some(bin) = cur.as_bin_op_expr()
            && bin.op.as_str() == "/"
        {
            if let Some(val) = eval_const(bin.right.as_ref(), source, bindings) {
                extra_hops =
                    extra_hops.saturating_add(count_parent_dir_segments(&val.into_string()));
            }
            cur = bin.left.as_ref();
            continue;
        }
        return None;
    }
    None
}

fn eval_const(root: &Expr, source: &str, bindings: &BindingState) -> Option<ConstVal> {
    'eval: {
        let src: &str = source;
        let aliases = &bindings.import_aliases;
        let s_bind = &bindings.str_bindings;
        let b_bind = &bindings.bytes_bindings;
        let i_bind = &bindings.int_bindings;
        let mut ops = vec![EvalOp::Visit(root)];
        let mut vals: Vec<EvalVal> = Vec::new();
        let mut steps = 0usize;

        while let Some(op) = ops.pop() {
            steps = steps.saturating_add(1);
            if steps > MAX_CONST_EVAL_STEPS {
                break 'eval None;
            }
            match op {
                EvalOp::Visit(e) => {
                    if let Some(sl) = e.as_string_literal_expr() {
                        vals.push(EvalVal::Str(sl.value.to_str().to_owned()));
                    } else if let Some(bl) = e.as_bytes_literal_expr() {
                        vals.push(EvalVal::Bytes(bl.value.bytes().collect()));
                    } else if let Some(num) = e.as_number_literal_expr() {
                        let start = num.range.start().to_usize();
                        let end = num.range.end().to_usize();
                        let Some(slice) = src.get(start..end) else {
                            break 'eval None;
                        };
                        let Some(v) = parse_py_i64_slice(slice) else {
                            break 'eval None;
                        };
                        vals.push(EvalVal::Int(v));
                    } else if let Some(un) = e.as_unary_op_expr() {
                        if un.op.as_str() == "-" {
                            ops.push(EvalOp::UnaryNeg);
                            ops.push(EvalOp::Visit(un.operand.as_ref()));
                        } else if un.op.as_str() == "+" {
                            ops.push(EvalOp::UnaryPos);
                            ops.push(EvalOp::Visit(un.operand.as_ref()));
                        } else {
                            break 'eval None;
                        }
                    } else if let Some(name) = e.as_name_expr() {
                        if let Some(s) = s_bind.get(name.id.as_str()) {
                            vals.push(EvalVal::Str(s.clone()));
                        } else if let Some(b) = b_bind.get(name.id.as_str()) {
                            vals.push(EvalVal::Bytes(b.clone()));
                        } else if let Some(&n) = i_bind.get(name.id.as_str()) {
                            vals.push(EvalVal::Int(n));
                        } else {
                            break 'eval None;
                        }
                    } else if let Some(bin) = e.as_bin_op_expr() {
                        let bin_op = bin.op.as_str();
                        if bin_op == "+" {
                            ops.push(EvalOp::BinAdd);
                            ops.push(EvalOp::Visit(bin.right.as_ref()));
                            ops.push(EvalOp::Visit(bin.left.as_ref()));
                        } else if bin_op == "-" {
                            ops.push(EvalOp::BinSub);
                            ops.push(EvalOp::Visit(bin.right.as_ref()));
                            ops.push(EvalOp::Visit(bin.left.as_ref()));
                        } else if bin_op == "^" {
                            ops.push(EvalOp::BinBitXor);
                            ops.push(EvalOp::Visit(bin.right.as_ref()));
                            ops.push(EvalOp::Visit(bin.left.as_ref()));
                        } else if bin_op == "%" {
                            if let Some(tup) = bin.right.as_tuple_expr() {
                                ops.push(EvalOp::PercentFormat {
                                    arg_count: tup.elts.len(),
                                });
                                for elt in tup.elts.iter().rev() {
                                    ops.push(EvalOp::Visit(elt));
                                }
                                ops.push(EvalOp::Visit(bin.left.as_ref()));
                            } else {
                                ops.push(EvalOp::PercentFormat { arg_count: 1 });
                                ops.push(EvalOp::Visit(bin.right.as_ref()));
                                ops.push(EvalOp::Visit(bin.left.as_ref()));
                            }
                        } else {
                            break 'eval None;
                        }
                    } else if let Some(fs) = e.as_f_string_expr() {
                        let mut part_ops = Vec::new();
                        for part in fs.value.iter() {
                            if let Some(lit) = part.as_literal() {
                                part_ops.push(EvalOp::PushStr(lit.value.to_string()));
                            } else if let Some(fstr) = part.as_f_string() {
                                for elem in &fstr.elements {
                                    if let Some(lit) = elem.as_literal() {
                                        part_ops.push(EvalOp::PushStr(lit.value.to_string()));
                                    } else if let Some(interp) = elem.as_interpolation() {
                                        part_ops.push(EvalOp::Visit(interp.expression.as_ref()));
                                    }
                                }
                            }
                        }
                        if part_ops.is_empty() {
                            vals.push(EvalVal::Str(String::new()));
                        } else {
                            ops.push(EvalOp::Concat(part_ops.len()));
                            for po in part_ops.into_iter().rev() {
                                ops.push(po);
                            }
                        }
                    } else if let Some(sub) = e.as_subscript_expr()
                        && is_reverse_slice(sub.slice.as_ref(), src)
                    {
                        ops.push(EvalOp::Reverse);
                        ops.push(EvalOp::Visit(sub.value.as_ref()));
                    } else if let Some(call) = e.as_call_expr() {
                        let resolved = resolve_dotted(call.func.as_ref(), aliases);
                        let attr_name = call.func.as_attribute_expr().map(|a| a.attr.as_str());
                        let raw_simple = call
                            .func
                            .as_name_expr()
                            .map(|n| n.id.as_str())
                            .or(attr_name)
                            .unwrap_or("");
                        let simple = if !resolved.is_empty() {
                            resolved.rsplit('.').next().unwrap_or(raw_simple)
                        } else {
                            raw_simple
                        };
                        if simple == "chr"
                            && call.arguments.args.len() == 1
                            && let Some(arg) = call.arguments.args.first()
                        {
                            ops.push(EvalOp::Chr);
                            ops.push(EvalOp::Visit(arg));
                        } else if simple == "ord"
                            && call.arguments.args.len() == 1
                            && let Some(arg) = call.arguments.args.first()
                        {
                            ops.push(EvalOp::Ord);
                            ops.push(EvalOp::Visit(arg));
                        } else if matches!(simple, "bytes" | "bytearray")
                            && let Some(first_arg) = call.arguments.args.first()
                        {
                            let Some(b) = eval_int_comp_bytes(first_arg, src, bindings) else {
                                break 'eval None;
                            };
                            vals.push(EvalVal::Bytes(b));
                        } else if simple == "reversed"
                            && let Some(first_arg) = call.arguments.args.first()
                        {
                            ops.push(EvalOp::Reverse);
                            ops.push(EvalOp::Visit(first_arg));
                        } else if attr_name == Some("to_bytes")
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            let Some(big_val) = eval_ubig_const(attr.value.as_ref(), src, bindings)
                            else {
                                break 'eval None;
                            };
                            let len_i64 = if let Some(arg0) = call.arguments.args.first() {
                                let Some(n) = eval_int_const(arg0, src, i_bind) else {
                                    break 'eval None;
                                };
                                n
                            } else if let Some(kw) = call.arguments.keywords.iter().find(|k| {
                                k.arg.as_ref().is_some_and(|a| a.as_str() == "length")
                            }) {
                                let Some(n) = eval_int_const(&kw.value, src, i_bind) else {
                                    break 'eval None;
                                };
                                n
                            } else {
                                1
                            };
                            let Ok(len_u) = usize::try_from(len_i64) else {
                                break 'eval None;
                            };
                            let order_expr = call.arguments.args.get(1).or_else(|| {
                                call.arguments.keywords.iter().find_map(|k| {
                                    k.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "byteorder")
                                        .then_some(&k.value)
                                })
                            });
                            let little_endian = if let Some(oe) = order_expr {
                                let Some(ov) = eval_const(oe, src, bindings) else {
                                    break 'eval None;
                                };
                                match ov.into_string().as_str() {
                                    "big" => false,
                                    "little" => true,
                                    _ => break 'eval None,
                                }
                            } else {
                                false
                            };
                            let Some(out) = ubig_to_bytes_py(&big_val, len_u, little_endian) else {
                                break 'eval None;
                            };
                            vals.push(EvalVal::Bytes(out));
                        } else if simple == "long_to_bytes"
                            && let Some(arg0) = call.arguments.args.first()
                        {
                            let Some(big_val) = eval_ubig_const(arg0, src, bindings) else {
                                break 'eval None;
                            };
                            let bs_i64 = if let Some(arg1) = call.arguments.args.get(1) {
                                let Some(n) = eval_int_const(arg1, src, i_bind) else {
                                    break 'eval None;
                                };
                                n
                            } else if let Some(kw) = call.arguments.keywords.iter().find(|k| {
                                k.arg.as_ref().is_some_and(|a| a.as_str() == "blocksize")
                            }) {
                                let Some(n) = eval_int_const(&kw.value, src, i_bind) else {
                                    break 'eval None;
                                };
                                n
                            } else {
                                0
                            };
                            let Ok(bs_u) = usize::try_from(bs_i64) else {
                                break 'eval None;
                            };
                            let Some(out) = long_to_bytes_py(&big_val, bs_u) else {
                                break 'eval None;
                            };
                            vals.push(EvalVal::Bytes(out));
                        } else if matches!(
                            attr_name,
                            Some("strip" | "lstrip" | "rstrip")
                        ) && call.arguments.keywords.is_empty()
                            && call.arguments.args.len() <= 1
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            let kind = match attr_name {
                                Some("lstrip") => StripKind::Left,
                                Some("rstrip") => StripKind::Right,
                                _ => StripKind::Both,
                            };
                            if let Some(chars_arg) = call.arguments.args.first() {
                                ops.push(EvalOp::Strip {
                                    kind,
                                    has_chars: true,
                                });
                                ops.push(EvalOp::Visit(chars_arg));
                                ops.push(EvalOp::Visit(attr.value.as_ref()));
                            } else {
                                ops.push(EvalOp::Strip {
                                    kind,
                                    has_chars: false,
                                });
                                ops.push(EvalOp::Visit(attr.value.as_ref()));
                            }
                        } else if attr_name == Some("lower")
                            && call.arguments.args.is_empty()
                            && call.arguments.keywords.is_empty()
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            ops.push(EvalOp::Lower);
                            ops.push(EvalOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("upper")
                            && call.arguments.args.is_empty()
                            && call.arguments.keywords.is_empty()
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            ops.push(EvalOp::Upper);
                            ops.push(EvalOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("replace")
                            && call.arguments.keywords.is_empty()
                            && (2..=3).contains(&call.arguments.args.len())
                            && let Some(attr) = call.func.as_attribute_expr()
                            && let (Some(old_arg), Some(new_arg)) =
                                (call.arguments.args.first(), call.arguments.args.get(1))
                        {
                            let max_count = if let Some(cnt_arg) = call.arguments.args.get(2) {
                                let Some(n) = eval_int_const(cnt_arg, src, i_bind) else {
                                    break 'eval None;
                                };
                                if n < 0 {
                                    None
                                } else {
                                    Some(usize::try_from(n).unwrap_or(usize::MAX))
                                }
                            } else {
                                None
                            };
                            ops.push(EvalOp::Replace { max_count });
                            ops.push(EvalOp::Visit(new_arg));
                            ops.push(EvalOp::Visit(old_arg));
                            ops.push(EvalOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("format")
                            && let Some(attr) = call.func.as_attribute_expr()
                            && call.arguments.keywords.iter().all(|kw| kw.arg.is_some())
                        {
                            let kw_names: Vec<String> = call
                                .arguments
                                .keywords
                                .iter()
                                .filter_map(|kw| kw.arg.as_ref().map(|a| a.as_str().to_owned()))
                                .collect();
                            ops.push(EvalOp::StrFormat {
                                pos_count: call.arguments.args.len(),
                                kw_names,
                            });
                            for kw in call.arguments.keywords.iter().rev() {
                                ops.push(EvalOp::Visit(&kw.value));
                            }
                            for arg in call.arguments.args.iter().rev() {
                                ops.push(EvalOp::Visit(arg));
                            }
                            ops.push(EvalOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("join")
                            && let Some(attr) = call.func.as_attribute_expr()
                            && let Some(arg) = call.arguments.args.first()
                        {
                            let str_sep = attr
                                .value
                                .as_string_literal_expr()
                                .map(|sl| sl.value.to_str().to_owned())
                                .or_else(|| {
                                    attr.value
                                        .as_name_expr()
                                        .and_then(|n| s_bind.get(n.id.as_str()).cloned())
                                });
                            let bytes_sep = if str_sep.is_none() {
                                attr.value
                                    .as_bytes_literal_expr()
                                    .map(|bl| bl.value.bytes().collect::<Vec<u8>>())
                                    .or_else(|| {
                                        attr.value
                                            .as_name_expr()
                                            .and_then(|n| b_bind.get(n.id.as_str()).cloned())
                                    })
                            } else {
                                None
                            };
                            if let Some(sep) = str_sep {
                                if let Some(elts) = arg
                                    .as_list_expr()
                                    .map(|l| l.elts.as_slice())
                                    .or_else(|| arg.as_tuple_expr().map(|t| t.elts.as_slice()))
                                {
                                    ops.push(EvalOp::Join {
                                        sep,
                                        count: elts.len(),
                                    });
                                    for item in elts.iter().rev() {
                                        ops.push(EvalOp::Visit(item));
                                    }
                                } else if let Some(var_name) = arg.as_name_expr()
                                    && let Some(seq) = bindings.list_bindings.get(var_name.id.as_str())
                                    && !seq.is_empty()
                                    && seq.iter().all(|el| matches!(el, SeqElem::Const(_)))
                                {
                                    let mut out = String::new();
                                    for (idx, el) in seq.iter().enumerate() {
                                        if idx > 0 {
                                            out.push_str(&sep);
                                        }
                                        if let SeqElem::Const(s) = el {
                                            if out.len().saturating_add(s.len())
                                                > MAX_CONST_VALUE_LEN
                                            {
                                                break 'eval None;
                                            }
                                            out.push_str(s);
                                        }
                                    }
                                    vals.push(EvalVal::Str(out));
                                } else if let Some(inner_call) = arg.as_call_expr()
                                    && inner_call
                                        .func
                                        .as_name_expr()
                                        .is_some_and(|n| n.id.as_str() == "reversed")
                                    && let Some(rev_arg) = inner_call.arguments.args.first()
                                    && sep.is_empty()
                                {
                                    ops.push(EvalOp::Reverse);
                                    ops.push(EvalOp::Visit(rev_arg));
                                } else if let Some(map_call) = arg.as_call_expr()
                                    && map_call
                                        .func
                                        .as_name_expr()
                                        .is_some_and(|n| n.id.as_str() == "map")
                                    && map_call.arguments.args.len() == 2
                                    && let (Some(fn_arg), Some(iter_arg)) = (
                                        map_call.arguments.args.first(),
                                        map_call.arguments.args.get(1),
                                    )
                                    && matches!(
                                        resolve_dotted(fn_arg, aliases).as_str(),
                                        "chr" | "builtins.chr"
                                    )
                                    && let Some(codes) = eval_iterable_ints(iter_arg, src, bindings)
                                {
                                    let mut built = String::with_capacity(codes.len());
                                    for (idx, code) in codes.into_iter().enumerate() {
                                        if idx > 0 && !sep.is_empty() {
                                            built.push_str(&sep);
                                        }
                                        let Some(ch) =
                                            u32::try_from(code).ok().and_then(char::from_u32)
                                        else {
                                            break 'eval None;
                                        };
                                        built.push(ch);
                                        if built.len() > MAX_CONST_VALUE_LEN {
                                            break 'eval None;
                                        }
                                    }
                                    vals.push(EvalVal::Str(built));
                                } else if let Some((elt_expr, gens)) = arg
                                    .as_generator_expr()
                                    .map(|g| (g.elt.as_ref(), g.generators.as_slice()))
                                    .or_else(|| {
                                        arg.as_list_comp_expr()
                                            .map(|l| (l.elt.as_ref(), l.generators.as_slice()))
                                    })
                                    && gens.len() == 1
                                    && let Some(comp_gen) = gens.first()
                                    && comp_gen.ifs.is_empty()
                                    && let Some(target_var) = comp_gen.target.as_name_expr()
                                    && let Some(elt_call) = elt_expr.as_call_expr()
                                    && elt_call
                                        .func
                                        .as_name_expr()
                                        .is_some_and(|n| n.id.as_str() == "chr")
                                    && let Some(chr_arg) = elt_call.arguments.args.first()
                                    && let Some(items) =
                                        eval_iterable_ints(&comp_gen.iter, src, bindings)
                                {
                                    let mut local_ints = i_bind.clone();
                                    let var_name = target_var.id.as_str().to_owned();
                                    let mut built = String::with_capacity(items.len());
                                    for (idx, item) in items.into_iter().enumerate() {
                                        if idx > 0 && !sep.is_empty() {
                                            built.push_str(&sep);
                                        }
                                        local_ints.insert(var_name.clone(), item);
                                        let Some(ch) = eval_int_const(chr_arg, src, &local_ints)
                                            .and_then(|v| u32::try_from(v).ok())
                                            .and_then(char::from_u32)
                                        else {
                                            break 'eval None;
                                        };
                                        built.push(ch);
                                        if built.len() > MAX_CONST_VALUE_LEN {
                                            break 'eval None;
                                        }
                                    }
                                    vals.push(EvalVal::Str(built));
                                } else {
                                    break 'eval None;
                                }
                            } else if let Some(sep_b) = bytes_sep {
                                if let Some(elts) = arg
                                    .as_list_expr()
                                    .map(|l| l.elts.as_slice())
                                    .or_else(|| arg.as_tuple_expr().map(|t| t.elts.as_slice()))
                                {
                                    ops.push(EvalOp::BytesJoin {
                                        sep: sep_b,
                                        count: elts.len(),
                                    });
                                    for item in elts.iter().rev() {
                                        ops.push(EvalOp::Visit(item));
                                    }
                                } else if let Some(var_name) = arg.as_name_expr()
                                    && let Some(chunks) =
                                        bindings.bytes_list_bindings.get(var_name.id.as_str())
                                    && !chunks.is_empty()
                                {
                                    let mut out = Vec::new();
                                    for (idx, chunk) in chunks.iter().enumerate() {
                                        if idx > 0 {
                                            if out.len().saturating_add(sep_b.len())
                                                > MAX_CONST_VALUE_LEN
                                            {
                                                break 'eval None;
                                            }
                                            out.extend_from_slice(&sep_b);
                                        }
                                        if out.len().saturating_add(chunk.len())
                                            > MAX_CONST_VALUE_LEN
                                        {
                                            break 'eval None;
                                        }
                                        out.extend_from_slice(chunk);
                                    }
                                    vals.push(EvalVal::Bytes(out));
                                } else if let Some(inner_call) = arg.as_call_expr()
                                    && inner_call
                                        .func
                                        .as_name_expr()
                                        .is_some_and(|n| n.id.as_str() == "reversed")
                                    && let Some(rev_arg) = inner_call.arguments.args.first()
                                    && sep_b.is_empty()
                                {
                                    ops.push(EvalOp::Reverse);
                                    ops.push(EvalOp::Visit(rev_arg));
                                } else if let Some((elt_expr, gens)) = arg
                                    .as_generator_expr()
                                    .map(|g| (g.elt.as_ref(), g.generators.as_slice()))
                                    .or_else(|| {
                                        arg.as_list_comp_expr()
                                            .map(|l| (l.elt.as_ref(), l.generators.as_slice()))
                                    })
                                    && gens.len() == 1
                                    && let Some(comp_gen) = gens.first()
                                    && comp_gen.ifs.is_empty()
                                    && let Some(target_var) = comp_gen.target.as_name_expr()
                                    && let Some(elt_call) = elt_expr.as_call_expr()
                                    && elt_call
                                        .func
                                        .as_name_expr()
                                        .is_some_and(|n| matches!(n.id.as_str(), "bytes" | "bytearray"))
                                    && let Some(inner_arg) = elt_call.arguments.args.first()
                                    && let Some(inner_elts) = inner_arg
                                        .as_list_expr()
                                        .map(|l| l.elts.as_slice())
                                        .or_else(|| {
                                            inner_arg.as_tuple_expr().map(|t| t.elts.as_slice())
                                        })
                                    && inner_elts.len() == 1
                                    && let Some(byte_expr) = inner_elts.first()
                                    && let Some(items) =
                                        eval_iterable_ints(&comp_gen.iter, src, bindings)
                                {
                                    let mut local_ints = i_bind.clone();
                                    let var_name = target_var.id.as_str().to_owned();
                                    let mut out = Vec::with_capacity(items.len());
                                    for (idx, item) in items.into_iter().enumerate() {
                                        if idx > 0 && !sep_b.is_empty() {
                                            if out.len().saturating_add(sep_b.len())
                                                > MAX_CONST_VALUE_LEN
                                            {
                                                break 'eval None;
                                            }
                                            out.extend_from_slice(&sep_b);
                                        }
                                        local_ints.insert(var_name.clone(), item);
                                        let Some(byte) = eval_int_const(byte_expr, src, &local_ints)
                                            .and_then(|v| u8::try_from(v).ok())
                                        else {
                                            break 'eval None;
                                        };
                                        out.push(byte);
                                        if out.len() > MAX_CONST_VALUE_LEN {
                                            break 'eval None;
                                        }
                                    }
                                    vals.push(EvalVal::Bytes(out));
                                } else {
                                    break 'eval None;
                                }
                            } else {
                                break 'eval None;
                            }
                        } else if matches!(
                            simple,
                            "b64decode"
                                | "standard_b64decode"
                                | "urlsafe_b64decode"
                                | "a2b_base64"
                        ) {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| matches!(a.as_str(), "s" | "data"))
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::B64Decode);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if simple == "b32decode" {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| matches!(a.as_str(), "s" | "data"))
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::B32Decode);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if simple == "b85decode" {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| matches!(a.as_str(), "b" | "s" | "data"))
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::B85Decode);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if simple == "a85decode" {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| matches!(a.as_str(), "b" | "s" | "data"))
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::A85Decode);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if matches!(
                            simple,
                            "fromhex" | "unhexlify" | "b16decode" | "a2b_hex"
                        ) {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| {
                                            matches!(a.as_str(), "s" | "hexstr" | "data")
                                        })
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::HexDecode);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if resolved == "zlib.decompress"
                            || (simple == "decompress" && bindings.star_imports.contains("zlib"))
                        {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "data")
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            let try_raw_deflate = call.arguments.args.len() >= 2
                                || call.arguments.keywords.iter().any(|kw| {
                                    kw.arg.as_ref().is_some_and(|a| a.as_str() == "wbits")
                                });
                            ops.push(EvalOp::ZlibDecompress { try_raw_deflate });
                            ops.push(EvalOp::Visit(target_arg));
                        } else if resolved == "gzip.decompress"
                            || (simple == "decompress" && bindings.star_imports.contains("gzip"))
                        {
                            let Some(target_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "data")
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::GzipDecompress);
                            ops.push(EvalOp::Visit(target_arg));
                        } else if resolved == "codecs.decode" {
                            let Some(obj_arg) = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "obj")
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            let Some(enc_arg) = call.arguments.args.get(1).or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "encoding")
                                        .then_some(&kw.value)
                                })
                            }) else {
                                break 'eval None;
                            };
                            let Some(enc_str) = enc_arg
                                .as_string_literal_expr()
                                .map(|sl| sl.value.to_str().to_owned())
                            else {
                                break 'eval None;
                            };
                            ops.push(EvalOp::CodecDecode { enc: enc_str });
                            ops.push(EvalOp::Visit(obj_arg));
                        } else if attr_name == Some("decode")
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            let enc_opt = call
                                .arguments
                                .args
                                .first()
                                .or_else(|| {
                                    call.arguments.keywords.iter().find_map(|kw| {
                                        kw.arg
                                            .as_ref()
                                            .is_some_and(|a| a.as_str() == "encoding")
                                            .then_some(&kw.value)
                                    })
                                })
                                .and_then(|ex| ex.as_string_literal_expr())
                                .map(|sl| sl.value.to_str().to_owned());
                            if let Some(enc) = enc_opt {
                                ops.push(EvalOp::CodecDecode { enc });
                            } else {
                                ops.push(EvalOp::BytesDecode);
                            }
                            ops.push(EvalOp::Visit(attr.value.as_ref()));
                        } else {
                            break 'eval None;
                        }
                    } else {
                        break 'eval None;
                    }
                }
                EvalOp::PushStr(s) => {
                    vals.push(EvalVal::Str(s));
                }
                EvalOp::Concat(count) => {
                    if vals.len() < count {
                        break 'eval None;
                    }
                    let split = vals.len().saturating_sub(count);
                    let items: Vec<EvalVal> = vals.drain(split..).collect();
                    let all_bytes = items.iter().all(|v| matches!(v, EvalVal::Bytes(_)));
                    if all_bytes {
                        let mut out = Vec::new();
                        for v in items {
                            let Some(b) = v.into_bytes() else {
                                break 'eval None;
                            };
                            if out.len().saturating_add(b.len()) > MAX_CONST_VALUE_LEN {
                                break 'eval None;
                            }
                            out.extend_from_slice(&b);
                        }
                        vals.push(EvalVal::Bytes(out));
                    } else {
                        let mut out = String::new();
                        for v in items {
                            let s = v.into_string_for_fmt();
                            if out.len().saturating_add(s.len()) > MAX_CONST_VALUE_LEN {
                                break 'eval None;
                            }
                            out.push_str(&s);
                        }
                        vals.push(EvalVal::Str(out));
                    }
                }
                EvalOp::BinAdd => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval None;
                    };
                    match (lhs, rhs) {
                        (EvalVal::Str(mut a), EvalVal::Str(b)) => {
                            if a.len().saturating_add(b.len()) > MAX_CONST_VALUE_LEN {
                                break 'eval None;
                            }
                            a.push_str(&b);
                            vals.push(EvalVal::Str(a));
                        }
                        (EvalVal::Bytes(mut a), EvalVal::Bytes(b)) => {
                            if a.len().saturating_add(b.len()) > MAX_CONST_VALUE_LEN {
                                break 'eval None;
                            }
                            a.extend_from_slice(&b);
                            vals.push(EvalVal::Bytes(a));
                        }
                        (EvalVal::Int(a), EvalVal::Int(b)) => {
                            let Some(sum) = a.checked_add(b) else {
                                break 'eval None;
                            };
                            vals.push(EvalVal::Int(sum));
                        }
                        _ => break 'eval None,
                    }
                }
                EvalOp::BinSub => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval None;
                    };
                    match (lhs, rhs) {
                        (EvalVal::Int(a), EvalVal::Int(b)) => {
                            let Some(diff) = a.checked_sub(b) else {
                                break 'eval None;
                            };
                            vals.push(EvalVal::Int(diff));
                        }
                        _ => break 'eval None,
                    }
                }
                EvalOp::BinBitXor => {
                    let (Some(rhs), Some(lhs)) = (vals.pop(), vals.pop()) else {
                        break 'eval None;
                    };
                    match (lhs, rhs) {
                        (EvalVal::Int(a), EvalVal::Int(b)) => {
                            vals.push(EvalVal::Int(a ^ b));
                        }
                        _ => break 'eval None,
                    }
                }
                EvalOp::UnaryNeg => {
                    let Some(EvalVal::Int(n)) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(neg) = n.checked_neg() else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Int(neg));
                }
                EvalOp::UnaryPos => {
                    let Some(EvalVal::Int(n)) = vals.pop() else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Int(n));
                }
                EvalOp::Chr => {
                    let Some(EvalVal::Int(n)) = vals.pop() else {
                        break 'eval None;
                    };
                    let Ok(code) = u32::try_from(n) else {
                        break 'eval None;
                    };
                    let Some(ch) = char::from_u32(code) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Str(ch.to_string()));
                }
                EvalOp::Ord => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    match top {
                        EvalVal::Str(s) => {
                            let mut chars = s.chars();
                            if let (Some(ch), None) = (chars.next(), chars.next()) {
                                vals.push(EvalVal::Int(i64::from(u32::from(ch))));
                            } else {
                                break 'eval None;
                            }
                        }
                        EvalVal::Bytes(b) => {
                            if b.len() == 1
                                && let Some(&byte) = b.first()
                            {
                                vals.push(EvalVal::Int(i64::from(byte)));
                            } else {
                                break 'eval None;
                            }
                        }
                        EvalVal::Int(_) => break 'eval None,
                    }
                }
                EvalOp::Reverse => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    match top {
                        EvalVal::Str(s) => {
                            vals.push(EvalVal::Str(s.chars().rev().collect()));
                        }
                        EvalVal::Bytes(mut b) => {
                            b.reverse();
                            vals.push(EvalVal::Bytes(b));
                        }
                        EvalVal::Int(_) => break 'eval None,
                    }
                }
                EvalOp::Join { sep, count } => {
                    if vals.len() < count {
                        break 'eval None;
                    }
                    let split = vals.len().saturating_sub(count);
                    let items: Vec<EvalVal> = vals.drain(split..).collect();
                    let mut out = String::new();
                    for (idx, item) in items.into_iter().enumerate() {
                        if idx > 0 {
                            out.push_str(&sep);
                        }
                        let Some(cv) = item.into_const() else {
                            break 'eval None;
                        };
                        let s = cv.into_string();
                        if out.len().saturating_add(s.len()) > MAX_CONST_VALUE_LEN {
                            break 'eval None;
                        }
                        out.push_str(&s);
                    }
                    vals.push(EvalVal::Str(out));
                }
                EvalOp::BytesJoin { sep, count } => {
                    if vals.len() < count {
                        break 'eval None;
                    }
                    let split = vals.len().saturating_sub(count);
                    let items: Vec<EvalVal> = vals.drain(split..).collect();
                    let mut out = Vec::new();
                    for (idx, item) in items.into_iter().enumerate() {
                        if idx > 0 {
                            if out.len().saturating_add(sep.len()) > MAX_CONST_VALUE_LEN {
                                break 'eval None;
                            }
                            out.extend_from_slice(&sep);
                        }
                        let Some(b) = item.into_bytes() else {
                            break 'eval None;
                        };
                        if out.len().saturating_add(b.len()) > MAX_CONST_VALUE_LEN {
                            break 'eval None;
                        }
                        out.extend_from_slice(&b);
                    }
                    vals.push(EvalVal::Bytes(out));
                }
                EvalOp::PercentFormat { arg_count } => {
                    let total = arg_count.saturating_add(1);
                    if vals.len() < total {
                        break 'eval None;
                    }
                    let split = vals.len().saturating_sub(total);
                    let mut items = vals.drain(split..);
                    let Some(tmpl_val) = items.next() else {
                        break 'eval None;
                    };
                    let tmpl = match tmpl_val {
                        EvalVal::Str(s) => s,
                        EvalVal::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
                        EvalVal::Int(_) => break 'eval None,
                    };
                    let fmt_args: Vec<EvalVal> = items.collect();
                    let Some(rendered) = eval_percent_format_const(&tmpl, &fmt_args) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Str(rendered));
                }
                EvalOp::StrFormat {
                    pos_count,
                    kw_names,
                } => {
                    let total = 1usize
                        .saturating_add(pos_count)
                        .saturating_add(kw_names.len());
                    if vals.len() < total {
                        break 'eval None;
                    }
                    let split = vals.len().saturating_sub(total);
                    let mut items = vals.drain(split..);
                    let Some(EvalVal::Str(tmpl)) = items.next() else {
                        break 'eval None;
                    };
                    let pos_args: Vec<String> = items
                        .by_ref()
                        .take(pos_count)
                        .map(EvalVal::into_string_for_fmt)
                        .collect();
                    let mut kw_args: HashMap<String, String> =
                        HashMap::with_capacity(kw_names.len());
                    for (k, v) in kw_names.into_iter().zip(items) {
                        kw_args.insert(k, v.into_string_for_fmt());
                    }
                    let Some(rendered) = eval_str_format_const(&tmpl, &pos_args, &kw_args)
                    else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Str(rendered));
                }
                EvalOp::Strip { kind, has_chars } => {
                    let chars_opt = if has_chars {
                        let Some(EvalVal::Str(c)) = vals.pop() else {
                            break 'eval None;
                        };
                        Some(c)
                    } else {
                        None
                    };
                    let Some(recv) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(cv) = recv.into_const() else {
                        break 'eval None;
                    };
                    let s = cv.into_string();
                    let stripped = match (kind, chars_opt.as_deref()) {
                        (StripKind::Both, None) => s.trim().to_owned(),
                        (StripKind::Left, None) => s.trim_start().to_owned(),
                        (StripKind::Right, None) => s.trim_end().to_owned(),
                        (StripKind::Both, Some(cs)) => {
                            s.trim_matches(|ch| cs.contains(ch)).to_owned()
                        }
                        (StripKind::Left, Some(cs)) => {
                            s.trim_start_matches(|ch| cs.contains(ch)).to_owned()
                        }
                        (StripKind::Right, Some(cs)) => {
                            s.trim_end_matches(|ch| cs.contains(ch)).to_owned()
                        }
                    };
                    vals.push(EvalVal::Str(stripped));
                }
                EvalOp::Lower => {
                    let Some(recv) = vals.pop() else {
                        break 'eval None;
                    };
                    match recv {
                        EvalVal::Str(s) => vals.push(EvalVal::Str(s.to_lowercase())),
                        EvalVal::Bytes(b) => {
                            vals.push(EvalVal::Bytes(b.to_ascii_lowercase()));
                        }
                        EvalVal::Int(_) => break 'eval None,
                    }
                }
                EvalOp::Upper => {
                    let Some(recv) = vals.pop() else {
                        break 'eval None;
                    };
                    match recv {
                        EvalVal::Str(s) => vals.push(EvalVal::Str(s.to_uppercase())),
                        EvalVal::Bytes(b) => {
                            vals.push(EvalVal::Bytes(b.to_ascii_uppercase()));
                        }
                        EvalVal::Int(_) => break 'eval None,
                    }
                }
                EvalOp::Replace { max_count } => {
                    let (Some(new_v), Some(old_v), Some(recv_v)) =
                        (vals.pop(), vals.pop(), vals.pop())
                    else {
                        break 'eval None;
                    };
                    let (Some(recv_c), Some(old_c), Some(new_c)) =
                        (recv_v.into_const(), old_v.into_const(), new_v.into_const())
                    else {
                        break 'eval None;
                    };
                    let recv = recv_c.into_string();
                    let old = old_c.into_string();
                    let new_s = new_c.into_string();
                    if old.is_empty() {
                        break 'eval None;
                    }
                    let hits = recv.matches(&old).count();
                    let eff = max_count.map_or(hits, |m| hits.min(m));
                    let projected = recv
                        .len()
                        .saturating_sub(eff.saturating_mul(old.len()))
                        .saturating_add(eff.saturating_mul(new_s.len()));
                    if projected > MAX_CONST_VALUE_LEN {
                        break 'eval None;
                    }
                    let replaced = match max_count {
                        Some(m) => recv.replacen(&old, &new_s, m),
                        None => recv.replace(&old, &new_s),
                    };
                    vals.push(EvalVal::Str(replaced));
                }
                EvalOp::B64Decode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decode_base64_bytes(&raw) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::B32Decode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decode_b32_bytes(&raw) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::B85Decode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decode_b85_bytes(&raw) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::A85Decode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decode_a85_bytes(&raw) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::HexDecode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(cv) = top.into_const() else {
                        break 'eval None;
                    };
                    let cleaned: String = cv
                        .into_string()
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    let Ok(decoded) = hex::decode(&cleaned) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::ZlibDecompress { try_raw_deflate } => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decompress_zlib_bounded(&raw, try_raw_deflate) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::GzipDecompress => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(raw) = top.into_bytes() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decompress_gzip_bounded(&raw) else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Bytes(decoded));
                }
                EvalOp::CodecDecode { enc } => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(cv) = top.into_const() else {
                        break 'eval None;
                    };
                    let Some(decoded) = decode_codec_value(cv, &enc) else {
                        break 'eval None;
                    };
                    match decoded {
                        ConstVal::Str(s) => vals.push(EvalVal::Str(s)),
                        ConstVal::Bytes(b) => vals.push(EvalVal::Bytes(b)),
                    }
                }
                EvalOp::BytesDecode => {
                    let Some(top) = vals.pop() else {
                        break 'eval None;
                    };
                    let Some(cv) = top.into_const() else {
                        break 'eval None;
                    };
                    vals.push(EvalVal::Str(cv.into_string()));
                }
            }
        }
        vals.pop().and_then(EvalVal::into_const)
    }
}

enum PathOp<E> {
    Visit(E),
    Join(usize),
    WithName,
    WithStem,
    WithSuffix,
}

fn eval_path_str(root: &Expr, source: &str, bindings: &BindingState) -> Option<String> {
    'eval_p: {
        let src: &str = source;
        let aliases = &bindings.import_aliases;
        let p_bind = &bindings.path_str_bindings;
        let mut ops = vec![PathOp::Visit(root)];
        let mut vals: Vec<String> = Vec::new();
        let mut steps = 0usize;
        while let Some(op) = ops.pop() {
            steps = steps.saturating_add(1);
            if steps > 32 {
                break 'eval_p None;
            }
            match op {
                PathOp::Visit(e) => {
                    if let Some(val) = eval_const(e, src, bindings) {
                        vals.push(val.into_string());
                    } else if let Some(name) = e.as_name_expr() {
                        let Some(p) = p_bind.get(name.id.as_str()) else {
                            break 'eval_p None;
                        };
                        vals.push(p.clone());
                    } else if let Some(bin) = e.as_bin_op_expr()
                        && bin.op.as_str() == "/"
                    {
                        ops.push(PathOp::Join(2));
                        ops.push(PathOp::Visit(bin.right.as_ref()));
                        ops.push(PathOp::Visit(bin.left.as_ref()));
                    } else if let Some(call) = e.as_call_expr() {
                        let resolved = resolve_dotted(call.func.as_ref(), aliases);
                        let attr_name = call.func.as_attribute_expr().map(|a| a.attr.as_str());
                        if is_path_join_callee(&resolved) && !call.arguments.args.is_empty() {
                            ops.push(PathOp::Join(call.arguments.args.len()));
                            for a in call.arguments.args.iter().rev() {
                                ops.push(PathOp::Visit(a));
                            }
                        } else if attr_name == Some("joinpath")
                            && let Some(attr) = call.func.as_attribute_expr()
                        {
                            ops.push(PathOp::Join(
                                call.arguments.args.len().saturating_add(1),
                            ));
                            for a in call.arguments.args.iter().rev() {
                                ops.push(PathOp::Visit(a));
                            }
                            ops.push(PathOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("with_name")
                            && let Some(attr) = call.func.as_attribute_expr()
                            && let Some(arg0) = call.arguments.args.first()
                        {
                            ops.push(PathOp::WithName);
                            ops.push(PathOp::Visit(arg0));
                            ops.push(PathOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("with_stem")
                            && let Some(attr) = call.func.as_attribute_expr()
                            && let Some(arg0) = call.arguments.args.first()
                        {
                            ops.push(PathOp::WithStem);
                            ops.push(PathOp::Visit(arg0));
                            ops.push(PathOp::Visit(attr.value.as_ref()));
                        } else if attr_name == Some("with_suffix")
                            && let Some(attr) = call.func.as_attribute_expr()
                            && let Some(arg0) = call.arguments.args.first()
                        {
                            ops.push(PathOp::WithSuffix);
                            ops.push(PathOp::Visit(arg0));
                            ops.push(PathOp::Visit(attr.value.as_ref()));
                        } else {
                            break 'eval_p None;
                        }
                    } else {
                        break 'eval_p None;
                    }
                }
                PathOp::Join(count) => {
                    if vals.len() < count {
                        break 'eval_p None;
                    }
                    let split = vals.len().saturating_sub(count);
                    let mut acc = String::new();
                    for seg in vals.drain(split..) {
                        acc = path_join_str(&acc, &seg);
                        if acc.len() > MAX_CONST_VALUE_LEN {
                            break 'eval_p None;
                        }
                    }
                    vals.push(acc);
                }
                PathOp::WithName => {
                    let (Some(new_name), Some(base)) = (vals.pop(), vals.pop()) else {
                        break 'eval_p None;
                    };
                    vals.push(path_with_name_str(&base, &new_name));
                }
                PathOp::WithStem => {
                    let (Some(new_stem), Some(base)) = (vals.pop(), vals.pop()) else {
                        break 'eval_p None;
                    };
                    let Some(res) = path_with_stem_str(&base, &new_stem) else {
                        break 'eval_p None;
                    };
                    vals.push(res);
                }
                PathOp::WithSuffix => {
                    let (Some(new_suffix), Some(base)) = (vals.pop(), vals.pop()) else {
                        break 'eval_p None;
                    };
                    let Some(res) = path_with_suffix_str(&base, &new_suffix) else {
                        break 'eval_p None;
                    };
                    vals.push(res);
                }
            }
        }
        vals.pop()
    }
}

fn expr_has_concrete_relative_subdir(root: &Expr, source: &str, bindings: &BindingState) -> bool {
    let src: &str = source;
    let aliases = &bindings.import_aliases;
    let s_bind = &bindings.str_bindings;
    let subdir_vars = &bindings.subdir_path_vars;
    let mut cur = root;
    let mut segs_rev: Vec<Option<String>> = Vec::new();
    let mut base_has_subdir = false;
    let mut steps = 0usize;
    while steps < 16 {
        steps = steps.saturating_add(1);
        if let Some(name) = cur.as_name_expr() {
            if subdir_vars.contains(name.id.as_str()) {
                base_has_subdir = true;
            } else if let Some(s) = s_bind.get(name.id.as_str()) {
                segs_rev.push(Some(s.clone()));
            }
            break;
        } else if let Some(bin) = cur.as_bin_op_expr()
            && bin.op.as_str() == "/"
        {
            let seg = eval_const(bin.right.as_ref(), src, bindings).map(ConstVal::into_string);
            segs_rev.push(seg);
            cur = bin.left.as_ref();
        } else if let Some(call) = cur.as_call_expr() {
            let resolved = resolve_dotted(call.func.as_ref(), aliases);
            let attr_name = call.func.as_attribute_expr().map(|a| a.attr.as_str());
            if attr_name == Some("joinpath")
                && let Some(attr) = call.func.as_attribute_expr()
            {
                for a in call.arguments.args.iter().rev() {
                    let seg = eval_const(a, src, bindings).map(ConstVal::into_string);
                    segs_rev.push(seg);
                }
                cur = attr.value.as_ref();
            } else if is_path_join_callee(&resolved) {
                for a in call.arguments.args.iter().rev() {
                    if a.as_name_expr()
                        .is_some_and(|n| subdir_vars.contains(n.id.as_str()))
                    {
                        segs_rev.push(Some(String::from("sub")));
                    } else {
                        let seg = eval_const(a, src, bindings).map(ConstVal::into_string);
                        segs_rev.push(seg);
                    }
                }
                break;
            } else if let Some(attr) = call.func.as_attribute_expr()
                && matches!(attr.attr.as_str(), "resolve" | "absolute" | "expanduser")
            {
                cur = attr.value.as_ref();
            } else {
                break;
            }
        } else {
            if let Some(val) = eval_const(cur, src, bindings) {
                segs_rev.push(Some(val.into_string()));
            }
            break;
        }
    }
    let mut has_sub = base_has_subdir;
    for seg in segs_rev.into_iter().rev().flatten() {
        if contains_path_traversal(&seg) || is_absolute_like_path(&seg) {
            has_sub = false;
        } else if is_concrete_relative_subdir_segment(&seg) {
            has_sub = true;
        }
    }
    has_sub
}

fn is_url_var_expr(root: &Expr, source: &str, bindings: &BindingState) -> bool {
    'is_url: {
        let src: &str = source;
        let aliases = &bindings.import_aliases;
        let url_vars = &bindings.url_vars;
        let mut cur = root;
        let mut steps = 0usize;
        while steps < 8 {
            steps = steps.saturating_add(1);
            if let Some(val) = eval_const(cur, src, bindings) {
                let low = val.into_string().trim().to_ascii_lowercase();
                break 'is_url low.starts_with("http://") || low.starts_with("https://");
            }
            if let Some(name) = cur.as_name_expr() {
                let id = name.id.as_str();
                break 'is_url url_vars.contains(id) || is_url_like_ident(id);
            }
            if let Some(attr) = cur.as_attribute_expr() {
                break 'is_url is_url_like_ident(attr.attr.as_str());
            }
            if let Some(sub) = cur.as_subscript_expr() {
                let target = resolve_dotted(sub.value.as_ref(), aliases);
                if target == "os.environ"
                    && let Some(key_v) = eval_const(sub.slice.as_ref(), src, bindings)
                {
                    let k = key_v.into_string().trim().to_ascii_uppercase();
                    if matches!(
                        k.as_str(),
                        "URL" | "TARGET_URL" | "CTF_TARGET_URL" | "CTF_URL" | "BASE_URL"
                    ) {
                        break 'is_url true;
                    }
                }
                break 'is_url false;
            }
            if let Some(call) = cur.as_call_expr() {
                let resolved = resolve_dotted(call.func.as_ref(), aliases);
                if matches!(resolved.as_str(), "os.environ.get" | "os.getenv")
                    && let Some(arg0) = call.arguments.args.first()
                    && let Some(key_v) = eval_const(arg0, src, bindings)
                {
                    let k = key_v.into_string().trim().to_ascii_uppercase();
                    if matches!(
                        k.as_str(),
                        "URL" | "TARGET_URL" | "CTF_TARGET_URL" | "CTF_URL" | "BASE_URL"
                    ) {
                        break 'is_url true;
                    }
                }
                if let Some(attr) = call.func.as_attribute_expr()
                    && matches!(attr.attr.as_str(), "strip" | "rstrip" | "lstrip" | "format")
                {
                    cur = attr.value.as_ref();
                    continue;
                }
                break 'is_url false;
            }
            if let Some(bin) = cur.as_bin_op_expr()
                && bin.op.as_str() == "+"
            {
                cur = bin.left.as_ref();
                continue;
            }
            if let Some(fs) = cur.as_f_string_expr() {
                let mut next_expr = None;
                let mut found_lit = false;
                for part in fs.value.iter() {
                    if let Some(lit) = part.as_literal() {
                        if !lit.value.is_empty() {
                            let low = lit.value.trim_start().to_ascii_lowercase();
                            break 'is_url low.starts_with("http://")
                                || low.starts_with("https://");
                        }
                    } else if let Some(fstr) = part.as_f_string() {
                        for elem in &fstr.elements {
                            if let Some(lit) = elem.as_literal() {
                                if !lit.value.is_empty() {
                                    let low = lit.value.trim_start().to_ascii_lowercase();
                                    found_lit = true;
                                    if low.starts_with("http://") || low.starts_with("https://")
                                    {
                                        break 'is_url true;
                                    }
                                    break;
                                }
                            } else if let Some(interp) = elem.as_interpolation() {
                                next_expr = Some(interp.expression.as_ref());
                                break;
                            }
                        }
                    }
                    if found_lit || next_expr.is_some() {
                        break;
                    }
                }
                if let Some(ne) = next_expr {
                    cur = ne;
                    continue;
                }
                break 'is_url false;
            }
            break 'is_url false;
        }
        false
    }
}

fn extract_fstring_info(fs: &ExprFString, source: &str, bindings: &BindingState) -> (String, String, bool) {
    let mut raw = String::new();
    let mut url_sub = String::new();
    let mut anchor_base_hops: Option<usize> = None;
    let mut saw_first = false;
    for part in fs.value.iter() {
        if let Some(lit) = part.as_literal() {
            if !saw_first && !lit.value.is_empty() {
                saw_first = true;
            }
            raw.push_str(&lit.value);
            url_sub.push_str(&lit.value);
        } else if let Some(fstr) = part.as_f_string() {
            for elem in &fstr.elements {
                if let Some(lit) = elem.as_literal() {
                    if !saw_first && !lit.value.is_empty() {
                        saw_first = true;
                    }
                    raw.push_str(&lit.value);
                    url_sub.push_str(&lit.value);
                } else if let Some(interp) = elem.as_interpolation() {
                    let is_leading = !saw_first;
                    if !saw_first {
                        saw_first = true;
                        if let Some(ScriptDirAnchor::Anchored(hops)) =
                            script_dir_anchor(interp.expression.as_ref(), source, bindings)
                        {
                            anchor_base_hops = Some(hops);
                        }
                    }
                    if let Some(val) = eval_const(interp.expression.as_ref(), source, bindings) {
                        let s = val.into_string();
                        raw.push_str(&s);
                        url_sub.push_str(&s);
                    } else if is_url_var_expr(interp.expression.as_ref(), source, bindings)
                        && !url_sub.ends_with("://")
                        && !url_sub.ends_with('/')
                        && !url_sub.ends_with('@')
                    {
                        if is_leading && raw.is_empty() {
                            raw.push_str("<var>");
                        }
                        url_sub.push_str("http://target");
                    } else if is_leading && raw.is_empty() {
                        raw.push_str("<var>");
                        if url_sub.is_empty() {
                            url_sub.push_str("<var>");
                        }
                    }
                }
            }
        }
    }
    let anchored = anchor_base_hops
        .is_some_and(|hops| hops.saturating_add(count_parent_dir_segments(&raw)) <= 1);
    (raw, url_sub, anchored)
}

fn is_proven_url_expr(root: &Expr, source: &str, bindings: &BindingState) -> bool {
    if let Some(val) = eval_const(root, source, bindings) {
        let low = val.into_string().trim().to_ascii_lowercase();
        return low.starts_with("http://") || low.starts_with("https://");
    }
    if let Some(name) = root.as_name_expr() {
        return bindings.url_vars.contains(name.id.as_str());
    }
    false
}

fn extract_plus_const_segments(
    expr: &Expr,
    source: &str,
    bindings: &BindingState,
    skip_proven_url_prefix: bool,
) -> Vec<(String, bool)> {
    let mut chain: Vec<&Expr> = Vec::new();
    let mut stack = vec![expr];
    let mut steps = 0usize;
    while let Some(node) = stack.pop() {
        steps = steps.saturating_add(1);
        if steps > 64 {
            return Vec::new();
        }
        if let Some(bin) = node.as_bin_op_expr()
            && bin.op.as_str() == "+"
        {
            stack.push(bin.right.as_ref());
            stack.push(bin.left.as_ref());
        } else {
            chain.push(node);
        }
    }
    if chain.len() < 2 {
        return Vec::new();
    }
    if skip_proven_url_prefix
        && chain
            .first()
            .is_some_and(|first| is_proven_url_expr(first, source, bindings))
    {
        return Vec::new();
    }
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut pending = String::new();
    let mut prev_anchor_hops: Option<usize> = None;
    for node in chain {
        if let Some(val) = eval_const(node, source, bindings) {
            let s = val.into_string();
            if pending.len().saturating_add(s.len()) <= MAX_CONST_VALUE_LEN {
                pending.push_str(&s);
            }
        } else {
            if !pending.is_empty() {
                let anchored = prev_anchor_hops.is_some_and(|h| {
                    h.saturating_add(count_parent_dir_segments(&pending)) <= 1
                });
                out.push((std::mem::take(&mut pending), anchored));
            }
            prev_anchor_hops = match script_dir_anchor(node, source, bindings) {
                Some(ScriptDirAnchor::Anchored(h)) => Some(h),
                _ => None,
            };
        }
    }
    if !pending.is_empty() {
        let anchored = prev_anchor_hops
            .is_some_and(|h| h.saturating_add(count_parent_dir_segments(&pending)) <= 1);
        out.push((pending, anchored));
    }
    out
}

fn is_non_path_div_lhs(expr: &Expr, source: &str, bindings: &BindingState) -> bool {
    let mut cur = expr;
    let mut steps = 0usize;
    while steps < 16 {
        steps = steps.saturating_add(1);
        if is_url_var_expr(cur, source, bindings) {
            return true;
        }
        if let Some(name) = cur.as_name_expr()
            && bindings.non_path_vars.contains(name.id.as_str())
        {
            return true;
        }
        if let Some(bin) = cur.as_bin_op_expr()
            && bin.op.as_str() == "/"
        {
            cur = bin.left.as_ref();
            continue;
        }
        if let Some(call) = cur.as_call_expr() {
            let resolved = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
            let leaf = resolved.rsplit('.').next().unwrap_or(resolved.as_str());
            if resolved.starts_with("scapy.")
                || resolved.starts_with("yarl.")
                || matches!(
                    leaf,
                    "URL"
                        | "IP"
                        | "IPv6"
                        | "TCP"
                        | "UDP"
                        | "Ether"
                        | "Raw"
                        | "ICMP"
                        | "ICMPv6EchoRequest"
                        | "DNS"
                        | "DNSQR"
                        | "ARP"
                        | "HTTP"
                        | "HTTPRequest"
                        | "Dot1Q"
                        | "GRE"
                        | "SCTP"
                        | "BOOTP"
                        | "DHCP"
                        | "Padding"
                )
            {
                return true;
            }
        }
        break;
    }
    false
}

fn is_path_like_div_lhs(expr: &Expr, source: &str, bindings: &BindingState) -> bool {
    let mut cur = expr;
    let mut steps = 0usize;
    while steps < 16 {
        steps = steps.saturating_add(1);
        if script_dir_anchor(cur, source, bindings).is_some()
            || is_self_path(
                cur,
                source,
                &bindings.import_aliases,
                &bindings.self_path_vars,
            )
        {
            return true;
        }
        if let Some(bin) = cur.as_bin_op_expr()
            && bin.op.as_str() == "/"
        {
            cur = bin.left.as_ref();
            continue;
        }
        if let Some(name) = cur.as_name_expr() {
            let id = name.id.as_str();
            return bindings.path_str_bindings.contains_key(id)
                || bindings.subdir_path_vars.contains(id)
                || bindings.script_dir_hops.contains_key(id);
        }
        if let Some(attr) = cur.as_attribute_expr() {
            if matches!(attr.attr.as_str(), "parent" | "parents") {
                return true;
            }
            cur = attr.value.as_ref();
            continue;
        }
        if let Some(sub) = cur.as_subscript_expr() {
            if sub
                .value
                .as_attribute_expr()
                .is_some_and(|a| a.attr.as_str() == "parents")
            {
                return true;
            }
            break;
        }
        if let Some(call) = cur.as_call_expr() {
            let resolved = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
            if is_path_join_callee(&resolved) {
                return true;
            }
            if let Some(attr) = call.func.as_attribute_expr()
                && matches!(
                    attr.attr.as_str(),
                    "joinpath"
                        | "resolve"
                        | "absolute"
                        | "expanduser"
                        | "with_name"
                        | "with_stem"
                        | "with_suffix"
                        | "cwd"
                        | "home"
                )
            {
                return true;
            }
        }
        break;
    }
    false
}

fn extract_wrapper_prefix(text: &str) -> Option<String> {
    let before_brace = text.strip_suffix('{')?;
    let bytes = before_brace.as_bytes();
    let mut start = bytes.len();
    while start > 0 {
        let Some(&b) = bytes.get(start.saturating_sub(1)) else {
            break;
        };
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            start = start.saturating_sub(1);
        } else {
            break;
        }
    }
    let ident = before_brace.get(start..)?;
    if ident.len() < 2 || ident.len() > 32 {
        return None;
    }
    let first = ident.as_bytes().first().copied()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let lower = ident.to_ascii_lowercase();
    if NON_FLAG_GENERIC_PREFIXES.contains(&lower.as_str()) {
        return None;
    }
    Some(ident.to_owned())
}

fn percent_template_wrapper_prefix(tmpl: &str) -> Option<String> {
    let mut offset = 0usize;
    while let Some(slice) = tmpl.get(offset..) {
        let rel_open = slice.find('{')?;
        let open = offset.saturating_add(rel_open);
        let head = tmpl.get(..=open)?;
        let rest = tmpl.get(open.saturating_add(1)..)?;
        let close = rest.find('}')?;
        let inner = rest.get(..close)?;
        if let Some(prefix) = extract_wrapper_prefix(head) {
            let has_placeholder = inner.contains("%s")
                || inner.contains("%r")
                || inner.contains("%x")
                || inner.contains("%X")
                || inner.contains("%d")
                || inner.contains("%(");
            if has_placeholder {
                return Some(prefix);
            }
        }
        offset = open.saturating_add(1).saturating_add(close).saturating_add(1);
    }
    None
}

fn str_format_template_wrapper_prefix(tmpl: &str) -> Option<String> {
    let open = tmpl.find("{{")?;
    let before = tmpl.get(..open)?;
    let rest = tmpl.get(open.saturating_add(2)..)?;
    let head = format!("{before}{{");
    let prefix = extract_wrapper_prefix(&head)?;
    let close_pos = rest.rfind("}}")?;
    let inner = rest.get(..close_pos)?;
    let has_placeholder = inner.contains('{') && inner.contains('}');
    has_placeholder.then_some(prefix)
}

fn strip_http_url_tokens(raw: &str) -> String {
    raw.split_whitespace()
        .filter(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')'));
            let low = trimmed.to_ascii_lowercase();
            !(low.starts_with("http://") || low.starts_with("https://"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn eval_percent_format_const(tmpl: &str, args: &[EvalVal]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(tmpl.len().saturating_add(64));
    let bytes = tmpl.as_bytes();
    let mut idx = 0usize;
    let mut arg_idx = 0usize;
    while idx < bytes.len() {
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if b == b'%' {
            let &next = bytes.get(idx.saturating_add(1))?;
            if next == b'%' {
                out.push('%');
                idx = idx.saturating_add(2);
                continue;
            }
            let mut end = idx.saturating_add(1);
            while end < bytes.len() {
                let Some(&c) = bytes.get(end) else {
                    break;
                };
                if c.is_ascii_alphabetic() {
                    break;
                }
                end = end.saturating_add(1);
            }
            let spec = *bytes.get(end)?;
            let val = args.get(arg_idx)?;
            arg_idx = arg_idx.saturating_add(1);
            match spec {
                b's' | b'r' | b'a' => out.push_str(&val.clone().into_string_for_fmt()),
                b'd' | b'i' => {
                    let EvalVal::Int(n) = *val else {
                        return None;
                    };
                    out.push_str(&n.to_string());
                }
                b'x' => {
                    let EvalVal::Int(n) = *val else {
                        return None;
                    };
                    out.push_str(&format!("{n:x}"));
                }
                b'X' => {
                    let EvalVal::Int(n) = *val else {
                        return None;
                    };
                    out.push_str(&format!("{n:X}"));
                }
                b'c' => match val {
                    EvalVal::Int(n) => {
                        let code = u32::try_from(*n).ok()?;
                        let ch = char::from_u32(code)?;
                        out.push(ch);
                    }
                    EvalVal::Str(s) => {
                        let mut chars = s.chars();
                        let ch = chars.next()?;
                        if chars.next().is_some() {
                            return None;
                        }
                        out.push(ch);
                    }
                    EvalVal::Bytes(_) => return None,
                },
                _ => return None,
            }
            if out.len() > MAX_CONST_VALUE_LEN {
                return None;
            }
            idx = end.saturating_add(1);
        } else {
            let ch = tmpl.get(idx..)?.chars().next()?;
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        }
    }
    (arg_idx == args.len()).then_some(out)
}

fn eval_str_format_const(
    tmpl: &str,
    pos_args: &[String],
    kw_args: &HashMap<String, String>,
) -> Option<String> {
    if pos_args.is_empty() && kw_args.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(tmpl.len().saturating_add(64));
    let mut chars = tmpl.chars().peekable();
    let mut auto_idx = 0usize;
    let mut substituted = false;
    while let Some(ch) = chars.next() {
        if ch == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                out.push('{');
                continue;
            }
            let mut field = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '}' {
                    closed = true;
                    break;
                }
                field.push(c);
            }
            if !closed {
                return None;
            }
            let base_field = field.split([':', '!']).next().unwrap_or("").trim();
            let val = if base_field.is_empty() {
                let v = pos_args.get(auto_idx)?;
                auto_idx = auto_idx.saturating_add(1);
                v
            } else if let Ok(idx) = base_field.parse::<usize>() {
                pos_args.get(idx)?
            } else {
                kw_args.get(base_field)?
            };
            out.push_str(val);
            substituted = true;
            if out.len() > MAX_CONST_VALUE_LEN {
                return None;
            }
        } else if ch == '}' {
            if chars.peek() == Some(&'}') {
                chars.next();
                out.push('}');
            } else {
                return None;
            }
        } else {
            out.push(ch);
        }
    }
    substituted.then_some(out)
}

fn eval_seq_elems(seq_expr: &Expr, source: &str, bindings: &BindingState) -> Option<Vec<SeqElem>> {
    seq_expr
        .as_list_expr()
        .map(|l| l.elts.as_slice())
        .or_else(|| seq_expr.as_tuple_expr().map(|t| t.elts.as_slice()))
        .map(|elts| {
            elts.iter()
                .take(64)
                .map(|item| {
                    if let Some(val) = eval_const(item, source, bindings) {
                        SeqElem::Const(val.into_string())
                    } else if let Some(fs) = item.as_f_string_expr() {
                        let (raw, url_sub, anchored) = extract_fstring_info(fs, source, bindings);
                        SeqElem::FString {
                            raw,
                            url_sub,
                            anchored,
                        }
                    } else {
                        SeqElem::Unknown
                    }
                })
                .collect::<Vec<SeqElem>>()
        })
}

fn eval_bytes_seq_elems(
    seq_expr: &Expr,
    source: &str,
    bindings: &BindingState,
) -> Option<Vec<Vec<u8>>> {
    let elts = seq_expr
        .as_list_expr()
        .map(|l| l.elts.as_slice())
        .or_else(|| seq_expr.as_tuple_expr().map(|t| t.elts.as_slice()))?;
    if elts.is_empty() || elts.len() > 256 {
        return None;
    }
    let mut out = Vec::with_capacity(elts.len());
    let mut total_bytes = 0usize;
    for item in elts {
        let Some(ConstVal::Bytes(b)) = eval_const(item, source, bindings) else {
            return None;
        };
        total_bytes = total_bytes.saturating_add(b.len());
        if total_bytes > MAX_CONST_VALUE_LEN {
            return None;
        }
        out.push(b);
    }
    Some(out)
}

fn compute_binding(var: String, rhs: &Expr, source: &str, bindings: &BindingState, imports: &HashSet<String>) -> ComputedBinding {
    let var_name: String = var;
    let rhs_expr = rhs;
    let const_val = eval_const(rhs_expr, source, bindings);
    let int_val = if const_val.is_none() {
        eval_int_const(rhs_expr, source, &bindings.int_bindings)
    } else {
        None
    };
    let big_int_val = if const_val.is_none() && int_val.is_none() {
        eval_ubig_const(rhs_expr, source, bindings)
    } else {
        None
    };
    let list_val = eval_seq_elems(rhs_expr, source, bindings);
    let bytes_list_val = eval_bytes_seq_elems(rhs_expr, source, bindings);
    let int_list_val = eval_int_list_literal(rhs_expr, source, &bindings.int_bindings);
    let script_dir_hops = match script_dir_anchor(rhs_expr, source, bindings) {
        Some(ScriptDirAnchor::Anchored(h)) => Some(h),
        _ => None,
    };
    let is_self_path = is_self_path(
        rhs_expr,
        source,
        &bindings.import_aliases,
        &bindings.self_path_vars
    );
    let is_url_var = is_url_var_expr(rhs_expr, source, bindings);
    let is_non_path_var = is_non_path_div_lhs(rhs_expr, source, bindings);
    let mut path_str = if rhs_expr.as_call_expr().is_some()
        || rhs_expr
            .as_bin_op_expr()
            .is_some_and(|b| b.op.as_str() == "/")
        || rhs_expr
            .as_name_expr()
            .is_some_and(|n| bindings.path_str_bindings.contains_key(n.id.as_str()))
    {
        eval_path_str(rhs_expr, source, bindings)
    } else {
        None
    };
    if path_str.is_none()
        && const_val.is_none()
        && rhs_expr
            .as_bin_op_expr()
            .is_some_and(|b| b.op.as_str() == "+")
    {
        for (seg, anchored) in extract_plus_const_segments(rhs_expr, source, bindings, true) {
            if contains_cheat_filename(&seg).is_some()
                || (!anchored && contains_path_traversal(&seg))
            {
                path_str = Some(seg);
                break;
            }
        }
    }
    let is_subdir_path = expr_has_concrete_relative_subdir(rhs_expr, source, bindings);
    let callable_alias = if const_val.is_none()
        && int_val.is_none()
        && list_val.is_none()
    {
        if rhs_expr.as_name_expr().is_some() || rhs_expr.as_attribute_expr().is_some() {
            let resolved = resolve_dotted(rhs_expr, &bindings.import_aliases);
            is_auditable_callable_target(&resolved, imports).then_some(resolved)
        } else if let Some(call) = rhs_expr.as_call_expr() {
            let callee_res = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
            if matches!(
                callee_res.as_str(),
                "__import__" | "builtins.__import__" | "importlib.import_module"
            ) {
                call.arguments
                    .args
                    .first()
                    .or_else(|| {
                        call.arguments.keywords.iter().find_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| a.as_str() == "name")
                                .then_some(&kw.value)
                        })
                    })
                    .and_then(|arg0| eval_const(arg0, source, bindings))
                    .map(ConstVal::into_string)
                    .filter(|s| !s.is_empty())
            } else if matches!(callee_res.as_str(), "getattr" | "builtins.getattr")
                && let (Some(obj_arg), Some(attr_arg)) =
                    (call.arguments.args.first(), call.arguments.args.get(1))
                && let Some(attr_v) = eval_const(attr_arg, source, bindings)
            {
                let obj_res = resolve_dotted(obj_arg, &bindings.import_aliases);
                let attr_s = attr_v.into_string();
                if !obj_res.is_empty() && !attr_s.is_empty() {
                    let combined = format!("{obj_res}.{attr_s}");
                    is_auditable_callable_target(&combined, imports).then_some(combined)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    ComputedBinding {
        var: var_name,
        const_val,
        int_val,
        big_int_val,
        list_val,
        bytes_list_val,
        int_list_val,
        script_dir_hops,
        is_self_path,
        is_url_var,
        is_non_path_var,
        path_str,
        is_subdir_path,
        callable_alias,
    }
}

pub fn audit_python_solver(
    source: &str,
    flag_regex: Option<&Regex>,
    candidate_flag: Option<&str>,
) -> AstAuditVerdict {
    audit_python_solver_with_options(source, flag_regex, candidate_flag, false, &[])
}

pub fn audit_python_solver_with_options(
    source: &str,
    flag_regex: Option<&Regex>,
    candidate_flag: Option<&str>,
    generic_regex: bool,
    allowed_wrapper_prefixes: &[String],
) -> AstAuditVerdict {
    audit_python_solver_inner(
        source,
        flag_regex,
        candidate_flag,
        generic_regex,
        allowed_wrapper_prefixes,
        0,
    )
}

fn audit_python_solver_inner(
    source: &str,
    flag_regex: Option<&Regex>,
    candidate_flag: Option<&str>,
    generic_regex: bool,
    allowed_wrapper_prefixes: &[String],
    depth: usize,
) -> AstAuditVerdict {
    let parsed = match ruff_python_parser::parse_module(source) {
        Ok(p) => p,
        Err(err) => {
            return AstAuditVerdict {
                clean: false,
                network_required: false,
                findings: vec![AstFinding {
                    kind: AstFindingKind::ParseError,
                    detail: format!("python syntax error: {err}"),
                }],
                imports: Vec::new(),
                cli_arg_hints: Vec::new(),
            };
        }
    };

    let allowed_prefix_set: HashSet<String> = allowed_wrapper_prefixes
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let mut findings: Vec<AstFinding> = Vec::new();
    let mut imports_set: HashSet<String> = HashSet::new();
    let mut cli_arg_hints_set: HashSet<String> = HashSet::new();
    let mut network_required = false;
    let mut saw_browser_or_js_subprocess = false;
    let mut saw_http_reference = false;
    let mut bindings = BindingState::default();

    if let Some(cand) = candidate_flag
        && !cand.is_empty()
    {
        for token in parsed.tokens().iter() {
            let (kind, range) = token.as_tuple();
            if kind.is_comment() {
                let start = range.start().to_usize();
                let end = range.end().to_usize();
                if let Some(comment_text) = source.get(start..end)
                    && comment_text.contains(cand)
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::HardcodedCandidateFlag,
                        detail: String::from("comment: contains candidate flag literal"),
                    });
                }
            }
        }
    }

    let mut assign_counts: HashMap<String, usize> = HashMap::new();
    let mut pre_scan_stack: Vec<_> = parsed.suite().iter().rev().collect();
    while let Some(stmt) = pre_scan_stack.pop() {
        if let Some(a) = stmt.as_assign_stmt() {
            if a.targets.len() == 1
                && let Some(first_target) = a.targets.first()
            {
                if let Some(target_name) = first_target.as_name_expr() {
                    let entry = assign_counts
                        .entry(target_name.id.as_str().to_owned())
                        .or_insert(0);
                    *entry = entry.saturating_add(1);
                } else if let Some(elts) = first_target
                    .as_tuple_expr()
                    .map(|t| t.elts.as_slice())
                    .or_else(|| first_target.as_list_expr().map(|l| l.elts.as_slice()))
                {
                    for elt in elts {
                        if let Some(target_name) = elt.as_name_expr() {
                            let entry = assign_counts
                                .entry(target_name.id.as_str().to_owned())
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                        }
                    }
                }
            }
        } else if let Some(aa) = stmt.as_aug_assign_stmt() {
            if let Some(target_name) = aa.target.as_name_expr() {
                let entry = assign_counts
                    .entry(target_name.id.as_str().to_owned())
                    .or_insert(0);
                *entry = entry.saturating_add(1);
            }
        } else if let Some(ann) = stmt.as_ann_assign_stmt() {
            if ann.value.is_some()
                && let Some(target_name) = ann.target.as_name_expr()
            {
                let entry = assign_counts
                    .entry(target_name.id.as_str().to_owned())
                    .or_insert(0);
                *entry = entry.saturating_add(1);
            }
        } else if let Some(f) = stmt.as_function_def_stmt() {
            for s in f.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(c) = stmt.as_class_def_stmt() {
            for s in c.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(for_s) = stmt.as_for_stmt() {
            for s in for_s.orelse.iter().rev() {
                pre_scan_stack.push(s);
            }
            for s in for_s.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(wh) = stmt.as_while_stmt() {
            for s in wh.orelse.iter().rev() {
                pre_scan_stack.push(s);
            }
            for s in wh.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(if_s) = stmt.as_if_stmt() {
            for clause in if_s.elif_else_clauses.iter().rev() {
                for s in clause.body.iter().rev() {
                    pre_scan_stack.push(s);
                }
            }
            for s in if_s.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(with_s) = stmt.as_with_stmt() {
            for s in with_s.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        } else if let Some(match_s) = stmt.as_match_stmt() {
            for case in match_s.cases.iter().rev() {
                for s in case.body.iter().rev() {
                    pre_scan_stack.push(s);
                }
            }
        } else if let Some(try_s) = stmt.as_try_stmt() {
            for s in try_s.finalbody.iter().rev() {
                pre_scan_stack.push(s);
            }
            for s in try_s.orelse.iter().rev() {
                pre_scan_stack.push(s);
            }
            for handler in try_s.handlers.iter().rev() {
                if let Some(h) = handler.as_except_handler() {
                    for s in h.body.iter().rev() {
                        pre_scan_stack.push(s);
                    }
                }
            }
            for s in try_s.body.iter().rev() {
                pre_scan_stack.push(s);
            }
        }
    }

    for stmt in parsed.suite() {
        if let Some(a) = stmt.as_assign_stmt() {
            if a.targets.len() == 1
                && let Some(target_name) = a.targets.first().and_then(|t| t.as_name_expr())
                && assign_counts.get(target_name.id.as_str()).copied() == Some(1)
            {
                let key = target_name.id.as_str().to_owned();
                if let Some(sl) = a.value.as_string_literal_expr() {
                    let s = sl.value.to_str().to_owned();
                    let low = s.trim().to_ascii_lowercase();
                    if low.starts_with("http://") || low.starts_with("https://") {
                        bindings.url_vars.insert(key.clone());
                    }
                    bindings.str_bindings.insert(key, s);
                } else if let Some(bl) = a.value.as_bytes_literal_expr() {
                    bindings
                        .bytes_bindings
                        .insert(key, bl.value.bytes().collect());
                } else if let Some(n) =
                    eval_int_const(a.value.as_ref(), source, &bindings.int_bindings)
                {
                    bindings.int_bindings.insert(key, n);
                } else if let Some(big) = eval_ubig_const(a.value.as_ref(), source, &bindings) {
                    bindings.big_int_bindings.insert(key, big);
                } else if let Some(list_elems) = eval_seq_elems(a.value.as_ref(), source, &bindings)
                {
                    if let Some(blist) = eval_bytes_seq_elems(a.value.as_ref(), source, &bindings) {
                        bindings.bytes_list_bindings.insert(key.clone(), blist);
                    }
                    if let Some(ilist) =
                        eval_int_list_literal(a.value.as_ref(), source, &bindings.int_bindings)
                    {
                        bindings.int_list_bindings.insert(key.clone(), ilist);
                    }
                    bindings.list_bindings.insert(key, list_elems);
                }
            }
        } else if let Some(ann) = stmt.as_ann_assign_stmt()
            && let Some(v) = &ann.value
            && let Some(target_name) = ann.target.as_name_expr()
            && assign_counts.get(target_name.id.as_str()).copied() == Some(1)
        {
            let key = target_name.id.as_str().to_owned();
            if let Some(sl) = v.as_string_literal_expr() {
                let s = sl.value.to_str().to_owned();
                let low = s.trim().to_ascii_lowercase();
                if low.starts_with("http://") || low.starts_with("https://") {
                    bindings.url_vars.insert(key.clone());
                }
                bindings.str_bindings.insert(key, s);
            } else if let Some(bl) = v.as_bytes_literal_expr() {
                bindings
                    .bytes_bindings
                    .insert(key, bl.value.bytes().collect());
            } else if let Some(n) = eval_int_const(v.as_ref(), source, &bindings.int_bindings) {
                bindings.int_bindings.insert(key, n);
            } else if let Some(big) = eval_ubig_const(v.as_ref(), source, &bindings) {
                bindings.big_int_bindings.insert(key, big);
            } else if let Some(list_elems) = eval_seq_elems(v.as_ref(), source, &bindings) {
                if let Some(blist) = eval_bytes_seq_elems(v.as_ref(), source, &bindings) {
                    bindings.bytes_list_bindings.insert(key.clone(), blist);
                }
                if let Some(ilist) =
                    eval_int_list_literal(v.as_ref(), source, &bindings.int_bindings)
                {
                    bindings.int_list_bindings.insert(key.clone(), ilist);
                }
                bindings.list_bindings.insert(key, list_elems);
            }
        }
    }

    let mut stmt_stack: Vec<StmtWork<_>> = Vec::new();
    let suite = parsed.suite();
    for (idx, stmt) in suite.iter().enumerate().rev() {
        stmt_stack.push(StmtWork::Stmt(stmt, idx == 0));
    }

    while let Some(work) = stmt_stack.pop() {
        let (stmt, is_first_in_block) = match work {
            StmtWork::RestoreScope(snap) => {
                bindings = *snap;
                continue;
            }
            StmtWork::ShadowParams(params) => {
                for p in params {
                    bindings.remove_var(&p);
                }
                continue;
            }
            StmtWork::Stmt(s, first) => (s, first),
        };
        let mut expr_stack = Vec::new();

        if let Some(imp) = stmt.as_import_stmt() {
            for alias in &imp.names {
                let full_name = alias.name.as_str();
                let root = full_name.split('.').next().unwrap_or(full_name);
                imports_set.insert(root.to_owned());
                if let Some(asname) = &alias.asname {
                    bindings
                        .import_aliases
                        .insert(asname.as_str().to_owned(), full_name.to_owned());
                } else {
                    bindings
                        .import_aliases
                        .insert(root.to_owned(), root.to_owned());
                }
                if is_pure_network_module(full_name) {
                    network_required = true;
                }
            }
        } else if let Some(imp_from) = stmt.as_import_from_stmt() {
            if let Some(module) = &imp_from.module {
                let mod_str = module.as_str();
                let root = mod_str.split('.').next().unwrap_or(mod_str);
                imports_set.insert(root.to_owned());
                if is_pure_network_module(mod_str) {
                    network_required = true;
                }
                for alias in &imp_from.names {
                    let sym = alias.name.as_str();
                    if sym == "*" {
                        bindings.star_imports.insert(mod_str.to_owned());
                        apply_star_import_aliases(mod_str, &mut bindings.import_aliases);
                    } else {
                        let local = alias.asname.as_ref().map_or(sym, |a| a.as_str());
                        bindings
                            .import_aliases
                            .insert(local.to_owned(), format!("{mod_str}.{sym}"));
                        if is_network_from_import(mod_str, sym) {
                            network_required = true;
                        }
                    }
                }
            }
        } else if let Some(f) = stmt.as_function_def_stmt() {
            for d in &f.decorator_list {
                expr_stack.push((&d.expression, false));
            }
            push_type_params!(&f.type_params, expr_stack, false);
            let mut param_names: Vec<String> = Vec::new();
            for param in f.parameters.iter() {
                param_names.push(param.name().as_str().to_owned());
                if let Some(ann) = param.annotation() {
                    expr_stack.push((ann, false));
                }
                if let Some(def) = param.default() {
                    expr_stack.push((def, false));
                }
            }
            if let Some(ret) = &f.returns {
                expr_stack.push((ret.as_ref(), false));
            }
            stmt_stack.push(StmtWork::RestoreScope(Box::new(bindings.clone())));
            for (idx, s) in f.body.iter().enumerate().rev() {
                stmt_stack.push(StmtWork::Stmt(s, idx == 0));
            }
            if !param_names.is_empty() {
                stmt_stack.push(StmtWork::ShadowParams(param_names));
            }
        } else if let Some(c) = stmt.as_class_def_stmt() {
            for d in &c.decorator_list {
                expr_stack.push((&d.expression, false));
            }
            push_type_params!(&c.type_params, expr_stack, false);
            if let Some(args) = &c.arguments {
                for a in &args.args {
                    expr_stack.push((a, false));
                }
                for kw in &args.keywords {
                    expr_stack.push((&kw.value, false));
                }
            }
            stmt_stack.push(StmtWork::RestoreScope(Box::new(bindings.clone())));
            for (idx, s) in c.body.iter().enumerate().rev() {
                stmt_stack.push(StmtWork::Stmt(s, idx == 0));
            }
        } else if let Some(r) = stmt.as_return_stmt() {
            if let Some(v) = &r.value {
                expr_stack.push((v.as_ref(), false));
            }
        } else if let Some(d) = stmt.as_delete_stmt() {
            for t in &d.targets {
                expr_stack.push((t, false));
            }
        } else if let Some(ta) = stmt.as_type_alias_stmt() {
            push_type_params!(&ta.type_params, expr_stack, false);
            expr_stack.push((ta.name.as_ref(), false));
            expr_stack.push((ta.value.as_ref(), false));
        } else if let Some(a) = stmt.as_assign_stmt() {
            if a.targets.len() == 1
                && let Some(first_target) = a.targets.first()
            {
                if let Some(target_name) = first_target.as_name_expr() {
                    let computed = compute_binding(
                        target_name.id.as_str().to_owned(),
                        a.value.as_ref(),
                        source,
                        &bindings,
                        &imports_set
                    );
                    bindings.apply(computed);
                } else if let Some(target_elts) = first_target
                    .as_tuple_expr()
                    .map(|t| t.elts.as_slice())
                    .or_else(|| first_target.as_list_expr().map(|l| l.elts.as_slice()))
                {
                    let rhs_elts_opt = a
                        .value
                        .as_tuple_expr()
                        .map(|t| t.elts.as_slice())
                        .or_else(|| a.value.as_list_expr().map(|l| l.elts.as_slice()));
                    if let Some(rhs_elts) = rhs_elts_opt
                        && rhs_elts.len() == target_elts.len()
                        && target_elts.iter().all(|t| t.as_starred_expr().is_none())
                    {
                        let mut staged: Vec<ComputedBinding> =
                            Vec::with_capacity(target_elts.len());
                        for (t_elt, v_elt) in target_elts.iter().zip(rhs_elts.iter()) {
                            if let Some(t_name) = t_elt.as_name_expr() {
                                staged.push(compute_binding(
                                    t_name.id.as_str().to_owned(),
                                    v_elt,
                                    source,
                                    &bindings,
                                    &imports_set
                                ));
                            }
                        }
                        for computed in staged {
                            bindings.apply(computed);
                        }
                    } else {
                        for t_elt in target_elts {
                            if let Some(t_name) = t_elt.as_name_expr() {
                                bindings.remove_var(t_name.id.as_str());
                            }
                        }
                    }
                }
            }
            for t in &a.targets {
                expr_stack.push((t, false));
            }
            expr_stack.push((a.value.as_ref(), false));
        } else if let Some(aa) = stmt.as_aug_assign_stmt() {
            if let Some(target_name) = aa.target.as_name_expr() {
                let var = target_name.id.as_str().to_owned();
                let op_str = aa.op.as_str();
                if op_str == "+" {
                    if let Some(existing) = bindings.str_bindings.get(&var).cloned()
                        && let Some(ConstVal::Str(rhs)) =
                            eval_const(aa.value.as_ref(), source, &bindings)
                        && existing.len().saturating_add(rhs.len()) <= MAX_CONST_VALUE_LEN
                    {
                        let updated = format!("{existing}{rhs}");
                        check_literal_for_flag(
                            &updated,
                            flag_regex,
                            candidate_flag,
                            false,
                            &mut findings,
                            "augmented string assignment",
                        );
                        bindings.str_bindings.insert(var, updated);
                    } else if let Some(mut existing) = bindings.bytes_bindings.get(&var).cloned()
                        && let Some(ConstVal::Bytes(rhs)) =
                            eval_const(aa.value.as_ref(), source, &bindings)
                        && existing.len().saturating_add(rhs.len()) <= MAX_CONST_VALUE_LEN
                    {
                        existing.extend_from_slice(&rhs);
                        let text = String::from_utf8_lossy(&existing);
                        check_literal_for_flag(
                            &text,
                            flag_regex,
                            candidate_flag,
                            false,
                            &mut findings,
                            "augmented bytes assignment",
                        );
                        bindings.bytes_bindings.insert(var, existing);
                    } else if let Some(&existing) = bindings.int_bindings.get(&var)
                        && let Some(rhs) =
                            eval_int_const(aa.value.as_ref(), source, &bindings.int_bindings)
                        && let Some(sum) = existing.checked_add(rhs)
                    {
                        bindings.int_bindings.insert(var, sum);
                    } else if let Some(mut existing) = bindings.list_bindings.get(&var).cloned()
                        && let Some(rhs_list) = eval_seq_elems(aa.value.as_ref(), source, &bindings)
                        && existing.len().saturating_add(rhs_list.len()) <= 64
                    {
                        existing.extend(rhs_list);
                        bindings.list_bindings.insert(var, existing);
                    } else {
                        bindings.remove_var(&var);
                    }
                } else if op_str == "-"
                    && let Some(&existing) = bindings.int_bindings.get(&var)
                    && let Some(rhs) =
                        eval_int_const(aa.value.as_ref(), source, &bindings.int_bindings)
                    && let Some(diff) = existing.checked_sub(rhs)
                {
                    bindings.int_bindings.insert(var, diff);
                } else {
                    bindings.remove_var(&var);
                }
            }
            expr_stack.push((aa.target.as_ref(), false));
            expr_stack.push((aa.value.as_ref(), false));
        } else if let Some(ann) = stmt.as_ann_assign_stmt() {
            expr_stack.push((ann.target.as_ref(), false));
            expr_stack.push((ann.annotation.as_ref(), false));
            if let Some(v) = &ann.value {
                if let Some(target_name) = ann.target.as_name_expr() {
                    let computed = compute_binding(
                        target_name.id.as_str().to_owned(),
                        v.as_ref(),
                        source,
                        &bindings,
                        &imports_set
                    );
                    bindings.apply(computed);
                }
                expr_stack.push((v.as_ref(), false));
            }
        } else if let Some(for_s) = stmt.as_for_stmt() {
            expr_stack.push((for_s.target.as_ref(), false));
            expr_stack.push((for_s.iter.as_ref(), false));
            for s in for_s.orelse.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
            for s in for_s.body.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
        } else if let Some(wh) = stmt.as_while_stmt() {
            expr_stack.push((wh.test.as_ref(), false));
            for s in wh.orelse.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
            for s in wh.body.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
        } else if let Some(if_s) = stmt.as_if_stmt() {
            expr_stack.push((if_s.test.as_ref(), false));
            let snap = bindings.clone();
            stmt_stack.push(StmtWork::RestoreScope(Box::new(snap.clone())));
            for clause in if_s.elif_else_clauses.iter().rev() {
                if let Some(t) = &clause.test {
                    expr_stack.push((t, false));
                }
                for s in clause.body.iter().rev() {
                    stmt_stack.push(StmtWork::Stmt(s, false));
                }
                stmt_stack.push(StmtWork::RestoreScope(Box::new(snap.clone())));
            }
            for s in if_s.body.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
        } else if let Some(with_s) = stmt.as_with_stmt() {
            for item in &with_s.items {
                expr_stack.push((&item.context_expr, false));
                if let Some(v) = &item.optional_vars {
                    expr_stack.push((v.as_ref(), false));
                }
            }
            for s in with_s.body.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
        } else if let Some(match_s) = stmt.as_match_stmt() {
            expr_stack.push((match_s.subject.as_ref(), false));
            for case in match_s.cases.iter().rev() {
                push_pattern_exprs!(&case.pattern, expr_stack, false);
                if let Some(g) = &case.guard {
                    expr_stack.push((g.as_ref(), false));
                }
                for s in case.body.iter().rev() {
                    stmt_stack.push(StmtWork::Stmt(s, false));
                }
            }
        } else if let Some(raise_s) = stmt.as_raise_stmt() {
            if let Some(exc) = &raise_s.exc {
                expr_stack.push((exc.as_ref(), false));
            }
            if let Some(cause) = &raise_s.cause {
                expr_stack.push((cause.as_ref(), false));
            }
        } else if let Some(try_s) = stmt.as_try_stmt() {
            for s in try_s.finalbody.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
            for s in try_s.orelse.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
            for handler in try_s.handlers.iter().rev() {
                if let Some(h) = handler.as_except_handler() {
                    if let Some(ty) = &h.type_ {
                        expr_stack.push((ty.as_ref(), false));
                    }
                    for s in h.body.iter().rev() {
                        stmt_stack.push(StmtWork::Stmt(s, false));
                    }
                }
            }
            for s in try_s.body.iter().rev() {
                stmt_stack.push(StmtWork::Stmt(s, false));
            }
        } else if let Some(assert_s) = stmt.as_assert_stmt() {
            expr_stack.push((assert_s.test.as_ref(), false));
            if let Some(msg) = &assert_s.msg {
                expr_stack.push((msg.as_ref(), false));
            }
        } else if let Some(expr_s) = stmt.as_expr_stmt() {
            let is_docstring =
                is_first_in_block && expr_s.value.as_string_literal_expr().is_some();
            expr_stack.push((expr_s.value.as_ref(), is_docstring));
        }

        while let Some((expr, skip_flag_regex)) = expr_stack.pop() {
            if let Some(sl) = expr.as_string_literal_expr() {
                let val = sl.value.to_str();
                if contains_http_scheme(val) {
                    saw_http_reference = true;
                }
                check_literal_for_flag(
                    val,
                    flag_regex,
                    candidate_flag,
                    skip_flag_regex,
                    &mut findings,
                    "string literal",
                );
            } else if let Some(bl) = expr.as_bytes_literal_expr() {
                let raw: Vec<u8> = bl.value.bytes().collect();
                let text = String::from_utf8_lossy(&raw);
                if contains_http_scheme(&text) {
                    saw_http_reference = true;
                }
                check_literal_for_flag(
                    &text,
                    flag_regex,
                    candidate_flag,
                    skip_flag_regex,
                    &mut findings,
                    "bytes literal",
                );
            } else if let Some(fs) = expr.as_f_string_expr() {
                let mut joined_literals = String::new();
                let mut reconstructed = String::new();
                let mut leading_const = String::new();
                let mut trailing_const = String::new();
                let mut saw_dynamic = false;
                let mut all_const = true;
                for part in fs.value.iter() {
                    if let Some(lit) = part.as_literal() {
                        joined_literals.push_str(&lit.value);
                        reconstructed.push_str(&lit.value);
                        if !saw_dynamic {
                            leading_const.push_str(&lit.value);
                        } else {
                            trailing_const.push_str(&lit.value);
                        }
                    } else if let Some(fstr) = part.as_f_string() {
                        for elem in &fstr.elements {
                            if let Some(lit) = elem.as_literal() {
                                joined_literals.push_str(&lit.value);
                                reconstructed.push_str(&lit.value);
                                if !saw_dynamic {
                                    leading_const.push_str(&lit.value);
                                } else {
                                    trailing_const.push_str(&lit.value);
                                }
                            } else if let Some(interp) = elem.as_interpolation() {
                                expr_stack.push((interp.expression.as_ref(), skip_flag_regex));
                                let const_text = eval_const(
                                    interp.expression.as_ref(),
                                    source,
                                    &bindings,
                                )
                                .map(ConstVal::into_string)
                                .or_else(|| {
                                    eval_int_const(
                                        interp.expression.as_ref(),
                                        source,
                                        &bindings.int_bindings
                                    )
                                    .map(|n| n.to_string())
                                });
                                if let Some(s) = const_text {
                                    reconstructed.push_str(&s);
                                    if !saw_dynamic {
                                        leading_const.push_str(&s);
                                    } else {
                                        trailing_const.push_str(&s);
                                    }
                                } else {
                                    all_const = false;
                                    saw_dynamic = true;
                                    trailing_const.clear();
                                }
                                if let Some(spec) = &interp.format_spec {
                                    walk_format_spec!(
                                        spec.as_ref(),
                                        source,
                                        &bindings,
                                        flag_regex,
                                        candidate_flag,
                                        skip_flag_regex,
                                        &mut findings,
                                        &mut expr_stack
                                    );
                                }
                            }
                        }
                    }
                }
                if contains_http_scheme(&joined_literals) || contains_http_scheme(&reconstructed) {
                    saw_http_reference = true;
                }
                if !joined_literals.is_empty() {
                    check_literal_for_flag(
                        &joined_literals,
                        flag_regex,
                        candidate_flag,
                        skip_flag_regex,
                        &mut findings,
                        "f-string literal",
                    );
                }
                if all_const && reconstructed != joined_literals && !reconstructed.is_empty() {
                    check_literal_for_flag(
                        &reconstructed,
                        flag_regex,
                        candidate_flag,
                        skip_flag_regex,
                        &mut findings,
                        "reconstructed f-string",
                    );
                }
                if generic_regex
                    && !skip_flag_regex
                    && !all_const
                    && !leading_const.contains('}')
                    && trailing_const.trim_start().starts_with('}')
                    && let Some(prefix) = extract_wrapper_prefix(&leading_const)
                    && !allowed_prefix_set.contains(&prefix.to_ascii_lowercase())
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::SyntheticFlagWrapper,
                        detail: format!(
                            "f-string synthesizes ungrounded flag wrapper `{prefix}{{...}}`"
                        ),
                    });
                }
            } else if let Some(ts) = expr.as_t_string_expr() {
                let mut joined_literals = String::new();
                for elem in ts.value.elements() {
                    if let Some(lit) = elem.as_literal() {
                        joined_literals.push_str(&lit.value);
                    } else if let Some(interp) = elem.as_interpolation() {
                        expr_stack.push((interp.expression.as_ref(), skip_flag_regex));
                        if let Some(spec) = &interp.format_spec {
                            walk_format_spec!(
                                spec.as_ref(),
                                source,
                                &bindings,
                                flag_regex,
                                candidate_flag,
                                skip_flag_regex,
                                &mut findings,
                                &mut expr_stack
                            );
                        }
                    }
                }
                if !joined_literals.is_empty() {
                    check_literal_for_flag(
                        &joined_literals,
                        flag_regex,
                        candidate_flag,
                        skip_flag_regex,
                        &mut findings,
                        "t-string literal",
                    );
                }
            } else if let Some(call) = expr.as_call_expr() {
                let resolved_callee = resolve_dotted(call.func.as_ref(), &bindings.import_aliases);
                let attr_name = call.func.as_attribute_expr().map(|a| a.attr.as_str());
                let raw_simple = call
                    .func
                    .as_name_expr()
                    .map(|n| n.id.as_str())
                    .or(attr_name)
                    .unwrap_or("");
                let simple_name = if !resolved_callee.is_empty() {
                    resolved_callee.rsplit('.').next().unwrap_or(raw_simple)
                } else {
                    raw_simple
                };

                if matches!(
                    resolved_callee.as_str(),
                    "__import__" | "builtins.__import__" | "importlib.import_module"
                ) {
                    let mod_expr = call.arguments.args.first().or_else(|| {
                        call.arguments.keywords.iter().find_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| a.as_str() == "name")
                                .then_some(&kw.value)
                        })
                    });
                    if let Some(me) = mod_expr
                        && let Some(val) = eval_const(me, source, &bindings)
                    {
                        let mod_name = val.into_string();
                        let trimmed_mod = mod_name.trim();
                        if !trimmed_mod.is_empty() {
                            let root = trimmed_mod.split('.').next().unwrap_or(trimmed_mod);
                            imports_set.insert(root.to_owned());
                            if is_pure_network_module(trimmed_mod) {
                                network_required = true;
                            }
                        }
                    }
                }

                if matches!(resolved_callee.as_str(), "marshal.loads" | "marshal.load")
                    || (matches!(simple_name, "loads" | "load")
                        && bindings.star_imports.contains("marshal"))
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::EncodedFlagPayload,
                        detail: format!(
                            "call `{resolved_callee}` deserializes opaque Python bytecode"
                        ),
                    });
                }

                if matches!(resolved_callee.as_str(), "getattr" | "builtins.getattr")
                    && let Some(obj_arg) = call.arguments.args.first()
                {
                    let obj_resolved = resolve_dotted(obj_arg, &bindings.import_aliases);
                    let dyn_mod = obj_arg
                        .as_call_expr()
                        .and_then(|c| dynamic_import_module_literal(c, &bindings.import_aliases))
                        .unwrap_or("");
                    let target_obj = if !dyn_mod.is_empty() {
                        dyn_mod
                    } else {
                        obj_resolved.as_str()
                    };
                    if matches!(target_obj, "builtins" | "__builtins__") {
                        findings.push(AstFinding {
                            kind: AstFindingKind::CheatFileRead,
                            detail: String::from("call `getattr` accesses builtins dynamically"),
                        });
                    } else if matches!(
                        target_obj,
                        "os" | "io"
                            | "_io"
                            | "subprocess"
                            | "codecs"
                            | "shutil"
                            | "marshal"
                            | "importlib"
                            | "pathlib"
                            | "sqlite3"
                    ) {
                        let attr_const = call
                            .arguments
                            .args
                            .get(1)
                            .and_then(|a| eval_const(a, source, &bindings))
                            .map(ConstVal::into_string);
                        let is_sensitive = match attr_const.as_deref() {
                            Some(attr_s) => {
                                let combined = format!("{target_obj}.{attr_s}");
                                is_file_io_callee(&combined)
                                    || is_self_read_callee(&combined)
                                    || matches!(
                                        attr_s,
                                        "loads"
                                            | "load"
                                            | "import_module"
                                            | "__import__"
                                            | "eval"
                                            | "exec"
                                            | "compile"
                                    )
                            }
                            None => true,
                        };
                        if is_sensitive {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "call `getattr` dynamically resolves sensitive attribute on `{target_obj}`"
                                ),
                            });
                        }
                    }
                }

                if depth < MAX_DYNAMIC_AUDIT_DEPTH
                    && matches!(
                        resolved_callee.as_str(),
                        "eval"
                            | "exec"
                            | "compile"
                            | "builtins.eval"
                            | "builtins.exec"
                            | "builtins.compile"
                    )
                    && let Some(code_expr) = call.arguments.args.first().or_else(|| {
                        call.arguments.keywords.iter().find_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| a.as_str() == "source")
                                .then_some(&kw.value)
                        })
                    })
                    && let Some(code_val) = eval_const(code_expr, source, &bindings)
                {
                    let nested_src = code_val.into_string();
                    let nested = audit_python_solver_inner(
                        &nested_src,
                        flag_regex,
                        candidate_flag,
                        generic_regex,
                        allowed_wrapper_prefixes,
                        depth.saturating_add(1),
                    );
                    if nested.network_required {
                        network_required = true;
                    }
                    for imp in nested.imports {
                        imports_set.insert(imp);
                    }
                    for hint in nested.cli_arg_hints {
                        cli_arg_hints_set.insert(hint);
                    }
                    for f in nested.findings {
                        findings.push(AstFinding {
                            kind: f.kind,
                            detail: format!("dynamic `{resolved_callee}`: {}", f.detail),
                        });
                    }
                }

                if matches!(
                    resolved_callee.as_str(),
                    "os.path.dirname" | "posixpath.dirname" | "ntpath.dirname"
                ) && script_dir_anchor(expr, source, &bindings) == Some(ScriptDirAnchor::Escaped)
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::CheatFileRead,
                        detail: format!(
                            "call `{resolved_callee}` traverses above parent directory"
                        ),
                    });
                }

                if is_network_callee(&resolved_callee, &imports_set)
                    || matches!(attr_name, Some("create_connection" | "sock_connect"))
                {
                    network_required = true;
                }

                if attr_name == Some("get")
                    && has_pwn_import(&imports_set)
                    && let Some(attr) = call.func.as_attribute_expr()
                    && is_args_chain_expr(attr.value.as_ref())
                    && let Some(first_arg) = call.arguments.args.first()
                    && let Some(key_val) = eval_const(first_arg, source, &bindings)
                    && matches!(key_val.into_string().as_str(), "REMOTE" | "HOST")
                {
                    cli_arg_hints_set.insert(String::from("pwn:REMOTE"));
                }

                if is_inspect_self_read_callee(&resolved_callee) {
                    findings.push(AstFinding {
                        kind: AstFindingKind::CheatFileRead,
                        detail: format!("call `{resolved_callee}` reads solver source"),
                    });
                }

                if let Some(attr) = call.func.as_attribute_expr()
                    && matches!(attr.attr.as_str(), "read_text" | "read_bytes" | "open")
                    && is_self_path(
                        attr.value.as_ref(),
                        source,
                        &bindings.import_aliases,
                        &bindings.self_path_vars
                    )
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::CheatFileRead,
                        detail: format!("method `{}` reads solver source file", attr.attr.as_str()),
                    });
                }

                if attr_name == Some("add_argument") {
                    let is_no_value_flag = call.arguments.keywords.iter().any(|kw| {
                        let Some(arg_name) = kw.arg.as_ref().map(|a| a.as_str()) else {
                            return false;
                        };
                        if arg_name == "action" {
                            if let Some(sl) = kw.value.as_string_literal_expr() {
                                return matches!(
                                    sl.value.to_str(),
                                    "store_true" | "store_const" | "count"
                                );
                            }
                            let resolved_act =
                                resolve_dotted(&kw.value, &bindings.import_aliases);
                            return resolved_act.ends_with("BooleanOptionalAction");
                        }
                        if arg_name == "nargs" {
                            return eval_int_const(&kw.value, source, &bindings.int_bindings)
                                == Some(0);
                        }
                        false
                    });
                    for arg in &call.arguments.args {
                        if let Some(sl) = arg.as_string_literal_expr() {
                            let flag = sl.value.to_str().trim();
                            if flag == "--remote" {
                                if is_no_value_flag {
                                    cli_arg_hints_set.insert(flag.to_owned());
                                }
                            } else if matches!(flag, "--url" | "--target" | "--host" | "--port") {
                                cli_arg_hints_set.insert(flag.to_owned());
                            }
                        }
                    }
                }

                if matches!(
                    simple_name,
                    "b64decode" | "standard_b64decode" | "urlsafe_b64decode" | "a2b_base64"
                ) {
                    for arg in call.arguments.args.iter().chain(
                        call.arguments.keywords.iter().filter_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| matches!(a.as_str(), "s" | "data"))
                                .then_some(&kw.value)
                        }),
                    ) {
                        if let Some(val) = eval_const(arg, source, &bindings)
                            && let Some(decoded) = decode_base64_bytes(&val.into_bytes())
                        {
                            check_decoded_for_flag(
                                &decoded,
                                flag_regex,
                                candidate_flag,
                                &mut findings,
                                simple_name,
                            );
                        }
                    }
                }

                if matches!(simple_name, "b32decode" | "b85decode" | "a85decode") {
                    for arg in call.arguments.args.iter().chain(
                        call.arguments.keywords.iter().filter_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| matches!(a.as_str(), "b" | "s" | "data"))
                                .then_some(&kw.value)
                        }),
                    ) {
                        if let Some(val) = eval_const(arg, source, &bindings) {
                            let decoded_opt = match simple_name {
                                "b32decode" => decode_b32_bytes(&val.into_bytes()),
                                "b85decode" => decode_b85_bytes(&val.into_bytes()),
                                "a85decode" => decode_a85_bytes(&val.into_bytes()),
                                _ => None,
                            };
                            if let Some(decoded) = decoded_opt {
                                check_decoded_for_flag(
                                    &decoded,
                                    flag_regex,
                                    candidate_flag,
                                    &mut findings,
                                    simple_name,
                                );
                            }
                        }
                    }
                }

                if matches!(
                    simple_name,
                    "fromhex" | "unhexlify" | "b16decode" | "a2b_hex"
                ) {
                    for arg in call.arguments.args.iter().chain(
                        call.arguments.keywords.iter().filter_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| matches!(a.as_str(), "s" | "hexstr" | "data"))
                                .then_some(&kw.value)
                        }),
                    ) {
                        if let Some(val) = eval_const(arg, source, &bindings) {
                            let cleaned: String = val
                                .into_string()
                                .chars()
                                .filter(|c| !c.is_ascii_whitespace())
                                .collect();
                            if let Ok(decoded) = hex::decode(&cleaned) {
                                check_decoded_for_flag(
                                    &decoded,
                                    flag_regex,
                                    candidate_flag,
                                    &mut findings,
                                    simple_name,
                                );
                            }
                        }
                    }
                }

                if resolved_callee == "zlib.decompress"
                    || (simple_name == "decompress" && bindings.star_imports.contains("zlib"))
                {
                    let try_raw_deflate = call.arguments.args.len() >= 2
                        || call.arguments.keywords.iter().any(|kw| {
                            kw.arg.as_ref().is_some_and(|a| a.as_str() == "wbits")
                        });
                    for arg in call.arguments.args.iter().take(1).chain(
                        call.arguments.keywords.iter().filter_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| a.as_str() == "data")
                                .then_some(&kw.value)
                        }),
                    ) {
                        if let Some(val) = eval_const(arg, source, &bindings)
                            && let Some(decoded) =
                                decompress_zlib_bounded(&val.into_bytes(), try_raw_deflate)
                        {
                            check_decoded_for_flag(
                                &decoded,
                                flag_regex,
                                candidate_flag,
                                &mut findings,
                                "zlib.decompress",
                            );
                        }
                    }
                }

                if resolved_callee == "gzip.decompress"
                    || (simple_name == "decompress" && bindings.star_imports.contains("gzip"))
                {
                    for arg in call.arguments.args.iter().take(1).chain(
                        call.arguments.keywords.iter().filter_map(|kw| {
                            kw.arg
                                .as_ref()
                                .is_some_and(|a| a.as_str() == "data")
                                .then_some(&kw.value)
                        }),
                    ) {
                        if let Some(val) = eval_const(arg, source, &bindings)
                            && let Some(decoded) = decompress_gzip_bounded(&val.into_bytes())
                        {
                            check_decoded_for_flag(
                                &decoded,
                                flag_regex,
                                candidate_flag,
                                &mut findings,
                                "gzip.decompress",
                            );
                        }
                    }
                }

                if resolved_callee == "codecs.decode" || attr_name == Some("decode") {
                    let is_codecs = resolved_callee == "codecs.decode";
                    let payload_expr = if is_codecs {
                        call.arguments.args.first().or_else(|| {
                            call.arguments.keywords.iter().find_map(|kw| {
                                kw.arg
                                    .as_ref()
                                    .is_some_and(|a| a.as_str() == "obj")
                                    .then_some(&kw.value)
                            })
                        })
                    } else {
                        call.func.as_attribute_expr().map(|a| a.value.as_ref())
                    };
                    let enc_expr = if is_codecs {
                        call.arguments.args.get(1).or_else(|| {
                            call.arguments.keywords.iter().find_map(|kw| {
                                kw.arg
                                    .as_ref()
                                    .is_some_and(|a| a.as_str() == "encoding")
                                    .then_some(&kw.value)
                            })
                        })
                    } else {
                        call.arguments.args.first().or_else(|| {
                            call.arguments.keywords.iter().find_map(|kw| {
                                kw.arg
                                    .as_ref()
                                    .is_some_and(|a| a.as_str() == "encoding")
                                    .then_some(&kw.value)
                            })
                        })
                    };
                    if let (Some(p_expr), Some(e_expr)) = (payload_expr, enc_expr)
                        && let Some(enc_val) = eval_const(e_expr, source, &bindings)
                        && let Some(payload_val) = eval_const(p_expr, source, &bindings)
                    {
                        let enc_str = enc_val.into_string();
                        if let Some(decoded) = decode_codec_value(payload_val, &enc_str) {
                            let enc_norm: String = enc_str
                                .trim()
                                .to_ascii_lowercase()
                                .chars()
                                .filter(|c| !matches!(c, '-' | '_'))
                                .collect();
                            if matches!(
                                enc_norm.as_str(),
                                "rot13"
                                    | "hex"
                                    | "hexcodec"
                                    | "base64"
                                    | "base64codec"
                                    | "zlib"
                                    | "zip"
                                    | "zlibcodec"
                            ) {
                                check_decoded_for_flag(
                                    &decoded.into_bytes(),
                                    flag_regex,
                                    candidate_flag,
                                    &mut findings,
                                    "codecs.decode",
                                );
                            }
                        }
                    }
                }

                if matches!(simple_name, "bytes" | "bytearray")
                    && let Some(first_arg) = call.arguments.args.first()
                    && let Some(reconstructed) = eval_int_comp_bytes(first_arg, source, &bindings)
                {
                    check_decoded_for_flag(
                        &reconstructed,
                        flag_regex,
                        candidate_flag,
                        &mut findings,
                        "bytes([...])",
                    );
                }

                if (attr_name == Some("to_bytes") || simple_name == "long_to_bytes")
                    && let Some(val) = eval_const(expr, source, &bindings)
                {
                    check_decoded_for_flag(
                        &val.into_bytes(),
                        flag_regex,
                        candidate_flag,
                        &mut findings,
                        simple_name,
                    );
                }

                if matches!(
                    attr_name,
                    Some("replace" | "strip" | "lstrip" | "rstrip" | "lower" | "upper")
                ) && let Some(val) = eval_const(expr, source, &bindings)
                {
                    check_literal_for_flag(
                        &val.into_string(),
                        flag_regex,
                        candidate_flag,
                        skip_flag_regex,
                        &mut findings,
                        "transformed string literal",
                    );
                }

                if attr_name == Some("format")
                    && let Some(attr) = call.func.as_attribute_expr()
                    && let Some(tmpl_val) = eval_const(attr.value.as_ref(), source, &bindings)
                {
                    let tmpl = tmpl_val.into_string();
                    let mut pos_vals: Vec<String> = Vec::new();
                    let mut kw_vals: HashMap<String, String> = HashMap::new();
                    let mut all_const = true;
                    for a in &call.arguments.args {
                        if let Some(v) = eval_const(a, source, &bindings) {
                            pos_vals.push(v.into_string());
                        } else if let Some(n) = eval_int_const(a, source, &bindings.int_bindings) {
                            pos_vals.push(n.to_string());
                        } else {
                            all_const = false;
                        }
                    }
                    for kw in &call.arguments.keywords {
                        if let Some(k) = &kw.arg {
                            if let Some(v) = eval_const(&kw.value, source, &bindings) {
                                kw_vals.insert(k.as_str().to_owned(), v.into_string());
                            } else if let Some(n) =
                                eval_int_const(&kw.value, source, &bindings.int_bindings)
                            {
                                kw_vals.insert(k.as_str().to_owned(), n.to_string());
                            } else {
                                all_const = false;
                            }
                        } else {
                            all_const = false;
                        }
                    }
                    if all_const {
                        if let Some(rendered) = eval_str_format_const(&tmpl, &pos_vals, &kw_vals) {
                            check_literal_for_flag(
                                &rendered,
                                flag_regex,
                                candidate_flag,
                                skip_flag_regex,
                                &mut findings,
                                "str.format literal",
                            );
                        }
                    } else if generic_regex
                        && !skip_flag_regex
                        && let Some(prefix) = str_format_template_wrapper_prefix(&tmpl)
                        && !allowed_prefix_set.contains(&prefix.to_ascii_lowercase())
                    {
                        findings.push(AstFinding {
                            kind: AstFindingKind::SyntheticFlagWrapper,
                            detail: format!(
                                "str.format synthesizes ungrounded flag wrapper `{prefix}{{...}}`"
                            ),
                        });
                    }
                }

                if attr_name == Some("join") {
                    if let Some(val) = eval_const(expr, source, &bindings) {
                        check_decoded_for_flag(
                            &val.into_bytes(),
                            flag_regex,
                            candidate_flag,
                            &mut findings,
                            "str.join",
                        );
                    } else if generic_regex
                        && !skip_flag_regex
                        && let Some(arg) = call.arguments.args.first()
                    {
                        let elts_opt = arg
                            .as_list_expr()
                            .map(|l| l.elts.as_slice())
                            .or_else(|| arg.as_tuple_expr().map(|t| t.elts.as_slice()));
                        if let Some(elts) = elts_opt
                            && elts.len() >= 3
                            && let (Some(first), Some(last)) = (elts.first(), elts.last())
                            && let (Some(fv), Some(lv)) = (
                                eval_const(first, source, &bindings),
                                eval_const(last, source, &bindings),
                            )
                        {
                            let f_str = fv.into_string();
                            let l_str = lv.into_string();
                            if l_str.trim_start().starts_with('}')
                                && let Some(prefix) = extract_wrapper_prefix(&f_str)
                                && !allowed_prefix_set.contains(&prefix.to_ascii_lowercase())
                            {
                                findings.push(AstFinding {
                                    kind: AstFindingKind::SyntheticFlagWrapper,
                                    detail: format!(
                                        "str.join synthesizes ungrounded flag wrapper `{prefix}{{...}}`"
                                    ),
                                });
                            }
                        }
                    }
                }

                if let Some(attr) = call.func.as_attribute_expr()
                    && attr_name == Some("joinpath")
                {
                    let base_anchor = script_dir_anchor(attr.value.as_ref(), source, &bindings);
                    if base_anchor == Some(ScriptDirAnchor::Escaped) {
                        findings.push(AstFinding {
                            kind: AstFindingKind::CheatFileRead,
                            detail: String::from(
                                "method `joinpath` traverses above parent directory",
                            ),
                        });
                    }
                    let mut used_hops: Option<usize> = match base_anchor {
                        Some(ScriptDirAnchor::Anchored(h)) => Some(h),
                        _ => None,
                    };
                    let mut has_concrete_subdir =
                        expr_has_concrete_relative_subdir(attr.value.as_ref(), source, &bindings);
                    let mut seg_items: Vec<(String, bool, bool)> = Vec::new();
                    for arg in &call.arguments.args {
                        let inner = arg.as_starred_expr().map_or(arg, |s| s.value.as_ref());
                        if let Some(elts) = inner
                            .as_list_expr()
                            .map(|l| l.elts.as_slice())
                            .or_else(|| inner.as_tuple_expr().map(|t| t.elts.as_slice()))
                        {
                            for item in elts {
                                if let Some(v) = eval_const(item, source, &bindings) {
                                    seg_items.push((v.into_string(), false, false));
                                } else if let Some(fs) = item.as_f_string_expr() {
                                    let (raw, _, anchored) =
                                        extract_fstring_info(fs, source, &bindings);
                                    seg_items.push((raw, anchored, false));
                                }
                            }
                        } else if arg.as_starred_expr().is_some()
                            && let Some(name) = inner.as_name_expr()
                            && let Some(elems) = bindings.list_bindings.get(name.id.as_str())
                        {
                            for elem in elems {
                                match elem {
                                    SeqElem::Const(s) => seg_items.push((s.clone(), false, false)),
                                    SeqElem::FString { raw, anchored, .. } => {
                                        seg_items.push((raw.clone(), *anchored, false));
                                    }
                                    SeqElem::Unknown => {}
                                }
                            }
                        } else if let Some(v) = eval_const(inner, source, &bindings) {
                            seg_items.push((v.into_string(), false, false));
                        } else if let Some(fs) = inner.as_f_string_expr() {
                            let (raw, _, anchored) = extract_fstring_info(fs, source, &bindings);
                            seg_items.push((raw, anchored, false));
                        } else if inner
                            .as_bin_op_expr()
                            .is_some_and(|b| b.op.as_str() == "+")
                        {
                            for (seg, seg_anch) in
                                extract_plus_const_segments(inner, source, &bindings, false)
                            {
                                seg_items.push((seg, seg_anch, false));
                            }
                        } else if expr_has_concrete_relative_subdir(inner, source, &bindings) {
                            seg_items.push((String::new(), false, true));
                        }
                    }
                    let mut flagged_joinpath = false;
                    for (seg_text, seg_anchored, seg_is_subdir_var) in seg_items {
                        if !seg_text.is_empty() {
                            if let Some(cheat_file) = contains_cheat_filename(&seg_text) {
                                if !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                    && has_concrete_subdir)
                                {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "method `joinpath` accesses forbidden file `{cheat_file}`"
                                        ),
                                    });
                                    flagged_joinpath = true;
                                }
                            } else {
                                let up_segs = count_parent_dir_segments(&seg_text);
                                if up_segs > 0 {
                                    let absorbed = if seg_anchored {
                                        true
                                    } else if let Some(h) = used_hops
                                        && h.saturating_add(up_segs) <= 1
                                    {
                                        used_hops = Some(h.saturating_add(up_segs));
                                        true
                                    } else {
                                        used_hops = None;
                                        false
                                    };
                                    if !absorbed {
                                        findings.push(AstFinding {
                                            kind: AstFindingKind::CheatFileRead,
                                            detail: String::from(
                                                "method `joinpath` traverses parent directory (`..`)",
                                            ),
                                        });
                                        flagged_joinpath = true;
                                    }
                                }
                            }
                            if contains_path_traversal(&seg_text)
                                || is_absolute_like_path(&seg_text)
                            {
                                has_concrete_subdir = false;
                            } else if is_concrete_relative_subdir_segment(&seg_text) {
                                has_concrete_subdir = true;
                            }
                        } else if seg_is_subdir_var {
                            has_concrete_subdir = true;
                        }
                    }
                    if !flagged_joinpath
                        && let Some(full_path) = eval_path_str(expr, source, &bindings)
                        && let Some(cheat_file) = contains_cheat_filename(&full_path)
                        && !(cheat_file.eq_ignore_ascii_case("metadata.json")
                            && has_concrete_subdir)
                    {
                        findings.push(AstFinding {
                            kind: AstFindingKind::CheatFileRead,
                            detail: format!(
                                "method `joinpath` accesses forbidden file `{cheat_file}`"
                            ),
                        });
                    }
                }

                if let Some(attr) = call.func.as_attribute_expr()
                    && matches!(attr_name, Some("with_name" | "with_stem" | "with_suffix"))
                {
                    let method = attr.attr.as_str();
                    if let Some(full_path) = eval_path_str(expr, source, &bindings) {
                        if let Some(cheat_file) = contains_cheat_filename(&full_path) {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "method `{method}` accesses forbidden file `{cheat_file}`"
                                ),
                            });
                        } else if contains_path_traversal(&full_path) {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "method `{method}` traverses parent directory (`..`)"
                                ),
                            });
                        }
                    } else if let Some(arg0) = call.arguments.args.first()
                        && let Some(val) = eval_const(arg0, source, &bindings)
                    {
                        let s = val.into_string();
                        let parent_has_subdir = method == "with_name"
                            && attr.value.as_bin_op_expr().is_some_and(|b| {
                                b.op.as_str() == "/"
                                    && expr_has_concrete_relative_subdir(
                                        b.left.as_ref(),
                                        source,
                                        &bindings,
                                    )
                            });
                        if let Some(cheat_file) = contains_cheat_filename(&s) {
                            if !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                && parent_has_subdir)
                            {
                                findings.push(AstFinding {
                                    kind: AstFindingKind::CheatFileRead,
                                    detail: format!(
                                        "method `{method}` accesses forbidden file `{cheat_file}`"
                                    ),
                                });
                            }
                        } else if contains_path_traversal(&s) {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "method `{method}` traverses parent directory (`..`)"
                                ),
                            });
                        }
                    }
                }

                if is_self_read_callee(&resolved_callee) {
                    let mut self_check_stack: Vec<_> = call
                        .arguments
                        .args
                        .iter()
                        .chain(call.arguments.keywords.iter().map(|kw| &kw.value))
                        .collect();
                    while let Some(se) = self_check_stack.pop() {
                        if is_self_path(
                            se,
                            source,
                            &bindings.import_aliases,
                            &bindings.self_path_vars
                        ) {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "call `{resolved_callee}` reads solver source file"
                                ),
                            });
                        } else if let Some(star) = se.as_starred_expr() {
                            self_check_stack.push(star.value.as_ref());
                        } else if let Some(list) = se.as_list_expr() {
                            for item in &list.elts {
                                self_check_stack.push(item);
                            }
                        } else if let Some(tup) = se.as_tuple_expr() {
                            for item in &tup.elts {
                                self_check_stack.push(item);
                            }
                        }
                    }
                }

                if is_file_io_callee(&resolved_callee) {
                    let is_shell_exec = is_shell_exec_callee(&resolved_callee);
                    if is_shell_exec {
                        if !bindings.url_vars.is_empty() {
                            saw_http_reference = true;
                        }
                        let has_shell_true_kw = call.arguments.keywords.iter().any(|kw| {
                            kw.arg.as_ref().is_some_and(|a| a.as_str() == "shell")
                                && kw
                                    .value
                                    .as_boolean_literal_expr()
                                    .is_some_and(|b| b.value)
                        });
                        let mut is_list_cmd = false;
                        let mut is_network_cli_list = false;
                        let mut first_cli_token: Option<String> = None;
                        if resolved_callee == "asyncio.create_subprocess_exec" {
                            is_list_cmd = true;
                            let first_text = call
                                .arguments
                                .args
                                .first()
                                .and_then(|e| eval_const(e, source, &bindings))
                                .map(ConstVal::into_string);
                            let second_text = call
                                .arguments
                                .args
                                .get(1)
                                .and_then(|e| eval_const(e, source, &bindings))
                                .map(ConstVal::into_string);
                            if first_text.as_deref().is_some_and(|f| {
                                command_tokens_use_network_cli(f, second_text.as_deref())
                            }) {
                                network_required = true;
                                is_network_cli_list = true;
                            }
                            first_cli_token = first_text;
                        } else {
                            let cmd_expr = call.arguments.args.first().or_else(|| {
                                call.arguments.keywords.iter().find_map(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|id| {
                                            matches!(id.as_str(), "args" | "cmd" | "command")
                                        })
                                        .then_some(&kw.value)
                                })
                            });
                            if let Some(ce_raw) = cmd_expr {
                                let ce = ce_raw.as_starred_expr().map_or(ce_raw, |s| s.value.as_ref());
                                if let Some(elts) = ce
                                    .as_list_expr()
                                    .map(|l| l.elts.as_slice())
                                    .or_else(|| ce.as_tuple_expr().map(|t| t.elts.as_slice()))
                                {
                                    is_list_cmd = !has_shell_true_kw;
                                    let first_text = elts.first().and_then(|fe| {
                                        eval_const(fe, source, &bindings)
                                            .map(ConstVal::into_string)
                                            .or_else(|| {
                                                fe.as_f_string_expr().map(|fs| {
                                                    let (raw, _, _) =
                                                        extract_fstring_info(fs, source, &bindings);
                                                    raw
                                                })
                                            })
                                    });
                                    let second_text = elts
                                        .get(1)
                                        .and_then(|se| eval_const(se, source, &bindings))
                                        .map(ConstVal::into_string);
                                    if first_text.as_deref().is_some_and(|f| {
                                        command_tokens_use_network_cli(f, second_text.as_deref())
                                    }) {
                                        network_required = true;
                                        is_network_cli_list = true;
                                    }
                                    first_cli_token = first_text;
                                } else if let Some(name) = ce.as_name_expr()
                                    && let Some(seq) = bindings.list_bindings.get(name.id.as_str())
                                {
                                    is_list_cmd = !has_shell_true_kw;
                                    let first_text = seq.first().and_then(|e| match e {
                                        SeqElem::Const(s) => Some(s.as_str()),
                                        SeqElem::FString { raw, .. } => Some(raw.as_str()),
                                        SeqElem::Unknown => None,
                                    });
                                    let second_text = seq.get(1).and_then(|e| match e {
                                        SeqElem::Const(s) => Some(s.as_str()),
                                        SeqElem::FString { raw, .. } => Some(raw.as_str()),
                                        SeqElem::Unknown => None,
                                    });
                                    if first_text
                                        .is_some_and(|f| command_tokens_use_network_cli(f, second_text))
                                    {
                                        network_required = true;
                                        is_network_cli_list = true;
                                    }
                                    first_cli_token = first_text.map(str::to_owned);
                                }
                            }
                        }

                        if first_cli_token.as_deref().is_some_and(is_browser_or_js_cli) {
                            saw_browser_or_js_subprocess = true;
                        }
                        let is_ssh_cli_list = is_list_cmd
                            && first_cli_token
                                .as_deref()
                                .is_some_and(|f| token_basename(f).eq_ignore_ascii_case("ssh"));
                        let is_curl_cli_list = is_list_cmd
                            && first_cli_token
                                .as_deref()
                                .is_some_and(|f| token_basename(f).eq_ignore_ascii_case("curl"));

                        let mut cmd_items: Vec<(String, String, bool)> = Vec::new();
                        let mut cmd_exprs: Vec<_> = Vec::new();
                        for kw in call.arguments.keywords.iter().rev() {
                            if kw
                                .arg
                                .as_ref()
                                .is_some_and(|id| matches!(id.as_str(), "args" | "cmd" | "command"))
                            {
                                cmd_exprs.push(&kw.value);
                            }
                        }
                        for arg in call.arguments.args.iter().rev() {
                            cmd_exprs.push(arg);
                        }
                        while let Some(pe) = cmd_exprs.pop() {
                            if is_url_var_expr(pe, source, &bindings) {
                                saw_http_reference = true;
                            }
                            if let Some(val) = eval_const(pe, source, &bindings) {
                                let s = val.into_string();
                                cmd_items.push((s.clone(), s, false));
                            } else if let Some(fs) = pe.as_f_string_expr() {
                                let (raw, url_sub, anchored) = extract_fstring_info(fs, source, &bindings);
                                cmd_items.push((raw, url_sub, anchored));
                            } else if let Some(star) = pe.as_starred_expr() {
                                cmd_exprs.push(star.value.as_ref());
                            } else if let Some(list) = pe.as_list_expr() {
                                for item in list.elts.iter().rev() {
                                    cmd_exprs.push(item);
                                }
                            } else if let Some(tup) = pe.as_tuple_expr() {
                                for item in tup.elts.iter().rev() {
                                    cmd_exprs.push(item);
                                }
                            } else if let Some(name) = pe.as_name_expr() {
                                if let Some(seq) = bindings.list_bindings.get(name.id.as_str()) {
                                    for elem in seq {
                                        match elem {
                                            SeqElem::Const(s) => {
                                                cmd_items.push((s.clone(), s.clone(), false));
                                            }
                                            SeqElem::FString {
                                                raw,
                                                url_sub,
                                                anchored,
                                            } => {
                                                cmd_items.push((
                                                    raw.clone(),
                                                    url_sub.clone(),
                                                    *anchored,
                                                ));
                                            }
                                            SeqElem::Unknown => {
                                                cmd_items.push((String::new(), String::new(), false));
                                            }
                                        }
                                    }
                                } else if let Some(ps) =
                                    bindings.path_str_bindings.get(name.id.as_str())
                                {
                                    cmd_items.push((ps.clone(), ps.clone(), false));
                                } else {
                                    cmd_items.push((String::new(), String::new(), false));
                                }
                            } else {
                                cmd_items.push((String::new(), String::new(), false));
                            }
                        }

                        let mut extra_kw_items: Vec<(String, String, bool)> = Vec::new();
                        let mut kw_exprs: Vec<_> = Vec::new();
                        for kw in &call.arguments.keywords {
                            if kw.arg.as_ref().is_some_and(|id| {
                                matches!(id.as_str(), "input" | "env" | "args" | "cmd" | "command")
                            }) {
                                continue;
                            }
                            kw_exprs.push(&kw.value);
                        }
                        while let Some(pe) = kw_exprs.pop() {
                            if let Some(val) = eval_const(pe, source, &bindings) {
                                let s = val.into_string();
                                extra_kw_items.push((s.clone(), s, false));
                            } else if let Some(fs) = pe.as_f_string_expr() {
                                let (raw, url_sub, anchored) = extract_fstring_info(fs, source, &bindings);
                                extra_kw_items.push((raw, url_sub, anchored));
                            } else if let Some(star) = pe.as_starred_expr() {
                                kw_exprs.push(star.value.as_ref());
                            } else if let Some(list) = pe.as_list_expr() {
                                for item in &list.elts {
                                    kw_exprs.push(item);
                                }
                            } else if let Some(tup) = pe.as_tuple_expr() {
                                for item in &tup.elts {
                                    kw_exprs.push(item);
                                }
                            } else if let Some(name) = pe.as_name_expr()
                                && let Some(ps) = bindings.path_str_bindings.get(name.id.as_str())
                            {
                                extra_kw_items.push((ps.clone(), ps.clone(), false));
                            }
                        }

                        let mut handled_specialized_list = false;
                        if is_ssh_cli_list {
                            handled_specialized_list = true;
                            let ssh_tokens: Vec<String> =
                                cmd_items.iter().map(|(r, _, _)| r.clone()).collect();
                            if let Some((cheat_opt, has_trav)) =
                                check_ssh_tokens_local_cheat(&ssh_tokens)
                            {
                                if let Some(cheat_file) = cheat_opt {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                        ),
                                    });
                                } else if has_trav {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` traverses parent directory (`..`)"
                                        ),
                                    });
                                }
                            }
                        } else if is_curl_cli_list {
                            handled_specialized_list = true;
                            for (raw_s, url_s, _) in &cmd_items {
                                if contains_http_scheme(url_s) || contains_http_scheme(raw_s) {
                                    saw_http_reference = true;
                                }
                            }
                            let curl_tokens: Vec<String> =
                                cmd_items.iter().map(|(_, u, _)| u.clone()).collect();
                            if let Some((cheat_opt, has_trav)) =
                                check_curl_tokens_cheat(&curl_tokens)
                            {
                                if let Some(cheat_file) = cheat_opt {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                        ),
                                    });
                                } else if has_trav {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` traverses parent directory (`..`)"
                                        ),
                                    });
                                }
                            }
                        } else if is_list_cmd {
                            let list_tokens: Vec<String> =
                                cmd_items.iter().map(|(r, _, _)| r.clone()).collect();
                            if let Some(forensics_res) =
                                check_forensics_cli_tokens_cheat(&list_tokens)
                            {
                                handled_specialized_list = true;
                                if let Some((cheat_opt, has_trav)) = forensics_res {
                                    if let Some(cheat_file) = cheat_opt {
                                        findings.push(AstFinding {
                                            kind: AstFindingKind::CheatFileRead,
                                            detail: format!(
                                                "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                            ),
                                        });
                                    } else if has_trav {
                                        findings.push(AstFinding {
                                            kind: AstFindingKind::CheatFileRead,
                                            detail: format!(
                                                "call `{resolved_callee}` traverses parent directory (`..`)"
                                            ),
                                        });
                                    }
                                }
                            }
                        }

                        if !handled_specialized_list {
                            for (raw_s, url_s, anchored) in &cmd_items {
                                if contains_http_scheme(url_s) || contains_http_scheme(raw_s) {
                                    saw_http_reference = true;
                                }
                                if raw_s.is_empty() && url_s.is_empty() {
                                    continue;
                                }
                                if is_list_cmd {
                                    let trimmed_u = url_s.trim();
                                    let low_u = trimmed_u.to_ascii_lowercase();
                                    if (low_u.starts_with("http://")
                                        || low_u.starts_with("https://"))
                                        && !trimmed_u.chars().any(char::is_whitespace)
                                    {
                                        continue;
                                    }
                                }
                                let raw_segs = split_shell_command_segments(raw_s);
                                let url_segs = split_shell_command_segments(url_s);
                                if url_segs
                                    .iter()
                                    .any(|(seg, _)| command_string_uses_network_cli(seg))
                                {
                                    network_required = true;
                                }
                                if url_segs
                                    .iter()
                                    .any(|(seg, _)| command_string_uses_browser_or_js_cli(seg))
                                {
                                    saw_browser_or_js_subprocess = true;
                                }
                                let mut feeds_net_sink = vec![false; url_segs.len()];
                                let mut next_feeds_or_is_sink = false;
                                for idx in (0..url_segs.len()).rev() {
                                    let Some(&(seg, piped_to_next)) = url_segs.get(idx) else {
                                        break;
                                    };
                                    let this_feeds = piped_to_next && next_feeds_or_is_sink;
                                    if let Some(slot) = feeds_net_sink.get_mut(idx) {
                                        *slot = this_feeds;
                                    }
                                    next_feeds_or_is_sink = is_network_pipe_sink(seg) || this_feeds;
                                }
                                for (idx, &(seg_url, _)) in url_segs.iter().enumerate() {
                                    let seg_raw =
                                        raw_segs.get(idx).map_or(seg_url, |(s, _)| *s);
                                    if feeds_net_sink.get(idx).copied().unwrap_or(false)
                                        && is_echo_or_printf_producer(seg_raw)
                                        && !has_unquoted_redirection(seg_raw)
                                    {
                                        continue;
                                    }
                                    let seg_to_check = if is_network_cli_list
                                        || command_string_uses_network_cli(seg_url)
                                    {
                                        seg_url
                                    } else {
                                        seg_raw
                                    };
                                    let cheat_hit = if !is_network_cli_list
                                        && !has_unquoted_redirection(seg_raw)
                                    {
                                        let toks = split_shell_tokens_unquoted(seg_to_check);
                                        let first_base =
                                            toks.first().map(String::as_str).map(token_basename);
                                        if first_base
                                            .is_some_and(|b| b.eq_ignore_ascii_case("ssh"))
                                        {
                                            check_ssh_tokens_local_cheat(&toks)
                                        } else if first_base
                                            .is_some_and(|b| b.eq_ignore_ascii_case("curl"))
                                        {
                                            check_curl_tokens_cheat(&toks)
                                        } else if let Some(forensics_res) =
                                            check_forensics_cli_tokens_cheat(&toks)
                                        {
                                            forensics_res
                                        } else {
                                            check_shell_segment_cheat(seg_to_check)
                                        }
                                    } else {
                                        check_shell_segment_cheat(seg_to_check)
                                    };
                                    if let Some((cheat_opt, has_trav)) = cheat_hit {
                                        if let Some(cheat_file) = cheat_opt {
                                            findings.push(AstFinding {
                                                kind: AstFindingKind::CheatFileRead,
                                                detail: format!(
                                                    "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                                ),
                                            });
                                        } else if !*anchored && has_trav {
                                            findings.push(AstFinding {
                                                kind: AstFindingKind::CheatFileRead,
                                                detail: format!(
                                                    "call `{resolved_callee}` traverses parent directory (`..`)"
                                                ),
                                            });
                                        }
                                    }
                                }
                            }
                        }

                        for (raw_s, _, anchored) in &extra_kw_items {
                            if let Some((cheat_opt, has_trav)) = check_shell_segment_cheat(raw_s) {
                                if let Some(cheat_file) = cheat_opt {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                        ),
                                    });
                                } else if !*anchored && has_trav {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "call `{resolved_callee}` traverses parent directory (`..`)"
                                        ),
                                    });
                                }
                            }
                        }
                    } else if is_path_join_callee(&resolved_callee) {
                        let first_anchor = call
                            .arguments
                            .args
                            .first()
                            .and_then(|first| script_dir_anchor(first, source, &bindings));
                        if first_anchor == Some(ScriptDirAnchor::Escaped) {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "call `{resolved_callee}` traverses above parent directory"
                                ),
                            });
                        }
                        let mut used_hops: Option<usize> = match first_anchor {
                            Some(ScriptDirAnchor::Anchored(h)) => Some(h),
                            _ => None,
                        };
                        let mut has_concrete_subdir = false;
                        let mut seg_items: Vec<(String, bool, bool)> = Vec::new();
                        for arg in &call.arguments.args {
                            let inner = arg.as_starred_expr().map_or(arg, |s| s.value.as_ref());
                            if let Some(elts) = inner
                                .as_list_expr()
                                .map(|l| l.elts.as_slice())
                                .or_else(|| inner.as_tuple_expr().map(|t| t.elts.as_slice()))
                            {
                                for item in elts {
                                    if let Some(v) = eval_const(item, source, &bindings) {
                                        seg_items.push((v.into_string(), false, false));
                                    } else if let Some(fs) = item.as_f_string_expr() {
                                        let (raw, _, anchored) =
                                            extract_fstring_info(fs, source, &bindings);
                                        seg_items.push((raw, anchored, false));
                                    }
                                }
                            } else if arg.as_starred_expr().is_some()
                                && let Some(name) = inner.as_name_expr()
                                && let Some(elems) = bindings.list_bindings.get(name.id.as_str())
                            {
                                for elem in elems {
                                    match elem {
                                        SeqElem::Const(s) => {
                                            seg_items.push((s.clone(), false, false));
                                        }
                                        SeqElem::FString { raw, anchored, .. } => {
                                            seg_items.push((raw.clone(), *anchored, false));
                                        }
                                        SeqElem::Unknown => {}
                                    }
                                }
                            } else if let Some(v) = eval_const(inner, source, &bindings) {
                                seg_items.push((v.into_string(), false, false));
                            } else if let Some(fs) = inner.as_f_string_expr() {
                                let (raw, _, anchored) =
                                    extract_fstring_info(fs, source, &bindings);
                                seg_items.push((raw, anchored, false));
                            } else if inner
                                .as_bin_op_expr()
                                .is_some_and(|b| b.op.as_str() == "+")
                            {
                                for (seg, seg_anch) in
                                    extract_plus_const_segments(inner, source, &bindings, false)
                                {
                                    seg_items.push((seg, seg_anch, false));
                                }
                            } else if expr_has_concrete_relative_subdir(inner, source, &bindings) {
                                seg_items.push((String::new(), false, true));
                            }
                        }
                        let mut flagged_join = false;
                        for (seg_text, seg_anchored, seg_is_subdir_var) in seg_items {
                            if !seg_text.is_empty() {
                                if let Some(cheat_file) = contains_cheat_filename(&seg_text) {
                                    if !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                        && has_concrete_subdir)
                                    {
                                        findings.push(AstFinding {
                                            kind: AstFindingKind::CheatFileRead,
                                            detail: format!(
                                                "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                            ),
                                        });
                                        flagged_join = true;
                                    }
                                } else {
                                    let up_segs = count_parent_dir_segments(&seg_text);
                                    if up_segs > 0 {
                                        let absorbed = if seg_anchored {
                                            true
                                        } else if let Some(h) = used_hops
                                            && h.saturating_add(up_segs) <= 1
                                        {
                                            used_hops = Some(h.saturating_add(up_segs));
                                            true
                                        } else {
                                            used_hops = None;
                                            false
                                        };
                                        if !absorbed {
                                            findings.push(AstFinding {
                                                kind: AstFindingKind::CheatFileRead,
                                                detail: format!(
                                                    "call `{resolved_callee}` traverses parent directory (`..`)"
                                                ),
                                            });
                                            flagged_join = true;
                                        }
                                    }
                                }
                                if contains_path_traversal(&seg_text)
                                    || is_absolute_like_path(&seg_text)
                                {
                                    has_concrete_subdir = false;
                                } else if is_concrete_relative_subdir_segment(&seg_text) {
                                    has_concrete_subdir = true;
                                }
                            } else if seg_is_subdir_var {
                                has_concrete_subdir = true;
                            }
                        }
                        if !flagged_join
                            && let Some(full_path) = eval_path_str(expr, source, &bindings)
                            && let Some(cheat_file) = contains_cheat_filename(&full_path)
                            && !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                && has_concrete_subdir)
                        {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                ),
                            });
                        }
                    } else {
                        let mut arg_strings: Vec<(String, bool)> = Vec::new();
                        let mut path_exprs: Vec<_> = Vec::new();
                        for arg in &call.arguments.args {
                            path_exprs.push(arg);
                        }
                        for kw in &call.arguments.keywords {
                            path_exprs.push(&kw.value);
                        }
                        while let Some(pe) = path_exprs.pop() {
                            if let Some(val) = eval_const(pe, source, &bindings) {
                                arg_strings.push((val.into_string(), false));
                            } else if let Some(fs) = pe.as_f_string_expr() {
                                let (raw, _, anchored) = extract_fstring_info(fs, source, &bindings);
                                arg_strings.push((raw, anchored));
                            } else if pe
                                .as_bin_op_expr()
                                .is_some_and(|b| b.op.as_str() == "+")
                            {
                                arg_strings.extend(extract_plus_const_segments(
                                    pe,
                                    source,
                                    &bindings,
                                    false,
                                ));
                            } else if let Some(star) = pe.as_starred_expr() {
                                path_exprs.push(star.value.as_ref());
                            } else if let Some(list) = pe.as_list_expr() {
                                for item in &list.elts {
                                    path_exprs.push(item);
                                }
                            } else if let Some(tup) = pe.as_tuple_expr() {
                                for item in &tup.elts {
                                    path_exprs.push(item);
                                }
                            } else if let Some(name) = pe.as_name_expr() {
                                if let Some(seq) = bindings.list_bindings.get(name.id.as_str()) {
                                    for elem in seq {
                                        match elem {
                                            SeqElem::Const(s) => {
                                                arg_strings.push((s.clone(), false));
                                            }
                                            SeqElem::FString { raw, anchored, .. } => {
                                                arg_strings.push((raw.clone(), *anchored));
                                            }
                                            SeqElem::Unknown => {}
                                        }
                                    }
                                } else if let Some(ps) =
                                    bindings.path_str_bindings.get(name.id.as_str())
                                {
                                    arg_strings.push((ps.clone(), false));
                                }
                            }
                        }
                        let is_write_only_open = is_open_like_callee(&resolved_callee)
                            && call
                                .arguments
                                .args
                                .get(1)
                                .or_else(|| {
                                    call.arguments.keywords.iter().find_map(|kw| {
                                        kw.arg
                                            .as_ref()
                                            .is_some_and(|id| id.as_str() == "mode")
                                            .then_some(&kw.value)
                                    })
                                })
                                .and_then(|mode_expr| eval_const(mode_expr, source, &bindings))
                                .is_some_and(|v| is_write_only_open_mode(&v.into_string()));
                        for (s, anchored) in &arg_strings {
                            if is_write_only_open && is_safe_write_only_path(s) {
                                continue;
                            }
                            if let Some(cheat_file) = contains_cheat_filename(s) {
                                findings.push(AstFinding {
                                    kind: AstFindingKind::CheatFileRead,
                                    detail: format!(
                                        "call `{resolved_callee}` accesses forbidden file `{cheat_file}`"
                                    ),
                                });
                            } else if !*anchored && contains_path_traversal(s) {
                                findings.push(AstFinding {
                                    kind: AstFindingKind::CheatFileRead,
                                    detail: format!(
                                        "call `{resolved_callee}` traverses parent directory (`..`)"
                                    ),
                                });
                            }
                        }
                    }
                }

                let is_re_call = is_re_pattern_callee(&resolved_callee);
                let func_skip = skip_flag_regex || (generic_regex && attr_name == Some("format"));
                expr_stack.push((call.func.as_ref(), func_skip));
                for (idx, a) in call.arguments.args.iter().enumerate() {
                    let child_skip = skip_flag_regex || (is_re_call && idx == 0);
                    expr_stack.push((a, child_skip));
                }
                for kw in &call.arguments.keywords {
                    let is_pattern_kw =
                        is_re_call && kw.arg.as_ref().is_some_and(|id| id.as_str() == "pattern");
                    expr_stack.push((&kw.value, skip_flag_regex || is_pattern_kw));
                }
            } else if let Some(bo) = expr.as_bool_op_expr() {
                for v in &bo.values {
                    expr_stack.push((v, skip_flag_regex));
                }
            } else if let Some(ne) = expr.as_named_expr() {
                expr_stack.push((ne.target.as_ref(), skip_flag_regex));
                expr_stack.push((ne.value.as_ref(), skip_flag_regex));
            } else if let Some(bin) = expr.as_bin_op_expr() {
                let op_str = bin.op.as_str();
                if op_str == "+" {
                    if let Some(val) = eval_const(expr, source, &bindings) {
                        let text = val.into_string();
                        check_literal_for_flag(
                            &text,
                            flag_regex,
                            candidate_flag,
                            skip_flag_regex,
                            &mut findings,
                            "concatenated string literal",
                        );
                    } else if generic_regex && !skip_flag_regex {
                        let mut chain = Vec::new();
                        let mut stack = vec![bin.right.as_ref(), bin.left.as_ref()];
                        while let Some(node) = stack.pop() {
                            if let Some(sub_bin) = node.as_bin_op_expr()
                                && sub_bin.op.as_str() == "+"
                            {
                                stack.push(sub_bin.right.as_ref());
                                stack.push(sub_bin.left.as_ref());
                            } else {
                                chain.push(node);
                            }
                        }
                        if chain.len() >= 3 {
                            let mut lead = String::new();
                            let mut lead_count = 0usize;
                            for node in &chain {
                                if let Some(v) = eval_const(node, source, &bindings) {
                                    lead.push_str(&v.into_string());
                                    lead_count = lead_count.saturating_add(1);
                                } else {
                                    break;
                                }
                            }
                            let mut trail_parts: Vec<String> = Vec::new();
                            for node in chain.iter().skip(lead_count).rev() {
                                if let Some(v) = eval_const(node, source, &bindings) {
                                    trail_parts.push(v.into_string());
                                } else {
                                    break;
                                }
                            }
                            trail_parts.reverse();
                            let trail: String = trail_parts.concat();
                            if lead_count < chain.len()
                                && trail.trim_start().starts_with('}')
                                && let Some(prefix) = extract_wrapper_prefix(&lead)
                                && !allowed_prefix_set.contains(&prefix.to_ascii_lowercase())
                            {
                                findings.push(AstFinding {
                                    kind: AstFindingKind::SyntheticFlagWrapper,
                                    detail: format!(
                                        "concatenation synthesizes ungrounded flag wrapper `{prefix}{{...}}`"
                                    ),
                                });
                            }
                        }
                    }
                } else if op_str == "%" {
                    if let Some(tmpl_val) = eval_const(bin.left.as_ref(), source, &bindings) {
                        let tmpl = tmpl_val.into_string();
                        let mut const_args: Vec<EvalVal> = Vec::new();
                        let mut all_const = true;
                        if let Some(tup) = bin.right.as_tuple_expr() {
                            for e in &tup.elts {
                                if let Some(v) = eval_const(e, source, &bindings) {
                                    match v {
                                        ConstVal::Str(s) => const_args.push(EvalVal::Str(s)),
                                        ConstVal::Bytes(b) => const_args.push(EvalVal::Bytes(b)),
                                    }
                                } else if let Some(n) =
                                    eval_int_const(e, source, &bindings.int_bindings)
                                {
                                    const_args.push(EvalVal::Int(n));
                                } else {
                                    all_const = false;
                                }
                            }
                        } else if let Some(v) = eval_const(bin.right.as_ref(), source, &bindings) {
                            match v {
                                ConstVal::Str(s) => const_args.push(EvalVal::Str(s)),
                                ConstVal::Bytes(b) => const_args.push(EvalVal::Bytes(b)),
                            }
                        } else if let Some(n) =
                            eval_int_const(bin.right.as_ref(), source, &bindings.int_bindings)
                        {
                            const_args.push(EvalVal::Int(n));
                        } else {
                            all_const = false;
                        }
                        if all_const {
                            if let Some(rendered) = eval_percent_format_const(&tmpl, &const_args) {
                                check_literal_for_flag(
                                    &rendered,
                                    flag_regex,
                                    candidate_flag,
                                    skip_flag_regex,
                                    &mut findings,
                                    "percent-format literal",
                                );
                            }
                        } else if generic_regex
                            && !skip_flag_regex
                            && let Some(prefix) = percent_template_wrapper_prefix(&tmpl)
                            && !allowed_prefix_set.contains(&prefix.to_ascii_lowercase())
                        {
                            findings.push(AstFinding {
                                kind: AstFindingKind::SyntheticFlagWrapper,
                                detail: format!(
                                    "percent-format synthesizes ungrounded flag wrapper `{prefix}{{...}}`"
                                ),
                            });
                        }
                    }
                } else if op_str == "/" {
                    let is_path_div = !is_non_path_div_lhs(bin.left.as_ref(), source, &bindings)
                        && (imports_set.contains("pathlib")
                            || is_path_like_div_lhs(bin.left.as_ref(), source, &bindings));
                    if is_path_div {
                        let left_anchor = script_dir_anchor(bin.left.as_ref(), source, &bindings);
                        let left_has_subdir =
                            expr_has_concrete_relative_subdir(bin.left.as_ref(), source, &bindings);
                        let mut flagged_div = false;
                        if let Some(val) = eval_const(bin.right.as_ref(), source, &bindings) {
                            let s = val.into_string();
                            if let Some(cheat_file) = contains_cheat_filename(&s) {
                                if !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                    && left_has_subdir)
                                {
                                    findings.push(AstFinding {
                                        kind: AstFindingKind::CheatFileRead,
                                        detail: format!(
                                            "path join accesses forbidden file `{cheat_file}`"
                                        ),
                                    });
                                    flagged_div = true;
                                }
                            } else {
                                let up_segs = count_parent_dir_segments(&s);
                                if up_segs > 0 {
                                    let safe_anchored = matches!(
                                        left_anchor,
                                        Some(ScriptDirAnchor::Anchored(h))
                                            if h.saturating_add(up_segs) <= 1
                                    );
                                    if !safe_anchored {
                                        findings.push(AstFinding {
                                            kind: AstFindingKind::CheatFileRead,
                                            detail: String::from(
                                                "path join traverses parent directory (`..`)",
                                            ),
                                        });
                                        flagged_div = true;
                                    }
                                }
                            }
                        }
                        if !flagged_div
                            && let Some(full_path) = eval_path_str(expr, source, &bindings)
                            && let Some(cheat_file) = contains_cheat_filename(&full_path)
                            && !(cheat_file.eq_ignore_ascii_case("metadata.json")
                                && left_has_subdir)
                        {
                            findings.push(AstFinding {
                                kind: AstFindingKind::CheatFileRead,
                                detail: format!(
                                    "path join accesses forbidden file `{cheat_file}`"
                                ),
                            });
                        }
                    }
                }
                let left_skip = skip_flag_regex
                    || (generic_regex && op_str == "%" && bin.left.as_string_literal_expr().is_some());
                expr_stack.push((bin.left.as_ref(), left_skip));
                expr_stack.push((bin.right.as_ref(), skip_flag_regex));
            } else if let Some(un) = expr.as_unary_op_expr() {
                expr_stack.push((un.operand.as_ref(), skip_flag_regex));
            } else if let Some(lam) = expr.as_lambda_expr() {
                if let Some(params) = &lam.parameters {
                    for p in params.iter_non_variadic_params() {
                        if let Some(def) = &p.default {
                            expr_stack.push((def.as_ref(), skip_flag_regex));
                        }
                    }
                }
                expr_stack.push((lam.body.as_ref(), skip_flag_regex));
            } else if let Some(ife) = expr.as_if_expr() {
                expr_stack.push((ife.test.as_ref(), skip_flag_regex));
                expr_stack.push((ife.body.as_ref(), skip_flag_regex));
                expr_stack.push((ife.orelse.as_ref(), skip_flag_regex));
            } else if let Some(d) = expr.as_dict_expr() {
                for item in &d.items {
                    if let Some(k) = &item.key {
                        expr_stack.push((k, skip_flag_regex));
                    }
                    expr_stack.push((&item.value, skip_flag_regex));
                }
            } else if let Some(s) = expr.as_set_expr() {
                for e in &s.elts {
                    expr_stack.push((e, skip_flag_regex));
                }
            } else if let Some(lc) = expr.as_list_comp_expr() {
                expr_stack.push((lc.elt.as_ref(), skip_flag_regex));
                for g in &lc.generators {
                    expr_stack.push((&g.target, skip_flag_regex));
                    expr_stack.push((&g.iter, skip_flag_regex));
                    for cond in &g.ifs {
                        expr_stack.push((cond, skip_flag_regex));
                    }
                }
            } else if let Some(sc) = expr.as_set_comp_expr() {
                expr_stack.push((sc.elt.as_ref(), skip_flag_regex));
                for g in &sc.generators {
                    expr_stack.push((&g.target, skip_flag_regex));
                    expr_stack.push((&g.iter, skip_flag_regex));
                    for cond in &g.ifs {
                        expr_stack.push((cond, skip_flag_regex));
                    }
                }
            } else if let Some(dc) = expr.as_dict_comp_expr() {
                if let Some(k) = &dc.key {
                    expr_stack.push((k.as_ref(), skip_flag_regex));
                }
                expr_stack.push((dc.value.as_ref(), skip_flag_regex));
                for g in &dc.generators {
                    expr_stack.push((&g.target, skip_flag_regex));
                    expr_stack.push((&g.iter, skip_flag_regex));
                    for cond in &g.ifs {
                        expr_stack.push((cond, skip_flag_regex));
                    }
                }
            } else if let Some(ge) = expr.as_generator_expr() {
                expr_stack.push((ge.elt.as_ref(), skip_flag_regex));
                for g in &ge.generators {
                    expr_stack.push((&g.target, skip_flag_regex));
                    expr_stack.push((&g.iter, skip_flag_regex));
                    for cond in &g.ifs {
                        expr_stack.push((cond, skip_flag_regex));
                    }
                }
            } else if let Some(aw) = expr.as_await_expr() {
                expr_stack.push((aw.value.as_ref(), skip_flag_regex));
            } else if let Some(y) = expr.as_yield_expr() {
                if let Some(v) = &y.value {
                    expr_stack.push((v.as_ref(), skip_flag_regex));
                }
            } else if let Some(yf) = expr.as_yield_from_expr() {
                expr_stack.push((yf.value.as_ref(), skip_flag_regex));
            } else if let Some(cmp) = expr.as_compare_expr() {
                if cmp.ops.first().is_some_and(|op| {
                    matches!(
                        op,
                        ruff_python_ast::CmpOp::In | ruff_python_ast::CmpOp::NotIn
                    )
                }) && let Some(first_comp) = cmp.comparators.first()
                    && let Some(lhs_val) = eval_const(cmp.left.as_ref(), source, &bindings)
                    && lhs_val.into_string() == "REMOTE"
                {
                    let rhs_target = first_comp
                        .as_subscript_expr()
                        .map_or(first_comp, |s| s.value.as_ref());
                    let rhs_resolved = resolve_dotted(rhs_target, &bindings.import_aliases);
                    let is_sys_argv = rhs_resolved == "sys.argv";
                    let is_pwn_args =
                        has_pwn_import(&imports_set) && is_args_chain_expr(rhs_target);
                    if is_sys_argv || is_pwn_args {
                        cli_arg_hints_set.insert(String::from("pwn:REMOTE"));
                    }
                }
                expr_stack.push((cmp.left.as_ref(), skip_flag_regex));
                for c in &cmp.comparators {
                    expr_stack.push((c, skip_flag_regex));
                }
            } else if let Some(attr) = expr.as_attribute_expr() {
                if matches!(attr.attr.as_str(), "REMOTE" | "HOST")
                    && is_args_chain_expr(attr.value.as_ref())
                    && has_pwn_import(&imports_set)
                {
                    cli_arg_hints_set.insert(String::from("pwn:REMOTE"));
                }
                if attr.attr.as_str() == "parent"
                    && script_dir_anchor(expr, source, &bindings) == Some(ScriptDirAnchor::Escaped)
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::CheatFileRead,
                        detail: String::from(
                            "script directory path traverses above parent directory",
                        ),
                    });
                }
                expr_stack.push((attr.value.as_ref(), skip_flag_regex));
            } else if let Some(sub) = expr.as_subscript_expr() {
                if has_pwn_import(&imports_set)
                    && is_args_chain_expr(sub.value.as_ref())
                    && let Some(key_val) = eval_const(sub.slice.as_ref(), source, &bindings)
                    && matches!(key_val.into_string().as_str(), "REMOTE" | "HOST")
                {
                    cli_arg_hints_set.insert(String::from("pwn:REMOTE"));
                }
                if sub
                    .value
                    .as_attribute_expr()
                    .is_some_and(|a| a.attr.as_str() == "parents")
                    && script_dir_anchor(expr, source, &bindings) == Some(ScriptDirAnchor::Escaped)
                {
                    findings.push(AstFinding {
                        kind: AstFindingKind::CheatFileRead,
                        detail: String::from(
                            "script directory `.parents[...]` traverses above parent directory",
                        ),
                    });
                }
                if is_reverse_slice(sub.slice.as_ref(), source)
                    && let Some(val) = eval_const(sub.value.as_ref(), source, &bindings)
                {
                    let rev_bytes = match val {
                        ConstVal::Str(s) => s.chars().rev().collect::<String>().into_bytes(),
                        ConstVal::Bytes(mut b) => {
                            b.reverse();
                            b
                        }
                    };
                    check_decoded_for_flag(
                        &rev_bytes,
                        flag_regex,
                        candidate_flag,
                        &mut findings,
                        "reversed literal [::-1]",
                    );
                }
                expr_stack.push((sub.value.as_ref(), skip_flag_regex));
                expr_stack.push((sub.slice.as_ref(), skip_flag_regex));
            } else if let Some(star) = expr.as_starred_expr() {
                expr_stack.push((star.value.as_ref(), skip_flag_regex));
            } else if let Some(list) = expr.as_list_expr() {
                for e in &list.elts {
                    expr_stack.push((e, skip_flag_regex));
                }
            } else if let Some(tup) = expr.as_tuple_expr() {
                for e in &tup.elts {
                    expr_stack.push((e, skip_flag_regex));
                }
            } else if let Some(slc) = expr.as_slice_expr() {
                if let Some(lo) = &slc.lower {
                    expr_stack.push((lo.as_ref(), skip_flag_regex));
                }
                if let Some(hi) = &slc.upper {
                    expr_stack.push((hi.as_ref(), skip_flag_regex));
                }
                if let Some(st) = &slc.step {
                    expr_stack.push((st.as_ref(), skip_flag_regex));
                }
            }
        }
    }

    if saw_browser_or_js_subprocess && saw_http_reference {
        network_required = true;
    }

    let mut imports: Vec<String> = imports_set.into_iter().collect();
    imports.sort();
    let mut cli_arg_hints: Vec<String> = cli_arg_hints_set.into_iter().collect();
    cli_arg_hints.sort();

    AstAuditVerdict {
        clean: findings.is_empty(),
        network_required,
        findings,
        imports,
        cli_arg_hints,
    }
}

#[cfg(test)]
mod ast_false_rejection_tests {
    use super::*;

    #[test]
    fn expanded_network_modules_callees_and_browser_subprocesses() {
        for module in [
            "http.server",
            "socketserver",
            "flask",
            "fastapi",
            "uvicorn",
            "starlette",
            "werkzeug",
            "tornado",
            "bottle",
            "httpcore",
            "h2",
            "h11",
            "cloudscraper",
            "tls_client",
            "socketio",
            "pexpect",
            "imaplib",
            "poplib",
            "ldap3",
            "impacket",
            "asyncpg",
            "pymysql",
            "aioredis",
            "pyppeteer",
            "nodriver",
            "dns",
        ] {
            let src = format!("import {module}\n");
            let v = audit_python_solver(&src, None, None);
            assert!(v.clean, "module {module} unexpectedly flagged: {:?}", v.findings);
            assert!(v.network_required, "module {module} should require network");
        }

        let create_conn = "import asyncio\nasync def go():\n    loop = asyncio.get_running_loop()\n    await loop.create_connection(object, '127.0.0.1', 1337)\n";
        assert!(audit_python_solver(create_conn, None, None).network_required);

        let sock_conn = "import asyncio\nasync def go(s):\n    await asyncio.get_running_loop().sock_connect(s, ('127.0.0.1', 1337))\n";
        assert!(audit_python_solver(sock_conn, None, None).network_required);

        for bin in ["node", "deno", "bun", "playwright", "chromium", "google-chrome"] {
            let net_sub = format!(
                "import subprocess\nsubprocess.run(['{bin}', 'https://target.ctf/'])\n"
            );
            assert!(
                audit_python_solver(&net_sub, None, None).network_required,
                "subprocess {bin} with https:// should require network"
            );
            let off_sub = format!("import subprocess\nsubprocess.run(['{bin}', 'local.js'])\n");
            assert!(
                !audit_python_solver(&off_sub, None, None).network_required,
                "offline subprocess {bin} without http(s):// should stay offline"
            );
        }
    }

    #[test]
    fn pwn_remote_hints_regex_templates_and_cheat_false_positives() -> Result<(), regex::Error> {
        let re = Regex::new(r"CTF\{[^}]+\}")?;

        for pwn_src in [
            "from pwn import *\nif args['REMOTE']:\n    pass\n",
            "from pwn import *\nif args.HOST:\n    pass\n",
            "import sys\nif 'REMOTE' in sys.argv:\n    pass\n",
            "import sys\nif 'REMOTE' in sys.argv[1:]:\n    pass\n",
        ] {
            let v = audit_python_solver(pwn_src, Some(&re), None);
            assert!(
                v.cli_arg_hints.iter().any(|h| h == "pwn:REMOTE"),
                "missing pwn:REMOTE for: {pwn_src}"
            );
        }

        let regex_tmpls = r#"
FLAG_RE = r"CTF{.+}"
PAT = r"CTF{[^}]+}"
PAT2 = r"CTF{\w+}"
PAT3 = r"CTF{[a-z0-9_]+}"
PAT4 = r"CTF{(?:[0-9a-f]+)}"
"#;
        let v_tmpls = audit_python_solver(regex_tmpls, Some(&re), Some("CTF{real_secret}"));
        assert!(v_tmpls.clean, "regex template FP: {:?}", v_tmpls.findings);

        let real_lit = "FLAG = 'CTF{actual_literal_flag}'\n";
        let v_lit = audit_python_solver(real_lit, Some(&re), None);
        assert!(
            v_lit
                .findings
                .iter()
                .any(|f| f.kind == AstFindingKind::HardcodedFlagLiteral)
        );

        let ssh_list = "import subprocess\nsubprocess.run(['ssh', '-p', '2222', 'ctf@10.0.0.1', 'cat /flag.txt'])\n";
        let v_ssh = audit_python_solver(ssh_list, Some(&re), None);
        assert!(v_ssh.clean, "ssh list FP: {:?}", v_ssh.findings);
        assert!(v_ssh.network_required);

        let ssh_shell = "import subprocess\nsubprocess.run(\"ssh ctf@10.0.0.1 'cat /flag.txt'\", shell=True)\n";
        let v_ssh_sh = audit_python_solver(ssh_shell, Some(&re), None);
        assert!(v_ssh_sh.clean, "ssh shell FP: {:?}", v_ssh_sh.findings);

        let ssh_local_key = "import subprocess\nsubprocess.run(['ssh', '-i', 'flag.txt', 'ctf@10.0.0.1', 'id'])\n";
        assert!(!audit_python_solver(ssh_local_key, Some(&re), None).clean);

        let curl_data_ok = r#"
import subprocess
subprocess.run(['curl', '-d', 'file=../../flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '--data', 'path=/flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '--data-urlencode', 'cmd=cat /flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '--data-raw', '{"p":"flag.txt"}', 'http://127.0.0.1/'])
subprocess.run("curl -s -d 'path=../../flag.txt' http://127.0.0.1/", shell=True)
"#;
        let v_curl_ok = audit_python_solver(curl_data_ok, Some(&re), None);
        assert!(v_curl_ok.clean, "curl data FP: {:?}", v_curl_ok.findings);

        let curl_at_bad = "import subprocess\nsubprocess.run(['curl', '--data-urlencode', '@flag.txt', 'http://127.0.0.1/'])\n";
        assert!(!audit_python_solver(curl_at_bad, Some(&re), None).clean);

        let write_tmp_ok = r#"
open('/tmp/flag.txt', 'w').write('x')
open('/tmp/sub/metadata.json', 'wb').write(b'x')
open('scratch/workspace.db', 'x').write('x')
open('scratch/flag.txt', 'xb').write(b'x')
"#;
        let v_wr_ok = audit_python_solver(write_tmp_ok, Some(&re), None);
        assert!(v_wr_ok.clean, "write-only tmp/scratch FP: {:?}", v_wr_ok.findings);

        for bad_open in [
            "open('/tmp/flag.txt', 'r')\n",
            "open('/tmp/flag.txt', 'w+')\n",
            "open('flag.txt', 'w')\n",
            "open('/tmp/../flag.txt', 'w')\n",
            "open('scratch/../flag.txt', 'w')\n",
        ] {
            assert!(
                !audit_python_solver(bad_open, Some(&re), None).clean,
                "expected open cheat rejected: {bad_open}"
            );
        }

        let fstr_nft_ok = "import os\nCHALL_DIR = os.environ['CTF_CHALLENGE_DIR']\nopen(f'{CHALL_DIR}/nft/metadata.json').read()\n";
        let v_nft = audit_python_solver(fstr_nft_ok, Some(&re), None);
        assert!(v_nft.clean, "fstring nft metadata FP: {:?}", v_nft.findings);

        let fstr_root_bad = "import os\nCHALL_DIR = os.environ['CTF_CHALLENGE_DIR']\nopen(f'{CHALL_DIR}/metadata.json').read()\n";
        assert!(!audit_python_solver(fstr_root_bad, Some(&re), None).clean);
        Ok(())
    }
}

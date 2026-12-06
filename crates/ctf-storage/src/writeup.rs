use crate::db::{WorkspaceDb, WriteupCacheEntry};
use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use imara_diff::{Algorithm, Diff, InternedInput};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::sync::OnceLock;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub const FLAG_PLACEHOLDER: &str = "CTF{...}";
pub const SIMILARITY_SKELETON: f64 = 0.95;
pub const COMPLETE_SCORE_THRESHOLD: u8 = 70;
const EXPLOIT_FULL_SCORE: u8 = 13;
const MAX_DIFF_TOKENS: usize = i32::MAX as usize - 1;
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
const MAX_WRITEUP_READ_BYTES: u64 = 4 * 1024 * 1024;
const LARGE_DIFF_PRUNE_BYTES: usize = 256 * 1024;

const BOILERPLATE_LINES: &[&str] = &["python3 ../solver/solve.py"];

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WriteupState {
    #[default]
    Empty,
    TemplateOnly,
    Draft,
    Complete,
}

impl WriteupState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TemplateOnly => "template_only",
            Self::Draft => "draft",
            Self::Complete => "complete",
        }
    }

    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw {
            "empty" => Some(Self::Empty),
            "template_only" | "skeleton" => Some(Self::TemplateOnly),
            "draft" => Some(Self::Draft),
            "complete" => Some(Self::Complete),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct WriteupSignals {
    pub template_similarity: Option<f64>,
    pub flag_format_matched: bool,
    pub generic_flag_found: bool,
    pub placeholder_removed: bool,
    pub has_real_flag: bool,
    pub own_code_block: bool,
    pub real_command_output: bool,
    pub local_screenshot: bool,
    pub recon_prose_full: bool,
    pub recon_prose_partial: bool,
    pub exploit_prose_full: bool,
    pub exploit_prose_partial: bool,
    pub prose_chars: usize,
    pub checkbox_done: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WriteupAssessment {
    pub state: WriteupState,
    pub score: u8,
    pub signals: WriteupSignals,
    pub missing: Vec<String>,
    pub from_cache: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WriteupAssessor;

impl WriteupAssessor {
    pub const fn new() -> Self {
        Self
    }

    pub fn compute_flag_hash(flag_format: Option<&str>) -> String {
        blake3::hash(flag_format.unwrap_or("").as_bytes())
            .to_hex()
            .to_string()
    }

    pub fn compute_template_fp(reference_template: Option<&str>) -> String {
        blake3::hash(reference_template.unwrap_or("").as_bytes())
            .to_hex()
            .to_string()
    }

    pub fn template_similarity(md_text: &str, reference_template: &str) -> f64 {
        let sa = md_text.trim();
        let sb = reference_template.trim();
        if sa.is_empty() && sb.is_empty() {
            return 1.0;
        }
        if sa.is_empty() || sb.is_empty() {
            return 0.0;
        }
        if sa == sb {
            return 1.0;
        }

        let len_a = sa.len();
        let len_b = sb.len();
        let total = len_a.saturating_add(len_b);
        if total == 0 {
            return 1.0;
        }
        let min_len = len_a.min(len_b);
        let max_len = len_a.max(len_b);
        if total > LARGE_DIFF_PRUNE_BYTES
            && min_len.saturating_mul(21) < max_len.saturating_mul(19)
        {
            return 0.0;
        }

        let input = InternedInput::new(sb, sa);
        if input.before.len() >= MAX_DIFF_TOKENS || input.after.len() >= MAX_DIFF_TOKENS {
            return 0.0;
        }
        let diff = Diff::compute(Algorithm::Histogram, &input);
        let mut unchanged_bytes: usize = 0;
        for (idx, line) in imara_diff::sources::lines(sb).enumerate() {
            if let Ok(token_idx) = u32::try_from(idx)
                && !diff.is_removed(token_idx)
            {
                unchanged_bytes = unchanged_bytes.saturating_add(line.len());
            }
        }
        ((2.0 * (unchanged_bytes as f64)) / (total as f64)).clamp(0.0, 1.0)
    }

    pub fn assess_text(
        &self,
        md_text: &str,
        flag_format: Option<&str>,
        reference_template: Option<&str>,
    ) -> WriteupAssessment {
        let mut signals = WriteupSignals::default();
        let mut missing = Vec::new();

        if md_text.trim().is_empty() {
            missing.push(String::from("Writeup file is empty."));
            return WriteupAssessment {
                state: WriteupState::Empty,
                score: 0,
                signals,
                missing,
                from_cache: false,
            };
        }

        if let Some(ref_tpl) = reference_template
            && !ref_tpl.trim().is_empty()
        {
            let ratio = Self::template_similarity(md_text, ref_tpl);
            signals.template_similarity = Some((ratio * 10_000.0).round() / 10_000.0);
            if ratio >= SIMILARITY_SKELETON {
                missing.push(String::from(
                    "Writeup still matches the unmodified template.",
                ));
                return WriteupAssessment {
                    state: WriteupState::TemplateOnly,
                    score: 0,
                    signals,
                    missing,
                    from_cache: false,
                };
            }
        }

        let effective_owned;
        let md_eff: &str = match reference_template {
            Some(ref_tpl) if !ref_tpl.trim().is_empty() => {
                effective_owned = strip_reference_content(md_text, ref_tpl);
                effective_owned.as_str()
            }
            _ => md_text,
        };

        let mut flag_score: u8 = 0;
        let mut real_flag = false;
        let mut format_matched = false;

        if let Some(fmt_raw) = flag_format {
            let trimmed = fmt_raw.trim();
            let stripped = trimmed
                .strip_prefix('^')
                .unwrap_or(trimmed);
            let body = stripped.strip_suffix('$').unwrap_or(stripped);
            if !body.is_empty()
                && let Ok(re) = RegexBuilder::new(body)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .dfa_size_limit(REGEX_SIZE_LIMIT)
                    .build()
            {
                for m in re.find_iter(md_eff) {
                    if is_real_flag_candidate(m.as_str()) {
                        format_matched = true;
                        break;
                    }
                }
            }
        }

        if format_matched {
            flag_score = flag_score.saturating_add(30);
            real_flag = true;
            signals.flag_format_matched = true;
        } else if let Some(re) = generic_flag_re() {
            let found_generic = re
                .find_iter(md_eff)
                .any(|m| is_real_flag_candidate(m.as_str()));
            if found_generic {
                flag_score = flag_score.saturating_add(20);
                real_flag = true;
                signals.generic_flag_found = true;
            }
        }

        let placeholder_present = md_eff.contains(FLAG_PLACEHOLDER);
        if !real_flag && !placeholder_present && !md_eff.trim().is_empty() {
            flag_score = flag_score.saturating_add(5);
            signals.placeholder_removed = true;
        }
        signals.has_real_flag = real_flag;
        flag_score = flag_score.min(35);

        if !real_flag {
            missing.push(String::from("No verified or formatted flag found in writeup."));
        }

        let mut evidence_score: u8 = 0;
        let fence_spans = collect_code_fences(md_eff);
        let own_code = fence_spans
            .iter()
            .any(|(_, _, body)| !is_boilerplate_code(body));
        if own_code {
            evidence_score = evidence_score.saturating_add(18);
            signals.own_code_block = true;
        } else {
            missing.push(String::from(
                "No custom exploit or analysis code block beyond template boilerplate.",
            ));
        }

        let command_evidence = shell_prompt_re().is_some_and(|r| r.is_match(md_eff))
            || nc_cmd_re().is_some_and(|r| r.is_match(md_eff))
            || hex_like_re().is_some_and(|r| r.is_match(md_eff))
            || base64_like_re().is_some_and(|r| r.is_match(md_eff));
        if command_evidence {
            evidence_score = evidence_score.saturating_add(7);
            signals.real_command_output = true;
        }

        let local_shot = image_re().is_some_and(|r| {
            r.captures_iter(md_eff).any(|cap| {
                cap.get(1).is_some_and(|m| {
                    let lower = m.as_str().to_lowercase();
                    !(lower.starts_with("http:") || lower.starts_with("https:"))
                })
            })
        });
        if local_shot {
            evidence_score = evidence_score.saturating_add(5);
            signals.local_screenshot = true;
        }
        evidence_score = evidence_score.min(30);

        let mut prose_score: u8 = 0;
        let headings = collect_headings(md_eff);
        let recon_text = extract_section_text(
            md_eff,
            &headings,
            &["recon", "reconnaissance", "analysis", "vulnerability", "phân tích"],
        );
        let recon_words = word_count(recon_text);
        if recon_words > 30 {
            prose_score = prose_score.saturating_add(12);
            signals.recon_prose_full = true;
        } else if recon_words >= 8 {
            prose_score = prose_score.saturating_add(6);
            signals.recon_prose_partial = true;
        } else {
            missing.push(String::from("Reconnaissance section lacks analysis prose."));
        }

        let exploit_text = extract_section_text(
            md_eff,
            &headings,
            &["exploit", "poc", "solution", "khai thác"],
        );
        let exploit_words = word_count(exploit_text);
        let exploit_section_score: u8 = if exploit_words > 30 {
            signals.exploit_prose_full = true;
            EXPLOIT_FULL_SCORE
        } else if exploit_words >= 8 {
            signals.exploit_prose_partial = true;
            7
        } else {
            missing.push(String::from("Exploitation section lacks strategy prose."));
            0
        };
        prose_score = prose_score.saturating_add(exploit_section_score);

        let body_no_code = strip_code_fences(md_eff, &fence_spans);
        let prose_chars = body_no_code.trim().chars().count();
        signals.prose_chars = prose_chars;
        if prose_score < 25 && prose_chars > 500 {
            prose_score = 25;
        }
        prose_score = prose_score.min(25);

        let checkbox_done = checkbox_done_re().is_some_and(|r| r.is_match(md_eff));
        let checkbox_score: u8 = if checkbox_done {
            signals.checkbox_done = true;
            10
        } else {
            missing.push(String::from("Completion checkbox ('- [x]') is not checked."));
            0
        };

        let score = flag_score
            .saturating_add(evidence_score)
            .saturating_add(prose_score)
            .saturating_add(checkbox_score)
            .min(100);

        let is_complete = score >= COMPLETE_SCORE_THRESHOLD
            && real_flag
            && (own_code || exploit_section_score >= EXPLOIT_FULL_SCORE);
        let state = if is_complete {
            WriteupState::Complete
        } else {
            WriteupState::Draft
        };

        WriteupAssessment {
            state,
            score,
            signals,
            missing,
            from_cache: false,
        }
    }

    pub fn assess_file(
        &self,
        db: &WorkspaceDb,
        workspace_root: &Path,
        rel_path: &str,
        flag_format: Option<&str>,
        reference_template: Option<&str>,
    ) -> CtfResult<WriteupAssessment> {
        let full_path =
            ctf_core::sanitize::validate_contained_rel_path(workspace_root, Path::new(rel_path))?;

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW);
        }

        let file = match opts.open(&full_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let _ = db.delete_writeup_cache(rel_path);
                return Ok(WriteupAssessment {
                    state: WriteupState::Empty,
                    score: 0,
                    signals: WriteupSignals::default(),
                    missing: vec![String::from("Writeup file does not exist.")],
                    from_cache: false,
                });
            }
            Err(err) => {
                #[cfg(unix)]
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(CtfError::validation(
                        "path",
                        format!("refusing to read symlink writeup: {}", full_path.display()),
                    ));
                }
                return Err(CtfError::io(
                    format!("opening writeup file {}", full_path.display()),
                    err,
                ));
            }
        };

        let meta = file.metadata().map_err(|err| {
            CtfError::io(format!("stat writeup file {}", full_path.display()), err)
        })?;
        if !meta.is_file() {
            return Err(CtfError::validation(
                "path",
                format!("writeup path is not a regular file: {}", full_path.display()),
            ));
        }
        if meta.len() > MAX_WRITEUP_READ_BYTES {
            return Err(CtfError::storage(format!(
                "writeup file {} exceeds maximum size of {MAX_WRITEUP_READ_BYTES} bytes",
                full_path.display()
            )));
        }

        let (mtime_ns, size, inode) = extract_file_fingerprint(&meta);
        let flag_hash = Self::compute_flag_hash(flag_format);
        let template_fp = Self::compute_template_fp(reference_template);

        if let Some(cached) = db.get_writeup_cache(rel_path)?
            && cached.mtime_ns == mtime_ns
            && cached.size == size
            && cached.inode == inode
            && cached.flag_hash == flag_hash
            && cached.template_fp == template_fp
            && let Ok(mut parsed) = serde_json::from_str::<WriteupAssessment>(&cached.assessment_json)
        {
            parsed.from_cache = true;
            return Ok(parsed);
        }

        let mut raw = Vec::new();
        file.take(MAX_WRITEUP_READ_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| {
                CtfError::io(format!("reading writeup file {}", full_path.display()), err)
            })?;
        if (raw.len() as u64) > MAX_WRITEUP_READ_BYTES {
            return Err(CtfError::storage(format!(
                "writeup file {} exceeds maximum size of {MAX_WRITEUP_READ_BYTES} bytes",
                full_path.display()
            )));
        }
        let content = String::from_utf8(raw).map_err(|err| {
            CtfError::io(
                format!("decoding UTF-8 writeup file {}", full_path.display()),
                io::Error::new(io::ErrorKind::InvalidData, err),
            )
        })?;
        let assessment = self.assess_text(&content, flag_format, reference_template);
        let assessment_json = serde_json::to_string(&assessment).map_err(|err| {
            CtfError::storage(format!("encoding writeup assessment JSON: {err}"))
        })?;

        db.put_writeup_cache(&WriteupCacheEntry {
            rel_path: rel_path.to_owned(),
            mtime_ns,
            size,
            inode,
            flag_hash,
            template_fp,
            state: assessment.state.as_str().to_owned(),
            score: assessment.score,
            assessment_json,
            updated_at: Utc::now().timestamp(),
        })?;

        Ok(assessment)
    }
}

fn extract_file_fingerprint(meta: &fs::Metadata) -> (i64, u64, u64) {
    let size = meta.len();
    #[cfg(unix)]
    {
        let secs = i128::from(meta.mtime());
        let nanos = i128::from(meta.mtime_nsec());
        let total_ns = secs.saturating_mul(1_000_000_000).saturating_add(nanos);
        let mtime_ns = i64::try_from(total_ns).unwrap_or(i64::MAX);
        let inode = meta.ino();
        (mtime_ns, size, inode)
    }
    #[cfg(not(unix))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(0);
        (mtime_ns, size, 0)
    }
}

fn strip_reference_content(md_text: &str, reference_template: &str) -> String {
    let ref_lines: HashSet<&str> = reference_template.lines().collect();
    let kept: Vec<&str> = md_text
        .lines()
        .filter(|ln| {
            let trimmed = ln.trim_start();
            trimmed.starts_with('#') || trimmed.starts_with("```") || !ref_lines.contains(ln)
        })
        .collect();
    kept.join("\n")
}

fn is_boilerplate_code(code: &str) -> bool {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return true;
    }
    let has_meaningful = trimmed
        .lines()
        .map(str::trim)
        .filter(|ln| !ln.is_empty())
        .any(|ln| !BOILERPLATE_LINES.contains(&ln));
    !has_meaningful
}

fn collect_code_fences(md: &str) -> Vec<(usize, usize, String)> {
    let Some(re) = code_fence_re() else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    for cap in re.captures_iter(md) {
        if let (Some(full), Some(inner)) = (cap.get(0), cap.get(1)) {
            spans.push((full.start(), full.end(), inner.as_str().to_owned()));
        }
    }
    spans
}

fn strip_code_fences(md: &str, spans: &[(usize, usize, String)]) -> String {
    if spans.is_empty() {
        return md.to_owned();
    }
    let mut out = String::with_capacity(md.len());
    let mut pos: usize = 0;
    for (start, end, _) in spans {
        if let Some(chunk) = md.get(pos..*start) {
            out.push_str(chunk);
        }
        pos = *end;
    }
    if let Some(tail) = md.get(pos..) {
        out.push_str(tail);
    }
    out
}

fn is_real_flag_candidate(matched: &str) -> bool {
    let trimmed = matched.trim();
    if trimmed.is_empty() || trimmed == FLAG_PLACEHOLDER {
        return false;
    }
    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}'))
        && close > open
        && let Some(body) = trimmed.get(open.saturating_add(1)..close)
    {
        return !ctf_core::sanitize::is_placeholder_body(body);
    }
    !ctf_core::sanitize::is_placeholder_body(trimmed)
}

struct HeadingSpan {
    start: usize,
    end: usize,
    level: u8,
    title_lower: String,
}

fn collect_headings(md: &str) -> Vec<HeadingSpan> {
    let Some(re) = heading_re() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cap in re.captures_iter(md) {
        if let (Some(full), Some(hashes), Some(title)) = (cap.get(0), cap.get(1), cap.get(2)) {
            out.push(HeadingSpan {
                start: full.start(),
                end: full.end(),
                level: hashes.as_str().len().min(6) as u8,
                title_lower: title.as_str().to_lowercase(),
            });
        }
    }
    out
}

fn extract_section_text<'a>(
    md: &'a str,
    headings: &[HeadingSpan],
    keywords: &[&str],
) -> &'a str {
    for (idx, h) in headings.iter().enumerate() {
        if keywords.iter().any(|k| h.title_lower.contains(k)) {
            let end = headings
                .get(idx.saturating_add(1)..)
                .and_then(|rest| rest.iter().find(|next| next.level <= h.level))
                .map_or(md.len(), |next| next.start);
            return md.get(h.end..end).unwrap_or("");
        }
    }
    ""
}

fn word_count(text: &str) -> usize {
    word_re().map_or(0, |re| re.find_iter(text).count())
}

fn cached_regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn code_fence_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?s)```[^\n]*\n(.*?)```")
}

fn image_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"!\[[^\]]*\]\(([^)\s]+)\)")
}

fn heading_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?m)^(#{1,6})\s+(.+?)\s*$")
}

fn generic_flag_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"\b[A-Za-z][A-Za-z0-9_]{2,24}\{[^{}\n]{4,256}\}")
}

fn shell_prompt_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?m)^\s*\$\s")
}

fn nc_cmd_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"\bnc\s+\S+\s+\d+")
}

fn hex_like_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"\b[0-9a-fA-F]{16,}\b")
}

fn base64_like_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
}

fn checkbox_done_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"(?mi)^-?\s*\*{0,2}Status\*{0,2}:.*\[x\]|^\s*- \[x\]")
}

fn word_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"\w+")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic::{AtomicFile, MODE_PUBLIC};
    use tempfile::tempdir;

    const SAMPLE_TEMPLATE: &str = "\
# Baby Heap
- [ ] Solved

## Reconnaissance
Write analysis here.

## Exploitation Strategy
```bash
python3 ../solver/solve.py
```

## Flag
`CTF{...}`
";

    const SAMPLE_COMPLETE: &str = "\
# Baby Heap
- [x] Solved

## Reconnaissance
Inspecting the binary with checksec and ghidra reveals a classic heap overflow inside the note editing handler where the chunk size is never checked against the allocated tcache bin capacity allowing arbitrary fd pointer corruption.

## Exploitation Strategy
We allocate two adjacent chunks, free them into the tcache freelist, overwrite the mangled next pointer using the leaked heap base address, then overwrite stdout flags to leak libc and obtain remote code execution cleanly.

```python
from pwn import *
io = remote('pwn.example', 1337)
io.sendline(b'exploit_payload')
print(io.recvall())
```

```text
$ nc pwn.example 1337
0x7f1234567890abcd
```

![exploit](proof.png)

## Flag
`MYCTF{heap_tcache_mastered_2026}`
";

    #[test]
    fn empty_template_draft_and_complete_classification() {
        let assessor = WriteupAssessor::new();

        let empty = assessor.assess_text("   \n\t ", None, Some(SAMPLE_TEMPLATE));
        assert_eq!(empty.state, WriteupState::Empty);
        assert_eq!(empty.score, 0);

        let tpl = assessor.assess_text(SAMPLE_TEMPLATE, None, Some(SAMPLE_TEMPLATE));
        assert_eq!(tpl.state, WriteupState::TemplateOnly);
        assert_eq!(tpl.score, 0);

        let draft = assessor.assess_text(
            "# Baby Heap\n## Reconnaissance\nFound a buffer overflow in main function input loop.\n",
            Some(r"^MYCTF\{[^}]+\}$"),
            Some(SAMPLE_TEMPLATE),
        );
        assert_eq!(draft.state, WriteupState::Draft);
        assert!(draft.score > 0 && draft.score < COMPLETE_SCORE_THRESHOLD);

        let complete = assessor.assess_text(
            SAMPLE_COMPLETE,
            Some(r"^MYCTF\{[^}]+\}$"),
            Some(SAMPLE_TEMPLATE),
        );
        assert_eq!(complete.state, WriteupState::Complete);
        assert!(complete.score >= COMPLETE_SCORE_THRESHOLD);
        assert!(complete.signals.flag_format_matched);
        assert!(complete.signals.own_code_block);
        assert!(complete.signals.local_screenshot);
        assert!(complete.signals.checkbox_done);
    }

    #[test]
    fn length_ratio_prune_and_imara_histogram_similarity() {
        let short = "a\nb\nc\n";
        let long = "a\nb\nc\n".repeat(10);
        let sim_pruned = WriteupAssessor::template_similarity(short, &long);
        assert!(sim_pruned < SIMILARITY_SKELETON);

        let base: String = (0..40).map(|i| format!("line number {i}\n")).collect();
        let almost_same = base.replacen("line number 39", "line number 99", 1);
        let sim_high = WriteupAssessor::template_similarity(&almost_same, &base);
        assert!(sim_high >= SIMILARITY_SKELETON);
    }

    #[test]
    fn sqlite_writeup_cache_hits_and_invalidates() -> CtfResult<()> {
        let dir = tempdir()?;
        let db = WorkspaceDb::open(dir.path())?;
        let assessor = WriteupAssessor::new();
        let rel = "pwn/baby/writeup/README.md";
        let full = dir.path().join(rel);

        AtomicFile::write_atomic(&full, SAMPLE_COMPLETE.as_bytes(), MODE_PUBLIC)?;

        let first = assessor.assess_file(
            &db,
            dir.path(),
            rel,
            Some(r"MYCTF\{[^}]+\}"),
            Some(SAMPLE_TEMPLATE),
        )?;
        assert!(!first.from_cache);
        assert_eq!(first.state, WriteupState::Complete);

        let second = assessor.assess_file(
            &db,
            dir.path(),
            rel,
            Some(r"MYCTF\{[^}]+\}"),
            Some(SAMPLE_TEMPLATE),
        )?;
        assert!(second.from_cache);
        assert_eq!(second.state, first.state);
        assert_eq!(second.score, first.score);

        let invalidated_by_flag = assessor.assess_file(
            &db,
            dir.path(),
            rel,
            Some(r"OTHER\{[^}]+\}"),
            Some(SAMPLE_TEMPLATE),
        )?;
        assert!(!invalidated_by_flag.from_cache);

        AtomicFile::write_atomic(&full, SAMPLE_TEMPLATE.as_bytes(), MODE_PUBLIC)?;
        let invalidated_by_file = assessor.assess_file(
            &db,
            dir.path(),
            rel,
            Some(r"OTHER\{[^}]+\}"),
            Some(SAMPLE_TEMPLATE),
        )?;
        assert!(!invalidated_by_file.from_cache);
        assert_eq!(invalidated_by_file.state, WriteupState::TemplateOnly);

        let missing_file = assessor.assess_file(
            &db,
            dir.path(),
            "nonexistent/writeup/README.md",
            Some("[invalid_regex"),
            Some(SAMPLE_TEMPLATE),
        )?;
        assert_eq!(missing_file.state, WriteupState::Empty);
        assert!(!missing_file.from_cache);

        let bad_regex_fallback = assessor.assess_text(
            SAMPLE_COMPLETE,
            Some("[unclosed_regex"),
            Some(SAMPLE_TEMPLATE),
        );
        assert_eq!(bad_regex_fallback.state, WriteupState::Complete);
        assert!(bad_regex_fallback.signals.generic_flag_found);
        Ok(())
    }

    #[test]
    fn rejects_placeholder_flags_preserves_subheadings_and_containment() -> CtfResult<()> {
        let assessor = WriteupAssessor::new();

        let placeholder_doc = "\
# Chall
## Reconnaissance
### Static Analysis
We disassembled the binary and inspected every function call path and stack frame layout in full detail to identify the root cause overflow inside the parser loop.
### Dynamic Check
Confirmed crash at offset 72 under gdb with cyclic pattern.

## Flag
`MYCTF{...}`
";
        let assessed = assessor.assess_text(placeholder_doc, Some(r"^MYCTF\{[^}]+\}$"), None);
        assert!(!assessed.signals.has_real_flag);
        assert!(!assessed.signals.flag_format_matched);
        assert!(assessed.signals.recon_prose_full);

        let unrelated_a = "completely unrelated line one\nand another unique sentence here\n".repeat(2);
        let unrelated_b = "zzzz different template line\nwith zero overlap at all\n".repeat(3);
        assert_eq!(WriteupAssessor::template_similarity(&unrelated_a, &unrelated_b), 0.0);

        let dir = tempdir()?;
        let db = WorkspaceDb::open(dir.path())?;
        assert!(
            assessor
                .assess_file(&db, dir.path(), "../../etc/passwd", None, None)
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempdir()?;
            let secret = outside.path().join("outside.md");
            fs::write(&secret, SAMPLE_COMPLETE)?;
            symlink(&secret, dir.path().join("escaped.md"))?;
            assert!(
                assessor
                    .assess_file(&db, dir.path(), "escaped.md", None, None)
                    .is_err()
            );
        }

        let oversized_path = dir.path().join("huge.md");
        let big = vec![b'a'; (MAX_WRITEUP_READ_BYTES as usize) + 16];
        fs::write(&oversized_path, big)?;
        assert!(
            assessor
                .assess_file(&db, dir.path(), "huge.md", None, None)
                .is_err()
        );
        Ok(())
    }
}

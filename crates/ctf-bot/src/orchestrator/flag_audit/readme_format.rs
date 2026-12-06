use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::orchestrator::types::ChallengeWorkItem;

const MAX_README_BYTES: usize = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlagFormatCrossCheck {
    pub candidate_prefix: String,
    pub readme_prefixes: Vec<String>,
    pub readme_body_regex: Option<String>,
    pub cli_prefix: Option<String>,
    pub readme_vs_cli_conflict: bool,
    pub readme_vs_candidate_mismatch: bool,
    pub case_only_mismatch: bool,
    pub body_regex_mismatch: bool,
    pub readme_requests_wrapping: bool,
    pub narrative_decoy_cues: Vec<String>,
    pub narrative_multistage_cues: Vec<String>,
}

fn labeled_format_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)^[\s>*-]*(?:\*{0,2})flag\s*format(?:\*{0,2})\s*[:=]\s*(.+)$").ok()
    })
    .as_ref()
}

fn backtick_or_bare_flag_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\^?([A-Za-z][A-Za-z0-9_-]{1,28})\\?\{([^\r\n\}]{0,64})\\?\}\$?").ok()
    })
    .as_ref()
}

fn wrap_instruction_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:wrap|enclose|surround|submit|format|put)\b[^\n]{0,80}\b(?:in|inside|with|as)\b[^\n]{0,40}[A-Za-z0-9_-]+\{|\bflag\s+is\s+(?:the\s+)?(?:password|passphrase|key|secret|pin|answer|hash|digest)\b",
        )
        .ok()
    })
    .as_ref()
}

fn decoy_cue_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(decoy|fake\s+flag|false\s+flag|dummy\s+flag|not\s+the\s+(?:real|actual|true)\s+flag|red\s+herring|illusions?|mirage|honeypot|rabbit\s+hole|don'?t\s+be\s+fooled|looks?\s+too\s+easy|not\s+what\s+it\s+seems|more\s+to\s+it\s+than\s+what\s+meets\s+the\s+eye|doesn'?t\s+mean\s+everything|jokers?\s+lie|look\s+(?:closer|deeper)|beneath\s+the\s+surface)\b",
        )
        .ok()
    })
    .as_ref()
}

fn multistage_cue_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b((?:second|next|final)\s+(?:stage|layer|phase)|first\s+nightmare|multi[- ]stage|part\s*[12]|(?:two|both|multiple)\s+(?:parts|halves|pieces)|real\s+flag|true\s+flag|actual\s+flag|real\s+thing|anti[- ]?debug|self[- ]?modifying)\b",
        )
        .ok()
    })
    .as_ref()
}

fn strip_generated_sections(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len().min(MAX_README_BYTES));
    let mut skipping = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") {
            let heading = trimmed.trim_start_matches('#').trim().to_ascii_lowercase();
            skipping = matches!(
                heading.as_str(),
                "auto-triage" | "triage" | "artifacts" | "status" | "files"
            );
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
            if out.len() >= MAX_README_BYTES {
                break;
            }
        }
    }
    out
}

fn read_bounded_text(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let slice = bytes.get(..bytes.len().min(MAX_README_BYTES)).unwrap_or(&bytes);
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn extract_exact_cli_prefix(flag_format: Option<&str>, flag_regex: Option<&str>) -> Option<String> {
    for raw in [flag_format, flag_regex].into_iter().flatten() {
        let trimmed = raw.trim().trim_start_matches('^');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("(?:") || trimmed.contains('|') {
            return None;
        }
        if let Some(idx) = trimmed.find('{') {
            let head = trimmed.get(..idx)?.trim_end_matches('\\');
            if head.len() >= 2
                && head.len() <= 32
                && head
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                && head.chars().any(|c| c.is_ascii_alphabetic())
            {
                return Some(head.to_owned());
            }
        }
    }
    None
}

fn is_concrete_body_regex(body: &str) -> bool {
    let b = body.trim();
    !b.is_empty()
        && b != "..."
        && b != ".+"
        && b != ".*"
        && b != "[^}]+"
        && b != "[^\\r\\n}]+"
        && !b.eq_ignore_ascii_case("flag")
        && !b.eq_ignore_ascii_case("example")
        && (b.contains('[') || b.contains('\\') || b.contains('{'))
}

fn push_unique_str(vec: &mut Vec<String>, val: String, cap: usize) {
    if vec.len() < cap && !vec.iter().any(|existing| existing == &val) {
        vec.push(val);
    }
}

pub fn analyze_readme_and_flag_format(
    item: &ChallengeWorkItem,
    verified_flag: &str,
) -> FlagFormatCrossCheck {
    let mut check = FlagFormatCrossCheck::default();
    let (cand_prefix, cand_body) = verified_flag
        .split_once('{')
        .map(|(p, rest)| (p.trim(), rest.strip_suffix('}').unwrap_or(rest)))
        .unwrap_or(("", ""));
    check.candidate_prefix = cand_prefix.to_owned();
    check.cli_prefix =
        extract_exact_cli_prefix(item.flag_format.as_deref(), item.flag_regex.as_deref());

    let mut narrative = String::new();
    let candidate_readmes = [
        item.challenge_dir.join("README.md"),
        item.challenge_dir.join("challenge").join("README.md"),
        item.challenge_dir.join("challenge").join("readme.txt"),
        item.challenge_dir.join("challenge").join("README.txt"),
    ];
    for path in &candidate_readmes {
        if let Some(raw) = read_bounded_text(path) {
            narrative.push_str(&strip_generated_sections(&raw));
            narrative.push('\n');
        }
    }
    if !item.challenge.description.trim().is_empty() {
        narrative.push_str(&item.challenge.description);
        narrative.push('\n');
    }
    for hint in &item.challenge.hints {
        if !hint.trim().is_empty() {
            narrative.push_str(hint);
            narrative.push('\n');
        }
    }

    if let Some(lbl_re) = labeled_format_regex()
        && let Some(pat_re) = backtick_or_bare_flag_regex()
    {
        for cap in lbl_re.captures_iter(&narrative) {
            if let Some(rhs) = cap.get(1) {
                for m in pat_re.captures_iter(rhs.as_str()) {
                    if let Some(prefix_m) = m.get(1) {
                        let prefix = prefix_m.as_str().trim();
                        if !prefix.is_empty() {
                            push_unique_str(&mut check.readme_prefixes, prefix.to_owned(), 6);
                        }
                    }
                    if check.readme_body_regex.is_none()
                        && let Some(body_m) = m.get(2)
                        && is_concrete_body_regex(body_m.as_str())
                    {
                        check.readme_body_regex = Some(body_m.as_str().trim().to_owned());
                    }
                }
            }
        }
    }

    if check.readme_prefixes.is_empty()
        && let Some(fmt) = ctf_core::sanitize::extract_flag_format(&narrative)
        && let Some(prefix) = extract_exact_cli_prefix(Some(&fmt), None)
    {
        push_unique_str(&mut check.readme_prefixes, prefix, 6);
    }

    if let Some(re) = wrap_instruction_regex() {
        check.readme_requests_wrapping = re.is_match(&narrative);
    }

    if let Some(re) = decoy_cue_regex() {
        for m in re.find_iter(&narrative) {
            push_unique_str(
                &mut check.narrative_decoy_cues,
                m.as_str().trim().to_ascii_lowercase(),
                6,
            );
        }
    }
    if let Some(re) = multistage_cue_regex() {
        for m in re.find_iter(&narrative) {
            push_unique_str(
                &mut check.narrative_multistage_cues,
                m.as_str().trim().to_ascii_lowercase(),
                6,
            );
        }
    }

    if !check.readme_prefixes.is_empty() {
        if let Some(ref cli_p) = check.cli_prefix
            && !check.readme_prefixes.iter().any(|rp| rp == cli_p)
        {
            check.readme_vs_cli_conflict = true;
            if check
                .readme_prefixes
                .iter()
                .any(|rp| rp.eq_ignore_ascii_case(cli_p))
            {
                check.case_only_mismatch = true;
            }
        }
        if !cand_prefix.is_empty() && !check.readme_prefixes.iter().any(|rp| rp == cand_prefix) {
            check.readme_vs_candidate_mismatch = true;
            if check
                .readme_prefixes
                .iter()
                .any(|rp| rp.eq_ignore_ascii_case(cand_prefix))
            {
                check.case_only_mismatch = true;
            }
        }
    } else if let Some(ref cli_p) = check.cli_prefix
        && !cand_prefix.is_empty()
        && cli_p != cand_prefix
        && cli_p.eq_ignore_ascii_case(cand_prefix)
    {
        check.case_only_mismatch = true;
    }

    if let Some(ref body_pat) = check.readme_body_regex
        && !cand_body.is_empty()
        && let Ok(re) = Regex::new(&format!("^(?:{body_pat})$"))
        && !re.is_match(cand_body)
    {
        check.body_regex_mismatch = true;
    }

    check
}

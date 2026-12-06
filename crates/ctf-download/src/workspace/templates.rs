use ctf_core::sanitize::sanitize_terminal_text;
use minijinja::{Environment, UndefinedBehavior};

use crate::extract::html_to_markdown;

pub const TEMPLATE_FUEL_LIMIT: u64 = 50_000;
const TEMPLATE_FUEL_PER_ITEM: u64 = 2_000;

const TEMPLATE_CHALLENGE_README: &str = r#"# {{ challenge.name | md_cell }}

| Property | Value |
| :--- | :--- |
| **ID** | {{ challenge.id | md_inline_code }} |
| **Category** | {{ challenge.category | md_inline_code }} |
| **Canonical** | {{ challenge.canonical_category | md_inline_code }} |
| **Points** | {{ challenge.points }} |
{% if challenge.author %}| **Author** | {{ challenge.author | md_cell }} |
{% endif %}{% if challenge.solves_count is not none %}| **Solves** | {{ challenge.solves_count }} |
{% endif %}{% if challenge.tags %}| **Tags** | {% for tag in challenge.tags %}{{ tag | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %} |
{% endif %}
{% if connection_block or connections %}
## Connection

{% if connection_block %}{{ connection_block }}

{% endif %}{% for conn in connections %}- {{ conn.proto | md_inline_code }}: {{ conn.raw_command | md_inline_code }}
{% endfor %}{% endif %}
## Description

{% if description_md %}{{ description_md }}
{% else %}No description provided.
{% endif %}
{% if sanitized_hints %}
## Hints

{% for hint in sanitized_hints %}- Hint {{ loop.index }}: {{ hint }}
{% endfor %}{% endif %}
## Artifacts

{% if artifacts %}| File | Size (bytes) | BLAKE3 | Source |
| :--- | :--- | :--- | :--- |
{% for art in artifacts %}| [{{ art.rel_path | md_cell }}]({{ art.rel_path | md_url }}) | {{ art.size }} | {{ art.blake3_short | md_inline_code }} | {% if art.final_url %}[link]({{ art.final_url | md_url }}){% else %}-{% endif %} |
{% endfor %}{% else %}No downloaded artifacts recorded.
{% endif %}
{% if external_links %}
## External Links

{% for link in external_links %}- [{{ link.label | md_cell }}]({{ link.url | md_url }}) ({{ link.link_type | md_inline_code }})
{% endfor %}{% endif %}
{% if triage_binaries or triage_signals or triage_warnings or triage_forensics or triage_ml or triage_blockchain %}
## Auto-Triage

{% if triage_signals %}- Signals: {% for sig in triage_signals %}{{ sig | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %}
{% endif %}{% if triage_warnings %}- Warnings:
{% for warn in triage_warnings %}  - {{ warn | md_cell }}
{% endfor %}{% endif %}{% if triage_binaries %}
| Binary | Format | Arch | NX | PIE | RELRO | Canary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
{% for b in triage_binaries %}| {{ b.path | md_inline_code }} | {{ b.format | md_cell }} | {{ b.arch | md_cell }} | {{ b.nx | md_cell }} | {{ b.pie | md_cell }} | {{ b.relro | md_cell }} | {{ b.canary | md_cell }} |
{% endfor %}{% endif %}{% if triage_forensics %}
| Forensic Artifact | Kind | Highlights |
| :--- | :--- | :--- |
{% for f in triage_forensics %}| {{ f.path | md_inline_code }} | {{ f.kind | md_cell }} | {{ f.summary | md_cell }} |
{% endfor %}{% endif %}{% if triage_ml %}
| ML Artifact | Kind | Unsafe Pickle | Highlights |
| :--- | :--- | :--- | :--- |
{% for m in triage_ml %}| {{ m.path | md_inline_code }} | {{ m.kind | md_cell }} | {% if m.unsafe_pickle %}YES{% else %}no{% endif %} | {{ m.summary | md_cell }} |
{% endfor %}{% endif %}{% if triage_blockchain %}
- Blockchain:{% if triage_blockchain.frameworks %} frameworks={% for fw in triage_blockchain.frameworks %}{{ fw | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %}{% endif %}{% if triage_blockchain.languages %} languages={% for lang in triage_blockchain.languages %}{{ lang | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %}{% endif %}{% if triage_blockchain.contracts %} contracts={% for c in triage_blockchain.contracts %}{{ c | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %}{% endif %}{% if triage_blockchain.patterns %} patterns={% for p in triage_blockchain.patterns %}{{ p | md_inline_code }}{% if not loop.last %}, {% endif %}{% endfor %}{% endif %}{% if triage_blockchain.selectors_count %} selectors={{ triage_blockchain.selectors_count }}{% endif %}
{% endif %}{% endif %}
## Status

- State: {{ solve_status | md_inline_code }}
- Flag placeholder: {{ flag_placeholder | md_inline_code }}
"#;

const TEMPLATE_WRITEUP_README: &str = r#"# Writeup: {{ challenge.name | md_cell }}

| Property | Value |
| :--- | :--- |
| **Category** | {{ challenge.category | md_inline_code }} |
| **Points** | {{ challenge.points }} |
| **Author** | {{ author_display | md_cell }} |
| **Solves** | {{ solves_display }} |

## Overview

{% if description_md %}{{ description_md }}
{% else %}No description provided.
{% endif %}

## Reconnaissance

- Connection: {{ connection_display | md_inline_code }}
- Category: {{ challenge.canonical_category | md_inline_code }}
- Triage: [triage.json](../challenge/triage.json)

## Exploitation

Exploit script: [../solver/solve.py](../solver/solve.py)

```bash
python3 ../solver/solve.py
```

## Flag

- Flag: {{ flag_placeholder | md_inline_code }}
"#;

const TEMPLATE_SUMMARY_MD: &str = r#"# {{ title | md_cell }}

{% if base_url %}- **URL**: [{{ base_url | md_cell }}]({{ base_url | md_url }})
{% endif %}{% if platform_name %}- **Platform**: {{ platform_name | md_inline_code }}
{% endif %}- **Total Challenges**: {{ total_challenges }}
- **Total Categories**: {{ categories | length }}
- **Total Points**: {{ total_points }}
- **Total Downloaded Artifacts**: {{ total_artifacts }}

## Categories Overview

| Category | Challenges | Total Points |
| :--- | :--- | :--- |
{% for cat in categories %}| **{{ cat.name | md_cell }}** | {{ cat.count }} | {{ cat.points }} |
{% endfor %}
{% for cat in categories %}
## {{ cat.name | md_cell }}

| Challenge | Points | Solves | Artifacts | Status | Directory |
| :--- | :--- | :--- | :--- | :--- | :--- |
{% for item in cat.items %}| **[{{ item.name | md_cell }}]({{ item.writeup_rel | md_url }})**{% if item.category_badge %} {{ item.category_badge | md_inline_code }}{% endif %} | {{ item.points }} | {{ item.solves }} | {{ item.artifacts }} | {{ item.status | md_cell }} | [{{ item.dir_rel | md_inline_code }}]({{ item.dir_rel | md_url }}) |
{% endfor %}{% endfor %}"#;

const TEMPLATE_SOLVE_PWN: &str = r#"import argparse
import os
from pathlib import Path
from pwn import ELF, context, process, remote

CHALLENGE_NAME = {{ challenge_name | py_str }}
CATEGORY = {{ canonical_category | py_str }}
CHALLENGE_DIR = Path(__file__).resolve().parents[1] / "challenge"
BINARY_PATH = {{ binary_path | py_str }}
LIBC_PATH = {{ libc_path | py_str }}
HOST = {{ host | py_str }}
PORT = {{ port }}
REMOTE_URL = {{ remote_url | py_str }}
LOCAL_URL = {{ local_url | py_str }}
ARCH = {{ arch | py_str }}
TRIAGE_JSON = CHALLENGE_DIR / "triage.json"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", metavar="HOST:PORT")
    parser.add_argument("--local", action="store_true")
    parser.add_argument("--url", default=REMOTE_URL)
    return parser.parse_args()


def connect(options):
    if options.remote:
        host, port_s = options.remote.rsplit(":", 1)
        return remote(host, int(port_s))
    if not options.local and HOST not in ("", "127.0.0.1", "localhost") and not BINARY_PATH:
        return remote(HOST, PORT)
    target = CHALLENGE_DIR / BINARY_PATH if BINARY_PATH else None
    env = dict(os.environ)
    if LIBC_PATH:
        libc_abs = CHALLENGE_DIR / LIBC_PATH
        if libc_abs.is_file():
            env["LD_PRELOAD"] = str(libc_abs)
    if target is not None and target.is_file():
        context.binary = ELF(str(target), checksec=False)
        return process([str(target)], env=env)
    return remote(HOST, PORT)


def solve(options):
    context.log_level = "info"
    if ARCH:
        context.arch = ARCH
    io = connect(options)
    io.interactive()


if __name__ == "__main__":
    solve(parse_args())
"#;

const TEMPLATE_SOLVE_WEB: &str = r#"import argparse
from pathlib import Path
import requests

CHALLENGE_NAME = {{ challenge_name | py_str }}
CATEGORY = {{ canonical_category | py_str }}
CHALLENGE_DIR = Path(__file__).resolve().parents[1] / "challenge"
BINARY_PATH = {{ binary_path | py_str }}
LIBC_PATH = {{ libc_path | py_str }}
REMOTE_URL = {{ remote_url | py_str }}
LOCAL_URL = {{ local_url | py_str }}
HOST = {{ host | py_str }}
PORT = {{ port }}
DETECTED_ROUTES = [{% for r in routes %}{{ r | py_str }}{% if not loop.last %}, {% endif %}{% endfor %}]
TRIAGE_JSON = CHALLENGE_DIR / "triage.json"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="")
    parser.add_argument("--remote", metavar="HOST:PORT", default="")
    return parser.parse_args()


def resolve_target(options):
    if options.url:
        return options.url.rstrip("/")
    if options.remote:
        return f"http://{options.remote}".rstrip("/")
    if REMOTE_URL:
        return REMOTE_URL.rstrip("/")
    return LOCAL_URL.rstrip("/")


def solve(options):
    base_url = resolve_target(options)
    session = requests.Session()
    resp = session.get(base_url, timeout=15)
    print(f"status={resp.status_code} length={len(resp.content)}")


if __name__ == "__main__":
    solve(parse_args())
"#;

const TEMPLATE_SOLVE_CRYPTO: &str = r#"import argparse
import hashlib
import math
from pathlib import Path
import socket

CHALLENGE_NAME = {{ challenge_name | py_str }}
CATEGORY = {{ canonical_category | py_str }}
CHALLENGE_DIR = Path(__file__).resolve().parents[1] / "challenge"
BINARY_PATH = {{ binary_path | py_str }}
LIBC_PATH = {{ libc_path | py_str }}
HOST = {{ host | py_str }}
PORT = {{ port }}
REMOTE_URL = {{ remote_url | py_str }}
LOCAL_URL = {{ local_url | py_str }}
CRYPTO_PRIMITIVES = [{% for p in crypto_primitives %}{{ p | py_str }}{% if not loop.last %}, {% endif %}{% endfor %}]
DETECTED_PARAMS = [{% for p in crypto_params %}{{ p | py_str }}{% if not loop.last %}, {% endif %}{% endfor %}]
TRIAGE_JSON = CHALLENGE_DIR / "triage.json"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", metavar="HOST:PORT", default="")
    parser.add_argument("--url", default=REMOTE_URL)
    return parser.parse_args()


def solve(options):
    target_host = HOST
    target_port = PORT
    if options.remote:
        target_host, port_s = options.remote.rsplit(":", 1)
        target_port = int(port_s)
    print(
        f"challenge={CHALLENGE_NAME} host={target_host} port={target_port} "
        f"primitives={CRYPTO_PRIMITIVES}"
    )


if __name__ == "__main__":
    solve(parse_args())
"#;

const TEMPLATE_SOLVE_REVERSE: &str = r#"import argparse
from pathlib import Path

CHALLENGE_NAME = {{ challenge_name | py_str }}
CATEGORY = {{ canonical_category | py_str }}
CHALLENGE_DIR = Path(__file__).resolve().parents[1] / "challenge"
BINARY_PATH = {{ binary_path | py_str }}
LIBC_PATH = {{ libc_path | py_str }}
REMOTE_URL = {{ remote_url | py_str }}
LOCAL_URL = {{ local_url | py_str }}
HOST = {{ host | py_str }}
PORT = {{ port }}
BINARY_FORMAT = {{ binary_format | py_str }}
ARCH = {{ arch | py_str }}
TRIAGE_JSON = CHALLENGE_DIR / "triage.json"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", metavar="HOST:PORT", default="")
    parser.add_argument("--url", default=REMOTE_URL)
    return parser.parse_args()


def solve(options):
    binary = CHALLENGE_DIR / BINARY_PATH if BINARY_PATH else None
    exists = binary.is_file() if binary is not None else False
    print(
        f"challenge={CHALLENGE_NAME} binary={BINARY_PATH} exists={exists} "
        f"format={BINARY_FORMAT} arch={ARCH}"
    )


if __name__ == "__main__":
    solve(parse_args())
"#;

const TEMPLATE_SOLVE_GENERIC: &str = r#"import argparse
from pathlib import Path

CHALLENGE_NAME = {{ challenge_name | py_str }}
CATEGORY = {{ canonical_category | py_str }}
CHALLENGE_DIR = Path(__file__).resolve().parents[1] / "challenge"
BINARY_PATH = {{ binary_path | py_str }}
LIBC_PATH = {{ libc_path | py_str }}
REMOTE_URL = {{ remote_url | py_str }}
LOCAL_URL = {{ local_url | py_str }}
HOST = {{ host | py_str }}
PORT = {{ port }}
TRIAGE_JSON = CHALLENGE_DIR / "triage.json"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", metavar="HOST:PORT", default="")
    parser.add_argument("--url", default=REMOTE_URL)
    return parser.parse_args()


def solve(options):
    print(f"challenge={CHALLENGE_NAME} category={CATEGORY} dir={CHALLENGE_DIR}")


if __name__ == "__main__":
    solve(parse_args())
"#;

pub(super) fn build_template_env() -> Environment<'static> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_fuel(Some(TEMPLATE_FUEL_LIMIT));
    env.add_filter("py_str", py_str_filter);
    env.add_filter("md_cell", md_cell_filter);
    env.add_filter("md_url", md_url_filter);
    env.add_filter("md_inline_code", md_inline_code_filter);

    let _ = env.add_template("challenge_readme", TEMPLATE_CHALLENGE_README);
    let _ = env.add_template("writeup_readme", TEMPLATE_WRITEUP_README);
    let _ = env.add_template("summary_md", TEMPLATE_SUMMARY_MD);
    let _ = env.add_template("solve_pwn", TEMPLATE_SOLVE_PWN);
    let _ = env.add_template("solve_web", TEMPLATE_SOLVE_WEB);
    let _ = env.add_template("solve_crypto", TEMPLATE_SOLVE_CRYPTO);
    let _ = env.add_template("solve_reverse", TEMPLATE_SOLVE_REVERSE);
    let _ = env.add_template("solve_generic", TEMPLATE_SOLVE_GENERIC);

    env
}

pub(super) fn compute_template_fuel(item_count: usize) -> u64 {
    let scaled = u64::try_from(item_count)
        .unwrap_or(u64::MAX)
        .saturating_mul(TEMPLATE_FUEL_PER_ITEM);
    TEMPLATE_FUEL_LIMIT.saturating_add(scaled)
}

fn is_control_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn max_backtick_run(s: &str) -> usize {
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            cur_run = cur_run.saturating_add(1);
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    max_run
}

pub(super) fn render_safe_code_fence(raw: &str, lang: &str) -> Option<String> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if ch == '\n' || ch == '\t' || !is_control_or_bidi(ch) {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.trim_end_matches('\n');
    if trimmed.trim().is_empty() {
        return None;
    }
    let fence_len = max_backtick_run(trimmed).saturating_add(1).max(3);
    let fence = "`".repeat(fence_len);
    Some(format!("{fence}{lang}\n{trimmed}\n{fence}"))
}

fn find_balanced_link_end(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    None
}

fn sanitize_md_links_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("](") {
        let Some(before) = rest.get(..pos) else {
            break;
        };
        out.push_str(before);
        out.push_str("](");
        let after_marker = rest.get(pos.saturating_add(2)..).unwrap_or("");
        if let Some(close) = find_balanced_link_end(after_marker) {
            let raw_url = after_marker.get(..close).unwrap_or("");
            out.push_str(&md_url_filter(raw_url));
            out.push(')');
            rest = after_marker.get(close.saturating_add(1)..).unwrap_or("");
        } else {
            out.push_str(after_marker);
            return out;
        }
    }
    out.push_str(rest);
    out
}

pub(super) fn sanitize_md_hint(raw: &str) -> String {
    let converted = html_to_markdown(raw);
    let one_line = converted
        .replace("\r\n", " ")
        .replace(['\r', '\n'], " ");
    let no_ctrl = sanitize_terminal_text(&one_line);
    let safe_links = sanitize_md_links_in_text(&no_ctrl);
    let mut out = String::with_capacity(safe_links.len());
    for ch in safe_links.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other if !is_control_or_bidi(other) => out.push(other),
            _ => {}
        }
    }
    out.trim().to_owned()
}

pub fn py_str_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '#' => out.push_str("\\x23"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}' => {
                out.push_str(&format!("\\x{:02x}", ch as u32));
            }
            '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn md_cell_filter(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("<br>"),
            '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => {}
            other => out.push(other),
        }
    }
    out.trim().to_owned()
}

pub fn md_url_filter(value: &str) -> String {
    let stripped: String = value
        .chars()
        .filter(|ch| !is_control_or_bidi(*ch))
        .collect();
    let cleaned = stripped.trim();
    if cleaned.is_empty() {
        return String::from("about:blank");
    }

    let lower = cleaned.to_ascii_lowercase();
    let allowed = if lower.starts_with("http://") || lower.starts_with("https://") {
        true
    } else if cleaned.starts_with("//") || cleaned.starts_with("\\\\") {
        false
    } else {
        let mut first_delim = cleaned.len();
        let bytes = cleaned.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'/' || b == b'?' {
                first_delim = idx;
                break;
            }
            if b == b'#' {
                let prev_is_amp = idx > 0 && bytes.get(idx.saturating_sub(1)) == Some(&b'&');
                if !prev_is_amp {
                    first_delim = idx;
                    break;
                }
            }
        }
        let first_segment = cleaned.get(..first_delim).unwrap_or(cleaned);
        let first_seg_lower = first_segment.to_ascii_lowercase();
        !first_segment.contains(':')
            && !first_seg_lower.contains("&#")
            && !first_seg_lower.contains("&colon;")
    };

    if !allowed {
        return String::from("about:blank");
    }

    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            ' ' => out.push_str("%20"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '"' => out.push_str("%22"),
            '\'' => out.push_str("%27"),
            '\\' => out.push_str("%5C"),
            '|' => out.push_str("%7C"),
            other => out.push(other),
        }
    }
    out
}

pub fn md_inline_code_filter(value: &str) -> String {
    let flattened = value
        .replace("\r\n", " ")
        .replace(['\r', '\n'], " ");
    let mut cleaned = String::with_capacity(flattened.len());
    for ch in flattened.chars() {
        if ch == '|' {
            cleaned.push_str("\\|");
        } else if !is_control_or_bidi(ch) {
            cleaned.push(ch);
        }
    }
    let max_run = max_backtick_run(&cleaned);

    let fence = "`".repeat(max_run.saturating_add(1));
    let needs_pad = cleaned.starts_with('`')
        || cleaned.ends_with('`')
        || (cleaned.starts_with(' ') && cleaned.ends_with(' ') && !cleaned.trim().is_empty());

    if needs_pad {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

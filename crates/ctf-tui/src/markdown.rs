use crate::theme::TuiTheme;
use ctf_core::sanitize::{sanitize_terminal_text, truncate_cells};
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use std::collections::{HashMap, VecDeque, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const MAX_BLOCKQUOTE_DEPTH: usize = 6;
const MAX_LIST_DEPTH: usize = 6;
const MAX_MARKDOWN_CACHE_ENTRIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MarkdownCacheKey {
    challenge_id: String,
    desc_len: usize,
    desc_hash: u64,
    palette_idx: usize,
    max_width: u16,
    snapshot_revision: u64,
}

#[derive(Debug, Default)]
pub struct MarkdownCache {
    entries: HashMap<MarkdownCacheKey, Arc<Vec<Line<'static>>>>,
    order: VecDeque<MarkdownCacheKey>,
    hits: u64,
    misses: u64,
}

impl MarkdownCache {
    pub fn get_or_render(
        &mut self,
        challenge_id: &str,
        md: &str,
        palette_idx: usize,
        max_width: u16,
        snapshot_revision: u64,
        theme: &TuiTheme,
    ) -> Arc<Vec<Line<'static>>> {
        let mut hasher = DefaultHasher::new();
        md.hash(&mut hasher);
        let key = MarkdownCacheKey {
            challenge_id: challenge_id.to_owned(),
            desc_len: md.len(),
            desc_hash: hasher.finish(),
            palette_idx,
            max_width,
            snapshot_revision,
        };
        if let Some(cached) = self.entries.get(&key) {
            self.hits = self.hits.saturating_add(1);
            return Arc::clone(cached);
        }
        self.misses = self.misses.saturating_add(1);
        let rendered = Arc::new(render_markdown(md, theme, max_width));
        if self.entries.len() >= MAX_MARKDOWN_CACHE_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, Arc::clone(&rendered));
        rendered
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeLang {
    Python,
    CStyle,
    Rust,
    Bash,
    JavaScript,
    Asm,
    JsonToml,
    Dockerfile,
    Http,
    Plain,
}

impl CodeLang {
    fn from_fence(info: &str) -> Self {
        let token = info
            .split(|c: char| c.is_whitespace() || c == ',' || c == '{')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match token.as_str() {
            "py" | "python" | "python3" => Self::Python,
            "c" | "cpp" | "c++" | "cc" | "cxx" | "h" | "hpp" | "go" | "java" => Self::CStyle,
            "rs" | "rust" => Self::Rust,
            "sh" | "bash" | "zsh" | "shell" | "console" => Self::Bash,
            "js" | "ts" | "jsx" | "tsx" | "javascript" | "typescript" => Self::JavaScript,
            "asm" | "nasm" | "s" | "x86" | "x64" | "arm" | "aarch64" => Self::Asm,
            "json" | "toml" | "yaml" | "yml" => Self::JsonToml,
            "docker" | "dockerfile" => Self::Dockerfile,
            "http" | "https" | "rawhttp" => Self::Http,
            _ => Self::Plain,
        }
    }

    fn is_keyword(self, ident: &str) -> bool {
        match self {
            Self::Python => matches!(
                ident,
                "def"
                    | "class"
                    | "import"
                    | "from"
                    | "as"
                    | "return"
                    | "yield"
                    | "if"
                    | "elif"
                    | "else"
                    | "for"
                    | "while"
                    | "in"
                    | "not"
                    | "and"
                    | "or"
                    | "try"
                    | "except"
                    | "finally"
                    | "with"
                    | "lambda"
                    | "async"
                    | "await"
                    | "pass"
                    | "break"
                    | "continue"
                    | "raise"
                    | "assert"
                    | "True"
                    | "False"
                    | "None"
            ),
            Self::CStyle => matches!(
                ident,
                "int"
                    | "char"
                    | "void"
                    | "long"
                    | "short"
                    | "unsigned"
                    | "signed"
                    | "size_t"
                    | "uint64_t"
                    | "uint32_t"
                    | "uint8_t"
                    | "struct"
                    | "union"
                    | "enum"
                    | "typedef"
                    | "const"
                    | "static"
                    | "extern"
                    | "volatile"
                    | "if"
                    | "else"
                    | "for"
                    | "while"
                    | "do"
                    | "switch"
                    | "case"
                    | "break"
                    | "continue"
                    | "return"
                    | "sizeof"
                    | "NULL"
                    | "nullptr"
                    | "auto"
                    | "class"
                    | "public"
                    | "private"
                    | "template"
                    | "namespace"
                    | "func"
                    | "package"
            ),
            Self::Rust => matches!(
                ident,
                "fn"
                    | "let"
                    | "mut"
                    | "pub"
                    | "struct"
                    | "enum"
                    | "impl"
                    | "trait"
                    | "for"
                    | "in"
                    | "while"
                    | "loop"
                    | "if"
                    | "else"
                    | "match"
                    | "return"
                    | "use"
                    | "mod"
                    | "crate"
                    | "super"
                    | "self"
                    | "Self"
                    | "async"
                    | "await"
                    | "move"
                    | "const"
                    | "static"
                    | "type"
                    | "where"
                    | "unsafe"
                    | "true"
                    | "false"
            ),
            Self::Bash => matches!(
                ident,
                "if"
                    | "then"
                    | "else"
                    | "elif"
                    | "fi"
                    | "for"
                    | "do"
                    | "done"
                    | "while"
                    | "case"
                    | "esac"
                    | "function"
                    | "export"
                    | "local"
                    | "return"
                    | "exit"
                    | "echo"
                    | "curl"
                    | "nc"
                    | "python3"
                    | "gdb"
                    | "chmod"
                    | "set"
            ),
            Self::JavaScript => matches!(
                ident,
                "function"
                    | "const"
                    | "let"
                    | "var"
                    | "return"
                    | "if"
                    | "else"
                    | "for"
                    | "while"
                    | "switch"
                    | "case"
                    | "break"
                    | "continue"
                    | "class"
                    | "new"
                    | "this"
                    | "async"
                    | "await"
                    | "try"
                    | "catch"
                    | "finally"
                    | "throw"
                    | "import"
                    | "export"
                    | "from"
                    | "default"
                    | "typeof"
                    | "instanceof"
                    | "true"
                    | "false"
                    | "null"
                    | "undefined"
            ),
            Self::Asm => matches!(
                ident.to_ascii_lowercase().as_str(),
                "mov"
                    | "movzx"
                    | "movsx"
                    | "lea"
                    | "push"
                    | "pop"
                    | "call"
                    | "ret"
                    | "jmp"
                    | "je"
                    | "jne"
                    | "jz"
                    | "jnz"
                    | "jg"
                    | "jl"
                    | "cmp"
                    | "test"
                    | "xor"
                    | "and"
                    | "or"
                    | "add"
                    | "sub"
                    | "imul"
                    | "shl"
                    | "shr"
                    | "nop"
                    | "syscall"
                    | "int"
                    | "bl"
                    | "ldr"
                    | "str"
            ),
            Self::JsonToml => matches!(ident, "true" | "false" | "null"),
            Self::Dockerfile => matches!(
                ident.to_ascii_uppercase().as_str(),
                "FROM"
                    | "RUN"
                    | "CMD"
                    | "LABEL"
                    | "EXPOSE"
                    | "ENV"
                    | "ADD"
                    | "COPY"
                    | "ENTRYPOINT"
                    | "VOLUME"
                    | "USER"
                    | "WORKDIR"
                    | "ARG"
                    | "HEALTHCHECK"
            ),
            Self::Http => matches!(
                ident,
                "GET"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "PATCH"
                    | "HEAD"
                    | "OPTIONS"
                    | "HTTP"
            ),
            Self::Plain => false,
        }
    }

    fn is_register(self, ident: &str) -> bool {
        if self != Self::Asm {
            return false;
        }
        matches!(
            ident.to_ascii_lowercase().as_str(),
            "rax"
                | "rbx"
                | "rcx"
                | "rdx"
                | "rsi"
                | "rdi"
                | "rbp"
                | "rsp"
                | "rip"
                | "r8"
                | "r9"
                | "r10"
                | "r11"
                | "r12"
                | "r13"
                | "r14"
                | "r15"
                | "eax"
                | "ebx"
                | "ecx"
                | "edx"
                | "esi"
                | "edi"
                | "ebp"
                | "esp"
                | "eip"
                | "x0"
                | "x1"
                | "x2"
                | "sp"
                | "lr"
                | "pc"
        )
    }
}

fn tokenize_code_line(line: &str, lang: CodeLang, theme: &TuiTheme) -> Vec<Span<'static>> {
    let clean = sanitize_terminal_text(line);
    let chars: Vec<char> = clean.chars().collect();
    let len = chars.len();
    let mut idx = 0usize;
    let mut spans: Vec<Span<'static>> = Vec::new();

    let comment_style = Style::default()
        .fg(theme.muted)
        .add_modifier(Modifier::ITALIC);
    let string_style = Style::default().fg(theme.success);
    let num_style = Style::default().fg(theme.warning);
    let kw_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let special_style = Style::default().fg(theme.firstblood);
    let key_style = Style::default().fg(theme.category_crypto);
    let punct_style = Style::default().fg(theme.muted);
    let ident_style = Style::default().fg(theme.text);

    if lang == CodeLang::Http
        && let Some(colon_pos) = clean.find(':')
    {
        let head = clean.get(..colon_pos).unwrap_or("");
        if !head.is_empty()
            && !head.contains(char::is_whitespace)
            && !head.starts_with("HTTP")
        {
            spans.push(Span::styled(head.to_owned(), key_style));
            spans.push(Span::styled(String::from(":"), punct_style));
            let rest = clean.get(colon_pos.saturating_add(1)..).unwrap_or("");
            spans.push(Span::styled(rest.to_owned(), string_style));
            return spans;
        }
    }

    while idx < len {
        let ch = chars.get(idx).copied().unwrap_or(' ');
        let next = chars.get(idx.saturating_add(1)).copied();

        let is_hash_comment = ch == '#'
            && matches!(
                lang,
                CodeLang::Python | CodeLang::Bash | CodeLang::JsonToml | CodeLang::Dockerfile
            );
        let is_semi_comment = ch == ';' && lang == CodeLang::Asm;
        let is_slash_comment = ch == '/'
            && next == Some('/')
            && matches!(lang, CodeLang::CStyle | CodeLang::Rust | CodeLang::JavaScript);
        let is_block_comment = ch == '/'
            && next == Some('*')
            && matches!(lang, CodeLang::CStyle | CodeLang::Rust | CodeLang::JavaScript);

        if is_hash_comment || is_semi_comment || is_slash_comment {
            let tail: String = chars.get(idx..).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(tail, comment_style));
            break;
        }

        if is_block_comment {
            let start = idx;
            idx = idx.saturating_add(2);
            while idx < len {
                if chars.get(idx) == Some(&'*')
                    && chars.get(idx.saturating_add(1)) == Some(&'/')
                {
                    idx = idx.saturating_add(2);
                    break;
                }
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(seg, comment_style));
            continue;
        }

        if ch == '#' && lang == CodeLang::CStyle {
            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len
                && chars
                    .get(idx)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(seg, special_style));
            continue;
        }

        if ch == '@' && lang == CodeLang::Python {
            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len
                && chars
                    .get(idx)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            {
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(seg, special_style));
            continue;
        }

        if ch == '\'' && lang == CodeLang::Rust {
            let is_escaped_char = next == Some('\\') && {
                let mut scan = idx.saturating_add(2);
                let mut closed = false;
                let limit = idx.saturating_add(14).min(len);
                while scan < limit {
                    if chars.get(scan) == Some(&'\'') {
                        closed = true;
                        break;
                    }
                    scan = scan.saturating_add(1);
                }
                closed
            };
            let is_single_char = !is_escaped_char
                && next.is_some_and(|c| c != '\'' && c != '\\')
                && chars.get(idx.saturating_add(2)) == Some(&'\'');

            if is_escaped_char || is_single_char {
                let start = idx;
                idx = idx.saturating_add(1);
                while idx < len {
                    let c = chars.get(idx).copied().unwrap_or('\0');
                    idx = idx.saturating_add(1);
                    if c == '\\' && idx < len {
                        idx = idx.saturating_add(1);
                        continue;
                    }
                    if c == '\'' {
                        break;
                    }
                }
                let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
                spans.push(Span::styled(seg, string_style));
                continue;
            }

            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len
                && chars
                    .get(idx)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(seg, special_style));
            continue;
        }

        if ch == '"' || ch == '\'' || (ch == '`' && lang == CodeLang::JavaScript) {
            let quote = ch;
            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len {
                let c = chars.get(idx).copied().unwrap_or('\0');
                idx = idx.saturating_add(1);
                if c == '\\' && idx < len {
                    idx = idx.saturating_add(1);
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            let mut look = idx;
            while look < len && chars.get(look).is_some_and(|c| c.is_whitespace()) {
                look = look.saturating_add(1);
            }
            let style = if lang == CodeLang::JsonToml && chars.get(look) == Some(&':') {
                key_style
            } else {
                string_style
            };
            spans.push(Span::styled(seg, style));
            continue;
        }

        if ch.is_ascii_digit() {
            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len
                && chars.get(idx).is_some_and(|c| {
                    c.is_ascii_hexdigit() || *c == 'x' || *c == 'X' || *c == 'b' || *c == '_' || *c == '.'
                })
            {
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::styled(seg, num_style));
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' || (ch == '$' && lang == CodeLang::Bash) {
            let start = idx;
            idx = idx.saturating_add(1);
            while idx < len
                && chars
                    .get(idx)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            {
                if chars.get(idx) == Some(&'-') && lang != CodeLang::JsonToml {
                    break;
                }
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            let mut look = idx;
            while look < len && chars.get(look).is_some_and(|c| c.is_whitespace()) {
                look = look.saturating_add(1);
            }
            let style = if seg.starts_with('$') {
                special_style
            } else if lang.is_keyword(&seg) {
                kw_style
            } else if lang.is_register(&seg) {
                special_style
            } else if lang == CodeLang::JsonToml
                && matches!(chars.get(look), Some('=') | Some(':'))
            {
                key_style
            } else {
                ident_style
            };
            spans.push(Span::styled(seg, style));
            continue;
        }

        if ch.is_whitespace() {
            let start = idx;
            while idx < len && chars.get(idx).is_some_and(|c| c.is_whitespace()) {
                idx = idx.saturating_add(1);
            }
            let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
            spans.push(Span::raw(seg));
            continue;
        }

        let start = idx;
        idx = idx.saturating_add(1);
        let seg: String = chars.get(start..idx).unwrap_or(&[]).iter().collect();
        spans.push(Span::styled(seg, punct_style));
    }

    spans
}

struct InlineChunk {
    text: String,
    style: Style,
}

fn clamp_spans_to_width(spans: Vec<Span<'static>>, max_width: usize) -> Vec<Span<'static>> {
    let total_w: usize = spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();
    if total_w <= max_width {
        return spans;
    }
    let target = if max_width >= 2 {
        max_width.saturating_sub(1)
    } else {
        max_width
    };
    let mut used = 0usize;
    let mut out = Vec::with_capacity(spans.len().saturating_add(1));
    for sp in spans {
        if used >= target {
            break;
        }
        let w = UnicodeWidthStr::width(sp.content.as_ref());
        if used.saturating_add(w) <= target {
            used = used.saturating_add(w);
            out.push(sp);
        } else {
            let mut piece = String::new();
            for g in sp.content.as_ref().graphemes(true) {
                let gw = UnicodeWidthStr::width(g);
                if used.saturating_add(gw) > target {
                    break;
                }
                piece.push_str(g);
                used = used.saturating_add(gw);
            }
            if !piece.is_empty() {
                out.push(Span::styled(piece, sp.style));
            }
            break;
        }
    }
    if max_width >= 2 {
        out.push(Span::raw(String::from("…")));
    }
    out
}

fn wrap_styled_chunks(
    chunks: &[InlineChunk],
    prefix_spans: &[Span<'static>],
    continuation_spans: &[Span<'static>],
    max_width: usize,
) -> Vec<Line<'static>> {
    let budget = max_width.max(4);
    let prefix_w: usize = prefix_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();
    let cont_w: usize = continuation_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();

    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut current: Vec<Span<'static>> = prefix_spans.to_vec();
    let mut cur_w = prefix_w;

    for chunk in chunks {
        let mut word_buf = String::new();
        let mut word_w = 0usize;

        let flush_word = |buf: &mut String,
                          buf_w: &mut usize,
                          style: Style,
                          cur: &mut Vec<Span<'static>>,
                          cw: &mut usize,
                          out: &mut Vec<Line<'static>>| {
            if buf.is_empty() {
                return;
            }
            if *cw > cont_w && cw.saturating_add(*buf_w) > budget {
                out.push(Line::from(std::mem::take(cur)));
                cur.extend(continuation_spans.iter().cloned());
                *cw = cont_w;
            }
            if cw.saturating_add(*buf_w) <= budget {
                cur.push(Span::styled(std::mem::take(buf), style));
                *cw = cw.saturating_add(*buf_w);
                *buf_w = 0;
                return;
            }
            let mut piece = String::new();
            let mut piece_w = 0usize;
            for g in buf.graphemes(true) {
                let gw = UnicodeWidthStr::width(g);
                if (*cw > cont_w || piece_w > 0)
                    && cw.saturating_add(piece_w).saturating_add(gw) > budget
                {
                    if !piece.is_empty() {
                        cur.push(Span::styled(std::mem::take(&mut piece), style));
                        *cw = cw.saturating_add(piece_w);
                        piece_w = 0;
                    }
                    out.push(Line::from(std::mem::take(cur)));
                    cur.extend(continuation_spans.iter().cloned());
                    *cw = cont_w;
                }
                piece.push_str(g);
                piece_w = piece_w.saturating_add(gw);
            }
            if !piece.is_empty() {
                cur.push(Span::styled(piece, style));
                *cw = cw.saturating_add(piece_w);
            }
            buf.clear();
            *buf_w = 0;
        };

        for g in chunk.text.graphemes(true) {
            if g == "\n" {
                flush_word(
                    &mut word_buf,
                    &mut word_w,
                    chunk.style,
                    &mut current,
                    &mut cur_w,
                    &mut lines,
                );
                lines.push(Line::from(std::mem::take(&mut current)));
                current.extend(continuation_spans.iter().cloned());
                cur_w = cont_w;
                continue;
            }
            let is_ws = g.chars().all(char::is_whitespace);
            let gw = UnicodeWidthStr::width(g);
            if is_ws {
                flush_word(
                    &mut word_buf,
                    &mut word_w,
                    chunk.style,
                    &mut current,
                    &mut cur_w,
                    &mut lines,
                );
                if cur_w > cont_w && cur_w.saturating_add(gw) <= budget {
                    current.push(Span::styled(g.to_owned(), chunk.style));
                    cur_w = cur_w.saturating_add(gw);
                }
            } else {
                word_buf.push_str(g);
                word_w = word_w.saturating_add(gw);
            }
        }
        flush_word(
            &mut word_buf,
            &mut word_w,
            chunk.style,
            &mut current,
            &mut cur_w,
            &mut lines,
        );
    }

    if !current.is_empty() {
        lines.push(Line::from(current));
    }
    lines
}

pub fn render_markdown(md: &str, theme: &TuiTheme, max_width: u16) -> Vec<Line<'static>> {
    let width = usize::from(max_width.max(4));
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    let parser = Parser::new_ext(md, opts);
    let mut out: Vec<Line<'static>> = Vec::new();
    let mut style_stack: Vec<Style> = vec![theme.text_style()];
    let mut pending: Vec<InlineChunk> = Vec::new();
    let mut blockquote_depth: usize = 0;
    let mut list_stack: Vec<Option<u64>> = Vec::new();
    let mut item_needs_bullet = false;
    let mut heading_level: Option<HeadingLevel> = None;
    let mut in_code_block = false;
    let mut code_lang = CodeLang::Plain;
    let mut code_fence_label = String::new();
    let mut code_buf = String::new();
    let mut in_table_row = false;
    let mut in_table_head = false;
    let mut table_row_cells: Vec<String> = Vec::new();
    let mut current_cell = String::new();
    let mut active_link_dest: Option<String> = None;

    let current_style = |stack: &[Style]| -> Style {
        stack.last().copied().unwrap_or_else(|| theme.text_style())
    };

    let build_prefixes = |bq: usize,
                          lists: &[Option<u64>],
                          bullet: bool,
                          t: &TuiTheme|
     -> (Vec<Span<'static>>, Vec<Span<'static>>) {
        let mut first = Vec::new();
        let mut cont = Vec::new();
        let max_prefix_cells = width.saturating_div(3).max(2);
        let mut used_prefix = 0usize;
        for _ in 0..bq.min(MAX_BLOCKQUOTE_DEPTH) {
            if used_prefix.saturating_add(2) > max_prefix_cells {
                break;
            }
            let bar = Span::styled(String::from("│ "), Style::default().fg(t.accent_deep));
            first.push(bar.clone());
            cont.push(bar);
            used_prefix = used_prefix.saturating_add(2);
        }
        let depth = lists.len().min(MAX_LIST_DEPTH);
        if depth > 0 {
            let indent_levels = depth
                .saturating_sub(1)
                .min(max_prefix_cells.saturating_sub(used_prefix) / 2);
            let indent = "  ".repeat(indent_levels);
            if !indent.is_empty() {
                first.push(Span::raw(indent.clone()));
                cont.push(Span::raw(indent));
            }
            if bullet {
                let marker = match lists.last().copied().flatten() {
                    Some(n) => format!("{n}. "),
                    None => String::from("· "),
                };
                let pad = " ".repeat(UnicodeWidthStr::width(marker.as_str()));
                first.push(Span::styled(marker, t.accent_style()));
                cont.push(Span::raw(pad));
            } else {
                first.push(Span::raw(String::from("  ")));
                cont.push(Span::raw(String::from("  ")));
            }
        }
        (first, cont)
    };

    let flush_inline = |pending: &mut Vec<InlineChunk>,
                        out: &mut Vec<Line<'static>>,
                        bq: usize,
                        lists: &[Option<u64>],
                        bullet: &mut bool,
                        heading: Option<HeadingLevel>,
                        t: &TuiTheme| {
        if pending.is_empty() {
            return;
        }
        let (first, cont) = build_prefixes(bq, lists, *bullet, t);
        *bullet = false;
        let wrapped = wrap_styled_chunks(pending, &first, &cont, width);
        pending.clear();
        out.extend(wrapped);
        if matches!(heading, Some(HeadingLevel::H1)) {
            let rule_len = width.min(48);
            out.push(Line::from(Span::styled(
                "─".repeat(rule_len),
                Style::default().fg(t.accent_deep),
            )));
        }
    };

    for event in parser {
        match event {
            Event::Start(Tag::Paragraph) => {}
            Event::End(TagEnd::Paragraph) => {
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    None,
                    theme,
                );
                out.push(Line::default());
            }
            Event::Start(Tag::Heading { level, .. }) => {
                heading_level = Some(level);
                let h_style = match level {
                    HeadingLevel::H1 => Style::default()
                        .fg(theme.accent_hi)
                        .add_modifier(Modifier::BOLD),
                    HeadingLevel::H2 => Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                    _ => Style::default()
                        .fg(theme.text)
                        .add_modifier(Modifier::BOLD),
                };
                style_stack.push(h_style);
            }
            Event::End(TagEnd::Heading(_)) => {
                let lvl = heading_level.take();
                if style_stack.len() > 1 {
                    let _ = style_stack.pop();
                }
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    lvl,
                    theme,
                );
                out.push(Line::default());
            }
            Event::Start(Tag::BlockQuote(_)) => {
                blockquote_depth = blockquote_depth.saturating_add(1);
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    None,
                    theme,
                );
                blockquote_depth = blockquote_depth.saturating_sub(1);
            }
            Event::Start(Tag::List(start)) => {
                list_stack.push(start);
            }
            Event::End(TagEnd::List(_)) => {
                let _ = list_stack.pop();
                if list_stack.is_empty() {
                    out.push(Line::default());
                }
            }
            Event::Start(Tag::Item) => {
                item_needs_bullet = true;
            }
            Event::End(TagEnd::Item) => {
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    None,
                    theme,
                );
                if let Some(Some(num)) = list_stack.last_mut() {
                    *num = num.saturating_add(1);
                }
            }
            Event::Start(Tag::Emphasis) => {
                let s = current_style(&style_stack).add_modifier(Modifier::ITALIC);
                style_stack.push(s);
            }
            Event::End(TagEnd::Emphasis) => {
                if style_stack.len() > 1 {
                    let _ = style_stack.pop();
                }
            }
            Event::Start(Tag::Strong) => {
                let s = current_style(&style_stack).add_modifier(Modifier::BOLD);
                style_stack.push(s);
            }
            Event::End(TagEnd::Strong) => {
                if style_stack.len() > 1 {
                    let _ = style_stack.pop();
                }
            }
            Event::Start(Tag::Strikethrough) => {
                let s = current_style(&style_stack)
                    .fg(theme.muted)
                    .add_modifier(Modifier::CROSSED_OUT);
                style_stack.push(s);
            }
            Event::End(TagEnd::Strikethrough) => {
                if style_stack.len() > 1 {
                    let _ = style_stack.pop();
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                active_link_dest = Some(sanitize_terminal_text(dest_url.as_ref()));
                let s = Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::UNDERLINED);
                style_stack.push(s);
            }
            Event::End(TagEnd::Link) => {
                if style_stack.len() > 1 {
                    let _ = style_stack.pop();
                }
                if let Some(dest) = active_link_dest.take()
                    && !dest.is_empty()
                {
                    if in_table_row {
                        current_cell.push_str(&format!(" ({dest})"));
                    } else {
                        pending.push(InlineChunk {
                            text: format!(" ({dest})"),
                            style: theme.muted_style(),
                        });
                    }
                }
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    None,
                    theme,
                );
                in_code_block = true;
                code_buf.clear();
                let info = match kind {
                    CodeBlockKind::Fenced(tag) => sanitize_terminal_text(tag.as_ref()),
                    CodeBlockKind::Indented => String::new(),
                };
                code_lang = CodeLang::from_fence(&info);
                code_fence_label = info.trim().to_owned();
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                let raw_badge = if code_fence_label.is_empty() {
                    String::from("code")
                } else {
                    code_fence_label.clone()
                };
                let badge = truncate_cells(&raw_badge, width.saturating_sub(4));
                let badge_w = UnicodeWidthStr::width(badge.as_str());
                let bar_fill = "─".repeat(width.saturating_sub(badge_w.saturating_add(4)).min(36));
                let head_spans = clamp_spans_to_width(
                    vec![
                        Span::styled(String::from("╭─ "), Style::default().fg(theme.border)),
                        Span::styled(badge, theme.accent_style()),
                        Span::styled(format!(" {bar_fill}"), Style::default().fg(theme.border)),
                    ],
                    width,
                );
                out.push(Line::from(head_spans));
                for raw_line in code_buf.lines() {
                    let mut spans = vec![Span::styled(
                        String::from("│ "),
                        Style::default().fg(theme.border),
                    )];
                    spans.extend(tokenize_code_line(raw_line, code_lang, theme));
                    out.push(Line::from(clamp_spans_to_width(spans, width)));
                }
                let foot_len = width.saturating_sub(1).min(39);
                out.push(Line::from(Span::styled(
                    format!("╰{}", "─".repeat(foot_len)),
                    Style::default().fg(theme.border),
                )));
                out.push(Line::default());
                code_buf.clear();
            }
            Event::Start(Tag::TableHead) => {
                in_table_head = true;
                in_table_row = true;
                table_row_cells.clear();
            }
            Event::End(TagEnd::TableHead) => {
                if !table_row_cells.is_empty() {
                    let joined = truncate_cells(&table_row_cells.join(" │ "), width);
                    out.push(Line::from(Span::styled(
                        joined,
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    )));
                    out.push(Line::from(Span::styled(
                        "─".repeat(width.min(60)),
                        Style::default().fg(theme.border),
                    )));
                }
                table_row_cells.clear();
                in_table_head = false;
                in_table_row = false;
            }
            Event::Start(Tag::TableRow) => {
                in_table_row = true;
                table_row_cells.clear();
            }
            Event::End(TagEnd::TableRow) => {
                if !table_row_cells.is_empty() {
                    let style = if in_table_head {
                        theme.accent_style()
                    } else {
                        theme.text_style()
                    };
                    let joined = truncate_cells(&table_row_cells.join(" │ "), width);
                    out.push(Line::from(Span::styled(joined, style)));
                }
                table_row_cells.clear();
                in_table_row = false;
            }
            Event::Start(Tag::TableCell) => {
                current_cell.clear();
            }
            Event::End(TagEnd::TableCell) => {
                table_row_cells.push(std::mem::take(&mut current_cell));
            }
            Event::End(TagEnd::Table) => {
                out.push(Line::default());
            }
            Event::Text(text) => {
                if in_code_block {
                    code_buf.push_str(text.as_ref());
                } else if in_table_row {
                    current_cell.push_str(&sanitize_terminal_text(text.as_ref()));
                } else {
                    pending.push(InlineChunk {
                        text: sanitize_terminal_text(text.as_ref()),
                        style: current_style(&style_stack),
                    });
                }
            }
            Event::Code(code) => {
                let safe = sanitize_terminal_text(code.as_ref());
                if in_table_row {
                    current_cell.push_str(&safe);
                } else {
                    let code_style = Style::default()
                        .fg(theme.accent_hi)
                        .bg(theme.surface);
                    pending.push(InlineChunk {
                        text: format!("`{safe}`"),
                        style: code_style,
                    });
                }
            }
            Event::TaskListMarker(checked) => {
                let (glyph, style) = if checked {
                    ("[✔] ", theme.success_style())
                } else {
                    ("[ ] ", theme.muted_style())
                };
                pending.push(InlineChunk {
                    text: glyph.to_owned(),
                    style,
                });
            }
            Event::SoftBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else if !in_table_row {
                    pending.push(InlineChunk {
                        text: String::from(" "),
                        style: current_style(&style_stack),
                    });
                }
            }
            Event::HardBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else if !in_table_row {
                    pending.push(InlineChunk {
                        text: String::from("\n"),
                        style: current_style(&style_stack),
                    });
                }
            }
            Event::Rule => {
                flush_inline(
                    &mut pending,
                    &mut out,
                    blockquote_depth,
                    &list_stack,
                    &mut item_needs_bullet,
                    None,
                    theme,
                );
                out.push(Line::from(Span::styled(
                    "─".repeat(width.min(60)),
                    Style::default().fg(theme.border),
                )));
            }
            _ => {}
        }
    }

    flush_inline(
        &mut pending,
        &mut out,
        blockquote_depth,
        &list_stack,
        &mut item_needs_bullet,
        heading_level,
        theme,
    );

    while out.last().is_some_and(|l| l.spans.is_empty()) {
        let _ = out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ColorDepth;

    #[test]
    fn renders_headings_code_blocks_tables_and_strips_ansi_injection() {
        let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
        let md = "# Baby Pwn\n\nExploit `malloc` via \x1b[31mred\x1b[0m\n\n```python\ndef solve(p):\n    return 0xdeadbeef\n```\n\n```asm\nmov rax, 0x3b\nsyscall\n```\n\n| Mitig | Status |\n|---|---|\n| NX | ON |\n";
        let lines = render_markdown(md, &theme, 64);
        assert!(!lines.is_empty());
        let plain: String = lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(plain.contains("Baby Pwn"));
        assert!(plain.contains("def solve(p):"));
        assert!(plain.contains("syscall"));
        assert!(plain.contains("NX"));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn handles_zero_and_tiny_widths_with_cjk_and_vietnamese() {
        let theme = TuiTheme::from_name("cyberpunk", ColorDepth::TrueColor);
        let md = "Thử thách mật mã học 你好世界 \u{202E}reversed\u{202C} `inline_code_token`";
        for w in [0u16, 1, 4, 10, 40] {
            let lines = render_markdown(md, &theme, w);
            assert!(!lines.is_empty());
        }
    }

    #[test]
    fn lexical_tokenizer_covers_all_ctf_languages() {
        let theme = TuiTheme::from_name("dracula", ColorDepth::TrueColor);
        let md = concat!(
            "```c\n#include <stdio.h>\nint main() { return 0; }\n```\n",
            "```rust\npub fn check(x: u64) -> bool { x == 0x1337 }\n```\n",
            "```bash\nexport FLAG=$HOME\ncurl -s http://127.0.0.1\n```\n",
            "```js\nconst req = async () => await fetch(`/api`);\n```\n",
            "```json\n{\"key\": true, \"count\": 42}\n```\n",
            "```dockerfile\nFROM ubuntu:24.04\nEXPOSE 1337\n```\n",
            "```http\nPOST /submit HTTP/1.1\nHost: ctf.local\n```\n"
        );
        let lines = render_markdown(md, &theme, 80);
        assert!(lines.len() >= 18);
    }

    #[test]
    fn wraps_unbroken_long_tokens_preserves_rust_lifetimes_and_table_links_and_caps_nesting() {
        let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
        let long_url = "https://ctf.example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let wrapped = render_markdown(long_url, &theme, 20);
        assert!(wrapped.len() >= 3);
        for line in &wrapped {
            let line_str: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            assert!(
                UnicodeWidthStr::width(line_str.as_str()) <= 20,
                "line exceeded width 20: {line_str}"
            );
        }

        let rust_spans = tokenize_code_line("fn f<'a>(s: &'a str, c: 'x') -> &'static str", CodeLang::Rust, &theme);
        let str_color = theme.success;
        let kw_color = theme.accent;
        assert!(rust_spans.iter().any(|s| s.content.as_ref() == "'a" && s.style.fg != Some(str_color)));
        assert!(rust_spans.iter().any(|s| s.content.as_ref() == "'x'" && s.style.fg == Some(str_color)));
        assert!(rust_spans.iter().any(|s| s.content.as_ref() == "fn" && s.style.fg == Some(kw_color)));
        assert!(rust_spans.iter().any(|s| s.content.as_ref() == "str" && s.style.fg != Some(str_color)));

        let table_md = "| Name | Link |\n|---|---|\n| Docs | [portal](https://ctf.local/docs) |\n";
        let table_lines = render_markdown(table_md, &theme, 80);
        let table_text: Vec<String> = table_lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect();
        assert!(table_text.iter().any(|l| l.contains("Docs") && l.contains("https://ctf.local/docs")));
        assert!(!table_text.last().is_some_and(|l| l.trim().starts_with("(https://")));

        let deep_bq = format!("{}deep quote text", "> ".repeat(64));
        let bq_lines = render_markdown(&deep_bq, &theme, 30);
        assert!(!bq_lines.is_empty());
        for line in &bq_lines {
            let s: String = line.spans.iter().map(|sp| sp.content.as_ref()).collect();
            assert!(UnicodeWidthStr::width(s.as_str()) <= 30);
        }
    }

    #[test]
    fn markdown_cache_reuses_parsed_lines_across_identical_keys() {
        let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
        let mut cache = MarkdownCache::default();
        let first = cache.get_or_render("1", "# Title\n\nBody text", 0, 60, 1, &theme);
        let second = cache.get_or_render("1", "# Title\n\nBody text", 0, 60, 1, &theme);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.stats(), (1, 1));
        let third = cache.get_or_render("1", "# Title\n\nBody text", 1, 60, 1, &theme);
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(cache.stats(), (1, 2));
    }

    #[test]
    fn code_blocks_and_tables_clamp_to_viewport_width() {
        let theme = TuiTheme::from_name("exodia", ColorDepth::TrueColor);
        let md = concat!(
            "```very_long_custom_language_label_exceeding_pane\n",
            "let payload = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\";\n",
            "```\n\n",
            "| VeryLongHeaderColumnOne | VeryLongHeaderColumnTwo | VeryLongHeaderColumnThree |\n",
            "|---|---|---|\n",
            "| cell_aaaaaaaaaaaaaaaaaaaa | cell_bbbbbbbbbbbbbbbbbbbb | cell_cccccccccccccccccccc |\n"
        );
        let lines = render_markdown(md, &theme, 28);
        assert!(!lines.is_empty());
        for line in &lines {
            let s: String = line.spans.iter().map(|sp| sp.content.as_ref()).collect();
            assert!(
                UnicodeWidthStr::width(s.as_str()) <= 28,
                "rendered line exceeded width 28: {s}"
            );
        }
    }
}

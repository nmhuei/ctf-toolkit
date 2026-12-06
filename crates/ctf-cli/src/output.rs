use crate::args::OutputFormatArg;
use crate::i18n::{Lang, MsgKey, tr};
use anstream::{AutoStream, ColorChoice};
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text, truncate_cells};
use ctf_core::theme::brand::{
    FULL_LOGO, LOGO_END, LOGO_MID, LOGO_START, OPERATION_RAMPS, WIDE_THRESHOLD,
    brand_name_for_palette, build_operation_ramps, gradient_n_stops, hex_to_rgb,
};
use ctf_core::theme::glyphs::{
    BRANCH, DOT, FAIL, METER_EMPTY, METER_FILL, OK, RAIL_GLYPH, WARN,
};
use ctf_core::theme::{Palette, Rgb};
use owo_colors::OwoColorize;
use serde::Serialize;
use std::io::{self, IsTerminal, Write};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAJOR_VERSION_TAG: &str = "v4";
const TABLE_GUTTER: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColAlign {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColPriority {
    Pin,
    Protect,
    Flex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellTone {
    Default,
    Bold,
    Accent,
    AccentHi,
    Muted,
    Faint,
    Success,
    Warning,
    Error,
    FirstBlood,
    Category(String),
}

#[derive(Debug, Clone)]
pub struct TableColSpec<'a> {
    pub header: &'a str,
    pub align: ColAlign,
    pub priority: ColPriority,
    pub min_width: usize,
    pub max_width: Option<usize>,
}

impl<'a> TableColSpec<'a> {
    pub const fn new(
        header: &'a str,
        align: ColAlign,
        priority: ColPriority,
        min_width: usize,
        max_width: Option<usize>,
    ) -> Self {
        Self {
            header,
            align,
            priority,
            min_width,
            max_width,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StyledCell {
    pub lines: Vec<(String, CellTone)>,
}

impl StyledCell {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            lines: vec![(text.into(), CellTone::Default)],
        }
    }

    pub fn toned(text: impl Into<String>, tone: CellTone) -> Self {
        Self {
            lines: vec![(text.into(), tone)],
        }
    }

    pub fn lines(lines: Vec<(String, CellTone)>) -> Self {
        if lines.is_empty() {
            Self::plain(String::new())
        } else {
            Self { lines }
        }
    }

    pub fn plain_text(&self) -> String {
        self.lines
            .iter()
            .map(|(s, _)| sanitize_plain_cell(s))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

pub fn apply_cell_tone(pal: &Palette, text: &str, tone: &CellTone) -> String {
    match tone {
        CellTone::Default => text.to_owned(),
        CellTone::Bold => format!("{}", text.bold()),
        CellTone::Accent => {
            let rgb = hex_to_rgb(pal.accent);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b))
        }
        CellTone::AccentHi => {
            let rgb = hex_to_rgb(pal.accent_hi);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
        CellTone::Muted => {
            let rgb = hex_to_rgb(pal.muted);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b))
        }
        CellTone::Faint => {
            let rgb = hex_to_rgb(pal.faint);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b))
        }
        CellTone::Success => {
            let rgb = hex_to_rgb(pal.success);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
        CellTone::Warning => {
            let rgb = hex_to_rgb(pal.warning);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
        CellTone::Error => {
            let rgb = hex_to_rgb(pal.error);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
        CellTone::FirstBlood => {
            let rgb = hex_to_rgb(pal.firstblood);
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
        CellTone::Category(cat) => {
            let rgb = hex_to_rgb(pal.category_hex(cat));
            format!("{}", text.truecolor(rgb.r, rgb.g, rgb.b).bold())
        }
    }
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", (ms as f64) / 1_000.0)
    } else if ms < 3_600_000 {
        let total_secs = ms / 1_000;
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        format!("{mins}m{secs:02}s")
    } else {
        let total_mins = ms / 60_000;
        let hours = total_mins / 60;
        let mins = total_mins % 60;
        format!("{hours}h{mins:02}m")
    }
}

pub fn format_tokens(tokens: u64) -> String {
    if tokens < 1_000 {
        tokens.to_string()
    } else if tokens < 1_000_000 {
        format!("{:.1}k", (tokens as f64) / 1_000.0)
    } else {
        format!("{:.2}M", (tokens as f64) / 1_000_000.0)
    }
}

pub fn render_meter(pal: &Palette, ratio: f64, width: usize, stops: &[Rgb]) -> String {
    let w = width.max(1);
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = ((clamped * (w as f64)).round() as usize).min(w);
    let colors = if stops.is_empty() {
        gradient_n_stops(&[hex_to_rgb(pal.accent), hex_to_rgb(pal.success)], w.max(2))
    } else {
        gradient_n_stops(stops, w.max(2))
    };
    let faint = hex_to_rgb(pal.faint);
    let mut out = String::new();
    for idx in 0..w {
        if idx < filled {
            let rgb = colors
                .get(idx)
                .copied()
                .unwrap_or_else(|| hex_to_rgb(pal.success));
            out.push_str(&format!(
                "{}",
                METER_FILL.truecolor(rgb.r, rgb.g, rgb.b).bold()
            ));
        } else {
            out.push_str(&format!(
                "{}",
                METER_EMPTY.truecolor(faint.r, faint.g, faint.b)
            ));
        }
    }
    out
}

pub fn render_section_rule(pal: &Palette, title: &str, width: usize) -> String {
    let clean = sanitize_plain_cell(title);
    let trimmed = clean.trim();
    let accent = hex_to_rgb(pal.accent);
    let border = hex_to_rgb(pal.border);
    let total_w = width.max(12);
    if trimmed.is_empty() {
        let rule = "─".repeat(total_w);
        return format!("{}", rule.truecolor(border.r, border.g, border.b));
    }
    let prefix = "── ";
    let title_w = UnicodeWidthStr::width(trimmed);
    let used = 4usize.saturating_add(title_w);
    let tail_len = total_w.saturating_sub(used).max(2);
    let tail = "─".repeat(tail_len);
    format!(
        "{}{} {}",
        prefix.truecolor(border.r, border.g, border.b),
        trimmed.truecolor(accent.r, accent.g, accent.b).bold(),
        tail.truecolor(border.r, border.g, border.b)
    )
}

pub fn render_bot_state_badge(state: &str) -> (&'static str, CellTone) {
    match state.trim().to_ascii_lowercase().as_str() {
        "solved" | "verified" => (OK, CellTone::Success),
        "speculative_running" | "running" | "planning" | "verifying" | "auditing" | "scouting" => {
            ("▸", CellTone::Accent)
        }
        "distilling" | "poison_and_recover" | "model_switch" | "cooldown_wait" => {
            (WARN, CellTone::Warning)
        }
        "exhausted" | "quarantined_refused" | "stale_crashed" | "failed" => {
            (FAIL, CellTone::Error)
        }
        _ => (DOT, CellTone::Muted),
    }
}

pub fn operation_ramps_for_palette(pal: &Palette) -> [(Rgb, Rgb); 8] {
    if pal.name == "exodia" {
        OPERATION_RAMPS
    } else {
        build_operation_ramps(pal)
    }
}

fn logo_stops_for_palette(pal: &Palette) -> [Rgb; 3] {
    if pal.name == "exodia" {
        [LOGO_START, LOGO_MID, LOGO_END]
    } else {
        [
            hex_to_rgb(pal.accent),
            hex_to_rgb(pal.accent_hi),
            hex_to_rgb(pal.firstblood),
        ]
    }
}

pub fn terminal_width(explicit: Option<usize>) -> usize {
    if let Some(w) = explicit {
        return w.max(20);
    }
    if io::stdout().is_terminal()
        && let Ok((cols, _)) = crossterm::terminal::size()
        && cols > 0
    {
        return usize::from(cols).max(20);
    }
    if let Ok(raw) = std::env::var("COLUMNS")
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed > 0
    {
        return parsed.max(20);
    }
    crossterm::terminal::size()
        .ok()
        .filter(|(cols, _)| *cols > 0)
        .map(|(cols, _)| usize::from(cols).max(20))
        .unwrap_or(WIDE_THRESHOLD)
}

pub fn sanitize_plain_cell(raw: &str) -> String {
    let flattened: String = raw
        .chars()
        .map(|ch| {
            if matches!(ch, '\t' | '\n' | '\r') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    sanitize_terminal_text(&flattened)
}

pub fn render_operation_rail(
    pal: &Palette,
    cells_per_stage: usize,
    separator: &str,
) -> (String, usize) {
    let cells = cells_per_stage.max(1);
    let ramps = operation_ramps_for_palette(pal);
    let sep_w = UnicodeWidthStr::width(separator);
    let glyph_w = UnicodeWidthStr::width(RAIL_GLYPH).max(1);
    let mut out = String::new();
    let mut plain_w = 0usize;
    for (idx, (start, end)) in ramps.iter().enumerate() {
        let colors = gradient_n_stops(&[*start, *end], cells.max(2));
        for step in 0..cells {
            let rgb = colors.get(step).copied().unwrap_or(*end);
            out.push_str(&format!(
                "{}",
                RAIL_GLYPH.truecolor(rgb.r, rgb.g, rgb.b).bold()
            ));
            plain_w = plain_w.saturating_add(glyph_w);
        }
        if idx.saturating_add(1) < ramps.len() {
            out.push_str(separator);
            plain_w = plain_w.saturating_add(sep_w);
        }
    }
    (out, plain_w)
}

pub fn render_gradient_text(value: &str, stops: &[Rgb]) -> String {
    let width = UnicodeWidthStr::width(value).max(1);
    let colors = gradient_n_stops(stops, width.max(2));
    let mut out = String::new();
    let mut pos = 0usize;
    for ch in value.chars() {
        let ch_w = UnicodeWidthChar::width(ch).unwrap_or(1).max(1);
        if ch.is_whitespace() {
            out.push(ch);
        } else {
            let color_idx = pos.min(colors.len().saturating_sub(1));
            let rgb = colors.get(color_idx).copied().unwrap_or(LOGO_START);
            out.push_str(&format!("{}", ch.truecolor(rgb.r, rgb.g, rgb.b).bold()));
        }
        pos = pos.saturating_add(ch_w);
    }
    out
}

pub fn render_app_header(
    pal: &Palette,
    command: &str,
    context: &str,
    timestamp: &str,
    width: Option<usize>,
) -> String {
    let cols = terminal_width(width);
    let brand = brand_name_for_palette(pal);
    let clean_cmd = sanitize_plain_cell(command);
    let cmd = {
        let trimmed = clean_cmd.trim();
        if trimmed.is_empty() {
            "console"
        } else {
            trimmed
        }
    };
    let ctx = sanitize_plain_cell(context).trim().to_owned();
    let stamp = sanitize_plain_cell(timestamp).trim().to_owned();

    let (rail, rail_w) = if cols < 46 {
        (String::new(), 0)
    } else {
        let cells = if cols < 60 {
            1
        } else if cols < 100 {
            2
        } else {
            3
        };
        render_operation_rail(pal, cells, " ")
    };

    let muted_rgb = hex_to_rgb(pal.muted);
    let accent_rgb = hex_to_rgb(pal.accent);

    let mut right = String::new();
    let mut right_plain_w = 0usize;
    if !stamp.is_empty() && cols >= 100 {
        right.push_str(&format!("{}", stamp.dimmed()));
        right.push_str(&format!("{}", format!(" {DOT} ").dimmed()));
        right_plain_w = right_plain_w
            .saturating_add(UnicodeWidthStr::width(stamp.as_str()))
            .saturating_add(UnicodeWidthStr::width(DOT))
            .saturating_add(2);
    }
    right.push_str(&format!(
        "{}",
        MAJOR_VERSION_TAG
            .truecolor(muted_rgb.r, muted_rgb.g, muted_rgb.b)
            .bold()
    ));
    right_plain_w = right_plain_w.saturating_add(UnicodeWidthStr::width(MAJOR_VERSION_TAG));

    let left_plain_full = if ctx.is_empty() {
        format!("{brand} // {cmd}")
    } else {
        format!("{brand} // {cmd} {DOT} {ctx}")
    };
    let extra_gap = if rail_w > 0 { 2 } else { 1 };
    let left_budget = cols
        .saturating_sub(rail_w.saturating_add(right_plain_w).saturating_add(extra_gap))
        .max(1);
    let left_plain_len = UnicodeWidthStr::width(left_plain_full.as_str());

    let (left_styled, left_w) = if left_plain_len <= left_budget {
        let mut s = String::new();
        s.push_str(&format!(
            "{}",
            brand
                .truecolor(accent_rgb.r, accent_rgb.g, accent_rgb.b)
                .bold()
        ));
        s.push_str(&format!("{}", " // ".dimmed()));
        s.push_str(&format!("{}", cmd.bold()));
        if !ctx.is_empty() {
            s.push_str(&format!("{}", format!(" {DOT} ").dimmed()));
            s.push_str(&format!("{}", ctx.dimmed()));
        }
        (s, left_plain_len)
    } else {
        let truncated = truncate_cells(&left_plain_full, left_budget);
        let w = UnicodeWidthStr::width(truncated.as_str());
        let styled = format!(
            "{}",
            truncated
                .truecolor(accent_rgb.r, accent_rgb.g, accent_rgb.b)
                .bold()
        );
        (styled, w)
    };

    if rail_w == 0 {
        let free = cols.saturating_sub(left_w.saturating_add(right_plain_w)).max(1);
        format!("{left_styled}{}{right}", " ".repeat(free))
    } else {
        let free = cols
            .saturating_sub(left_w.saturating_add(rail_w).saturating_add(right_plain_w))
            .max(2);
        let pad = " ".repeat(free.saturating_sub(1).max(1));
        format!("{left_styled} {rail}{pad}{right}")
    }
}

pub fn render_compact_brand(pal: &Palette, command: &str, width: Option<usize>) -> String {
    let cols = terminal_width(width);
    let brand = brand_name_for_palette(pal);
    let [start_rgb, _, end_rgb] = logo_stops_for_palette(pal);

    let mut left_plain = brand.clone();
    let mut left_styled = format!(
        "{}",
        brand
            .truecolor(start_rgb.r, start_rgb.g, start_rgb.b)
            .bold()
    );
    let clean_cmd = sanitize_plain_cell(command);
    let cmd = clean_cmd.trim();
    if !cmd.is_empty() {
        left_plain.push_str(" // ");
        left_plain.push_str(cmd);
        left_styled.push_str(&format!("{}", " // ".dimmed()));
        left_styled.push_str(&format!("{}", cmd.bold()));
    }
    let gap = cols
        .saturating_sub(
            UnicodeWidthStr::width(left_plain.as_str())
                .saturating_add(UnicodeWidthStr::width(MAJOR_VERSION_TAG)),
        )
        .max(1);
    let line1 = format!(
        "{left_styled}{}{}",
        " ".repeat(gap),
        MAJOR_VERSION_TAG
            .truecolor(end_rgb.r, end_rgb.g, end_rgb.b)
            .bold()
    );
    let sep = if cols < 60 { " " } else { "  " };
    let sep_w = UnicodeWidthStr::width(sep);
    let avail = cols.saturating_sub(7usize.saturating_mul(sep_w)).max(8);
    let cells = (avail / 8).clamp(1, 4);
    let (rail, rail_w) = render_operation_rail(pal, cells, sep);
    let rail_pad = " ".repeat(cols.saturating_sub(rail_w) / 2);
    format!("{line1}\n{rail_pad}{rail}")
}

pub fn render_splash(pal: &Palette, width: Option<usize>) -> String {
    let cols = terminal_width(width);
    if cols < WIDE_THRESHOLD {
        return render_compact_brand(pal, "", Some(cols));
    }
    let stops = logo_stops_for_palette(pal);
    let [_, mid_rgb, _] = stops;
    let block_w = FULL_LOGO
        .iter()
        .map(|line| UnicodeWidthStr::width(*line))
        .max()
        .unwrap_or(WIDE_THRESHOLD);
    let block_pad = " ".repeat(cols.saturating_sub(block_w) / 2);
    let mut out = String::new();
    for line in FULL_LOGO {
        out.push_str(&block_pad);
        out.push_str(&render_gradient_text(line, &stops));
        out.push('\n');
    }
    let brand = brand_name_for_palette(pal);
    let (rail, rail_w) = render_operation_rail(pal, 4, "  ");
    let footer_plain_w = UnicodeWidthStr::width(brand.as_str())
        .saturating_add(2)
        .saturating_add(UnicodeWidthStr::width(MAJOR_VERSION_TAG))
        .saturating_add(3)
        .saturating_add(rail_w);
    let footer_pad = " ".repeat(cols.saturating_sub(footer_plain_w) / 2);
    out.push_str(&footer_pad);
    out.push_str(&format!(
        "{}",
        brand.truecolor(mid_rgb.r, mid_rgb.g, mid_rgb.b).bold()
    ));
    out.push_str(&format!("{}", format!("  {MAJOR_VERSION_TAG}").dimmed()));
    out.push_str("   ");
    out.push_str(&rail);
    out
}

pub fn render_palette_swatch(pal: &Palette) -> String {
    let chips = [
        hex_to_rgb(pal.accent),
        hex_to_rgb(pal.accent_hi),
        hex_to_rgb(pal.success),
        hex_to_rgb(pal.warning),
        hex_to_rgb(pal.error),
        hex_to_rgb(pal.firstblood),
    ];
    let mut out = String::new();
    for rgb in chips {
        out.push_str(&format!("{}", "■".truecolor(rgb.r, rgb.g, rgb.b)));
    }
    out
}

fn split_hard_cells(token: &str, max_width: usize) -> Vec<String> {
    let cap = max_width.max(1);
    let mut out = Vec::new();
    let mut current = String::new();
    let mut current_w = 0usize;
    for ch in token.chars() {
        let ch_w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if current_w.saturating_add(ch_w) > cap && !current.is_empty() {
            out.push(current);
            current = String::new();
            current_w = 0;
        }
        current.push(ch);
        current_w = current_w.saturating_add(ch_w);
    }
    if !current.is_empty() {
        out.push(current);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn tokenize_for_wrap(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(current);
                current = String::new();
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn split_on_slash_if_needed(token: &str, max_width: usize) -> Vec<String> {
    if UnicodeWidthStr::width(token) <= max_width || !token.contains('/') {
        return split_hard_cells(token, max_width);
    }
    let mut parts = Vec::new();
    let mut current = String::new();
    for seg in token.split_inclusive('/') {
        let seg_w = UnicodeWidthStr::width(seg);
        let cur_w = UnicodeWidthStr::width(current.as_str());
        if cur_w > 0 && cur_w.saturating_add(seg_w) > max_width {
            parts.push(current);
            current = String::new();
        }
        if seg_w > max_width {
            if !current.is_empty() {
                parts.push(current);
                current = String::new();
            }
            parts.extend(split_hard_cells(seg, max_width));
        } else {
            current.push_str(seg);
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

fn wrap_plain_line(raw: &str, max_width: usize) -> Vec<String> {
    let clean = sanitize_plain_cell(raw);
    let cap = max_width.max(1);
    if UnicodeWidthStr::width(clean.as_str()) <= cap {
        return vec![clean];
    }
    if clean.contains(", ") {
        let mut lines = Vec::new();
        let mut current = String::new();
        let mut parts = clean.split(", ").peekable();
        while let Some(part) = parts.next() {
            let piece = if parts.peek().is_some() {
                format!("{part},")
            } else {
                part.to_owned()
            };
            let piece_w = UnicodeWidthStr::width(piece.as_str());
            let cur_w = UnicodeWidthStr::width(current.as_str());
            if cur_w == 0 {
                if piece_w <= cap {
                    current = piece;
                } else {
                    lines.extend(wrap_whitespace_line(&piece, cap));
                }
            } else if cur_w.saturating_add(1).saturating_add(piece_w) <= cap {
                current.push(' ');
                current.push_str(&piece);
            } else {
                lines.push(current);
                if piece_w <= cap {
                    current = piece;
                } else {
                    lines.extend(wrap_whitespace_line(&piece, cap));
                    current = String::new();
                }
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
        if !lines.is_empty() {
            return lines;
        }
    }
    wrap_whitespace_line(&clean, cap)
}

fn wrap_whitespace_line(clean: &str, cap: usize) -> Vec<String> {
    let tokens = tokenize_for_wrap(clean);
    if tokens.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for tok in tokens {
        let tok_w = UnicodeWidthStr::width(tok.as_str());
        let cur_w = UnicodeWidthStr::width(current.as_str());
        if cur_w == 0 {
            if tok_w <= cap {
                current = tok;
            } else {
                lines.extend(split_on_slash_if_needed(&tok, cap));
            }
        } else if cur_w.saturating_add(1).saturating_add(tok_w) <= cap {
            current.push(' ');
            current.push_str(&tok);
        } else {
            lines.push(current);
            if tok_w <= cap {
                current = tok;
            } else {
                lines.extend(split_on_slash_if_needed(&tok, cap));
                current = String::new();
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn pad_plain_to_width(plain: &str, width: usize, align: ColAlign) -> String {
    let vis_w = UnicodeWidthStr::width(plain);
    let fitted = if vis_w > width {
        truncate_cells(plain, width)
    } else {
        plain.to_owned()
    };
    let final_w = UnicodeWidthStr::width(fitted.as_str());
    let pad = width.saturating_sub(final_w);
    if pad == 0 {
        return fitted;
    }
    let spaces = " ".repeat(pad);
    match align {
        ColAlign::Left => format!("{fitted}{spaces}"),
        ColAlign::Right => format!("{spaces}{fitted}"),
    }
}

fn longest_unbreakable_token_width(raw: &str) -> usize {
    let clean = sanitize_plain_cell(raw);
    clean
        .split_whitespace()
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
}

fn allocate_column_widths(
    specs: &[TableColSpec<'_>],
    rows: &[Vec<StyledCell>],
    max_total_width: usize,
) -> Vec<usize> {
    let ncols = specs.len();
    if ncols == 0 {
        return Vec::new();
    }
    let gutter_total = ncols.saturating_sub(1).saturating_mul(TABLE_GUTTER);
    let avail = max_total_width.saturating_sub(gutter_total).max(ncols);

    let mut natural = vec![1usize; ncols];
    let mut token_max = vec![1usize; ncols];
    for (idx, spec) in specs.iter().enumerate() {
        let hw = UnicodeWidthStr::width(sanitize_plain_cell(spec.header).as_str()).max(1);
        let mut nat = hw;
        let mut tok = longest_unbreakable_token_width(spec.header).max(1);
        for row in rows {
            if let Some(cell) = row.get(idx) {
                for (line, _) in &cell.lines {
                    let clean = sanitize_plain_cell(line);
                    nat = nat.max(UnicodeWidthStr::width(clean.as_str()));
                    tok = tok.max(longest_unbreakable_token_width(&clean));
                }
            }
        }
        if let Some(cap) = spec.max_width {
            nat = nat.min(cap.max(1));
            tok = tok.min(cap.max(1));
        }
        if let Some(slot) = natural.get_mut(idx) {
            *slot = nat.max(1);
        }
        if let Some(slot) = token_max.get_mut(idx) {
            *slot = tok.max(1);
        }
    }

    let mut widths = vec![1usize; ncols];
    let mut remaining = avail;

    let mut flex_floor_reserve = 0usize;
    for (idx, spec) in specs.iter().enumerate() {
        if spec.priority == ColPriority::Flex {
            let nat = natural.get(idx).copied().unwrap_or(1);
            let floor = spec.min_width.min(nat).max(4);
            flex_floor_reserve = flex_floor_reserve.saturating_add(floor);
        }
    }

    for (idx, spec) in specs.iter().enumerate() {
        if spec.priority == ColPriority::Pin {
            let nat = natural.get(idx).copied().unwrap_or(1);
            let mut desired = nat.max(spec.min_width);
            if let Some(cap) = spec.max_width {
                desired = desired.min(cap.max(1));
            }
            let grant = desired.min(remaining.max(1));
            if let Some(w) = widths.get_mut(idx) {
                *w = grant;
            }
            remaining = remaining.saturating_sub(grant);
        }
    }

    for (idx, spec) in specs.iter().enumerate() {
        if spec.priority == ColPriority::Protect {
            let nat = natural.get(idx).copied().unwrap_or(1);
            let tok = token_max.get(idx).copied().unwrap_or(1);
            let mut desired = tok.max(spec.min_width).min(nat.max(spec.min_width));
            if let Some(cap) = spec.max_width {
                desired = desired.min(cap.max(1));
            }
            let budget = remaining.saturating_sub(flex_floor_reserve).max(spec.min_width.min(remaining));
            let grant = desired.min(budget).max(1);
            if let Some(w) = widths.get_mut(idx) {
                *w = grant;
            }
            remaining = remaining.saturating_sub(grant);
        }
    }

    let flex_indices: Vec<usize> = specs
        .iter()
        .enumerate()
        .filter(|(_, s)| s.priority == ColPriority::Flex)
        .map(|(i, _)| i)
        .collect();

    if !flex_indices.is_empty() {
        let mut flex_wants: Vec<(usize, usize)> = Vec::with_capacity(flex_indices.len());
        let mut total_want = 0usize;
        for &idx in &flex_indices {
            let nat = natural.get(idx).copied().unwrap_or(1);
            let cap = specs
                .get(idx)
                .and_then(|s| s.max_width)
                .unwrap_or(usize::MAX);
            let want = nat.min(cap).max(1);
            flex_wants.push((idx, want));
            total_want = total_want.saturating_add(want);
        }
        let pool = remaining;
        let mut granted_sum = 0usize;
        for &(idx, want) in &flex_wants {
            let share = pool
                .saturating_mul(want)
                .checked_div(total_want)
                .unwrap_or_else(|| pool.checked_div(flex_wants.len()).unwrap_or(0));
            let grant = share.min(want).max(1);
            if let Some(w) = widths.get_mut(idx) {
                *w = grant;
            }
            granted_sum = granted_sum.saturating_add(grant);
        }
        remaining = remaining.saturating_sub(granted_sum);
    }

    while remaining > 0 {
        let mut progressed = false;
        for (idx, spec) in specs.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            let nat = natural.get(idx).copied().unwrap_or(1);
            let cap = spec.max_width.unwrap_or(usize::MAX);
            let target = nat.min(cap);
            let cur = widths.get(idx).copied().unwrap_or(1);
            if cur < target {
                if let Some(w) = widths.get_mut(idx) {
                    *w = cur.saturating_add(1);
                }
                remaining = remaining.saturating_sub(1);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let shrink_pass = |widths: &mut [usize], priority: ColPriority, floor: usize| {
        loop {
            let sum: usize = widths.iter().copied().sum();
            if sum <= avail {
                break;
            }
            let mut candidate: Option<(usize, usize)> = None;
            for (idx, spec) in specs.iter().enumerate() {
                if spec.priority == priority {
                    let cur = widths.get(idx).copied().unwrap_or(1);
                    if cur > floor && candidate.is_none_or(|(_, best)| cur > best) {
                        candidate = Some((idx, cur));
                    }
                }
            }
            let Some((best_idx, cur)) = candidate else {
                break;
            };
            if let Some(w) = widths.get_mut(best_idx) {
                *w = cur.saturating_sub(1);
            }
        }
    };

    shrink_pass(&mut widths, ColPriority::Flex, 4);
    shrink_pass(&mut widths, ColPriority::Protect, 6);
    shrink_pass(&mut widths, ColPriority::Pin, 3);
    loop {
        let sum: usize = widths.iter().copied().sum();
        if sum <= avail {
            break;
        }
        let mut widest: Option<(usize, usize)> = None;
        for (idx, &cur) in widths.iter().enumerate() {
            if cur > 1 && widest.is_none_or(|(_, best)| cur > best) {
                widest = Some((idx, cur));
            }
        }
        let Some((idx, cur)) = widest else {
            break;
        };
        if let Some(w) = widths.get_mut(idx) {
            *w = cur.saturating_sub(1);
        }
    }

    widths
}

pub fn render_styled_table_lines(
    pal: &Palette,
    specs: &[TableColSpec<'_>],
    rows: &[Vec<StyledCell>],
    width: Option<usize>,
) -> Vec<String> {
    if specs.is_empty() {
        return Vec::new();
    }
    let cols = terminal_width(width);
    let widths = allocate_column_widths(specs, rows, cols);
    let gutter = " ".repeat(TABLE_GUTTER);
    let total_w: usize = widths
        .iter()
        .copied()
        .sum::<usize>()
        .saturating_add(specs.len().saturating_sub(1).saturating_mul(TABLE_GUTTER))
        .min(cols);

    let accent = hex_to_rgb(pal.accent);
    let border = hex_to_rgb(pal.border);

    let mut out = Vec::with_capacity(rows.len().saturating_add(2));

    let mut header_parts = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.iter().enumerate() {
        let w = widths.get(idx).copied().unwrap_or(1);
        let clean = sanitize_plain_cell(spec.header);
        let padded = pad_plain_to_width(&clean, w, spec.align);
        header_parts.push(format!(
            "{}",
            padded.truecolor(accent.r, accent.g, accent.b).bold()
        ));
    }
    out.push(header_parts.join(&gutter));

    let rule = "─".repeat(total_w.max(1));
    out.push(format!("{}", rule.truecolor(border.r, border.g, border.b)));

    for row in rows {
        let mut wrapped_cols: Vec<Vec<(String, CellTone)>> = Vec::with_capacity(specs.len());
        let mut row_height = 1usize;
        for (idx, _) in specs.iter().enumerate() {
            let w = widths.get(idx).copied().unwrap_or(1);
            let mut col_lines = Vec::new();
            if let Some(cell) = row.get(idx) {
                for (text, tone) in &cell.lines {
                    for seg in wrap_plain_line(text, w) {
                        col_lines.push((seg, tone.clone()));
                    }
                }
            }
            if col_lines.is_empty() {
                col_lines.push((String::new(), CellTone::Default));
            }
            row_height = row_height.max(col_lines.len());
            wrapped_cols.push(col_lines);
        }

        for line_idx in 0..row_height {
            let mut parts = Vec::with_capacity(specs.len());
            for (col_idx, spec) in specs.iter().enumerate() {
                let w = widths.get(col_idx).copied().unwrap_or(1);
                let (plain, tone) = wrapped_cols
                    .get(col_idx)
                    .and_then(|c| c.get(line_idx))
                    .map(|(s, t)| (s.as_str(), t))
                    .unwrap_or(("", &CellTone::Default));
                let padded = pad_plain_to_width(plain, w, spec.align);
                parts.push(apply_cell_tone(pal, &padded, tone));
            }
            out.push(parts.join(&gutter));
        }
    }

    out
}

fn looks_numeric_column(col_idx: usize, rows: &[Vec<String>]) -> bool {
    let mut saw_value = false;
    for row in rows {
        let Some(raw) = row.get(col_idx) else {
            continue;
        };
        let t = raw.trim();
        if t.is_empty() || t == "-" {
            continue;
        }
        saw_value = true;
        let is_num = t
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '%' | '/' | 's' | 'm' | 'k' | 'M'));
        if !is_num {
            return false;
        }
    }
    saw_value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Json,
    Ndjson,
    Plain,
}

impl From<OutputFormatArg> for OutputFormat {
    fn from(value: OutputFormatArg) -> Self {
        match value {
            OutputFormatArg::Human => Self::Human,
            OutputFormatArg::Json => Self::Json,
            OutputFormatArg::Ndjson => Self::Ndjson,
            OutputFormatArg::Plain => Self::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone)]
pub struct DiagnosticView {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    pub cause: Option<String>,
    pub hints: Vec<String>,
    pub retryable: bool,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
    pub retryable: bool,
    pub exit_code: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonEnvelope<T: Serialize> {
    pub schema_version: u32,
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonErrorBody>,
}

pub fn write_stdout_safe(choice: ColorChoice, bytes: &[u8]) -> io::Result<bool> {
    let mut stream = AutoStream::new(io::stdout().lock(), choice);
    match stream.write_all(bytes).and_then(|()| stream.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

pub fn write_stderr_safe(choice: ColorChoice, bytes: &[u8]) -> io::Result<bool> {
    let mut stream = AutoStream::new(io::stderr().lock(), choice);
    match stream.write_all(bytes).and_then(|()| stream.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

pub struct OutputSink {
    format: OutputFormat,
    color_choice: ColorChoice,
    palette: &'static Palette,
    lang: Lang,
    quiet: bool,
    redact_secrets: bool,
    broken_pipe: bool,
}

impl OutputSink {
    pub fn new(
        format: OutputFormat,
        color_choice: ColorChoice,
        palette: &'static Palette,
        lang: Lang,
        quiet: bool,
    ) -> Self {
        Self {
            format,
            color_choice,
            palette,
            lang,
            quiet,
            redact_secrets: true,
            broken_pipe: false,
        }
    }

    pub fn with_redact_secrets(mut self, redact: bool) -> Self {
        self.redact_secrets = redact;
        self
    }

    pub fn format(&self) -> OutputFormat {
        self.format
    }

    pub fn palette(&self) -> &'static Palette {
        self.palette
    }

    pub fn lang(&self) -> Lang {
        self.lang
    }

    pub fn had_broken_pipe(&self) -> bool {
        self.broken_pipe
    }

    fn scrub_text(&self, raw: &str) -> String {
        if self.redact_secrets {
            scrub_sensitive_text(raw, None, None)
        } else {
            raw.to_owned()
        }
    }

    fn stdout_color_choice(&self) -> ColorChoice {
        match self.format {
            OutputFormat::Human => self.color_choice,
            OutputFormat::Json | OutputFormat::Ndjson | OutputFormat::Plain => ColorChoice::Never,
        }
    }

    fn stderr_color_choice(&self) -> ColorChoice {
        match self.format {
            OutputFormat::Plain => ColorChoice::Never,
            OutputFormat::Human | OutputFormat::Json | OutputFormat::Ndjson => self.color_choice,
        }
    }

    pub fn write_stdout_bytes(&mut self, bytes: &[u8]) -> io::Result<bool> {
        if self.broken_pipe {
            return Ok(false);
        }
        let ok = write_stdout_safe(self.stdout_color_choice(), bytes)?;
        if !ok {
            self.broken_pipe = true;
        }
        Ok(ok)
    }

    pub fn write_stdout_line(&mut self, line: &str) -> io::Result<bool> {
        let mut buf = Vec::with_capacity(line.len().saturating_add(1));
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        self.write_stdout_bytes(&buf)
    }

    pub fn write_stderr_line(&mut self, line: &str) -> io::Result<bool> {
        let mut buf = Vec::with_capacity(line.len().saturating_add(1));
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        write_stderr_safe(self.stderr_color_choice(), &buf)
    }

    pub fn emit_header(&mut self, command: &str, context: &str) -> io::Result<bool> {
        if self.format != OutputFormat::Human || self.quiet {
            return Ok(true);
        }
        let header = render_app_header(self.palette, command, context, "", None);
        self.write_stdout_line(&header)
    }

    pub fn emit_splash(&mut self) -> io::Result<bool> {
        if self.format != OutputFormat::Human || self.quiet {
            return Ok(true);
        }
        let splash = render_splash(self.palette, None);
        self.write_stdout_line(&splash)
    }

    pub fn emit_json<T: Serialize>(&mut self, command: &str, data: &T) -> io::Result<bool> {
        self.emit_json_with_status(command, true, data, None)
    }

    pub fn emit_json_with_status<T: Serialize>(
        &mut self,
        command: &str,
        ok: bool,
        data: &T,
        error: Option<JsonErrorBody>,
    ) -> io::Result<bool> {
        let encoded = encode_json_envelope(command, ok, Some(data), error)?;
        self.write_stdout_line(&encoded)
    }

    pub fn emit_ndjson_item<T: Serialize>(&mut self, item: &T) -> io::Result<bool> {
        let encoded = serde_json::to_string(item)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        self.write_stdout_line(&encoded)
    }

    pub fn emit_plain_row(&mut self, fields: &[&str]) -> io::Result<bool> {
        let cleaned: Vec<String> = fields.iter().map(|f| sanitize_plain_cell(f)).collect();
        self.write_stdout_line(&cleaned.join("\t"))
    }

    pub fn emit_ok(&mut self, message: &str) -> io::Result<bool> {
        if self.quiet || self.format != OutputFormat::Human {
            return Ok(true);
        }
        let rgb = hex_to_rgb(self.palette.success);
        let line = format!(
            "{} {}",
            OK.truecolor(rgb.r, rgb.g, rgb.b).bold(),
            sanitize_plain_cell(&self.scrub_text(message))
        );
        self.write_stdout_line(&line)
    }

    pub fn emit_warn(&mut self, message: &str) -> io::Result<bool> {
        if self.quiet {
            return Ok(true);
        }
        let rgb = hex_to_rgb(self.palette.warning);
        let line = format!(
            "{} {}",
            WARN.truecolor(rgb.r, rgb.g, rgb.b).bold(),
            sanitize_plain_cell(&self.scrub_text(message))
        );
        self.write_stderr_line(&line)
    }

    pub fn emit_info(&mut self, message: &str) -> io::Result<bool> {
        if self.quiet || self.format != OutputFormat::Human {
            return Ok(true);
        }
        let rgb = hex_to_rgb(self.palette.accent);
        let line = format!(
            "{} {}",
            DOT.truecolor(rgb.r, rgb.g, rgb.b).bold(),
            sanitize_plain_cell(&self.scrub_text(message))
        );
        self.write_stderr_line(&line)
    }

    pub fn emit_info_with_styled_suffix(
        &mut self,
        plain_prefix: &str,
        styled_suffix: &str,
    ) -> io::Result<bool> {
        if self.quiet || self.format != OutputFormat::Human {
            return Ok(true);
        }
        let scrubbed_prefix = self.scrub_text(plain_prefix);
        let line = format_info_with_styled_suffix(self.palette, &scrubbed_prefix, styled_suffix);
        self.write_stderr_line(&line)
    }

    pub fn emit_styled_table(
        &mut self,
        specs: &[TableColSpec<'_>],
        rows: &[Vec<StyledCell>],
    ) -> io::Result<bool> {
        if self.format == OutputFormat::Plain {
            for row in rows {
                let strings: Vec<String> = row.iter().map(StyledCell::plain_text).collect();
                let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
                if !self.emit_plain_row(&refs)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let lines = render_styled_table_lines(self.palette, specs, rows, None);
        for line in lines {
            if !self.write_stdout_line(&line)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn emit_table(&mut self, headers: &[&str], rows: &[Vec<String>]) -> io::Result<bool> {
        if self.format == OutputFormat::Plain {
            for row in rows {
                let refs: Vec<&str> = row.iter().map(String::as_str).collect();
                if !self.emit_plain_row(&refs)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let mut max_widths: Vec<usize> = headers
            .iter()
            .map(|h| UnicodeWidthStr::width(sanitize_plain_cell(h).as_str()).max(1))
            .collect();
        for row in rows {
            for (idx, cell) in row.iter().enumerate() {
                let w = UnicodeWidthStr::width(sanitize_plain_cell(cell).as_str());
                if let Some(slot) = max_widths.get_mut(idx) {
                    *slot = (*slot).max(w);
                }
            }
        }
        let widest_idx = max_widths
            .iter()
            .enumerate()
            .max_by_key(|&(_, w)| w)
            .map(|(i, _)| i)
            .unwrap_or(0);

        let specs: Vec<TableColSpec<'_>> = headers
            .iter()
            .enumerate()
            .map(|(idx, header)| {
                let nat = max_widths.get(idx).copied().unwrap_or(1);
                let align = if looks_numeric_column(idx, rows) {
                    ColAlign::Right
                } else {
                    ColAlign::Left
                };
                let priority = if idx == widest_idx && headers.len() > 1 {
                    ColPriority::Flex
                } else if nat <= 12 {
                    ColPriority::Pin
                } else {
                    ColPriority::Protect
                };
                let min_w = if priority == ColPriority::Flex {
                    UnicodeWidthStr::width(sanitize_plain_cell(header).as_str()).max(8)
                } else {
                    nat.min(18)
                };
                TableColSpec::new(header, align, priority, min_w, None)
            })
            .collect();

        let styled_rows: Vec<Vec<StyledCell>> = rows
            .iter()
            .map(|row| row.iter().map(|c| StyledCell::plain(c.clone())).collect())
            .collect();

        self.emit_styled_table(&specs, &styled_rows)
    }

    pub fn emit_diagnostic(&mut self, command: &str, diag: &DiagnosticView) -> io::Result<bool> {
        let scrubbed_diag = DiagnosticView {
            severity: diag.severity,
            code: diag.code.clone(),
            message: self.scrub_text(&diag.message),
            cause: diag.cause.as_deref().map(|c| self.scrub_text(c)),
            hints: diag.hints.iter().map(|h| self.scrub_text(h)).collect(),
            retryable: diag.retryable,
            exit_code: diag.exit_code,
        };
        match self.format {
            OutputFormat::Json => {
                let env: JsonEnvelope<()> = JsonEnvelope {
                    schema_version: SCHEMA_VERSION,
                    ok: false,
                    command: command.to_owned(),
                    data: None,
                    error: Some(JsonErrorBody {
                        code: scrubbed_diag.code.clone(),
                        message: sanitize_plain_cell(&scrubbed_diag.message),
                        cause: scrubbed_diag.cause.as_deref().map(sanitize_plain_cell),
                        hints: scrubbed_diag
                            .hints
                            .iter()
                            .map(|h| sanitize_plain_cell(h))
                            .collect(),
                        retryable: scrubbed_diag.retryable,
                        exit_code: scrubbed_diag.exit_code,
                    }),
                };
                let encoded = serde_json::to_string(&env)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                return self.write_stdout_line(&encoded);
            }
            OutputFormat::Ndjson => {
                let err_body = JsonErrorBody {
                    code: scrubbed_diag.code.clone(),
                    message: sanitize_plain_cell(&scrubbed_diag.message),
                    cause: scrubbed_diag.cause.as_deref().map(sanitize_plain_cell),
                    hints: scrubbed_diag
                        .hints
                        .iter()
                        .map(|h| sanitize_plain_cell(h))
                        .collect(),
                    retryable: scrubbed_diag.retryable,
                    exit_code: scrubbed_diag.exit_code,
                };
                return self.emit_ndjson_item(&err_body);
            }
            OutputFormat::Human | OutputFormat::Plain => {}
        }
        let lines = format_diagnostic_tree(self.palette, self.lang, &scrubbed_diag);
        for line in lines {
            if !self.write_stderr_line(&line)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub fn encode_json_envelope<T: Serialize>(
    command: &str,
    ok: bool,
    data: Option<&T>,
    error: Option<JsonErrorBody>,
) -> io::Result<String> {
    let env = JsonEnvelope {
        schema_version: SCHEMA_VERSION,
        ok,
        command: command.to_owned(),
        data,
        error,
    };
    serde_json::to_string(&env).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn sanitize_styled_suffix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\0' => {}
            '\t' | '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

pub fn format_info_with_styled_suffix(
    pal: &Palette,
    plain_prefix: &str,
    styled_suffix: &str,
) -> String {
    let rgb = hex_to_rgb(pal.accent);
    let dot = format!("{}", DOT.truecolor(rgb.r, rgb.g, rgb.b).bold());
    let safe_prefix = sanitize_plain_cell(plain_prefix);
    let safe_suffix = sanitize_styled_suffix(styled_suffix);
    if safe_suffix.is_empty() {
        format!("{dot} {safe_prefix}")
    } else if safe_prefix.is_empty() {
        format!("{dot} {safe_suffix}")
    } else if safe_prefix.ends_with(' ') {
        format!("{dot} {safe_prefix}{safe_suffix}")
    } else {
        format!("{dot} {safe_prefix} {safe_suffix}")
    }
}

pub fn format_diagnostic_tree(pal: &Palette, lang: Lang, diag: &DiagnosticView) -> Vec<String> {
    let (glyph, sev_label, sev_rgb) = match diag.severity {
        DiagnosticSeverity::Error => (
            FAIL,
            tr(lang, MsgKey::SeverityError),
            hex_to_rgb(pal.error),
        ),
        DiagnosticSeverity::Warning => (
            WARN,
            tr(lang, MsgKey::SeverityWarning),
            hex_to_rgb(pal.warning),
        ),
    };
    let border_rgb = hex_to_rgb(pal.border);
    let accent_rgb = hex_to_rgb(pal.accent);
    let muted_rgb = hex_to_rgb(pal.muted);

    let clean_msg = sanitize_plain_cell(&scrub_sensitive_text(&diag.message, None, None));
    let mut lines = Vec::new();
    lines.push(format!(
        "{} {} {}",
        format!("{glyph} {sev_label}:")
            .truecolor(sev_rgb.r, sev_rgb.g, sev_rgb.b)
            .bold(),
        format!("[{}]", sanitize_plain_cell(&diag.code))
            .truecolor(muted_rgb.r, muted_rgb.g, muted_rgb.b),
        clean_msg.bold()
    ));

    if let Some(cause) = diag.cause.as_deref().filter(|c| !c.trim().is_empty()) {
        let connector = if diag.hints.is_empty() {
            "  └─ "
        } else {
            "  ├─ "
        };
        let clean_cause = sanitize_plain_cell(&scrub_sensitive_text(cause, None, None));
        lines.push(format!(
            "{}{}",
            connector.truecolor(border_rgb.r, border_rgb.g, border_rgb.b),
            clean_cause
        ));
    }

    if !diag.hints.is_empty() {
        lines.push(format!(
            "{}{}",
            "  └─ ".truecolor(border_rgb.r, border_rgb.g, border_rgb.b),
            tr(lang, MsgKey::ActionRequired)
                .truecolor(accent_rgb.r, accent_rgb.g, accent_rgb.b)
                .bold()
        ));
        let last_idx = diag.hints.len().saturating_sub(1);
        for (idx, hint) in diag.hints.iter().enumerate() {
            let marker = if idx == last_idx { BRANCH } else { DOT };
            let clean_hint = sanitize_plain_cell(&scrub_sensitive_text(hint, None, None));
            lines.push(format!(
                "     {} {}",
                marker.truecolor(accent_rgb.r, accent_rgb.g, accent_rgb.b),
                clean_hint.truecolor(muted_rgb.r, muted_rgb.g, muted_rgb.b)
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_core::theme::brand::SOLVE_STOPS;
    use ctf_core::theme::{EXODIA_PALETTE, PRESET_PALETTES, lookup_palette};

    #[test]
    fn renders_header_with_exact_ucs_exodia_elements() {
        let rendered = render_app_header(&EXODIA_PALETTE, "status", "pwn", "", Some(100));
        let plain = sanitize_plain_cell(&rendered);
        assert!(plain.contains("UCS_ExOdia // status"));
        assert!(plain.contains(RAIL_GLYPH));
        assert!(plain.contains(MAJOR_VERSION_TAG));

        let narrow = render_app_header(&EXODIA_PALETTE, "bot status", "", "", Some(40));
        let narrow_plain = sanitize_plain_cell(&narrow);
        assert!(narrow_plain.contains("UCS_ExOdia // bot status"));
        assert!(!narrow_plain.contains(RAIL_GLYPH));
    }

    #[test]
    fn sanitizes_command_in_header_and_compact_brand() {
        let malicious_cmd = "status\x1b]52;c;ZWFzdGVy\x07\x1b[31m\ninjected";
        let header = render_app_header(&EXODIA_PALETTE, malicious_cmd, "ctx", "", Some(100));
        assert!(!header.contains("\x1b]52"));
        assert!(!header.contains('\n'));
        let header_plain = sanitize_plain_cell(&header);
        assert!(header_plain.contains("status injected"));

        let compact = render_compact_brand(&EXODIA_PALETTE, malicious_cmd, Some(80));
        assert!(!compact.contains("\x1b]52"));
        let compact_first_line = compact.lines().next().unwrap_or("");
        let compact_plain = sanitize_plain_cell(compact_first_line);
        assert!(compact_plain.contains("status injected"));

        let escape_only = render_app_header(&EXODIA_PALETTE, "\x1b[31m", "", "", Some(100));
        assert!(sanitize_plain_cell(&escape_only).contains("UCS_ExOdia // console"));
    }

    #[test]
    fn renders_all_ten_palettes_without_panicking() {
        assert_eq!(PRESET_PALETTES.len(), 10);
        for pal in &PRESET_PALETTES {
            let header = render_app_header(pal, "themes", pal.name, "12:00", Some(120));
            assert!(!header.is_empty());
            let splash = render_splash(pal, Some(100));
            assert!(!splash.is_empty());
            let narrow = render_splash(pal, Some(40));
            assert!(!narrow.is_empty());
            let swatch = render_palette_swatch(pal);
            assert!(!swatch.is_empty());
        }
        assert_eq!(lookup_palette("tokyo_night").name, "tokyo");
    }

    #[test]
    fn styled_table_protects_model_slugs_at_80_columns_and_aligns_cjk() {
        let specs = [
            TableColSpec::new("Model", ColAlign::Left, ColPriority::Protect, 26, None),
            TableColSpec::new("Family", ColAlign::Left, ColPriority::Pin, 15, None),
            TableColSpec::new("Role", ColAlign::Left, ColPriority::Pin, 12, None),
            TableColSpec::new("Aliases", ColAlign::Left, ColPriority::Flex, 10, None),
        ];
        let rows = vec![
            vec![
                StyledCell::toned("+ gemini-4-hydrogen-medium", CellTone::Bold),
                StyledCell::toned("gemini-hydrogen", CellTone::Muted),
                StyledCell::toned("solver+scout", CellTone::Success),
                StyledCell::toned(
                    "hydrogen-medium, h-med, h-medium, g4h-med, gemini-h-med",
                    CellTone::Muted,
                ),
            ],
            vec![
                StyledCell::toned("  claude-opus-5-5-high", CellTone::Default),
                StyledCell::toned("claude-opus", CellTone::Muted),
                StyledCell::toned("solver", CellTone::Accent),
                StyledCell::toned("opus, opus-high, 密码学测试", CellTone::Muted),
            ],
        ];
        let lines = render_styled_table_lines(&EXODIA_PALETTE, &specs, &rows, Some(80));
        let mut saw_hydrogen = false;
        let mut saw_opus = false;
        for line in &lines {
            let plain = sanitize_plain_cell(line);
            assert!(
                UnicodeWidthStr::width(plain.as_str()) <= 80,
                "line exceeded 80 cells: {plain:?}"
            );
            if plain.contains("gemini-4-hydrogen-medium") {
                saw_hydrogen = true;
            }
            if plain.contains("claude-opus-5-5-high") {
                saw_opus = true;
            }
        }
        assert!(saw_hydrogen, "gemini-4-hydrogen-medium wrapped mid-word");
        assert!(saw_opus, "claude-opus-5-5-high wrapped mid-word");
    }

    #[test]
    fn formats_durations_tokens_meters_and_badges() {
        assert_eq!(format_duration_ms(450), "450ms");
        assert_eq!(format_duration_ms(12_340), "12.3s");
        assert_eq!(format_duration_ms(184_000), "3m04s");
        assert_eq!(format_duration_ms(3_720_000), "1h02m");
        assert_eq!(format_tokens(999), "999");
        assert_eq!(format_tokens(48_250), "48.2k");
        assert_eq!(format_tokens(1_250_000), "1.25M");
        let meter = render_meter(&EXODIA_PALETTE, 0.5, 8, &SOLVE_STOPS);
        assert_eq!(sanitize_plain_cell(&meter), "▰▰▰▰▱▱▱▱");
        assert_eq!(render_bot_state_badge("solved"), (OK, CellTone::Success));
        assert_eq!(
            render_bot_state_badge("stale_crashed"),
            (FAIL, CellTone::Error)
        );
    }

    #[test]
    fn diagnostic_tree_contains_canonical_glyphs_and_scrubs_secrets() {
        let diag = DiagnosticView {
            severity: DiagnosticSeverity::Error,
            code: "CTF_AUTH".to_owned(),
            message: "session expired for UCS{secret_diag_flag_99}".to_owned(),
            cause: Some("Authorization: Bearer super_secret_token_123".to_owned()),
            hints: vec!["refresh cookie".to_owned(), "run ctf doctor".to_owned()],
            retryable: false,
            exit_code: 3,
        };
        let tree = format_diagnostic_tree(&EXODIA_PALETTE, Lang::En, &diag).join("\n");
        let plain = sanitize_plain_cell(&tree);
        assert!(plain.contains(FAIL));
        assert!(plain.contains(DOT));
        assert!(plain.contains(BRANCH));
        assert!(plain.contains("ACTION REQUIRED"));
        assert!(!plain.contains("secret_diag_flag_99"));
        assert!(!plain.contains("super_secret_token_123"));
    }

    #[test]
    fn json_envelope_with_status_preserves_data_on_failure() -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Serialize)]
        struct SubmitOutcome {
            verdict: &'static str,
            attempts: u32,
        }
        let data = SubmitOutcome {
            verdict: "incorrect",
            attempts: 2,
        };
        let err = JsonErrorBody {
            code: "CTF_SUBMIT_REJECTED".to_owned(),
            message: "flag rejected".to_owned(),
            cause: None,
            hints: vec!["verify flag format".to_owned()],
            retryable: false,
            exit_code: 1,
        };
        let encoded = encode_json_envelope("submit", false, Some(&data), Some(err))?;
        let parsed: serde_json::Value = serde_json::from_str(&encoded)?;
        assert_eq!(parsed.get("schema_version").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(parsed.get("ok").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(parsed.get("command").and_then(|v| v.as_str()), Some("submit"));
        assert_eq!(
            parsed
                .get("data")
                .and_then(|d| d.get("verdict"))
                .and_then(|v| v.as_str()),
            Some("incorrect")
        );
        assert_eq!(
            parsed
                .get("data")
                .and_then(|d| d.get("attempts"))
                .and_then(|v| v.as_u64()),
            Some(2)
        );
        assert_eq!(
            parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(|v| v.as_str()),
            Some("CTF_SUBMIT_REJECTED")
        );

        let ok_encoded = encode_json_envelope("submit", true, Some(&data), None)?;
        let ok_parsed: serde_json::Value = serde_json::from_str(&ok_encoded)?;
        assert_eq!(ok_parsed.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert!(ok_parsed.get("error").is_none());
        Ok(())
    }

    #[test]
    fn info_with_styled_suffix_sanitizes_prefix_and_keeps_ansi_suffix() {
        let swatch = render_palette_swatch(&EXODIA_PALETTE);
        assert!(swatch.contains("\x1b[38;2;"));
        let line = format_info_with_styled_suffix(
            &EXODIA_PALETTE,
            "Themes: \x1b]52;c;bad\x07\x1b[31mExOdia\x1b[0m\nNext",
            &swatch,
        );
        assert!(!line.contains("\x1b]52"));
        assert!(!line.contains("\x1b[31m"));
        assert!(!line.contains('\n'));
        assert!(line.contains("\x1b[38;2;"));
        assert!(line.contains("■"));
        let plain = sanitize_plain_cell(&line);
        assert!(plain.contains("Themes: ExOdia Next"));
    }

    #[test]
    fn plain_format_forces_never_color_on_stderr() -> io::Result<()> {
        let plain_always = OutputSink::new(
            OutputFormat::Plain,
            ColorChoice::Always,
            &EXODIA_PALETTE,
            Lang::En,
            false,
        );
        assert_eq!(plain_always.stderr_color_choice(), ColorChoice::Never);
        assert_eq!(plain_always.stdout_color_choice(), ColorChoice::Never);

        let plain_auto = OutputSink::new(
            OutputFormat::Plain,
            ColorChoice::Auto,
            &EXODIA_PALETTE,
            Lang::En,
            false,
        );
        assert_eq!(plain_auto.stderr_color_choice(), ColorChoice::Never);

        let human_always = OutputSink::new(
            OutputFormat::Human,
            ColorChoice::Always,
            &EXODIA_PALETTE,
            Lang::En,
            false,
        );
        assert_eq!(human_always.stderr_color_choice(), ColorChoice::Always);

        let diag = DiagnosticView {
            severity: DiagnosticSeverity::Warning,
            code: "CTF_WARN".to_owned(),
            message: "check config".to_owned(),
            cause: Some("detail".to_owned()),
            hints: vec!["fix".to_owned()],
            retryable: false,
            exit_code: 1,
        };
        let tree = format_diagnostic_tree(&EXODIA_PALETTE, Lang::En, &diag).join("\n");
        let mut stripped = AutoStream::new(Vec::new(), plain_always.stderr_color_choice());
        stripped.write_all(tree.as_bytes())?;
        stripped.flush()?;
        let bytes = stripped.into_inner();
        assert!(!bytes.contains(&0x1b));
        Ok(())
    }
}

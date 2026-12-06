use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ctf_core::sanitize::sanitize_terminal_text;
use unicode_segmentation::UnicodeSegmentation;

pub const MAX_PASTE_RAW_BYTES: usize = 8192;

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("")
}

pub fn sanitize_bounded_paste(raw: &str) -> String {
    let capped = truncate_utf8_bytes(raw, MAX_PASTE_RAW_BYTES);
    sanitize_terminal_text(capped)
}

pub fn sanitize_clipboard_text(text: &str) -> String {
    text.split('\n')
        .map(|line| sanitize_terminal_text(line.strip_suffix('\r').unwrap_or(line)))
        .collect::<Vec<String>>()
        .join("\n")
}

pub fn is_backspace_key(key: &KeyEvent) -> bool {
    matches!(key.code, KeyCode::Backspace)
        || (key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('h' | 'H')))
        || matches!(key.code, KeyCode::Char('\x08' | '\x7f'))
}

pub fn should_accept_key_event(key: &KeyEvent, in_text_input: bool) -> bool {
    match key.kind {
        KeyEventKind::Press => true,
        KeyEventKind::Release => false,
        KeyEventKind::Repeat => {
            if in_text_input {
                return matches!(
                    key.code,
                    KeyCode::Char(_)
                        | KeyCode::Backspace
                        | KeyCode::Delete
                        | KeyCode::Left
                        | KeyCode::Right
                        | KeyCode::Up
                        | KeyCode::Down
                        | KeyCode::Home
                        | KeyCode::End
                );
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                return matches!(
                    key.code,
                    KeyCode::Char('u' | 'd') | KeyCode::Left | KeyCode::Right
                );
            }
            matches!(
                key.code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Left
                    | KeyCode::Right
                    | KeyCode::PageUp
                    | KeyCode::PageDown
                    | KeyCode::Home
                    | KeyCode::End
                    | KeyCode::Tab
                    | KeyCode::BackTab
                    | KeyCode::Char('j' | 'k' | '[' | ']' | 'H' | 'L')
            )
        }
    }
}

pub fn clamp_cursor_byte(s: &str, cursor: usize) -> usize {
    let mut pos = cursor.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos = pos.saturating_sub(1);
    }
    pos
}

pub fn prev_grapheme_boundary(s: &str, byte_pos: usize) -> usize {
    let cur = clamp_cursor_byte(s, byte_pos);
    if cur == 0 {
        return 0;
    }
    let prefix = s.get(..cur).unwrap_or("");
    prefix
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(idx, _)| idx)
}

pub fn next_grapheme_boundary(s: &str, byte_pos: usize) -> usize {
    let cur = clamp_cursor_byte(s, byte_pos);
    if cur >= s.len() {
        return s.len();
    }
    let suffix = s.get(cur..).unwrap_or("");
    suffix
        .graphemes(true)
        .next()
        .map_or(s.len(), |g| cur.saturating_add(g.len()))
}

pub fn move_cursor_left(s: &str, cursor: &mut usize) {
    let cur = clamp_cursor_byte(s, *cursor);
    *cursor = prev_grapheme_boundary(s, cur);
}

pub fn move_cursor_right(s: &str, cursor: &mut usize) {
    let cur = clamp_cursor_byte(s, *cursor);
    let next = next_grapheme_boundary(s, cur);
    *cursor = if next >= s.len() { usize::MAX } else { next };
}

pub fn delete_prev_grapheme(s: &mut String, cursor: &mut usize) -> bool {
    let cur = clamp_cursor_byte(s, *cursor);
    if cur == 0 {
        return false;
    }
    let prev = prev_grapheme_boundary(s, cur);
    let at_end = *cursor == usize::MAX || cur >= s.len();
    let _ = s.drain(prev..cur);
    *cursor = if at_end { usize::MAX } else { prev };
    true
}

pub fn delete_next_grapheme(s: &mut String, cursor: &mut usize) -> bool {
    let cur = clamp_cursor_byte(s, *cursor);
    if cur >= s.len() {
        return false;
    }
    let next = next_grapheme_boundary(s, cur);
    let _ = s.drain(cur..next);
    if cur >= s.len() {
        *cursor = usize::MAX;
    } else {
        *cursor = cur;
    }
    true
}

pub fn delete_prev_word(s: &mut String, cursor: &mut usize) -> bool {
    let cur = clamp_cursor_byte(s, *cursor);
    if cur == 0 {
        return false;
    }
    let at_end = *cursor == usize::MAX || cur >= s.len();
    let mut start = cur;
    while start > 0 {
        let prev = prev_grapheme_boundary(s, start);
        let seg = s.get(prev..start).unwrap_or("");
        if !seg.chars().all(char::is_whitespace) {
            break;
        }
        start = prev;
    }
    while start > 0 {
        let prev = prev_grapheme_boundary(s, start);
        let seg = s.get(prev..start).unwrap_or("");
        if seg.chars().all(char::is_whitespace) {
            break;
        }
        start = prev;
    }
    let _ = s.drain(start..cur);
    *cursor = if at_end { usize::MAX } else { start };
    true
}

pub fn insert_char_bounded(
    s: &mut String,
    cursor: &mut usize,
    ch: char,
    max_chars: usize,
) -> bool {
    if s.chars().count() >= max_chars {
        return false;
    }
    let cur = clamp_cursor_byte(s, *cursor);
    let at_end = *cursor == usize::MAX || cur >= s.len();
    s.insert(cur, ch);
    *cursor = if at_end {
        usize::MAX
    } else {
        cur.saturating_add(ch.len_utf8())
    };
    true
}

pub fn insert_str_bounded(
    s: &mut String,
    cursor: &mut usize,
    text: &str,
    max_chars: usize,
) -> bool {
    let existing = s.chars().count();
    let rem = max_chars.saturating_sub(existing);
    if rem == 0 {
        return false;
    }
    let slice: String = text.chars().take(rem).collect();
    if slice.is_empty() {
        return false;
    }
    let cur = clamp_cursor_byte(s, *cursor);
    let at_end = *cursor == usize::MAX || cur >= s.len();
    s.insert_str(cur, &slice);
    *cursor = if at_end {
        usize::MAX
    } else {
        cur.saturating_add(slice.len())
    };
    true
}

pub fn format_text_with_cursor(s: &str, cursor: usize) -> String {
    let cur = clamp_cursor_byte(s, cursor);
    if cur >= s.len() {
        format!("{s}_")
    } else {
        let left = s.get(..cur).unwrap_or("");
        let right = s.get(cur..).unwrap_or("");
        format!("{left}|{right}")
    }
}

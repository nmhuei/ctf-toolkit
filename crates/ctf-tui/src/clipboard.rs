use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ctf_core::error::{CtfError, CtfResult};
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const CLIPBOARD_PIPE_TIMEOUT: Duration = Duration::from_millis(1_500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardBackend {
    Osc52,
    Osc52Tmux,
    WlCopy,
    Xclip,
    Xsel,
    Pbcopy,
    ClipExe,
}

impl ClipboardBackend {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Osc52 => "OSC 52",
            Self::Osc52Tmux => "OSC 52 (tmux)",
            Self::WlCopy => "wl-copy",
            Self::Xclip => "xclip",
            Self::Xsel => "xsel",
            Self::Pbcopy => "pbcopy",
            Self::ClipExe => "clip.exe",
        }
    }
}

pub const MAX_OSC52_RAW_BYTES: usize = 74_994;

fn truncate_utf8_to_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("")
}

pub fn format_osc52(text: &str, in_tmux: bool) -> String {
    let bounded = truncate_utf8_to_bytes(text, MAX_OSC52_RAW_BYTES);
    let encoded = STANDARD.encode(bounded.as_bytes());
    if in_tmux {
        format!("\x1bPtmux;\x1b\x1b]52;c;{encoded}\x07\x1b\\")
    } else {
        format!("\x1b]52;c;{encoded}\x07")
    }
}

pub fn write_osc52<W: Write>(
    writer: &mut W,
    text: &str,
    in_tmux: bool,
) -> CtfResult<ClipboardBackend> {
    if text.len() > MAX_OSC52_RAW_BYTES {
        return Err(CtfError::validation(
            "clipboard",
            format!("OSC 52 payload exceeds maximum {MAX_OSC52_RAW_BYTES} bytes"),
        ));
    }
    let seq = format_osc52(text, in_tmux);
    writer
        .write_all(seq.as_bytes())
        .map_err(|err| CtfError::io("write OSC 52 clipboard sequence", err))?;
    writer
        .flush()
        .map_err(|err| CtfError::io("flush OSC 52 clipboard sequence", err))?;
    Ok(if in_tmux {
        ClipboardBackend::Osc52Tmux
    } else {
        ClipboardBackend::Osc52
    })
}

fn copy_via_command_with_timeout(
    program: &str,
    args: &[&str],
    text: &str,
    timeout: Duration,
) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let payload = text.as_bytes().to_vec();
    let writer_handle = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let ok = stdin.write_all(&payload).is_ok() && stdin.flush().is_ok();
            drop(stdin);
            ok
        })
    });

    let deadline = Instant::now() + timeout;
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(rem.min(Duration::from_millis(15)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let write_ok = writer_handle
        .and_then(|h| h.join().ok())
        .unwrap_or(true);
    exited_ok && write_ok
}

fn copy_via_pipe(text: &str) -> Option<ClipboardBackend> {
    let candidates: [(ClipboardBackend, &str, &[&str]); 5] = [
        (ClipboardBackend::WlCopy, "wl-copy", &[]),
        (
            ClipboardBackend::Xclip,
            "xclip",
            &["-selection", "clipboard"],
        ),
        (ClipboardBackend::Xsel, "xsel", &["--clipboard", "--input"]),
        (ClipboardBackend::Pbcopy, "pbcopy", &[]),
        (ClipboardBackend::ClipExe, "clip.exe", &[]),
    ];

    for (backend, program, args) in candidates {
        if copy_via_command_with_timeout(program, args, text, CLIPBOARD_PIPE_TIMEOUT) {
            return Some(backend);
        }
    }
    None
}

pub fn copy_to_clipboard(text: &str) -> CtfResult<ClipboardBackend> {
    let in_tmux = std::env::var_os("TMUX").is_some();
    if io::stdout().is_terminal() {
        let mut handle = io::stdout().lock();
        if let Ok(backend) = write_osc52(&mut handle, text, in_tmux) {
            return Ok(backend);
        }
    }
    if let Some(backend) = copy_via_pipe(text) {
        return Ok(backend);
    }
    Err(CtfError::internal(
        "clipboard copy unavailable: stdout is not a TTY and no clipboard helper succeeded",
    ))
}

pub async fn copy_to_clipboard_async(text: String) -> CtfResult<ClipboardBackend> {
    let in_tmux = std::env::var_os("TMUX").is_some();
    if io::stdout().is_terminal() {
        let mut handle = io::stdout().lock();
        if let Ok(backend) = write_osc52(&mut handle, &text, in_tmux) {
            return Ok(backend);
        }
    }
    let handle = tokio::task::spawn_blocking(move || copy_via_pipe(&text));
    match tokio::time::timeout(
        CLIPBOARD_PIPE_TIMEOUT.saturating_add(Duration::from_millis(500)),
        handle,
    )
    .await
    {
        Ok(Ok(Some(backend))) => Ok(backend),
        Ok(Ok(None)) => Err(CtfError::internal(
            "clipboard copy unavailable: stdout is not a TTY and no clipboard helper succeeded",
        )),
        Ok(Err(err)) => Err(CtfError::internal(format!(
            "clipboard helper task failed: {err}"
        ))),
        Err(_) => Err(CtfError::internal("clipboard helper timed out after 1.5s")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc52_plain_and_tmux_sequences_encode_base64() -> CtfResult<()> {
        let plain = format_osc52("nc ctf.local 1337", false);
        assert_eq!(plain, "\x1b]52;c;bmMgY3RmLmxvY2FsIDEzMzc=\x07");

        let tmux = format_osc52("nc ctf.local 1337", true);
        assert_eq!(
            tmux,
            "\x1bPtmux;\x1b\x1b]52;c;bmMgY3RmLmxvY2FsIDEzMzc=\x07\x1b\\"
        );

        let mut buf = Vec::new();
        let backend = write_osc52(&mut buf, "flag{demo}", false)?;
        assert_eq!(backend, ClipboardBackend::Osc52);
        assert_eq!(buf, format_osc52("flag{demo}", false).as_bytes());

        let mut tmux_buf = Vec::new();
        let tmux_backend = write_osc52(&mut tmux_buf, "flag{demo}", true)?;
        assert_eq!(tmux_backend, ClipboardBackend::Osc52Tmux);
        assert!(tmux_buf.starts_with(b"\x1bPtmux;\x1b\x1b]52;c;"));
        assert!(tmux_buf.ends_with(b"\x07\x1b\\"));
        Ok(())
    }

    #[test]
    fn osc52_enforces_payload_size_cap() {
        let oversized = "A".repeat(MAX_OSC52_RAW_BYTES + 100);
        let mut buf = Vec::new();
        assert!(write_osc52(&mut buf, &oversized, false).is_err());
        assert!(buf.is_empty());

        let formatted = format_osc52(&oversized, false);
        assert!(formatted.len() <= 100_016);

        let exact = "B".repeat(MAX_OSC52_RAW_BYTES);
        assert!(write_osc52(&mut buf, &exact, false).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn copy_via_pipe_timeout_kills_hanging_helper() {
        let start = Instant::now();
        let ok = copy_via_command_with_timeout(
            "/bin/sh",
            &["-c", "sleep 5"],
            "hello",
            Duration::from_millis(80),
        );
        assert!(!ok);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

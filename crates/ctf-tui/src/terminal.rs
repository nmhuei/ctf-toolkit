use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
};
use crossterm::execute;
use crossterm::style::{Attribute, ResetColor, SetAttribute};
use crossterm::terminal::{
    BeginSynchronizedUpdate, EndSynchronizedUpdate, EnterAlternateScreen, LeaveAlternateScreen,
    disable_raw_mode, enable_raw_mode,
};
use ctf_core::error::{CtfError, CtfResult};
use ratatui::backend::CrosstermBackend;
use ratatui::{Frame, Terminal};
use std::io::{self, Stdout, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, OnceLock};

static TERMINAL_ACTIVE: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static PANIC_HOOK_ONCE: Once = Once::new();

fn shared_active_flag() -> Arc<AtomicBool> {
    Arc::clone(TERMINAL_ACTIVE.get_or_init(|| Arc::new(AtomicBool::new(false))))
}

fn restore_terminal_state() {
    let mut stdout = io::stdout().lock();
    let _ = execute!(
        stdout,
        EndSynchronizedUpdate,
        ResetColor,
        SetAttribute(Attribute::Reset),
        DisableMouseCapture,
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
    let _ = stdout.flush();
    drop(stdout);
    let _ = disable_raw_mode();
}

fn install_panic_restore_hook(flag: Arc<AtomicBool>) {
    PANIC_HOOK_ONCE.call_once(move || {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            if flag.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            previous(panic_info);
        }));
    });
}

pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    active: Arc<AtomicBool>,
    mouse_capture: bool,
}

impl TerminalGuard {
    pub fn enter() -> CtfResult<Self> {
        let active = shared_active_flag();
        install_panic_restore_hook(Arc::clone(&active));
        active.store(true, Ordering::SeqCst);

        if let Err(err) = enable_raw_mode() {
            active.store(false, Ordering::SeqCst);
            return Err(CtfError::io("enable terminal raw mode", err));
        }

        let mut stdout = io::stdout();
        if let Err(err) = execute!(
            stdout,
            EnterAlternateScreen,
            EnableBracketedPaste,
            Hide
        ) {
            if active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("enter alternate screen", err));
        }

        let backend = CrosstermBackend::new(stdout);
        let mut terminal = match Terminal::new(backend) {
            Ok(term) => term,
            Err(err) => {
                if active.swap(false, Ordering::SeqCst) {
                    restore_terminal_state();
                }
                return Err(CtfError::io("initialize ratatui terminal", err));
            }
        };

        if let Err(err) = terminal.clear() {
            if active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("clear ratatui terminal", err));
        }

        Ok(Self {
            terminal,
            active,
            mouse_capture: false,
        })
    }

    pub fn set_mouse_capture(&mut self, enabled: bool) -> CtfResult<()> {
        if self.mouse_capture == enabled {
            return Ok(());
        }
        let res = if enabled {
            execute!(self.terminal.backend_mut(), EnableMouseCapture)
        } else {
            execute!(self.terminal.backend_mut(), DisableMouseCapture)
        };
        res.map_err(|err| CtfError::io("toggle terminal mouse capture", err))?;
        let _ = self.terminal.backend_mut().flush();
        self.mouse_capture = enabled;
        Ok(())
    }

    pub fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    pub fn draw<F>(&mut self, render_fn: F) -> CtfResult<()>
    where
        F: FnOnce(&mut Frame<'_>),
    {
        let _ = execute!(self.terminal.backend_mut(), BeginSynchronizedUpdate);
        let draw_res = self
            .terminal
            .draw(render_fn)
            .map(|_| ())
            .map_err(|err| CtfError::io("draw TUI frame", err));
        let _ = execute!(self.terminal.backend_mut(), EndSynchronizedUpdate);
        let _ = self.terminal.backend_mut().flush();
        draw_res?;
        Ok(())
    }

    pub fn suspend(&mut self) -> CtfResult<()> {
        if self.active.swap(false, Ordering::SeqCst) {
            restore_terminal_state();
        }
        Ok(())
    }

    pub fn resume(&mut self) -> CtfResult<()> {
        self.active.store(true, Ordering::SeqCst);
        if let Err(err) = enable_raw_mode() {
            self.active.store(false, Ordering::SeqCst);
            return Err(CtfError::io("re-enable terminal raw mode", err));
        }
        if let Err(err) = execute!(
            self.terminal.backend_mut(),
            EnterAlternateScreen,
            EnableBracketedPaste,
            Hide
        ) {
            if self.active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("re-enter alternate screen", err));
        }
        if self.mouse_capture
            && let Err(err) = execute!(self.terminal.backend_mut(), EnableMouseCapture)
        {
            if self.active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("re-enable mouse capture", err));
        }
        if let Err(err) = self.terminal.autoresize() {
            if self.active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("autoresize resumed terminal", err));
        }
        if let Err(err) = self.terminal.clear() {
            if self.active.swap(false, Ordering::SeqCst) {
                restore_terminal_state();
            }
            return Err(CtfError::io("clear resumed terminal", err));
        }
        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active.swap(false, Ordering::SeqCst) {
            restore_terminal_state();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalTool {
    Editor { path: PathBuf },
    Gdb { binary: PathBuf },
    Netcat { host: String, port: u16 },
    Shell { cwd: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
}

fn split_command_template(raw: &str, field: &str) -> CtfResult<(String, Vec<String>)> {
    let parts = shlex::split(raw).ok_or_else(|| {
        CtfError::validation(field, "unterminated quote or invalid command syntax")
    })?;
    let mut iter = parts.into_iter();
    let program = iter
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CtfError::validation(field, "empty command specification"))?;
    let args: Vec<String> = iter.collect();
    Ok((program, args))
}

fn validate_netcat_host(host: &str) -> CtfResult<()> {
    if host.is_empty() || host.len() > 255 {
        return Err(CtfError::validation("host", "host must be 1..=255 bytes"));
    }
    if host.starts_with('-') {
        return Err(CtfError::validation(
            "host",
            "host must not begin with a flag dash",
        ));
    }
    if host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(CtfError::validation(
            "host",
            "host must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

pub fn build_external_command_with_env(
    tool: &ExternalTool,
    editor_override: Option<&str>,
    gdb_override: Option<&str>,
    shell_override: Option<&str>,
) -> CtfResult<ExternalCommandSpec> {
    match tool {
        ExternalTool::Editor { path } => {
            let tmpl = editor_override.unwrap_or("vi");
            let (program, mut args) = split_command_template(tmpl, "EDITOR")?;
            args.push(String::from("--"));
            args.push(path.to_string_lossy().into_owned());
            Ok(ExternalCommandSpec {
                program,
                args,
                cwd: path.parent().map(PathBuf::from),
            })
        }
        ExternalTool::Gdb { binary } => {
            let tmpl = gdb_override.unwrap_or("gdb");
            let (program, mut args) = split_command_template(tmpl, "GDB")?;
            args.push(String::from("-iex"));
            args.push(String::from("set auto-load local-gdbinit off"));
            args.push(String::from("--"));
            args.push(binary.to_string_lossy().into_owned());
            Ok(ExternalCommandSpec {
                program,
                args,
                cwd: binary.parent().map(PathBuf::from),
            })
        }
        ExternalTool::Netcat { host, port } => {
            validate_netcat_host(host)?;
            if *port == 0 {
                return Err(CtfError::validation("port", "port must be non-zero"));
            }
            Ok(ExternalCommandSpec {
                program: String::from("nc"),
                args: vec![host.clone(), port.to_string()],
                cwd: None,
            })
        }
        ExternalTool::Shell { cwd } => {
            let tmpl = shell_override.unwrap_or("/bin/sh");
            let (program, args) = split_command_template(tmpl, "SHELL")?;
            Ok(ExternalCommandSpec {
                program,
                args,
                cwd: Some(cwd.clone()),
            })
        }
    }
}

pub fn build_external_command(tool: &ExternalTool) -> CtfResult<ExternalCommandSpec> {
    let editor_env = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("EDITOR").ok().filter(|s| !s.trim().is_empty()));
    let gdb_env = std::env::var("CTF_GDB")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let shell_env = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    build_external_command_with_env(
        tool,
        editor_env.as_deref(),
        gdb_env.as_deref(),
        shell_env.as_deref(),
    )
}

pub fn suspend_and_exec(guard: &mut TerminalGuard, tool: &ExternalTool) -> CtfResult<i32> {
    let spec = build_external_command(tool)?;
    guard.suspend()?;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    if let Some(dir) = &spec.cwd
        && dir.is_dir()
    {
        cmd.current_dir(dir);
    }
    let exec_result = cmd.status();
    let resume_result = guard.resume();
    match (exec_result, resume_result) {
        (Ok(status), Ok(())) => Ok(status.code().unwrap_or(1)),
        (Err(err), _) => Err(CtfError::io(
            format!("execute external tool '{}'", spec.program),
            err,
        )),
        (Ok(_), Err(resume_err)) => Err(resume_err),
    }
}

pub async fn suspend_and_exec_async(
    guard: &mut TerminalGuard,
    tool: &ExternalTool,
) -> CtfResult<i32> {
    let spec = build_external_command(tool)?;
    guard.suspend()?;
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args);
    if let Some(dir) = &spec.cwd
        && dir.is_dir()
    {
        cmd.current_dir(dir);
    }
    let exec_result = cmd.status().await;
    let resume_result = guard.resume();
    match (exec_result, resume_result) {
        (Ok(status), Ok(())) => Ok(status.code().unwrap_or(1)),
        (Err(err), _) => Err(CtfError::io(
            format!("execute external tool '{}'", spec.program),
            err,
        )),
        (Ok(_), Err(resume_err)) => Err(resume_err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shlex_splits_editor_without_shell_injection() -> CtfResult<()> {
        let spec = build_external_command_with_env(
            &ExternalTool::Editor {
                path: PathBuf::from("/tmp/chall; rm -rf /"),
            },
            Some("code --wait --reuse-window"),
            None,
            None,
        )?;
        assert_eq!(spec.program, "code");
        assert_eq!(
            spec.args,
            vec!["--wait", "--reuse-window", "--", "/tmp/chall; rm -rf /"]
        );
        Ok(())
    }

    #[test]
    fn gdb_uses_double_dash_separator() -> CtfResult<()> {
        let spec = build_external_command_with_env(
            &ExternalTool::Gdb {
                binary: PathBuf::from("/tmp/-evil-binary"),
            },
            None,
            Some("gdb -q"),
            None,
        )?;
        assert_eq!(spec.program, "gdb");
        assert_eq!(
            spec.args,
            vec![
                "-q",
                "-iex",
                "set auto-load local-gdbinit off",
                "--",
                "/tmp/-evil-binary"
            ]
        );
        Ok(())
    }

    #[test]
    fn netcat_rejects_flag_injection_and_zero_port() {
        let bad_host = build_external_command_with_env(
            &ExternalTool::Netcat {
                host: String::from("-e"),
                port: 1337,
            },
            None,
            None,
            None,
        );
        assert!(bad_host.is_err());

        let bad_port = build_external_command_with_env(
            &ExternalTool::Netcat {
                host: String::from("pwn.ctf.local"),
                port: 0,
            },
            None,
            None,
            None,
        );
        assert!(bad_port.is_err());

        let ws_host = build_external_command_with_env(
            &ExternalTool::Netcat {
                host: String::from("pwn.local 1337; id"),
                port: 1337,
            },
            None,
            None,
            None,
        );
        assert!(ws_host.is_err());
    }

    #[test]
    fn malformed_editor_quotes_are_rejected() {
        let res = build_external_command_with_env(
            &ExternalTool::Editor {
                path: PathBuf::from("solve.py"),
            },
            Some("nvim 'unterminated"),
            None,
            None,
        );
        assert!(res.is_err());
    }
}

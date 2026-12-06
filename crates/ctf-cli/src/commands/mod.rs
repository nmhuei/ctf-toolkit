pub mod contest;
pub mod escalate;
pub mod repo;
pub mod system;

use crate::args::{self, BotAction, Cli, Command, GlobalOpts, OutputFormatArg, redact_url_credentials};
use crate::bot;
use crate::boundary::{
    error_to_diagnostic, is_broken_pipe, map_error_to_exit_code, run_guarded,
};
use crate::i18n::{Lang, MsgKey, resolve_lang, tr};
use crate::output::{DiagnosticSeverity, DiagnosticView, OutputFormat, OutputSink};
use crate::session::normalize_workspace_path;
use ctf_core::config::{AppConfig, CliConfigOverrides, ConfigLoader};
use ctf_core::error::{CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text};
use ctf_core::theme::{Palette, lookup_palette};
use std::fs::OpenOptions;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

pub struct PreparedContext {
    pub config: AppConfig,
    pub sink: OutputSink,
    pub lang: Lang,
    pub palette: &'static Palette,
    pub is_mcp: bool,
}

fn skips_workspace_walk(cmd: Option<&Command>) -> bool {
    matches!(
        cmd,
        Some(
            Command::Completions { .. }
                | Command::Themes { .. }
                | Command::Escalate { .. }
                | Command::Bot {
                    action: BotAction::Models { .. }
                }
        )
    )
}

pub fn prepare_context(cli: &Cli) -> Result<PreparedContext, i32> {
    let is_mcp = matches!(cli.command, Some(Command::Mcp { .. }));
    let workspace_dir = if skips_workspace_walk(cli.command.as_ref()) {
        cli.global
            .workspace
            .as_deref()
            .map(normalize_workspace_path)
    } else {
        resolve_workspace_hint(&cli.global)
    };
    let cli_overrides = build_cli_overrides(&cli.global);

    let (config, warnings) = match run_guarded(|| {
        ConfigLoader::load(workspace_dir.as_deref(), &cli_overrides)
    }) {
        Ok(loaded) => loaded,
        Err(err) => {
            let lang = resolve_lang(cli.global.lang.map(Lang::from_arg), None);
            let pal = cli
                .global
                .theme
                .as_deref()
                .map(lookup_palette)
                .unwrap_or_else(|| lookup_palette("exodia"));
            let diag_fmt = if is_mcp {
                OutputFormat::Human
            } else {
                OutputFormat::from(cli.global.resolved_output_format())
            };
            let mut sink = OutputSink::new(
                diag_fmt,
                cli.global.color_choice(),
                pal,
                lang,
                cli.global.quiet,
            );
            let _ = sink.emit_diagnostic("config", &error_to_diagnostic(&err));
            return Err(map_error_to_exit_code(&err));
        }
    };

    init_tracing(&cli.global, &config);

    let lang = resolve_lang(
        cli.global.lang.map(Lang::from_arg),
        Some(config.ui.language.as_str()),
    );
    let active_theme_name = cli
        .global
        .theme
        .as_deref()
        .unwrap_or(config.ui.theme.as_str());
    let palette = lookup_palette(active_theme_name);
    let output_format = resolve_effective_output_format(&cli.global, &config);
    let mut sink = OutputSink::new(
        output_format,
        cli.global.color_choice(),
        palette,
        lang,
        cli.global.quiet,
    )
    .with_redact_secrets(config.diagnostics.redact_secrets);

    if cli.global.verbose > 0 {
        for w in &warnings {
            let _ = sink.emit_warn(&w.message);
        }
    }

    Ok(PreparedContext {
        config,
        sink,
        lang,
        palette,
        is_mcp,
    })
}

pub fn finish_result(
    result: CtfResult<i32>,
    cmd_name: &str,
    cli: &Cli,
    ctx: &mut PreparedContext,
) -> i32 {
    match result {
        Ok(code) => code,
        Err(err) => {
            if is_broken_pipe(&err) || ctx.sink.had_broken_pipe() {
                return ExitCode::Ok.as_i32();
            }
            if ctx.is_mcp {
                let mut err_sink = OutputSink::new(
                    OutputFormat::Human,
                    cli.global.color_choice(),
                    ctx.palette,
                    ctx.lang,
                    false,
                )
                .with_redact_secrets(ctx.config.diagnostics.redact_secrets);
                let _ = err_sink.emit_diagnostic(cmd_name, &error_to_diagnostic(&err));
            } else {
                let _ = ctx
                    .sink
                    .emit_diagnostic(cmd_name, &error_to_diagnostic(&err));
            }
            map_error_to_exit_code(&err)
        }
    }
}

pub fn dispatch_sync_command(
    command: Command,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    match command {
        Command::Completions { shell } => system::handle_completions(shell, sink),
        Command::Themes { set } => system::handle_themes(set, sink),
        Command::Config { action, key, value } => {
            system::handle_config(&action, key, value, config, sink)
        }
        Command::Status { category, unsolved } => {
            contest::handle_status(category, unsolved, global, config, sink)
        }
        Command::Info { challenge } => contest::handle_info(&challenge, global, config, sink),
        Command::Path { challenge, kind } => {
            contest::handle_path(&challenge, kind, global, config, sink)
        }
        Command::Target {
            action,
            challenge,
            endpoints,
        } => contest::handle_target(&action, &challenge, &endpoints, global, config, sink),
        Command::Hoard {
            challenge,
            flag,
            remove,
            list,
            force,
        } => {
            let cmd = contest::HoardCmd {
                challenge,
                flag,
                remove,
                list,
                force,
            };
            contest::handle_hoard(cmd, global, config, sink)
        }
        Command::Search { query, mode, limit } => {
            repo::handle_search(query, mode, limit, global, config, sink)
        }
        Command::Storage {
            action,
            target,
            output,
            redact,
        } => repo::handle_storage(action, target, output, redact, global, config, sink),
        Command::Escalate { action } => {
            escalate::handle_escalate(action, global.workspace.as_deref(), sink)
        }
        Command::Bot { action } => bot::handle_bot_sync(action, global, config, sink),
        _ => Err(CtfError::internal(
            "async command unexpectedly routed to sync runtime",
        )),
    }
}

pub async fn dispatch_async_command(
    command: Command,
    cli: &Cli,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    if cancel.is_cancelled() {
        return Err(CtfError::cancelled(tr(sink.lang(), MsgKey::Interrupted)));
    }
    let global = &cli.global;
    match command {
        Command::Doctor {
            url,
            runtime,
            cookie,
            token,
        } => {
            let cmd = system::DoctorCmd {
                url,
                runtime,
                cookie,
                token,
            };
            system::handle_doctor(cmd, global, config, sink, cancel).await
        }
        Command::Pull {
            url,
            cookie,
            token,
            platform,
            verify,
            flag_format,
            no_download,
            no_triage,
            no_extract,
        } => {
            let cmd = contest::PullCmd {
                url,
                cookie,
                token,
                platform,
                verify,
                flag_format,
                no_download,
                no_triage,
                no_extract,
            };
            contest::handle_pull(cmd, global, config, sink, cancel).await
        }
        Command::Submit {
            challenge,
            flag,
            flag_format,
            force,
        } => {
            let cmd = contest::SubmitCmd {
                challenge,
                flag,
                flag_format,
                force,
            };
            contest::handle_submit(cmd, global, config, sink, cancel).await
        }
        Command::Watch {
            interval,
            no_keepalive,
        } => contest::handle_watch(interval, no_keepalive, global, config, sink, cancel).await,
        Command::Instance {
            action,
            challenge,
            approve_rotate,
        } => {
            contest::handle_instance(action, challenge, approve_rotate, global, config, sink, cancel)
                .await
        }
        Command::Rank { top } => contest::handle_rank(top, global, config, sink, cancel).await,
        Command::Triage { challenge } => {
            repo::handle_triage(challenge, global, config, sink, cancel).await
        }
        Command::Git {
            action,
            remote,
            message,
            force,
        } => {
            let cmd = repo::GitCmd {
                action,
                remote,
                message,
                force,
            };
            repo::handle_git(cmd, global, config, sink, cancel).await
        }
        Command::Bot { action } => bot::handle_bot(action, global, config, sink, cancel).await,
        Command::Mcp { token, challenge } => {
            system::handle_mcp(token, challenge, global, config, cancel).await
        }
        Command::Bridge { action, port } => {
            system::handle_bridge(action, port, config, sink, cancel).await
        }
        Command::Tui => system::handle_tui(global, config, sink, cancel).await,
        sync_cmd => dispatch_sync_command(sync_cmd, global, config, sink),
    }
}

struct ScrubbingStderrWriter;

impl Write for ScrubbingStderrWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let scrubbed = scrub_sensitive_text(&text, None, None);
        let mut stderr = std::io::stderr().lock();
        stderr.write_all(scrubbed.as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().lock().flush()
    }
}

pub fn init_tracing(global: &GlobalOpts, cfg: &AppConfig) {
    let level = if global.quiet {
        "error"
    } else if global.verbose >= 2 {
        "debug"
    } else if global.verbose == 1 {
        "info"
    } else {
        cfg.diagnostics.log_level.as_str()
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .or_else(|_| tracing_subscriber::EnvFilter::try_new(level))
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let use_ansi = match global.color_choice() {
        anstream::ColorChoice::Always => true,
        anstream::ColorChoice::Never => false,
        _ => std::io::stderr().is_terminal(),
    };
    if cfg.diagnostics.redact_secrets {
        let _ = tracing_subscriber::fmt()
            .with_writer(|| ScrubbingStderrWriter)
            .with_env_filter(filter)
            .with_ansi(use_ansi)
            .with_target(global.verbose >= 2)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_ansi(use_ansi)
            .with_target(global.verbose >= 2)
            .try_init();
    }
}

pub fn resolve_workspace_hint(global: &GlobalOpts) -> Option<PathBuf> {
    if let Some(ws) = &global.workspace {
        return Some(normalize_workspace_path(ws));
    }
    let cwd = std::env::current_dir().ok()?;
    let mut cursor = Some(cwd.as_path());
    while let Some(dir) = cursor {
        if dir.join(".ctf").is_dir() {
            return Some(dir.to_path_buf());
        }
        cursor = dir.parent();
    }
    None
}

pub fn require_workspace(global: &GlobalOpts, config: &AppConfig) -> CtfResult<PathBuf> {
    if let Some(ws) = global
        .workspace
        .clone()
        .or_else(|| config.workspace.active_workspace.clone())
    {
        return Ok(normalize_workspace_path(&ws));
    }
    Err(CtfError::not_found(
        "workspace",
        "no .ctf workspace found (pass -w <path> or run `ctf pull <url>`)",
    ))
}

pub fn build_cli_overrides(global: &GlobalOpts) -> CliConfigOverrides {
    let output_format = if global.output.is_some() || global.json || global.ndjson || global.plain {
        Some(match global.resolved_output_format() {
            OutputFormatArg::Human => "human".to_owned(),
            OutputFormatArg::Json => "json".to_owned(),
            OutputFormatArg::Ndjson => "ndjson".to_owned(),
            OutputFormatArg::Plain => "plain".to_owned(),
        })
    } else {
        None
    };
    let log_level = if global.quiet {
        Some("error".to_owned())
    } else if global.verbose >= 2 {
        Some("debug".to_owned())
    } else if global.verbose == 1 {
        Some("info".to_owned())
    } else {
        None
    };
    CliConfigOverrides {
        workspace_root: None,
        theme: global.theme.clone(),
        language: global.lang.map(|l| Lang::from_arg(l).code().to_owned()),
        output_format,
        proxy: global.proxy.clone(),
        insecure: global.insecure.then_some(true),
        log_level,
        no_color: matches!(global.color_choice(), anstream::ColorChoice::Never),
        ..CliConfigOverrides::default()
    }
}

pub fn resolve_effective_output_format(global: &GlobalOpts, cfg: &AppConfig) -> OutputFormat {
    if global.output.is_some() || global.json || global.ndjson || global.plain {
        return OutputFormat::from(global.resolved_output_format());
    }
    match cfg.ui.output_format.trim().to_ascii_lowercase().as_str() {
        "json" => OutputFormat::Json,
        "ndjson" => OutputFormat::Ndjson,
        "plain" => OutputFormat::Plain,
        _ => OutputFormat::Human,
    }
}

pub fn emit_bare_usage_diagnostic(sink: &mut OutputSink) -> i32 {
    let lang = sink.lang();
    let usage = args::concise_usage_line();
    let diag = DiagnosticView {
        severity: DiagnosticSeverity::Error,
        code: "CTF_USAGE".to_owned(),
        message: tr(lang, MsgKey::BareNonTtyUsage).to_owned(),
        cause: Some(usage),
        hints: vec![
            tr(lang, MsgKey::HintRunHelp).to_owned(),
            tr(lang, MsgKey::HintUseTui).to_owned(),
        ],
        retryable: false,
        exit_code: ExitCode::Usage.as_i32(),
    };
    let _ = sink.emit_diagnostic("ctf", &diag);
    ExitCode::Usage.as_i32()
}

pub fn validate_http_url(raw: &str, field: &str) -> CtfResult<url::Url> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| {
        CtfError::validation(
            field,
            format!(
                "invalid URL `{}`: {e}",
                sanitize_terminal_text(&redact_url_credentials(raw))
            ),
        )
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(CtfError::validation(
            field,
            format!(
                "unsupported scheme `{}`; expected http or https",
                parsed.scheme()
            ),
        ));
    }
    if !parsed.has_host() {
        return Err(CtfError::validation(field, "URL must contain a host"));
    }
    Ok(parsed)
}

pub fn validate_action(action: &str, allowed: &[&str]) -> CtfResult<()> {
    let norm = action.trim().to_ascii_lowercase();
    if allowed.iter().any(|candidate| *candidate == norm) {
        return Ok(());
    }
    Err(CtfError::validation(
        "action",
        format!(
            "unsupported value `{}`; expected one of: {}",
            sanitize_terminal_text(action),
            allowed.join(", ")
        ),
    ))
}

pub fn read_private_file_nofollow(path: &Path, max_bytes: u64) -> CtfResult<Option<String>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CtfError::validation(
                    "path",
                    format!("refusing symlink at {}", path.display()),
                ));
            }
            return Err(CtfError::io(format!("reading {}", path.display()), err));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| CtfError::io(format!("stat {}", path.display()), e))?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Err(CtfError::validation(
            "path",
            format!("{} is not a bounded regular file", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| CtfError::io(format!("reading {}", path.display()), e))?;
    if (buf.len() as u64) > max_bytes {
        return Err(CtfError::validation(
            "path",
            format!("{} exceeds maximum file size", path.display()),
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| CtfError::config(format!("{} is not valid UTF-8", path.display())))
}

use clap::Parser;
use ctf_cli::args::{self, BotAction, Cli, Command, OutputFormatArg};
use ctf_cli::boundary::{
    install_signal_cancellation, install_zero_crash_hooks, to_process_exit_code,
};
use ctf_cli::commands::{
    dispatch_async_command, dispatch_sync_command, emit_bare_usage_diagnostic, finish_result,
    prepare_context, system,
};
use ctf_cli::output::{self, OutputFormat};
use ctf_core::error::ExitCode;
use std::io::IsTerminal;
use std::time::Duration;

enum RuntimeTier {
    Sync,
    CurrentThread { shutdown_ms: u64 },
    MultiThread { shutdown_ms: u64 },
}

fn classify_runtime_tier(cli: &Cli) -> RuntimeTier {
    match &cli.command {
        Some(
            Command::Completions { .. }
            | Command::Themes { .. }
            | Command::Config { .. }
            | Command::Status { .. }
            | Command::Info { .. }
            | Command::Path { .. }
            | Command::Target { .. }
            | Command::Hoard { .. }
            | Command::Search { .. }
            | Command::Storage { .. }
            | Command::Escalate { .. }
            | Command::Bot {
                action:
                    BotAction::Models { .. }
                    | BotAction::Plan { .. }
                    | BotAction::Status { watch: false, .. }
                    | BotAction::Stop { .. }
                    | BotAction::Diagnose { .. },
            },
        ) => RuntimeTier::Sync,
        None => {
            let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            if interactive && cli.global.resolved_output_format() == OutputFormatArg::Human {
                RuntimeTier::MultiThread { shutdown_ms: 2_000 }
            } else {
                RuntimeTier::Sync
            }
        }
        Some(Command::Mcp { .. }) => RuntimeTier::CurrentThread { shutdown_ms: 100 },
        Some(Command::Bridge { .. }) => RuntimeTier::CurrentThread { shutdown_ms: 500 },
        Some(Command::Bot {
            action:
                BotAction::Bus { .. }
                | BotAction::Logs { .. }
                | BotAction::Status { watch: true, .. },
        }) => RuntimeTier::CurrentThread { shutdown_ms: 500 },
        Some(
            Command::Watch { .. }
            | Command::Tui
            | Command::Bot {
                action: BotAction::Run { .. },
            },
        ) => RuntimeTier::MultiThread { shutdown_ms: 2_000 },
        Some(
            Command::Pull { .. }
            | Command::Submit { .. }
            | Command::Instance { .. }
            | Command::Rank { .. }
            | Command::Triage { .. }
            | Command::Git { .. }
            | Command::Doctor { .. },
        ) => RuntimeTier::MultiThread { shutdown_ms: 500 },
    }
}

fn main() -> std::process::ExitCode {
    install_zero_crash_hooks();

    match args::try_handle_dynamic_completions() {
        Ok(true) => return std::process::ExitCode::SUCCESS,
        Ok(false) => {}
        Err(err) => {
            let _ = output::write_stderr_safe(
                anstream::ColorChoice::Auto,
                format!("{err}\n").as_bytes(),
            );
            return to_process_exit_code(ExitCode::Usage.as_i32());
        }
    }

    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let kind = err.kind();
            let rendered = err.render();
            if matches!(
                kind,
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = output::write_stdout_safe(
                    anstream::ColorChoice::Auto,
                    rendered.to_string().as_bytes(),
                );
                return std::process::ExitCode::SUCCESS;
            }
            let _ = output::write_stderr_safe(
                anstream::ColorChoice::Auto,
                rendered.to_string().as_bytes(),
            );
            return to_process_exit_code(ExitCode::Usage.as_i32());
        }
    };

    match classify_runtime_tier(&cli) {
        RuntimeTier::Sync => to_process_exit_code(run_sync_cli(cli)),
        RuntimeTier::CurrentThread { shutdown_ms } => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(8)
                .thread_keep_alive(Duration::from_secs(5))
                .thread_name("ctf-io")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = output::write_stderr_safe(
                        cli.global.color_choice(),
                        format!("✗ runtime initialization failed: {err}\n").as_bytes(),
                    );
                    return to_process_exit_code(ExitCode::Runtime.as_i32());
                }
            };
            let exit_code = rt.block_on(async move { run_async_cli(cli).await });
            rt.shutdown_timeout(Duration::from_millis(shutdown_ms));
            to_process_exit_code(exit_code)
        }
        RuntimeTier::MultiThread { shutdown_ms } => {
            let cpus = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(2)
                .clamp(2, 4);
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(cpus)
                .max_blocking_threads(16)
                .thread_keep_alive(Duration::from_secs(5))
                .thread_name("ctf-rt")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = output::write_stderr_safe(
                        cli.global.color_choice(),
                        format!("✗ runtime initialization failed: {err}\n").as_bytes(),
                    );
                    return to_process_exit_code(ExitCode::Runtime.as_i32());
                }
            };
            let exit_code = rt.block_on(async move { run_async_cli(cli).await });
            rt.shutdown_timeout(Duration::from_millis(shutdown_ms));
            to_process_exit_code(exit_code)
        }
    }
}

fn run_sync_cli(cli: Cli) -> i32 {
    let mut ctx = match prepare_context(&cli) {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };
    let Some(command) = cli.command.clone() else {
        return emit_bare_usage_diagnostic(&mut ctx.sink);
    };
    let cmd_name = command.command_name();
    let result = dispatch_sync_command(command, &cli.global, &ctx.config, &mut ctx.sink);
    finish_result(result, cmd_name, &cli, &mut ctx)
}

async fn run_async_cli(cli: Cli) -> i32 {
    let cancel = install_signal_cancellation();
    let mut ctx = match prepare_context(&cli) {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };

    let Some(command) = cli.command.clone() else {
        let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if interactive && ctx.sink.format() == OutputFormat::Human {
            let res = system::handle_tui(&cli.global, &ctx.config, &mut ctx.sink, cancel).await;
            return finish_result(res, "tui", &cli, &mut ctx);
        }
        return emit_bare_usage_diagnostic(&mut ctx.sink);
    };

    let cmd_name = command.command_name();
    let result = dispatch_async_command(command, &cli, &ctx.config, &mut ctx.sink, cancel).await;
    finish_result(result, cmd_name, &cli, &mut ctx)
}

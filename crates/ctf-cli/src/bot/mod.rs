pub mod bus;
pub mod diagnose;
pub mod helpers;
pub mod logs;
pub mod models_plan;
pub mod run;
pub mod status;
pub mod stop;

#[cfg(test)]
mod tests;

use crate::args::{BotAction, GlobalOpts};
use crate::output::OutputSink;
use ctf_core::config::AppConfig;
use ctf_core::error::{CtfError, CtfResult};
use tokio_util::sync::CancellationToken;

pub use helpers::{
    PidFileGuard, StopPidResult, generate_random_hex_secret, is_orchestrator_alive, is_pid_alive,
    normalize_extraction_flag_regex, read_pid_file, stop_verified_pid, stop_verified_worker_pid,
};

pub fn handle_bot_sync(
    action: BotAction,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
) -> CtfResult<i32> {
    match action {
        BotAction::Models { family } => models_plan::handle_bot_models(family, sink),
        BotAction::Plan {
            challenge,
            category,
            model,
            scout_model,
            solvers,
            scouts,
            ai_planner,
            launch_mode,
            acp,
            opencode,
            opencode_fallback,
            no_opencode_fallback,
            opencode_models,
        } => {
            let req = models_plan::BotPlanCmd {
                challenge,
                category,
                model,
                scout_model,
                solvers,
                scouts,
                ai_planner,
                launch_mode,
                acp,
                opencode,
                opencode_fallback,
                no_opencode_fallback,
                opencode_models,
            };
            models_plan::handle_bot_plan(req, global, config, sink)
        }
        BotAction::Status {
            challenge,
            watch: false,
            ..
        } => status::handle_bot_status_sync(challenge, global, config, sink),
        BotAction::Stop { challenge, all } => {
            stop::handle_bot_stop(challenge, all, global, config, sink)
        }
        BotAction::Diagnose { challenge } => {
            diagnose::handle_bot_diagnose(challenge, global, config, sink)
        }
        _ => Err(CtfError::internal(
            "async bot subcommand routed to sync dispatcher",
        )),
    }
}

pub async fn handle_bot(
    action: BotAction,
    global: &GlobalOpts,
    config: &AppConfig,
    sink: &mut OutputSink,
    cancel: CancellationToken,
) -> CtfResult<i32> {
    match action {
        BotAction::Models { .. }
        | BotAction::Plan { .. }
        | BotAction::Status { watch: false, .. }
        | BotAction::Stop { .. } => handle_bot_sync(action, global, config, sink),
        BotAction::Diagnose { challenge } => {
            diagnose::handle_bot_diagnose(challenge, global, config, sink)
        }
        BotAction::Run {
            challenge,
            category,
            model,
            scout_model,
            solvers,
            scouts,
            ai_planner,
            max_concurrent,
            timeout,
            max_attempts,
            auto_submit,
            flag_format,
            until_solved,
            launch_mode,
            acp,
            opencode,
            opencode_fallback,
            no_opencode_fallback,
            opencode_models,
            no_decompose,
            decomposer_model,
            specialist_model,
            no_decoy_audit,
            auditor_model,
            exclude,
            target,
            callback_url,
            public_tunnel,
        } => {
            let req = run::BotRunCmd {
                challenge,
                category,
                model,
                scout_model,
                solvers,
                scouts,
                ai_planner,
                max_concurrent,
                timeout,
                max_attempts,
                auto_submit,
                flag_format,
                until_solved,
                launch_mode,
                acp,
                opencode,
                opencode_fallback,
                no_opencode_fallback,
                opencode_models,
                no_decompose,
                decomposer_model,
                specialist_model,
                no_decoy_audit,
                auditor_model,
                exclude,
                target,
                callback_url,
                public_tunnel,
            };
            run::handle_bot_run(req, global, config, sink, cancel).await
        }
        BotAction::Status {
            challenge,
            watch: true,
            interval,
        } => status::handle_bot_status_watch(challenge, interval, global, config, sink, cancel).await,
        BotAction::Bus {
            challenge,
            since_seq,
            slot,
            kind,
            lines,
            follow,
        } => {
            let req = bus::BotBusCmd {
                challenge,
                since_seq,
                slot,
                kind,
                lines,
                follow,
            };
            bus::handle_bot_bus(req, global, config, sink, cancel).await
        }
        BotAction::Logs {
            challenge,
            role,
            slot,
            lines,
            raw,
            follow,
        } => {
            let req = logs::BotLogsCmd {
                challenge,
                role,
                slot,
                lines,
                raw,
                follow,
            };
            logs::handle_bot_logs(req, global, config, sink, cancel).await
        }
    }
}

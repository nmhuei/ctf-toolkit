use crate::output::{DiagnosticSeverity, DiagnosticView};
use ctf_core::error::{CtfDiagnostic, CtfError, CtfResult, ExitCode};
use ctf_core::sanitize::{sanitize_terminal_text, scrub_sensitive_text};
use ctf_core::theme::glyphs::{BRANCH, FAIL};
use std::any::Any;
use std::error::Error;
use std::future::Future;
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;
use tokio_util::sync::CancellationToken;

static HOOK_INIT: Once = Once::new();

fn scrub_boundary_text(raw: &str) -> String {
    let scrubbed = scrub_sensitive_text(raw, None, None);
    sanitize_terminal_text(&scrubbed)
}

pub fn install_zero_crash_hooks() {
    HOOK_INIT.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let payload = extract_panic_payload(info.payload());
            let sanitized = scrub_boundary_text(&payload);
            let show_trace = std::env::var("RUST_BACKTRACE")
                .map(|v| !v.trim().is_empty() && v.trim() != "0")
                .unwrap_or(false);
            let mut err = io::stderr().lock();
            if show_trace {
                if let Some(loc) = info.location() {
                    let _ = writeln!(
                        err,
                        "{FAIL} internal fault at {}:{}: {sanitized}",
                        loc.file(),
                        loc.line()
                    );
                } else {
                    let _ = writeln!(err, "{FAIL} internal fault: {sanitized}");
                }
            } else {
                let _ = writeln!(err, "{FAIL} internal fault: {sanitized}");
                let _ = writeln!(
                    err,
                    "  {BRANCH} re-run with RUST_BACKTRACE=1 for diagnostic location"
                );
            }
            let _ = err.flush();
        }));
    });
}

#[cfg(unix)]
async fn recv_signal_opt(sig: Option<&mut tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(unix)]
async fn await_any_unix_signal(
    sigint: Option<&mut tokio::signal::unix::Signal>,
    sigterm: Option<&mut tokio::signal::unix::Signal>,
    sighup: Option<&mut tokio::signal::unix::Signal>,
) -> i32 {
    if sigint.is_none() && sigterm.is_none() && sighup.is_none() {
        let _ = tokio::signal::ctrl_c().await;
        return 130;
    }
    tokio::select! {
        _ = recv_signal_opt(sigint) => 130,
        _ = recv_signal_opt(sigterm) => 143,
        _ = recv_signal_opt(sighup) => 129,
    }
}

pub fn install_signal_cancellation() -> CancellationToken {
    let token = CancellationToken::new();
    let child = token.clone();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::spawn(async move {
            let _ = await_any_unix_signal(sigint.as_mut(), sigterm.as_mut(), sighup.as_mut()).await;
            child.cancel();
            let second_code =
                await_any_unix_signal(sigint.as_mut(), sigterm.as_mut(), sighup.as_mut()).await;
            std::process::exit(second_code);
        });
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            child.cancel();
            let _ = tokio::signal::ctrl_c().await;
            std::process::exit(130);
        });
    }
    token
}

pub async fn race_with_cancel<F, T>(cancel: &CancellationToken, fut: F) -> CtfResult<T>
where
    F: Future<Output = CtfResult<T>>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(CtfError::cancelled("operation interrupted by signal")),
        res = fut => res,
    }
}

pub fn extract_panic_payload(payload: &(dyn Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "unexpected internal panic".to_owned()
    }
}

pub fn run_guarded<F, T>(f: F) -> CtfResult<T>
where
    F: FnOnce() -> CtfResult<T>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(payload) => {
            let msg = scrub_boundary_text(&extract_panic_payload(payload.as_ref()));
            Err(CtfError::internal(format!("recovered boundary fault: {msg}")))
        }
    }
}

pub async fn run_async_guarded<Fut, T>(fut: Fut) -> CtfResult<T>
where
    Fut: Future<Output = CtfResult<T>> + Send + 'static,
    T: Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(result) => result,
        Err(join_err) => {
            if join_err.is_panic() {
                let payload = join_err.into_panic();
                let msg = scrub_boundary_text(&extract_panic_payload(payload.as_ref()));
                Err(CtfError::internal(format!(
                    "recovered async boundary fault: {msg}"
                )))
            } else {
                Err(CtfError::cancelled("command task cancelled"))
            }
        }
    }
}

pub fn is_broken_pipe(err: &CtfError) -> bool {
    matches!(
        err,
        CtfError::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe
    )
}

pub fn map_error_to_exit_code(err: &CtfError) -> i32 {
    if is_broken_pipe(err) {
        return ExitCode::Ok.as_i32();
    }
    err.exit_code().as_i32()
}

pub fn to_process_exit_code(code: i32) -> std::process::ExitCode {
    let clamped = code.clamp(0, 255) as u8;
    std::process::ExitCode::from(clamped)
}

pub fn error_to_diagnostic(err: &CtfError) -> DiagnosticView {
    let cause = err
        .source()
        .map(|src| scrub_sensitive_text(&src.to_string(), None, None));
    let mut hints = Vec::new();
    if let Some(hint) = err.hint()
        && !hint.trim().is_empty()
    {
        hints.push(scrub_sensitive_text(hint, None, None));
    }
    DiagnosticView {
        severity: DiagnosticSeverity::Error,
        code: err.code().to_owned(),
        message: scrub_sensitive_text(&err.to_string(), None, None),
        cause,
        hints,
        retryable: err.retryable(),
        exit_code: map_error_to_exit_code(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_domain_errors_to_canonical_exit_codes() {
        assert_eq!(map_error_to_exit_code(&CtfError::auth("denied")), 3);
        assert_eq!(
            map_error_to_exit_code(&CtfError::waf_blocked("cloudflare", "https://x", 403)),
            3
        );
        assert_eq!(
            map_error_to_exit_code(&CtfError::not_found("challenge", "baby-pwn")),
            4
        );
        assert_eq!(
            map_error_to_exit_code(&CtfError::rate_limited(Some(10), "slow down")),
            5
        );
        assert_eq!(
            map_error_to_exit_code(&CtfError::cancelled("ctrl-c")),
            130
        );
        assert_eq!(
            map_error_to_exit_code(&CtfError::validation("flag", "empty")),
            2
        );
        assert_eq!(
            map_error_to_exit_code(&CtfError::io(
                "stdout",
                io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed")
            )),
            0
        );
    }

    #[test]
    fn run_guarded_scrubs_secrets_in_recovered_panic_and_diagnostics() {
        let res: CtfResult<()> = run_guarded(|| {
            std::panic::resume_unwind(Box::new(
                "fault leaking UCS{super_secret_panic_flag_99} and https://alice:pass123@ctf.local",
            ));
        });
        assert!(matches!(res, Err(CtfError::Internal { .. })));
        if let Err(err) = res {
            let diag = error_to_diagnostic(&err);
            assert!(!diag.message.contains("super_secret_panic_flag_99"));
            assert!(!diag.message.contains("pass123"));
        }
    }

    #[tokio::test]
    async fn race_with_cancel_returns_cancelled_promptly() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let res: CtfResult<()> = race_with_cancel(&cancel, async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Ok(())
        })
        .await;
        assert!(matches!(res, Err(CtfError::Cancelled { .. })));
    }
}

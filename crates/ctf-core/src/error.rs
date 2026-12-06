use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type ErrorCode = &'static str;

pub type CtfResult<T> = Result<T, CtfError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    Runtime = 1,
    Usage = 2,
    AuthOrWaf = 3,
    NotFound = 4,
    RateLimited = 5,
    Interrupted = 130,
}

impl ExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

pub trait CtfDiagnostic {
    fn code(&self) -> ErrorCode;
    fn exit_code(&self) -> ExitCode;
    fn hint(&self) -> Option<&str>;
    fn retryable(&self) -> bool;

    fn hint_text(&self) -> Option<String> {
        self.hint().map(str::to_owned)
    }
}

fn format_rate_limited(message: &str, retry_after_secs: Option<u64>) -> String {
    match retry_after_secs {
        Some(secs) => format!("rate limited (retry after {secs}s): {message}"),
        None => format!("rate limited: {message}"),
    }
}

#[derive(Debug, Error)]
pub enum CtfError {
    #[error("configuration error: {message}")]
    Config {
        message: String,
        hint: Option<String>,
    },

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("storage error: {message}")]
    Storage {
        message: String,
        retryable: bool,
        hint: Option<String>,
    },

    #[error("network error: {message}")]
    Network {
        message: String,
        status: Option<u16>,
        retryable: bool,
        hint: Option<String>,
    },

    #[error("blocked by WAF ({vendor}, HTTP {status}) at {url}")]
    WafBlocked {
        vendor: String,
        url: String,
        status: u16,
        hint: Option<String>,
    },

    #[error("authentication error: {message}")]
    Auth {
        message: String,
        hint: Option<String>,
    },

    #[error("platform error ({platform}): {message}")]
    Platform {
        platform: String,
        message: String,
        hint: Option<String>,
    },

    #[error("download failed for {url}: {message}")]
    Download {
        url: String,
        message: String,
        retryable: bool,
        hint: Option<String>,
    },

    #[error("SSRF policy blocked target {host}: {reason}")]
    SsrfBlocked {
        host: String,
        reason: String,
    },

    #[error("archive error: {message}")]
    Archive {
        message: String,
        hint: Option<String>,
    },

    #[error("git error: {message}")]
    Git {
        message: String,
        hint: Option<String>,
    },

    #[error("solver error: {message}")]
    Solver {
        message: String,
        hint: Option<String>,
    },

    #[error("verifier error: {message}")]
    Verifier {
        message: String,
        hint: Option<String>,
    },

    #[error("sandbox error: {message}")]
    Sandbox {
        message: String,
        hint: Option<String>,
    },

    #[error("validation error on '{field}': {message}")]
    Validation {
        field: String,
        message: String,
    },

    #[error("operation cancelled: {reason}")]
    Cancelled {
        reason: String,
    },

    #[error("{resource} not found: {identifier}")]
    NotFound {
        resource: String,
        identifier: String,
    },

    #[error("ambiguous {resource}; candidates: {}", candidates.join(", "))]
    Ambiguous {
        resource: String,
        candidates: Vec<String>,
    },

    #[error("{}", format_rate_limited(message, *retry_after_secs))]
    RateLimited {
        retry_after_secs: Option<u64>,
        message: String,
    },

    #[error("internal error: {message}")]
    Internal {
        message: String,
    },
}

impl CtfError {
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
            hint: None,
        }
    }

    pub fn config_with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::Storage {
            message: message.into(),
            retryable: false,
            hint: None,
        }
    }

    pub fn storage_retryable(message: impl Into<String>) -> Self {
        Self::Storage {
            message: message.into(),
            retryable: true,
            hint: None,
        }
    }

    pub fn with_hint(mut self, new_hint: impl Into<String>) -> Self {
        let value = Some(new_hint.into());
        match &mut self {
            Self::Config { hint, .. }
            | Self::Storage { hint, .. }
            | Self::Network { hint, .. }
            | Self::WafBlocked { hint, .. }
            | Self::Auth { hint, .. }
            | Self::Platform { hint, .. }
            | Self::Download { hint, .. }
            | Self::Archive { hint, .. }
            | Self::Git { hint, .. }
            | Self::Solver { hint, .. }
            | Self::Verifier { hint, .. }
            | Self::Sandbox { hint, .. } => {
                *hint = value;
            }
            Self::Io { .. }
            | Self::SsrfBlocked { .. }
            | Self::Validation { .. }
            | Self::Cancelled { .. }
            | Self::NotFound { .. }
            | Self::Ambiguous { .. }
            | Self::RateLimited { .. }
            | Self::Internal { .. } => {}
        }
        self
    }

    pub fn network(message: impl Into<String>, status: Option<u16>, retryable: bool) -> Self {
        Self::Network {
            message: message.into(),
            status,
            retryable,
            hint: None,
        }
    }

    pub fn waf_blocked(
        vendor: impl Into<String>,
        url: impl Into<String>,
        status: u16,
    ) -> Self {
        Self::WafBlocked {
            vendor: vendor.into(),
            url: url.into(),
            status,
            hint: Some(String::from(
                "Refresh browser cookies and matching User-Agent, or route via the browser bridge.",
            )),
        }
    }

    pub fn auth(message: impl Into<String>) -> Self {
        Self::Auth {
            message: message.into(),
            hint: None,
        }
    }

    pub fn auth_with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::Auth {
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn platform(platform: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Platform {
            platform: platform.into(),
            message: message.into(),
            hint: None,
        }
    }

    pub fn download(
        url: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self::Download {
            url: url.into(),
            message: message.into(),
            retryable,
            hint: None,
        }
    }

    pub fn ssrf_blocked(host: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::SsrfBlocked {
            host: host.into(),
            reason: reason.into(),
        }
    }

    pub fn archive(message: impl Into<String>) -> Self {
        Self::Archive {
            message: message.into(),
            hint: None,
        }
    }

    pub fn git(message: impl Into<String>) -> Self {
        Self::Git {
            message: message.into(),
            hint: None,
        }
    }

    pub fn solver(message: impl Into<String>) -> Self {
        Self::Solver {
            message: message.into(),
            hint: None,
        }
    }

    pub fn verifier(message: impl Into<String>) -> Self {
        Self::Verifier {
            message: message.into(),
            hint: None,
        }
    }

    pub fn sandbox(message: impl Into<String>) -> Self {
        Self::Sandbox {
            message: message.into(),
            hint: None,
        }
    }

    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            field: field.into(),
            message: message.into(),
        }
    }

    pub fn cancelled(reason: impl Into<String>) -> Self {
        Self::Cancelled {
            reason: reason.into(),
        }
    }

    pub fn not_found(resource: impl Into<String>, identifier: impl Into<String>) -> Self {
        Self::NotFound {
            resource: resource.into(),
            identifier: identifier.into(),
        }
    }

    pub fn ambiguous(resource: impl Into<String>, candidates: Vec<String>) -> Self {
        Self::Ambiguous {
            resource: resource.into(),
            candidates,
        }
    }

    pub fn rate_limited(retry_after_secs: Option<u64>, message: impl Into<String>) -> Self {
        Self::RateLimited {
            retry_after_secs,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl CtfDiagnostic for CtfError {
    fn code(&self) -> ErrorCode {
        match self {
            Self::Config { .. } => "CTF_CONFIG",
            Self::Io { .. } => "CTF_IO",
            Self::Storage { .. } => "CTF_STORAGE",
            Self::Network { .. } => "CTF_NETWORK",
            Self::WafBlocked { .. } => "CTF_WAF_BLOCKED",
            Self::Auth { .. } => "CTF_AUTH",
            Self::Platform { .. } => "CTF_PLATFORM",
            Self::Download { .. } => "CTF_DOWNLOAD",
            Self::SsrfBlocked { .. } => "CTF_SSRF_BLOCKED",
            Self::Archive { .. } => "CTF_ARCHIVE",
            Self::Git { .. } => "CTF_GIT",
            Self::Solver { .. } => "CTF_SOLVER",
            Self::Verifier { .. } => "CTF_VERIFIER",
            Self::Sandbox { .. } => "CTF_SANDBOX",
            Self::Validation { .. } => "CTF_VALIDATION",
            Self::Cancelled { .. } => "CTF_CANCELLED",
            Self::NotFound { .. } => "CTF_NOT_FOUND",
            Self::Ambiguous { .. } => "CTF_AMBIGUOUS",
            Self::RateLimited { .. } => "CTF_RATE_LIMITED",
            Self::Internal { .. } => "CTF_INTERNAL",
        }
    }

    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Config { .. } | Self::Validation { .. } | Self::Ambiguous { .. } => {
                ExitCode::Usage
            }
            Self::Auth { .. } | Self::WafBlocked { .. } => ExitCode::AuthOrWaf,
            Self::NotFound { .. } => ExitCode::NotFound,
            Self::RateLimited { .. } => ExitCode::RateLimited,
            Self::Cancelled { .. } => ExitCode::Interrupted,
            Self::Io { .. }
            | Self::Storage { .. }
            | Self::Network { .. }
            | Self::Platform { .. }
            | Self::Download { .. }
            | Self::SsrfBlocked { .. }
            | Self::Archive { .. }
            | Self::Git { .. }
            | Self::Solver { .. }
            | Self::Verifier { .. }
            | Self::Sandbox { .. }
            | Self::Internal { .. } => ExitCode::Runtime,
        }
    }

    fn hint(&self) -> Option<&str> {
        match self {
            Self::Config { hint, .. }
            | Self::Storage { hint, .. }
            | Self::Network { hint, .. }
            | Self::Platform { hint, .. }
            | Self::Download { hint, .. }
            | Self::Archive { hint, .. }
            | Self::Git { hint, .. }
            | Self::Solver { hint, .. }
            | Self::Verifier { hint, .. }
            | Self::Sandbox { hint, .. } => hint.as_deref(),
            Self::WafBlocked { hint, .. } => hint.as_deref().or(Some(
                "Refresh browser cookies and matching User-Agent, or use the browser bridge.",
            )),
            Self::Auth { hint, .. } => hint.as_deref().or(Some(
                "Re-authenticate with fresh session cookies or API token.",
            )),
            Self::SsrfBlocked { .. } => Some(
                "Private or metadata addresses are blocked by default; opt in explicitly for local labs.",
            ),
            Self::RateLimited {
                retry_after_secs: Some(0),
                ..
            } => Some("Cooldown elapsed; you may retry immediately."),
            Self::RateLimited {
                retry_after_secs: Some(_),
                ..
            } => Some("Wait for the Retry-After cooldown reported above before retrying."),
            Self::RateLimited {
                retry_after_secs: None,
                ..
            } => Some("Wait for the cooldown window before retrying."),
            Self::Ambiguous { .. } => Some("Specify an exact identifier or unique prefix."),
            Self::NotFound { .. } => Some("Verify the target exists and run a workspace refresh."),
            Self::Io { .. }
            | Self::Validation { .. }
            | Self::Cancelled { .. }
            | Self::Internal { .. } => None,
        }
    }

    fn retryable(&self) -> bool {
        match self {
            Self::Network { retryable, .. }
            | Self::Download { retryable, .. }
            | Self::Storage { retryable, .. } => *retryable,
            Self::RateLimited { .. } => true,
            _ => false,
        }
    }

    fn hint_text(&self) -> Option<String> {
        match self {
            Self::RateLimited {
                retry_after_secs: Some(secs),
                ..
            } if *secs > 0 => Some(format!("Wait {secs}s before retrying.")),
            _ => self.hint().map(str::to_owned),
        }
    }
}

impl From<std::io::Error> for CtfError {
    fn from(source: std::io::Error) -> Self {
        Self::Io {
            context: String::from("filesystem or stream operation"),
            source,
        }
    }
}

impl From<toml::de::Error> for CtfError {
    fn from(err: toml::de::Error) -> Self {
        Self::Config {
            message: err.to_string(),
            hint: Some(String::from("Check TOML syntax and field types.")),
        }
    }
}

impl From<toml::ser::Error> for CtfError {
    fn from(err: toml::ser::Error) -> Self {
        Self::Config {
            message: err.to_string(),
            hint: None,
        }
    }
}

impl From<serde_json::Error> for CtfError {
    fn from(err: serde_json::Error) -> Self {
        Self::Validation {
            field: String::from("json"),
            message: err.to_string(),
        }
    }
}

impl From<url::ParseError> for CtfError {
    fn from(err: url::ParseError) -> Self {
        Self::Validation {
            field: String::from("url"),
            message: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(ExitCode::Ok.as_i32(), 0);
        assert_eq!(ExitCode::Runtime.as_i32(), 1);
        assert_eq!(ExitCode::Usage.as_i32(), 2);
        assert_eq!(ExitCode::AuthOrWaf.as_i32(), 3);
        assert_eq!(ExitCode::NotFound.as_i32(), 4);
        assert_eq!(ExitCode::RateLimited.as_i32(), 5);
        assert_eq!(ExitCode::Interrupted.as_i32(), 130);
    }

    #[test]
    fn diagnostic_mapping_covers_variants() {
        let waf = CtfError::waf_blocked("Cloudflare", "https://ctf.example", 403);
        assert_eq!(waf.code(), "CTF_WAF_BLOCKED");
        assert_eq!(waf.exit_code(), ExitCode::AuthOrWaf);
        assert!(waf.hint().is_some());
        assert!(!waf.retryable());

        let rl = CtfError::rate_limited(Some(15), "too many requests");
        assert_eq!(rl.code(), "CTF_RATE_LIMITED");
        assert_eq!(rl.exit_code(), ExitCode::RateLimited);
        assert!(rl.retryable());
        assert!(rl.to_string().contains("retry after 15s"));
        assert!(rl.hint().is_some_and(|h| h.contains("Retry-After")));
        assert_eq!(
            rl.hint_text().as_deref(),
            Some("Wait 15s before retrying.")
        );

        let rl_none = CtfError::rate_limited(None, "too many requests");
        assert_eq!(rl_none.to_string(), "rate limited: too many requests");
        assert_eq!(
            rl_none.hint(),
            Some("Wait for the cooldown window before retrying.")
        );

        let storage_busy = CtfError::storage_retryable("sqlite busy")
            .with_hint("Retry after a short backoff.");
        assert!(storage_busy.retryable());
        assert_eq!(storage_busy.hint(), Some("Retry after a short backoff."));
        assert!(!CtfError::storage("corrupt").retryable());

        let nf = CtfError::not_found("challenge", "42");
        assert_eq!(nf.code(), "CTF_NOT_FOUND");
        assert_eq!(nf.exit_code(), ExitCode::NotFound);

        let cancel = CtfError::cancelled("SIGINT");
        assert_eq!(cancel.code(), "CTF_CANCELLED");
        assert_eq!(cancel.exit_code(), ExitCode::Interrupted);

        let amb = CtfError::ambiguous("challenge", vec!["a".into(), "b".into()]);
        assert_eq!(amb.exit_code(), ExitCode::Usage);
        assert!(amb.to_string().contains("a, b"));

        let net = CtfError::network("timeout", None, true);
        assert!(net.retryable());
        assert_eq!(net.exit_code(), ExitCode::Runtime);
    }

    #[test]
    fn all_twenty_variants_have_distinct_codes_and_messages() {
        let variants: Vec<CtfError> = vec![
            CtfError::config("bad cfg"),
            CtfError::io("read", std::io::Error::other("disk")),
            CtfError::storage("sqlite locked"),
            CtfError::network("reset", Some(502), true),
            CtfError::waf_blocked("Cloudflare", "https://example.invalid", 403),
            CtfError::auth("expired"),
            CtfError::platform("ctfd", "unexpected shape"),
            CtfError::download("https://example.invalid/a.bin", "truncated", true),
            CtfError::ssrf_blocked("169.254.169.254", "cloud metadata"),
            CtfError::archive("zip bomb"),
            CtfError::git("merge conflict"),
            CtfError::solver("stalled"),
            CtfError::verifier("hardcoded flag"),
            CtfError::sandbox("landlock denied"),
            CtfError::validation("flag", "empty"),
            CtfError::cancelled("ctrl-c"),
            CtfError::not_found("challenge", "99"),
            CtfError::ambiguous("challenge", vec!["x".into(), "y".into()]),
            CtfError::rate_limited(Some(10), "slow down"),
            CtfError::internal("invariant"),
        ];

        assert_eq!(variants.len(), 20);
        let mut codes = std::collections::BTreeSet::new();
        for err in &variants {
            assert!(!err.code().is_empty());
            assert!(!err.to_string().is_empty());
            assert!(codes.insert(err.code()));
        }
    }
}

use crate::args::GlobalOpts;
use ctf_core::config::{AppConfig, default_config_dir};
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::PlatformInfo;
use ctf_core::secret::SecretString;
use ctf_net::client::{ClientConfig, CtfHttpClient};
use ctf_net::cookies::{ImportedCookie, ParsedSessionInput, parse_cookie_or_raw_http};
use ctf_net::origin::{OriginKey, SsrfPolicy, normalize_origin};
use ctf_platform::detector::{DetectionOptions, DetectionOutcome, PlatformDetector};
use ctf_platform::traits::CtfPlatform;
use ctf_storage::db::WorkspaceDb;
use ctf_storage::secrets::{AuthBundle, SecretScope, SecretStore};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use url::Url;

pub struct SessionContext {
    pub client: CtfHttpClient,
    pub token: Option<SecretString>,
    pub origin_url: Option<Url>,
}

fn is_windows_drive_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1), bytes.get(2)),
        (Some(drive), Some(b':'), Some(b'\\' | b'/')) if drive.is_ascii_alphabetic()
    )
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw
        .strip_prefix("~/")
        .or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn is_path_like_cookie_input(trimmed: &str) -> bool {
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.starts_with('@')
        || trimmed.starts_with(".\\")
        || trimmed.starts_with("..\\")
        || trimmed.starts_with("~\\")
        || is_windows_drive_path(trimmed)
    {
        return true;
    }
    if !trimmed.contains('=') && !trimmed.contains(':') {
        let lower = trimmed.to_ascii_lowercase();
        if lower.ends_with(".txt")
            || lower.ends_with(".json")
            || lower.ends_with(".http")
            || lower.ends_with(".cookie")
            || lower.ends_with(".cookies")
        {
            return true;
        }
    }
    false
}

pub fn read_cookie_or_file(raw: &str) -> CtfResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Ok(raw.to_owned());
    }
    let path_body = match trimmed.strip_prefix('@') {
        Some(rest) => rest.trim(),
        None => trimmed,
    };
    if !path_body.is_empty() {
        let candidate = expand_tilde_path(path_body);
        if candidate.is_file() {
            return std::fs::read_to_string(&candidate).map_err(|err| {
                CtfError::io(format!("reading cookie file {}", candidate.display()), err)
            });
        }
    }
    if is_path_like_cookie_input(trimmed) {
        return Err(CtfError::not_found("cookie file", trimmed));
    }
    Ok(raw.to_owned())
}

pub fn format_cookie_header(parsed: &ParsedSessionInput) -> Option<String> {
    if parsed.cookies.is_empty() {
        return None;
    }
    let joined = parsed
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

fn is_persistable_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_persistable_header_value(value: &str) -> bool {
    !value.is_empty()
        && !value.contains('\r')
        && !value.contains('\n')
        && !value.contains('\0')
}

pub fn encode_session_bundle_payload(parsed: &ParsedSessionInput) -> Option<String> {
    let cookie_line = format_cookie_header(parsed);
    let valid_headers: Vec<(&str, &str)> = parsed
        .extra_headers
        .iter()
        .filter_map(|(k, v)| {
            let name = k.trim();
            let val = v.trim();
            if is_persistable_header_name(name) && is_persistable_header_value(val) {
                Some((name, val))
            } else {
                None
            }
        })
        .collect();
    if valid_headers.is_empty() {
        return cookie_line;
    }
    let mut lines = Vec::with_capacity(valid_headers.len().saturating_add(2));
    lines.push(String::from("GET / HTTP/1.1"));
    if let Some(cookies) = cookie_line {
        lines.push(format!("Cookie: {cookies}"));
    }
    for (name, val) in valid_headers {
        lines.push(format!("{name}: {val}"));
    }
    Some(lines.join("\n"))
}

pub fn normalize_workspace_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return canon;
    }
    let mut tail: Vec<Component<'_>> = Vec::new();
    let mut comps = abs.components();
    let mut canonical_base: Option<PathBuf> = None;
    while let Some(last) = comps.next_back() {
        tail.push(last);
        let candidate = comps.as_path();
        if candidate.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon) = std::fs::canonicalize(candidate) {
            canonical_base = Some(canon);
            break;
        }
    }
    let mut result = canonical_base.unwrap_or_else(|| comps.as_path().to_path_buf());
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = result.pop();
            }
            Component::Normal(seg) => {
                result.push(seg);
            }
            Component::RootDir => {
                result.push(comp.as_os_str());
            }
            Component::Prefix(prefix) => {
                result.push(prefix.as_os_str());
            }
        }
    }
    result
}

fn upsert_pair(list: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some(existing) = list.iter_mut().find(|(k, _)| k == &name) {
        existing.1 = value;
    } else {
        list.push((name, value));
    }
}

fn upsert_header_ci(list: &mut Vec<(String, String)>, name: String, value: String) {
    if let Some(existing) = list
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(&name))
    {
        existing.1 = value;
    } else {
        list.push((name, value));
    }
}

fn build_base_config_session_input(config: &AppConfig) -> ParsedSessionInput {
    let mut input = ParsedSessionInput::default();
    for (raw_name, raw_value) in &config.platform.custom_headers {
        let name = raw_name.trim();
        let value = raw_value.trim();
        if name.is_empty()
            || !is_persistable_header_value(value)
            || name.contains('\r')
            || name.contains('\n')
            || name.contains('\0')
        {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            input.user_agent = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("authorization") {
            input.authorization = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("cookie") {
            let parsed_cookies = parse_cookie_or_raw_http(&format!("Cookie: {value}"));
            for (ck, cv) in parsed_cookies.cookies {
                upsert_pair(&mut input.cookies, ck, cv);
            }
        } else {
            upsert_header_ci(&mut input.extra_headers, name.to_owned(), value.to_owned());
        }
    }
    input
}

fn upsert_structured_cookie(list: &mut Vec<ImportedCookie>, cookie: ImportedCookie) {
    if let Some(existing) = list.iter_mut().find(|c| {
        c.name == cookie.name
            && c.domain == cookie.domain
            && c.path == cookie.path
    }) {
        *existing = cookie;
    } else {
        list.push(cookie);
    }
}

fn merge_session_input(base: &mut ParsedSessionInput, overlay: &ParsedSessionInput) {
    for sc in &overlay.structured_cookies {
        upsert_structured_cookie(&mut base.structured_cookies, sc.clone());
    }
    for (k, v) in &overlay.cookies {
        upsert_pair(&mut base.cookies, k.clone(), v.clone());
    }
    if let Some(ref ua) = overlay.user_agent
        && !ua.trim().is_empty()
    {
        base.user_agent = Some(ua.clone());
    }
    if let Some(ref auth) = overlay.authorization
        && !auth.trim().is_empty()
    {
        base.authorization = Some(auth.clone());
    }
    for (k, v) in &overlay.extra_headers {
        upsert_header_ci(&mut base.extra_headers, k.clone(), v.clone());
    }
    if base.host.is_none() && overlay.host.is_some() {
        base.host = overlay.host.clone();
    }
}

pub fn build_session_client(
    target_url: Option<&str>,
    global: &GlobalOpts,
    config: &AppConfig,
    cookie_arg: Option<&str>,
    token_arg: Option<&str>,
    workspace_dir: Option<&Path>,
) -> CtfResult<SessionContext> {
    build_session_client_with_store_dir(
        target_url,
        global,
        config,
        cookie_arg,
        token_arg,
        workspace_dir,
        default_config_dir(),
    )
}

pub fn build_session_client_with_store_dir(
    target_url: Option<&str>,
    global: &GlobalOpts,
    config: &AppConfig,
    cookie_arg: Option<&str>,
    token_arg: Option<&str>,
    workspace_dir: Option<&Path>,
    store_dir: PathBuf,
) -> CtfResult<SessionContext> {
    let parsed_url = match target_url {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            let with_scheme = if trimmed.contains("://") {
                trimmed.to_owned()
            } else {
                format!("https://{trimmed}")
            };
            Some(Url::parse(&with_scheme).map_err(|e| {
                CtfError::validation("url", format!("invalid target URL: {e}"))
            })?)
        }
        _ => None,
    };

    let origin_key = match &parsed_url {
        Some(url) => Some(normalize_origin(url)?),
        None => None,
    };

    let insecure_origin = if global.insecure || config.network.insecure {
        origin_key.clone()
    } else {
        None
    };

    let ssrf_policy = if config.network.allow_private_redirects {
        SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: true,
        }
    } else {
        SsrfPolicy::StrictPublicOnly
    };

    let client_cfg = ClientConfig {
        base_url: parsed_url.clone(),
        user_agent: Some(config.network.user_agent.clone()),
        timeout_secs: config.network.timeout_secs.max(1),
        connect_timeout_secs: config.network.connect_timeout_secs.max(1),
        proxy: global.proxy.clone().or_else(|| config.network.proxy.clone()),
        insecure_origin,
        ssrf_policy,
    };
    let client = CtfHttpClient::new(client_cfg)?;

    let secret_store = match SecretStore::new(store_dir) {
        Ok(store) => Some(store),
        Err(err) => {
            tracing::warn!(error = %err, "failed to open secret store");
            None
        }
    };
    let origin_str = origin_key.as_ref().map(ToString::to_string);
    let ws_key = workspace_dir.map(|p| normalize_workspace_path(p).to_string_lossy().into_owned());
    let origin_scope = origin_str.clone().map(SecretScope::Origin);
    let ws_scope = ws_key.clone().map(SecretScope::Workspace);

    let mut effective_token: Option<SecretString> = token_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    let mut merged_input = build_base_config_session_input(config);
    let mut cookie_payload_to_save: Option<String> = None;
    let mut ua_to_save: Option<String> = None;
    let mut explicit_credentials_supplied = false;

    if let Some(raw_cookie_arg) = cookie_arg {
        let cookie_text = read_cookie_or_file(raw_cookie_arg)?;
        if !cookie_text.trim().is_empty() {
            explicit_credentials_supplied = true;
            let parsed_input = parse_cookie_or_raw_http(&cookie_text);
            merge_session_input(&mut merged_input, &parsed_input);
            cookie_payload_to_save = encode_session_bundle_payload(&parsed_input);
            ua_to_save = parsed_input.user_agent.clone();
            if effective_token.is_none()
                && let Some(ref auth) = parsed_input.authorization
                && !auth.trim().is_empty()
            {
                effective_token = Some(SecretString::new(auth.trim()));
            }
        }
    }

    if effective_token.is_some() {
        explicit_credentials_supplied = true;
    }

    if explicit_credentials_supplied {
        if let Some(ref store) = secret_store {
            let bundle = AuthBundle::new(
                cookie_payload_to_save.map(SecretString::new),
                effective_token.clone(),
                ua_to_save,
            );
            if !bundle.is_empty() {
                if let Some(ref scope) = origin_scope
                    && let Err(err) = store.set(scope, &bundle)
                {
                    tracing::warn!(
                        scope = %scope.to_vault_key(),
                        error = %err,
                        "failed to persist credentials to origin vault scope"
                    );
                }
                if let Some(ref scope) = ws_scope
                    && let Err(err) = store.set(scope, &bundle)
                {
                    tracing::warn!(
                        scope = %scope.to_vault_key(),
                        error = %err,
                        "failed to persist credentials to workspace vault scope"
                    );
                }
            }
        }
    } else if let Some(ref store) = secret_store {
        match store.resolve(ws_key.as_deref(), origin_str.as_deref()) {
            Ok(Some(bundle)) => {
                if let Some(ref cookie_secret) = bundle.cookie {
                    let parsed = parse_cookie_or_raw_http(cookie_secret.expose_secret());
                    merge_session_input(&mut merged_input, &parsed);
                }
                if let Some(ref ua) = bundle.user_agent
                    && !ua.trim().is_empty()
                {
                    merged_input.user_agent = Some(ua.clone());
                }
                if let Some(ref tok) = bundle.token {
                    effective_token = Some(tok.clone());
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(error = %err, "failed to resolve credentials from secret store");
            }
        }
    }

    let has_merged_input = !merged_input.cookies.is_empty()
        || !merged_input.extra_headers.is_empty()
        || merged_input.user_agent.is_some()
        || merged_input.authorization.is_some();

    if has_merged_input {
        if let Some(ref url) = parsed_url {
            if explicit_credentials_supplied {
                client.apply_session_input(url, &merged_input)?;
            } else if let Err(err) = client.apply_session_input(url, &merged_input) {
                tracing::warn!(error = %err, "failed to apply session input to HTTP client");
            }
        } else {
            if let Some(ref ua) = merged_input.user_agent {
                client.set_user_agent(ua.clone());
            }
            if let Some(ref auth) = merged_input.authorization {
                client.set_authorization_header(auth);
            }
        }
    }

    if let Some(ref tok) = effective_token {
        let raw = tok.expose_secret().trim();
        if raw.contains(' ') {
            client.set_authorization_header(raw);
        } else {
            client.set_token(raw);
        }
    }

    Ok(SessionContext {
        client,
        token: effective_token,
        origin_url: parsed_url,
    })
}

pub async fn resolve_platform_for_workspace(
    workspace_dir: &Path,
    db: &WorkspaceDb,
    global: &GlobalOpts,
    config: &AppConfig,
) -> CtfResult<(Arc<dyn CtfPlatform>, PlatformInfo, CtfHttpClient, String)> {
    let url = db
        .get_meta("platform_url")?
        .or_else(|| config.platform.base_url.clone())
        .ok_or_else(|| {
            CtfError::config_with_hint(
                "workspace has no recorded platform URL",
                "Run `ctf pull <url>` first to initialize this workspace.",
            )
        })?;
    let platform_hint = db
        .get_meta("platform_key")?
        .or_else(|| config.platform.platform_key.clone());

    let session = build_session_client(
        Some(&url),
        global,
        config,
        None,
        None,
        Some(workspace_dir),
    )?;
    let ws_specs_dir = workspace_dir.join(".ctf").join("platforms");
    let detector = PlatformDetector::with_overrides(
        Arc::new(session.client.clone()),
        Some(&default_config_dir().join("platforms")),
        Some(&ws_specs_dir),
    )?;
    let opts = DetectionOptions {
        force_platform: platform_hint,
        token: session.token,
        global_specs_dir: Some(default_config_dir().join("platforms")),
        workspace_specs_dir: Some(ws_specs_dir),
        ..DetectionOptions::default()
    };

    match detector.detect(&url, &opts).await? {
        DetectionOutcome::Detected { platform, info, .. } => {
            Ok((platform, info, session.client, url))
        }
        DetectionOutcome::Blocked(waf) => Err(CtfError::waf_blocked(
            waf.vendor.to_string(),
            waf.url,
            waf.status,
        )),
        DetectionOutcome::AuthRequiredHint { status, .. } => Err(CtfError::auth_with_hint(
            format!("platform authentication required (HTTP {status})"),
            "Run `ctf pull <url> -c <cookie>` to refresh stored credentials.",
        )),
        DetectionOutcome::Unknown { .. } => Err(CtfError::platform(
            "unknown",
            format!("unable to resolve platform adapter for {url}"),
        )),
    }
}

pub fn persist_rotated_cookies(
    client: &CtfHttpClient,
    origin_url: &str,
    workspace_dir: Option<&Path>,
) {
    persist_rotated_cookies_with_store_dir(client, origin_url, workspace_dir, default_config_dir());
}

pub fn persist_rotated_cookies_with_store_dir(
    client: &CtfHttpClient,
    origin_url: &str,
    workspace_dir: Option<&Path>,
    store_dir: PathBuf,
) {
    if !client.cookies_mutated() {
        return;
    }
    let exported = client.export_cookies_json();
    if exported.is_empty() {
        return;
    }
    let Ok(store) = SecretStore::new(store_dir) else {
        return;
    };
    let origin_str = Url::parse(origin_url.trim())
        .ok()
        .and_then(|u| normalize_origin(&u).ok())
        .map(|k| k.to_string());
    let ws_key = workspace_dir.map(|p| normalize_workspace_path(p).to_string_lossy().into_owned());
    let existing = store
        .resolve(ws_key.as_deref(), origin_str.as_deref())
        .ok()
        .flatten();
    let existing_extra_headers = existing
        .as_ref()
        .and_then(|b| b.cookie.as_ref())
        .map(|c| parse_cookie_or_raw_http(c.expose_secret()).extra_headers)
        .unwrap_or_default();
    let cookie_payload = if existing_extra_headers.is_empty() {
        serde_json::to_string(&exported).ok()
    } else {
        let mut parsed = ParsedSessionInput {
            cookies: exported
                .iter()
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect(),
            extra_headers: existing_extra_headers,
            ..ParsedSessionInput::default()
        };
        parsed.structured_cookies = exported;
        encode_session_bundle_payload(&parsed)
    };
    let Some(payload) = cookie_payload else {
        return;
    };
    let bundle = AuthBundle::new(
        Some(SecretString::new(payload)),
        existing.as_ref().and_then(|b| b.token.clone()),
        existing.and_then(|b| b.user_agent),
    );
    if bundle.is_empty() {
        return;
    }
    if let Some(origin) = origin_str {
        let scope = SecretScope::Origin(origin);
        if let Err(err) = store.set(&scope, &bundle) {
            tracing::warn!(
                scope = %scope.to_vault_key(),
                error = %err,
                "failed to persist rotated cookies to origin vault scope"
            );
        }
    }
    if let Some(ws) = ws_key {
        let scope = SecretScope::Workspace(ws);
        if let Err(err) = store.set(&scope, &bundle) {
            tracing::warn!(
                scope = %scope.to_vault_key(),
                error = %err,
                "failed to persist rotated cookies to workspace vault scope"
            );
        }
    }
}

pub fn origin_key_string(url_str: &str) -> String {
    Url::parse(url_str)
        .ok()
        .and_then(|u| OriginKey::from_url(&u).ok())
        .map(|k| k.to_string())
        .unwrap_or_else(|| url_str.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::ColorArg;
    use ctf_net::client::SafeRequest;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_global_opts() -> GlobalOpts {
        GlobalOpts {
            workspace: None,
            output: None,
            json: false,
            ndjson: false,
            plain: false,
            color: ColorArg::Never,
            lang: None,
            quiet: false,
            verbose: 0,
            insecure: false,
            proxy: None,
            theme: None,
        }
    }

    #[test]
    fn rejects_missing_path_like_cookie_inputs() {
        let missing_cases = [
            "./nonexistent_cookie_12345.txt",
            "../nonexistent_cookie_12345",
            "/nonexistent_dir_ctf_test/cookie.txt",
            "~/nonexistent_cookie_12345.txt",
            "@nonexistent_cookie_12345.http",
            "@",
            "missing_cookie_12345.txt",
            "missing_cookie_12345.json",
            "missing_cookie_12345.http",
            "missing_cookie_12345.cookie",
            r"C:\missing_dir\cookie.txt",
        ];
        for raw in missing_cases {
            let res = read_cookie_or_file(raw);
            assert!(
                matches!(res, Err(CtfError::NotFound { .. })),
                "expected NotFound for {raw:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn reads_existing_cookie_files_and_accepts_inline_values() -> CtfResult<()> {
        let dir = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let cookie_path = dir.path().join("cookie.txt");
        std::fs::write(&cookie_path, "session=from_file; csrf=tok1")
            .map_err(|e| CtfError::io("write cookie", e))?;

        let path_str = cookie_path.to_string_lossy().into_owned();
        assert_eq!(
            read_cookie_or_file(&path_str)?,
            "session=from_file; csrf=tok1"
        );
        assert_eq!(
            read_cookie_or_file(&format!("@{path_str}"))?,
            "session=from_file; csrf=tok1"
        );
        assert_eq!(
            read_cookie_or_file("session=abc.txt")?,
            "session=abc.txt"
        );
        assert_eq!(
            read_cookie_or_file("Authorization: Bearer tok.txt")?,
            "Authorization: Bearer tok.txt"
        );
        assert_eq!(
            read_cookie_or_file("eyJhbGciOiJIUzI1NiJ9.payload.sig")?,
            "eyJhbGciOiJIUzI1NiJ9.payload.sig"
        );
        let raw_http = "GET / HTTP/1.1\nHost: ctf.example\nCookie: a=1";
        assert_eq!(read_cookie_or_file(raw_http)?, raw_http);
        Ok(())
    }

    #[test]
    fn normalizes_nonexistent_workspace_path_to_match_post_pull_canonical() -> CtfResult<()> {
        let base = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let real_parent = base.path().join("real_parent");
        std::fs::create_dir_all(&real_parent).map_err(|e| CtfError::io("mkdir", e))?;

        #[cfg(unix)]
        let ws_candidate = {
            let link_parent = base.path().join("link_parent");
            std::os::unix::fs::symlink(&real_parent, &link_parent)
                .map_err(|e| CtfError::io("symlink", e))?;
            link_parent.join("sub").join("..").join("my_ctf")
        };
        #[cfg(not(unix))]
        let ws_candidate = real_parent.join("sub").join("..").join("my_ctf");

        let pre_pull = normalize_workspace_path(&ws_candidate);
        let actual_ws = real_parent.join("my_ctf");
        std::fs::create_dir_all(&actual_ws).map_err(|e| CtfError::io("mkdir ws", e))?;
        let post_pull = std::fs::canonicalize(&actual_ws)
            .map_err(|e| CtfError::io("canonicalize ws", e))?;

        assert_eq!(pre_pull, post_pull);
        Ok(())
    }

    #[test]
    fn encodes_and_roundtrips_extra_headers_without_breaking_plain_cookies() {
        let plain_only = ParsedSessionInput {
            cookies: vec![("session".to_owned(), "abc".to_owned())],
            ..ParsedSessionInput::default()
        };
        assert_eq!(
            encode_session_bundle_payload(&plain_only),
            Some(String::from("session=abc"))
        );

        let with_headers = ParsedSessionInput {
            cookies: vec![("session".to_owned(), "abc".to_owned())],
            extra_headers: vec![
                ("X-CSRF-Token".to_owned(), "csrf_123".to_owned()),
                ("X-Team-Key".to_owned(), "team_secret".to_owned()),
            ],
            ..ParsedSessionInput::default()
        };
        let encoded = encode_session_bundle_payload(&with_headers);
        assert!(encoded.is_some());
        if let Some(payload) = encoded {
            let reparsed = parse_cookie_or_raw_http(&payload);
            assert_eq!(reparsed.cookies, with_headers.cookies);
            assert_eq!(reparsed.extra_headers, with_headers.extra_headers);
        }
    }

    #[tokio::test]
    async fn persists_extra_headers_across_pre_pull_and_applies_config_custom_headers()
    -> CtfResult<()> {
        let base = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let store_dir = base.path().join("cfg");
        let ws_dir = base.path().join("new_event_ws");
        let cookie_file = base.path().join("cookie.http");
        std::fs::write(
            &cookie_file,
            "GET /api/v1/challenges HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             User-Agent: SessionAgent/4.0\r\n\
             Cookie: session=vault_cookie_123\r\n\
             X-CSRF-Token: persisted_csrf_999\r\n\r\n",
        )
        .map_err(|e| CtfError::io("write cookie file", e))?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind listener", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let url_str = format!("http://{addr}");

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                captured.push(text.to_ascii_lowercase());
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            }
            captured
        });

        let global = test_global_opts();
        let mut config = AppConfig::default();
        config.network.allow_private_redirects = true;
        config
            .platform
            .custom_headers
            .insert(String::from("X-Team-Header"), String::from("ucs_exodia"));

        let cookie_path_str = cookie_file.to_string_lossy().into_owned();
        let pre_pull_ctx = build_session_client_with_store_dir(
            Some(&url_str),
            &global,
            &config,
            Some(&cookie_path_str),
            None,
            Some(&ws_dir),
            store_dir.clone(),
        )?;
        let req1 = SafeRequest::get(
            Url::parse(&format!("{url_str}/pull"))
                .map_err(|e| CtfError::validation("url", e.to_string()))?,
        );
        let _ = pre_pull_ctx.client.send_safe(req1).await?;

        std::fs::create_dir_all(&ws_dir).map_err(|e| CtfError::io("mkdir ws", e))?;

        let post_pull_ctx = build_session_client_with_store_dir(
            Some(&url_str),
            &global,
            &config,
            None,
            None,
            Some(&ws_dir),
            store_dir,
        )?;
        let req2 = SafeRequest::get(
            Url::parse(&format!("{url_str}/submit"))
                .map_err(|e| CtfError::validation("url", e.to_string()))?,
        );
        let _ = post_pull_ctx.client.send_safe(req2).await?;

        let captured = server
            .await
            .map_err(|e| CtfError::internal(format!("server task failed: {e}")))?;
        assert_eq!(captured.len(), 2);
        for req_text in &captured {
            assert!(
                req_text.contains("cookie: session=vault_cookie_123"),
                "missing cookie in {req_text}"
            );
            assert!(
                req_text.contains("x-csrf-token: persisted_csrf_999"),
                "missing persisted csrf header in {req_text}"
            );
            assert!(
                req_text.contains("x-team-header: ucs_exodia"),
                "missing config custom header in {req_text}"
            );
            assert!(
                req_text.contains("user-agent: sessionagent/4.0"),
                "missing persisted user-agent in {req_text}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn persists_rotated_cookies_across_session_recreation() -> CtfResult<()> {
        let base = tempdir().map_err(|e| CtfError::io("tempdir", e))?;
        let store_dir = base.path().join("cfg");
        let ws_dir = base.path().join("ws_rotate");
        std::fs::create_dir_all(&ws_dir).map_err(|e| CtfError::io("mkdir ws", e))?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CtfError::io("bind listener", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CtfError::io("local_addr", e))?;
        let url_str = format!("http://{addr}");

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for req_idx in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                captured.push(text.to_ascii_lowercase());
                let resp = if req_idx == 0 {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: session=rotated_val_99; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            captured
        });

        let global = test_global_opts();
        let mut config = AppConfig::default();
        config.network.allow_private_redirects = true;

        let ctx1 = build_session_client_with_store_dir(
            Some(&url_str),
            &global,
            &config,
            Some("session=initial_val_1"),
            None,
            Some(&ws_dir),
            store_dir.clone(),
        )?;
        let req1 = SafeRequest::get(
            Url::parse(&format!("{url_str}/step1"))
                .map_err(|e| CtfError::validation("url", e.to_string()))?,
        );
        let _ = ctx1.client.send_safe(req1).await?;
        assert!(ctx1.client.cookies_mutated());
        persist_rotated_cookies_with_store_dir(&ctx1.client, &url_str, Some(&ws_dir), store_dir.clone());

        let ctx2 = build_session_client_with_store_dir(
            Some(&url_str),
            &global,
            &config,
            None,
            None,
            Some(&ws_dir),
            store_dir,
        )?;
        let req2 = SafeRequest::get(
            Url::parse(&format!("{url_str}/step2"))
                .map_err(|e| CtfError::validation("url", e.to_string()))?,
        );
        let _ = ctx2.client.send_safe(req2).await?;

        let captured = server
            .await
            .map_err(|e| CtfError::internal(format!("server task failed: {e}")))?;
        assert_eq!(captured.len(), 2);
        assert!(
            captured
                .get(1)
                .is_some_and(|r| r.contains("cookie: session=rotated_val_99")),
            "expected rotated cookie in second request, got {captured:?}"
        );
        Ok(())
    }
}

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ctf_core::error::CtfError;
use ctf_net::client::CtfHttpClient;
use tempfile::{tempdir, tempdir_in};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::classify::should_use_authenticated_client;
use super::cloud::is_valid_mediafire_key;
use super::mega::{MAX_STAGING_DEPTH, MEGA_MAX_CAPTURE_BYTES, read_bounded_stream};
use super::*;
use crate::range::{CachedArtifactMeta, RangeDownloadEngine};

#[test]
fn registry_classifies_providers_with_strict_domain_suffixes() -> Result<(), Box<dyn std::error::Error>> {
    let reg = DownloaderRegistry::new();

    let gdrive = Url::parse("https://drive.google.com/file/d/1AbCdEfGhIjKl/view")?;
    let cls = reg.classify_url(&gdrive);
    assert_eq!(cls.provider_key, "gdrive");
    assert_eq!(cls.auth_scope, AuthScope::AnonymousIsolated);
    assert!(cls.is_downloadable);

    let evil = Url::parse("https://drive.google.com.evil.example/file/d/1234567890/view")?;
    let evil_cls = reg.classify_url(&evil);
    assert_ne!(evil_cls.provider_key, "gdrive");

    let direct = Url::parse("https://ctf.example/files/chall.tar.gz")?;
    let direct_cls = reg.classify_url(&direct);
    assert_eq!(direct_cls.provider_key, "direct_file");
    assert_eq!(direct_cls.auth_scope, AuthScope::PlatformOriginOnly);
    assert!(direct_cls.is_downloadable);
    Ok(())
}

#[test]
fn gdrive_preserves_resourcekey_parses_download_form_and_blocks_evil_action() -> Result<(), Box<dyn std::error::Error>> {
    let url = Url::parse(
        "https://drive.google.com/file/d/1AbCdEfGhIjKlMn/view?usp=sharing&resourcekey=0-XYZ_key",
    )?;
    assert_eq!(
        GDriveProvider::extract_file_id(&url).as_deref(),
        Some("1AbCdEfGhIjKlMn")
    );
    assert_eq!(
        GDriveProvider::extract_resource_key(&url).as_deref(),
        Some("0-XYZ_key")
    );

    let good_html = r#"<html><body>
        <form id="download-form" action="https://drive.usercontent.google.com/download" method="get">
            <input type="hidden" name="id" value="1AbCdEfGhIjKlMn">
            <input type="hidden" name="export" value="download">
            <input type="hidden" name="confirm" value="t">
            <input type="hidden" name="uuid" value="u-999">
        </form>
    </body></html>"#;
    let base = Url::parse("https://drive.usercontent.google.com/download")?;
    let parsed = GDriveProvider::parse_download_form(good_html, &base, Some("0-XYZ_key"))
        .ok_or("expected parsed gdrive form url")?;
    assert!(GDriveProvider::is_valid_google_host(&parsed));
    assert!(parsed.as_str().contains("uuid=u-999"));
    assert!(parsed.as_str().contains("resourcekey=0-XYZ_key"));

    let evil_html = r#"<form id="download-form" action="https://evil.example/steal">
        <input type="hidden" name="id" value="1AbCdEfGhIjKlMn">
    </form>"#;
    assert!(GDriveProvider::parse_download_form(evil_html, &base, None).is_none());

    let folder_html = r#"<a href="https://drive.google.com/file/d/1FileOne123456/view">a</a>
        <a href="https://drive.google.com/file/d/1FileTwo654321/view?resourcekey=0-child">b</a>"#;
    let children = GDriveProvider::parse_folder_file_urls(folder_html, Some("0-folder"));
    assert_eq!(children.len(), 2);
    Ok(())
}

#[test]
fn mediafire_scrambled_url_strict_host_and_en_us_size_fix() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        MediafireProvider::parse_size_bytes("1.250 MB"),
        Some(1_310_720)
    );
    assert_eq!(
        MediafireProvider::parse_size_bytes("1,250 KB"),
        Some(1_250 * 1024)
    );
    assert_eq!(MediafireProvider::parse_size_bytes("512 B"), Some(512));

    let real_dl = "https://download1492.mediafire.com/abcdef/key123/chall.zip";
    let encoded = BASE64_STANDARD.encode(real_dl.as_bytes());
    let html = format!(
        r#"<html><body>
            <a id="downloadButton" style="display: none" href="https://download999.mediafire.com/decoy">Decoy</a>
            <a id="downloadButton" data-scrambled-url="{encoded}" href="javascript:void(0)">Download</a>
        </body></html>"#
    );
    let extracted = MediafireProvider::extract_direct_url_from_html(&html)
        .ok_or("expected scrambled mediafire url")?;
    assert_eq!(extracted.as_str(), real_dl);
    assert!(MediafireProvider::is_valid_download_host(&extracted));

    let evil = Url::parse("https://download12.mediafire.com.evil.io/file.zip")?;
    assert!(!MediafireProvider::is_valid_download_host(&evil));
    Ok(())
}

#[test]
fn dropbox_preserves_rlkey_sets_dl1_and_detects_folder() -> Result<(), Box<dyn std::error::Error>> {
    let file_url = Url::parse(
        "https://www.dropbox.com/scl/fi/abc123/chall.zip?rlkey=SECRET_RLKEY&dl=0",
    )?;
    let direct = DropboxProvider::build_direct_url(&file_url)?;
    assert!(direct.as_str().contains("rlkey=SECRET_RLKEY"));
    assert!(direct.as_str().contains("dl=1"));
    assert!(!direct.as_str().contains("dl=0"));
    assert!(!DropboxProvider::is_folder_url(&file_url));

    let folder_url = Url::parse(
        "https://www.dropbox.com/scl/fo/folder99/h?rlkey=KEY2&dl=0",
    )?;
    assert!(DropboxProvider::is_folder_url(&folder_url));
    let folder_direct = DropboxProvider::build_direct_url(&folder_url)?;
    assert!(folder_direct.as_str().contains("rlkey=KEY2"));
    assert!(folder_direct.as_str().contains("dl=1"));
    Ok(())
}

#[test]
fn mega_validates_strict_allowlist_delimiter_and_rejects_symlinks() -> Result<(), Box<dyn std::error::Error>> {
    let good = Url::parse("https://mega.nz/file/AbCdEfGh#Key1234567890")?;
    assert!(MegaProvider::validate_mega_url(&good).is_ok());

    let legacy = Url::parse("https://mega.co.nz/#!AbCdEfGh!Key1234567890")?;
    assert!(MegaProvider::validate_mega_url(&legacy).is_ok());

    let bad_host = Url::parse("https://sub.mega.nz/file/AbCdEfGh#Key1234567890")?;
    assert!(MegaProvider::validate_mega_url(&bad_host).is_err());

    let bad_scheme = Url::parse("http://mega.nz/file/AbCdEfGh#Key1234567890")?;
    assert!(MegaProvider::validate_mega_url(&bad_scheme).is_err());

    let tool = MegaTool {
        kind: MegaToolKind::Megatools,
        path: PathBuf::from("/usr/bin/megatools"),
    };
    let args = MegaProvider::build_command_args(&tool, &good, Path::new("/tmp/stage"));
    assert!(args.iter().any(|a| a == "--"));

    let dir = tempdir()?;
    let staging = tempdir_in(dir.path())?;
    fs::write(staging.path().join("chall.bin"), b"payload-bytes")?;
    let arts = collect_isolated_downloads(staging.path(), dir.path(), &good)?;
    assert_eq!(arts.len(), 1);
    assert_eq!(arts.first().map(|a| a.size), Some(13));
    assert_eq!(
        arts.first().map(|a| a.blake3_hex.as_str()),
        Some(blake3::hash(b"payload-bytes").to_hex().as_str())
    );

    #[cfg(unix)]
    {
        let staging2 = tempdir_in(dir.path())?;
        std::os::unix::fs::symlink("/etc/passwd", staging2.path().join("evil_link"))?;
        assert!(collect_isolated_downloads(staging2.path(), dir.path(), &good).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn download_url_forces_anonymous_client_for_non_platform_origins_and_supports_cache()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let captured_headers = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let cap_srv = captured_headers.clone();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = cap_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                cap.lock().await.push(text);
                let body = b"secret-chal";
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    let origin_url = Url::parse(&format!("http://{addr}/files/chall.bin"))?;
    let authed_client = CtfHttpClient::new(ClientConfig {
        base_url: Some(origin_url.clone()),
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?;
    authed_client.set_token("topsecret_token");

    let other_port_url = Url::parse(&format!(
        "http://127.0.0.1:{}/files/other.bin",
        addr.port().wrapping_add(1)
    ))?;
    assert!(should_use_authenticated_client(&authed_client, &origin_url));
    assert!(!should_use_authenticated_client(&authed_client, &other_port_url));

    let no_origin_client = CtfHttpClient::new(ClientConfig {
        base_url: None,
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?;
    assert!(!should_use_authenticated_client(&no_origin_client, &origin_url));

    let registry = DownloaderRegistry::new();
    let engine = RangeDownloadEngine::with_defaults();
    let dir = tempdir()?;
    let cancel = CancellationToken::new();

    let same_origin_arts = registry
        .download_url(&authed_client, &engine, &origin_url, dir.path(), None, &cancel)
        .await?;
    assert_eq!(same_origin_arts.len(), 1);
    let seen = captured_headers.lock().await;
    assert!(
        seen.iter()
            .any(|req| req.to_ascii_lowercase().contains("authorization: bearer topsecret_token"))
    );
    drop(seen);

    let cross_origin_blocked = registry
        .download_url(&no_origin_client, &engine, &origin_url, dir.path(), None, &cancel)
        .await;
    assert!(matches!(cross_origin_blocked, Err(CtfError::SsrfBlocked { .. })));

    let cached_payload = b"cached-discord-artifact";
    let cached_hex = blake3::hash(cached_payload).to_hex().to_string();
    fs::write(dir.path().join("archive.zip"), cached_payload)?;
    let cached_meta = CachedArtifactMeta {
        size: cached_payload.len() as u64,
        blake3_hex: Some(cached_hex.clone()),
        etag: None,
        last_modified: None,
        cached_path: None,
    };
    let expired_discord = Url::parse(
        "https://cdn.discordapp.com/attachments/1/2/archive.zip?ex=60000000&is=5fffff00&hm=abcd",
    )?;
    let cached_arts = registry
        .download_url_cached(
            &authed_client,
            &engine,
            &expired_discord,
            dir.path(),
            DownloadUrlOptions {
                filename_override: Some("archive.zip"),
                cached: Some(&cached_meta),
            },
            &cancel,
        )
        .await?;
    assert_eq!(cached_arts.len(), 1);
    assert!(cached_arts.first().is_some_and(|a| a.verified_from_cache));
    assert_eq!(
        cached_arts.first().map(|a| a.blake3_hex.as_str()),
        Some(cached_hex.as_str())
    );

    server.abort();
    Ok(())
}

#[test]
fn gdrive_mediafire_dropbox_and_mega_hardening_regressions()
-> Result<(), Box<dyn std::error::Error>> {
    let gdrive_u0 = Url::parse("https://drive.google.com/file/u/0/d/1AbCdEfGhIjKlMn/view")?;
    assert_eq!(
        GDriveProvider::extract_file_id(&gdrive_u0).as_deref(),
        Some("1AbCdEfGhIjKlMn")
    );
    let docs_u2 = Url::parse("https://docs.google.com/document/u/2/d/9ZyXwVuTsRqPoNm/edit")?;
    assert_eq!(
        GDriveProvider::extract_file_id(&docs_u2).as_deref(),
        Some("9ZyXwVuTsRqPoNm")
    );

    let login_url = Url::parse("https://accounts.google.com/ServiceLogin")?;
    assert!(!GDriveProvider::is_valid_google_host(&login_url));
    let base_drive = Url::parse("https://drive.google.com/uc?id=1AbCdEfGhIjKlMn")?;
    let login_form_html = r#"<html><body>
        <form action="https://accounts.google.com/ServiceLogin" method="post">
            <input type="hidden" name="continue" value="https://drive.google.com/">
        </form>
    </body></html>"#;
    assert!(GDriveProvider::parse_download_form(login_form_html, &base_drive, None).is_none());

    let mf_http = Url::parse("http://download12.mediafire.com/abc/key/file.zip")?;
    assert!(!MediafireProvider::is_valid_download_host(&mf_http));
    let mf_page_http = Url::parse("http://www.mediafire.com/file/abcd1234efgh/file")?;
    assert!(!MediafireProvider::is_valid_mediafire_host(&mf_page_http));
    let mf_page_https = Url::parse("https://www.mediafire.com/file/abcd1234efgh/file")?;
    assert!(MediafireProvider::is_valid_mediafire_host(&mf_page_https));
    assert!(is_valid_mediafire_key("AbCd1234EfGh"));
    assert!(!is_valid_mediafire_key("short"));
    assert!(!is_valid_mediafire_key("../../evil1234"));

    let mf_fallback_html = r#"<div>
        http://download1.mediafire.com/bad/plain.zip
        https://download77.mediafire.com/xyz/key99/chall.zip?a=1&amp;b=2
    </div>"#;
    let mf_extracted = MediafireProvider::extract_direct_url_from_html(mf_fallback_html)
        .ok_or("expected mediafire fallback url")?;
    assert_eq!(
        mf_extracted.as_str(),
        "https://download77.mediafire.com/xyz/key99/chall.zip?a=1&b=2"
    );

    let db_http = Url::parse("http://www.dropbox.com/s/abc/file.zip?dl=0")?;
    assert!(DropboxProvider::build_direct_url(&db_http).is_err());

    let sh_a = Url::parse("https://www.dropbox.com/sh/folderAlpha123")?;
    let sh_b = Url::parse("https://www.dropbox.com/sh/folderBeta456/AABtok?dl=0")?;
    let scl_fo = Url::parse("https://www.dropbox.com/scl/fo/folderGamma789/h?rlkey=K&dl=0")?;
    let name_a = DropboxProvider::folder_archive_name(&sh_a).ok_or("missing sh_a name")?;
    let name_b = DropboxProvider::folder_archive_name(&sh_b).ok_or("missing sh_b name")?;
    let name_c = DropboxProvider::folder_archive_name(&scl_fo).ok_or("missing scl_fo name")?;
    assert_eq!(name_a, "dropbox_folderAlpha123.zip");
    assert_eq!(name_b, "dropbox_folderBeta456.zip");
    assert_eq!(name_c, "dropbox_folderGamma789.zip");
    assert_ne!(name_a, name_b);

    let good_mega = Url::parse("https://mega.nz/file/AbCdEfGh#Key1234567890")?;
    let tool_mt = MegaTool {
        kind: MegaToolKind::Megatools,
        path: PathBuf::from("/usr/bin/megatools"),
    };
    let args_dash = MegaProvider::build_command_args(&tool_mt, &good_mega, Path::new("-evil/stage"));
    assert!(args_dash.iter().any(|a| a == "--path=./-evil/stage"));
    let tool_get = MegaTool {
        kind: MegaToolKind::MegaGet,
        path: PathBuf::from("/usr/bin/mega-get"),
    };
    let args_get = MegaProvider::build_command_args(&tool_get, &good_mega, Path::new("-evil/stage"));
    assert_eq!(args_get.last().map(String::as_str), Some("./-evil/stage"));

    let dir = tempdir()?;
    let staging_collide = tempdir_in(dir.path())?;
    fs::write(staging_collide.path().join("file:1.txt"), b"first-content")?;
    fs::write(staging_collide.path().join("file?1.txt"), b"second-content")?;
    let collided = collect_isolated_downloads_with_limit(
        staging_collide.path(),
        dir.path(),
        &good_mega,
        1024,
    )?;
    assert_eq!(collided.len(), 2);
    let p0 = collided.first().map(|a| &a.path);
    let p1 = collided.get(1).map(|a| &a.path);
    assert_ne!(p0, p1);
    assert!(collided.iter().all(|a| a.path.is_file()));

    let staging_big = tempdir_in(dir.path())?;
    fs::write(staging_big.path().join("huge.bin"), vec![0u8; 2048])?;
    assert!(
        collect_isolated_downloads_with_limit(staging_big.path(), dir.path(), &good_mega, 1024)
            .is_err()
    );

    let staging_many = tempdir_in(dir.path())?;
    for idx in 0..=MAX_FOLDER_FILES {
        fs::write(staging_many.path().join(format!("f_{idx}.bin")), b"x")?;
    }
    assert!(
        collect_isolated_downloads_with_limit(staging_many.path(), dir.path(), &good_mega, 1024)
            .is_err()
    );

    let staging_deep = tempdir_in(dir.path())?;
    let mut cur = staging_deep.path().to_path_buf();
    for d in 0..=(MAX_STAGING_DEPTH + 1) {
        cur.push(format!("d{d}"));
    }
    fs::create_dir_all(&cur)?;
    fs::write(cur.join("deep.bin"), b"x")?;
    assert!(
        collect_isolated_downloads_with_limit(staging_deep.path(), dir.path(), &good_mega, 1024)
            .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn mega_bounded_stream_caps_output_at_limit() {
    let oversized = vec![b'A'; MEGA_MAX_CAPTURE_BYTES.saturating_add(256 * 1024)];
    let captured = read_bounded_stream(oversized.as_slice(), MEGA_MAX_CAPTURE_BYTES).await;
    assert_eq!(captured.len(), MEGA_MAX_CAPTURE_BYTES);
}

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ctf_core::error::CtfError;
use ctf_net::client::CtfHttpClient;
use http::HeaderMap;
use http::header::{CONTENT_ENCODING, ETAG, HeaderValue, LAST_MODIFIED};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::hasher::{MAX_PART_FILENAME_BYTES, create_part_file, make_part_path, write_all_at_file};
use super::headers::{
    ResponseContentEncoding, classify_content_encoding, has_non_identity_content_encoding,
    parse_basic_iso8601_utc, parse_content_disposition_filename,
};
use super::scheduler::{
    MAX_ADAPTIVE_SEGMENT_BYTES, SegmentSink, compute_adaptive_segment_size, stream_segment_bytes,
};
use super::*;

#[test]
fn content_range_rfc9110_strict_parsing_and_over_50_percent_math()
-> Result<(), Box<dyn std::error::Error>> {
    let full = ContentRange::parse("bytes 0-999/1000")?;
    assert_eq!(
        full,
        ContentRange::Satisfied {
            start: 0,
            end: 999,
            total: Some(1000),
        }
    );
    assert_eq!(full.slice_len(), Some(1000));
    assert!(full.verify_bytes_received(1000));
    assert!(!full.verify_bytes_received(999));

    let over_half = ContentRange::parse("bytes 0-600/1000")?;
    assert_eq!(over_half.slice_len(), Some(601));
    assert!(over_half.matches_slice(0, 600, Some(1000)));
    assert!(over_half.verify_bytes_received(601));
    assert!(!over_half.verify_bytes_received(600));

    let upper_half = ContentRange::parse("bytes 501-999/1000")?;
    assert_eq!(upper_half.slice_len(), Some(499));
    assert!(upper_half.verify_bytes_received(499));
    assert!(!upper_half.verify_bytes_received(498));

    let unknown_total = ContentRange::parse("bytes 10-19/*")?;
    assert_eq!(
        unknown_total,
        ContentRange::Satisfied {
            start: 10,
            end: 19,
            total: None,
        }
    );
    assert_eq!(unknown_total.slice_len(), Some(10));

    let unsat = ContentRange::parse("bytes */0")?;
    assert_eq!(unsat, ContentRange::Unsatisfied { total: 0 });
    assert_eq!(unsat.slice_len(), None);

    assert!(ContentRange::parse("bytes */*").is_err());
    assert!(ContentRange::parse("bytes 10-5/100").is_err());
    assert!(ContentRange::parse("bytes 0-1000/1000").is_err());
    assert!(ContentRange::parse("bytes -1-5/10").is_err());
    assert!(ContentRange::parse("items 0-5/10").is_err());
    assert!(ContentRange::parse("bytes 0-5 /10").is_err());
    Ok(())
}

#[test]
fn range_validator_never_emits_weak_etag_in_if_range() {
    let mut h_weak = HeaderMap::new();
    h_weak.insert(ETAG, HeaderValue::from_static("W/\"weak-123\""));
    let v_weak = RangeValidator::from_headers(&h_weak);
    assert_eq!(
        v_weak,
        RangeValidator::WeakEtagOnly(String::from("W/\"weak-123\""))
    );
    assert_eq!(v_weak.if_range_value(), None);
    assert!(!v_weak.is_strong_for_range());

    let mut h_weak_plus_lm = HeaderMap::new();
    h_weak_plus_lm.insert(ETAG, HeaderValue::from_static("W/\"weak-123\""));
    h_weak_plus_lm.insert(
        LAST_MODIFIED,
        HeaderValue::from_static("Wed, 21 Oct 2026 07:28:00 GMT"),
    );
    let v_lm = RangeValidator::from_headers(&h_weak_plus_lm);
    assert_eq!(
        v_lm.if_range_value(),
        Some("Wed, 21 Oct 2026 07:28:00 GMT")
    );

    let mut h_strong = HeaderMap::new();
    h_strong.insert(ETAG, HeaderValue::from_static("\"strong-abc\""));
    let v_strong = RangeValidator::from_headers(&h_strong);
    assert_eq!(v_strong.if_range_value(), Some("\"strong-abc\""));
    assert!(v_strong.is_strong_for_range());
}

#[test]
fn signed_url_inspector_discord_s3_gcs_azure_and_canonical_key()
-> Result<(), Box<dyn std::error::Error>> {
    let discord_url = Url::parse(
        "https://cdn.discordapp.com/attachments/1/2/chall.zip?ex=66000000&is=65ff0000&hm=deadbeef",
    )?;
    let expired = SignedUrlInspector::inspect_at(&discord_url, 0x6600_0100);
    assert!(matches!(
        expired,
        SignedUrlStatus::Expired {
            provider: SignedUrlProvider::Discord,
            expires_at_unix: 0x6600_0000,
            expired_secs_ago: 0x100,
        }
    ));
    let valid = SignedUrlInspector::inspect_at(&discord_url, 0x65ff_ff00);
    assert!(matches!(
        valid,
        SignedUrlStatus::Valid {
            provider: SignedUrlProvider::Discord,
            ..
        }
    ));

    let fake_discord = Url::parse("https://cdn.discordapp.com.evil.example/a.zip?ex=66000000")?;
    assert_eq!(
        SignedUrlInspector::inspect_at(&fake_discord, 0x6700_0000),
        SignedUrlStatus::NotSigned
    );

    let s3_url = Url::parse(
        "https://bucket.s3.amazonaws.com/file.tar.gz?X-Amz-Date=20260101T000000Z&X-Amz-Expires=300&X-Amz-Signature=abcd&id=9",
    )?;
    let s3_start = parse_basic_iso8601_utc("20260101T000000Z").ok_or("bad date")?;
    assert!(matches!(
        SignedUrlInspector::inspect_at(&s3_url, s3_start + 301),
        SignedUrlStatus::Expired {
            provider: SignedUrlProvider::AwsS3,
            ..
        }
    ));
    assert_eq!(
        canonical_url_key(&s3_url),
        "https://bucket.s3.amazonaws.com/file.tar.gz?id=9"
    );
    assert_eq!(
        canonical_url_key(&discord_url),
        "https://cdn.discordapp.com/attachments/1/2/chall.zip"
    );

    let gcs_url = Url::parse(
        "https://storage.googleapis.com/ctf/a.bin?X-Goog-Date=20260101T000000Z&X-Goog-Expires=60&X-Goog-Signature=ff",
    )?;
    assert!(matches!(
        SignedUrlInspector::inspect_at(&gcs_url, s3_start + 65),
        SignedUrlStatus::Expired {
            provider: SignedUrlProvider::Gcs,
            ..
        }
    ));

    let azure_url = Url::parse(
        "https://acct.blob.core.windows.net/c/a.bin?se=2026-01-01T00:05:00Z&sig=abc",
    )?;
    assert!(matches!(
        SignedUrlInspector::inspect_at(&azure_url, s3_start + 301),
        SignedUrlStatus::Expired {
            provider: SignedUrlProvider::AzureSas,
            ..
        }
    ));
    Ok(())
}

#[test]
fn bounded_streaming_hasher_caps_memory_and_catches_up_via_pread()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let part_path = dir.path().join("test.part");
    let file = create_part_file(&part_path)?;

    let c0 = Bytes::from(vec![b'A'; 4096]);
    let c1 = Bytes::from(vec![b'B'; 4096]);
    let c2 = Bytes::from(vec![b'C'; 4096]);
    let mut full = Vec::new();
    full.extend_from_slice(&c0);
    full.extend_from_slice(&c1);
    full.extend_from_slice(&c2);
    let expected_hex = blake3::hash(&full).to_hex().to_string();

    write_all_at_file(&file, 8192, &c2)?;
    write_all_at_file(&file, 4096, &c1)?;
    write_all_at_file(&file, 0, &c0)?;

    let mut hasher = BoundedStreamingHasher::new(4096);
    hasher.push_chunk(8192, c2, Some(&file))?;
    assert!(hasher.queued_bytes() <= 4096);
    hasher.push_chunk(4096, c1, Some(&file))?;
    assert!(hasher.queued_bytes() <= 4096);
    assert!(hasher.spilled_span_count() >= 1);

    hasher.push_chunk(0, c0, Some(&file))?;
    let actual_hex = hasher.finalize(Some(12288), Some(&file))?;
    assert_eq!(actual_hex, expected_hex);
    assert_eq!(hasher.hashed_until(), 12288);
    assert_eq!(hasher.queued_bytes(), 0);
    assert_eq!(hasher.spilled_span_count(), 0);
    Ok(())
}

#[tokio::test]
async fn stream_segment_bytes_enforces_exact_206_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let part_path = dir.path().join("seg.part");
    let file = Arc::new(create_part_file(&part_path)?);
    file.set_len(1000)?;
    let hasher = Arc::new(Mutex::new(BoundedStreamingHasher::default()));
    let needs_rehash = Arc::new(AtomicBool::new(false));
    let sink = SegmentSink {
        file,
        hasher,
        needs_full_rehash: needs_rehash.clone(),
    };
    let cancel = CancellationToken::new();

    let partial_stream = futures_util::stream::iter(vec![
        Ok::<Bytes, &'static str>(Bytes::from(vec![0x41u8; 600])),
    ]);
    let trunc_err = stream_segment_bytes(
        partial_stream,
        "https://ctf.example/f.bin",
        &sink,
        0,
        1000,
        &cancel,
    )
    .await;
    assert!(matches!(
        trunc_err,
        Err(CtfError::Download {
            retryable: true,
            ..
        })
    ));
    assert!(needs_rehash.load(Ordering::SeqCst));

    let overflow_stream = futures_util::stream::iter(vec![
        Ok::<Bytes, &'static str>(Bytes::from(vec![0x41u8; 600])),
        Ok::<Bytes, &'static str>(Bytes::from(vec![0x42u8; 401])),
    ]);
    let over_err = stream_segment_bytes(
        overflow_stream,
        "https://ctf.example/f.bin",
        &sink,
        0,
        1000,
        &cancel,
    )
    .await;
    assert!(matches!(
        over_err,
        Err(CtfError::Download {
            retryable: false,
            ..
        })
    ));
    Ok(())
}

#[tokio::test]
async fn range_download_engine_parallel_206_and_etag_restart()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload_v1: Vec<u8> = (0..(3 * 65_536usize)).map(|i| (i % 251) as u8).collect();
    let payload_v2: Vec<u8> = (0..(3 * 65_536usize))
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let expected_v2_hex = blake3::hash(&payload_v2).to_hex().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hit_counter = Arc::new(AtomicUsize::new(0));
    let hits_srv = hit_counter.clone();
    let p1 = Arc::new(payload_v1);
    let p2 = Arc::new(payload_v2);

    let server = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_srv.clone();
            let v1 = p1.clone();
            let v2 = p2.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                let seq = hits.fetch_add(1, Ordering::SeqCst);
                let (body_src, etag) = if seq == 0 {
                    (v1.as_slice(), "\"v1\"")
                } else {
                    (v2.as_slice(), "\"v2\"")
                };

                let range_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                    .unwrap_or("");
                let if_range_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("if-range:"))
                    .unwrap_or("");

                let if_range_val = if_range_line
                    .split_once(':')
                    .map(|(_, v)| v.trim())
                    .unwrap_or("");

                if !if_range_val.is_empty() && if_range_val != etag {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                        body_src.len()
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                    let _ = sock.write_all(body_src).await;
                    return;
                }

                if let Some(spec) = range_line
                    .split_once("bytes=")
                    .map(|(_, r)| r.trim())
                    && let Some((s_str, e_str)) = spec.split_once('-')
                    && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                {
                    let end = e.min(body_src.len().saturating_sub(1));
                    if let Some(slice) = body_src.get(s..=end) {
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{end}/{}\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                            body_src.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                        return;
                    }
                }

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                    body_src.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body_src).await;
            });
        }
    });

    let url = Url::parse(&format!("http://{addr}/files/chall.bin"))?;
    let client = CtfHttpClient::new(ClientConfig {
        base_url: Some(url.clone()),
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?;
    let engine = RangeDownloadEngine::new(
        Arc::new(DownloadScheduler::new(4, 2)),
        RangeDownloadConfig {
            min_parallel_size_bytes: 65_536,
            segment_size_bytes: 65_536,
            max_parallel_segments: 3,
            ..RangeDownloadConfig::default()
        },
    );

    let dir = tempdir()?;
    let cancel = CancellationToken::new();
    let art = engine
        .download_to_dir(&client, &url, dir.path(), None, None, &cancel)
        .await?;

    assert_eq!(art.size, 3 * 65_536);
    assert_eq!(art.blake3_hex, expected_v2_hex);
    assert_eq!(art.etag.as_deref(), Some("\"v2\""));
    assert!(!art.verified_from_cache);
    assert!(art.path.is_file());

    let expired_discord = Url::parse(
        "https://cdn.discordapp.com/attachments/1/2/old.zip?ex=60000000&is=5fffff00&hm=1234",
    )?;
    let zero_rtt_err = engine
        .download_to_dir(&client, &expired_discord, dir.path(), None, None, &cancel)
        .await;
    assert!(zero_rtt_err.is_err());

    server.abort();
    Ok(())
}

#[test]
fn content_encoding_classification_and_content_disposition_rfc6266() {
    let mut h_none = HeaderMap::new();
    assert!(!has_non_identity_content_encoding(&h_none));
    h_none.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
    assert!(!has_non_identity_content_encoding(&h_none));

    let mut h_gzip = HeaderMap::new();
    h_gzip.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert!(has_non_identity_content_encoding(&h_gzip));
    assert_eq!(classify_content_encoding(&h_gzip), ResponseContentEncoding::Gzip);

    let mut h_mixed = HeaderMap::new();
    h_mixed.insert(CONTENT_ENCODING, HeaderValue::from_static("identity, br"));
    assert!(has_non_identity_content_encoding(&h_mixed));
    assert!(matches!(
        classify_content_encoding(&h_mixed),
        ResponseContentEncoding::Unsupported(_)
    ));

    assert_eq!(
        parse_content_disposition_filename("attachment; filename=\"a;b.zip\""),
        Some(String::from("a;b.zip"))
    );
    assert_eq!(
        parse_content_disposition_filename("attachment; filename = \"spaced.bin\""),
        Some(String::from("spaced.bin"))
    );
    assert_eq!(
        parse_content_disposition_filename(
            "attachment; filename=\"fallback.zip\"; filename* = UTF-8''foo''bar%20baz.zip"
        ),
        Some(String::from("foo''bar baz.zip"))
    );
    assert_eq!(
        parse_content_disposition_filename("attachment; filename*=UTF-8'en'hello%3Bworld.txt"),
        Some(String::from("hello;world.txt"))
    );
    assert_eq!(
        parse_content_disposition_filename("attachment; filename=\"a\\\"b;c.txt\""),
        Some(String::from("a\"b;c.txt"))
    );
}

#[test]
fn make_part_path_bounds_name_max_and_avoids_collisions() {
    let long_name = format!("{}.bin", "a".repeat(250));
    let dest = PathBuf::from("/tmp").join(long_name);
    let p1 = make_part_path(&dest);
    let p2 = make_part_path(&dest);
    assert_ne!(p1, p2);
    let n1 = p1.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let n2 = p2.file_name().and_then(|s| s.to_str()).unwrap_or("");
    assert!(n1.len() <= MAX_PART_FILENAME_BYTES);
    assert!(n2.len() <= MAX_PART_FILENAME_BYTES);
    assert!(n1.ends_with(".part"));
    assert!(n2.ends_with(".part"));

    let utf8_name = format!("{}.tar.gz", "\u{00e9}".repeat(125));
    let p3 = make_part_path(&PathBuf::from("/tmp").join(utf8_name));
    let n3 = p3.file_name().and_then(|s| s.to_str()).unwrap_or("");
    assert!(n3.len() <= MAX_PART_FILENAME_BYTES);
}

#[tokio::test]
async fn range_206_non_identity_encoding_unknown_total_and_etag_exhaustion_fall_back_to_full()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload: Vec<u8> = (0..8192usize).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let expected_hex = blake3::hash(&payload).to_hex().to_string();

    for mode in [0u8, 1u8, 2u8] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let p_clone = Arc::new(payload.clone());
        let counter = Arc::new(AtomicUsize::new(0));
        let c_srv = counter.clone();

        let server = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = p_clone.clone();
                let hits = c_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let has_range = req_text
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("range:"));
                    let seq = hits.fetch_add(1, Ordering::SeqCst);

                    if !has_range {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                        return;
                    }

                    match mode {
                        0 => {
                            let slice = body.get(0..4096).unwrap_or(&[]);
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Encoding: zstd\r\nContent-Range: bytes 0-4095/{}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                body.len(),
                                slice.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        }
                        1 => {
                            let slice = body.get(0..4096).unwrap_or(&[]);
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4095/*\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                slice.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        }
                        _ => {
                            let if_range = req_text
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("if-range:"))
                                .unwrap_or("");
                            if !if_range.is_empty() {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"rot-{seq}\"\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(&body).await;
                            } else {
                                let slice = body.get(0..4096).unwrap_or(&[]);
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4095/{}\r\nContent-Length: {}\r\nETag: \"rot-{seq}\"\r\nConnection: close\r\n\r\n",
                                    body.len(),
                                    slice.len()
                                );
                                let _ = sock.write_all(hdr.as_bytes()).await;
                                let _ = sock.write_all(slice).await;
                            }
                        }
                    }
                });
            }
        });

        let url = Url::parse(&format!("http://{addr}/files/fallback_{mode}.bin"))?;
        let client = CtfHttpClient::new(ClientConfig {
            base_url: Some(url.clone()),
            ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
                allow_private_redirects: false,
            },
            ..ClientConfig::default()
        })?;
        let engine = RangeDownloadEngine::new(
            Arc::new(DownloadScheduler::new(4, 2)),
            RangeDownloadConfig {
                min_parallel_size_bytes: 4096,
                segment_size_bytes: 4096,
                max_parallel_segments: 2,
                ..RangeDownloadConfig::default()
            },
        );

        let dir = tempdir()?;
        let cancel = CancellationToken::new();
        let art = engine
            .download_to_dir(&client, &url, dir.path(), None, None, &cancel)
            .await?;
        assert_eq!(art.size, payload.len() as u64);
        assert_eq!(art.blake3_hex, expected_hex);
        server.abort();
    }
    Ok(())
}

#[tokio::test]
async fn segment_size_zero_clamps_safely_and_retry_rehashes_final_part_file()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload: Vec<u8> = b"0123456789abcdef".to_vec();
    let expected_hex = blake3::hash(&payload).to_hex().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let p_clone = Arc::new(payload.clone());
    let seg0_hits = Arc::new(AtomicUsize::new(0));
    let seg0_srv = seg0_hits.clone();

    let server = tokio::spawn(async move {
        for _ in 0..64 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = p_clone.clone();
            let s0 = seg0_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let range_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                    .unwrap_or("");
                if let Some(spec) = range_line.split_once("bytes=").map(|(_, r)| r.trim())
                    && let Some((s_str, e_str)) = spec.split_once('-')
                    && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                {
                    let end = e.min(body.len().saturating_sub(1));
                    if s == 0 && end >= 3 && s0.fetch_add(1, Ordering::SeqCst) == 0 {
                        let bad_partial = b"XXXX";
                        let slice_len = end - s + 1;
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{end}/{}\r\nContent-Length: {slice_len}\r\nETag: \"fixed\"\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock
                            .write_all(bad_partial.get(..slice_len.saturating_sub(1)).unwrap_or(b"X"))
                            .await;
                        return;
                    }
                    if let Some(slice) = body.get(s..=end) {
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{end}/{}\r\nContent-Length: {}\r\nETag: \"fixed\"\r\nConnection: close\r\n\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    }
                }
            });
        }
    });

    let url = Url::parse(&format!("http://{addr}/files/retry.bin"))?;
    let client = CtfHttpClient::new(ClientConfig {
        base_url: Some(url.clone()),
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?;
    let dir = tempdir()?;
    let cancel = CancellationToken::new();

    let zero_seg_engine = RangeDownloadEngine::new(
        Arc::new(DownloadScheduler::new(4, 2)),
        RangeDownloadConfig {
            min_parallel_size_bytes: 1024,
            segment_size_bytes: 0,
            max_parallel_segments: 2,
            ..RangeDownloadConfig::default()
        },
    );
    let art_zero = zero_seg_engine
        .download_to_dir(&client, &url, dir.path(), Some("zero.bin"), None, &cancel)
        .await?;
    assert_eq!(art_zero.size, payload.len() as u64);
    assert_eq!(art_zero.blake3_hex, expected_hex);

    seg0_hits.store(0, Ordering::SeqCst);
    let retry_engine = RangeDownloadEngine::new(
        Arc::new(DownloadScheduler::new(4, 2)),
        RangeDownloadConfig {
            min_parallel_size_bytes: 8,
            segment_size_bytes: 8,
            max_parallel_segments: 2,
            ..RangeDownloadConfig::default()
        },
    );
    let art_retry = retry_engine
        .download_to_dir(&client, &url, dir.path(), Some("retried.bin"), None, &cancel)
        .await?;
    assert_eq!(art_retry.size, payload.len() as u64);
    assert_eq!(art_retry.blake3_hex, expected_hex);
    assert_eq!(fs::read(&art_retry.path)?, payload);

    server.abort();
    Ok(())
}

#[tokio::test]
async fn scheduler_rechecks_cooldown_after_acquiring_permits()
-> Result<(), Box<dyn std::error::Error>> {
    let scheduler = Arc::new(DownloadScheduler::new(4, 1));
    let cancel = CancellationToken::new();
    let p1 = scheduler.acquire("rate.example", &cancel).await?;

    let sched_waiter = scheduler.clone();
    let cancel_waiter = cancel.clone();
    let waiter = tokio::spawn(async move {
        let start = Instant::now();
        let _p2 = sched_waiter.acquire("rate.example", &cancel_waiter).await?;
        Ok::<Duration, CtfError>(start.elapsed())
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    scheduler.record_rate_limit("rate.example", Duration::from_millis(120));
    drop(p1);

    let elapsed = waiter.await??;
    assert!(elapsed >= Duration::from_millis(110));
    Ok(())
}

#[tokio::test]
async fn expired_signed_url_uses_intact_cached_file_across_all_verify_modes()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;

    let dir = tempdir()?;
    let payload = b"cached-challenge-archive-bytes";
    let expected_hex = blake3::hash(payload).to_hex().to_string();
    let cached_path = dir.path().join("old.zip");
    fs::write(&cached_path, payload)?;

    let meta = CachedArtifactMeta {
        size: payload.len() as u64,
        blake3_hex: Some(expected_hex.clone()),
        etag: Some(String::from("\"etag-1\"")),
        last_modified: None,
        cached_path: None,
    };
    let expired_discord = Url::parse(
        "https://cdn.discordapp.com/attachments/1/2/old.zip?ex=60000000&is=5fffff00&hm=1234",
    )?;
    let client = CtfHttpClient::new(ClientConfig::default())?;
    let cancel = CancellationToken::new();

    for mode in [VerifyMode::Fast, VerifyMode::Normal, VerifyMode::Strict] {
        let engine = RangeDownloadEngine::new(
            Arc::new(DownloadScheduler::default()),
            RangeDownloadConfig {
                verify_mode: mode,
                ..RangeDownloadConfig::default()
            },
        );
        let art = engine
            .download_to_dir(&client, &expired_discord, dir.path(), None, Some(&meta), &cancel)
            .await?;
        assert!(art.verified_from_cache);
        assert_eq!(art.blake3_hex, expected_hex);
        assert_eq!(art.size, payload.len() as u64);
    }

    let tampered = b"tampered-challenge-archive-byt";
    assert_eq!(tampered.len(), payload.len());
    fs::write(&cached_path, tampered)?;

    let strict_engine = RangeDownloadEngine::new(
        Arc::new(DownloadScheduler::default()),
        RangeDownloadConfig {
            verify_mode: VerifyMode::Normal,
            ..RangeDownloadConfig::default()
        },
    );
    let tampered_err = strict_engine
        .download_to_dir(&client, &expired_discord, dir.path(), None, Some(&meta), &cancel)
        .await;
    assert!(tampered_err.is_err());
    Ok(())
}

#[tokio::test]
async fn range_download_enforces_min_segment_size_and_sliding_window()
-> Result<(), Box<dyn std::error::Error>> {
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let total_len: usize = 6 * 65_536;
    let payload: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let expected_hex = blake3::hash(&payload).to_hex().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let body_arc = Arc::new(payload);
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let req_count = Arc::new(AtomicUsize::new(0));
    let active_srv = active.clone();
    let peak_srv = peak.clone();
    let count_srv = req_count.clone();

    let server = tokio::spawn(async move {
        for _ in 0..32 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_arc.clone();
            let act = active_srv.clone();
            let pk = peak_srv.clone();
            let cnt = count_srv.clone();
            tokio::spawn(async move {
                let cur = act.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                let _ = pk.fetch_max(cur, Ordering::SeqCst);
                cnt.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(15)).await;
                let mut buf = [0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let range_line = req_text
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .unwrap_or("");
                    if let Some(spec) = range_line.split_once("bytes=").map(|(_, r)| r.trim())
                        && let Some((s_str, e_str)) = spec.split_once('-')
                        && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                    {
                        let end = e.min(body.len().saturating_sub(1));
                        if let Some(slice) = body.get(s..=end) {
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{end}/{}\r\nContent-Length: {}\r\nETag: \"win\"\r\nConnection: close\r\n\r\n",
                                body.len(),
                                slice.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        }
                    }
                }
                act.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let url = Url::parse(&format!("http://{addr}/files/window.bin"))?;
    let client = CtfHttpClient::new(ClientConfig {
        base_url: Some(url.clone()),
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?;
    let engine = RangeDownloadEngine::new(
        Arc::new(DownloadScheduler::new(16, 16)),
        RangeDownloadConfig {
            min_parallel_size_bytes: 65_536,
            segment_size_bytes: 128,
            max_parallel_segments: 2,
            ..RangeDownloadConfig::default()
        },
    );
    assert_eq!(engine.config().segment_size_bytes, MIN_SEGMENT_SIZE_BYTES);

    let dir = tempdir()?;
    let cancel = CancellationToken::new();
    let art = engine
        .download_to_dir(&client, &url, dir.path(), None, None, &cancel)
        .await?;

    assert_eq!(art.size, total_len as u64);
    assert_eq!(art.blake3_hex, expected_hex);
    assert_eq!(req_count.load(Ordering::SeqCst), 6);
    assert!(peak.load(Ordering::SeqCst) <= 2);

    server.abort();
    Ok(())
}

#[test]
fn scheduler_record_rate_limit_clamps_excessive_delay_and_adaptive_segment_scales() {
    let scheduler = DownloadScheduler::new(4, 2);
    scheduler.record_rate_limit("overflow.example", Duration::MAX);
    let rem = scheduler.remaining_cooldown("overflow.example");
    assert!(rem.is_some());
    if let Some(d) = rem {
        assert!(d <= Duration::from_secs(3600));
    }

    scheduler.record_rate_limit("daylong.example", Duration::from_secs(86_400));
    let rem_day = scheduler.remaining_cooldown("daylong.example");
    assert!(rem_day.is_some());
    if let Some(d) = rem_day {
        assert!(d <= Duration::from_secs(3600));
    }

    assert_eq!(
        compute_adaptive_segment_size(10 * 1024 * 1024, DEFAULT_SEGMENT_SIZE_BYTES, 4),
        DEFAULT_SEGMENT_SIZE_BYTES
    );
    let scaled = compute_adaptive_segment_size(512 * 1024 * 1024, DEFAULT_SEGMENT_SIZE_BYTES, 4);
    assert!(scaled > DEFAULT_SEGMENT_SIZE_BYTES);
    assert!(scaled <= MAX_ADAPTIVE_SEGMENT_BYTES);
}

#[test]
fn cloudfront_signed_url_iso8859_filename_zstd_encoding_and_hasher_eviction()
-> Result<(), Box<dyn std::error::Error>> {
    let cf_url = Url::parse(
        "https://d1234.cloudfront.net/dist.tar.zst?Expires=1700000000&Signature=abc&Key-Pair-Id=APKAI",
    )?;
    assert_eq!(
        SignedUrlInspector::inspect_at(&cf_url, 1_700_000_100),
        SignedUrlStatus::Expired {
            provider: SignedUrlProvider::CloudFront,
            expires_at_unix: 1_700_000_000,
            expired_secs_ago: 100,
        }
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename*=ISO-8859-1''caf%E9.bin"),
    );
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));
    let fallback = Url::parse("https://ctf.example/dl")?;
    assert_eq!(extract_filename_from_headers(&headers, &fallback), "café.bin");
    assert_eq!(
        classify_content_encoding(&headers),
        ResponseContentEncoding::Zstd
    );

    let dir = tempdir()?;
    let part_path = dir.path().join("evict.part");
    let part = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&part_path)?;
    part.set_len(24)?;
    let full = b"01234567abcdefghIJKLMNOP";
    write_all_at_file(&part, 0, full)?;

    let c2 = Bytes::copy_from_slice(full.get(16..24).unwrap_or(&[]));
    let c1 = Bytes::copy_from_slice(full.get(8..16).unwrap_or(&[]));
    let c0 = Bytes::copy_from_slice(full.get(0..8).unwrap_or(&[]));

    let mut hasher = BoundedStreamingHasher::new(8);
    hasher.push_chunk(16, c2, Some(&part))?;
    hasher.push_chunk(8, c1, Some(&part))?;
    assert_eq!(hasher.spilled_span_count(), 1);
    hasher.push_chunk(0, c0, Some(&part))?;
    let got_hex = hasher.finalize(Some(full.len() as u64), Some(&part))?;
    assert_eq!(got_hex, blake3::hash(full).to_hex().to_string());
    Ok(())
}

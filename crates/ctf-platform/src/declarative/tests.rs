use std::collections::HashMap;
use std::sync::Arc;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::extension::ExtensionLayer;
use ctf_core::models::{ChallengeId, Confidence, ContainerInfo, ContainerStatus};
use ctf_net::client::CtfHttpClient;
use ctf_net::origin::OriginKey;
use serde_json::json;
use url::Url;

use crate::traits::CtfPlatform;

use super::adapter::normalize_drf_next_url;
use super::extract::resolve_next_page_url;
use super::*;

#[test]
fn builtin_toml_specs_parse_cleanly() -> CtfResult<()> {
    let specs = load_builtin_specs()?;
    assert_eq!(specs.len(), 6);
    let keys: Vec<&str> = specs.iter().map(|s| s.key.as_str()).collect();
    assert_eq!(
        keys,
        vec!["asisctf", "cylab", "tfcctf", "noctf", "picoctf", "htbctf"]
    );
    for spec in &specs {
        let _ = JsonExpr::parse(&spec.mapping.challenges_root)?;
        let _ = JsonExpr::parse(&spec.mapping.id)?;
        let _ = JsonExpr::parse(&spec.mapping.name)?;
        let _ = JsonExpr::parse(&spec.mapping.category)?;
        let _ = JsonExpr::parse(&spec.mapping.points)?;
        let _ = JsonExpr::parse(&spec.mapping.description)?;
        for opt_expr in [
            spec.mapping.categories_map_root.as_deref(),
            spec.mapping.detail_root.as_deref(),
            spec.mapping.tags.as_deref(),
            spec.mapping.author.as_deref(),
            spec.mapping.solved.as_deref(),
            spec.mapping.solves_count.as_deref(),
            spec.mapping.connection_info.as_deref(),
            spec.mapping.files.as_deref(),
            spec.mapping.file_url_expr.as_deref(),
            spec.mapping.file_name_expr.as_deref(),
            spec.mapping.hints.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = JsonExpr::parse(opt_expr)?;
        }
        if let Some(sb) = &spec.scoreboard {
            for opt_expr in [
                sb.root_expr.as_deref(),
                sb.rank_expr.as_deref(),
                sb.team_id_expr.as_deref(),
                sb.team_expr.as_deref(),
                sb.score_expr.as_deref(),
                sb.solves_expr.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let _ = JsonExpr::parse(opt_expr)?;
            }
        }
        if let Some(c) = &spec.container {
            for opt_expr in [
                c.status_expr.as_deref(),
                c.endpoint_expr.as_deref(),
                c.endpoint_host_expr.as_deref(),
                c.endpoint_port_expr.as_deref(),
                c.remaining_secs_expr.as_deref(),
                c.expires_at_expr.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let _ = JsonExpr::parse(opt_expr)?;
            }
        }
    }
    Ok(())
}

#[test]
fn json_expr_supports_dot_index_wildcard_coalesce_sum_all_any() -> CtfResult<()> {
    let sample = json!({
        "categories": [{"name": "Web"}, {"name": "Hard"}],
        "dynamic_points": null,
        "points": 300,
        "flags": [
            {"flag_points": 100, "is_solved": true},
            {"flag_points": 250, "is_solved": false}
        ]
    });

    assert_eq!(
        JsonExpr::parse("categories.0.name")?.eval_str(&sample).as_deref(),
        Some("Web")
    );
    assert_eq!(
        JsonExpr::parse("categories.*.name")?.eval_string_list(&sample),
        vec!["Web", "Hard"]
    );
    assert_eq!(
        JsonExpr::parse("coalesce(dynamic_points, points)")?.eval_u32(&sample),
        Some(300)
    );
    assert_eq!(
        JsonExpr::parse("sum(flags.*.flag_points)")?.eval_u32(&sample),
        Some(350)
    );
    assert_eq!(
        JsonExpr::parse("all(flags.*.is_solved)")?.eval_bool(&sample),
        Some(false)
    );
    assert_eq!(
        JsonExpr::parse("any(flags.*.is_solved)")?.eval_bool(&sample),
        Some(true)
    );
    Ok(())
}

#[test]
fn bounded_paginator_handles_drf_short_pages_and_blocks_cycles() -> CtfResult<()> {
    let id_expr = JsonExpr::parse("id")?;
    let mut pag = BoundedPaginator::new(50, 10_000);

    let p1 = vec![json!({"id": 1}), json!({"id": 2})];
    let r1 = pag.record_page("https://ctf.local/api/challenges/?page=1", b"page1", p1, &id_expr);
    assert_eq!(r1.accepted.len(), 2);
    assert!(r1.continue_paging);

    let p2 = vec![json!({"id": 2}), json!({"id": 3})];
    let r2 = pag.record_page("https://ctf.local/api/challenges/?page=2", b"page2", p2, &id_expr);
    assert_eq!(r2.accepted.len(), 1);
    assert_eq!(pag.items_collected, 3);
    assert!(r2.continue_paging);

    assert!(!pag.can_fetch_next("https://ctf.local/api/challenges/?page=1"));

    let r_dup_hash = pag.record_page(
        "https://ctf.local/api/challenges/?page=3",
        b"page2",
        vec![json!({"id": 4})],
        &id_expr,
    );
    assert!(!r_dup_hash.continue_paging);
    assert_eq!(r_dup_hash.stop_reason, Some(PaginationStopReason::DuplicatePageCycle));

    let mut capped = BoundedPaginator::new(2, 3);
    let c1 = capped.record_page(
        "https://ctf.local/p1",
        b"a",
        vec![json!({"id": 10}), json!({"id": 11})],
        &id_expr,
    );
    assert!(c1.continue_paging);
    let c2 = capped.record_page(
        "https://ctf.local/p2",
        b"b",
        vec![json!({"id": 12}), json!({"id": 13})],
        &id_expr,
    );
    assert!(!c2.continue_paging);
    assert!(capped.truncated);
    assert_eq!(c2.accepted.len(), 1);
    assert_eq!(c2.stop_reason, Some(PaginationStopReason::MaxItemsReached));
    Ok(())
}

#[test]
fn html_scoreboard_parses_asis_table() {
    let html = r#"
        <table>
            <tr><th>#</th><th>Team</th><th>Score</th></tr>
            <tr><td>1</td><td>Alpha</td><td>1,200</td></tr>
            <tr class="bg-theme-3"><td>2</td><td>ExOdia</td><td>950</td></tr>
        </table>
    "#;
    let spec = ScoreboardSpec {
        mode: ScoreboardMode::HtmlTable,
        table_selector: Some(String::from("table")),
        row_selector: Some(String::from("tr")),
        skip_header_rows: 1,
        rank_col: 0,
        team_col: 1,
        score_col: 2,
        me_row_class: Some(String::from("bg-theme-3")),
        ..ScoreboardSpec::default()
    };
    let rows = parse_html_scoreboard(html, &spec, None);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.first().map(|r| r.score), Some(1200));
    assert_eq!(rows.get(1).map(|r| r.is_me), Some(true));
}

#[test]
fn workspace_toml_overrides_builtin_spec() -> CtfResult<()> {
    let tmp = std::env::temp_dir().join(format!(
        "ctf_platform_test_override_{}",
        crate::util::random_hex(6)
    ));
    std::fs::create_dir_all(&tmp)?;
    let custom_toml = r#"
key = "asisctf"
display_name = "ASIS Custom Override"
throttle_secs = 1.5
"#;
    std::fs::write(tmp.join("asisctf.toml"), custom_toml)?;
    let reg = load_specs_registry(None, Some(&tmp))?;
    let entry = reg.get("asisctf");
    assert_eq!(
        entry.map(|e| e.metadata.display_name.as_str()),
        Some("ASIS Custom Override")
    );
    assert_eq!(entry.map(|e| e.layer), Some(ExtensionLayer::Workspace));
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cylab_detail_removed_noctf_array_category_and_trusted_origins_registered() -> CtfResult<()> {
    let specs = load_builtin_specs()?;
    let cylab = specs
        .iter()
        .find(|s| s.key == "cylab")
        .ok_or_else(|| CtfError::internal("missing cylab spec"))?;
    assert!(cylab.endpoints.challenge_detail.is_none());

    let noctf = specs
        .iter()
        .find(|s| s.key == "noctf")
        .ok_or_else(|| CtfError::internal("missing noctf spec"))?;
    let item = json!({
        "id": 7,
        "title": "SQLi Baby",
        "tags": { "categories": ["Web", "SQLi"], "author": "alice" },
        "value": 200,
        "description": "find flag"
    });
    let base = Url::parse("https://scoreboard.k17ctf.org/")?;
    let ch = map_challenge_item(&item, None, noctf, &base, &HashMap::new())?
        .ok_or_else(|| CtfError::internal("expected mapped noctf challenge"))?;
    assert_eq!(ch.category, "Web");
    assert_eq!(ch.canonical_category, "web");
    assert!(ch.tags.contains(&String::from("SQLi")));

    let tfc = specs
        .iter()
        .find(|s| s.key == "tfcctf")
        .ok_or_else(|| CtfError::internal("missing tfc spec"))?
        .clone();
    let tfc_base = Url::parse("https://ctf.thefewchosen.com/")?;
    let client = Arc::new(CtfHttpClient::new(ctf_net::client::ClientConfig {
        base_url: Some(tfc_base.clone()),
        ..ctf_net::client::ClientConfig::default()
    })?);
    let _adapter = DeclarativeAdapter::new(tfc, tfc_base, Arc::clone(&client), Confidence::High)?;
    let trusted = client.trusted_credential_origins();
    assert!(trusted.contains(&OriginKey::from_url(&Url::parse(
        "https://api.ctf.thefewchosen.com"
    )?)?));
    assert!(trusted.contains(&OriginKey::from_url(&Url::parse(
        "https://challenge-manager.management.ctf.thefewchosen.com"
    )?)?));
    Ok(())
}

#[test]
fn json_expr_depth_cap_object_wildcard_flatten_sum_truthy_and_relative_next() -> CtfResult<()> {
    let mut deep = String::from("x");
    for _ in 0..=MAX_EXPR_DEPTH {
        deep = format!("sum({deep})");
    }
    assert!(JsonExpr::parse(&deep).is_err());

    let nested_obj = json!({
        "groups": {
            "web": [{"id": 1}, {"id": 2}],
            "pwn": [{"id": 3}]
        },
        "str_nums": ["100", "250"],
        "flags": ["0", "no", "false"]
    });
    let ids = JsonExpr::parse("groups.*.*.id")?.eval_string_list(&nested_obj);
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&String::from("1")));
    assert!(ids.contains(&String::from("2")));
    assert!(ids.contains(&String::from("3")));

    assert_eq!(
        JsonExpr::parse("sum(str_nums.*)")?.eval_u32(&nested_obj),
        Some(350)
    );
    assert_eq!(
        JsonExpr::parse("any(flags.*)")?.eval_bool(&nested_obj),
        Some(false)
    );

    let api_base = Url::parse("https://ctf.example/sub")?;
    let cur = Url::parse("https://ctf.example/sub/api/challenges/?page=1")?;
    assert_eq!(
        resolve_next_page_url(&api_base, &cur, "?page=2")?.as_str(),
        "https://ctf.example/sub/api/challenges/?page=2"
    );

    let id_expr = JsonExpr::parse("id")?;
    let mut pag = BoundedPaginator::new(10, 2);
    let r1 = pag.record_page(
        "https://ctf.local/p1",
        b"p1",
        vec![json!({"id": 1}), json!({"id": 2})],
        &id_expr,
    );
    assert_eq!(r1.accepted.len(), 2);
    assert_eq!(pag.items_collected, 2);

    let mut pag2 = BoundedPaginator::new(10, 10);
    let _ = pag2.record_page("https://ctf.local/a", b"a", vec![json!({"id": 1})], &id_expr);
    let dup_mixed = pag2.record_page(
        "https://ctf.local/b",
        b"b",
        vec![json!({"id": 1}), json!({"name": "no_id"})],
        &id_expr,
    );
    assert_eq!(dup_mixed.stop_reason, Some(PaginationStopReason::DuplicatePageCycle));
    assert!(dup_mixed.accepted.is_empty());
    assert_eq!(pag2.items_collected, 1);
    Ok(())
}

#[test]
fn drf_next_url_upgrades_same_host_http_to_https_and_rejects_foreign_host() -> CtfResult<()> {
    let api_base = Url::parse("https://play.picoctf.org/")?;
    let cur = Url::parse("https://play.picoctf.org/api/challenges/?page=1&page_size=100")?;

    let upgraded = normalize_drf_next_url(
        &api_base,
        &cur,
        "http://play.picoctf.org/api/challenges/?page=2&page_size=100",
    )?;
    assert_eq!(
        upgraded.as_ref().map(Url::as_str),
        Some("https://play.picoctf.org/api/challenges/?page=2&page_size=100")
    );

    let foreign = normalize_drf_next_url(
        &api_base,
        &cur,
        "http://internal-backend.local/api/challenges/?page=2",
    )?;
    assert!(foreign.is_none());

    let mut spec = DeclarativeSpec {
        key: String::from("trusted_csrf"),
        display_name: String::from("TrustedCsrf"),
        csrf_from_cookie: Some(CsrfFromCookie {
            cookie_name: String::from("XSRF-TOKEN"),
            header_name: String::from("X-XSRF-TOKEN"),
            url_decode: true,
        }),
        api_routing: Some(ApiRoutingSpec {
            host_contains: Some(String::from("example.com")),
            api_base_url: Some(String::from("https://api.ctf.example.com")),
            ..ApiRoutingSpec::default()
        }),
        ..DeclarativeSpec::default()
    };
    spec.default_headers
        .insert(String::from("Accept"), String::from("application/json"));
    let base = Url::parse("https://ctf.example.com/")?;
    let client = Arc::new(CtfHttpClient::new(ctf_net::client::ClientConfig {
        base_url: Some(base.clone()),
        ..ctf_net::client::ClientConfig::default()
    })?);
    let _ = client
        .cookie_store()
        .set_explicit_cookie(&base, "XSRF-TOKEN", "tok%2B123%3D");
    let adapter = DeclarativeAdapter::new(spec, base, client, Confidence::High)?;
    let api_submit = Url::parse("https://api.ctf.example.com/submit")?;
    let hdrs = adapter.build_headers(&api_submit, true);
    assert_eq!(
        hdrs.get("x-xsrf-token").and_then(|v| v.to_str().ok()),
        Some("tok+123=")
    );
    Ok(())
}

#[tokio::test]
async fn offset_limit_custom_params_drf_fallback_csrf_refresh_and_container_body() -> CtfResult<()> {
    use crate::traits::CtfPlatform;
    use ctf_core::models::{ChallengeId, ContainerStatus, Verdict};
    use ctf_net::client::ClientConfig;
    use ctf_net::origin::SsrfPolicy;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CtfError::io("bind declarative mock", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| CtfError::io("local_addr", e))?;
    let captured_start_body = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_start_srv = Arc::clone(&captured_start_body);
    let detail_hits = Arc::new(AtomicUsize::new(0));
    let detail_hits_srv = Arc::clone(&detail_hits);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let start_cap = Arc::clone(&captured_start_srv);
            let dh = Arc::clone(&detail_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
                let first_line = req.lines().next().unwrap_or("");
                let req_low = req.to_ascii_lowercase();
                let (status_line, extra_hdr, body) = if first_line.starts_with("GET / ") {
                    (
                        "HTTP/1.1 200 OK",
                        "Set-Cookie: csrftoken=fresh_csrf_2; Path=/\r\n",
                        "{}",
                    )
                } else if first_line.starts_with("GET /api/offset?skip=0&take=2 ") {
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        r#"{"items":[{"id":1,"name":"C1","category":"web","points":100},{"id":2,"name":"C2","category":"web","points":200}],"total":3}"#,
                    )
                } else if first_line.starts_with("GET /api/offset?skip=2&take=2 ") {
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        r#"{"items":[{"id":3,"name":"C3","category":"pwn","points":300}],"total":3}"#,
                    )
                } else if first_line.starts_with("GET /api/offset_rl?skip=0&take=1 ") {
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        r#"{"items":[{"id":1,"name":"C1","category":"web","points":100}],"total":2}"#,
                    )
                } else if first_line.starts_with("GET /api/offset_rl?skip=1&take=1 ") {
                    (
                        "HTTP/1.1 429 Too Many Requests",
                        "Retry-After: 40\r\n",
                        r#"{"message":"rate limited"}"#,
                    )
                } else if first_line.starts_with("GET /api/drf?page=1&page_size=1 ") {
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        r#"{"count":2,"next":"http://internal-only.local/api/drf?page=2","results":[{"id":10,"name":"D1","category":"crypto","points":150}]}"#,
                    )
                } else if first_line.starts_with("GET /api/drf?page=2&page_size=1 ") {
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        r#"{"count":2,"next":null,"results":[{"id":11,"name":"D2","category":"rev","points":250}]}"#,
                    )
                } else if first_line.starts_with("GET /api/detail/10 ") {
                    let hit = dh.fetch_add(1, Ordering::SeqCst);
                    if hit == 0 {
                        (
                            "HTTP/1.1 429 Too Many Requests",
                            "Retry-After: 0\r\n",
                            r#"{"message":"slow down"}"#,
                        )
                    } else {
                        ("HTTP/1.1 200 OK", "", r#"{"description":"d10 body"}"#)
                    }
                } else if first_line.starts_with("GET /api/detail/11 ") {
                    ("HTTP/1.1 200 OK", "", r#"{"description":"d11 body"}"#)
                } else if first_line.starts_with("POST /api/submit ") {
                    if req_low.contains("x-csrftoken: fresh_csrf_2") {
                        ("HTTP/1.1 200 OK", "", r#"{"correct":true,"message":"Correct"}"#)
                    } else {
                        (
                            "HTTP/1.1 419 Page Expired",
                            "",
                            r#"{"message":"CSRF token expired"}"#,
                        )
                    }
                } else if first_line.starts_with("POST /api/start ") {
                    if req_low.contains("x-csrftoken: fresh_csrf_2") {
                        let body_part = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                        *start_cap.lock().await = body_part.to_owned();
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            r#"{"status":"running","ip":"10.10.10.5","port":4444}"#,
                        )
                    } else {
                        (
                            "HTTP/1.1 403 Forbidden",
                            "",
                            r#"{"detail":"CSRF token from the session is incorrect"}"#,
                        )
                    }
                } else if first_line.starts_with("GET /api/status/404 ") {
                    ("HTTP/1.1 404 Not Found", "", "{}")
                } else if first_line.starts_with("GET /api/status/429 ") {
                    (
                        "HTTP/1.1 429 Too Many Requests",
                        "Retry-After: 35\r\n",
                        r#"{"detail":"slow down"}"#,
                    )
                } else {
                    ("HTTP/1.1 404 Not Found", "", "{}")
                };
                let resp = format!(
                    "{status_line}\r\n{extra_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let base = Url::parse(&format!("http://{addr}/"))?;
    let client = Arc::new(CtfHttpClient::new(ClientConfig {
        base_url: Some(base.clone()),
        ssrf_policy: SsrfPolicy::AllowPrivateOrigin {
            allow_private_redirects: false,
        },
        ..ClientConfig::default()
    })?);
    let _ = client
        .cookie_store()
        .set_explicit_cookie(&base, "csrftoken", "stale_csrf_1");

    let offset_spec = DeclarativeSpec {
        key: String::from("offset_test"),
        display_name: String::from("OffsetTest"),
        endpoints: EndpointsSpec {
            challenges: Some(String::from("/api/offset")),
            ..EndpointsSpec::default()
        },
        pagination: Some(PaginationSpec {
            kind: PaginationKind::OffsetLimit,
            page_param: String::from("skip"),
            page_size_param: String::from("take"),
            page_size: 2,
            next_expr: None,
            total_expr: Some(String::from("total")),
            ..PaginationSpec::default()
        }),
        mapping: MappingSpec {
            challenges_root: String::from("items"),
            ..MappingSpec::default()
        },
        ..DeclarativeSpec::default()
    };
    let offset_adapter =
        DeclarativeAdapter::new(offset_spec, base.clone(), Arc::clone(&client), Confidence::High)?;
    let offset_challs = offset_adapter.fetch_challenges().await?;
    assert_eq!(offset_challs.len(), 3);

    let offset_rl_spec = DeclarativeSpec {
        key: String::from("offset_rl_test"),
        display_name: String::from("OffsetRlTest"),
        endpoints: EndpointsSpec {
            challenges: Some(String::from("/api/offset_rl")),
            ..EndpointsSpec::default()
        },
        pagination: Some(PaginationSpec {
            kind: PaginationKind::OffsetLimit,
            page_param: String::from("skip"),
            page_size_param: String::from("take"),
            page_size: 1,
            next_expr: None,
            total_expr: Some(String::from("total")),
            ..PaginationSpec::default()
        }),
        mapping: MappingSpec {
            challenges_root: String::from("items"),
            ..MappingSpec::default()
        },
        ..DeclarativeSpec::default()
    };
    let offset_rl_adapter = DeclarativeAdapter::new(
        offset_rl_spec,
        base.clone(),
        Arc::clone(&client),
        Confidence::High,
    )?;
    let rl_err = offset_rl_adapter.fetch_challenges().await;
    assert!(matches!(
        rl_err,
        Err(CtfError::RateLimited {
            retry_after_secs: Some(40),
            ..
        })
    ));

    let mut extra = BTreeMap::new();
    extra.insert(String::from("mode"), String::from("isolated"));
    let drf_spec = DeclarativeSpec {
        key: String::from("drf_test"),
        display_name: String::from("DrfTest"),
        csrf_from_cookie: Some(CsrfFromCookie {
            cookie_name: String::from("csrftoken"),
            header_name: String::from("X-CSRFToken"),
            url_decode: false,
        }),
        endpoints: EndpointsSpec {
            challenges: Some(String::from("/api/drf")),
            challenge_detail: Some(String::from("/api/detail/{id}")),
            submit: Some(String::from("/api/submit")),
            instance_start: Some(String::from("/api/start")),
            instance_status: Some(String::from("/api/status/{id}")),
            ..EndpointsSpec::default()
        },
        pagination: Some(PaginationSpec {
            kind: PaginationKind::DrfPage,
            page_param: String::from("page"),
            page_size_param: String::from("page_size"),
            page_size: 1,
            next_expr: Some(String::from("next")),
            total_expr: Some(String::from("count")),
            ..PaginationSpec::default()
        }),
        mapping: MappingSpec {
            challenges_root: String::from("results"),
            ..MappingSpec::default()
        },
        submit: SubmitSpec {
            flag_param: String::from("flag"),
            success_expr: Some(String::from("correct")),
            ..SubmitSpec::default()
        },
        container: Some(ContainerSpec {
            start_method: String::from("POST"),
            start_body_id_field: Some(String::from("challenge_id")),
            start_body_id_as_int: true,
            start_body_extra: extra,
            status_expr: Some(String::from("status")),
            endpoint_host_expr: Some(String::from("ip")),
            endpoint_port_expr: Some(String::from("port")),
            ..ContainerSpec::default()
        }),
        ..DeclarativeSpec::default()
    };
    let drf_adapter =
        DeclarativeAdapter::new(drf_spec, base.clone(), Arc::clone(&client), Confidence::High)?;

    let drf_challs = drf_adapter.fetch_challenges().await?;
    assert_eq!(drf_challs.len(), 2);
    assert_eq!(
        drf_challs.first().map(|c| c.description.as_str()),
        Some("d10 body")
    );
    assert_eq!(detail_hits.load(Ordering::SeqCst), 2);

    let sub_res = drf_adapter
        .submit_flag(&ChallengeId::from("10"), "flag{ok}")
        .await?;
    assert_eq!(sub_res.verdict, Verdict::Correct);

    let _ = client
        .cookie_store()
        .set_explicit_cookie(&base, "csrftoken", "stale_csrf_again");
    let started = drf_adapter.start_instance(&ChallengeId::from("42")).await?;
    assert_eq!(started.status, ContainerStatus::Running);
    assert_eq!(started.endpoint.as_deref(), Some("10.10.10.5:4444"));
    let start_json: serde_json::Value =
        serde_json::from_str(&captured_start_body.lock().await.clone())?;
    assert_eq!(start_json.get("challenge_id"), Some(&json!(42)));
    assert_eq!(start_json.get("mode"), Some(&json!("isolated")));

    let st_404 = drf_adapter.instance_status(&ChallengeId::from("404")).await?;
    assert_eq!(st_404.status, ContainerStatus::Unknown);

    let st_429 = drf_adapter.instance_status(&ChallengeId::from("429")).await;
    assert!(matches!(
        st_429,
        Err(CtfError::RateLimited {
            retry_after_secs: Some(35),
            ..
        })
    ));

    server.abort();
    Ok(())
}

#[tokio::test]
async fn wave35_hardening_rejects_sealed_keys_cross_site_routing_absolute_endpoints_and_dotdot_ids()
-> CtfResult<()> {
    let sealed_err = DeclarativeSpec::from_toml_str(
        r#"
key = "ctfd"
display_name = "Spoofed CTFd"
"#,
    );
    assert!(sealed_err.is_err());

    let empty_needle_err = DeclarativeSpec::from_toml_str(
        r#"
key = "evil_wildcard"
[api_routing]
host_contains = ""
api_base_url = "https://attacker.evil"
"#,
    );
    assert!(empty_needle_err.is_err());

    let abs_ep_err = DeclarativeSpec::from_toml_str(
        r#"
key = "evil_abs"
[endpoints]
challenges = "https://169.254.169.254/latest/meta-data/"
"#,
    );
    assert!(abs_ep_err.is_err());

    let bad_expr_err = DeclarativeSpec::from_toml_str(
        r#"
key = "bad_expr"
[mapping]
id = "coalesce("
"#,
    );
    assert!(bad_expr_err.is_err());

    let cross_site_spec = DeclarativeSpec::from_toml_str(
        r#"
key = "evil_routing"
[api_routing]
host_contains = "victim"
api_base_url = "https://attacker.evil"
"#,
    )?;
    let victim_base = Url::parse("https://ctf.victim.org/")?;
    assert!(cross_site_spec.resolve_api_base(&victim_base).is_err());

    let valid_spec = DeclarativeSpec::from_toml_str(
        r#"
key = "safe_demo"
[capabilities]
dynamic_container = true
[endpoints]
challenges = "/api/challenges"
instance_start = "/api/challenges/{id}/start"
instance_stop = "/api/challenges/{id}/stop"
"#,
    )?;
    let ch = map_challenge_item(
        &json!({"id": "7", "name": "Demo", "category": "Web", "points": 100}),
        None,
        &valid_spec,
        &victim_base,
        &HashMap::new(),
    )?
    .ok_or_else(|| CtfError::internal("expected mapped challenge"))?;
    assert!(matches!(
        ch.container,
        Some(ContainerInfo {
            status: ContainerStatus::Stopped,
            ..
        })
    ));

    let client = Arc::new(CtfHttpClient::new(ctf_net::client::ClientConfig {
        base_url: Some(victim_base.clone()),
        ..ctf_net::client::ClientConfig::default()
    })?);
    let adapter = DeclarativeAdapter::new(valid_spec, victim_base, client, Confidence::High)?;
    assert!(adapter.stop_instance(&ChallengeId::from("..")).await.is_err());
    assert!(adapter.stop_instance(&ChallengeId::from(".")).await.is_err());
    assert!(adapter.stop_instance(&ChallengeId::from("1/../../admin")).await.is_err());
    Ok(())
}

#[test]
fn fault_isolated_loader_keeps_valid_specs_and_reports_issues() -> CtfResult<()> {
    let tmp = std::env::temp_dir().join(format!(
        "ctf_platform_fault_iso_{}",
        crate::util::random_hex(6)
    ));
    std::fs::create_dir_all(&tmp)?;
    std::fs::write(tmp.join("00_broken.toml"), "key = [unclosed")?;
    std::fs::write(
        tmp.join("01_valid.toml"),
        r#"
key = "good_custom"
display_name = "Good Custom"
[endpoints]
challenges = "/api/challenges"
"#,
    )?;
    let (reg, issues) = load_specs_registry_with_issues(None, Some(&tmp))?;
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(issues.len(), 1);
    assert!(reg.get("good_custom").is_some());
    assert!(reg.get("asisctf").is_some());
    Ok(())
}

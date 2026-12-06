use std::sync::OnceLock;

use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, contains_ascii_word, has_live_target_endpoint,
    push_unique, read_bounded_text_files,
};

const WEB_BINS: &[&str] = &[
    "python3", "curl", "docker", "sqlite3", "openssl", "node", "rg", "yq", "jq", "ruff",
];
const WEB_PY: &[&str] = &[
    "requests",
    "httpx",
    "beautifulsoup4",
    "pyjwt",
    "playwright",
    "websockets",
    "aiohttp",
    "pycryptodome",
];

struct WebRegexes {
    route_sig: Option<Regex>,
    auth_sig: Option<Regex>,
    compose_sig: Option<Regex>,
    parser_diff_sig: Option<Regex>,
    dom_sink_sig: Option<Regex>,
    codec_sig: Option<Regex>,
    proxy_diff_sig: Option<Regex>,
    witness_sig: Option<Regex>,
}

fn web_regexes() -> &'static WebRegexes {
    static RE: OnceLock<WebRegexes> = OnceLock::new();
    RE.get_or_init(|| WebRegexes {
        route_sig: Regex::new(
            r"(?i)\b(route\s+mapped|endpoint\s+verified|http/[12]\.[01]\s+200|status_code\s*==\s*200)\b",
        )
        .ok(),
        auth_sig: Regex::new(
            r"(?i)\b(jwt\s+verified|session\s+accepted|role\s*=\s*admin|auth\s+check\s+passed)\b",
        )
        .ok(),
        compose_sig: Regex::new(r"(?i)\b(local\s+server\s+ready|compose\s+up|listening\s+on)\b")
            .ok(),
        parser_diff_sig: Regex::new(
            r"(?i)\b(parser[_\s]?diff(?:erential)?\s+(?:verified|found|ok)|sanitizer[_\s]?(?:diff|bypass|mismatch)\s+verified|baseline\s*!=\s*candidate)\b",
        )
        .ok(),
        dom_sink_sig: Regex::new(
            r"(?i)\b(dom[_\s]?sink\s+(?:verified|reached|triggered)|playwright\s+(?:dom|xss)\s+verified|bot\s+callback\s+received)\b",
        )
        .ok(),
        codec_sig: Regex::new(
            r"(?i)\b(codec[_\s]?round[- ]?trip\s+(?:ok|verified)|token\s+forged\s+locally|hmac\s+round[- ]?trip\s+ok|crc32\s+token\s+verified)\b",
        )
        .ok(),
        proxy_diff_sig: Regex::new(
            r"(?i)\b(proxy[_\s]?diff\s+verified|origin[_\s]?diff\s+verified|header\s+normalization\s+mismatch|ssrf\s+loopback\s+verified)\b",
        )
        .ok(),
        witness_sig: Regex::new(
            r"(?i)\b(stage_witness_verified|ctf_stage_verify|local_command_witness\s+(?:ok|verified)|stage\s+witness\s+verified)\b",
        )
        .ok(),
    })
}

pub struct WebStrategy;

impl CategoryStrategy for WebStrategy {
    fn category(&self) -> &'static str {
        "web"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 12,
                l1_warn_threshold: 3,
                l1_break_threshold: 5,
                l2_window: 14,
                l2_skeleton_repeat_threshold: 4,
                monologue_threshold: 3,
                l3_failure_repeat_threshold: 2,
                l3_window: 10,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 100,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-neon-high"),
            ],
            snapshot_max_bytes: 48 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 14, 40 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let mut complexity_checks = Vec::new();

        let web_triage = input.triage.and_then(|t| t.web.as_ref());

        let has_jwt_auth = contains_any_ascii_word(&lower, &["jwt", "jsonwebtoken", "oauth", "hmac"])
            || lower.contains("cookie")
            || lower.contains("session");
        let has_sql_select_clause = has_sql_select_pattern(&lower);
        let has_sql_orm = lower.contains("sqlite")
            || lower.contains("postgres")
            || lower.contains("mysql")
            || has_sql_select_clause
            || contains_any_ascii_word(&lower, &["sql", "sqlalchemy", "knex"])
            || lower.contains("cursor.execute")
            || lower.contains("sequelize")
            || lower.contains("prisma");
        let has_template = contains_any_ascii_word(
            &lower,
            &[
                "jinja",
                "jinja2",
                "ejs",
                "pug",
                "pugjs",
                "twig",
                "handlebars",
                "mustache",
                "nunjucks",
                "mako",
                "freemarker",
            ],
        ) || lower.contains("render_template");
        let has_api_serial = contains_any_ascii_word(
            &lower,
            &[
                "graphql",
                "pickle",
                "xml",
                "xxe",
                "protobuf",
                "express",
                "fastapi",
                "flask",
                "django",
            ],
        ) || lower.contains("yaml.load")
            || lower.contains("json.loads")
            || lower.contains("xmlparser")
            || lower.contains("libxml");
        let has_file_path = lower.contains("send_file")
            || lower.contains("upload")
            || lower.contains("multipart")
            || lower.contains("path.join")
            || lower.contains("readfile");
        let has_compose = input.literal_files.iter().any(|f| {
            let low = f.to_ascii_lowercase();
            low.ends_with("docker-compose.yml")
                || low.ends_with("docker-compose.yaml")
                || low.ends_with("compose.yml")
                || low.ends_with("compose.yaml")
        }) || input
            .triage
            .and_then(|t| t.container.as_ref())
            .is_some_and(|c| !c.services.is_empty());
        let has_browser_bot = lower.contains("puppeteer")
            || lower.contains("playwright")
            || lower.contains("admin bot")
            || lower.contains("bot.js")
            || web_triage.is_some_and(|wt| !wt.bot_constraints.is_empty())
            || input
                .triage
                .and_then(|t| t.container.as_ref())
                .is_some_and(|c| {
                    c.services.iter().any(|s| s.eq_ignore_ascii_case("bot"))
                        || c.env_keys.iter().any(|k| {
                            matches!(
                                k.as_str(),
                                "PUPPETEER_SKIP_DOWNLOAD"
                                    | "PUPPETEER_EXECUTABLE_PATH"
                                    | "WEB_URL"
                                    | "CHALLENGE_URL"
                            )
                        })
                });
        let has_parser_sanitizer = lower.contains("dompurify")
            || lower.contains("sanitize")
            || lower.contains("bleach")
            || lower.contains("marked")
            || lower.contains("markdown")
            || lower.contains("htmlparser")
            || lower.contains("jsdom")
            || lower.contains("cheerio")
            || lower.contains("lxml")
            || lower.contains("xmldom")
            || lower.contains("innerhtml")
            || lower.contains("srcdoc")
            || (lower.contains("svg") && lower.contains("html"));
        let has_csp_coop_coep = lower.contains("content-security-policy")
            || lower.contains("cross-origin-opener-policy")
            || lower.contains("cross-origin-embedder-policy")
            || lower.contains("cross-origin-resource-policy")
            || lower.contains("script-src")
            || lower.contains("strict-dynamic")
            || lower.contains("base-uri")
            || web_triage.is_some_and(|wt| {
                wt.security_headers.iter().any(|h| {
                    let hl = h.to_ascii_lowercase();
                    hl.contains("content-security-policy")
                        || hl.contains("csp")
                        || hl.contains("cross-origin-opener")
                        || hl.contains("cross-origin-embedder")
                        || hl.contains("cross-origin-resource")
                })
            });
        let has_dns_rebind_https_only = lower.contains("dns rebind")
            || lower.contains("rebind")
            || lower.contains("https-only")
            || lower.contains("https only")
            || lower.contains("upgrade-insecure-requests")
            || lower.contains("strict-transport-security")
            || lower.contains("rbndr")
            || lower.contains("nip.io")
            || web_triage.is_some_and(|wt| {
                wt.bot_constraints.iter().any(|c| {
                    let cl = c.to_ascii_lowercase();
                    cl.contains("https") || cl.contains("dns") || cl.contains("rebind")
                }) || wt.security_headers.iter().any(|h| {
                    let hl = h.to_ascii_lowercase();
                    hl.contains("strict-transport-security")
                        || hl.contains("upgrade-insecure-requests")
                })
            });
        let has_tls_server_name = lower.contains("server_name")
            && (lower.contains("ssl_")
                || contains_ascii_word(&lower, "tls")
                || lower.contains("tlsv1")
                || (lower.contains("listen") && lower.contains("ssl"))
                || lower.contains("443"));
        let has_cors_sni_origin = lower.contains("access-control-allow-origin")
            || lower.contains("access-control-allow-credentials")
            || lower.contains("cors(")
            || contains_ascii_word(&lower, "sni")
            || lower.contains("servername")
            || has_tls_server_name
            || lower.contains("req.headers.origin")
            || (lower.contains("origin") && lower.contains("credentials"))
            || web_triage.is_some_and(|wt| {
                !wt.cdn_origins.is_empty()
                    || wt.security_headers.iter().any(|h| {
                        let hl = h.to_ascii_lowercase();
                        hl.contains("access-control-") || hl.contains("cors")
                    })
            });
        let has_dom_xss_sanitizer = lower.contains("dompurify")
            || lower.contains("innerhtml")
            || lower.contains("outerhtml")
            || lower.contains("document.write")
            || lower.contains("insertadjacenthtml")
            || lower.contains("dangerouslysetinnerhtml")
            || lower.contains("srcdoc")
            || lower.contains("location.hash")
            || lower.contains("location.search")
            || lower.contains("postmessage")
            || lower.contains("sanitize")
            || web_triage.is_some_and(|wt| !wt.dom_sinks.is_empty());
        let non_bot_service_count = input
            .triage
            .and_then(|t| t.container.as_ref())
            .map(|c| {
                c.services
                    .iter()
                    .filter(|s| {
                        let sl = s.trim().to_ascii_lowercase();
                        !sl.is_empty()
                            && sl != "bot"
                            && !sl.ends_with("-bot")
                            && !sl.ends_with("_bot")
                    })
                    .count()
            })
            .unwrap_or(0);
        let container_has_dns_or_proxy = input
            .triage
            .and_then(|t| t.container.as_ref())
            .is_some_and(|c| {
                !c.dns_servers.is_empty()
                    || c.services.iter().any(|s| {
                        let sl = s.to_ascii_lowercase();
                        sl.contains("nginx")
                            || sl.contains("proxy")
                            || sl.contains("haproxy")
                            || sl.contains("caddy")
                            || sl.contains("traefik")
                            || sl.contains("dns")
                            || sl.contains("coredns")
                            || sl.contains("bind")
                            || sl.contains("unbound")
                    })
            });
        let has_proxy_infra = lower.contains("nginx")
            || lower.contains("haproxy")
            || lower.contains("envoy")
            || lower.contains("traefik")
            || lower.contains("caddy")
            || lower.contains("proxy_pass")
            || lower.contains("reverse proxy");
        let has_dns_infra = lower.contains("coredns")
            || lower.contains("dnsmasq")
            || lower.contains("bind9")
            || lower.contains("named.conf")
            || lower.contains("unbound")
            || lower.contains("dns_server")
            || web_triage.is_some_and(|wt| wt.dns_config.as_deref().is_some_and(|s| !s.trim().is_empty()))
            || input.literal_files.iter().any(|f| {
                let fl = f.to_ascii_lowercase();
                fl.contains("dns") || fl.contains("coredns") || fl.contains("zone")
            });
        let has_backend_server = has_sql_orm
            || has_template
            || has_api_serial
            || web_triage.is_some_and(|wt| !wt.frameworks.is_empty() || !wt.endpoints.is_empty());
        let is_multi_service_server_stack = (non_bot_service_count >= 2
            && (has_backend_server
                || has_proxy_infra
                || has_dns_infra
                || container_has_dns_or_proxy))
            || (has_backend_server
                && has_proxy_infra
                && (has_dns_infra || container_has_dns_or_proxy));
        let has_client_side_signals = has_parser_sanitizer
            || has_dom_xss_sanitizer
            || has_csp_coop_coep
            || has_dns_rebind_https_only
            || has_cors_sni_origin
            || web_triage.is_some_and(|wt| {
                !wt.dom_sinks.is_empty()
                    || !wt.cdn_origins.is_empty()
                    || (!is_multi_service_server_stack && !wt.bot_constraints.is_empty())
            });
        let is_client_side_bot = has_browser_bot
            && !is_multi_service_server_stack
            && (has_client_side_signals || !has_backend_server);
        let has_proxy_origin = has_proxy_infra
            || lower.contains("x-forwarded-for")
            || lower.contains("x-forwarded-host")
            || lower.contains("x-original-url")
            || lower.contains("x-accel-redirect")
            || contains_ascii_word(&lower, "ssrf");
        let has_prototype_pollution = lower.contains("__proto__")
            || lower.contains("prototype pollution")
            || lower.contains("constructor.prototype")
            || ((lower.contains("lodash")
                || lower.contains("_.merge")
                || lower.contains("deepmerge")
                || lower.contains("merge(")
                || lower.contains("extend("))
                && (contains_any_ascii_word(&lower, &["node", "express", "prototype"])
                    || lower.contains("package.json")
                    || lower.contains("require(")));
        let has_request_smuggling = lower.contains("transfer-encoding")
            || lower.contains("cl.te")
            || lower.contains("te.cl")
            || lower.contains("h2.cl")
            || lower.contains("h2.te")
            || lower.contains("request smuggling")
            || lower.contains("http desync")
            || (has_proxy_infra
                && (lower.contains("content-length") || lower.contains("chunked")));
        let has_nosql_or_cmd = lower.contains("mongodb")
            || lower.contains("mongoose")
            || lower.contains("pymongo")
            || lower.contains("$ne")
            || lower.contains("$regex")
            || lower.contains("$where")
            || contains_ascii_word(&lower, "nosql")
            || lower.contains("child_process")
            || lower.contains("execsync")
            || (lower.contains("subprocess") && lower.contains("shell=true"))
            || lower.contains("os.system(")
            || lower.contains("os.popen(");
        let has_web_crypto_codec = lower.contains("crc32")
            || lower.contains("padding oracle")
            || lower.contains("subtle.crypto")
            || lower.contains("createcipher")
            || lower.contains("itsdangerous")
            || lower.contains("flask.sessions")
            || lower.contains("mode_cbc")
            || lower.contains("mode_ecb")
            || ((lower.contains("hmac")
                || lower.contains("pickle")
                || lower.contains("marshal")
                || lower.contains("xor"))
                && (lower.contains("cookie")
                    || lower.contains("token")
                    || lower.contains("session")
                    || lower.contains("sign")));
        let has_remote = has_live_target_endpoint(input);

        if has_browser_bot {
            push_unique(&mut sub_archetypes, String::from("browser_bot_dom"));
        }
        if is_client_side_bot {
            push_unique(&mut sub_archetypes, String::from("client_side_browser_bot"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Client-side browser-bot surface: trace HTML/JS/CSS DOM sinks, CSP/headers, and bot cookie/URL rules.",
                ),
            );
        } else if has_browser_bot {
            push_unique(
                &mut static_facts,
                String::from(
                    "Multi-service backend + browser bot: trace server routes, proxy/DNS rules, and bot DOM/cookie boundaries in parallel.",
                ),
            );
        }
        if has_csp_coop_coep {
            push_unique(&mut sub_archetypes, String::from("csp_coop_coep"));
            push_unique(
                &mut static_facts,
                String::from(
                    "CSP/COOP/COEP policy present: audit `script-src`, `base-uri`, CDN origins, and cross-origin isolation directives.",
                ),
            );
        }
        if has_dns_rebind_https_only {
            push_unique(&mut sub_archetypes, String::from("dns_rebind_https_only"));
            push_unique(
                &mut static_facts,
                String::from(
                    "DNS/HTTPS-only boundary: verify URL/host validation, TLS/HSTS enforcement, and origin transitions locally.",
                ),
            );
        }
        if has_cors_sni_origin {
            push_unique(&mut sub_archetypes, String::from("cors_sni_origin"));
            push_unique(
                &mut static_facts,
                String::from(
                    "CORS/SNI/Origin policy: check `Access-Control-Allow-*`, SNI/Host routing, and cross-origin fetch boundaries.",
                ),
            );
        }
        if has_dom_xss_sanitizer {
            push_unique(&mut sub_archetypes, String::from("dom_xss_sanitizer"));
        }
        if has_parser_sanitizer {
            push_unique(&mut sub_archetypes, String::from("parser_sanitizer_diff"));
        }
        if has_dom_xss_sanitizer || has_parser_sanitizer {
            push_unique(
                &mut static_facts,
                String::from(
                    "Parser/DOM sanitizer surface: trace query/hash/postMessage inputs into DOM sinks via local Node/Playwright differential tests.",
                ),
            );
        }
        if has_proxy_origin {
            push_unique(&mut sub_archetypes, String::from("proxy_origin_diff"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Reverse-proxy/origin boundary: check path/header/host normalization and proxy-vs-backend routing discrepancies.",
                ),
            );
        }
        if has_prototype_pollution {
            push_unique(&mut sub_archetypes, String::from("prototype_pollution"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Prototype pollution surface detected: audit recursive merge/clone/set helpers for `__proto__`/`constructor.prototype` keys and trace downstream gadget sinks (template options, env/child_process, auth flags).",
                ),
            );
        }
        if has_request_smuggling {
            push_unique(&mut sub_archetypes, String::from("request_smuggling_desync"));
            push_unique(
                &mut static_facts,
                String::from(
                    "HTTP request smuggling/desync surface detected: compare frontend proxy vs backend framing rules (`Content-Length`, `Transfer-Encoding`, HTTP/2 downgrade, hop-by-hop headers) via raw socket/TLS tests.",
                ),
            );
        }
        if has_nosql_or_cmd {
            push_unique(&mut sub_archetypes, String::from("nosql_or_cmd_injection"));
            push_unique(
                &mut static_facts,
                String::from(
                    "NoSQL or command-execution sink detected: trace unvalidated query objects (`$ne`/`$regex`/`$where`) or shell argument boundaries (`child_process`/`subprocess`) directly from HTTP inputs.",
                ),
            );
        }
        if has_web_crypto_codec {
            push_unique(&mut sub_archetypes, String::from("web_crypto_codec"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Web codec/crypto gate: verify serialization/MAC/CRC32/cipher round-trip locally before remote replay.",
                ),
            );
        }
        if has_jwt_auth
            && (!is_client_side_bot || lower.contains("jwt") || lower.contains("hmac"))
        {
            push_unique(&mut sub_archetypes, String::from("auth_session_jwt"));
            push_unique(
                &mut complexity_checks,
                String::from("Verify token signing algorithm, key-loading path, and claim validation before testing any secret search."),
            );
        }
        if has_sql_orm {
            push_unique(&mut sub_archetypes, String::from("database_query"));
        }
        if has_template {
            push_unique(&mut sub_archetypes, String::from("template_engine"));
        }
        if has_api_serial {
            push_unique(&mut sub_archetypes, String::from("api_serialization"));
        }
        if has_file_path {
            push_unique(&mut sub_archetypes, String::from("file_routing"));
        }
        if has_compose {
            push_unique(&mut sub_archetypes, String::from("compose_local"));
            push_unique(
                &mut static_facts,
                String::from("Container compose definition detected: map service graph, ports/links, proxy routes, and backend handlers statically first, then validate locally against compose/unit harness before remote."),
            );
        }
        if has_remote {
            push_unique(&mut sub_archetypes, String::from("remote_http"));
            push_unique(
                &mut static_facts,
                String::from("Authorized remote endpoint present: read TARGET_URL from env with default fallback."),
            );
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("backend_logic"));
        }

        if complexity_checks.is_empty() {
            push_unique(
                &mut complexity_checks,
                String::from("Derive deterministic request/state transitions from source; avoid blind directory fuzzing or brute-force loops."),
            );
        }

        let recommended_tracks = if is_client_side_bot {
            vec![
                String::from("Track A (Client-Side DOM, Sanitizer & Browser-Bot Boundary Verification): trace URL/hash/query inputs into DOM/HTML/CSS sinks, sanitizers, and bot cookie scope."),
                String::from("Track B (Bundled Library, Namespace & Header/CSP Analysis): inspect bundled JS/TS parsers, foreign-content/SVG/HTML parsing quirks, and nginx/CSP headers."),
                String::from("Track C (Local Differential Browser Harness): validate exact rendering/DOM behavior locally before invoking the authorized admin bot endpoint."),
                String::from("Track D (Bot Protocol & Origin Rules): verify URL rewriting, SameSite/HttpOnly flags, frame/redirect limits, and visit timeout constraints in bot source."),
            ]
        } else {
            vec![
                String::from("Track A (Source Route & Auth-State Verification): trace entrypoints, middleware, session/JWT validation, and flag-gating conditions directly in backend source."),
                String::from("Track B (Parser, Serialization & Boundary Conditions): inspect query/template/path/deserialization handlers, proxy/header normalization, and multi-step state transitions."),
                String::from("Track C (Local Differential Harness): reproduce handler logic locally with deterministic HTTP requests before targeting TARGET_URL."),
                String::from("Track D (Secondary Surface Check): review auxiliary config, static JS bundles, WebSocket/GraphQL schemas, and inter-service container boundaries."),
            ]
        };

        let recon_checklist = if is_client_side_bot {
            vec![
                String::from("Map static HTML/JS/CSS entrypoints, bundled libraries, nginx/CSP headers, and exact bot cookie/URL rules."),
                String::from("Trace every user-controlled URL/query/hash/postMessage flow through parsers and sanitizers into DOM sinks."),
                String::from("Confirm exact bot visit protocol (TCP vs HTTP POST), visit duration, and authorized origin endpoints."),
            ]
        } else {
            vec![
                String::from("Map backend entrypoint, framework, route table, and exact line where the flag/token is read or returned."),
                String::from("Trace every authentication, role, signature, sanitizer, and parser boundary guarding the target route."),
                String::from("Confirm whether the target can be verified in-process/locally or requires TARGET_URL HTTP requests within budget."),
            ]
        };

        let (available_tools, missing_tools) = toolchain.partition_tools(WEB_BINS, WEB_PY);
        let planner_guidance = if is_client_side_bot {
            String::from(
                "Client-side web planning priority: separate DOM/sanitizer input-sink tracing (Slot 1) from bundled-library/parser/header/CSP boundary checks (Slot 2). Cite exact source lines and bot rules.",
            )
        } else {
            String::from(
                "Web planning priority: separate auth/session/business-logic state tracing (Slot 1) from parser/template/query/serialization boundary checks (Slot 2). Always cite exact source routes and files.",
            )
        };

        let prefer_escalate = has_browser_bot
            || has_parser_sanitizer
            || has_dom_xss_sanitizer
            || has_csp_coop_coep
            || has_dns_rebind_https_only
            || has_cors_sni_origin
            || has_proxy_origin
            || has_prototype_pollution
            || has_request_smuggling
            || has_nosql_or_cmd
            || has_web_crypto_codec
            || has_jwt_auth
            || has_template
            || has_sql_orm;

        CategoryPreAnalysis {
            category: String::from("web"),
            sub_archetypes,
            static_facts,
            recommended_tracks,
            complexity_checks,
            recon_checklist,
            available_tools,
            missing_tools,
            planner_guidance,
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: true,
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: has_compose && !has_browser_bot && !has_remote,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = web_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.route_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("route_mapped"), trimmed.chars().take(120).collect()));
            }
            if re.auth_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("auth_state_verified"), trimmed.chars().take(120).collect()));
            }
            if re.compose_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("compose_local_ready"), trimmed.chars().take(120).collect()));
            }
            if re
                .parser_diff_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("parser_diff_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .dom_sink_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("dom_sink_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.codec_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("codec_roundtrip_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .proxy_diff_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("proxy_diff_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .witness_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("stage_witness_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 8 {
                break;
            }
        }
        out
    }
}

fn has_sql_select_pattern(lower: &str) -> bool {
    const PROSE_AFTER_SELECT: &[&str] = &[
        "a", "an", "the", "your", "this", "that", "one", "any", "some", "each", "every", "my",
        "our", "their", "which", "what", "from", "to", "in", "on", "for", "by", "with", "into",
    ];
    let bytes = lower.as_bytes();
    let needle = "select ";
    let mut start = 0usize;
    while let Some(rel) = lower.get(start..).and_then(|s| s.find(needle)) {
        let pos = start.saturating_add(rel);
        let prev_ok = pos == 0
            || bytes
                .get(pos.saturating_sub(1))
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        let after_pos = pos.saturating_add(needle.len());
        if prev_ok && let Some(rest) = lower.get(after_pos..) {
            let trimmed = rest.trim_start();
            let first_tok: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '*')
                .collect();
            let is_prose = first_tok.is_empty() || PROSE_AFTER_SELECT.contains(&first_tok.as_str());
            if !is_prose {
                let window: String = trimmed.chars().take(96).collect();
                if window.contains(" from ")
                    || window.contains(" where ")
                    || window.contains(" union ")
                    || window.contains(" into ")
                {
                    return true;
                }
            }
        }
        start = after_pos;
    }
    false
}

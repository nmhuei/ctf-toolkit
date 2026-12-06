# Platform Authoring Specification (Rust v4)

This guide defines how to add new CTF platform support in `crates/ctf-platform`.

## 1. Decision Matrix

| Platform Behavior | Path | Location |
|---|---|---|
| Standard REST JSON API or HTML scoreboard (90% of platforms) | **Path A: TOML `DeclarativeSpec`** (zero Rust code) | `crates/ctf-platform/platforms/<key>.toml`, `~/.config/ctf_toolkit/platforms/<key>.toml`, or `<WS>/.ctf/platforms/<key>.toml` |
| Custom crypto/HMAC, PoW, GraphQL, or bespoke auth/session flows | **Path B: Rust `CtfPlatform` Trait** | `crates/ctf-platform/src/adapters/<key>.rs` |

Built-in Rust adapters: `ctfd`, `gzctf`, `rctf`, `custom_rest`, `generic_html`.
Built-in TOML specs: `asisctf`, `cylab`, `noctf`, `tfcctf`.

## 2. Path A: Declarative TOML (`DeclarativeSpec`)

Specs are parsed by `DeclarativeSpec::from_toml_str` in `crates/ctf-platform/src/declarative/{mod.rs, spec.rs}` and discovered by `load_specs_registry()` with precedence **Built-in -> Global -> Workspace**.

Follow the repository zero-comment rule: **do not put comments in `.toml` files**.

### Complete TOML Template (`<key>.toml`)

```toml
key = "myplatform"
display_name = "MyPlatform CTF"
throttle_secs = 2.0
html_markers = ["MyPlatform CTF", "myplatform-root"]
cookie_hints = ["sessionid", "csrftoken"]
url_patterns = ["myplatform.example"]

[capabilities]
dynamic_container = false
scoreboard = true
rules_via_api = false
notices = false
register = false

[default_headers]
Accept = "application/json"

[csrf_from_cookie]
cookie_name = "csrftoken"
header_name = "X-CSRFToken"
url_decode = false

[probe]
path = "/api/v1/challenges"
expect_json_array = false
required_keys = ["data"]
any_keys = ["data.challenges"]
allowed_statuses = [200]

[endpoints]
auth_check = "/api/v1/user/me"
challenges = "/api/v1/challenges"
challenge_detail = "/api/v1/challenges/{id}"
submit = "/api/v1/challenges/{id}/submit"
scoreboard = "/api/v1/scoreboard"
rules = "/api/v1/rules"
event_times = "/api/v1/info"

[pagination]
kind = "none"
page_param = "page"
page_size_param = "page_size"
page_size = 100
next_expr = "next"
total_expr = "count"

[mapping]
challenges_root = "coalesce(data.challenges, data)"
detail_root = "data"
id = "id"
name = "coalesce(title, name)"
category = "coalesce(category.name, category)"
tags = "tags.*"
points = "coalesce(points, value)"
description = "description"
author = "author"
solved = "solved_by_me"
solves_count = "solves"
connection_info = "connection_info"
files = "files"
file_url_expr = "url"
file_name_expr = "filename"
hints = "hints.*"
extract_links_from_description = false

[submit]
method = "POST"
content_type = "json"
flag_param = "flag"
id_param = "challenge_id"
id_as_int = false
status_expr = "data.status"
success_expr = "correct"
message_expr = "coalesce(message, error)"
success_http_statuses = [200]
incorrect_http_statuses = [400, 422]

[scoreboard]
mode = "json"
root_expr = "data.entries"
rank_expr = "rank"
team_id_expr = "team_id"
team_expr = "coalesce(team_name, name)"
score_expr = "score"
```

### Supported `DeclarativeSpec` Features

- **`JsonExpr` syntax**: dotted paths (`a.b.0`), wildcard (`*`), `coalesce(a, b, ...)`, `sum(expr)`, `all(expr)`, `any(expr)`.
- **Optional sections**: `[api_routing]` (`host_contains`, `api_base_url`, `manager_base_url`, `instance_domain`, `scoreboard_prefix_to_api_dash`), `[rules]` (`mode = "json" | "html"`, `expr`, `selector`), `[event_times]` (`start_expr`, `end_expr`), `[container]` (`start_method`, `stop_method`, `extend_method`, `start_body_id_field`, `status_expr`, `endpoint_expr`, `endpoint_host_expr`, `endpoint_port_expr`, `remaining_secs_expr`, `expires_at_expr`, `restart_rotates_flag`, `min_op_gap_secs`, `max_renews`).
- **Pagination kinds**: `"none"`, `"drf_page"`, `"offset_limit"` (bounded by `BoundedPaginator`: default max 50 pages / 10,000 items with duplicate cycle protection).
- **Scoreboard modes**: `"json"` or `"html_table"` (`table_selector`, `row_selector`, `skip_header_rows`, `rank_col`, `team_col`, `score_col`, `me_row_class`).
- **Built-in registration**: add `BUILTIN_<KEY>_TOML` via `include_str!("../platforms/<key>.toml")` and append to `load_builtin_specs()` in `crates/ctf-platform/src/declarative/{mod.rs, spec.rs}`.

## 3. Path B: Rust `CtfPlatform` Trait Adapter

Create `crates/ctf-platform/src/adapters/<key>.rs`, export it from `crates/ctf-platform/src/adapters/mod.rs`, and wire detection in `crates/ctf-platform/src/detector.rs`.

### Required `CtfPlatform` Trait Methods (`crates/ctf-platform/src/traits.rs`)

```rust
pub trait CtfPlatform: Send + Sync {
    fn info(&self) -> PlatformInfo;
    fn authenticate(&self) -> BoxFuture<'_, CtfResult<bool>>;
    fn fetch_challenges(&self) -> BoxFuture<'_, CtfResult<Vec<Challenge>>>;
    fn submit_flag<'a>(
        &'a self,
        challenge_id: &'a ChallengeId,
        flag: &'a str,
    ) -> BoxFuture<'a, CtfResult<SubmitResult>>;
}
```

Optional trait methods with defaults: `fetch_challenge_detail`, `fetch_scoreboard`, `fetch_notices`, `fetch_rules`, `fetch_event_times`, `fetch_solve_attribution`, `container_policy`, `start_instance`, `stop_instance`, `extend_instance`, `instance_status`, `register`.

### Rust Implementation Invariants

- Use `CtfHttpClient` (`crates/ctf-net/src/client.rs`) with `SafeRequest` and `MutationRequest` so SSRF, origin checks, and cookie scoping stay enforced.
- Honor workspace lints: no `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or direct slice indexing (`a[i]`).
- Write **zero comments** in Rust source files.

## 4. Verification

Run crate tests using loopback mock servers and fixture payloads (never submit test flags to live targets):

```bash
cargo test -p ctf-platform
cargo clippy -p ctf-platform --all-targets -- -D warnings
```

For authorized live validation:

```bash
ctf doctor <URL> -c <COOKIE> -w <WORKSPACE>
ctf pull <URL> --platform <KEY> --no-download -w <WORKSPACE>
```

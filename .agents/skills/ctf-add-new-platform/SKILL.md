---
name: ctf-add-new-platform
description: Use when ctf pull cannot identify or interact with an authorized CTF platform and you need to author, register, or test a Rust v4 TOML DeclarativeSpec or CtfPlatform adapter.
---

# Add CTF Platform Support (Rust v4)

Use when `ctf pull` fails to detect or interact with an authorized CTF platform.

## 1. Inspect the Target First

Probe detection and auth headers with the Rust CLI (pass credentials via `-c` or `-t`):

```bash
ctf doctor <URL> -c <COOKIE|RAW_HTTP|FILE> -w <WORKSPACE>
```

Inspect live API responses and HTML markers carefully before authoring a spec. Verify every endpoint path, JSON field path, pagination shape, CSRF header, and attachment URL rule.

## 2. Choose the Implementation Path

- **Path A — Declarative TOML `DeclarativeSpec` (Preferred, zero Rust code)**:
  - Built-in specs: `crates/ctf-platform/platforms/<key>.toml` (embedded in `crates/ctf-platform/src/declarative/{mod.rs, spec.rs}` via `include_str!` and `load_builtin_specs()`).
  - Global user override: `~/.config/ctf_toolkit/platforms/<key>.toml`.
  - Workspace override: `<WORKSPACE>/.ctf/platforms/<key>.toml`.
  - Precedence: Built-in -> Global -> Workspace (`load_specs_registry()`).
  - Keep TOML files **zero-comment** and validate JSON paths with `JsonExpr` (`a.b.0`, `*`, `coalesce(...)`, `sum(...)`, `all(...)`, `any(...)`).

- **Path B — Rust `CtfPlatform` Trait Adapter** (only when custom crypto, PoW, non-REST protocols, or bespoke auth are required):
  - Add `crates/ctf-platform/src/adapters/<key>.rs`, export in `crates/ctf-platform/src/adapters/mod.rs`, and wire into `PlatformDetector` (`crates/ctf-platform/src/detector.rs`).
  - Implement `CtfPlatform` (`crates/ctf-platform/src/traits.rs`): `info`, `authenticate`, `fetch_challenges`, `submit_flag`, plus optional overrides (`fetch_challenge_detail`, `fetch_scoreboard`, `fetch_notices`, `fetch_rules`, `fetch_event_times`, `start_instance`, `stop_instance`, `extend_instance`, `instance_status`, `register`).
  - Follow workspace invariants: **zero comments** in `.rs`/`.toml` files and strict clippy lints (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `indexing_slicing` denied).

## 3. Test Locally Before Live Use

```bash
cargo test -p ctf-platform
```

- Test `DeclarativeSpec::from_toml_str` and mock loopback HTTP responses; never submit test flags to a live platform.
- Never hardcode event years, temporary domains, or credentials in adapter logic.
- When authorized, verify live pull safely: `ctf pull <URL> --platform <KEY> --no-download -w <WORKSPACE>`.

## Reference
- [../ctf-toolkit/references/platform_authoring.md](../ctf-toolkit/references/platform_authoring.md) — full TOML `DeclarativeSpec` schema and `CtfPlatform` trait contract

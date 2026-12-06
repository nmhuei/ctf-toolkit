# Antigravity Agent Guidelines for ctf-toolkit v4 (ASD-STE100 Standard)

## 1. Rust v4 Workspace Architecture & Core Invariants
- **Language & Edition**: Rust Edition 2024 (MSRV 1.96), Cargo resolver v3, 10-crate workspace:

| Crate | Responsibility |
|---|---|
| `crates/ctf-core` | Domain models, layered `ConfigLoader`, `CtfError`, sanitizer, `SecretString`, 10 UCS_ExOdia palettes (`theme.rs`) |
| `crates/ctf-storage` | SQLite WAL `WorkspaceDb`, encrypted `SecretStore`, atomic files, advisory locks, writeup/export hygiene |
| `crates/ctf-net` | `CtfHttpClient` (rustls), SSRF/origin guards, cookie/raw-HTTP parser, WAF detector, Split-Plane bridge (`127.0.0.1:18765`), Burp MCP (`127.0.0.1:9876/mcp`) |
| `crates/ctf-platform` | `CtfPlatform` trait, `PlatformDetector`, native adapters (`ctfd`, `gzctf`, `rctf`, `custom_rest`, `generic_html`), declarative TOML specs (`platforms/*.toml`, `src/declarative/{mod.rs, spec.rs}`), CTFtime resolver |
| `crates/ctf-download` | Concurrent/ranged attachment downloads, integrity verification, safe extraction, static binary/web/archive triage |
| `crates/ctf-ops` | Live workflows (`doctor`, `watch`, `rank`, `instance`, `submit`, `pull`) and repo workflows (`git`, `pack`, `storage`, `search`) |
| `crates/ctf-solver` | Priority scheduler, sandbox, AST `VerifierGate`, 21 deterministic `escalate` verifiers, native stdio MCP server (18 tools, 7 resources including `ctf://playbook/{category}` and `ctf://escalate/kinds`) |
| `crates/ctf-bot` | Always-paired `(Solver + Scout)` orchestrator (`AgyBotOrchestrator`), 10 category strategies (`src/strategy/`) & lean 2-stage profiles (`profiles/*.toml`), local toolchain probes, shared bus, per-category escalation ladders, checkpoints |
| `crates/ctf-tui` | Ratatui 6-tab cockpit (`Challenges`, `Solver`, `Watch`, `Vault`, `Scoreboard`, `System`), 4 responsive `LayoutTier`s, command palette, timed Vault reveal |
| `crates/ctf-cli` | Unified `ctf` binary (20 subcommands), global output modes (`human`, `json`, `ndjson`, `plain`), i18n (`en`, `vi`), shell completions |

- **Zero-Comment Invariant**: Do NOT add comments to Rust (`.rs`), TOML (`.toml`), or Python (`.py`) files.
- **Strict Workspace Lints**: Obey `#![deny(clippy::unwrap_used, expect_used, panic, todo, unimplemented, indexing_slicing)]` and `unsafe_code = "warn"`.
- **Verification Gate**: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` before finishing Rust changes.

## 2. Zero-Hardcoding & Dynamic Platform Extensibility
- Do NOT hardcode platform identifiers, event years, credentials, or ad-hoc API branches in core workflows.
- Prefer TOML `DeclarativeSpec` definitions loaded dynamically via `load_specs_registry()`:
  - Built-in: `crates/ctf-platform/platforms/*.toml` (`asisctf`, `cylab`, `noctf`, `tfcctf`).
  - Global user scope: `~/.config/ctf_toolkit/platforms/*.toml`.
  - Workspace scope: `<WORKSPACE>/.ctf/platforms/*.toml`.
- Implement a Rust `CtfPlatform` trait adapter in `crates/ctf-platform/src/adapters/` only when declarative TOML cannot express the protocol (custom crypto, PoW, non-REST auth).
- See [.agents/skills/ctf-add-new-platform/SKILL.md](.agents/skills/ctf-add-new-platform/SKILL.md) and [.agents/skills/ctf-toolkit/references/platform_authoring.md](.agents/skills/ctf-toolkit/references/platform_authoring.md).

## 3. UCS_ExOdia Theme & Ratatui 6-Tab TUI Standards
- Do NOT hardcode hex colors, ANSI escapes, or paths in business or UI logic.
- Read all semantic color tokens, category colors, and ramps exclusively from `crates/ctf-core/src/theme.rs` (10 palettes: `exodia`, `cyberpunk`, `matrix`, `amber`, `nord`, `dracula`, `tokyo`, `synthwave`, `monokai`, `crimson`) and `crates/ctf-tui/src/theme.rs`.
- Sanitize all untrusted strings via `ctf_core::sanitize::sanitize_terminal_text` before rendering.
- Keep Vault flags masked by default with 10-second timed reveal (`VAULT_REVEAL_DURATION`).
- See [.agents/rules/ui-design-system-and-palette.md](.agents/rules/ui-design-system-and-palette.md).

## 4. Autonomous Execution Authority & Review
- Agents have full authority to plan, design, refactor, implement, test, and debug end-to-end without pausing for routine confirmation.
- Follow [.agents/rules/major-task-codex-consult.md](.agents/rules/major-task-codex-consult.md) for post-milestone Codex review and cron refresh checks.

## 5. `ctf-bot` Orchestrator & Solver Validation
- Verify `ctf-solver` and `ctf-bot` with deterministic local tests: FSM/bus transitions, category profile loading, AST `VerifierGate` checks, 21 `escalate` verifiers, and MCP tool authorization.
- Enforce MCP secret isolation: pass only scoped `CTF_MCP_TOKEN` and `CTF_MCP_RUN_ID` in worker `mcp_config.json`; never write plaintext `CTF_MCP_SECRET` to worker config files.
- Keep `solver/solve.py` (workspace deliverable) distinct from autonomous bot slot `solve.py` (`.ctf-bot/workers/<id>/slot_<n>/solve.py`, promoted after passing `VerifierGate`).
- Treat `stages/*/witness.json` as cross-turn handoff state only; never read `stages/` or `scratch/` at runtime inside `solve.py`, because `VerifierGate` executes in an isolated copy of `challenge_dir`.
- Do NOT require live remote CTF flag extraction during local unit tests.
- Maintain skills directly under `.agents/skills/` as the single source of truth.

## 6. Isolated Test Environment & Repo Cleanliness
- Use `~/Downloads/bqa-trash/` for temporary downloads, scratch scripts, archive extraction, and manual experiments (persists across reboots and stays out of Git).
- Do NOT create test workspaces, SQLite databases, vaults, or scratch dumps in the repository root.
- Never commit or expose `cookie.txt`, `*.vault`, `bridge.token`, `.ctf/`, `.ctf-bot/`, or `**/.agents/mcp_config.json`.

## 7. ASD-STE100 Documentation Standard
- Write short, direct sentences (< 25 words) using active imperative verbs.
- Use consistent technical terms matching the Rust v4 codebase.
- Present workflows in concise tables and step lists; verify zero broken relative links before completing edits.

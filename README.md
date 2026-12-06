# UCS_ExOdia CTF Toolkit v4

**High-Performance Rust CTF Operations Cockpit, Native MCP Server & Autonomous `ctf-bot` Orchestrator**

[![Rust](https://img.shields.io/badge/Rust-Edition%202024%20(1.96%2B)-orange?style=flat-square&logo=rust)](Cargo.toml)
[![Workspace](https://img.shields.io/badge/Workspace-10%20Crates-5EEAD4?style=flat-square)](Cargo.toml)
[![CLI](https://img.shields.io/badge/CLI-19%20Subcommands-60A5FA?style=flat-square)](crates/ctf-cli/src/args.rs)
[![MCP](https://img.shields.io/badge/MCP-15%20Tools%20%7C%205%20Resources-C084FC?style=flat-square)](crates/ctf-solver/src/mcp/mod.rs)
[![Palettes](https://img.shields.io/badge/UCS__ExOdia-10%20Palettes-9BE15D?style=flat-square)](crates/ctf-core/src/theme.rs)

---

## Quick Start

```bash
git clone https://github.com/nmhuei/ctf-toolkit.git && cd ctf-toolkit
cargo install --path crates/ctf-cli --profile dist --root ~/.local --locked --force
ctf --help
```

Enable dynamic shell completions (zsh / bash):

```bash
source <(COMPLETE=zsh ctf)
source <(COMPLETE=bash ctf)
```

Pull an authorized CTF event, launch the 6-tab terminal cockpit, or run the autonomous `ctf-bot` orchestrator:

```bash
ctf pull https://ctf.example.com -c cookie.txt -w ./my_ctf
ctf tui -w ./my_ctf
ctf bot plan -w ./my_ctf
ctf bot run -w ./my_ctf
```

---

## Core Capabilities

| Subsystem | Rust v4 Capability |
|---|---|
| **6-Tab Ratatui TUI** (`ctf tui`) | Interactive terminal cockpit across 6 tabs (`Challenges`, `Solver`, `Watch`, `Vault`, `Scoreboard`, `System`), 4 responsive layout tiers, fuzzy command palette, and timed 10-second Vault flag reveal. |
| **10 UCS_ExOdia Palettes** (`ctf themes`) | Semantic color engine (`exodia`, `cyberpunk`, `matrix`, `amber`, `nord`, `dracula`, `tokyo`, `synthwave`, `monokai`, `crimson`) with automatic `TrueColor → Ansi256 → Ansi16 → None` degradation and `NO_COLOR` support. |
| **`ctf-bot` Orchestrator** (`ctf bot`) | Always-paired `(Solver + Scout)` orchestrator with 10 specialized category strategies & profiles (`crypto`, `web`, `pwn`, `reverse`, `forensics`, `blockchain`, `hardware`, `ai`, `osint`, `general`), pre-flight static analysis & local toolchain probes, 17-model catalog & per-category escalation ladders, AST `VerifierGate`, and JSONL checkpoints. |
| **Native MCP Server** (`ctf mcp`) | Stdio JSON-RPC 2.0 server with HMAC-scoped worker/coordinator tokens exposing **15 tools** and **5 resources** (`ctf://workspace/summary`, `ctf://challenge/{id}/{brief,triage,findings}`, `ctf://scheduler/queue`). |
| **Deterministic Math Verifier** (`ctf_escalate_verify`) | Exact arbitrary-precision verification across 13 `VerifierKind` modes (`modular_linear`, `integer_linear`, `xor_system`, `boolean_cnf`, `negacyclic_product`, `finite_state_trace`, `univariate_modular_root`, `partial_factor`, `recurrence_trace`, `bitvector_system`, `lattice_cvp_svp`, `ecc_dlog`, `python_recipe`). |
| **Declarative TOML + Native Platforms** | Built-in Rust adapters (`CTFd`, `GZCTF`, `rCTF`, `Custom REST`, `Generic HTML`) plus zero-code TOML `DeclarativeSpec` definitions (`ASIS CTF`, `CyLab`, `noCTF`, `TFC CTF`) and user/workspace overrides (`~/.config/ctf_toolkit/platforms/`, `.ctf/platforms/`). |
| **Security & Storage** | Encrypted `SecretStore` (`chacha20poly1305` / `aes-gcm`), SQLite WAL workspace database, SSRF & origin guards, zstd packing, Git checkpoints, Split-Plane Chrome/Brave Bridge (`127.0.0.1:18765`), and Burp MCP sync (`127.0.0.1:9876/mcp`). |

---

## 10-Crate Workspace Architecture

| Crate | Role |
|---|---|
| [`crates/ctf-core`](crates/ctf-core) | Domain models, 6-layer `ConfigLoader`, `CtfError`, terminal sanitizer, `SecretString`, 10 UCS_ExOdia palettes |
| [`crates/ctf-storage`](crates/ctf-storage) | SQLite WAL `WorkspaceDb`, encrypted `SecretStore`, atomic files, locks, redacted writeup/export |
| [`crates/ctf-net`](crates/ctf-net) | `CtfHttpClient` (rustls), SSRF/origin validation, cookie/raw-HTTP parser, WAF detection, Split-Plane bridge, Burp MCP |
| [`crates/ctf-platform`](crates/ctf-platform) | `CtfPlatform` trait, `PlatformDetector`, native adapters, declarative TOML specs, CTFtime resolver |
| [`crates/ctf-download`](crates/ctf-download) | Concurrent ranged downloader, integrity checks, zip-bomb safe extraction, automated static triage |
| [`crates/ctf-ops`](crates/ctf-ops) | Live ops (`doctor`, `watch`, `rank`, `instance`, `submit`, `pull`) and repo ops (`git`, `pack`, `storage`, `search`) |
| [`crates/ctf-solver`](crates/ctf-solver) | Scheduler, sandbox, AST `VerifierGate`, `escalate` math verifiers, stdio MCP server |
| [`crates/ctf-bot`](crates/ctf-bot) | Always-paired `(Solver + Scout)` `AgyBotOrchestrator`, message bus, category profiles, context checkpoints |
| [`crates/ctf-tui`](crates/ctf-tui) | Ratatui 6-tab cockpit, responsive layout tiers, live paired solver monitor, Vault reveal timer |
| [`crates/ctf-cli`](crates/ctf-cli) | Unified `ctf` binary (19 subcommands), `human|json|ndjson|plain` output, `en|vi` i18n, dynamic completions |

---

## CLI Reference (19 Subcommands)

Global flags apply to every command: `-w/--workspace <PATH>`, `--json | --ndjson | --plain | --output <FMT>`, `--color <auto|always|never>`, `--lang <en|vi>`, `--theme <NAME>`, `-k/--insecure`, `--proxy <URL>`, `-q/--quiet`, `-v/-vv`.

| Command | Summary | Key Options |
|---|---|---|
| `ctf doctor` | Runtime environment or live platform health diagnostics | `[URL] [--runtime] [-c COOKIE] [-t TOKEN]` |
| `ctf pull` | Detect platform, pull challenges, download attachments, triage | `<URL> [-c COOKIE] [-t TOKEN] [--platform KEY] [--verify fast\|normal\|strict] [--no-download] [--no-triage]` |
| `ctf status` | Show workspace challenge status and solve progress | `[-c CATEGORY] [--unsolved]` |
| `ctf submit` | Submit a flag to the remote CTF platform | `<CHALLENGE> <FLAG> [--flag-format FMT] [--force]` |
| `ctf hoard` | Manage locally hoarded flags in the workspace vault | `[CHALLENGE] [FLAG] [--list] [--remove] [--force]` |
| `ctf watch` | Monitor live notices, solves, and container keepalive | `[-i SECS] [--no-keepalive]` |
| `ctf instance` | Control dynamic challenge containers | `<start\|stop\|extend\|status> <CHALLENGE> [--approve-rotate]` |
| `ctf rank` | Fetch and display live contest scoreboard | `[--top N]` |
| `ctf triage` | Inspect or rerun automated binary/web/archive triage | `[CHALLENGE]` |
| `ctf search` | Search workspace metadata and files | `<QUERY> [--mode hybrid\|meta\|files\|regex] [--limit N]` |
| `ctf storage` | Audit disk usage, export, archive, or clean storage | `<usage\|export\|archive\|clean> [TARGET] [-o PATH] [--redact smart\|strict\|none]` |
| `ctf git` | Manage workspace Git workflow and checkpoints | `<init\|status\|checkpoint\|sync\|finish> [--remote R] [-m MSG] [--force]` |
| `ctf bot` | Control the `ctf-bot` paired multi-model solver+scout orchestrator | `<run\|plan\|status\|models\|bus\|stop\|logs>` |
| `ctf mcp` | Start the native stdio JSON-RPC 2.0 MCP server (15 tools, 5 resources) | `[--token TOKEN] [--challenge ID]` |
| `ctf bridge` | Control the Split-Plane browser bridge daemon (`127.0.0.1:18765`) | `<start\|status\|stop> [--port 18765]` |
| `ctf tui` | Launch the interactive 6-tab Ratatui cockpit | `[-w WORKSPACE] [--theme NAME]` |
| `ctf config` | Inspect or update layered TOML configuration | `<show\|get\|set\|path> [KEY] [VALUE]` |
| `ctf completions` | Generate shell completion scripts | `<bash\|zsh\|fish\|elvish\|powershell>` |
| `ctf themes` | List or set the active UCS_ExOdia palette | `[--set NAME]` |

---

## Native MCP Server (`ctf mcp`)

- **15 Tools**: `ctf_get_challenge`, `ctf_get_triage`, `ctf_record_finding`, `ctf_record_hypothesis`, `ctf_list_shared_findings`, `ctf_verify_solver`, `ctf_hoard_flag`, `ctf_escalate_verify`, `ctf_instance_status`, `ctf_scheduler_status`, `ctf_cancel_worker`, `ctf_propose_technique`, `ctf_submit_scout_verdict`, `ctf_poll_bus`, `ctf_respond_veto`.
- **5 Resources**: `ctf://workspace/summary`, `ctf://challenge/{challenge_id}/brief`, `ctf://challenge/{challenge_id}/triage`, `ctf://challenge/{challenge_id}/findings`, `ctf://scheduler/queue`.

---

## Declarative Platforms & Browser Extension

- **Built-in TOML specs**: [`crates/ctf-platform/platforms/`](crates/ctf-platform/platforms) (`asisctf.toml`, `cylab.toml`, `noctf.toml`, `tfcctf.toml`). Drop custom `<key>.toml` files into `~/.config/ctf_toolkit/platforms/` or `<WORKSPACE>/.ctf/platforms/` with zero Rust code.
- **Browser Bridge Extension**: Load [`extension/`](extension/README.md) unpacked in Chrome/Brave/Edge (`chrome://extensions/`). It connects automatically to `ws://127.0.0.1:18765/ws` when `ctf bridge start` is running.

---

## Integrated AI Agent Skills

Maintained under [`.agents/skills/`](.agents/skills):

1. [`ctf-toolkit`](.agents/skills/ctf-toolkit/SKILL.md) — Rust v4 CLI, workspace completion gates, MCP tools, and recovery runbooks.
2. [`ctf-add-new-platform`](.agents/skills/ctf-add-new-platform/SKILL.md) — Authoring TOML `DeclarativeSpec` files and Rust `CtfPlatform` adapters.
3. [`ctf-crypto`](.agents/skills/ctf-crypto/SKILL.md) — Local-first cryptanalysis, 6-stage lattice pipeline, and `ctf_escalate_verify` verification.
4. [`ctf-ask`](.agents/skills/ctf-ask/SKILL.md) — Isolated formal mathematical escalation verified via `ctf_escalate_verify`.

---

## Configuration & Development

- Copy [`.env.example`](.env.example) to `.env` or configure `~/.config/ctf_toolkit/config.toml` and `<WORKSPACE>/.ctf/config.toml`.
- Precedence: `CLI flags > Process env > .env cascade > Workspace config.toml > Global config.toml > Compiled defaults`.
- Contributor & agent rules: [`AGENTS.md`](AGENTS.md), [`.agents/rules/ui-design-system-and-palette.md`](.agents/rules/ui-design-system-and-palette.md), [`.agents/rules/major-task-codex-consult.md`](.agents/rules/major-task-codex-consult.md).

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

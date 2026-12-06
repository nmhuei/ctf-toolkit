---
description: Rust v4 Edition 2024 architecture, Codex review workflow, zero-comment invariant, strict lints, UCS_ExOdia theme, Ratatui 6-tab TUI, and ctf-bot rules
globs: ["*"]
always_on: true
---

# Major Task Codex Consultation & Rust v4 Engineering Rules

## 1. Codex CLI Collaborative Consultation
- After completing any major feature, bugfix, or refactor, run `codex exec "<prompt>"` (or interactive Codex CLI) for independent code review, architecture verification, and next-step alignment.
- When a periodic review trigger fires, re-read this rule and `AGENTS.md` to confirm compliance.

## 2. Rust v4 Workspace & Zero-Comment Invariants
- **Toolchain & Layout**: Rust Edition 2024 (MSRV 1.96), Cargo resolver v3, 10-crate workspace:
  `ctf-core`, `ctf-storage`, `ctf-net`, `ctf-platform`, `ctf-download`, `ctf-ops`, `ctf-solver`, `ctf-bot`, `ctf-tui`, `ctf-cli`.
- **Zero-Comment Invariant**: Write zero comments in Rust (`.rs`), TOML (`.toml`), and Python (`.py`) source/config files. Express intent through clear types, names, and tests.
- **Strict Workspace Lints**: Enforce `#![deny(clippy::unwrap_used, expect_used, panic, todo, unimplemented, indexing_slicing)]` and `unsafe_code = "warn"` across all crates. Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or direct slice indexing (`slice[i]`).
- **Verification Gate**: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` after major changes.

## 3. Strict Anti-Hardcoding & UCS_ExOdia Theme System
- Never hardcode ANSI escape codes, hex color strings, or platform identifiers in business logic.
- Load all semantic color tokens, category colors, gradients, and glyphs exclusively from `crates/ctf-core/src/theme.rs` (10 UCS_ExOdia palettes: `exodia`, `cyberpunk`, `matrix`, `amber`, `nord`, `dracula`, `tokyo`, `synthwave`, `monokai`, `crimson`) and `crates/ctf-tui/src/theme.rs` (`TuiTheme`).
- Full UI and palette specification: [.agents/rules/ui-design-system-and-palette.md](ui-design-system-and-palette.md).
- Ratatui 6-tab TUI (`crates/ctf-tui`): maintain uniform layout across all 6 tabs (`Challenges`, `Solver`, `Watch`, `Vault`, `Scoreboard`, `System`) and all 4 responsive `LayoutTier`s (`Micro`, `Compact`, `Standard`, `Ultrawide`), sanitize all untrusted text with `sanitize_terminal_text`, and enforce timed 10-second Vault flag reveal.

## 4. Autonomous Authority & `ctf-bot` Orchestrator Testing
- Agents have autonomous authority to plan, refactor, optimize, test, and debug end-to-end without pausing for routine confirmation.
- For `ctf-bot` (`crates/ctf-bot`) and `ctf-solver` (`crates/ctf-solver`) tests: validate state transitions, speculative worker/scout bus events, category profiles, AST `VerifierGate` checks, and `ctf escalate {verify, preflight, plan, kinds}` verifiers and stage ledgers deterministically offline. Never require live CTF flag extraction in unit tests.
- Never hardcode credentials, cookies, or live tokens in tests, specs, or logs.

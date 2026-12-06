---
name: ctf-toolkit
description: Use when managing CTF challenge workspaces, pulling events, controlling dynamic instances, running solver/bot workers, or verifying and submitting flags via the Rust v4 ctf CLI and MCP server.
---

# CTF Toolkit Operations (Rust v4)

Work only on authorized CTF events inside the event's workspace.

## Core CLI Commands (20 Subcommands)

Global flags: `-w/--workspace <PATH>`, `--json | --ndjson | --plain | --output <FMT>`, `--lang <en|vi>`, `--theme <NAME>`, `-k/--insecure`, `--proxy <URL>`, `-q/--quiet`, `-v/-vv`.

```bash
# Pull, diagnose, inspect, and search
ctf pull <URL> [-c <COOKIE|RAW_HTTP|FILE>] [-t <TOKEN>] [--platform <KEY>] [--verify fast|normal|strict] [--no-download] [--no-triage] -w <WORKSPACE>
ctf doctor [URL] [--runtime] [-c <COOKIE>] [-t <TOKEN>] -w <WORKSPACE>
ctf status [-c <CATEGORY>] [--unsolved] -w <WORKSPACE>
ctf triage [CHALLENGE] -w <WORKSPACE>
ctf search <QUERY> [--mode hybrid|meta|files|regex] [--limit N] -w <WORKSPACE>

# Flags, scoreboard, watch, and dynamic instances
ctf submit <CHALLENGE> '<FLAG>' [--flag-format <FMT>] [--force] -w <WORKSPACE>
ctf hoard [CHALLENGE] [FLAG] [--list] [--remove] [--force] -w <WORKSPACE>
ctf watch [-i <SECS>] [--no-keepalive] -w <WORKSPACE>
ctf instance start|stop|extend|status <CHALLENGE> [--approve-rotate] -w <WORKSPACE>
ctf rank [--top N] -w <WORKSPACE>

# Storage and Git lifecycle
ctf storage usage|export|archive|clean [TARGET] [-o <PATH>] [--redact smart|strict|none] -w <WORKSPACE>
ctf git init|status|checkpoint|sync|finish [--remote <R>] [-m <MSG>] [--force] -w <WORKSPACE>

# Paired ctf-bot orchestrator, formal escalation, and native MCP
ctf bot run|plan|status|models|bus|stop|logs [ARGS...] -w <WORKSPACE>
ctf escalate kinds|preflight|plan|verify [ARGS...]
ctf mcp [--token <TOKEN>] [--challenge <ID>] -w <WORKSPACE>

# Cockpit UI, bridge, config, themes, and completions
ctf tui -w <WORKSPACE>
ctf bridge start|status|stop [--port 18765]
ctf themes [--set <NAME>]
ctf config show|get|set|path [KEY] [VALUE]
ctf completions <bash|zsh|fish|elvish|powershell>
```

- `ctf instance` actions are strictly `start`, `stop`, `extend`, `status` (never `restart` or `renew`; pass `--approve-rotate` only when flag rotation is approved).
- `ctf escalate` supports `kinds` (list all **21 `VerifierKind` modes**), `preflight <TARGET_PATH> [--policy truthful_quarantine|strict_math_only]`, `plan <STAGES_JSON> [--out <FILE>]`, and `verify <TASK_JSON> <CANDIDATE_JSON> [--policy ...] [--handoff-out <PATH>] [--formal-workspace <DIR>] [--workspace <DIR>] [--challenge-dir <DIR>]`.
- Credentials are passed via `-c` / `-t` on `ctf pull` or `ctf doctor` and stored in the encrypted `SecretStore` vault.

## Native MCP Server (`ctf mcp`)

Stdio JSON-RPC 2.0 server with HMAC-scoped worker/coordinator tokens:

- **Secret Isolation**: Autonomous `ctf-bot` workers receive only their scoped `CTF_MCP_TOKEN` and `CTF_MCP_RUN_ID` in worker `mcp_config.json`—**never** plaintext `CTF_MCP_SECRET`. The coordinator holds the signing secret out-of-band and validates tokens by `run_id`.
- **18 Tools**: `ctf_get_challenge`, `ctf_get_triage`, `ctf_record_finding`, `ctf_record_hypothesis`, `ctf_list_shared_findings`, `ctf_verify_solver`, `ctf_hoard_flag`, `ctf_escalate_preflight`, `ctf_stage_plan`, `ctf_stage_verify`, `ctf_escalate_verify`, `ctf_instance_status`, `ctf_scheduler_status`, `ctf_cancel_worker`, `ctf_propose_technique`, `ctf_submit_scout_verdict`, `ctf_poll_bus`, `ctf_respond_veto`.
- **7 Resources**: `ctf://workspace/summary`, `ctf://challenge/{challenge_id}/brief`, `ctf://challenge/{challenge_id}/triage`, `ctf://challenge/{challenge_id}/findings`, `ctf://scheduler/queue`, `ctf://playbook/{category}`, `ctf://escalate/kinds`.
- **Verification Split**: `ctf_verify_solver` runs the static AST anti-cheat audit on Python solver source; inside orchestrated runs, `ctf-bot` executes the isolated-directory `VerifierGate` post-turn (including sandboxed execution and counterfactual checks).

## Workspace & Completion Gate

Read `metadata.json`, `challenge/README.md`, and `challenge/NOTE.md` first (when operating manually in a challenge directory; autonomous `ctf-bot` workers inspect `challenge/` directly as listed in `task.md`).

| Path | Ownership |
|---|---|
| `challenge/` | Read-only original attachments & metadata |
| `script/` | Probes, local harnesses, logs, `analysis.md`, optional `stages.json` / `stage_plan.json` |
| `solver/solve.py` | Final workspace standalone reproducible solver (local-first; `--remote`/`--url` optional) |
| `.ctf-bot/workers/<id>/slot_<n>/solve.py` | Autonomous `ctf-bot` per-slot solver (promoted to `solver/solve.py` after passing `VerifierGate`) |
| `.ctf-bot/workers/<id>/slot_<n>/stages/*/witness.json` | Cross-turn handoff state only—never read `stages/` or `scratch/` at runtime inside `solve.py` |
| `flag.txt` | Verified flag string only |
| `writeup/README.md` | 4-part trail: Rationale, Discovery Triggers, Research Trail, Dead-ends & Pivots |

A challenge is **not solved** until:
1. Standalone `solve.py` (`solver/solve.py` for manual runs, or bot slot `solve.py`) computes the flag dynamically from `CTF_CHALLENGE_DIR` / target env vars without reading `stages/` or `scratch/` at runtime, passes static AST audit (`ctf_verify_solver`), and reproduces the flag cleanly against a local harness/verifier (plus `ctf-bot`'s post-turn isolated-dir `VerifierGate` during bot runs).
2. Any formal math or multi-stage witnesses are deterministically verified via `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify` and checked against original challenge samples.
3. Every candidate flag is submitted one at a time (`ctf submit <CHALLENGE> '<FLAG>' [--flag-format <FMT>] -w <WORKSPACE>`; never `--auto-submit` unless requested). Feed exact platform rejections back into the same challenge session.

## Prompt Actions & Recovery

- `next` / `continue`: run the next unfinished check.
- `status` / `tiến độ`: report phase, last verified fact, next action, and blocker.
- `decoy`: mark active candidate rejected with source and reason.
- Never use symbol-only prompts (`???`, `>>>>`, `...`). If a target name is ambiguous, list matches and ask.
- **Refusals / Errors**: State authorized CTF scope truthfully (`truthful_quarantine` default; opt-in `strict_math_only`)—never disguise goals or rename files/URLs to bypass checks. Never resume a refused session; start a fresh verified session or escalate verifiable subproblems via [ctf-ask](../ctf-ask/SKILL.md) using `ctf escalate {preflight, plan, verify}` / `ctf_escalate_preflight` / `ctf_stage_plan` / `ctf_stage_verify` / `ctf_escalate_verify`.

## References
- [references/routing.md](references/routing.md) — prompt routing & target resolution
- [references/evidence.md](references/evidence.md) — candidate states & submission discipline
- [references/recovery.md](references/recovery.md) — worker, bot, bridge, and auth recovery
- [references/platform_authoring.md](references/platform_authoring.md) — Rust v4 TOML `DeclarativeSpec` & `CtfPlatform` authoring
- Related skills: [ctf-add-new-platform](../ctf-add-new-platform/SKILL.md) for unsupported platforms; [ctf-crypto](../ctf-crypto/SKILL.md) for cryptography; [ctf-ask](../ctf-ask/SKILL.md) for formal stage verification & math blockers.

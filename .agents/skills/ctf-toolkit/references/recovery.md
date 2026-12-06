# Recover from CTF Tool Errors (Rust v4)

Use the exact error code, exit status, and saved workspace state. Do not guess the cause.

## Diagnose the Failure

- Check runtime tools and workspace integrity: `ctf doctor --runtime -w <WORKSPACE>`
- Inspect workspace challenge state: `ctf status -w <WORKSPACE>`
- Inspect `ctf-bot` orchestrator state, bus events, and worker logs:
  - `ctf bot status -w <WORKSPACE>`
  - `ctf bot logs <CHALLENGE> -w <WORKSPACE>`
  - `ctf bot bus <CHALLENGE> -w <WORKSPACE>`
  - Stop runaway workers cleanly: `ctf bot stop -w <WORKSPACE>`
- Inspect persistent logs under `.ctf/logs/` and slot artifacts under `.ctf-bot/workers/<id>/slot_<n>/` (`checkpoint.json`, `stage_ledger.json`, `stages/*/witness.json`, slot `solve.py`).
- Check browser bridge status (default `127.0.0.1:18765`): `ctf bridge status`.
- Record the exact command, exit code, error code (`CTF_*`), and last useful output line.

## Continue or Pivot Safely

- If a solver or scout worker stalls or hits a veto, inspect `ctf bot bus <CHALLENGE> -w <WORKSPACE>`, `.ctf-bot/workers/<id>/slot_<n>/checkpoint.json`, and `stage_ledger.json` / `stages/*/witness.json` before restarting.
- If `VerifierGate` fails on `FileNotFoundError` for `stages/` or `scratch/`, inline verified derived constants or recompute dynamically inside standalone `solve.py` (`stages/*/witness.json` is cross-turn handoff state only; `VerifierGate` runs `solve.py` inside an isolated copy of `challenge_dir`).
- Distinguish workspace deliverable `solver/solve.py` from autonomous per-slot `.ctf-bot/workers/<id>/slot_<n>/solve.py` (promoted to `solver/solve.py` after `VerifierGate` passes).
- If a tool error repeats, send one targeted steer with the exact failed command and the next verification check. If it fails again, stop and report the blocker.
- Do not send a one-word `continue` after a tool error. Name the next concrete action.

## Check Authentication & WAF

- For `CTF_AUTH` or `CTF_WAF_BLOCKED`, probe with `ctf doctor <URL> -w <WORKSPACE>` and refresh session credentials via `ctf pull <URL> -c <COOKIE|RAW_HTTP|FILE> -w <WORKSPACE>` (or `-t <TOKEN>`).
- Never print raw cookies, tokens, `CTF_MCP_TOKEN`, `CTF_MCP_SECRET`, vault files (`*.vault`), or `bridge.token` into logs, prompts, or notes.
- Worker `mcp_config.json` uses scoped `CTF_MCP_TOKEN` + `CTF_MCP_RUN_ID` only (never plaintext `CTF_MCP_SECRET`); if MCP auth fails with `ERR_UNAUTHORIZED`, restart via `ctf bot run` so the coordinator issues a fresh scoped token for the active `run_id`.
- For Cloudflare/Turnstile WAF challenges, start the Split-Plane browser bridge (`ctf bridge start --port 18765`) and verify the Chrome/Brave extension badge shows `ON`.

## Handle a Model Refusal

- State the authorized CTF scope and the real task truthfully (`truthful_quarantine` default; opt-in `strict_math_only`). Make at most one truthful clarification when a required fact was omitted.
- Do not rename files, alter URLs, or hide the goal to evade safety checks. If the model still refuses, stop and report the response.
- Never resume a refused session; start a fresh verified session seeded only with preflighted inputs and proven `ContextCheckpoint` / `stage_ledger.json` witnesses.
- Use `ctf-ask` with deterministic verification across all 21 `VerifierKind` modes (`ctf escalate preflight`, `ctf escalate plan <STAGES_JSON> [--out <FILE>]`, `ctf escalate verify <TASK_JSON> <CANDIDATE_JSON> [--policy ...] [--handoff-out ...] [--formal-workspace ...] [--workspace ...] [--challenge-dir ...]` or MCP `ctf_escalate_preflight`, `ctf_stage_plan`, `ctf_stage_verify`, `ctf_escalate_verify`) for verifiable component subproblems.

## Protect Local Data

- Rely on the encrypted `SecretStore` (`~/.config/ctf_toolkit/`) and workspace vault. Do not copy credentials or unverified secrets into `challenge/`, `script/`, or `writeup/`.
- Include target addresses only when the authorized task requires them.

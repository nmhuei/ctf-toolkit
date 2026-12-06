# Mathematical Review in a CTF

Use a specialist only for a formal subproblem that has exact inputs and an independent deterministic verifier.

## Isolation & Verification Boundary

Keep local analysis, file parsing, and `solver/solve.py` implementation in the main solver workflow. Escalate isolated math blockers only through [ctf-ask](../../ctf-ask/SKILL.md) using the native Rust v4 contract:

- Preflight workspaces with `ctf escalate preflight` or MCP `ctf_escalate_preflight` (`truthful_quarantine` default; opt-in `strict_math_only`).
- Plan multi-stage DAGs (`stages.json`) with `ctf escalate plan` or MCP `ctf_stage_plan`.
- Verify every returned candidate deterministically across the 15 `VerifierKind` modes with `ctf escalate verify`, MCP `ctf_stage_verify`, or MCP `ctf_escalate_verify`.

Never invoke unsandboxed or approval-bypassing runners. Never grant a specialist access to live targets, credentials, or the raw `challenge/` workspace.

## Write the Request

State truthfully that the task is an authorized CTF (`PolicyMode::TruthfulQuarantine` default). Name the exact mathematical subproblem (`VerifierKind`) and supply every domain, modulus, bit width, sign, byte order, and bound required by the 10-point Losslessness Checklist ([de-cyberization-guide.md](../../ctf-ask/references/de-cyberization-guide.md)).

Ask for:
- a derivation or reduction method;
- explicit assumptions and structured candidate values matching [handoff-schema.md](../../ctf-ask/references/handoff-schema.md);
- equations or witness checks that verify the result.

Do not request hidden reasoning. Never conceal or falsify scope to evade safety checks.

## Verify the Result & Handle Refusals

- Treat every returned answer as an unverified candidate. Check it locally with `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify` and validate the mapped result against all original `challenge/` samples. Never report solved from an explanation alone.
- On refusal or verification failure, never resume the refused or stalled thread. Capture the `TelemetryFeedback` residual, preserve proven witnesses in `stage_ledger.json` / `ContextCheckpoint`, repair the math model, and start a fresh verified session (or stop and report).

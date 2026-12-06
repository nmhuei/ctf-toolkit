# Mathematics-Only Handoff (`ctf-ask` Canonical Contract)

Cryptography escalations use the single canonical `schema_version: 2` flat `TaskManifest` contract defined in [handoff-schema.md](../../ctf-ask/references/handoff-schema.md) and verified natively by `crates/ctf-solver/src/escalate/mod.rs`. Do not wrap `TaskManifest` inside a nested `"task"` object or call legacy Python validators.

Build a math workspace only after local analysis has classified the primitive, derived exact equations from `challenge/`, and confirmed that the exported data determines the solution set.

## Quarantined Workspace Layout

```text
math_workspace/
├── TASK.md               # Problem statement, domains, bounds, conventions
├── task.json             # Flat TaskManifest (schema_version: 2; id/kind/spec at top level)
├── stages.json           # Optional multi-stage StagePlan DAG
└── data/                 # Optional UTF-8 numeric matrices, polynomials, or traces
```

Place only derived matrices, polynomials, moduli, bounds, and verification specs in `<MATH_WORKSPACE>`. Keep credentials, URLs, raw IPs, cookies, JWTs, flags, raw binaries, packet captures, and challenge source trees out of `<MATH_WORKSPACE>`. Write verified outputs (`VerifiedHandoff`, `stage_ledger.json`) **outside** `<MATH_WORKSPACE>`.

## Policy Modes (`PolicyMode`)

- **`truthful_quarantine` (default):** States authorized CTF scope truthfully while stripping operational clutter; permits AST-audited `python_recipe`, `local_command_witness`, and stage `exec_witness`.
- **`strict_math_only` (opt-in):** Enforces pure-math quarantine and rejects `python_recipe`, `local_command_witness`, `exec_witness`, `.py` files, and exploit prose.

Abstraction exists strictly for better mathematical reasoning and deterministic verification—never to conceal scope from safety checks.

## Canonical Flat `TaskManifest` Examples (`schema_version: 2`)

### Partial-Signature Leakage (HNP) -> `modular_linear`

Local analysis derives `r_i*d - s_i*delta_i == t_i (mod q)` with `|delta_i| < 2^k`. Encode as a flat `TaskManifest` with `kind: "modular_linear"`:

```json
{
  "schema_version": 2,
  "id": "hnp-nonce-recovery",
  "domain": "modular_linear",
  "mode": "candidate",
  "policy": "truthful_quarantine",
  "kind": "modular_linear",
  "description": "Recover scalar d and bounded nonce corrections delta_i satisfying A*x == b (mod q).",
  "spec": {
    "modulus": "115792089237316195423570985008687907852837564279074904382605163141518161494337",
    "matrix": [["r0", "-s0", "0"], ["r1", "0", "-s1"]],
    "rhs": ["t0", "t1"],
    "bounds": [
      {"min": "1", "max": "115792089237316195423570985008687907852837564279074904382605163141518161494336"},
      {"min": "-65535", "max": "65535"},
      {"min": "-65535", "max": "65535"}
    ]
  },
  "artifacts": ["TASK.md", "task.json"]
}
```

### Flattened Ring / Kernel Relation -> `lattice_cvp_svp` or `negacyclic_product`

For a lattice basis `B` with short vector bound `||v||_2^2 <= max_l2_sq`, encode a flat `TaskManifest` with `kind: "lattice_cvp_svp"`:

```json
{
  "schema_version": 2,
  "id": "ring-kernel-svp",
  "domain": "lattice_cvp_svp",
  "mode": "candidate",
  "policy": "truthful_quarantine",
  "kind": "lattice_cvp_svp",
  "description": "Find nonzero integer coefficients z such that v = z * B satisfies l2_sq <= 64.",
  "spec": {
    "basis": [[1, 0, 17], [0, 1, 23], [0, 0, 97]],
    "require_nonzero": true,
    "max_l2_sq": "64"
  },
  "artifacts": ["TASK.md", "task.json"]
}
```

For quotient-ring checks (`Z_q[x]/(x^n + 1)` or custom `quotient_poly`), use `negacyclic_product`. For discrete logs or RSA roots, use `modular_power_dlog` or `ecc_dlog`; for sparse polynomial systems, use `multivariate_modular_poly`; for CRC32/HMAC/SHA-256/BLAKE3 preimages or forward-model parity checks, use `checksum_preimage` or `forward_parity`. See all **21 `VerifierKind` schemas** in [handoff-schema.md](../../ctf-ask/references/handoff-schema.md).

## Native Rust Preflight, Planning & Verification

```bash
ctf escalate kinds
ctf escalate preflight /abs/path/to/math_workspace [--policy truthful_quarantine|strict_math_only]
ctf escalate plan /abs/path/to/stages.json [--out /abs/path/to/stage_plan.json]
ctf escalate verify /abs/path/to/task.json /abs/path/to/candidate.json \
  [--policy truthful_quarantine|strict_math_only] \
  [--handoff-out /abs/path/to/handoff.json] [--formal-workspace /abs/path/to/math_workspace] \
  [--workspace /abs/path/to/worker_dir] [--challenge-dir /abs/path/to/challenge]
```

Inside MCP-connected solver/bot sessions, call:
- `ctf_escalate_preflight` — policy and hygiene preflight before escalation.
- `ctf_stage_plan` — validate multi-stage `StagePlan` DAGs (`stages.json`).
- `ctf_stage_verify` — verify one stage witness (supports 1-call inline `task` upsert) and persist its `StageWitnessRecord` in `stage_ledger.json` and `ContextCheckpoint`.
- `ctf_escalate_verify` — verify any standalone `EscalateTask` candidate across all 21 `VerifierKind` variants.

## Before and After Escalation

1. Prepare flat `task.json` (and `stages.json` for multi-stage chains) before escalating, then run `ctf escalate preflight` / `ctf_escalate_preflight`.
2. Treat every returned answer as an unverified candidate until `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify` returns `verified: true` AND the mapped values reproduce every original observation in `challenge/`.
3. Treat `stages/*/witness.json` as cross-turn handoff state only: inline verified derived constants or recompute dynamically in standalone `solve.py`—never read `stages/` or `scratch/` at runtime because `VerifierGate` executes in an isolated copy of `challenge_dir`.
4. If verification fails, use the structured `TelemetryFeedback` (`turn`, `stage_id`, `failure_class`, `broken_invariant`, `observed_delta`, `suggested_adjustment`) to repair the model and start a fresh verified session rather than resuming a stalled or refused thread.

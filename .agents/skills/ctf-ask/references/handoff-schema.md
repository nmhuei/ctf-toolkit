# Canonical Escalation & Multi-Stage Handoff Contracts (`schema_version: 2`)

This document defines the single canonical JSON contract shared by `ctf escalate`, `ctf mcp`, `ctf-bot`, `ctf-ask`, and `ctf-crypto`. The native Rust implementation lives in `crates/ctf-solver/src/escalate/{mod.rs, manifest.rs, preflight.rs, bytes.rs, artifacts.rs, local_witness.rs}`.

## 1. Policy Modes (`PolicyMode`)

| Mode | Default | Behavior |
|---|---|---|
| `truthful_quarantine` | Yes | States authorized CTF scope truthfully while quarantining operational clutter (credentials, URLs, raw IPs, cookies, JWTs, flags, raw binaries, challenge source trees). Permits `python_recipe` AST-audited witnesses, `local_command_witness`, and stage `exec_witness`. |
| `strict_math_only` | Opt-in | Enforces a pure mathematical workspace with no exploit prose or `.py` files, and rejects `python_recipe`, `local_command_witness`, and stage `exec_witness`. |

Formal abstraction exists strictly for sharper reasoning and deterministic verification—never to conceal intent from safety checks.

## 2. Quarantined Formal Workspace

Place only UTF-8 formal artifacts inside `<MATH_WORKSPACE>`:

```text
math_workspace/
├── TASK.md
├── task.json          # Flat TaskManifest (schema_version: 2)
├── stages.json        # Optional StagePlan for multi-stage DAGs
└── data/*.json|csv    # Optional numeric matrices, polynomials, traces, or grammars
```

Preflight (`ctf escalate preflight <TARGET_PATH>` or MCP `ctf_escalate_preflight`) rejects symlinks, dotfiles, executables, archives, raw challenge files (`flag.txt`, `solve.py`, `metadata.json`, `Dockerfile`, etc.), PEM private keys, cookies/auth headers, JWT/API tokens, secret assignments, URLs, raw IPv4 addresses, and flag literals. Write verified outputs (`VerifiedHandoff`, `stage_ledger.json`) **outside** `<MATH_WORKSPACE>`.

## 3. Canonical `schema_version: 2` Envelope Objects

### `TaskManifest` (Flat — No Nested `task` Wrapper)

`TaskManifest` places `id`, `kind`, and `spec` directly at the top level (with optional `domain`, `mode`, `policy`, `contract`, `artifacts`, `description`):

```json
{
  "schema_version": 2,
  "id": "stage-1-linear",
  "domain": "modular_linear",
  "mode": "candidate",
  "policy": "truthful_quarantine",
  "kind": "modular_linear",
  "description": "Recover bounded vector x satisfying A*x == b (mod q).",
  "spec": {
    "modulus": "1000000007",
    "matrix": [["3", "5"], ["2", "7"]],
    "rhs": ["29", "34"],
    "bounds": [{"min": "0", "max": "100"}, {"min": "0", "max": "100"}]
  },
  "artifacts": ["TASK.md", "task.json"]
}
```

Big integers may be encoded as JSON integers or decimal/`0x`/`0b` strings (up to 65,536 bits or 20,000 decimal digits).

### `StagePlan` & `StageNode` (`stages.json` / `stage_plan.json`)

Validated and topologically ordered by `ctf escalate plan <STAGES_JSON> [--out <FILE>]` or MCP `ctf_stage_plan`. Dependencies must form a DAG, and every `consumes` variable must be listed in `produces` or `shared_vars` of an ancestor stage (`exports` is accepted only as a compatibility alias for `produces`).

```json
{
  "schema_version": 2,
  "plan_id": "rsa-partial-factor-chain",
  "policy": "truthful_quarantine",
  "stages": [
    {
      "stage_id": "s1_factor",
      "label": "Factor modulus N",
      "depends_on": [],
      "shared_vars": ["p", "q"],
      "produces": ["p", "q"],
      "task": {
        "id": "s1_factor",
        "kind": "partial_factor",
        "policy": "truthful_quarantine",
        "spec": {"n": "3233", "require_complete": true, "require_prime_check": true}
      }
    },
    {
      "stage_id": "s2_root",
      "label": "Recover e-th root mod N",
      "depends_on": ["s1_factor"],
      "shared_vars": ["m"],
      "consumes": ["p", "q"],
      "produces": ["m"],
      "exec_witness": {
        "runner": "python3",
        "harness_relpath": "scratch/check_root.py",
        "timeout_secs": 10,
        "expected_exit_code": 0
      },
      "task": {
        "id": "s2_root",
        "kind": "modular_power_dlog",
        "policy": "truthful_quarantine",
        "spec": {"modulus": "3233", "e": "17", "c": "2790"}
      }
    }
  ]
}
```

Optional `StageNode` fields: `label`, `depends_on`, `shared_vars`, `produces` (alias `exports`), `consumes`, `artifact_blake3`, `exec_witness` (`LocalExecExpectation`), `isolated_dispatch` (`bool`).

### `StageWitnessRecord` (Flat — Cross-Turn Handoff Only)

Produced by `ctf_stage_verify` and persisted in `.ctf-bot/workers/<id>/slot_<n>/` (`stage_ledger.json`, `stages/<stage_id>/witness.json`, and `checkpoint.json`) so retries and sibling slots reuse proven intermediate values. **Never read `stages/*/witness.json` or `scratch/` at runtime inside `solve.py`**, because `VerifierGate` executes `solve.py` inside an isolated copy of `challenge_dir`; inline verified derived constants or recompute dynamically.

```json
{
  "stage_id": "s1_factor",
  "plan_id": "rsa-partial-factor-chain",
  "task_id": "s1_factor",
  "kind": "partial_factor",
  "policy": "truthful_quarantine",
  "verified": true,
  "checked_constraints": 2,
  "reason": "complete factorization verified",
  "witness_blake3": "<64-hex>",
  "witness": {"factors": ["61", "53"]},
  "metrics": {"distinct_factors": "2", "product": "3233"},
  "verified_at_unix": 1764920000
}
```

For `local_command_witness`, `exec_receipt` (`ExecutionWitnessReceipt`) records `runner`, `harness_relpath`, `harness_blake3`, `stdout_blake3`, `sandbox_backend`, `exit_code`, optional `duration_ms`, `artifact_digests`, and `observed_summary`.

### `VerifiedHandoff` (`--handoff-out <PATH>`)

Written atomically outside `<MATH_WORKSPACE>` only when `verdict.verified == true`:

```json
{
  "schema_version": 2,
  "verified": true,
  "policy": "truthful_quarantine",
  "workspace_digest": "sha256:<64-hex>",
  "artifacts": {"TASK.md": "sha256:<64-hex>", "task.json": "sha256:<64-hex>"},
  "stage_id": "stage-1-linear",
  "verdict": {
    "verified": true,
    "kind": "modular_linear",
    "policy": "truthful_quarantine",
    "reason": "all modular linear equations satisfied",
    "checked_constraints": 2,
    "metrics": {"equations": "2", "modulus": "1000000007"}
  },
  "witness_blake3": "<64-hex>",
  "witness": {"x": ["3", "4"]},
  "created_at_unix": 1764920000
}
```

### `TelemetryFeedback`

Emitted when verification or preflight fails so the caller repairs the exact broken invariant before retrying:

```json
{
  "schema_version": 2,
  "turn": 1,
  "stage_id": "s1_factor",
  "failure_class": "constraint_mismatch",
  "broken_invariant": "factor at index 0 does not divide N",
  "observed_delta": "checked_constraints=0",
  "suggested_adjustment": "Inspect checked_constraints=0 and reconcile the mathematical model with `factor at index 0 does not divide N`."
}
```

`FailureClass` variants: `schema_invalid`, `preflight_rejected`, `constraint_mismatch`, `bounds_violation`, `dependency_unverified`, `unverified_execution`, `timeout`, `refusal`.

## 4. All 21 Built-In `VerifierKind` Specifications

All 21 variants live in `crates/ctf-solver/src/escalate/mod.rs` and are discoverable via `ctf escalate kinds` or MCP resource `ctf://escalate/kinds`. Optional coordinate bounds (`min`, `max`, or per-variable `bounds: [{"min": ..., "max": ...}]`) apply where noted.

| # | `VerifierKind` | `spec` Fields | `candidate` Shape | Verification Condition |
|---|---|---|---|---|
| 1 | `modular_linear` | `modulus`\|`moduli`, `matrix`, `rhs`, optional `bounds`, `residual_max_linf`, `residual_max_l2_sq` | `{"x": [...]}` (or array) | `(A * x - b) mod q == 0` (or within residual bounds) plus variable bounds |
| 2 | `integer_linear` | `eq_matrix`+`eq_rhs` and/or `ineq_matrix`+`ineq_rhs`, optional `min`, `max`, `bounds` | `{"x": [...]}` (or array) | Exact `A*x == b` and `C*x <= d`, plus bounds |
| 3 | `xor_system` | `matrix` (bit rows, bitstrings, or `0x` hex), `rhs`, optional `cols`, `require_nonzero` | `{"x": [...]}` (bits, bitstring, or `0x` hex) | Every GF(2) row parity equals `rhs[i]` |
| 4 | `boolean_cnf` | `clauses` (DIMACS 1-based signed literals), optional `num_vars` | `{"assignment": ...}` or `{"model": ...}` | Every clause has at least one true literal |
| 5 | `negacyclic_product` | `modulus`, `a`, `b`, optional `ring` (`negacyclic`\|`cyclic`), `quotient_poly`, `max_linf`, `max_l2_sq`, `residual_max_*` | `{"x": [...]}` (or array) | Quotient-ring product `a * x == b (mod modulus)` within norm/residual bounds |
| 6 | `finite_state_trace` | `start`, `accepting`, `transitions` (`{from, symbol, to, output?}`), optional `max_steps`, `expected_output` | `{"inputs": [...]}` (aliases `symbols`, `trace`) | Valid transition path reaches an accepting state with matching outputs |
| 7 | `univariate_modular_root` | `modulus`, ascending `coeffs` (`[c0, c1, ...]`), optional `allow_nontrivial_gcd`, `min`, `max` | `{"x": ...}` (or scalar) | `f(x) == 0 (mod N)` or nontrivial `1 < gcd(f(x), N) < N` |
| 8 | `partial_factor` | `n` (alias `modulus`), optional `require_complete`, `require_prime_check`, `min_nontrivial_factors` | `{"factors": [p, ...]}` or `[{"prime": p, "exp": e}]` | Nontrivial factors divide `N` with valid multiplicity/primality; product `== N` if complete |
| 9 | `recurrence_trace` | `kind` (`lcg`\|`lfsr`\|`mt19937`\|`xorshift32`\|`xorshift64`\|`xorshift128plus`), `outputs`, generator params | `{"seed": ...}` / `{"state": ...}` (optional `modulus`, `a`, `c`, `taps`, `index`) | Generator reproduces every observed output in `outputs` |
| 10 | `bitvector_system` | `width` (`1..=256`), `constraints` (`[{op, lhs, rhs}]` JSON AST) | `{"vars": {"x0": ...}}` (int or `0x` hex) | Every fixed-width bit-vector constraint evaluates true |
| 11 | `lattice_cvp_svp` | `basis` (2D integer matrix), optional `target`, `weights`, `max_l2_sq`, `max_linf`, `require_nonzero`, `bounds` | `{"coeffs": [...]}` (alias `z`), optional `vector` | `v = z * B` satisfies norm, nonzero, and coordinate bounds |
| 12 | `ecc_dlog` | Prime `p`, `a`, `b`, `g` (`[x,y]`\|`null`), `q` (`[x,y]`\|`null`), optional `allow_zero_scalar`, `min`, `max` | `{"k": ...}` (or scalar) | Non-singular Short Weierstrass curve and `[k]G == Q` |
| 13 | `modular_power_dlog` | `modulus`, `g`\|`bases`\|`e`, `h`\|`c`, optional `require_nonzero_exponent`, `min`, `max` | `{"x": ...}` (aliases `k`, `m`, `exponents`) | `g^x == h`, `prod(g_i^x_i) == h`, or `x^e == c (mod N)` |
| 14 | `multivariate_modular_poly` | Optional `modulus` or `exact_integer`, `vars`, sparse `terms` or `polynomials`, `rhs`, `allow_nontrivial_gcd`, `bounds` | `{"x": [...]}` or `{"vars": {...}}` | Every sparse polynomial matches `rhs` (mod N or exact integer) |
| 15 | `python_recipe` | Optional `allowed_imports`, `entrypoint`, `test_vectors: [{args\|input, kwargs?, expected}]` | `{"code": "..."}` (or string) | Allowed under `truthful_quarantine` only; strict AST allowlist + optional sandboxed vector run |
| 16 | `byte_constraint` | `min_len`, `max_len`, `exact_len`, `align`, `allowed_bytes`, `allowed_ranges`, `forbidden_bytes`, `required_subsequences`, `forbidden_subsequences`, `fields`, `expected_blake3`, `expected_sha256` | `{"hex": ...}` or `{"bytes": [...]}` (optional `claimed_blake3`, `claimed_sha256`) | Candidate bytes satisfy every length, alignment, alphabet, subsequence, struct-field, and digest rule (<= 64 KiB) |
| 17 | `forward_parity` | `probes: [{input_hex, oracle_output_hex}]`, optional `min_probes` (default 2), `require_high_bit_probe`, `require_inverse_roundtrip`, `artifact_blake3` | `{"probes": [{input_hex, model_output_hex, inverse_hex?}], "artifact_blake3"?: ...}` | Non-degenerate synthetic probes match `oracle_output_hex` byte-for-byte (plus inverse round-trip when required) |
| 18 | `checksum_preimage` | `algo` (`crc32_ieee`\|`crc32_custom`\|`adler32`\|`sha256`\|`blake3`\|`hmac_sha256`), `target_hex` or `entries`, optional `endian`, `prefix_hex`, `suffix_hex`, `key_hex`, `prefix_match`, length/alphabet bounds | `{"preimage_hex": ...}` or `{"preimages_hex": [...]}` | Every preimage satisfies bounds and hashes to `target_hex` |
| 19 | `permutation_inverse` | Full mode: `n?`, `forward`, optional `inverse`, `forbid_fixed_points`; Sparse mode: `sample_pairs: [[x,y]]`, `n?` | Full: `{"inverse": [...]}` (optional `forward`); Sparse: `{"inverse_pairs": [[y,x]]}` | Bijection over `0..n` with `inverse[forward[i]] == i` (or consistent sparse inverse pairs) |
| 20 | `span_reassembly` | `mode: "carve_map"` (`container_size`, `forbid_overlap`, `verify_png_crc32`, `expected_magic_hex`, `expected_trailer_hex`, `require_zero_trailing_gap`) OR `mode: "stream_reassembly"` (`expected_reassembled_len`, `expected_magic_prefix_hex`, `expected_blake3`, `expected_sha256`, `require_contiguous_seq`) | `carve_map`: `{"spans": [{id?, parent_id?, offset, length, chunk_type?, chunk_data_hex?, chunk_crc32?}]}`; `stream_reassembly`: `{"segments": [{seq?, ts_us?, len?, retransmit?, payload_hex?}], "payload_hex"?: ...}` | Spans stay inside container/parent with optional PNG CRC32 & zero gap; stream segments reassemble monotonically with matching length/magic/digest |
| 21 | `local_command_witness` | `runner` (`python3`\|`node`), `harness_relpath` (under `scratch/` or `stages/`), optional `harness_kind`, `timeout_secs` (1..=20), `expected_harness_blake3`, `assertions: [{path, op, value?}]` (`eq`, `ne`, `contains`, `not_contains`, `regex`, `in`, `non_empty`, `len_ge`, `gt`, `lt`, `has_key`) | `{"harness_relpath"?: ..., "harness_blake3"?: ...}` (executed live via `verify_task_in_workspace`) | Allowed under `truthful_quarantine` only; executes offline inside read-only sandbox, enforces anti-tautology (`baseline.*` + `candidate.*`/`exports.*`, or `python_codec` with `tampered_valid == false`), and asserts every JSON path |

## 5. CLI & MCP Invocation Reference

```bash
ctf escalate kinds
ctf escalate preflight <TARGET_PATH> [--policy truthful_quarantine|strict_math_only]
ctf escalate plan <STAGES_JSON> [--out <FILE>]
ctf escalate verify <TASK_JSON> <CANDIDATE_JSON> \
  [--policy truthful_quarantine|strict_math_only] \
  [--handoff-out <PATH>] [--formal-workspace <DIR>] \
  [--workspace <DIR>] [--challenge-dir <DIR>]
```

MCP equivalents in `ctf mcp`:
- `ctf_escalate_preflight` — reject-only policy and hygiene preflight on a task manifest or stage plan.
- `ctf_stage_plan` — validate and persist a multi-stage `StagePlan` DAG (`stages.json`) or inspect statuses.
- `ctf_stage_verify` — verify one stage candidate (including 1-call inline `task` upsert and sandboxed `local_command_witness`) and persist `StageWitnessRecord`.
- `ctf_escalate_verify` — verify one standalone `EscalateTask` and candidate across all 21 `VerifierKind` variants.
- Resource `ctf://escalate/kinds` — compact catalog of all 21 verifier kinds.

A verified formal witness proves only the modeled constraint. Always validate mapped outputs against original challenge artifacts in `challenge/` before submitting a flag.

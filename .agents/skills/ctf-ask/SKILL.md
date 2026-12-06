---
name: ctf-ask
description: Use when an authorized CTF task is blocked on a hard, self-contained mathematical or verifiable component subproblem (modular/integer systems, lattices, SAT/SMT, recurrences, forward parity, checksums, permutations, span reassembly, byte constraints, or sandboxed differential harnesses) that has a deterministic local verifier.
---

# Formal Escalation & Stage Verification (`ctf-ask`)

Escalate a subproblem **only** when ALL 4 conditions hold:
1. Event and target are user-authorized.
2. Inputs, domains, widths, signs, byte order, moduli, and bounds are exact.
3. A deterministic local verifier checks every returned candidate.
4. Direct local solving is insufficient or benefits from a multi-stage verified DAG.

Keep raw file parsing, live remote I/O, and final solver integration in the main solver.

## Model Formulation (All 21 `VerifierKind` Modes)

State the exact relation—never just an algorithm name:

| Problem Family | `VerifierKind` | Required Spec | Local Verifier Check |
|---|---|---|---|
| Univariate small root (Coppersmith) | `univariate_modular_root` | `modulus`, ascending `coeffs`, bounds, `allow_nontrivial_gcd` | `f(x) == 0 (mod N)` or `1 < gcd(f(x), N) < N` |
| Multivariate modular/integer poly | `multivariate_modular_poly` | `modulus` or `exact_integer`, `vars`, sparse `terms`/`polynomials`, `rhs`, bounds | Every polynomial matches `rhs` (or nontrivial gcd) |
| Partial or complete factorization | `partial_factor` | `n`, `require_complete`, `require_prime_check`, `min_nontrivial_factors` | Factors divide `N` and pass multiplicity/primality checks |
| Modular power / DH / RSA root | `modular_power_dlog` | `modulus`, target `h`/`c`, and `g`, `bases`, or `e`, bounds | `g^x == h`, `prod(g_i^x_i) == h`, or `x^e == c (mod N)` |
| Bounded modular / integer linear | `modular_linear`, `integer_linear` | `matrix`+`rhs`+`modulus`/`moduli`, or `eq_*`/`ineq_*`, bounds | Every congruence, equality, inequality, residual, and bound holds |
| Lattice SVP / CVP | `lattice_cvp_svp` | `basis`, optional `target`, `weights`, `max_l2_sq`, `max_linf`, bounds | `v = z * B` satisfies norm, nonzero, and coordinate bounds |
| Ring / negacyclic product | `negacyclic_product` | `modulus`, `a`, `b`, `ring` or `quotient_poly`, norm/residual bounds | Quotient-ring product equals `b (mod q)` within bounds |
| GF(2) XOR / Boolean SAT | `xor_system`, `boolean_cnf` | GF(2) `matrix`+`rhs`, or DIMACS `clauses` | Every parity equation or CNF clause holds |
| Finite-state / PRNG / LFSR trace | `finite_state_trace`, `recurrence_trace` | Automaton transitions or `lcg`/`lfsr`/`mt19937`/`xorshift*` params + `outputs` | Recompute every transition or observed output from state/seed |
| Bit-vector / ECC / AST Recipe | `bitvector_system`, `ecc_dlog`, `python_recipe` | Width (`1..=256`) + AST `constraints`, Short Weierstrass `(p,a,b,g,q)`, or AST allowlist + `test_vectors` | Fixed-width AST evaluation, `[k]G == Q`, or strict Python AST audit |
| Byte / shellcode / format rules | `byte_constraint` | Length/alignment, allowed/forbidden bytes & subsequences, struct `fields`, digests | Exact byte compliance and BLAKE3/SHA-256 verification (<= 64 KiB) |
| Forward-model parity gate | `forward_parity` | Synthetic `probes: [{input_hex, oracle_output_hex}]`, `min_probes`, `require_high_bit_probe`, `require_inverse_roundtrip` | Model matches oracle byte-for-byte on non-degenerate probes (+ inverse round-trip) |
| Checksum / MAC / digest preimage | `checksum_preimage` | `algo` (`crc32_ieee`/`crc32_custom`/`adler32`/`sha256`/`blake3`/`hmac_sha256`), `target_hex`/`entries`, prefix/suffix/bounds | Every preimage matches length/alphabet bounds and target checksum/MAC |
| Bijection / pixel / S-box inverse | `permutation_inverse` | Full `forward`+`n` or sparse `sample_pairs` | Bijection over `0..n` with `inverse[forward[i]] == i` (or sparse pairs) |
| Container carving / PCAP stream | `span_reassembly` | `mode: carve_map` (container/spans/PNG CRC32) or `mode: stream_reassembly` (TCP seq/ts/magic/digest) | Containment, overlap, PNG CRC32, trailing gap, or monotonic stream reassembly |
| Offline differential harness | `local_command_witness` | `runner` (`python3`\|`node`), `harness_relpath` (`scratch/`\|`stages/`), `assertions` with anti-tautology (`baseline.*` + `candidate.*`/`exports.*`) | Sandboxed offline execution + JSON path assertions (`truthful_quarantine` only) |

Quarantine operational clutter before escalating: neutralize URLs, raw IPv4 addresses (`host_a`/`host_b`), HTTP cookies/auth headers, JWTs/API keys, flags, and raw binaries. Preserve every constraint that affects the solution set.

## Native Rust CLI & MCP Surface

The canonical verification engine lives in `crates/ctf-solver/src/escalate/mod.rs` (21 built-in `VerifierKind` variants, also exposed via MCP resource `ctf://escalate/kinds`).

### CLI Subcommands (`ctf escalate`)

```bash
ctf escalate kinds
ctf escalate preflight <TARGET_PATH> [--policy truthful_quarantine|strict_math_only]
ctf escalate plan <STAGES_JSON> [--out <FILE>]
ctf escalate verify <TASK_JSON> <CANDIDATE_JSON> \
  [--policy truthful_quarantine|strict_math_only] \
  [--handoff-out <PATH>] [--formal-workspace <DIR>] \
  [--workspace <DIR>] [--challenge-dir <DIR>]
```

### MCP Tools (`ctf mcp`)

| MCP Tool | Purpose |
|---|---|
| `ctf_escalate_preflight` | Reject-only policy and quarantine preflight on a formal workspace, flat `TaskManifest`, or `StagePlan` |
| `ctf_stage_plan` | Validate and persist a multi-stage DAG (`stages.json` / `StagePlan`) and topological order |
| `ctf_stage_verify` | Deterministically verify one stage candidate (including 1-call inline `task` upsert) and record `StageWitnessRecord` |
| `ctf_escalate_verify` | Deterministically verify a standalone `EscalateTask` candidate across all 21 `VerifierKind` modes |

- **Policies (`PolicyMode`)**: `truthful_quarantine` (default) or opt-in `strict_math_only` (rejects exploit prose, `.py` files, `python_recipe`, `local_command_witness`, and stage `exec_witness`).

## Multi-Stage Workflow & `ctf-bot` Persistence

For chained primitives or shared-unknown systems, apply the DAG, Factor-Graph, Primal-Graph, and 10-point Losslessness Checklist in [references/de-cyberization-guide.md](references/de-cyberization-guide.md):

1. Decompose dependencies into an acyclic `StagePlan` (`stages.json` -> `stage_plan.json`) using `label`, `shared_vars`, `produces`, `consumes`, and optional `exec_witness` via `ctf escalate plan` or `ctf_stage_plan`.
2. Run `ctf escalate preflight` / `ctf_escalate_preflight` on each escalated workspace or manifest before external consultation.
3. Verify every returned stage candidate immediately with `ctf escalate verify` or `ctf_stage_verify`.
4. Verified witnesses persist as `StageWitnessRecord` in `stage_ledger.json`, `stages/<stage_id>/witness.json`, and `ContextCheckpoint` (`.ctf-bot/workers/<id>/slot_<n>/checkpoint.json`) for **cross-turn handoff only**.
5. Check every verified witness against original challenge observations, then write standalone `solve.py` (`solver/solve.py` for workspace runs, or slot `solve.py` for `ctf-bot`) that inlines derived constants or recomputes dynamically—**never read `stages/` or `scratch/` at runtime**, because `VerifierGate` runs in an isolated copy of `challenge_dir`.

If verification fails, use the returned `TelemetryFeedback` (`turn`, `stage_id`, `failure_class`, `broken_invariant`, `observed_delta`, `suggested_adjustment`) to repair the model and retry at most once on an unchanged valid instance.

## Truthful-Scope & Refusal Policy

- Formal abstraction exists strictly for sharper reasoning and deterministic verification—never for concealing intent from safeguards.
- Default to `truthful_quarantine`: state authorized CTF scope truthfully while quarantining operational clutter. Use `strict_math_only` only when an opt-in pure-math boundary is required.
- If preflight rejects a truthful handoff, stop and report the findings; never weaken validation rules.
- On any model refusal or stalled thread, **never resume the refused session**. Start a fresh verified session seeded only with preflighted artifacts and verified `ContextCheckpoint` facts, make at most one truthful clarification, or stop and report.

## References
- [references/escalation-triggers.md](references/escalation-triggers.md) — escalation decision tree and retry limits
- [references/handoff-schema.md](references/handoff-schema.md) — canonical `schema_version: 2` flat contracts and all 21 `VerifierKind` schemas
- [references/de-cyberization-guide.md](references/de-cyberization-guide.md) — all-10-category abstraction dictionary, preflight quarantine rules, DAG/Factor/Primal graphs, and losslessness checklist

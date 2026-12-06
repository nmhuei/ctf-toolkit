---
name: ctf-crypto
description: Use when solving an authorized CTF cryptography challenge requiring structured primitive classification, exact algebraic/lattice modeling, and deterministic local verification.
---

# CTF Cryptography Workflow

Use local evidence first, derive exact equations from source, and verify every candidate against all original samples.

## 7-Step Local-First Loop

1. Keep `challenge/` read-only; inspect parameters, oracle rules, and flag format.
2. Classify the primitive (see [references/attack-router.md](references/attack-router.md)).
3. Run the cheapest falsification checks first (gcds, small roots, ECB/nonce reuse, subgroup order, low entropy).
4. Write the exact equations from source—preserve bit widths, signedness, byte order, modulus, padding, and bounds.
5. For lattice/LWE/CVP/SVP tasks, follow the 6-stage pipeline in [references/orchestration.md](references/orchestration.md#lattice-and-post-quantum-branch) (singularity audit -> separate vars -> linearize -> `LLL -> Babai/CVP -> BKZ` -> norm/sample check). For multi-stage chains, record the dependency DAG in `stages.json` and validate it via `ctf escalate plan` or MCP `ctf_stage_plan`.
6. Implement a standalone reproducible solver in `solver/solve.py`, audit it via `ctf_verify_solver` (static AST audit), and verify every math witness with `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify` against all original samples.
7. Escalate through [ctf-ask](../ctf-ask/SKILL.md) **only** if a complete, verifiable math blocker remains (hard Diophantine/lattice/SMT/algebraic reduction).

## Exact Modeling Rules (15 `VerifierKind` Modes)

All 15 deterministic verifiers (`ctf escalate kinds`) live in `crates/ctf-solver/src/escalate/mod.rs`:

- **Coppersmith vs Partial Factor vs Modular Powers:**
  - `univariate_modular_root`: `f(x) == 0 (mod N)` or nontrivial `gcd(f(x), N)`.
  - `multivariate_modular_poly`: sparse multivariate modular polynomial systems `f_i(x) == rhs_i (mod N)`.
  - `partial_factor`: divisibility `p | N` (`require_complete`, `require_prime_check`)—never conflate with roots `mod N`.
  - `modular_power_dlog`: `g^x == h (mod N)`, multi-base `prod(g_i^x_i) == h (mod N)`, or RSA/modular roots `x^e == c (mod N)`.
- **Lattices & Linear Algebra:** Specify matrix dimensions, row/col convention, scaling/centering, target norm, and bounds (`lattice_cvp_svp`, `modular_linear`, `integer_linear`, `negacyclic_product`).
- **PRNG & State Machines:** Specify exact transition `F`, output projection/truncation `G`, and bit width; verify all observed outputs (`recurrence_trace`, `finite_state_trace`).
- **ECC, GF(2), SAT, Bitvectors & Recipes:** Use `ecc_dlog`, `xor_system`, `boolean_cnf`, `bitvector_system`, or AST-audited `python_recipe` (allowed under `truthful_quarantine`; disallowed under `strict_math_only`). Map multi-stage dependencies via DAG / Factor / Primal graphs ([de-cyberization-guide.md](../ctf-ask/references/de-cyberization-guide.md)).

## Verification, Submission & Safety

- Never report solved from an explanation alone—run `solver/solve.py`, pass static AST audit (`ctf_verify_solver`), let `ctf-bot` run its isolated-dir `VerifierGate` when orchestrated, verify math witnesses via `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify`, confirm all original samples, and submit one flag at a time via `ctf submit <CHALLENGE> '<FLAG>' [--flag-format <FMT>] -w <WORKSPACE>`.
- Use the single canonical [ctf-ask](../ctf-ask/SKILL.md) contract (`ctf escalate {preflight, plan, verify, kinds}` and `ctf_escalate_preflight`, `ctf_stage_plan`, `ctf_stage_verify`, `ctf_escalate_verify`). Never invoke unsandboxed or approval-bypassing runners.
- Default to `PolicyMode::TruthfulQuarantine` (opt-in `strict_math_only` only when pure-math quarantine is needed). State authorized CTF scope truthfully—never disguise goals to evade safety checks. On refusal or stall, always start a fresh verified session.

## References
- [references/attack-router.md](references/attack-router.md) — 10-family cheap-falsification router
- [references/orchestration.md](references/orchestration.md) — v4 solve loop, multi-stage DAGs & 6-stage lattice pipeline
- [references/mathematical-handoff.md](references/mathematical-handoff.md) — canonical `schema_version: 2` math handoff & verification
- [references/expert-prompts.md](references/expert-prompts.md) — specialist prompt and verification rules

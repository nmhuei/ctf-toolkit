# Solve Orchestration (Rust v4)

## The Common Loop

1. Work inside the challenge workspace: keep `challenge/` read-only, place probes and analysis notes in `script/`, and put the final standalone solver in `solver/solve.py`.
2. Establish a baseline: run the supplied program locally, parse every output, identify binary and text encodings, and collect deterministic samples where permitted.
3. Name the primitive and state exactly what should be secret, random, bounded, or authenticated.
4. Compare the implementation with the standard primitive. The intended opening is usually a parameter weakness, state reuse, a missing check, a side channel, a linear relation, or an algebraic degeneracy.
5. Write the smallest probe in `script/` that tests that opening with deterministic inputs and outputs.
6. If the opening survives, derive the full equations and map multi-stage dependencies in `stages.json` (`StagePlan`, validated via `ctf escalate plan` or MCP `ctf_stage_plan`). If it fails, record the disproved hypothesis (`ctf_record_hypothesis` or `script/analysis.md`) and return to classification.
7. Verify every intermediate stage witness via `ctf escalate verify` / `ctf_stage_verify` / `ctf_escalate_verify` (persisted in `stage_ledger.json` and `ContextCheckpoint`) and confirm all original samples in `challenge/`. For a remote oracle, predict at least one unused observation when safe and permitted.
8. Finalize `solver/solve.py`, pass static AST audit (`ctf_verify_solver`) and isolated local verification (`ctf-bot` executes `VerifierGate` post-turn), record the 4-part trail in `writeup/README.md`, and submit each verified flag promptly via `ctf submit <CHALLENGE> '<FLAG>' [--flag-format <FMT>] -w <WORKSPACE>`.

## Evidence That Must Survive Each Stage

| Stage | Required Evidence |
| --- | --- |
| Classification | Primitive family and observable facts supporting it |
| Weakness | Minimal calculation, counterexample, or source-level condition |
| Model | Variables, domains, equations, modulus/ring, bounds, conventions, and `stages.json` DAG when chained |
| Solve | Deterministic `solver/solve.py` passing `ctf_verify_solver` and its versioned inputs |
| Verification | Verified `StageWitnessRecord` / `EscalateVerdict` results and checks against every original sample |

## Technique Selection

Prefer the lowest-cost proof of the weakness. Factor and check gcds before Coppersmith; check nonce reuse before lattice reduction; test algebraic cancellation before brute force; test whether data is merely encoded before treating it as cryptography.

When a route fails, diagnose the model before changing algorithms: endianness, sign convention, coefficient centering, wrong modulus, row/column orientation, missing samples, or a mistaken primitive are more common than a genuinely hard instance.

## Lattice and post-quantum branch

This branch applies to partial nonce leakage, noisy modular equations, truncated state, small/sparse secrets, subset sum, LWE, Ring-LWE, Module-LWE, or hidden-subspace instances.

1. **Singularity audit.** Identify the nonstandard feature first: zero/noisy samples, biased or repeated nonce, small coefficients, fixed Hamming weight, subfield collapse, or mismatched moduli.
2. **Separate variables.** Partition public values, ephemeral values, and target variables. Remove ephemeral variables by subtraction, division in the appropriate field, or a shared invariant where justified.
3. **Linearize and reduce dimension.** Convert nonlinear relations to a kernel, eliminate dependent coordinates, flatten polynomial rings to coefficient vectors, and use a metric matching the error distribution.
4. **Budget the reduction.** Use LLL first. Try scaling, centering, and Babai/CVP before BKZ. If the reduced dimension is still too large for the available budget, return to the algebraic reduction rather than launching an unbounded BKZ job.
5. **Validate a vector.** Check every bound, norm, congruence, polynomial identity (`lattice_cvp_svp`, `negacyclic_product`, `modular_linear`, `integer_linear`), and original sample. A short vector alone is not evidence of the target.
6. **Finish ambiguity.** Resolve signs, rotations, roots, carries, or a small remaining search only after the mathematical constraints narrow it to a bounded set.

Typical lattice failures are wrong scaling, coefficients left in `[0,q)` rather than centered form, transposed bases, too few equations, an error bound that is too large, or a problem that was actually ordinary linear algebra/CRT/encoding.

## When to Escalate via `ctf-ask`

Escalate only after local work produces a complete, preflighted formal task (`ctf escalate preflight` / `ctf_escalate_preflight`) with a deterministic verifier among the 15 `VerifierKind` modes and one of these remains:

- a difficult Diophantine or univariate/multivariate modular polynomial system (`univariate_modular_root`, `multivariate_modular_poly`, `modular_power_dlog`);
- an integer kernel, structured lattice, CVP/SVP, or parameterized BKZ design (`lattice_cvp_svp`, `negacyclic_product`, `modular_linear`, `integer_linear`);
- a proof that an algebraic reduction is valid (`partial_factor`, `ecc_dlog`, `recurrence_trace`);
- a constrained bit-vector/SAT/automaton formulation whose correctness needs review (`bitvector_system`, `boolean_cnf`, `xor_system`, `finite_state_trace`).

Do not escalate for primitive identification, artifact parsing, source review, raw oracle interaction, flag recovery, or routine coding. Those belong to the local solve loop.

## Result Review & Fresh-Session Recovery

Treat every returned candidate and derivation as a hypothesis. Verify it immediately via `ctf escalate verify`, `ctf_stage_verify`, or `ctf_escalate_verify`, then rebuild and check the mapped values against the original `challenge/` data.

If a check fails, stalls, or triggers a model refusal:
- Never resume a refused or stalled reasoning thread.
- Record the exact `TelemetryFeedback` residual and verified stage witnesses (`stage_ledger.json`, `.ctf-bot/workers/<id>/slot_<n>/checkpoint.json`).
- Repair the mathematical model, re-run `ctf escalate preflight`, and start a **fresh verified session** (at most one retry on an unchanged valid instance).

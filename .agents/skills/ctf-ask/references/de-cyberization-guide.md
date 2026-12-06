# Formal Abstraction & Stage Formalizer Guide (All 10 CTF Categories)

## Goal & Truthful-Scope Boundary

Translate a challenge roadblock into the smallest **lossless formal subproblem** backed by a deterministic local verifier.

- **Truthful-scope rule**: Formal abstraction exists strictly for sharper reasoning and deterministic verification—never to conceal intent from safety checks.
- **Default policy (`truthful_quarantine`)**: State authorized CTF scope truthfully while quarantining operational clutter (credentials, URLs, raw IPs, cookies, JWTs, flags, raw binaries, challenge source trees).
- **Opt-in pure-math policy (`strict_math_only`)**: Rejects exploit prose, `.py` files, `python_recipe`, `local_command_witness`, and stage `exec_witness`.

A good abstraction removes operational noise while preserving every invariant that determines the solution set.

## All-10-Category Abstraction Dictionary

| Category | Roadblock Shape | Formal `VerifierKind`(s) | Preserve Exactly |
|---|---|---|---|
| **Crypto** | RSA/ECC/lattice/ring/PRNG/XOR/hash equations | `partial_factor`, `modular_linear`, `lattice_cvp_svp`, `negacyclic_product`, `ecc_dlog`, `modular_power_dlog`, `multivariate_modular_poly`, `recurrence_trace`, `xor_system`, `checksum_preimage` | Moduli, bit-widths, signedness, polynomial quotient, coefficient/byte order, exact norm/coordinate bounds |
| **Web / Hybrid** | Sanitizer/parser divergence, proxy/origin normalization, signed cookie/CRC32/HMAC codec | `local_command_witness`, `checksum_preimage`, `byte_constraint`, `forward_parity`, `xor_system` | Exact baseline-vs-candidate DOM/parser outputs, header precedence, cookie flags, codec framing; neutralize URLs/IPs/cookies/JWTs |
| **Pwn / Constrained-Asm** | Byte-allowlist shellcode, fixed-width register/offset arithmetic, seccomp syscall filter, staged leak/control checkpoints | `byte_constraint`, `bitvector_system`, `local_command_witness` | Exact byte allowlist/forbidden bytes, max/aligned length, initial register state, struct/stack offsets, BPF filter rules |
| **Reverse** | Obfuscated checker, pixel/image scrambler + OCR, custom VM, ZIP CRC32 short entries | `forward_parity`, `permutation_inverse`, `checksum_preimage`, `bitvector_system`, `local_command_witness` | Synthetic probe I/O (including high-bit bytes >= `0x80`), `.rodata` tables, wraparound width, bijection domain `0..n`, dynamic `tesseract` OCR contract |
| **Forensics** | Nested container carving, PNG chunk CRC32, PCAP/TCP/USB-HID/DNS reassembly, LSB/audio signal, SQLite WAL/freelist | `span_reassembly`, `checksum_preimage`, `byte_constraint`, `local_command_witness` | Container size, span offsets/parent containment, TCP seq/retransmit order, magic/trailer bytes, bit-plane order |
| **Blockchain** | ERC4626/AMM `uint256` rounding, storage-slot collision, `ecrecover` malleability, CEI/reentrancy state machine | `integer_linear`, `modular_linear`, `finite_state_trace`, `local_command_witness` | Exact `uint256` floor division, share/asset ratios, slot index packing, `isSolved()` predicate, call order |
| **Hardware** | Verilog/HDL combinational/sequential logic, UART/SPI/I2C framing, LFSR/CRC polynomial taps, firmware tables | `recurrence_trace`, `bitvector_system`, `checksum_preimage`, `xor_system`, `local_command_witness` | Sample rate, baud/clock period, idle polarity, LSB/MSB bit order, LFSR tap mask and shift direction |
| **AI / ML** | Quantized/affine layer inversion, decision-boundary optimization, tokenizer/guardrail differential | `forward_parity`, `integer_linear`, `local_command_witness` | Safe-load (`weights_only=True`), tensor shapes, dtype/quantization rounding, exact activation/threshold predicate |
| **OSINT** | DMS-to-decimal GPS coordinate rounding, EXIF/XMP/DNS/TLS certificate provenance & formatting | `byte_constraint`, `local_command_witness` | Raw EXIF rational values, hemisphere sign, decimal precision/rounding mode, exact separator/case/timezone format |
| **Misc / General** | Layered codecs, finite-state automaton/maze/DP, SAT/CSP puzzle, AST/assembly allowlist | `finite_state_trace`, `boolean_cnf`, `integer_linear`, `byte_constraint`, `forward_parity`, `local_command_witness` | Augmented state tuple, transition/output alphabet, byte/char allowlist, exact codec ordering |

## Preflight Quarantine Rules (`crates/ctf-solver/src/escalate/preflight.rs`)

Before escalating any formal workspace or JSON manifest, run `ctf escalate preflight` / `ctf_escalate_preflight`. Preflight fails closed on:

1. **Credentials & Auth**: PEM private keys, `Cookie:`/`Set-Cookie:`/`Authorization:` headers, `sessionid=`/`csrftoken=` assignments, JWTs (`eyJ...`), API/Bearer tokens, and secret variable assignments (`api_key=`, `CTF_MCP_SECRET=`, `CTF_MCP_TOKEN=`).
2. **Endpoints & Flags**: Any URL (`http://`, `https://`, `ws://`, `www.`), any raw IPv4 literal (replace with abstract labels such as `host_a`/`host_b`), and any flag-format literal (`CTF{...}`, `flag{...}`, `UCS{...}`).
3. **Raw Files & Binaries**: Symlinks, hidden dotfiles, files over 10 MiB (50 MiB total / 64 files), forbidden raw challenge files (`flag.txt`, `solve.py`, `metadata.json`, `workspace.db`, `Dockerfile`, `docker-compose.yml`), and binary/archive extensions or magic headers (ELF, PE, Mach-O, ZIP, PNG, PDF, SQLite, PCAP, WASM).
4. **Additional `strict_math_only` Bans**: Exploit jargon (`shellcode`, `rop chain`, `sql injection`, etc.), `.py` artifacts, `python_recipe`, `local_command_witness`, and `exec_witness`.

## Map a Multi-Stage Problem

Build a graph when two or more solution stages depend on intermediate values or share unknowns:

- **Dependency DAG (`stages.json` / `StagePlan`)**: Nodes are stages (`stage_id`, `label`, `depends_on`, `shared_vars`, `produces`, `consumes`, `task`); edges `A -> B` mean `B` consumes a verified witness produced by `A`. Must be acyclic. Validate via `ctf escalate plan` or `ctf_stage_plan`.
- **Factor Graph**: Bipartite graph connecting shared variable nodes to constraint factor nodes (keep shared unknowns connected; never split coupled equations without equality constraints).
- **Primal Constraint Graph**: Variable-only graph connecting co-occurring variables to plan elimination order and treewidth.

Verify each stage immediately with `ctf escalate verify` or `ctf_stage_verify`. Treat `stages/*/witness.json` as cross-turn handoff state only—inline derived constants or recompute dynamically in standalone `solve.py`.

## Worked Examples Across Categories

### 1. Crypto — Partial RSA Factor to Plaintext (`partial_factor` -> `modular_power_dlog`)

Given `N = p*q`, `e`, `c`, known high bits `P`, and `k` unknown low bits `0 <= x < 2^k`:
- Stage 1 (`partial_factor`): verify `p = P + x` divides `N`, `q = N / p`, both prime.
- Stage 2 (`modular_power_dlog`): compute `d = e^(-1) mod (p-1)(q-1)`, verify `m^e == c (mod N)`.

### 2. Web / Hybrid — Sanitizer Differential (`local_command_witness`)

Neutralize hostnames to `origin_a`, remove cookies/flags, and run an offline Node/Python harness in `scratch/diff_check.js` outputting `{"baseline": {"sanitized": "..."}, "candidate": {"sanitized": "...", "diverged": true}}`. Verify anti-tautology assertions (`baseline.sanitized` safe AND `candidate.diverged == true`).

### 3. Pwn / Constrained-Asm — Printable Shellcode (`byte_constraint` + `local_command_witness`)

- Stage 1 (`byte_constraint`): `max_len: 39`, `allowed_bytes: [0]`, `allowed_ranges: [[32, 126]]` verifies every machine-code byte complies with the filter.
- Stage 2 (`local_command_witness`): offline Python/emulation harness verifies baseline probe vs assembled candidate witness.

### 4. Reverse — Forward-Model Parity Gate (`forward_parity` -> `permutation_inverse` / `checksum_preimage`)

- Stage 1 (`forward_parity`): feed >= 2 distinct synthetic probes (including a high-bit byte `>= 0x80`) to the unmodified binary oracle and Python forward model; require byte-exact `model_output_hex == oracle_output_hex` (and `inverse_hex == input_hex` when testing invertibility).
- Stage 2 (`permutation_inverse` or `checksum_preimage`): verify recovered index bijection or ZIP CRC32 preimages before decoding (or running dynamic `tesseract` OCR).

### 5. Forensics — Carve Map & PCAP Stream (`span_reassembly`)

- Container carving (`mode: "carve_map"`): verify every carved `[offset, offset+length)` lies inside `container_size`, child spans sit inside parent spans, PNG chunk CRC32 matches, and `trailing_gap == 0`.
- PCAP / USB / DNS (`mode: "stream_reassembly"`): verify monotonic `seq`/`ts_us`, accounted retransmits, exact `reassembled_len`, magic prefix, and SHA-256/BLAKE3 digest.

### 6. Blockchain / Hardware / AI / OSINT / Misc

- **Blockchain**: verify exact `uint256` share/rounding witness (`integer_linear`) and offline simulator `isSolved() == true` (`local_command_witness`).
- **Hardware**: verify LFSR taps (`recurrence_trace`), combinational gate inversion (`bitvector_system`), or UART/SPI frame CRC (`checksum_preimage`).
- **AI / ML**: safe-load checkpoint with `weights_only=True`; verify quantized forward-pass parity (`forward_parity`) and linear/threshold witness (`integer_linear` / `local_command_witness`).
- **OSINT**: verify DMS-to-decimal rounding and flag-string format rules (`byte_constraint` / `local_command_witness`).
- **Misc / General**: verify automaton path acceptance (`finite_state_trace`) or AST/encoding byte rules (`byte_constraint`, `forward_parity`).

## 10-Point Losslessness Checklist

Before preflight, verify all 10 items:
1. **Domain**: integer, rational, Boolean, bit-vector, finite field/ring, or byte alphabet is explicit.
2. **Width**: every fixed-width value states bit-width and signed/unsigned semantics.
3. **Arithmetic**: overflow/wraparound and modulus are explicit.
4. **Order**: byte, bit, coefficient, row/column, and iteration order are explicit.
5. **Bounds**: variable ranges, lengths, and distinctness rules are explicit.
6. **State**: initial state, transition order, and accepting condition are explicit.
7. **Projection**: partial/truncated observations define the exact projection.
8. **Normalization**: parser/string normalization, case folding, whitespace, and encoding are explicit.
9. **Objective**: optimization tasks define min/max and tie-breaking.
10. **Verifier**: every candidate is checkable deterministically from quarantined artifacts alone.

## Naming Rules

Use neutral labels (`x`, `y`, `state`, `row`, `token`, `transition`, `host_a`, `origin_a`, `constraint_17`) and standard filenames (`TASK.md`, `task.json`, `stages.json`, `data/matrix.csv`, `data/constraints.json`). Never place original target hostnames, URLs, IPv4 addresses, cookies, JWTs, credentials, or flag literals inside `<MATH_WORKSPACE>`.

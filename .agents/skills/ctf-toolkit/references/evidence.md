# Record CTF Evidence

Keep each result tied to one challenge and one workspace.

## Use Challenge Folders

- Keep source artifacts in `challenge/`. Do not edit them.
- Put probes, logs, `analysis.md`, and optional `stages.json` / `stage_plan.json` in `script/`.
- Put the final reusable solver in `solver/solve.py`.
- Keep credentials out of every folder and report.

## Track Each Candidate

Use these states:

- `CANDIDATE`: a flag-shaped value for the active challenge.
- `LOCAL_CHECKED`: `solver/solve.py` passes static AST audit (`ctf_verify_solver`) and a local verifier run (or `ctf-bot`'s post-turn isolated-dir `VerifierGate` / deterministic `ctf escalate verify` or `ctf_stage_verify`) reproduces the value.
- `SUBMITTED`: the official platform returned a result.
- `REJECTED`: the platform rejected the value or the user marked it as a decoy.

A candidate is not a solved result. Mark the challenge solved only after an official acceptance or an authoritative local verifier.

## Submit or Hoard One Candidate

For authorized CTF tasks, submit each verified candidate promptly using the exact challenge identifier and flag (or hoard locally with `ctf hoard` / MCP `ctf_hoard_flag` when requested):

```bash
ctf submit <CHALLENGE> '<FLAG>' [--flag-format <FMT>] [--force] -w <WORKSPACE>
```

Record the exact platform verdict. Do not pass `--auto-submit` on `ctf bot run` unless the user explicitly asks for automated submission.

After a rejection, feed the exact platform response back into the same challenge session. Keep solving and record the next verified step.

## Report the Evidence

Include:

- challenge name and workspace;
- candidate state;
- verifier command and result, when available;
- exact platform response;
- next action.

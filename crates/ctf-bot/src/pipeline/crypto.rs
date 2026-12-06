use std::path::Path;

use serde_json::Value;

use crate::strategy::ToolchainInventory;

use super::{Stage0Finding, is_noise_or_secret_rel, resolve_tool, run_tool_bounded};

const CRYPTO_STAGE0_SCRIPT: &str = r#"
import json, math, os, re, subprocess, sys

def parse_int(tok):
    t = tok.replace("_", "").strip()
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t, 10)
    except Exception:
        return None

def iroot(val, k):
    if val < 0 or k <= 0:
        return (0, False)
    if k == 1:
        return (val, True)
    lo, hi = 0, 1 << ((val.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        p = pow(mid, k)
        if p < val:
            lo = mid + 1
        elif p > val:
            hi = mid
        else:
            return (mid, True)
    return (lo, pow(lo, k) == val)

def fermat_check(n, steps=2000):
    if n < 15 or n % 2 == 0:
        return None
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return (p, q)
        a += 1
    return None

def wiener_check(n, e):
    if n < 15 or e <= 65537 or e.bit_length() < max(64, n.bit_length() // 2):
        return None
    a, b = e, n
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for _ in range(4096):
        if b == 0:
            break
        quot, rem = divmod(a, b)
        a, b = b, rem
        k = quot * p1 + p0
        d = quot * q1 + q0
        p0, p1 = p1, k
        q0, q1 = q1, d
        if k > 0 and d > 1 and (e * d - 1) % k == 0:
            phi = (e * d - 1) // k
            s = n - phi + 1
            disc = s * s - 4 * n
            if disc >= 0:
                rt = math.isqrt(disc)
                if rt * rt == disc and (s + rt) % 2 == 0:
                    p = (s + rt) // 2
                    q = (s - rt) // 2
                    if p > 1 and q > 1 and p * q == n:
                        return (d, p, q)
    return None

def collect_params(root, rel_files):
    assign_re = re.compile(
        r'(?im)(?:^|[\{,\s])["\']?(n|n\d+|modulus|e|e\d+|c|c\d+|ct|p|q|g|y)["\']?\s*[:=]\s*["\']?(0x[0-9a-fA-F_]+|[0-9][0-9_]{0,4096})["\']?\b'
    )
    moduli, exponents, cts = [], [], []
    for rel in rel_files[:12]:
        full = os.path.join(root, rel)
        try:
            if not os.path.isfile(full) or os.path.getsize(full) > 131072:
                continue
            with open(full, "rb") as fh:
                raw = fh.read(65536)
            if b"\x00" in raw:
                continue
            txt = raw.decode("utf-8", errors="ignore")
        except Exception:
            continue
        for m in assign_re.finditer(txt):
            key = m.group(1).lower()
            val = parse_int(m.group(2))
            if val is None or val <= 1:
                continue
            if key == "modulus" or key == "n" or (key.startswith("n") and key[1:].isdigit()):
                if val.bit_length() >= 32 and val not in moduli:
                    moduli.append(val)
            elif key == "e" or (key.startswith("e") and key[1:].isdigit()):
                if val not in exponents:
                    exponents.append(val)
            elif key in ("c", "ct") or (key.startswith("c") and key[1:].isdigit()):
                if val.bit_length() >= 16 and val not in cts:
                    cts.append(val)
    return moduli, exponents, cts

root = sys.argv[1]
rel_files = json.loads(sys.argv[2])
gp_bin = os.environ.get("STAGE0_GP_BIN", "")
ecm_bin = os.environ.get("STAGE0_ECM_BIN", "")
moduli, exponents, cts = collect_params(root, rel_files)
findings = []

if moduli or exponents or cts:
    bits_n = sorted({m.bit_length() for m in moduli})
    small_e = [e for e in exponents if e <= 65537][:4]
    large_e = [e.bit_length() for e in exponents if e > 65537][:3]
    parts = []
    if moduli:
        parts.append(f"moduli={len(moduli)} bits={bits_n[:4]}")
    if small_e:
        parts.append(f"e={small_e}")
    if large_e:
        parts.append(f"large_e_bits={large_e}")
    if cts:
        parts.append(f"ciphertexts={len(cts)}")
    findings.append({
        "kind": "crypto_params",
        "summary": "Extracted parameters: " + ", ".join(parts),
        "verified": True,
    })

factored_moduli = set()

for i in range(len(moduli)):
    for j in range(i + 1, len(moduli)):
        g = math.gcd(moduli[i], moduli[j])
        if 1 < g < moduli[i]:
            q = moduli[i] // g
            if g * q == moduli[i]:
                factored_moduli.add(moduli[i])
                findings.append({
                    "kind": "shared_prime_gcd",
                    "summary": f"Pairwise GCD factored modulus[{i}] ({moduli[i].bit_length()}b): shared prime {g.bit_length()}b & cofactor {q.bit_length()}b verified",
                    "verified": True,
                })
                break

for e in exponents:
    if 2 <= e <= 17:
        for idx, c in enumerate(cts[:6]):
            r, exact = iroot(c, e)
            if exact and r > 1:
                findings.append({
                    "kind": "exact_eth_root",
                    "summary": f"Exact integer e={e} root found for ciphertext[{idx}]: root_bits={r.bit_length()} (pow(r,e)==c verified)",
                    "verified": True,
                })
                break

for idx, n in enumerate(moduli[:4]):
    if n in factored_moduli:
        continue
    fer = fermat_check(n, 2000)
    if fer is not None:
        p, q = fer
        factored_moduli.add(n)
        findings.append({
            "kind": "fermat_close_primes",
            "summary": f"Fermat factored modulus[{idx}] ({n.bit_length()}b) in <=2000 steps: p={p.bit_length()}b, q={q.bit_length()}b verified",
            "verified": True,
        })
        continue
    for e in exponents[:4]:
        w = wiener_check(n, e)
        if w is not None:
            d, p, q = w
            factored_moduli.add(n)
            findings.append({
                "kind": "wiener_small_d",
                "summary": f"Wiener continued-fraction factored modulus[{idx}] ({n.bit_length()}b): d={d.bit_length()}b, p={p.bit_length()}b verified",
                "verified": True,
            })
            break

for idx, n in enumerate(moduli[:2]):
    if n in factored_moduli:
        continue
    if n.bit_length() <= 192 and gp_bin:
        try:
            expr = f"print(factor({n})); quit"
            proc = subprocess.run(
                [gp_bin, "-q", "-f"],
                input=expr.encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=0.55,
            )
            out = proc.stdout.decode("utf-8", errors="ignore")
            nums = [int(x) for x in re.findall(r"\b\d{4,}\b", out)]
            for cand in nums:
                if 1 < cand < n and n % cand == 0:
                    factored_moduli.add(n)
                    findings.append({
                        "kind": "gp_factor",
                        "summary": f"PARI/GP factored {n.bit_length()}b modulus[{idx}]: factor_bits={cand.bit_length()} verified",
                        "verified": True,
                    })
                    break
        except Exception:
            pass
    elif 192 < n.bit_length() <= 1024 and ecm_bin:
        try:
            proc = subprocess.run(
                [ecm_bin, "-one", "-c", "5", "20000"],
                input=f"{n}\n".encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=0.45,
            )
            out = proc.stdout.decode("utf-8", errors="ignore")
            for m in re.finditer(r"Found\s+(?:prime|composite)?\s*factor[^:]*:\s*(\d+)", out, re.I):
                cand = int(m.group(1))
                if 1 < cand < n and n % cand == 0:
                    factored_moduli.add(n)
                    findings.append({
                        "kind": "ecm_unbalanced_factor",
                        "summary": f"GMP-ECM factored unbalanced {n.bit_length()}b modulus[{idx}]: factor_bits={cand.bit_length()} verified",
                        "verified": True,
                    })
                    break
        except Exception:
            pass

print(json.dumps({"findings": findings}))
"#;

pub(super) fn run_crypto_stage0(
    challenge_dir: &Path,
    literal_files: &[String],
    toolchain: &ToolchainInventory,
    budget_ms: u64,
) -> Vec<Stage0Finding> {
    let Some(python_bin) = resolve_tool(toolchain, "python3") else {
        return Vec::new();
    };
    let text_candidates: Vec<String> = literal_files
        .iter()
        .filter(|rel| {
            if is_noise_or_secret_rel(rel) {
                return false;
            }
            let low = rel.to_ascii_lowercase();
            low.ends_with(".py")
                || low.ends_with(".sage")
                || low.ends_with(".txt")
                || low.ends_with(".json")
                || low.ends_with(".out")
                || low.ends_with(".md")
                || low.ends_with(".log")
        })
        .take(12)
        .cloned()
        .collect();
    if text_candidates.is_empty() {
        return Vec::new();
    }
    let Ok(files_json) = serde_json::to_string(&text_candidates) else {
        return Vec::new();
    };
    let mut extra_env = Vec::new();
    if let Some(gp) = resolve_tool(toolchain, "gp") {
        extra_env.push(("STAGE0_GP_BIN", gp.to_string_lossy().into_owned()));
    }
    if let Some(ecm) = resolve_tool(toolchain, "ecm") {
        extra_env.push(("STAGE0_ECM_BIN", ecm.to_string_lossy().into_owned()));
    }
    let args = vec![
        String::from("-c"),
        String::from(CRYPTO_STAGE0_SCRIPT),
        challenge_dir.to_string_lossy().into_owned(),
        files_json,
    ];
    let Some(out) = run_tool_bounded(
        &python_bin,
        &args,
        challenge_dir,
        &extra_env,
        budget_ms.min(1_400),
        32 * 1024,
    ) else {
        return Vec::new();
    };
    if out.timed_out || out.exit_code != 0 {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(out.stdout.trim()) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if let Some(arr) = parsed.get("findings").and_then(Value::as_array) {
        for item in arr.iter().take(6) {
            let kind = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("crypto_fact")
                .to_owned();
            let summary = item
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let verified = item
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !summary.is_empty() {
                findings.push(Stage0Finding {
                    domain: String::from("crypto"),
                    kind,
                    summary,
                    artifact: None,
                    verified,
                });
            }
        }
    }
    findings
}

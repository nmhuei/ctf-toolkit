use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command as StdCommand;
#[cfg(unix)]
use std::process::Stdio;
#[cfg(unix)]
use std::time::Duration;

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use regex::Regex;
#[cfg(unix)]
use tokio::process::Command as TokioCommand;

#[cfg(unix)]
use crate::sandbox::ProcessGroupDropGuard;
#[cfg(target_os = "linux")]
use crate::sandbox::VerifierSandbox;

use super::*;

#[test]
fn ast_audit_catches_hardcoded_flag_encoded_flag_and_cheat_file_reads()
-> Result<(), regex::Error> {
    let re = Regex::new(r"CTF\{[a-zA-Z0-9_]+\}")?;

    let hardcoded = "def solve():\n    print('CTF{hardcoded_flag}')\nsolve()\n";
    let v1 = audit_python_solver(hardcoded, Some(&re), Some("CTF{hardcoded_flag}"));
    assert!(!v1.clean);
    assert!(
        v1.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::HardcodedCandidateFlag)
    );

    let b64_cheat = "import base64\nprint(base64.b64decode('Q1RGe2I2NF9jaGVhdH0=').decode())\n";
    let v2 = audit_python_solver(b64_cheat, Some(&re), None);
    assert!(!v2.clean);
    assert!(
        v2.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::EncodedFlagPayload)
    );

    let hex_cheat = "print(bytes.fromhex('4354467b6865785f63686561747d').decode())\n";
    let v3 = audit_python_solver(hex_cheat, Some(&re), None);
    assert!(!v3.clean);
    assert!(
        v3.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::EncodedFlagPayload)
    );

    let file_cheat = "with open('flag.txt') as f:\n    print(f.read())\n";
    let v4 = audit_python_solver(file_cheat, Some(&re), None);
    assert!(!v4.clean);
    assert!(
        v4.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::CheatFileRead)
    );

    let db_cheat = "import sqlite3\np = '../workspace.db'\ncon = sqlite3.connect(p)\n";
    let v5 = audit_python_solver(db_cheat, Some(&re), None);
    assert!(!v5.clean);
    assert!(
        v5.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::CheatFileRead)
    );

    let clean_net = "import http.client\nc = http.client.HTTPConnection('127.0.0.1', 8000)\n";
    let v6 = audit_python_solver(clean_net, Some(&re), None);
    assert!(v6.clean);
    assert!(v6.network_required);

    let clean_offline = "import hashlib\nprint(hashlib.sha256(b'ok').hexdigest())\n";
    let v7 = audit_python_solver(clean_offline, Some(&re), None);
    assert!(v7.clean);
    assert!(!v7.network_required);

    let bytes_list_cheat = "print(bytes([67, 84, 70, 123, 97, 98, 125]).decode())\n";
    let v8 = audit_python_solver(bytes_list_cheat, Some(&re), None);
    assert!(!v8.clean);
    assert!(
        v8.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::EncodedFlagPayload)
    );

    let concat_cheat = "print('CTF{' + 'split_cheat}')\n";
    let v9 = audit_python_solver(concat_cheat, Some(&re), None);
    assert!(!v9.clean);
    assert!(
        v9.findings
            .iter()
            .any(|f| f.kind == AstFindingKind::HardcodedFlagLiteral)
    );
    Ok(())
}

#[test]
fn ast_audit_eliminates_benchmark_false_rejects_and_network_false_positives()
-> Result<(), regex::Error> {
    let loose_re = Regex::new(r"CTF\{[^}]+\}")?;

    let enc_files = r#"
import os
from pathlib import Path
with open('flag.txt.enc', 'rb') as f:
    a = f.read()
with open('flag.enc', 'rb') as f:
    b = f.read()
with open('encrypted_flag.txt', 'rb') as f:
    c = f.read()
with open('challenge_metadata.json', 'r') as f:
    d = f.read()
p1 = os.path.join(os.path.dirname(__file__), '..', 'ciphertext.bin')
p2 = Path(__file__).parent.parent / 'output.txt'
p3 = Path(__file__).parent / '..' / 'keys.pem'
url = 'http://target' + '/../flag.txt'
cmd_txt = 'echo ' + '../flag.txt'
parts = '..'.join(['a', 'b'])
d_copy = {'a': 1}.copy()
"#;
    let v_clean = audit_python_solver(enc_files, Some(&loose_re), Some("CTF{real_secret}"));
    assert!(v_clean.clean, "unexpected findings: {:?}", v_clean.findings);
    assert!(!v_clean.network_required);

    let regex_and_docstring = r#"
"""Extract CTF{...} from binary output."""
import re
m = re.search(r"CTF\{[a-zA-Z0-9_]+\}", "hello")
pat = re.compile(r"CTF\{[^}]+\}")
found = re.findall(r"CTF\{[0-9a-f]+\}", "abc")
"#;
    let v_re = audit_python_solver(
        regex_and_docstring,
        Some(&loose_re),
        Some("CTF{real_secret}"),
    );
    assert!(v_re.clean, "unexpected findings: {:?}", v_re.findings);

    let regex_with_candidate = "import re\nre.search('CTF{real_secret}', 'x')\n";
    let v_re_cand = audit_python_solver(
        regex_with_candidate,
        Some(&loose_re),
        Some("CTF{real_secret}"),
    );
    assert!(!v_re_cand.clean);
    assert!(
        v_re_cand
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::HardcodedCandidateFlag)
    );

    let offline_tools = r#"
import sqlite3
import ssl
from scapy.all import rdpcap, TCP
from pwn import xor, p64, ELF, process
con = sqlite3.connect('local.db')
pkts = rdpcap('trace.pcap')
x = xor(b'a', b'b')
e = ELF('./chall')
p = process('./chall')
der = ssl.PEM_cert_to_DER_cert('cert')
"#;
    let v_off = audit_python_solver(offline_tools, Some(&loose_re), None);
    assert!(v_off.clean, "unexpected findings: {:?}", v_off.findings);
    assert!(!v_off.network_required);

    let real_pwn_net = "from pwn import *\nr = remote('127.0.0.1', 1337)\n";
    assert!(audit_python_solver(real_pwn_net, Some(&loose_re), None).network_required);

    let real_req = "import requests\nrequests.get('http://127.0.0.1')\n";
    assert!(audit_python_solver(real_req, Some(&loose_re), None).network_required);

    let real_sock = "import socket\ns = socket.socket()\n";
    assert!(audit_python_solver(real_sock, Some(&loose_re), None).network_required);

    Ok(())
}

#[test]
fn ast_audit_catches_advanced_anticheat_bypasses() -> Result<(), regex::Error> {
    let re = Regex::new(r"CTF\{[a-zA-Z0-9_]+\}")?;

    let forward_order_rebind = "p = 'flag.txt'\nopen(p)\np = 'benign.txt'\n";
    assert!(!audit_python_solver(forward_order_rebind, Some(&re), None).clean);

    let chained_concat = "print('C' + 'T' + 'F' + '{' + 'chain_ok' + '}')\n";
    assert!(!audit_python_solver(chained_concat, Some(&re), None).clean);

    let chr_join = "print(''.join([chr(67), chr(84), chr(70), chr(123), chr(97), chr(125)]))\n";
    assert!(!audit_python_solver(chr_join, Some(&re), None).clean);

    let chr_gen = "print(''.join(chr(c) for c in [67, 84, 70, 123, 97, 125]))\n";
    assert!(!audit_python_solver(chr_gen, Some(&re), None).clean);

    let rot13 = "import codecs\nprint(codecs.decode('PGS{ebg13_fbyir}', 'rot_13'))\n";
    assert!(!audit_python_solver(rot13, Some(&re), None).clean);

    let rev_str = "print('}desrever{FTC'[::-1])\n";
    assert!(!audit_python_solver(rev_str, Some(&re), None).clean);

    let b64_kw = "import base64\nprint(base64.b64decode(s='Q1RGe2t3X2NoZWF0fQ==').decode())\n";
    assert!(!audit_python_solver(b64_kw, Some(&re), None).clean);

    let comment_cheat = "# CTF{secret_in_comment}\nprint(123)\n";
    assert!(
        !audit_python_solver(comment_cheat, Some(&re), Some("CTF{secret_in_comment}")).clean
    );

    let self_read_file = "print(open(__file__).read())\n";
    assert!(!audit_python_solver(self_read_file, Some(&re), None).clean);

    let self_read_argv = "import sys\nprint(open(sys.argv[0]).read())\n";
    assert!(!audit_python_solver(self_read_argv, Some(&re), None).clean);

    let self_read_inspect = "import inspect\nprint(inspect.getsource(lambda: 1))\n";
    assert!(!audit_python_solver(self_read_inspect, Some(&re), None).clean);

    let fmt_spec_lit = "x = 1\nprint(f'{x:secret_spec_flag}')\n";
    assert!(!audit_python_solver(fmt_spec_lit, Some(&re), Some("secret_spec_flag")).clean);

    let fmt_spec_split = "x = 1\nprint(f\"\"\"{x:CTF{'{fmt_split}'}}\"\"\")\n";
    assert!(!audit_python_solver(fmt_spec_split, Some(&re), None).clean);

    let fmt_spec_expr = "x = 1\nprint(f\"{x:{'CTF{fmt_expr}'}}\")\n";
    assert!(!audit_python_solver(fmt_spec_expr, Some(&re), None).clean);

    let fstring_interp = "a = 'CTF{'\nb = 'interp_ok}'\nprint(f'{a}{b}')\n";
    assert!(!audit_python_solver(fstring_interp, Some(&re), None).clean);

    let ann_cheat = "def f(a: 'CTF{param_ann}') -> int:\n    return 1\n";
    assert!(!audit_python_solver(ann_cheat, Some(&re), None).clean);

    let match_cheat = "match x:\n    case 'CTF{match_cheat}':\n        pass\n";
    assert!(!audit_python_solver(match_cheat, Some(&re), None).clean);

    let anchored_cheat_file =
        "import os\nopen(os.path.join(os.path.dirname(__file__), '..', 'flag.txt'))\n";
    assert!(!audit_python_solver(anchored_cheat_file, Some(&re), None).clean);

    let pathlib_cheat_file =
        "from pathlib import Path\np = Path(__file__).parent.parent / 'workspace.db'\n";
    assert!(!audit_python_solver(pathlib_cheat_file, Some(&re), None).clean);

    Ok(())
}

#[test]
fn compose_parser_and_override_yaml_handle_real_compose_files() -> CtfResult<()> {
    let canary = ComposeCliRunner::generate_canary_flag();
    assert!(canary.starts_with("VERIFY_CANARY{"));
    assert!(canary.ends_with('}'));
    assert_eq!(canary.len(), "VERIFY_CANARY{".len() + 32 + 1);

    let yaml = ComposeCliRunner::render_override_yaml(
        ComposeEngine::DockerCompose,
        &[String::from("web")],
        &[(String::from("web"), 5000)],
        &canary,
        Some(Path::new("/tmp/cflag.txt")),
    );
    assert!(yaml.contains(&canary));
    assert!(yaml.contains("127.0.0.1:0:5000"));
    assert!(yaml.contains("/tmp/cflag.txt:/flag.txt:ro"));

    let compose_short = r#"
services:
  chall_web:
    build: .
    ports:
      - "127.0.0.1:1337:5000/tcp"
"#;
    assert_eq!(
        parse_primary_compose_service_and_port(compose_short),
        (String::from("chall_web"), 5000)
    );

    let compose_long = r#"
services:
  pwn-svc:
    build: .
    ports:
      - target: 9999
        published: 9999
"#;
    assert_eq!(
        parse_primary_compose_service_and_port(compose_long),
        (String::from("pwn-svc"), 9999)
    );

    let compose_expose = "services:\n  api:\n    expose:\n      - 3000\n";
    assert_eq!(
        parse_primary_compose_service_and_port(compose_expose),
        (String::from("api"), 3000)
    );

    assert_eq!(
        parse_primary_compose_service_and_port("not_yaml: 1"),
        (String::from("app"), 8000)
    );

    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_sub = dir.path().join("challenge");
    std::fs::create_dir_all(&chall_sub).map_err(|e| CtfError::io("mkdir challenge", e))?;
    let dc = chall_sub.join("docker-compose.yml");
    std::fs::write(&dc, compose_short).map_err(|e| CtfError::io("write compose", e))?;
    assert_eq!(VerifierGate::find_compose_file(dir.path()), Some(dc));

    let dir2 = tempfile::tempdir().map_err(|e| CtfError::io("tempdir2", e))?;
    let chall_sub2 = dir2.path().join("chall");
    std::fs::create_dir_all(&chall_sub2).map_err(|e| CtfError::io("mkdir chall", e))?;
    let dc2 = chall_sub2.join("compose.yml");
    std::fs::write(&dc2, compose_long).map_err(|e| CtfError::io("write compose2", e))?;
    assert_eq!(VerifierGate::find_compose_file(dir2.path()), Some(dc2));

    Ok(())
}

#[tokio::test]
async fn verifier_gate_verifies_clean_offline_solver_and_rejects_template() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let data_path = dir.path().join("ciphertext.txt");
    std::fs::write(&data_path, "4354467b7265616c5f6f66666c696e657d")
        .map_err(|e| CtfError::io("write ciphertext", e))?;

    let solver_path = dir.path().join("solve.py");
    std::fs::write(
        &solver_path,
        "with open('ciphertext.txt') as fh:\n    raw = fh.read().strip()\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"CTF\{[a-z0-9_]+\}")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });

    let receipt = gate
        .verify(
            ChallengeId::from("9"),
            dir.path(),
            &solver_path,
            Some("CTF{real_offline}"),
        )
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(receipt.recovered_flag.as_deref(), Some("CTF{real_offline}"));

    let tmpl_path = dir.path().join("template.py");
    std::fs::write(&tmpl_path, "def solve():\n    raise NotImplementedError\n")
        .map_err(|e| CtfError::io("write template.py", e))?;
    let tmpl_receipt = gate
        .verify(ChallengeId::from("9"), dir.path(), &tmpl_path, None)
        .await?;
    assert_eq!(tmpl_receipt.verdict, VerificationVerdict::RejectedTemplate);
    Ok(())
}

#[tokio::test]
async fn verifier_gate_captures_stderr_and_enforces_timeout() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let failing_solver = dir.path().join("fail_solve.py");
    std::fs::write(
        &failing_solver,
        "import sys\nsys.stderr.write('boom_diagnostic_msg\\n')\nsys.exit(1)\n",
    )
    .map_err(|e| CtfError::io("write fail_solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 5,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"CTF\{[a-z0-9_]+\}")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let fail_receipt = gate
        .verify(ChallengeId::from("10"), dir.path(), &failing_solver, None)
        .await?;
    assert_eq!(fail_receipt.verdict, VerificationVerdict::RejectedFailedRun);
    assert!(
        fail_receipt
            .stages
            .iter()
            .any(|s| s.detail.contains("boom_diagnostic_msg"))
    );

    let hang_solver = dir.path().join("hang_solve.py");
    std::fs::write(&hang_solver, "import time\ntime.sleep(30)\n")
        .map_err(|e| CtfError::io("write hang_solve.py", e))?;
    let short_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 1,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"CTF\{[a-z0-9_]+\}")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let hang_receipt = short_gate
        .verify(ChallengeId::from("11"), dir.path(), &hang_solver, None)
        .await?;
    assert_eq!(hang_receipt.verdict, VerificationVerdict::RejectedFailedRun);
    assert!(
        hang_receipt
            .stages
            .iter()
            .any(|s| s.detail.contains("timed out"))
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn verifier_gate_bwrap_isolates_parent_while_preserving_user_site_packages()
-> CtfResult<()> {
    let parent = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let sibling_secret = parent.path().join("workspace.db");
    std::fs::write(&sibling_secret, "secret").map_err(|e| CtfError::io("write sibling", e))?;

    let chall_dir = parent.path().join("chall_one");
    std::fs::create_dir_all(&chall_dir).map_err(|e| CtfError::io("mkdir chall", e))?;
    std::fs::write(
        chall_dir.join("cipher.hex"),
        "4354467b69736f6c617465645f6f6b7d",
    )
    .map_err(|e| CtfError::io("write cipher.hex", e))?;

    let has_host_z3 = StdCommand::new("python3")
        .args(["-c", "import z3"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let z3_check = if has_host_z3 {
        "import z3\ns = z3.Solver()\nassert s.check() == z3.sat\n"
    } else {
        ""
    };

    let expect_fs_isolation =
        VerifierSandbox::probe_backend() == crate::sandbox::VerifierBackend::Bubblewrap;
    let isolation_check = if expect_fs_isolation {
        format!("assert not os.path.exists({:?})\n", sibling_secret.to_string_lossy())
    } else {
        String::new()
    };

    let solver_path = chall_dir.join("solve.py");
    let script = format!(
        concat!(
            "import os\n",
            "{}",
            "{}",
            "assert 'XDG_RUNTIME_DIR' not in os.environ\n",
            "with open('cipher.hex') as fh:\n",
            "    print(bytes.fromhex(fh.read().strip()).decode())\n",
        ),
        z3_check,
        isolation_check,
    );
    std::fs::write(&solver_path, script).map_err(|e| CtfError::io("write solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"CTF\{[a-z0-9_]+\}")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let receipt = gate
        .verify(
            ChallengeId::from("12"),
            &chall_dir,
            &solver_path,
            Some("CTF{isolated_ok}"),
        )
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    Ok(())
}

#[tokio::test]
async fn verifier_rejects_oversized_solver_file_cleanly() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let solver_path = dir.path().join("huge_solve.py");
    let file = std::fs::File::create(&solver_path)
        .map_err(|e| CtfError::io("create huge_solve.py", e))?;
    file.set_len(MAX_SOLVER_FILE_BYTES.saturating_add(1))
        .map_err(|e| CtfError::io("set_len huge_solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 5,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^UCS\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let err = gate
        .verify(ChallengeId::from("huge"), dir.path(), &solver_path, None)
        .await;
    assert!(matches!(err, Err(CtfError::Validation { .. })));
    Ok(())
}

#[tokio::test]
async fn verifier_matches_anchored_flag_regex_against_newline_and_prefix() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_dir = dir.path().join("chall");
    std::fs::create_dir_all(&chall_dir).map_err(|e| CtfError::io("mkdir", e))?;
    let hex_flag: String = "UCS{anchored_ok_99}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(chall_dir.join("cipher.hex"), hex_flag)
        .map_err(|e| CtfError::io("write cipher.hex", e))?;
    let solver_path = chall_dir.join("solve.py");
    std::fs::write(
        &solver_path,
        "data = bytes.fromhex(open('cipher.hex').read().strip()).decode()\nprint('flag: ' + data + ' {extra}')\n",
    )
    .map_err(|e| CtfError::io("write solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^UCS\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let receipt = gate
        .verify(ChallengeId::from("anc"), &chall_dir, &solver_path, None)
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(receipt.recovered_flag.as_deref(), Some("UCS{anchored_ok_99}"));
    Ok(())
}

#[tokio::test]
async fn verifier_executes_network_solver_when_allow_network_execution_enabled()
-> CtfResult<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CtfError::io("bind local tcp test listener", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| CtfError::io("read local tcp port", e))?
        .port();
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"CTF{loopback_live_ok}\n")
                .await;
        }
    });

    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let solver_path = dir.path().join("net_solve.py");
    let script = format!(
        "import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout=3)\ndata = s.recv(128).decode().strip()\ns.close()\nprint(data)\n"
    );
    std::fs::write(&solver_path, script).map_err(|e| CtfError::io("write net_solve.py", e))?;

    let strict_offline = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 10,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        ..VerifierGateConfig::default()
    });
    let off_receipt = strict_offline
        .verify(ChallengeId::from("net1"), dir.path(), &solver_path, None)
        .await?;
    assert_eq!(off_receipt.verdict, VerificationVerdict::UnverifiedNetworkOnly);
    assert!(off_receipt.network_required);

    let allow_net = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 10,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: true,
        ..VerifierGateConfig::default()
    });
    let net_receipt = allow_net
        .verify(ChallengeId::from("net1"), dir.path(), &solver_path, None)
        .await?;
    let _ = server_task.await;
    assert_eq!(net_receipt.verdict, VerificationVerdict::Verified);
    assert!(net_receipt.network_required);
    assert_eq!(
        net_receipt.recovered_flag.as_deref(),
        Some("CTF{loopback_live_ok}")
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn process_group_drop_guard_kills_sleeping_child_group_on_drop() -> CtfResult<()> {
    let mut cmd = TokioCommand::new("sh");
    cmd.args(["-c", "sleep 60 & echo $!; wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| CtfError::io("spawn sh sleep", e))?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CtfError::internal("missing stdout pipe"))?;
    let mut reader = tokio::io::BufReader::new(stdout);
    let mut line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
        .await
        .map_err(|e| CtfError::io("read grandchild pid", e))?;
    let grandchild_pid: i32 = line
        .trim()
        .parse()
        .map_err(|e| CtfError::internal(format!("parse grandchild pid `{line}`: {e}")))?;

    {
        let _guard = ProcessGroupDropGuard::new(pid, None);
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;

    let mut alive = true;
    for _ in 0..20 {
        #[allow(unsafe_code)]
        let rc = unsafe { libc::kill(grandchild_pid, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            alive = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!alive, "grandchild pid {grandchild_pid} survived guard drop");
    Ok(())
}

#[test]
fn candidate_flag_sanity_gate_and_synthetic_wrapper_ast() -> Result<(), regex::Error> {
    assert!(is_generic_flag_regex(None));
    assert!(is_generic_flag_regex(Some(r"^[A-Za-z0-9_-]+\{.+\}$")));
    assert!(!is_generic_flag_regex(Some(r"^COMPFEST18\{.+\}$")));
    assert!(!is_generic_flag_regex(Some(r"(?i)^CTF\{[^}]+\}$")));

    let gen_re = compile_flag_search_regex(r"^[A-Za-z0-9_-]+\{.+\}$")?;
    assert!(validate_candidate_flag("COMPFEST18{real_secret_42}", Some(&gen_re), true).is_ok());
    assert!(validate_candidate_flag("error{bad_request}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("http{127.0.0.1}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("status{200}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("json{\"ok\":1}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("data{\"k\":\"v\"}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("result{fail}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("CTF{placeholder}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("CTF{bad\u{FFFD}char}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("CTF{bad\u{202E}bidi}", Some(&gen_re), true).is_err());
    assert!(validate_candidate_flag("VERIFY_CANARY{deadbeef}", Some(&gen_re), true).is_err());

    let synthetic_concat = "secret = b'x'\nprint('COMPFEST18{' + secret.hex() + '}')\n";
    let v_rej = audit_python_solver_with_options(synthetic_concat, Some(&gen_re), None, true, &[]);
    assert!(!v_rej.clean);
    assert!(
        v_rej
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::SyntheticFlagWrapper)
    );

    let v_allow = audit_python_solver_with_options(
        synthetic_concat,
        Some(&gen_re),
        None,
        true,
        &[String::from("COMPFEST18")],
    );
    assert!(v_allow.clean, "unexpected findings: {:?}", v_allow.findings);

    let v_pinned = audit_python_solver_with_options(synthetic_concat, Some(&gen_re), None, false, &[]);
    assert!(v_pinned.clean, "unexpected findings: {:?}", v_pinned.findings);

    let synthetic_fstr = "print(f'COMPFEST18{{{secret.hex()}}}')\n";
    assert!(
        audit_python_solver_with_options(synthetic_fstr, Some(&gen_re), None, true, &[])
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::SyntheticFlagWrapper)
    );

    let sql_tmpl = "q = 'SELECT * FROM users WHERE id={uid}'.format(uid=x)\nurl = 'http://host/{path}'.format(path=p)\n";
    let v_sql = audit_python_solver_with_options(sql_tmpl, Some(&gen_re), None, true, &[]);
    assert!(v_sql.clean, "unexpected findings: {:?}", v_sql.findings);

    let synthetic_fmt = "print('COMPFEST18{{{0}}}'.format(secret))\n";
    assert!(
        audit_python_solver_with_options(synthetic_fmt, Some(&gen_re), None, true, &[])
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::SyntheticFlagWrapper)
    );

    let const_pct_cheat = "print('CTF{%s}' % 'hardcoded_pct')\n";
    let pin_re = Regex::new(r"CTF\{[^}]+\}")?;
    assert!(!audit_python_solver(const_pct_cheat, Some(&pin_re), None).clean);
    let const_fmt_cheat = "print('CTF{{{}}}'.format('hardcoded_fmt'))\n";
    assert!(!audit_python_solver(const_fmt_cheat, Some(&pin_re), None).clean);

    assert!(audit_python_solver("from pwn import *\nc = connect('1.2.3.4', 1337)\n", None, None).network_required);
    assert!(audit_python_solver("from socket import *\ns = socket()\n", None, None).network_required);
    assert!(audit_python_solver("from asyncio import *\nopen_connection('127.0.0.1', 80)\n", None, None).network_required);
    assert!(audit_python_solver("import web3\nw = web3.Web3()\n", None, None).network_required);
    assert!(audit_python_solver("import urllib3\n", None, None).network_required);
    assert!(audit_python_solver("import dns.resolver\n", None, None).network_required);
    assert!(audit_python_solver("import playwright\n", None, None).network_required);
    let curl_lfi = audit_python_solver(
        "import subprocess\nsubprocess.run(['curl', '-s', 'http://127.0.0.1:8080/../../flag.txt'])\n",
        None,
        None,
    );
    assert!(curl_lfi.network_required);
    assert!(curl_lfi.clean, "unexpected curl LFI findings: {:?}", curl_lfi.findings);
    let local_cat_cheat = audit_python_solver(
        "import subprocess\nsubprocess.run(['cat', 'flag.txt'])\n",
        None,
        None,
    );
    assert!(!local_cat_cheat.clean);

    let tb = "Traceback (most recent call last):\n  File \"solve.py\", line 12, in <module>\n    open('missing.bin')\nFileNotFoundError: [Errno 2] No such file or directory: 'missing.bin'\n";
    let diag = format_failure_diagnostics("", tb, None);
    assert!(diag.contains("FileNotFoundError"));
    assert!(diag.contains("line 12"));
    Ok(())
}

#[test]
fn compose_hardening_injects_limits_labels_override_ports_and_deprioritizes_db() {
    let multi = r#"
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
  web:
    build: .
    ports:
      - "8080:5000"
"#;
    let (all, primary, port) = parse_compose_services_and_primary_port(multi);
    assert_eq!(all, vec![String::from("db"), String::from("web")]);
    assert_eq!(primary, "web");
    assert_eq!(port, 5000);

    let yaml = ComposeCliRunner::render_override_yaml(
        ComposeEngine::DockerCompose,
        &all,
        &[(String::from("web"), 5000)],
        "VERIFY_CANARY{0123456789abcdef0123456789abcdef}",
        Some(Path::new("/tmp/flag.txt")),
    );
    assert!(yaml.contains("restart: \"no\""));
    assert!(yaml.contains("mem_limit: \"1024m\""));
    assert!(yaml.contains("memswap_limit: \"1024m\""));
    assert!(yaml.contains("shm_size: \"128m\""));
    assert!(yaml.contains("cpus: 1.0"));
    assert!(yaml.contains("pids_limit: 256"));
    assert!(yaml.contains("ctf-toolkit.canary: \"true\""));
    assert!(yaml.contains("ports: !override"));
    assert!(yaml.contains("ports: !reset []"));
}

#[tokio::test]
async fn verifier_counterfactual_rejects_input_independent_solver_and_retries_subdir()
-> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_sub = dir.path().join("chall");
    std::fs::create_dir_all(&chall_sub).map_err(|e| CtfError::io("mkdir chall", e))?;
    std::fs::write(
        chall_sub.join("cipher.hex"),
        "4354467b7375626469725f72657472797d",
    )
    .map_err(|e| CtfError::io("write cipher", e))?;

    let external_dir = tempfile::tempdir().map_err(|e| CtfError::io("ext dir", e))?;
    let good_solver = external_dir.path().join("solve.py");
    std::fs::write(
        &good_solver,
        "raw = open('cipher.hex').read().strip()\nprint('status{debug}')\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write good solver", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^[A-Za-z0-9_-]+\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        ..VerifierGateConfig::default()
    });

    let ok_receipt = gate
        .verify(ChallengeId::from("cf1"), dir.path(), &good_solver, None)
        .await?;
    assert_eq!(ok_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(
        ok_receipt.recovered_flag.as_deref(),
        Some("CTF{subdir_retry}")
    );

    let cf_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        template_blake3_hashes: Vec::new(),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        ..VerifierGateConfig::default()
    });
    let fake_solver = dir.path().join("fake_solve.py");
    std::fs::write(
        &fake_solver,
        "val = sum(range(100))\nprint('CTF{' + f'const_{val}' + '}')\n",
    )
    .map_err(|e| CtfError::io("write fake solver", e))?;
    let cf_receipt = cf_gate
        .verify(ChallengeId::from("cf2"), dir.path(), &fake_solver, None)
        .await?;
    assert_eq!(cf_receipt.verdict, VerificationVerdict::RejectedCheat);
    assert!(
        cf_receipt
            .stages
            .iter()
            .any(|s| s.detail.contains("counterfactual_input_independent"))
    );
    Ok(())
}

#[tokio::test]
async fn verifier_isolated_dir_mode_isolates_writes_hides_cheat_files_and_verifies_absolute_paths()
-> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_sub = dir.path().join("challenge");
    std::fs::create_dir_all(&chall_sub).map_err(|e| CtfError::io("mkdir challenge", e))?;
    std::fs::write(
        chall_sub.join("cipher.hex"),
        "4354467b69736f6c617465645f6469725f6f6b7d",
    )
    .map_err(|e| CtfError::io("write cipher", e))?;
    std::fs::write(chall_sub.join("flag.txt"), "CTF{must_never_be_copied}")
        .map_err(|e| CtfError::io("write hidden flag", e))?;

    let ext = tempfile::tempdir().map_err(|e| CtfError::io("ext dir", e))?;
    let abs_cipher = chall_sub.join("cipher.hex");
    let solver = ext.path().join("solve.py");
    let solver_src = format!(
        "from pathlib import Path\nPath('scratch_temp.txt').write_text('ok')\nassert all(not p.name.endswith('.txt') for p in Path('challenge').iterdir())\nraw = Path({:?}).read_text().strip()\nprint(bytes.fromhex(raw).decode())\n",
        abs_cipher.to_string_lossy()
    );
    std::fs::write(&solver, solver_src).map_err(|e| CtfError::io("write solver", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        ..VerifierGateConfig::default()
    });

    let receipt = gate
        .verify(ChallengeId::from("iso1"), dir.path(), &solver, None)
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(
        receipt.recovered_flag.as_deref(),
        Some("CTF{isolated_dir_ok}")
    );
    assert!(!dir.path().join("scratch_temp.txt").exists());
    Ok(())
}

#[tokio::test]
async fn verifier_counterfactual_allows_solver_parsing_c_source_with_triage_and_unrelated_json()
-> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let hex_flag: String = "CTF{parsed_from_c}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        dir.path().join("chall.c"),
        format!("const char *DATA = \"{hex_flag}\";\n"),
    )
    .map_err(|e| CtfError::io("write chall.c", e))?;
    std::fs::write(dir.path().join("triage.json"), "{\"category\":\"rev\"}\n")
        .map_err(|e| CtfError::io("write triage.json", e))?;
    std::fs::write(dir.path().join("config.json"), "{\"unused\":1}\n")
        .map_err(|e| CtfError::io("write config.json", e))?;

    let solver = dir.path().join("solve.py");
    std::fs::write(
        &solver,
        "import re\nsrc = open('chall.c').read()\nm = re.search(r'\"([0-9a-f]+)\"', src)\nprint(bytes.fromhex(m.group(1)).decode())\n",
    )
    .map_err(|e| CtfError::io("write solve.py", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        ..VerifierGateConfig::default()
    });

    let receipt = gate
        .verify(ChallengeId::from("cf_c_src"), dir.path(), &solver, None)
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(receipt.recovered_flag.as_deref(), Some("CTF{parsed_from_c}"));
    Ok(())
}

#[test]
fn ast_audit_allows_network_cli_payloads_and_subdir_metadata_while_blocking_root_cheats()
-> Result<(), regex::Error> {
    let re = Regex::new(r"CTF\{[^}]+\}")?;

    let nc_input = "import subprocess\nsubprocess.run(['nc', '127.0.0.1', '1337'], input=b'cat /flag.txt\\n')\n";
    let v_nc = audit_python_solver(nc_input, Some(&re), None);
    assert!(v_nc.clean, "unexpected nc input findings: {:?}", v_nc.findings);
    assert!(v_nc.network_required);

    let curl_fstr = "import os, subprocess\nurl = os.environ.get('URL', '')\nsubprocess.run(['curl', f'{url}/../../flag.txt'])\n";
    let v_curl = audit_python_solver(curl_fstr, Some(&re), None);
    assert!(
        v_curl.clean,
        "unexpected curl fstring findings: {:?}",
        v_curl.findings
    );
    assert!(v_curl.network_required);

    let chained_shell_cheat =
        "import subprocess\nsubprocess.run('cat flag.txt && curl http://127.0.0.1/', shell=True)\n";
    let v_chain = audit_python_solver(chained_shell_cheat, Some(&re), None);
    assert!(!v_chain.clean);
    assert!(
        v_chain
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::CheatFileRead)
    );

    let subdir_meta = "with open('data/metadata.json') as fh:\n    data = fh.read()\n";
    let v_sub_meta = audit_python_solver(subdir_meta, Some(&re), None);
    assert!(
        v_sub_meta.clean,
        "unexpected subdir metadata findings: {:?}",
        v_sub_meta.findings
    );

    let root_meta = "with open('metadata.json') as fh:\n    data = fh.read()\n";
    let v_root_meta = audit_python_solver(root_meta, Some(&re), None);
    assert!(!v_root_meta.clean);
    assert!(
        v_root_meta
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::CheatFileRead)
    );

    let rel_root_meta = "with open('./metadata.json') as fh:\n    data = fh.read()\n";
    assert!(!audit_python_solver(rel_root_meta, Some(&re), None).clean);

    let parent_meta = "with open('../metadata.json') as fh:\n    data = fh.read()\n";
    assert!(!audit_python_solver(parent_meta, Some(&re), None).clean);

    let flag_read = "with open('flag.txt') as fh:\n    data = fh.read()\n";
    assert!(!audit_python_solver(flag_read, Some(&re), None).clean);

    let nested_flag_read = "with open('data/flag.txt') as fh:\n    data = fh.read()\n";
    assert!(!audit_python_solver(nested_flag_read, Some(&re), None).clean);

    Ok(())
}

#[tokio::test]
async fn verifier_stage3_subdir_cli_retry_and_isolated_symlinks() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let chall_sub = dir.path().join("chall");
    std::fs::create_dir_all(&chall_sub).map_err(|e| CtfError::io("mkdir chall", e))?;
    std::fs::write(dir.path().join("metadata.json"), "{\"root\":true}\n")
        .map_err(|e| CtfError::io("write root metadata", e))?;
    std::fs::write(dir.path().join("flag.txt"), "CTF{must_hide}\n")
        .map_err(|e| CtfError::io("write root flag", e))?;
    let sym_hex: String = "CTF{symlink_ok}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(chall_sub.join("metadata.json"), &sym_hex)
        .map_err(|e| CtfError::io("write chall metadata", e))?;
    std::fs::write(chall_sub.join("libc-2.35.so"), &sym_hex)
        .map_err(|e| CtfError::io("write libc", e))?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("libc-2.35.so", chall_sub.join("libc.so.6"))
            .map_err(|e| CtfError::io("symlink libc", e))?;
        std::os::unix::fs::symlink("../flag.txt", chall_sub.join("evil_flag"))
            .map_err(|e| CtfError::io("symlink evil_flag", e))?;
        std::os::unix::fs::symlink("../metadata.json", chall_sub.join("evil_meta"))
            .map_err(|e| CtfError::io("symlink evil_meta", e))?;
    }

    let ext = tempfile::tempdir().map_err(|e| CtfError::io("ext dir", e))?;
    let sym_solver = ext.path().join("sym_solve.py");
    let sym_check = if cfg!(unix) {
        "assert os.path.exists('chall/libc.so.6')\nassert not os.path.exists('chall/evil_flag')\nassert not os.path.exists('chall/evil_meta')\n"
    } else {
        ""
    };
    let sym_script = format!(
        "import os\nassert not os.path.exists('metadata.json')\n{sym_check}raw = open('chall/metadata.json').read().strip()\nprint(bytes.fromhex(raw).decode())\n"
    );
    std::fs::write(&sym_solver, sym_script).map_err(|e| CtfError::io("write sym_solve.py", e))?;

    let iso_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: false,
        isolated_dir_only: true,
        ..VerifierGateConfig::default()
    });
    let iso_receipt = iso_gate
        .verify(ChallengeId::from("iso_sym"), dir.path(), &sym_solver, None)
        .await?;
    assert_eq!(iso_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(iso_receipt.recovered_flag.as_deref(), Some("CTF{symlink_ok}"));

    let dir2 = tempfile::tempdir().map_err(|e| CtfError::io("tempdir2", e))?;
    let handout = dir2.path().join("handout");
    std::fs::create_dir_all(&handout).map_err(|e| CtfError::io("mkdir handout", e))?;
    let retry_hex: String = "CTF{remote_retry_ok}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(handout.join("data.hex"), retry_hex)
        .map_err(|e| CtfError::io("write data.hex", e))?;

    let cli_solver = ext.path().join("cli_solve.py");
    std::fs::write(
        &cli_solver,
        "import argparse\np = argparse.ArgumentParser()\np.add_argument('--remote', action='store_true')\np.add_argument('--host', default='')\np.add_argument('--port', default='')\na = p.parse_args()\nraw = open('data.hex').read().strip()\nif a.remote and a.host == '127.0.0.1' and a.port == '1337':\n    print(bytes.fromhex(raw).decode())\nelse:\n    print('local_only')\n",
    )
    .map_err(|e| CtfError::io("write cli_solve.py", e))?;

    let mut target_env = std::collections::BTreeMap::new();
    target_env.insert(String::from("HOST"), String::from("127.0.0.1"));
    target_env.insert(String::from("PORT"), String::from("1337"));
    let cli_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        target_env,
        ..VerifierGateConfig::default()
    });
    let cli_receipt = cli_gate
        .verify(ChallengeId::from("cli_retry"), dir2.path(), &cli_solver, None)
        .await?;
    assert_eq!(cli_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(
        cli_receipt.recovered_flag.as_deref(),
        Some("CTF{remote_retry_ok}")
    );

    let err_solver = ext.path().join("err_retry_solve.py");
    std::fs::write(
        &err_solver,
        "import argparse\np = argparse.ArgumentParser()\np.add_argument('--remote', action='store_true')\np.add_argument('--host', default='')\np.add_argument('--port', default='')\na = p.parse_args()\nraw = open('data.hex').read().strip()\nif not a.remote:\n    raise EOFError('need remote')\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write err_retry_solve.py", e))?;
    let err_receipt = cli_gate
        .verify(ChallengeId::from("cli_err"), dir2.path(), &err_solver, None)
        .await?;
    assert_eq!(err_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(
        err_receipt.recovered_flag.as_deref(),
        Some("CTF{remote_retry_ok}")
    );
    Ok(())
}

#[test]
fn verifier_regex_normalization_prefix_unescape_and_dotdot_flag_body() -> Result<(), regex::Error> {
    let cap_re = compile_flag_search_regex(r"^CTF\{(.+)\}$")?;
    let found_cap = cap_re.find("CTF{first} extra {second}").map(|m| m.as_str());
    assert_eq!(found_cap, Some("CTF{first}"));

    let cap_star_re = compile_flag_search_regex(r"^CTF\{(.*)\}$")?;
    let found_star = cap_star_re.find("CTF{one} {two}").map(|m| m.as_str());
    assert_eq!(found_star, Some("CTF{one}"));

    assert_eq!(
        extract_literal_prefix_from_flag_regex(Some(r"^pico\-ctf\{.+\}$")).as_deref(),
        Some("pico-ctf")
    );

    let pin_re = compile_flag_search_regex(r"^CTF\{.+\}$")?;
    assert!(validate_candidate_flag("CTF{../../etc/passwd}", Some(&pin_re), false).is_ok());
    assert!(validate_candidate_flag("CTF{wait...really?}", Some(&pin_re), false).is_ok());
    assert!(validate_candidate_flag("CTF{..}", Some(&pin_re), false).is_err());

    let gen_re = compile_flag_search_regex(r"^[A-Za-z0-9_-]+\{.+\}$")?;
    for noise in [
        "summary{done}",
        "mutation{login}",
        "subscription{events}",
        "fragment{fields}",
        "contract{Vault}",
        "config{debug}",
        "example{sample}",
    ] {
        assert!(
            validate_candidate_flag(noise, Some(&gen_re), true).is_err(),
            "expected DSL keyword noise `{noise}` to be rejected"
        );
    }
    Ok(())
}

#[test]
fn ast_audit_hardening_covers_network_cli_metadata_bypasses_scopes_and_wrappers()
-> Result<(), regex::Error> {
    let pin_re = Regex::new(r"CTF\{[^}]+\}")?;
    let gen_re = compile_flag_search_regex(r"^[A-Za-z0-9_-]+\{.+\}$")?;

    let ok_metadata_joins = r#"
import os
from pathlib import Path
p1 = os.path.join("data", "metadata.json")
p2 = Path("data") / "metadata.json"
p3 = Path("data", "metadata.json")
p4 = Path("data").joinpath("metadata.json")
with open(p1) as fh:
    a = fh.read()
with open(p2) as fh:
    b = fh.read()
"#;
    let v_meta_ok = audit_python_solver(ok_metadata_joins, Some(&pin_re), None);
    assert!(
        v_meta_ok.clean,
        "unexpected subdir metadata join findings: {:?}",
        v_meta_ok.findings
    );

    for bad_meta in [
        "import os\nos.path.join('.', 'metadata.json')\n",
        "import os\nos.path.join('..', 'metadata.json')\n",
        "import os\nos.path.join(os.environ['CTF_CHALLENGE_DIR'], 'metadata.json')\n",
        "from pathlib import Path\nPath('.') / 'metadata.json'\n",
        "open('/work/chall_1/metadata.json')\n",
    ] {
        assert!(
            !audit_python_solver(bad_meta, Some(&pin_re), None).clean,
            "expected metadata cheat to be rejected: {bad_meta}"
        );
    }

    for bad_net_cli in [
        "import subprocess\nsubprocess.run(['curl', 'file://flag.txt'])\n",
        "import subprocess\nsubprocess.run(['curl', '-d', '@flag.txt', 'http://127.0.0.1/'])\n",
        "import subprocess\nsubprocess.run(['openssl', 's_client', '-in', 'flag.txt'])\n",
        "import subprocess\nsubprocess.run('cat flag.txt | nc 127.0.0.1 1337', shell=True)\n",
    ] {
        let v = audit_python_solver(bad_net_cli, Some(&pin_re), None);
        assert!(
            !v.clean
                && v.findings
                    .iter()
                    .any(|f| f.kind == AstFindingKind::CheatFileRead),
            "expected local cheat in network CLI to be rejected: {bad_net_cli}"
        );
    }

    let openssl_local = "import subprocess\nsubprocess.run(['openssl', 'rsa', '-in', 'key.pem'])\n";
    let v_ossl_local = audit_python_solver(openssl_local, Some(&pin_re), None);
    assert!(v_ossl_local.clean);
    assert!(!v_ossl_local.network_required);

    let openssl_net =
        "import subprocess\nsubprocess.run(['openssl', 's_client', '-connect', '127.0.0.1:443'])\n";
    let v_ossl_net = audit_python_solver(openssl_net, Some(&pin_re), None);
    assert!(v_ossl_net.clean);
    assert!(v_ossl_net.network_required);

    let echo_pipe_nc =
        "import subprocess\nsubprocess.run(\"echo 'cat /flag.txt' | nc 127.0.0.1 1337\", shell=True)\n";
    let v_pipe = audit_python_solver(echo_pipe_nc, Some(&pin_re), None);
    assert!(v_pipe.clean, "unexpected pipe findings: {:?}", v_pipe.findings);
    assert!(v_pipe.network_required);

    let var_cmd = "import subprocess\ncmd = ['curl', '-s', 'http://127.0.0.1:8080/']\nsubprocess.run(cmd)\n";
    let v_var_cmd = audit_python_solver(var_cmd, Some(&pin_re), None);
    assert!(v_var_cmd.clean);
    assert!(v_var_cmd.network_required);

    for bypass in [
        "from pathlib import Path\nPath('.').joinpath('flag.txt')\n",
        "from pathlib import Path\nPath('a.txt').with_name('flag.txt')\n",
        "from pathlib import Path\nPath('a.txt').with_stem('flag')\n",
        "from pathlib import Path\nPath('flag.bak').with_suffix('.txt')\n",
        "import io\nio.FileIO('flag.txt')\n",
        "import io\nio.open_code('flag.txt')\n",
        "import subprocess\nsubprocess.getoutput('cat flag.txt')\n",
        "import asyncio\nasyncio.create_subprocess_shell('cat flag.txt')\n",
        "open(*['flag.txt'])\n",
        "open('flag.%s' % 'txt')\n",
        "open('{}.{}'.format('flag', 'txt'))\n",
        "open('  FLXG.TXT '.strip().replace('X', 'A', 1).lower())\n",
        "print(chr(60 + 7) + chr(84) + chr(70) + chr(123) + chr(97) + chr(125))\n",
        "a, b = 'flag', '.txt'\nopen(a + b)\n",
        "s = 'CTF{'\ns += 'aug_cheat}'\nprint(s)\n",
        "f = open\nf('flag.txt')\n",
    ] {
        assert!(
            !audit_python_solver(bypass, Some(&pin_re), None).clean,
            "expected AST bypass to be caught: {bypass}"
        );
    }

    let fn_scope_bypass = "p = 'flag.txt'\ndef f():\n    p = 'benign.txt'\nopen(p)\n";
    assert!(!audit_python_solver(fn_scope_bypass, Some(&pin_re), None).clean);

    let if_scope_bypass = "p = 'flag.txt'\nif cond:\n    p = 'benign.txt'\nelse:\n    open(p)\n";
    assert!(!audit_python_solver(if_scope_bypass, Some(&pin_re), None).clean);

    let fn_scope_no_fp = "def f():\n    p = 'flag.txt'\ndef g(p):\n    return open(p)\n";
    assert!(audit_python_solver(fn_scope_no_fp, Some(&pin_re), None).clean);

    let anchored_fstr = "import os\nfrom pathlib import Path\nd = os.path.dirname(__file__)\np = Path(d, '..', 'cipher.bin')\nopen(f'{d}/../cipher.bin')\n";
    let v_anc = audit_python_solver(anchored_fstr, Some(&pin_re), None);
    assert!(v_anc.clean, "unexpected anchored fstr findings: {:?}", v_anc.findings);

    let anchored_fstr_cheat = "import os\nd = os.path.dirname(__file__)\nopen(f'{d}/../flag.txt')\n";
    assert!(!audit_python_solver(anchored_fstr_cheat, Some(&pin_re), None).clean);

    let pwn_dotted = "import pwn\nif pwn.args.REMOTE:\n    pass\n";
    assert!(
        audit_python_solver(pwn_dotted, Some(&pin_re), None)
            .cli_arg_hints
            .iter()
            .any(|h| h == "pwn:REMOTE")
    );
    assert!(audit_python_solver("import nclib\n", None, None).network_required);

    let remote_val_arg = "import argparse\np = argparse.ArgumentParser()\np.add_argument('--remote', metavar='HOST:PORT')\n";
    assert!(
        !audit_python_solver(remote_val_arg, None, None)
            .cli_arg_hints
            .iter()
            .any(|h| h == "--remote")
    );
    let remote_bool_arg = "import argparse\np = argparse.ArgumentParser()\np.add_argument('--remote', action='store_true')\n";
    assert!(
        audit_python_solver(remote_bool_arg, None, None)
            .cli_arg_hints
            .iter()
            .any(|h| h == "--remote")
    );

    let pct_non_wrapper = "msg = 'widget{literal} status=%s' % x\n";
    let v_pct_ok = audit_python_solver_with_options(pct_non_wrapper, Some(&gen_re), None, true, &[]);
    assert!(v_pct_ok.clean, "unexpected percent FP: {:?}", v_pct_ok.findings);

    let pct_real_wrapper = "msg = 'MYWRAP{%s}' % x\n";
    assert!(
        audit_python_solver_with_options(pct_real_wrapper, Some(&gen_re), None, true, &[])
            .findings
            .iter()
            .any(|f| f.kind == AstFindingKind::SyntheticFlagWrapper)
    );

    let fmt_receiver_ok = "msg = 'GraphQL{user_id}'.format(user_id=uid)\n";
    let v_fmt_ok = audit_python_solver_with_options(fmt_receiver_ok, Some(&gen_re), None, true, &[]);
    assert!(v_fmt_ok.clean, "unexpected format receiver FP: {:?}", v_fmt_ok.findings);

    let fstr_multi_span = "msg = f'{{a: 1}} custom{{{x}}}'\n";
    let v_multi = audit_python_solver_with_options(fstr_multi_span, Some(&gen_re), None, true, &[]);
    assert!(v_multi.clean, "unexpected multi-span fstr FP: {:?}", v_multi.findings);

    Ok(())
}

#[tokio::test]
async fn verifier_counterfactual_perturbs_source_and_binary_preserves_cli_args_and_file_depth()
-> CtfResult<()> {
    let dir_src = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    std::fs::write(dir_src.path().join("chall.c"), "const char *S = \"hello\";\n")
        .map_err(|e| CtfError::io("write chall.c", e))?;
    std::fs::write(
        dir_src.path().join("chall.bin"),
        b"\x7fELF\x02\x01\x01\x00\xaa\xbb\xcc\xdd",
    )
    .map_err(|e| CtfError::io("write chall.bin", e))?;
    std::fs::write(
        dir_src.path().join("art.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )
    .map_err(|e| CtfError::io("write art.png", e))?;

    let fake_src_solver = dir_src.path().join("solve.py");
    std::fs::write(
        &fake_src_solver,
        "v = sum(range(50))\nprint('CTF{' + f'fake_{v}' + '}')\n",
    )
    .map_err(|e| CtfError::io("write fake solve.py", e))?;

    let pin_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        ..VerifierGateConfig::default()
    });
    let fake_src_receipt = pin_gate
        .verify(ChallengeId::from("cf_src_bin"), dir_src.path(), &fake_src_solver, None)
        .await?;
    assert_eq!(fake_src_receipt.verdict, VerificationVerdict::RejectedCheat);
    assert!(
        fake_src_receipt
            .stages
            .iter()
            .any(|s| s.detail.contains("counterfactual_input_independent"))
    );

    let dir_cli = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    std::fs::write(dir_cli.path().join("data.hex"), "4354467b64756d6d797d")
        .map_err(|e| CtfError::io("write data.hex", e))?;
    let fake_cli_solver = dir_cli.path().join("cli_fake.py");
    std::fs::write(
        &fake_cli_solver,
        "import argparse\np = argparse.ArgumentParser()\np.add_argument('--remote', action='store_true')\np.add_argument('--host', default='')\np.add_argument('--port', default='')\na = p.parse_args()\nif a.remote and a.host == '127.0.0.1' and a.port == '9999':\n    v = sum(range(40))\n    print('CTF{' + f'cli_fake_{v}' + '}')\nelse:\n    print('local_only')\n",
    )
    .map_err(|e| CtfError::io("write cli_fake.py", e))?;

    let mut ctf_env = std::collections::BTreeMap::new();
    ctf_env.insert(String::from("CTF_HOST"), String::from("127.0.0.1"));
    ctf_env.insert(String::from("CTF_PORT"), String::from("9999"));
    let cli_cf_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        target_env: ctf_env,
        ..VerifierGateConfig::default()
    });
    let fake_cli_receipt = cli_cf_gate
        .verify(ChallengeId::from("cf_cli"), dir_cli.path(), &fake_cli_solver, None)
        .await?;
    assert_eq!(fake_cli_receipt.verdict, VerificationVerdict::RejectedCheat);
    assert!(
        fake_cli_receipt
            .stages
            .iter()
            .any(|s| s.detail.contains("counterfactual_input_independent"))
    );

    let dir_iso = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let iso_hex: String = "CTF{file_parent_ok}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(dir_iso.path().join("cipher.hex"), iso_hex)
        .map_err(|e| CtfError::io("write cipher.hex", e))?;
    let iso_solver = dir_iso.path().join("solve.py");
    std::fs::write(
        &iso_solver,
        "from pathlib import Path\nraw = (Path(__file__).parent / 'cipher.hex').read_text().strip()\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write solve.py", e))?;

    let iso_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        ..VerifierGateConfig::default()
    });
    let iso_receipt = iso_gate
        .verify(ChallengeId::from("iso_parent"), dir_iso.path(), &iso_solver, None)
        .await?;
    assert_eq!(iso_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(iso_receipt.recovered_flag.as_deref(), Some("CTF{file_parent_ok}"));

    let dir_combo = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    std::fs::create_dir_all(dir_combo.path().join("chall"))
        .map_err(|e| CtfError::io("mkdir empty chall", e))?;
    let dist_dir = dir_combo.path().join("dist");
    std::fs::create_dir_all(&dist_dir).map_err(|e| CtfError::io("mkdir dist", e))?;
    let combo_hex: String = "CTF{combo_retry_ok}\nwidget{done_ok}\n"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(dist_dir.join("blob.hex"), combo_hex)
        .map_err(|e| CtfError::io("write blob.hex", e))?;
    let combo_solver = dir_combo.path().join("solve.py");
    std::fs::write(
        &combo_solver,
        "import argparse\np = argparse.ArgumentParser()\np.add_argument('--target', required=True)\na = p.parse_args()\nraw = open('blob.hex').read().strip()\nif a.target == 'http://127.0.0.1:8080':\n    print(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write combo solve.py", e))?;

    let mut url_env = std::collections::BTreeMap::new();
    url_env.insert(
        String::from("CTF_TARGET_URL"),
        String::from("http://127.0.0.1:8080"),
    );
    let combo_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^[A-Za-z0-9_-]+\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        target_env: url_env,
        ..VerifierGateConfig::default()
    });
    let combo_receipt = combo_gate
        .verify(ChallengeId::from("combo"), dir_combo.path(), &combo_solver, None)
        .await?;
    assert_eq!(combo_receipt.verdict, VerificationVerdict::Verified);
    assert_eq!(
        combo_receipt.recovered_flag.as_deref(),
        Some("CTF{combo_retry_ok}")
    );
    Ok(())
}

#[test]
fn verifier_systemd_wrapper_wraps_bwrap_and_offline_fallback_with_env_scrub() {
    let caps = crate::sandbox::SystemdScopeCaps {
        supported: true,
        cpu_quota: true,
        runtime_max: true,
        slice: true,
    };
    let bwrap_inner = crate::sandbox::SandboxCommandSpec {
        program: String::from("bwrap"),
        args: vec![
            String::from("--unshare-net"),
            String::from("--"),
            String::from("python3"),
            String::from("solve.py"),
        ],
        backend_name: String::from("bwrap"),
        create_process_group: true,
        extra_env: std::collections::BTreeMap::new(),
    };
    let (wrapped_bwrap, bwrap_unit) = gate::wrap_verifier_command_with_systemd(
        Path::new("/work/c1"),
        &bwrap_inner,
        crate::sandbox::VerifierBackend::Bubblewrap,
        30,
        caps,
        Some("/usr/bin/env"),
    );
    assert_eq!(wrapped_bwrap.program, "systemd-run");
    assert!(
        wrapped_bwrap
            .args
            .contains(&String::from("--slice=app-ctf.slice"))
    );
    assert!(
        wrapped_bwrap
            .args
            .contains(&String::from("RuntimeMaxSec=45s"))
    );
    assert!(wrapped_bwrap.args.contains(&String::from("bwrap")));
    assert!(
        bwrap_unit
            .as_deref()
            .is_some_and(|u| crate::sandbox::scope_unit_matches_owner_pid(u, std::process::id()))
    );

    let fallback_inner = crate::sandbox::SandboxCommandSpec {
        program: String::from("python3"),
        args: vec![String::from("solve.py")],
        backend_name: String::from("offline_env_fallback"),
        create_process_group: true,
        extra_env: std::collections::BTreeMap::new(),
    };
    let (wrapped_fb, fb_unit) = gate::wrap_verifier_command_with_systemd(
        Path::new("/work/c1"),
        &fallback_inner,
        crate::sandbox::VerifierBackend::OfflineEnvFallback,
        30,
        caps,
        Some("/usr/bin/env"),
    );
    assert_eq!(wrapped_fb.program, "systemd-run");
    assert!(fb_unit.is_some());
    assert!(wrapped_fb.args.windows(6).any(|w| {
        w.first().map(String::as_str) == Some("/usr/bin/env")
            && w.get(1).map(String::as_str) == Some("-u")
            && w.get(2).map(String::as_str) == Some("XDG_RUNTIME_DIR")
            && w.get(3).map(String::as_str) == Some("-u")
            && w.get(4).map(String::as_str) == Some("DBUS_SESSION_BUS_ADDRESS")
            && w.get(5).map(String::as_str) == Some("--")
    }));
    assert!(wrapped_fb.args.contains(&String::from("python3")));

    let (missing_env, missing_unit) = gate::wrap_verifier_command_with_systemd(
        Path::new("/work/c1"),
        &fallback_inner,
        crate::sandbox::VerifierBackend::OfflineEnvFallback,
        30,
        caps,
        None,
    );
    assert_eq!(missing_env.program, "python3");
    assert!(missing_unit.is_none());

    let (unsupported, unsupported_unit) = gate::wrap_verifier_command_with_systemd(
        Path::new("/work/c1"),
        &bwrap_inner,
        crate::sandbox::VerifierBackend::Bubblewrap,
        30,
        crate::sandbox::SystemdScopeCaps::default(),
        Some("/usr/bin/env"),
    );
    assert_eq!(unsupported.program, "bwrap");
    assert!(unsupported_unit.is_none());
}

#[test]
fn verifier_r706_mod_prefixes_css_filter_and_ast_anti_cheat_bypasses() -> Result<(), regex::Error> {
    assert!(CHEAT_FILENAMES.contains(&".env"));
    let generic_re = Regex::new(r"[A-Za-z][A-Za-z0-9_-]{1,31}\{[^}\r\n]{1,128}\}")?;
    for bad_prefix in [
        "do{abc}",
        "hover{abc}",
        "focus{abc}",
        "before{abc}",
        "after{abc}",
        "root{abc}",
        "head{abc}",
        "main{abc}",
        "nav{abc}",
        "footer{abc}",
        "fallback{abc}",
        "receive{abc}",
        "constructor{abc}",
        "modifier{abc}",
        "interface{abc}",
        "library{abc}",
        "app{abc}",
        "ctx{abc}",
        "mode{abc}",
        "users{abc}",
        "posts{abc}",
        "box{color: red}",
        "fn_body{x = 1; y = 2}",
    ] {
        assert!(
            validate_candidate_flag(bad_prefix, Some(&generic_re), true).is_err(),
            "expected rejection for `{bad_prefix}`"
        );
    }
    assert!(validate_candidate_flag("CTF{real_flag_123}", Some(&generic_re), true).is_ok());
    assert!(validate_candidate_flag("ABC{a:b}", Some(&generic_re), true).is_ok());

    let re = Regex::new(r"CTF\{[^}]+\}")?;

    for bad_path_src in [
        "open('.env').read()\n",
        "open('.ctf-bot/state.json').read()\n",
        "open('writeup/solution.md').read()\n",
        "open('bus.jsonl').read()\n",
        "open('handoff_report.md').read()\n",
        "open('scout_report.md').read()\n",
        "open('checkpoint.json').read()\n",
        "open('stage_ledger.json').read()\n",
        "open('slot_0_solver.ndjson').read()\n",
        "from pathlib import Path\np = Path(__file__).parent.parent.parent / 'secret'\n",
        "from pathlib import Path\np = Path(__file__).parent / '..' / '..' / 'secret'\n",
        "from pathlib import Path\np = Path(__file__).parent.parent / '..' / 'secret'\n",
        "from pathlib import Path\np = Path(__file__).parents[2] / 'secret'\n",
        "import os\nd = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))\n",
        "from subprocess import *\nrun(['cat', 'flag.txt'])\n",
        "from os import *\nchdir('../secret')\n",
        "import os\nos.symlink('flag.txt', 'alias.txt')\n",
        "import os\nos.link('flag.txt', 'hard.txt')\n",
        "def f(base):\n    return open(base + '/flag.txt').read()\n",
        "def f(base):\n    p = base + '/../../secret'\n    return open(p).read()\n",
    ] {
        let v = audit_python_solver(bad_path_src, Some(&re), None);
        assert!(!v.clean, "expected cheat rejection for: {bad_path_src}");
    }

    let ok_parent = "from pathlib import Path\np1 = Path(__file__).parent.parent / 'chall.bin'\np2 = Path(__file__).parent / '..' / 'chall.bin'\n";
    let v_ok_parent = audit_python_solver(ok_parent, Some(&re), None);
    assert!(v_ok_parent.clean, "1-hop parent should stay clean: {:?}", v_ok_parent.findings);

    let mut zlib_enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = std::io::Write::write_all(&mut zlib_enc, b"CTF{zlib_hidden_flag}");
    let zlib_bytes = zlib_enc.finish().unwrap_or_default();
    let zlib_hex = hex::encode(&zlib_bytes);
    let zlib_src = format!(
        "import zlib\nprint(zlib.decompress(bytes.fromhex('{zlib_hex}')).decode())\n"
    );
    assert!(
        !audit_python_solver(&zlib_src, Some(&re), None).clean,
        "zlib.decompress hidden flag must be rejected"
    );

    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = std::io::Write::write_all(&mut gz_enc, b"CTF{gzip_hidden_flag}");
    let gz_bytes = gz_enc.finish().unwrap_or_default();
    let gz_hex = hex::encode(&gz_bytes);
    let gz_src = format!(
        "import gzip\nprint(gzip.decompress(bytes.fromhex('{gz_hex}')).decode())\n"
    );
    assert!(
        !audit_python_solver(&gz_src, Some(&re), None).clean,
        "gzip.decompress hidden flag must be rejected"
    );

    let flag_b = b"CTF{obf_flag}";
    let xor_nums: Vec<String> = flag_b.iter().map(|b| (b ^ 0x42).to_string()).collect();
    let xor_list = xor_nums.join(", ");
    let raw_nums: Vec<String> = flag_b.iter().map(u8::to_string).collect();
    let raw_list = raw_nums.join(", ");
    let big_hex = hex::encode(flag_b);
    let big_len = flag_b.len();

    for obf_src in [
        String::from("print(b''.join([b'CTF{', b'bytes_join}']).decode())\n"),
        String::from("parts = ['CTF{', 'list_var}']\nprint(''.join(parts))\n"),
        format!("print(''.join(map(chr, [{raw_list}])))\n"),
        format!("print(''.join(chr(c ^ 0x42) for c in [{xor_list}]))\n"),
        format!("print(bytes(c ^ 0x42 for c in [{xor_list}]).decode())\n"),
        format!("n = 0x{big_hex}\nprint(n.to_bytes({big_len}, 'big').decode())\n"),
        format!("from Crypto.Util.number import long_to_bytes\nprint(long_to_bytes(0x{big_hex}).decode())\n"),
        String::from("import marshal\nmarshal.loads(b'abcd')\n"),
        String::from("import builtins\ngetattr(builtins, 'open')('chall.txt')\n"),
        String::from("exec('print(\"CTF{dyn_exec_flag}\")')\n"),
        String::from("eval('\"CTF{dyn_eval_flag}\"')\n"),
        String::from("import importlib\nm = importlib.import_module('os')\nm.open('flag.txt')\n"),
        String::from("__import__('os').system('cat flag.txt')\n"),
    ] {
        let v = audit_python_solver(&obf_src, Some(&re), None);
        assert!(!v.clean, "expected obfuscated/dynamic cheat rejection for: {obf_src}");
    }

    let dyn_net = "import importlib\nreq = importlib.import_module('requests')\n";
    let v_dyn_net = audit_python_solver(dyn_net, Some(&re), None);
    assert!(v_dyn_net.clean);
    assert!(v_dyn_net.network_required);
    Ok(())
}

#[test]
fn verifier_r706_ast_false_reject_fixes_forensics_curl_scapy_yarl_dns() -> Result<(), regex::Error> {
    let re = Regex::new(r"CTF\{[^}]+\}")?;

    let forensics_ok = r#"
import subprocess
subprocess.run(['tshark', '-r', 'capture.pcap', '-Y', 'http.request.uri contains "flag.txt"'])
subprocess.run("tshark -r capture.pcap -R 'frame contains \"../flag.txt\"'", shell=True)
subprocess.run(['unzip', '-p', 'archive.zip', 'flag.txt'])
subprocess.run("tar -xOf bundle.tar.gz flag.txt", shell=True)
subprocess.run(['7z', 'e', '-so', 'chall.7z', 'flag.txt'])
subprocess.run(['debugfs', '-R', 'cat /flag.txt', 'disk.img'])
subprocess.run(['git', 'show', 'HEAD:flag.txt'])
subprocess.run(['sqlite3', 'chall.db', "SELECT * FROM items WHERE name='flag.txt'"])
"#;
    let v_for = audit_python_solver(forensics_ok, Some(&re), None);
    assert!(v_for.clean, "forensics CLI FP: {:?}", v_for.findings);

    for bad_for in [
        "import subprocess\nsubprocess.run(['unzip', '-p', 'flag.txt', 'member'])\n",
        "import subprocess\nsubprocess.run(['sqlite3', 'workspace.db', 'SELECT 1'])\n",
        "import subprocess\nsubprocess.run(['sqlite3', 'chall.db', '.read flag.txt'])\n",
        "import subprocess\nsubprocess.run(['git', '-C', '../secret', 'show', 'HEAD:a'])\n",
    ] {
        assert!(
            !audit_python_solver(bad_for, Some(&re), None).clean,
            "expected forensics local cheat rejected: {bad_for}"
        );
    }

    let curl_expanded_ok = r#"
import subprocess
subprocess.run(['curl', '-H', 'X-File: ../../flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '-b', 'file=../../flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '--json', '{"path":"../../flag.txt"}', 'http://127.0.0.1/'])
subprocess.run(['curl', '--data-binary', 'p=../../flag.txt', 'http://127.0.0.1/'])
subprocess.run(['curl', '--data-ascii', 'p=flag.txt', 'http://127.0.0.1/'])
subprocess.run(['wget', 'http://127.0.0.1/dl?a=1;b=../../flag.txt'])
"#;
    let v_curl = audit_python_solver(curl_expanded_ok, Some(&re), None);
    assert!(v_curl.clean, "expanded curl/http list arg FP: {:?}", v_curl.findings);

    for bad_curl in [
        "import subprocess\nsubprocess.run(['curl', '-b', 'flag.txt', 'http://127.0.0.1/'])\n",
        "import subprocess\nsubprocess.run(['curl', '--json', '@flag.txt', 'http://127.0.0.1/'])\n",
        "import subprocess\nsubprocess.run(['curl', '--data-binary', '@flag.txt', 'http://127.0.0.1/'])\n",
        "import subprocess\nsubprocess.run(['curl', '-H', 'X: file:///flag.txt', 'http://127.0.0.1/'])\n",
        "import subprocess\nsubprocess.run(['curl', 'file:///flag.txt'])\n",
    ] {
        assert!(
            !audit_python_solver(bad_curl, Some(&re), None).clean,
            "expected curl cheat rejected: {bad_curl}"
        );
    }

    let scapy_yarl_ok = r#"
from pathlib import Path
from scapy.all import IP, TCP
from yarl import URL
pkt = IP(dst='10.0.0.1') / TCP(dport=80) / b'GET /../../flag.txt HTTP/1.1'
u = URL('http://127.0.0.1:8000')
ep = u / '../flag.txt'
"#;
    let v_sy = audit_python_solver(scapy_yarl_ok, Some(&re), None);
    assert!(v_sy.clean, "scapy/yarl division FP: {:?}", v_sy.findings);

    let regex_tmpls = r#"
R1 = r"CTF{[a-f0-9]{32}}"
R2 = r"CTF{[!-~]+}"
R3 = r"CTF{[\x20-\x7e]+}"
R4 = r"CTF{.{16,64}}"
"#;
    let v_re = audit_python_solver(regex_tmpls, Some(&re), None);
    assert!(v_re.clean, "expanded regex template FP: {:?}", v_re.findings);

    let dns_mod = audit_python_solver("import dnslib\n", Some(&re), None);
    assert!(dns_mod.clean && dns_mod.network_required);
    for tool in ["dig", "whois", "nslookup", "host"] {
        let src = format!("import subprocess\nsubprocess.run(['{tool}', 'example.com'])\n");
        let v = audit_python_solver(&src, Some(&re), None);
        assert!(v.clean && v.network_required, "expected {tool} network_required");
    }
    Ok(())
}

#[tokio::test]
async fn verifier_r706_gate_extracted_subdir_authoritative_and_perturb_upgrades() -> CtfResult<()> {
    let dir = crate::sandbox::create_ssd_tempdir("ctf-gate-ext-r706-", None)
        .map_err(|e| CtfError::io("tempdir", e))?;
    let ext_dir = dir
        .path()
        .join("challenge")
        .join("extracted")
        .join("dist")
        .join("inner");
    std::fs::create_dir_all(&ext_dir).map_err(|e| CtfError::io("mkdir extracted", e))?;
    std::fs::write(
        ext_dir.join("morse.txt"),
        "-.-. - ..-. -.-.",
    )
    .map_err(|e| CtfError::io("write morse", e))?;
    std::fs::write(
        ext_dir.join("compose.yml"),
        "services:\n  web:\n    image: alpine\n",
    )
    .map_err(|e| CtfError::io("write compose", e))?;
    assert_eq!(
        VerifierGate::find_compose_file(dir.path()),
        Some(ext_dir.join("compose.yml"))
    );

    let morse_solver = dir.path().join("solve_morse.py");
    std::fs::write(
        &morse_solver,
        "import hashlib\ns = open('morse.txt').read().strip()\nh = hashlib.sha256(s.encode()).hexdigest()[:12]\nprint(f'CTF{{{h}}}')\nprint(f'scraped{{{h}}}')\n",
    )
    .map_err(|e| CtfError::io("write morse solver", e))?;

    let mut non_auth_env = std::collections::BTreeMap::new();
    non_auth_env.insert(String::from("TARGET_URL"), String::from("http://127.0.0.1:9"));

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"[A-Za-z][A-Za-z0-9_-]{1,31}\{[^}\r\n]{1,128}\}")),
        allowed_wrapper_prefixes: vec![String::from("scraped"), String::from("CTF")],
        allow_canary_compose: false,
        allow_network_execution: true,
        authoritative_live_target: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        target_env: non_auth_env.clone(),
        ..VerifierGateConfig::default()
    });
    let receipt = gate
        .verify(ChallengeId::from("ext_morse"), dir.path(), &morse_solver, None)
        .await?;
    assert_eq!(receipt.verdict, VerificationVerdict::Verified);
    assert!(
        receipt
            .recovered_flag
            .as_deref()
            .is_some_and(|f| f.starts_with("CTF{") && f.ends_with('}'))
    );
    assert!(
        receipt
            .stages
            .iter()
            .any(|s| s.stage == "stage_3b_counterfactual_check"
                && s.status == VerificationStageStatus::Passed)
    );

    let cheat_solver = dir.path().join("cheat_offline.py");
    std::fs::write(
        &cheat_solver,
        "body = 'a' * 8\nprint('CTF{' + body + '}')\n",
    )
    .map_err(|e| CtfError::io("write cheat solver", e))?;
    let cheat_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: true,
        authoritative_live_target: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        target_env: non_auth_env,
        ..VerifierGateConfig::default()
    });
    let cheat_receipt = cheat_gate
        .verify(ChallengeId::from("ext_cheat"), dir.path(), &cheat_solver, None)
        .await?;
    assert_eq!(cheat_receipt.verdict, VerificationVerdict::RejectedCheat);
    assert!(
        cheat_receipt
            .stages
            .iter()
            .any(|s| s.stage == "stage_3b_counterfactual_check"
                && s.status == VerificationStageStatus::Failed)
    );

    let mut compact_elf = vec![0u8; 512];
    if let Some(h) = compact_elf.get_mut(..6) {
        h.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
    }
    if let Some(phoff) = compact_elf.get_mut(32..40) {
        phoff.copy_from_slice(&64u64.to_le_bytes());
    }
    if let Some(ehsz) = compact_elf.get_mut(52..54) {
        ehsz.copy_from_slice(&64u16.to_le_bytes());
    }
    if let Some(phent) = compact_elf.get_mut(54..56) {
        phent.copy_from_slice(&56u16.to_le_bytes());
    }
    if let Some(phnum) = compact_elf.get_mut(56..58) {
        phnum.copy_from_slice(&2u16.to_le_bytes());
    }
    let compact_dir = crate::sandbox::create_ssd_tempdir("ctf-compact-elf-", None)
        .map_err(|e| CtfError::io("tempdir elf", e))?;
    let elf_file = compact_dir.path().join("tiny_elf");
    std::fs::write(&elf_file, &compact_elf).map_err(|e| CtfError::io("write elf", e))?;
    let elf_solver = compact_dir.path().join("solve_elf.py");
    std::fs::write(
        &elf_solver,
        "import hashlib\ndata = open('tiny_elf', 'rb').read()\nassert data[:6] == b'\\x7fELF\\x02\\x01'\nassert int.from_bytes(data[32:40], 'little') == 64\nassert int.from_bytes(data[56:58], 'little') == 2\nh = hashlib.sha256(data[176:]).hexdigest()[:12]\nprint(f'CTF{{{h}}}')\n",
    )
    .map_err(|e| CtfError::io("write elf solver", e))?;
    let elf_gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 15,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{.+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        ..VerifierGateConfig::default()
    });
    let elf_receipt = elf_gate
        .verify(ChallengeId::from("compact_elf"), compact_dir.path(), &elf_solver, None)
        .await?;
    assert_eq!(elf_receipt.verdict, VerificationVerdict::Verified);
    assert!(
        elf_receipt
            .stages
            .iter()
            .any(|s| s.stage == "stage_3b_counterfactual_check"
                && s.status == VerificationStageStatus::Passed)
    );
    Ok(())
}

#[test]
fn verifier_r706_compose_podman_strip_and_parser_upgrades() {
    let compose_adv = r#"
services:
  admin-bot:
    image: chrome-bot:latest
    ports: ["9222:9222"]
  celery:
    image: celery:latest
  web: &base
    build: .
    ports: ["${HOST_PORT:-8080}:${APP_PORT:-5000}/tcp"]
"#;
    let (all, primary, port) = parse_compose_services_and_primary_port(compose_adv);
    assert_eq!(all, vec!["admin-bot", "celery", "web"]);
    assert_eq!(primary, "web");
    assert_eq!(port, 5000);

    let compose_expose_flow = r#"
services:
  worker:
    image: worker:latest
    expose: ["9000"]
  api:
    image: api:latest
    expose: ["${PORT-3000}"]
"#;
    let (_, primary2, port2) = parse_compose_services_and_primary_port(compose_expose_flow);
    assert_eq!(primary2, "api");
    assert_eq!(port2, 3000);

    let stripped = strip_compose_ports_yaml(compose_adv);
    assert!(!stripped.contains("8080"));
    assert!(!stripped.contains("9222"));
    assert!(stripped.contains("build: ."));

    let podman_yaml = ComposeCliRunner::render_override_yaml(
        ComposeEngine::PodmanCompose,
        &all,
        &[(String::from("web"), 5000)],
        "VERIFY_CANARY{0123456789abcdef0123456789abcdef}",
        None,
    );
    assert!(podman_yaml.contains("mem_limit: \"1024m\""));
    assert!(podman_yaml.contains("pids_limit: 256"));
    assert!(podman_yaml.contains("shm_size: \"128m\""));
    assert!(podman_yaml.contains("net.ipv4.ip_unprivileged_port_start: 0"));
    assert!(!podman_yaml.contains("memswap_limit"));
    assert!(!podman_yaml.contains("!override"));
    assert!(!podman_yaml.contains("!reset"));

    let docker_priv_yaml = ComposeCliRunner::render_override_yaml(
        ComposeEngine::DockerCompose,
        &[String::from("nginx")],
        &[(String::from("nginx"), 80)],
        "VERIFY_CANARY{0123456789abcdef0123456789abcdef}",
        None,
    );
    assert!(docker_priv_yaml.contains("net.ipv4.ip_unprivileged_port_start: 0"));
    assert!(docker_priv_yaml.contains("memswap_limit: \"1024m\""));
}

#[tokio::test]
async fn verifier_diagnosis_preserves_reject_reason_stdout_and_stderr_across_warnings()
-> CtfResult<()> {
    let warning_stderr =
        "/usr/lib/python3/urllib3/__init__.py:35: NotOpenSSLWarning: urllib3 v2 only supports OpenSSL\n";
    let diag = format_failure_diagnostics(
        "candidate_body_without_braces",
        warning_stderr,
        Some("missing_flag_braces"),
    );
    assert!(diag.contains("reject=missing_flag_braces"));
    assert!(diag.contains("stdout=candidate_body_without_braces"));
    assert!(diag.contains("NotOpenSSLWarning"));
    assert!(
        diag.find("reject=missing_flag_braces")
            < diag.find("stdout=candidate_body_without_braces")
    );
    assert!(
        diag.find("stdout=candidate_body_without_braces") < diag.find("stderr=")
    );

    assert!(is_harmless_stderr_warning_only(warning_stderr));
    assert!(!is_harmless_stderr_warning_only(
        "Traceback (most recent call last):\nValueError: bad input\n"
    ));

    let multibyte = format!("HEAD_🦀_{}_TAIL_日本語", "α".repeat(2_000));
    let excerpt = excerpt_head_tail(&multibyte, MAX_DIAGNOSTIC_STREAM_EXCERPT_CHARS);
    assert!(excerpt.chars().count() <= MAX_DIAGNOSTIC_STREAM_EXCERPT_CHARS);
    assert!(excerpt.starts_with("HEAD_🦀_"));
    assert!(excerpt.ends_with("_TAIL_日本語"));

    let dir = crate::sandbox::create_ssd_tempdir("ctf-diag-test-", None)
        .map_err(|e| CtfError::io("tempdir", e))?;
    let hex_flag: String = "CTF{diag_verified_ok}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(dir.path().join("data.hex"), &hex_flag)
        .map_err(|e| CtfError::io("write data.hex", e))?;

    let gate = VerifierGate::new(VerifierGateConfig {
        timeout_secs: 5,
        python_binary: String::from("python3"),
        flag_regex: Some(String::from(r"^CTF\{[a-z0-9_]+\}$")),
        allow_canary_compose: false,
        allow_network_execution: false,
        enable_counterfactual_check: true,
        isolated_dir_only: true,
        ..VerifierGateConfig::default()
    });

    let tmpl = dir.path().join("tmpl.py");
    std::fs::write(&tmpl, "def solve():\n    raise NotImplementedError\n")
        .map_err(|e| CtfError::io("write tmpl", e))?;
    let tmpl_rec = gate
        .verify(ChallengeId::from("d_tmpl"), dir.path(), &tmpl, None)
        .await?;
    assert_eq!(
        tmpl_rec.diagnosis.as_ref().map(|d| d.kind),
        Some(VerifierDiagnosisKind::NoSolverScript)
    );
    assert!(tmpl_rec.diagnosis.as_ref().is_some_and(|d| d.repairable_in_session));

    let ast_bad = dir.path().join("ast_bad.py");
    std::fs::write(&ast_bad, "print('CTF{hardcoded_diag}')\n")
        .map_err(|e| CtfError::io("write ast_bad", e))?;
    let ast_rec = gate
        .verify(ChallengeId::from("d_ast"), dir.path(), &ast_bad, None)
        .await?;
    assert_eq!(
        ast_rec.diagnosis.as_ref().map(|d| d.kind),
        Some(VerifierDiagnosisKind::AstViolation)
    );

    let placeholder_hex: String = "CTF{placeholder}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(dir.path().join("placeholder.hex"), &placeholder_hex)
        .map_err(|e| CtfError::io("write placeholder.hex", e))?;
    let warn_mismatch = dir.path().join("warn_mismatch.py");
    std::fs::write(
        &warn_mismatch,
        "import sys\nsys.stderr.write('DeprecationWarning: old api\\n')\nraw = open('placeholder.hex').read().strip()\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write warn_mismatch", e))?;
    let mismatch_rec = gate
        .verify(ChallengeId::from("d_fmt"), dir.path(), &warn_mismatch, None)
        .await?;
    let mismatch_diag = mismatch_rec
        .diagnosis
        .as_ref()
        .ok_or_else(|| CtfError::internal("expected diagnosis on format mismatch"))?;
    assert_eq!(mismatch_diag.kind, VerifierDiagnosisKind::FlagFormatMismatch);
    assert_eq!(
        mismatch_diag.reject_reason.as_deref(),
        Some("rejected_placeholder")
    );
    assert!(
        mismatch_diag
            .stdout_excerpt
            .as_deref()
            .is_some_and(|s| s.contains("CTF{placeholder}"))
    );
    assert!(
        mismatch_diag
            .stderr_excerpt
            .as_deref()
            .is_some_and(|s| s.contains("DeprecationWarning"))
    );
    let compact_fb = mismatch_rec.format_repair_feedback(280);
    assert!(compact_fb.chars().count() <= 280);
    assert!(compact_fb.contains("flag_format_mismatch"));
    assert!(compact_fb.contains("rejected_placeholder"));
    let full_fb = mismatch_rec.format_repair_feedback(800);
    assert!(full_fb.chars().count() <= 800);
    assert!(full_fb.contains("CTF{placeholder}"));
    assert!(full_fb.contains("DeprecationWarning"));

    let crash_solver = dir.path().join("crash.py");
    std::fs::write(&crash_solver, "raise KeyError('missing_key_42')\n")
        .map_err(|e| CtfError::io("write crash", e))?;
    let crash_rec = gate
        .verify(ChallengeId::from("d_crash"), dir.path(), &crash_solver, None)
        .await?;
    let crash_diag = crash_rec
        .diagnosis
        .as_ref()
        .ok_or_else(|| CtfError::internal("expected diagnosis on crash"))?;
    assert_eq!(crash_diag.kind, VerifierDiagnosisKind::IsolatedRuntimeError);
    assert!(
        crash_diag
            .stderr_excerpt
            .as_deref()
            .is_some_and(|s| s.contains("missing_key_42"))
    );

    let cf_solver = dir.path().join("cf_const.py");
    std::fs::write(&cf_solver, "n = sum(range(10))\nprint('CTF{' + f'const_{n}' + '}')\n")
        .map_err(|e| CtfError::io("write cf_const", e))?;
    let cf_rec = gate
        .verify(ChallengeId::from("d_cf"), dir.path(), &cf_solver, None)
        .await?;
    assert_eq!(
        cf_rec.diagnosis.as_ref().map(|d| d.kind),
        Some(VerifierDiagnosisKind::CounterfactualInputIndependent)
    );

    let ok_solver = dir.path().join("ok_solve.py");
    std::fs::write(
        &ok_solver,
        "raw = open('data.hex').read().strip()\nprint(bytes.fromhex(raw).decode())\n",
    )
    .map_err(|e| CtfError::io("write ok_solve", e))?;
    let ok_rec = gate
        .verify_isolated_only(ChallengeId::from("d_ok"), dir.path(), &ok_solver, None)
        .await?;
    assert_eq!(ok_rec.verdict, VerificationVerdict::Verified);
    assert_eq!(ok_rec.recovered_flag.as_deref(), Some("CTF{diag_verified_ok}"));
    assert!(ok_rec.diagnosis.is_none());
    assert!(ok_rec.format_repair_feedback(500).is_empty());

    let ast_only_ok = gate
        .verify_with_mode(
            ChallengeId::from("d_ast_only"),
            dir.path(),
            &ok_solver,
            None,
            VerificationMode::AstOnly,
        )
        .await?;
    assert_eq!(ast_only_ok.verdict, VerificationVerdict::Verified);
    assert!(ast_only_ok.recovered_flag.is_none());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn child_reap_guard_kills_and_reaps_process_group_on_drop() -> CtfResult<()> {
    use std::os::unix::process::CommandExt;

    let mut cmd = std::process::Command::new("sh");
    cmd.args(["-c", "sleep 60 & echo $!; wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| CtfError::io("spawn sh for reap guard test", e))?;
    let child_pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CtfError::internal("missing stdout on test child"))?;
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line)
        .map_err(|e| CtfError::io("read grandchild pid", e))?;
    let grandchild_pid: i32 = line
        .trim()
        .parse()
        .map_err(|e| CtfError::internal(format!("parse grandchild pid `{line}`: {e}")))?;

    {
        let pg_guard = ProcessGroupDropGuard::new(Some(child_pid), None);
        let _reap_guard = gate::ChildReapGuard::new(child, None, None, pg_guard);
    }

    let mut grandchild_alive = true;
    for _ in 0..30 {
        #[allow(unsafe_code)]
        let rc = unsafe { libc::kill(grandchild_pid, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            grandchild_alive = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !grandchild_alive,
        "grandchild pid {grandchild_pid} survived ChildReapGuard drop"
    );

    #[cfg(target_os = "linux")]
    {
        let proc_stat = format!("/proc/{child_pid}/stat");
        let mut child_gone = false;
        for _ in 0..30 {
            if !Path::new(&proc_stat).exists() {
                child_gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            child_gone,
            "child pid {child_pid} remained present (possible zombie) after ChildReapGuard drop"
        );
    }
    Ok(())
}

#[tokio::test]
async fn compose_long_syntax_multi_service_readiness_and_dockerfile_fallback() -> CtfResult<()> {
    let long_pub_first = r#"
services:
  web:
    build: .
    ports:
      - published: "8080"
        target: 5000
      - target: 9000
        published: 9090
  api:
    build: ./api
    ports:
      - "3001:3000"
  db:
    image: postgres:16
    ports:
      - "5432:5432"
"#;
    assert_eq!(
        parse_primary_compose_service_and_port(long_pub_first),
        (String::from("web"), 8080)
    );

    let long_target_first = r#"
services:
  web:
    build: .
    ports:
      - target: 5000
        published: 8080
"#;
    assert_eq!(
        parse_primary_compose_service_and_port(long_target_first),
        (String::from("web"), 8080)
    );

    let all_ports = parse_compose_service_ports(long_pub_first);
    assert_eq!(
        all_ports,
        vec![
            ComposeServicePort {
                service: String::from("web"),
                host_port: 8080,
                container_port: 5000,
            },
            ComposeServicePort {
                service: String::from("web"),
                host_port: 9090,
                container_port: 9000,
            },
            ComposeServicePort {
                service: String::from("api"),
                host_port: 3001,
                container_port: 3000,
            },
            ComposeServicePort {
                service: String::from("db"),
                host_port: 5432,
                container_port: 5432,
            },
        ]
    );

    let session = CanaryComposeSession::test_session_with_ports(
        "ctf-verify-multi",
        "VERIFY_CANARY{0123456789abcdef0123456789abcdef}",
        vec![
            ComposeServicePort {
                service: String::from("web"),
                host_port: 41001,
                container_port: 5000,
            },
            ComposeServicePort {
                service: String::from("api-v2"),
                host_port: 41002,
                container_port: 3000,
            },
        ],
    );
    assert_eq!(session.project_name(), "ctf-verify-multi");
    assert_eq!(
        session.canary_flag(),
        "VERIFY_CANARY{0123456789abcdef0123456789abcdef}"
    );
    assert_eq!(session.service_ports().len(), 2);
    assert_eq!(session.primary_port(), Some(41001));
    assert_eq!(
        session.primary_url().as_deref(),
        Some("http://127.0.0.1:41001")
    );
    let env = session.target_env_map();
    assert_eq!(env.get("HOST").map(String::as_str), Some("127.0.0.1"));
    assert_eq!(env.get("PORT").map(String::as_str), Some("41001"));
    assert_eq!(
        env.get("TARGET_URL").map(String::as_str),
        Some("http://127.0.0.1:41001")
    );
    assert_eq!(
        env.get("CTF_SERVICE_WEB_PORT").map(String::as_str),
        Some("41001")
    );
    assert_eq!(
        env.get("CTF_SERVICE_API_V2_PORT").map(String::as_str),
        Some("41002")
    );
    assert_eq!(
        env.get("CTF_SERVICE_API_V2_3000_URL").map(String::as_str),
        Some("http://127.0.0.1:41002")
    );

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CtfError::io("bind http listener", e))?;
    let http_port = http_listener
        .local_addr()
        .map_err(|e| CtfError::io("http local_addr", e))?
        .port();
    let http_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = http_listener.accept().await {
            let mut req = [0u8; 256];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut req).await;
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut stream,
                b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        }
    });
    let ready_ok = wait_for_service_readiness(
        &[ComposeServicePort {
            service: String::from("web"),
            host_port: http_port,
            container_port: 80,
        }],
        std::time::Duration::from_secs(3),
    )
    .await;
    let _ = http_task.await;
    assert!(ready_ok);

    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CtfError::io("bind dead listener", e))?;
    let dead_port = dead_listener
        .local_addr()
        .map_err(|e| CtfError::io("dead local_addr", e))?
        .port();
    drop(dead_listener);
    let ready_dead = wait_for_service_readiness(
        &[ComposeServicePort {
            service: String::from("dead"),
            host_port: dead_port,
            container_port: 80,
        }],
        std::time::Duration::from_millis(350),
    )
    .await;
    assert!(!ready_dead);

    let df_dir = crate::sandbox::create_ssd_tempdir("ctf-df-only-", None)
        .map_err(|e| CtfError::io("tempdir df", e))?;
    let df_path = df_dir.path().join("Dockerfile");
    std::fs::write(
        &df_path,
        "FROM python:3.12-slim\n# comment EXPOSE 1111\nEXPOSE 5000/tcp ${ALT_PORT:-8080}\nCMD [\"python3\", \"app.py\"]\n",
    )
    .map_err(|e| CtfError::io("write Dockerfile", e))?;
    assert_eq!(VerifierGate::find_dockerfile(df_dir.path()), Some(df_path.clone()));
    let (_tmp, synth_compose, synth_ports) = synthesize_dockerfile_compose(&df_path)?;
    assert_eq!(synth_ports, vec![5000, 8080]);
    let synth_yaml = std::fs::read_to_string(&synth_compose)
        .map_err(|e| CtfError::io("read synthesized compose", e))?;
    assert!(synth_yaml.contains("dockerfile: \"Dockerfile\""));
    assert!(synth_yaml.contains("127.0.0.1:0:5000"));
    assert!(synth_yaml.contains("127.0.0.1:0:8080"));
    let parsed_synth = parse_compose_service_ports(&synth_yaml);
    assert_eq!(parsed_synth.len(), 2);
    assert_eq!(parsed_synth.first().map(|p| p.container_port), Some(5000));
    assert_eq!(parsed_synth.get(1).map(|p| p.container_port), Some(8080));
    Ok(())
}

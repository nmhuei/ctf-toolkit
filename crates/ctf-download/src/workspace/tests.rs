use std::fs;

use ctf_core::models::{
    BinaryFormat, BinaryTriage, BlockchainTriage, Challenge, ChallengeId, ContainerTriage,
    CryptoTriage, ElfMitigations, ForensicTriage, MlTriage, RelroLevel, SolveState, TriageReport,
    WebTriage,
};
use tempfile::tempdir;

use super::summary::count_challenge_artifacts_on_disk;
use super::*;
use crate::extract::{ConnProto, ConnProvenance, ExtractedConnection};
use crate::range::DownloadedArtifact;

#[test]
fn py_str_filter_neutralizes_rce_and_unicode_line_separators() {
    let payload = "pwn\"); import os; os.system('id') # comment\nnext\r\t\x00\u{2028}\u{2029}\u{202E}";
    let escaped = py_str_filter(payload);
    assert!(escaped.starts_with('"'));
    assert!(escaped.ends_with('"'));
    assert!(!escaped.contains('\n'));
    assert!(!escaped.contains('\r'));
    assert!(!escaped.contains('#'));
    assert!(!escaped.contains('\u{2028}'));
    assert!(!escaped.contains('\u{2029}'));
    assert!(!escaped.contains('\u{202E}'));
    assert!(escaped.contains("\\\""));
    assert!(escaped.contains("\\'"));
    assert!(escaped.contains("\\x23"));
    assert!(escaped.contains("\\n"));
    assert!(escaped.contains("\\x00"));
    assert!(escaped.contains("\\u2028"));
    assert!(escaped.contains("\\u2029"));
    assert!(escaped.contains("\\u202e"));
}

#[test]
fn markdown_filters_escape_tables_urls_and_inline_code() {
    assert_eq!(md_cell_filter("a | b\nc"), "a \\| b<br>c");
    assert_eq!(
        md_url_filter("https://example.com/a (1).zip"),
        "https://example.com/a%20%281%29.zip"
    );
    assert_eq!(md_url_filter("javascript:alert(1)"), "about:blank");
    assert_eq!(md_url_filter("java\tscript:alert(1)"), "about:blank");
    assert_eq!(md_url_filter("java\nscript:alert(1)"), "about:blank");
    assert_eq!(md_url_filter("\u{202E}javascript:alert(1)"), "about:blank");
    assert_eq!(md_url_filter("\x00data:text/html,<h1>x</h1>"), "about:blank");
    assert_eq!(md_url_filter("file:///etc/passwd"), "about:blank");
    assert_eq!(md_url_filter("//evil.example/payload"), "about:blank");
    assert_eq!(md_url_filter("java&#x09;script:alert(1)"), "about:blank");
    assert_eq!(md_url_filter("javascript&colon;alert(1)"), "about:blank");
    assert_eq!(md_url_filter("sub/dir/file (1).zip"), "sub/dir/file%20%281%29.zip");
    assert_eq!(md_url_filter("pwn/Warmup/writeup/README.md"), "pwn/Warmup/writeup/README.md");
    assert_eq!(md_url_filter("https://example.com/a|b"), "https://example.com/a%7Cb");
    assert_eq!(md_inline_code_filter("foo`bar"), "``foo`bar``");
    assert_eq!(md_inline_code_filter("`leading`"), "`` `leading` ``");
    assert_eq!(
        md_inline_code_filter("a | b\x00\u{202E}c"),
        "`a \\| bc`"
    );
}

#[test]
fn generated_solve_py_has_zero_comments_and_real_triage_values() -> Result<(), Box<dyn std::error::Error>> {
    let builder = WorkspaceBuilder::new();
    let dir = tempdir()?;

    let pwn_chall = Challenge {
        id: ChallengeId::from("42"),
        name: String::from("Heap\"; import os # evil"),
        category: String::from("Pwn / Baby"),
        canonical_category: String::from("pwn"),
        points: 500,
        description: String::from("<p>Break the heap!</p>"),
        connection_info: Some(String::from("nc pwn.ctf.local 1337")),
        ..Challenge::default()
    };
    let conns = vec![ExtractedConnection {
        proto: ConnProto::Nc,
        host: String::from("pwn.ctf.local"),
        port: Some(1337),
        user: None,
        url: None,
        raw_command: String::from("nc pwn.ctf.local 1337"),
        provenance: ConnProvenance::ExplicitConnectionField,
    }];
    let triage = TriageReport {
        challenge_id: Some(ChallengeId::from("42")),
        schema_version: 1,
        binaries: vec![
            BinaryTriage {
                path: String::from("vuln"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                size_bytes: 16384,
                mitigations: Some(ElfMitigations {
                    nx: Some(true),
                    pie: Some(false),
                    relro: RelroLevel::Partial,
                    canary: Some(false),
                    ..ElfMitigations::default()
                }),
                ..BinaryTriage::default()
            },
            BinaryTriage {
                path: String::from("libc.so.6"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                size_bytes: 2048000,
                ..BinaryTriage::default()
            },
        ],
        container: Some(ContainerTriage {
            has_dockerfile: true,
            exposed_ports: vec![1337],
            ..ContainerTriage::default()
        }),
        ..TriageReport::default()
    };

    let built = builder.build_challenge_workspace(&WorkspaceBuildRequest {
        base_output_dir: dir.path(),
        challenge: &pwn_chall,
        links: &[],
        connections: &conns,
        artifacts: &[],
        triage: Some(&triage),
        challenge_dir_override: None,
    })?;

    assert!(built.created_solve_py);
    assert!(built.created_writeup);
    assert!(!built.challenge_dir.join("script").exists());
    assert!(built.challenge_dir.join("challenge").is_dir());
    assert!(built.challenge_dir.join("solver").is_dir());
    assert!(built.challenge_dir.join("writeup").is_dir());
    let solve_content = fs::read_to_string(&built.solve_py)?;
    assert!(!solve_content.contains('#'));
    assert!(!solve_content.contains("\"\"\""));
    assert!(!solve_content.contains("'''"));
    assert!(!solve_content.contains("../challenge"));
    assert!(solve_content.contains("CHALLENGE_DIR = Path(__file__).resolve().parents[1] / \"challenge\""));
    assert!(solve_content.contains("BINARY_PATH = \"vuln\""));
    assert!(solve_content.contains("LIBC_PATH = \"libc.so.6\""));
    assert!(solve_content.contains("HOST = \"pwn.ctf.local\""));
    assert!(solve_content.contains("PORT = 1337"));
    assert!(solve_content.contains("\\\""));

    let python_ok = std::process::Command::new("python3")
        .args(["-c", "import ast"])
        .status()
        .is_ok_and(|s| s.success());
    if python_ok {
        let status = std::process::Command::new("python3")
            .args(["-m", "py_compile"])
            .arg(&built.solve_py)
            .status()?;
        assert!(status.success(), "pwn solve.py failed py_compile");
    }

    fs::write(&built.solve_py, "CUSTOM_SOLVER = True\n")?;
    fs::write(&built.writeup_readme, "My custom writeup\n")?;

    let rebuilt = builder.build_challenge_workspace(&WorkspaceBuildRequest {
        base_output_dir: dir.path(),
        challenge: &pwn_chall,
        links: &[],
        connections: &conns,
        artifacts: &[],
        triage: Some(&triage),
        challenge_dir_override: None,
    })?;
    assert!(!rebuilt.created_solve_py);
    assert!(!rebuilt.created_writeup);
    assert_eq!(fs::read_to_string(&rebuilt.solve_py)?, "CUSTOM_SOLVER = True\n");
    assert_eq!(fs::read_to_string(&rebuilt.writeup_readme)?, "My custom writeup\n");

    for (cat, extra_triage) in [
        (
            "web",
            TriageReport {
                web: Some(WebTriage {
                    frameworks: vec![String::from("flask")],
                    routes: vec![String::from("/admin")],
                    ..WebTriage::default()
                }),
                ..TriageReport::default()
            },
        ),
        (
            "crypto",
            TriageReport {
                crypto: Some(CryptoTriage {
                    primitives: vec![String::from("RSA")],
                    parameters_detected: vec![String::from("n")],
                    ..CryptoTriage::default()
                }),
                ..TriageReport::default()
            },
        ),
        ("reverse", TriageReport::default()),
        ("misc", TriageReport::default()),
    ] {
        let c = Challenge {
            id: ChallengeId::from(cat),
            name: format!("Test #{cat}"),
            category: cat.to_owned(),
            canonical_category: cat.to_owned(),
            ..Challenge::default()
        };
        let rendered = builder.render_solve_py(&c, &[], Some(&extra_triage))?;
        assert!(!rendered.contains('#'), "comment char leaked in {cat} template");
        assert!(!rendered.contains("../challenge"), "path traversal in {cat} template");
        assert!(rendered.contains("CHALLENGE_DIR = Path(__file__).resolve().parents[1] / \"challenge\""));
        if python_ok {
            let tmp_py = dir.path().join(format!("check_{cat}.py"));
            fs::write(&tmp_py, &rendered)?;
            let status = std::process::Command::new("python3")
                .args(["-m", "py_compile"])
                .arg(&tmp_py)
                .status()?;
            assert!(status.success(), "{cat} solve.py failed py_compile");
        }
    }

    let summary_path = builder.write_summary(
        dir.path(),
        "Demo CTF",
        None,
        &[SummaryChallengeEntry {
            challenge: pwn_chall,
            challenge_dir: built.challenge_dir.clone(),
            artifact_count: 2,
        }],
    )?;
    let summary_text = fs::read_to_string(summary_path)?;
    assert!(summary_text.contains("Demo CTF"));
    assert!(summary_text.contains("## pwn"));
    assert!(summary_text.contains("`Pwn / Baby`"));
    Ok(())
}

#[test]
fn readme_hardens_connection_fence_hints_and_nested_artifact_links() -> Result<(), Box<dyn std::error::Error>> {
    let builder = WorkspaceBuilder::new();
    let dir = tempdir()?;
    let challenge_dir = dir.path().join("web").join("Nested");
    let challenge_sub = challenge_dir.join("challenge");
    let nested_file = challenge_sub.join("dist").join("sub").join("app.py");

    let chall = Challenge {
        id: ChallengeId::from("99"),
        name: String::from("Nested"),
        category: String::from("Web / Hard"),
        canonical_category: String::from("web"),
        points: 300,
        connection_info: Some(String::from("nc host 1337\n```\n[pwn](javascript:alert(1))\n```\u{202E}")),
        hints: vec![
            String::from("<script>alert(1)</script>Check <a href=\"javascript:alert(1)\">htmldocs</a>"),
            String::from("See [docs](java\tscript:alert(1))\n## FakeHeading"),
        ],
        ..Challenge::default()
    };
    let artifacts = vec![
        DownloadedArtifact {
            path: nested_file,
            canonical_url_key: String::from("https://example.com/app.py"),
            final_url: String::from("https://example.com/app.py"),
            size: 42,
            blake3_hex: String::from("0123456789abcdef0123456789abcdef"),
            etag: None,
            last_modified: None,
            verified_from_cache: false,
        },
        DownloadedArtifact {
            path: challenge_sub.join("local_only.bin"),
            canonical_url_key: String::new(),
            final_url: String::new(),
            size: 100,
            blake3_hex: String::from("fedcba9876543210fedcba9876543210"),
            etag: None,
            last_modified: None,
            verified_from_cache: true,
        },
    ];

    let built = builder.build_challenge_workspace(&WorkspaceBuildRequest {
        base_output_dir: dir.path(),
        challenge: &chall,
        links: &[],
        connections: &[],
        artifacts: &artifacts,
        triage: None,
        challenge_dir_override: Some(&challenge_dir),
    })?;
    let readme = fs::read_to_string(built.challenge_readme)?;
    assert!(readme.contains("````text\n"));
    assert!(!readme.contains('\u{202E}'));
    assert!(!readme.contains("<script>"));
    assert!(!readme.contains("\n## FakeHeading"));
    assert!(readme.contains("[htmldocs](about:blank)"));
    assert!(readme.contains("[docs](about:blank)"));
    let hints_idx = readme.find("## Hints").unwrap_or(0);
    let artifacts_idx = readme.find("## Artifacts").unwrap_or(readme.len());
    let hints_section = readme.get(hints_idx..artifacts_idx).unwrap_or("");
    assert!(!hints_section.contains("javascript:"));
    assert!(readme.contains("[dist/sub/app.py](dist/sub/app.py)"));
    assert!(readme.contains("[local_only.bin](local_only.bin)"));
    Ok(())
}

#[test]
fn summary_scales_fuel_for_large_events_and_refreshes_from_db_challenges() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mut challenges = Vec::with_capacity(250);
    for idx in 0..250u32 {
        let cat = if idx % 2 == 0 { "pwn" } else { "crypto" };
        let raw_cat = if idx % 2 == 0 { "Binary Exploitation" } else { "Crypto" };
        let slug = format!("chall_{idx:03}");
        let rel = format!("{cat}/{slug}");
        if idx < 3 {
            let files_dir = dir.path().join(&rel).join("challenge");
            fs::create_dir_all(&files_dir)?;
            fs::write(files_dir.join("README.md"), "readme")?;
            fs::write(files_dir.join("bin.elf"), b"ELF")?;
        }
        challenges.push(Challenge {
            id: ChallengeId::from(idx),
            name: format!("Challenge {idx:03}"),
            category: raw_cat.to_owned(),
            canonical_category: cat.to_owned(),
            points: 100,
            solve_state: if idx == 0 { SolveState::SolvedByMe } else { SolveState::Unsolved },
            local_dir: Some(rel),
            ..Challenge::default()
        });
    }

    let summary_path = WorkspaceBuilder::refresh_summary_from_db(
        dir.path(),
        Some("Mega CTF"),
        Some("https://mega.ctf.example"),
        &challenges,
    )?;
    let content = fs::read_to_string(summary_path)?;
    assert!(content.contains("# Mega CTF"));
    assert!(content.contains("- **Total Challenges**: 250"));
    assert!(content.contains("- **Total Downloaded Artifacts**: 3"));
    assert!(content.contains("## pwn"));
    assert!(content.contains("## crypto"));
    assert!(content.contains("`Binary Exploitation`"));
    assert!(content.contains("solved_by_me"));
    assert!(content.contains("Challenge 249"));
    Ok(())
}

#[test]
fn build_workspace_preserves_user_files_and_skips_ignored_dirs_in_summary()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let builder = WorkspaceBuilder::new();
    let chall = Challenge {
        id: ChallengeId::from("77"),
        name: String::from("Atomic Guard"),
        category: String::from("pwn"),
        canonical_category: String::from("pwn"),
        points: 200,
        description: String::from("<p>Hello <b>world</b></p>"),
        ..Challenge::default()
    };
    let req = WorkspaceBuildRequest {
        base_output_dir: dir.path(),
        challenge: &chall,
        links: &[],
        connections: &[],
        artifacts: &[],
        triage: None,
        challenge_dir_override: None,
    };
    let first = builder.build_challenge_workspace(&req)?;
    assert!(first.created_solve_py);
    assert!(first.created_writeup);

    fs::write(&first.solve_py, "print('custom user exploit')\n")?;
    fs::write(&first.writeup_readme, "custom user notes\n")?;

    let second = builder.build_challenge_workspace(&req)?;
    assert!(!second.created_solve_py);
    assert!(!second.created_writeup);
    assert_eq!(
        fs::read_to_string(&first.solve_py)?,
        "print('custom user exploit')\n"
    );
    assert_eq!(
        fs::read_to_string(&first.writeup_readme)?,
        "custom user notes\n"
    );

    let challenge_sub = first.challenge_dir.join("challenge");
    fs::write(challenge_sub.join("vuln"), b"ELF")?;
    fs::create_dir_all(challenge_sub.join(".venv").join("lib"))?;
    fs::write(challenge_sub.join(".venv").join("lib").join("pkg.py"), "x")?;
    fs::create_dir_all(challenge_sub.join("node_modules").join("a"))?;
    fs::write(challenge_sub.join("node_modules").join("a").join("index.js"), "y")?;
    fs::create_dir_all(challenge_sub.join(".git").join("objects"))?;
    fs::write(challenge_sub.join(".git").join("objects").join("obj"), "z")?;
    fs::write(
        challenge_sub.join(crate::EXTRACTED_MARKER_FILE),
        r#"{"schema_version":1,"archives":[{"archive_name":"bundle.tar","archive_blake3":"0000000000000000000000000000000000000000000000000000000000000000","extracted_rel_paths":["extracted/bundle/inner.bin"],"extracted_dir":"extracted/bundle"}]}"#,
    )?;
    fs::create_dir_all(challenge_sub.join("extracted").join("bundle"))?;
    fs::write(
        challenge_sub.join("extracted").join("bundle").join("inner.bin"),
        b"inner",
    )?;
    fs::create_dir_all(challenge_sub.join(".ctf_tmp_extract_abc"))?;
    fs::write(challenge_sub.join(".ctf_tmp_extract_abc").join("tmp"), b"t")?;
    assert_eq!(count_challenge_artifacts_on_disk(&challenge_sub), 1);

    Ok(())
}

#[test]
fn template_selection_uses_role_basename_and_renders_warnings_forensics_ml_blockchain()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let builder = WorkspaceBuilder::new();
    let chall = Challenge {
        id: ChallengeId::from("88"),
        name: String::from("Hybrid Challenge"),
        category: String::from("Pwn"),
        canonical_category: String::from("pwn"),
        points: 500,
        ..Challenge::default()
    };
    let triage = TriageReport {
        challenge_id: Some(ChallengeId::from("88")),
        warnings: vec![String::from("payload.pkl: unsafe pickle callables detected")],
        binaries: vec![
            BinaryTriage {
                path: String::from("libc-challenge/vuln"),
                format: BinaryFormat::Elf,
                role: Some(String::from("executable")),
                ..BinaryTriage::default()
            },
            BinaryTriage {
                path: String::from("libc-challenge/libc.so.6"),
                format: BinaryFormat::Elf,
                role: Some(String::from("libc")),
                ..BinaryTriage::default()
            },
        ],
        forensics: vec![ForensicTriage {
            path: String::from("cap.pcap"),
            kind: String::from("pcap"),
            size_bytes: 128,
            details: vec![String::from("packets=4")],
            warnings: Vec::new(),
        }],
        ml: vec![MlTriage {
            path: String::from("payload.pkl"),
            kind: String::from("pickle"),
            unsafe_pickle: true,
            suspicious_callables: vec![String::from("os.system")],
            details: Vec::new(),
            warnings: vec![String::from("unsafe pickle")],
        }],
        blockchain: Some(BlockchainTriage {
            frameworks: vec![String::from("foundry")],
            languages: vec![String::from("solidity")],
            contracts: vec![String::from("Setup.sol")],
            pragma_versions: vec![String::from("^0.7.6")],
            patterns: vec![String::from("delegatecall")],
            selectors: vec![String::from("0xa9059cbb")],
            details: Vec::new(),
        }),
        ..TriageReport::default()
    };

    let solve = builder.render_solve_py(&chall, &[], Some(&triage))?;
    assert!(solve.contains("libc-challenge/vuln"));
    assert!(solve.contains("libc-challenge/libc.so.6"));

    let built = builder.build_challenge_workspace(&WorkspaceBuildRequest {
        base_output_dir: dir.path(),
        challenge: &chall,
        links: &[],
        connections: &[],
        artifacts: &[],
        triage: Some(&triage),
        challenge_dir_override: None,
    })?;
    let readme = fs::read_to_string(built.challenge_readme)?;
    assert!(readme.contains("Warnings"));
    assert!(readme.contains("unsafe pickle callables detected"));
    assert!(readme.contains("Forensic Artifact"));
    assert!(readme.contains("cap.pcap"));
    assert!(readme.contains("ML Artifact"));
    assert!(readme.contains("os.system"));
    assert!(readme.contains("Blockchain"));
    assert!(readme.contains("selectors=1"));
    Ok(())
}

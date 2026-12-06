use super::clean::{MAX_COPY_TREE_DEPTH, copy_regular_tree_synced};
use super::export::{REDACTABLE_TEXT_EXTS, is_redactable_text_path, normalize_parent_dir};
use super::redactor::{FLAG_TXT_MAX_BYTES, MAX_EXACT_FLAGS};
use super::usage::CHALLENGE_MARKER_DIRS;
use super::*;
use ctf_storage::atomic::{MODE_DIR_PRIVATE, MODE_PRIVATE, ensure_dir_mode};
use ctf_storage::locks::{LockKind, ProcessLockManager};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use zip::ZipArchive;

#[test]
fn resolve_workspace_under_base_rejects_traversal_and_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().join("workspaces");
    let valid = base.join("DemoCTF");
    fs::create_dir_all(&valid)?;

    let resolved = resolve_workspace_under_base(&base, "DemoCTF")?;
    assert_eq!(resolved, fs::canonicalize(&valid)?);

    assert!(resolve_workspace_under_base(&base, "../outside").is_err());
    assert!(resolve_workspace_under_base(&base, "..").is_err());
    assert!(resolve_workspace_under_base(&base, ".").is_err());
    assert!(resolve_workspace_under_base(&base, "a/b").is_err());
    assert!(resolve_workspace_under_base(&base, "a\\b").is_err());
    assert!(resolve_workspace_under_base(&base, "").is_err());

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside)?;
        std::os::unix::fs::symlink(&outside, base.join("link_ws"))?;
        assert!(resolve_workspace_under_base(&base, "link_ws").is_err());
    }
    Ok(())
}

#[test]
fn ast_json_redactor_preserves_valid_json_and_flag_format()
-> Result<(), Box<dyn std::error::Error>> {
    let redactor = FlagRedactor::new(
        &[String::from("UCS{real_secret_flag_99}")],
        Some(r"^UCS\{.+\}$"),
        true,
    );
    let mut val: Value = serde_json::json!({
        "ctf_info": {
            "name": "DemoCTF",
            "flag_format": "UCS{[a-z0-9_]+}"
        },
        "submitted_flag": "UCS{real_secret_flag_99}",
        "status": {
            "flag": {
                "value": "UCS{real_secret_flag_99}"
            }
        },
        "notes": "Found UCS{real_secret_flag_99} and quoted \"UCS{second_flag_42}\"!",
        "placeholder": "FLAG{...}",
        "cookie": "session=supersecret"
    });

    let count = redact_json_value(&mut val, &redactor);
    assert!(count >= 5);
    assert!(val.get("submitted_flag").is_none());
    assert_eq!(
        val.get("ctf_info")
            .and_then(|c| c.get("flag_format"))
            .and_then(Value::as_str),
        Some("UCS{[a-z0-9_]+}")
    );
    assert_eq!(
        val.get("status")
            .and_then(|s| s.get("flag"))
            .and_then(|f| f.get("value"))
            .and_then(Value::as_str),
        Some(REDACTED_MARKER)
    );
    assert_eq!(
        val.get("cookie").and_then(Value::as_str),
        Some(REDACTED_MARKER)
    );
    assert_eq!(
        val.get("placeholder").and_then(Value::as_str),
        Some("FLAG{...}")
    );

    let serialized = serde_json::to_string_pretty(&val)?;
    let reparsed: Value = serde_json::from_str(&serialized)?;
    assert_eq!(reparsed, val);
    assert!(!serialized.contains("real_secret_flag_99"));
    assert!(!serialized.contains("second_flag_42"));
    Ok(())
}

#[test]
fn smart_redactor_preserves_latex_and_c_code_while_redacting_flags() {
    let redactor = FlagRedactor::new(
        &[String::from("ExOdia{exact_match_token}")],
        Some(r"^CTF\{.+\}$"),
        true,
    );
    let writeup = concat!(
        "Using Lagrange we compute \\frac{1}{2} over \\mathbb{Z} and reduce \\pmod{n}.\n",
        "In C: if(ok){return 1;} else{return 0;}\n",
        "Non-greedy test: CTF{first_flag} and CTF{second_flag}\n",
        "Exact flag: ExOdia{exact_match_token}\n",
        "Generic flag: picoCTF{heaps_of_fun_2026}\n",
        "Placeholder: FLAG{...}\n",
    );

    let (redacted, count) = redactor.redact_text(writeup);
    assert!(redacted.contains(r"\frac{1}{2}"));
    assert!(redacted.contains(r"\mathbb{Z}"));
    assert!(redacted.contains(r"\pmod{n}"));
    assert!(redacted.contains("else{return 0;}"));
    assert!(redacted.contains("FLAG{...}"));
    assert!(redacted.contains("Non-greedy test: [REDACTED] and [REDACTED]"));
    assert!(!redacted.contains("first_flag"));
    assert!(!redacted.contains("second_flag"));
    assert!(!redacted.contains("exact_match_token"));
    assert!(!redacted.contains("heaps_of_fun_2026"));
    assert_eq!(count, 4);
}

#[test]
fn parallel_usage_scan_hardlink_dedup_and_archive_and_export()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().join("CTF");
    let ws = base.join("SampleCTF");
    let chall = ws.join("pwn/baby/challenge");
    let wu = ws.join("pwn/baby/writeup");
    let ctf_dir = ws.join(".ctf");
    fs::create_dir_all(&chall)?;
    fs::create_dir_all(&wu)?;
    fs::create_dir_all(&ctf_dir)?;

    let bin_path = chall.join("chall.bin");
    fs::write(&bin_path, vec![b'X'; 4096])?;
    #[cfg(unix)]
    {
        fs::hard_link(&bin_path, chall.join("chall_link.bin"))?;
    }

    fs::write(wu.join("README.md"), "Proof: \\frac{a}{b} flag is UCS{super_secret_flag}\n")?;
    fs::write(ws.join("pwn/baby/flag.txt"), "UCS{super_secret_flag}\n")?;
    fs::write(ws.join(".env"), "API_TOKEN=topsecret\n")?;
    fs::write(ctf_dir.join("secrets.vault"), b"encrypted")?;
    fs::write(ctf_dir.join("workspace.db"), b"sqlite")?;
    fs::write(ctf_dir.join("workspace.db-wal"), b"wal")?;

    let usage = scan_workspace_usage(&ws)?;
    assert_eq!(usage.challenge_count, 1);
    assert_eq!(usage.breakdown.attachments, 4096);

    let arch = archive_workspace(&ws, Some(&tmp.path().join("archives")), &[])?;
    assert!(arch.archive_path.is_file());
    assert!(arch.files_count >= 1);

    let exp = export_workspace(
        &ws,
        Some(&tmp.path().join("out.zip")),
        &ExportOptions::default(),
    )?;
    assert!(exp.zip_path.is_file());
    assert!(exp.stripped_count >= 5);

    let zip_file = File::open(&exp.zip_path)?;
    let mut archive = ZipArchive::new(zip_file)?;
    let mut names = HashSet::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        names.insert(entry.name()?.into_owned());
    }
    assert!(!names.contains("pwn/baby/flag.txt"));
    assert!(!names.contains(".env"));
    assert!(!names.contains(".ctf/secrets.vault"));
    assert!(!names.contains(".ctf/workspace.db"));
    assert!(!names.contains(".ctf/workspace.db-wal"));
    assert!(names.contains("pwn/baby/writeup/README.md"));

    let mut readme_text = String::new();
    archive
        .by_name("pwn/baby/writeup/README.md")?
        .read_to_string(&mut readme_text)?;
    assert!(!readme_text.contains("super_secret_flag"));
    assert!(readme_text.contains(REDACTED_MARKER));
    assert!(readme_text.contains(r"\frac{a}{b}"));

    let deleted = soft_delete_workspace(&ws, Some(&tmp.path().join("trash")))?;
    assert!(deleted.is_dir());
    assert!(!ws.exists());
    Ok(())
}

#[test]
fn staged_exdev_soft_delete_preserves_files_and_removes_source()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("ws_exdev");
    let trash = tmp.path().join("trash");
    fs::create_dir_all(src.join("web/sqli/solver"))?;
    fs::create_dir_all(&trash)?;
    fs::write(src.join("web/sqli/solver/solve.py"), b"print('ok')\n")?;

    let target = trash.join("ws_exdev_DELETED_20261204_000000_abcd");
    let moved = soft_delete_via_staging(&src, &trash, &target)?;
    assert_eq!(moved, target);
    assert!(!src.exists());
    assert_eq!(
        fs::read(target.join("web/sqli/solver/solve.py"))?,
        b"print('ok')\n"
    );
    Ok(())
}

#[test]
fn redaction_handles_hyphens_long_flags_base64_and_prefixes() {
    let redactor = FlagRedactor::new(&[], None, true);
    let long_inner = "a".repeat(180);
    let text = format!(
        "hyphen=my-ctf{{flag_val}} b64=CTF{{dGVzdF9mbGFn==}} dollar=$CTF{{dollar_secret}} brace={{CTF{{brace_secret}}}} long=LONG{{{long_inner}}} code=if(x){{a == b}} latex=\\frac{{1}}{{2}}\n"
    );
    let (redacted, count) = redactor.redact_text(&text);
    assert_eq!(count, 5);
    assert!(!redacted.contains("flag_val"));
    assert!(!redacted.contains("dGVzdF9mbGFn=="));
    assert!(!redacted.contains("dollar_secret"));
    assert!(!redacted.contains("brace_secret"));
    assert!(!redacted.contains(&long_inner));
    assert!(redacted.contains("if(x){a == b}"));
    assert!(redacted.contains(r"\frac{1}{2}"));
}

#[test]
fn json_redactor_recursively_redacts_nested_secret_objects_and_arrays() {
    let redactor = FlagRedactor::new(&[], None, true);
    let mut val = serde_json::json!({
        "cookies": {
            "session": "s1",
            "nested": ["c1", {"deep": "c2"}]
        },
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "bearer": "tok_b",
        "jwt": "tok_j",
        "session": {"id": "sess_1"},
        "session_id": "sess_2",
        "access_token": "acc_1",
        "refresh_token": "ref_1",
        "api_key": "k1",
        "apikey": "k2",
        "private_key": "-----BEGIN PRIVATE KEY-----",
        "safe": "hello"
    });
    let count = redact_json_value(&mut val, &redactor);
    assert_eq!(count, 13);
    let serialized = serde_json::to_string(&val).unwrap_or_default();
    for leaked in [
        "s1", "c1", "c2", "eyJhbGci", "tok_b", "tok_j", "sess_1", "sess_2", "acc_1", "ref_1",
        "k1", "k2", "BEGIN PRIVATE KEY",
    ] {
        assert!(!serialized.contains(leaked), "leaked secret: {leaked}");
    }
    assert_eq!(val.get("safe").and_then(Value::as_str), Some("hello"));
}

#[test]
fn export_redacts_malformed_json_non_utf8_lines_scripts_and_strips_bot_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("AuditWs");
    fs::create_dir_all(ws.join("web/chal/script"))?;
    fs::create_dir_all(ws.join("web/chal/challenge"))?;
    fs::create_dir_all(ws.join(".ctf-bot"))?;
    fs::create_dir_all(ws.join(".ctf/solver"))?;
    fs::create_dir_all(ws.join(".ctf/logs"))?;
    fs::create_dir_all(ws.join(".ctf/cache"))?;
    fs::create_dir_all(ws.join(".agents"))?;

    fs::write(ws.join("broken.json"), b"{\"flag\": \"my-ctf{malformed_json_secret}\"")?;
    fs::write(ws.join("web/chal/script/run"), b"echo CTF{script_dir_secret}\n")?;
    fs::write(ws.join("web/chal/challenge/app.py"), b"FLAG = 'CTF{py_ext_secret}'\n")?;
    fs::write(ws.join("web/chal/challenge/trace.log"), b"\xff\xfeCTF{non_utf8_secret}\xff\n")?;
    fs::write(ws.join("web/chal/challenge/cfg.toml"), b"k = 'CTF{toml_secret}'\n")?;
    fs::write(ws.join("web/chal/challenge/page.xml"), b"<x>CTF{xml_secret}</x>\n")?;
    fs::write(ws.join(".ctf-bot/state.json"), b"bot-token")?;
    fs::write(ws.join(".ctf/solver/out.log"), b"solver-flag")?;
    fs::write(ws.join(".ctf/logs/run.log"), b"log-secret")?;
    fs::write(ws.join(".ctf/cache/item"), b"cache-secret")?;
    fs::write(ws.join(".ctf/watch.lock"), b"123")?;
    fs::write(ws.join(".agents/mcp_config.json"), b"{\"token\":\"x\"}")?;
    fs::write(ws.join(".ctf/workspace.db"), b"sqlite-main")?;
    fs::write(ws.join(".ctf/workspace.db-wal"), b"sqlite-wal")?;
    fs::write(ws.join(".ctf/workspace.db-shm"), b"sqlite-shm")?;

    let usage = scan_workspace_usage(&ws)?;
    assert_eq!(usage.challenge_count, 1);

    let exp = export_workspace(
        &ws,
        Some(&tmp.path().join("exported.zip")),
        &ExportOptions::default(),
    )?;
    let mut archive = ZipArchive::new(File::open(&exp.zip_path)?)?;
    let mut names = HashSet::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        names.insert(entry.name()?.into_owned());
    }
    for forbidden in [
        ".ctf-bot/state.json",
        ".ctf/solver/out.log",
        ".ctf/logs/run.log",
        ".ctf/cache/item",
        ".ctf/watch.lock",
        ".agents/mcp_config.json",
        ".ctf/workspace.db",
        ".ctf/workspace.db-wal",
        ".ctf/workspace.db-shm",
    ] {
        assert!(!names.contains(forbidden), "should strip {forbidden}");
    }

    for (file_name, secret) in [
        ("broken.json", "malformed_json_secret"),
        ("web/chal/script/run", "script_dir_secret"),
        ("web/chal/challenge/app.py", "py_ext_secret"),
        ("web/chal/challenge/trace.log", "non_utf8_secret"),
        ("web/chal/challenge/cfg.toml", "toml_secret"),
        ("web/chal/challenge/page.xml", "xml_secret"),
    ] {
        let mut content = String::new();
        archive.by_name(file_name)?.read_to_string(&mut content)?;
        assert!(!content.contains(secret), "{file_name} leaked {secret}");
        assert!(content.contains(REDACTED_MARKER), "{file_name} missing marker");
    }

    let arch = archive_workspace(&ws, Some(&tmp.path().join("arch")), &[])?;
    let zst_file = File::open(&arch.archive_path)?;
    let zst_dec = zstd::stream::read::Decoder::new(zst_file)?;
    let mut tar_arch = tar::Archive::new(zst_dec);
    let mut tar_names = HashSet::new();
    for entry in tar_arch.entries()? {
        let ent = entry?;
        tar_names.insert(ent.path()?.to_string_lossy().into_owned());
    }
    for excluded in [
        ".ctf/workspace.db",
        ".ctf/workspace.db-wal",
        ".ctf/workspace.db-shm",
        ".ctf-bot/state.json",
        ".ctf/solver/out.log",
        ".ctf/logs/run.log",
        ".ctf/cache/item",
        ".ctf/watch.lock",
        ".agents/mcp_config.json",
    ] {
        assert!(!tar_names.contains(excluded), "tar should exclude {excluded}");
    }
    Ok(())
}

#[test]
fn bare_relative_parent_containment_before_mkdir_and_copy_depth_cap()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(normalize_parent_dir(Path::new("out.zip"))?, PathBuf::from("."));
    assert_eq!(
        normalize_parent_dir(Path::new("sub/out.zip"))?,
        PathBuf::from("sub")
    );

    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("a.txt"), b"hello")?;

    let nested_out = ws.join("must_not_be_created/sub");
    assert!(archive_workspace(&ws, Some(&nested_out), &[]).is_err());
    assert!(!ws.join("must_not_be_created").exists());

    assert!(export_workspace(&ws, Some(&nested_out.join("out.zip")), &ExportOptions::default()).is_err());
    assert!(!ws.join("must_not_be_created").exists());

    assert!(soft_delete_workspace(&ws, Some(&nested_out)).is_err());
    assert!(!ws.join("must_not_be_created").exists());

    let deep_src = tmp.path().join("deep_src");
    let mut cur = deep_src.clone();
    for i in 0..=MAX_COPY_TREE_DEPTH.saturating_add(2) {
        cur = cur.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur)?;
    let deep_dst = tmp.path().join("deep_dst");
    assert!(copy_regular_tree_synced(&deep_src, &deep_src, &deep_dst).is_err());

    for ext in REDACTABLE_TEXT_EXTS {
        assert!(is_redactable_text_path(&format!("misc/a.{ext}")));
    }
    assert!(is_redactable_text_path("misc/script/helper"));
    assert!(!CHALLENGE_MARKER_DIRS.contains(&"script"));
    Ok(())
}

#[test]
fn flag_redactor_from_workspace_ignores_giant_files_flag_and_enforces_size_and_count_caps()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("ws_flags");
    fs::create_dir_all(ws.join("pwn/baby/files"))?;
    fs::create_dir_all(ws.join("pwn/baby/challenge"))?;
    fs::create_dir_all(ws.join("web/giant"))?;

    fs::write(ws.join("pwn/baby/flag.txt"), "REAL_ROOT_SECRET_1234\n")?;
    fs::write(
        ws.join("pwn/baby/metadata.json"),
        r#"{"submitted_flag":"META_ROOT_SECRET_5678"}"#,
    )?;

    let mut giant_attachment = String::from("UNTRUSTED_ATTACHMENT_FLAG_9999\n");
    giant_attachment.push_str(&"A".repeat(256 * 1024));
    fs::write(ws.join("pwn/baby/files/flag.txt"), &giant_attachment)?;
    fs::write(
        ws.join("pwn/baby/challenge/flag.txt"),
        "CHALLENGE_DIR_UNTRUSTED_FLAG\n",
    )?;

    let mut oversized_root = String::from("OVERSIZED_ROOT_FLAG_0000\n");
    oversized_root.push_str(&"B".repeat((FLAG_TXT_MAX_BYTES as usize).saturating_add(1024)));
    fs::write(ws.join("web/giant/flag.txt"), &oversized_root)?;

    let redactor = FlagRedactor::from_workspace(&ws, None, &[], false);
    let sample = "root=REAL_ROOT_SECRET_1234 meta=META_ROOT_SECRET_5678 att=UNTRUSTED_ATTACHMENT_FLAG_9999 chal=CHALLENGE_DIR_UNTRUSTED_FLAG big=OVERSIZED_ROOT_FLAG_0000";
    let (out, count) = redactor.redact_text(sample);
    assert_eq!(count, 2);
    assert!(!out.contains("REAL_ROOT_SECRET_1234"));
    assert!(!out.contains("META_ROOT_SECRET_5678"));
    assert!(out.contains("UNTRUSTED_ATTACHMENT_FLAG_9999"));
    assert!(out.contains("CHALLENGE_DIR_UNTRUSTED_FLAG"));
    assert!(out.contains("OVERSIZED_ROOT_FLAG_0000"));

    let many: Vec<String> = (0..(MAX_EXACT_FLAGS.saturating_add(500)))
        .map(|i| format!("FLAG_CAP_ITEM_{i:05}"))
        .collect();
    let capped = FlagRedactor::new(&many, None, false);
    let (_, matched_first) = capped.redact_text("FLAG_CAP_ITEM_00000");
    let (_, matched_overflow) = capped.redact_text(&format!(
        "FLAG_CAP_ITEM_{:05}",
        MAX_EXACT_FLAGS.saturating_add(100)
    ));
    assert_eq!(matched_first, 1);
    assert_eq!(matched_overflow, 0);
    Ok(())
}

#[test]
fn storage_hardening_preserves_locks_challenge_redacts_creds_and_blocks_locked_clean()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("hardened_ws");
    fs::create_dir_all(ws.join("pwn/locks/challenge"))?;
    fs::create_dir_all(ws.join(".venv/lib"))?;
    fs::create_dir_all(ws.join(".ctf"))?;
    fs::create_dir_all(ws.join(".agents/extra"))?;
    fs::write(ws.join("pwn/locks/challenge/locks"), b"binary_data")?;
    fs::write(ws.join("pwn/locks/challenge/notes.http"), b"Authorization: Bearer super_secret_tok\n\x00CTF{stray_nul_flag}\n")?;
    fs::write(ws.join(".venv/lib/big.py"), b"ignored venv")?;
    fs::write(ws.join(".ctf/config.toml"), b"[platform]\ntoken = 'x'\n")?;
    fs::write(ws.join(".agents/extra/leak.txt"), b"agent secret")?;
    fs::write(ws.join("pwn/locks/server.pem"), b"-----BEGIN PRIVATE KEY-----\n")?;

    let arch_dir = tmp.path().join("arch_out");
    let arch = archive_workspace(&ws, Some(&arch_dir), &[])?;
    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&arch.archive_path)?.permissions().mode() & 0o777, MODE_PRIVATE);
        assert_eq!(fs::metadata(&arch_dir)?.permissions().mode() & 0o777, MODE_DIR_PRIVATE);
    }
    let zst_dec = zstd::stream::read::Decoder::new(File::open(&arch.archive_path)?)?;
    let mut tar_arch = tar::Archive::new(zst_dec);
    let mut tar_names = HashSet::new();
    for entry in tar_arch.entries()? {
        let ent = entry?;
        tar_names.insert(ent.path()?.to_string_lossy().into_owned());
    }
    assert!(tar_names.contains("pwn/locks/challenge/locks"));
    assert!(!tar_names.contains(".venv/lib/big.py"));
    assert!(!tar_names.contains(".agents/extra/leak.txt"));

    let exp_unredacted = export_workspace(
        &ws,
        Some(&tmp.path().join("raw_export/out.zip")),
        &ExportOptions {
            strip_secrets: false,
            ..ExportOptions::default()
        },
    )?;
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&exp_unredacted.zip_path)?.permissions().mode() & 0o777,
            MODE_PRIVATE
        );
    }

    let exp = export_workspace(
        &ws,
        Some(&tmp.path().join("pub_export.zip")),
        &ExportOptions::default(),
    )?;
    let mut archive = ZipArchive::new(File::open(&exp.zip_path)?)?;
    let mut zip_names = HashSet::new();
    for i in 0..archive.len() {
        let ent = archive.by_index(i)?;
        zip_names.insert(ent.name()?.into_owned());
    }
    assert!(zip_names.contains("pwn/locks/challenge/locks"));
    assert!(!zip_names.contains(".ctf/config.toml"));
    assert!(!zip_names.contains(".agents/extra/leak.txt"));
    assert!(!zip_names.contains("pwn/locks/server.pem"));
    assert!(!zip_names.contains(".venv/lib/big.py"));

    let mut http_content = String::new();
    archive
        .by_name("pwn/locks/challenge/notes.http")?
        .read_to_string(&mut http_content)?;
    assert!(!http_content.contains("super_secret_tok"));
    assert!(!http_content.contains("stray_nul_flag"));
    assert!(http_content.contains(REDACTED_MARKER));

    let lock_mgr = ProcessLockManager::for_workspace(&ws);
    let _held = lock_mgr.try_acquire(&LockKind::GitOrPackOp, "test_hold")?;
    assert!(soft_delete_workspace(&ws, Some(&tmp.path().join("trash_blocked"))).is_err());
    assert!(ws.exists());
    drop(_held);

    let exdev_src = tmp.path().join("exdev_priv");
    ensure_dir_mode(&exdev_src.join(".ctf"), MODE_DIR_PRIVATE)?;
    fs::write(exdev_src.join(".ctf/meta.txt"), b"private")?;
    let exdev_trash = tmp.path().join("exdev_trash");
    ensure_dir_mode(&exdev_trash, MODE_DIR_PRIVATE)?;
    let exdev_dst = exdev_trash.join("exdev_priv_deleted");
    soft_delete_via_staging(&exdev_src, &exdev_trash, &exdev_dst)?;
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(exdev_dst.join(".ctf"))?.permissions().mode() & 0o777,
            MODE_DIR_PRIVATE
        );
    }
    Ok(())
}

#[test]
fn export_and_archive_skip_extracted_metadata_staging_and_analysis_cache_without_inflating_stripped_count()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("cache_ws");
    fs::create_dir_all(ws.join("pwn/chal/challenge/.ctf_tmp_extract_123"))?;
    fs::create_dir_all(ws.join(".ctf-bot/analysis_cache"))?;
    fs::create_dir_all(ws.join(".agents"))?;

    fs::write(ws.join("pwn/chal/challenge/vuln"), b"ELF")?;
    fs::write(ws.join("pwn/chal/challenge/.ctf_extracted.json"), b"{}")?;
    fs::write(ws.join("pwn/chal/challenge/.ctf_tmp_extract_123/tmp"), b"staging")?;
    for i in 0..10 {
        fs::write(
            ws.join(format!(".ctf-bot/analysis_cache/{i:064x}.json")),
            b"{\"cached\":true}",
        )?;
    }
    fs::write(ws.join(".agents/agent.json"), b"{}")?;

    let exp = export_workspace(
        &ws,
        Some(&tmp.path().join("export.zip")),
        &ExportOptions::default(),
    )?;
    assert_eq!(exp.stripped_count, 0);
    assert_eq!(exp.files_count, 1);

    let mut archive = ZipArchive::new(File::open(&exp.zip_path)?)?;
    let mut names = HashSet::new();
    for i in 0..archive.len() {
        let ent = archive.by_index(i)?;
        names.insert(ent.name()?.into_owned());
    }
    assert!(names.contains("pwn/chal/challenge/vuln"));
    assert!(!names.contains("pwn/chal/challenge/.ctf_extracted.json"));
    assert!(!names.contains("pwn/chal/challenge/.ctf_tmp_extract_123/tmp"));

    let arch = archive_workspace(&ws, Some(&tmp.path().join("arch")), &[])?;
    assert_eq!(arch.files_count, 1);
    Ok(())
}

#[test]
fn soft_delete_blocks_live_bot_pid_and_prune_workspace_ephemera_cleans_staging_cache_and_wal()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path().join("prune_ws");
    fs::create_dir_all(ws.join("pwn/chal/challenge/.ctf_tmp_extract_old"))?;
    fs::create_dir_all(ws.join(".ctf-bot/analysis_cache"))?;
    fs::create_dir_all(ws.join(".ctf-bot/tmp"))?;

    fs::write(ws.join("pwn/chal/challenge/.ctf_tmp_extract_old/junk"), b"0123456789")?;
    fs::write(ws.join("pwn/chal/challenge/.ctf_extracted.json"), b"{}")?;
    fs::write(ws.join("pwn/chal/challenge/.dl.1.part"), b"partial")?;
    fs::write(ws.join(".ctf-bot/tmp/scratch.bin"), b"abcd")?;
    fs::write(
        ws.join(format!(".ctf-bot/analysis_cache/{}.json", "d".repeat(64))),
        b"not valid json",
    )?;

    let db = ctf_storage::db::WorkspaceDb::open(&ws)?;
    db.set_meta("platform_key", "ctfd")?;
    drop(db);

    #[cfg(unix)]
    {
        let bot_pid_path = ws.join(".ctf-bot/bot.pid");
        fs::write(&bot_pid_path, format!("{}\n", std::process::id()))?;
        let blocked = soft_delete_workspace(&ws, Some(&tmp.path().join("trash_live")));
        assert!(blocked.is_err());
        assert!(ws.exists());
        fs::remove_file(&bot_pid_path)?;
    }

    let report = prune_workspace_ephemera(&ws)?;
    assert!(report.removed_staging_entries >= 3);
    assert!(report.reclaimed_staging_bytes >= 21);
    assert_eq!(report.cache_removed_corrupt, 1);
    assert!(report.wal_checkpointed);
    assert!(!ws.join("pwn/chal/challenge/.ctf_tmp_extract_old").exists());
    assert!(!ws.join("pwn/chal/challenge/.dl.1.part").exists());
    assert!(!ws.join(".ctf-bot/tmp/scratch.bin").exists());
    assert!(ws.join("pwn/chal/challenge/.ctf_extracted.json").is_file());

    let deleted = soft_delete_workspace(&ws, Some(&tmp.path().join("trash_ok")))?;
    assert!(deleted.is_dir());
    assert!(!ws.exists());
    Ok(())
}

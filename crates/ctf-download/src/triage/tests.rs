use std::fs;
use std::io::{Cursor, Write};

use ctf_core::models::{BinaryFormat, ChallengeId, RelroLevel};
use flate2::Compression;
use flate2::write::GzEncoder;
use object::elf;
use tempfile::tempdir;

use super::archive::{has_traversal_component, is_compression_bomb};
use super::binary::{detect_glibc_hint, extract_interesting_strings};
use super::*;

fn build_minimal_elf64(
    e_type: u16,
    stack_exec: bool,
    has_relro: bool,
    full_relro: bool,
    include_interp: bool,
    build_id_bytes: &[u8],
    extra_str: &[u8],
) -> Vec<u8> {
    let mut ph_entries: Vec<Vec<u8>> = Vec::new();
    let mut payload: Vec<u8> = Vec::new();
    let ehdr_size = 64usize;

    let mut ph_count = 1usize;
    if has_relro {
        ph_count += 1;
    }
    if include_interp {
        ph_count += 1;
    }
    if full_relro || e_type == 3 {
        ph_count += 1;
    }
    if !build_id_bytes.is_empty() {
        ph_count += 1;
    }

    let payload_base = ehdr_size + ph_count * 56;

    let make_phdr = |p_type: u32, p_flags: u32, p_offset: u64, p_filesz: u64| -> Vec<u8> {
        let mut ph = Vec::with_capacity(56);
        ph.extend_from_slice(&p_type.to_le_bytes());
        ph.extend_from_slice(&p_flags.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_filesz.to_le_bytes());
        ph.extend_from_slice(&p_filesz.to_le_bytes());
        ph.extend_from_slice(&8u64.to_le_bytes());
        ph
    };

    let stack_flags = if stack_exec { 7u32 } else { 6u32 };
    ph_entries.push(make_phdr(elf::PT_GNU_STACK.0, stack_flags, 0, 0));

    if has_relro {
        ph_entries.push(make_phdr(elf::PT_GNU_RELRO.0, 4, 0, 0));
    }

    if include_interp {
        let off = (payload_base + payload.len()) as u64;
        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        payload.extend_from_slice(interp);
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        ph_entries.push(make_phdr(elf::PT_INTERP.0, 4, off, interp.len() as u64));
    }

    if full_relro || e_type == 3 {
        let off = (payload_base + payload.len()) as u64;
        let mut flags_1: u64 = 0;
        if full_relro {
            flags_1 |= elf::DF_1_NOW.0;
        }
        if e_type == 3 {
            flags_1 |= elf::DF_1_PIE.0;
        }
        let start = payload.len();
        payload.extend_from_slice(&(elf::DT_FLAGS_1.0 as u64).to_le_bytes());
        payload.extend_from_slice(&flags_1.to_le_bytes());
        payload.extend_from_slice(&(elf::DT_NULL.0 as u64).to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        let sz = (payload.len() - start) as u64;
        ph_entries.push(make_phdr(elf::PT_DYNAMIC.0, 6, off, sz));
    }

    if !build_id_bytes.is_empty() {
        let off = (payload_base + payload.len()) as u64;
        let start = payload.len();
        let name = b"GNU\0";
        payload.extend_from_slice(&(name.len() as u32).to_le_bytes());
        payload.extend_from_slice(&(build_id_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(&elf::NT_GNU_BUILD_ID.0.to_le_bytes());
        payload.extend_from_slice(name);
        payload.extend_from_slice(build_id_bytes);
        while !payload.len().is_multiple_of(4) {
            payload.push(0);
        }
        let sz = (payload.len() - start) as u64;
        ph_entries.push(make_phdr(elf::PT_NOTE.0, 4, off, sz));
    }

    payload.extend_from_slice(extra_str);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(b"\x7fELF");
    ehdr.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    ehdr.extend_from_slice(&e_type.to_le_bytes());
    ehdr.extend_from_slice(&62u16.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes());
    ehdr.extend_from_slice(&(ehdr_size as u64).to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes());
    ehdr.extend_from_slice(&0u32.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&56u16.to_le_bytes());
    ehdr.extend_from_slice(&(ph_entries.len() as u16).to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());

    let mut out = Vec::with_capacity(payload_base + payload.len());
    out.extend_from_slice(&ehdr);
    for ph in ph_entries {
        out.extend_from_slice(&ph);
    }
    out.extend_from_slice(&payload);
    out
}

fn build_minimal_wasm() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x00asm\x01\x00\x00\x00");
    out.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    out.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    out.extend_from_slice(&[0x07, 0x09, 0x01, 0x05, b'c', b'h', b'e', b'c', b'k', 0x00, 0x00]);
    out.extend_from_slice(&[0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b]);
    out
}

#[test]
fn elf_mitigations_build_id_and_glibc_triage() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let elf_hardened = build_minimal_elf64(
        3,
        false,
        true,
        true,
        true,
        &[0xde, 0xad, 0xbe, 0xef],
        b"\0GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) release version 2.39.\0/bin/sh\0",
    );
    fs::write(dir.path().join("chall"), &elf_hardened)?;

    let elf_weak = build_minimal_elf64(2, true, false, false, false, &[], b"\0");
    fs::write(dir.path().join("legacy"), &elf_weak)?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), Some(ChallengeId::from("7")))?;

    assert_eq!(report.binaries.len(), 2);
    let chall = report
        .binaries
        .iter()
        .find(|b| b.path == "chall")
        .ok_or("missing chall")?;
    assert_eq!(chall.format, BinaryFormat::Elf);
    assert_eq!(chall.arch, "x86_64");
    assert_eq!(chall.bits, 64);
    let mit = chall.mitigations.as_ref().ok_or("missing mitigations")?;
    assert_eq!(mit.nx, Some(true));
    assert_eq!(mit.pie, Some(true));
    assert_eq!(mit.relro, RelroLevel::Full);
    assert_eq!(mit.build_id.as_deref(), Some("deadbeef"));
    assert_eq!(
        mit.interpreter.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
    assert_eq!(mit.glibc_hint.as_deref(), Some("2.39"));
    assert!(chall.interesting_strings.iter().any(|s| s.contains("/bin/sh")));

    let legacy = report
        .binaries
        .iter()
        .find(|b| b.path == "legacy")
        .ok_or("missing legacy")?;
    let lmit = legacy
        .mitigations
        .as_ref()
        .ok_or("missing legacy mitigations")?;
    assert_eq!(lmit.nx, Some(false));
    assert_eq!(lmit.pie, Some(false));
    assert_eq!(lmit.relro, RelroLevel::None);
    Ok(())
}

#[test]
fn wasm_dockerfile_web_and_crypto_triage() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::write(dir.path().join("checker.wasm"), build_minimal_wasm())?;
    fs::write(
        dir.path().join("Dockerfile"),
        "FROM ubuntu:24.04\nENV FLAG=test_placeholder\nEXPOSE 1337 8080/tcp\n",
    )?;
    fs::write(
        dir.path().join("docker-compose.yml"),
        "services:\n  web:\n    image: python:3.12-slim\n    ports:\n      - \"5000:5000\"\n    environment:\n      - SECRET_KEY=demo\n",
    )?;
    fs::write(
        dir.path().join("app.py"),
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/api/login')\ndef login():\n    return 'ok'\n",
    )?;
    fs::write(
        dir.path().join("chal.py"),
        "from Crypto.Util.number import getPrime, bytes_to_long\nn = 123456789012345678901234567890\n",
    )?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    let wasm = report
        .binaries
        .iter()
        .find(|b| b.path == "checker.wasm")
        .ok_or("missing wasm")?;
    assert_eq!(wasm.format, BinaryFormat::Wasm);
    assert_eq!(wasm.arch, "wasm32");
    assert!(wasm.exports.iter().any(|e| e == "check"));

    let container = report.container.as_ref().ok_or("missing container triage")?;
    assert!(container.has_dockerfile);
    assert!(container.has_compose);
    assert!(container.exposed_ports.contains(&1337));
    assert!(container.exposed_ports.contains(&8080));
    assert!(container.exposed_ports.contains(&5000));
    assert!(container.base_images.iter().any(|img| img == "ubuntu:24.04"));
    assert!(container.services.iter().any(|s| s == "web"));
    assert!(container.env_keys.iter().any(|k| k == "FLAG"));
    assert!(container.env_keys.iter().any(|k| k == "SECRET_KEY"));
    assert!(!container.env_keys.iter().any(|k| k.contains("test_placeholder")));

    let web = report.web.as_ref().ok_or("missing web triage")?;
    assert!(web.frameworks.iter().any(|f| f == "flask"));
    assert!(web.routes.iter().any(|r| r == "/api/login"));

    let crypto = report.crypto.as_ref().ok_or("missing crypto triage")?;
    assert!(crypto.primitives.iter().any(|p| p == "RSA"));
    assert!(crypto.libraries.iter().any(|l| l == "pycryptodome"));
    assert!(crypto.parameters_detected.iter().any(|p| p == "n"));
    Ok(())
}

#[test]
fn tar_gz_peek_and_malformed_binary_never_panic() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let wasm_bytes = build_minimal_wasm();

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(wasm_bytes.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, "inner/mod.wasm", wasm_bytes.as_slice())?;
        builder.finish()?;
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&tar_buf)?;
    let tgz_bytes = gz.finish()?;
    fs::write(dir.path().join("dist.tar.gz"), tgz_bytes)?;
    fs::write(dir.path().join("corrupt.elf"), b"\x7fELF\xff\xff\x00\x00bad")?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;
    assert!(
        report
            .binaries
            .iter()
            .any(|b| b.path == "dist.tar.gz!inner/mod.wasm" && b.format == BinaryFormat::Wasm)
    );
    assert!(!report.warnings.is_empty());
    Ok(())
}

#[test]
fn compression_bomb_guard_blocks_high_ratio() {
    assert!(is_compression_bomb(20 * 1024 * 1024, 1024, 100));
    assert!(!is_compression_bomb(32 * 1024, 100, 100));
    assert!(!is_compression_bomb(500 * 1024, 100 * 1024, 100));
}

#[test]
fn zip_and_tar_xz_archive_peek_discover_binaries_and_dockerfiles()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let wasm_bytes = build_minimal_wasm();

    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("src/Dockerfile", opts)?;
        zw.write_all(b"FROM alpine:3.20\nEXPOSE 9999\n")?;
        zw.start_file("bin/mod.wasm", opts)?;
        zw.write_all(&wasm_bytes)?;
        zw.finish()?;
    }
    fs::write(dir.path().join("bundle.zip"), zip_buf.into_inner())?;

    let mut tar_buf = Vec::new();
    {
        let mut tb = tar::Builder::new(&mut tar_buf);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(wasm_bytes.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "xz_mod.wasm", wasm_bytes.as_slice())?;
        tb.finish()?;
    }
    let mut xz_out = Vec::new();
    {
        let mut xz_writer =
            lzma_rust2::XzWriter::new(&mut xz_out, lzma_rust2::XzOptions::with_preset(1))?;
        xz_writer.write_all(&tar_buf)?;
        xz_writer.finish()?;
    }
    fs::write(dir.path().join("dist.tar.xz"), xz_out)?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;
    assert!(
        report
            .binaries
            .iter()
            .any(|b| b.path == "bundle.zip!bin/mod.wasm" && b.format == BinaryFormat::Wasm)
    );
    assert!(
        report
            .binaries
            .iter()
            .any(|b| b.path == "dist.tar.xz!xz_mod.wasm" && b.format == BinaryFormat::Wasm)
    );
    let container = report
        .container
        .as_ref()
        .ok_or("missing zip Dockerfile triage")?;
    assert!(container.exposed_ports.contains(&9999));
    Ok(())
}

#[test]
fn tar_header_cap_bounds_directory_flood_and_rejects_windows_drive_paths()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(has_traversal_component("C:foo"));
    assert!(has_traversal_component("c:\\Windows\\system32\\cmd.exe"));
    assert!(has_traversal_component("D:/secret.txt"));
    assert!(has_traversal_component("subdir/C:evil.bin"));
    assert!(has_traversal_component("../escape"));
    assert!(has_traversal_component("/etc/passwd"));
    assert!(has_traversal_component("a\0b"));
    assert!(!has_traversal_component("inner/mod.wasm"));
    assert!(!has_traversal_component("dir/time:1234.txt"));

    let dir = tempdir()?;
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for i in 0..40usize {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Directory);
            hdr.set_size(0);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder.append_data(&mut hdr, format!("d{i}/"), std::io::empty())?;
        }
        let wasm_bytes = build_minimal_wasm();
        let mut fhdr = tar::Header::new_gnu();
        fhdr.set_size(wasm_bytes.len() as u64);
        fhdr.set_mode(0o644);
        fhdr.set_cksum();
        builder.append_data(&mut fhdr, "late.wasm", wasm_bytes.as_slice())?;
        builder.finish()?;
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&tar_buf)?;
    let tgz_bytes = gz.finish()?;
    fs::write(dir.path().join("flood.tar.gz"), tgz_bytes)?;

    let engine = AutoTriageEngine::with_config(TriageConfig {
        max_archive_entries: 4,
        ..TriageConfig::default()
    });
    let report = engine.triage_dir(dir.path(), None)?;
    assert!(report.truncated);
    assert!(report.binaries.is_empty());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("capped at 16 headers"))
    );
    Ok(())
}

#[test]
fn aggregate_zip_ratio_cap_and_multi_member_tgz_and_parallel_targets()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let wasm_bytes = build_minimal_wasm();

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(wasm_bytes.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, "second_member.wasm", wasm_bytes.as_slice())?;
        builder.finish()?;
    }
    let split_at = tar_buf.len() / 2;
    let part1 = tar_buf.get(..split_at).unwrap_or(&[]);
    let part2 = tar_buf.get(split_at..).unwrap_or(&[]);
    let mut combined_gz = Vec::new();
    {
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::fast());
        gz1.write_all(part1)?;
        combined_gz.extend_from_slice(&gz1.finish()?);
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::fast());
        gz2.write_all(part2)?;
        combined_gz.extend_from_slice(&gz2.finish()?);
    }
    let chall_a = dir.path().join("a");
    fs::create_dir_all(&chall_a)?;
    fs::write(chall_a.join("multi.tar.gz"), combined_gz)?;

    let chall_b = dir.path().join("b");
    fs::create_dir_all(&chall_b)?;
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let zeros = vec![b'A'; 400 * 1024];
        for idx in 0..8usize {
            zw.start_file(format!("f{idx}.txt"), opts)?;
            zw.write_all(&zeros)?;
        }
        zw.finish()?;
    }
    fs::write(chall_b.join("bomb.zip"), zip_buf.into_inner())?;

    let engine = AutoTriageEngine::with_config(TriageConfig {
        max_compression_ratio: 10,
        max_archive_bytes: 16 * 1024 * 1024,
        ..TriageConfig::default()
    });
    let targets = vec![
        (ChallengeId::from("a"), chall_a),
        (ChallengeId::from("b"), chall_b),
    ];
    let results = engine.triage_targets_parallel(&targets, None);
    assert_eq!(results.len(), 2);
    let mut iter = results.into_iter();
    let (_, rep_a) = iter.next().ok_or("missing a")?;
    let rep_a = rep_a?;
    assert!(
        rep_a
            .binaries
            .iter()
            .any(|b| b.path == "multi.tar.gz!second_member.wasm")
    );
    let (_, rep_b) = iter.next().ok_or("missing b")?;
    let rep_b = rep_b?;
    assert!(rep_b.truncated);

    let raw_elf_noise = b"\xff\xfe\x00GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) stable release version 2.39.\x00\xffGLIBC_2.38\x00/bin/sh\x00";
    assert_eq!(detect_glibc_hint(raw_elf_noise).as_deref(), Some("2.39"));
    let strings = extract_interesting_strings(raw_elf_noise, 8);
    assert!(strings.iter().any(|s| s.contains("/bin/sh")));
    assert!(strings.iter().any(|s| s.contains("GNU C Library")));
    Ok(())
}

fn build_elf64_with_rwx_load(extra_payload: &[u8]) -> Vec<u8> {
    let ehdr_size = 64usize;
    let ph_count = 2usize;
    let payload_base = ehdr_size + ph_count * 56;
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    let mut payload = Vec::new();
    payload.extend_from_slice(interp);
    while !payload.len().is_multiple_of(8) {
        payload.push(0);
    }
    payload.extend_from_slice(extra_payload);

    let make_phdr = |p_type: u32, p_flags: u32, p_offset: u64, p_filesz: u64| -> Vec<u8> {
        let mut ph = Vec::with_capacity(56);
        ph.extend_from_slice(&p_type.to_le_bytes());
        ph.extend_from_slice(&p_flags.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_offset.to_le_bytes());
        ph.extend_from_slice(&p_filesz.to_le_bytes());
        ph.extend_from_slice(&p_filesz.to_le_bytes());
        ph.extend_from_slice(&8u64.to_le_bytes());
        ph
    };

    let total_size = (payload_base + payload.len()) as u64;
    let ph_load = make_phdr(elf::PT_LOAD.0, 7, 0, total_size);
    let ph_interp = make_phdr(
        elf::PT_INTERP.0,
        4,
        payload_base as u64,
        interp.len() as u64,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(b"\x7fELF");
    ehdr.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    ehdr.extend_from_slice(&3u16.to_le_bytes());
    ehdr.extend_from_slice(&62u16.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes());
    ehdr.extend_from_slice(&(ehdr_size as u64).to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes());
    ehdr.extend_from_slice(&0u32.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&56u16.to_le_bytes());
    ehdr.extend_from_slice(&(ph_count as u16).to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());

    let mut out = Vec::with_capacity(payload_base + payload.len());
    out.extend_from_slice(&ehdr);
    out.extend_from_slice(&ph_load);
    out.extend_from_slice(&ph_interp);
    out.extend_from_slice(&payload);
    out
}

fn png_chunk(chunk_type: &[u8; 4], data: &[u8], corrupt_crc: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = flate2::Crc::new();
    crc.update(chunk_type);
    crc.update(data);
    let sum = if corrupt_crc {
        crc.sum() ^ 0x00ff_00ff
    } else {
        crc.sum()
    };
    out.extend_from_slice(&sum.to_be_bytes());
    out
}

#[test]
fn binary_role_sort_rwx_seccomp_tables_rust_crates_and_libc_offsets()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(DEFAULT_MAX_BINARY_BYTES, 64 * 1024 * 1024);
    let dir = tempdir()?;

    let mut extra = Vec::new();
    extra.extend_from_slice(b"rustc/1.86.0\0");
    extra.extend_from_slice(
        b"/home/ctf/.cargo/registry/src/index.crates.io-1949cf8c/aes-0.8.4/src/soft.rs\0",
    );
    extra.extend_from_slice(&[0x20, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]);
    extra.extend_from_slice(&[0x15, 0x00, 0x01, 0x00, 0x3e, 0x00, 0x00, 0xc0]);
    extra.extend_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ]);
    extra.extend_from_slice(&0xedb8_8320u32.to_le_bytes());
    extra.extend_from_slice(&0x6a09_e667u32.to_le_bytes());
    extra.extend_from_slice(b"expand 32-byte k");
    extra.extend_from_slice(&0x9e37_79b9u32.to_le_bytes());

    let exe_bytes = build_elf64_with_rwx_load(&extra);
    let libc_bytes = build_minimal_elf64(3, false, true, true, true, &[], b"\0/bin/sh\0");
    let ld_bytes = build_minimal_elf64(3, false, true, false, false, &[], b"\0");

    fs::write(dir.path().join("z_chall"), &exe_bytes)?;
    fs::write(dir.path().join("libc.so.6"), &libc_bytes)?;
    fs::write(dir.path().join("ld-linux-x86-64.so.2"), &ld_bytes)?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    assert_eq!(report.binaries.len(), 3);
    let first = report.binaries.first().ok_or("missing first binary")?;
    let second = report.binaries.get(1).ok_or("missing second binary")?;
    let third = report.binaries.get(2).ok_or("missing third binary")?;

    assert_eq!(first.path, "z_chall");
    assert_eq!(first.role.as_deref(), Some("executable"));
    assert_eq!(first.language.as_deref(), Some("rust"));
    assert!(first.rwx_segments);
    assert!(first.seccomp_bpf_detected);
    assert!(report.signals.iter().any(|s| s == "elf_seccomp_bpf"));
    assert!(first.detected_crates.iter().any(|c| c == "aes-0.8.4"));
    for table in [
        "aes_sbox",
        "crc32_poly",
        "sha256_iv",
        "chacha20_const",
        "tea_delta",
    ] {
        assert!(first.embedded_tables.iter().any(|t| t == table));
    }

    assert_eq!(second.path, "libc.so.6");
    assert_eq!(second.role.as_deref(), Some("libc"));
    assert!(second.libc_offsets.iter().any(|o| o.starts_with("/bin/sh=0x")));

    assert_eq!(third.path, "ld-linux-x86-64.so.2");
    assert_eq!(third.role.as_deref(), Some("linker"));
    Ok(())
}

#[test]
fn encrypted_zip_metadata_eocd_trailing_and_fake_encryption_detected()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mut zip_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("tiny.txt", opts)?;
        zw.write_all(b"flag")?;
        zw.start_file("note.txt", opts)?;
        zw.write_all(b"hello_world_1234")?;
        zw.finish()?;
    }

    let mut raw = zip_cursor.into_inner();
    let local_positions: Vec<usize> = raw
        .windows(4)
        .enumerate()
        .filter_map(|(idx, w)| (w == b"PK\x03\x04").then_some(idx))
        .collect();
    let central_positions: Vec<usize> = raw
        .windows(4)
        .enumerate()
        .filter_map(|(idx, w)| (w == b"PK\x01\x02").then_some(idx))
        .collect();

    let local_0 = *local_positions.first().ok_or("missing local 0")?;
    let central_0 = *central_positions.first().ok_or("missing central 0")?;
    let central_1 = *central_positions.get(1).ok_or("missing central 1")?;

    if let Some(byte) = raw.get_mut(local_0 + 6) {
        *byte |= 0x01;
    }
    if let Some(byte) = raw.get_mut(central_0 + 8) {
        *byte |= 0x01;
    }
    if let Some(byte) = raw.get_mut(central_1 + 8) {
        *byte |= 0x01;
    }
    raw.extend_from_slice(b"EXTRA_SECRET");

    fs::write(dir.path().join("locked.zip"), &raw)?;

    let mut expected_crc = flate2::Crc::new();
    expected_crc.update(b"flag");
    let expected_crc_hex = format!("{:08x}", expected_crc.sum());

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    assert_eq!(report.archives.len(), 1);
    let arch = report.archives.first().ok_or("missing archive triage")?;
    assert_eq!(arch.path, "locked.zip");
    assert_eq!(arch.kind, "zip");
    assert_eq!(arch.entry_count, 2);
    assert_eq!(arch.encrypted_count, 2);
    assert_eq!(arch.trailing_bytes_after_eocd, 12);

    let tiny = arch
        .entries
        .iter()
        .find(|e| e.name == "tiny.txt")
        .ok_or("missing tiny.txt metadata")?;
    assert_eq!(tiny.size, 4);
    assert!(tiny.encrypted);
    assert!(tiny.crc32_invertible_hint);
    assert_eq!(tiny.crc32_hex, expected_crc_hex);

    let note = arch
        .entries
        .iter()
        .find(|e| e.name == "note.txt")
        .ok_or("missing note.txt metadata")?;
    assert_eq!(note.size, 16);
    assert!(note.encrypted);
    assert!(!note.crc32_invertible_hint);

    assert!(arch.header_anomalies.iter().any(|a| {
        a == "fake_encryption_flag_mismatch:note.txt:local=false:central=true"
    }));
    Ok(())
}

#[test]
fn media_triage_inspects_png_jpeg_bmp_and_wav() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&320u32.to_be_bytes());
    ihdr.extend_from_slice(&240u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr, false));
    png.extend_from_slice(&png_chunk(b"tEXt", b"Author\0ctf", true));
    png.extend_from_slice(&png_chunk(b"IEND", &[], false));
    png.extend_from_slice(b"HIDDEN_MSG");
    fs::write(dir.path().join("stego.png"), &png)?;

    let mut jpg = Vec::new();
    jpg.extend_from_slice(&[0xff, 0xd8]);
    jpg.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
    jpg.extend_from_slice(&480u16.to_be_bytes());
    jpg.extend_from_slice(&640u16.to_be_bytes());
    jpg.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    jpg.extend_from_slice(&[0xff, 0xda, 0x00, 0x04, 0x00, 0x00, 0x12, 0x34]);
    jpg.extend_from_slice(&[0xff, 0xd9]);
    jpg.extend_from_slice(b"TRAIL");
    fs::write(dir.path().join("photo.jpg"), &jpg)?;

    let mut bmp = vec![0u8; 54];
    if let Some(sig) = bmp.get_mut(0..2) {
        sig.copy_from_slice(b"BM");
    }
    if let Some(sz) = bmp.get_mut(2..6) {
        sz.copy_from_slice(&54u32.to_le_bytes());
    }
    if let Some(dib) = bmp.get_mut(14..18) {
        dib.copy_from_slice(&40u32.to_le_bytes());
    }
    if let Some(w) = bmp.get_mut(18..22) {
        w.copy_from_slice(&100i32.to_le_bytes());
    }
    if let Some(h) = bmp.get_mut(22..26) {
        h.copy_from_slice(&50i32.to_le_bytes());
    }
    if let Some(bpp) = bmp.get_mut(28..30) {
        bpp.copy_from_slice(&24u16.to_le_bytes());
    }
    fs::write(dir.path().join("art.bmp"), &bmp)?;

    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&28u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&44100u32.to_le_bytes());
    wav.extend_from_slice(&176400u32.to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    fs::write(dir.path().join("clip.wav"), &wav)?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    assert_eq!(report.media.len(), 4);

    let png_m = report
        .media
        .iter()
        .find(|m| m.path == "stego.png")
        .ok_or("missing png media")?;
    assert_eq!(png_m.format, "png");
    assert_eq!(png_m.width, Some(320));
    assert_eq!(png_m.height, Some(240));
    assert_eq!(png_m.trailing_bytes, 10);
    assert!(png_m.details.iter().any(|d| d == "bit_depth=8"));
    assert!(png_m.details.iter().any(|d| d == "color_type=6"));
    assert!(png_m.details.iter().any(|d| d == "chunks=3"));
    assert!(png_m.details.iter().any(|d| d.starts_with("bad_crc:tEXt:")));

    let jpg_m = report
        .media
        .iter()
        .find(|m| m.path == "photo.jpg")
        .ok_or("missing jpg media")?;
    assert_eq!(jpg_m.format, "jpeg");
    assert_eq!(jpg_m.width, Some(640));
    assert_eq!(jpg_m.height, Some(480));
    assert_eq!(jpg_m.trailing_bytes, 5);

    let bmp_m = report
        .media
        .iter()
        .find(|m| m.path == "art.bmp")
        .ok_or("missing bmp media")?;
    assert_eq!(bmp_m.format, "bmp");
    assert_eq!(bmp_m.width, Some(100));
    assert_eq!(bmp_m.height, Some(50));
    assert!(bmp_m.details.iter().any(|d| d == "bpp=24"));

    let wav_m = report
        .media
        .iter()
        .find(|m| m.path == "clip.wav")
        .ok_or("missing wav media")?;
    assert_eq!(wav_m.format, "wav");
    assert!(wav_m.details.iter().any(|d| d == "channels=2"));
    assert!(wav_m.details.iter().any(|d| d == "sample_rate=44100"));
    assert!(wav_m.details.iter().any(|d| d == "bits_per_sample=16"));
    Ok(())
}

#[test]
fn web_triage_extracts_security_headers_cookies_bot_sinks_cdn_and_safe_env()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;

    fs::write(
        dir.path().join("index.html"),
        "<!doctype html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'unsafe-inline'\"><script src=\"https://cdn.jsdelivr.net/npm/dompurify\"></script></head><script>el.innerHTML = data; frame.srcdoc = html; DOMPurify.sanitize(x); window.postMessage('hi', '*');</script>",
    )?;
    fs::write(
        dir.path().join("default.conf"),
        "server {\n  add_header Cross-Origin-Opener-Policy same-origin;\n  add_header X-Frame-Options DENY;\n  limit_req_status 429;\n}\n",
    )?;
    fs::write(
        dir.path().join("bot.js"),
        "const VISIT_TIMEOUT = process.env.VISIT_TIMEOUT || 5000;\nconst FLAG = 'CTF{never_leak}';\nconst SECRET_TOKEN = 'topsecret';\nfunction normalizeUrl(u) { return u; }\nconst args = ['--ignore-certificate-errors', '--enable-features=HttpsOnlyMode'];\nclient.send('Fetch.enable');\nclient.on('Fetch.requestPaused', () => {});\nres.status(429).send('slow down');\n",
    )?;
    fs::write(
        dir.path().join("shop.js"),
        "const express = require('express');\nconst WEB_URL = process.env.WEB_URL || 'http://shop:3000';\nconst DOMAIN = 'shop.local';\nconst PORT = 3000;\nres.setHeader('Access-Control-Allow-Origin', 'https://cdn.shop.local');\nres.cookie('session', token, {\n  httpOnly: true,\n  sameSite: 'lax',\n  secure: true\n});\n",
    )?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;
    let web = report.web.as_ref().ok_or("missing web triage")?;

    for f in ["index.html", "default.conf", "bot.js", "shop.js"] {
        assert!(web.interesting_files.iter().any(|item| item == f));
    }
    assert!(
        web.security_headers
            .iter()
            .any(|h| h.contains("Content-Security-Policy") && h.contains("default-src 'self'"))
    );
    assert!(
        web.security_headers
            .iter()
            .any(|h| h == "Cross-Origin-Opener-Policy: same-origin")
    );
    assert!(
        web.security_headers
            .iter()
            .any(|h| h == "X-Frame-Options: DENY")
    );
    assert!(
        web.security_headers
            .iter()
            .any(|h| h == "Access-Control-Allow-Origin: https://cdn.shop.local")
    );

    assert!(web.cookie_flags.iter().any(|c| c == "HttpOnly=true"));
    assert!(web.cookie_flags.iter().any(|c| c == "SameSite=lax"));
    assert!(web.cookie_flags.iter().any(|c| c == "Secure=true"));

    for marker in [
        "normalizeUrl",
        "HttpsOnlyMode",
        "Fetch.enable",
        "RequestPaused",
        "--ignore-certificate-errors",
        "rate_limit_429",
    ] {
        assert!(web.bot_constraints.iter().any(|b| b == marker));
    }
    assert!(
        web.bot_constraints
            .iter()
            .any(|b| b.starts_with("VISIT_TIMEOUT"))
    );

    for sink in ["innerHTML", "srcdoc", "DOMPurify", "postMessage"] {
        assert!(web.dom_sinks.iter().any(|s| s == sink));
    }

    assert!(
        web.cdn_origins
            .iter()
            .any(|c| c == "https://cdn.jsdelivr.net")
    );
    assert!(
        web.cdn_origins
            .iter()
            .any(|c| c == "https://cdn.shop.local")
    );

    for hint in [
        "VISIT_TIMEOUT=5000",
        "WEB_URL=http://shop:3000",
        "DOMAIN=shop.local",
        "PORT=3000",
    ] {
        assert!(web.runtime_env_hints.iter().any(|h| h == hint));
    }
    assert!(
        !web.runtime_env_hints
            .iter()
            .any(|h| h.contains("FLAG") || h.contains("SECRET") || h.contains("TOKEN"))
    );
    Ok(())
}

fn build_static_elf64_with_entry(
    e_type: u16,
    entry_point: u64,
    include_df_1_pie: bool,
    extra_payload: &[u8],
) -> Vec<u8> {
    let ehdr_size = 64usize;
    let ph_count = if include_df_1_pie { 3usize } else { 2usize };
    let payload_base = ehdr_size + ph_count * 56;
    let mut payload = Vec::new();
    let dyn_off = payload_base as u64;
    let mut dyn_sz = 0u64;
    if include_df_1_pie {
        let start = payload.len();
        payload.extend_from_slice(&(elf::DT_FLAGS_1.0 as u64).to_le_bytes());
        payload.extend_from_slice(&elf::DF_1_PIE.0.to_le_bytes());
        payload.extend_from_slice(&(elf::DT_NULL.0 as u64).to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        dyn_sz = (payload.len() - start) as u64;
    }
    payload.extend_from_slice(extra_payload);

    let make_phdr =
        |p_type: u32, p_flags: u32, p_offset: u64, p_vaddr: u64, p_filesz: u64| -> Vec<u8> {
            let mut ph = Vec::with_capacity(56);
            ph.extend_from_slice(&p_type.to_le_bytes());
            ph.extend_from_slice(&p_flags.to_le_bytes());
            ph.extend_from_slice(&p_offset.to_le_bytes());
            ph.extend_from_slice(&p_vaddr.to_le_bytes());
            ph.extend_from_slice(&p_vaddr.to_le_bytes());
            ph.extend_from_slice(&p_filesz.to_le_bytes());
            ph.extend_from_slice(&p_filesz.to_le_bytes());
            ph.extend_from_slice(&0x1000u64.to_le_bytes());
            ph
        };

    let total_size = (payload_base + payload.len()) as u64;
    let ph_load = make_phdr(elf::PT_LOAD.0, 5, 0, 0x400000, total_size);
    let ph_stack = make_phdr(elf::PT_GNU_STACK.0, 6, 0, 0, 0);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(b"\x7fELF");
    ehdr.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    ehdr.extend_from_slice(&e_type.to_le_bytes());
    ehdr.extend_from_slice(&62u16.to_le_bytes());
    ehdr.extend_from_slice(&1u32.to_le_bytes());
    ehdr.extend_from_slice(&entry_point.to_le_bytes());
    ehdr.extend_from_slice(&(ehdr_size as u64).to_le_bytes());
    ehdr.extend_from_slice(&0u64.to_le_bytes());
    ehdr.extend_from_slice(&0u32.to_le_bytes());
    ehdr.extend_from_slice(&64u16.to_le_bytes());
    ehdr.extend_from_slice(&56u16.to_le_bytes());
    ehdr.extend_from_slice(&(ph_count as u16).to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());
    ehdr.extend_from_slice(&0u16.to_le_bytes());

    let mut out = Vec::with_capacity(payload_base + payload.len());
    out.extend_from_slice(&ehdr);
    out.extend_from_slice(&ph_load);
    out.extend_from_slice(&ph_stack);
    if include_df_1_pie {
        let ph_dyn = make_phdr(elf::PT_DYNAMIC.0, 6, dyn_off, 0x400000 + dyn_off, dyn_sz);
        out.extend_from_slice(&ph_dyn);
    }
    out.extend_from_slice(&payload);
    out
}

#[test]
fn static_elf_triage_entry_segments_canary_start_fallback_and_glibc_filter()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let static_unknown_canary = build_static_elf64_with_entry(
        2,
        0x401050,
        false,
        b"\x0f\x05\0GLIBC_2.34\0GLIBC_2.2.5\0/bin/sh\0",
    );
    fs::write(dir.path().join("static_no_str"), &static_unknown_canary)?;

    let static_pie_with_canary = build_static_elf64_with_entry(
        3,
        0x1080,
        true,
        b"*** stack smashing detected ***\0",
    );
    fs::write(dir.path().join("static_pie_bin"), &static_pie_with_canary)?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    let bin1 = report
        .binaries
        .iter()
        .find(|b| b.path == "static_no_str")
        .ok_or("missing static_no_str")?;
    assert!(bin1.statically_linked);
    assert_eq!(bin1.entry_point, Some(0x401050));
    assert!(!bin1.load_segments.is_empty());
    assert!(bin1.load_segments.iter().any(|s| s.starts_with("R-X 0x400000")));
    assert!(bin1.static_calls.iter().any(|c| c == "syscall"));
    assert!(bin1.user_symbols.iter().any(|s| s == "_start@0x401050"));
    assert_eq!(bin1.mitigations.as_ref().and_then(|m| m.canary), None);
    assert!(!bin1.interesting_strings.iter().any(|s| s == "GLIBC_2.34"));
    assert!(!bin1.interesting_strings.iter().any(|s| s == "GLIBC_2.2.5"));
    assert!(bin1.interesting_strings.iter().any(|s| s.contains("/bin/sh")));

    let bin2 = report
        .binaries
        .iter()
        .find(|b| b.path == "static_pie_bin")
        .ok_or("missing static_pie_bin")?;
    assert!(bin2.statically_linked);
    assert_eq!(bin2.entry_point, Some(0x1080));
    assert_eq!(bin2.mitigations.as_ref().and_then(|m| m.canary), Some(true));

    assert!(report.signals.iter().any(|s| s == "elf_static"));
    assert!(report.signals.iter().any(|s| s == "elf_static_pie"));
    assert!(!report.signals.iter().any(|s| s == "elf_no_canary"));
    Ok(())
}

#[test]
fn infer_libc_and_multistage_dockerfile_runtime_image() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(infer_libc_from_image("ubuntu:22.04").as_deref(), Some("glibc 2.35"));
    assert_eq!(infer_libc_from_image("ubuntu:24.04").as_deref(), Some("glibc 2.39"));
    assert_eq!(infer_libc_from_image("ubuntu:20.04").as_deref(), Some("glibc 2.31"));
    assert_eq!(infer_libc_from_image("ubuntu:18.04").as_deref(), Some("glibc 2.27"));
    assert_eq!(infer_libc_from_image("debian:bookworm").as_deref(), Some("glibc 2.36"));
    assert_eq!(infer_libc_from_image("debian:12-slim").as_deref(), Some("glibc 2.36"));
    assert_eq!(infer_libc_from_image("debian:bullseye").as_deref(), Some("glibc 2.31"));
    assert_eq!(infer_libc_from_image("debian:11").as_deref(), Some("glibc 2.31"));
    assert_eq!(infer_libc_from_image("debian:trixie").as_deref(), Some("glibc 2.41"));
    assert_eq!(infer_libc_from_image("debian:13").as_deref(), Some("glibc 2.41"));
    assert_eq!(infer_libc_from_image("alpine:3.20").as_deref(), Some("musl"));
    assert_eq!(infer_libc_from_image("python:3.12-slim-bookworm").as_deref(), Some("glibc 2.36"));

    let dir = tempdir()?;
    fs::write(
        dir.path().join("Dockerfile"),
        "FROM ubuntu:24.04 AS builder\nRUN echo build\nFROM alpine:3.20 AS runtime\nEXPOSE 1337\n",
    )?;
    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;
    let container = report.container.as_ref().ok_or("missing container")?;
    assert_eq!(
        container.base_images,
        vec![String::from("ubuntu:24.04"), String::from("alpine:3.20")]
    );
    assert_eq!(container.runtime_base_image.as_deref(), Some("alpine:3.20"));
    assert_eq!(container.inferred_libc.as_deref(), Some("musl"));
    if let Some(ref host) = container.host_libc
        && host.starts_with("glibc")
    {
        assert!(container.runtime_libc_mismatch);
        assert!(report.signals.iter().any(|s| s == "runtime_libc_mismatch"));
    }
    Ok(())
}

#[test]
fn multiservice_nginx_dns_compose_hsts_and_tls_pem_non_rsa()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("nginx/certs"))?;

    fs::write(
        dir.path().join("nginx/nginx.conf"),
        "server {\n  listen 443 ssl;\n  server_name shop.local;\n  resolver 10.0.0.53 valid=5s;\n  ssl_certificate /etc/nginx/certs/server.pem;\n  add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n  location /api/ {\n    proxy_pass http://app:3000;\n  }\n}\n",
    )?;
    fs::write(
        dir.path().join("app.js"),
        "const express = require('express');\napp.post('/submit', handler);\n",
    )?;
    fs::write(
        dir.path().join("dns_server.py"),
        "from dnslib.server import DNSServer, BaseResolver\nfrom socketserver import UDPServer\nclass CustomDNSResolver(BaseResolver):\n    pass\nserver = UDPServer(('0.0.0.0', 53), None)\n",
    )?;
    fs::write(
        dir.path().join("docker-compose.yml"),
        "services:\n  proxy: # reverse proxy\n    image: nginx:alpine # alpine base\n    ports:\n      - target: 80 # http port\n        published: 8080\n    depends_on:\n      app:\n        condition: service_started\n    links:\n      - app:backend # legacy link\n    dns:\n      - 10.0.0.53 # custom dns\n    extra_hosts:\n      - \"shop.local:172.20.0.10\"\n    networks:\n      internal:\n        aliases:\n          - shop.local\n  app:\n    image: node:20-bookworm\nnetworks:\n  internal:\n",
    )?;
    fs::write(
        dir.path().join("nginx/certs/server.pem"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n",
    )?;
    fs::write(
        dir.path().join("fullchain.pem"),
        "-----BEGIN CERTIFICATE-----\nMIIDtest\n-----END CERTIFICATE-----\n",
    )?;

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;

    assert!(report.crypto.is_none());

    let web = report.web.as_ref().ok_or("missing web triage")?;
    assert!(web.endpoints.iter().any(|e| e == "POST /submit"));
    assert!(web.endpoints.iter().any(|e| e == "/api/ -> http://app:3000"));
    assert!(web.endpoints.iter().any(|e| e == "https://shop.local:443"));
    assert!(web.security_headers.iter().any(|h| {
        h == "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    }));
    assert!(
        web.tls_config
            .as_deref()
            .is_some_and(|t| t.contains("ssl_certificate=/etc/nginx/certs/server.pem"))
    );
    assert!(
        web.dns_config
            .as_deref()
            .is_some_and(|d| d.contains("10.0.0.53") && d.contains("dnslib") && d.contains("UDPServer:53"))
    );
    assert!(report.signals.iter().any(|s| s == "custom_dns_resolver"));

    let container = report.container.as_ref().ok_or("missing container triage")?;
    assert!(container.exposed_ports.contains(&80));
    assert!(container.exposed_ports.contains(&8080));
    assert!(container.links.iter().any(|l| l == "proxy->app"));
    assert!(container.links.iter().any(|l| l == "proxy->app:backend"));
    assert!(container.networks.iter().any(|n| n == "internal"));
    assert!(container.aliases.iter().any(|a| a == "shop.local"));
    assert!(container.dns_servers.iter().any(|d| d == "10.0.0.53"));
    assert!(
        container
            .extra_hosts
            .iter()
            .any(|h| h == "shop.local:172.20.0.10")
    );
    Ok(())
}

#[test]
fn triage_dir_deduplicates_extracted_zip_while_preserving_zip_signals()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let wasm_bytes = build_minimal_wasm();
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("pkg/mod.wasm", opts)?;
        zw.write_all(&wasm_bytes)?;
        zw.finish()?;
    }
    let mut raw = zip_buf.into_inner();
    raw.extend_from_slice(b"TRAILING_SECRET");
    fs::write(dir.path().join("bundle.zip"), &raw)?;

    let extract_rep =
        crate::extract_archive::auto_extract_dir(dir.path(), &crate::extract_archive::ExtractConfig::default())?;
    assert_eq!(extract_rep.newly_extracted, 1);

    let engine = AutoTriageEngine::new();
    let report = engine.triage_dir(dir.path(), None)?;
    assert_eq!(report.binaries.len(), 1);
    assert_eq!(
        report.binaries.first().map(|b| b.path.as_str()),
        Some("extracted/bundle/mod.wasm")
    );
    assert!(report.signals.iter().any(|s| s == "zip_trailing_bytes"));
    assert_eq!(
        report.archives.first().map(|a| a.trailing_bytes_after_eocd),
        Some(15)
    );
    Ok(())
}

#[test]
fn ml_triage_scans_pickle_pytorch_numpy_keras_safetensors_gguf_onnx_and_ipynb()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;

    let mut evil_pkl = Vec::new();
    evil_pkl.extend_from_slice(&[0x80, 0x04, 0x95]);
    evil_pkl.extend_from_slice(&28u64.to_le_bytes());
    evil_pkl.push(b'c');
    evil_pkl.extend_from_slice(b"os\nsystem\n");
    evil_pkl.extend_from_slice(&[0x8c, 0x02, b'i', b'd', 0x85, b'R', b'.']);
    fs::write(dir.path().join("payload.pkl"), &evil_pkl)?;

    let mut pt_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut pt_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("archive/data.pkl", opts)?;
        zw.write_all(&evil_pkl)?;
        zw.finish()?;
    }
    fs::write(dir.path().join("weights.pt"), pt_buf.into_inner())?;

    let npy_header = "{'descr': '|O', 'fortran_order': False, 'shape': (2,), }";
    let mut npy = Vec::new();
    npy.extend_from_slice(b"\x93NUMPY\x01\x00");
    npy.extend_from_slice(&(npy_header.len() as u16).to_le_bytes());
    npy.extend_from_slice(npy_header.as_bytes());
    npy.extend_from_slice(&evil_pkl);
    fs::write(dir.path().join("objs.npy"), &npy)?;

    let mut keras_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut keras_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("config.json", opts)?;
        zw.write_all(br#"{"class_name":"Functional","config":{"layers":[{"class_name":"Lambda","config":{"function":"os.system"}}]}}"#)?;
        zw.finish()?;
    }
    fs::write(dir.path().join("model.keras"), keras_buf.into_inner())?;

    let st_hdr = br#"{"w1":{"dtype":"F32","shape":[4,4],"data_offsets":[0,64]}}"#;
    let mut st = Vec::new();
    st.extend_from_slice(&(st_hdr.len() as u64).to_le_bytes());
    st.extend_from_slice(st_hdr);
    st.extend_from_slice(&[0u8; 64]);
    fs::write(dir.path().join("tensor.safetensors"), &st)?;

    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&12u64.to_le_bytes());
    gguf.extend_from_slice(&0u64.to_le_bytes());
    fs::write(dir.path().join("llm.gguf"), &gguf)?;

    let mut onnx = vec![0x08, 0x09, 0x12, 0x07];
    onnx.extend_from_slice(b"pytorch");
    fs::write(dir.path().join("net.onnx"), &onnx)?;

    fs::write(
        dir.path().join("nb.ipynb"),
        r#"{"cells":[{"cell_type":"code","source":["import torch\n","print(1)\n"]}],"metadata":{},"nbformat":4}"#,
    )?;

    let report = AutoTriageEngine::new().triage_dir(dir.path(), None)?;
    assert!(report.signals.iter().any(|s| s == "ml_pickle_unsafe"));
    assert!(
        report
            .signals
            .iter()
            .any(|s| s == "ml_pickle_suspicious_opcodes")
    );
    assert!(report.ml.iter().any(|m| {
        m.path == "payload.pkl"
            && m.unsafe_pickle
            && m.suspicious_callables.iter().any(|c| c == "os.system")
    }));
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "weights.pt" && m.kind == "pytorch_zip" && m.unsafe_pickle)
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "objs.npy" && m.kind == "numpy_npy" && m.unsafe_pickle)
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "model.keras" && m.kind == "keras" && !m.warnings.is_empty())
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "tensor.safetensors" && m.kind == "safetensors")
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "llm.gguf" && m.kind == "gguf")
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "net.onnx" && m.kind == "onnx")
    );
    assert!(
        report
            .ml
            .iter()
            .any(|m| m.path == "nb.ipynb" && m.kind == "jupyter_ipynb")
    );
    Ok(())
}

#[test]
fn forensics_triage_inspects_pcap_sqlite_pdf_ooxml_disk_and_memdump()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;

    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes());
    pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&4u32.to_le_bytes());
    pcap.extend_from_slice(&4u32.to_le_bytes());
    pcap.extend_from_slice(&[1, 2, 3, 4]);
    fs::write(dir.path().join("cap.pcap"), &pcap)?;

    let db_path = dir.path().join("evidence.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE secrets(id INTEGER PRIMARY KEY, body TEXT); \
             INSERT INTO secrets(body) VALUES ('hello');",
        )?;
    }

    fs::write(
        dir.path().join("doc.pdf"),
        b"%PDF-1.7\n1 0 obj << /JavaScript (app.alert(1)) /EmbeddedFile true >> endobj\n%%EOF\n%%EOF\n",
    )?;

    let mut docm_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut docm_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("word/vbaProject.bin", opts)?;
        zw.write_all(b"VBA")?;
        zw.start_file("word/_rels/document.xml.rels", opts)?;
        zw.write_all(
            br#"<Relationships><Relationship Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>"#,
        )?;
        zw.finish()?;
    }
    fs::write(dir.path().join("invoice.docm"), docm_buf.into_inner())?;

    let mut qcow2 = vec![0u8; 72];
    if let Some(m) = qcow2.get_mut(0..4) {
        m.copy_from_slice(b"QFI\xfb");
    }
    if let Some(v) = qcow2.get_mut(4..8) {
        v.copy_from_slice(&3u32.to_be_bytes());
    }
    if let Some(sz) = qcow2.get_mut(24..32) {
        sz.copy_from_slice(&(1024u64 * 1024).to_be_bytes());
    }
    fs::write(dir.path().join("vm.qcow2"), &qcow2)?;

    let mut mdmp = vec![0u8; 32];
    if let Some(m) = mdmp.get_mut(0..4) {
        m.copy_from_slice(b"MDMP");
    }
    fs::write(dir.path().join("crash.dmp"), &mdmp)?;

    let report = AutoTriageEngine::new().triage_dir(dir.path(), None)?;
    assert!(
        report
            .forensics
            .iter()
            .any(|f| f.path == "cap.pcap" && f.kind == "pcap")
    );
    assert!(report.forensics.iter().any(|f| {
        f.path == "evidence.sqlite"
            && f.kind == "sqlite"
            && f.details.iter().any(|d| d.contains("secrets"))
    }));
    assert!(report.forensics.iter().any(|f| {
        f.path == "doc.pdf"
            && f.kind == "pdf"
            && f.details.iter().any(|d| d == "pdf_javascript")
            && f.details.iter().any(|d| d == "pdf_embedded_file")
    }));
    assert!(
        report
            .signals
            .iter()
            .any(|s| s == "forensics_office_macros")
    );
    assert!(
        report
            .signals
            .iter()
            .any(|s| s == "forensics_office_external_rel")
    );
    assert!(report.forensics.iter().any(|f| {
        f.path == "vm.qcow2"
            && f.kind == "disk_image"
            && f.details.iter().any(|d| d == "container=qcow2")
    }));
    assert!(report.forensics.iter().any(|f| {
        f.path == "crash.dmp"
            && f.kind == "memory_dump"
            && f.details.iter().any(|d| d == "format=windows_minidump")
    }));
    Ok(())
}

#[test]
fn blockchain_media_wav_and_cafebabe_java_class_triage() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;

    fs::write(dir.path().join("foundry.toml"), "[profile.default]\n")?;
    fs::write(
        dir.path().join("Setup.sol"),
        "pragma solidity ^0.7.6;\ncontract Setup {\n    function isSolved() external view returns (bool) {\n        require(tx.origin == msg.sender);\n        (bool ok,) = address(0).delegatecall(\"\");\n        return ok;\n    }\n}\n",
    )?;
    fs::write(
        dir.path().join("runtime.evm"),
        "0x63a9059cbb600052f4f5ff",
    )?;

    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&68u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&44100u32.to_le_bytes());
    wav.extend_from_slice(&88200u32.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"LIST");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(b"INFOINAM");
    wav.extend_from_slice(&4u32.to_le_bytes());
    wav.extend_from_slice(b"CTF\0");
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&8u32.to_le_bytes());
    wav.extend_from_slice(&[0u8; 8]);
    wav.extend_from_slice(b"PK\x03\x04extra");
    fs::write(dir.path().join("tone.wav"), &wav)?;

    let mut class_bytes = Vec::new();
    class_bytes.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    class_bytes.extend_from_slice(&0u16.to_be_bytes());
    class_bytes.extend_from_slice(&55u16.to_be_bytes());
    class_bytes.extend_from_slice(&[0u8; 16]);
    fs::write(dir.path().join("Main.class"), &class_bytes)?;

    let report = AutoTriageEngine::new().triage_dir(dir.path(), None)?;
    let bc = report.blockchain.as_ref().ok_or("missing blockchain triage")?;
    assert!(bc.frameworks.iter().any(|f| f == "foundry"));
    assert!(bc.languages.iter().any(|l| l == "solidity"));
    assert!(bc.patterns.iter().any(|p| p == "solidity_pre_0_8"));
    assert!(bc.patterns.iter().any(|p| p == "delegatecall"));
    assert!(bc.patterns.iter().any(|p| p == "tx.origin"));
    assert!(bc.patterns.iter().any(|p| p == "isSolved"));
    assert!(bc.patterns.iter().any(|p| p == "ctf_setup_contract"));
    assert!(bc.selectors.iter().any(|s| s == "0xa9059cbb"));
    assert!(bc.patterns.iter().any(|p| p == "evm_delegatecall"));
    assert!(bc.patterns.iter().any(|p| p == "evm_create2"));
    assert!(bc.patterns.iter().any(|p| p == "evm_selfdestruct"));

    let wav_m = report
        .media
        .iter()
        .find(|m| m.path == "tone.wav")
        .ok_or("missing wav triage")?;
    assert!(wav_m.details.iter().any(|d| d == "data_bytes=8"));
    assert!(wav_m.details.iter().any(|d| d.contains("info:INAM=CTF")));
    assert!(wav_m.details.iter().any(|d| d == "trailing_magic=zip"));

    let java_bin = report
        .binaries
        .iter()
        .find(|b| b.path == "Main.class")
        .ok_or("missing java class triage")?;
    assert_eq!(java_bin.role.as_deref(), Some("bytecode"));
    assert_eq!(java_bin.language.as_deref(), Some("java"));
    Ok(())
}

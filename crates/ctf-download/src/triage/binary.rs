use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Seek};
use std::panic::{self, AssertUnwindSafe};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use ctf_core::models::{BinaryFormat, BinaryTriage, ElfMitigations, RelroLevel};
use object::read::elf::{Dyn as ElfDyn, ElfFile, FileHeader as ElfFileHeader, ProgramHeader};
use object::read::macho::{FatArch, MachHeader, MachOFatFile32, MachOFatFile64, MachOFile};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};
use object::{
    Architecture, File as ObjectFile, LittleEndian, Object, ObjectKind, ObjectSection,
    ObjectSegment, ObjectSymbol, SymbolKind, elf, macho, pe,
};
use zip::ZipArchive;

const NOTABLE_IMPORTS: &[&str] = &[
    "system",
    "execve",
    "execl",
    "execlp",
    "execvp",
    "popen",
    "gets",
    "strcpy",
    "strncpy",
    "strcat",
    "sprintf",
    "snprintf",
    "vsprintf",
    "scanf",
    "sscanf",
    "fscanf",
    "printf",
    "fprintf",
    "dprintf",
    "fgets",
    "read",
    "write",
    "pread",
    "pwrite",
    "mmap",
    "munmap",
    "brk",
    "mprotect",
    "syscall",
    "malloc",
    "free",
    "calloc",
    "realloc",
    "getenv",
    "setenv",
    "localtime_r",
    "tzset",
    "dlopen",
    "dlsym",
    "ptrace",
    "prctl",
    "seccomp",
    "seccomp_init",
    "open",
    "openat",
    "fork",
    "clone",
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "send",
    "recv",
    "memcpy",
    "memmove",
    "setvbuf",
    "alarm",
    "rand",
    "srand",
    "strcmp",
    "strncmp",
    "memcmp",
    "puts",
    "__stack_chk_fail",
    "__isoc99_scanf",
    "__isoc23_scanf",
    "WinExec",
    "CreateProcessA",
    "CreateProcessW",
    "VirtualAlloc",
    "VirtualProtect",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
];

const INTERESTING_STRING_MARKERS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "flag.txt",
    "flag{",
    "CTF{",
    "GNU C Library",
    "seccomp",
    "UPX!",
    "PyInstaller",
    "Go build",
    "rustc/",
    "musl",
];

const MAX_LIBC_OFFSETS: usize = 8;
const MAX_STATIC_CALLS: usize = 48;
const MAX_LOAD_SEGMENTS: usize = 16;

const LIBC_TARGET_SYMBOLS: &[&str] = &[
    "system",
    "environ",
    "_IO_2_1_stdout_",
    "__free_hook",
    "__malloc_hook",
    "execve",
    "puts",
    "printf",
    "read",
    "write",
    "open",
    "openat",
    "mprotect",
    "_IO_list_all",
    "_IO_wfile_jumps",
];

const SECCOMP_BPF_ARCH_LOAD: &[u8] = &[0x20, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00];
const AUDIT_ARCH_X86_64_LE: &[u8] = &[0x3e, 0x00, 0x00, 0xc0];
const AUDIT_ARCH_X86_64_BE: &[u8] = &[0xc0, 0x00, 0x00, 0x3e];

struct BinaryBaseMeta {
    path: String,
    arch: String,
    bits: u8,
    endian: String,
    size_bytes: u64,
    digest: String,
    interesting_strings: Vec<String>,
}

struct ElfInspection {
    mitigations: ElfMitigations,
    imports: Vec<String>,
    exports: Vec<String>,
    role: Option<String>,
    language: Option<String>,
    rwx_segments: bool,
    fortify: Option<bool>,
    needed_libs: Vec<String>,
    user_symbols: Vec<String>,
    detected_crates: Vec<String>,
    libc_offsets: Vec<String>,
    seccomp_bpf_detected: bool,
    embedded_tables: Vec<String>,
    entry_point: Option<u64>,
    load_segments: Vec<String>,
    statically_linked: bool,
    static_calls: Vec<String>,
}

pub(super) fn looks_like_binary(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    header.starts_with(b"\x7fELF")
        || header.starts_with(b"MZ")
        || header.starts_with(b"\x00asm")
        || header.starts_with(b"\xfe\xed\xfa\xce")
        || header.starts_with(b"\xfe\xed\xfa\xcf")
        || header.starts_with(b"\xce\xfa\xed\xfe")
        || header.starts_with(b"\xcf\xfa\xed\xfe")
        || header.starts_with(b"\xca\xfe\xba\xbe")
        || header.starts_with(b"\xca\xfe\xba\xbf")
        || header.starts_with(b"dex\n")
}

pub(super) fn looks_like_binary_or_bytecode(rel_path: &str, header: &[u8]) -> bool {
    if looks_like_binary(header) {
        return true;
    }
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".pyc") && header.len() >= 16 && header.get(2..4) == Some(b"\r\n") {
        return true;
    }
    if (lower.ends_with(".apk") || lower.ends_with(".jar")) && header.starts_with(b"PK\x03\x04") {
        return true;
    }
    false
}

pub(super) fn is_apk_or_jar_zip(rel_path: &str, header: &[u8]) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    (lower.ends_with(".apk") || lower.ends_with(".jar")) && header.starts_with(b"PK\x03\x04")
}

pub(super) fn inspect_apk_or_jar_file<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: R,
    signals: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<BinaryTriage> {
    let parsed = panic::catch_unwind(AssertUnwindSafe(|| {
        inspect_apk_or_jar_reader(rel_path, size_bytes, reader, None)
    }));
    match parsed {
        Ok(Ok((bin, bin_signals))) => {
            signals.extend(bin_signals);
            Some(bin)
        }
        Ok(Err(reason)) => {
            warnings.push(format!("package parse skipped for {rel_path}: {reason}"));
            None
        }
        Err(_) => {
            warnings.push(format!(
                "package parser panicked on malformed input {rel_path}"
            ));
            None
        }
    }
}

pub(super) fn inspect_binary_safe(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
    signals: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<BinaryTriage> {
    let parsed = panic::catch_unwind(AssertUnwindSafe(|| {
        inspect_binary_inner(rel_path, bytes, size_bytes)
    }));

    match parsed {
        Ok(Ok((bin, bin_signals))) => {
            signals.extend(bin_signals);
            Some(bin)
        }
        Ok(Err(reason)) => {
            warnings.push(format!("binary parse skipped for {rel_path}: {reason}"));
            None
        }
        Err(_) => {
            warnings.push(format!(
                "binary parser panicked on malformed input {rel_path}"
            ));
            None
        }
    }
}

fn inspect_binary_inner(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
) -> Result<(BinaryTriage, Vec<String>), String> {
    let lower = rel_path.to_ascii_lowercase();

    if (lower.ends_with(".apk") || lower.ends_with(".jar")) && bytes.starts_with(b"PK\x03\x04") {
        let digest = blake3::hash(bytes).to_hex().to_string();
        return inspect_apk_or_jar_reader(rel_path, size_bytes, Cursor::new(bytes), Some(digest));
    }

    if bytes.starts_with(b"dex\n") {
        return inspect_dex(rel_path, bytes, size_bytes);
    }

    if lower.ends_with(".pyc") && bytes.len() >= 16 && bytes.get(2..4) == Some(b"\r\n") {
        return inspect_pyc(rel_path, bytes, size_bytes);
    }

    if bytes.starts_with(b"\xca\xfe\xba\xbe") || bytes.starts_with(b"\xca\xfe\xba\xbf") {
        if let Some(res) = try_inspect_macho_fat(rel_path, bytes, size_bytes) {
            return Ok(res);
        }
        if bytes.starts_with(b"\xca\xfe\xba\xbe")
            && let Some(major) = read_be_u16_bin(bytes, 6)
            && major >= 45
        {
            return Ok(inspect_java_class(rel_path, bytes, size_bytes, major));
        }
    }

    let obj = ObjectFile::parse(bytes).map_err(|e| e.to_string())?;
    let base = BinaryBaseMeta {
        path: rel_path.to_owned(),
        arch: format_arch(obj.architecture()),
        bits: if obj.is_64() { 64 } else { 32 },
        endian: if obj.is_little_endian() {
            String::from("little")
        } else {
            String::from("big")
        },
        size_bytes,
        digest: blake3::hash(bytes).to_hex().to_string(),
        interesting_strings: extract_interesting_strings(bytes, 32),
    };

    let mut signals = Vec::new();

    match &obj {
        ObjectFile::Elf32(elf_file) => {
            let info = inspect_elf(rel_path, elf_file, bytes);
            emit_elf_signals(rel_path, &base.arch, &info, &mut signals);
            let mut triage = build_elf_triage(base, info);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::Elf64(elf_file) => {
            let info = inspect_elf(rel_path, elf_file, bytes);
            emit_elf_signals(rel_path, &base.arch, &info, &mut signals);
            let mut triage = build_elf_triage(base, info);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::Pe32(pe_file) => {
            let mut triage = inspect_pe(rel_path, &obj, pe_file, base, bytes, &mut signals);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::Pe64(pe_file) => {
            let mut triage = inspect_pe(rel_path, &obj, pe_file, base, bytes, &mut signals);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::MachO32(macho_file) => {
            let mut triage = inspect_macho(rel_path, &obj, macho_file, base, bytes, &mut signals);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::MachO64(macho_file) => {
            let mut triage = inspect_macho(rel_path, &obj, macho_file, base, bytes, &mut signals);
            emit_common_binary_markers(&obj, bytes, &mut triage, &mut signals);
            Ok((triage, signals))
        }
        ObjectFile::Wasm(_) => {
            let triage = inspect_wasm(&obj, base, bytes, &mut signals);
            Ok((triage, signals))
        }
        _ => Err(String::from("unsupported object format")),
    }
}

fn build_elf_triage(base: BinaryBaseMeta, info: ElfInspection) -> BinaryTriage {
    BinaryTriage {
        path: base.path,
        format: BinaryFormat::Elf,
        arch: base.arch,
        bits: base.bits,
        endian: base.endian,
        size_bytes: base.size_bytes,
        blake3: Some(base.digest),
        mitigations: Some(info.mitigations),
        imports: info.imports,
        exports: info.exports,
        interesting_strings: base.interesting_strings,
        role: info.role,
        language: info.language,
        rwx_segments: info.rwx_segments,
        fortify: info.fortify,
        needed_libs: info.needed_libs,
        user_symbols: info.user_symbols,
        detected_crates: info.detected_crates,
        libc_offsets: info.libc_offsets,
        seccomp_bpf_detected: info.seccomp_bpf_detected,
        embedded_tables: info.embedded_tables,
        entry_point: info.entry_point,
        load_segments: info.load_segments,
        statically_linked: info.statically_linked,
        static_calls: info.static_calls,
    }
}

fn inspect_elf<'a, Elf>(
    rel_path: &str,
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
) -> ElfInspection
where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let endian = elf_file.endian();
    let header = elf_file.elf_header();
    let phdrs = elf_file.elf_program_headers();
    let raw_entry: u64 = header.e_entry(endian).into();
    let entry_point = (raw_entry != 0).then_some(raw_entry);

    let mut nx: Option<bool> = None;
    let mut has_relro = false;
    let mut has_bind_now = false;
    let mut has_interp = false;
    let mut has_df_1_pie = false;
    let mut rwx_segments = false;
    let mut load_segments: Vec<String> = Vec::new();
    let mut interpreter: Option<String> = None;
    let mut build_id: Option<String> = elf_file.build_id().ok().flatten().map(hex::encode);

    for ph in phdrs {
        let p_type = ph.p_type(endian);
        if p_type == elf::PT_LOAD {
            let flags = ph.p_flags(endian).0;
            if (flags & elf::PF_W.0) != 0 && (flags & elf::PF_X.0) != 0 {
                rwx_segments = true;
            }
            if load_segments.len() < MAX_LOAD_SEGMENTS {
                let r = if (flags & elf::PF_R.0) != 0 { 'R' } else { '-' };
                let w = if (flags & elf::PF_W.0) != 0 { 'W' } else { '-' };
                let x = if (flags & elf::PF_X.0) != 0 { 'X' } else { '-' };
                let vaddr: u64 = ph.p_vaddr(endian).into();
                let memsz: u64 = ph.p_memsz(endian).into();
                let filesz: u64 = ph.p_filesz(endian).into();
                load_segments.push(format!(
                    "{r}{w}{x} 0x{vaddr:x}+0x{memsz:x} (file=0x{filesz:x})"
                ));
            }
        } else if p_type == elf::PT_GNU_STACK {
            let flags = ph.p_flags(endian);
            nx = Some((flags.0 & elf::PF_X.0) == 0);
        } else if p_type == elf::PT_GNU_RELRO {
            has_relro = true;
        } else if p_type == elf::PT_INTERP {
            has_interp = true;
            if let Ok(Some(interp_bytes)) = ph.interpreter(endian, bytes) {
                let s = String::from_utf8_lossy(interp_bytes)
                    .trim_end_matches('\0')
                    .to_owned();
                if !s.is_empty() {
                    interpreter = Some(s);
                }
            }
        } else if p_type == elf::PT_DYNAMIC {
            if let Ok(Some(dyn_entries)) = ph.dynamic(endian, bytes) {
                for entry in dyn_entries {
                    let tag = entry.d_tag(endian);
                    if tag == elf::DT_NULL {
                        break;
                    }
                    let val: u64 = entry.d_val(endian).into();
                    inspect_dynamic_tag(tag, val, &mut has_bind_now, &mut has_df_1_pie);
                }
            }
        } else if p_type == elf::PT_NOTE
            && build_id.is_none()
            && let Ok(Some(mut notes)) = ph.notes(endian, bytes)
        {
            while let Ok(Some(note)) = notes.next() {
                if note.n_type(endian) == elf::NT_GNU_BUILD_ID
                    && note.name() == elf::ELF_NOTE_GNU
                {
                    build_id = Some(hex::encode(note.desc()));
                    break;
                }
            }
        }
    }

    let mut needed_libs = Vec::new();
    let mut needed_seen = BTreeSet::new();
    if let Ok(dyn_table) = elf_file.elf_dynamic_table() {
        for entry in dyn_table.iter() {
            inspect_dynamic_tag(entry.tag, entry.val, &mut has_bind_now, &mut has_df_1_pie);
            if entry.tag == elf::DT_NEEDED
                && needed_libs.len() < 32
                && let Ok(raw) = dyn_table.string(entry)
            {
                let lib = String::from_utf8_lossy(raw).into_owned();
                if !lib.is_empty() && needed_seen.insert(lib.clone()) {
                    needed_libs.push(lib);
                }
            }
        }
    }

    let relro = if has_relro && has_bind_now {
        RelroLevel::Full
    } else if has_relro {
        RelroLevel::Partial
    } else {
        RelroLevel::None
    };

    let e_type = header.e_type(endian);
    let pie = if e_type == elf::ET_DYN && (has_interp || has_df_1_pie) {
        Some(true)
    } else if e_type == elf::ET_EXEC {
        Some(false)
    } else {
        None
    };

    let role = classify_elf_role(rel_path, e_type, has_interp, has_df_1_pie);
    let statically_linked =
        role.as_deref() == Some("executable") && !has_interp && needed_libs.is_empty();

    let mut all_imports = BTreeSet::new();
    let mut notable = BTreeSet::new();
    let mut exports_set = BTreeSet::new();
    let mut has_canary = false;
    let mut has_fortify = false;
    let mut has_seccomp_import = false;

    if let Ok(imports) = elf_file.imports() {
        for imp in imports.flatten() {
            if let Some(raw_name) = imp.name().name() {
                let name = String::from_utf8_lossy(raw_name).into_owned();
                if !name.is_empty() {
                    if is_canary_symbol(&name) {
                        has_canary = true;
                    }
                    if is_fortify_symbol(&name) {
                        has_fortify = true;
                    }
                    if is_seccomp_import(&name) {
                        has_seccomp_import = true;
                    }
                    if is_notable_import(&name) {
                        notable.insert(name.clone());
                    }
                    all_imports.insert(name);
                }
            }
        }
    }

    for sym in elf_file.dynamic_symbols() {
        if let Ok(name) = sym.name() {
            if name.is_empty() {
                continue;
            }
            if is_canary_symbol(name) {
                has_canary = true;
            }
            if sym.is_undefined() {
                if is_fortify_symbol(name) {
                    has_fortify = true;
                }
                if is_seccomp_import(name) {
                    has_seccomp_import = true;
                }
                if is_notable_import(name) {
                    notable.insert(name.to_owned());
                }
                all_imports.insert(name.to_owned());
            } else if sym.is_global() {
                exports_set.insert(name.to_owned());
            }
        }
    }

    let collect_user_syms =
        role.as_deref() != Some("libc") && role.as_deref() != Some("linker");
    let mut user_sym_candidates: Vec<(u64, String)> = Vec::new();
    let mut user_sym_seen = BTreeSet::new();
    let mut static_call_set = BTreeSet::new();
    let mut has_main = false;
    let mut start_sym_addr: Option<u64> = None;
    let mut sym_count = 0usize;

    for sym in elf_file.symbols() {
        if let Ok(name) = sym.name()
            && !name.is_empty()
        {
            sym_count += 1;
            if is_canary_symbol(name) {
                has_canary = true;
            }
            if sym.is_definition() && sym.address() != 0 {
                if name == "main" {
                    has_main = true;
                } else if name == "_start" {
                    start_sym_addr = Some(sym.address());
                }
                if statically_linked && sym.kind() == SymbolKind::Text {
                    if is_seccomp_import(name) {
                        has_seccomp_import = true;
                    }
                    if is_fortify_symbol(name) {
                        has_fortify = true;
                    }
                    if let Some(call_name) = canonical_notable_static_call(name) {
                        static_call_set.insert(call_name.to_owned());
                    }
                }
            }
            if sym.is_definition() && sym.is_global() {
                exports_set.insert(name.to_owned());
            }
            if collect_user_syms
                && sym.is_definition()
                && sym.kind() == SymbolKind::Text
                && sym.address() != 0
                && !is_crt_symbol(name)
                && user_sym_seen.insert(name.to_owned())
            {
                user_sym_candidates.push((sym.address(), name.to_owned()));
            }
        }
    }

    if collect_user_syms
        && !has_main
        && let Some(addr) = start_sym_addr.or(entry_point)
        && user_sym_seen.insert(String::from("_start"))
    {
        user_sym_candidates.push((addr, String::from("_start")));
    }

    user_sym_candidates.sort_by(|(addr_a, name_a), (addr_b, name_b)| {
        let rank = |n: &str| -> usize {
            if n == "main" {
                0
            } else if n == "_start" {
                1
            } else {
                2
            }
        };
        rank(name_a)
            .cmp(&rank(name_b))
            .then_with(|| addr_a.cmp(addr_b))
            .then_with(|| name_a.cmp(name_b))
    });
    let user_symbols: Vec<String> = user_sym_candidates
        .into_iter()
        .take(24)
        .map(|(addr, name)| format!("{name}@0x{addr:x}"))
        .collect();

    if statically_linked && static_call_set.is_empty() {
        detect_raw_syscall_instructions(elf_file, bytes, &mut static_call_set);
    }
    let static_calls: Vec<String> = static_call_set.into_iter().take(MAX_STATIC_CALLS).collect();

    if let Ok(exports) = elf_file.exports() {
        for exp in exports.flatten() {
            if let Some(raw_name) = exp.name().name() {
                let name = String::from_utf8_lossy(raw_name).into_owned();
                if !name.is_empty() {
                    exports_set.insert(name);
                }
            }
        }
    }

    let stripped = Some(sym_count == 0);
    let canary = if has_canary {
        Some(true)
    } else if statically_linked && sym_count == 0 {
        if find_subslice(bytes, b"stack smashing detected").is_some() {
            Some(true)
        } else {
            None
        }
    } else {
        Some(false)
    };
    let glibc_hint = detect_glibc_hint(bytes);
    let fortify = if has_fortify {
        Some(true)
    } else if !all_imports.is_empty() {
        Some(false)
    } else {
        None
    };

    let has_go_section = elf_file.section_by_name(".gopclntab").is_some()
        || elf_file.section_by_name(".note.go.buildid").is_some()
        || elf_file.section_by_name(".go.buildinfo").is_some();
    let has_rust_section = elf_file.section_by_name(".rustc").is_some();
    let has_cpp_hint = needed_libs
        .iter()
        .any(|lib| lib.contains("libstdc++") || lib.contains("libc++"))
        || all_imports.iter().any(|sym| {
            sym.starts_with("_Z")
                || sym.contains("__gxx_personality")
                || sym.contains("__cxa_throw")
        })
        || exports_set.iter().any(|sym| sym.starts_with("_Z"));

    let language = detect_elf_language(has_rust_section, has_go_section, has_cpp_hint, bytes);

    let data_slices = collect_elf_data_slices(elf_file, bytes);
    let crate_slices = if language.as_deref() == Some("go") {
        collect_elf_go_slices(elf_file, bytes)
    } else {
        collect_elf_rodata_slices(elf_file, bytes)
    };
    let detected_crates = extract_detected_crates_from_slices(language.as_deref(), &crate_slices);
    let embedded_tables = detect_embedded_tables_from_slices(&data_slices);

    let libc_offsets = if role.as_deref() == Some("libc") {
        extract_libc_offsets(elf_file, bytes)
    } else {
        Vec::new()
    };

    let seccomp_bpf_detected = has_seccomp_import || detect_seccomp_bpf_bytes(bytes);

    let mut imports_out: Vec<String> = notable.into_iter().collect();
    if imports_out.len() < 64 {
        for name in all_imports {
            if imports_out.len() >= 64 {
                break;
            }
            if !imports_out.contains(&name) {
                imports_out.push(name);
            }
        }
    }
    let exports_out: Vec<String> = exports_set.into_iter().take(64).collect();

    ElfInspection {
        mitigations: ElfMitigations {
            nx,
            pie,
            relro,
            canary,
            stripped,
            build_id,
            interpreter,
            glibc_hint,
        },
        imports: imports_out,
        exports: exports_out,
        role,
        language,
        rwx_segments,
        fortify,
        needed_libs,
        user_symbols,
        detected_crates,
        libc_offsets,
        seccomp_bpf_detected,
        embedded_tables,
        entry_point,
        load_segments,
        statically_linked,
        static_calls,
    }
}

fn classify_elf_role(
    rel_path: &str,
    e_type: elf::FileType,
    has_interp: bool,
    has_df_1_pie: bool,
) -> Option<String> {
    let file_name = rel_path
        .rsplit(['/', '!'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if file_name.starts_with("ld-linux")
        || file_name.starts_with("ld-musl")
        || file_name == "ld.so"
        || file_name.starts_with("ld.so.")
        || (file_name.starts_with("ld-") && file_name.contains(".so"))
    {
        return Some(String::from("linker"));
    }
    if file_name == "libc.so"
        || file_name.starts_with("libc.so.")
        || (file_name.starts_with("libc-") && file_name.contains(".so"))
    {
        return Some(String::from("libc"));
    }
    if e_type == elf::ET_EXEC || (e_type == elf::ET_DYN && (has_interp || has_df_1_pie)) {
        return Some(String::from("executable"));
    }
    if e_type == elf::ET_DYN {
        return Some(String::from("shared_lib"));
    }
    Some(String::from("other"))
}

fn classify_generic_role(rel_path: &str, kind: ObjectKind) -> Option<String> {
    let lower = rel_path
        .rsplit(['/', '!'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if lower.ends_with(".dll") || lower.ends_with(".dylib") || lower.ends_with(".so") {
        return Some(String::from("shared_lib"));
    }
    match kind {
        ObjectKind::Executable => Some(String::from("executable")),
        ObjectKind::Dynamic => Some(String::from("shared_lib")),
        _ => Some(String::from("other")),
    }
}

fn detect_language_bytes_markers(bytes: &[u8]) -> (bool, bool, bool) {
    static LANG_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let Some(ac) = LANG_AC
        .get_or_init(|| {
            AhoCorasick::new([
                b"MEI\x0c\x0b\x0a\x0b\x0e".as_slice(),
                b"rustc/".as_slice(),
                b"core::panicking".as_slice(),
                b"rust_begin_unwind".as_slice(),
                b"Go build ID:".as_slice(),
                b"runtime.gopanic".as_slice(),
            ])
            .ok()
        })
        .as_ref()
    else {
        return (false, false, false);
    };

    let mut has_pyinstaller = false;
    let mut has_rust = false;
    let mut has_go = false;
    for m in ac.find_iter(bytes) {
        match m.pattern().as_usize() {
            0 => has_pyinstaller = true,
            1..=3 => has_rust = true,
            4..=5 => has_go = true,
            _ => {}
        }
        if has_pyinstaller {
            break;
        }
    }
    (has_pyinstaller, has_rust, has_go)
}

fn detect_elf_language(
    has_rust_section: bool,
    has_go_section: bool,
    has_cpp_hint: bool,
    bytes: &[u8],
) -> Option<String> {
    let (has_pyinstaller, has_rust_marker, has_go_marker) = detect_language_bytes_markers(bytes);
    if has_pyinstaller {
        return Some(String::from("pyinstaller"));
    }
    if has_rust_section || has_rust_marker {
        return Some(String::from("rust"));
    }
    if has_go_section || has_go_marker {
        return Some(String::from("go"));
    }
    if has_cpp_hint {
        return Some(String::from("cpp"));
    }
    Some(String::from("c"))
}

fn detect_generic_language(
    obj: &ObjectFile<'_>,
    imports: &[String],
    exports: &[String],
    bytes: &[u8],
) -> Option<String> {
    let has_go_section = obj.section_by_name(".gopclntab").is_some()
        || obj.section_by_name("__gopclntab").is_some();
    let has_rust_section = obj.section_by_name(".rustc").is_some();
    let has_cpp_hint = imports.iter().any(|s| {
        s.starts_with("_Z")
            || s.contains("__gxx_personality")
            || s.contains("stdc++")
            || s.contains("msvcp")
    }) || exports.iter().any(|s| s.starts_with("_Z"));
    detect_elf_language(has_rust_section, has_go_section, has_cpp_hint, bytes)
}

fn collect_elf_rodata_slices<'a, Elf>(
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
) -> Vec<&'a [u8]>
where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let mut slices = Vec::new();
    for sec in elf_file.sections() {
        if let Ok(name) = sec.name()
            && (name == ".rodata"
                || name.starts_with(".rodata.")
                || name == ".data.rel.ro"
                || name.starts_with(".data.rel.ro."))
            && let Ok(data) = sec.data()
            && !data.is_empty()
        {
            slices.push(data);
        }
    }
    if slices.is_empty() {
        slices.push(bytes);
    }
    slices
}

fn collect_elf_go_slices<'a, Elf>(
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
) -> Vec<&'a [u8]>
where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let mut slices = Vec::new();
    for sec in elf_file.sections() {
        if let Ok(name) = sec.name()
            && (name == ".go.buildinfo"
                || name == ".rodata"
                || name == ".gopclntab"
                || name.starts_with(".rodata."))
            && let Ok(data) = sec.data()
            && !data.is_empty()
        {
            slices.push(data);
        }
    }
    if slices.is_empty() {
        slices.push(bytes);
    }
    slices
}

fn collect_elf_data_slices<'a, Elf>(
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
) -> Vec<&'a [u8]>
where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let mut slices = Vec::new();
    for sec in elf_file.sections() {
        if let Ok(name) = sec.name()
            && (name == ".rodata"
                || name.starts_with(".rodata.")
                || name == ".data"
                || name.starts_with(".data."))
            && let Ok(data) = sec.data()
            && !data.is_empty()
        {
            slices.push(data);
        }
    }
    if slices.is_empty() {
        slices.push(bytes);
    }
    slices
}

fn extract_detected_crates_from_slices(language: Option<&str>, slices: &[&[u8]]) -> Vec<String> {
    let mut found = BTreeSet::new();
    match language {
        Some("rust") => {
            static RUST_CRATE_RE: OnceLock<Option<regex::bytes::Regex>> = OnceLock::new();
            let Some(re) = RUST_CRATE_RE
                .get_or_init(|| {
                    regex::bytes::Regex::new(
                        r"[/\\]\.cargo[/\\]registry[/\\]src[/\\][^/\\\x00\r\n\s]{1,120}[/\\]([A-Za-z0-9_.-]{1,80})[/\\]",
                    )
                    .ok()
                })
                .as_ref()
            else {
                return Vec::new();
            };
            for slice in slices {
                for caps in re.captures_iter(slice) {
                    if found.len() >= 16 {
                        break;
                    }
                    if let Some(m) = caps.get(1)
                        && let Ok(name) = std::str::from_utf8(m.as_bytes())
                        && !name.is_empty()
                    {
                        found.insert(name.to_owned());
                    }
                }
                if found.len() >= 16 {
                    break;
                }
            }
        }
        Some("go") => {
            static GO_MOD_RE: OnceLock<Option<regex::bytes::Regex>> = OnceLock::new();
            let Some(re) = GO_MOD_RE
                .get_or_init(|| {
                    regex::bytes::Regex::new(
                        r"(?:github\.com|gitlab\.com|gopkg\.in|golang\.org/x)/[A-Za-z0-9_.-]{1,64}(?:/[A-Za-z0-9_.-]{1,64})?",
                    )
                    .ok()
                })
                .as_ref()
            else {
                return Vec::new();
            };
            for slice in slices {
                for m in re.find_iter(slice) {
                    if found.len() >= 16 {
                        break;
                    }
                    if let Ok(name) = std::str::from_utf8(m.as_bytes()) {
                        found.insert(name.to_owned());
                    }
                }
                if found.len() >= 16 {
                    break;
                }
            }
        }
        _ => {}
    }
    found.into_iter().take(16).collect()
}

fn extract_libc_offsets<'a, Elf>(
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
) -> Vec<String>
where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let mut resolved: BTreeMap<&'static str, u64> = BTreeMap::new();

    for sym in elf_file.dynamic_symbols() {
        if sym.is_definition()
            && sym.address() != 0
            && let Ok(raw_name) = sym.name()
        {
            let base = raw_name.split('@').next().unwrap_or(raw_name);
            if let Some(&target) = LIBC_TARGET_SYMBOLS.iter().find(|&&t| t == base) {
                resolved.entry(target).or_insert(sym.address());
            }
        }
    }

    for sym in elf_file.symbols() {
        if sym.is_definition()
            && sym.address() != 0
            && let Ok(raw_name) = sym.name()
        {
            let base = raw_name.split('@').next().unwrap_or(raw_name);
            if let Some(&target) = LIBC_TARGET_SYMBOLS.iter().find(|&&t| t == base) {
                resolved.entry(target).or_insert(sym.address());
            }
        }
    }

    let mut bin_sh_va: Option<u64> = None;
    if let Some(rodata) = elf_file.section_by_name(".rodata")
        && let Ok(data) = rodata.data()
        && let Some(pos) = find_subslice(data, b"/bin/sh\0")
    {
        bin_sh_va = Some(rodata.address().saturating_add(pos as u64));
    }
    if bin_sh_va.is_none() {
        for seg in elf_file.segments() {
            if let Ok(data) = seg.data()
                && let Some(pos) = find_subslice(data, b"/bin/sh\0")
            {
                bin_sh_va = Some(seg.address().saturating_add(pos as u64));
                break;
            }
        }
    }
    if bin_sh_va.is_none()
        && let Some(pos) = find_subslice(bytes, b"/bin/sh\0")
    {
        bin_sh_va = Some(pos as u64);
    }

    let mut out = Vec::with_capacity(MAX_LIBC_OFFSETS);
    if let Some(va) = bin_sh_va {
        out.push(format!("/bin/sh=0x{va:x}"));
    }
    for &target in LIBC_TARGET_SYMBOLS {
        if out.len() >= MAX_LIBC_OFFSETS {
            break;
        }
        if let Some(&addr) = resolved.get(target) {
            out.push(format!("{target}=0x{addr:x}"));
        }
    }

    out
}

fn detect_seccomp_bpf_bytes(bytes: &[u8]) -> bool {
    static BPF_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let Some(ac) = BPF_AC
        .get_or_init(|| AhoCorasick::new([SECCOMP_BPF_ARCH_LOAD]).ok())
        .as_ref()
    else {
        return false;
    };

    for m in ac.find_iter(bytes) {
        let win_end = m.end().saturating_add(256).min(bytes.len());
        if let Some(window) = bytes.get(m.end()..win_end)
            && (find_subslice(window, AUDIT_ARCH_X86_64_LE).is_some()
                || find_subslice(window, AUDIT_ARCH_X86_64_BE).is_some())
        {
            return true;
        }
    }
    false
}

fn detect_embedded_tables_from_slices(slices: &[&[u8]]) -> Vec<String> {
    const TABLE_PATTERNS: &[(&str, &[u8])] = &[
        (
            "aes_sbox",
            &[
                0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe,
                0xd7, 0xab, 0x76,
            ],
        ),
        (
            "aes_sbox",
            &[
                0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81,
                0xf3, 0xd7, 0xfb,
            ],
        ),
        ("crc32_poly", &[0x20, 0x83, 0xb8, 0xed]),
        ("crc32_poly", &[0xed, 0xb8, 0x83, 0x20]),
        ("crc32_poly", &[0xb7, 0x1d, 0xc1, 0x04]),
        ("crc32_poly", &[0x04, 0xc1, 0x1d, 0xb7]),
        ("sha256_iv", &[0x67, 0xe6, 0x09, 0x6a]),
        ("sha256_iv", &[0x6a, 0x09, 0xe6, 0x67]),
        ("chacha20_const", b"expand 32-byte k"),
        ("chacha20_const", b"expand 16-byte k"),
        ("tea_delta", &[0xb9, 0x79, 0x37, 0x9e]),
        ("tea_delta", &[0x9e, 0x37, 0x79, 0xb9]),
    ];

    static TABLE_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let Some(ac) = TABLE_AC
        .get_or_init(|| {
            let pats: Vec<&[u8]> = TABLE_PATTERNS.iter().map(|(_, pat)| *pat).collect();
            AhoCorasick::new(pats).ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };

    let mut found = BTreeSet::new();
    for slice in slices {
        for m in ac.find_iter(slice) {
            if let Some(&(label, _)) = TABLE_PATTERNS.get(m.pattern().as_usize()) {
                found.insert(label.to_owned());
            }
        }
    }
    found.into_iter().collect()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn inspect_dynamic_tag(
    tag: elf::DynamicTag,
    val: u64,
    has_bind_now: &mut bool,
    has_df_1_pie: &mut bool,
) {
    if tag == elf::DT_BIND_NOW || (tag == elf::DT_FLAGS && (val & elf::DF_BIND_NOW.0) != 0) {
        *has_bind_now = true;
    } else if tag == elf::DT_FLAGS_1 {
        if (val & elf::DF_1_NOW.0) != 0 {
            *has_bind_now = true;
        }
        if (val & elf::DF_1_PIE.0) != 0 {
            *has_df_1_pie = true;
        }
    }
}

fn emit_elf_signals(
    rel_path: &str,
    arch_name: &str,
    info: &ElfInspection,
    signals: &mut Vec<String>,
) {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("libc.so") || lower.contains("libc-") {
        signals.push(String::from("libc_bundled"));
    }
    let is_runtime_library = matches!(
        info.role.as_deref(),
        Some("libc" | "linker" | "shared_lib")
    );
    if is_runtime_library {
        return;
    }
    let mitigations = &info.mitigations;
    signals.push(format!("elf_{arch_name}"));
    if mitigations.nx == Some(false) {
        signals.push(String::from("elf_nx_disabled"));
    }
    if mitigations.pie == Some(false) {
        signals.push(String::from("elf_no_pie"));
    } else if mitigations.pie == Some(true) {
        signals.push(String::from("elf_pie"));
    }
    match mitigations.relro {
        RelroLevel::Full => signals.push(String::from("elf_full_relro")),
        RelroLevel::Partial => signals.push(String::from("elf_partial_relro")),
        RelroLevel::None => signals.push(String::from("elf_no_relro")),
        RelroLevel::Unknown => {}
    }
    if mitigations.canary == Some(false) {
        signals.push(String::from("elf_no_canary"));
    }
    if info.rwx_segments {
        signals.push(String::from("elf_rwx_segment"));
    }
    if info.seccomp_bpf_detected {
        signals.push(String::from("elf_seccomp_bpf"));
    }
    if info.statically_linked {
        if info.mitigations.pie == Some(true) {
            signals.push(String::from("elf_static_pie"));
        } else {
            signals.push(String::from("elf_static"));
        }
    }
}

fn collect_generic_imports_exports(obj: &ObjectFile<'_>) -> (Vec<String>, Vec<String>) {
    let mut notable = BTreeSet::new();
    let mut rest = BTreeSet::new();
    let mut exports_set = BTreeSet::new();

    if let Ok(imports) = obj.imports() {
        for imp in imports.flatten() {
            let lib = String::from_utf8_lossy(imp.library());
            if let Some(raw_name) = imp.name().name() {
                let name = String::from_utf8_lossy(raw_name);
                if name.is_empty() {
                    continue;
                }
                let formatted = if lib.is_empty() {
                    name.into_owned()
                } else {
                    format!("{lib}::{name}")
                };
                if is_notable_import(&formatted)
                    || is_notable_import(formatted.split("::").last().unwrap_or(""))
                {
                    notable.insert(formatted);
                } else {
                    rest.insert(formatted);
                }
            }
        }
    }

    if let Ok(exports) = obj.exports() {
        for exp in exports.flatten() {
            if let Some(raw_name) = exp.name().name() {
                let name = String::from_utf8_lossy(raw_name).into_owned();
                if !name.is_empty() {
                    exports_set.insert(name);
                }
            }
        }
    }

    let mut imports_out: Vec<String> = notable.into_iter().collect();
    for item in rest {
        if imports_out.len() >= 64 {
            break;
        }
        if !imports_out.contains(&item) {
            imports_out.push(item);
        }
    }
    let exports_out: Vec<String> = exports_set.into_iter().take(64).collect();
    (imports_out, exports_out)
}

fn is_canary_symbol(name: &str) -> bool {
    name == "__stack_chk_fail"
        || name == "___stack_chk_fail"
        || name == "__stack_chk_guard"
        || name == "___stack_chk_guard"
        || name.starts_with("__stack_chk_fail@")
        || name.starts_with("___stack_chk_fail@")
        || name == "__intel_security_cookie"
        || name == "__security_check_cookie"
        || name == "__GSHandlerCheck"
}

fn is_fortify_symbol(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    base.starts_with("__") && base.ends_with("_chk") && base.len() > 6
}

fn is_seccomp_import(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    base == "seccomp" || base.starts_with("seccomp_")
}

fn is_crt_symbol(name: &str) -> bool {
    if name.starts_with('.') || name.starts_with('$') {
        return true;
    }
    matches!(
        name,
        "_start"
            | "_init"
            | "_fini"
            | "frame_dummy"
            | "register_tm_clones"
            | "deregister_tm_clones"
            | "__do_global_dtors_aux"
            | "__do_global_ctors_aux"
            | "__libc_csu_init"
            | "__libc_csu_fini"
            | "_dl_relocate_static_pie"
    ) || name.starts_with("__libc_start_")
        || name.starts_with("__cxa_")
        || name.starts_with("__gmon_")
        || name.starts_with("__stack_chk")
        || name.starts_with("_ITM_")
        || name.starts_with("__x86.get_pc_thunk.")
        || name.starts_with("__i686.get_pc_thunk.")
}

fn is_notable_import(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    NOTABLE_IMPORTS.contains(&base)
}

fn canonical_notable_static_call(name: &str) -> Option<&'static str> {
    let base = name.split('@').next().unwrap_or(name);
    for candidate in [
        Some(base),
        base.strip_prefix("__libc_"),
        base.strip_prefix("__GI___"),
        base.strip_prefix("__GI_"),
        base.strip_prefix("__"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(&matched) = NOTABLE_IMPORTS.iter().find(|&&imp| imp == candidate) {
            return Some(matched);
        }
    }
    None
}

fn detect_raw_syscall_instructions<'a, Elf>(
    elf_file: &ElfFile<'a, Elf, &'a [u8]>,
    bytes: &'a [u8],
    out: &mut BTreeSet<String>,
) where
    Elf: ElfFileHeader<Endian = object::Endianness>,
{
    let (needle, label): (&[u8], &str) = match elf_file.architecture() {
        Architecture::X86_64 => (&[0x0f, 0x05], "syscall"),
        Architecture::I386 => (&[0xcd, 0x80], "int80"),
        Architecture::Aarch64 => (&[0x01, 0x00, 0x00, 0xd4], "svc"),
        _ => return,
    };

    let mut scanned_section = false;
    for sec in elf_file.sections() {
        if let Ok(name) = sec.name()
            && (name == ".text" || name.starts_with(".text."))
            && let Ok(data) = sec.data()
            && !data.is_empty()
        {
            scanned_section = true;
            let bounded = data.get(..data.len().min(4 * 1024 * 1024)).unwrap_or(data);
            if find_subslice(bounded, needle).is_some() {
                out.insert(label.to_owned());
                return;
            }
        }
    }
    if !scanned_section {
        let bounded = bytes.get(..bytes.len().min(4 * 1024 * 1024)).unwrap_or(bytes);
        if find_subslice(bounded, needle).is_some() {
            out.insert(label.to_owned());
        }
    }
}

fn is_noisy_glibc_version_tag(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("GLIBC_") {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    } else {
        false
    }
}

pub(super) fn detect_glibc_hint(bytes: &[u8]) -> Option<String> {
    static GNU_LIBC_RE: OnceLock<Option<regex::bytes::Regex>> = OnceLock::new();
    let gnu_re = GNU_LIBC_RE
        .get_or_init(|| {
            regex::bytes::Regex::new(
                r"GNU C Library [^\n\r\x00]{0,120}?release version (\d+\.\d+(?:\.\d+)?)",
            )
            .ok()
        })
        .as_ref();
    if let Some(re) = gnu_re
        && let Some(caps) = re.captures(bytes)
        && let Some(ver) = caps.get(1)
    {
        return Some(String::from_utf8_lossy(ver.as_bytes()).into_owned());
    }

    static GLIBC_SYM_RE: OnceLock<Option<regex::bytes::Regex>> = OnceLock::new();
    let sym_re = GLIBC_SYM_RE
        .get_or_init(|| regex::bytes::Regex::new(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?").ok())
        .as_ref()?;
    let mut best: Option<(u32, u32, u32, String)> = None;
    for caps in sym_re.captures_iter(bytes) {
        let parse_u32 = |idx: usize| -> Option<u32> {
            caps.get(idx)
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .and_then(|s| s.parse::<u32>().ok())
        };
        let maj = parse_u32(1).unwrap_or(0);
        let min = parse_u32(2).unwrap_or(0);
        let patch = parse_u32(3).unwrap_or(0);
        let ver = if caps.get(3).is_some() {
            format!("{maj}.{min}.{patch}")
        } else {
            format!("{maj}.{min}")
        };
        if best
            .as_ref()
            .is_none_or(|(bmaj, bmin, bpatch, _)| (maj, min, patch) > (*bmaj, *bmin, *bpatch))
        {
            best = Some((maj, min, patch, ver));
        }
    }
    best.map(|(_, _, _, ver)| ver)
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

pub(super) fn extract_interesting_strings(bytes: &[u8], max_items: usize) -> Vec<String> {
    if max_items == 0 || bytes.is_empty() {
        return Vec::new();
    }
    static INTERESTING_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let Some(ac) = INTERESTING_AC
        .get_or_init(|| AhoCorasick::new(INTERESTING_STRING_MARKERS).ok())
        .as_ref()
    else {
        return Vec::new();
    };

    let mut found = BTreeSet::new();
    let mut last_run_end = 0usize;

    for m in ac.find_iter(bytes) {
        if found.len() >= max_items {
            break;
        }
        let m_start = m.start();
        let m_end = m.end();
        if m_start < last_run_end {
            continue;
        }
        let mut run_start = m_start;
        while run_start > last_run_end
            && bytes
                .get(run_start.saturating_sub(1))
                .is_some_and(|&b| is_printable_ascii(b))
        {
            run_start = run_start.saturating_sub(1);
        }
        let mut run_end = m_end;
        let max_scan_end = run_start.saturating_add(160).min(bytes.len());
        while run_end < max_scan_end
            && bytes.get(run_end).is_some_and(|&b| is_printable_ascii(b))
        {
            run_end = run_end.saturating_add(1);
        }
        let win_start = if m_end > run_start.saturating_add(160) {
            let shifted = m_start.saturating_sub(32).max(run_start);
            let shifted_max = shifted.saturating_add(160).min(bytes.len());
            run_end = m_end.min(shifted_max);
            while run_end < shifted_max
                && bytes.get(run_end).is_some_and(|&b| is_printable_ascii(b))
            {
                run_end = run_end.saturating_add(1);
            }
            shifted
        } else {
            run_start
        };
        if let Some(slice) = bytes.get(win_start..run_end)
            && slice.len() >= 4
            && let Ok(s) = std::str::from_utf8(slice)
            && !is_noisy_glibc_version_tag(s)
        {
            found.insert(s.to_owned());
        }
        last_run_end = run_end;
    }

    found.into_iter().take(max_items).collect()
}

fn format_arch(arch: Architecture) -> String {
    match arch {
        Architecture::X86_64 => String::from("x86_64"),
        Architecture::I386 => String::from("x86"),
        Architecture::Aarch64 => String::from("aarch64"),
        Architecture::Arm => String::from("arm"),
        Architecture::Riscv64 => String::from("riscv64"),
        Architecture::Riscv32 => String::from("riscv32"),
        Architecture::Mips => String::from("mips"),
        Architecture::Mips64 => String::from("mips64"),
        Architecture::PowerPc => String::from("powerpc"),
        Architecture::PowerPc64 => String::from("powerpc64"),
        Architecture::Wasm32 => String::from("wasm32"),
        Architecture::Wasm64 => String::from("wasm64"),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

fn inspect_pe<'a, Pe>(
    rel_path: &str,
    obj: &ObjectFile<'a>,
    pe_file: &PeFile<'a, Pe, &'a [u8]>,
    mut base: BinaryBaseMeta,
    bytes: &'a [u8],
    signals: &mut Vec<String>,
) -> BinaryTriage
where
    Pe: ImageNtHeaders,
{
    let (imports, exports) = collect_generic_imports_exports(obj);
    let role = classify_generic_role(rel_path, obj.kind());
    let mut language = detect_generic_language(obj, &imports, &exports, bytes);

    let dll_chars = pe_file.nt_headers().optional_header().dll_characteristics();
    let pie = Some(dll_chars.contains(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE));
    let nx = Some(dll_chars.contains(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT));
    if dll_chars.contains(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF) {
        signals.push(String::from("pe_cfg"));
    }
    if dll_chars.contains(pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) {
        signals.push(String::from("pe_high_entropy_va"));
    }

    let mut rwx_segments = false;
    let mut max_raw_end = 0u64;
    let mut high_entropy = false;
    let mut load_segments = Vec::new();
    let mut has_upx_section = false;

    for sec in pe_file.section_table().iter() {
        let chars = sec.characteristics.get(LittleEndian);
        let raw_ptr = u64::from(sec.pointer_to_raw_data.get(LittleEndian));
        let raw_sz = u64::from(sec.size_of_raw_data.get(LittleEndian));
        let sec_end = raw_ptr.saturating_add(raw_sz);
        if sec_end > max_raw_end {
            max_raw_end = sec_end;
        }
        let sec_name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_owned();
        if sec_name.eq_ignore_ascii_case("UPX0")
            || sec_name.eq_ignore_ascii_case("UPX1")
            || sec_name.eq_ignore_ascii_case(".upx")
        {
            has_upx_section = true;
        }
        let is_w = chars.contains(pe::IMAGE_SCN_MEM_WRITE);
        let is_x = chars.contains(pe::IMAGE_SCN_MEM_EXECUTE);
        if is_w && is_x {
            rwx_segments = true;
        }
        let mut ent_str = String::new();
        if raw_sz >= 1024
            && let Ok(start) = usize::try_from(raw_ptr)
            && let Ok(len) = usize::try_from(raw_sz)
            && let Some(end) = start.checked_add(len)
            && let Some(sec_bytes) = bytes.get(start..end)
        {
            let ent = shannon_entropy(sec_bytes);
            if ent >= 7.2 {
                high_entropy = true;
            }
            ent_str = format!(" H={ent:.2}");
        }
        if load_segments.len() < MAX_LOAD_SEGMENTS {
            let r = if chars.contains(pe::IMAGE_SCN_MEM_READ) { 'R' } else { '-' };
            let w = if is_w { 'W' } else { '-' };
            let x = if is_x { 'X' } else { '-' };
            load_segments.push(format!("{sec_name} {r}{w}{x} raw=0x{raw_sz:x}{ent_str}"));
        }
    }

    if rwx_segments {
        signals.push(String::from("pe_rwx_section"));
    }
    if high_entropy {
        signals.push(String::from("pe_high_entropy_packed"));
    }
    if has_upx_section {
        signals.push(String::from("packed_upx"));
    }
    if max_raw_end > 0 && (bytes.len() as u64) > max_raw_end {
        let overlay = (bytes.len() as u64).saturating_sub(max_raw_end);
        signals.push(String::from("pe_overlay"));
        if load_segments.len() < MAX_LOAD_SEGMENTS {
            load_segments.push(format!("overlay={overlay}"));
        }
    }

    if let Some(clr_dir) = pe_file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        && clr_dir.virtual_address.get(LittleEndian) != 0
        && clr_dir.size.get(LittleEndian) != 0
    {
        language = Some(String::from("dotnet"));
        signals.push(String::from("pe_dotnet_clr"));
    }

    if let Ok(Some(cv)) = pe_file.pdb_info() {
        let pdb = String::from_utf8_lossy(cv.path())
            .trim_end_matches('\0')
            .to_owned();
        if !pdb.is_empty() {
            signals.push(String::from("pe_pdb_present"));
            base.interesting_strings.push(format!("pdb:{pdb}"));
        }
    }

    let has_canary = imports
        .iter()
        .any(|imp| is_canary_symbol(imp.split("::").last().unwrap_or(imp)))
        || find_subslice(bytes, b"__security_check_cookie").is_some();
    let canary = if has_canary { Some(true) } else { None };
    let entry_raw = u64::from(
        pe_file
            .nt_headers()
            .optional_header()
            .address_of_entry_point(),
    );
    let entry_point = (entry_raw != 0).then_some(entry_raw);

    let detected_crates = extract_detected_crates_from_slices(language.as_deref(), &[bytes]);
    let embedded_tables = detect_embedded_tables_from_slices(&[bytes]);

    signals.push(format!("pe_{}", base.arch));
    if nx == Some(false) {
        signals.push(String::from("pe_no_dep"));
    }
    if pie == Some(false) {
        signals.push(String::from("pe_no_aslr"));
    }

    BinaryTriage {
        path: base.path,
        format: BinaryFormat::Pe,
        arch: base.arch,
        bits: base.bits,
        endian: base.endian,
        size_bytes: base.size_bytes,
        blake3: Some(base.digest),
        mitigations: Some(ElfMitigations {
            nx,
            pie,
            relro: RelroLevel::Unknown,
            canary,
            stripped: None,
            build_id: None,
            interpreter: None,
            glibc_hint: None,
        }),
        imports,
        exports,
        interesting_strings: base.interesting_strings,
        role,
        language,
        rwx_segments,
        detected_crates,
        embedded_tables,
        entry_point,
        load_segments,
        ..BinaryTriage::default()
    }
}

fn inspect_macho<'a, Mach>(
    rel_path: &str,
    obj: &ObjectFile<'a>,
    macho_file: &MachOFile<'a, Mach, &'a [u8]>,
    base: BinaryBaseMeta,
    bytes: &'a [u8],
    signals: &mut Vec<String>,
) -> BinaryTriage
where
    Mach: MachHeader<Endian = object::Endianness>,
{
    let endian = macho_file.endian();
    let flags = macho_file.macho_header().flags(endian);
    let pie = Some(flags.contains(macho::MH_PIE));
    let nx = Some(!flags.contains(macho::MH_ALLOW_STACK_EXECUTION));

    let mut needed_libs = Vec::new();
    let mut needed_seen = BTreeSet::new();
    let mut code_signed = false;
    let mut encrypted = false;

    if let Ok(mut cmds) = macho_file.macho_load_commands() {
        while let Ok(Some(cmd)) = cmds.next() {
            let ctype = cmd.cmd();
            if ctype == macho::LC_CODE_SIGNATURE {
                code_signed = true;
            } else if ctype == macho::LC_ENCRYPTION_INFO || ctype == macho::LC_ENCRYPTION_INFO_64 {
                encrypted = true;
            }
            if let Ok(Some(dylib)) = cmd.dylib()
                && needed_libs.len() < 32
                && let Ok(raw_name) = cmd.string(endian, dylib.dylib.name)
            {
                let lib = String::from_utf8_lossy(raw_name)
                    .trim_end_matches('\0')
                    .to_owned();
                if !lib.is_empty() && needed_seen.insert(lib.clone()) {
                    needed_libs.push(lib);
                }
            }
        }
    }

    let (imports, exports) = collect_generic_imports_exports(obj);
    let mut has_canary = imports
        .iter()
        .any(|imp| is_canary_symbol(imp.split("::").last().unwrap_or(imp)));
    let mut sym_count = 0usize;
    for sym in obj.symbols() {
        if let Ok(name) = sym.name()
            && !name.is_empty()
        {
            sym_count = sym_count.saturating_add(1);
            if is_canary_symbol(name) {
                has_canary = true;
            }
        }
    }
    if !has_canary
        && (find_subslice(bytes, b"___stack_chk_fail").is_some()
            || find_subslice(bytes, b"___stack_chk_guard").is_some())
    {
        has_canary = true;
    }

    let role = classify_generic_role(rel_path, obj.kind());
    let language = detect_generic_language(obj, &imports, &exports, bytes);
    let detected_crates = extract_detected_crates_from_slices(language.as_deref(), &[bytes]);
    let embedded_tables = detect_embedded_tables_from_slices(&[bytes]);

    signals.push(format!("macho_{}", base.arch));
    if pie == Some(true) {
        signals.push(String::from("macho_pie"));
    } else if pie == Some(false) {
        signals.push(String::from("macho_no_pie"));
    }
    if nx == Some(false) {
        signals.push(String::from("macho_nx_disabled"));
    }
    if code_signed {
        signals.push(String::from("macho_code_signed"));
    }
    if encrypted {
        signals.push(String::from("macho_encrypted"));
    }

    BinaryTriage {
        path: base.path,
        format: BinaryFormat::MachO,
        arch: base.arch,
        bits: base.bits,
        endian: base.endian,
        size_bytes: base.size_bytes,
        blake3: Some(base.digest),
        mitigations: Some(ElfMitigations {
            nx,
            pie,
            relro: RelroLevel::Unknown,
            canary: Some(has_canary),
            stripped: Some(sym_count == 0),
            build_id: None,
            interpreter: None,
            glibc_hint: None,
        }),
        imports,
        exports,
        interesting_strings: base.interesting_strings,
        role,
        language,
        needed_libs,
        detected_crates,
        embedded_tables,
        ..BinaryTriage::default()
    }
}

fn try_inspect_macho_fat(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
) -> Option<(BinaryTriage, Vec<String>)> {
    let mut slice_arches: Vec<String> = Vec::new();
    let mut preferred_slice: Option<&[u8]> = None;

    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        let fat = MachOFatFile32::parse(bytes).ok()?;
        let arches = fat.arches();
        if arches.is_empty() || arches.len() > 32 {
            return None;
        }
        for arch in arches {
            let Ok(data) = arch.data(bytes) else {
                continue;
            };
            if !is_thin_macho_magic(data) {
                continue;
            }
            let arch_name = format_arch(arch.architecture());
            slice_arches.push(arch_name);
            if preferred_slice.is_none()
                || matches!(arch.architecture(), Architecture::Aarch64 | Architecture::X86_64)
            {
                preferred_slice = Some(data);
            }
        }
    } else if bytes.starts_with(b"\xca\xfe\xba\xbf") {
        let fat = MachOFatFile64::parse(bytes).ok()?;
        let arches = fat.arches();
        if arches.is_empty() || arches.len() > 32 {
            return None;
        }
        for arch in arches {
            let Ok(data) = arch.data(bytes) else {
                continue;
            };
            if !is_thin_macho_magic(data) {
                continue;
            }
            let arch_name = format_arch(arch.architecture());
            slice_arches.push(arch_name);
            if preferred_slice.is_none()
                || matches!(arch.architecture(), Architecture::Aarch64 | Architecture::X86_64)
            {
                preferred_slice = Some(data);
            }
        }
    } else {
        return None;
    }

    let slice = preferred_slice?;
    let (mut triage, mut signals) = inspect_binary_inner(rel_path, slice, size_bytes).ok()?;
    triage.blake3 = Some(blake3::hash(bytes).to_hex().to_string());
    triage.size_bytes = size_bytes;
    if !slice_arches.is_empty() {
        triage.arch = slice_arches.join("+");
    }
    signals.push(String::from("macho_universal"));
    Some((triage, signals))
}

fn is_thin_macho_magic(data: &[u8]) -> bool {
    data.starts_with(b"\xfe\xed\xfa\xce")
        || data.starts_with(b"\xfe\xed\xfa\xcf")
        || data.starts_with(b"\xce\xfa\xed\xfe")
        || data.starts_with(b"\xcf\xfa\xed\xfe")
}

fn inspect_java_class(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
    major: u16,
) -> (BinaryTriage, Vec<String>) {
    let minor = read_be_u16_bin(bytes, 4).unwrap_or(0);
    let java_ver = major.saturating_sub(44);
    let mut strings = extract_interesting_strings(bytes, 16);
    strings.push(format!("class_version={major}.{minor} (Java {java_ver})"));
    let triage = BinaryTriage {
        path: rel_path.to_owned(),
        format: BinaryFormat::Unknown,
        arch: String::from("jvm"),
        bits: 32,
        endian: String::from("big"),
        size_bytes,
        blake3: Some(blake3::hash(bytes).to_hex().to_string()),
        interesting_strings: strings,
        role: Some(String::from("bytecode")),
        language: Some(String::from("java")),
        ..BinaryTriage::default()
    };
    (triage, vec![String::from("java_bytecode")])
}

fn inspect_wasm(
    obj: &ObjectFile<'_>,
    mut base: BinaryBaseMeta,
    bytes: &[u8],
    signals: &mut Vec<String>,
) -> BinaryTriage {
    let (imports, exports) = collect_generic_imports_exports(obj);
    let wasm_arch = if base.bits == 64 {
        String::from("wasm64")
    } else {
        String::from("wasm32")
    };
    let embedded_tables = detect_embedded_tables_from_slices(&[bytes]);
    let mut language = Some(String::from("wasm"));
    let mut load_segments = Vec::new();
    let mut has_wasi = imports.iter().any(|imp| {
        let lower = imp.to_ascii_lowercase();
        lower.contains("wasi_snapshot_preview") || lower.contains("wasi_unstable")
    });

    let mut pos = 8usize;
    let mut sections = 0usize;
    while pos < bytes.len() && sections < 256 {
        let Some(&sec_id) = bytes.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);
        let Some((sec_len, data_start)) = read_leb128_u32(bytes, pos) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(sec_len as usize) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        sections = sections.saturating_add(1);
        let sec_label = match sec_id {
            0 => "custom",
            1 => "type",
            2 => "import",
            3 => "function",
            4 => "table",
            5 => "memory",
            6 => "global",
            7 => "export",
            8 => "start",
            9 => "element",
            10 => "code",
            11 => "data",
            12 => "datacount",
            _ => "other",
        };
        if sec_id == 0
            && let Some(payload) = bytes.get(data_start..data_end)
            && let Some((name_len, name_start)) = read_leb128_u32(payload, 0)
            && let Some(name_end) = name_start.checked_add(name_len as usize)
            && let Some(name_bytes) = payload.get(name_start..name_end)
        {
            let custom_name = String::from_utf8_lossy(name_bytes).into_owned();
            if load_segments.len() < MAX_LOAD_SEGMENTS {
                load_segments.push(format!("custom:{custom_name}({sec_len})"));
            }
            if custom_name == "name" {
                signals.push(String::from("wasm_debug_names"));
            } else if custom_name == "producers" {
                signals.push(String::from("wasm_producers"));
                if let Some(prod_bytes) = payload.get(name_end..) {
                    let prod_text = String::from_utf8_lossy(prod_bytes);
                    if prod_text.contains("rustc") {
                        language = Some(String::from("rust"));
                    } else if prod_text.contains("clang") || prod_text.contains("emscripten") {
                        language = Some(String::from("c"));
                    } else if prod_text.contains("tinygo") || prod_text.contains("go") {
                        language = Some(String::from("go"));
                    }
                    let clean: String = prod_text
                        .chars()
                        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
                        .collect();
                    let compact = clean.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !compact.is_empty() {
                        base.interesting_strings
                            .push(format!("wasm_producers:{}", compact.chars().take(80).collect::<String>()));
                    }
                }
            }
        } else if load_segments.len() < MAX_LOAD_SEGMENTS {
            load_segments.push(format!("{sec_label}({sec_len})"));
        }
        if sec_id == 2
            && !has_wasi
            && let Some(payload) = bytes.get(data_start..data_end)
            && (find_subslice(payload, b"wasi_snapshot_preview").is_some()
                || find_subslice(payload, b"wasi_unstable").is_some())
        {
            has_wasi = true;
        }
        pos = data_end;
    }

    signals.push(String::from("wasm_binary"));
    if has_wasi {
        signals.push(String::from("wasm_wasi"));
    }

    BinaryTriage {
        path: base.path,
        format: BinaryFormat::Wasm,
        arch: wasm_arch,
        bits: base.bits,
        endian: base.endian,
        size_bytes: base.size_bytes,
        blake3: Some(base.digest),
        mitigations: None,
        imports,
        exports,
        interesting_strings: base.interesting_strings,
        role: Some(String::from("executable")),
        language,
        embedded_tables,
        load_segments,
        ..BinaryTriage::default()
    }
}

fn emit_common_binary_markers(
    obj: &ObjectFile<'_>,
    bytes: &[u8],
    triage: &mut BinaryTriage,
    signals: &mut Vec<String>,
) {
    if find_subslice(bytes, b"UPX!").is_some()
        || obj
            .sections()
            .any(|s| s.name().is_ok_and(|n| n.starts_with("UPX") || n == ".upx"))
    {
        signals.push(String::from("packed_upx"));
    }
    if triage.language.as_deref() == Some("pyinstaller")
        || find_subslice(bytes, b"MEI\x0c\x0b\x0a\x0b\x0e").is_some()
    {
        signals.push(String::from("pyinstaller_bundle"));
    }
    if let Some(go_ver) = extract_go_buildinfo_version(obj, bytes) {
        signals.push(String::from("go_buildinfo"));
        triage.interesting_strings.push(format!("go_version:{go_ver}"));
    }
}

fn extract_go_buildinfo_version(obj: &ObjectFile<'_>, bytes: &[u8]) -> Option<String> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    let slice = obj
        .section_by_name(".go.buildinfo")
        .and_then(|s| s.data().ok())
        .or_else(|| {
            find_subslice(bytes, MAGIC).and_then(|pos| bytes.get(pos..pos.saturating_add(256).min(bytes.len())))
        })?;
    let pos = find_subslice(slice, MAGIC)?;
    let tail = slice.get(pos.saturating_add(MAGIC.len())..)?;
    if let Some(go_pos) = find_subslice(tail, b"go1.") {
        let ver_slice = tail.get(go_pos..go_pos.saturating_add(24).min(tail.len()))?;
        let ver: String = ver_slice
            .iter()
            .copied()
            .take_while(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            .map(char::from)
            .collect();
        if ver.len() >= 4 {
            return Some(ver);
        }
    }
    Some(String::from("present"))
}

fn inspect_pyc(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
) -> Result<(BinaryTriage, Vec<String>), String> {
    let magic = read_le_u16_bin(bytes, 0).ok_or_else(|| String::from("truncated pyc header"))?;
    let py_ver = match magic {
        3413 => "3.8",
        3425 => "3.9",
        3439 => "3.10",
        3495 => "3.11",
        3531 => "3.12",
        3571 => "3.13",
        _ => "unknown",
    };
    let mut strings = extract_interesting_strings(bytes, 16);
    strings.push(format!("pyc_magic={magic} (python {py_ver})"));
    Ok((
        BinaryTriage {
            path: rel_path.to_owned(),
            format: BinaryFormat::Unknown,
            arch: String::from("python_bytecode"),
            bits: 0,
            endian: String::from("little"),
            size_bytes,
            blake3: Some(blake3::hash(bytes).to_hex().to_string()),
            interesting_strings: strings,
            role: Some(String::from("bytecode")),
            language: Some(String::from("python")),
            ..BinaryTriage::default()
        },
        vec![String::from("python_pyc")],
    ))
}

fn inspect_dex(
    rel_path: &str,
    bytes: &[u8],
    size_bytes: u64,
) -> Result<(BinaryTriage, Vec<String>), String> {
    if bytes.len() < 112 || !bytes.starts_with(b"dex\n") {
        return Err(String::from("invalid dex header"));
    }
    let ver = String::from_utf8_lossy(bytes.get(4..7).unwrap_or(b"???")).into_owned();
    let string_ids = read_le_u32_bin(bytes, 56).unwrap_or(0);
    let class_defs = read_le_u32_bin(bytes, 96).unwrap_or(0);
    let method_ids = read_le_u32_bin(bytes, 88).unwrap_or(0);
    let mut strings = extract_interesting_strings(bytes, 16);
    strings.push(format!(
        "dex_version={ver} classes={class_defs} methods={method_ids} strings={string_ids}"
    ));
    Ok((
        BinaryTriage {
            path: rel_path.to_owned(),
            format: BinaryFormat::Unknown,
            arch: String::from("dalvik"),
            bits: 32,
            endian: String::from("little"),
            size_bytes,
            blake3: Some(blake3::hash(bytes).to_hex().to_string()),
            interesting_strings: strings,
            role: Some(String::from("bytecode")),
            language: Some(String::from("java_dalvik")),
            ..BinaryTriage::default()
        },
        vec![String::from("android_dex")],
    ))
}

fn inspect_apk_or_jar_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: R,
    blake3: Option<String>,
) -> Result<(BinaryTriage, Vec<String>), String> {
    let mut archive = ZipArchive::new(reader).map_err(|e| format!("invalid zip package: {e}"))?;
    let lower = rel_path.to_ascii_lowercase();
    let is_apk = lower.ends_with(".apk");
    let mut dex_count = 0usize;
    let mut class_count = 0usize;
    let mut native_libs = BTreeSet::new();
    let mut has_manifest = false;
    let mut main_class: Option<String> = None;
    let mut signed = false;

    let limit = archive.len().min(2048);
    for idx in 0..limit {
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        let nlow = name.to_ascii_lowercase();
        if nlow == "androidmanifest.xml" {
            has_manifest = true;
        } else if nlow.ends_with(".dex") {
            dex_count = dex_count.saturating_add(1);
        } else if nlow.ends_with(".class") {
            class_count = class_count.saturating_add(1);
        } else if nlow.starts_with("lib/") && nlow.ends_with(".so") && native_libs.len() < 32 {
            native_libs.insert(name.clone());
        } else if nlow.starts_with("meta-inf/")
            && (nlow.ends_with(".rsa") || nlow.ends_with(".dsa") || nlow.ends_with(".ec"))
        {
            signed = true;
        } else if nlow == "meta-inf/manifest.mf" && main_class.is_none() {
            let mut mf = Vec::new();
            if entry.by_ref().take(64 * 1024).read_to_end(&mut mf).is_ok() {
                let text = String::from_utf8_lossy(&mf);
                for line in text.lines() {
                    if let Some(mc) = line.strip_prefix("Main-Class:") {
                        let trimmed = mc.trim();
                        if !trimmed.is_empty() {
                            main_class = Some(trimmed.to_owned());
                        }
                    }
                }
            }
        }
    }

    let mut signals = Vec::new();
    let mut interesting = Vec::new();
    if is_apk || has_manifest || dex_count > 0 {
        signals.push(String::from("android_apk"));
        if !native_libs.is_empty() {
            signals.push(String::from("android_native_libs"));
        }
        if signed {
            signals.push(String::from("android_apk_signed"));
        }
        interesting.push(format!(
            "apk_entries={} dex_files={dex_count} native_libs={}",
            archive.len(),
            native_libs.len()
        ));
        Ok((
            BinaryTriage {
                path: rel_path.to_owned(),
                format: BinaryFormat::Archive,
                arch: String::from("android_apk"),
                bits: 0,
                endian: String::from("little"),
                size_bytes,
                blake3,
                interesting_strings: interesting,
                role: Some(String::from("package")),
                language: Some(String::from("android")),
                needed_libs: native_libs.into_iter().collect(),
                ..BinaryTriage::default()
            },
            signals,
        ))
    } else {
        signals.push(String::from("java_jar"));
        interesting.push(format!(
            "jar_entries={} classes={class_count}",
            archive.len()
        ));
        if let Some(mc) = main_class {
            interesting.push(format!("main_class={mc}"));
        }
        Ok((
            BinaryTriage {
                path: rel_path.to_owned(),
                format: BinaryFormat::Archive,
                arch: String::from("jvm"),
                bits: 32,
                endian: String::from("big"),
                size_bytes,
                blake3,
                interesting_strings: interesting,
                role: Some(String::from("package")),
                language: Some(String::from("java")),
                ..BinaryTriage::default()
            },
            signals,
        ))
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_leb128_u32(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    let mut pos = start;
    for _ in 0..5 {
        let &b = bytes.get(pos)?;
        pos = pos.saturating_add(1);
        val |= u32::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift = shift.saturating_add(7);
    }
    None
}

fn read_be_u16_bin(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_le_u16_bin(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32_bin(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

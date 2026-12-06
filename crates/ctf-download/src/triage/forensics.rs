use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use ctf_core::models::ForensicTriage;
use rusqlite::{Connection, OpenFlags};
use zip::ZipArchive;

use super::engine::FileTriageOutcome;

const MAX_PCAP_PACKETS_SCAN: usize = 2000;
const MAX_PDF_HEAD_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_PDF_TAIL_SCAN_BYTES: usize = 256 * 1024;
const MAX_OLE2_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_OOXML_XML_BYTES: u64 = 256 * 1024;
const MAX_OOXML_ENTRIES: usize = 256;

pub(super) fn is_forensics_inspectable(rel_path: &str, header: &[u8]) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if is_pcap_magic(header)
        || is_pcapng_magic(header)
        || is_sqlite_magic(header)
        || is_pdf_magic(header)
        || is_ole2_magic(header)
        || is_memory_dump_magic(header)
        || is_elf_core_dump(header)
        || is_disk_image_magic(header)
    {
        return true;
    }
    if is_ooxml_ext(&lower) && header.starts_with(b"PK\x03\x04") {
        return true;
    }
    if is_disk_image_ext(&lower) {
        return true;
    }
    lower.ends_with(".pcap")
        || lower.ends_with(".pcapng")
        || lower.ends_with(".cap")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".pdf")
        || lower.ends_with(".dmp")
        || lower.ends_with(".vmem")
        || lower.ends_with(".lime")
}

pub(super) fn inspect_forensics_file(
    rel_path: &str,
    abs_path: &Path,
    file: &mut File,
    size_bytes: u64,
    header: &[u8],
    outcome: &mut FileTriageOutcome,
) {
    let lower = rel_path.to_ascii_lowercase();
    let triage = if is_pcapng_magic(header) {
        inspect_pcapng_reader(rel_path, size_bytes, file)
    } else if is_pcap_magic(header) {
        inspect_pcap_reader(rel_path, size_bytes, file)
    } else if is_sqlite_magic(header) {
        inspect_sqlite_file(rel_path, abs_path, size_bytes, file)
    } else if is_pdf_magic(header) {
        inspect_pdf_reader(rel_path, size_bytes, file)
    } else if is_ooxml_ext(&lower) && header.starts_with(b"PK\x03\x04") {
        inspect_ooxml_reader(rel_path, size_bytes, file)
    } else if is_ole2_magic(header) {
        inspect_ole2_reader(rel_path, size_bytes, file)
    } else if is_memory_dump_magic(header) || is_elf_core_dump(header) {
        inspect_memory_dump_reader(rel_path, size_bytes, header, file)
    } else if is_disk_image_magic(header) || is_disk_image_ext(&lower) {
        inspect_disk_image_reader(rel_path, size_bytes, file)
    } else {
        None
    };

    if let Some(ft) = triage {
        emit_forensic_signals(&ft, outcome);
        outcome.forensics.push(ft);
    }
}

pub(super) fn inspect_forensics_bytes(
    rel_path: &str,
    bytes: &[u8],
    outcome: &mut FileTriageOutcome,
) {
    let lower = rel_path.to_ascii_lowercase();
    let size_bytes = bytes.len() as u64;
    let mut cursor = Cursor::new(bytes);
    let triage = if is_pcapng_magic(bytes) {
        inspect_pcapng_reader(rel_path, size_bytes, &mut cursor)
    } else if is_pcap_magic(bytes) {
        inspect_pcap_reader(rel_path, size_bytes, &mut cursor)
    } else if is_sqlite_magic(bytes) {
        inspect_sqlite_header_only(rel_path, size_bytes, bytes)
    } else if is_pdf_magic(bytes) {
        inspect_pdf_reader(rel_path, size_bytes, &mut cursor)
    } else if is_ooxml_ext(&lower) && bytes.starts_with(b"PK\x03\x04") {
        inspect_ooxml_reader(rel_path, size_bytes, &mut cursor)
    } else if is_ole2_magic(bytes) {
        inspect_ole2_reader(rel_path, size_bytes, &mut cursor)
    } else if is_memory_dump_magic(bytes) || is_elf_core_dump(bytes) {
        inspect_memory_dump_reader(rel_path, size_bytes, bytes, &mut cursor)
    } else if is_disk_image_magic(bytes) || is_disk_image_ext(&lower) {
        inspect_disk_image_reader(rel_path, size_bytes, &mut cursor)
    } else {
        None
    };

    if let Some(ft) = triage {
        emit_forensic_signals(&ft, outcome);
        outcome.forensics.push(ft);
    }
}

fn emit_forensic_signals(ft: &ForensicTriage, outcome: &mut FileTriageOutcome) {
    outcome.signals.push(format!("forensics_{}", ft.kind));
    for d in &ft.details {
        if d.starts_with("freelist_pages=") {
            outcome.signals.push(String::from("forensics_sqlite_freelist"));
        } else if d == "pdf_encrypted" {
            outcome.signals.push(String::from("forensics_pdf_encrypted"));
        } else if d == "pdf_javascript" {
            outcome.signals.push(String::from("forensics_pdf_javascript"));
        } else if d == "pdf_embedded_file" {
            outcome.signals.push(String::from("forensics_pdf_embedded"));
        }
    }
    for w in &ft.warnings {
        if w.contains("vba_macros") {
            outcome.signals.push(String::from("forensics_office_macros"));
        } else if w.contains("external_relationship") {
            outcome
                .signals
                .push(String::from("forensics_office_external_rel"));
        }
        outcome.warnings.push(format!("{}: {w}", ft.path));
    }
}

fn is_pcap_magic(h: &[u8]) -> bool {
    matches!(
        h.get(0..4),
        Some(b"\xd4\xc3\xb2\xa1" | b"\xa1\xb2\xc3\xd4" | b"\x4d\x3c\xb2\xa1" | b"\xa1\xb2\x3c\x4d")
    )
}

fn is_pcapng_magic(h: &[u8]) -> bool {
    h.get(0..4) == Some(b"\x0a\x0d\x0d\x0a")
        && matches!(
            h.get(8..12),
            Some(b"\x4d\x3c\x2b\x1a" | b"\x1a\x2b\x3c\x4d")
        )
}

fn is_sqlite_magic(h: &[u8]) -> bool {
    h.starts_with(b"SQLite format 3\0")
}

fn is_pdf_magic(h: &[u8]) -> bool {
    h.starts_with(b"%PDF-")
}

fn is_ole2_magic(h: &[u8]) -> bool {
    h.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
}

fn is_ooxml_ext(lower: &str) -> bool {
    lower.ends_with(".docx")
        || lower.ends_with(".docm")
        || lower.ends_with(".xlsx")
        || lower.ends_with(".xlsm")
        || lower.ends_with(".pptx")
        || lower.ends_with(".pptm")
        || lower.ends_with(".odt")
        || lower.ends_with(".ods")
        || lower.ends_with(".odp")
}

fn is_memory_dump_magic(h: &[u8]) -> bool {
    h.starts_with(b"PAGEDUMP")
        || h.starts_with(b"PAGEDU64")
        || h.starts_with(b"MDMP")
        || h.starts_with(b"EMiL")
}

fn is_elf_core_dump(h: &[u8]) -> bool {
    if !h.starts_with(b"\x7fELF") || h.len() < 18 {
        return false;
    }
    let data_enc = h.get(5).copied().unwrap_or(0);
    let e_type = match data_enc {
        1 => read_le_u16(h, 16),
        2 => read_be_u16(h, 16),
        _ => None,
    };
    e_type == Some(4)
}

fn is_disk_image_magic(h: &[u8]) -> bool {
    h.starts_with(b"QFI\xfb")
        || h.starts_with(b"LUKS\xba\xbe")
        || h.starts_with(b"hsqs")
        || h.starts_with(b"sqsh")
        || h.get(3..11) == Some(b"NTFS    ")
        || h.get(54..62) == Some(b"FAT12   ")
        || h.get(54..62) == Some(b"FAT16   ")
        || h.get(82..90) == Some(b"FAT32   ")
        || h.get(512..520) == Some(b"EFI PART")
        || h.get(1080..1082) == Some(&[0x53, 0xef])
}

fn is_disk_image_ext(lower: &str) -> bool {
    lower.ends_with(".img")
        || lower.ends_with(".iso")
        || lower.ends_with(".qcow2")
        || lower.ends_with(".vmdk")
        || lower.ends_with(".vdi")
        || lower.ends_with(".vhd")
        || lower.ends_with(".dd")
        || lower.ends_with(".ext2")
        || lower.ends_with(".ext3")
        || lower.ends_with(".ext4")
        || lower.ends_with(".squashfs")
        || lower.ends_with(".luks")
}

fn inspect_pcap_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut gh = [0u8; 24];
    reader.read_exact(&mut gh).ok()?;
    let (le, nano) = match gh.get(0..4)? {
        b"\xd4\xc3\xb2\xa1" => (true, false),
        b"\xa1\xb2\xc3\xd4" => (false, false),
        b"\x4d\x3c\xb2\xa1" => (true, true),
        b"\xa1\xb2\x3c\x4d" => (false, true),
        _ => return None,
    };
    let ver_maj = if le { read_le_u16(&gh, 4)? } else { read_be_u16(&gh, 4)? };
    let ver_min = if le { read_le_u16(&gh, 6)? } else { read_be_u16(&gh, 6)? };
    let snaplen = if le { read_le_u32(&gh, 16)? } else { read_be_u32(&gh, 16)? };
    let linktype = if le { read_le_u32(&gh, 20)? } else { read_be_u32(&gh, 20)? };

    let mut details = vec![
        format!("version={ver_maj}.{ver_min}"),
        format!("linktype={}({})", linktype_name(linktype), linktype),
        format!("snaplen={snaplen}"),
    ];
    if nano {
        details.push(String::from("precision=nanosecond"));
    }

    let mut packet_count = 0usize;
    let mut ports = BTreeSet::new();
    let mut protos = BTreeSet::new();
    let mut pos = 24u64;
    let mut truncated_scan = false;

    while pos.saturating_add(16) <= size_bytes {
        if packet_count >= MAX_PCAP_PACKETS_SCAN {
            truncated_scan = true;
            break;
        }
        let mut ph = [0u8; 16];
        if reader.read_exact(&mut ph).is_err() {
            break;
        }
        let incl_len = if le {
            read_le_u32(&ph, 8).unwrap_or(0)
        } else {
            read_be_u32(&ph, 8).unwrap_or(0)
        };
        let next_pos = pos.saturating_add(16).saturating_add(u64::from(incl_len));
        if next_pos > size_bytes {
            break;
        }
        packet_count = packet_count.saturating_add(1);

        if linktype == 1 && incl_len >= 34 && ports.len() < 16 {
            let mut pkt_head = [0u8; 64];
            let want = usize::try_from(incl_len).unwrap_or(64).min(pkt_head.len());
            if let Some(dst) = pkt_head.get_mut(..want)
                && reader.read_exact(dst).is_ok()
            {
                classify_ethernet_frame(dst, &mut protos, &mut ports);
            }
            if reader.seek(SeekFrom::Start(next_pos)).is_err() {
                break;
            }
        } else if reader.seek(SeekFrom::Start(next_pos)).is_err() {
            break;
        }
        pos = next_pos;
    }

    if truncated_scan {
        details.push(format!("packets_sampled>={packet_count}"));
    } else {
        details.push(format!("packets={packet_count}"));
    }
    if !protos.is_empty() {
        let p: Vec<String> = protos.into_iter().collect();
        details.push(format!("protocols={}", p.join(",")));
    }
    if !ports.is_empty() {
        let p: Vec<String> = ports.into_iter().take(12).map(|v| v.to_string()).collect();
        details.push(format!("ports={}", p.join(",")));
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("pcap"),
        size_bytes,
        details,
        warnings: Vec::new(),
    })
}

fn inspect_pcapng_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut shb = [0u8; 28];
    reader.read_exact(&mut shb).ok()?;
    if shb.get(0..4) != Some(b"\x0a\x0d\x0d\x0a") {
        return None;
    }
    let le = match shb.get(8..12)? {
        b"\x4d\x3c\x2b\x1a" => true,
        b"\x1a\x2b\x3c\x4d" => false,
        _ => return None,
    };

    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut pos = 0u64;
    let mut blocks = 0usize;
    let mut interfaces = 0usize;
    let mut packets = 0usize;
    let mut linktypes = BTreeSet::new();

    while pos.saturating_add(12) <= size_bytes && blocks < MAX_PCAP_PACKETS_SCAN {
        let mut bh = [0u8; 8];
        if reader.read_exact(&mut bh).is_err() {
            break;
        }
        let btype = if le {
            read_le_u32(&bh, 0).unwrap_or(0)
        } else {
            read_be_u32(&bh, 0).unwrap_or(0)
        };
        let blen = if le {
            read_le_u32(&bh, 4).unwrap_or(0)
        } else {
            read_be_u32(&bh, 4).unwrap_or(0)
        };
        if blen < 12 || !blen.is_multiple_of(4) {
            break;
        }
        let next_pos = pos.saturating_add(u64::from(blen));
        if next_pos > size_bytes {
            break;
        }
        blocks = blocks.saturating_add(1);
        match btype {
            0x0000_0001 => {
                interfaces = interfaces.saturating_add(1);
                let mut idb = [0u8; 4];
                if reader.read_exact(&mut idb).is_ok() {
                    let lt = if le {
                        read_le_u16(&idb, 0).unwrap_or(0)
                    } else {
                        read_be_u16(&idb, 0).unwrap_or(0)
                    };
                    linktypes.insert(format!("{}({lt})", linktype_name(u32::from(lt))));
                }
            }
            0x0000_0006 | 0x0000_0003 => {
                packets = packets.saturating_add(1);
            }
            _ => {}
        }
        if reader.seek(SeekFrom::Start(next_pos)).is_err() {
            break;
        }
        pos = next_pos;
    }

    let mut details = vec![
        format!("blocks_sampled={blocks}"),
        format!("interfaces={interfaces}"),
        format!("packets_sampled={packets}"),
    ];
    if !linktypes.is_empty() {
        let lt: Vec<String> = linktypes.into_iter().take(6).collect();
        details.push(format!("linktypes={}", lt.join(",")));
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("pcapng"),
        size_bytes,
        details,
        warnings: Vec::new(),
    })
}

fn linktype_name(linktype: u32) -> &'static str {
    match linktype {
        1 => "ethernet",
        101 => "raw_ip",
        113 => "linux_sll",
        189 => "usb_linux",
        220 => "usb_linux_mmapped",
        249 => "usb_pcap",
        105 => "ieee802_11",
        _ => "other",
    }
}

fn classify_ethernet_frame(
    frame: &[u8],
    protos: &mut BTreeSet<String>,
    ports: &mut BTreeSet<u16>,
) {
    let Some(ethertype) = read_be_u16(frame, 12) else {
        return;
    };
    if ethertype == 0x0806 {
        protos.insert(String::from("arp"));
        return;
    }
    if ethertype != 0x0800 || frame.len() < 34 {
        return;
    }
    let ihl = usize::from(frame.get(14).copied().unwrap_or(0) & 0x0f).saturating_mul(4);
    let ip_proto = frame.get(23).copied().unwrap_or(0);
    let l4_off = 14usize.saturating_add(ihl);
    match ip_proto {
        1 => {
            protos.insert(String::from("icmp"));
        }
        6 => {
            protos.insert(String::from("tcp"));
            if let (Some(sp), Some(dp)) = (read_be_u16(frame, l4_off), read_be_u16(frame, l4_off + 2)) {
                record_interesting_port(sp, dp, protos, ports);
            }
        }
        17 => {
            protos.insert(String::from("udp"));
            if let (Some(sp), Some(dp)) = (read_be_u16(frame, l4_off), read_be_u16(frame, l4_off + 2)) {
                record_interesting_port(sp, dp, protos, ports);
            }
        }
        _ => {}
    }
}

fn record_interesting_port(
    sp: u16,
    dp: u16,
    protos: &mut BTreeSet<String>,
    ports: &mut BTreeSet<u16>,
) {
    for p in [sp, dp] {
        if p == 53 {
            protos.insert(String::from("dns"));
        } else if p == 80 || p == 8080 || p == 8000 {
            protos.insert(String::from("http"));
        } else if p == 443 || p == 8443 {
            protos.insert(String::from("tls"));
        } else if p == 21 {
            protos.insert(String::from("ftp"));
        } else if p == 22 {
            protos.insert(String::from("ssh"));
        }
        if p < 1024 || matches!(p, 1337 | 31337 | 5000 | 8000 | 8080 | 8443 | 9000) {
            ports.insert(p);
        }
    }
}

fn inspect_sqlite_header_only(
    rel_path: &str,
    size_bytes: u64,
    bytes: &[u8],
) -> Option<ForensicTriage> {
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let mut details = Vec::new();
    let mut warnings = Vec::new();
    parse_sqlite_header_100(bytes, &mut details, &mut warnings);
    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("sqlite"),
        size_bytes,
        details,
        warnings,
    })
}

fn inspect_sqlite_file(
    rel_path: &str,
    abs_path: &Path,
    size_bytes: u64,
    file: &mut File,
) -> Option<ForensicTriage> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut hdr = [0u8; 100];
    file.read_exact(&mut hdr).ok()?;
    if !hdr.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let mut details = Vec::new();
    let mut warnings = Vec::new();
    parse_sqlite_header_100(&hdr, &mut details, &mut warnings);

    for suffix in ["-wal", "-journal"] {
        let mut sidecar = abs_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if let Ok(meta) = std::fs::symlink_metadata(&sidecar_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() > 0
        {
            details.push(format!("sidecar{suffix}_bytes={}", meta.len()));
            warnings.push(format!(
                "sqlite {suffix} sidecar present ({} bytes); may hold uncommitted/deleted rows",
                meta.len()
            ));
        }
    }

    let uri_path = sqlite_immutable_file_uri(abs_path);
    let flags =
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(&uri_path, flags) {
        let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
        let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;");
        if let Ok(mut stmt) = conn.prepare(
            "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'view', 'trigger') ORDER BY type, name LIMIT 64",
        ) && let Ok(iter) = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        }) {
            let mut tables = Vec::new();
            let mut triggers = 0usize;
            for item in iter.flatten() {
                match item.0.as_str() {
                    "table" => {
                        if !item.1.starts_with("sqlite_") {
                            tables.push(item.1);
                        }
                    }
                    "trigger" => {
                        triggers = triggers.saturating_add(1);
                    }
                    _ => {}
                }
            }
            if !tables.is_empty() {
                let preview: Vec<String> = tables.iter().take(16).cloned().collect();
                details.push(format!("tables={}", preview.join(",")));
            }
            if triggers > 0 {
                details.push(format!("triggers={triggers}"));
            }
        }
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("sqlite"),
        size_bytes,
        details,
        warnings,
    })
}

fn sqlite_immutable_file_uri(abs_path: &Path) -> String {
    let raw = abs_path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len().saturating_add(28));
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3f"),
            '#' => encoded.push_str("%23"),
            _ => encoded.push(ch),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    encoded
}

fn parse_sqlite_header_100(
    hdr: &[u8],
    details: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if let Some(raw_ps) = read_be_u16(hdr, 16) {
        let page_size: u32 = if raw_ps == 1 {
            65536
        } else {
            u32::from(raw_ps)
        };
        details.push(format!("page_size={page_size}"));
    }
    if let Some(&write_ver) = hdr.get(18)
        && write_ver == 2
    {
        details.push(String::from("journal_mode=wal"));
    }
    if let Some(page_count) = read_be_u32(hdr, 28) {
        details.push(format!("pages={page_count}"));
    }
    if let Some(freelist_pages) = read_be_u32(hdr, 36)
        && freelist_pages > 0
    {
        details.push(format!("freelist_pages={freelist_pages}"));
        warnings.push(format!(
            "sqlite database has {freelist_pages} freelist page(s) that may contain deleted data"
        ));
    }
}

fn inspect_pdf_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut head = Vec::with_capacity(64 * 1024);
    reader
        .by_ref()
        .take(MAX_PDF_HEAD_SCAN_BYTES as u64)
        .read_to_end(&mut head)
        .ok()?;
    if !head.starts_with(b"%PDF-") {
        return None;
    }

    let mut details = Vec::new();
    let mut warnings = Vec::new();
    if let Some(nl) = head.iter().take(24).position(|&b| b == b'\r' || b == b'\n')
        && let Some(ver_slice) = head.get(..nl)
    {
        let ver = String::from_utf8_lossy(ver_slice).into_owned();
        details.push(format!("header={ver}"));
    }

    let mut tail = Vec::new();
    if size_bytes > head.len() as u64 {
        let tail_start = size_bytes.saturating_sub(MAX_PDF_TAIL_SCAN_BYTES as u64);
        if reader.seek(SeekFrom::Start(tail_start)).is_ok() {
            let _ = reader
                .by_ref()
                .take(MAX_PDF_TAIL_SCAN_BYTES as u64)
                .read_to_end(&mut tail);
        }
    }

    let eof_count = count_subslice(&head, b"%%EOF").saturating_add(count_subslice(&tail, b"%%EOF"));
    details.push(format!("eof_markers={eof_count}"));
    if eof_count > 1 {
        warnings.push(format!(
            "pdf has {eof_count} %%EOF markers (incremental updates may hide prior revisions)"
        ));
    }

    let has_any = |needle: &[u8]| {
        find_subslice(&head, needle).is_some() || find_subslice(&tail, needle).is_some()
    };

    if has_any(b"/JavaScript") || has_any(b"/JS") {
        details.push(String::from("pdf_javascript"));
        warnings.push(String::from("pdf contains /JavaScript action"));
    }
    if has_any(b"/OpenAction") || has_any(b"/Launch") {
        details.push(String::from("pdf_auto_action"));
    }
    if has_any(b"/EmbeddedFile") || has_any(b"/Filespec") {
        details.push(String::from("pdf_embedded_file"));
        warnings.push(String::from("pdf contains /EmbeddedFile attachment"));
    }
    if has_any(b"/Encrypt") {
        details.push(String::from("pdf_encrypted"));
    }
    if has_any(b"/ObjStm") {
        details.push(String::from("pdf_object_streams"));
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("pdf"),
        size_bytes,
        details,
        warnings,
    })
}

fn inspect_ooxml_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut archive = ZipArchive::new(reader).ok()?;
    let total = archive.len();
    let mut details = vec![format!("ooxml_entries={total}")];
    let mut warnings = Vec::new();
    let mut has_vba = false;
    let mut has_hidden_sheet = false;
    let mut has_external_rel = false;
    let mut has_embedded = false;

    let limit = total.min(MAX_OOXML_ENTRIES);
    for idx in 0..limit {
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with("vbaproject.bin") {
            has_vba = true;
        }
        if lower.contains("/embeddings/") || lower.starts_with("embeddings/") {
            has_embedded = true;
        }
        if lower.ends_with(".rels") || lower.ends_with("workbook.xml") {
            let mut xml = Vec::new();
            if entry
                .by_ref()
                .take(MAX_OOXML_XML_BYTES)
                .read_to_end(&mut xml)
                .is_ok()
            {
                let text = String::from_utf8_lossy(&xml);
                if lower.ends_with(".rels") && text.contains("TargetMode=\"External\"") {
                    has_external_rel = true;
                }
                if lower.ends_with("workbook.xml")
                    && (text.contains("state=\"hidden\"") || text.contains("state=\"veryHidden\""))
                {
                    has_hidden_sheet = true;
                }
            }
        }
    }

    if has_vba {
        details.push(String::from("vba_macros"));
        warnings.push(String::from("ooxml_vba_macros_detected (vbaProject.bin)"));
    }
    if has_hidden_sheet {
        details.push(String::from("hidden_sheets"));
        warnings.push(String::from("ooxml workbook contains hidden/veryHidden sheet(s)"));
    }
    if has_external_rel {
        details.push(String::from("external_relationships"));
        warnings.push(String::from("ooxml_external_relationship detected in .rels"));
    }
    if has_embedded {
        details.push(String::from("embedded_objects"));
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("ooxml"),
        size_bytes,
        details,
        warnings,
    })
}

fn inspect_ole2_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = Vec::with_capacity(64 * 1024);
    reader
        .take(MAX_OLE2_SCAN_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if !is_ole2_magic(&buf) {
        return None;
    }

    let mut details = Vec::new();
    let mut warnings = Vec::new();

    if let Some(sector_shift) = read_le_u16(&buf, 30)
        && (7..=16).contains(&sector_shift)
    {
        details.push(format!("sector_size={}", 1u32 << sector_shift));
    }

    let has_utf16_marker = |ascii: &[u8]| -> bool {
        let wide: Vec<u8> = ascii.iter().flat_map(|&b| [b, 0u8]).collect();
        find_subslice(&buf, &wide).is_some()
    };

    if has_utf16_marker(b"WordDocument") {
        details.push(String::from("ole_app=word"));
    }
    if has_utf16_marker(b"Workbook") || has_utf16_marker(b"Book") {
        details.push(String::from("ole_app=excel"));
    }
    if has_utf16_marker(b"PowerPoint Document") {
        details.push(String::from("ole_app=powerpoint"));
    }
    if has_utf16_marker(b"VBA")
        || has_utf16_marker(b"_VBA_PROJECT")
        || has_utf16_marker(b"Macros")
        || find_subslice(&buf, b"AutoOpen").is_some()
        || find_subslice(&buf, b"Document_Open").is_some()
    {
        details.push(String::from("vba_macros"));
        warnings.push(String::from("ole2_vba_macros_detected"));
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("ole2"),
        size_bytes,
        details,
        warnings,
    })
}

fn inspect_memory_dump_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    header: &[u8],
    reader: &mut R,
) -> Option<ForensicTriage> {
    let mut details = Vec::new();
    if header.starts_with(b"PAGEDUMP") {
        details.push(String::from("format=windows_crashdump_32"));
    } else if header.starts_with(b"PAGEDU64") {
        details.push(String::from("format=windows_crashdump_64"));
    } else if header.starts_with(b"MDMP") {
        details.push(String::from("format=windows_minidump"));
        if let Some(streams) = read_le_u32(header, 8) {
            details.push(format!("streams={streams}"));
        }
    } else if header.starts_with(b"EMiL") {
        details.push(String::from("format=linux_lime"));
        if let Some(ver) = read_le_u32(header, 4) {
            details.push(format!("lime_version={ver}"));
        }
    } else if is_elf_core_dump(header) {
        details.push(String::from("format=elf_core_dump"));
        let class = header.get(4).copied().unwrap_or(0);
        if class == 2 {
            details.push(String::from("bits=64"));
        } else if class == 1 {
            details.push(String::from("bits=32"));
        }
    } else {
        let _ = reader;
        return None;
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("memory_dump"),
        size_bytes,
        details,
        warnings: Vec::new(),
    })
}

fn inspect_disk_image_reader<R: Read + Seek>(
    rel_path: &str,
    size_bytes: u64,
    reader: &mut R,
) -> Option<ForensicTriage> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut head = [0u8; 2048];
    let n = read_up_to_slice(reader, &mut head).ok()?;
    let slice = head.get(..n)?;
    let mut details = Vec::new();
    let mut matched = false;

    if slice.starts_with(b"QFI\xfb") {
        matched = true;
        details.push(String::from("container=qcow2"));
        if let Some(ver) = read_be_u32(slice, 4) {
            details.push(format!("qcow2_version={ver}"));
        }
        if let Some(vsize) = read_be_u64(slice, 24) {
            details.push(format!("virtual_bytes={vsize}"));
        }
    } else if slice.starts_with(b"LUKS\xba\xbe") {
        matched = true;
        details.push(String::from("filesystem=luks"));
        if let Some(ver) = read_be_u16(slice, 6) {
            details.push(format!("luks_version={ver}"));
        }
    } else if slice.starts_with(b"hsqs") || slice.starts_with(b"sqsh") {
        matched = true;
        details.push(String::from("filesystem=squashfs"));
    }

    if slice.get(3..11) == Some(b"NTFS    ") {
        matched = true;
        details.push(String::from("filesystem=ntfs"));
    } else if slice.get(54..62) == Some(b"FAT12   ") {
        matched = true;
        details.push(String::from("filesystem=fat12"));
    } else if slice.get(54..62) == Some(b"FAT16   ") {
        matched = true;
        details.push(String::from("filesystem=fat16"));
    } else if slice.get(82..90) == Some(b"FAT32   ") {
        matched = true;
        details.push(String::from("filesystem=fat32"));
    }

    if slice.get(1080..1082) == Some(&[0x53, 0xef]) {
        matched = true;
        details.push(String::from("filesystem=ext2_3_4"));
        if let Some(label_bytes) = slice.get(1144..1160) {
            let label = String::from_utf8_lossy(label_bytes)
                .trim_end_matches('\0')
                .trim()
                .to_owned();
            if !label.is_empty() {
                details.push(format!("volume_label={label}"));
            }
        }
    }

    if slice.get(512..520) == Some(b"EFI PART") {
        matched = true;
        details.push(String::from("partition_table=gpt"));
        if let Some(entries) = read_le_u32(slice, 592) {
            details.push(format!("gpt_entries={entries}"));
        }
    } else if slice.get(510..512) == Some(&[0x55, 0xaa]) {
        let mut part_types = Vec::new();
        for idx in 0..4usize {
            let off = 446usize.saturating_add(idx.saturating_mul(16));
            let boot = slice.get(off).copied().unwrap_or(0xff);
            let ptype = slice.get(off.saturating_add(4)).copied().unwrap_or(0);
            let sectors = read_le_u32(slice, off.saturating_add(12)).unwrap_or(0);
            if (boot == 0x00 || boot == 0x80) && ptype != 0 && sectors > 0 {
                part_types.push(format!("0x{ptype:02x}"));
            }
        }
        if !part_types.is_empty() {
            matched = true;
            details.push(format!("partition_table=mbr({})", part_types.join(",")));
        }
    }

    if size_bytes >= 0x8006 && reader.seek(SeekFrom::Start(0x8001)).is_ok() {
        let mut iso_sig = [0u8; 5];
        if reader.read_exact(&mut iso_sig).is_ok() && &iso_sig == b"CD001" {
            matched = true;
            details.push(String::from("filesystem=iso9660"));
        }
    }

    if !matched {
        return None;
    }

    Some(ForensicTriage {
        path: rel_path.to_owned(),
        kind: String::from("disk_image"),
        size_bytes,
        details,
        warnings: Vec::new(),
    })
}

fn read_up_to_slice<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < dst.len() {
        let Some(slice) = dst.get_mut(total..) else {
            break;
        };
        let n = reader.read(slice)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
    }
    Ok(total)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos.saturating_add(needle.len()) <= haystack.len() {
        if let Some(rest) = haystack.get(pos..)
            && let Some(rel) = find_subslice(rest, needle)
        {
            count = count.saturating_add(1);
            pos = pos.saturating_add(rel).saturating_add(needle.len());
        } else {
            break;
        }
    }
    count
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

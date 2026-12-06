use std::io::Read;

use ctf_core::models::MediaTriage;
use flate2::read::ZlibDecoder;

const MAX_ZTXT_INFLATE_BYTES: usize = 4096;
const MAX_MEDIA_TEXT_ITEMS: usize = 8;
const MAX_LSB_SAMPLE_BYTES: usize = 512;

pub(super) fn is_media_inspectable(rel_path: &str, header: &[u8]) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".bmp")
        || lower.ends_with(".wav")
    {
        return true;
    }
    header.starts_with(b"\x89PNG\r\n\x1a\n")
        || header.starts_with(b"\xff\xd8\xff")
        || (header.starts_with(b"RIFF") && header.get(8..12) == Some(b"WAVE"))
        || (header.starts_with(b"BM")
            && header.len() >= 26
            && header.get(6..10) == Some(&[0, 0, 0, 0]))
}

pub(super) fn inspect_media_bytes(rel_path: &str, bytes: &[u8]) -> Option<MediaTriage> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(inspect_png(rel_path, bytes));
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return Some(inspect_jpeg(rel_path, bytes));
    }
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        return Some(inspect_wav(rel_path, bytes));
    }
    let lower = rel_path.to_ascii_lowercase();
    if bytes.starts_with(b"BM")
        && bytes.len() >= 26
        && (lower.ends_with(".bmp") || bytes.get(6..10) == Some(&[0, 0, 0, 0]))
    {
        return Some(inspect_bmp(rel_path, bytes));
    }
    None
}

fn is_standard_png_chunk(chunk_type: &[u8]) -> bool {
    matches!(
        chunk_type,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"tRNS"
            | b"cHRM"
            | b"gAMA"
            | b"iCCP"
            | b"sBIT"
            | b"sRGB"
            | b"tEXt"
            | b"zTXt"
            | b"iTXt"
            | b"bKGD"
            | b"hIST"
            | b"pHYs"
            | b"sPLT"
            | b"tIME"
            | b"eXIf"
            | b"acTL"
            | b"fcTL"
            | b"fdAT"
    )
}

fn inspect_png(rel_path: &str, bytes: &[u8]) -> MediaTriage {
    let mut width = None;
    let mut height = None;
    let mut details = Vec::new();
    let mut chunk_count = 0usize;
    let mut bad_crc_recorded = 0usize;
    let mut text_recorded = 0usize;
    let mut custom_recorded = 0usize;
    let mut iend_end: Option<usize> = None;
    let mut pos = 8usize;

    while pos < bytes.len() && chunk_count < 4096 {
        let Some(chunk_len) = read_be_u32(bytes, pos) else {
            details.push(String::from("truncated_chunk_header"));
            break;
        };
        let Some(chunk_type) = bytes.get(pos.saturating_add(4)..pos.saturating_add(8)) else {
            details.push(String::from("truncated_chunk_header"));
            break;
        };
        let Some(data_start) = pos.checked_add(8) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(chunk_len as usize) else {
            details.push(String::from("chunk_length_overflow"));
            break;
        };
        let Some(next_pos) = data_end.checked_add(4) else {
            details.push(String::from("chunk_length_overflow"));
            break;
        };
        if next_pos > bytes.len() {
            details.push(String::from("truncated_chunk_data"));
            break;
        }
        chunk_count = chunk_count.saturating_add(1);

        if let (Some(crc_slice), Some(stored_crc)) = (
            bytes.get(pos.saturating_add(4)..data_end),
            read_be_u32(bytes, data_end),
        ) {
            let computed = crc32_ieee(crc_slice);
            if computed != stored_crc && (bad_crc_recorded < 4 || chunk_type == b"IHDR") {
                bad_crc_recorded = bad_crc_recorded.saturating_add(1);
                let ctype = String::from_utf8_lossy(chunk_type);
                details.push(format!(
                    "bad_crc:{ctype}:expected=0x{computed:08x}:got=0x{stored_crc:08x}"
                ));
            }
        }

        if let Some(chunk_data) = bytes.get(data_start..data_end) {
            if chunk_type == b"IHDR" && chunk_data.len() >= 13 {
                width = read_be_u32(chunk_data, 0);
                height = read_be_u32(chunk_data, 4);
                if let Some(&bit_depth) = chunk_data.get(8) {
                    details.push(format!("bit_depth={bit_depth}"));
                }
                if let Some(&color_type) = chunk_data.get(9) {
                    details.push(format!("color_type={color_type}"));
                }
            } else if chunk_type == b"tEXt" && text_recorded < MAX_MEDIA_TEXT_ITEMS {
                if let Some((key, val)) = parse_png_text(chunk_data) {
                    text_recorded = text_recorded.saturating_add(1);
                    details.push(format!("png_tEXt:{key}={val}"));
                }
            } else if chunk_type == b"zTXt" && text_recorded < MAX_MEDIA_TEXT_ITEMS {
                if let Some((key, val)) = parse_png_ztxt(chunk_data) {
                    text_recorded = text_recorded.saturating_add(1);
                    details.push(format!("png_zTXt:{key}={val}"));
                }
            } else if chunk_type == b"iTXt" && text_recorded < MAX_MEDIA_TEXT_ITEMS {
                if let Some((key, val)) = parse_png_itxt(chunk_data) {
                    text_recorded = text_recorded.saturating_add(1);
                    details.push(format!("png_iTXt:{key}={val}"));
                }
            } else if !is_standard_png_chunk(chunk_type) && custom_recorded < 8 {
                custom_recorded = custom_recorded.saturating_add(1);
                let ctype = String::from_utf8_lossy(chunk_type);
                details.push(format!("custom_chunk:{ctype}:{chunk_len}"));
            }
        }

        pos = next_pos;
        if chunk_type == b"IEND" {
            iend_end = Some(next_pos);
            break;
        }
    }

    details.push(format!("chunks={chunk_count}"));
    let trailing_bytes = iend_end
        .map(|end| bytes.len().saturating_sub(end) as u64)
        .unwrap_or(0);
    if trailing_bytes > 0 {
        details.push(format!("trailing_after_iend={trailing_bytes}"));
        if let Some(end) = iend_end
            && let Some(tail) = bytes.get(end..)
            && let Some(magic) = identify_trailing_magic(tail)
        {
            details.push(format!("trailing_magic={magic}"));
        }
    }

    MediaTriage {
        path: rel_path.to_owned(),
        format: String::from("png"),
        width,
        height,
        details,
        trailing_bytes,
    }
}

fn parse_png_text(data: &[u8]) -> Option<(String, String)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let key = sanitize_preview(data.get(..nul)?, 32);
    let val = sanitize_preview(data.get(nul.saturating_add(1)..)?, 96);
    if key.is_empty() && val.is_empty() {
        return None;
    }
    Some((key, val))
}

fn parse_png_ztxt(data: &[u8]) -> Option<(String, String)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let key = sanitize_preview(data.get(..nul)?, 32);
    let comp_method = *data.get(nul.saturating_add(1))?;
    if comp_method != 0 {
        return None;
    }
    let compressed = data.get(nul.saturating_add(2)..)?;
    let inflated = inflate_zlib_bounded(compressed, MAX_ZTXT_INFLATE_BYTES)?;
    let val = sanitize_preview(&inflated, 96);
    Some((key, val))
}

fn parse_png_itxt(data: &[u8]) -> Option<(String, String)> {
    let nul1 = data.iter().position(|&b| b == 0)?;
    let key = sanitize_preview(data.get(..nul1)?, 32);
    let comp_flag = *data.get(nul1.saturating_add(1))?;
    let comp_method = *data.get(nul1.saturating_add(2))?;
    let rest = data.get(nul1.saturating_add(3)..)?;
    let nul2 = rest.iter().position(|&b| b == 0)?;
    let after_lang = rest.get(nul2.saturating_add(1)..)?;
    let nul3 = after_lang.iter().position(|&b| b == 0)?;
    let text_bytes = after_lang.get(nul3.saturating_add(1)..)?;
    let decoded = if comp_flag == 1 && comp_method == 0 {
        inflate_zlib_bounded(text_bytes, MAX_ZTXT_INFLATE_BYTES)?
    } else {
        text_bytes.get(..text_bytes.len().min(MAX_ZTXT_INFLATE_BYTES))?.to_vec()
    };
    let val = sanitize_preview(&decoded, 96);
    Some((key, val))
}

fn inflate_zlib_bounded(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let dec = ZlibDecoder::new(data);
    let mut out = Vec::with_capacity(cap.min(1024));
    dec.take(cap as u64).read_to_end(&mut out).ok()?;
    Some(out)
}

fn inspect_jpeg(rel_path: &str, bytes: &[u8]) -> MediaTriage {
    let mut width = None;
    let mut height = None;
    let mut details = Vec::new();
    let mut eoi_end: Option<usize> = None;
    let mut pos = 2usize;
    let mut steps = 0usize;
    let mut com_count = 0usize;

    while pos < bytes.len() && steps < 4096 {
        steps = steps.saturating_add(1);
        if bytes.get(pos) != Some(&0xff) {
            break;
        }
        while bytes.get(pos) == Some(&0xff) {
            pos = pos.saturating_add(1);
        }
        let Some(&marker) = bytes.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);

        if marker == 0xd9 {
            eoi_end = Some(pos);
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            continue;
        }

        let Some(seg_len) = read_be_u16(bytes, pos) else {
            break;
        };
        if seg_len < 2 {
            break;
        }
        let Some(next_pos) = pos.checked_add(usize::from(seg_len)) else {
            break;
        };
        if next_pos > bytes.len() {
            break;
        }

        if (marker == 0xc0 || marker == 0xc1 || marker == 0xc2) && seg_len >= 7 && width.is_none() {
            height = read_be_u16(bytes, pos.saturating_add(3)).map(u32::from);
            width = read_be_u16(bytes, pos.saturating_add(5)).map(u32::from);
            details.push(String::from(if marker == 0xc2 {
                "progressive"
            } else {
                "baseline"
            }));
        } else if marker == 0xfe
            && com_count < 4
            && let Some(payload) = bytes.get(pos.saturating_add(2)..next_pos)
        {
            let preview = sanitize_preview(payload, 96);
            if !preview.is_empty() {
                com_count = com_count.saturating_add(1);
                details.push(format!("jpeg_com={preview}"));
            }
        } else if marker == 0xe1
            && let Some(payload) = bytes.get(pos.saturating_add(2)..next_pos)
            && let Some(tiff) = payload.strip_prefix(b"Exif\0\0")
        {
            inspect_exif_tiff(tiff, &mut details);
        }

        pos = next_pos;

        if marker == 0xda {
            while pos < bytes.len() {
                if bytes.get(pos) == Some(&0xff) {
                    let mut next_idx = pos.saturating_add(1);
                    while bytes.get(next_idx) == Some(&0xff) {
                        next_idx = next_idx.saturating_add(1);
                    }
                    let Some(&code) = bytes.get(next_idx) else {
                        pos = bytes.len();
                        break;
                    };
                    if code == 0x00 || (0xd0..=0xd7).contains(&code) {
                        pos = next_idx.saturating_add(1);
                        continue;
                    }
                    pos = next_idx.saturating_sub(1);
                    break;
                }
                pos = pos.saturating_add(1);
            }
        }
    }

    if eoi_end.is_none() {
        eoi_end = bytes
            .windows(2)
            .rposition(|w| w == [0xff, 0xd9])
            .map(|idx| idx.saturating_add(2));
    }

    let trailing_bytes = eoi_end
        .map(|end| bytes.len().saturating_sub(end) as u64)
        .unwrap_or(0);
    if trailing_bytes > 0 {
        details.push(format!("trailing_after_eoi={trailing_bytes}"));
        if let Some(end) = eoi_end
            && let Some(tail) = bytes.get(end..)
            && let Some(magic) = identify_trailing_magic(tail)
        {
            details.push(format!("trailing_magic={magic}"));
        }
    }

    MediaTriage {
        path: rel_path.to_owned(),
        format: String::from("jpeg"),
        width,
        height,
        details,
        trailing_bytes,
    }
}

fn inspect_exif_tiff(tiff: &[u8], details: &mut Vec<String>) {
    if tiff.len() < 8 {
        return;
    }
    let le = match tiff.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        if le {
            read_le_u16(tiff, off)
        } else {
            read_be_u16(tiff, off)
        }
    };
    let read_u32 = |off: usize| -> Option<u32> {
        if le {
            read_le_u32(tiff, off)
        } else {
            read_be_u32(tiff, off)
        }
    };
    if read_u16(2) != Some(42) {
        return;
    }
    let Some(ifd0_off) = read_u32(4).map(|v| v as usize) else {
        return;
    };
    let Some(entry_count) = read_u16(ifd0_off) else {
        return;
    };
    details.push(format!("exif_ifd0_entries={entry_count}"));
    let limit = usize::from(entry_count).min(128);
    let mut recorded = 0usize;

    for idx in 0..limit {
        let base = ifd0_off
            .saturating_add(2)
            .saturating_add(idx.saturating_mul(12));
        let Some(tag) = read_u16(base) else {
            break;
        };
        let Some(dtype) = read_u16(base.saturating_add(2)) else {
            break;
        };
        let Some(count) = read_u32(base.saturating_add(4)) else {
            break;
        };
        if tag == 0x8825 {
            details.push(String::from("exif_gps_present"));
            continue;
        }
        let tag_label = match tag {
            0x010e => Some("ImageDescription"),
            0x010f => Some("Make"),
            0x0110 => Some("Model"),
            0x0131 => Some("Software"),
            0x013b => Some("Artist"),
            0x8298 => Some("Copyright"),
            _ => None,
        };
        if let Some(label) = tag_label
            && dtype == 2
            && count > 0
            && count <= 256
            && recorded < 6
        {
            let slice = if count <= 4 {
                tiff.get(base.saturating_add(8)..base.saturating_add(8).saturating_add(count as usize))
            } else if let Some(val_off) = read_u32(base.saturating_add(8)).map(|v| v as usize) {
                tiff.get(val_off..val_off.saturating_add(count as usize))
            } else {
                None
            };
            if let Some(raw) = slice {
                let text = sanitize_preview(raw, 80);
                if !text.is_empty() {
                    recorded = recorded.saturating_add(1);
                    details.push(format!("exif:{label}={text}"));
                }
            }
        }
    }
}

fn inspect_bmp(rel_path: &str, bytes: &[u8]) -> MediaTriage {
    let declared_size = read_le_u32(bytes, 2).unwrap_or(0);
    let pixel_offset = read_le_u32(bytes, 10).unwrap_or(0);
    let dib_size = read_le_u32(bytes, 14).unwrap_or(0);
    let mut width = None;
    let mut height = None;
    let mut bpp_val = None;
    let mut details = Vec::new();

    if dib_size >= 40 {
        width = read_le_i32(bytes, 18).map(i32::unsigned_abs);
        height = read_le_i32(bytes, 22).map(i32::unsigned_abs);
        if let Some(bpp) = read_le_u16(bytes, 28) {
            bpp_val = Some(bpp);
            details.push(format!("bpp={bpp}"));
        }
    } else if dib_size == 12 {
        width = read_le_u16(bytes, 18).map(u32::from);
        height = read_le_u16(bytes, 20).map(u32::from);
        if let Some(bpp) = read_le_u16(bytes, 24) {
            bpp_val = Some(bpp);
            details.push(format!("bpp={bpp}"));
        }
    }

    let header_end = 14u32.saturating_add(dib_size);
    if dib_size >= 40 && bpp_val.is_some_and(|b| b >= 16) && pixel_offset > header_end {
        let gap = pixel_offset.saturating_sub(header_end);
        details.push(format!("bmp_header_gap={gap}"));
    }

    let pixel_start = pixel_offset as usize;
    if pixel_start >= 26
        && pixel_start < bytes.len()
        && let Some(pixel_slice) = bytes.get(pixel_start..)
        && detect_lsb_ascii_hint(pixel_slice, 1)
    {
        details.push(String::from("lsb_ascii_hint"));
    }

    let trailing_bytes = if declared_size >= 26 && u64::from(declared_size) < bytes.len() as u64 {
        (bytes.len() as u64).saturating_sub(u64::from(declared_size))
    } else {
        0
    };
    if trailing_bytes > 0 {
        details.push(format!("trailing_after_bmp={trailing_bytes}"));
        if let Some(tail) = bytes.get(declared_size as usize..)
            && let Some(magic) = identify_trailing_magic(tail)
        {
            details.push(format!("trailing_magic={magic}"));
        }
    }

    MediaTriage {
        path: rel_path.to_owned(),
        format: String::from("bmp"),
        width,
        height,
        details,
        trailing_bytes,
    }
}

fn inspect_wav(rel_path: &str, bytes: &[u8]) -> MediaTriage {
    let riff_size = read_le_u32(bytes, 4).unwrap_or(0);
    let mut details = Vec::new();
    let mut pos = 12usize;
    let mut chunks = 0usize;
    let mut bits_per_sample: u16 = 8;
    let mut data_slice: Option<&[u8]> = None;

    while pos.saturating_add(8) <= bytes.len() && chunks < 256 {
        chunks = chunks.saturating_add(1);
        let Some(chunk_id) = bytes.get(pos..pos.saturating_add(4)) else {
            break;
        };
        let Some(chunk_size) = read_le_u32(bytes, pos.saturating_add(4)) else {
            break;
        };
        let Some(data_start) = pos.checked_add(8) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(chunk_size as usize) else {
            break;
        };
        if chunk_id == b"fmt "
            && data_end <= bytes.len()
            && let Some(fmt_bytes) = bytes.get(data_start..data_end)
            && fmt_bytes.len() >= 16
        {
            if let Some(channels) = read_le_u16(fmt_bytes, 2) {
                details.push(format!("channels={channels}"));
            }
            if let Some(sample_rate) = read_le_u32(fmt_bytes, 4) {
                details.push(format!("sample_rate={sample_rate}"));
            }
            if let Some(bps) = read_le_u16(fmt_bytes, 14) {
                bits_per_sample = bps;
                details.push(format!("bits_per_sample={bps}"));
            }
        } else if chunk_id == b"data" {
            details.push(format!("data_bytes={chunk_size}"));
            let avail_end = data_end.min(bytes.len());
            if data_start < avail_end {
                data_slice = bytes.get(data_start..avail_end);
            }
        } else if chunk_id == b"LIST"
            && data_end <= bytes.len()
            && let Some(list_bytes) = bytes.get(data_start..data_end)
            && list_bytes.starts_with(b"INFO")
        {
            parse_wav_list_info(list_bytes.get(4..).unwrap_or(&[]), &mut details);
        }

        let pad = usize::from(!chunk_size.is_multiple_of(2));
        let Some(next_pos) = data_end.checked_add(pad) else {
            break;
        };
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    if let Some(pcm) = data_slice {
        let stride = if bits_per_sample == 16 { 2 } else { 1 };
        if detect_lsb_ascii_hint(pcm, stride) {
            details.push(String::from("lsb_ascii_hint"));
        }
    }

    let expected_end = 8u64.saturating_add(u64::from(riff_size));
    let trailing_bytes = if riff_size >= 4 && expected_end < bytes.len() as u64 {
        (bytes.len() as u64).saturating_sub(expected_end)
    } else {
        0
    };
    if trailing_bytes > 0 {
        details.push(format!("trailing_after_wav={trailing_bytes}"));
        if let Some(tail) = bytes.get(expected_end as usize..)
            && let Some(magic) = identify_trailing_magic(tail)
        {
            details.push(format!("trailing_magic={magic}"));
        }
    }

    MediaTriage {
        path: rel_path.to_owned(),
        format: String::from("wav"),
        width: None,
        height: None,
        details,
        trailing_bytes,
    }
}

fn parse_wav_list_info(info_bytes: &[u8], details: &mut Vec<String>) {
    let mut pos = 0usize;
    let mut items = 0usize;
    while pos.saturating_add(8) <= info_bytes.len() && items < 8 {
        let Some(tag_bytes) = info_bytes.get(pos..pos.saturating_add(4)) else {
            break;
        };
        let Some(len) = read_le_u32(info_bytes, pos.saturating_add(4)) else {
            break;
        };
        let start = pos.saturating_add(8);
        let Some(end) = start.checked_add(len as usize) else {
            break;
        };
        if end > info_bytes.len() {
            break;
        }
        let tag = sanitize_preview(tag_bytes, 8);
        let val = sanitize_preview(info_bytes.get(start..end).unwrap_or(&[]), 80);
        if !tag.is_empty() && !val.is_empty() {
            items = items.saturating_add(1);
            details.push(format!("wav_info:{tag}={val}"));
        }
        let pad = usize::from(!len.is_multiple_of(2));
        pos = end.saturating_add(pad);
    }
}

fn detect_lsb_ascii_hint(data: &[u8], byte_stride: usize) -> bool {
    let stride = byte_stride.max(1);
    let sample_cap = MAX_LSB_SAMPLE_BYTES.saturating_mul(stride);
    let bounded = data.get(..data.len().min(sample_cap)).unwrap_or(data);
    let sample_count = bounded.len() / stride;
    if sample_count < 128 {
        return false;
    }

    for msb_first in [true, false] {
        let mut extracted = Vec::with_capacity(sample_count / 8);
        let mut acc = 0u8;
        let mut bit_idx = 0u8;
        for idx in 0..sample_count {
            let Some(&b) = bounded.get(idx.saturating_mul(stride)) else {
                break;
            };
            let bit = b & 1;
            if msb_first {
                acc = (acc << 1) | bit;
            } else {
                acc |= bit << bit_idx;
            }
            bit_idx = bit_idx.saturating_add(1);
            if bit_idx == 8 {
                extracted.push(acc);
                acc = 0;
                bit_idx = 0;
            }
        }
        if has_ascii_lsb_signal(&extracted) {
            return true;
        }
    }
    false
}

fn has_ascii_lsb_signal(bytes: &[u8]) -> bool {
    let mut run = 0usize;
    let mut max_run = 0usize;
    let mut letters = 0usize;
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            run = run.saturating_add(1);
            if b.is_ascii_alphabetic() {
                letters = letters.saturating_add(1);
            }
            if run > max_run {
                max_run = run;
            }
        } else {
            run = 0;
        }
    }
    max_run >= 16 && letters >= 8
}

fn identify_trailing_magic(tail: &[u8]) -> Option<&'static str> {
    if tail.is_empty() {
        return None;
    }
    if tail.starts_with(b"PK\x03\x04") || tail.starts_with(b"PK\x05\x06") {
        return Some("zip");
    }
    if tail.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("png");
    }
    if tail.starts_with(b"\xff\xd8\xff") {
        return Some("jpeg");
    }
    if tail.starts_with(b"\x7fELF") {
        return Some("elf");
    }
    if tail.starts_with(b"%PDF-") {
        return Some("pdf");
    }
    if tail.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some("7z");
    }
    if tail.starts_with(b"Rar!\x1a\x07") {
        return Some("rar");
    }
    if tail.starts_with(b"\x1f\x8b") {
        return Some("gzip");
    }
    if tail.starts_with(b"SQLite format 3\0") {
        return Some("sqlite");
    }
    if tail.starts_with(b"BM") && tail.len() >= 26 && tail.get(6..10) == Some(&[0, 0, 0, 0]) {
        return Some("bmp");
    }
    let sample = tail.get(..tail.len().min(64)).unwrap_or(tail);
    if sample.len() >= 4
        && sample
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
    {
        return Some("ascii_text");
    }
    infer::get(tail).map(|kind| kind.extension())
}

fn sanitize_preview(raw: &[u8], max_chars: usize) -> String {
    let trimmed = raw
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let text = String::from_utf8_lossy(&trimmed);
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() >= max_chars {
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        } else if matches!(ch, '\n' | '\r' | '\t') {
            out.push(' ');
        }
    }
    out.trim().to_owned()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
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

fn read_le_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

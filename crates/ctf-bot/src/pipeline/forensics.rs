use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::strategy::ToolchainInventory;

use super::{
    Stage0Finding, is_noise_or_secret_rel, is_web_asset_rel, remaining_ms, resolve_tool,
    run_tool_bounded,
};

const SQLITE_IMMUTABLE_SCRIPT: &str = r##"
import json, os, sqlite3, struct, sys

path = sys.argv[1]
if not os.path.isfile(path):
    sys.exit(0)
with open(path, "rb") as fh:
    hdr = fh.read(100)
if not hdr.startswith(b"SQLite format 3\x00") or len(hdr) < 100:
    sys.exit(0)
page_size = struct.unpack(">H", hdr[16:18])[0]
if page_size == 1:
    page_size = 65536
journal_mode = "wal" if hdr[18] == 2 else "rollback"
page_count = struct.unpack(">I", hdr[28:32])[0]
freelist_pages = struct.unpack(">I", hdr[36:40])[0]
sidecars = []
for suf in ("-wal", "-journal"):
    sp = path + suf
    if os.path.isfile(sp) and os.path.getsize(sp) > 0:
        sidecars.append(f"{suf}:{os.path.getsize(sp)}B")
uri = "file:" + path.replace("%", "%25").replace("?", "%3f").replace("#", "%23") + "?mode=ro&immutable=1"
tables = []
try:
    conn = sqlite3.connect(uri, uri=True)
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 12")
    for (tname,) in cur.fetchall():
        safe = tname.replace('"', '""')
        try:
            cnt = cur.execute(f'SELECT COUNT(*) FROM "{safe}"').fetchone()[0]
            tables.append(f"{tname}({cnt})")
        except Exception:
            tables.append(tname)
    conn.close()
except Exception:
    pass
print(json.dumps({
    "page_size": page_size,
    "journal_mode": journal_mode,
    "pages": page_count,
    "freelist_pages": freelist_pages,
    "sidecars": sidecars,
    "tables": tables,
}))
"##;

pub(super) fn run_forensics_stage0(
    challenge_dir: &Path,
    literal_files: &[String],
    toolchain: &ToolchainInventory,
    budget_ms: u64,
) -> Vec<Stage0Finding> {
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut findings = Vec::new();
    let mut inspected = 0usize;

    for rel in literal_files {
        if inspected >= 6 || remaining_ms(deadline) < 150 {
            break;
        }
        if is_noise_or_secret_rel(rel) {
            continue;
        }
        let low = rel.replace('\\', "/").to_ascii_lowercase();
        let full = challenge_dir.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }

        if low.ends_with(".pcap") || low.ends_with(".pcapng") || low.ends_with(".cap") {
            inspected = inspected.saturating_add(1);
            inspect_pcap_stage0(rel, &full, challenge_dir, toolchain, deadline, &mut findings);
        } else if !is_web_asset_rel(&low)
            && (low.ends_with(".png")
                || low.ends_with(".jpg")
                || low.ends_with(".jpeg")
                || low.ends_with(".bmp")
                || low.ends_with(".gif")
                || low.ends_with(".webp"))
        {
            inspected = inspected.saturating_add(1);
            inspect_image_stage0(
                rel,
                &low,
                &full,
                challenge_dir,
                toolchain,
                deadline,
                &mut findings,
            );
        } else if low.ends_with(".db") || low.ends_with(".sqlite") || low.ends_with(".sqlite3") {
            inspected = inspected.saturating_add(1);
            inspect_sqlite_stage0(rel, &full, challenge_dir, toolchain, deadline, &mut findings);
        } else if low.ends_with(".pdf") {
            inspected = inspected.saturating_add(1);
            inspect_pdf_stage0(rel, &full, challenge_dir, toolchain, deadline, &mut findings);
        } else if low.ends_with(".doc")
            || low.ends_with(".xls")
            || low.ends_with(".ppt")
            || low.ends_with(".docm")
            || low.ends_with(".xlsm")
        {
            inspected = inspected.saturating_add(1);
            inspect_ole_stage0(rel, &full, challenge_dir, toolchain, deadline, &mut findings);
        }
    }

    findings
}

fn inspect_pcap_stage0(
    rel: &str,
    full: &Path,
    cwd: &Path,
    toolchain: &ToolchainInventory,
    deadline: Instant,
    findings: &mut Vec<Stage0Finding>,
) {
    let full_str = full.to_string_lossy().into_owned();
    let mut parts: Vec<String> = Vec::new();
    let mut is_usb = false;

    if let Some(capinfos) = resolve_tool(toolchain, "capinfos") {
        let cap_budget = remaining_ms(deadline).min(350);
        if let Some(out) = run_tool_bounded(
            &capinfos,
            &[
                String::from("-c"),
                String::from("-d"),
                String::from("-E"),
                String::from("-u"),
                full_str.clone(),
            ],
            cwd,
            &[],
            cap_budget,
            8 * 1024,
        ) && !out.timed_out
            && out.exit_code == 0
        {
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("Number of packets:")
                    || trimmed.starts_with("File encapsulation:")
                    || trimmed.starts_with("Capture duration:")
                {
                    let compact = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
                    if compact.to_ascii_lowercase().contains("usb") {
                        is_usb = true;
                    }
                    parts.push(compact);
                }
            }
        }
    }

    if let Some(tshark) = resolve_tool(toolchain, "tshark") {
        let phs_budget = remaining_ms(deadline).min(650);
        if let Some(out) = run_tool_bounded(
            &tshark,
            &[
                String::from("-n"),
                String::from("-q"),
                String::from("-r"),
                full_str.clone(),
                String::from("-z"),
                String::from("io,phs"),
            ],
            cwd,
            &[],
            phs_budget,
            16 * 1024,
        ) && !out.timed_out
            && out.exit_code == 0
        {
            let mut protos: Vec<String> = Vec::new();
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if let Some((proto, rest)) = trimmed.split_once("frames:") {
                    let pname = proto.trim();
                    let frames = rest.split_whitespace().next().unwrap_or("");
                    if !pname.is_empty() && !frames.is_empty() {
                        if pname.to_ascii_lowercase().contains("usb") {
                            is_usb = true;
                        }
                        if protos.len() < 8 {
                            protos.push(format!("{pname}({frames})"));
                        }
                    }
                }
            }
            if !protos.is_empty() {
                parts.push(format!("protocols=[{}]", protos.join(", ")));
            }
        }

        if is_usb && remaining_ms(deadline) >= 200 {
            let usb_budget = remaining_ms(deadline).min(450);
            if let Some(out) = run_tool_bounded(
                &tshark,
                &[
                    String::from("-n"),
                    String::from("-r"),
                    full_str,
                    String::from("-Y"),
                    String::from("usb.capdata || usbhid.data"),
                    String::from("-T"),
                    String::from("fields"),
                    String::from("-e"),
                    String::from("usb.capdata"),
                    String::from("-e"),
                    String::from("usbhid.data"),
                ],
                cwd,
                &[],
                usb_budget,
                32 * 1024,
            ) && !out.timed_out
                && out.exit_code == 0
            {
                let hid_frames = out.stdout.lines().filter(|l| !l.trim().is_empty()).count();
                if hid_frames > 0 {
                    parts.push(format!("usb_hid_frames={hid_frames}"));
                }
            }
        }
    }

    if !parts.is_empty() {
        findings.push(Stage0Finding {
            domain: String::from("forensics"),
            kind: String::from("pcap_summary"),
            summary: format!("PCAP `{rel}`: {}", parts.join(" | ")),
            artifact: Some(rel.to_owned()),
            verified: true,
        });
    }
}

fn inspect_image_stage0(
    rel: &str,
    low: &str,
    full: &Path,
    cwd: &Path,
    toolchain: &ToolchainInventory,
    deadline: Instant,
    findings: &mut Vec<Stage0Finding>,
) {
    let full_str = full.to_string_lossy().into_owned();
    if low.ends_with(".png")
        && let Some(pngcheck) = resolve_tool(toolchain, "pngcheck")
    {
        let budget = remaining_ms(deadline).min(300);
        if let Some(out) = run_tool_bounded(
            &pngcheck,
            &[String::from("-v"), full_str.clone()],
            cwd,
            &[],
            budget,
            16 * 1024,
        ) && !out.timed_out
            && matches!(out.exit_code, 0 | 2)
        {
            let mut highlights: Vec<String> = Vec::new();
            for line in out.stdout.lines().chain(out.stderr.lines()) {
                let t = line.trim();
                let tl = t.to_ascii_lowercase();
                if tl.contains("ihdr")
                    || tl.contains("crc")
                    || tl.contains("additional data")
                    || tl.contains("error")
                    || tl.contains("warning")
                    || tl.contains("text")
                    || tl.contains("ztxt")
                    || tl.contains("itxt")
                {
                    let clean = t.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !clean.is_empty() && highlights.len() < 4 {
                        highlights.push(clean);
                    }
                }
            }
            if !highlights.is_empty() {
                findings.push(Stage0Finding {
                    domain: String::from("forensics"),
                    kind: String::from("pngcheck"),
                    summary: format!(
                        "PNG `{rel}` (rc={}): {}",
                        out.exit_code,
                        highlights.join(" ; ")
                    ),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
            }
        }
    }

    if remaining_ms(deadline) >= 150
        && let Some(zbarimg) = resolve_tool(toolchain, "zbarimg")
    {
        let budget = remaining_ms(deadline).min(350);
        if let Some(out) = run_tool_bounded(
            &zbarimg,
            &[String::from("-q"), String::from("--raw"), full_str],
            cwd,
            &[],
            budget,
            8 * 1024,
        ) && !out.timed_out
            && out.exit_code == 0
        {
            let decoded = out.stdout.trim();
            if !decoded.is_empty() {
                let preview: String = decoded.chars().take(120).collect();
                findings.push(Stage0Finding {
                    domain: String::from("forensics"),
                    kind: String::from("zbar_barcode"),
                    summary: format!(
                        "Barcode/QR decoded in `{rel}` ({} chars): {preview}",
                        decoded.chars().count()
                    ),
                    artifact: Some(rel.to_owned()),
                    verified: true,
                });
            }
        }
    }
}

fn inspect_sqlite_stage0(
    rel: &str,
    full: &Path,
    cwd: &Path,
    toolchain: &ToolchainInventory,
    deadline: Instant,
    findings: &mut Vec<Stage0Finding>,
) {
    let Some(py) = resolve_tool(toolchain, "python3") else {
        return;
    };
    let budget = remaining_ms(deadline).min(350);
    let args = vec![
        String::from("-c"),
        String::from(SQLITE_IMMUTABLE_SCRIPT),
        full.to_string_lossy().into_owned(),
    ];
    let Some(out) = run_tool_bounded(&py, &args, cwd, &[], budget, 8 * 1024) else {
        return;
    };
    if out.timed_out || out.exit_code != 0 || out.stdout.trim().is_empty() {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(out.stdout.trim()) else {
        return;
    };
    let mode = v.get("journal_mode").and_then(Value::as_str).unwrap_or("?");
    let pages = v.get("pages").and_then(Value::as_u64).unwrap_or(0);
    let freelist = v
        .get("freelist_pages")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tables: Vec<&str> = v
        .get("tables")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let sidecars: Vec<&str> = v
        .get("sidecars")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut parts = vec![format!(
        "mode={mode} pages={pages} freelist={freelist}"
    )];
    if !sidecars.is_empty() {
        parts.push(format!("sidecars=[{}]", sidecars.join(",")));
    }
    if !tables.is_empty() {
        parts.push(format!("tables=[{}]", tables.join(", ")));
    }
    findings.push(Stage0Finding {
        domain: String::from("forensics"),
        kind: String::from("sqlite_immutable"),
        summary: format!("SQLite `{rel}` (immutable ro): {}", parts.join(" | ")),
        artifact: Some(rel.to_owned()),
        verified: true,
    });
}

fn inspect_pdf_stage0(
    rel: &str,
    full: &Path,
    cwd: &Path,
    toolchain: &ToolchainInventory,
    deadline: Instant,
    findings: &mut Vec<Stage0Finding>,
) {
    let Some(pdfinfo) = resolve_tool(toolchain, "pdfinfo") else {
        return;
    };
    let budget = remaining_ms(deadline).min(300);
    let Some(out) = run_tool_bounded(
        &pdfinfo,
        &[full.to_string_lossy().into_owned()],
        cwd,
        &[],
        budget,
        8 * 1024,
    ) else {
        return;
    };
    if out.timed_out || out.exit_code != 0 {
        return;
    }
    let mut parts = Vec::new();
    for line in out.stdout.lines() {
        let t = line.trim();
        if t.starts_with("Pages:")
            || t.starts_with("Encrypted:")
            || t.starts_with("Author:")
            || t.starts_with("Title:")
            || t.starts_with("JavaScript:")
        {
            parts.push(t.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    if !parts.is_empty() {
        findings.push(Stage0Finding {
            domain: String::from("forensics"),
            kind: String::from("pdfinfo"),
            summary: format!("PDF `{rel}`: {}", parts.join(" | ")),
            artifact: Some(rel.to_owned()),
            verified: true,
        });
    }
}

fn inspect_ole_stage0(
    rel: &str,
    full: &Path,
    cwd: &Path,
    toolchain: &ToolchainInventory,
    deadline: Instant,
    findings: &mut Vec<Stage0Finding>,
) {
    let Some(oleid) = resolve_tool(toolchain, "oleid") else {
        return;
    };
    let budget = remaining_ms(deadline).min(350);
    let Some(out) = run_tool_bounded(
        &oleid,
        &[full.to_string_lossy().into_owned()],
        cwd,
        &[],
        budget,
        8 * 1024,
    ) else {
        return;
    };
    if out.timed_out || out.exit_code != 0 {
        return;
    }
    let mut hits = Vec::new();
    for line in out.stdout.lines() {
        let low = line.to_ascii_lowercase();
        if (low.contains("vba") || low.contains("macro") || low.contains("encrypted") || low.contains("external"))
            && (low.contains("yes") || low.contains("true") || low.contains("high") || low.contains("medium"))
        {
            hits.push(line.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    if !hits.is_empty() {
        findings.push(Stage0Finding {
            domain: String::from("forensics"),
            kind: String::from("oleid"),
            summary: format!("Office `{rel}`: {}", hits.join(" ; ")),
            artifact: Some(rel.to_owned()),
            verified: true,
        });
    }
}

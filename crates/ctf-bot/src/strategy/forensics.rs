use std::sync::OnceLock;

use regex::Regex;

use crate::guard::LoopGuardConfig;

use super::toolchain::ToolchainInventory;
use super::{
    CategoryPolicy, CategoryPreAnalysis, CategoryStrategy, CategoryVerifierHints, PreAnalysisInput,
    build_search_corpus, contains_any_ascii_word, current_observed_files_lower,
    has_live_target_endpoint, push_unique, read_bounded_text_files,
};

const FORENSICS_BINS: &[&str] = &[
    "python3",
    "file",
    "strings",
    "tshark",
    "binwalk",
    "exiftool",
    "steghide",
    "zsteg",
    "sqlite3",
    "vol",
    "fls",
    "icat",
    "mmls",
    "foremost",
    "pdfinfo",
    "pdftotext",
    "qpdf",
    "pdfimages",
    "capinfos",
    "editcap",
    "tcpdump",
    "unzip",
    "7z",
    "unrar",
    "zstd",
    "sox",
    "ffmpeg",
    "tesseract",
    "git",
];
const FORENSICS_PY: &[&str] = &[
    "scapy",
    "pillow",
    "numpy",
    "pycryptodome",
    "opencv",
    "pypdf",
    "pymupdf",
    "python-evtx",
    "python-docx",
    "openpyxl",
    "exifread",
    "mutagen",
    "soundfile",
    "qrcode",
];

struct ForensicsRegexes {
    stream_sig: Option<Regex>,
    meta_sig: Option<Regex>,
    timeline_sig: Option<Regex>,
    carve_sig: Option<Regex>,
    usb_dns_sig: Option<Regex>,
    signal_sig: Option<Regex>,
    disk_mem_sig: Option<Regex>,
}

fn forensics_regexes() -> &'static ForensicsRegexes {
    static RE: OnceLock<ForensicsRegexes> = OnceLock::new();
    RE.get_or_init(|| ForensicsRegexes {
        stream_sig: Regex::new(
            r"(?i)\b(tcp\s+stream\s+\d+|reassembled\s+\d+\s+bytes|pcap\s+extracted|http\s+object\s+extracted)\b",
        )
        .ok(),
        meta_sig: Regex::new(
            r"(?i)\b(trailing\s+bytes\s+after\s+(?:iend|eoi|eocd)|lsb\s+decoded|exif\s+comment|embedded\s+(?:zip|gzip|zlib|png|sqlite))\b",
        )
        .ok(),
        timeline_sig: Regex::new(
            r"(?i)\b(sqlite\s+rows\s+recovered|deleted\s+file\s+recovered|log\s+anomal(?:y|ies)\s+found)\b",
        )
        .ok(),
        carve_sig: Regex::new(
            r"(?i)\b(carve[_\s]?map\s+(?:ok|verified)|span_reassembly\s+(?:ok|verified)|png\s+crc32\s+(?:ok|verified)|trailing\s+gap\s*=\s*0)\b",
        )
        .ok(),
        usb_dns_sig: Regex::new(
            r"(?i)\b(usb\s+(?:hid|keystrokes?)\s+decoded|dns\s+(?:exfil|tunnel|labels?)\s+decoded|icmp\s+payload\s+decoded)\b",
        )
        .ok(),
        signal_sig: Regex::new(
            r"(?i)\b(dtmf\s+decoded|morse\s+decoded|spectrogram\s+decoded|sstv\s+decoded|audio\s+lsb\s+decoded|fsk\s+demodulated)\b",
        )
        .ok(),
        disk_mem_sig: Regex::new(
            r"(?i)\b(volatility\s+(?:ok|recovered)|evtx\s+parsed|registry\s+hive\s+parsed|inode\s+\d+\s+recovered|wal\s+frames?\s+recovered)\b",
        )
        .ok(),
    })
}

pub struct ForensicsStrategy;

impl CategoryStrategy for ForensicsStrategy {
    fn category(&self) -> &'static str {
        "forensics"
    }

    fn policy(&self) -> CategoryPolicy {
        CategoryPolicy {
            loop_guard: LoopGuardConfig {
                l1_window: 16,
                l1_warn_threshold: 4,
                l1_break_threshold: 6,
                l2_window: 18,
                l2_skeleton_repeat_threshold: 5,
                monologue_threshold: 3,
                l3_failure_repeat_threshold: 2,
                l3_window: 12,
                ..LoopGuardConfig::default()
            },
            stall_token_multiplier_pct: 90,
            escalation_ladder: vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("claude-sonnet-5-5-high"),
                String::from("claude-opus-5-5-high"),
                String::from("gemini-4-carbon-high"),
                String::from("gemini-4-neon-high"),
            ],
            snapshot_max_bytes: 32 * 1024,
        }
    }

    fn pre_analyze(
        &self,
        input: &PreAnalysisInput<'_>,
        toolchain: &ToolchainInventory,
    ) -> CategoryPreAnalysis {
        let text_files =
            read_bounded_text_files(input.challenge_dir, input.literal_files, 8, 24 * 1024);
        let corpus = build_search_corpus(input, &text_files);
        let lower = corpus.to_ascii_lowercase();

        let mut sub_archetypes = Vec::new();
        let mut static_facts = Vec::new();
        let mut complexity_checks = Vec::new();

        let observed_files = current_observed_files_lower(input.literal_files);
        let ext_matches = |exts: &[&str]| -> bool {
            observed_files
                .iter()
                .any(|low| exts.iter().any(|ext| low.ends_with(ext)))
        };
        let mime_matches = |needles: &[&str]| -> bool {
            input.triage.is_some_and(|t| {
                t.detected_mime_types.iter().any(|m| {
                    let ml = m.to_ascii_lowercase();
                    needles.iter().any(|n| ml.contains(n))
                })
            })
        };
        let forensic_kind_matches = |needles: &[&str]| -> bool {
            input.triage.is_some_and(|t| {
                t.forensics.iter().any(|f| {
                    let kl = f.kind.to_ascii_lowercase();
                    let dl = f.details.join(" ").to_ascii_lowercase();
                    needles.iter().any(|n| kl.contains(n) || dl.contains(n))
                })
            })
        };

        let has_pcap = ext_matches(&[".pcap", ".pcapng", ".cap"])
            || lower.contains("wireshark")
            || mime_matches(&["pcap"])
            || forensic_kind_matches(&["pcap"]);
        let has_image = ext_matches(&[".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tiff", ".webp"])
            || mime_matches(&["image/"])
            || input.triage.is_some_and(|t| {
                t.media.iter().any(|m| {
                    matches!(
                        m.format.to_ascii_uppercase().as_str(),
                        "PNG" | "JPEG" | "JPG" | "GIF" | "BMP" | "WEBP" | "TIFF"
                    )
                })
            });
        let has_audio = ext_matches(&[".wav", ".mp3", ".flac", ".ogg"])
            || mime_matches(&["audio/"])
            || input.triage.is_some_and(|t| {
                t.media.iter().any(|m| {
                    matches!(
                        m.format.to_ascii_uppercase().as_str(),
                        "WAV" | "FLAC" | "OGG" | "MP3"
                    )
                })
            });
        let has_mem_disk = ext_matches(&[
            ".raw", ".mem", ".dmp", ".vmem", ".img", ".iso", ".dd", ".e01", ".evtx", ".hiv", ".pf",
            ".lnk", ".vmdk", ".qcow2",
        ]) || lower.contains("volatility")
            || forensic_kind_matches(&[
                "evtx", "registry", "hive", "memory", "vmem", "disk", "ntfs", "ext4", "fat",
            ]);
        let has_db = ext_matches(&[".db", ".sqlite", ".sqlite3"])
            || mime_matches(&["sqlite"])
            || forensic_kind_matches(&["sqlite"]);
        let has_archive = ext_matches(&[
            ".zip", ".tar", ".gz", ".xz", ".bz2", ".7z", ".rar", ".pdf", ".docx", ".xlsx", ".pptx",
            ".doc", ".xls", ".zst",
        ]) || input.triage.is_some_and(|t| !t.archives.is_empty())
            || mime_matches(&["zip", "pdf", "tar", "gzip", "7z", "rar", "officedocument"]);
        let has_git_vcs = observed_files.iter().any(|f| {
            f.contains("/.git/")
                || f.starts_with(".git/")
                || f.ends_with("/.git")
                || f == ".git"
                || f.ends_with(".pack")
                || f.ends_with(".bundle")
        }) || forensic_kind_matches(&["git"])
            || (contains_any_ascii_word(&lower, &["git", "reflog"])
                && (lower.contains("commit")
                    || lower.contains("branch")
                    || lower.contains("stash")
                    || lower.contains("dangling")
                    || lower.contains(".git")
                    || lower.contains("git log")
                    || lower.contains("git fsck")));
        let has_usb_hid = lower.contains("usb.capdata")
            || lower.contains("usbhid")
            || lower.contains("hid.data")
            || lower.contains("usb hid")
            || lower.contains("keystroke")
            || lower.contains("scancode")
            || lower.contains("leftover capture data")
            || forensic_kind_matches(&["usb_hid", "usbhid", "hid"]);
        let has_windows_artifacts = ext_matches(&[
            ".evtx", ".hiv", ".pf", ".lnk", ".reg", ".mft", ".usnjrnl",
        ]) || lower.contains("ntuser.dat")
            || lower.contains("amcache")
            || lower.contains("shimcache")
            || lower.contains("prefetch")
            || lower.contains("$mft")
            || (lower.contains("powershell") && lower.contains("event"))
            || forensic_kind_matches(&["evtx", "registry", "hive", "lnk", "prefetch", "mft"]);
        let has_logs = ext_matches(&[".log", ".csv", ".json", ".jsonl", ".txt"]);

        if has_pcap {
            push_unique(&mut sub_archetypes, String::from("network_pcap"));
            push_unique(
                &mut static_facts,
                String::from("Network capture detected: prioritize protocol summary, TCP/HTTP/DNS/USB streams, and TLS/keylog checks."),
            );
        }
        if has_usb_hid {
            push_unique(&mut sub_archetypes, String::from("usb_hid_capture"));
            push_unique(
                &mut static_facts,
                String::from(
                    "USB HID capture detected: extract `usbhid.data`/`usb.capdata` via `tshark -T fields`, distinguish keyboard (8-byte modifier+keycode) vs mouse (relative dx/dy/buttons), and decode deterministically in Python.",
                ),
            );
        }
        if has_image {
            push_unique(&mut sub_archetypes, String::from("image_container_stego"));
            push_unique(
                &mut static_facts,
                String::from("Image artifact detected: check chunks/EXIF/trailing data after IEND/EOI, palette/alpha/LSB bit-planes, and dimensions."),
            );
        }
        if has_audio {
            push_unique(&mut sub_archetypes, String::from("audio_stego_signal"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Audio artifact detected: inspect metadata/channels/LSB, spectrogram/FFT via numpy/soundfile/sox, and DTMF/Morse/FSK modulation.",
                ),
            );
        }
        if has_mem_disk {
            push_unique(&mut sub_archetypes, String::from("memory_or_disk_image"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Memory/disk image detected: use Volatility 3 (vol) for memory dumps or Sleuth Kit (mmls/fls/icat) / Python parsers for disk/registry/EVTX artifacts.",
                ),
            );
        }
        if has_windows_artifacts {
            push_unique(&mut sub_archetypes, String::from("windows_artifact_triage"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Windows artifact forensics detected: parse EVTX logs (`python-evtx`), registry hives (SAM/SYSTEM/NTUSER.DAT), LNK/Prefetch/$MFT timelines, and PowerShell ScriptBlock (EID 4104) events cleanly in Python.",
                ),
            );
        }
        if has_db {
            push_unique(&mut sub_archetypes, String::from("sqlite_database"));
            push_unique(
                &mut static_facts,
                String::from(
                    "SQLite database detected: inspect schema, all tables, WAL/journal frames, and unallocated freelist pages.",
                ),
            );
        }
        if has_git_vcs {
            push_unique(&mut sub_archetypes, String::from("git_vcs_forensics"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Git/VCS forensics detected: inspect full commit graph (`git log --all --stat -p`), reflogs, stashes, tags, and unreachable/dangling objects (`git fsck --full`, `git cat-file -p`).",
                ),
            );
        }
        if has_archive {
            push_unique(&mut sub_archetypes, String::from("archive_or_document"));
            push_unique(
                &mut static_facts,
                String::from(
                    "Archive/document artifact detected: inspect PDF incremental objects/streams (qpdf/pdfinfo/pypdf), Office XML zip members (python-docx/openpyxl), or archive CRC/comments.",
                ),
            );
        }
        if let Some(triage) = input.triage {
            for media in &triage.media {
                let has_bad_crc = media
                    .details
                    .iter()
                    .any(|d| d.to_ascii_lowercase().contains("bad_crc"));
                if media.trailing_bytes > 0 || has_bad_crc {
                    push_unique(
                        &mut static_facts,
                        format!(
                            "Media `{}` anomaly flagged in triage: inspect trailing bytes and corrupted chunk CRCs directly in Python.",
                            media.path
                        ),
                    );
                }
            }
            for arch in &triage.archives {
                if arch.encrypted_count > 0
                    || arch.trailing_bytes_after_eocd > 0
                    || !arch.header_anomalies.is_empty()
                {
                    push_unique(
                        &mut static_facts,
                        format!(
                            "Archive `{}` anomaly flagged in triage: check fake-encryption GP flags, trailing bytes after EOCD, and tiny-entry CRC32 inversion (`checksum_preimage`).",
                            arch.path
                        ),
                    );
                }
            }
            for f in &triage.forensics {
                if !f.warnings.is_empty() {
                    push_unique(
                        &mut static_facts,
                        format!(
                            "Forensic artifact `{}` ({}) has triage warnings: inspect headers/truncation boundaries in Python before assuming clean parsing.",
                            f.path, f.kind
                        ),
                    );
                }
            }
        }
        if has_logs && sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("log_timeline"));
        }
        if sub_archetypes.is_empty() {
            push_unique(&mut sub_archetypes, String::from("artifact_carving"));
        }

        if let Some(triage) = input.triage
            && triage.total_bytes >= 10 * 1024 * 1024
        {
            push_unique(
                &mut complexity_checks,
                format!(
                    "Large artifact corpus ({:.1} MiB): stream/slice files in bounded chunks instead of loading full hex dumps into stdout.",
                    triage.total_bytes as f64 / (1024.0 * 1024.0)
                ),
            );
        }
        push_unique(
            &mut complexity_checks,
            String::from("Batch all header/signature/metadata checks into ONE compact Python pass; never dump raw binary blobs to stdout."),
        );

        let recommended_tracks = if has_pcap {
            vec![
                String::from("Track A (Protocol Hierarchy & Flow Reassembly): summarize protocols (`tshark`/`scapy`), reassemble TCP/HTTP/DNS/USB-HID/ICMP streams cleanly, and verify stream continuity via `span_reassembly` (`stream_reassembly`)."),
                String::from("Track B (Payload Carving & Keylog Decryption): extract transferred objects, TLS keylogs, DNS/ICMP exfil labels, or USB keystroke scancodes in one bounded Python pass."),
                String::from("Track C (Out-of-Order & Timing Forensics): inspect retransmits, TCP seq gaps, covert timing/TTL fields, and layered encodings."),
                String::from("Track D (Direct-From-Artifact Solver): ensure solve.py reads raw PCAP artifacts directly from CTF_CHALLENGE_DIR with zero runtime scratch/stages file dependencies."),
            ]
        } else if has_mem_disk || has_db {
            vec![
                String::from("Track A (Memory/Disk/SQLite Structural Recovery): run Volatility 3 (`vol`), Sleuth Kit (`mmls`/`fls`/`icat`), or SQLite schema + WAL/journal/freelist parsers in one bounded pass."),
                String::from("Track B (Timeline & Deleted Artifact Extraction): correlate EVTX/registry/inode/SQLite unallocated pages and verify carved spans via `span_reassembly` (`carve_map`)."),
                String::from("Track C (Credential & Payload Decoding): decode extracted tokens, compressed streams, or XOR/base64 payloads deterministically."),
                String::from("Track D (Direct-From-Artifact Solver): ensure solve.py extracts dynamically from CTF_CHALLENGE_DIR with zero runtime scratch/stages file dependencies."),
            ]
        } else if has_image || has_audio {
            vec![
                String::from("Track A (Container, Chunk & Trailer Carving): inspect PNG/JPEG chunks, CRC32 integrity, EXIF/metadata, and trailing bytes after IEND/EOI; verify spans via `span_reassembly` (`carve_map`)."),
                String::from("Track B (Bit-Plane, Channel & Signal Extraction): inspect RGB/alpha LSB planes, palette indices, audio spectrogram/FFT, DTMF/Morse/FSK modulation, and `tesseract` OCR if text renders visually."),
                String::from("Track C (Corrupted Header & Dimension Repair): check IHDR width/height against IDAT length and CRC32 (`checksum_preimage`)."),
                String::from("Track D (Direct-From-Artifact Solver): ensure solve.py reads raw media directly from CTF_CHALLENGE_DIR with zero runtime scratch/stages file dependencies."),
            ]
        } else {
            vec![
                String::from("Track A (Container, Header & Embedded Carving): inspect exact magic headers, trailer bytes (IEND/EOI/EOCD), embedded signatures (ZIP/GZIP/SQLite/PNG), chunks, and EXIF/archive metadata in one Python script."),
                String::from("Track B (Stream, Protocol & Payload Reconstruction): reassemble flows, parse document/PDF/Office XML objects or log timelines, and decode layered encodings (base64/hex/zlib/XOR)."),
                String::from("Track C (Deleted & Anomaly Forensics): check slack space, corrupted headers/CRCs, hidden archive entries, and out-of-order timestamps."),
                String::from("Track D (Direct-From-Artifact Solver): ensure solve.py reads raw artifacts directly from CTF_CHALLENGE_DIR without temporary extracted files."),
            ]
        };

        let recon_checklist = vec![
            String::from("Run ONE compact Python pass over challenge_dir: file sizes, magic headers vs extensions, container end markers, and embedded signature byte offsets."),
            String::from("Enumerate high-signal protocol streams (PCAP), image chunks/bit-planes, archive members, or log/SQLite anomalies."),
            String::from("Confirm exact byte offsets and deterministic extraction pipeline within budget without dumping binary stdout."),
        ];

        let (available_tools, missing_tools) = toolchain.partition_tools(FORENSICS_BINS, FORENSICS_PY);
        let planner_guidance = String::from(
            "Forensics planning priority: separate container/header/carving analysis (Slot 1) from protocol-stream/stego/timeline reconstruction (Slot 2). Keep all inspection scripts single-pass and output-bounded.",
        );
        let prefer_escalate = has_pcap
            || has_usb_hid
            || has_image
            || has_audio
            || has_mem_disk
            || has_windows_artifacts
            || has_db
            || has_git_vcs
            || has_archive;

        CategoryPreAnalysis {
            category: String::from("forensics"),
            sub_archetypes,
            static_facts,
            recommended_tracks,
            complexity_checks,
            recon_checklist,
            available_tools,
            missing_tools,
            planner_guidance,
            verifier_hints: CategoryVerifierHints {
                allow_network_execution: has_live_target_endpoint(input),
                prefer_escalate_verify: prefer_escalate,
                prefer_compose_canary: false,
                recommended_timeout_secs: Some(420),
            },
            ..CategoryPreAnalysis::default()
        }
    }

    fn extract_progress_signals(&self, text: &str) -> Vec<(String, String)> {
        let re = forensics_regexes();
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if re.stream_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("stream_reconstructed"), trimmed.chars().take(120).collect()));
            }
            if re.meta_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("metadata_extracted"), trimmed.chars().take(120).collect()));
            }
            if re.timeline_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((String::from("timeline_correlated"), trimmed.chars().take(120).collect()));
            }
            if re.carve_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("carve_map_verified"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.usb_dns_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("usb_dns_decoded"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re.signal_sig.as_ref().is_some_and(|r| r.is_match(trimmed)) {
                out.push((
                    String::from("signal_extracted"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if re
                .disk_mem_sig
                .as_ref()
                .is_some_and(|r| r.is_match(trimmed))
            {
                out.push((
                    String::from("disk_mem_recovered"),
                    trimmed.chars().take(120).collect(),
                ));
            }
            if out.len() >= 8 {
                break;
            }
        }
        out
    }
}

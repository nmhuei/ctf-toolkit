use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, JsonSchema)]
#[serde(transparent)]
#[schemars(transparent)]
pub struct ChallengeId(pub String);

impl ChallengeId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for ChallengeId {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for ChallengeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for ChallengeId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ChallengeId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<u64> for ChallengeId {
    fn from(value: u64) -> Self {
        Self(value.to_string())
    }
}

impl From<u32> for ChallengeId {
    fn from(value: u32) -> Self {
        Self(value.to_string())
    }
}

impl From<i64> for ChallengeId {
    fn from(value: i64) -> Self {
        Self(value.to_string())
    }
}

impl From<i32> for ChallengeId {
    fn from(value: i32) -> Self {
        Self(value.to_string())
    }
}

impl<'de> Deserialize<'de> for ChallengeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ChallengeIdVisitor;

        impl serde::de::Visitor<'_> for ChallengeIdVisitor {
            type Value = ChallengeId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string or integer challenge identifier")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value.to_string()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value.to_string()))
            }

            fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value.to_string()))
            }

            fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ChallengeId(value.to_string()))
            }
        }

        deserializer.deserialize_any(ChallengeIdVisitor)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SolveState {
    #[default]
    Unsolved,
    SolvedByTeam,
    SolvedByMe,
}

impl SolveState {
    pub const fn is_solved(self) -> bool {
        !matches!(self, Self::Unsolved)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FlagState {
    #[default]
    None,
    FoundUnverified,
    Hoarded,
    SubmittedWrong,
    SubmittedCorrect,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContainerStatus {
    #[default]
    Unknown,
    Stopped,
    Starting,
    Running,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ContainerInfo {
    pub status: ContainerStatus,
    pub endpoint: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub remaining_secs: Option<i64>,
    pub renew_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AttachmentRef {
    pub name: String,
    pub url: String,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Challenge {
    pub id: ChallengeId,
    pub name: String,
    pub category: String,
    pub canonical_category: String,
    pub points: u32,
    pub solves_count: Option<u32>,
    pub description: String,
    pub connection_info: Option<String>,
    pub author: Option<String>,
    pub tags: Vec<String>,
    pub hints: Vec<String>,
    pub files: Vec<AttachmentRef>,
    pub solve_state: SolveState,
    pub flag_state: FlagState,
    pub container: Option<ContainerInfo>,
    pub local_dir: Option<String>,
    pub raw_json: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EventWindow {
    pub start_utc: Option<i64>,
    pub end_utc: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PlatformCapabilities {
    pub dynamic_container: bool,
    pub scoreboard: bool,
    pub rules_via_api: bool,
    pub notices: bool,
    pub register: bool,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    #[default]
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PlatformInfo {
    pub platform_key: String,
    pub display_name: String,
    pub base_url: String,
    pub confidence: Confidence,
    pub capabilities: PlatformCapabilities,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Correct,
    AlreadySolved,
    Incorrect,
    RateLimited,
    EventNotStarted,
    EventPaused,
    EventClosed,
    AuthFailed,
    CheatDetected,
    ChallengeNotFound,
    #[default]
    Unknown,
}

impl Verdict {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Correct | Self::AlreadySolved)
    }

    pub const fn is_contest_blocker(self) -> bool {
        matches!(
            self,
            Self::EventNotStarted
                | Self::EventPaused
                | Self::EventClosed
                | Self::AuthFailed
                | Self::CheatDetected
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Correct => "correct",
            Self::AlreadySolved => "already_solved",
            Self::Incorrect => "incorrect",
            Self::RateLimited => "rate_limited",
            Self::EventNotStarted => "event_not_started",
            Self::EventPaused => "event_paused",
            Self::EventClosed => "event_closed",
            Self::AuthFailed => "auth_failed",
            Self::CheatDetected => "cheat_detected",
            Self::ChallengeNotFound => "challenge_not_found",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SubmitResult {
    pub verdict: Verdict,
    pub message: String,
    pub retry_after_secs: Option<u64>,
    pub http_status: u16,
    pub csrf_expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ScoreboardEntry {
    pub rank: u32,
    pub team_id: Option<String>,
    pub team_name: String,
    pub score: u64,
    pub solves: Option<u32>,
    pub is_me: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NoticeItem {
    pub id: String,
    pub title: String,
    pub content: String,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FlagProgress {
    pub solved: u16,
    pub total: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SolveAttribution {
    pub by_me: bool,
    pub by_team: bool,
    pub solver_names: Vec<String>,
    pub first_blood: bool,
    pub solved_at_unix: Option<i64>,
    pub progress: Option<FlagProgress>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RelroLevel {
    None,
    Partial,
    Full,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ElfMitigations {
    pub nx: Option<bool>,
    pub pie: Option<bool>,
    pub relro: RelroLevel,
    pub canary: Option<bool>,
    pub stripped: Option<bool>,
    pub build_id: Option<String>,
    pub interpreter: Option<String>,
    pub glibc_hint: Option<String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    Wasm,
    Archive,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BinaryTriage {
    pub path: String,
    pub format: BinaryFormat,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub size_bytes: u64,
    pub blake3: Option<String>,
    pub mitigations: Option<ElfMitigations>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub interesting_strings: Vec<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub rwx_segments: bool,
    #[serde(default)]
    pub fortify: Option<bool>,
    #[serde(default)]
    pub needed_libs: Vec<String>,
    #[serde(default)]
    pub user_symbols: Vec<String>,
    #[serde(default)]
    pub detected_crates: Vec<String>,
    #[serde(default)]
    pub libc_offsets: Vec<String>,
    #[serde(default)]
    pub seccomp_bpf_detected: bool,
    #[serde(default)]
    pub embedded_tables: Vec<String>,
    #[serde(default)]
    pub entry_point: Option<u64>,
    #[serde(default)]
    pub load_segments: Vec<String>,
    #[serde(default)]
    pub statically_linked: bool,
    #[serde(default)]
    pub static_calls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ContainerTriage {
    pub has_dockerfile: bool,
    pub has_compose: bool,
    pub base_images: Vec<String>,
    pub exposed_ports: Vec<u16>,
    pub services: Vec<String>,
    pub env_keys: Vec<String>,
    #[serde(default)]
    pub runtime_base_image: Option<String>,
    #[serde(default)]
    pub inferred_libc: Option<String>,
    #[serde(default)]
    pub host_libc: Option<String>,
    #[serde(default)]
    pub runtime_libc_mismatch: bool,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub links: Vec<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub extra_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WebTriage {
    pub frameworks: Vec<String>,
    pub languages: Vec<String>,
    pub routes: Vec<String>,
    pub endpoints: Vec<String>,
    pub interesting_files: Vec<String>,
    #[serde(default)]
    pub security_headers: Vec<String>,
    #[serde(default)]
    pub cookie_flags: Vec<String>,
    #[serde(default)]
    pub bot_constraints: Vec<String>,
    #[serde(default)]
    pub dom_sinks: Vec<String>,
    #[serde(default)]
    pub cdn_origins: Vec<String>,
    #[serde(default)]
    pub runtime_env_hints: Vec<String>,
    #[serde(default)]
    pub tls_config: Option<String>,
    #[serde(default)]
    pub dns_config: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ArchiveEntryMeta {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub crc32_hex: String,
    pub encrypted: bool,
    pub compression: String,
    pub crc32_invertible_hint: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ArchiveTriage {
    pub path: String,
    pub kind: String,
    pub entry_count: usize,
    pub encrypted_count: usize,
    pub trailing_bytes_after_eocd: u64,
    pub header_anomalies: Vec<String>,
    pub entries: Vec<ArchiveEntryMeta>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MediaTriage {
    pub path: String,
    pub format: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub details: Vec<String>,
    pub trailing_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CryptoTriage {
    pub primitives: Vec<String>,
    pub libraries: Vec<String>,
    pub parameters_detected: Vec<String>,
    pub sage_or_math_files: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ForensicTriage {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub details: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MlTriage {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub unsafe_pickle: bool,
    #[serde(default)]
    pub suspicious_callables: Vec<String>,
    #[serde(default)]
    pub details: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BlockchainTriage {
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub contracts: Vec<String>,
    #[serde(default)]
    pub pragma_versions: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub selectors: Vec<String>,
    #[serde(default)]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TriageReport {
    pub challenge_id: Option<ChallengeId>,
    pub schema_version: u32,
    pub generated_at_unix: i64,
    pub file_count: u32,
    pub total_bytes: u64,
    pub detected_mime_types: Vec<String>,
    pub binaries: Vec<BinaryTriage>,
    pub container: Option<ContainerTriage>,
    pub web: Option<WebTriage>,
    pub crypto: Option<CryptoTriage>,
    #[serde(default)]
    pub archives: Vec<ArchiveTriage>,
    #[serde(default)]
    pub media: Vec<MediaTriage>,
    #[serde(default)]
    pub forensics: Vec<ForensicTriage>,
    #[serde(default)]
    pub ml: Vec<MlTriage>,
    #[serde(default)]
    pub blockchain: Option<BlockchainTriage>,
    pub signals: Vec<String>,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_id_deserializes_int_and_string() -> Result<(), serde_json::Error> {
        let from_int: ChallengeId = serde_json::from_str("42")?;
        let from_neg: ChallengeId = serde_json::from_str("-7")?;
        let from_str: ChallengeId = serde_json::from_str("\"chall-uuid-99\"")?;
        assert_eq!(from_int, ChallengeId::from(42u32));
        assert_eq!(from_neg, ChallengeId::from(-7i32));
        assert_eq!(from_str.as_str(), "chall-uuid-99");
        assert_eq!(serde_json::to_string(&from_int)?, "\"42\"");
        Ok(())
    }

    #[test]
    fn challenge_and_triage_roundtrip_json() -> Result<(), serde_json::Error> {
        let challenge = Challenge {
            id: ChallengeId::from(101u64),
            name: String::from("Baby Heap"),
            category: String::from("Pwn / Baby"),
            canonical_category: String::from("pwn"),
            points: 500,
            solves_count: Some(3),
            description: String::from("Heap exploitation"),
            connection_info: Some(String::from("nc pwn.ctf.local 1337")),
            author: Some(String::from("alice")),
            tags: vec![String::from("heap"), String::from("glibc")],
            hints: vec![String::from("check tcache")],
            files: vec![AttachmentRef {
                name: String::from("chall.tar.gz"),
                url: String::from("https://ctf.local/files/chall.tar.gz"),
                size_bytes: Some(4096),
            }],
            solve_state: SolveState::Unsolved,
            flag_state: FlagState::Hoarded,
            container: Some(ContainerInfo {
                status: ContainerStatus::Running,
                endpoint: Some(String::from("10.0.0.5:1337")),
                expires_at_unix: Some(1_700_000_000),
                remaining_secs: Some(600),
                renew_count: 1,
            }),
            local_dir: Some(String::from("pwn/Baby_Heap")),
            raw_json: None,
        };

        let json = serde_json::to_string(&challenge)?;
        let back: Challenge = serde_json::from_str(&json)?;
        assert_eq!(challenge, back);

        let report = TriageReport {
            challenge_id: Some(ChallengeId::from("101")),
            schema_version: 1,
            generated_at_unix: 1_700_000_123,
            file_count: 2,
            total_bytes: 8192,
            detected_mime_types: vec![String::from("application/x-executable")],
            binaries: vec![BinaryTriage {
                path: String::from("chall"),
                format: BinaryFormat::Elf,
                arch: String::from("x86_64"),
                bits: 64,
                endian: String::from("little"),
                size_bytes: 8192,
                blake3: Some(String::from("deadbeef")),
                mitigations: Some(ElfMitigations {
                    nx: Some(true),
                    pie: Some(true),
                    relro: RelroLevel::Full,
                    canary: Some(true),
                    stripped: Some(false),
                    build_id: Some(String::from("abcd")),
                    interpreter: Some(String::from("/lib64/ld-linux-x86-64.so.2")),
                    glibc_hint: Some(String::from("2.39")),
                }),
                imports: vec![String::from("malloc"), String::from("free")],
                exports: vec![String::from("main")],
                interesting_strings: vec![String::from("/bin/sh")],
                ..BinaryTriage::default()
            }],
            container: Some(ContainerTriage {
                has_dockerfile: true,
                has_compose: true,
                base_images: vec![String::from("ubuntu:24.04")],
                exposed_ports: vec![1337],
                services: vec![String::from("pwn")],
                env_keys: vec![String::from("FLAG")],
                ..ContainerTriage::default()
            }),
            web: None,
            crypto: None,
            signals: vec![String::from("elf_x86_64")],
            warnings: Vec::new(),
            truncated: false,
            ..TriageReport::default()
        };

        let rjson = serde_json::to_string(&report)?;
        let rback: TriageReport = serde_json::from_str(&rjson)?;
        assert_eq!(report, rback);
        Ok(())
    }

    #[test]
    fn verdict_classification_helpers() {
        assert!(Verdict::Correct.is_accepted());
        assert!(Verdict::AlreadySolved.is_accepted());
        assert!(!Verdict::Incorrect.is_accepted());
        assert!(Verdict::EventClosed.is_contest_blocker());
        assert!(Verdict::CheatDetected.is_contest_blocker());
        assert!(!Verdict::RateLimited.is_contest_blocker());
    }

    #[test]
    fn json_schemas_generate_cleanly() -> Result<(), serde_json::Error> {
        let chall_schema = schemars::schema_for!(Challenge);
        let triage_schema = schemars::schema_for!(TriageReport);
        let submit_schema = schemars::schema_for!(SubmitResult);
        assert!(serde_json::to_string(&chall_schema)?.contains("Challenge"));
        assert!(serde_json::to_string(&triage_schema)?.contains("TriageReport"));
        assert!(serde_json::to_string(&submit_schema)?.contains("SubmitResult"));
        Ok(())
    }
}

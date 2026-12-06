use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use ctf_core::error::CtfResult;
use ctf_net::client::CtfHttpClient;
use ctf_net::origin::OriginKey;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::cloud::{DropboxProvider, GDriveProvider, MediafireProvider};
use super::mega::MegaProvider;
use crate::range::{CachedArtifactMeta, DownloadedArtifact, RangeDownloadEngine};

pub const MAX_INTERSTITIAL_HTML_BYTES: usize = 512 * 1024;
pub const MAX_FOLDER_FILES: usize = 64;

const KNOWN_FILE_EXTENSIONS: &[&str] = &[
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".7z", ".rar", ".zst", ".tzst",
    ".zstd", ".lz4", ".bin", ".elf", ".exe", ".dll", ".so", ".dylib", ".wasm", ".apk", ".ipa",
    ".jar", ".war", ".aar", ".whl", ".egg", ".epub", ".nupkg", ".vsix", ".xpi", ".dex", ".pyc",
    ".class", ".py", ".c", ".cpp", ".h", ".hpp", ".rs", ".go", ".java", ".js", ".ts", ".php",
    ".rb", ".sh", ".sage", ".sol", ".vy", ".move", ".cairo", ".yul", ".abi", ".evm", ".pcap",
    ".pcapng", ".cap", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg", ".webp", ".tif",
    ".tiff", ".ico", ".txt", ".log", ".md", ".json", ".xml", ".yaml", ".yml", ".toml", ".csv",
    ".iso", ".img", ".vmdk", ".ova", ".qcow2", ".vdi", ".vhd", ".vhdx", ".dd", ".squashfs",
    ".luks", ".ext2", ".ext4", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt",
    ".pptx", ".pptm", ".odt", ".ods", ".odp", ".wav", ".mp3", ".flac", ".ogg", ".m4a", ".mp4",
    ".avi", ".mkv", ".mov", ".webm", ".raw", ".dmp", ".mem", ".vmem", ".lime", ".core", ".enc",
    ".key", ".pem", ".crt", ".pub", ".der", ".p12", ".pfx", ".jks", ".kdbx", ".ovpn", ".db",
    ".sqlite", ".sqlite3", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".npy", ".npz",
    ".keras", ".safetensors", ".gguf", ".onnx", ".ipynb",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScope {
    PlatformOriginOnly,
    AnonymousIsolated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSpec {
    pub key: String,
    pub display_name: String,
    pub domains: Vec<String>,
    pub auth_scope: AuthScope,
    pub supports_folders: bool,
    pub requires_external_tool: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlClassification {
    pub provider_key: String,
    pub link_type: String,
    pub auth_scope: AuthScope,
    pub is_downloadable: bool,
}

pub fn is_known_file_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    KNOWN_FILE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

pub fn host_matches_domain(host: &str, domain: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let d = domain.trim().to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    h == d || h.ends_with(&format!(".{d}"))
}

#[derive(Debug, Clone)]
pub struct DownloaderRegistry {
    providers: BTreeMap<String, ProviderSpec>,
}

impl Default for DownloaderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloaderRegistry {
    pub fn new() -> Self {
        let mut registry = Self {
            providers: BTreeMap::new(),
        };
        registry.register(ProviderSpec {
            key: String::from("gdrive"),
            display_name: String::from("Google Drive"),
            domains: vec![
                String::from("drive.google.com"),
                String::from("docs.google.com"),
                String::from("drive.usercontent.google.com"),
            ],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: true,
            requires_external_tool: false,
        });
        registry.register(ProviderSpec {
            key: String::from("mediafire"),
            display_name: String::from("MediaFire"),
            domains: vec![String::from("mediafire.com")],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: true,
            requires_external_tool: false,
        });
        registry.register(ProviderSpec {
            key: String::from("dropbox"),
            display_name: String::from("Dropbox"),
            domains: vec![
                String::from("dropbox.com"),
                String::from("dl.dropboxusercontent.com"),
            ],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: true,
            requires_external_tool: false,
        });
        registry.register(ProviderSpec {
            key: String::from("mega"),
            display_name: String::from("MEGA"),
            domains: vec![String::from("mega.nz"), String::from("mega.co.nz")],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: true,
            requires_external_tool: true,
        });
        registry.register(ProviderSpec {
            key: String::from("discord"),
            display_name: String::from("Discord CDN"),
            domains: vec![
                String::from("cdn.discordapp.com"),
                String::from("media.discordapp.net"),
            ],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: false,
            requires_external_tool: false,
        });
        registry.register(ProviderSpec {
            key: String::from("github"),
            display_name: String::from("GitHub / GitLab"),
            domains: vec![
                String::from("github.com"),
                String::from("raw.githubusercontent.com"),
                String::from("gitlab.com"),
            ],
            auth_scope: AuthScope::AnonymousIsolated,
            supports_folders: false,
            requires_external_tool: false,
        });
        registry
    }

    pub fn register(&mut self, spec: ProviderSpec) {
        self.providers.insert(spec.key.clone(), spec);
    }

    pub fn get(&self, key: &str) -> Option<&ProviderSpec> {
        self.providers.get(key)
    }

    pub fn list(&self) -> Vec<&ProviderSpec> {
        self.providers.values().collect()
    }

    pub fn classify_url(&self, url: &Url) -> UrlClassification {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let path_lower = url.path().to_ascii_lowercase();

        for key in ["gdrive", "mediafire", "dropbox", "mega", "discord"] {
            if let Some(spec) = self.providers.get(key)
                && spec.domains.iter().any(|d| host_matches_domain(&host, d))
            {
                return UrlClassification {
                    provider_key: spec.key.clone(),
                    link_type: spec.key.clone(),
                    auth_scope: spec.auth_scope,
                    is_downloadable: true,
                };
            }
        }

        if host_matches_domain(&host, "github.com") {
            let dl = path_lower.contains("/releases/download/") || path_lower.contains("/raw/");
            return UrlClassification {
                provider_key: String::from("github"),
                link_type: String::from("github"),
                auth_scope: AuthScope::AnonymousIsolated,
                is_downloadable: dl,
            };
        }

        if host_matches_domain(&host, "raw.githubusercontent.com")
            || (host_matches_domain(&host, "gitlab.com")
                && (path_lower.contains("/-/raw/")
                    || path_lower.contains("/uploads/")
                    || is_known_file_extension(&path_lower)))
        {
            return UrlClassification {
                provider_key: String::from("github"),
                link_type: String::from("github"),
                auth_scope: AuthScope::AnonymousIsolated,
                is_downloadable: true,
            };
        }

        for spec in self.providers.values() {
            if matches!(
                spec.key.as_str(),
                "gdrive" | "mediafire" | "dropbox" | "mega" | "discord" | "github"
            ) {
                continue;
            }
            if spec.domains.iter().any(|d| host_matches_domain(&host, d)) {
                return UrlClassification {
                    provider_key: spec.key.clone(),
                    link_type: spec.key.clone(),
                    auth_scope: spec.auth_scope,
                    is_downloadable: true,
                };
            }
        }

        if is_known_file_extension(&path_lower) {
            return UrlClassification {
                provider_key: String::from("direct_file"),
                link_type: String::from("direct_file"),
                auth_scope: AuthScope::PlatformOriginOnly,
                is_downloadable: true,
            };
        }

        UrlClassification {
            provider_key: String::from("generic_url"),
            link_type: String::from("generic_url"),
            auth_scope: AuthScope::PlatformOriginOnly,
            is_downloadable: false,
        }
    }

    pub async fn download_url(
        &self,
        client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        dest_dir: &Path,
        filename_override: Option<&str>,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        self.download_url_cached(
            client,
            engine,
            url,
            dest_dir,
            DownloadUrlOptions {
                filename_override,
                cached: None,
            },
            cancel,
        )
        .await
    }

    pub async fn download_url_cached(
        &self,
        client: &CtfHttpClient,
        engine: &RangeDownloadEngine,
        url: &Url,
        dest_dir: &Path,
        options: DownloadUrlOptions<'_>,
        cancel: &CancellationToken,
    ) -> CtfResult<Vec<DownloadedArtifact>> {
        let cls = self.classify_url(url);
        let filename_override = options.filename_override;
        let cached = options.cached;
        let target = DownloadTarget {
            dest_dir,
            filename_override,
            cached,
            cancel,
        };
        match cls.provider_key.as_str() {
            "gdrive" => {
                let anon = client.anonymous_client()?;
                GDriveProvider::download_with_target(&anon, engine, url, &target).await
            }
            "mediafire" => {
                let anon = client.anonymous_client()?;
                MediafireProvider::download_with_target(&anon, engine, url, &target).await
            }
            "dropbox" => {
                let anon = client.anonymous_client()?;
                DropboxProvider::download_with_target(&anon, engine, url, &target).await
            }
            "mega" => {
                MegaProvider::download_with_limit(
                    url,
                    dest_dir,
                    engine.config().max_file_size_bytes,
                    cancel,
                )
                .await
            }
            _ if cls.auth_scope == AuthScope::AnonymousIsolated => {
                let anon = client.anonymous_client()?;
                let art = engine
                    .download_to_dir(&anon, url, dest_dir, filename_override, cached, cancel)
                    .await?;
                Ok(vec![art])
            }
            _ => {
                if should_use_authenticated_client(client, url) {
                    let art = engine
                        .download_to_dir(client, url, dest_dir, filename_override, cached, cancel)
                        .await?;
                    Ok(vec![art])
                } else {
                    let anon = client.anonymous_client()?;
                    let art = engine
                        .download_to_dir(&anon, url, dest_dir, filename_override, cached, cancel)
                        .await?;
                    Ok(vec![art])
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DownloadUrlOptions<'a> {
    pub filename_override: Option<&'a str>,
    pub cached: Option<&'a CachedArtifactMeta>,
}

pub(super) struct DownloadTarget<'a> {
    pub(super) dest_dir: &'a Path,
    pub(super) filename_override: Option<&'a str>,
    pub(super) cached: Option<&'a CachedArtifactMeta>,
    pub(super) cancel: &'a CancellationToken,
}

pub(super) fn should_use_authenticated_client(client: &CtfHttpClient, url: &Url) -> bool {
    let Some(cred_origin) = client.credential_origin() else {
        return false;
    };
    matches!(OriginKey::from_url(url), Ok(target_origin) if target_origin == cred_origin)
}

pub(super) fn cap_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

pub(super) fn compile_regex(
    slot: &'static OnceLock<Option<Regex>>,
    pattern: &str,
) -> Option<&'static Regex> {
    slot.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

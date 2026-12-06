mod classify;
mod cloud;
mod mega;
#[cfg(test)]
mod tests;

pub use classify::{
    AuthScope, DownloadUrlOptions, DownloaderRegistry, MAX_FOLDER_FILES,
    MAX_INTERSTITIAL_HTML_BYTES, ProviderSpec, UrlClassification, host_matches_domain,
    is_known_file_extension,
};
pub use cloud::{DropboxProvider, GDriveProvider, MediafireProvider};
pub use mega::{
    MegaProvider, MegaTool, MegaToolKind, collect_isolated_downloads,
    collect_isolated_downloads_with_limit,
};

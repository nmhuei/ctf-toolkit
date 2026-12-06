mod finish;
mod hygiene;
mod runner;
mod service;
#[cfg(test)]
mod tests;

pub use hygiene::{
    branch_name, parse_porcelain_v2_z, redact_git_url_credentials, scan_large_files,
    validate_branch_name, validate_remote_name, validate_remote_url,
};
pub use runner::GitCliRunner;

use crate::repo::pack::{PackConfig, PackOutcome};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_BASE_BRANCH: &str = "main";
pub const DEFAULT_REMOTE: &str = "origin";
pub const BRANCH_PREFIX: &str = "ctf/";
pub const GIT_META_REL: &str = ".ctf/git.toml";
pub const DEFAULT_LARGE_FILE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_LOCAL_TIMEOUT: Duration = Duration::from_secs(30);

pub const DEFAULT_GITIGNORE: &str = concat!(
    "**/.ctf/workspace.db*\n",
    "**/.ctf/config.toml\n",
    "**/.ctf/watch_state.json\n",
    "**/.ctf/locks/\n",
    "**/.ctf/gates/\n",
    "**/.ctf/watch.lock\n",
    "**/.ctf/solver/\n",
    "**/.ctf/logs/\n",
    "**/.ctf/cache/\n",
    "**/.ctf-bot/\n",
    "**/.agents/\n",
    "/tmp/\n",
    "**/.ctf_extracted.json\n",
    "**/.ctf_tmp_extract_*/\n",
    "cookie.txt\n",
    "cookies.txt\n",
    "cookies.json\n",
    "submit_history.json\n",
    "bridge.token\n",
    "secrets.vault\n",
    "vault.key\n",
    "vault.lock\n",
    "flag.txt\n",
    "*.pem\n",
    "*.key\n",
    "id_rsa\n",
    "id_ed25519\n",
    ".env\n",
    ".env.local\n",
    ".env.*\n",
    "!.env.example\n",
    "**/.venv/\n",
    "**/venv/\n",
    "**/env/\n",
    "**/gdown_venv/\n",
    "**/forensic_venv/\n",
    "**/.venv311/\n",
    "**/node_modules/\n",
    "**/__pycache__/\n",
    "*.py[cod]\n",
    "*$py.class\n",
    "**/pyvenv.cfg\n",
    ".DS_Store\n",
    "Thumbs.db\n",
    "*.swp\n",
    "*.swo\n",
    "*~\n",
    ".idea/\n",
    ".vscode/\n",
    "*.tmp\n",
    "*.part\n",
    "*.raw\n",
    "*.raw.xz\n",
    "*.vhdx\n",
    "*.vmdk\n",
    "*.qcow2\n",
    "*.img\n",
    "*.iso\n",
    "*.gguf\n",
    "core\n",
    "core.*\n",
    ".migration_backup_*\n",
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCliPolicy {
    pub fetch_timeout: Duration,
    pub push_timeout: Duration,
    pub ssh_connect_timeout_secs: u64,
}

impl Default for GitCliPolicy {
    fn default() -> Self {
        Self {
            fetch_timeout: Duration::from_secs(60),
            push_timeout: Duration::from_secs(120),
            ssh_connect_timeout_secs: 15,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishPhase {
    #[default]
    Active,
    Checkpointed,
    MergedLocal,
    BasePushed,
    RemoteDeleted,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWorkspaceMeta {
    pub schema_version: u32,
    pub phase: FinishPhase,
    pub contest_title: String,
    pub workspace: String,
    pub branch: String,
    pub base_branch: String,
    pub remote: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GitStatusSummary {
    pub head_oid: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub upstream: Option<String>,
    pub ahead: u32,
    pub behind: u32,
    pub staged: Vec<String>,
    pub modified: Vec<String>,
    pub untracked: Vec<String>,
    pub conflicts: Vec<String>,
    pub dirty_files: usize,
    pub is_clean: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitInitOptions {
    pub remote_url: Option<String>,
    pub base_branch: String,
    pub remote: String,
    pub push: bool,
    pub import_existing: bool,
}

impl Default for GitInitOptions {
    fn default() -> Self {
        Self {
            remote_url: None,
            base_branch: String::from(DEFAULT_BASE_BRANCH),
            remote: String::from(DEFAULT_REMOTE),
            push: true,
            import_existing: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitInitOutcome {
    pub repo_root: PathBuf,
    pub base_branch: String,
    pub remote: String,
    pub pushed: bool,
    pub imported_existing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPreparePullOptions {
    pub base_branch: String,
    pub remote: String,
    pub auto_init: bool,
}

impl Default for GitPreparePullOptions {
    fn default() -> Self {
        Self {
            base_branch: String::from(DEFAULT_BASE_BRANCH),
            remote: String::from(DEFAULT_REMOTE),
            auto_init: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCheckpointOptions {
    pub message: Option<String>,
    pub push: bool,
    pub remote: Option<String>,
    pub scoped_only: bool,
    pub pack_challenges: bool,
    pub threshold_bytes: u64,
    pub pack_config: PackConfig,
    #[serde(default)]
    pub force: bool,
}

impl Default for GitCheckpointOptions {
    fn default() -> Self {
        Self {
            message: None,
            push: true,
            remote: None,
            scoped_only: false,
            pack_challenges: true,
            threshold_bytes: DEFAULT_LARGE_FILE_THRESHOLD_BYTES,
            pack_config: PackConfig::default(),
            force: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCheckpointOutcome {
    pub repo_root: PathBuf,
    pub workspace: PathBuf,
    pub branch: String,
    pub committed: bool,
    pub pushed: bool,
    pub remote: Option<String>,
    pub pack_outcome: Option<PackOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncOptions {
    pub remote: Option<String>,
    pub push: bool,
}

impl Default for GitSyncOptions {
    fn default() -> Self {
        Self {
            remote: None,
            push: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncOutcome {
    pub repo_root: PathBuf,
    pub workspace: PathBuf,
    pub branch: String,
    pub remote: String,
    pub ahead: u32,
    pub behind: u32,
    pub rebased: bool,
    pub pushed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitFinishOptions {
    pub base_branch: Option<String>,
    pub remote: Option<String>,
    pub push: bool,
    pub delete_remote: bool,
    pub pack_challenges: bool,
    pub threshold_bytes: u64,
    pub pack_config: PackConfig,
}

impl Default for GitFinishOptions {
    fn default() -> Self {
        Self {
            base_branch: None,
            remote: None,
            push: true,
            delete_remote: true,
            pack_challenges: true,
            threshold_bytes: DEFAULT_LARGE_FILE_THRESHOLD_BYTES,
            pack_config: PackConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitFinishOutcome {
    pub repo_root: PathBuf,
    pub workspace: PathBuf,
    pub branch: String,
    pub base_branch: String,
    pub phase: FinishPhase,
    pub already_merged: bool,
    pub base_pushed: bool,
    pub remote_deleted: bool,
    pub local_deleted: bool,
    pub resumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWorkspaceStatus {
    pub repo_root: PathBuf,
    pub workspace: PathBuf,
    pub meta: Option<GitWorkspaceMeta>,
    pub summary: GitStatusSummary,
    pub merged_into_base: bool,
    pub remote_configured: bool,
}

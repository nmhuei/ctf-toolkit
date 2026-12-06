use std::fs;
use std::path::{Component, Path, PathBuf};

use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{
    BinaryFormat, BinaryTriage, Challenge, ChallengeId, RelroLevel, SolveState, TriageReport,
};
use ctf_core::sanitize::sanitize_dir_name;
use ctf_storage::FLAG_PLACEHOLDER;
use ctf_storage::atomic::{
    AtomicFile, MODE_DIR_PUBLIC, MODE_EXEC, MODE_PUBLIC, SyncPolicy, ensure_dir_mode,
    write_contained_if_absent_canonical_root,
};
use minijinja::value::Serde;
use minijinja::{Environment, context};
use serde::{Deserialize, Serialize};

use super::templates::{
    TEMPLATE_FUEL_LIMIT, build_template_env, compute_template_fuel, render_safe_code_fence,
    sanitize_md_hint,
};
use crate::extract::{ConnProto, ExtractedConnection, ExtractedLink, html_to_markdown};
use crate::extract_archive::is_extracted_metadata_or_staging;
use crate::range::DownloadedArtifact;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceBuildResult {
    pub challenge_dir: PathBuf,
    pub challenge_readme: PathBuf,
    pub triage_json: Option<PathBuf>,
    pub writeup_readme: PathBuf,
    pub solve_py: PathBuf,
    pub metadata_json: PathBuf,
    pub created_solve_py: bool,
    pub created_writeup: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactView {
    rel_path: String,
    size: u64,
    blake3_short: String,
    final_url: String,
}

#[derive(Debug, Clone, Serialize)]
struct LinkView {
    label: String,
    url: String,
    link_type: String,
}

#[derive(Debug, Clone, Serialize)]
struct ConnectionView {
    proto: String,
    raw_command: String,
}

#[derive(Debug, Clone, Serialize)]
struct BinaryView {
    path: String,
    format: String,
    arch: String,
    nx: String,
    pie: String,
    relro: String,
    canary: String,
}

#[derive(Debug, Clone, Serialize)]
struct ForensicView {
    path: String,
    kind: String,
    summary: String,
}

#[derive(Debug, Clone, Serialize)]
struct MlView {
    path: String,
    kind: String,
    unsafe_pickle: bool,
    summary: String,
}

#[derive(Debug, Clone, Serialize)]
struct BlockchainView {
    frameworks: Vec<String>,
    languages: Vec<String>,
    contracts: Vec<String>,
    patterns: Vec<String>,
    selectors_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct ChallengeMetadataFile<'a> {
    id: &'a ChallengeId,
    name: &'a str,
    category: &'a str,
    canonical_category: &'a str,
    points: u32,
    solves_count: Option<u32>,
    author: Option<&'a str>,
    tags: &'a [String],
    hints: &'a [String],
    connection_info: Option<&'a str>,
    solve_state: SolveState,
    artifacts: &'a [DownloadedArtifact],
}

pub struct WorkspaceBuilder {
    env: Environment<'static>,
}

impl Default for WorkspaceBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct WorkspaceBuildRequest<'a> {
    pub base_output_dir: &'a Path,
    pub challenge: &'a Challenge,
    pub links: &'a [ExtractedLink],
    pub connections: &'a [ExtractedConnection],
    pub artifacts: &'a [DownloadedArtifact],
    pub triage: Option<&'a TriageReport>,
    pub challenge_dir_override: Option<&'a Path>,
}

impl WorkspaceBuilder {
    pub fn new() -> Self {
        Self {
            env: build_template_env(),
        }
    }

    pub fn resolve_challenge_dir(base_output_dir: &Path, challenge: &Challenge) -> PathBuf {
        let raw_cat = if challenge.canonical_category.trim().is_empty() {
            if challenge.category.trim().is_empty() {
                "general"
            } else {
                challenge.category.as_str()
            }
        } else {
            challenge.canonical_category.as_str()
        };
        let clean_cat = sanitize_dir_name(raw_cat);
        let raw_name = if challenge.name.trim().is_empty() {
            format!("chall_{}", challenge.id)
        } else {
            challenge.name.clone()
        };
        let clean_name = sanitize_dir_name(&raw_name);
        let candidate = base_output_dir.join(&clean_cat).join(&clean_name);

        if candidate.is_dir()
            && let Some(existing_id) = read_existing_owner_id(&candidate)
            && existing_id != challenge.id.as_str()
        {
            let id_slug = sanitize_dir_name(challenge.id.as_str());
            return base_output_dir
                .join(&clean_cat)
                .join(format!("{clean_name}-{id_slug}"));
        }
        candidate
    }

    pub fn build_challenge_workspace(
        &self,
        request: &WorkspaceBuildRequest<'_>,
    ) -> CtfResult<WorkspaceBuildResult> {
        let base_output_dir = request.base_output_dir;
        let challenge = request.challenge;
        let connections = request.connections;
        let artifacts = request.artifacts;
        let triage = request.triage;
        let challenge_dir_override = request.challenge_dir_override;
        let challenge_dir = match challenge_dir_override {
            Some(p) => p.to_path_buf(),
            None => Self::resolve_challenge_dir(base_output_dir, challenge),
        };

        ensure_dir_mode(base_output_dir, MODE_DIR_PUBLIC)?;
        ensure_dir_mode(&challenge_dir, MODE_DIR_PUBLIC)?;

        let challenge_sub = challenge_dir.join("challenge");
        let solver_sub = challenge_dir.join("solver");
        let writeup_sub = challenge_dir.join("writeup");

        ensure_dir_mode(&challenge_sub, MODE_DIR_PUBLIC)?;
        ensure_dir_mode(&solver_sub, MODE_DIR_PUBLIC)?;
        ensure_dir_mode(&writeup_sub, MODE_DIR_PUBLIC)?;

        let canon_challenge_dir = fs::canonicalize(&challenge_dir).map_err(|err| {
            CtfError::io(
                format!("canonicalizing challenge dir {}", challenge_dir.display()),
                err,
            )
        })?;
        let description_md = html_to_markdown(&challenge.description);

        let readme_md = self.render_challenge_readme_with_desc(
            Some(&challenge_sub),
            &description_md,
            request,
        )?;
        let challenge_readme = challenge_sub.join("README.md");
        AtomicFile::write_atomic_contained_canonical_root(
            &canon_challenge_dir,
            Path::new("challenge/README.md"),
            readme_md.as_bytes(),
            MODE_PUBLIC,
            SyncPolicy::AtomicNoSync,
        )?;

        let triage_json = if let Some(report) = triage {
            let payload = serde_json::to_string_pretty(report)?;
            let path = challenge_sub.join("triage.json");
            AtomicFile::write_atomic_contained_canonical_root(
                &canon_challenge_dir,
                Path::new("challenge/triage.json"),
                payload.as_bytes(),
                MODE_PUBLIC,
                SyncPolicy::AtomicNoSync,
            )?;
            Some(path)
        } else {
            None
        };

        let writeup_readme = writeup_sub.join("README.md");
        let created_writeup = match fs::symlink_metadata(&writeup_readme) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => false,
            _ => {
                let writeup_md =
                    self.render_writeup_readme_with_desc(challenge, &description_md)?;
                write_contained_if_absent_canonical_root(
                    &canon_challenge_dir,
                    Path::new("writeup/README.md"),
                    writeup_md.as_bytes(),
                    MODE_PUBLIC,
                )?
            }
        };

        let solve_py = solver_sub.join("solve.py");
        let created_solve_py = match fs::symlink_metadata(&solve_py) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => false,
            _ => {
                let script = self.render_solve_py(challenge, connections, triage)?;
                write_contained_if_absent_canonical_root(
                    &canon_challenge_dir,
                    Path::new("solver/solve.py"),
                    script.as_bytes(),
                    MODE_EXEC,
                )?
            }
        };

        let meta_obj = ChallengeMetadataFile {
            id: &challenge.id,
            name: &challenge.name,
            category: &challenge.category,
            canonical_category: &challenge.canonical_category,
            points: challenge.points,
            solves_count: challenge.solves_count,
            author: challenge.author.as_deref(),
            tags: &challenge.tags,
            hints: &challenge.hints,
            connection_info: challenge.connection_info.as_deref(),
            solve_state: challenge.solve_state,
            artifacts,
        };
        let meta_payload = serde_json::to_string_pretty(&meta_obj)?;
        let metadata_json = challenge_dir.join("metadata.json");
        AtomicFile::write_atomic_contained_canonical_root(
            &canon_challenge_dir,
            Path::new("metadata.json"),
            meta_payload.as_bytes(),
            MODE_PUBLIC,
            SyncPolicy::AtomicNoSync,
        )?;

        Ok(WorkspaceBuildResult {
            challenge_dir,
            challenge_readme,
            triage_json,
            writeup_readme,
            solve_py,
            metadata_json,
            created_solve_py,
            created_writeup,
        })
    }

    pub fn render_challenge_readme(
        &self,
        challenge: &Challenge,
        links: &[ExtractedLink],
        connections: &[ExtractedConnection],
        artifacts: &[DownloadedArtifact],
        triage: Option<&TriageReport>,
    ) -> CtfResult<String> {
        self.render_challenge_readme_in_dir(None, challenge, links, connections, artifacts, triage)
    }

    pub fn render_challenge_readme_in_dir(
        &self,
        challenge_sub: Option<&Path>,
        challenge: &Challenge,
        links: &[ExtractedLink],
        connections: &[ExtractedConnection],
        artifacts: &[DownloadedArtifact],
        triage: Option<&TriageReport>,
    ) -> CtfResult<String> {
        let description_md = html_to_markdown(&challenge.description);
        let dummy_base = Path::new(".");
        let req = WorkspaceBuildRequest {
            base_output_dir: dummy_base,
            challenge,
            links,
            connections,
            artifacts,
            triage,
            challenge_dir_override: None,
        };
        self.render_challenge_readme_with_desc(challenge_sub, &description_md, &req)
    }

    fn render_challenge_readme_with_desc(
        &self,
        challenge_sub: Option<&Path>,
        description_md: &str,
        request: &WorkspaceBuildRequest<'_>,
    ) -> CtfResult<String> {
        let challenge = request.challenge;
        let links = request.links;
        let connections = request.connections;
        let artifacts = request.artifacts;
        let triage = request.triage;
        let connection_block = challenge
            .connection_info
            .as_deref()
            .and_then(|raw| render_safe_code_fence(raw, "text"));
        let sanitized_hints: Vec<String> = challenge
            .hints
            .iter()
            .map(|hint| sanitize_md_hint(hint))
            .filter(|h| !h.is_empty())
            .collect();

        let conn_views: Vec<ConnectionView> = connections
            .iter()
            .map(|c| ConnectionView {
                proto: format_conn_proto(c.proto).to_owned(),
                raw_command: c.raw_command.clone(),
            })
            .collect();

        let art_views: Vec<ArtifactView> = artifacts
            .iter()
            .filter(|a| {
                !a.path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_extracted_metadata_or_staging)
            })
            .map(|a| {
                let rel_path = resolve_artifact_rel_link(&a.path, challenge_sub);
                let blake3_short = a
                    .blake3_hex
                    .get(..16)
                    .unwrap_or(a.blake3_hex.as_str())
                    .to_owned();
                ArtifactView {
                    rel_path,
                    size: a.size,
                    blake3_short,
                    final_url: a.final_url.trim().to_owned(),
                }
            })
            .collect();

        let ext_links: Vec<LinkView> = links
            .iter()
            .filter(|l| l.link_type != "direct_file")
            .map(|l| LinkView {
                label: l.title.clone().unwrap_or_else(|| l.url.clone()),
                url: l.url.clone(),
                link_type: l.link_type.clone(),
            })
            .collect();

        let triage_binaries: Vec<BinaryView> = triage
            .map(|t| t.binaries.iter().map(binary_to_view).collect())
            .unwrap_or_default();
        let triage_signals: Vec<String> = triage
            .map(|t| t.signals.clone())
            .unwrap_or_default();
        let triage_warnings: Vec<String> = triage
            .map(|t| t.warnings.iter().take(16).cloned().collect())
            .unwrap_or_default();
        let triage_forensics: Vec<ForensicView> = triage
            .map(|t| {
                t.forensics
                    .iter()
                    .take(16)
                    .map(|f| ForensicView {
                        path: f.path.clone(),
                        kind: f.kind.clone(),
                        summary: f.details.iter().take(6).cloned().collect::<Vec<_>>().join(", "),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let triage_ml: Vec<MlView> = triage
            .map(|t| {
                t.ml.iter()
                    .take(16)
                    .map(|m| {
                        let mut parts: Vec<String> = m.details.iter().take(4).cloned().collect();
                        if !m.suspicious_callables.is_empty() {
                            parts.push(format!("callables={}", m.suspicious_callables.join(",")));
                        }
                        MlView {
                            path: m.path.clone(),
                            kind: m.kind.clone(),
                            unsafe_pickle: m.unsafe_pickle,
                            summary: parts.join(", "),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let triage_blockchain: Option<BlockchainView> = triage
            .and_then(|t| t.blockchain.as_ref())
            .map(|bc| BlockchainView {
                frameworks: bc.frameworks.clone(),
                languages: bc.languages.clone(),
                contracts: bc.contracts.iter().take(12).cloned().collect(),
                patterns: bc.patterns.iter().take(12).cloned().collect(),
                selectors_count: bc.selectors.len(),
            });

        let solve_status = format_solve_state(challenge.solve_state);
        let item_count = art_views
            .len()
            .saturating_add(ext_links.len())
            .saturating_add(conn_views.len())
            .saturating_add(sanitized_hints.len())
            .saturating_add(challenge.tags.len())
            .saturating_add(triage_binaries.len())
            .saturating_add(triage_signals.len())
            .saturating_add(triage_warnings.len())
            .saturating_add(triage_forensics.len())
            .saturating_add(triage_ml.len())
            .saturating_add(description_md.len() / 128);

        self.render_template_with_fuel(
            "challenge_readme",
            context!(
                challenge => Serde(challenge),
                connection_block => connection_block,
                description_md => description_md,
                sanitized_hints => sanitized_hints,
                connections => Serde(&conn_views),
                artifacts => Serde(&art_views),
                external_links => Serde(&ext_links),
                triage_binaries => Serde(&triage_binaries),
                triage_signals => triage_signals,
                triage_warnings => triage_warnings,
                triage_forensics => Serde(&triage_forensics),
                triage_ml => Serde(&triage_ml),
                triage_blockchain => Serde(&triage_blockchain),
                solve_status => solve_status,
                flag_placeholder => FLAG_PLACEHOLDER,
            ),
            item_count,
        )
    }

    pub fn render_writeup_readme(&self, challenge: &Challenge) -> CtfResult<String> {
        let description_md = html_to_markdown(&challenge.description);
        self.render_writeup_readme_with_desc(challenge, &description_md)
    }

    fn render_writeup_readme_with_desc(
        &self,
        challenge: &Challenge,
        description_md: &str,
    ) -> CtfResult<String> {
        let author_display = challenge.author.as_deref().unwrap_or("-");
        let solves_display = challenge
            .solves_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| String::from("-"));
        let connection_display = challenge.connection_info.as_deref().unwrap_or("-");
        let item_count = description_md.len() / 128;

        self.render_template_with_fuel(
            "writeup_readme",
            context!(
                challenge => Serde(challenge),
                description_md => description_md,
                author_display => author_display,
                solves_display => solves_display,
                connection_display => connection_display,
                flag_placeholder => FLAG_PLACEHOLDER,
            ),
            item_count,
        )
    }

    pub fn render_solve_py(
        &self,
        challenge: &Challenge,
        connections: &[ExtractedConnection],
        triage: Option<&TriageReport>,
    ) -> CtfResult<String> {
        let canonical = if challenge.canonical_category.trim().is_empty() {
            challenge.category.to_ascii_lowercase()
        } else {
            challenge.canonical_category.to_ascii_lowercase()
        };

        let (binary_path, binary_format, arch) = select_primary_binary(triage);
        let libc_path = select_libc_binary(triage);
        let (host, port) = select_tcp_endpoint(connections, triage);
        let remote_url = select_remote_url(connections);
        let local_url = select_local_url(triage);
        let routes: Vec<String> = triage
            .and_then(|t| t.web.as_ref())
            .map(|w| w.routes.clone())
            .unwrap_or_default();
        let crypto_primitives: Vec<String> = triage
            .and_then(|t| t.crypto.as_ref())
            .map(|c| c.primitives.clone())
            .unwrap_or_default();
        let crypto_params: Vec<String> = triage
            .and_then(|t| t.crypto.as_ref())
            .map(|c| c.parameters_detected.clone())
            .unwrap_or_default();

        let template_name = match canonical.as_str() {
            "pwn" => "solve_pwn",
            "web" => "solve_web",
            "crypto" => "solve_crypto",
            "reverse" => "solve_reverse",
            _ => "solve_generic",
        };
        let item_count = routes
            .len()
            .saturating_add(crypto_primitives.len())
            .saturating_add(crypto_params.len());

        self.render_template_with_fuel(
            template_name,
            context!(
                challenge_name => challenge.name.as_str(),
                canonical_category => canonical,
                binary_path => binary_path,
                libc_path => libc_path,
                binary_format => binary_format,
                arch => arch,
                host => host,
                port => port,
                remote_url => remote_url,
                local_url => local_url,
                routes => routes,
                crypto_primitives => crypto_primitives,
                crypto_params => crypto_params,
            ),
            item_count,
        )
    }

    pub(super) fn render_template_with_fuel(
        &self,
        template_name: &str,
        ctx: minijinja::Value,
        item_count: usize,
    ) -> CtfResult<String> {
        let fuel = compute_template_fuel(item_count);
        if fuel <= TEMPLATE_FUEL_LIMIT {
            let tmpl = self
                .env
                .get_template(template_name)
                .map_err(|e| CtfError::internal(format!("template load failed: {e}")))?;
            return tmpl
                .render(ctx)
                .map_err(|e| CtfError::internal(format!("template render failed: {e}")));
        }

        let mut env = self.env.clone();
        env.set_fuel(Some(fuel));
        let tmpl = env
            .get_template(template_name)
            .map_err(|e| CtfError::internal(format!("template load failed: {e}")))?;
        tmpl.render(ctx)
            .map_err(|e| CtfError::internal(format!("template render failed: {e}")))
    }
}

pub(super) fn path_to_posix_rel(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if !s.is_empty() {
                    parts.push(s.into_owned());
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn resolve_artifact_rel_link(art_path: &Path, challenge_sub: Option<&Path>) -> String {
    if let Some(sub) = challenge_sub
        && let Ok(stripped) = art_path.strip_prefix(sub)
        && let Some(posix) = path_to_posix_rel(stripped)
    {
        return posix;
    }

    let comps: Vec<Component<'_>> = art_path.components().collect();
    if let Some(ch_idx) = comps.iter().rposition(|c| {
        matches!(c, Component::Normal(seg) if seg.to_str() == Some("challenge"))
    }) {
        let mut tail = PathBuf::new();
        for comp in comps.iter().skip(ch_idx.saturating_add(1)) {
            if let Component::Normal(seg) = comp {
                tail.push(seg);
            }
        }
        if let Some(posix) = path_to_posix_rel(&tail) {
            return posix;
        }
    }

    if art_path.is_relative()
        && let Some(posix) = path_to_posix_rel(art_path)
    {
        return posix;
    }

    art_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment")
        .to_owned()
}

fn sanitize_challenge_binary_rel(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('!') || trimmed.contains('\0') {
        return String::new();
    }
    let normalized = trimmed.replace('\\', "/");
    path_to_posix_rel(Path::new(&normalized)).unwrap_or_default()
}

fn read_existing_owner_id(challenge_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(challenge_dir.join("metadata.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let id = val.get("id")?;
    if let Some(s) = id.as_str() {
        return Some(s.to_owned());
    }
    if let Some(n) = id.as_i64() {
        return Some(n.to_string());
    }
    id.as_u64().map(|n| n.to_string())
}

fn select_primary_binary(triage: Option<&TriageReport>) -> (String, String, String) {
    let Some(report) = triage else {
        return (String::new(), String::new(), String::new());
    };
    let is_exec_role = |b: &&BinaryTriage| b.role.as_deref() == Some("executable");
    let is_runtime_role = |b: &&BinaryTriage| {
        matches!(b.role.as_deref(), Some("libc" | "linker" | "shared_lib"))
    };
    let candidate = report
        .binaries
        .iter()
        .find(|b| is_exec_role(b) && !b.path.contains('!'))
        .or_else(|| report.binaries.iter().find(|b| is_exec_role(b)))
        .or_else(|| {
            report
                .binaries
                .iter()
                .find(|b| !is_runtime_role(b) && !is_libc_or_loader(&b.path) && !b.path.contains('!'))
        })
        .or_else(|| {
            report
                .binaries
                .iter()
                .find(|b| !is_runtime_role(b) && !is_libc_or_loader(&b.path))
        })
        .or_else(|| report.binaries.first());

    let Some(bin) = candidate else {
        return (String::new(), String::new(), String::new());
    };

    let rel = sanitize_challenge_binary_rel(&bin.path);
    let fmt = format_binary_format(bin.format).to_owned();
    let arch = pwntools_arch(&bin.arch).to_owned();
    (rel, fmt, arch)
}

fn select_libc_binary(triage: Option<&TriageReport>) -> String {
    let Some(report) = triage else {
        return String::new();
    };
    let is_libc = |b: &&BinaryTriage| {
        b.role.as_deref() == Some("libc")
            || (b.role.is_none() && is_libc_path(&b.path))
            || is_libc_path(&b.path)
    };
    let candidate = report
        .binaries
        .iter()
        .find(|b| is_libc(b) && !b.path.contains('!'));
    match candidate {
        Some(bin) => sanitize_challenge_binary_rel(&bin.path),
        None => String::new(),
    }
}

fn is_libc_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit(['/', '\\', '!']).next().unwrap_or(lower.as_str());
    file_name == "libc.so"
        || file_name.starts_with("libc.so.")
        || (file_name.starts_with("libc-") && file_name.contains(".so"))
}

fn is_libc_or_loader(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit(['/', '\\', '!']).next().unwrap_or(lower.as_str());
    is_libc_path(file_name)
        || file_name.starts_with("ld-linux")
        || file_name.starts_with("ld-")
        || file_name.ends_with(".so")
        || file_name.contains(".so.")
}

fn select_tcp_endpoint(
    connections: &[ExtractedConnection],
    triage: Option<&TriageReport>,
) -> (String, u16) {
    if let Some(conn) = connections.iter().find(|c| {
        matches!(
            c.proto,
            ConnProto::Nc | ConnProto::Socat | ConnProto::Openssl | ConnProto::Ssh
        )
    }) {
        return (conn.host.clone(), conn.port.unwrap_or(1337));
    }
    if let Some(port) = triage
        .and_then(|t| t.container.as_ref())
        .and_then(|c| c.exposed_ports.first().copied())
    {
        return (String::from("127.0.0.1"), port);
    }
    (String::from("127.0.0.1"), 1337)
}

fn select_remote_url(connections: &[ExtractedConnection]) -> String {
    connections
        .iter()
        .find(|c| matches!(c.proto, ConnProto::Http | ConnProto::Https))
        .and_then(|c| c.url.clone())
        .unwrap_or_default()
}

fn select_local_url(triage: Option<&TriageReport>) -> String {
    let port = triage
        .and_then(|t| t.container.as_ref())
        .and_then(|c| c.exposed_ports.first().copied())
        .unwrap_or(8000);
    format!("http://127.0.0.1:{port}")
}

fn binary_to_view(bin: &BinaryTriage) -> BinaryView {
    let (nx, pie, relro, canary) = match &bin.mitigations {
        Some(m) => (
            opt_bool_label(m.nx),
            opt_bool_label(m.pie),
            format_relro(m.relro).to_owned(),
            opt_bool_label(m.canary),
        ),
        None => (
            String::from("-"),
            String::from("-"),
            String::from("-"),
            String::from("-"),
        ),
    };
    BinaryView {
        path: bin.path.clone(),
        format: format_binary_format(bin.format).to_owned(),
        arch: bin.arch.clone(),
        nx,
        pie,
        relro,
        canary,
    }
}

fn opt_bool_label(v: Option<bool>) -> String {
    match v {
        Some(true) => String::from("yes"),
        Some(false) => String::from("no"),
        None => String::from("unknown"),
    }
}

fn format_relro(relro: RelroLevel) -> &'static str {
    match relro {
        RelroLevel::Full => "full",
        RelroLevel::Partial => "partial",
        RelroLevel::None => "none",
        RelroLevel::Unknown => "unknown",
    }
}

fn format_binary_format(fmt: BinaryFormat) -> &'static str {
    match fmt {
        BinaryFormat::Elf => "elf",
        BinaryFormat::Pe => "pe",
        BinaryFormat::MachO => "macho",
        BinaryFormat::Wasm => "wasm",
        BinaryFormat::Archive => "archive",
        BinaryFormat::Unknown => "unknown",
    }
}

fn pwntools_arch(arch: &str) -> &'static str {
    match arch {
        "x86_64" => "amd64",
        "x86" => "i386",
        "aarch64" => "aarch64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "mips" => "mips",
        _ => "",
    }
}

fn format_conn_proto(proto: ConnProto) -> &'static str {
    match proto {
        ConnProto::Nc => "nc",
        ConnProto::Socat => "socat",
        ConnProto::Openssl => "openssl",
        ConnProto::Ssh => "ssh",
        ConnProto::Http => "http",
        ConnProto::Https => "https",
    }
}

pub(super) fn format_solve_state(state: SolveState) -> &'static str {
    match state {
        SolveState::Unsolved => "unsolved",
        SolveState::SolvedByTeam => "solved_by_team",
        SolveState::SolvedByMe => "solved_by_me",
    }
}

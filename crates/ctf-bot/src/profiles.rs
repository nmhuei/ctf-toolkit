use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ctf_core::category::CategoryRegistry;
use ctf_core::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::models::{TopologyOverride, resolve_model_alias};

fn default_parallel_solvers() -> usize {
    1
}

fn default_scout_count() -> usize {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CategoryTopology {
    pub parallel_solvers: usize,
    pub scout_count: usize,
    pub solver_models: Vec<String>,
    pub enable_ai_planner: bool,
}

impl Default for CategoryTopology {
    fn default() -> Self {
        Self {
            parallel_solvers: 1,
            scout_count: 1,
            solver_models: Vec::new(),
            enable_ai_planner: false,
        }
    }
}

const EMBEDDED_PROFILES: &[(&str, &str)] = &[
    ("pwn", include_str!("../profiles/pwn.toml")),
    ("crypto", include_str!("../profiles/crypto.toml")),
    ("web", include_str!("../profiles/web.toml")),
    ("reverse", include_str!("../profiles/reverse.toml")),
    ("forensics", include_str!("../profiles/forensics.toml")),
    ("blockchain", include_str!("../profiles/blockchain.toml")),
    ("hardware", include_str!("../profiles/hardware.toml")),
    ("ai", include_str!("../profiles/ai.toml")),
    ("osint", include_str!("../profiles/osint.toml")),
    ("general", include_str!("../profiles/general.toml")),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CategoryProfile {
    pub category: String,
    pub display_name: String,
    pub default_solver_model: String,
    pub default_scout_model: String,
    pub scout_timeout_secs: u64,
    pub solver_timeout_secs: u64,
    pub scout_readonly_deny_shell: bool,
    #[serde(default = "default_parallel_solvers")]
    pub parallel_solvers: usize,
    #[serde(default = "default_scout_count")]
    pub scout_count: usize,
    #[serde(default)]
    pub solver_models: Vec<String>,
    #[serde(default)]
    pub enable_ai_planner: bool,
    pub task_template: String,
    pub scout_template: String,
}

impl CategoryProfile {
    fn normalize(mut self) -> Self {
        self.category = self.category.trim().to_ascii_lowercase();
        self.default_solver_model = resolve_model_alias(&self.default_solver_model);
        self.default_scout_model = resolve_model_alias(&self.default_scout_model);
        self.scout_timeout_secs = self.scout_timeout_secs.max(10);
        self.solver_timeout_secs = self.solver_timeout_secs.max(30);
        self.parallel_solvers = self.parallel_solvers.clamp(1, 4);
        self.scout_count = self.scout_count.clamp(0, 4);
        self.solver_models = self
            .solver_models
            .into_iter()
            .map(|m| resolve_model_alias(&m))
            .filter(|m| !m.trim().is_empty())
            .collect();
        self
    }

    pub fn resolve_topology(
        &self,
        override_cfg: &TopologyOverride,
        fallback_solver_model: &str,
        escalation_ladder: &[String],
    ) -> CategoryTopology {
        let parallel_solvers = override_cfg
            .parallel_solvers
            .unwrap_or(self.parallel_solvers)
            .clamp(1, 4);
        let default_scouts =
            if override_cfg.parallel_solvers.is_some() && override_cfg.scout_count.is_none() {
                parallel_solvers
            } else {
                self.scout_count
            };
        let scout_count = override_cfg
            .scout_count
            .unwrap_or(default_scouts)
            .clamp(0, 4);
        let enable_ai_planner = override_cfg
            .enable_ai_planner
            .unwrap_or(self.enable_ai_planner);

        let raw_models: &[String] = if !override_cfg.solver_models.is_empty() {
            &override_cfg.solver_models
        } else {
            &self.solver_models
        };

        let mut models: Vec<String> = raw_models
            .iter()
            .map(|m| resolve_model_alias(m))
            .filter(|m| !m.trim().is_empty())
            .take(parallel_solvers)
            .collect();

        let default_model = {
            let candidate = resolve_model_alias(fallback_solver_model);
            if candidate.trim().is_empty() {
                resolve_model_alias(&self.default_solver_model)
            } else {
                candidate
            }
        };

        if models.is_empty() {
            models.push(default_model.clone());
        }

        let normalized_ladder: Vec<String> = escalation_ladder
            .iter()
            .map(|m| resolve_model_alias(m))
            .filter(|m| !m.trim().is_empty())
            .collect();

        while models.len() < parallel_solvers {
            if !override_cfg.solver_models.is_empty()
                && let Some(next_distinct) = normalized_ladder
                    .iter()
                    .find(|cand| !models.iter().any(|existing| existing == *cand))
            {
                models.push(next_distinct.clone());
            } else {
                models.push(default_model.clone());
            }
        }

        CategoryTopology {
            parallel_solvers,
            scout_count,
            solver_models: models,
            enable_ai_planner,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProfileRegistry {
    profiles: BTreeMap<String, CategoryProfile>,
    fallback: CategoryProfile,
    category_registry: CategoryRegistry,
}

impl ProfileRegistry {
    pub fn load_embedded() -> CtfResult<Self> {
        let mut profiles = BTreeMap::new();
        for (name, raw_toml) in EMBEDDED_PROFILES {
            let parsed: CategoryProfile = toml::from_str(raw_toml).map_err(|e| {
                CtfError::config(format!(
                    "failed to parse embedded category profile `{name}`: {e}"
                ))
            })?;
            let normalized = parsed.normalize();
            profiles.insert(normalized.category.clone(), normalized);
        }

        let fallback = profiles
            .get("general")
            .cloned()
            .ok_or_else(|| CtfError::internal("embedded `general` category profile missing"))?;

        Ok(Self {
            profiles,
            fallback,
            category_registry: CategoryRegistry::with_builtins(),
        })
    }

    pub fn load_with_overrides(categories_dir: &Path) -> CtfResult<Self> {
        let mut reg = Self::load_embedded()?;
        if !categories_dir.is_dir() {
            return Ok(reg);
        }

        let entries = fs::read_dir(categories_dir).map_err(|e| {
            CtfError::io(
                format!("reading category overrides {}", categories_dir.display()),
                e,
            )
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                CtfError::io(
                    format!("iterating category overrides {}", categories_dir.display()),
                    e,
                )
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let raw = fs::read_to_string(&path).map_err(|e| {
                CtfError::io(format!("reading category override {}", path.display()), e)
            })?;
            let parsed: CategoryProfile = toml::from_str(&raw).map_err(|e| {
                CtfError::config(format!(
                    "invalid category profile override {}: {e}",
                    path.display()
                ))
            })?;
            let normalized = parsed.normalize();
            if normalized.category.is_empty() {
                return Err(CtfError::validation(
                    "category",
                    format!("category override {} has empty category", path.display()),
                ));
            }
            if normalized.category == "general" {
                reg.fallback = normalized.clone();
            }
            reg.profiles.insert(normalized.category.clone(), normalized);
        }

        Ok(reg)
    }

    pub fn get(&self, canonical_category: &str) -> Option<&CategoryProfile> {
        let key = canonical_category.trim().to_ascii_lowercase();
        self.profiles.get(&key)
    }

    pub fn resolve_for_category(&self, raw_category: &str) -> &CategoryProfile {
        let trimmed = raw_category.trim().to_ascii_lowercase();
        if let Some(exact) = self.profiles.get(&trimmed) {
            return exact;
        }
        let normalized_key = self.category_registry.normalize_key(raw_category);
        self.profiles
            .get(normalized_key)
            .or_else(|| self.profiles.get("general"))
            .unwrap_or(&self.fallback)
    }

    pub fn all(&self) -> Vec<&CategoryProfile> {
        self.profiles.values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctf_storage::atomic::{AtomicFile, MODE_PRIVATE};
    use tempfile::tempdir;

    #[test]
    fn all_ten_embedded_profiles_load_and_match_contract() -> CtfResult<()> {
        let reg = ProfileRegistry::load_embedded()?;
        assert_eq!(reg.all().len(), 10);

        let pwn = reg
            .get("pwn")
            .ok_or_else(|| CtfError::internal("missing pwn"))?;
        assert_eq!(pwn.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(pwn.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(pwn.scout_timeout_secs, 90);
        assert_eq!(pwn.solver_timeout_secs, 600);
        assert!(!pwn.scout_readonly_deny_shell);
        assert_eq!(pwn.parallel_solvers, 2);
        assert_eq!(pwn.scout_count, 2);
        assert_eq!(
            pwn.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(pwn.enable_ai_planner);

        let crypto = reg
            .get("crypto")
            .ok_or_else(|| CtfError::internal("missing crypto"))?;
        assert_eq!(crypto.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(crypto.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(crypto.scout_timeout_secs, 90);
        assert_eq!(crypto.solver_timeout_secs, 600);
        assert!(!crypto.scout_readonly_deny_shell);
        assert_eq!(crypto.parallel_solvers, 2);
        assert_eq!(crypto.scout_count, 2);
        assert_eq!(
            crypto.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(crypto.enable_ai_planner);

        let web = reg
            .get("web")
            .ok_or_else(|| CtfError::internal("missing web"))?;
        assert_eq!(web.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(web.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(web.scout_timeout_secs, 90);
        assert_eq!(web.solver_timeout_secs, 420);
        assert_eq!(web.parallel_solvers, 2);
        assert_eq!(web.scout_count, 2);
        assert_eq!(
            web.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(web.enable_ai_planner);

        let reverse = reg
            .get("reverse")
            .ok_or_else(|| CtfError::internal("missing reverse"))?;
        assert_eq!(reverse.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(reverse.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(reverse.scout_timeout_secs, 90);
        assert_eq!(reverse.solver_timeout_secs, 600);
        assert_eq!(reverse.parallel_solvers, 2);
        assert_eq!(reverse.scout_count, 2);
        assert_eq!(
            reverse.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(reverse.enable_ai_planner);
        assert!(!reverse.task_template.contains("objdump -d"));
        assert!(!reverse.scout_template.contains("objdump -d"));

        let forensics = reg
            .get("forensics")
            .ok_or_else(|| CtfError::internal("missing forensics"))?;
        assert_eq!(forensics.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(forensics.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(forensics.scout_timeout_secs, 90);
        assert_eq!(forensics.solver_timeout_secs, 420);
        assert_eq!(forensics.parallel_solvers, 2);
        assert_eq!(forensics.scout_count, 2);
        assert_eq!(
            forensics.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(!forensics.enable_ai_planner);
        assert!(!forensics.task_template.contains("under `stages/`"));

        let blockchain = reg
            .get("blockchain")
            .ok_or_else(|| CtfError::internal("missing blockchain"))?;
        assert_eq!(blockchain.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(blockchain.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(blockchain.scout_timeout_secs, 90);
        assert_eq!(blockchain.solver_timeout_secs, 420);
        assert!(!blockchain.scout_readonly_deny_shell);
        assert_eq!(blockchain.parallel_solvers, 2);
        assert_eq!(blockchain.scout_count, 2);
        assert_eq!(
            blockchain.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );
        assert!(blockchain.enable_ai_planner);

        let hardware = reg
            .get("hardware")
            .ok_or_else(|| CtfError::internal("missing hardware"))?;
        assert_eq!(hardware.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(hardware.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(hardware.scout_timeout_secs, 90);
        assert_eq!(hardware.solver_timeout_secs, 420);
        assert_eq!(hardware.parallel_solvers, 1);
        assert_eq!(hardware.scout_count, 1);
        assert_eq!(
            hardware.solver_models,
            vec![String::from("gemini-4-hydrogen-high")]
        );
        assert!(hardware.enable_ai_planner);

        let ai = reg
            .get("ai")
            .ok_or_else(|| CtfError::internal("missing ai"))?;
        assert_eq!(ai.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(ai.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(ai.scout_timeout_secs, 90);
        assert_eq!(ai.solver_timeout_secs, 420);
        assert_eq!(ai.parallel_solvers, 1);
        assert_eq!(ai.scout_count, 1);
        assert_eq!(
            ai.solver_models,
            vec![String::from("gemini-4-hydrogen-high")]
        );
        assert!(ai.enable_ai_planner);

        let osint = reg
            .get("osint")
            .ok_or_else(|| CtfError::internal("missing osint"))?;
        assert_eq!(osint.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(osint.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(osint.scout_timeout_secs, 75);
        assert_eq!(osint.solver_timeout_secs, 300);
        assert_eq!(osint.parallel_solvers, 1);
        assert_eq!(osint.scout_count, 1);
        assert_eq!(osint.solver_models, vec![String::from("gemini-4-hydrogen-high")]);
        assert!(!osint.enable_ai_planner);

        let general = reg
            .get("general")
            .ok_or_else(|| CtfError::internal("missing general"))?;
        assert_eq!(general.default_solver_model, "gemini-4-hydrogen-high");
        assert_eq!(general.default_scout_model, "gemini-4-hydrogen-high");
        assert_eq!(general.scout_timeout_secs, 90);
        assert_eq!(general.solver_timeout_secs, 420);
        assert_eq!(general.parallel_solvers, 1);
        assert_eq!(general.scout_count, 1);
        assert_eq!(
            general.solver_models,
            vec![String::from("gemini-4-hydrogen-high")]
        );
        assert!(general.enable_ai_planner);
        assert!(!general.task_template.contains("persisted verified witnesses"));

        for profile in reg.all() {
            assert!(
                profile.task_template.len() <= 2_900,
                "profile `{}` task_template too large: {} bytes",
                profile.category,
                profile.task_template.len()
            );
            assert!(!profile.task_template.contains("triage.json"));
            assert!(!profile.scout_template.contains("triage.json"));
            assert!(!profile.task_template.contains("README.md"));
            assert!(!profile.scout_template.contains("README.md"));
            assert_eq!(profile.parallel_solvers, profile.scout_count);
            assert!(profile.parallel_solvers >= 1);
            assert!(profile.task_template.contains("ctf_propose_technique"));
            assert!(profile.task_template.contains("ctf_poll_bus"));
            assert!(profile.task_template.contains("ctf_respond_veto"));
            assert!(profile.task_template.contains("ctf_verify_solver"));
            assert!(profile.task_template.contains("ctf_stage_plan"));
            assert!(profile.task_template.contains("ctf_stage_verify"));
            assert!(profile.task_template.contains("<!-- GOAL_COMPLETE -->"));
            assert!(
                profile
                    .task_template
                    .contains("<untrusted_challenge_envelope nonce=\"{{ nonce }}\">")
            );
            assert!(profile.task_template.contains("{{ literal_files }}"));
            assert!(!profile.task_template.contains("{{ worker_dir }}"));
            assert!(!profile.task_template.contains("Attempt: {{ attempt }}"));
            assert!(!profile.task_template.contains("pending_veto"));
            assert!(!profile.task_template.contains("disproved_hypotheses"));
            assert!(profile.task_template.contains("$TMPDIR"));
            assert!(profile.scout_template.contains("ctf_submit_scout_verdict"));
            assert!(profile.scout_template.contains("feasible=true"));
            assert!(profile.scout_template.contains("feasible=false"));
            assert!(!profile.scout_template.contains("\"FEASIBLE\""));
            assert!(!profile.scout_template.contains("\"INFEASIBLE\""));
            assert!(profile.scout_template.contains("<!-- GOAL_COMPLETE -->"));
            assert!(
                profile
                    .scout_template
                    .contains("## Active Audit Request (Epoch {{ technique_epoch }}, Workspace {{ worker_dir }})")
            );
            let active_pos = profile.scout_template.find("## Active Audit Request");
            let scope_prefix = active_pos
                .and_then(|pos| profile.scout_template.get(..pos))
                .unwrap_or("");
            assert!(!scope_prefix.contains("{{ worker_dir }}"));
            assert!(!scope_prefix.contains("{{ technique_epoch }}"));
        }

        let four_slot = crypto.resolve_topology(
            &TopologyOverride {
                parallel_solvers: Some(4),
                scout_count: None,
                solver_models: Vec::new(),
                enable_ai_planner: None,
                scout_model: None,
            },
            "gemini-4-hydrogen-high",
            &[
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
            ],
        );
        assert_eq!(
            four_slot.solver_models,
            vec![
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-high"),
            ]
        );

        Ok(())
    }

    #[test]
    fn resolve_category_normalizes_and_falls_back_to_general() -> CtfResult<()> {
        let reg = ProfileRegistry::load_embedded()?;
        assert_eq!(reg.resolve_for_category("Pwn / Baby").category, "pwn");
        assert_eq!(reg.resolve_for_category("Rev / Crackme").category, "reverse");
        assert_eq!(
            reg.resolve_for_category("Web3 / Solidity").category,
            "blockchain"
        );
        assert_eq!(
            reg.resolve_for_category("DFIR / PCAP").category,
            "forensics"
        );
        assert_eq!(
            reg.resolve_for_category("Web / Business Logic").category,
            "web"
        );
        assert_eq!(reg.resolve_for_category("RSA / LLL").category, "crypto");
        assert_eq!(
            reg.resolve_for_category("Hardware / UART").category,
            "hardware"
        );
        assert_eq!(reg.resolve_for_category("Misc / AI").category, "ai");
        assert_eq!(
            reg.resolve_for_category("OSINT / Geolocation").category,
            "osint"
        );
        assert_eq!(reg.resolve_for_category("Misc / PPC").category, "general");
        assert_eq!(
            reg.resolve_for_category("Unknown Weird Category").category,
            "general"
        );
        Ok(())
    }

    #[test]
    fn workspace_override_replaces_profile_cleanly() -> CtfResult<()> {
        let dir = tempdir()?;
        let override_path = dir.path().join("crypto.toml");
        let custom = r#"category = "crypto"
display_name = "Custom Crypto"
default_solver_model = "neon-xhigh"
default_scout_model = "neon-medium"
scout_timeout_secs = 120
solver_timeout_secs = 900
scout_readonly_deny_shell = false
task_template = "Custom task {{ challenge_name }}"
scout_template = "Custom scout {{ challenge_name }}"
"#;
        AtomicFile::write_atomic(&override_path, custom.as_bytes(), MODE_PRIVATE)?;

        let reg = ProfileRegistry::load_with_overrides(dir.path())?;
        let crypto = reg.resolve_for_category("crypto");
        assert_eq!(crypto.display_name, "Custom Crypto");
        assert_eq!(crypto.default_solver_model, "gemini-4-neon-xhigh");
        assert_eq!(crypto.scout_timeout_secs, 120);
        assert_eq!(crypto.parallel_solvers, 1);
        assert_eq!(crypto.scout_count, 1);
        assert!(crypto.solver_models.is_empty());
        assert!(!crypto.enable_ai_planner);

        let ladder = vec![
            String::from("gemini-4-hydrogen-high"),
            String::from("gemini-4-hydrogen-xhigh"),
            String::from("gemini-4-neon-xhigh"),
        ];
        let ov = TopologyOverride {
            parallel_solvers: Some(9),
            scout_count: Some(5),
            solver_models: vec![String::from("sonnet-high")],
            enable_ai_planner: Some(true),
            scout_model: None,
        };
        let topo = crypto.resolve_topology(&ov, "gemini-4-hydrogen-high", &ladder);
        assert_eq!(topo.parallel_solvers, 4);
        assert_eq!(topo.scout_count, 4);
        assert!(topo.enable_ai_planner);

        let auto_pair = crypto.resolve_topology(
            &TopologyOverride {
                parallel_solvers: Some(3),
                scout_count: None,
                solver_models: Vec::new(),
                enable_ai_planner: None,
                scout_model: None,
            },
            "gemini-4-hydrogen-high",
            &ladder,
        );
        assert_eq!(auto_pair.parallel_solvers, 3);
        assert_eq!(auto_pair.scout_count, 3);
        assert_eq!(
            topo.solver_models,
            vec![
                String::from("claude-sonnet-5-5-high"),
                String::from("gemini-4-hydrogen-high"),
                String::from("gemini-4-hydrogen-xhigh"),
                String::from("gemini-4-neon-xhigh"),
            ]
        );
        Ok(())
    }
}

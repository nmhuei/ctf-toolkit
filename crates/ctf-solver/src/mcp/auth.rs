use std::collections::BTreeMap;

use chrono::Utc;
use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::ChallengeId;
use hmac::{Hmac, KeyInit, Mac};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::protocol::{ERR_FORBIDDEN_SCOPE, McpErrorData, McpRpcError};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpRole {
    Worker,
    Coordinator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpWorkerSubrole {
    #[default]
    Any,
    Solver,
    Scout,
}

impl McpWorkerSubrole {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "solver" | "worker" => Self::Solver,
            "scout" | "reviewer" => Self::Scout,
            _ => Self::Any,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Solver => "solver",
            Self::Scout => "scout",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopedMcpClaims {
    pub role: McpRole,
    pub workspace_id: String,
    pub challenge_id: Option<ChallengeId>,
    pub run_id: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_subrole: Option<McpWorkerSubrole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_role: Option<String>,
}

impl ScopedMcpClaims {
    pub fn worker(
        workspace_id: impl Into<String>,
        challenge_id: impl Into<ChallengeId>,
        run_id: impl Into<String>,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Self {
        Self {
            role: McpRole::Worker,
            workspace_id: workspace_id.into(),
            challenge_id: Some(challenge_id.into()),
            run_id: run_id.into(),
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs.max(1)),
            slot_index: None,
            worker_subrole: None,
            worker_role: None,
        }
    }

    pub fn coordinator(
        workspace_id: impl Into<String>,
        run_id: impl Into<String>,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Self {
        Self {
            role: McpRole::Coordinator,
            workspace_id: workspace_id.into(),
            challenge_id: None,
            run_id: run_id.into(),
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs.max(1)),
            slot_index: None,
            worker_subrole: None,
            worker_role: None,
        }
    }

    pub fn with_slot(mut self, slot_index: Option<usize>, subrole: McpWorkerSubrole) -> Self {
        self.slot_index = slot_index;
        self.worker_subrole = (subrole != McpWorkerSubrole::Any).then_some(subrole);
        self.worker_role = match subrole {
            McpWorkerSubrole::Any => None,
            McpWorkerSubrole::Solver => Some(String::from("solver")),
            McpWorkerSubrole::Scout => Some(String::from("scout")),
        };
        self
    }

    pub fn resolved_subrole(&self) -> McpWorkerSubrole {
        if let Some(sub) = self.worker_subrole {
            return sub;
        }
        self.worker_role
            .as_deref()
            .map_or(McpWorkerSubrole::Any, McpWorkerSubrole::from_str_lossy)
    }

    pub fn authorize_challenge(&self, target: &ChallengeId) -> Result<(), McpRpcError> {
        match self.role {
            McpRole::Coordinator => Ok(()),
            McpRole::Worker => {
                let Some(scoped) = &self.challenge_id else {
                    return Err(McpRpcError::forbidden_scope(
                        "worker token lacks scoped challenge_id",
                    ));
                };
                if scoped.as_str().is_empty() || scoped != target {
                    return Err(McpRpcError::with_structured(
                        ERR_FORBIDDEN_SCOPE,
                        format!(
                            "ForbiddenScope: worker scoped to challenge `{}` cannot access challenge `{}`",
                            scoped, target
                        ),
                        McpErrorData {
                            kind: String::from("ForbiddenScope"),
                            code: String::from("FORBIDDEN_SCOPE"),
                            field: Some(String::from("challenge_id")),
                            retryable: false,
                            hint: Some(String::from(
                                "Omit challenge_id or pass your scoped challenge_id",
                            )),
                            expected: Some(json!({ "allowed_challenge_id": scoped })),
                            urgent_veto: None,
                        },
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn authorize_coordinator(&self) -> Result<(), McpRpcError> {
        match self.role {
            McpRole::Coordinator => Ok(()),
            McpRole::Worker => Err(McpRpcError::with_structured(
                ERR_FORBIDDEN_SCOPE,
                "ForbiddenScope: coordinator role required for control operation",
                McpErrorData {
                    kind: String::from("ForbiddenScope"),
                    code: String::from("FORBIDDEN_SCOPE"),
                    field: None,
                    retryable: false,
                    hint: Some(String::from(
                        "This tool requires coordinator credentials",
                    )),
                    expected: Some(json!({ "required_role": "coordinator" })),
                    urgent_veto: None,
                },
            )),
        }
    }
}

pub fn sign_mcp_token(claims: &ScopedMcpClaims, secret: &[u8]) -> CtfResult<String> {
    if secret.is_empty() {
        return Err(CtfError::auth("MCP HMAC secret cannot be empty"));
    }
    if matches!(claims.role, McpRole::Worker)
        && claims
            .challenge_id
            .as_ref()
            .is_none_or(|c| c.as_str().trim().is_empty())
    {
        return Err(CtfError::validation(
            "challenge_id",
            "worker MCP claims require a non-empty challenge_id",
        ));
    }

    let payload = serde_json::to_vec(claims)
        .map_err(|e| CtfError::internal(format!("serialize MCP claims: {e}")))?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| CtfError::auth(format!("HMAC key init failed: {e}")))?;
    mac.update(&payload);
    let tag = mac.finalize().into_bytes();
    Ok(format!("{}.{}", hex::encode(&payload), hex::encode(tag)))
}

pub fn verify_mcp_token(
    token: &str,
    secret: &[u8],
    now_unix: i64,
) -> CtfResult<ScopedMcpClaims> {
    if secret.is_empty() {
        return Err(CtfError::auth("MCP HMAC secret cannot be empty"));
    }
    let Some((payload_hex, tag_hex)) = token.trim().split_once('.') else {
        return Err(CtfError::auth("malformed MCP token structure"));
    };
    if tag_hex.contains('.') {
        return Err(CtfError::auth("malformed MCP token segment count"));
    }

    let payload = hex::decode(payload_hex)
        .map_err(|_| CtfError::auth("invalid hex payload in MCP token"))?;
    let provided_tag =
        hex::decode(tag_hex).map_err(|_| CtfError::auth("invalid hex MAC in MCP token"))?;

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| CtfError::auth(format!("HMAC key init failed: {e}")))?;
    mac.update(&payload);
    let expected_tag = mac.finalize().into_bytes();

    let matches_mac: bool = expected_tag.as_slice().ct_eq(provided_tag.as_slice()).into();
    if !matches_mac {
        return Err(CtfError::auth("invalid MCP token signature"));
    }

    let claims: ScopedMcpClaims = serde_json::from_slice(&payload)
        .map_err(|e| CtfError::auth(format!("invalid MCP claims payload: {e}")))?;

    if now_unix > claims.expires_at_unix {
        return Err(CtfError::auth("MCP token has expired"));
    }
    if matches!(claims.role, McpRole::Worker)
        && claims
            .challenge_id
            .as_ref()
            .is_none_or(|c| c.as_str().trim().is_empty())
    {
        return Err(CtfError::auth("worker token missing scoped challenge_id"));
    }

    Ok(claims)
}

pub fn build_worker_mcp_env(
    claims: &ScopedMcpClaims,
    secret: &[u8],
    workspace_dir: &str,
) -> CtfResult<BTreeMap<String, String>> {
    let token = sign_mcp_token(claims, secret)?;
    let mut env = BTreeMap::new();
    env.insert(String::from("CTF_MCP_TOKEN"), token);
    env.insert(String::from("CTF_MCP_WORKSPACE"), workspace_dir.to_owned());
    env.insert(
        String::from("CTF_MCP_ISSUED_AT"),
        Utc::now().timestamp().to_string(),
    );
    Ok(env)
}

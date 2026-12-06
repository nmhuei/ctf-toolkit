use crate::error::{CtfError, CtfResult};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
#[schemars(transparent)]
pub struct ExtensionKey(String);

impl ExtensionKey {
    pub fn new(raw: impl AsRef<str>) -> CtfResult<Self> {
        let s = raw.as_ref();
        if !Self::is_valid(s) {
            return Err(CtfError::validation(
                "extension_key",
                format!("invalid extension key '{s}': must match ^[a-z][a-z0-9_-]{{0,63}}$"),
            ));
        }
        Ok(Self(s.to_owned()))
    }

    pub fn is_valid(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 64 {
            return false;
        }
        let Some(&first) = bytes.first() else {
            return false;
        };
        if !first.is_ascii_lowercase() {
            return false;
        }
        bytes.iter().skip(1).all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
        })
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for ExtensionKey {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl Borrow<str> for ExtensionKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for ExtensionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<&str> for ExtensionKey {
    type Error = CtfError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for ExtensionKey {
    type Error = CtfError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for ExtensionKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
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
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionLayer {
    Builtin = 0,
    Global = 1,
    Workspace = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionEntry<M> {
    pub key: ExtensionKey,
    pub layer: ExtensionLayer,
    pub sealed: bool,
    pub source: Option<String>,
    pub metadata: M,
}

#[derive(Debug, Clone)]
pub struct ExtensionRegistry<M> {
    entries: BTreeMap<ExtensionKey, ExtensionEntry<M>>,
}

impl<M> Default for ExtensionRegistry<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M> ExtensionRegistry<M> {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn register_builtin(
        &mut self,
        key: ExtensionKey,
        metadata: M,
        sealed: bool,
    ) -> CtfResult<()> {
        if let Some(existing) = self.entries.get(&key)
            && existing.sealed
        {
            return Err(CtfError::validation(
                "extension_key",
                format!("cannot overwrite sealed builtin extension '{key}'"),
            ));
        }
        let entry = ExtensionEntry {
            key: key.clone(),
            layer: ExtensionLayer::Builtin,
            sealed,
            source: Some(String::from("builtin")),
            metadata,
        };
        self.entries.insert(key, entry);
        Ok(())
    }

    pub fn register(
        &mut self,
        key: ExtensionKey,
        layer: ExtensionLayer,
        source: Option<String>,
        metadata: M,
    ) -> CtfResult<bool> {
        if let Some(existing) = self.entries.get(&key) {
            if existing.sealed {
                return Err(CtfError::validation(
                    "extension_key",
                    format!("extension '{key}' is a sealed builtin and cannot be overridden"),
                ));
            }
            if existing.layer > layer {
                return Ok(false);
            }
        }
        let entry = ExtensionEntry {
            key: key.clone(),
            layer,
            sealed: false,
            source,
            metadata,
        };
        self.entries.insert(key, entry);
        Ok(true)
    }

    pub fn get(&self, key: &str) -> Option<&ExtensionEntry<M>> {
        self.entries.get(key)
    }

    pub fn get_key(&self, key: &ExtensionKey) -> Option<&ExtensionEntry<M>> {
        self.entries.get(key)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    pub fn list(&self) -> Vec<&ExtensionEntry<M>> {
        self.entries.values().collect()
    }

    pub fn list_by_layer(&self, layer: ExtensionLayer) -> Vec<&ExtensionEntry<M>> {
        self.entries
            .values()
            .filter(|entry| entry.layer == layer)
            .collect()
    }

    pub fn remove(&mut self, key: &str) -> CtfResult<Option<ExtensionEntry<M>>> {
        if !ExtensionKey::is_valid(key) {
            return Err(CtfError::validation(
                "extension_key",
                format!("invalid extension key '{key}': must match ^[a-z][a-z0-9_-]{{0,63}}$"),
            ));
        }
        if let Some(existing) = self.entries.get(key)
            && existing.sealed
        {
            return Err(CtfError::validation(
                "extension_key",
                format!("extension '{key}' is a sealed builtin and cannot be removed"),
            ));
        }
        Ok(self.entries.remove(key))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_matches_strict_grammar() {
        assert!(ExtensionKey::new("ctfd").is_ok());
        assert!(ExtensionKey::new("a").is_ok());
        assert!(ExtensionKey::new("my_platform-2026").is_ok());
        assert!(ExtensionKey::new("a".repeat(64)).is_ok());

        assert!(ExtensionKey::new("").is_err());
        assert!(ExtensionKey::new("A").is_err());
        assert!(ExtensionKey::new("1ctfd").is_err());
        assert!(ExtensionKey::new("_ctfd").is_err());
        assert!(ExtensionKey::new("-ctfd").is_err());
        assert!(ExtensionKey::new("my.platform").is_err());
        assert!(ExtensionKey::new("my/platform").is_err());
        assert!(ExtensionKey::new("a".repeat(65)).is_err());
    }

    #[test]
    fn key_deserialization_rejects_invalid_strings() {
        let ok: Result<ExtensionKey, _> = serde_json::from_str("\"valid_key-1\"");
        let bad: Result<ExtensionKey, _> = serde_json::from_str("\"../escape\"");
        assert!(ok.is_ok());
        assert!(bad.is_err());
    }

    #[test]
    fn registry_enforces_sealed_builtins_and_layer_precedence() -> CtfResult<()> {
        let mut reg = ExtensionRegistry::new();
        reg.register_builtin(ExtensionKey::new("ctfd")?, "builtin-ctfd", true)?;
        reg.register_builtin(ExtensionKey::new("noctf")?, "builtin-noctf", false)?;

        let sealed_override = reg.register(
            ExtensionKey::new("ctfd")?,
            ExtensionLayer::Workspace,
            Some(String::from("workspace")),
            "hijack",
        );
        assert!(sealed_override.is_err());
        assert!(reg.remove("ctfd").is_err());

        let replaced_global = reg.register(
            ExtensionKey::new("noctf")?,
            ExtensionLayer::Global,
            Some(String::from("global.toml")),
            "global-noctf",
        )?;
        assert!(replaced_global);

        let replaced_ws = reg.register(
            ExtensionKey::new("noctf")?,
            ExtensionLayer::Workspace,
            Some(String::from("ws.toml")),
            "ws-noctf",
        )?;
        assert!(replaced_ws);

        let lower_ignored = reg.register(
            ExtensionKey::new("noctf")?,
            ExtensionLayer::Global,
            Some(String::from("late-global")),
            "stale",
        )?;
        assert!(!lower_ignored);
        assert_eq!(reg.get("noctf").map(|e| e.metadata), Some("ws-noctf"));
        assert_eq!(reg.len(), 2);

        let key_ctfd = ExtensionKey::new("ctfd")?;
        let borrowed: &str = key_ctfd.borrow();
        assert_eq!(borrowed, "ctfd");
        assert!(reg.contains("ctfd"));
        assert!(!reg.contains("INVALID KEY"));
        Ok(())
    }
}

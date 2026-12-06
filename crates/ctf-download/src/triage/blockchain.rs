use std::collections::BTreeSet;
use std::sync::OnceLock;

use ctf_core::models::BlockchainTriage;
use regex::Regex;

use super::engine::FileTriageOutcome;

const MAX_EVM_SELECTORS: usize = 32;

pub(super) fn is_blockchain_inspectable(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit(['/', '!']).next().unwrap_or(lower.as_str());
    lower.ends_with(".sol")
        || lower.ends_with(".vy")
        || lower.ends_with(".move")
        || lower.ends_with(".cairo")
        || lower.ends_with(".yul")
        || lower.ends_with(".abi")
        || lower.ends_with(".evm")
        || lower.ends_with(".bytecode")
        || lower.ends_with(".bin-runtime")
        || file_name == "foundry.toml"
        || file_name == "anchor.toml"
        || file_name == "move.toml"
        || file_name == "scarb.toml"
        || file_name == "truffle-config.js"
        || file_name.starts_with("hardhat.config.")
}

pub(super) fn inspect_blockchain_content(
    rel_path: &str,
    bytes: &[u8],
    outcome: &mut FileTriageOutcome,
) {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit(['/', '!']).next().unwrap_or(lower.as_str());
    let mut bc = BlockchainTriage::default();

    if file_name == "foundry.toml" {
        bc.frameworks.push(String::from("foundry"));
    } else if file_name.starts_with("hardhat.config.") {
        bc.frameworks.push(String::from("hardhat"));
    } else if file_name == "truffle-config.js" {
        bc.frameworks.push(String::from("truffle"));
    } else if file_name == "anchor.toml" {
        bc.frameworks.push(String::from("anchor"));
    } else if file_name == "move.toml" {
        bc.frameworks.push(String::from("move"));
    } else if file_name == "scarb.toml" {
        bc.frameworks.push(String::from("scarb"));
    }

    if lower.ends_with(".sol") {
        bc.languages.push(String::from("solidity"));
        let text = String::from_utf8_lossy(bytes);
        inspect_solidity_source(&text, &mut bc);
    } else if lower.ends_with(".vy") {
        bc.languages.push(String::from("vyper"));
        let text = String::from_utf8_lossy(bytes);
        if text.contains("raw_call") {
            bc.patterns.push(String::from("vyper_raw_call"));
        }
        if text.contains("ecrecover") {
            bc.patterns.push(String::from("ecrecover"));
        }
    } else if lower.ends_with(".move") {
        bc.languages.push(String::from("move"));
        let text = String::from_utf8_lossy(bytes);
        extract_move_modules(&text, &mut bc);
    } else if lower.ends_with(".cairo") {
        bc.languages.push(String::from("cairo"));
    } else if lower.ends_with(".yul") {
        bc.languages.push(String::from("yul"));
        let text = String::from_utf8_lossy(bytes);
        if text.contains("delegatecall") {
            bc.patterns.push(String::from("delegatecall"));
        }
    } else if lower.ends_with(".abi") {
        bc.details.push(format!("abi_file={rel_path}"));
        if let Ok(serde_json::Value::Array(items)) = serde_json::from_slice(bytes) {
            let fn_count = items
                .iter()
                .filter(|it| it.get("type").and_then(|v| v.as_str()) == Some("function"))
                .count();
            bc.details.push(format!("abi_functions={fn_count}"));
        }
    } else if lower.ends_with(".evm")
        || lower.ends_with(".bytecode")
        || lower.ends_with(".bin-runtime")
    {
        bc.languages.push(String::from("evm_bytecode"));
        let code_bytes = decode_hex_or_raw_bytecode(bytes);
        walk_evm_bytecode(&code_bytes, &mut bc.selectors, &mut bc.patterns);
        bc.details.push(format!("evm_bytes={}", code_bytes.len()));
    }

    if !is_blockchain_empty(&bc) {
        if let Some(existing) = outcome.blockchain.as_mut() {
            merge_blockchain(existing, bc);
        } else {
            outcome.blockchain = Some(bc);
        }
    }
}

pub(super) fn inspect_json_for_evm_artifact(
    rel_path: &str,
    bytes: &[u8],
    outcome: &mut FileTriageOutcome,
) {
    if !rel_path.to_ascii_lowercase().ends_with(".json") {
        return;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };
    let bytecode_hex = obj
        .get("deployedBytecode")
        .and_then(extract_bytecode_str)
        .or_else(|| obj.get("bytecode").and_then(extract_bytecode_str));
    let Some(hex_str) = bytecode_hex else {
        return;
    };
    let Some(code) = decode_hex_str(hex_str) else {
        return;
    };
    if code.is_empty() {
        return;
    }
    let mut bc = BlockchainTriage::default();
    bc.languages.push(String::from("evm_bytecode"));
    if let Some(name) = obj.get("contractName").and_then(|v| v.as_str()) {
        bc.contracts.push(name.to_owned());
    }
    walk_evm_bytecode(&code, &mut bc.selectors, &mut bc.patterns);
    if !is_blockchain_empty(&bc) {
        if let Some(existing) = outcome.blockchain.as_mut() {
            merge_blockchain(existing, bc);
        } else {
            outcome.blockchain = Some(bc);
        }
    }
}

fn extract_bytecode_str(val: &serde_json::Value) -> Option<&str> {
    if let Some(s) = val.as_str() {
        return Some(s);
    }
    val.get("object").and_then(|v| v.as_str())
}

fn inspect_solidity_source(text: &str, bc: &mut BlockchainTriage) {
    static PRAGMA_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = PRAGMA_RE
        .get_or_init(|| Regex::new(r"pragma\s+solidity\s+([^;\n]{1,64})").ok())
        .as_ref()
    {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let ver = m.as_str().trim().to_owned();
                if is_solidity_pre_0_8(&ver) {
                    bc.patterns.push(String::from("solidity_pre_0_8"));
                }
                bc.pragma_versions.push(ver);
            }
        }
    }

    static CONTRACT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = CONTRACT_RE
        .get_or_init(|| {
            Regex::new(r"\b(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]{0,63})")
                .ok()
        })
        .as_ref()
    {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let name = m.as_str().to_owned();
                if name == "Setup" {
                    bc.patterns.push(String::from("ctf_setup_contract"));
                }
                bc.contracts.push(name);
            }
        }
    }

    for (needle, label) in [
        ("delegatecall", "delegatecall"),
        ("tx.origin", "tx.origin"),
        ("ecrecover", "ecrecover"),
        ("flashLoan", "flashLoan"),
        ("flashloan", "flashLoan"),
        ("isSolved", "isSolved"),
        ("selfdestruct", "selfdestruct"),
        ("create2", "create2"),
        ("assembly", "inline_assembly"),
    ] {
        if text.contains(needle) {
            bc.patterns.push(String::from(label));
        }
    }
}

fn is_solidity_pre_0_8(pragma: &str) -> bool {
    pragma.contains("0.4.")
        || pragma.contains("0.5.")
        || pragma.contains("0.6.")
        || pragma.contains("0.7.")
        || pragma.contains("<0.8")
        || pragma.contains("< 0.8")
}

fn extract_move_modules(text: &str, bc: &mut BlockchainTriage) {
    static MOVE_MOD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = MOVE_MOD_RE
        .get_or_init(|| Regex::new(r"\bmodule\s+([A-Za-z0-9_]+::[A-Za-z0-9_]+)").ok())
        .as_ref()
    {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                bc.contracts.push(m.as_str().to_owned());
            }
        }
    }
}

fn decode_hex_or_raw_bytecode(bytes: &[u8]) -> Vec<u8> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && let Some(decoded) = decode_hex_str(text)
    {
        return decoded;
    }
    bytes.to_vec()
}

fn decode_hex_str(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let compact: String = hex_body
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.len() < 2
        || !compact.len().is_multiple_of(2)
        || !compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    hex::decode(compact).ok()
}

pub(super) fn walk_evm_bytecode(
    code: &[u8],
    selectors_out: &mut Vec<String>,
    patterns_out: &mut Vec<String>,
) {
    let mut selectors = BTreeSet::new();
    let mut patterns = BTreeSet::new();
    let mut pc = 0usize;
    while let Some(&op) = code.get(pc) {
        if (0x60..=0x7f).contains(&op) {
            let push_len = usize::from(op.saturating_sub(0x5f));
            if op == 0x63
                && selectors.len() < MAX_EVM_SELECTORS
                && let Some(imm) = code.get(pc.saturating_add(1)..pc.saturating_add(5))
                && imm != [0x00, 0x00, 0x00, 0x00]
                && imm != [0xff, 0xff, 0xff, 0xff]
            {
                selectors.insert(format!("0x{}", hex::encode(imm)));
            }
            pc = pc.saturating_add(1).saturating_add(push_len);
            continue;
        }
        match op {
            0xf4 => {
                patterns.insert(String::from("evm_delegatecall"));
            }
            0xf5 => {
                patterns.insert(String::from("evm_create2"));
            }
            0xff => {
                patterns.insert(String::from("evm_selfdestruct"));
            }
            _ => {}
        }
        pc = pc.saturating_add(1);
    }
    selectors_out.extend(selectors);
    patterns_out.extend(patterns);
}

fn is_blockchain_empty(bc: &BlockchainTriage) -> bool {
    bc.frameworks.is_empty()
        && bc.languages.is_empty()
        && bc.contracts.is_empty()
        && bc.pragma_versions.is_empty()
        && bc.patterns.is_empty()
        && bc.selectors.is_empty()
        && bc.details.is_empty()
}

pub(super) fn merge_blockchain(dst: &mut BlockchainTriage, src: BlockchainTriage) {
    dst.frameworks.extend(src.frameworks);
    dst.languages.extend(src.languages);
    dst.contracts.extend(src.contracts);
    dst.pragma_versions.extend(src.pragma_versions);
    dst.patterns.extend(src.patterns);
    dst.selectors.extend(src.selectors);
    dst.details.extend(src.details);
}

pub(super) fn dedup_blockchain(bc: &mut BlockchainTriage) {
    let dedup = |items: &mut Vec<String>| {
        let set: BTreeSet<String> = items.drain(..).collect();
        *items = set.into_iter().collect();
    };
    dedup(&mut bc.frameworks);
    dedup(&mut bc.languages);
    dedup(&mut bc.contracts);
    dedup(&mut bc.pragma_versions);
    dedup(&mut bc.patterns);
    dedup(&mut bc.selectors);
    dedup(&mut bc.details);
}

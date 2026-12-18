use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

const RPGMVP_HEADER_LEN: usize = 16;
const PNG_MAGIC_HEADER: [u8; 16] = [
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
];

#[derive(Deserialize)]
struct SystemJson {
    #[serde(rename = "encryptionKey")]
    encryption_key: Option<String>,
}

pub fn discover_key(game_root: &Path) -> Result<Vec<u8>> {
    let candidates = [
        game_root.join("data/System.json"),
        game_root.join("www/data/System.json"),
    ];

    for path in &candidates {
        if path.exists() {
            let text = fs::read_to_string(path)?;
            if let Ok(sys) = serde_json::from_str::<SystemJson>(&text) {
                if let Some(hex_key) = sys.encryption_key {
                    return parse_hex_key(&hex_key);
                }
            }
        }
    }

    let js_candidates = [
        game_root.join("js/rpg_core.js"),
        game_root.join("www/js/rpg_core.js"),
    ];
    let re = Regex::new(r#"encryptionKey["']?\s*[:=]\s*["']([0-9a-fA-F]{32})["']"#)?;

    for path in &js_candidates {
        if path.exists() {
            let text = fs::read_to_string(path)?;
            if let Some(caps) = re.captures(&text) {
                return parse_hex_key(&caps[1]);
            }
        }
    }

    bail!("could not find encryptionKey in System.json or rpg_core.js")
}

pub fn parse_hex_key(hex: &str) -> Result<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() != 32 {
        bail!(
            "expected 32-character hex key, got {} characters",
            hex.len()
        );
    }
    (0..16)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).context("invalid hex in key"))
        .collect()
}

pub fn decrypt_mv_mz_bytes(encrypted: &[u8], key: Option<&[u8]>, is_png: bool) -> Result<Vec<u8>> {
    if encrypted.len() < RPGMVP_HEADER_LEN * 2 {
        bail!("encrypted asset too short");
    }

    let body = &encrypted[RPGMVP_HEADER_LEN..];
    let mut out = body.to_vec();

    if is_png && key.is_none() {
        out[..16].copy_from_slice(&PNG_MAGIC_HEADER);
    } else if let Some(k) = key {
        for i in 0..16 {
            out[i] ^= k[i % k.len()];
        }
    } else {
        bail!("encryption key required for non-PNG assets (.ogg_ / .m4a_ / .rpgmvo / .rpgmvm)");
    }

    Ok(out)
}

pub fn patch_system_json(raw_json: &[u8]) -> Result<Vec<u8>> {
    let mut val: Value = serde_json::from_slice(raw_json).context("failed to parse System.json")?;

    if let Some(obj) = val.as_object_mut() {
        if obj.contains_key("hasEncryptedImages") {
            obj.insert("hasEncryptedImages".to_string(), Value::Bool(false));
        }
        if obj.contains_key("hasEncryptedAudio") {
            obj.insert("hasEncryptedAudio".to_string(), Value::Bool(false));
        }
    }

    serde_json::to_vec_pretty(&val).context("failed to serialize patched System.json")
}

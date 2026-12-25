use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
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

pub fn discover_key(game_root: &Path) -> Result<[u8; 16]> {
    let candidates = [
        game_root.join("data/System.json"),
        game_root.join("www/data/System.json"),
    ];

    for path in &candidates {
        if path.exists() {
            let text = fs::read_to_string(path)?;
            let clean = text.trim_start_matches('\u{FEFF}');
            if let Ok(sys) = serde_json::from_str::<SystemJson>(clean)
                && let Some(hex_key) = sys.encryption_key
            {
                return parse_hex_key(&hex_key);
            }
        }
    }

    let js_candidates = [
        game_root.join("js/rpg_core.js"),
        game_root.join("www/js/rpg_core.js"),
    ];

    for path in &js_candidates {
        if path.exists() {
            let text = fs::read_to_string(path)?;
            if let Some(hex) = extract_js_encryption_key(&text) {
                return parse_hex_key(hex);
            }
        }
    }

    bail!("could not find encryptionKey in System.json or rpg_core.js")
}

fn extract_js_encryption_key(js: &str) -> Option<&str> {
    let mut search_from = 0;
    while let Some(idx) = js[search_from..].find("encryptionKey") {
        let after_ident = search_from + idx + "encryptionKey".len();
        let rest = js[after_ident..].trim_start_matches(['"', '\'', ' ', '\t', '\r', '\n']);

        if let Some(after_op) = rest.strip_prefix([':', '=']) {
            let val_start = after_op.trim_start();
            if let Some(quote) = val_start.chars().next().filter(|&c| c == '"' || c == '\'') {
                let hex_candidate = &val_start[1..];
                if hex_candidate.len() >= 32
                    && hex_candidate.as_bytes()[..32]
                        .iter()
                        .all(u8::is_ascii_hexdigit)
                    && hex_candidate[32..].starts_with(quote)
                {
                    return Some(&hex_candidate[..32]);
                }
            }
        }
        search_from = after_ident;
    }
    None
}

pub fn parse_hex_key(hex: &str) -> Result<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 {
        bail!(
            "expected 32-character hex key, got {} characters",
            hex.len()
        );
    }
    let mut key = [0u8; 16];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).context("invalid hex in key")?;
    }
    Ok(key)
}

pub fn decrypt_mv_mz_file(
    src: &Path,
    dest: &Path,
    key: Option<&[u8; 16]>,
    is_png: bool,
    dry_run: bool,
) -> Result<()> {
    let file = File::open(src).with_context(|| format!("failed to open {}", src.display()))?;
    if file.metadata()?.len() < (RPGMVP_HEADER_LEN * 2) as u64 {
        bail!("encrypted asset too short: {}", src.display());
    }

    let mut reader = BufReader::new(file);
    let mut skip_header = [0u8; RPGMVP_HEADER_LEN];
    let mut first_block = [0u8; RPGMVP_HEADER_LEN];
    reader.read_exact(&mut skip_header)?;
    reader.read_exact(&mut first_block)?;

    if is_png && key.is_none() {
        first_block = PNG_MAGIC_HEADER;
    } else if let Some(k) = key {
        for (b, kb) in first_block.iter_mut().zip(k.iter()) {
            *b ^= *kb;
        }
    } else {
        bail!("encryption key required for non-PNG assets (.ogg_ / .m4a_ / .rpgmvo / .rpgmvm)");
    }

    if !dry_run {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut writer = BufWriter::new(File::create(dest)?);
        writer.write_all(&first_block)?;
        io::copy(&mut reader, &mut writer)?;
        writer.flush()?;
    }

    Ok(())
}

pub fn patch_system_json(raw_json: &[u8]) -> Result<Vec<u8>> {
    let clean = raw_json.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_json);
    let mut val: Value = serde_json::from_slice(clean).context("failed to parse System.json")?;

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

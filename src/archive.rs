use crate::crypto::{derive_vxace_key_from_seed, xor_decrypt_stream};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

const DEFAULT_RGSSAD_KEY: u32 = 0xDEAD_CAFE;

pub fn safe_join(base: &Path, untrusted_rel: &str) -> Result<PathBuf> {
    let normalized = untrusted_rel.replace('\\', "/");
    let mut clean = PathBuf::new();

    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe path traversal component in archive entry: {untrusted_rel}");
            }
        }
    }

    if clean.as_os_str().is_empty() {
        bail!("empty archive entry path");
    }

    Ok(base.join(clean))
}

pub fn extract_rgss_archive(archive_path: &Path, out_dir: &Path, dry_run: bool) -> Result<usize> {
    let buf = fs::read(archive_path)
        .with_context(|| format!("failed to read archive {}", archive_path.display()))?;

    if buf.len() < 8 || &buf[0..7] != b"RGSSAD\0" {
        bail!("invalid RGSSAD header in {}", archive_path.display());
    }

    let version = buf[7];
    match version {
        1 | 2 => extract_v1_v2(&buf[8..], out_dir, dry_run),
        3 => extract_v3(&buf[8..], out_dir, dry_run),
        _ => bail!("unsupported RGSSAD archive version: {version}"),
    }
}

fn extract_v1_v2(data: &[u8], out_dir: &Path, dry_run: bool) -> Result<usize> {
    let mut pos = 0;
    let mut key = DEFAULT_RGSSAD_KEY;
    let mut count = 0;

    while pos < data.len() {
        if pos + 4 > data.len() {
            bail!("truncated entry name length");
        }
        let name_len = u32::from_le_bytes(data[pos..pos + 4].try_into()?) ^ key;
        key = key.wrapping_mul(7).wrapping_add(3);
        pos += 4;

        let name_len = name_len as usize;
        if pos + name_len + 4 > data.len() {
            bail!("truncated entry name or data length");
        }

        let mut name_bytes = data[pos..pos + name_len].to_vec();
        for b in &mut name_bytes {
            *b ^= (key & 0xFF) as u8;
            key = key.wrapping_mul(7).wrapping_add(3);
        }
        let entry_name = String::from_utf8(name_bytes).context("invalid UTF-8 entry name")?;
        pos += name_len;

        let data_len = (u32::from_le_bytes(data[pos..pos + 4].try_into()?) ^ key) as usize;
        key = key.wrapping_mul(7).wrapping_add(3);
        pos += 4;

        if pos + data_len > data.len() {
            bail!("truncated entry payload for {entry_name}");
        }

        let mut payload = data[pos..pos + data_len].to_vec();
        xor_decrypt_stream(&mut payload, key);
        pos += data_len;

        write_entry(out_dir, &entry_name, &payload, dry_run)?;
        count += 1;
    }

    Ok(count)
}

fn extract_v3(data: &[u8], out_dir: &Path, dry_run: bool) -> Result<usize> {
    if data.len() < 4 {
        bail!("truncated RGSS3A seed");
    }
    let seed = u32::from_le_bytes(data[0..4].try_into()?);
    let base_key = derive_vxace_key_from_seed(seed);
    let mut pos = 4;
    let mut count = 0;

    while pos + 16 <= data.len() {
        let offset = u32::from_le_bytes(data[pos..pos + 4].try_into()?) ^ base_key;
        if offset == 0 {
            break;
        }
        let size = (u32::from_le_bytes(data[pos + 4..pos + 8].try_into()?) ^ base_key) as usize;
        let entry_key = u32::from_le_bytes(data[pos + 8..pos + 12].try_into()?) ^ base_key;
        let name_len =
            (u32::from_le_bytes(data[pos + 12..pos + 16].try_into()?) ^ base_key) as usize;
        pos += 16;

        if pos + name_len > data.len() {
            bail!("truncated RGSS3A entry name");
        }

        let key_bytes = base_key.to_le_bytes();
        let name_bytes: Vec<u8> = data[pos..pos + name_len]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key_bytes[i % 4])
            .collect();
        let entry_name = String::from_utf8(name_bytes).context("invalid UTF-8 entry name")?;
        pos += name_len;

        let data_start = (offset as usize).saturating_sub(8);
        if data_start + size > data.len() {
            bail!("entry {entry_name} points past end of archive");
        }

        let mut payload = data[data_start..data_start + size].to_vec();
        xor_decrypt_stream(&mut payload, entry_key);

        write_entry(out_dir, &entry_name, &payload, dry_run)?;
        count += 1;
    }

    Ok(count)
}

fn write_entry(out_dir: &Path, entry_name: &str, payload: &[u8], dry_run: bool) -> Result<()> {
    let dest = safe_join(out_dir, entry_name)?;
    if !dry_run {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, payload)?;
    }
    Ok(())
}

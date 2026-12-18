use crate::archive::safe_join;
use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use std::fs;
use std::io::Read;
use std::path::Path;

pub fn is_rpgm_pak(pak_path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(pak_path) else {
        return false;
    };
    let mut header = [0u8; 4];
    use std::io::Read;
    if file.read_exact(&mut header).is_err() {
        return false;
    }

    &header == b"PAK\0" || is_zlib_header(&header)
}

pub fn decompress_zlib(compressed: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(compressed);
    let mut decompressed = Vec::new();
    decoder
        .read_to_end(&mut decompressed)
        .context("failed to inflate zlib stream")?;
    Ok(decompressed)
}

pub fn extract_pak_archive(pak_path: &Path, out_dir: &Path, dry_run: bool) -> Result<usize> {
    let buf = fs::read(pak_path)
        .with_context(|| format!("failed to read pak file {}", pak_path.display()))?;

    if buf.len() >= 8 && &buf[0..4] == b"PAK\0" {
        extract_structured_pak(&buf, out_dir, dry_run)
    } else if is_zlib_header(&buf) {
        let decompressed = decompress_zlib(&buf)?;
        let stem = pak_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unpacked");
        let dest = safe_join(out_dir, &format!("{stem}.bin"))?;

        if !dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, decompressed)?;
        }
        Ok(1)
    } else {
        bail!("unrecognized .pak format in {}", pak_path.display());
    }
}

fn is_zlib_header(buf: &[u8]) -> bool {
    if buf.len() < 2 {
        return false;
    }
    let cmf = buf[0];
    let flg = buf[1];
    (cmf & 0x0F) == 8 && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
}

fn extract_structured_pak(buf: &[u8], out_dir: &Path, dry_run: bool) -> Result<usize> {
    let entry_count = u32::from_le_bytes(buf[4..8].try_into()?) as usize;
    let mut pos = 8;
    let mut extracted = 0;

    for _ in 0..entry_count {
        if pos + 4 > buf.len() {
            bail!("truncated .pak entry path length");
        }
        let name_len = u32::from_le_bytes(buf[pos..pos + 4].try_into()?) as usize;
        pos += 4;

        if pos + name_len + 12 > buf.len() {
            bail!("truncated .pak entry metadata");
        }
        let entry_name =
            String::from_utf8(buf[pos..pos + name_len].to_vec()).context("invalid UTF-8 path")?;
        pos += name_len;

        let offset = u32::from_le_bytes(buf[pos..pos + 4].try_into()?) as usize;
        let comp_size = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into()?) as usize;
        let uncomp_size = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into()?) as usize;
        pos += 12;

        if offset + comp_size > buf.len() {
            bail!("entry {entry_name} points past end of .pak file");
        }

        let slice = &buf[offset..offset + comp_size];
        let payload = if comp_size == uncomp_size {
            slice.to_vec()
        } else {
            decompress_zlib(slice)
                .with_context(|| format!("failed to decompress entry {entry_name}"))?
        };

        let dest = safe_join(out_dir, &entry_name)?;
        if !dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, payload)?;
        }
        extracted += 1;
    }

    Ok(extracted)
}

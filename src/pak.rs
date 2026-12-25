use crate::archive::safe_join;
use anyhow::{Context, Result, bail};
use flate2::read::ZlibDecoder;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom};
use std::path::Path;

const IO_BUF_SIZE: usize = 64 * 1024;

pub fn is_rpgm_pak(pak_path: &Path) -> bool {
    let Ok(mut file) = File::open(pak_path) else {
        return false;
    };
    let mut header = [0u8; 4];
    if file.read_exact(&mut header).is_err() {
        return false;
    }

    &header == b"PAK\0" || is_zlib_header(&header)
}

pub fn extract_pak_archive(pak_path: &Path, out_dir: &Path, dry_run: bool) -> Result<usize> {
    let file = File::open(pak_path)
        .with_context(|| format!("failed to open pak file {}", pak_path.display()))?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, file);

    let mut header = [0u8; 4];
    if reader.read_exact(&mut header).is_err() {
        bail!("empty or truncated .pak file {}", pak_path.display());
    }

    if file_len >= 8 && &header == b"PAK\0" {
        extract_structured_pak(&mut reader, file_len, out_dir, dry_run)
    } else if is_zlib_header(&header) {
        let stem = pak_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unpacked");
        let dest = safe_join(out_dir, &format!("{stem}.bin"))?;

        if !dry_run {
            reader.seek(SeekFrom::Start(0))?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut decoder = ZlibDecoder::new(reader);
            let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&dest)?);
            io::copy(&mut decoder, &mut writer).context("failed to inflate zlib stream")?;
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

fn extract_structured_pak<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    out_dir: &Path,
    dry_run: bool,
) -> Result<usize> {
    let entry_count = read_u32_le(reader)? as usize;
    let mut extracted = 0;

    for _ in 0..entry_count {
        let name_len = read_u32_le(reader).context("truncated .pak entry path length")? as usize;
        if name_len > 4096 {
            bail!("unreasonable .pak entry path length: {name_len}");
        }

        let mut name_bytes = vec![0u8; name_len];
        reader
            .read_exact(&mut name_bytes)
            .context("truncated .pak entry path")?;
        let entry_name = String::from_utf8(name_bytes).context("invalid UTF-8 path")?;

        let offset = u64::from(read_u32_le(reader)?);
        let comp_size = u64::from(read_u32_le(reader)?);
        let uncomp_size = u64::from(read_u32_le(reader)?);

        let Some(end) = offset.checked_add(comp_size) else {
            bail!("integer overflow in .pak entry {entry_name}");
        };
        if end > file_len {
            bail!("entry {entry_name} points past end of .pak file");
        }

        let dest = safe_join(out_dir, &entry_name)?;
        if !dry_run {
            let table_pos = reader.stream_position()?;
            reader.seek(SeekFrom::Start(offset))?;

            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&dest)?);
            let mut limited = reader.take(comp_size);

            if comp_size == uncomp_size {
                io::copy(&mut limited, &mut writer)?;
            } else {
                let mut decoder = ZlibDecoder::new(limited);
                io::copy(&mut decoder, &mut writer)
                    .with_context(|| format!("failed to decompress entry {entry_name}"))?;
            }

            reader.seek(SeekFrom::Start(table_pos))?;
        }

        extracted += 1;
    }

    Ok(extracted)
}

fn read_u32_le<R: Read>(reader: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

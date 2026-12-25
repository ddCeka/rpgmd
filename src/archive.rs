use crate::crypto::{derive_vxace_key_from_seed, xor_decrypt_stream};
use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

const DEFAULT_RGSSAD_KEY: u32 = 0xDEAD_CAFE;
const IO_BUF_SIZE: usize = 16 * 1024;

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
    let file = File::open(archive_path)
        .with_context(|| format!("failed to open archive {}", archive_path.display()))?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(IO_BUF_SIZE, file);

    let mut header = [0u8; 8];
    if reader.read_exact(&mut header).is_err() || &header[0..7] != b"RGSSAD\0" {
        bail!("invalid RGSSAD header in {}", archive_path.display());
    }

    match header[7] {
        1 | 2 => extract_v1_v2(&mut reader, file_len, out_dir, dry_run),
        3 => extract_v3(&mut reader, file_len, out_dir, dry_run),
        v => bail!("unsupported RGSSAD archive version: {v}"),
    }
}

fn extract_v1_v2<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    out_dir: &Path,
    dry_run: bool,
) -> Result<usize> {
    let mut key = DEFAULT_RGSSAD_KEY;
    let mut count = 0;
    let mut stream_buf = [0u8; IO_BUF_SIZE];

    while reader.stream_position()? < file_len {
        let name_len = (read_u32_le(reader).context("truncated entry name length")? ^ key) as usize;
        key = key.wrapping_mul(7).wrapping_add(3);

        if name_len > 4096 {
            bail!("unreasonable entry name length: {name_len}");
        }

        let mut name_bytes = vec![0u8; name_len];
        reader
            .read_exact(&mut name_bytes)
            .context("truncated entry name")?;
        for b in &mut name_bytes {
            *b ^= (key & 0xFF) as u8;
            key = key.wrapping_mul(7).wrapping_add(3);
        }
        let entry_name = String::from_utf8(name_bytes).context("invalid UTF-8 entry name")?;

        let data_len = u64::from(read_u32_le(reader).context("truncated entry data length")? ^ key);
        key = key.wrapping_mul(7).wrapping_add(3);

        let pos = reader.stream_position()?;
        let Some(end) = pos.checked_add(data_len) else {
            bail!("integer overflow in entry {entry_name}");
        };
        if end > file_len {
            bail!("truncated entry payload for {entry_name}");
        }

        stream_decrypted_entry(
            reader,
            out_dir,
            &entry_name,
            data_len,
            key,
            dry_run,
            &mut stream_buf,
        )?;
        count += 1;
    }

    Ok(count)
}

fn extract_v3<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    out_dir: &Path,
    dry_run: bool,
) -> Result<usize> {
    let seed = read_u32_le(reader).context("truncated RGSS3A seed")?;
    let base_key = derive_vxace_key_from_seed(seed);
    let key_bytes = base_key.to_le_bytes();
    let mut count = 0;
    let mut stream_buf = [0u8; IO_BUF_SIZE];

    while reader.stream_position()? + 16 <= file_len {
        let offset = u64::from(read_u32_le(reader)? ^ base_key);
        if offset == 0 {
            break;
        }
        let size = u64::from(read_u32_le(reader)? ^ base_key);
        let entry_key = read_u32_le(reader)? ^ base_key;
        let name_len = (read_u32_le(reader)? ^ base_key) as usize;

        if name_len > 4096 {
            bail!("unreasonable RGSS3A entry name length: {name_len}");
        }

        let mut name_bytes = vec![0u8; name_len];
        reader
            .read_exact(&mut name_bytes)
            .context("truncated RGSS3A entry name")?;
        for (i, b) in name_bytes.iter_mut().enumerate() {
            *b ^= key_bytes[i % 4];
        }
        let entry_name = String::from_utf8(name_bytes).context("invalid UTF-8 entry name")?;

        let Some(end) = offset.checked_add(size) else {
            bail!("integer overflow in entry {entry_name}");
        };
        if end > file_len {
            bail!("entry {entry_name} points past end of archive");
        }

        let table_pos = reader.stream_position()?;
        reader.seek(SeekFrom::Start(offset))?;
        stream_decrypted_entry(
            reader,
            out_dir,
            &entry_name,
            size,
            entry_key,
            dry_run,
            &mut stream_buf,
        )?;
        reader.seek(SeekFrom::Start(table_pos))?;

        count += 1;
    }

    Ok(count)
}

fn stream_decrypted_entry<R: Read + Seek>(
    reader: &mut R,
    out_dir: &Path,
    entry_name: &str,
    mut remaining: u64,
    mut key: u32,
    dry_run: bool,
    buf: &mut [u8; IO_BUF_SIZE],
) -> Result<()> {
    let dest = safe_join(out_dir, entry_name)?;
    if dry_run {
        let skip = i64::try_from(remaining).context("archive entry too large to seek")?;
        reader.seek(SeekFrom::Current(skip))?;
        return Ok(());
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&dest)?);

    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let aligned_read = if remaining > to_read as u64 {
            to_read & !3
        } else {
            to_read
        };

        reader.read_exact(&mut buf[..aligned_read])?;
        key = xor_decrypt_stream(&mut buf[..aligned_read], key);
        writer.write_all(&buf[..aligned_read])?;
        remaining -= aligned_read as u64;
    }

    writer.flush()?;
    Ok(())
}

fn read_u32_le<R: Read>(reader: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

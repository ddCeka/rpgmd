mod archive;
mod crypto;
mod pak;
mod web_assets;

use anyhow::{Context, Result};
use clap::Parser;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(
    name = "rpgmd",
    version,
    about = "Decrypt RPG Maker archives and encrypted assets"
)]
struct Cli {
    /// Input game directory or archive file
    #[arg(short, long)]
    input: PathBuf,

    /// Output directory for decrypted files
    #[arg(short, long)]
    output: PathBuf,

    /// Optional 32-character hex key for MV/MZ
    #[arg(short, long)]
    key: Option<String>,

    /// Only extract/decrypt encrypted assets
    #[arg(long)]
    assets_only: bool,

    /// Preview actions without writing files to disk
    #[arg(long)]
    dry_run: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.input.is_file() {
        let ext = cli.input.extension().and_then(|s| s.to_str()).unwrap_or("");
        let count = if ext.eq_ignore_ascii_case("pak") {
            pak::extract_pak_archive(&cli.input, &cli.output, cli.dry_run)?
        } else {
            archive::extract_rgss_archive(&cli.input, &cli.output, cli.dry_run)?
        };
        println!("Extracted {count} files from {}", cli.input.display());
        return Ok(());
    }

    let key = match &cli.key {
        Some(k) => Some(web_assets::parse_hex_key(k)?),
        None => web_assets::discover_key(&cli.input).ok(),
    };

    let mut decrypted_count = 0;
    let mut copied_count = 0;

    for entry in WalkDir::new(&cli.input).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        match ext.as_str() {
            "rgssad" | "rgss2a" | "rgss3a" => {
                decrypted_count += archive::extract_rgss_archive(path, &cli.output, cli.dry_run)?;
            }
            "pak" => {
                decrypted_count += pak::extract_pak_archive(path, &cli.output, cli.dry_run)?;
            }
            "rpgmvp" | "png_" | "rpgmvo" | "ogg_" | "rpgmvm" | "m4a_" => {
                let is_png = matches!(ext.as_str(), "rpgmvp" | "png_");
                let new_ext = match ext.as_str() {
                    "rpgmvp" | "png_" => "png",
                    "rpgmvo" | "ogg_" => "ogg",
                    "rpgmvm" | "m4a_" => "m4a",
                    _ => unreachable!(),
                };

                let rel = path.strip_prefix(&cli.input)?;
                let dest = cli.output.join(rel).with_extension(new_ext);

                let data =
                    fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
                let plain = web_assets::decrypt_mv_mz_bytes(&data, key.as_deref(), is_png)?;

                if !cli.dry_run {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&dest, plain)?;
                }
                decrypted_count += 1;
            }
            _ if !cli.assets_only => {
                let rel = path.strip_prefix(&cli.input)?;
                let dest = cli.output.join(rel);
                let is_system_json = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("System.json"));

                if !cli.dry_run {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if is_system_json {
                        let raw = fs::read(path)?;
                        let patched = web_assets::patch_system_json(&raw)?;
                        fs::write(&dest, patched)?;
                    } else {
                        fs::copy(path, &dest).with_context(|| {
                            format!("failed to copy {} to {}", path.display(), dest.display())
                        })?;
                    }
                }
                copied_count += 1;
            }
            _ => {}
        }
    }

    let verb = if cli.dry_run {
        "Would process"
    } else {
        "Processed"
    };
    println!(
        "{verb} {decrypted_count} encrypted asset(s) and copied {copied_count} file(s) into {}",
        cli.output.display()
    );

    Ok(())
}

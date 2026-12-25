mod archive;
mod cheat_menu;
mod crypto;
mod pak;
mod web_assets;

use anyhow::{Context, Result};
use clap::Parser;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[allow(clippy::struct_excessive_bools)]
#[command(
    name = "rpgmd",
    version,
    about = "Decrypt RPG Maker archives and encrypted assets"
)]
struct Cli {
    /// Input game directory or archive file
    #[arg(default_value = ".")]
    input: PathBuf,

    /// Output directory
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Optional 32-character hex key for MV/MZ
    #[arg(short, long)]
    key: Option<String>,

    /// Only extract/decrypt encrypted assets
    #[arg(long)]
    assets_only: bool,

    /// Keep original archives and assets
    #[arg(long)]
    keep: bool,

    /// Only inject or remove plugins
    #[arg(
        short,
        long,
        visible_alias = "no-decrypt",
        conflicts_with = "assets_only"
    )]
    plugin_only: bool,

    /// Inject `Cheat_Menu` plugin for MV/MZ
    #[arg(short, long)]
    cheat_menu: bool,

    /// Remove `Cheat_Menu` plugin and restore
    #[arg(short, long, conflicts_with = "cheat_menu")]
    remove_cheat_menu: bool,

    /// Preview actions without extraction
    #[arg(long)]
    dry_run: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let output_dir = match &cli.output {
        Some(out) => out.clone(),
        None if cli.input.is_file() => cli
            .input
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        None => cli.input.clone(),
    };

    if cli.cheat_menu || cli.remove_cheat_menu {
        cheat_menu::ensure_mv_mz_target(&cli.input)?;
    }

    if cli.plugin_only {
        if !cli.cheat_menu && !cli.remove_cheat_menu {
            anyhow::bail!(
                "--plugin-only (-p) requires --cheat-menu (-c) or --remove-cheat-menu (-r)"
            );
        }

        if cli.cheat_menu {
            cheat_menu::inject(&cli.input, &output_dir, cli.dry_run)?;
        } else {
            cheat_menu::remove(&cli.input, &output_dir, cli.dry_run)?;
        }
        return Ok(());
    }

    if cli.input.is_file() {
        let ext = cli.input.extension().and_then(|s| s.to_str()).unwrap_or("");
        let count = if ext.eq_ignore_ascii_case("pak") {
            pak::extract_pak_archive(&cli.input, &output_dir, cli.dry_run)?
        } else {
            archive::extract_rgss_archive(&cli.input, &output_dir, cli.dry_run)?
        };
        if !cli.keep && !cli.dry_run {
            fs::remove_file(&cli.input)?;
        }
        println!("Extracted {count} file(s) into {}", output_dir.display());
        return Ok(());
    }

    process_directory(&cli, &output_dir)
}

fn process_directory(cli: &Cli, output_dir: &Path) -> Result<()> {
    if !cli.dry_run {
        fs::create_dir_all(output_dir)?;
    }

    let in_place = cli.input.canonicalize().ok() == output_dir.canonicalize().ok();
    let should_remove_originals = in_place && !cli.keep && !cli.dry_run;

    let key = match &cli.key {
        Some(k) => Some(web_assets::parse_hex_key(k)?),
        None => web_assets::discover_key(&cli.input).ok(),
    };

    let decrypted_count = AtomicUsize::new(0);
    let copied_count = AtomicUsize::new(0);
    let to_remove = Mutex::new(Vec::new());

    WalkDir::new(&cli.input)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .par_bridge()
        .try_for_each(|entry| -> Result<()> {
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            match ext.as_str() {
                "rgssad" | "rgss2a" | "rgss3a" => {
                    let n = archive::extract_rgss_archive(path, output_dir, cli.dry_run)?;
                    if should_remove_originals {
                        to_remove.lock().unwrap().push(path.to_path_buf());
                    }
                    decrypted_count.fetch_add(n, Ordering::Relaxed);
                }
                "pak" if pak::is_rpgm_pak(path) => {
                    let n = pak::extract_pak_archive(path, output_dir, cli.dry_run)?;
                    if should_remove_originals {
                        to_remove.lock().unwrap().push(path.to_path_buf());
                    }
                    decrypted_count.fetch_add(n, Ordering::Relaxed);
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
                    let dest = output_dir.join(rel).with_extension(new_ext);

                    web_assets::decrypt_mv_mz_file(path, &dest, key.as_ref(), is_png, cli.dry_run)?;
                    if should_remove_originals {
                        to_remove.lock().unwrap().push(path.to_path_buf());
                    }
                    decrypted_count.fetch_add(1, Ordering::Relaxed);
                }
                _ if !cli.assets_only => {
                    let is_system_json = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("System.json"));

                    if in_place && !is_system_json {
                        return Ok(());
                    }

                    let rel = path.strip_prefix(&cli.input)?;
                    let dest = output_dir.join(rel);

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
                    copied_count.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }

            Ok(())
        })?;

    if should_remove_originals {
        for path in to_remove.into_inner().unwrap() {
            fs::remove_file(&path)
                .with_context(|| format!("failed to remove original {}", path.display()))?;
        }
    }

    let verb = if cli.dry_run {
        "Would process"
    } else {
        "Processed"
    };
    println!(
        "{verb} {} encrypted asset(s) and copied/patched {} file(s) in {}",
        decrypted_count.load(Ordering::Relaxed),
        copied_count.load(Ordering::Relaxed),
        output_dir.display()
    );
    if cli.cheat_menu {
        cheat_menu::inject(&cli.input, output_dir, cli.dry_run)?;
    } else if cli.remove_cheat_menu {
        cheat_menu::remove(&cli.input, output_dir, cli.dry_run)?;
    }

    Ok(())
}

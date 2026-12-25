use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

const CHEAT_MENU_PLUGIN_NAME: &str = "Cheat_Menu";
const CHEAT_MENU_JS: &str = include_str!("assets/Cheat_Menu.js");
const CHEAT_MENU_CSS: &str = include_str!("assets/Cheat_Menu.css");

struct PluginPaths {
    source_manifest: PathBuf,
    target_manifest: PathBuf,
    target_plugins_dir: PathBuf,
    backup_manifest: PathBuf,
    js_file: PathBuf,
    css_file: PathBuf,
}

pub fn find_plugins_manifest(base_dir: &Path) -> Option<PathBuf> {
    [
        base_dir.join("plugins.js"),
        base_dir.join("js/plugins.js"),
        base_dir.join("www/js/plugins.js"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

pub fn ensure_mv_mz_target(input: &Path) -> Result<()> {
    if input.is_file() {
        bail!(
            "--cheat-menu and --remove-cheat-menu require an RPG Maker MV/MZ game directory, not a single archive file"
        );
    }
    if find_plugins_manifest(input).is_none() {
        bail!(
            "Cheat Menu only supports RPG Maker MV/MZ games (plugins.js not found in {})",
            input.display()
        );
    }
    Ok(())
}

fn resolve_plugin_paths(search_dir: &Path, target_dir: &Path) -> Result<PluginPaths> {
    let source_manifest = find_plugins_manifest(search_dir).with_context(|| {
        format!(
            "plugins.js not found in {} (Cheat Menu only supports RPG Maker MV/MZ)",
            search_dir.display()
        )
    })?;

    let rel_manifest = source_manifest
        .strip_prefix(search_dir)
        .unwrap_or(&source_manifest);
    let target_manifest = target_dir.join(rel_manifest);
    let target_plugins_dir = target_manifest
        .parent()
        .context("invalid plugins.js parent path")?
        .join("plugins");

    let backup_manifest = target_manifest.with_extension("js.bak");
    let js_file = target_plugins_dir.join("Cheat_Menu.js");
    let css_file = target_plugins_dir.join("Cheat_Menu.css");

    Ok(PluginPaths {
        source_manifest,
        target_manifest,
        target_plugins_dir,
        backup_manifest,
        js_file,
        css_file,
    })
}

pub fn inject(search_dir: &Path, target_dir: &Path, dry_run: bool) -> Result<()> {
    let paths = resolve_plugin_paths(search_dir, target_dir)?;

    let raw = fs::read_to_string(&paths.source_manifest)
        .with_context(|| format!("failed to read {}", paths.source_manifest.display()))?;
    let mut plugins = parse_plugins_js(&raw)
        .with_context(|| format!("failed to parse {}", paths.source_manifest.display()))?;

    if plugins
        .iter()
        .any(|p| p["name"].as_str() == Some(CHEAT_MENU_PLUGIN_NAME))
    {
        println!(
            "Cheat_Menu is already registered in {}",
            paths.target_manifest.display()
        );
        return Ok(());
    }

    if dry_run {
        println!(
            "Would inject Cheat_Menu into {} and {}",
            paths.target_manifest.display(),
            paths.target_plugins_dir.display()
        );
        return Ok(());
    }

    if !paths.target_manifest.exists() {
        if let Some(parent) = paths.target_manifest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&paths.source_manifest, &paths.target_manifest).with_context(|| {
            format!(
                "failed to copy {} to {}",
                paths.source_manifest.display(),
                paths.target_manifest.display()
            )
        })?;
    }

    if !paths.backup_manifest.exists() {
        fs::copy(&paths.target_manifest, &paths.backup_manifest)
            .with_context(|| format!("failed to backup {}", paths.target_manifest.display()))?;
    }

    plugins.push(json!({
        "name": CHEAT_MENU_PLUGIN_NAME,
        "status": true,
        "description": "RPG Maker MV/MZ Cheat Menu Plugin",
        "parameters": {}
    }));

    write_plugins_js(&paths.target_manifest, &plugins)?;

    fs::create_dir_all(&paths.target_plugins_dir)?;
    fs::write(&paths.js_file, CHEAT_MENU_JS)?;
    fs::write(&paths.css_file, CHEAT_MENU_CSS)?;

    println!(
        "Injected Cheat_Menu into {}",
        paths.target_plugins_dir.display()
    );
    Ok(())
}

pub fn remove(search_dir: &Path, target_dir: &Path, dry_run: bool) -> Result<()> {
    let paths = resolve_plugin_paths(search_dir, target_dir)?;

    if dry_run {
        println!(
            "Would remove Cheat_Menu from {} and delete assets in {}",
            paths.target_manifest.display(),
            paths.target_plugins_dir.display()
        );
        return Ok(());
    }

    if !paths.target_manifest.exists() {
        if let Some(parent) = paths.target_manifest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&paths.source_manifest, &paths.target_manifest)?;
    }

    if paths.backup_manifest.exists() {
        fs::rename(&paths.backup_manifest, &paths.target_manifest)
            .with_context(|| format!("failed to restore {}", paths.backup_manifest.display()))?;
        println!("Restored {} from backup", paths.target_manifest.display());
    } else if paths.target_manifest.exists() {
        let raw = fs::read_to_string(&paths.target_manifest)
            .with_context(|| format!("failed to read {}", paths.target_manifest.display()))?;

        if let Ok(mut plugins) = parse_plugins_js(&raw) {
            let before_len = plugins.len();
            plugins.retain(|p| p["name"].as_str() != Some(CHEAT_MENU_PLUGIN_NAME));
            if plugins.len() < before_len {
                write_plugins_js(&paths.target_manifest, &plugins)?;
                println!(
                    "Removed Cheat_Menu entry from {}",
                    paths.target_manifest.display()
                );
            }
        }
    }

    for file in [&paths.js_file, &paths.css_file] {
        if file.is_file() {
            fs::remove_file(file)
                .with_context(|| format!("failed to remove {}", file.display()))?;
            println!("Removed {}", file.display());
        }
    }

    Ok(())
}

fn parse_plugins_js(raw: &str) -> Result<Vec<Value>> {
    let clean = raw.trim_start_matches('\u{FEFF}');
    let after_ident = clean
        .find("$plugins")
        .map(|idx| &clean[idx + "$plugins".len()..])
        .unwrap_or(clean);

    let (_, after_eq) = after_ident
        .split_once('=')
        .context("invalid $plugins assignment in plugins.js")?;

    let trimmed = after_eq.trim().trim_end_matches(';').trim();
    serde_json::from_str(trimmed).context("failed to parse $plugins JSON array")
}

fn write_plugins_js(path: &Path, plugins: &[Value]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let updated = format!(
        "// Generated by RPG Maker.\n// Do not edit this file directly.\nvar $plugins =\n{};\n",
        serde_json::to_string_pretty(plugins)?
    );
    fs::write(path, updated).with_context(|| format!("failed to write {}", path.display()))
}

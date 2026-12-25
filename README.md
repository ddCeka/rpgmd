# rpgmd

A fast, self-contained CLI tool written in Rust for decrypting and unpacking RPG Maker archives and encrypted assets.

Inspired by [rpgm-decrypt](https://github.com/rolanfreeman6-png/rpgm-decrypt), `rpgmd` is built as a standalone Unix-style command-line utility designed for in-place extraction, automatic `System.json` patching, optional MV/MZ Cheat Menu injection, and parallel file processing.

## Supported Formats

| Engine | Archive / Encrypted Formats | Output Format |
| :--- | :--- | :--- |
| **RPG Maker XP** | `.rgssad` | Unpacked project assets (`Data/`, `Graphics/`, etc.) |
| **RPG Maker VX** | `.rgss2a` | Unpacked project assets |
| **RPG Maker VX Ace** | `.rgss3a` | Unpacked project assets |
| **RPG Maker MV** | `.rpgmvp`, `.rpgmvo`, `.rpgmvm` | `.png`, `.ogg`, `.m4a` |
| **RPG Maker MZ** | `.png_`, `.ogg_`, `.m4a_`, `.pak` (zlib / `PAK\0`) | `.png`, `.ogg`, `.m4a`, unpacked `.pak` assets |

## Features

- **In-Place Extraction by Default:** Run `rpgmd` directly inside a game folder to decrypt assets, patch `System.json`, and remove encrypted originals automatically.
- **Automatic Key Discovery:** Extracts the encryption key from `data/System.json` or `js/rpg_core.js` automatically (with keyless PNG header restoration fallback).
- **Playable Output:** Automatically sets `"hasEncryptedImages": false` and `"hasEncryptedAudio": false` in `System.json` so the game runs immediately from the decrypted files.
- **Built-In Cheat Menu Injector (MV/MZ):** Optionally injects or removes a `Cheat_Menu` plugin (`plugins.js` + `Cheat_Menu.js`/`.css`) with automatic `.bak` backup and restoration, ideal for desktop NW.js and Android JoiPlay.
- **Safe Archive Unpacking:** Validates archive paths to prevent Zip-Slip directory traversal and safely ignores Chromium/NW.js DataPack `.pak` files (such as `locales/*.pak`).
- **Fast & Self-Contained:** Uses `rayon` for multi-threaded asset decryption and pure-Rust `flate2` for zlib decompression, with embedded plugin assets and no external runtime DLLs or shared libraries required.
- **Streaming & Low Memory:** Streams large `.rgss3a`/`.pak` archives and audio/image files using constant ~16 KB per-thread buffers instead of loading entire archives into RAM, alongside multi-threaded traversal via `rayon`.
- **Safe Archive Unpacking:** Validates archive paths to prevent Zip-Slip directory traversal, defers in-place deletion of originals until the entire run succeeds, and safely ignores Chromium/NW.js DataPack `.pak` files (such as `locales/*.pak`).

## Installation

### Prebuilt Binaries

Download prebuilt binaries for **Linux** (`x86_64-gnu` / static `x86_64-musl`) and **Windows** (`x86_64-msvc`) from the [Releases](https://github.com/ddCeka/rpgmd/releases/latest) page.

### From Source (via Cargo)

```bash
git clone https://github.com/ddCeka/rpgmd.git
cd rpgmd
cargo install --path .
```

This builds the release binary and installs `rpgmd` into `~/.cargo/bin` (ensure it is in your `$PATH`).

## Usage

```text
rpgmd [OPTIONS] [INPUT]
```

## CLI Options

| Flag / Argument | Description |
| :--- | :--- |
| `[INPUT]` | Input game directory or archive file (defaults to `.`) |
| `-o, --output <OUTPUT>` | Output directory (defaults to input directory for in-place extraction) |
| `-k, --key <KEY>` | Optional 32-character hex key for MV/MZ (auto-detected if omitted) |
| `--assets-only` | Only extract/decrypt encrypted assets (skip copying unencrypted game files) |
| `--keep` | Keep original encrypted archives and assets instead of deleting them in-place |
| `-p, --plugin-only` | Only inject or remove plugins without decrypting/copying game assets (alias: `--no-decrypt`) |
| `-c, --cheat-menu` | Inject the `Cheat_Menu` plugin into an RPG Maker MV/MZ game |
| `-r, --remove-cheat-menu` | Remove the `Cheat_Menu` plugin and restore `plugins.js` |
| `--dry-run` | Preview actions without writing or deleting files |
| `-h, --help` | Print help information |
| `-V, --version` | Print version information |

## Cheat Menu Controls (MV / MZ)

- **Open / Close Menu:** Press `1`
- **Switch Tabs / Adjust Values:** Press `2`–`0`, `-`, or tap the `←` / `→` buttons directly on touchscreens (such as JoiPlay)
- **Move Overlay Position:** Press `` ` `` or `~`, or tap the **Cheat** header

### Common Examples

```bash
# Decrypt and unpack the current game directory in-place (removes encrypted originals)
rpgmd

# Decrypt in-place, but keep original encrypted archives/assets as backups
rpgmd --keep

# Preview what will be extracted or modified without touching disk
rpgmd --dry-run

# Extract a single archive file in-place
rpgmd Game.rgss3a

# Decrypt into a separate output directory (leaves source directory untouched)
rpgmd ./MyGame -o ./MyGame_Decrypted

# Extract only encrypted assets without copying unencrypted game files
rpgmd ./MyGame -o ./AssetsOnly --assets-only

# Provide a custom 32-character hex key manually
rpgmd ./MyGame -k d41d8cd98f00b204e9800998ecf8427e

# Decrypt an MV/MZ game and inject the Cheat Menu plugin in one pass
rpgmd ./MyGame -c

# Inject only the Cheat Menu plugin without decrypting/scanning game assets
rpgmd ./MyGame -c -p

# Remove the Cheat Menu plugin and restore plugins.js from backup
rpgmd ./MyGame -r -p
```

## License

```
   Copyright 2026 ddCeka

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

Licensed under the [Apache License, Version 2.0](LICENSE).

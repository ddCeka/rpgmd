use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rpgmd_{}_{}_{}_{}",
            prefix,
            std::process::id(),
            nanos,
            id
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn xor_stream(data: &mut [u8], mut key: u32) {
    for chunk in data.chunks_mut(4) {
        let kb = key.to_le_bytes();
        for (b, k) in chunk.iter_mut().zip(kb.iter()) {
            *b ^= *k;
        }
        if chunk.len() == 4 {
            key = key.wrapping_mul(7).wrapping_add(3);
        }
    }
}

fn build_rgss3a(seed: u32, entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let base_key = seed.wrapping_mul(9).wrapping_add(3);
    let key_bytes = base_key.to_le_bytes();

    // Header (8) + Seed (4) + Table entries (16 + name_len each) + Null terminator (16)
    let table_size: usize = entries
        .iter()
        .map(|(name, _, _)| 16 + name.len())
        .sum::<usize>()
        + 16;
    let mut current_offset = 12 + table_size;

    let mut out = Vec::new();
    out.extend_from_slice(b"RGSSAD\0\x03");
    out.extend_from_slice(&seed.to_le_bytes());

    let mut payloads = Vec::new();
    for &(name, entry_key, plain) in entries {
        let size = plain.len() as u32;
        out.extend_from_slice(&((current_offset as u32) ^ base_key).to_le_bytes());
        out.extend_from_slice(&(size ^ base_key).to_le_bytes());
        out.extend_from_slice(&(entry_key ^ base_key).to_le_bytes());
        out.extend_from_slice(&((name.len() as u32) ^ base_key).to_le_bytes());

        let mut enc_name = name.as_bytes().to_vec();
        for (i, b) in enc_name.iter_mut().enumerate() {
            *b ^= key_bytes[i % 4];
        }
        out.extend_from_slice(&enc_name);

        let mut enc_payload = plain.to_vec();
        xor_stream(&mut enc_payload, entry_key);
        payloads.push(enc_payload);

        current_offset += plain.len();
    }

    // Terminator entry: offset ^ base_key == 0 => write base_key
    out.extend_from_slice(&base_key.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for payload in payloads {
        out.extend_from_slice(&payload);
    }

    out
}

fn build_structured_pak(entries: &[(&str, &[u8])]) -> Vec<u8> {
    // Header "PAK\0" (4) + entry_count (4) + table
    let table_size: usize = entries.iter().map(|(name, _)| 16 + name.len()).sum();
    let mut current_offset = 8 + table_size;

    let mut out = Vec::new();
    out.extend_from_slice(b"PAK\0");
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for &(name, plain) in entries {
        let len = plain.len() as u32;
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(current_offset as u32).to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes()); // comp_size == uncomp_size (stored)
        out.extend_from_slice(&len.to_le_bytes());
        current_offset += plain.len();
    }

    for &(_, plain) in entries {
        out.extend_from_slice(plain);
    }

    out
}

#[test]
fn cli_extracts_rgss3a_and_removes_original_by_default() {
    let tmp = TempDir::new("rgss3a");
    let archive_path = tmp.path().join("Game.rgss3a");
    let expected_payload = b"Hello from VX Ace Data/Actors.rvdata2!";
    let archive_bytes = build_rgss3a(
        0x1234_5678,
        &[("Data\\Actors.rvdata2", 0xABCD_0102, expected_payload)],
    );
    fs::write(&archive_path, archive_bytes).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rpgmd"))
        .arg(&archive_path)
        .output()
        .expect("failed to execute rpgmd");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !archive_path.exists(),
        "original archive should be deleted without --keep"
    );

    let extracted = tmp.path().join("Data/Actors.rvdata2");
    assert_eq!(fs::read(&extracted).unwrap(), expected_payload);
}

#[test]
fn cli_extracts_structured_pak_with_keep() {
    let tmp = TempDir::new("pak");
    let pak_path = tmp.path().join("assets.pak");
    let payload = b"Structured PAK asset payload";
    let pak_bytes = build_structured_pak(&[("Graphics/System/Window.png", payload)]);
    fs::write(&pak_path, pak_bytes).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rpgmd"))
        .arg(&pak_path)
        .arg("--keep")
        .output()
        .expect("failed to execute rpgmd");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(pak_path.exists(), "--keep should preserve original .pak");
    assert_eq!(
        fs::read(tmp.path().join("Graphics/System/Window.png")).unwrap(),
        payload
    );
}

#[test]
fn cli_decrypts_mv_mz_assets_and_patches_system_json() {
    let tmp = TempDir::new("mvmz");
    fs::create_dir_all(tmp.path().join("data")).unwrap();
    fs::create_dir_all(tmp.path().join("img/pictures")).unwrap();
    fs::create_dir_all(tmp.path().join("audio/bgm")).unwrap();

    let hex_key = "00112233445566778899aabbccddeeff";
    let key_bytes: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    let system_json = format!(
        r#"{{
            "gameTitle": "TestGame",
            "hasEncryptedImages": true,
            "hasEncryptedAudio": true,
            "encryptionKey": "{hex_key}"
        }}"#
    );
    fs::write(tmp.path().join("data/System.json"), system_json).unwrap();

    // Build synthetic encrypted .rpgmvp and .rpgmvo files (16-byte fake header + XORed first 16 bytes + body)
    let plain_body = b"0123456789ABCDEF_rest_of_asset_stream_data";
    let mut enc_first_16 = [0u8; 16];
    enc_first_16.copy_from_slice(&plain_body[..16]);
    for (b, k) in enc_first_16.iter_mut().zip(key_bytes.iter()) {
        *b ^= *k;
    }

    let mut enc_file = Vec::from([0xAAu8; 16]); // RPGMV fake header
    enc_file.extend_from_slice(&enc_first_16);
    enc_file.extend_from_slice(&plain_body[16..]);

    let rpgmvp = tmp.path().join("img/pictures/Hero.rpgmvp");
    let rpgmvo = tmp.path().join("audio/bgm/Theme.rpgmvo");
    fs::write(&rpgmvp, &enc_file).unwrap();
    fs::write(&rpgmvo, &enc_file).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rpgmd"))
        .arg(tmp.path())
        .output()
        .expect("failed to execute rpgmd");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(!rpgmvp.exists());
    assert!(!rpgmvo.exists());
    assert_eq!(
        fs::read(tmp.path().join("img/pictures/Hero.png")).unwrap(),
        plain_body
    );
    assert_eq!(
        fs::read(tmp.path().join("audio/bgm/Theme.ogg")).unwrap(),
        plain_body
    );

    let patched_sys = fs::read_to_string(tmp.path().join("data/System.json")).unwrap();
    assert!(patched_sys.contains(r#""hasEncryptedImages": false"#));
    assert!(patched_sys.contains(r#""hasEncryptedAudio": false"#));
}

#[test]
fn cli_rejects_zip_slip_path_traversal() {
    let tmp = TempDir::new("zipslip");
    let archive_path = tmp.path().join("evil.rgss3a");
    let archive_bytes = build_rgss3a(0x9999_1111, &[("../escaped.txt", 0x1111_2222, b"evil")]);
    fs::write(&archive_path, archive_bytes).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rpgmd"))
        .arg(&archive_path)
        .output()
        .expect("failed to execute rpgmd");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsafe path traversal component"));
    assert!(
        archive_path.exists(),
        "failed extraction must not delete original archive"
    );
}

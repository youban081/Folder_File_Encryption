//! Structure-aware mutation fuzzing suite for `.ffen` headers, chunked AEAD streams,
//! Keystore JSON envelopes, and vault decryption/inspection parsers.
//!
//! Runs deterministically on all platforms (Windows/Linux/macOS) without requiring
//! nightly libFuzzer toolchains, exercising tens of thousands of valid and adversarial
//! inputs to ensure no panics, integer overflows, or excessive memory allocations.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use ffen::crypto::{
    decrypt_stream, encrypt_stream, verify_stream, CipherSuite, EvaultHeader, Key256, LayerKind,
};
use ffen::keystore::{KdfParams, Keystore};
use ffen::pipeline::{decrypt_vault, encrypt_path, inspect_vault, EncryptOptions};
use uuid::Uuid;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !out.is_empty() => {
                    // Single bit flip
                    let idx = self.next_usize(out.len());
                    let bit = 1u8 << self.next_usize(8);
                    out[idx] ^= bit;
                }
                1 if !out.is_empty() => {
                    // Overwrite byte with interesting boundary value
                    const INTERESTING: &[u8] = &[0x00, 0x01, 0x02, 0x7F, 0x80, 0xFE, 0xFF];
                    let idx = self.next_usize(out.len());
                    out[idx] = INTERESTING[self.next_usize(INTERESTING.len())];
                }
                2 if !out.is_empty() => {
                    // Truncate at random offset
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                3 => {
                    // Append random trailing bytes
                    let extra = 1 + self.next_usize(32);
                    let start = out.len();
                    out.resize(start + extra, 0);
                    self.fill_bytes(&mut out[start..]);
                }
                4 if out.len() >= 4 => {
                    // Overwrite 4-byte LE integer with extreme values (chunk_size / ct_len)
                    const EXTREMES: &[u32] = &[
                        0,
                        1,
                        15,
                        16,
                        17,
                        0xFFFF,
                        64 * 1024 * 1024 + 1,
                        u32::MAX - 16,
                        u32::MAX,
                    ];
                    let idx = self.next_usize(out.len() - 3);
                    let val = EXTREMES[self.next_usize(EXTREMES.len())].to_le_bytes();
                    out[idx..idx + 4].copy_from_slice(&val);
                }
                _ => {
                    // Completely random short buffer
                    let len = self.next_usize(128);
                    out.resize(len, 0);
                    self.fill_bytes(&mut out);
                }
            }
        }
        out
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ffen_fuzz_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp fuzz dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fuzz_evault_header_parser() {
    let mut rng = XorShift64::new(0xFFEA_0001);
    let seed_aes = EvaultHeader::new(
        CipherSuite::Aes256Gcm,
        LayerKind::File,
        4096,
        Uuid::new_v4(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let seed_xchacha = EvaultHeader::new(
        CipherSuite::XChaCha20Poly1305,
        LayerKind::OuterWrapper,
        65_536,
        Uuid::new_v4(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    // Valid seeds must always parse cleanly.
    assert!(EvaultHeader::read_from(&mut Cursor::new(&seed_aes)).is_ok());
    assert!(EvaultHeader::read_from(&mut Cursor::new(&seed_xchacha)).is_ok());
    assert!(EvaultHeader::read_from(&mut Cursor::new(&[][..])).is_err());

    for i in 0..50_000usize {
        let seed = if i % 2 == 0 { &seed_aes } else { &seed_xchacha };
        let mutated = rng.mutate(seed);
        let _ = EvaultHeader::read_from(&mut Cursor::new(&mutated));
    }
}

#[test]
fn fuzz_aead_stream_decrypt_and_verify() {
    let mut rng = XorShift64::new(0xFFEA_0002);
    let key = Key256::generate();
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();

    let mut enc_aes = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&payload),
        &mut enc_aes,
        &key,
        CipherSuite::Aes256Gcm,
        LayerKind::File,
        Uuid::new_v4(),
        1024,
        |_| {},
    )
    .expect("encrypt aes seed");

    let mut enc_xchacha = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&payload),
        &mut enc_xchacha,
        &key,
        CipherSuite::XChaCha20Poly1305,
        LayerKind::OuterWrapper,
        Uuid::new_v4(),
        1024,
        |_| {},
    )
    .expect("encrypt xchacha seed");

    assert!(verify_stream(&mut Cursor::new(&enc_aes), &key).is_ok());
    assert!(verify_stream(&mut Cursor::new(&enc_xchacha), &key).is_ok());

    let mut out = Vec::new();
    for i in 0..10_000usize {
        let seed = if i % 2 == 0 { &enc_aes } else { &enc_xchacha };
        let mutated = rng.mutate(seed);
        if mutated == *seed {
            continue;
        }
        // Any mutated ciphertext MUST be rejected by AEAD authentication or framing checks.
        assert!(
            verify_stream(&mut Cursor::new(&mutated), &key).is_err(),
            "mutated ciphertext unexpectedly passed verify_stream at iteration {i}"
        );
        out.clear();
        assert!(
            decrypt_stream(&mut Cursor::new(&mutated), &mut out, &key, |_| {}).is_err(),
            "mutated ciphertext unexpectedly passed decrypt_stream at iteration {i}"
        );
    }
}

#[test]
fn fuzz_keystore_envelope_parser() {
    let tmp = TempDirGuard::new("ks_env");
    let db_path = tmp.0.join("seed_keystore.ffen.db");
    let probe_path = tmp.0.join("probe.ffen.db");

    let (ks, _) = Keystore::initialize_with_params(
        &db_path,
        "fuzz-master-pass-123",
        KdfParams {
            m_cost: 16_384,
            t_cost: 2,
            p_cost: 1,
        },
    )
    .expect("init seed keystore");
    drop(ks);

    let valid_seed = fs::read(&db_path).expect("read seed keystore");
    Keystore::verify_backup(&db_path).expect("seed keystore valid");

    let mut rng = XorShift64::new(0xFFEA_0003);
    for _ in 0..2_000usize {
        let mutated = rng.mutate(&valid_seed);
        fs::write(&probe_path, &mutated).expect("write probe");
        let _ = Keystore::verify_backup(&probe_path);
    }
}

#[test]
fn fuzz_pipeline_inspect_and_decrypt_vault() {
    let tmp = TempDirGuard::new("vault_fuzz");
    let db_path = tmp.0.join("keystore.ffen.db");
    let src_dir = tmp.0.join("src");
    let vault_dir = tmp.0.join("vaults");
    let out_dir = tmp.0.join("out");
    let probe_vault = tmp.0.join("mutated.ffen");

    fs::create_dir_all(&src_dir).expect("create src");
    fs::write(src_dir.join("hello.txt"), b"fuzz target payload 12345").expect("write hello");

    let (mut ks, _) = Keystore::initialize_with_params(
        &db_path,
        "fuzz-vault-pass-123",
        KdfParams {
            m_cost: 16_384,
            t_cost: 2,
            p_cost: 1,
        },
    )
    .expect("init keystore");

    let enc = encrypt_path(
        &src_dir,
        &vault_dir,
        &mut ks,
        &EncryptOptions::default(),
        None,
    )
    .expect("encrypt seed folder");
    let valid_vault = fs::read(&enc.vault_path).expect("read seed vault");

    let mut rng = XorShift64::new(0xFFEA_0004);
    for i in 0..200usize {
        let mutated = rng.mutate(&valid_vault);
        if mutated == valid_vault {
            continue;
        }
        fs::write(&probe_vault, &mutated).expect("write mutated vault");
        let _ = inspect_vault(&probe_vault, &ks);
        let dec_res = decrypt_vault(&probe_vault, &out_dir, &ks, None);
        assert!(
            dec_res.is_err(),
            "mutated vault unexpectedly decrypted at iteration {i}"
        );
        // Failed decryption must never leave partial plaintext in output_dir.
        assert!(
            !out_dir.join("src").exists(),
            "failed decryption left partial output in out_dir at iteration {i}"
        );
    }
}

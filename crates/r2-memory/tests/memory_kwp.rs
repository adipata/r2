// MemoryProvider AES-KWP over data (`encrypt`/`decrypt … kwp`, spec §5.8): RFC 5649
// section 6 known answers, every key size, a multi-kilobyte payload, the RFC's input rules
// and the integrity failures. An r2 addition, so there is no c2 test to port.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use r2_core::error::ErrorKind;
use r2_core::keys::KeyInfo;
use r2_memory::MemoryProvider;
use r2_provider::{MechanismInvocation, Provider};
use support::*;

/// RFC 5649 section 6: the 192-bit KEK of both examples.
const RFC_KEK: &str = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8";
/// (key data, wrapped) of the 20-octet and the 7-octet example.
const RFC_VECTORS: [(&str, &str); 2] = [
    (
        "c37b7e6492584340bed12207808941155068f738",
        "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
    ),
    ("466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"),
];
const INTEGRITY: &str = "AES-KWP unwrap failed: integrity check failed (wrong key or altered data)";

fn kwp() -> MechanismInvocation {
    mech("AES-KWP", &[])
}

fn with_key(key: &[u8]) -> (MemoryProvider, KeyInfo) {
    let provider = make();
    let info = import_aes(&provider, key, "kek", None, None);
    (provider, info)
}

/// RFC 5649 straight from OpenSSL's EVP wrap-pad cipher (what `openssl enc
/// -id-aes256-wrap-pad` runs): the cross-check for inputs the RFC has no vector for.
fn openssl_kwp(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = match key.len() {
        16 => Cipher::aes_128_wrap_pad(),
        24 => Cipher::aes_192_wrap_pad(),
        _ => Cipher::aes_256_wrap_pad(),
    };
    let mut ctx = CipherCtx::new().unwrap();
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    ctx.encrypt_init(Some(cipher), Some(key), None).unwrap();
    let mut out = Vec::new();
    ctx.cipher_update_vec(data, &mut out).unwrap();
    ctx.cipher_final_vec(&mut out).unwrap();
    out
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

#[test]
fn rfc5649_vectors_wrap_and_unwrap() {
    let (provider, kek) = with_key(&hex(RFC_KEK));
    for (plain, wrapped) in RFC_VECTORS {
        assert_eq!(
            provider.encrypt(&kek, &kwp(), &hex(plain)).unwrap(),
            hex(wrapped),
            "wrap of {plain}"
        );
        assert_eq!(
            provider
                .decrypt(&kek, &kwp(), &hex(wrapped))
                .unwrap()
                .to_vec(),
            hex(plain),
            "unwrap of {wrapped}"
        );
    }
}

#[test]
fn every_key_size_and_length_round_trips_and_matches_openssl() {
    for key_len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..key_len).map(|i| (0xA0 + i) as u8).collect();
        let (provider, kek) = with_key(&key);
        // 1..=8 is the single-block form, 9 the first multi-block one; 2400 ≈ a wrapped
        // RSA-2048 PKCS#8, 5000 is not a multiple of 8
        for len in [1usize, 7, 8, 9, 15, 16, 17, 32, 2400, 5000] {
            let plain = payload(len);
            let wrapped = provider.encrypt(&kek, &kwp(), &plain).unwrap();
            assert_eq!(wrapped.len(), len.div_ceil(8) * 8 + 8, "{key_len}/{len}");
            assert_eq!(wrapped, openssl_kwp(&key, &plain), "{key_len}/{len}");
            assert_eq!(
                provider.decrypt(&kek, &kwp(), &wrapped).unwrap().to_vec(),
                plain,
                "{key_len}/{len}"
            );
        }
    }
}

#[test]
fn a_private_key_sized_payload_round_trips() {
    let rsa = openssl::rsa::Rsa::generate(4096).unwrap();
    let pkcs8 = openssl::pkey::PKey::from_rsa(rsa)
        .unwrap()
        .private_key_to_pkcs8()
        .unwrap();
    assert!(pkcs8.len() > 2300, "{}", pkcs8.len());
    let (provider, kek) = with_key(&[0x42; 32]);
    let wrapped = provider.encrypt(&kek, &kwp(), &pkcs8).unwrap();
    assert_eq!(
        provider.decrypt(&kek, &kwp(), &wrapped).unwrap().to_vec(),
        pkcs8
    );
}

#[test]
fn it_is_not_rfc3394_key_wrap() {
    // 16 aligned bytes: RFC 3394 would fit, but its IV is A6A6A6A6A6A6A6A6
    let key = [0x11u8; 16];
    let (provider, kek) = with_key(&key);
    let wrapped = provider.encrypt(&kek, &kwp(), &[0x22; 16]).unwrap();
    let mut ctx = CipherCtx::new().unwrap();
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    ctx.encrypt_init(Some(Cipher::aes_128_wrap()), Some(&key), None)
        .unwrap();
    let mut rfc3394 = Vec::new();
    ctx.cipher_update_vec(&[0x22; 16], &mut rfc3394).unwrap();
    ctx.cipher_final_vec(&mut rfc3394).unwrap();
    assert_ne!(wrapped, rfc3394);
    // … and an RFC 3394 blob is refused, not accepted through a second dialect
    let err = provider.decrypt(&kek, &kwp(), &rfc3394).unwrap_err();
    assert_eq!(err.message, INTEGRITY);
}

#[test]
fn a_flipped_bit_anywhere_fails_the_integrity_check() {
    let (provider, kek) = with_key(&hex(RFC_KEK));
    for (_, wrapped) in RFC_VECTORS {
        let wrapped = hex(wrapped);
        for bit in 0..wrapped.len() * 8 {
            let mut altered = wrapped.clone();
            altered[bit / 8] ^= 1 << (bit % 8);
            let err = provider.decrypt(&kek, &kwp(), &altered).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Crypto, "bit {bit}");
            assert_eq!(err.message, INTEGRITY, "bit {bit}");
        }
    }
}

#[test]
fn a_wrong_key_fails_the_integrity_check() {
    let mut key = hex(RFC_KEK);
    key[0] ^= 1;
    let (provider, wrong) = with_key(&key);
    for (_, wrapped) in RFC_VECTORS {
        let err = provider.decrypt(&wrong, &kwp(), &hex(wrapped)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Crypto);
        assert_eq!(err.message, INTEGRITY);
    }
}

/// ECB-encrypt whole blocks: builds wrapped values whose AIV or padding break the RFC.
fn ecb(key: &[u8], block: &[u8]) -> Vec<u8> {
    openssl::symm::encrypt(openssl::symm::Cipher::aes_192_ecb(), key, None, block).unwrap()
        [..block.len()]
        .to_vec()
}

#[test]
fn a_bad_length_field_or_padding_byte_fails_the_integrity_check() {
    let key = hex(RFC_KEK);
    let (provider, kek) = with_key(&key);
    // the single-block form is ECB(AIV ‖ MLI ‖ padded key data): the RFC's 7-octet example
    let good = ecb(&key, &hex("a65959a600000007466f725061736900"));
    assert_eq!(good, hex(RFC_VECTORS[1].1));
    for (what, block) in [
        ("length 0", "a65959a600000000466f725061736900"),
        ("length 9 in one block", "a65959a600000009466f725061736900"),
        ("non-zero padding", "a65959a600000007466f725061736901"),
        (
            "length hides data as padding",
            "a65959a600000006466f725061736900",
        ),
        ("RFC 3394 initial value", "a6a6a6a6a6a6a6a6466f725061736900"),
    ] {
        let err = provider
            .decrypt(&kek, &kwp(), &ecb(&key, &hex(block)))
            .unwrap_err();
        assert_eq!(err.message, INTEGRITY, "{what}");
    }
}

#[test]
fn the_rfc_input_rules_are_enforced() {
    let (provider, kek) = with_key(&hex(RFC_KEK));
    let err = provider.encrypt(&kek, &kwp(), b"").unwrap_err();
    assert_eq!(err.kind, ErrorKind::Crypto);
    assert_eq!(
        err.message,
        "AES-KWP wrap failed: the data to wrap must be at least 1 byte"
    );
    for len in [0usize, 1, 8, 15] {
        let err = provider.decrypt(&kek, &kwp(), &vec![0; len]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Crypto);
        assert_eq!(
            err.message,
            format!("AES-KWP unwrap failed: the wrapped data must be at least 16 bytes, got {len}")
        );
    }
    for len in [17usize, 20, 31, 33] {
        let err = provider.decrypt(&kek, &kwp(), &vec![0; len]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Crypto);
        assert_eq!(
            err.message,
            format!(
                "AES-KWP unwrap failed: the wrapped data must be a multiple of 8 bytes, got {len}"
            )
        );
    }
}

#[test]
fn only_aes_secret_keys_are_accepted() {
    let provider = make();
    let rsa = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let private = import_private(
        &provider,
        &rsa,
        r2_core::keys::KeyAlgorithm::Rsa,
        "rsa",
        None,
        None,
    );
    assert!(provider.encrypt(&private, &kwp(), b"data").is_err());
    assert!(provider.decrypt(&private, &kwp(), &[0; 16]).is_err());
    assert!(provider.supports("AES-KWP"));
}

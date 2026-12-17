//! AES-KWP over data through the PKCS#11 provider (`encrypt`/`decrypt … kwp`, spec §5.8;
//! an r2 addition): which listed mechanism is used per function (mechanism list + flags
//! only), the vendor id on a Luna only, RFC 5649 known answers through C_Encrypt/C_Decrypt
//! of the FakeBackend (which runs the real transform for the KWP CKMs), and the failures.
use std::collections::BTreeMap;
use std::rc::Rc;

use indexmap::IndexMap;
use r2_core::error::ErrorKind;
use r2_core::keys::{KeyAlgorithm, KeyClass, KeyInfo, KeyMaterial};
use r2_provider::Provider;

use super::{USER_PIN, mech, pin, provider_with, token_at, unhex};
use crate::Pkcs11Provider;
use crate::backend::MechSpec;
use crate::backend::fake::{DEFAULT_MECHANISMS, FakeBackend};
use crate::capability::{KwpMechs, LUNA_CKM_AES_KWP, is_luna, kwp_candidates, select_kwp};
use crate::ckr::rv;

const CKM_AES_KEY_WRAP_KWP: u64 = 0x210B;
const ENCRYPT: u64 = 0x0100; // CKF_ENCRYPT
const DECRYPT: u64 = 0x0200; // CKF_DECRYPT
const WRAP: u64 = 0x0002_0000; // CKF_WRAP
const UNWRAP: u64 = 0x0004_0000; // CKF_UNWRAP

const RFC_KEK: &str = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8";
const RFC_VECTORS: [(&str, &str); 2] = [
    (
        "c37b7e6492584340bed12207808941155068f738",
        "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
    ),
    ("466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"),
];
const INTEGRITY: &str = "AES-KWP unwrap failed: integrity check failed (wrong key or altered data)";

/// A provider logged in to a token of `manufacturer`/`model` that lists the default
/// mechanisms plus `extra` (ckm, C_GetMechanismInfo flags).
fn token(
    manufacturer: &str,
    model: &str,
    extra: &[(u64, u64)],
) -> (Rc<FakeBackend>, Pkcs11Provider) {
    let mut info = FakeBackend::token("fake-token", "FAKE0001");
    info.manufacturer = manufacturer.into();
    info.model = model.into();
    let mut codes = DEFAULT_MECHANISMS.to_vec();
    codes.extend(extra.iter().map(|(code, _)| *code));
    let backend = Rc::new(FakeBackend::with_slots(vec![(0, info, codes)]));
    for (code, flags) in extra {
        backend.set_mechanism_flags(0, *code, *flags);
    }
    let provider = provider_with(&backend, BTreeMap::new(), IndexMap::new());
    let found = token_at(&provider, 0);
    provider.login(&found, &pin(USER_PIN), false).unwrap();
    (backend, provider)
}

fn standard() -> (Rc<FakeBackend>, Pkcs11Provider) {
    token(
        "r2",
        "FakeBackend",
        &[(CKM_AES_KEY_WRAP_KWP, ENCRYPT | DECRYPT | WRAP | UNWRAP)],
    )
}

fn import(provider: &Pkcs11Provider, key: &[u8], label: &str) -> KeyInfo {
    let material = KeyMaterial::new(KeyAlgorithm::Aes, KeyClass::Secret, key.to_vec());
    provider.import_key(&material, label, None, None).unwrap()
}

fn kwp() -> r2_provider::MechanismInvocation {
    mech("AES-KWP", vec![])
}

// ---- selection ----

#[test]
fn luna_is_told_from_manufacturer_or_model() {
    assert!(is_luna("SafeNet, Inc.", "LunaSA 7.8.4"));
    assert!(is_luna("Safenet, Inc.", "K7"));
    assert!(is_luna("Thales", "Cryptovisor"));
    assert!(is_luna("", "Luna K7"));
    assert!(!is_luna("SoftHSM project", "SoftHSM v2"));
    assert!(!is_luna("Utimaco IS GmbH", "CryptoServer"));
    assert!(!is_luna("r2", "FakeBackend"));
}

#[test]
fn candidates_are_listed_ids_only_and_the_vendor_id_needs_a_luna() {
    let both = [CKM_AES_KEY_WRAP_KWP, LUNA_CKM_AES_KWP, 0x210A];
    assert_eq!(
        kwp_candidates(&both, true),
        vec![CKM_AES_KEY_WRAP_KWP, LUNA_CKM_AES_KWP]
    );
    assert_eq!(kwp_candidates(&both, false), vec![CKM_AES_KEY_WRAP_KWP]);
    assert_eq!(
        kwp_candidates(&[LUNA_CKM_AES_KWP], true),
        vec![LUNA_CKM_AES_KWP]
    );
    assert!(kwp_candidates(&[LUNA_CKM_AES_KWP], false).is_empty());
    // CKM_AES_KEY_WRAP_PAD (ambiguous wire format) is never a candidate
    assert!(kwp_candidates(&[0x2109, 0x210A], true).is_empty());
}

#[test]
fn each_function_takes_the_first_candidate_whose_flags_allow_it() {
    assert_eq!(select_kwp(&[]), KwpMechs::default());
    assert_eq!(
        select_kwp(&[(CKM_AES_KEY_WRAP_KWP, WRAP | UNWRAP)]),
        KwpMechs::default()
    );
    assert_eq!(
        select_kwp(&[
            (CKM_AES_KEY_WRAP_KWP, WRAP | UNWRAP | DECRYPT),
            (LUNA_CKM_AES_KWP, ENCRYPT | DECRYPT),
        ]),
        KwpMechs {
            encrypt: Some(LUNA_CKM_AES_KWP),
            decrypt: Some(CKM_AES_KEY_WRAP_KWP),
        }
    );
}

#[test]
fn not_advertised_without_a_kwp_mechanism_for_data() {
    // default token: only CKM_AES_KEY_WRAP / _PAD
    let (_backend, provider) = token("r2", "FakeBackend", &[]);
    assert!(!provider.supports("AES-KWP"));
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    let err = provider.encrypt(&key, &kwp(), b"data").unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(err.message, "hsm does not support mechanism AES-KWP");
    // listed, but for key wrapping only: C_Encrypt/C_Decrypt would refuse it
    let (backend, provider) = token(
        "r2",
        "FakeBackend",
        &[(CKM_AES_KEY_WRAP_KWP, WRAP | UNWRAP)],
    );
    assert!(!provider.supports("AES-KWP"));
    assert!(provider.supports("AES-KEY-WRAP-PAD")); // key transport is unaffected
    assert!(backend.calls().contains(&"mechanism_flags"));
}

#[test]
fn the_vendor_id_is_not_probed_or_used_off_a_luna() {
    let (backend, provider) = token(
        "Some Vendor",
        "Other HSM",
        &[(LUNA_CKM_AES_KWP, ENCRYPT | DECRYPT)],
    );
    assert!(!provider.supports("AES-KWP"));
    assert!(!backend.calls().contains(&"mechanism_flags"));
}

#[test]
fn a_function_without_its_flag_is_refused_by_name() {
    let (_backend, provider) = token("r2", "FakeBackend", &[(CKM_AES_KEY_WRAP_KWP, DECRYPT)]);
    assert!(provider.supports("AES-KWP"));
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    let err = provider.encrypt(&key, &kwp(), b"data").unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "token lists no AES-KWP mechanism for C_Encrypt (no CKM_AES_KEY_WRAP_KWP with CKF_ENCRYPT)"
    );
    assert_eq!(
        provider
            .decrypt(&key, &kwp(), &unhex(RFC_VECTORS[1].1))
            .unwrap()
            .to_vec(),
        unhex(RFC_VECTORS[1].0)
    );
}

#[test]
fn a_failed_flags_read_hides_the_mode_but_not_the_login() {
    let mut info = FakeBackend::token("fake-token", "FAKE0001");
    info.manufacturer = "r2".into();
    let mut codes = DEFAULT_MECHANISMS.to_vec();
    codes.push(CKM_AES_KEY_WRAP_KWP);
    let backend = Rc::new(FakeBackend::with_slots(vec![(0, info, codes)]));
    backend.set_mechanism_flags(0, CKM_AES_KEY_WRAP_KWP, ENCRYPT | DECRYPT);
    backend.fail_next("mechanism_flags", rv::CKR_FUNCTION_NOT_SUPPORTED);
    let provider = provider_with(&backend, BTreeMap::new(), IndexMap::new());
    let found = token_at(&provider, 0);
    provider.login(&found, &pin(USER_PIN), false).unwrap();
    assert!(!provider.supports("AES-KWP"));
    assert!(provider.supports("AES-GCM"));
}

#[test]
fn not_advertised_after_logout() {
    let (_backend, provider) = standard();
    assert!(provider.supports("AES-KWP"));
    provider.logout().unwrap();
    assert!(!provider.supports("AES-KWP"));
}

// ---- the transform ----

#[test]
fn rfc5649_vectors_through_the_standard_mechanism() {
    let (backend, provider) = standard();
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    for (plain, wrapped) in RFC_VECTORS {
        assert_eq!(
            provider.encrypt(&key, &kwp(), &unhex(plain)).unwrap(),
            unhex(wrapped)
        );
        // one C_Encrypt with NULL parameters: no IV is sent, the RFC fixes it
        assert_eq!(
            backend.last_mechanism(),
            Some(MechSpec::Plain {
                ckm: CKM_AES_KEY_WRAP_KWP
            })
        );
        assert_eq!(
            provider
                .decrypt(&key, &kwp(), &unhex(wrapped))
                .unwrap()
                .to_vec(),
            unhex(plain)
        );
    }
    let calls = backend.calls();
    assert!(!calls.contains(&"encrypt_multipart")); // single shot
    assert!(!calls.contains(&"wrap_key") && !calls.contains(&"unwrap_key"));
}

#[test]
fn rfc5649_vectors_through_the_luna_vendor_mechanism() {
    let (backend, provider) = token(
        "SafeNet, Inc.",
        "LunaSA 7.9.0",
        &[(LUNA_CKM_AES_KWP, ENCRYPT | DECRYPT | WRAP | UNWRAP)],
    );
    assert!(provider.supports("AES-KWP"));
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    for (plain, wrapped) in RFC_VECTORS {
        assert_eq!(
            provider.encrypt(&key, &kwp(), &unhex(plain)).unwrap(),
            unhex(wrapped)
        );
        assert_eq!(
            backend.last_mechanism(),
            Some(MechSpec::Plain {
                ckm: LUNA_CKM_AES_KWP
            })
        );
        assert_eq!(
            provider
                .decrypt(&key, &kwp(), &unhex(wrapped))
                .unwrap()
                .to_vec(),
            unhex(plain)
        );
    }
}

#[test]
fn the_standard_id_wins_over_the_vendor_id_on_a_luna() {
    let (backend, provider) = token(
        "SafeNet, Inc.",
        "LunaSA 7.9.0",
        &[
            (LUNA_CKM_AES_KWP, ENCRYPT | DECRYPT),
            (CKM_AES_KEY_WRAP_KWP, ENCRYPT | DECRYPT),
        ],
    );
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    provider.encrypt(&key, &kwp(), b"data").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain {
            ckm: CKM_AES_KEY_WRAP_KWP
        })
    );
}

#[test]
fn every_key_size_round_trips_a_multi_kilobyte_payload() {
    let (_backend, provider) = standard();
    let payload: Vec<u8> = (0..2411usize).map(|i| (i * 5 + 1) as u8).collect();
    for len in [16usize, 24, 32] {
        let key = import(&provider, &vec![0x5A; len], &format!("kek{len}"));
        let wrapped = provider.encrypt(&key, &kwp(), &payload).unwrap();
        assert_eq!(wrapped.len(), 2411usize.div_ceil(8) * 8 + 8);
        assert_eq!(
            provider.decrypt(&key, &kwp(), &wrapped).unwrap().to_vec(),
            payload
        );
    }
}

#[test]
fn integrity_failures_are_one_clear_error() {
    let (_backend, provider) = standard();
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    let wrapped = unhex(RFC_VECTORS[0].1);
    let mut altered = wrapped.clone();
    altered[11] ^= 0x04;
    let err = provider.decrypt(&key, &kwp(), &altered).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Crypto);
    assert_eq!(err.message, INTEGRITY);
    let mut wrong = unhex(RFC_KEK);
    wrong[23] ^= 0x80;
    let wrong = import(&provider, &wrong, "wrong");
    let err = provider.decrypt(&wrong, &kwp(), &wrapped).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Crypto);
    assert_eq!(err.message, INTEGRITY);
}

#[test]
fn the_rfc_input_rules_are_checked_before_the_token_is_called() {
    let (backend, provider) = standard();
    let key = import(&provider, &unhex(RFC_KEK), "kek");
    let before = backend.calls().len();
    let err = provider.encrypt(&key, &kwp(), b"").unwrap_err();
    assert_eq!(err.kind, ErrorKind::Crypto);
    assert_eq!(
        err.message,
        "AES-KWP wrap failed: the data to wrap must be at least 1 byte"
    );
    let err = provider.decrypt(&key, &kwp(), &[0; 8]).unwrap_err();
    assert_eq!(
        err.message,
        "AES-KWP unwrap failed: the wrapped data must be at least 16 bytes, got 8"
    );
    let err = provider.decrypt(&key, &kwp(), &[0; 20]).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Crypto);
    assert_eq!(
        err.message,
        "AES-KWP unwrap failed: the wrapped data must be a multiple of 8 bytes, got 20"
    );
    let calls = backend.calls();
    assert!(!calls[before..].contains(&"encrypt") && !calls[before..].contains(&"decrypt"));
}

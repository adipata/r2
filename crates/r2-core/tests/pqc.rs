//! Post-quantum key recognition (pqc.md PR 1): the key model additions, the parameter-set
//! names, the SubjectPublicKeyInfo codec and the certificate facts of `Classifier::Pkcs11`.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use r2_core::error::ErrorKind;
use r2_core::formats::{self, Encoding};
use r2_core::keys::{
    HssParams, KeyAlgorithm, ParamSet, SlhDsaSet, lmots_type_info, lms_type_info, xmss_set_name,
};
use r2_core::pqc;
use r2_core::x509info::{Classifier, cert_facts};

const PQ: [KeyAlgorithm; 6] = [
    KeyAlgorithm::MlKem,
    KeyAlgorithm::MlDsa,
    KeyAlgorithm::SlhDsa,
    KeyAlgorithm::Hss,
    KeyAlgorithm::Xmss,
    KeyAlgorithm::XmssMt,
];

/// One DER TLV (definite length).
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        len if len < 0x80 => out.push(len as u8),
        len if len < 0x100 => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(body);
    out
}

/// A syntactically valid X.509 v3 certificate around `spki` (the signature is junk: no
/// OpenSSL here can make a post-quantum one, and r2 never verifies it).
fn certificate_around(spki: &[u8], common_name: &str) -> Vec<u8> {
    let sig_alg = tlv(
        0x30,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
    );
    let cn = tlv(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x04, 0x03][..],
            &tlv(0x0C, common_name.as_bytes()),
        ]
        .concat(),
    );
    let name = tlv(0x30, &tlv(0x31, &cn));
    let time = tlv(0x17, b"260101000000Z");
    let validity = tlv(0x30, &[time.clone(), time].concat());
    let tbs = tlv(
        0x30,
        &[
            tlv(0xA0, &[0x02, 0x01, 0x02]),
            vec![0x02, 0x01, 0x05],
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki.to_vec(),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, sig_alg, tlv(0x03, &[0, 1, 2, 3, 4])].concat())
}

#[test]
fn pq_algorithms_have_tokens_and_key_types() {
    let expected = [
        ("ml-kem", "ML_KEM", "CKK_ML_KEM"),
        ("ml-dsa", "ML_DSA", "CKK_ML_DSA"),
        ("slh-dsa", "SLH_DSA", "CKK_SLH_DSA"),
        ("hss", "HSS", "CKK_HSS"),
        ("xmss", "XMSS", "CKK_XMSS"),
        ("xmssmt", "XMSSMT", "CKK_XMSSMT"),
    ];
    for (algorithm, (token, py_name, ckk)) in PQ.into_iter().zip(expected) {
        assert_eq!(algorithm.as_str(), token);
        assert_eq!(algorithm.py_name(), format!("KeyAlgorithm.{py_name}"));
        assert_eq!(algorithm.ckk_symbol(), Some(ckk));
        assert!(algorithm.is_post_quantum());
    }
    for classical in [
        KeyAlgorithm::Aes,
        KeyAlgorithm::Rsa,
        KeyAlgorithm::Ec,
        KeyAlgorithm::Other,
    ] {
        assert!(!classical.is_post_quantum());
        assert!(!classical.is_stateful());
    }
    let stateful: Vec<KeyAlgorithm> = PQ.into_iter().filter(|a| a.is_stateful()).collect();
    assert_eq!(
        stateful,
        [KeyAlgorithm::Hss, KeyAlgorithm::Xmss, KeyAlgorithm::XmssMt]
    );
}

#[test]
fn parameter_sets_round_trip_through_ckp_values() {
    let named = [
        (ParamSet::MlKem512, KeyAlgorithm::MlKem, 1, "ML-KEM-512"),
        (ParamSet::MlKem768, KeyAlgorithm::MlKem, 2, "ML-KEM-768"),
        (ParamSet::MlKem1024, KeyAlgorithm::MlKem, 3, "ML-KEM-1024"),
        (ParamSet::MlDsa44, KeyAlgorithm::MlDsa, 1, "ML-DSA-44"),
        (ParamSet::MlDsa65, KeyAlgorithm::MlDsa, 2, "ML-DSA-65"),
        (ParamSet::MlDsa87, KeyAlgorithm::MlDsa, 3, "ML-DSA-87"),
    ];
    for (set, algorithm, ckp, name) in named {
        assert_eq!(set.algorithm(), algorithm);
        assert_eq!(set.ckp(), Some(ckp));
        assert_eq!(ParamSet::from_ckp(algorithm, ckp), Some(set.clone()));
        assert_eq!(set.name(), name);
        assert_eq!(set.to_string(), name);
    }
    // CKP_SLH_DSA_* run 1..=12 in SlhDsaSet::ALL order
    assert_eq!(SlhDsaSet::ALL.len(), 12);
    for (index, slh) in SlhDsaSet::ALL.into_iter().enumerate() {
        let set = ParamSet::SlhDsa(slh);
        let ckp = index as u64 + 1;
        assert_eq!(set.ckp(), Some(ckp));
        assert_eq!(ParamSet::from_ckp(KeyAlgorithm::SlhDsa, ckp), Some(set));
    }
    assert_eq!(
        ParamSet::SlhDsa(SlhDsaSet::ALL[0]).name(),
        "SLH-DSA-SHA2-128s"
    );
    assert_eq!(
        ParamSet::SlhDsa(SlhDsaSet::ALL[11]).name(),
        "SLH-DSA-SHAKE-256f"
    );
    // the same number means different things per key type, and unknown values are None
    assert_eq!(ParamSet::from_ckp(KeyAlgorithm::MlKem, 4), None);
    assert_eq!(ParamSet::from_ckp(KeyAlgorithm::MlDsa, 0), None);
    assert_eq!(ParamSet::from_ckp(KeyAlgorithm::SlhDsa, 13), None);
    assert_eq!(ParamSet::from_ckp(KeyAlgorithm::Rsa, 1), None);
    assert_eq!(ParamSet::from_ckp(KeyAlgorithm::Hss, 1), None);
}

#[test]
fn stateful_parameter_sets_are_named_from_their_registry_ids() {
    assert_eq!(lms_type_info(0x05), Some(("SHA256-256", 5)));
    assert_eq!(lms_type_info(0x09), Some(("SHA256-256", 25)));
    assert_eq!(lms_type_info(0x0B), Some(("SHA256-192", 10)));
    assert_eq!(lms_type_info(0x04), None);
    assert_eq!(lmots_type_info(0x04), Some(("SHA256-256", 8)));
    assert_eq!(lmots_type_info(0x05), Some(("SHA256-192", 1)));
    assert_eq!(lmots_type_info(0x11), None);

    let hss = ParamSet::Hss(HssParams {
        levels: 2,
        lms_types: vec![0x06, 0x06],
        lmots_types: vec![0x04, 0x04],
    });
    assert_eq!(hss.algorithm(), KeyAlgorithm::Hss);
    assert_eq!(hss.ckp(), None);
    assert_eq!(hss.name(), "HSS L2 H10/W8");
    let mixed = ParamSet::Hss(HssParams {
        levels: 2,
        lms_types: vec![0x06, 0x05],
        lmots_types: vec![0x04, 0x03],
    });
    assert_eq!(mixed.name(), "HSS L2 H10,H5/W8,W4");

    assert_eq!(xmss_set_name(1, false).as_deref(), Some("XMSS-SHA2_10_256"));
    assert_eq!(xmss_set_name(0, false), None);
    assert_eq!(ParamSet::Xmss(1).name(), "XMSS-SHA2_10_256");
    assert_eq!(ParamSet::Xmss(0x7777).name(), "XMSS 0x00007777");
    assert_eq!(ParamSet::Xmss(1).algorithm(), KeyAlgorithm::Xmss);
    assert_eq!(ParamSet::XmssMt(1).algorithm(), KeyAlgorithm::XmssMt);
    assert!(
        ParamSet::XmssMt(1)
            .name()
            .starts_with("XMSSMT-SHA2_20/2_256")
    );
    assert_eq!(
        ParamSet::from_ckp(KeyAlgorithm::Xmss, 1),
        Some(ParamSet::Xmss(1))
    );
}

#[test]
fn spki_round_trips_every_family() {
    let hss_raw = [&[0, 0, 0, 2, 0, 0, 0, 6, 0, 0, 0, 4][..], &[0xAB; 48]].concat();
    let xmss_raw = [&[0, 0, 0, 1][..], &[0xCD; 64]].concat();
    let cases: Vec<(KeyAlgorithm, Option<ParamSet>, Vec<u8>, &str)> = vec![
        (
            KeyAlgorithm::MlKem,
            Some(ParamSet::MlKem768),
            vec![1; 1184],
            "2.16.840.1.101.3.4.4.2",
        ),
        (
            KeyAlgorithm::MlDsa,
            Some(ParamSet::MlDsa65),
            vec![2; 1952],
            "2.16.840.1.101.3.4.3.18",
        ),
        (
            KeyAlgorithm::SlhDsa,
            Some(ParamSet::SlhDsa(SlhDsaSet::ALL[0])),
            vec![3; 32],
            "2.16.840.1.101.3.4.3.20",
        ),
        (
            KeyAlgorithm::Hss,
            Some(ParamSet::Hss(HssParams {
                levels: 2,
                lms_types: vec![6],
                lmots_types: vec![4],
            })),
            hss_raw,
            pqc::OID_HSS,
        ),
        (
            KeyAlgorithm::Xmss,
            Some(ParamSet::Xmss(1)),
            xmss_raw.clone(),
            pqc::OID_XMSS,
        ),
        (
            KeyAlgorithm::XmssMt,
            Some(ParamSet::XmssMt(1)),
            xmss_raw,
            pqc::OID_XMSSMT,
        ),
    ];
    for (algorithm, param_set, raw, oid) in cases {
        assert_eq!(pqc::spki_oid(algorithm, param_set.as_ref()), Some(oid));
        let spki = pqc::public_spki(algorithm, param_set.as_ref(), &raw).unwrap();
        let parsed = pqc::parse_public_spki(&spki).unwrap();
        assert_eq!(parsed.algorithm, algorithm);
        assert_eq!(parsed.param_set, param_set);
        assert_eq!(parsed.raw, raw);
        // DER passes through; PEM never needs OpenSSL to know the algorithm
        assert_eq!(
            formats::public_key_bytes(&spki, Encoding::Der).unwrap(),
            spki
        );
        let pem =
            String::from_utf8(formats::public_key_bytes(&spki, Encoding::Pem).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"), "{pem}");
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"), "{pem}");
    }
}

#[test]
fn spki_needs_a_parameter_set_for_the_fips_families() {
    for algorithm in [
        KeyAlgorithm::MlKem,
        KeyAlgorithm::MlDsa,
        KeyAlgorithm::SlhDsa,
    ] {
        assert_eq!(pqc::spki_oid(algorithm, None), None);
        let err = pqc::public_spki(algorithm, None, &[0; 32]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::KeyNotExportable, "{err:?}");
    }
    // a parameter set of another family is no parameter set
    assert_eq!(
        pqc::spki_oid(KeyAlgorithm::MlKem, Some(&ParamSet::MlDsa44)),
        None
    );
    assert_eq!(pqc::spki_oid(KeyAlgorithm::Rsa, None), None);
    assert!(pqc::public_spki(KeyAlgorithm::Rsa, None, &[0; 32]).is_err());
}

#[test]
fn classical_and_malformed_spki_are_not_post_quantum() {
    assert!(pqc::parse_public_spki(b"").is_none());
    assert!(pqc::parse_public_spki(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
    // id-ecPublicKey / prime256v1 header with an empty point
    let ec = tlv(
        0x30,
        &[
            tlv(
                0x30,
                &[
                    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86,
                    0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
                ],
            ),
            tlv(0x03, &[0, 4, 1, 2]),
        ]
        .concat(),
    );
    assert!(pqc::parse_public_spki(&ec).is_none());
}

#[test]
fn raw_stateful_public_keys_name_their_own_parameters() {
    let hss = [0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0, 2, 9, 9];
    assert_eq!(
        pqc::hss_public_params(&hss),
        Some(HssParams {
            levels: 3,
            lms_types: vec![5],
            lmots_types: vec![2],
        })
    );
    assert_eq!(pqc::hss_public_params(&hss[..11]), None);
    assert_eq!(
        pqc::hss_public_params(&[0, 0, 0, 9, 0, 0, 0, 5, 0, 0, 0, 2]),
        None
    );
    assert_eq!(
        pqc::raw_public_param_set(KeyAlgorithm::Xmss, &[0, 0, 0, 2, 7]),
        Some(ParamSet::Xmss(2))
    );
    assert_eq!(pqc::raw_public_param_set(KeyAlgorithm::Xmss, &[0, 0]), None);
    assert_eq!(
        pqc::raw_public_param_set(KeyAlgorithm::MlDsa, &[0, 0, 0, 2]),
        None
    );
}

#[test]
fn refusals_say_what_is_missing_and_why() {
    let err = pqc::unsupported(KeyAlgorithm::MlDsa, "sign");
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(err.message, "ml-dsa keys are not supported for sign yet");
    assert_eq!(
        err.hint.as_deref(),
        Some(
            "post-quantum keys can be listed, shown, edited and deleted, and their public keys \
             exported"
        )
    );
    let err = pqc::stateful_refusal(KeyAlgorithm::Hss, "exported");
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "hss private keys are stateful and cannot be exported"
    );
    assert_eq!(
        err.hint.as_deref(),
        Some(
            "a second copy of the key state lets one-time keys sign twice, which breaks the scheme"
        )
    );
}

#[test]
fn a_token_certificate_with_a_post_quantum_key_is_classified() {
    let spki = pqc::public_spki(KeyAlgorithm::MlDsa, Some(&ParamSet::MlDsa87), &[7; 2592]).unwrap();
    let cert = certificate_around(&spki, "pq-ca");
    let facts = cert_facts(&cert, Classifier::Pkcs11).unwrap();
    assert_eq!(facts.algorithm, KeyAlgorithm::MlDsa);
    assert_eq!(facts.param_set, Some(ParamSet::MlDsa87));
    assert_eq!((facts.curve, facts.size_bits), (None, None));
    assert_eq!(facts.spki_der, spki);
    assert_eq!(facts.subject_cn.as_deref(), Some("pq-ca"));
    assert_eq!(facts.serial_der, [0x02, 0x01, 0x05]);
    assert_eq!(formats::cert_spki(&cert).unwrap(), spki);
}

// ---------------------------------------------------------------------------------------
// ML-DSA (pqc.md PR 2; spec §5.22): PKCS#8, key parsing, message preparation, parameters
// ---------------------------------------------------------------------------------------

mod ml_dsa {
    use r2_core::error::ErrorKind;
    use r2_core::formats::{self, Encoding};
    use r2_core::keyparse::{KeyHint, parse_key_material};
    use r2_core::keys::{KeyAlgorithm, KeyClass, ParamSet};
    use r2_core::params::{ParamValue, Params};
    use r2_core::pqc::{self, Hedge};
    use r2_core::x509info::{Classifier, cert_facts};
    use secrecy::SecretString;

    const SETS: [(ParamSet, &str, usize, usize, usize); 3] = [
        (ParamSet::MlDsa44, "ML-DSA-44", 1312, 2560, 2420),
        (ParamSet::MlDsa65, "ML-DSA-65", 1952, 4032, 3309),
        (ParamSet::MlDsa87, "ML-DSA-87", 2592, 4896, 4627),
    ];

    fn vector(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../r2-memory/tests/vectors/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).unwrap()
    }

    fn params(entries: &[(&str, ParamValue)]) -> Params {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    #[test]
    fn sizes_are_the_fips_204_table() {
        for (set, _, public, private, signature) in SETS {
            assert_eq!(pqc::ml_dsa_sizes(&set), Some((public, private, signature)));
        }
        assert_eq!(pqc::ml_dsa_sizes(&ParamSet::MlKem768), None);
    }

    #[test]
    fn pkcs8_round_trips_in_its_three_forms() {
        for (set, _, _, expanded_len, _) in SETS {
            let seed = vec![0x5A; 32];
            let expanded = vec![0xC3; expanded_len];
            for (with_seed, with_expanded) in [(true, false), (false, true), (true, true)] {
                let der = pqc::private_pkcs8(
                    &set,
                    with_seed.then_some(&seed[..]),
                    with_expanded.then_some(&expanded[..]),
                )
                .unwrap();
                let key = pqc::parse_private_pkcs8(&der).unwrap().unwrap();
                assert_eq!(key.param_set, set);
                assert_eq!(
                    key.seed.as_ref().map(|s| s.to_vec()),
                    with_seed.then(|| seed.clone())
                );
                assert_eq!(
                    key.expanded.as_ref().map(|s| s.to_vec()),
                    with_expanded.then(|| expanded.clone())
                );
                // key bytes never show in Debug output
                let shown = format!("{key:?}");
                assert!(!shown.contains("90") && !shown.contains("5a"), "{shown}");
            }
            // nothing to encode, wrong lengths, a set that is not ML-DSA
            for (bad_seed, bad_expanded) in [
                (None, None),
                (Some(&seed[..31]), None),
                (None, Some(&expanded[..10])),
            ] {
                let err = pqc::private_pkcs8(&set, bad_seed, bad_expanded).unwrap_err();
                assert_eq!(err.kind, ErrorKind::Crypto, "{err:?}");
                assert!(
                    err.message
                        .starts_with("cannot encode the ML-DSA private key: "),
                    "{}",
                    err.message
                );
            }
        }
        assert!(pqc::private_pkcs8(&ParamSet::MlKem512, Some(&[0; 32]), None).is_err());
    }

    #[test]
    fn the_rfc_9881_seed_encoding_is_byte_exact() {
        // RFC 9881 appendix C.1: seed 000102…1f under each OID, `seed [0] IMPLICIT`
        let seed: Vec<u8> = (0u8..32).collect();
        for (set, name, ..) in SETS {
            let pem = vector(&format!("{name}-seed.priv"));
            let material = parse_key_material(&pem, KeyHint::Auto, None)
                .unwrap()
                .remove(0);
            assert_eq!(material.algorithm, KeyAlgorithm::MlDsa);
            assert_eq!(material.key_class, KeyClass::Private);
            assert_eq!(
                material.data.to_vec(),
                pqc::private_pkcs8(&set, Some(&seed), None)
                    .unwrap()
                    .to_vec()
            );
            // …and r2 writes the same PEM back
            let written = formats::private_key_bytes(&material.data, Encoding::Pem, None).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&written).trim_end(),
                String::from_utf8_lossy(&pem).trim_end()
            );
            let der = formats::private_key_bytes(&material.data, Encoding::Der, None).unwrap();
            assert_eq!(der.to_vec(), material.data.to_vec());
            // the DER itself is sniffed too
            let again = parse_key_material(&der, KeyHint::Auto, None)
                .unwrap()
                .remove(0);
            assert_eq!(again.algorithm, KeyAlgorithm::MlDsa);
            assert_eq!(again.key_class, KeyClass::Private);
        }
    }

    #[test]
    fn password_protected_export_is_refused() {
        let der = pqc::private_pkcs8(&ParamSet::MlDsa44, Some(&[1; 32]), None).unwrap();
        let password = SecretString::from("pw".to_owned());
        let err = formats::private_key_bytes(&der, Encoding::Pem, Some(&password)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
        assert_eq!(
            err.message,
            "password-protected export of ml-dsa private keys is not supported yet"
        );
    }

    #[test]
    fn public_keys_and_certificates_parse_from_their_files() {
        for (set, name, public_len, ..) in SETS {
            let public = parse_key_material(&vector(&format!("{name}.pub")), KeyHint::Auto, None)
                .unwrap()
                .remove(0);
            assert_eq!(public.algorithm, KeyAlgorithm::MlDsa);
            assert_eq!(public.key_class, KeyClass::Public);
            let parsed = pqc::parse_public_spki(&public.data).unwrap();
            assert_eq!(parsed.param_set, Some(set.clone()));
            assert_eq!(parsed.raw.len(), public_len);

            let cert = parse_key_material(&vector(&format!("{name}.crt")), KeyHint::Auto, None)
                .unwrap()
                .remove(0);
            assert_eq!(cert.algorithm, KeyAlgorithm::MlDsa);
            assert_eq!(cert.key_class, KeyClass::Certificate);
            // every classifier recognises the certificate now, and its key is the .pub file
            for classifier in [Classifier::Pkcs11, Classifier::KeyParse] {
                let facts = cert_facts(&cert.data, classifier).unwrap();
                assert_eq!(facts.algorithm, KeyAlgorithm::MlDsa);
                assert_eq!(facts.param_set, Some(set.clone()));
                assert_eq!(facts.spki_der, public.data.to_vec());
            }
        }
    }

    #[test]
    fn a_hint_for_another_algorithm_is_a_mismatch() {
        let pem = vector("ML-DSA-65-seed.priv");
        let err = parse_key_material(&pem, KeyHint::Rsa, None).unwrap_err();
        assert_eq!(err.kind, ErrorKind::KeyParse);
        assert_eq!(
            err.message,
            "parsed ml-dsa private material but hint is 'rsa'"
        );
    }

    #[test]
    fn malformed_private_keys_name_the_fault() {
        let good = pqc::private_pkcs8(&ParamSet::MlDsa44, Some(&[1; 32]), None).unwrap();
        // not ML-DSA at all: left to the classical parsers
        assert!(pqc::parse_private_pkcs8(b"junk").unwrap().is_none());
        assert!(pqc::parse_private_pkcs8(&[0x30, 0x00]).unwrap().is_none());
        // an ML-DSA OID with a 31-byte seed
        let mut short = good.to_vec();
        let last = short.len() - 1;
        short.truncate(last);
        // fix up the three enclosing lengths (outer SEQUENCE, OCTET STRING, [0])
        short[1] -= 1;
        let octet = short.len() - 31 - 3;
        short[octet] -= 1;
        short[octet + 2] -= 1;
        let err = pqc::parse_private_pkcs8(&short).unwrap_err();
        assert_eq!(err.kind, ErrorKind::KeyParse);
        assert_eq!(
            err.message,
            "invalid ML-DSA private key: the seed must be 32 bytes"
        );
    }

    #[test]
    fn prehashes_have_the_fips_204_digest_lengths() {
        let lengths = [28, 32, 48, 64, 28, 32, 48, 64, 32, 64];
        for (hash, length) in pqc::PREHASHES.iter().zip(lengths) {
            let digest = pqc::prehash(hash, b"abc").unwrap();
            assert_eq!(digest.len(), length, "{hash}");
            let (oid, oid_length) = pqc::prehash_oid(hash).unwrap();
            assert_eq!(oid_length, length);
            assert_eq!(oid.len(), 11, "{hash}: 06 09 + nine OID bytes");
        }
        assert!(pqc::prehash_oid("md5").is_none());
        assert!(pqc::prehash("md5", b"abc").is_err());
        // SHA-256("abc")
        assert_eq!(
            pqc::prehash("sha256", b"abc").unwrap()[..4],
            [0xBA, 0x78, 0x16, 0xBF]
        );
        // SHAKE256("abc") at 512 bits starts 483366601360a877…
        assert_eq!(
            pqc::prehash("shake256", b"abc").unwrap()[..4],
            [0x48, 0x33, 0x66, 0x60]
        );
    }

    #[test]
    fn mu_depends_on_every_input() {
        let public = vec![7u8; 1312];
        let base = pqc::ml_dsa_mu(&public, b"", b"m").unwrap();
        assert_eq!(base.len(), pqc::MU_LEN);
        assert_ne!(base, pqc::ml_dsa_mu(&public, b"c", b"m").unwrap());
        assert_ne!(base, pqc::ml_dsa_mu(&public, b"", b"n").unwrap());
        assert_ne!(base, pqc::ml_dsa_mu(&[8u8; 1312], b"", b"m").unwrap());
        // pre-hash: domain separated from pure, and by hash
        let hashed = pqc::hash_ml_dsa_mu(&public, b"", "sha256", b"m").unwrap();
        assert_ne!(base, hashed);
        assert_ne!(
            hashed,
            pqc::hash_ml_dsa_mu(&public, b"", "sha512", b"m").unwrap()
        );
        let digest = pqc::prehash("sha256", b"m").unwrap();
        assert_eq!(
            hashed,
            pqc::hash_ml_dsa_mu_of_digest(&public, b"", "sha256", &digest).unwrap()
        );
        // a digest of the wrong length for its hash is refused
        assert!(pqc::hash_ml_dsa_mu_of_digest(&public, b"", "sha256", &digest[..31]).is_err());
        // the context limit
        assert!(pqc::ml_dsa_mu(&public, &[0; 255], b"m").is_ok());
        let err = pqc::ml_dsa_mu(&public, &[0; 256], b"m").unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Param { .. }));
        assert_eq!(err.message, "context must be at most 255 bytes (got 256)");
    }

    #[test]
    fn parameters_have_their_defaults_and_errors() {
        let none = Params::new();
        assert_eq!(pqc::hedge_param(&none).unwrap(), Hedge::Preferred);
        assert_eq!(pqc::context_param(&none).unwrap(), b"");
        assert_eq!(pqc::prehash_param(&none).unwrap(), "sha512");
        assert!(!pqc::extmu_input_is_mu(&none).unwrap());
        for (name, hedge, ckh) in [
            ("preferred", Hedge::Preferred, 0),
            ("required", Hedge::Required, 1),
            ("deterministic", Hedge::Deterministic, 2),
        ] {
            let given = params(&[("hedge", ParamValue::Enum(name.into()))]);
            assert_eq!(pqc::hedge_param(&given).unwrap(), hedge);
            assert_eq!(hedge.ckh(), ckh);
        }
        assert!(pqc::hedge_param(&params(&[("hedge", ParamValue::Enum("x".into()))])).is_err());
        let err = pqc::context_param(&params(&[("context", ParamValue::Int(1))])).unwrap_err();
        assert_eq!(err.message, "parameter 'context' must be bytes");

        let public = vec![7u8; 1312];
        let mu = pqc::ml_dsa_mu(&public, b"c", b"m").unwrap();
        let context = params(&[("context", ParamValue::Bytes(b"c".to_vec()))]);
        assert_eq!(
            pqc::ml_dsa_invocation_mu("ML-DSA", &context, &public, b"m").unwrap(),
            mu
        );
        assert_eq!(
            pqc::ml_dsa_invocation_mu("ML-DSA-EXTMU", &context, &public, b"m").unwrap(),
            mu
        );
        let ready = params(&[("input", ParamValue::Enum("mu".into()))]);
        assert_eq!(
            pqc::ml_dsa_invocation_mu("ML-DSA-EXTMU", &ready, &public, &mu).unwrap(),
            mu
        );
        let hashed = params(&[("hash", ParamValue::Enum("sha3-512".into()))]);
        assert_eq!(
            pqc::ml_dsa_invocation_mu("HASH-ML-DSA", &hashed, &public, b"m").unwrap(),
            pqc::hash_ml_dsa_mu(&public, b"", "sha3-512", b"m").unwrap()
        );
        let err = pqc::ml_dsa_invocation_mu("ECDSA", &none, &public, b"m").unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
        assert_eq!(err.message, "mechanism ECDSA is not an ML-DSA mechanism");
    }
}

/// NIST ACVP keyGen: the expanded key of a seed (what a seed-only PKCS#8 becomes on a
/// PKCS#11 token) is the published `sk`.
#[test]
fn ml_dsa_seed_expansion_matches_the_nist_known_answers() {
    let path = format!(
        "{}/../r2-memory/tests/vectors/ml_dsa_acvp.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let unhex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut checked = 0;
    for case in text
        .split("\n\n")
        .filter(|case| case.contains("kind=keygen"))
    {
        let field = |name: &str| {
            case.lines()
                .find_map(|line| line.strip_prefix(&format!("{name}=")))
                .unwrap()
        };
        let set = match field("set") {
            "ML-DSA-44" => ParamSet::MlDsa44,
            "ML-DSA-65" => ParamSet::MlDsa65,
            _ => ParamSet::MlDsa87,
        };
        let expanded = pqc::ml_dsa_expand_seed(&set, &unhex(field("seed"))).unwrap();
        assert_eq!(expanded.to_vec(), unhex(field("sk")), "{}", field("set"));
        checked += 1;
    }
    assert_eq!(checked, 3);
    assert!(pqc::ml_dsa_expand_seed(&ParamSet::MlDsa44, &[0; 31]).is_err());
    assert!(pqc::ml_dsa_expand_seed(&ParamSet::MlKem768, &[0; 32]).is_err());
}

//! Post-quantum key recognition (pqc.md PR 1): the key model additions, the parameter-set
//! names, the SubjectPublicKeyInfo codec and the certificate facts of `Classifier::Pkcs11`.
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

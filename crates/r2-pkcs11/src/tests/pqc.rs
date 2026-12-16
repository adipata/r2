//! Post-quantum key recognition over the FakeBackend (pqc.md PR 1): planted PKCS#11 3.2
//! objects are listed with their algorithm and parameter set, shown in the full template,
//! deleted, and their public keys exported; every other verb refuses them.
use r2_core::error::ErrorKind;
use r2_core::keys::{HssParams, KeyAlgorithm, KeyClass, KeyInfo, KeyMaterial, ParamSet, SlhDsaSet};
use r2_core::pqc;
use r2_core::template::AttrValue;
use r2_provider::cache::{LoadOutcome, LoadSink};
use r2_provider::{GenerateRequest, KeySelector, Provider};

use super::{logged_in, mech, ul};
use crate::Pkcs11Provider;
use crate::backend::fake::FakeBackend;

const CKA_CLASS: u64 = 0x0000;
const CKA_LABEL: u64 = 0x0003;
const CKA_VALUE: u64 = 0x0011;
const CKA_CERTIFICATE_TYPE: u64 = 0x0080;
const CKA_KEY_TYPE: u64 = 0x0100;
const CKA_ID: u64 = 0x0102;
const CKA_SENSITIVE: u64 = 0x0103;
const CKA_PUBLIC_KEY_INFO: u64 = 0x0129;
const CKA_EXTRACTABLE: u64 = 0x0162;
const CKA_HSS_LEVELS: u64 = 0x0617;
const CKA_HSS_LMS_TYPE: u64 = 0x0618;
const CKA_HSS_LMOTS_TYPE: u64 = 0x0619;
const CKA_HSS_LMS_TYPES: u64 = 0x061A;
const CKA_HSS_LMOTS_TYPES: u64 = 0x061B;
const CKA_HSS_KEYS_REMAINING: u64 = 0x061C;
const CKA_PARAMETER_SET: u64 = 0x061D;

const CKO_CERTIFICATE: u64 = 1;
const CKO_PUBLIC_KEY: u64 = 2;
const CKO_PRIVATE_KEY: u64 = 3;

const CKK_HSS: u64 = 0x46;
const CKK_XMSS: u64 = 0x47;
const CKK_ML_KEM: u64 = 0x49;
const CKK_ML_DSA: u64 = 0x4A;
const CKK_SLH_DSA: u64 = 0x4B;

fn public(label: &str, ckk: u64, extra: Vec<(u64, Vec<u8>)>, value: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut attrs = vec![
        (CKA_CLASS, ul(CKO_PUBLIC_KEY)),
        (CKA_KEY_TYPE, ul(ckk)),
        (CKA_LABEL, label.as_bytes().to_vec()),
        (CKA_ID, vec![1]),
        (CKA_VALUE, value.to_vec()),
    ];
    attrs.extend(extra);
    attrs
}

fn private(label: &str, ckk: u64, extra: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
    let mut attrs = vec![
        (CKA_CLASS, ul(CKO_PRIVATE_KEY)),
        (CKA_KEY_TYPE, ul(ckk)),
        (CKA_LABEL, label.as_bytes().to_vec()),
        (CKA_ID, vec![1]),
        (CKA_SENSITIVE, vec![1]),
        (CKA_EXTRACTABLE, vec![0]),
    ];
    attrs.extend(extra);
    attrs
}

fn find(provider: &Pkcs11Provider, label: &str, class: KeyClass) -> KeyInfo {
    provider
        .find_key(&KeySelector::label(label).with_class(Some(class)))
        .unwrap()
}

/// An ML-DSA-65 pair "sig" (public value 1952 × 0x22).
fn ml_dsa_pair(backend: &FakeBackend) {
    let set = vec![(CKA_PARAMETER_SET, ul(2))];
    backend.plant_object(
        0,
        public("sig", CKK_ML_DSA, set.clone(), &[0x22; 1952]),
        b"",
    );
    backend.plant_object(0, private("sig", CKK_ML_DSA, set), b"seed");
}

fn ulongs(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| ul(*v)).collect()
}

/// A two-level HSS pair "fw": the private key lists both levels, the public key its top.
fn hss_pair(backend: &FakeBackend) -> Vec<u8> {
    let raw = [&[0, 0, 0, 2, 0, 0, 0, 6, 0, 0, 0, 4][..], &[0x5A; 48]].concat();
    backend.plant_object(
        0,
        public(
            "fw",
            CKK_HSS,
            vec![
                (CKA_HSS_LEVELS, ul(2)),
                (CKA_HSS_LMS_TYPE, ul(6)),
                (CKA_HSS_LMOTS_TYPE, ul(4)),
            ],
            &raw,
        ),
        b"",
    );
    backend.plant_object(
        0,
        private(
            "fw",
            CKK_HSS,
            vec![
                (CKA_HSS_LEVELS, ul(2)),
                (CKA_HSS_LMS_TYPES, ulongs(&[6, 5])),
                (CKA_HSS_LMOTS_TYPES, ulongs(&[4, 4])),
                (CKA_HSS_KEYS_REMAINING, ul(32_000)),
                // a token that would let the key out: r2 still never exports it
                (CKA_SENSITIVE, vec![0]),
                (CKA_EXTRACTABLE, vec![1]),
            ],
        ),
        b"state",
    );
    raw
}

#[test]
fn fips_keys_list_with_algorithm_and_parameter_set() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    backend.plant_object(
        0,
        public(
            "kem",
            CKK_ML_KEM,
            vec![(CKA_PARAMETER_SET, ul(3))],
            &[1; 1568],
        ),
        b"",
    );
    backend.plant_object(
        0,
        public(
            "slh",
            CKK_SLH_DSA,
            vec![(CKA_PARAMETER_SET, ul(7))],
            &[2; 32],
        ),
        b"",
    );
    let listed = provider.list_keys().unwrap();
    assert_eq!(listed.len(), 4);
    let facts = |label: &str, class: KeyClass| {
        let key = listed
            .iter()
            .find(|k| k.key_ref.label == label && k.key_class == class)
            .unwrap();
        (
            key.algorithm,
            key.param_set.clone(),
            key.size_bits,
            key.curve.clone(),
        )
    };
    assert_eq!(
        facts("sig", KeyClass::Public),
        (KeyAlgorithm::MlDsa, Some(ParamSet::MlDsa65), None, None)
    );
    assert_eq!(
        facts("sig", KeyClass::Private),
        (KeyAlgorithm::MlDsa, Some(ParamSet::MlDsa65), None, None)
    );
    assert_eq!(
        facts("kem", KeyClass::Public),
        (KeyAlgorithm::MlKem, Some(ParamSet::MlKem1024), None, None)
    );
    assert_eq!(
        facts("slh", KeyClass::Public),
        (
            KeyAlgorithm::SlhDsa,
            Some(ParamSet::SlhDsa(SlhDsaSet::ALL[6])),
            None,
            None
        )
    );
    let private = find(&provider, "sig", KeyClass::Private);
    assert!(!private.exportable);
    assert!(!private.attributes.contains_key("CKA_PARAMETER_SET"));
    // find_key and key_info agree with the listing
    assert_eq!(
        &private,
        listed.iter().find(|k| k.handle == private.handle).unwrap()
    );
}

#[test]
fn hss_keys_report_levels_types_and_remaining_signatures() {
    let (backend, provider) = logged_in();
    hss_pair(&backend);
    let public = find(&provider, "fw", KeyClass::Public);
    assert_eq!(public.algorithm, KeyAlgorithm::Hss);
    assert_eq!(
        public.param_set,
        Some(ParamSet::Hss(HssParams {
            levels: 2,
            lms_types: vec![6],
            lmots_types: vec![4],
        }))
    );
    assert!(!public.attributes.contains_key("CKA_HSS_KEYS_REMAINING"));
    let private = find(&provider, "fw", KeyClass::Private);
    assert_eq!(
        private.param_set,
        Some(ParamSet::Hss(HssParams {
            levels: 2,
            lms_types: vec![6, 5],
            lmots_types: vec![4, 4],
        }))
    );
    assert_eq!(
        private.param_set.as_ref().unwrap().name(),
        "HSS L2 H10,H5/W8"
    );
    assert_eq!(
        private.attributes.get("CKA_HSS_KEYS_REMAINING"),
        Some(&AttrValue::Ulong(32_000))
    );
    // stateful private keys are never exportable, whatever the token's flags say
    assert!(!private.exportable);
}

#[test]
fn an_unknown_or_missing_parameter_set_still_lists() {
    let (backend, provider) = logged_in();
    backend.plant_object(
        0,
        public(
            "future",
            CKK_ML_DSA,
            vec![(CKA_PARAMETER_SET, ul(9))],
            &[1; 8],
        ),
        b"",
    );
    backend.plant_object(0, public("bare", CKK_ML_KEM, vec![], &[1; 8]), b"");
    backend.plant_object(
        0,
        public("tree", CKK_XMSS, vec![(CKA_PARAMETER_SET, ul(1))], &[1; 8]),
        b"",
    );
    let future = find(&provider, "future", KeyClass::Public);
    assert_eq!(
        (future.algorithm, &future.param_set),
        (KeyAlgorithm::MlDsa, &None)
    );
    assert_eq!(
        future.attributes.get("CKA_PARAMETER_SET"),
        Some(&AttrValue::Ulong(9))
    );
    let bare = find(&provider, "bare", KeyClass::Public);
    assert_eq!(
        (bare.algorithm, &bare.param_set),
        (KeyAlgorithm::MlKem, &None)
    );
    let tree = find(&provider, "tree", KeyClass::Public);
    assert_eq!(
        (tree.algorithm, tree.param_set),
        (KeyAlgorithm::Xmss, Some(ParamSet::Xmss(1)))
    );
}

#[test]
fn the_cache_loader_reads_parameter_sets_too() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    hss_pair(&backend);
    let cache = provider.key_cache().unwrap();
    let job = provider.key_load_job().unwrap();
    let shared = cache.begin(provider.name()).unwrap();
    let sink = LoadSink::new(&shared);
    let result = job.run(&sink);
    shared.finish(result);
    cache.sync();
    assert_eq!(shared.outcome().unwrap().0, LoadOutcome::Complete);
    let mut cached = cache.view().keys;
    cached.sort_by_key(|k| k.handle);
    let mut listed = provider.list_keys().unwrap();
    listed.sort_by_key(|k| k.handle);
    assert_eq!(cached, listed);
    assert!(cached.iter().all(|k| k.param_set.is_some()));
}

#[test]
fn public_keys_export_as_spki() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    let hss_raw = hss_pair(&backend);
    let exported = provider
        .export_key(&find(&provider, "sig", KeyClass::Public))
        .unwrap();
    assert_eq!(
        (exported.algorithm, exported.key_class),
        (KeyAlgorithm::MlDsa, KeyClass::Public)
    );
    let parsed = pqc::parse_public_spki(&exported.data).unwrap();
    assert_eq!(parsed.param_set, Some(ParamSet::MlDsa65));
    assert_eq!(parsed.raw, vec![0x22; 1952]);
    assert_eq!(
        exported.data.to_vec(),
        pqc::public_spki(KeyAlgorithm::MlDsa, Some(&ParamSet::MlDsa65), &[0x22; 1952]).unwrap()
    );
    let exported = provider
        .export_key(&find(&provider, "fw", KeyClass::Public))
        .unwrap();
    let parsed = pqc::parse_public_spki(&exported.data).unwrap();
    assert_eq!(parsed.algorithm, KeyAlgorithm::Hss);
    assert_eq!(parsed.raw, hss_raw);
}

#[test]
fn public_export_falls_back_to_the_tokens_own_spki() {
    let (backend, provider) = logged_in();
    let spki = pqc::public_spki(KeyAlgorithm::MlKem, Some(&ParamSet::MlKem512), &[9; 800]).unwrap();
    let mut attrs = public("kem", CKK_ML_KEM, vec![(CKA_PARAMETER_SET, ul(1))], b"");
    attrs.push((CKA_PUBLIC_KEY_INFO, spki.clone()));
    backend.plant_object(0, attrs, b"");
    backend.plant_object(
        0,
        public("mute", CKK_ML_KEM, vec![(CKA_PARAMETER_SET, ul(1))], b""),
        b"",
    );
    let exported = provider
        .export_key(&find(&provider, "kem", KeyClass::Public))
        .unwrap();
    assert_eq!(exported.data.to_vec(), spki);
    let err = provider
        .export_key(&find(&provider, "mute", KeyClass::Public))
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::KeyNotExportable);
    assert_eq!(err.message, "public ml-kem attributes unreadable on token");
}

#[test]
fn a_public_key_without_a_known_parameter_set_does_not_export() {
    let (backend, provider) = logged_in();
    backend.plant_object(0, public("bare", CKK_ML_DSA, vec![], &[1; 8]), b"");
    let err = provider
        .export_key(&find(&provider, "bare", KeyClass::Public))
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::KeyNotExportable, "{err:?}");
}

#[test]
fn private_keys_do_not_export() {
    let (backend, provider) = logged_in();
    backend.plant_object(
        0,
        private("kem", CKK_ML_KEM, vec![(CKA_PARAMETER_SET, ul(2))]),
        b"seed",
    );
    hss_pair(&backend);
    let err = provider
        .export_key(&find(&provider, "kem", KeyClass::Private))
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "ml-kem keys are not supported for private key export yet"
    );
    let err = provider
        .export_key(&find(&provider, "fw", KeyClass::Private))
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "hss private keys are stateful and cannot be exported"
    );
}

#[test]
fn every_other_verb_refuses_post_quantum_keys() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    let private = find(&provider, "sig", KeyClass::Private);
    // ML-DSA keys sign and verify (pqc.md PR 2), with the ML-DSA mechanisms only
    let err = provider
        .sign(&private, &mech("HMAC", vec![]), b"x")
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "mechanism HMAC cannot be used with an ml-dsa key"
    );
    let err = provider
        .derive(&private, &mech("ECDH", vec![]))
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(err.message, "ml-dsa keys are not supported for derive yet");
    assert!(
        err.hint
            .unwrap()
            .starts_with("post-quantum keys can be listed")
    );

    let err = provider
        .generate_key(&GenerateRequest::new(KeyAlgorithm::MlKem, "new"))
        .unwrap_err();
    assert_eq!(
        err.message,
        "ml-kem keys are not supported for generation yet"
    );
    let material = KeyMaterial::new(KeyAlgorithm::SlhDsa, KeyClass::Public, vec![1; 32]);
    let err = provider
        .import_key(&material, "new", None, None)
        .unwrap_err();
    assert_eq!(err.message, "slh-dsa keys are not supported for import yet");
    assert_eq!(provider.list_keys().unwrap().len(), 2);
}

#[test]
fn post_quantum_keys_are_deleted_like_any_other() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    provider
        .delete_key(&find(&provider, "sig", KeyClass::Private))
        .unwrap();
    let left = provider.list_keys().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key_class, KeyClass::Public);
}

#[test]
fn the_full_template_names_the_parameter_set() {
    let (backend, provider) = logged_in();
    ml_dsa_pair(&backend);
    hss_pair(&backend);
    let full = provider
        .read_full_template(&find(&provider, "sig", KeyClass::Private))
        .unwrap();
    let get = |name: &str| full.get(name).map(|a| a.value.clone());
    assert_eq!(
        get("CKA_KEY_TYPE"),
        Some(AttrValue::Symbol("CKK_ML_DSA".into()))
    );
    assert_eq!(
        get("CKA_PARAMETER_SET"),
        Some(AttrValue::Symbol("CKP_ML_DSA_65".into()))
    );
    assert_eq!(get("CKA_HSS_LEVELS"), None);
    let full = provider
        .read_full_template(&find(&provider, "fw", KeyClass::Private))
        .unwrap();
    let get = |name: &str| full.get(name).map(|a| a.value.clone());
    assert_eq!(
        get("CKA_KEY_TYPE"),
        Some(AttrValue::Symbol("CKK_HSS".into()))
    );
    assert_eq!(get("CKA_HSS_LEVELS"), Some(AttrValue::Ulong(2)));
    assert_eq!(
        get("CKA_HSS_KEYS_REMAINING"),
        Some(AttrValue::Ulong(32_000))
    );
    assert_eq!(
        get("CKA_HSS_LMS_TYPES"),
        Some(AttrValue::Bytes(ulongs(&[6, 5])))
    );
    assert_eq!(get("CKA_PARAMETER_SET"), None);
}

#[test]
fn classical_keys_are_not_asked_for_post_quantum_attributes() {
    let (backend, provider) = logged_in();
    let info = provider
        .import_key(
            &KeyMaterial::new(KeyAlgorithm::Aes, KeyClass::Secret, vec![7; 32]),
            "aes",
            None,
            None,
        )
        .unwrap();
    // a token that fails hard on the 3.2 attribute types would break the dump otherwise
    let handle = info.handle.unwrap();
    for attribute in [CKA_PARAMETER_SET, CKA_HSS_LEVELS, CKA_HSS_KEYS_REMAINING] {
        backend.refuse_read(handle, attribute, 0x30); // CKR_DEVICE_ERROR
    }
    let full = provider.read_full_template(&info).unwrap();
    assert!(full.get("CKA_PARAMETER_SET").is_none());
    assert!(full.get("CKA_LABEL").is_some());
    assert_eq!(provider.list_keys().unwrap().len(), 1);
}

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

/// A syntactically valid X.509 certificate around `spki` (junk signature: r2 never
/// verifies it, and no OpenSSL here can make a post-quantum one).
fn certificate_around(spki: &[u8]) -> Vec<u8> {
    let sig_alg = tlv(
        0x30,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
    );
    let cn = tlv(
        0x30,
        &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &tlv(0x0C, b"pq-ca")].concat(),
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
fn a_certificate_with_a_post_quantum_key_lists_instead_of_failing() {
    let (backend, provider) = logged_in();
    let spki = pqc::public_spki(KeyAlgorithm::MlDsa, Some(&ParamSet::MlDsa44), &[3; 1312]).unwrap();
    let cert = certificate_around(&spki);
    backend.plant_object(
        0,
        vec![
            (CKA_CLASS, ul(CKO_CERTIFICATE)),
            (CKA_CERTIFICATE_TYPE, ul(0)),
            (CKA_LABEL, b"pq-ca".to_vec()),
            (CKA_ID, vec![1]),
            (CKA_VALUE, cert.clone()),
        ],
        b"",
    );
    let listed = provider.list_keys().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_class, KeyClass::Certificate);
    assert_eq!(listed[0].algorithm, KeyAlgorithm::MlDsa);
    assert_eq!(listed[0].param_set, Some(ParamSet::MlDsa44));
    assert_eq!(provider.export_key(&listed[0]).unwrap().data.to_vec(), cert);
}

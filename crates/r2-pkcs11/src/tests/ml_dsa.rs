//! ML-DSA over the FakeBackend (spec §5.22; pqc.md PR 2): which mechanism and parameter
//! each operation hands the token, key generation, import, export and the certificate
//! path. The FakeBackend's signatures are stand-ins: real ML-DSA is checked against NIST
//! vectors in r2-memory and against a real token in the SoftHSM job.
use std::collections::BTreeMap;
use std::rc::Rc;

use indexmap::IndexMap;
use r2_core::error::ErrorKind;
use r2_core::keys::{KeyAlgorithm, KeyClass, KeyInfo, KeyMaterial, ParamSet};
use r2_core::pqc;
use r2_provider::{GenerateRequest, KeySelector, Provider};

use super::{boolean, logged_in_with, mech, pbytes, penum, tpl, ul};
use crate::Pkcs11Provider;
use crate::backend::MechSpec;
use crate::backend::fake::{DEFAULT_MECHANISMS, FakeBackend};
use crate::capability::{CKM_EXTMU_ML_DSA, fold_mechanisms};

const CKA_VALUE: u64 = 0x0011;
const CKA_SEED: u64 = 0x0637;
const CKA_PARAMETER_SET: u64 = 0x061D;
const CKA_KEY_TYPE: u64 = 0x0100;
const CKK_ML_DSA: u64 = 0x4A;

const CKM_ML_DSA_KEY_PAIR_GEN: u64 = 0x1C;
const CKM_ML_DSA: u64 = 0x1D;
const CKM_HASH_ML_DSA: u64 = 0x1F;
const CKM_HASH_ML_DSA_SHA256: u64 = 0x24;
const CKM_HASH_ML_DSA_SHAKE256: u64 = 0x2C;
const CKM_SHA512: u64 = 0x270;
const CKM_SHA3_256: u64 = 0x2B0;

/// A token listing the default mechanisms plus `extra`.
fn token_with(extra: &[u64]) -> (Rc<FakeBackend>, Pkcs11Provider) {
    let mut mechanisms = DEFAULT_MECHANISMS.to_vec();
    mechanisms.extend_from_slice(extra);
    logged_in_with(mechanisms, BTreeMap::new(), IndexMap::new())
}

/// Luna-like: everything ML-DSA, the external-μ vendor mechanism included.
fn luna() -> (Rc<FakeBackend>, Pkcs11Provider) {
    token_with(&[
        CKM_ML_DSA_KEY_PAIR_GEN,
        CKM_ML_DSA,
        CKM_HASH_ML_DSA,
        CKM_HASH_ML_DSA_SHA256,
        CKM_EXTMU_ML_DSA,
    ])
}

fn pair(provider: &Pkcs11Provider, set: ParamSet, label: &str) -> (KeyInfo, KeyInfo) {
    let private = provider
        .generate_key(&GenerateRequest {
            param_set: Some(set),
            key_id: Some(vec![0x07]),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, label)
        })
        .unwrap();
    let public = provider
        .find_key(&KeySelector::label(label).with_class(Some(KeyClass::Public)))
        .unwrap();
    (private, public)
}

#[test]
fn the_three_names_fold_from_their_mechanisms() {
    let fold = |codes: &[u64]| fold_mechanisms(codes, &BTreeMap::new());
    let names = |codes: &[u64]| -> Vec<String> {
        fold(codes)
            .into_iter()
            .filter(|name| name.contains("ML-DSA"))
            .collect()
    };
    assert_eq!(names(&[CKM_ML_DSA]), ["ML-DSA"]);
    assert_eq!(names(&[CKM_HASH_ML_DSA]), ["HASH-ML-DSA"]);
    assert_eq!(names(&[CKM_HASH_ML_DSA_SHAKE256]), ["HASH-ML-DSA"]);
    assert_eq!(names(&[CKM_ML_DSA_KEY_PAIR_GEN]), Vec::<String>::new());
    // the vendor code counts only beside the standard mechanism
    assert_eq!(names(&[CKM_EXTMU_ML_DSA]), Vec::<String>::new());
    assert_eq!(
        names(&[CKM_ML_DSA, CKM_EXTMU_ML_DSA]),
        ["ML-DSA", "ML-DSA-EXTMU"]
    );
    // a classical token advertises none of them
    assert_eq!(names(DEFAULT_MECHANISMS), Vec::<String>::new());
}

#[test]
fn generate_sends_the_parameter_set_and_reads_the_pair_back() {
    let (backend, provider) = luna();
    for (set, ckp, public_len) in [
        (ParamSet::MlDsa44, 1, 1312),
        (ParamSet::MlDsa65, 2, 1952),
        (ParamSet::MlDsa87, 3, 2592),
    ] {
        let label = set.name();
        let (private, public) = pair(&provider, set.clone(), &label);
        assert_eq!(
            backend.last_mechanism(),
            Some(MechSpec::Plain {
                ckm: CKM_ML_DSA_KEY_PAIR_GEN
            })
        );
        assert_eq!(private.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(private.key_class, KeyClass::Private);
        assert_eq!(private.param_set, Some(set.clone()));
        assert_eq!(public.param_set, Some(set.clone()));
        let objects = backend.objects();
        let stored = |handle: Option<u64>| {
            objects
                .iter()
                .find(|(h, _)| Some(*h) == handle)
                .map(|(_, attrs)| attrs.clone())
                .unwrap()
        };
        for attrs in [stored(private.handle), stored(public.handle)] {
            assert_eq!(attrs[&CKA_KEY_TYPE], ul(CKK_ML_DSA));
            assert_eq!(attrs[&CKA_PARAMETER_SET], ul(ckp));
        }
        // the public key exports as a SubjectPublicKeyInfo of that set
        let spki = provider.export_key(&public).unwrap();
        let parsed = pqc::parse_public_spki(&spki.data).unwrap();
        assert_eq!(parsed.param_set, Some(set));
        assert_eq!(parsed.raw.len(), public_len);
    }
}

#[test]
fn generate_needs_an_ml_dsa_parameter_set_and_the_mechanism() {
    let (_backend, provider) = luna();
    let err = provider
        .generate_key(&GenerateRequest::new(KeyAlgorithm::MlDsa, "none"))
        .unwrap_err();
    assert!(matches!(err.kind, ErrorKind::Param { .. }), "{err:?}");
    assert_eq!(
        err.message,
        "an ML-DSA parameter set is required for ml-dsa"
    );
    let err = provider
        .generate_key(&GenerateRequest {
            param_set: Some(ParamSet::MlKem768),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, "kem")
        })
        .unwrap_err();
    assert!(matches!(err.kind, ErrorKind::Param { .. }), "{err:?}");
    // a token without ML-DSA answers CKR_MECHANISM_INVALID
    let (_backend, classical) = token_with(&[]);
    let err = classical
        .generate_key(&GenerateRequest {
            param_set: Some(ParamSet::MlDsa65),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, "k")
        })
        .unwrap_err();
    assert!(err.message.contains("CKR_MECHANISM_INVALID"), "{err:?}");
    assert!(classical.list_keys().unwrap().is_empty());
}

#[test]
fn pure_sign_uses_a_null_parameter_by_default_and_the_context_struct_otherwise() {
    let (backend, provider) = luna();
    let (private, public) = pair(&provider, ParamSet::MlDsa65, "k");
    let plain = mech("ML-DSA", vec![]);
    let signature = provider.sign(&private, &plain, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain { ckm: CKM_ML_DSA })
    );
    assert!(
        provider
            .verify(&public, &plain, b"message", &signature)
            .unwrap()
    );
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain { ckm: CKM_ML_DSA })
    );

    for (hedge, ckh) in [("preferred", 0), ("required", 1), ("deterministic", 2)] {
        let invocation = mech(
            "ML-DSA",
            vec![("context", pbytes(b"ctx")), ("hedge", penum(hedge))],
        );
        provider.sign(&private, &invocation, b"message").unwrap();
        assert_eq!(
            backend.last_mechanism(),
            Some(MechSpec::SignContext {
                ckm: CKM_ML_DSA,
                hedge: ckh,
                context: b"ctx".to_vec(),
            })
        );
    }
    // a hedge choice alone also needs the struct
    let fixed = mech("ML-DSA", vec![("hedge", penum("deterministic"))]);
    provider.sign(&private, &fixed, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::SignContext {
            ckm: CKM_ML_DSA,
            hedge: 2,
            context: vec![],
        })
    );
    // verify passes the context, never a hedge
    let with_context = mech("ML-DSA", vec![("context", pbytes(b"ctx"))]);
    provider
        .verify(&public, &with_context, b"message", &signature)
        .unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::SignContext {
            ckm: CKM_ML_DSA,
            hedge: 0,
            context: b"ctx".to_vec(),
        })
    );
}

#[test]
fn hash_ml_dsa_prefers_the_combined_mechanism_and_falls_back_to_a_local_digest() {
    let (backend, provider) = luna();
    let (private, public) = pair(&provider, ParamSet::MlDsa44, "k");
    // sha256: the token lists CKM_HASH_ML_DSA_SHA256 → it hashes the message itself
    let sha256 = mech("HASH-ML-DSA", vec![("hash", penum("sha256"))]);
    let signature = provider.sign(&private, &sha256, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain {
            ckm: CKM_HASH_ML_DSA_SHA256
        })
    );
    assert!(
        provider
            .verify(&public, &sha256, b"message", &signature)
            .unwrap()
    );
    // the default hash (sha512) and sha3-256 have no combined mechanism here: r2 hashes
    // and names the hash in CK_HASH_SIGN_ADDITIONAL_CONTEXT
    for (params, hash_ckm) in [
        (vec![("context", pbytes(b"c"))], CKM_SHA512),
        (
            vec![("hash", penum("sha3-256")), ("context", pbytes(b"c"))],
            CKM_SHA3_256,
        ),
    ] {
        let invocation = mech("HASH-ML-DSA", params);
        let signature = provider.sign(&private, &invocation, b"message").unwrap();
        assert_eq!(
            backend.last_mechanism(),
            Some(MechSpec::HashSignContext {
                ckm: CKM_HASH_ML_DSA,
                hedge: 0,
                context: b"c".to_vec(),
                hash_ckm,
            })
        );
        assert!(
            provider
                .verify(&public, &invocation, b"message", &signature)
                .unwrap()
        );
        assert!(
            !provider
                .verify(&public, &invocation, b"messagE", &signature)
                .unwrap()
        );
    }
    // a SHAKE has no digest mechanism to name: only its combined mechanism will do
    let shake = mech("HASH-ML-DSA", vec![("hash", penum("shake256"))]);
    let err = provider.sign(&private, &shake, b"message").unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "token lacks HashML-DSA with shake256 for HASH-ML-DSA"
    );
    let (backend, provider) = token_with(&[CKM_ML_DSA_KEY_PAIR_GEN, CKM_HASH_ML_DSA_SHAKE256]);
    let (private, _) = pair(&provider, ParamSet::MlDsa44, "k");
    provider.sign(&private, &shake, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain {
            ckm: CKM_HASH_ML_DSA_SHAKE256
        })
    );
    // …and without the generic mechanism another hash is refused
    let err = provider
        .sign(&private, &mech("HASH-ML-DSA", vec![]), b"message")
        .unwrap_err();
    assert_eq!(
        err.message,
        "token lacks HashML-DSA with sha512 for HASH-ML-DSA"
    );
}

#[test]
fn external_mu_signs_a_ready_mu_or_computes_it_from_the_public_key() {
    let (backend, provider) = luna();
    let (private, public) = pair(&provider, ParamSet::MlDsa65, "k");
    let public_raw = pqc::parse_public_spki(&provider.export_key(&public).unwrap().data)
        .unwrap()
        .raw;
    // input=message (the default): mu = H(H(pk) || 0 || len(ctx) || ctx || M), computed here
    let from_message = mech("ML-DSA-EXTMU", vec![("context", pbytes(b"ctx"))]);
    let signature = provider.sign(&private, &from_message, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::Plain {
            ckm: CKM_EXTMU_ML_DSA
        })
    );
    // the same signature as handing over that mu directly
    let mu = pqc::ml_dsa_mu(&public_raw, b"ctx", b"message").unwrap();
    let ready = mech("ML-DSA-EXTMU", vec![("input", penum("mu"))]);
    assert_eq!(provider.sign(&private, &ready, &mu).unwrap(), signature);
    assert!(provider.verify(&public, &ready, &mu, &signature).unwrap());
    assert!(
        provider
            .verify(&public, &from_message, b"message", &signature)
            .unwrap()
    );
    // a hedge choice travels in the struct, with no context (it is inside mu)
    let fixed = mech(
        "ML-DSA-EXTMU",
        vec![
            ("context", pbytes(b"ctx")),
            ("hedge", penum("deterministic")),
        ],
    );
    provider.sign(&private, &fixed, b"message").unwrap();
    assert_eq!(
        backend.last_mechanism(),
        Some(MechSpec::SignContext {
            ckm: CKM_EXTMU_ML_DSA,
            hedge: 2,
            context: vec![],
        })
    );
    // errors: a short mu, a context beside a ready mu
    let err = provider.sign(&private, &ready, &[0; 32]).unwrap_err();
    assert_eq!(err.message, "mu must be 64 bytes (got 32)");
    let both = mech(
        "ML-DSA-EXTMU",
        vec![("input", penum("mu")), ("context", pbytes(b"c"))],
    );
    let err = provider.sign(&private, &both, &mu).unwrap_err();
    assert_eq!(err.message, "context applies only with input=message");
}

#[test]
fn external_mu_from_a_message_needs_the_public_key_on_the_token() {
    let (_backend, provider) = luna();
    let (private, public) = pair(&provider, ParamSet::MlDsa65, "k");
    provider.delete_key(&public).unwrap();
    let err = provider
        .sign(&private, &mech("ML-DSA-EXTMU", vec![]), b"message")
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "cannot compute mu: no public key of 'hsm:k#07' on the token"
    );
    assert_eq!(
        err.hint.as_deref(),
        Some("compute mu outside and sign it with input=mu")
    );
    // a ready mu needs no public key
    provider
        .sign(
            &private,
            &mech("ML-DSA-EXTMU", vec![("input", penum("mu"))]),
            &[7; 64],
        )
        .unwrap();
}

#[test]
fn a_token_without_the_mechanisms_does_not_offer_them() {
    let (_backend, provider) = token_with(&[CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA]);
    let (private, _) = pair(&provider, ParamSet::MlDsa65, "k");
    assert!(provider.supports("ML-DSA"));
    assert!(!provider.supports("HASH-ML-DSA"));
    assert!(!provider.supports("ML-DSA-EXTMU"));
    for name in ["HASH-ML-DSA", "ML-DSA-EXTMU"] {
        let err = provider
            .sign(&private, &mech(name, vec![]), b"m")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
        assert_eq!(
            err.message,
            format!("hsm does not support mechanism {name}")
        );
    }
}

#[test]
fn only_ml_dsa_keys_take_the_ml_dsa_mechanisms() {
    let (_backend, provider) = luna();
    let (private, _) = pair(&provider, ParamSet::MlDsa65, "k");
    let ec = provider
        .generate_key(&GenerateRequest {
            curve: Some("p256".parse().unwrap()),
            ..GenerateRequest::new(KeyAlgorithm::Ec, "ec")
        })
        .unwrap();
    let err = provider
        .sign(&ec, &mech("ML-DSA", vec![]), b"m")
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "ML-DSA requires an ML-DSA key (got ec private)"
    );
    let err = provider
        .sign(&private, &mech("ECDSA", vec![]), b"m")
        .unwrap_err();
    assert_eq!(
        err.message,
        "mechanism ECDSA cannot be used with an ml-dsa key"
    );
    // parameter errors come before any token call
    let err = provider
        .sign(
            &private,
            &mech("ML-DSA", vec![("context", pbytes(&[0; 256]))]),
            b"m",
        )
        .unwrap_err();
    assert!(matches!(err.kind, ErrorKind::Param { .. }), "{err:?}");
}

#[test]
fn public_keys_import_as_parameter_set_and_value() {
    let (backend, provider) = luna();
    let raw = vec![0x5C; 1952];
    let spki = pqc::public_spki(KeyAlgorithm::MlDsa, Some(&ParamSet::MlDsa65), &raw).unwrap();
    let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, spki.clone());
    let info = provider.import_key(&material, "pub", None, None).unwrap();
    assert_eq!(info.algorithm, KeyAlgorithm::MlDsa);
    assert_eq!(info.param_set, Some(ParamSet::MlDsa65));
    let attrs = super::object_of(&backend, "pub");
    assert_eq!(attrs[&CKA_KEY_TYPE], ul(CKK_ML_DSA));
    assert_eq!(attrs[&CKA_PARAMETER_SET], ul(2));
    assert_eq!(attrs[&CKA_VALUE], raw);
    assert_eq!(provider.export_key(&info).unwrap().data.to_vec(), spki);

    // a key of the wrong length for its set, and one that is not ML-DSA at all
    let short = pqc::public_spki(KeyAlgorithm::MlDsa, Some(&ParamSet::MlDsa65), &[1; 100]);
    if let Ok(short) = short {
        let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, short);
        let err = provider
            .import_key(&material, "short", None, None)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::KeyParse, "{err:?}");
    }
    let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, vec![0x30, 0x00]);
    let err = provider
        .import_key(&material, "junk", None, None)
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::KeyParse);
    assert_eq!(
        err.message,
        "public key material is not an ML-DSA SubjectPublicKeyInfo: not an ML-DSA key"
    );
}

#[test]
fn private_keys_import_with_seed_and_expanded_key_and_export_again() {
    let (backend, provider) = luna();
    let set = ParamSet::MlDsa44;
    let seed = [0x11u8; 32];
    let expanded = vec![0x22u8; 2560];
    let extractable = tpl(vec![
        boolean("CKA_SENSITIVE", false),
        boolean("CKA_EXTRACTABLE", true),
    ]);
    for (label, with_seed, with_expanded) in [
        ("seed", true, false),
        ("exp", false, true),
        ("both", true, true),
    ] {
        let der = pqc::private_pkcs8(
            &set,
            with_seed.then_some(&seed[..]),
            with_expanded.then_some(&expanded[..]),
        )
        .unwrap();
        let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Private, der.to_vec());
        let info = provider
            .import_key(&material, label, Some(&extractable), None)
            .unwrap();
        assert_eq!(info.param_set, Some(set.clone()));
        let attrs = super::object_of(&backend, label);
        assert_eq!(attrs[&CKA_PARAMETER_SET], ul(1));
        assert_eq!(attrs.contains_key(&CKA_SEED), with_seed, "{label}");
        // CKA_VALUE is always there: the file's expanded key, else the seed expanded here
        let value = &attrs[&CKA_VALUE];
        assert_eq!(value.len(), 2560, "{label}");
        assert_eq!(*value == expanded, with_expanded, "{label}");
        if !with_expanded {
            assert_eq!(
                *value,
                pqc::ml_dsa_expand_seed(&set, &seed).unwrap().to_vec()
            );
        }
        // export: the seed form when the token reveals a seed, else the expanded key
        let exported = provider.export_key(&info).unwrap();
        let parsed = pqc::parse_private_pkcs8(&exported.data).unwrap().unwrap();
        assert_eq!(parsed.param_set, set);
        if with_seed {
            assert_eq!(parsed.seed.as_deref().map(Vec::as_slice), Some(&seed[..]));
            assert!(parsed.expanded.is_none());
        } else {
            assert!(parsed.seed.is_none());
            assert_eq!(
                parsed.expanded.as_deref().map(Vec::as_slice),
                Some(&expanded[..])
            );
        }
    }
    let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Private, vec![0x30, 0x00]);
    let err = provider
        .import_key(&material, "junk", None, None)
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::KeyParse);
}

#[test]
fn a_sensitive_private_key_does_not_export() {
    let (_backend, provider) = luna();
    let (private, _) = pair(&provider, ParamSet::MlDsa65, "k");
    let err = provider.export_key(&private).unwrap_err();
    assert_eq!(err.kind, ErrorKind::KeyNotExportable);
}

#[test]
fn a_certificate_verifies_through_a_session_public_key() {
    let (backend, provider) = luna();
    let pem = include_str!("../../../r2-memory/tests/vectors/ML-DSA-65.crt");
    let material = r2_core::keyparse::parse_key_material(
        pem.as_bytes(),
        r2_core::keyparse::KeyHint::Auto,
        None,
    )
    .unwrap()
    .remove(0);
    assert_eq!(material.key_class, KeyClass::Certificate);
    let cert = provider.import_key(&material, "ca", None, None).unwrap();
    assert_eq!(cert.key_class, KeyClass::Certificate);
    assert_eq!(cert.algorithm, KeyAlgorithm::MlDsa);
    assert_eq!(cert.param_set, Some(ParamSet::MlDsa65));
    let before = backend.objects().len();
    // no public key shares the certificate's CKA_ID: a session object is built from its
    // SubjectPublicKeyInfo and destroyed afterwards
    let valid = provider
        .verify(&cert, &mech("ML-DSA", vec![]), b"message", &[1; 3309])
        .unwrap();
    assert!(!valid);
    let calls = backend.calls();
    let created = calls.iter().rposition(|call| *call == "create_object");
    let destroyed = calls.iter().rposition(|call| *call == "destroy_object");
    assert!(created.is_some() && created < destroyed, "{calls:?}");
    assert_eq!(backend.objects().len(), before);
    // signing with a certificate is refused as for every algorithm
    let err = provider
        .sign(&cert, &mech("ML-DSA", vec![]), b"m")
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
}

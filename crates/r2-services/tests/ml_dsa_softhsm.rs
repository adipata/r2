//! ML-DSA on a real SoftHSM2 token, cross-checked against the memory provider (spec §5.22;
//! pqc.md PR 2): a signature made on one side verifies on the other, for every parameter
//! set, with a context and each hedge choice; keys and the RFC 9881 example certificate
//! travel as files do (SubjectPublicKeyInfo, PKCS#8, X.509).
//!
//! Feature `softhsm`; fails (never skips) without the fixture from
//! `scripts/softhsm-init.sh`. The SoftHSM releases (2.6.1, 2.7.0) have no ML-DSA: on a
//! token that does not list CKM_ML_DSA the tests assert that r2 hides the mechanisms and
//! refuses generation, and stop there. The CI job `softhsm-pqc` (SoftHSM's `main` branch
//! built with ML-DSA by `scripts/build-softhsm-pqc.sh`) runs them in full and sets
//! `R2_TEST_REQUIRE_ML_DSA`, which turns a token without ML-DSA into a failure. Session objects under unique labels; each test holds
//! `global_state_lock`.
#![cfg(feature = "softhsm")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::collections::BTreeMap;

use indexmap::IndexMap;
use r2_config::model::Pkcs11InstanceConfig;
use r2_core::error::ErrorKind;
use r2_core::keyparse::{KeyHint, parse_key_material};
use r2_core::keys::{KeyAlgorithm, KeyClass, KeyInfo, KeyMaterial, ParamSet};
use r2_core::params::{ParamValue, Params};
use r2_core::pqc;
use r2_core::template::{AttrKind, AttrValue, KeyTemplate, TemplateAttr};
use r2_memory::MemoryProvider;
use r2_pkcs11::Pkcs11Provider;
use r2_provider::{GenerateRequest, KeySelector, MechanismInvocation, Provider};
use r2_testkit::global_state_lock;
use r2_testkit::softhsm::{softhsm_token, unique_label};
use secrecy::SecretString;

const MESSAGE: &[u8] = b"what do ya want for nothing?";
const SETS: [ParamSet; 3] = [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87];

/// Finalizes the module when the test ends (a PKCS#11 module is process-global).
struct Hsm(Pkcs11Provider);
impl Drop for Hsm {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

fn make_hsm() -> Hsm {
    let token = softhsm_token();
    let mut config = Pkcs11InstanceConfig::new("hsm", token.module_path.clone());
    config.slot = Some(token.slot);
    config.token_label = Some(token.token_label.clone());
    let provider = Pkcs11Provider::new("hsm", config, BTreeMap::new(), IndexMap::new());
    let info = provider
        .list_tokens()
        .unwrap()
        .into_iter()
        .find(|t| t.label == token.token_label)
        .expect("fixture token not found");
    provider
        .login(&info, &SecretString::from(token.user_pin.clone()), false)
        .unwrap();
    Hsm(provider)
}

fn boolean(name: &str, value: bool) -> TemplateAttr {
    TemplateAttr::new(name, AttrKind::Bool, AttrValue::Bool(value))
}

/// A session object the token reveals (so the test can compare key bytes).
fn revealed(usage: &str) -> KeyTemplate {
    KeyTemplate::new(vec![
        boolean("CKA_TOKEN", false),
        boolean("CKA_SENSITIVE", false),
        boolean("CKA_EXTRACTABLE", true),
        boolean(usage, true),
    ])
}

fn session_public() -> KeyTemplate {
    KeyTemplate::new(vec![
        boolean("CKA_TOKEN", false),
        boolean("CKA_VERIFY", true),
    ])
}

fn mech(name: &str, entries: &[(&str, ParamValue)]) -> MechanismInvocation {
    let params: Params = entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect();
    MechanismInvocation::new(name, params)
}

fn context(value: &[u8]) -> (&'static str, ParamValue) {
    ("context", ParamValue::Bytes(value.to_vec()))
}

fn hedge(value: &str) -> (&'static str, ParamValue) {
    ("hedge", ParamValue::Enum(value.to_owned()))
}

fn generate(hsm: &Pkcs11Provider, set: &ParamSet, label: &str) -> (KeyInfo, KeyInfo) {
    let private = hsm
        .generate_key(&GenerateRequest {
            param_set: Some(set.clone()),
            template: Some(revealed("CKA_SIGN")),
            public_template: Some(session_public()),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, label)
        })
        .unwrap();
    let public = hsm
        .find_key(&KeySelector::label(label).with_class(Some(KeyClass::Public)))
        .unwrap();
    (private, public)
}

/// True when the token has ML-DSA. Otherwise asserts that r2 hides it and refuses to
/// generate, which is all a classical SoftHSM can show.
fn token_has_ml_dsa(hsm: &Pkcs11Provider) -> bool {
    if hsm.supports("ML-DSA") {
        return true;
    }
    assert!(
        std::env::var_os("R2_TEST_REQUIRE_ML_DSA").is_none(),
        "R2_TEST_REQUIRE_ML_DSA is set but the fixture token lists no CKM_ML_DSA"
    );
    for name in ["ML-DSA", "HASH-ML-DSA", "ML-DSA-EXTMU"] {
        assert!(!hsm.mechanisms().contains(name), "{name}");
    }
    let label = format!("{}-mldsa-none", unique_label().as_str());
    let err = hsm
        .generate_key(&GenerateRequest {
            param_set: Some(ParamSet::MlDsa65),
            template: Some(revealed("CKA_SIGN")),
            public_template: Some(session_public()),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, &label)
        })
        .unwrap_err();
    assert_ne!(err.kind, ErrorKind::Generic, "{err:?}");
    assert!(hsm.find_key(&KeySelector::label(&label)).is_err());
    println!("this SoftHSM has no ML-DSA: checked that r2 hides and refuses it");
    false
}

fn vector(name: &str) -> KeyMaterial {
    let path = format!(
        "{}/../r2-memory/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    parse_key_material(&std::fs::read(path).unwrap(), KeyHint::Auto, None)
        .unwrap()
        .remove(0)
}

#[test]
fn token_signatures_verify_in_memory_and_back() {
    let _lock = global_state_lock();
    let hsm = make_hsm();
    let hsm = &hsm.0;
    if !token_has_ml_dsa(hsm) {
        return;
    }
    let mem = MemoryProvider::new("mem");
    for set in SETS {
        let label = format!("{}-{}", unique_label().as_str(), set.name());
        let (private, public) = generate(hsm, &set, &label);
        assert_eq!(private.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(private.param_set, Some(set.clone()));
        assert_eq!(public.param_set, Some(set.clone()));
        let (public_len, _, signature_len) = pqc::ml_dsa_sizes(&set).unwrap();

        // the public key leaves the token as a SubjectPublicKeyInfo memory accepts
        let spki = hsm.export_key(&public).unwrap();
        assert_eq!(
            pqc::parse_public_spki(&spki.data).unwrap().raw.len(),
            public_len
        );
        let mem_public = mem.import_key(&spki, &label, None, None).unwrap();

        // token signs → memory verifies: default, context, each hedge choice
        for params in [
            vec![],
            vec![context(b"r2")],
            vec![hedge("required")],
            vec![context(&[0xA5; 255]), hedge("deterministic")],
        ] {
            let sign = mech("ML-DSA", &params);
            let verify_params: Vec<_> = params
                .iter()
                .filter(|(name, _)| *name != "hedge")
                .cloned()
                .collect();
            let verify = mech("ML-DSA", &verify_params);
            let signature = hsm.sign(&private, &sign, MESSAGE).unwrap();
            assert_eq!(signature.len(), signature_len);
            assert!(
                mem.verify(&mem_public, &verify, MESSAGE, &signature)
                    .unwrap()
            );
            assert!(hsm.verify(&public, &verify, MESSAGE, &signature).unwrap());
            assert!(!hsm.verify(&public, &verify, b"other", &signature).unwrap());
            // the context is bound into the signature on both sides
            let other = mech("ML-DSA", &[context(b"other context")]);
            assert!(
                !mem.verify(&mem_public, &other, MESSAGE, &signature)
                    .unwrap()
            );
            assert!(!hsm.verify(&public, &other, MESSAGE, &signature).unwrap());
        }
        // deterministic signing repeats, hedged signing does not; both match memory's
        // deterministic signature for the same key (exported from the token below)
        let fixed = mech("ML-DSA", &[hedge("deterministic")]);
        let first = hsm.sign(&private, &fixed, MESSAGE).unwrap();
        assert_eq!(first, hsm.sign(&private, &fixed, MESSAGE).unwrap());
        assert_ne!(
            first,
            hsm.sign(&private, &mech("ML-DSA", &[]), MESSAGE).unwrap()
        );

        // the private key leaves the token as PKCS#8 and is the same key in memory
        let pkcs8 = hsm.export_key(&private).unwrap();
        let mem_private = mem
            .import_key(&pkcs8, &format!("{label}-priv"), None, None)
            .unwrap();
        assert_eq!(mem.sign(&mem_private, &fixed, MESSAGE).unwrap(), first);

        // memory signs → token verifies
        let signature = mem
            .sign(&mem_private, &mech("ML-DSA", &[context(b"back")]), MESSAGE)
            .unwrap();
        assert!(
            hsm.verify(
                &public,
                &mech("ML-DSA", &[context(b"back")]),
                MESSAGE,
                &signature
            )
            .unwrap()
        );
        // a truncated signature is just invalid
        assert!(
            !hsm.verify(
                &public,
                &mech("ML-DSA", &[context(b"back")]),
                MESSAGE,
                &signature[..signature.len() - 1]
            )
            .unwrap()
        );
        hsm.delete_key(&private).unwrap();
        hsm.delete_key(&public).unwrap();
    }
}

#[test]
fn files_import_into_the_token_and_pair_up() {
    let _lock = global_state_lock();
    let hsm = make_hsm();
    let hsm = &hsm.0;
    if !token_has_ml_dsa(hsm) {
        return;
    }
    let mem = MemoryProvider::new("mem");
    for name in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let label = format!("{}-{name}", unique_label().as_str());
        // RFC 9881 example key: a seed-only PKCS#8, expanded by r2 for the token
        let private_file = vector(&format!("{name}-seed.priv"));
        let private = hsm
            .import_key(&private_file, &label, Some(&revealed("CKA_SIGN")), None)
            .unwrap();
        assert_eq!(private.key_class, KeyClass::Private);
        assert_eq!(
            private.param_set.as_ref().map(ParamSet::name).as_deref(),
            Some(name)
        );
        // it comes back out as the same file content
        assert_eq!(
            hsm.export_key(&private).unwrap().data.to_vec(),
            private_file.data.to_vec()
        );
        let public = hsm
            .import_key(
                &vector(&format!("{name}.pub")),
                &label,
                Some(&session_public()),
                None,
            )
            .unwrap();
        let certificate = hsm
            .import_key(
                &vector(&format!("{name}.crt")),
                &format!("{label}-cert"),
                Some(&KeyTemplate::new(vec![boolean("CKA_TOKEN", false)])),
                None,
            )
            .unwrap();
        assert_eq!(certificate.key_class, KeyClass::Certificate);
        assert_eq!(certificate.algorithm, KeyAlgorithm::MlDsa);

        let plain = mech("ML-DSA", &[]);
        let signature = hsm.sign(&private, &plain, MESSAGE).unwrap();
        // the imported public key, the certificate (through a session public key built
        // from its SubjectPublicKeyInfo) and memory all accept it
        assert!(hsm.verify(&public, &plain, MESSAGE, &signature).unwrap());
        assert!(
            hsm.verify(&certificate, &plain, MESSAGE, &signature)
                .unwrap()
        );
        assert!(
            !hsm.verify(&certificate, &plain, b"other", &signature)
                .unwrap()
        );
        let mem_cert = mem
            .import_key(&vector(&format!("{name}.crt")), &label, None, None)
            .unwrap();
        assert!(mem.verify(&mem_cert, &plain, MESSAGE, &signature).unwrap());
        // the same key in memory signs for the token's certificate
        let mem_private = mem.import_key(&private_file, &label, None, None).unwrap();
        let signature = mem.sign(&mem_private, &plain, MESSAGE).unwrap();
        assert!(
            hsm.verify(&certificate, &plain, MESSAGE, &signature)
                .unwrap()
        );
        for key in [&private, &public, &certificate] {
            hsm.delete_key(key).unwrap();
        }
    }
}

#[test]
fn ml_dsa_keys_take_no_other_mechanism() {
    let _lock = global_state_lock();
    let hsm = make_hsm();
    let hsm = &hsm.0;
    if !token_has_ml_dsa(hsm) {
        return;
    }
    let label = format!("{}-mldsa-only", unique_label().as_str());
    let (private, public) = generate(hsm, &ParamSet::MlDsa44, &label);
    let err = hsm
        .sign(&private, &mech("ECDSA", &[]), MESSAGE)
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(
        err.message,
        "mechanism ECDSA cannot be used with an ml-dsa key"
    );
    // an over-long context never reaches the token
    let err = hsm
        .sign(&private, &mech("ML-DSA", &[context(&[0; 256])]), MESSAGE)
        .unwrap_err();
    assert!(matches!(err.kind, ErrorKind::Param { .. }), "{err:?}");
    // a mechanism the token does not list is refused by name
    for name in ["HASH-ML-DSA", "ML-DSA-EXTMU"] {
        if !hsm.supports(name) {
            let err = hsm.sign(&private, &mech(name, &[]), MESSAGE).unwrap_err();
            assert_eq!(err.kind, ErrorKind::UnsupportedOperation, "{name}");
        }
    }
    hsm.delete_key(&private).unwrap();
    hsm.delete_key(&public).unwrap();
}

// ML-DSA in the memory provider (spec §5.22; pqc.md PR 2): NIST ACVP known answers for key
// generation, deterministic signing and verification (pure, pre-hash and external μ), the
// RFC 9881 example keys, an independent cross-check of the message representative against
// the `ml-dsa` crate's own signing path, and the refusals.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use std::collections::BTreeMap;

use ml_dsa::signature::Verifier;
use ml_dsa::{B32, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use r2_core::keyparse::{KeyHint, parse_key_material};
use r2_core::keys::{KeyAlgorithm, KeyClass, KeyInfo, KeyMaterial, ParamSet};
use r2_core::params::ParamValue;
use r2_core::pqc;
use r2_memory::MemoryProvider;
use r2_provider::{GenerateRequest, MechanismInvocation, Provider};
use support::*;

const VECTORS: &str = include_str!("vectors/ml_dsa_acvp.txt");

type Case = BTreeMap<String, String>;

fn cases(kind: &str) -> Vec<Case> {
    let mut all = Vec::new();
    let mut current = Case::new();
    for line in VECTORS.lines().chain([""]) {
        if line.starts_with('#') {
            continue;
        }
        match line.split_once('=') {
            Some((key, value)) => {
                current.insert(key.to_owned(), value.to_owned());
            }
            None if !current.is_empty() => all.push(std::mem::take(&mut current)),
            None => {}
        }
    }
    all.retain(|case| case["kind"] == kind);
    assert!(!all.is_empty(), "no {kind} cases");
    all
}

fn set_of(name: &str) -> ParamSet {
    match name {
        "ML-DSA-44" => ParamSet::MlDsa44,
        "ML-DSA-65" => ParamSet::MlDsa65,
        "ML-DSA-87" => ParamSet::MlDsa87,
        other => panic!("unknown set {other}"),
    }
}

fn private_material(der: &[u8]) -> KeyMaterial {
    KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Private, der.to_vec())
}

fn import_seed(provider: &MemoryProvider, set: &ParamSet, seed: &[u8], label: &str) -> KeyInfo {
    let der = pqc::private_pkcs8(set, Some(seed), None).unwrap();
    provider
        .import_key(&private_material(&der), label, Some(&exportable()), None)
        .unwrap()
}

fn import_expanded(provider: &MemoryProvider, set: &ParamSet, sk: &[u8], label: &str) -> KeyInfo {
    let der = pqc::private_pkcs8(set, None, Some(sk)).unwrap();
    provider
        .import_key(&private_material(&der), label, Some(&exportable()), None)
        .unwrap()
}

fn import_raw_public(
    provider: &MemoryProvider,
    set: &ParamSet,
    raw: &[u8],
    label: &str,
) -> KeyInfo {
    let spki = pqc::public_spki(KeyAlgorithm::MlDsa, Some(set), raw).unwrap();
    let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, spki);
    provider.import_key(&material, label, None, None).unwrap()
}

/// The invocation an ACVP case describes, plus its payload.
fn invocation(case: &Case, extra: &[(&str, ParamValue)]) -> (MechanismInvocation, Vec<u8>) {
    let mut entries: Vec<(&str, ParamValue)> = extra.to_vec();
    let (name, payload) = match case["mode"].as_str() {
        "pure" => {
            entries.push(("context", bytes(&hex(&case["context"]))));
            ("ML-DSA", hex(&case["message"]))
        }
        "hash" => {
            entries.push(("context", bytes(&hex(&case["context"]))));
            entries.push(("hash", text(&case["hash"])));
            ("HASH-ML-DSA", hex(&case["message"]))
        }
        "mu" => {
            entries.push(("input", text("mu")));
            ("ML-DSA-EXTMU", hex(&case["mu"]))
        }
        other => panic!("unknown mode {other}"),
    };
    (mech(name, &entries), payload)
}

fn generate_set(provider: &MemoryProvider, set: ParamSet, label: &str) -> KeyInfo {
    provider
        .generate_key(&GenerateRequest {
            param_set: Some(set),
            template: Some(exportable()),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, label)
        })
        .unwrap()
}

#[test]
fn acvp_keygen_seed_gives_the_published_keys() {
    for case in cases("keygen") {
        let provider = make();
        let set = set_of(&case["set"]);
        let (seed, pk, sk) = (hex(&case["seed"]), hex(&case["pk"]), hex(&case["sk"]));
        let key = import_seed(&provider, &set, &seed, "k");
        assert_eq!(key.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(key.param_set, Some(set.clone()));
        // The seed form is what comes back out.
        let exported = provider.export_key(&key).unwrap();
        assert_eq!(
            exported.data.to_vec(),
            pqc::private_pkcs8(&set, Some(&seed), None)
                .unwrap()
                .to_vec()
        );
        // The `both` form is accepted when the halves agree (which pins the expanded key
        // derived from the seed to NIST's `sk`) and refused when they do not.
        let both = pqc::private_pkcs8(&set, Some(&seed), Some(&sk)).unwrap();
        provider
            .import_key(&private_material(&both), "both", None, None)
            .unwrap();
        let mut wrong = sk.clone();
        wrong[100] ^= 1;
        let mismatch = pqc::private_pkcs8(&set, Some(&seed), Some(&wrong)).unwrap();
        let err = err_class(
            provider.import_key(&private_material(&mismatch), "bad", None, None),
            "KeyParseError",
        );
        assert_eq!(
            err.message,
            "the ML-DSA seed and expanded key do not belong together"
        );
        // An expanded-only key signs with the same public key: verify across the two.
        let expanded = import_expanded(&provider, &set, &sk, "expanded");
        let public = import_raw_public(&provider, &set, &pk, "pub");
        for signer in [&key, &expanded] {
            let signature = provider
                .sign(signer, &mech("ML-DSA", &[]), b"hello")
                .unwrap();
            assert!(
                provider
                    .verify(&public, &mech("ML-DSA", &[]), b"hello", &signature)
                    .unwrap()
            );
        }
        // An expanded-only key exports as the expandedKey form.
        assert_eq!(
            provider.export_key(&expanded).unwrap().data.to_vec(),
            pqc::private_pkcs8(&set, None, Some(&sk)).unwrap().to_vec()
        );
    }
}

#[test]
fn acvp_deterministic_signatures_match() {
    let all = cases("siggen");
    for mode in ["pure", "hash", "mu"] {
        assert!(all.iter().any(|case| case["mode"] == mode), "no {mode}");
    }
    for case in all {
        let provider = make();
        let set = set_of(&case["set"]);
        let key = import_expanded(&provider, &set, &hex(&case["sk"]), "k");
        let (invocation, payload) = invocation(&case, &[("hedge", text("deterministic"))]);
        let signature = provider.sign(&key, &invocation, &payload).unwrap();
        assert_eq!(
            sha256(&signature),
            hex(&case["signature_sha256"]),
            "tc {} ({} {})",
            case["tc"],
            case["set"],
            case["mode"]
        );
        assert_eq!(signature.len(), pqc::ml_dsa_sizes(&set).unwrap().2);
    }
}

#[test]
fn acvp_verification_outcomes_match() {
    let all = cases("sigver");
    for outcome in ["yes", "no"] {
        assert!(all.iter().any(|case| case["passes"] == outcome));
    }
    for case in all {
        let provider = make();
        let set = set_of(&case["set"]);
        let key = import_raw_public(&provider, &set, &hex(&case["pk"]), "k");
        let (invocation, payload) = invocation(&case, &[]);
        let valid = provider
            .verify(&key, &invocation, &payload, &hex(&case["signature"]))
            .unwrap();
        assert_eq!(
            valid,
            case["passes"] == "yes",
            "tc {} ({} {}): {}",
            case["tc"],
            case["set"],
            case["mode"],
            case["reason"]
        );
    }
}

/// r2 computes μ itself (OpenSSL SHAKE256) and signs it; the crate's message-level API must
/// agree in both directions, with and without a context.
#[test]
fn message_representative_agrees_with_the_crate() {
    let provider = make();
    let seed: Vec<u8> = (0u8..32).collect();
    let key = import_seed(&provider, &ParamSet::MlDsa65, &seed, "k");
    let theirs = SigningKey::<MlDsa65>::from_seed(&B32::try_from(seed.as_slice()).unwrap());
    let public = theirs.expanded_key().verifying_key().encode().to_vec();
    let their_public = VerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(public.as_slice()).unwrap(),
    );
    for context in [&b""[..], b"r2 context", &[0xA5; 255]] {
        let message = b"the quick brown fox";
        let invocation = mech(
            "ML-DSA",
            &[
                ("context", bytes(context)),
                ("hedge", text("deterministic")),
            ],
        );
        let ours = provider.sign(&key, &invocation, message).unwrap();
        let expected = theirs
            .expanded_key()
            .sign_deterministic(message, context)
            .unwrap();
        assert_eq!(ours, expected.encode().to_vec());
        let decoded = Signature::<MlDsa65>::try_from(ours.as_slice()).unwrap();
        assert!(their_public.verify_with_context(message, context, &decoded));
        // input=message of the external-μ operation is the same signature.
        let extmu = mech(
            "ML-DSA-EXTMU",
            &[
                ("context", bytes(context)),
                ("hedge", text("deterministic")),
            ],
        );
        assert_eq!(provider.sign(&key, &extmu, message).unwrap(), ours);
        // …and input=mu with the μ computed outside.
        let mu = pqc::ml_dsa_mu(&public, context, message).unwrap();
        let ready = mech(
            "ML-DSA-EXTMU",
            &[("input", text("mu")), ("hedge", text("deterministic"))],
        );
        assert_eq!(provider.sign(&key, &ready, &mu).unwrap(), ours);
    }
    // The empty-context signature is what the plain `signature::Verifier` accepts.
    let plain = provider.sign(&key, &mech("ML-DSA", &[]), b"m").unwrap();
    let decoded = Signature::<MlDsa65>::try_from(plain.as_slice()).unwrap();
    their_public.verify(b"m", &decoded).unwrap();
}

#[test]
fn rfc9881_example_keys_load_and_pair_up() {
    for (set, name) in [
        (ParamSet::MlDsa44, "ML-DSA-44"),
        (ParamSet::MlDsa65, "ML-DSA-65"),
        (ParamSet::MlDsa87, "ML-DSA-87"),
    ] {
        let dir = format!("{}/tests/vectors", env!("CARGO_MANIFEST_DIR"));
        let private_pem = std::fs::read(format!("{dir}/{name}-seed.priv")).unwrap();
        let public_pem = std::fs::read(format!("{dir}/{name}.pub")).unwrap();
        let private = parse_key_material(&private_pem, KeyHint::Auto, None)
            .unwrap()
            .remove(0);
        let public = parse_key_material(&public_pem, KeyHint::Auto, None)
            .unwrap()
            .remove(0);
        assert_eq!(private.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(private.key_class, KeyClass::Private);
        assert_eq!(public.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(public.key_class, KeyClass::Public);
        let provider = make();
        let signer = provider.import_key(&private, "priv", None, None).unwrap();
        let verifier = provider.import_key(&public, "pub", None, None).unwrap();
        assert_eq!(signer.param_set, Some(set.clone()));
        assert_eq!(verifier.param_set, Some(set));
        let invocation = mech(
            "HASH-ML-DSA",
            &[("hash", text("sha3-256")), ("context", bytes(b"ctx"))],
        );
        let signature = provider.sign(&signer, &invocation, b"payload").unwrap();
        assert!(
            provider
                .verify(&verifier, &invocation, b"payload", &signature)
                .unwrap()
        );
    }
}

#[test]
fn generate_makes_a_pair_that_signs_hedged_by_default() {
    for set in [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87] {
        let provider = make();
        let private = generate_set(&provider, set.clone(), "pair");
        assert_eq!(private.key_class, KeyClass::Private);
        assert_eq!(private.param_set, Some(set.clone()));
        assert_eq!(private.size_bits, None);
        let public = public_half(&provider, "pair");
        assert_eq!(public.algorithm, KeyAlgorithm::MlDsa);
        assert_eq!(public.param_set, Some(set.clone()));
        let (public_len, _, signature_len) = pqc::ml_dsa_sizes(&set).unwrap();
        let spki = provider.export_key(&public).unwrap();
        assert_eq!(
            pqc::parse_public_spki(&spki.data).unwrap().raw.len(),
            public_len
        );

        let plain = mech("ML-DSA", &[]);
        let first = provider.sign(&private, &plain, b"data").unwrap();
        let second = provider.sign(&private, &plain, b"data").unwrap();
        assert_eq!(first.len(), signature_len);
        assert_ne!(first, second, "hedged signatures differ");
        for hedge in ["preferred", "required"] {
            let hedged = mech("ML-DSA", &[("hedge", text(hedge))]);
            assert_ne!(provider.sign(&private, &hedged, b"data").unwrap(), first);
        }
        let fixed = mech("ML-DSA", &[("hedge", text("deterministic"))]);
        assert_eq!(
            provider.sign(&private, &fixed, b"data").unwrap(),
            provider.sign(&private, &fixed, b"data").unwrap()
        );
        assert!(provider.verify(&public, &plain, b"data", &first).unwrap());
        assert!(provider.verify(&public, &plain, b"data", &second).unwrap());
        assert!(!provider.verify(&public, &plain, b"datA", &first).unwrap());
        // A different context, a truncated signature and garbage are all just "not valid".
        let other = mech("ML-DSA", &[("context", bytes(b"x"))]);
        assert!(!provider.verify(&public, &other, b"data", &first).unwrap());
        assert!(
            !provider
                .verify(&public, &plain, b"data", &first[..first.len() - 1])
                .unwrap()
        );
        assert!(!provider.verify(&public, &plain, b"data", b"").unwrap());
        // The private key exports as PKCS#8 that re-imports to the same public key.
        let der = provider.export_key(&private).unwrap();
        let again = provider.import_key(&der, "again", None, None).unwrap();
        let signature = provider.sign(&again, &plain, b"data").unwrap();
        assert!(
            provider
                .verify(&public, &plain, b"data", &signature)
                .unwrap()
        );
    }
}

#[test]
fn every_prehash_roundtrips_and_is_bound_into_the_signature() {
    let provider = make();
    let private = generate_set(&provider, ParamSet::MlDsa44, "k");
    let public = public_half(&provider, "k");
    for hash in pqc::PREHASHES {
        let invocation = mech("HASH-ML-DSA", &[("hash", text(hash))]);
        let signature = provider.sign(&private, &invocation, b"data").unwrap();
        assert!(
            provider
                .verify(&public, &invocation, b"data", &signature)
                .unwrap(),
            "{hash}"
        );
        // A pre-hash signature is not a pure one, nor one under another hash.
        assert!(
            !provider
                .verify(&public, &mech("ML-DSA", &[]), b"data", &signature)
                .unwrap()
        );
        let other = if hash == "sha256" { "sha512" } else { "sha256" };
        assert!(
            !provider
                .verify(
                    &public,
                    &mech("HASH-ML-DSA", &[("hash", text(other))]),
                    b"data",
                    &signature
                )
                .unwrap()
        );
    }
    // The default hash is sha512.
    let default = provider
        .sign(&private, &mech("HASH-ML-DSA", &[]), b"data")
        .unwrap();
    assert!(
        provider
            .verify(
                &public,
                &mech("HASH-ML-DSA", &[("hash", text("sha512"))]),
                b"data",
                &default
            )
            .unwrap()
    );
}

#[test]
fn parameter_and_key_errors() {
    let provider = make();
    let private = generate_set(&provider, ParamSet::MlDsa44, "k");
    let public = public_half(&provider, "k");

    let long = mech("ML-DSA", &[("context", bytes(&[0u8; 256]))]);
    let err = err_class(provider.sign(&private, &long, b"d"), "ParamError");
    assert!(err.message.contains("255"), "{}", err.message);

    let short_mu = mech("ML-DSA-EXTMU", &[("input", text("mu"))]);
    let err = err_class(provider.sign(&private, &short_mu, &[0u8; 63]), "ParamError");
    assert_eq!(err.message, "mu must be 64 bytes (got 63)");

    let mu_with_context = mech(
        "ML-DSA-EXTMU",
        &[("input", text("mu")), ("context", bytes(b"c"))],
    );
    let err = err_class(
        provider.sign(&private, &mu_with_context, &[0u8; 64]),
        "ParamError",
    );
    assert_eq!(err.message, "context applies only with input=message");

    err_class(
        provider.sign(&private, &mech("ML-DSA", &[("hedge", text("never"))]), b"d"),
        "ParamError",
    );
    err_class(
        provider.sign(
            &private,
            &mech("HASH-ML-DSA", &[("hash", text("md5"))]),
            b"d",
        ),
        "ParamError",
    );

    // Signing needs the private key, verifying a public key or certificate.
    let err = err_class(
        provider.sign(&public, &mech("ML-DSA", &[]), b"d"),
        "UnsupportedOperationError",
    );
    assert_eq!(err.message, "sign requires an ML-DSA private key");
    let err = err_class(
        provider.verify(&private, &mech("ML-DSA", &[]), b"d", b"s"),
        "UnsupportedOperationError",
    );
    assert_eq!(
        err.message,
        "verify requires an ML-DSA public key or certificate"
    );
    // Another algorithm's key is refused, and ML-DSA keys do nothing else.
    let rsa = import_private(&provider, &rsa_2048(), KeyAlgorithm::Rsa, "rsa", None, None);
    err_class(
        provider.sign(&rsa, &mech("ML-DSA", &[]), b"d"),
        "UnsupportedOperationError",
    );
    assert!(
        provider
            .sign(&private, &mech("RSA-PSS", &[]), b"d")
            .is_err()
    );
    assert!(provider.sign(&private, &mech("ECDSA", &[]), b"d").is_err());

    // Generation needs an ML-DSA parameter set.
    let err = err_class(
        provider.generate_key(&GenerateRequest::new(KeyAlgorithm::MlDsa, "none")),
        "ParamError",
    );
    assert_eq!(
        err.message,
        "an ML-DSA parameter set is required for ml-dsa"
    );
    err_class(
        provider.generate_key(&GenerateRequest {
            param_set: Some(ParamSet::MlKem768),
            ..GenerateRequest::new(KeyAlgorithm::MlDsa, "kem")
        }),
        "ParamError",
    );
    // The other post-quantum families are still refused.
    err_class(
        provider.generate_key(&GenerateRequest {
            param_set: Some(ParamSet::MlKem768),
            ..GenerateRequest::new(KeyAlgorithm::MlKem, "kem")
        }),
        "UnsupportedOperationError",
    );
}

#[test]
fn malformed_key_material_is_a_parse_error() {
    let provider = make();
    let set = ParamSet::MlDsa44;
    let spki = pqc::public_spki(KeyAlgorithm::MlDsa, Some(&set), &[0u8; 1311]);
    if let Ok(spki) = spki {
        let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, spki);
        err_class(
            provider.import_key(&material, "p", None, None),
            "KeyParseError",
        );
    }
    for junk in [&b""[..], b"junk", &[0x30, 0x03, 0x02, 0x01, 0x00]] {
        err_class(
            provider.import_key(&private_material(junk), "k", None, None),
            "KeyParseError",
        );
        let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Public, junk.to_vec());
        err_class(
            provider.import_key(&material, "k", None, None),
            "KeyParseError",
        );
    }
    // A seed of the wrong length.
    let good = pqc::private_pkcs8(&set, Some(&[7u8; 32]), None).unwrap();
    let mut truncated = good.to_vec();
    truncated.pop();
    err_class(
        provider.import_key(&private_material(&truncated), "k", None, None),
        "KeyParseError",
    );
    // A secret-key object cannot be ML-DSA.
    let material = KeyMaterial::new(KeyAlgorithm::MlDsa, KeyClass::Secret, vec![0u8; 32]);
    err_class(
        provider.import_key(&material, "k", None, None),
        "KeyParseError",
    );
}

#[test]
fn mechanisms_list_the_three_ml_dsa_names() {
    let provider = make();
    for name in ["ML-DSA", "HASH-ML-DSA", "ML-DSA-EXTMU"] {
        assert!(provider.supports(name), "{name}");
    }
}

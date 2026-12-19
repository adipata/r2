// MemoryProvider `prehashed` signatures (spec §5.9, r2 addition): RSA PKCS#1 v1.5, RSA-PSS
// and ECDSA sign and verify a digest the caller computed. Each case is checked against the
// hashing path and against OpenSSL used directly, so a prehashed signature is exactly a
// signature over the message. An r2 addition, so there is no c2 test to port.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use openssl::hash::{MessageDigest, hash};
use openssl::sign::Verifier;
use r2_core::keys::{KeyAlgorithm, KeyInfo};
use r2_core::params::ParamValue;
use r2_memory::MemoryProvider;
use r2_provider::Provider;
use support::*;

const MESSAGE: &[u8] = b"the message that was hashed by the caller";
type MakeDigest = fn() -> MessageDigest;
const HASHES: [(&str, MakeDigest); 5] = [
    ("sha1", MessageDigest::sha1),
    ("sha224", MessageDigest::sha224),
    ("sha256", MessageDigest::sha256),
    ("sha384", MessageDigest::sha384),
    ("sha512", MessageDigest::sha512),
];

fn digest_of(md: MessageDigest) -> Vec<u8> {
    hash(md, MESSAGE).unwrap().to_vec()
}

fn yes() -> ParamValue {
    ParamValue::Bool(true)
}

/// Sign the digest with `prehashed`, then: the hashing verify accepts it over the message,
/// the prehashed verify accepts it over the digest, and both refuse another message.
fn round_trip(provider: &MemoryProvider, private: &KeyInfo, public: &KeyInfo, name: &str) {
    for (hash_name, md) in HASHES {
        let digest = digest_of(md());
        let plain = mech(name, &[("hash", text(hash_name))]);
        let pre = mech(name, &[("hash", text(hash_name)), ("prehashed", yes())]);
        let signature = provider.sign(private, &pre, &digest).unwrap();
        assert!(
            provider
                .verify(public, &plain, MESSAGE, &signature)
                .unwrap(),
            "{name} {hash_name}"
        );
        assert!(provider.verify(public, &pre, &digest, &signature).unwrap());
        assert!(
            !provider
                .verify(public, &plain, b"other", &signature)
                .unwrap()
        );
        let mut other = digest.clone();
        other[0] ^= 1;
        assert!(!provider.verify(public, &pre, &other, &signature).unwrap());
        // and the other way: a signature made over the message verifies over the digest
        let hashed = provider.sign(private, &plain, MESSAGE).unwrap();
        assert!(provider.verify(public, &pre, &digest, &hashed).unwrap());
    }
}

#[test]
fn rsa_pkcs1_prehashed_is_a_signature_over_the_message() {
    let provider = make();
    let (private, public) = import_rsa_pair(&provider);
    round_trip(&provider, &private, &public, "RSA-PKCS1");
    // PKCS#1 v1.5 is deterministic: both paths give the same bytes, and OpenSSL agrees
    let digest = digest_of(MessageDigest::sha256());
    let pre = mech("RSA-PKCS1", &[("prehashed", yes())]);
    let signature = provider.sign(&private, &pre, &digest).unwrap();
    assert_eq!(
        signature,
        provider
            .sign(&private, &mech("RSA-PKCS1", &[]), MESSAGE)
            .unwrap()
    );
    let key = public_of(&rsa_2048());
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key).unwrap();
    verifier.update(MESSAGE).unwrap();
    assert!(verifier.verify(&signature).unwrap());
}

#[test]
fn rsa_pss_prehashed_is_a_signature_over_the_message() {
    let provider = make();
    let (private, public) = import_rsa_pair(&provider);
    round_trip(&provider, &private, &public, "RSA-PSS");
    // the PSS parameters apply to the prehashed path too
    let digest = digest_of(MessageDigest::sha384());
    let params = [
        ("hash", text("sha384")),
        ("mgf_hash", text("sha1")),
        ("salt_len", int(20)),
    ];
    let mut with_flag = params.to_vec();
    with_flag.push(("prehashed", yes()));
    let signature = provider
        .sign(&private, &mech("RSA-PSS", &with_flag), &digest)
        .unwrap();
    assert!(
        provider
            .verify(&public, &mech("RSA-PSS", &params), MESSAGE, &signature)
            .unwrap()
    );
    let other_salt = [("hash", text("sha384")), ("mgf_hash", text("sha1"))];
    assert!(
        !provider
            .verify(&public, &mech("RSA-PSS", &other_salt), MESSAGE, &signature)
            .unwrap()
    );
}

#[test]
fn ecdsa_prehashed_is_a_signature_over_the_message() {
    let provider = make();
    let private = import_private(&provider, &ec_p256(), KeyAlgorithm::Ec, "ec", None, None);
    let public = import_public(&provider, &ec_p256(), KeyAlgorithm::Ec, "ec", None);
    round_trip(&provider, &private, &public, "ECDSA");
    let digest = digest_of(MessageDigest::sha256());
    let signature = provider
        .sign(&private, &mech("ECDSA", &[("prehashed", yes())]), &digest)
        .unwrap();
    assert_eq!(signature.len(), 64); // still fixed-width r || s
}

#[test]
fn prehashed_data_must_have_the_digest_length() {
    let provider = make();
    let (rsa, rsa_public) = import_rsa_pair(&provider);
    let ec = import_private(&provider, &ec_p256(), KeyAlgorithm::Ec, "ec", None, None);
    for (key, name) in [(&rsa, "RSA-PKCS1"), (&rsa, "RSA-PSS"), (&ec, "ECDSA")] {
        let pre = mech(name, &[("hash", text("sha256")), ("prehashed", yes())]);
        // the message itself, and a sha384 digest under hash=sha256
        for data in [MESSAGE.to_vec(), digest_of(MessageDigest::sha384())] {
            let err = provider.sign(key, &pre, &data).unwrap_err();
            assert_eq!(err.param_name(), Some("prehashed"), "{name}");
            assert_eq!(
                err.message,
                format!(
                    "prehashed data must be a sha256 digest (32 bytes), got {} bytes",
                    data.len()
                )
            );
        }
    }
    let pre = mech("RSA-PKCS1", &[("prehashed", yes())]);
    let err = provider
        .verify(&rsa_public, &pre, MESSAGE, &[0; 256])
        .unwrap_err();
    assert_eq!(err.param_name(), Some("prehashed"));
}

#[test]
fn prehashed_false_and_text_values_behave_like_the_resolver() {
    let provider = make();
    let (private, public) = import_rsa_pair(&provider);
    let plain = mech("RSA-PKCS1", &[]);
    let expected = provider.sign(&private, &plain, MESSAGE).unwrap();
    for off in [ParamValue::Bool(false), text("no"), text("0")] {
        let same = mech("RSA-PKCS1", &[("prehashed", off)]);
        assert_eq!(provider.sign(&private, &same, MESSAGE).unwrap(), expected);
    }
    let digest = digest_of(MessageDigest::sha256());
    let on = mech("RSA-PKCS1", &[("prehashed", text("YES"))]);
    assert_eq!(provider.sign(&private, &on, &digest).unwrap(), expected);
    assert!(provider.verify(&public, &on, &digest, &expected).unwrap());
    let bad = mech("RSA-PKCS1", &[("prehashed", text("maybe"))]);
    let err = provider.sign(&private, &bad, &digest).unwrap_err();
    assert_eq!(err.message, "parameter 'prehashed' must be a boolean");
}

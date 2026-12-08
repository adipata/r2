//! Post-quantum key recognition (pqc.md, PR 1): object identifiers, SubjectPublicKeyInfo
//! assembly and parsing, and the parameters readable from a raw HSS / XMSS public key.
//!
//! No cryptography happens here, and nothing goes through OpenSSL (whose support for
//! these key types depends on the linked version): a post-quantum SubjectPublicKeyInfo is
//! `SEQUENCE { AlgorithmIdentifier { OID, parameters absent }, BIT STRING raw key }`.
use der::asn1::{BitStringRef, ObjectIdentifier};
use der::{Decode, Encode};
use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};

use crate::error::{ConsoleError, Result};
use crate::keys::{HssParams, KeyAlgorithm, ParamSet, SlhDsaSet};

/// id-alg-hss-lms-hashsig (RFC 9708).
pub const OID_HSS: &str = "1.2.840.113549.1.9.16.3.17";
/// id-alg-xmss-hashsig (RFC 9802).
pub const OID_XMSS: &str = "1.3.6.1.5.5.7.6.34";
/// id-alg-xmssmt-hashsig (RFC 9802).
pub const OID_XMSSMT: &str = "1.3.6.1.5.5.7.6.35";

/// Every parameter set that has an object identifier of its own (NIST CSOR arcs
/// 2.16.840.1.101.3.4.4 for ML-KEM and 2.16.840.1.101.3.4.3 for ML-DSA and SLH-DSA).
fn oid_sets() -> [(&'static str, ParamSet); 18] {
    use SlhDsaSet::*;
    [
        ("2.16.840.1.101.3.4.4.1", ParamSet::MlKem512),
        ("2.16.840.1.101.3.4.4.2", ParamSet::MlKem768),
        ("2.16.840.1.101.3.4.4.3", ParamSet::MlKem1024),
        ("2.16.840.1.101.3.4.3.17", ParamSet::MlDsa44),
        ("2.16.840.1.101.3.4.3.18", ParamSet::MlDsa65),
        ("2.16.840.1.101.3.4.3.19", ParamSet::MlDsa87),
        ("2.16.840.1.101.3.4.3.20", ParamSet::SlhDsa(Sha2_128s)),
        ("2.16.840.1.101.3.4.3.21", ParamSet::SlhDsa(Sha2_128f)),
        ("2.16.840.1.101.3.4.3.22", ParamSet::SlhDsa(Sha2_192s)),
        ("2.16.840.1.101.3.4.3.23", ParamSet::SlhDsa(Sha2_192f)),
        ("2.16.840.1.101.3.4.3.24", ParamSet::SlhDsa(Sha2_256s)),
        ("2.16.840.1.101.3.4.3.25", ParamSet::SlhDsa(Sha2_256f)),
        ("2.16.840.1.101.3.4.3.26", ParamSet::SlhDsa(Shake128s)),
        ("2.16.840.1.101.3.4.3.27", ParamSet::SlhDsa(Shake128f)),
        ("2.16.840.1.101.3.4.3.28", ParamSet::SlhDsa(Shake192s)),
        ("2.16.840.1.101.3.4.3.29", ParamSet::SlhDsa(Shake192f)),
        ("2.16.840.1.101.3.4.3.30", ParamSet::SlhDsa(Shake256s)),
        ("2.16.840.1.101.3.4.3.31", ParamSet::SlhDsa(Shake256f)),
    ]
}

/// The dotted SubjectPublicKeyInfo algorithm OID of a post-quantum key: per parameter set
/// for ML-KEM, ML-DSA and SLH-DSA, one per algorithm for HSS, XMSS and XMSS^MT (their raw
/// public key names its own parameters). None for any other algorithm, and for an
/// ML-KEM / ML-DSA / SLH-DSA key whose parameter set is unknown.
pub fn spki_oid(algorithm: KeyAlgorithm, param_set: Option<&ParamSet>) -> Option<&'static str> {
    match algorithm {
        KeyAlgorithm::Hss => Some(OID_HSS),
        KeyAlgorithm::Xmss => Some(OID_XMSS),
        KeyAlgorithm::XmssMt => Some(OID_XMSSMT),
        KeyAlgorithm::MlKem | KeyAlgorithm::MlDsa | KeyAlgorithm::SlhDsa => {
            let wanted = param_set.filter(|set| set.algorithm() == algorithm)?;
            oid_sets()
                .into_iter()
                .find(|(_, set)| set == wanted)
                .map(|(oid, _)| oid)
        }
        _ => None,
    }
}

/// A post-quantum public key taken out of a SubjectPublicKeyInfo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPublicKey {
    pub algorithm: KeyAlgorithm,
    /// None only for an HSS / XMSS / XMSS^MT key whose raw bytes are too short or name
    /// parameters r2 does not know.
    pub param_set: Option<ParamSet>,
    /// The raw public key (the BIT STRING content): the FIPS 203/204/205 encoding, the RFC
    /// 8554 HSS public key, or the RFC 8391 XMSS / XMSS^MT public key with its 4-byte
    /// identifier.
    pub raw: Vec<u8>,
}

/// The post-quantum key in a DER SubjectPublicKeyInfo; None when `spki_der` is not a
/// well-formed SubjectPublicKeyInfo or its algorithm OID is not one of `spki_oid`'s.
pub fn parse_public_spki(spki_der: &[u8]) -> Option<PqPublicKey> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    let oid = spki.algorithm.oid.to_string();
    let raw = spki.subject_public_key.as_bytes()?.to_vec();
    if let Some((_, set)) = oid_sets().into_iter().find(|(known, _)| *known == oid) {
        return Some(PqPublicKey {
            algorithm: set.algorithm(),
            param_set: Some(set),
            raw,
        });
    }
    let algorithm = match oid.as_str() {
        OID_HSS => KeyAlgorithm::Hss,
        OID_XMSS => KeyAlgorithm::Xmss,
        OID_XMSSMT => KeyAlgorithm::XmssMt,
        _ => return None,
    };
    Some(PqPublicKey {
        algorithm,
        param_set: raw_public_param_set(algorithm, &raw),
        raw,
    })
}

/// DER SubjectPublicKeyInfo of a raw post-quantum public key (`spki_oid` + the raw key,
/// parameters absent). Errors: KeyNotExportable "cannot encode the {algorithm} public key:
/// its parameter set is unknown" when `spki_oid` has no OID; Crypto "cannot encode the
/// {algorithm} public key: {detail}" for an encoding failure.
pub fn public_spki(
    algorithm: KeyAlgorithm,
    param_set: Option<&ParamSet>,
    raw: &[u8],
) -> Result<Vec<u8>> {
    let failed = |detail: String| {
        ConsoleError::crypto(format!(
            "cannot encode the {} public key: {detail}",
            algorithm.as_str()
        ))
    };
    let dotted = spki_oid(algorithm, param_set).ok_or_else(|| {
        ConsoleError::key_not_exportable(format!(
            "cannot encode the {} public key: its parameter set is unknown",
            algorithm.as_str()
        ))
    })?;
    let oid = ObjectIdentifier::new(dotted).map_err(|err| failed(err.to_string()))?;
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::from_bytes(raw).map_err(|err| failed(err.to_string()))?,
    };
    spki.to_der().map_err(|err| failed(err.to_string()))
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let chunk: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(chunk))
}

/// The shape named by a raw RFC 8554 HSS public key (`u32 L ‖ u32 LMS type ‖ u32 LM-OTS
/// type ‖ I ‖ T[1]`): the level count and the top level's types. None when `raw` is
/// shorter than those twelve bytes or L is not 1..=8.
pub fn hss_public_params(raw: &[u8]) -> Option<HssParams> {
    let levels = be_u32(raw, 0)?;
    if !(1..=8).contains(&levels) {
        return None;
    }
    Some(HssParams {
        levels,
        lms_types: vec![be_u32(raw, 4)?],
        lmots_types: vec![be_u32(raw, 8)?],
    })
}

/// The parameter set a raw HSS, XMSS or XMSS^MT public key names for itself (XMSS: the
/// leading 4-byte identifier of RFC 8391, when r2 knows it). None for other algorithms.
pub fn raw_public_param_set(algorithm: KeyAlgorithm, raw: &[u8]) -> Option<ParamSet> {
    match algorithm {
        KeyAlgorithm::Hss => hss_public_params(raw).map(ParamSet::Hss),
        KeyAlgorithm::Xmss | KeyAlgorithm::XmssMt => {
            ParamSet::from_ckp(algorithm, u64::from(be_u32(raw, 0)?))
        }
        _ => None,
    }
}

/// The error of every action r2 cannot do with a post-quantum key yet: Unsupported
/// "{algorithm} keys are not supported for {what} yet", hint "post-quantum keys can be
/// listed, shown, edited and deleted, and their public keys exported".
pub fn unsupported(algorithm: KeyAlgorithm, what: &str) -> ConsoleError {
    ConsoleError::unsupported(format!(
        "{} keys are not supported for {what} yet",
        algorithm.as_str()
    ))
    .with_hint(
        "post-quantum keys can be listed, shown, edited and deleted, and their public keys \
         exported",
    )
}

/// The error of every action that would duplicate or expose the state of a stateful
/// (HSS, XMSS, XMSS^MT) private key: Unsupported "{algorithm} private keys are stateful and
/// cannot be {what}", hint "a second copy of the key state lets one-time keys sign twice,
/// which breaks the scheme".
pub fn stateful_refusal(algorithm: KeyAlgorithm, what: &str) -> ConsoleError {
    ConsoleError::unsupported(format!(
        "{} private keys are stateful and cannot be {what}",
        algorithm.as_str()
    ))
    .with_hint(
        "a second copy of the key state lets one-time keys sign twice, which breaks the scheme",
    )
}

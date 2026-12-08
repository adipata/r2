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
use crate::params::{ParamValue, Params, param_choice};
use zeroize::Zeroizing;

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

// ---------------------------------------------------------------------------------------
// Private keys: PKCS#8 (pqc.md PR 2 — ML-DSA, RFC 9881)
// ---------------------------------------------------------------------------------------

/// Bytes of an ML-DSA seed ξ (FIPS 204).
pub const ML_DSA_SEED_LEN: usize = 32;

/// (public key, expanded private key, signature) sizes in bytes of an ML-DSA parameter set
/// (FIPS 204 table 2); None for any other parameter set.
pub fn ml_dsa_sizes(param_set: &ParamSet) -> Option<(usize, usize, usize)> {
    match param_set {
        ParamSet::MlDsa44 => Some((1312, 2560, 2420)),
        ParamSet::MlDsa65 => Some((1952, 4032, 3309)),
        ParamSet::MlDsa87 => Some((2592, 4896, 4627)),
        _ => None,
    }
}

/// A post-quantum private key taken out of a PKCS#8 PrivateKeyInfo. At least one of `seed`
/// and `expanded` is present; when both are, nothing here has checked that they agree (the
/// memory provider does, it has the algorithm).
#[derive(Clone, PartialEq, Eq)]
pub struct PqPrivateKey {
    pub param_set: ParamSet,
    /// The 32-byte seed ξ the key pair is derived from.
    pub seed: Option<Zeroizing<Vec<u8>>>,
    /// The expanded private key (FIPS 204 skEncode).
    pub expanded: Option<Zeroizing<Vec<u8>>>,
}
impl std::fmt::Debug for PqPrivateKey {
    /// Key bytes never reach logs or panic messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqPrivateKey")
            .field("param_set", &self.param_set)
            .field("seed", &self.seed.as_ref().map(|_| "<seed>"))
            .field(
                "expanded",
                &self.expanded.as_ref().map(|_| "<expanded key>"),
            )
            .finish()
    }
}

/// One definite-length DER TLV at the start of `input`: (tag, content, rest). None for a
/// truncated or non-minimal length, or a multi-byte tag.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, rest) = rest.split_at(count);
        let len = digits
            .iter()
            .fold(0usize, |acc, d| (acc << 8) | usize::from(*d));
        if digits[0] == 0 || len < 0x80 {
            return None; // not the minimal form
        }
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    let (content, rest) = rest.split_at(len);
    Some((tag, content, rest))
}

/// A whole TLV with `tag` and nothing after it.
fn tlv_exact(input: &[u8], tag: u8) -> Option<&[u8]> {
    match tlv(input)? {
        (found, content, []) if found == tag => Some(content),
        _ => None,
    }
}

fn tlv_encode(tag: u8, content: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(content.len() + 6));
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn ml_dsa_set_of_oid(oid_content: &[u8]) -> Option<ParamSet> {
    let oid = ObjectIdentifier::from_bytes(oid_content).ok()?.to_string();
    oid_sets()
        .into_iter()
        .find(|(known, set)| *known == oid && set.algorithm() == KeyAlgorithm::MlDsa)
        .map(|(_, set)| set)
}

/// The ML-DSA private key of an unencrypted PKCS#8 PrivateKeyInfo (RFC 9881: `privateKey`
/// holds `seed [0] OCTET STRING (32)`, `expandedKey OCTET STRING` or `both SEQUENCE { seed,
/// expandedKey }`).
///
/// Ok(None) when `pkcs8_der` is not a PrivateKeyInfo naming an ML-DSA parameter set (the
/// caller's other parsers then take it). Errors, for a PrivateKeyInfo that does name one:
/// KeyParse "invalid ML-DSA private key: {detail}".
pub fn parse_private_pkcs8(pkcs8_der: &[u8]) -> Result<Option<PqPrivateKey>> {
    let Some(body) = tlv_exact(pkcs8_der, 0x30) else {
        return Ok(None);
    };
    // version INTEGER, privateKeyAlgorithm, privateKey; attributes / publicKey may follow
    let Some((0x02, version, rest)) = tlv(body) else {
        return Ok(None);
    };
    let Some((0x30, algorithm, rest)) = tlv(rest) else {
        return Ok(None);
    };
    let Some((0x06, oid, parameters)) = tlv(algorithm) else {
        return Ok(None);
    };
    let Some(param_set) = ml_dsa_set_of_oid(oid) else {
        return Ok(None);
    };
    let invalid = |detail: &str| {
        ConsoleError::key_parse(format!("invalid {} private key: {detail}", "ML-DSA"))
    };
    if !matches!(version, [0] | [1]) {
        return Err(invalid("unsupported PKCS#8 version"));
    }
    if !parameters.is_empty() {
        return Err(invalid("the algorithm identifier must have no parameters"));
    }
    let Some((0x04, private_key, _trailer)) = tlv(rest) else {
        return Err(invalid("the privateKey field is missing"));
    };
    let (_, expanded_len, _) = ml_dsa_sizes(&param_set).ok_or_else(|| invalid("unknown set"))?;
    let seed_of = |bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
        if bytes.len() != ML_DSA_SEED_LEN {
            return Err(invalid("the seed must be 32 bytes"));
        }
        Ok(Zeroizing::new(bytes.to_vec()))
    };
    let expanded_of = |bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
        if bytes.len() != expanded_len {
            return Err(invalid(&format!(
                "the expanded key of {} must be {expanded_len} bytes",
                param_set.name()
            )));
        }
        Ok(Zeroizing::new(bytes.to_vec()))
    };
    let (seed, expanded) = match tlv(private_key) {
        Some((0x80, seed, [])) => (Some(seed_of(seed)?), None),
        Some((0x04, expanded, [])) => (None, Some(expanded_of(expanded)?)),
        Some((0x30, both, [])) => match tlv(both) {
            Some((0x04, seed, rest)) => match tlv_exact(rest, 0x04) {
                Some(expanded) => (Some(seed_of(seed)?), Some(expanded_of(expanded)?)),
                None => return Err(invalid("malformed seed-and-expanded-key sequence")),
            },
            _ => return Err(invalid("malformed seed-and-expanded-key sequence")),
        },
        _ => {
            return Err(invalid(
                "privateKey is not a seed, an expanded key or both (RFC 9881)",
            ));
        }
    };
    Ok(Some(PqPrivateKey {
        param_set,
        seed,
        expanded,
    }))
}

/// Unencrypted PKCS#8 DER of an ML-DSA private key (RFC 9881): the `seed` form when only a
/// seed is given, `expandedKey` when only that, `both` when both. Errors: Crypto "cannot
/// encode the ML-DSA private key: {detail}" (no key bytes, a wrong length, or a parameter
/// set that is not ML-DSA).
pub fn private_pkcs8(
    param_set: &ParamSet,
    seed: Option<&[u8]>,
    expanded: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let failed = |detail: &str| {
        ConsoleError::crypto(format!("cannot encode the ML-DSA private key: {detail}"))
    };
    let (_, expanded_len, _) =
        ml_dsa_sizes(param_set).ok_or_else(|| failed("not an ML-DSA parameter set"))?;
    if seed.is_some_and(|seed| seed.len() != ML_DSA_SEED_LEN) {
        return Err(failed("the seed must be 32 bytes"));
    }
    if expanded.is_some_and(|expanded| expanded.len() != expanded_len) {
        return Err(failed("the expanded key has the wrong length"));
    }
    let inner = match (seed, expanded) {
        (Some(seed), None) => tlv_encode(0x80, seed),
        (None, Some(expanded)) => tlv_encode(0x04, expanded),
        (Some(seed), Some(expanded)) => {
            let mut both = tlv_encode(0x04, seed);
            both.extend_from_slice(&tlv_encode(0x04, expanded));
            tlv_encode(0x30, &both)
        }
        (None, None) => return Err(failed("no key bytes")),
    };
    let dotted = spki_oid(KeyAlgorithm::MlDsa, Some(param_set))
        .ok_or_else(|| failed("not an ML-DSA parameter set"))?;
    let oid = ObjectIdentifier::new(dotted).map_err(|err| failed(&err.to_string()))?;
    let algorithm = tlv_encode(0x30, &tlv_encode(0x06, oid.as_bytes()));
    let mut body = Zeroizing::new(vec![0x02, 0x01, 0x00]);
    body.extend_from_slice(&algorithm);
    body.extend_from_slice(&tlv_encode(0x04, &inner));
    Ok(tlv_encode(0x30, &body))
}

fn expand_seed<P: ml_dsa::MlDsaParams>(seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let seed = ml_dsa::B32::try_from(seed)
        .map_err(|_| ConsoleError::key_parse("an ML-DSA seed must be 32 bytes"))?;
    let key = ml_dsa::SigningKey::<P>::from_seed(&seed);
    // the expanded-key codec is deprecated in favour of seeds, but PKCS#11 3.2 stores the
    // expanded key (CKA_VALUE), so a seed-only file has to be expanded before import
    #[allow(deprecated)]
    let expanded = key.expanded_key().to_expanded();
    Ok(Zeroizing::new(expanded.to_vec()))
}

/// The expanded private key (FIPS 204 skEncode) of the key pair ML-DSA.KeyGen derives from
/// `seed`: what PKCS#11 3.2 wants as CKA_VALUE when a PKCS#8 file carries only the seed.
/// KeyParse "an ML-DSA seed must be 32 bytes"; Unsupported "not an ML-DSA parameter set".
pub fn ml_dsa_expand_seed(param_set: &ParamSet, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match param_set {
        ParamSet::MlDsa44 => expand_seed::<ml_dsa::MlDsa44>(seed),
        ParamSet::MlDsa65 => expand_seed::<ml_dsa::MlDsa65>(seed),
        ParamSet::MlDsa87 => expand_seed::<ml_dsa::MlDsa87>(seed),
        _ => Err(ConsoleError::unsupported("not an ML-DSA parameter set")),
    }
}

fn private_public_raw<P: ml_dsa::MlDsaParams>(key: &PqPrivateKey) -> Result<Vec<u8>> {
    let expanded = match (&key.seed, &key.expanded) {
        (Some(seed), _) => {
            let seed = ml_dsa::B32::try_from(&seed[..])
                .map_err(|_| ConsoleError::key_parse("an ML-DSA seed must be 32 bytes"))?;
            ml_dsa::SigningKey::<P>::from_seed(&seed)
                .expanded_key()
                .clone()
        }
        (None, Some(expanded)) => {
            let encoded =
                ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(&expanded[..]).map_err(|_| {
                    ConsoleError::key_parse("the ML-DSA expanded key has the wrong length")
                })?;
            // see `expand_seed`: the expanded form is what a token hands out
            #[allow(deprecated)]
            ml_dsa::ExpandedSigningKey::<P>::from_expanded(&encoded)
        }
        (None, None) => return Err(ConsoleError::key_parse("the ML-DSA key has no key bytes")),
    };
    Ok(expanded.verifying_key().encode().to_vec())
}

/// DER SubjectPublicKeyInfo of the public half of a parsed ML-DSA private key (from the
/// seed when there is one, else from the expanded key). KeyParse for a seed or expanded
/// key of the wrong length; Unsupported "not an ML-DSA parameter set".
pub fn ml_dsa_private_public_spki(key: &PqPrivateKey) -> Result<Vec<u8>> {
    let raw = match key.param_set {
        ParamSet::MlDsa44 => private_public_raw::<ml_dsa::MlDsa44>(key),
        ParamSet::MlDsa65 => private_public_raw::<ml_dsa::MlDsa65>(key),
        ParamSet::MlDsa87 => private_public_raw::<ml_dsa::MlDsa87>(key),
        _ => Err(ConsoleError::unsupported("not an ML-DSA parameter set")),
    }?;
    public_spki(KeyAlgorithm::MlDsa, Some(&key.param_set), &raw)
}

/// The DER `AlgorithmIdentifier` content bytes of a hash usable with HashML-DSA (FIPS 204
/// §5.4): the DER-encoded OID (tag, length, value) that goes into the message
/// representative, and the digest length in bytes. Names: "sha224", "sha256", "sha384",
/// "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512", "shake128" (256-bit output),
/// "shake256" (512-bit output). None for any other name.
pub fn prehash_oid(hash: &str) -> Option<(&'static [u8], usize)> {
    // 2.16.840.1.101.3.4.2.x
    const fn oid(last: u8) -> [u8; 11] {
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }
    const SHA256: [u8; 11] = oid(1);
    const SHA384: [u8; 11] = oid(2);
    const SHA512: [u8; 11] = oid(3);
    const SHA224: [u8; 11] = oid(4);
    const SHA3_224: [u8; 11] = oid(7);
    const SHA3_256: [u8; 11] = oid(8);
    const SHA3_384: [u8; 11] = oid(9);
    const SHA3_512: [u8; 11] = oid(10);
    const SHAKE128: [u8; 11] = oid(11);
    const SHAKE256: [u8; 11] = oid(12);
    Some(match hash {
        "sha224" => (&SHA224, 28),
        "sha256" => (&SHA256, 32),
        "sha384" => (&SHA384, 48),
        "sha512" => (&SHA512, 64),
        "sha3-224" => (&SHA3_224, 28),
        "sha3-256" => (&SHA3_256, 32),
        "sha3-384" => (&SHA3_384, 48),
        "sha3-512" => (&SHA3_512, 64),
        "shake128" => (&SHAKE128, 32),
        "shake256" => (&SHAKE256, 64),
        _ => return None,
    })
}

/// The hash names `prehash_oid` knows, in the order operations offer them.
pub const PREHASHES: [&str; 10] = [
    "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512",
    "shake128", "shake256",
];

// ---------------------------------------------------------------------------------------
// ML-DSA message preparation shared by the providers (hashing only, FIPS 204 §5)
// ---------------------------------------------------------------------------------------

/// Largest context string of FIPS 204 / FIPS 205.
pub const MAX_CONTEXT_LEN: usize = 255;
/// Bytes of the ML-DSA message representative μ.
pub const MU_LEN: usize = 64;

fn hash_failed(err: &openssl::error::ErrorStack) -> ConsoleError {
    ConsoleError::crypto(format!(
        "hashing failed: {}",
        crate::keyparse::ossl_detail(err)
    ))
}

fn shake256(parts: &[&[u8]], out_len: usize) -> Result<Vec<u8>> {
    let run = || -> std::result::Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::shake_256())?;
        for part in parts {
            hasher.update(part)?;
        }
        let mut out = vec![0u8; out_len];
        hasher.finish_xof(&mut out)?;
        Ok(out)
    };
    run().map_err(|err| hash_failed(&err))
}

/// Param "context must be at most 255 bytes (got {n})" (param_name "context").
pub fn check_context(context: &[u8]) -> Result<()> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(ConsoleError::param(
            format!(
                "context must be at most {MAX_CONTEXT_LEN} bytes (got {})",
                context.len()
            ),
            "context",
        ));
    }
    Ok(())
}

/// PH(M) of HashML-DSA: the digest of `message` under `hash` (a `prehash_oid` name; SHAKE128
/// gives 32 bytes, SHAKE256 64). Errors: Param "unknown hash {name!r}" (param_name "hash");
/// Crypto "hashing failed: {detail}".
pub fn prehash(hash: &str, message: &[u8]) -> Result<Vec<u8>> {
    use openssl::hash::{Hasher, MessageDigest};
    let (_, out_len) = prehash_oid(hash).ok_or_else(|| {
        ConsoleError::param(
            format!("unknown hash {}", crate::text::py_repr(hash)),
            "hash",
        )
    })?;
    let md = match hash {
        "sha224" => MessageDigest::sha224(),
        "sha256" => MessageDigest::sha256(),
        "sha384" => MessageDigest::sha384(),
        "sha512" => MessageDigest::sha512(),
        "sha3-224" => MessageDigest::sha3_224(),
        "sha3-256" => MessageDigest::sha3_256(),
        "sha3-384" => MessageDigest::sha3_384(),
        "sha3-512" => MessageDigest::sha3_512(),
        "shake128" => MessageDigest::shake_128(),
        _ => MessageDigest::shake_256(),
    };
    let run = || -> std::result::Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut hasher = Hasher::new(md)?;
        hasher.update(message)?;
        if hash.starts_with("shake") {
            let mut out = vec![0u8; out_len];
            hasher.finish_xof(&mut out)?;
            Ok(out)
        } else {
            Ok(hasher.finish()?.to_vec())
        }
    };
    run().map_err(|err| hash_failed(&err))
}

fn mu_of(public_raw: &[u8], domain: u8, context: &[u8], tail: &[&[u8]]) -> Result<[u8; MU_LEN]> {
    check_context(context)?;
    let tr = shake256(&[public_raw], MU_LEN)?;
    let header = [domain, context.len() as u8];
    let mut parts: Vec<&[u8]> = vec![&tr, &header, context];
    parts.extend_from_slice(tail);
    let mu = shake256(&parts, MU_LEN)?;
    let mut out = [0u8; MU_LEN];
    out.copy_from_slice(&mu);
    Ok(out)
}

/// The message representative of pure ML-DSA (FIPS 204 algorithms 2 and 7):
/// μ = SHAKE256(tr ‖ 0x00 ‖ len(context) ‖ context ‖ message, 64) with
/// tr = SHAKE256(public key, 64). `public_raw` is the raw FIPS 204 public key. Errors:
/// `check_context`'s; Crypto "hashing failed: {detail}".
pub fn ml_dsa_mu(public_raw: &[u8], context: &[u8], message: &[u8]) -> Result<[u8; MU_LEN]> {
    mu_of(public_raw, 0, context, &[message])
}

/// The message representative of HashML-DSA (FIPS 204 algorithm 4) over a digest the
/// caller already has: μ = SHAKE256(tr ‖ 0x01 ‖ len(context) ‖ context ‖ OID(hash) ‖
/// digest, 64). Errors: `check_context`'s; Param "unknown hash {name!r}" (param_name
/// "hash"); Param "a {hash} digest is {n} bytes (got {m})" (param_name "data").
pub fn hash_ml_dsa_mu_of_digest(
    public_raw: &[u8],
    context: &[u8],
    hash: &str,
    digest: &[u8],
) -> Result<[u8; MU_LEN]> {
    let (oid, len) = prehash_oid(hash).ok_or_else(|| {
        ConsoleError::param(
            format!("unknown hash {}", crate::text::py_repr(hash)),
            "hash",
        )
    })?;
    if digest.len() != len {
        return Err(ConsoleError::param(
            format!("a {hash} digest is {len} bytes (got {})", digest.len()),
            "data",
        ));
    }
    mu_of(public_raw, 1, context, &[oid, digest])
}

/// `hash_ml_dsa_mu_of_digest` over PH(message) (`prehash`).
pub fn hash_ml_dsa_mu(
    public_raw: &[u8],
    context: &[u8],
    hash: &str,
    message: &[u8],
) -> Result<[u8; MU_LEN]> {
    check_context(context)?;
    let digest = prehash(hash, message)?;
    hash_ml_dsa_mu_of_digest(public_raw, context, hash, &digest)
}

/// How a signature's randomness is chosen: the `hedge` operation parameter, = the PKCS#11
/// 3.2 CK_HEDGE_TYPE values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hedge {
    /// CKH_HEDGE_PREFERRED (0): hedged when the device can, the default.
    Preferred,
    /// CKH_HEDGE_REQUIRED (1).
    Required,
    /// CKH_DETERMINISTIC_REQUIRED (2).
    Deterministic,
}
impl Hedge {
    pub const NAMES: [&'static str; 3] = ["preferred", "required", "deterministic"];
    /// The CK_HEDGE_TYPE value.
    pub fn ckh(self) -> u64 {
        match self {
            Hedge::Preferred => 0,
            Hedge::Required => 1,
            Hedge::Deterministic => 2,
        }
    }
}

/// The `hedge` param of an invocation (absent = preferred); `param_choice`'s errors.
pub fn hedge_param(params: &Params) -> Result<Hedge> {
    Ok(
        match param_choice(params, "hedge", &Hedge::NAMES, "preferred")?.as_str() {
            "required" => Hedge::Required,
            "deterministic" => Hedge::Deterministic,
            _ => Hedge::Preferred,
        },
    )
}

/// The `context` param (absent = empty); Param "parameter 'context' must be bytes", and
/// `check_context`'s error.
pub fn context_param(params: &Params) -> Result<&[u8]> {
    let context = match params.get("context") {
        None => &[][..],
        Some(ParamValue::Bytes(bytes)) => bytes.as_slice(),
        Some(_) => {
            return Err(ConsoleError::param(
                "parameter 'context' must be bytes",
                "context",
            ));
        }
    };
    check_context(context)?;
    Ok(context)
}

/// The `hash` param of HASH-ML-DSA (absent = "sha512"), one of `PREHASHES`.
pub fn prehash_param(params: &Params) -> Result<String> {
    param_choice(params, "hash", &PREHASHES, "sha512")
}

/// True when the ML-DSA-EXTMU payload is a ready 64-byte μ (`input=mu`), false when it is
/// the message (`input=message`, the default).
pub fn extmu_input_is_mu(params: &Params) -> Result<bool> {
    Ok(param_choice(params, "input", &["message", "mu"], "message")? == "mu")
}

/// A caller-supplied μ: Param "mu must be 64 bytes (got {n})" (param_name "data"), and
/// Param "context applies only with input=message" (param_name "context") when a
/// non-empty context comes with it (the context is already inside μ).
pub fn external_mu(params: &Params, data: &[u8]) -> Result<[u8; MU_LEN]> {
    if !context_param(params)?.is_empty() {
        return Err(
            ConsoleError::param("context applies only with input=message", "context")
                .with_hint("a ready mu already contains the context it was computed with"),
        );
    }
    <[u8; MU_LEN]>::try_from(data).map_err(|_| {
        ConsoleError::param(
            format!("mu must be {MU_LEN} bytes (got {})", data.len()),
            "data",
        )
    })
}

/// The message representative an ML-DSA invocation signs or verifies, for the canonical
/// mechanisms "ML-DSA" (pure: `context`), "HASH-ML-DSA" (`hash`, `context`; `data` is the
/// message) and "ML-DSA-EXTMU" (`input`, `context`; `data` is the message or μ itself).
/// `public_raw` is the raw public key of the key pair. Errors: the parameter errors above;
/// UnsupportedOperation "mechanism {name} is not an ML-DSA mechanism".
pub fn ml_dsa_invocation_mu(
    mechanism: &str,
    params: &Params,
    public_raw: &[u8],
    data: &[u8],
) -> Result<[u8; MU_LEN]> {
    match mechanism {
        "ML-DSA" => ml_dsa_mu(public_raw, context_param(params)?, data),
        "HASH-ML-DSA" => hash_ml_dsa_mu(
            public_raw,
            context_param(params)?,
            &prehash_param(params)?,
            data,
        ),
        "ML-DSA-EXTMU" => {
            if extmu_input_is_mu(params)? {
                external_mu(params, data)
            } else {
                ml_dsa_mu(public_raw, context_param(params)?, data)
            }
        }
        other => Err(ConsoleError::unsupported(format!(
            "mechanism {other} is not an ML-DSA mechanism"
        ))),
    }
}

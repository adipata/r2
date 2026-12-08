//! ML-DSA in software (spec §5.22; pqc.md PR 2): key generation, import checks, signing
//! and verification over the RustCrypto `ml-dsa` crate (FIPS 204 final).
//!
//! Every signature goes through the message representative μ, which `r2_core::pqc`
//! computes with OpenSSL's SHAKE256 (the PKCS#11 provider uses the same functions), so the
//! pure, pre-hash and external-μ operations share one signing path. Randomness comes from
//! OpenSSL (`r2_core::crypto::random_bytes`), like every other key and nonce here.
use std::convert::Infallible;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{
    B32, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44, MlDsa65,
    MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey,
};
use r2_core::crypto::random_bytes;
use r2_core::error::{ConsoleError, Result};
use r2_core::keys::ParamSet;
use r2_core::pqc::{self, ML_DSA_SEED_LEN, MU_LEN, PqPrivateKey};
use zeroize::Zeroizing;

/// A stored ML-DSA private key: the seed it was made from (generated keys, and imported
/// ones that carried it), else the expanded key; plus its raw public key.
#[derive(Clone)]
pub(crate) struct PqPrivate {
    pub(crate) set: ParamSet,
    seed: Option<Zeroizing<Vec<u8>>>,
    expanded: Option<Zeroizing<Vec<u8>>>,
    pub(crate) public_raw: Vec<u8>,
}

/// A stored ML-DSA public key (raw FIPS 204 encoding, length checked).
#[derive(Clone)]
pub(crate) struct PqPublic {
    pub(crate) set: ParamSet,
    pub(crate) raw: Vec<u8>,
}

/// Run `$body` with `$p` bound to the `ml-dsa` parameter type of `$set`; Unsupported for a
/// parameter set that is not ML-DSA (nothing stores one here).
macro_rules! with_params {
    ($set:expr, $p:ident => $body:expr) => {
        match $set {
            ParamSet::MlDsa44 => {
                type $p = MlDsa44;
                $body
            }
            ParamSet::MlDsa65 => {
                type $p = MlDsa65;
                $body
            }
            ParamSet::MlDsa87 => {
                type $p = MlDsa87;
                $body
            }
            other => Err(ConsoleError::unsupported(format!(
                "{} keys are not supported by the memory provider yet",
                other.algorithm().as_str()
            ))),
        }
    };
}

/// Hands out one pre-drawn 32-byte value: the `rnd` of a hedged signature (FIPS 204
/// algorithm 2), drawn from OpenSSL by the caller.
struct Rnd(Zeroizing<Vec<u8>>);

impl TryRng for Rnd {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        for (out, byte) in dst.iter_mut().zip(self.0.iter().cycle()) {
            *out = *byte;
        }
        Ok(())
    }
}
impl TryCryptoRng for Rnd {}

fn seed_array(seed: &[u8]) -> Result<B32> {
    B32::try_from(seed).map_err(|_| ConsoleError::key_parse("an ML-DSA seed must be 32 bytes"))
}

#[allow(deprecated)] // the expanded-key codec: the only way to hold a key imported without its seed
fn expanded_from_bytes<P: MlDsaParams>(bytes: &[u8]) -> Result<ExpandedSigningKey<P>> {
    let encoded = ExpandedSigningKeyBytes::<P>::try_from(bytes)
        .map_err(|_| ConsoleError::key_parse("the ML-DSA expanded key has the wrong length"))?;
    Ok(ExpandedSigningKey::<P>::from_expanded(&encoded))
}

#[allow(deprecated)]
fn expanded_to_bytes<P: MlDsaParams>(key: &ExpandedSigningKey<P>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(key.to_expanded().to_vec())
}

fn signing_key<P: MlDsaParams>(key: &PqPrivate) -> Result<ExpandedSigningKey<P>> {
    match (&key.seed, &key.expanded) {
        (Some(seed), _) => Ok(SigningKey::<P>::from_seed(&seed_array(seed)?)
            .expanded_key()
            .clone()),
        (None, Some(expanded)) => expanded_from_bytes::<P>(expanded),
        (None, None) => Err(ConsoleError::crypto("the ML-DSA key holds no key bytes")),
    }
}

fn generate_p<P: MlDsaParams>(set: ParamSet) -> Result<PqPrivate> {
    let seed = random_bytes(ML_DSA_SEED_LEN)?;
    let key = SigningKey::<P>::from_seed(&seed_array(&seed)?);
    Ok(PqPrivate {
        set,
        public_raw: key.expanded_key().verifying_key().encode().to_vec(),
        seed: Some(seed),
        expanded: None,
    })
}

/// A fresh key pair of `set` from a 32-byte OpenSSL-drawn seed (FIPS 204 ML-DSA.KeyGen).
pub(crate) fn generate(set: &ParamSet) -> Result<PqPrivate> {
    with_params!(set, P => generate_p::<P>(set.clone()))
}

fn import_private_p<P: MlDsaParams>(parsed: &PqPrivateKey) -> Result<PqPrivate> {
    let (expanded_key, seed, expanded) = match (&parsed.seed, &parsed.expanded) {
        (Some(seed), given) => {
            let key = SigningKey::<P>::from_seed(&seed_array(seed)?);
            let derived = key.expanded_key().clone();
            if let Some(given) = given
                && !r2_core::crypto::ct_eq(&expanded_to_bytes(&derived), given)
            {
                return Err(ConsoleError::key_parse(
                    "the ML-DSA seed and expanded key do not belong together",
                ));
            }
            (derived, Some(seed.clone()), None)
        }
        (None, Some(expanded)) => (
            expanded_from_bytes::<P>(expanded)?,
            None,
            Some(expanded.clone()),
        ),
        (None, None) => {
            return Err(ConsoleError::key_parse(
                "the ML-DSA private key holds no key bytes",
            ));
        }
    };
    Ok(PqPrivate {
        set: parsed.param_set.clone(),
        public_raw: expanded_key.verifying_key().encode().to_vec(),
        seed,
        expanded,
    })
}

/// A parsed PKCS#8 key, checked: a seed and an expanded key must belong together (KeyParse
/// otherwise). The seed is kept when there is one.
pub(crate) fn import_private(parsed: &PqPrivateKey) -> Result<PqPrivate> {
    with_params!(&parsed.param_set, P => import_private_p::<P>(parsed))
}

/// A raw public key of `set`; KeyParse "an {set} public key is {n} bytes (got {m})".
pub(crate) fn import_public(set: &ParamSet, raw: &[u8]) -> Result<PqPublic> {
    let (public_len, _, _) = pqc::ml_dsa_sizes(set).ok_or_else(|| {
        ConsoleError::unsupported(format!(
            "{} keys are not supported by the memory provider yet",
            set.algorithm().as_str()
        ))
    })?;
    if raw.len() != public_len {
        return Err(ConsoleError::key_parse(format!(
            "an {} public key is {public_len} bytes (got {})",
            set.name(),
            raw.len()
        )));
    }
    Ok(PqPublic {
        set: set.clone(),
        raw: raw.to_vec(),
    })
}

impl PqPrivate {
    /// Unencrypted PKCS#8 (RFC 9881): the `seed` form when the seed is known, else
    /// `expandedKey`.
    pub(crate) fn pkcs8(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.seed {
            Some(seed) => pqc::private_pkcs8(&self.set, Some(seed), None),
            None => {
                pqc::private_pkcs8(&self.set, None, self.expanded.as_deref().map(Vec::as_slice))
            }
        }
    }

    pub(crate) fn public(&self) -> PqPublic {
        PqPublic {
            set: self.set.clone(),
            raw: self.public_raw.clone(),
        }
    }
}

fn sign_mu_p<P: MlDsaParams>(key: &PqPrivate, mu: &[u8; MU_LEN], hedged: bool) -> Result<Vec<u8>> {
    let failed = || ConsoleError::crypto("ML-DSA signing failed");
    let signer = signing_key::<P>(key)?;
    let mu = mu[..].try_into().map_err(|_| failed())?;
    let signature: Signature<P> = if hedged {
        let mut rnd = Rnd(random_bytes(32)?);
        signer
            .sign_mu_randomized(&mu, &mut rnd)
            .map_err(|_| failed())?
    } else {
        signer.sign_mu_deterministic(&mu)
    };
    Ok(signature.encode().to_vec())
}

/// ML-DSA.Sign over a ready message representative. `hedged` draws fresh randomness
/// (FIPS 204 hedged signing); otherwise the signature is deterministic.
pub(crate) fn sign_mu(key: &PqPrivate, mu: &[u8; MU_LEN], hedged: bool) -> Result<Vec<u8>> {
    with_params!(&key.set, P => sign_mu_p::<P>(key, mu, hedged))
}

fn verify_mu_p<P: MlDsaParams>(
    key: &PqPublic,
    mu: &[u8; MU_LEN],
    signature: &[u8],
) -> Result<bool> {
    let Ok(encoded) = EncodedVerifyingKey::<P>::try_from(key.raw.as_slice()) else {
        return Ok(false);
    };
    let Ok(signature) = Signature::<P>::try_from(signature) else {
        return Ok(false); // wrong length or a malformed encoding: not a valid signature
    };
    let Ok(mu) = mu[..].try_into() else {
        return Ok(false);
    };
    Ok(VerifyingKey::<P>::decode(&encoded).verify_mu(&mu, &signature))
}

/// ML-DSA.Verify over a ready message representative; false for any signature that does
/// not decode.
pub(crate) fn verify_mu(key: &PqPublic, mu: &[u8; MU_LEN], signature: &[u8]) -> Result<bool> {
    with_params!(&key.set, P => verify_mu_p::<P>(key, mu, signature))
}

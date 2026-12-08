// Built-in post-quantum operation specs (spec §5.22; r2 addition, pqc.md PR 2): the three
// ML-DSA signature operations and their verify counterparts. A verify row is the sign row
// without `hedge` (randomness is the signer's choice), on PUBLIC/CERTIFICATE keys.
use r2_core::error::Result;
use r2_core::keys::{KeyAlgorithm, KeyClass};
use r2_core::params::ParamSpec;
use r2_core::pqc::PREHASHES;
use r2_provider::mechanism;

use crate::model::Verb;
use crate::model::build::{bytes_empty, choice, spec};
use crate::registry::OperationRegistry;

const PRIVATE: &[KeyClass] = &[KeyClass::Private];
const PUBLIC_OR_CERT: &[KeyClass] = &[KeyClass::Public, KeyClass::Certificate];
/// `hedge` values: how the signature's randomness is chosen (PKCS#11 3.2 CKH_*).
pub const HEDGES: [&str; 3] = ["preferred", "required", "deterministic"];
/// `input` values of the external-μ operation: what the payload is.
pub const EXTMU_INPUTS: [&str; 2] = ["message", "mu"];

fn context() -> ParamSpec {
    bytes_empty("context", "Context string (0-255 bytes, empty for none)")
}

fn hedge() -> ParamSpec {
    choice(
        "hedge",
        "Signature randomness (preferred = hedged when the device can)",
        "preferred",
        &HEDGES,
    )
}

/// Registers `id` (sign, PRIVATE keys, `params` + hedge) and its verify row (`params` only).
fn sign_and_verify(
    reg: &mut OperationRegistry,
    mode: &str,
    mechanism: &str,
    cli: &str,
    sign_label: &str,
    verify_label: &str,
    params: Vec<ParamSpec>,
) -> Result<()> {
    let mut sign_params = params.clone();
    sign_params.push(hedge());
    reg.register(spec(
        &format!("ml-dsa.sign.{mode}"),
        Verb::Sign,
        KeyAlgorithm::MlDsa,
        PRIVATE,
        mechanism,
        cli,
        sign_label,
        sign_params,
    ))?;
    reg.register(spec(
        &format!("ml-dsa.verify.{mode}"),
        Verb::Verify,
        KeyAlgorithm::MlDsa,
        PUBLIC_OR_CERT,
        mechanism,
        cli,
        verify_label,
        params,
    ))
}

/// Registers the six ML-DSA rows, sign before verify, in the order pure, hash, external μ.
pub fn register_builtin(reg: &mut OperationRegistry) -> Result<()> {
    sign_and_verify(
        reg,
        "pure",
        mechanism::ML_DSA,
        "ml-dsa",
        "ML-DSA signature (FIPS 204, pure)",
        "ML-DSA signature verification",
        vec![context()],
    )?;
    sign_and_verify(
        reg,
        "hash",
        mechanism::HASH_ML_DSA,
        "hash-ml-dsa",
        "HashML-DSA signature (FIPS 204, pre-hashed message)",
        "HashML-DSA signature verification",
        vec![
            choice("hash", "Hash of the message", "sha512", &PREHASHES),
            context(),
        ],
    )?;
    sign_and_verify(
        reg,
        "extmu",
        mechanism::ML_DSA_EXTMU,
        "ml-dsa-extmu",
        "ML-DSA signature over an external message representative (mu)",
        "ML-DSA external-mu signature verification",
        vec![
            choice(
                "input",
                "Data is the message (mu is computed from the public key) or a 64-byte mu",
                "message",
                &EXTMU_INPUTS,
            ),
            context(),
        ],
    )
}

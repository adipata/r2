//! CKM → canonical-name folding, custom ckm→id merge and the advisory EdDSA probe (spec
//! §4.6.5; c2 `mechanisms.py` folding parts). Codes come from the UNFILTERED
//! `RawFns::mechanism_list`, never cryptoki's filtered list.
use std::collections::{BTreeMap, BTreeSet};

use cryptoki_sys as sys;
use r2_provider::mechanism as m;

/// Advisory vendor EdDSA probe ids (Thales/SafeNet Luna CKM_EDDSA / CKM_EDDSA_NACL), in
/// preference order.
pub(crate) const EDDSA_VENDOR_CKMS: [u64; 2] = [0x8000_0C03, 0x8000_0C02];

thread_local! {
    /// Every vendor CKM (≥ CKM_VENDOR_DEFINED) any token listed in this process — the
    /// entries PyKCS11's `getMechanismList` adds to its global `CKM` table.
    static LISTED_VENDOR_CKMS: std::cell::RefCell<BTreeSet<u64>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
}

/// Record a successful C_GetMechanismList (login, session recovery).
pub(crate) fn note_listed_mechanisms(codes: &[u64]) {
    let vendor = ckm(sys::CKM_VENDOR_DEFINED);
    LISTED_VENDOR_CKMS.with(|set| {
        set.borrow_mut()
            .extend(codes.iter().copied().filter(|c| *c >= vendor));
    });
}

/// `CKM_VENDOR_DEFINED_0x<HEX>` (PyKCS11's spelling: `HEX` = code − CKM_VENDOR_DEFINED,
/// uppercase, unpadded) for a vendor CKM some token listed earlier in this process — the
/// names c2's `_resolve_symbol` then accepted from `PyKCS11.CKM`.
pub(crate) fn listed_vendor_symbol(symbol: &str) -> Option<u64> {
    let vendor = ckm(sys::CKM_VENDOR_DEFINED);
    LISTED_VENDOR_CKMS.with(|set| {
        set.borrow()
            .iter()
            .copied()
            .find(|code| symbol == format!("CKM_VENDOR_DEFINED_0x{:X}", code - vendor))
    })
}

/// cryptoki-sys CKM constant widened to u64.
pub(crate) fn ckm(code: sys::CK_MECHANISM_TYPE) -> u64 {
    crate::ulong_to_u64(code)
}

/// canonical name → the CKMs that advertise it (c2 `_FOLD_SOURCES`, §4.6.5 table).
/// EDDSA's standard CKM is here; the vendor probe is applied separately.
pub(crate) fn fold_sources() -> Vec<(&'static str, Vec<u64>)> {
    vec![
        (m::AES_ECB, vec![ckm(sys::CKM_AES_ECB)]),
        (
            m::AES_CBC,
            vec![ckm(sys::CKM_AES_CBC), ckm(sys::CKM_AES_CBC_PAD)],
        ),
        (m::AES_CTR, vec![ckm(sys::CKM_AES_CTR)]),
        (m::AES_GCM, vec![ckm(sys::CKM_AES_GCM)]),
        (m::AES_CMAC, vec![ckm(sys::CKM_AES_CMAC)]),
        (
            m::AES_GMAC,
            vec![ckm(sys::CKM_AES_GMAC), ckm(sys::CKM_AES_GCM)],
        ),
        (
            m::HMAC,
            vec![
                ckm(sys::CKM_SHA_1_HMAC),
                ckm(sys::CKM_SHA224_HMAC),
                ckm(sys::CKM_SHA256_HMAC),
                ckm(sys::CKM_SHA384_HMAC),
                ckm(sys::CKM_SHA512_HMAC),
            ],
        ),
        (m::RSA_OAEP, vec![ckm(sys::CKM_RSA_PKCS_OAEP)]),
        (
            m::RSA_PKCS1,
            vec![
                ckm(sys::CKM_RSA_PKCS),
                ckm(sys::CKM_SHA1_RSA_PKCS),
                ckm(sys::CKM_SHA224_RSA_PKCS),
                ckm(sys::CKM_SHA256_RSA_PKCS),
                ckm(sys::CKM_SHA384_RSA_PKCS),
                ckm(sys::CKM_SHA512_RSA_PKCS),
            ],
        ),
        (
            m::RSA_PSS,
            vec![
                ckm(sys::CKM_RSA_PKCS_PSS),
                ckm(sys::CKM_SHA1_RSA_PKCS_PSS),
                ckm(sys::CKM_SHA224_RSA_PKCS_PSS),
                ckm(sys::CKM_SHA256_RSA_PKCS_PSS),
                ckm(sys::CKM_SHA384_RSA_PKCS_PSS),
                ckm(sys::CKM_SHA512_RSA_PKCS_PSS),
            ],
        ),
        (m::RSA_RAW, vec![ckm(sys::CKM_RSA_X_509)]),
        (
            m::ECDSA,
            vec![
                ckm(sys::CKM_ECDSA),
                ckm(sys::CKM_ECDSA_SHA1),
                ckm(sys::CKM_ECDSA_SHA224),
                ckm(sys::CKM_ECDSA_SHA256),
                ckm(sys::CKM_ECDSA_SHA384),
                ckm(sys::CKM_ECDSA_SHA512),
            ],
        ),
        (m::EDDSA, vec![ckm(sys::CKM_EDDSA)]),
        (m::ECDH, vec![ckm(sys::CKM_ECDH1_DERIVE)]),
        (m::AES_KEY_WRAP, vec![ckm(sys::CKM_AES_KEY_WRAP)]),
        (
            m::AES_KEY_WRAP_PAD,
            vec![
                ckm(sys::CKM_AES_KEY_WRAP_PAD),
                ckm(sys::CKM_AES_KEY_WRAP_KWP),
            ],
        ),
        // RSA-AES-KEY-WRAP: never advertised (§4.5.5, §11 D6).
    ]
}

/// Thales Luna's vendor id for AES-KWP (`CKM_AES_KWP`). A vendor-defined id can mean
/// something else on another device, so it is considered on a Luna only ([`is_luna`]).
pub(crate) const LUNA_CKM_AES_KWP: u64 = 0x8000_0171;

/// The CKM that serves `encrypt`/`decrypt … kwp` (AES-KWP over data, §5.8), per function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KwpMechs {
    /// The KWP mechanism the token accepts in C_Encrypt (CKF_ENCRYPT).
    pub(crate) encrypt: Option<u64>,
    /// The KWP mechanism the token accepts in C_Decrypt (CKF_DECRYPT).
    pub(crate) decrypt: Option<u64>,
}

impl KwpMechs {
    pub(crate) fn any(self) -> bool {
        self.encrypt.is_some() || self.decrypt.is_some()
    }
}

/// A Thales (formerly SafeNet) Luna, told from CK_TOKEN_INFO's manufacturer and model.
pub(crate) fn is_luna(manufacturer: &str, model: &str) -> bool {
    let manufacturer = manufacturer.to_ascii_lowercase();
    manufacturer.contains("safenet")
        || manufacturer.contains("thales")
        || model.to_ascii_lowercase().contains("luna")
}

/// The KWP mechanisms worth asking C_GetMechanismInfo about, in preference order: the
/// standard CKM_AES_KEY_WRAP_KWP, then (on a Luna only) the vendor CKM_AES_KWP. Only ids
/// the token lists; never CKM_AES_KEY_WRAP_PAD, whose wire format is ambiguous (§5.5).
pub(crate) fn kwp_candidates(codes: &[u64], luna: bool) -> Vec<u64> {
    let mut candidates = vec![ckm(sys::CKM_AES_KEY_WRAP_KWP)];
    if luna {
        candidates.push(LUNA_CKM_AES_KWP);
    }
    candidates.retain(|code| codes.contains(code));
    candidates
}

/// Per function, the first candidate whose flags allow it. `flags` holds (ckm, CKF_*
/// flags) in preference order.
pub(crate) fn select_kwp(flags: &[(u64, u64)]) -> KwpMechs {
    let first = |flag: sys::CK_FLAGS| {
        let flag = crate::ulong_to_u64(flag);
        flags
            .iter()
            .find(|(_, set)| set & flag != 0)
            .map(|(code, _)| *code)
    };
    KwpMechs {
        encrypt: first(sys::CKF_ENCRYPT),
        decrypt: first(sys::CKF_DECRYPT),
    }
}

/// The table below + `custom` ({ckm: id}: the id is advertised when `codes` lists ckm).
pub(crate) fn fold_mechanisms(codes: &[u64], custom: &BTreeMap<u64, String>) -> BTreeSet<String> {
    fold_mechanisms_with(codes, custom, &EDDSA_VENDOR_CKMS)
}

/// `fold_mechanisms` with an explicit vendor EdDSA candidate list (c2's keyword argument).
pub(crate) fn fold_mechanisms_with(
    codes: &[u64],
    custom: &BTreeMap<u64, String>,
    eddsa_vendor_ckms: &[u64],
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (canonical, sources) in fold_sources() {
        if sources.iter().any(|s| codes.contains(s)) {
            names.insert(canonical.to_string());
        }
    }
    if eddsa_ckm(codes, eddsa_vendor_ckms).is_some() {
        names.insert(m::EDDSA.to_string());
    }
    for (raw_ckm, op_id) in custom {
        if codes.contains(raw_ckm) {
            names.insert(op_id.clone());
        }
    }
    names
}

/// The CKM to use for EDDSA: the standard id first, then the advisory vendor candidates
/// (first listed wins); None → the op stays hidden.
pub(crate) fn eddsa_ckm(codes: &[u64], eddsa_vendor_ckms: &[u64]) -> Option<u64> {
    let standard = ckm(sys::CKM_EDDSA);
    if codes.contains(&standard) {
        return Some(standard);
    }
    eddsa_vendor_ckms
        .iter()
        .copied()
        .find(|c| codes.contains(c))
}

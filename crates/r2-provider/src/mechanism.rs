// Canonical mechanism names (spec §4.5.3 / §4.6.5, owner R3).
// ---- spec §4.5.3 block 3
pub const AES_ECB: &str = "AES-ECB";
pub const AES_CBC: &str = "AES-CBC";
pub const AES_CTR: &str = "AES-CTR";
pub const AES_GCM: &str = "AES-GCM";
pub const AES_CMAC: &str = "AES-CMAC";
pub const AES_GMAC: &str = "AES-GMAC";
pub const HMAC: &str = "HMAC";
pub const RSA_OAEP: &str = "RSA-OAEP";
pub const RSA_PKCS1: &str = "RSA-PKCS1";
pub const RSA_PSS: &str = "RSA-PSS";
pub const RSA_RAW: &str = "RSA-RAW";
pub const ECDSA: &str = "ECDSA";
pub const EDDSA: &str = "EDDSA";
pub const ECDH: &str = "ECDH";
pub const AES_KEY_WRAP: &str = "AES-KEY-WRAP";
pub const AES_KEY_WRAP_PAD: &str = "AES-KEY-WRAP-PAD";
pub const RSA_AES_KEY_WRAP: &str = "RSA-AES-KEY-WRAP";
/// AES Key Wrap with Padding over arbitrary data (RFC 5649 / SP 800-38F KWP), the
/// `encrypt`/`decrypt` mode `kwp` (spec §5.8). Distinct from AES_KEY_WRAP_PAD, the
/// key-transport route with its two wire dialects (§5.5).
pub const AES_KWP: &str = "AES-KWP";
pub const CANONICAL_MECHANISMS: [&str; 18] = [
    AES_ECB,
    AES_CBC,
    AES_CTR,
    AES_GCM,
    AES_CMAC,
    AES_GMAC,
    HMAC,
    RSA_OAEP,
    RSA_PKCS1,
    RSA_PSS,
    RSA_RAW,
    ECDSA,
    EDDSA,
    ECDH,
    AES_KEY_WRAP,
    AES_KEY_WRAP_PAD,
    RSA_AES_KEY_WRAP,
    AES_KWP,
];

# r2 — plan for post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, HSS, XMSS)

Status: **plan accepted 2026-12-07 (all questions answered by 2026-12-08); PR 1 and PR 2 built** · Date: 2026-12-05 · Base: `main` at f0c66fe (v0.2.5)
· Supersedes the 2026-11-17 Doc "r2 PQC integration plan" (Luna-focused, 17 questions),
whose findings are carried over here.

This plan adds the five PKCS#11 3.2 post-quantum families to r2, on both providers:

| Family | Standard | Kind | PKCS#11 3.2 key type |
|---|---|---|---|
| ML-KEM | FIPS 203 | key encapsulation | `CKK_ML_KEM` |
| ML-DSA | FIPS 204 | signature, stateless | `CKK_ML_DSA` |
| SLH-DSA | FIPS 205 | signature, stateless (hash-based) | `CKK_SLH_DSA` |
| HSS/LMS | RFC 8554, SP 800-208 | signature, **stateful** (hash-based) | `CKK_HSS` |
| XMSS, XMSS^MT | RFC 8391, SP 800-208 | signature, **stateful** (hash-based) | `CKK_XMSS`, `CKK_XMSSMT` |

The requirement that shapes the plan: **the memory provider supports all five**, not only
the PKCS#11 provider. Section 5 picks the Rust crates for that.

Adrian accepted the recommendations of §10 on 2026-12-07. Q9 and Q19 waited on his checks
of the real Luna and were answered on 2026-12-08: the `CA_*` ML-KEM fallback is required,
and the Luna has no SLH-DSA or XMSS. Where the text below says "recommendation", read it
as decided.

---

## 0. Summary

- **No cryptoki bump.** cryptoki-sys 0.5.0 (pinned) is generated from the 3.2 headers and
  has every constant, struct and function this plan needs, for all five families.
  cryptoki 0.12.1 (pinned, latest on crates.io) wraps ML-KEM, ML-DSA and SLH-DSA at the
  high level; HSS and XMSS exist only as raw constants, which r2 already handles through
  raw attribute and vendor-mechanism paths. (§3)
- **Memory provider: pure Rust crates, not OpenSSL.** RustCrypto `ml-kem` 0.3.4, `ml-dsa`
  0.1.2 and `slh-dsa` 0.2.0 are released, stable and FIPS-final. For the stateful schemes
  the options are thinner: `hbs-lms` (the only crate with full HSS, but a 2024 alpha) and
  `pq-xmss` 0.2.0 (XMSS and XMSS^MT, new, unaudited). OpenSSL is ruled out because the
  `openssl` crate lacks encapsulation and SLH-DSA, OpenSSL has no XMSS and only verifies
  LMS, and dev builds run on system OpenSSL 3.0. (§5)
- **ML-KEM needs new commands** (`encap`/`decap`). The five operation verbs return bytes,
  and encapsulation creates a key object. (§6.5)
- **Stateful keys need guard rails.** HSS and XMSS private keys are never copied,
  transferred, exported or cloned, signing never retries, and the remaining-signature
  count is shown. In memory the key state dies with the process, which makes these keys
  useful for testing and short-lived signing only. (§6.6)
- **Testing gap.** CI's SoftHSM 2.6.1/2.7.0 has no PQC. SoftHSM `main` gained ML-DSA,
  ML-KEM and SLH-DSA (unreleased, last fix merged 2026-11-25). No CI token covers HSS or
  XMSS, so the memory provider becomes the CI-tested reference for those. (§8)
- **Seven PRs.** Recognise PQC keys, then ML-DSA, ML-KEM, SLH-DSA, HSS, XMSS, each on
  both providers, then certificates. (§9)

---

## 1. Sources and how they were checked

| Source | Checked how |
|---|---|
| PKCS#11 3.2 OASIS Standard (`v3.2/os`) | Function list and section map read. Body sections 6.65 (HSS) and 6.66 (XMSS) could not be fetched from this environment (proxy and page-size limits), so their attribute tables come from the headers, the Luna guide and two 3.2 implementations. Marked "verify" where it matters. |
| cryptoki-sys 0.5.0, cryptoki 0.12.1 | Read from the cargo registry: bindings, `mechanism/mod.rs`, `mechanism/dsa.rs`, `object.rs`, `session/encapsulation.rs`, `context/mod.rs`. |
| Crates for the memory provider | Downloaded from crates.io and read (Cargo.toml, README, public API). Versions and dates from the crates.io API on 2026-12-05. |
| Thales Luna 7 docs | ML-DSA and ML-KEM guides (via the previous plan), LMS/HSS guide (read now), firmware 7.9.3 and 7.10.0 release notes, mechanism index. |
| SoftHSMv2 | PR #921 (SLH-DSA follow-up, merged to `main` 2026-11-25), README. |
| r2 | `main` at f0c66fe. `r2-core::keys`, `r2-provider`, `r2-memory`, `r2-pkcs11` backend and catalogs, `deny.toml`, `spec.md` §4.11/§10. |

---

## 2. PKCS#11 3.2 reference

Values are from cryptoki-sys 0.5.0's 3.2 bindings.

### 2.1 Functions

| Function | Use | Notes |
|---|---|---|
| `C_EncapsulateKey(hSession, pMechanism, hPublicKey, pTemplate, ulCount, pCiphertext, pulCiphertextLen, phKey)` | ML-KEM encapsulate: creates the shared secret as a key object and returns the ciphertext | Only in `CK_FUNCTION_LIST_3_2`, so the module must hand out a 3.2 interface through `C_GetInterface`. Two-call length query on the ciphertext. |
| `C_DecapsulateKey(hSession, pMechanism, hPrivateKey, pTemplate, ulCount, pCiphertext, ulCiphertextLen, phKey)` | ML-KEM decapsulate: recreates the same key object | Same. |
| `C_VerifySignatureInit/…/Final` | 3.2 "signature first" verify | Optional for r2. Luna refuses it for ML-DSA. Not planned. |
| `C_GenerateKeyPair`, `C_Sign*`, `C_Verify*` | Everything else | Unchanged. |

### 2.2 Mechanisms

| Mechanism | Value | Parameter | Notes |
|---|---|---|---|
| `CKM_ML_KEM_KEY_PAIR_GEN` | 0x0F | none | `CKA_PARAMETER_SET` in the public template |
| `CKM_ML_KEM` | 0x17 | none | encapsulate/decapsulate only |
| `CKM_ML_DSA_KEY_PAIR_GEN` | 0x1C | none | |
| `CKM_ML_DSA` | 0x1D | optional `CK_SIGN_ADDITIONAL_CONTEXT` | pure ML-DSA, data = message |
| `CKM_HASH_ML_DSA` | 0x1F | `CK_HASH_SIGN_ADDITIONAL_CONTEXT` | HashML-DSA, data = caller's digest, `hash` names it |
| `CKM_HASH_ML_DSA_SHA224 … _SHAKE256` | 0x23–0x2C | optional `CK_SIGN_ADDITIONAL_CONTEXT` | HashML-DSA, token hashes the message |
| `CKM_SLH_DSA_KEY_PAIR_GEN` | 0x2D | none | |
| `CKM_SLH_DSA` | 0x2E | optional `CK_SIGN_ADDITIONAL_CONTEXT` | pure SLH-DSA |
| `CKM_HASH_SLH_DSA` | 0x34 | `CK_HASH_SIGN_ADDITIONAL_CONTEXT` | HashSLH-DSA, caller's digest |
| `CKM_HASH_SLH_DSA_SHA224 … _SHAKE256` | 0x36–0x3F | optional `CK_SIGN_ADDITIONAL_CONTEXT` | HashSLH-DSA, token hashes |
| `CKM_HSS_KEY_PAIR_GEN` | 0x4032 | none | levels and types in the template |
| `CKM_HSS` | 0x4033 | none | Luna: single-part, multi-part from fw 7.9.1 |
| `CKM_XMSS_KEY_PAIR_GEN` | 0x4034 | none | `CKA_PARAMETER_SET` selects the set |
| `CKM_XMSSMT_KEY_PAIR_GEN` | 0x4035 | none | same |
| `CKM_XMSS` | 0x4036 | none | sign/verify, no hashing |
| `CKM_XMSSMT` | 0x4037 | none | same |
| `CKM_EXTMU_ML_DSA` (Luna vendor) | 0x80000175 | `CK_SIGN_ADDITIONAL_CONTEXT` (hedge only, empty context) | signs a caller-computed 64-byte μ |

Context structs:

```c
CK_SIGN_ADDITIONAL_CONTEXT      { CK_HEDGE_TYPE hedgeVariant; CK_BYTE_PTR pContext; CK_ULONG ulContextLen; }
CK_HASH_SIGN_ADDITIONAL_CONTEXT { CK_HEDGE_TYPE hedgeVariant; CK_BYTE_PTR pContext; CK_ULONG ulContextLen;
                                  CK_MECHANISM_TYPE hash; }
CKH_HEDGE_PREFERRED = 0, CKH_HEDGE_REQUIRED = 1, CKH_DETERMINISTIC_REQUIRED = 2
```

The context string is 0–255 bytes (FIPS 204/205). With no parameter, the token uses an empty
context and hedge-preferred.

### 2.3 Attributes, parameter sets, return codes

| Item | Value | Use |
|---|---|---|
| `CKA_PARAMETER_SET` | 0x61D | ML-KEM, ML-DSA, SLH-DSA, XMSS, XMSS^MT. On the public template at generation. |
| `CKA_SEED` | 0x637 | ML-KEM private (64 B, d‖z), ML-DSA private (32 B, ξ) |
| `CKA_VALUE` | 0x11 | the encoded key: ML-KEM ek/dk, ML-DSA pk/sk, SLH-DSA pk/sk, HSS/XMSS public key; HSS/XMSS private is vendor-defined and includes state |
| `CKA_ENCAPSULATE` / `CKA_DECAPSULATE` | 0x633 / 0x634 | usage flags for ML-KEM keys |
| `CKA_ENCAPSULATE_TEMPLATE` / `CKA_DECAPSULATE_TEMPLATE` | 0x62A / 0x62B | constrain the key that encap/decap creates |
| `CKA_HSS_LEVELS` | 0x617 | 1–8 |
| `CKA_HSS_LMS_TYPE` / `CKA_HSS_LMOTS_TYPE` | 0x618 / 0x619 | public key: top-level types |
| `CKA_HSS_LMS_TYPES` / `CKA_HSS_LMOTS_TYPES` | 0x61A / 0x61B | private key: one per level (CK_ULONG arrays) |
| `CKA_HSS_KEYS_REMAINING` | 0x61C | private key, read-only, min(remaining, 2³²−1) |
| `CKF_ENCAPSULATE` / `CKF_DECAPSULATE` | 0x10000000 / 0x20000000 | mechanism-info flags |
| `CKR_KEY_EXHAUSTED` | 0x203 | stateful key has no signatures left |
| `CKR_PARAMETER_SET_NOT_SUPPORTED` | 0x209 | token does not do that set |

Parameter-set values:

| Family | `CKP_*` values |
|---|---|
| ML-KEM | 512 = 1, 768 = 2, 1024 = 3 |
| ML-DSA | 44 = 1, 65 = 2, 87 = 3 |
| SLH-DSA | SHA2-128S 1, SHAKE-128S 2, SHA2-128F 3, SHAKE-128F 4, SHA2-192S 5, SHAKE-192S 6, SHA2-192F 7, SHAKE-192F 8, SHA2-256S 9, SHAKE-256S 10, SHA2-256F 11, SHAKE-256F 12 |
| XMSS, XMSS^MT | no `CKP_*` constants in the headers. The value is the RFC 8391 / SP 800-208 parameter-set identifier (IANA XMSS registries): XMSS 0x01–0x15, XMSS^MT its own table. **Verify against spec §6.66.6.** |
| HSS | no `CKA_PARAMETER_SET`. LMS types: SHA-256 M32 H5–H25 = 0x05–0x09, M24 = 0x0A–0x0E; LM-OTS SHA-256 N32 W1–W8 = 0x01–0x04, N24 = 0x05–0x08 (plus SHAKE variants in SP 800-208). |

The `CKP_*` values overlap across families (1 is ML-KEM-512, ML-DSA-44 and SLH-DSA-SHA2-128S),
so r2 resolves them by the key's `CKA_KEY_TYPE`.

### 2.4 Sizes (for display, validation and tests)

| Set | Public key | Private key | Signature / ciphertext |
|---|---|---|---|
| ML-KEM-512 / 768 / 1024 | 800 / 1184 / 1568 | 1632 / 2400 / 3168 (seed 64) | ct 768 / 1088 / 1568, secret 32 |
| ML-DSA-44 / 65 / 87 | 1312 / 1952 / 2592 | 2560 / 4032 / 4896 (seed 32) | 2420 / 3309 / 4627 |
| SLH-DSA-128s / 128f | 32 | 64 | 7856 / 17088 |
| SLH-DSA-192s / 192f | 48 | 96 | 16224 / 35664 |
| SLH-DSA-256s / 256f | 64 | 128 | 29792 / 49856 |
| HSS | 60 (L, LMS type, OTS type, I, T) | vendor | 4 + (L−1)(24+n) + L(8 + n(p+1) + 4 + h·n) |
| XMSS-SHA2_10_256 | 68 (incl. OID) | implementation-defined | 2500 |

### 2.5 Stateful keys in the standard and on Luna

- HSS private keys on Luna must be generated `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`.
  They cannot be wrapped, unwrapped, copied, created, cloned, backed up or put in an HA
  group. `CKA_HSS_KEYS_REMAINING` drops by one per signature. `CKR_KEY_EXHAUSTED` at zero.
- 3.2 implementations (BouncyHsm, the wolfSSL PKCS#11 PR) behave the same way: non-copyable,
  state persisted before the signature is returned, a length query consumes no index.
- XMSS: the headers define no keys-remaining attribute for XMSS (only `CKA_HSS_KEYS_REMAINING`).
  **Verify in spec §6.66.** If there is none, r2 shows "unknown" for PKCS#11 XMSS keys and
  computes it for memory keys.

---

## 3. Library support (verified)

| Item | cryptoki-sys 0.5.0 | cryptoki 0.12.1 high level | r2 must add |
|---|---|---|---|
| ML-KEM: CKK/CKM/CKP, `CKA_SEED`, `CKA_(EN\|DE)CAPSULATE(_TEMPLATE)`, `CKF_*` | yes | `KeyType::ML_KEM`, `Mechanism::MlKem(KeyPairGen)`, `MlKemParameterSetType`, `Attribute::{ParameterSet, Seed, Encapsulate, Decapsulate}`, `Session::encapsulate_key/decapsulate_key` | nothing |
| ML-DSA incl. all `HASH_ML_DSA_*` | yes | `Mechanism::MlDsa(SignAdditionalContext)`, `HashMlDsa(HashSignAdditionalContext)`, `HashMlDsaSha*(…)`, `MlDsaParameterSetType`, `dsa::HedgeType` | nothing |
| SLH-DSA incl. all `HASH_SLH_DSA_*` | yes | `Mechanism::SlhDsa(…)`, `HashSlhDsa(…)`, `HashSlhDsaSha*(…)`, `SlhDsaParameterSetType`, `KeyType::SLH_DSA` | nothing |
| HSS: CKK, CKM, all `CKA_HSS_*`, `CKR_KEY_EXHAUSTED` | yes | none | raw attrs + vendor-style mechanism by number, as r2 does for AES-CTR |
| XMSS/XMSS^MT: CKK, CKM, `CK_XMSS(MT)_PARAMETER_SET_TYPE` | yes (no `CKP_XMSS*` values) | none | same, plus the XMSS set table (§2.3) |
| `CKM_EXTMU_ML_DSA` | no | no | the constant |
| Luna `CA_EncapsulateKey`/`CA_DecapsulateKey` | no | no | prototypes via `libloading` (new unsafe site) |
| PQC names in r2's CKM/CKK/CKA/CKP catalogs | n/a | n/a | all of them: `crates/r2-pkcs11/src/catalog.rs` and `crates/r2-core/src/catalog.rs` have no PQC names today |

Caveats, still true at 0.12.1:

1. cryptoki asks `C_GetInterface` for the module's **default** interface and only uses the
   3.2 list if the default is 3.2. A module whose default is 3.0 while 3.2 is available by
   name leaves `C_EncapsulateKey` as a null pointer, and cryptoki returns
   `FunctionNotSupported`. r2 should then try the named 3.2 interface itself (or report it
   plainly).
2. r2's own `RawFns` shim (`backend/raw.rs`) uses the 2.40 `C_GetFunctionList`, so it
   cannot reach 3.2 functions. Encapsulation goes through cryptoki's session instead.
3. `cryptoki` 0.12.1 is pinned with `=` and its bump procedure (S0 spike checks) stays as is.

---

## 4. Devices

| Token | ML-KEM | ML-DSA | SLH-DSA | HSS | XMSS | Notes |
|---|---|---|---|---|---|---|
| Thales Luna 7, fw 7.9+ (Adrian's) | yes, via proprietary `CA_EncapsulateKey`/`CA_DecapsulateKey` | yes, plus `CKM_EXTMU_ML_DSA`; always hedged; refuses `C_VerifySignature*`; private keys cannot be created, wrapped or unwrapped | **no** (not listed, checked 2026-12-08) | yes (fw 7.8.9+): SHA-256 n32/n24, H5–H20, W1–W8, 1–8 levels, total height ≤ 64, no SHAKE | **no** (not listed, checked 2026-12-08) | fw 7.10.0 (Nov 2026) only speeds up ML-DSA. Latest client 10.9.5. |
| SoftHSM 2.6.1 / 2.7.0 (CI today) | no | no | no | no | no | |
| SoftHSMv2 `main` (unreleased) | yes | yes | yes (merged Nov 2026) | no | no | needs OpenSSL 3.5+ and `--enable-mldsa`/`--enable-mlkem` style flags |
| kryoptic (OpenSSL 3.5 soft token, 3.2) | yes | yes | yes | check | check | second fixture option |

Adrian's partition (`lunacm partition showmechanism`, 2026-12-08) lists `CKM_ML_KEM_KEY_PAIR_GEN`,
`CKM_ML_KEM`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`, `CKM_HASH_ML_DSA`, all ten
`CKM_HASH_ML_DSA_<hash>`, `CKM_EXTMU_ML_DSA`, `CKM_HSS_KEY_PAIR_GEN` and `CKM_HSS`. It lists
no SLH-DSA and no XMSS/XMSS^MT mechanism (Q19, answered).

Luna client 10.9.5 (`cryptoki.dll` 10.9.5.160, 64-bit; export table and strings read by Adrian,
2026-12-08, not called at runtime) is PKCS#11 3.0 plus Thales extensions, not 3.2:

- It exports `C_GetFunctionList` and `CA_GetFunctionList` (both report version 2.20) and no
  `C_GetInterface`/`C_GetInterfaceList`.
- `C_EncapsulateKey` and `C_DecapsulateKey` are absent, as exports and as strings. ML-KEM is
  reachable only through `CA_EncapsulateKey`/`CA_DecapsulateKey` (Q9, answered).
- Of the 3.x additions only the 3.0 ones are exported (`C_LoginUser`, `C_SessionCancel`, the
  message functions). No `C_VerifySignature*`, `C_WrapKeyAuthenticated`,
  `C_GetSessionValidationFlags` or `C_AsyncComplete`.

Consequence: on the Luna, cryptoki falls back to the 2.x function list, the standard
encapsulation path returns "function not supported", and r2 uses the `CA_*` fallback.

---

## 5. Memory provider: crate evaluation

### 5.1 Constraints from r2

- `#![forbid(unsafe_code)]` in `r2-memory`: no FFI, so no liboqs/`oqs`, no OpenSSL calls the
  `openssl` crate doesn't wrap.
- One `der` version in the tree (`deny.toml`), currently der 0.8 / spki 0.8 / pkcs8-gen 0.11.
- Single-threaded: a crate must not spawn threads with r2's features.
- Licences: MIT/Apache-2.0 are on the `deny.toml` allow list.
- Toolchain 1.94.1, edition 2024: every candidate's MSRV is below it.
- New dependencies are a spec §4.11 change (§4.1.2 table) in the PR that adds them.

### 5.2 Candidates

| Crate | Version (date) | Covers | Maturity | Fit |
|---|---|---|---|---|
| **`ml-kem`** (RustCrypto/KEMs) | 0.3.4 (2026-10-31), stable since 0.3.0 (2026-04) | FIPS 203 final, 512/768/1024, seed (d‖z) keys, PKCS#8/SPKI via `pkcs8` 0.11 | Most-used Rust ML-KEM (≈14 M downloads/90 days). Not independently audited as far as the crate says. | ✓ pkcs8 0.11 → der 0.8, no unsafe, pure Rust |
| **`ml-dsa`** (RustCrypto/signatures) | 0.1.2 (2026-10-31), stable since 2026-05 | FIPS 204 final, 44/65/87, seed ξ keys, context strings, deterministic and randomized signing, **external μ** (`sign_mu_*`, `verify_mu`, `compute_mu`), `sign_internal` for HashML-DSA | Widely used (≈5 M/90 days), unaudited | ✓ same stack. HashML-DSA has no ready API: r2 builds M′ = 0x01 ‖ len(ctx) ‖ ctx ‖ OID(hash) ‖ PH(M) and calls `sign_internal`. |
| **`slh-dsa`** (RustCrypto/signatures) | 0.2.0 (2026-12-03, two days old; rc since 2026-01) | FIPS 205 final, all 12 sets, context strings, `slh_sign_internal` for HashSLH-DSA | ≈1 M/90 days, unaudited | ✓ same stack. Same M′ construction for HashSLH-DSA. |
| **`hbs-lms`** (Fraunhofer AISEC) | 0.2.0-alpha.1 (2024-09), stable 0.1.1 (2023) | LMS **and HSS** (1–8 levels), SHA-256 n32/n24, SHAKE256, W1–W8, H5–H25; binary-compatible with Cisco `hash-sigs` (so with RFC 8554 tokens) | Low activity, alpha. Old dep generation (digest/sha2/sha3 0.10, signature 1.x). Threads only behind the off-by-default `fast_verify` feature. | ✓ usable, but duplicates the hash crates (`multiple-versions = "warn"`, not deny). Only real choice for HSS. |
| `lms-signature` (RustCrypto) | 0.1.0-rc.2 (2026-02) | LMS and LM-OTS **only, no HSS** | Reviewed internally by Trail of Bits, unaudited | ✗ alone. HSS over it is ~200 lines of r2-owned crypto. |
| **`pq-xmss`** | 0.2.0 (2026-08-25) | XMSS and XMSS^MT, all 93 RFC 8391/SP 800-208 sets, SHA-2/SHAKE, runtime parameter selection (boxed keys), compact state encoding, `SigningKey` deliberately not `Clone` | Brand new, one author, unaudited, ≈1.3 k downloads | ✓ der 0.8 / spki 0.8 / pkcs8 0.11, no unsafe. The best fit, with a maturity risk. |
| `xmss` (RustCrypto) | 0.1.0-pre.0 (2026-03) | XMSS and XMSS^MT, same author's earlier code | pre-release | ✗ der 0.7 with `pkcs8` (breaks the single-der rule), older stack |
| `openssl` crate | 0.10.82 | ML-DSA and ML-KEM key types with OpenSSL ≥ 3.5; no `EVP_PKEY_encapsulate` wrapper, no SLH-DSA type, no LMS/XMSS | Mature | ✗ ML-KEM needs FFI (forbidden), SLH-DSA missing, dev builds use system OpenSSL 3.0 (no PQC at all) |
| `oqs` (liboqs) | 0.11.0 (2025-05) | all, incl. stateful XMSS/LMS (keygen behind a build flag) | Research library, C | ✗ FFI and a C build |

### 5.3 Recommendation

- ML-KEM, ML-DSA, SLH-DSA: RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa`. Same maintainers, same
  dependency generation as r2's `der`/`spki`, no unsafe, independent of the OpenSSL version.
- HSS: `hbs-lms` 0.2.0-alpha.1 with default features. Accept the duplicated `digest`/`sha2`
  0.10 tree. Revisit when RustCrypto `lms-signature` gains HSS.
- XMSS/XMSS^MT: `pq-xmss` 0.2.0, pinned with `=`, `pkcs8` feature on.
- All PQC crates live in `r2-memory` only. `r2-core` learns the OIDs and the PKCS#8/SPKI
  shapes (with the `der`/`spki` it already has), not the algorithms.
- Every crate is checked against NIST ACVP vectors in r2's own tests (§8), not only the
  crate's.

Accepted by Adrian (Q15–Q16).

### 5.4 Formats in memory

| Family | Public (import/export) | Private (import/export) |
|---|---|---|
| ML-KEM | SPKI (RFC 9935), raw ek | PKCS#8 per RFC 9935 (`seed`, `expandedKey` or `both`), raw seed |
| ML-DSA | SPKI (RFC 9881), raw pk | PKCS#8 per RFC 9881 (`seed`, `expandedKey`, `both`), raw seed |
| SLH-DSA | SPKI (RFC 9909), raw pk | PKCS#8 per RFC 9909 (raw sk in OCTET STRING) |
| HSS | SPKI (RFC 9802 / RFC 9708 OID id-alg-hss-lms-hashsig), raw RFC 8554 key | **none**: no standard private format, and exporting state is the hazard |
| XMSS, XMSS^MT | SPKI (RFC 9802 OIDs id-alg-xmss-hashsig / id-alg-xmssmt-hashsig), raw RFC 8391 key | **none**, same reason |

OIDs: ML-DSA 2.16.840.1.101.3.4.3.17–19, SLH-DSA 2.16.840.1.101.3.4.3.20–31, ML-KEM
2.16.840.1.101.3.4.4.1–3, HSS 1.2.840.113549.1.9.16.3.17, XMSS 1.3.6.1.5.5.7.6.34,
XMSS^MT 1.3.6.1.5.5.7.6.35.

### 5.5 Memory-provider changes

- `Payload` (`material.rs`) gains `PqPrivate`/`PqPublic` variants holding the RustCrypto key
  types (or encoded bytes in `Zeroizing`), and a `Stateful` variant for HSS/XMSS.
- `Payload` derives `Clone` today. A stateful key must not be clonable: it moves behind
  `Rc<RefCell<…>>` with a single owner, and every code path that clones a record (export,
  copy, twin guard, `key info`) is checked so that it cannot duplicate state.
- Generation of large stateful keys is slow (XMSS H20 builds 2²⁰ leaves; minutes). It runs
  on the REPL thread with the existing busy spinner. Q11 asks for limits.
- Memory keys vanish on exit (spec §1). A memory HSS/XMSS key is therefore only good for
  the session: testing, demos, cross-checking an HSM's signatures.

---

## 6. Design in r2

Each family becomes a first-class key type, operated through the existing `generate`,
`sign`/`verify`, `key info`, `keys`, `export`/`load` and template-editor flows. Names are
recommendations; §10 asks for the final call.

### 6.1 Key model (`r2_core::keys`, spec §4.3)

- `KeyAlgorithm` gains `MlKem`, `MlDsa`, `SlhDsa`, `Hss`, `Xmss`, `XmssMt` (shown as
  `ml-kem`, `ml-dsa`, `slh-dsa`, `hss`, `xmss`, `xmssmt`). Today these list as `other` and
  cannot be operated on.
- A parameter-set field on `KeyInfo` and `GenerateRequest`, e.g. `param_set:
  Option<ParamSet>` with an enum per family (and HSS levels with per-level types). Read from
  `CKA_PARAMETER_SET` or the `CKA_HSS_*` attributes; memory knows it from the key.
- `KeyInfo.attributes` carries `CKA_HSS_KEYS_REMAINING` (and the XMSS equivalent) for
  `key info`.
- Frozen types, so this is a spec §4.11 change, in PR 1.

### 6.2 Catalogs and names

- All §2 names go into the CKM/CKK/CKA/CKP/CKR catalogs, so `mechanisms`, `keys`,
  `key info` and the template editor show `CKM_ML_DSA`, `CKK_HSS`,
  `CKA_PARAMETER_SET = CKP_ML_DSA_65` and so on. CKP values resolve by key type.
- `CKR_KEY_EXHAUSTED` gets its own message and hint in the CKR choke point (spec §5.2 table).
- New canonical mechanism names (spec §4.6.5) and fold rows:

| Canonical name | Advertised (PKCS#11) when the token lists | Memory |
|---|---|---|
| `ML-DSA` | `CKM_ML_DSA` | yes |
| `HASH-ML-DSA` | any `CKM_HASH_ML_DSA*` | yes |
| `ML-DSA-EXTMU` | `CKM_EXTMU_ML_DSA` (vendor 0x80000175) | yes (`sign_mu_*`) |
| `SLH-DSA` | `CKM_SLH_DSA` | yes |
| `HASH-SLH-DSA` | any `CKM_HASH_SLH_DSA*` | yes |
| `ML-KEM` | `CKM_ML_KEM` | yes |
| `HSS` | `CKM_HSS` | yes |
| `XMSS` / `XMSSMT` | `CKM_XMSS` / `CKM_XMSSMT` | yes |

### 6.3 Key generation

```
generate <prov> ml-kem  set=512|768|1024
generate <prov> ml-dsa  set=44|65|87
generate <prov> slh-dsa set=sha2-128s|…|shake-256f
generate <prov> hss     levels=1..8 lms=H10[,H10…] lmots=W8[,W4…]   (one per level, or one for all)
generate <prov> xmss    set=XMSS-SHA2_10_256|…
generate <prov> xmssmt  set=XMSSMT-SHA2_20/2_256|…
```

- `set=` also accepts the full name (`ML-DSA-65`). Missing parameters are prompted for, like
  the RSA size, with the defaults in Q4.
- PKCS#11: `CKA_PARAMETER_SET` (or the `CKA_HSS_*` attributes) go in the public template.
  HSS private keys get `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false` by default, as Luna
  requires.
- `defaults.yaml`: signature private keys sign, public keys verify; ML-KEM public keys
  encapsulate, private keys decapsulate.
- All keypair generation already uses the no-retry `op_once` path (PR #8).

### 6.4 Sign and verify (ML-DSA, SLH-DSA)

| Operation | Parameters | PKCS#11 | Memory |
|---|---|---|---|
| `ml-dsa`, `slh-dsa` (pure) | `context` (0–255 B, default empty), `hedge` (`preferred`, `required`, `deterministic`; default per Q5) | `CKM_ML_DSA` / `CKM_SLH_DSA` with `SignAdditionalContext` | `sign_randomized`/`sign_deterministic` with context; SLH-DSA `try_sign_with_context` (randomized = `opt_rand`) |
| `hash-ml-dsa`, `hash-slh-dsa` | `hash` (sha224 … sha3-512, shake128, shake256) plus `context`, `hedge` | combined `CKM_HASH_*_<hash>` when listed, otherwise hash locally and use `CKM_HASH_*` with `HashSignAdditionalContext` | build M′ with the hash OID and call `sign_internal` |
| `ml-dsa-extmu` | `mu=<64 bytes>`, or message plus `context` (r2 computes μ from the public key) | `CKM_EXTMU_ML_DSA` (vendor) | `sign_mu_*` / `verify_mu` |

Signatures cross the provider boundary as raw FIPS bytes. The PKCS#11 backend gets two new
`MechSpec` variants (context and hash-context), mapped to cryptoki's native variants. No new
unsafe code.

### 6.5 ML-KEM: `encap` / `decap`

```
encap <public-key> [--label l] [--template path] [--out file]
decap <private-key> <ciphertext> [--label l] [--template path]
```

- `encap` creates the shared secret as a key object on the same provider (default per Q8,
  editable in the template editor like `unwrap`) and prints or writes the ciphertext.
  `decap` recreates the same key. The new key works straight away with the AES operations,
  `wrap` and `kek`.
- `Provider` gains `encapsulate`/`decapsulate` methods with default "unsupported"
  implementations (spec §4.5 change).
- PKCS#11: standard `C_EncapsulateKey`/`C_DecapsulateKey` through cryptoki first; on Luna,
  fall back to `CA_EncapsulateKey`/`CA_DecapsulateKey` when the standard functions are
  missing (Q9: required for client 10.9.5, §4). The fallback is a new audited unsafe site in `r2-pkcs11` (spec §4.1.3).
- Memory: `ml-kem` `encapsulate`/`decapsulate`; the 32-byte secret becomes a memory secret
  key (`Zeroizing`).
- An optional `--raw` on memory `encap` to print the shared secret (diagnostics) is **not**
  planned unless asked: it would echo key material.

### 6.6 Stateful keys (HSS, XMSS, XMSS^MT)

- `hss`, `xmss`, `xmssmt` sign/verify, no parameters.
- After each signature r2 prints one line with the signatures left (PKCS#11: read
  `CKA_HSS_KEYS_REMAINING`; memory: from the key state). `key info` shows it. Warn under a
  threshold (Q12). `CKR_KEY_EXHAUSTED` (or the memory equivalent) gets a clear message.
- Refused, always, with no override (Q10): `copy` and any transfer of a stateful private
  key, private-key `export`, wrap of a stateful private key, and loading a stateful private
  key into memory. Public keys copy and export freely.
- Signing never retries. The keep-PIN session recovery must not repeat `C_Sign` for these
  keys (a repeat burns a one-time index; wasteful but safe on a token, unsafe if a software
  state were rolled back). Sign goes through the `op_once` no-retry path.
- Memory: one owner per state (§5.5); the state advances **before** the signature leaves
  the provider; a failed sign never rolls the state back.

### 6.7 Import, export, certificates

- Public keys: import and export as SPKI (PEM/DER) or raw, for all five. PKCS#11 reads
  `CKA_PUBLIC_KEY_INFO` when present, otherwise builds SPKI from `CKA_VALUE` and the set.
- Private keys: memory imports/exports ML-KEM, ML-DSA, SLH-DSA as PKCS#8 (§5.4). PKCS#11
  follows the token (Luna refuses ML-DSA private create/wrap/unwrap). Stateful: never (§6.6).
- `x509info` learns the PQC OIDs so `verify` with an ML-DSA, SLH-DSA, HSS or XMSS
  certificate works, on both providers. Signing certificates and CSRs with PQC keys is a
  later phase (Q14).

### 6.8 Listing and the key cache

PQC listing adds one attribute read per key (`CKA_PARAMETER_SET`, or the `CKA_HSS_*`
attributes) to the batched `C_GetAttributeValue` the key cache already does (PR #11). No
change to the cache design.

---

## 7. Spec and ownership

Every PR updates `spec.md` per §4.11 in the same change and adds a `loops.md` row. Expected
§4 changes:

| Change | Spec section |
|---|---|
| `KeyAlgorithm` variants, `ParamSet`, `KeyInfo`/`GenerateRequest` fields | §4.3, §4.5 |
| New canonical mechanisms, op table rows, `MechSpec` variants | §4.6 |
| `Provider::encapsulate`/`decapsulate`, new commands | §4.5, §4.9 |
| New deps `ml-kem`, `ml-dsa`, `slh-dsa`, `hbs-lms`, `pq-xmss` in `r2-memory` | §4.1.2 |
| Luna `CA_*` fallback (unsafe site) | §4.1.3 |
| `CKR_KEY_EXHAUSTED` message | §5.2 |
| §10 "out of scope" entry for vendor mechanisms beyond the five packers (ExtMu needs its own) | §10 |

No `parity/ledger.csv` rows (new work, per CLAUDE.md).

---

## 8. Testing

- **Default-feature tests (CI):** memory provider end to end for all five families:
  generate, sign/verify, encap/decap, import/export, refusal paths for stateful keys,
  keys-remaining countdown, exhaustion (small trees: HSS L1 H5, XMSS H10).
- **Known answers:** NIST ACVP vectors for ML-KEM (keyGen, encap/decap), ML-DSA
  (keyGen, sigGen deterministic, sigVer, external μ), SLH-DSA (keyGen, sigGen
  deterministic, sigVer), RFC 8554 test cases for HSS, RFC 8391 / SP 800-208 vectors for
  XMSS. Vectors live under `crates/r2-memory/tests/vectors/` (size-checked).
- **Cross-checks:** memory verifies signatures produced on PKCS#11 tokens and the other
  way round (test with SoftHSM where it can, Luna manually).
- **`FakeBackend` / `FakeProvider`:** new mechanisms, attributes and the encap/decap calls,
  so console, ops and PKCS#11 provider logic is covered without a PQC token.
- **Real PKCS#11 token in CI:** CI builds SoftHSM already (`scripts/build-softhsm.sh`). A
  third CI leg could build SoftHSMv2 `main` at a pinned commit with OpenSSL 3.5+ for
  ML-KEM, ML-DSA and SLH-DSA (Q17). Nothing in CI covers HSS or XMSS on PKCS#11.
- **Luna:** each phase ends with a short manual script for Adrian's partition.

---

## 9. Phases

Seven PRs, each usable on its own, each with both providers. PR 1 alone makes existing PQC
keys on the Luna readable.

| # | PR | Delivers | Spec §4 changes |
|---|---|---|---|
| 1 | Recognise PQC keys | catalog names; key types and `ParamSet`; `keys`, `key info`, template editor; public-key export (SPKI, raw) on PKCS#11; PQC OIDs in r2-core | `KeyAlgorithm`, `KeyInfo`, catalogs |
| 2 | ML-DSA | generate; `ml-dsa`, `hash-ml-dsa`, `ml-dsa-extmu`; memory via `ml-dsa`; public import; PKCS#8 in memory; verify with ML-DSA certs | `GenerateRequest`, canonical names, op table, `MechSpec`, new dep |
| 3 | ML-KEM | generate; `encap`/`decap`; Luna `CA_*` fallback; memory via `ml-kem` | new commands, `Provider` methods, unsafe site, new dep |
| 4 | SLH-DSA | generate; `slh-dsa`, `hash-slh-dsa`; memory via `slh-dsa` | op table, new dep |
| 5 | HSS | generate; `hss` sign/verify; keys remaining; stateful guard rails; memory via `hbs-lms` | op table, CKR message, new dep |
| 6 | XMSS / XMSS^MT | same as HSS; memory via `pq-xmss` | op table, new dep |
| 7 | PQC certificates (optional) | sign CSRs/certificates with ML-DSA/SLH-DSA (and HSS/XMSS if wanted) | x509build surface |

The stateful guard rails (§6.6) land in PR 5 and are reused by PR 6.

**Status.** PR 1 is implemented (2026-12-08; behaviour in spec §5.21, deviation D38). It
covers PKCS#11 only: the memory provider gets each algorithm with its own PR.

PR 2 (ML-DSA) is implemented (2026-12-08; spec §5.22, deviation D39), on both providers.
Beyond the row above it also imports ML-DSA private keys into PKCS#11 tokens (a seed-only
PKCS#8 is expanded first, which is why `r2-core` also uses the `ml-dsa` crate) and exports
private keys a token reveals. The SoftHSM `main` CI job of Q17 exists (`softhsm-pqc`) and
runs the ML-DSA tests only. Left for later: password-protected PKCS#8 of ML-DSA keys,
`copy` / wrap / `export --kek` of ML-DSA keys, and ML-DSA in CSRs and certificates (PR 7).
`hash-ml-dsa` and `ml-dsa-extmu` on PKCS#11 are untested on a real token: SoftHSM `main`
implements `CKM_ML_DSA` only, so they wait for a try on the Luna.

PRs 3 to 7 are not started.

---

## 10. Decisions and open questions

**Decided 2026-12-07:** Adrian accepted the recommendation for every question except Q9
and Q19. Both were answered on 2026-12-08 from his checks of the Luna (see their rows). No question is open. Questions from the 2026-11-17 plan are
marked (was Qn). Its Q1 (scope), Q11 (Luna HSS types, now from the Luna guide), Q15
(memory provider, now required for all five) and Q17 (wait for PR #11, merged) are settled
and dropped.

| # | Question | Decision (the accepted recommendation) |
|---|---|---|
| 1 | Phase order: recognise → ML-DSA → ML-KEM → SLH-DSA → HSS → XMSS → certificates? | Yes. ML-DSA and ML-KEM first because your Luna has them. |
| 2 | Each phase on both providers in one PR, or memory first for everything, then PKCS#11? | Both in one PR: memory is the CI-tested reference for the PKCS#11 path. |
| 3 | Names: `generate … ml-dsa set=65`, ops `ml-dsa`, `hash-ml-dsa`, `ml-dsa-extmu`, `slh-dsa`, `hash-slh-dsa`, `hss`, `xmss`, `xmssmt` (was Q2) | Yes. `set=` accepts `65` or `ML-DSA-65`. |
| 4 | Default parameter sets for `generate` (was Q4)? | ML-DSA-65, ML-KEM-768, SLH-DSA-SHA2-128s; HSS and XMSS: no default, always prompt. |
| 5 | Default hedge for ML-DSA/SLH-DSA signing (was Q5)? | `preferred` (the 3.2 default), override with `hedge=`. Luna always hedges. |
| 6 | External μ: accept a ready μ, the message (r2 computes μ), or both; built in rather than a custom mechanism (was Q6, Q7)? | Both inputs. Built in, advertised only when the token lists 0x80000175; memory always. |
| 7 | ML-KEM: dedicated `encap`/`decap` commands (was Q8)? | Yes. Encapsulation creates a key, like `unwrap`/`derive`. |
| 8 | Default type of the encapsulated key (was Q9)? | AES-256, not extractable, editable in the template editor; generic secret allowed. |
| 9 | Luna ML-KEM: add the `CA_EncapsulateKey`/`CA_DecapsulateKey` fallback, a new unsafe site (was Q10)? | **Answered 2026-12-08: yes, the fallback is required.** Luna client 10.9.5 exports no `C_GetInterface`, `C_EncapsulateKey` or `C_DecapsulateKey` (§4), so ML-KEM on the Luna is reachable only through `CA_EncapsulateKey`/`CA_DecapsulateKey`. Loaded by symbol, used only when the standard functions are missing. |
| 10 | Refuse copy, transfer, export and wrap of HSS/XMSS private keys on every provider, with no override (was Q12)? | Yes. Copying state is the one way an operator can break these schemes. |
| 11 | Memory HSS/XMSS keys die at exit. Allow them anyway (testing, cross-checks), and cap the tree size at generation (e.g. total height ≤ 20)? | Allow, with a one-line notice at generation that the key is session-only; cap total height at 20 in memory, no cap on PKCS#11. |
| 12 | Print signatures left after every HSS/XMSS signature (was Q13)? | Yes, one line, also in `key info`; warn below 1% of the total or under 100. |
| 13 | Private-key import/export for ML-KEM, ML-DSA, SLH-DSA (was Q14)? | Memory: yes, PKCS#8 per the RFCs, export as `seed` form by default. PKCS#11: whatever the token allows, through the existing paths. |
| 14 | PQC certificates and CSRs (was Q16)? | Verify-side in each signature phase; signing in PR 7, on request. |
| 15 | Memory crates: RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa` (rather than OpenSSL 3.5+)? | Yes. Pure Rust, no unsafe, works with any OpenSSL, and the `openssl` crate lacks encapsulation and SLH-DSA. |
| 16 | Stateful crates: `hbs-lms` (2024 alpha, full HSS) and `pq-xmss` (new, unaudited), or wait / write HSS over RustCrypto `lms-signature`? | Use `hbs-lms` and `pq-xmss`, pinned, with r2's own vector tests. Memory stateful keys are session-only, so the exposure is small. |
| 17 | Real PQC token in CI: build SoftHSMv2 `main` at a pinned commit, add kryoptic, or neither until a SoftHSM release? | SoftHSM `main` pinned, in a separate CI job, from PR 2 on. |
| 18 | Restrict generation to SP 800-208-approved HBS sets (XMSS SHA2-256/192 and SHAKE256, no RFC 8391 SHA-512/SHAKE128 sets)? | Yes for generate; verify accepts every RFC set. |
| 19 | Does your Luna list SLH-DSA or XMSS mechanisms? | **Answered 2026-12-08: no.** The partition lists ML-KEM, ML-DSA (pure, all hash variants, ExtMu) and HSS only (§4). So the PKCS#11 paths for SLH-DSA and XMSS are built to the 3.2 spec and tested only on SoftHSM (SLH-DSA) and FakeBackend (XMSS); on the Luna they simply are not advertised. |
| 20 | Should `keys` show the parameter set in the existing size/curve column (`ML-DSA-65`, `ML-KEM-768`, `SLH-DSA-SHA2-128s`, `HSS L2 H10/W8`, `XMSS-SHA2_10_256`) (was Q3)? | Yes, no new column. |

---

## 11. Risks

- **Stateful keys.** The main safety risk. Guard rails in §6.6; memory keys are
  session-only, so state cannot be rolled back across runs.
- **Crate maturity.** `ml-kem`/`ml-dsa`/`slh-dsa` are released and widely used but
  unaudited; `hbs-lms` is a stale alpha; `pq-xmss` is new. Pins plus r2's own vector tests.
- **Luna drift.** Luna's ML-KEM guide predates the final 3.2 text; `CA_*` behaviour may
  change with firmware. The standard path is tried first.
- **Spec gaps in this plan.** HSS/XMSS attribute tables (§2.3, §2.5) need a check against
  the 3.2 text of §6.65–6.66 before PR 5.
- **Performance.** SLH-DSA "s" sets sign slowly (seconds); XMSS keygen of large trees
  takes minutes. Single-threaded r2 shows the busy spinner; Ctrl+C cannot abort a running
  token call (Luna stays busy until done).
- **Build size.** Five new crates plus a second `digest`/`sha2` generation from `hbs-lms`.

---

## 12. References

- [PKCS #11 Specification Version 3.2, OASIS Standard](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 (LMS/HSS, XMSS)
- RFC 8554 (LMS/HSS), RFC 8391 (XMSS), [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) (ML-KEM in certificates), RFC 9881 (ML-DSA in certificates), RFC 9909 (SLH-DSA in certificates), RFC 9802 (HSS and XMSS in X.509), RFC 9708 (HSS/LMS in CMS)
- Thales Luna 7: [ML-DSA guide](https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/extensions/pqc/ML-DSA_programming_guide.htm), [ML-KEM guide](https://thalesdocs.com/gphsm/luna/7/docs/pci/Content/sdk/extensions/pqc/ML-KEM_programming_guide.htm), [LMS and HSS](https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/extensions/pqc/LMS_and_HSS.htm), [firmware 7.9.3](https://www.thalesdocs.com/gphsm/luna/7/docs/network/Content/CRN/Luna/firmware/7-9-3.htm), [firmware 7.10.0](https://www.thalesdocs.com/gphsm/luna/7/docs/network/Content/CRN/Luna/firmware/7-10-0.htm)
- [SoftHSMv2 PR #921](https://github.com/softhsm/SoftHSMv2/pull/921) (SLH-DSA follow-up), [BouncyHsm PR #142](https://github.com/harrison314/BouncyHsm/pull/142) (3.2 HSS behaviour)
- Crates: [ml-kem](https://crates.io/crates/ml-kem), [ml-dsa](https://crates.io/crates/ml-dsa), [slh-dsa](https://crates.io/crates/slh-dsa), [hbs-lms](https://crates.io/crates/hbs-lms), [lms-signature](https://crates.io/crates/lms-signature), [pq-xmss](https://crates.io/crates/pq-xmss), [xmss](https://crates.io/crates/xmss), [cryptoki](https://crates.io/crates/cryptoki)

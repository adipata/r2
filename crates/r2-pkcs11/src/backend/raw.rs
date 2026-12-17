//! RawFns — the second `dlopen` of a PKCS#11 module plus its `CK_FUNCTION_LIST` (audited
//! unsafe shim 2, spec §4.1.3 / §4.5.5) — and the thread-local registry of shared modules.
//!
//! RawFns covers what cryptoki 0.12.1 cannot do soundly (S0 spike gaps G1/G3/G4/G5): the
//! UNFILTERED `C_GetMechanismList`, `C_GetTokenInfo` without cryptoki's `utcTime`
//! parsing (it fails on tokens with CKF_CLOCK_ON_TOKEN and a non-digit clock), byte-level one-attribute `C_GetAttributeValue`, crypto
//! calls with a runtime-length raw mechanism parameter, and `C_WrapKey` with output
//! truncation. dlopen is refcounted, so the second open maps the module cryptoki already
//! loaded and initialized.
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::rc::Rc;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki_sys::{
    CK_ATTRIBUTE, CK_BYTE, CK_FUNCTION_LIST, CK_MECHANISM, CK_OBJECT_HANDLE, CK_RV,
    CK_SESSION_HANDLE, CK_SLOT_ID, CK_TOKEN_INFO, CK_ULONG, CK_UNAVAILABLE_INFORMATION,
};
use zeroize::Zeroizing;

use super::{AttrReads, BResult, BackendError, Ckr, RawAttr, RawTokenInfo};
use crate::ckr::rv;

/// A CK_RV of RawFns as a backend error (widening, `crate::ulong_to_u64`).
fn ckr(code: CK_RV, function: &'static str) -> BackendError {
    BackendError::Ckr(Ckr {
        code: crate::ulong_to_u64(code),
        function,
    })
}

fn check(code: CK_RV, function: &'static str) -> BResult<()> {
    if crate::ulong_to_u64(code) == rv::CKR_OK {
        Ok(())
    } else {
        Err(ckr(code, function))
    }
}

/// Checked usize/u64 → CK_ULONG (§4.5.5 narrowing rule).
pub(crate) fn ulong(value: usize, code: u64, function: &'static str) -> BResult<CK_ULONG> {
    CK_ULONG::try_from(value).map_err(|_| BackendError::Ckr(Ckr { code, function }))
}

/// PyKCS11's local empty-input refusal: its `C_Encrypt`/`C_Decrypt`/`C_Sign`/`C_Verify`/
/// `C_UnwrapKey` wrappers answer CKR_ARGUMENTS_BAD for a zero-length input buffer WITHOUT
/// calling the token — after the Python layer already ran the matching `*Init`, so the
/// operation is left active on every token (the session's next operation fails with
/// CKR_OPERATION_ACTIVE, as it did for c2). r2 never hands the token an empty one-shot input.
fn empty_input(function: &'static str) -> BackendError {
    BackendError::Ckr(Ckr {
        code: rv::CKR_ARGUMENTS_BAD,
        function,
    })
}

/// A `CK_MECHANISM` whose `pParameter` points at `param` verbatim (empty → NULL, c2 parity).
/// The result borrows `param` through a raw pointer: build it in the frame of the call.
pub(crate) fn bytes_mechanism(ckm: u64, param: &[u8]) -> BResult<CK_MECHANISM> {
    let mechanism = cryptoki_sys::CK_MECHANISM_TYPE::try_from(ckm).map_err(|_| {
        BackendError::Ckr(Ckr {
            code: rv::CKR_MECHANISM_INVALID,
            function: "raw",
        })
    })?;
    if param.is_empty() {
        return Ok(CK_MECHANISM {
            mechanism,
            pParameter: null_mut(),
            ulParameterLen: 0,
        });
    }
    Ok(CK_MECHANISM {
        mechanism,
        pParameter: param.as_ptr() as *mut c_void,
        ulParameterLen: ulong(param.len(), rv::CKR_MECHANISM_PARAM_INVALID, "raw")?,
    })
}

/// Raw `CK_ATTRIBUTE`s pointing into `template` (which must outlive the call).
fn raw_template(template: &[RawAttr]) -> BResult<Vec<CK_ATTRIBUTE>> {
    template
        .iter()
        .map(|(kind, value)| {
            Ok(CK_ATTRIBUTE {
                type_: cryptoki_sys::CK_ATTRIBUTE_TYPE::try_from(*kind).map_err(|_| {
                    BackendError::Ckr(Ckr {
                        code: rv::CKR_ATTRIBUTE_TYPE_INVALID,
                        function: "raw",
                    })
                })?,
                pValue: value.as_ptr() as *mut c_void,
                ulValueLen: ulong(value.len(), rv::CKR_ATTRIBUTE_VALUE_INVALID, "raw")?,
            })
        })
        .collect()
}

/// A blank-padded CK_UTF8CHAR field: UTF-8 with invalid sequences dropped (PyKCS11
/// `errors="ignore"`), then trailing ' ' and '\0' trimmed.
fn padded(field: &[CK_BYTE]) -> String {
    crate::attributes::utf8_ignore(field)
        .trim_end_matches(['\0', ' '])
        .to_string()
}

/// Decode a raw CK_TOKEN_INFO (PyKCS11 `getTokenInfo` parity): only the four text
/// fields and CKF_TOKEN_INITIALIZED are read; `utcTime` is never parsed.
pub(crate) fn decode_token_info(slot: u64, info: &CK_TOKEN_INFO) -> RawTokenInfo {
    RawTokenInfo {
        slot_id: slot,
        label: padded(&info.label),
        manufacturer: padded(&info.manufacturerID),
        model: padded(&info.model),
        serial: padded(&info.serialNumber),
        initialized: crate::ulong_to_u64(info.flags)
            & crate::ulong_to_u64(cryptoki_sys::CKF_TOKEN_INITIALIZED)
            != 0,
    }
}

/// Which single-part crypto function a raw call runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawOp {
    Encrypt,
    Decrypt,
    Sign,
}

/// The raw function list of a module (see the module docs).
pub(crate) struct RawFns {
    /// Keeps the second dlopen handle (and so `list`) alive.
    _lib: cryptoki_sys::Pkcs11,
    list: *const CK_FUNCTION_LIST,
}

/// Fetch one entry of the function list, or CKR_FUNCTION_NOT_SUPPORTED when it is NULL.
macro_rules! entry {
    ($self:expr, $name:ident) => {{
        #[allow(unsafe_code)]
        // SAFETY: `list` is the non-NULL CK_FUNCTION_LIST returned by C_GetFunctionList of
        // the module `_lib` keeps mapped; reading one function-pointer field is a plain load.
        let function = unsafe { (*$self.list).$name };
        function.ok_or_else(|| ckr(cryptoki_sys::CKR_FUNCTION_NOT_SUPPORTED, stringify!($name)))?
    }};
}

#[allow(unsafe_code)]
impl RawFns {
    /// Second `dlopen` of `library` + `C_GetFunctionList`.
    pub(crate) fn open(library: &Path) -> Result<Self, String> {
        // SAFETY: loading a PKCS#11 module runs its initializers, exactly as cryptoki's own
        // `Pkcs11::new` on the same path did just before (dlopen is refcounted, so this maps
        // the already-loaded module).
        let lib = unsafe { cryptoki_sys::Pkcs11::new(library) }.map_err(|e| e.to_string())?;
        let mut list: *mut CK_FUNCTION_LIST = null_mut();
        // SAFETY: C_GetFunctionList writes one pointer through the valid out-parameter.
        let code = unsafe { lib.C_GetFunctionList(&mut list) };
        if crate::ulong_to_u64(code) != rv::CKR_OK || list.is_null() {
            return Err(format!(
                "C_GetFunctionList failed (0x{:08X})",
                crate::ulong_to_u64(code)
            ));
        }
        Ok(Self { _lib: lib, list })
    }

    /// Unfiltered C_GetMechanismList (cryptoki drops CKMs it has no MechanismType for).
    pub(crate) fn mechanism_list(&self, slot: u64) -> BResult<Vec<u64>> {
        let f = entry!(self, C_GetMechanismList);
        let slot = CK_SLOT_ID::try_from(slot).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_SLOT_ID_INVALID,
                function: "C_GetMechanismList",
            })
        })?;
        let mut count: CK_ULONG = 0;
        // SAFETY: size query: NULL list pointer and a valid count out-parameter.
        check(
            unsafe { f(slot, null_mut(), &mut count) },
            "C_GetMechanismList",
        )?;
        let mut codes: Vec<cryptoki_sys::CK_MECHANISM_TYPE> =
            vec![0; usize::try_from(count).unwrap_or(0)];
        let mut filled = count;
        // SAFETY: `codes` holds `count` writable entries, announced through `filled`.
        check(
            unsafe { f(slot, codes.as_mut_ptr(), &mut filled) },
            "C_GetMechanismList",
        )?;
        codes.truncate(usize::try_from(filled).unwrap_or(0));
        Ok(codes.into_iter().map(crate::ulong_to_u64).collect())
    }

    /// C_GetMechanismInfo: the CKF_* flags of one mechanism (which functions accept it).
    pub(crate) fn mechanism_flags(&self, slot: u64, ckm: u64) -> BResult<u64> {
        let f = entry!(self, C_GetMechanismInfo);
        let slot = CK_SLOT_ID::try_from(slot).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_SLOT_ID_INVALID,
                function: "C_GetMechanismInfo",
            })
        })?;
        let ckm = cryptoki_sys::CK_MECHANISM_TYPE::try_from(ckm).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_MECHANISM_INVALID,
                function: "C_GetMechanismInfo",
            })
        })?;
        let mut info = cryptoki_sys::CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable CK_MECHANISM_INFO out-parameter.
        check(unsafe { f(slot, ckm, &mut info) }, "C_GetMechanismInfo")?;
        Ok(crate::ulong_to_u64(info.flags))
    }

    /// C_GetTokenInfo into a raw CK_TOKEN_INFO, decoded by [`decode_token_info`].
    pub(crate) fn token_info(&self, slot: u64) -> BResult<RawTokenInfo> {
        let f = entry!(self, C_GetTokenInfo);
        let slot_id = CK_SLOT_ID::try_from(slot).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_SLOT_ID_INVALID,
                function: "C_GetTokenInfo",
            })
        })?;
        let mut info = CK_TOKEN_INFO::default();
        // SAFETY: `info` is a valid, writable CK_TOKEN_INFO out-parameter.
        check(unsafe { f(slot_id, &mut info) }, "C_GetTokenInfo")?;
        Ok(decode_token_info(slot, &info))
    }

    /// One attribute, byte level. Ok(None) = sensitive, type-invalid or unavailable.
    pub(crate) fn get_attr(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kind: u64,
    ) -> BResult<Option<Zeroizing<Vec<u8>>>> {
        let f = entry!(self, C_GetAttributeValue);
        let type_ = cryptoki_sys::CK_ATTRIBUTE_TYPE::try_from(kind).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_ATTRIBUTE_TYPE_INVALID,
                function: "C_GetAttributeValue",
            })
        })?;
        let mut attr = CK_ATTRIBUTE {
            type_,
            pValue: null_mut(),
            ulValueLen: 0,
        };
        // SAFETY: size pass: one attribute with a NULL value pointer.
        let code = crate::ulong_to_u64(unsafe { f(session, object, &mut attr, 1) });
        match code {
            rv::CKR_OK => {}
            refused if super::is_attribute_refusal(refused) => return Ok(None),
            other => {
                return Err(BackendError::Ckr(Ckr {
                    code: other,
                    function: "C_GetAttributeValue",
                }));
            }
        }
        if attr.ulValueLen == CK_UNAVAILABLE_INFORMATION {
            return Ok(None);
        }
        let len = usize::try_from(attr.ulValueLen).unwrap_or(0);
        let mut buffer = Zeroizing::new(vec![0u8; len]);
        attr.pValue = buffer.as_mut_ptr() as *mut c_void;
        // SAFETY: value pass: `buffer` holds exactly `ulValueLen` writable bytes.
        let code = crate::ulong_to_u64(unsafe { f(session, object, &mut attr, 1) });
        match code {
            rv::CKR_OK => {}
            rv::CKR_ATTRIBUTE_SENSITIVE | rv::CKR_ATTRIBUTE_TYPE_INVALID => return Ok(None),
            other => {
                return Err(BackendError::Ckr(Ckr {
                    code: other,
                    function: "C_GetAttributeValue",
                }));
            }
        }
        if attr.ulValueLen == CK_UNAVAILABLE_INFORMATION {
            return Ok(None);
        }
        buffer.truncate(usize::try_from(attr.ulValueLen).unwrap_or(0));
        Ok(Some(buffer))
    }

    /// Several attributes of one object in ONE `C_GetAttributeValue` (a size pass with NULL
    /// values, then a value pass over the available ones) — the same per-entry `Option`
    /// semantics as [`get_attr`](Self::get_attr). CKR_ATTRIBUTE_SENSITIVE /
    /// CKR_ATTRIBUTE_TYPE_INVALID are the batch's normal per-entry refusals (the entry's
    /// length is CK_UNAVAILABLE_INFORMATION). Any other failure of the batch (a token that
    /// rejects multi-attribute reads, CKR_ARGUMENTS_BAD, …) falls back to one `get_attr`
    /// per attribute, which surfaces a real error (lost session, bad handle) as before.
    pub(crate) fn get_attrs(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kinds: &[u64],
    ) -> BResult<AttrReads> {
        let batched = self.get_attrs_batched(session, object, kinds)?;
        batched_or_each(batched, kinds, |kind| self.get_attr(session, object, kind))
    }

    /// The batched read; Ok(None) = the token refused the batch (fall back).
    fn get_attrs_batched(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kinds: &[u64],
    ) -> BResult<Option<AttrReads>> {
        let f = entry!(self, C_GetAttributeValue);
        let batch_ok = |code: u64| {
            matches!(
                code,
                rv::CKR_OK | rv::CKR_ATTRIBUTE_SENSITIVE | rv::CKR_ATTRIBUTE_TYPE_INVALID
            )
        };
        let mut sized: Vec<CK_ATTRIBUTE> = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let type_ = cryptoki_sys::CK_ATTRIBUTE_TYPE::try_from(*kind).map_err(|_| {
                BackendError::Ckr(Ckr {
                    code: rv::CKR_ATTRIBUTE_TYPE_INVALID,
                    function: "C_GetAttributeValue",
                })
            })?;
            sized.push(CK_ATTRIBUTE {
                type_,
                pValue: null_mut(),
                ulValueLen: 0,
            });
        }
        if sized.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let count = ulong(sized.len(), rv::CKR_ARGUMENTS_BAD, "C_GetAttributeValue")?;
        // SAFETY: size pass: `count` attributes, every value pointer NULL.
        let code = crate::ulong_to_u64(unsafe { f(session, object, sized.as_mut_ptr(), count) });
        if !batch_ok(code) {
            return Ok(None);
        }
        // value pass over the entries that have a value
        let mut buffers: Vec<Option<Zeroizing<Vec<u8>>>> = sized
            .iter()
            .map(|attr| {
                (attr.ulValueLen != CK_UNAVAILABLE_INFORMATION).then(|| {
                    Zeroizing::new(vec![0u8; usize::try_from(attr.ulValueLen).unwrap_or(0)])
                })
            })
            .collect();
        let mut wanted: Vec<(usize, CK_ATTRIBUTE)> = Vec::new();
        for (at, buffer) in buffers.iter_mut().enumerate() {
            if let Some(buffer) = buffer {
                wanted.push((
                    at,
                    CK_ATTRIBUTE {
                        type_: sized[at].type_,
                        pValue: buffer.as_mut_ptr() as *mut c_void,
                        ulValueLen: sized[at].ulValueLen,
                    },
                ));
            }
        }
        if !wanted.is_empty() {
            let mut raw: Vec<CK_ATTRIBUTE> = wanted.iter().map(|(_, attr)| *attr).collect();
            let count = ulong(raw.len(), rv::CKR_ARGUMENTS_BAD, "C_GetAttributeValue")?;
            // SAFETY: value pass: each entry points at a buffer of this frame holding
            // exactly the `ulValueLen` bytes the size pass reported.
            let code = crate::ulong_to_u64(unsafe { f(session, object, raw.as_mut_ptr(), count) });
            if !batch_ok(code) {
                return Ok(None);
            }
            for ((at, _), attr) in wanted.iter().zip(raw.iter()) {
                if attr.ulValueLen == CK_UNAVAILABLE_INFORMATION {
                    buffers[*at] = None;
                } else if let Some(buffer) = buffers[*at].as_mut() {
                    buffer.truncate(usize::try_from(attr.ulValueLen).unwrap_or(0));
                }
            }
        }
        Ok(Some(buffers))
    }

    /// C_OpenSession(slot, CKF_SERIAL_SESSION) — a read-only session (the cache loader's;
    /// the token's login state applies to it).
    pub(crate) fn open_ro_session(&self, slot: u64) -> BResult<CK_SESSION_HANDLE> {
        let f = entry!(self, C_OpenSession);
        let slot = CK_SLOT_ID::try_from(slot).map_err(|_| {
            BackendError::Ckr(Ckr {
                code: rv::CKR_SLOT_ID_INVALID,
                function: "C_OpenSession",
            })
        })?;
        let mut session: CK_SESSION_HANDLE = 0;
        // SAFETY: no application pointer and no notify callback; `session` is a valid
        // out-parameter.
        check(
            unsafe {
                f(
                    slot,
                    cryptoki_sys::CKF_SERIAL_SESSION,
                    null_mut(),
                    None,
                    &mut session,
                )
            },
            "C_OpenSession",
        )?;
        Ok(session)
    }

    /// C_CloseSession.
    pub(crate) fn close_session(&self, session: CK_SESSION_HANDLE) -> BResult<()> {
        let f = entry!(self, C_CloseSession);
        // SAFETY: plain call on a session handle this module returned.
        check(unsafe { f(session) }, "C_CloseSession")
    }

    /// C_FindObjectsInit + C_FindObjects (1024 handles per call) + C_FindObjectsFinal.
    /// A whole object search on `session` (the key cache loader's): every C_FindObjects*
    /// call holds the call lock on its own (`serialize_loader_call`), so a command waits
    /// for at most one 1024-handle batch; `cancelled` is checked between batches (the
    /// search then ends early with what it found).
    pub(crate) fn find_objects(
        &self,
        session: CK_SESSION_HANDLE,
        template: &[RawAttr],
        cancelled: &dyn Fn() -> bool,
    ) -> BResult<Vec<u64>> {
        let (init, find, last) = (
            entry!(self, C_FindObjectsInit),
            entry!(self, C_FindObjects),
            entry!(self, C_FindObjectsFinal),
        );
        let mut attrs = raw_template(template)?;
        let count = ulong(
            attrs.len(),
            rv::CKR_TEMPLATE_INCONSISTENT,
            "C_FindObjectsInit",
        )?;
        {
            let _calls = serialize_loader_call();
            // SAFETY: the template and the values it points into live in this frame.
            check(
                unsafe { init(session, attrs.as_mut_ptr(), count) },
                "C_FindObjectsInit",
            )?;
        }
        let mut handles = Vec::new();
        let mut batch: Vec<CK_OBJECT_HANDLE> = vec![0; 1024];
        let result = loop {
            if cancelled() {
                break Ok(());
            }
            let mut found: CK_ULONG = 0;
            let room = ulong(batch.len(), rv::CKR_ARGUMENTS_BAD, "C_FindObjects")?;
            let code = {
                let _calls = serialize_loader_call();
                // SAFETY: `batch` holds `room` writable handles; `found` is an out-parameter.
                unsafe { find(session, batch.as_mut_ptr(), room, &mut found) }
            };
            if let Err(err) = check(code, "C_FindObjects") {
                break Err(err);
            }
            let found = usize::try_from(found).unwrap_or(0).min(batch.len());
            handles.extend(batch[..found].iter().map(|h| crate::ulong_to_u64(*h)));
            if found < batch.len() {
                break Ok(());
            }
        };
        let finished = {
            let _calls = serialize_loader_call();
            // SAFETY: plain call ending the search this function started.
            check(unsafe { last(session) }, "C_FindObjectsFinal")
        };
        result?;
        finished?;
        Ok(handles)
    }

    /// The two-call output convention (size query, then the real call), truncated to the
    /// length the second call reports.
    fn two_call(
        call: &dyn Fn(*mut CK_BYTE, *mut CK_ULONG) -> CK_RV,
        function: &'static str,
    ) -> BResult<Zeroizing<Vec<u8>>> {
        let mut len: CK_ULONG = 0;
        check(call(null_mut(), &mut len), function)?;
        let mut out = Zeroizing::new(vec![0u8; usize::try_from(len).unwrap_or(0)]);
        check(call(out.as_mut_ptr(), &mut len), function)?;
        out.truncate(usize::try_from(len).unwrap_or(0));
        Ok(out)
    }

    /// C_{Encrypt,Decrypt,Sign}Init + the single-part call with a raw mechanism. Empty
    /// input runs only the Init and answers CKR_ARGUMENTS_BAD (PyKCS11 parity, see
    /// [`empty_input`]).
    pub(crate) fn crypt(
        &self,
        op: RawOp,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
    ) -> BResult<Zeroizing<Vec<u8>>> {
        let data_len = ulong(data.len(), rv::CKR_DATA_LEN_RANGE, "raw")?;
        let mut mech = *mechanism;
        let input = data.as_ptr().cast_mut();
        let empty = data.is_empty();
        match op {
            RawOp::Encrypt => {
                let (init, run) = (entry!(self, C_EncryptInit), entry!(self, C_Encrypt));
                // SAFETY: `mech` and its parameter live in the caller's frame for the call.
                check(unsafe { init(session, &mut mech, key) }, "C_EncryptInit")?;
                if empty {
                    return Err(empty_input("C_Encrypt"));
                }
                // SAFETY: input/output buffers are valid for the announced lengths.
                Self::two_call(
                    &|o, n| unsafe { run(session, input, data_len, o, n) },
                    "C_Encrypt",
                )
            }
            RawOp::Decrypt => {
                let (init, run) = (entry!(self, C_DecryptInit), entry!(self, C_Decrypt));
                // SAFETY: as above.
                check(unsafe { init(session, &mut mech, key) }, "C_DecryptInit")?;
                if empty {
                    return Err(empty_input("C_Decrypt"));
                }
                // SAFETY: as above.
                Self::two_call(
                    &|o, n| unsafe { run(session, input, data_len, o, n) },
                    "C_Decrypt",
                )
            }
            RawOp::Sign => {
                let (init, run) = (entry!(self, C_SignInit), entry!(self, C_Sign));
                // SAFETY: as above.
                check(unsafe { init(session, &mut mech, key) }, "C_SignInit")?;
                if empty {
                    return Err(empty_input("C_Sign"));
                }
                // SAFETY: as above.
                Self::two_call(
                    &|o, n| unsafe { run(session, input, data_len, o, n) },
                    "C_Sign",
                )
            }
        }
    }

    /// C_VerifyInit + C_Verify with a raw mechanism. Empty data or an empty signature runs
    /// only the Init and answers CKR_ARGUMENTS_BAD (PyKCS11 parity, see [`empty_input`]).
    pub(crate) fn verify(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
        signature: &[u8],
    ) -> BResult<()> {
        let (init, run) = (entry!(self, C_VerifyInit), entry!(self, C_Verify));
        let data_len = ulong(data.len(), rv::CKR_DATA_LEN_RANGE, "raw")?;
        let sig_len = ulong(signature.len(), rv::CKR_SIGNATURE_LEN_RANGE, "raw")?;
        let mut mech = *mechanism;
        // SAFETY: `mech` and its parameter live in the caller's frame for the call.
        check(unsafe { init(session, &mut mech, key) }, "C_VerifyInit")?;
        if data.is_empty() || signature.is_empty() {
            return Err(empty_input("C_Verify"));
        }
        // SAFETY: data and signature are valid for their announced lengths (read only).
        check(
            unsafe {
                run(
                    session,
                    data.as_ptr().cast_mut(),
                    data_len,
                    signature.as_ptr().cast_mut(),
                    sig_len,
                )
            },
            "C_Verify",
        )
    }

    /// C_WrapKey, truncated to the second call's length (cryptoki keeps the size query's).
    pub(crate) fn wrap(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        wrapping_key: CK_OBJECT_HANDLE,
        key: CK_OBJECT_HANDLE,
    ) -> BResult<Vec<u8>> {
        let f = entry!(self, C_WrapKey);
        let mech = *mechanism;
        let blob = Self::two_call(
            &|o, n| {
                let mut m = mech;
                // SAFETY: the mechanism parameter lives in the caller's frame; the output
                // buffer is valid for `*n` bytes (or NULL for the size query).
                unsafe { f(session, &mut m, wrapping_key, key, o, n) }
            },
            "C_WrapKey",
        )?;
        Ok(blob.to_vec())
    }

    /// C_UnwrapKey with a raw mechanism and a raw template. An empty wrapped blob answers
    /// CKR_ARGUMENTS_BAD without calling the token (PyKCS11 parity, see [`empty_input`]).
    pub(crate) fn unwrap(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        unwrapping_key: CK_OBJECT_HANDLE,
        wrapped: &[u8],
        template: &[RawAttr],
    ) -> BResult<u64> {
        if wrapped.is_empty() {
            return Err(empty_input("C_UnwrapKey"));
        }
        let f = entry!(self, C_UnwrapKey);
        let mut attrs = raw_template(template)?;
        let mut mech = *mechanism;
        let mut handle: CK_OBJECT_HANDLE = 0;
        let wrapped_len = ulong(wrapped.len(), rv::CKR_WRAPPED_KEY_LEN_RANGE, "raw")?;
        let count = ulong(attrs.len(), rv::CKR_TEMPLATE_INCONSISTENT, "raw")?;
        // SAFETY: every pointer refers to a buffer of this frame (mechanism parameter,
        // wrapped bytes, the template and the values it points into, the out handle).
        check(
            unsafe {
                f(
                    session,
                    &mut mech,
                    unwrapping_key,
                    wrapped.as_ptr().cast_mut(),
                    wrapped_len,
                    attrs.as_mut_ptr(),
                    count,
                    &mut handle,
                )
            },
            "C_UnwrapKey",
        )?;
        Ok(crate::ulong_to_u64(handle))
    }

    /// C_DeriveKey with a raw mechanism and a raw template.
    pub(crate) fn derive(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        base_key: CK_OBJECT_HANDLE,
        template: &[RawAttr],
    ) -> BResult<u64> {
        let f = entry!(self, C_DeriveKey);
        let mut attrs = raw_template(template)?;
        let mut mech = *mechanism;
        let mut handle: CK_OBJECT_HANDLE = 0;
        let count = ulong(attrs.len(), rv::CKR_TEMPLATE_INCONSISTENT, "raw")?;
        // SAFETY: as for `unwrap`.
        check(
            unsafe {
                f(
                    session,
                    &mut mech,
                    base_key,
                    attrs.as_mut_ptr(),
                    count,
                    &mut handle,
                )
            },
            "C_DeriveKey",
        )?;
        Ok(crate::ulong_to_u64(handle))
    }
}

/// A module shared by every provider over one canonical library path (PyKCS11
/// `_loaded_libs` parity, §4.5.5 / §11 D21).
pub(crate) struct SharedModule {
    pub ctx: Pkcs11,
    pub raw: RawFns,
    users: Cell<usize>,
}

thread_local! {
    /// Canonical library path → shared module (one per path, refcounted by `users`).
    static MODULES: RefCell<HashMap<PathBuf, Rc<SharedModule>>> = RefCell::new(HashMap::new());
}

/// Registry key (normative): `std::fs::canonicalize` of the (already expanded) library
/// path; the path as given when that fails.
pub(crate) fn registry_key(library: &Path) -> PathBuf {
    std::fs::canonicalize(library).unwrap_or_else(|_| library.to_path_buf())
}

/// The fallback rule of [`RawFns::get_attrs`]: the batch's values, or — when the token
/// refused the batch (`None`) — one `each` read per attribute, whose first error ends it.
pub(crate) fn batched_or_each(
    batched: Option<AttrReads>,
    kinds: &[u64],
    each: impl Fn(u64) -> BResult<Option<Zeroizing<Vec<u8>>>>,
) -> BResult<AttrReads> {
    match batched {
        Some(values) => Ok(values),
        None => kinds.iter().map(|kind| each(*kind)).collect(),
    }
}

/// Cache loaders alive per module (canonical library path), process-wide: the loader
/// threads register here so the last `release` never runs C_Finalize under a loader that
/// may be inside a call (spec §5.19 exit rule).
static LOADERS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn loaders() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    LOADERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One cache loader alive on a module; dropping it unregisters (on the loader thread, or
/// wherever the never-run loader factory is dropped).
#[derive(Debug)]
pub(crate) struct LoaderGuard(PathBuf);

impl LoaderGuard {
    pub(crate) fn new(key: PathBuf) -> Self {
        loaders().push(key.clone());
        Self(key)
    }
}

impl Drop for LoaderGuard {
    fn drop(&mut self) {
        let mut list = loaders();
        if let Some(at) = list.iter().position(|key| *key == self.0) {
            list.swap_remove(at);
        }
    }
}

/// True while a cache loader of the module `key` is alive.
pub(crate) fn loader_active(key: &Path) -> bool {
    loaders().iter().any(|k| k == key)
}

/// Number of backends holding the module of `key` (0 when not loaded).
pub(crate) fn module_users(key: &Path) -> usize {
    MODULES.with(|m| m.borrow().get(key).map_or(0, |module| module.users.get()))
}

/// The detail text of a module-load failure (libloading/cryptoki text, §11 D11).
fn load_detail(err: &Error) -> String {
    match err {
        Error::LibraryLoading(inner) => inner.to_string(),
        other => other.to_string(),
    }
}

/// Acquire the shared module of `library`: the first acquire on a path loads it and runs
/// `C_Initialize(CKF_OS_LOCKING_OK)` (CKR_CRYPTOKI_ALREADY_INITIALIZED = success; any other
/// CKR → LibraryUnavailable with PyKCS11's error text), later acquires share it.
pub(crate) fn acquire(library: &Path) -> BResult<(PathBuf, Rc<SharedModule>)> {
    let key = registry_key(library);
    let existing = MODULES.with(|m| m.borrow().get(&key).cloned());
    if let Some(module) = existing {
        module.users.set(module.users.get() + 1);
        return Ok((key, module));
    }
    let ctx =
        Pkcs11::new(library).map_err(|e| BackendError::LibraryUnavailable(load_detail(&e)))?;
    let init = ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK));
    // SoftHSM's C_Initialize leaves its failed engine loads (`rdrand`, "could not load the
    // shared library", …) on the shared libcrypto's error queue — whether it succeeds or
    // fails (e.g. a bad $SOFTHSM2_CONF); drop them so they never become the reported reason
    // of a later memory/keyparse failure (R5b hand-off, closed by R13).
    crate::mechanisms::clear_openssl_errors();
    match init {
        Ok(()) | Err(Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(Error::Pkcs11(rv_error, _)) => {
            let code = super::cryptoki::rv_code(&rv_error);
            return Err(BackendError::LibraryUnavailable(
                crate::ckr::pykcs11_error_text(code),
            ));
        }
        Err(other) => return Err(BackendError::LibraryUnavailable(load_detail(&other))),
    }
    let raw = match RawFns::open(library) {
        Ok(raw) => raw,
        Err(detail) => {
            let _ = ctx.finalize();
            return Err(BackendError::LibraryUnavailable(detail));
        }
    };
    let module = Rc::new(SharedModule {
        ctx,
        raw,
        users: Cell::new(1),
    });
    MODULES.with(|m| m.borrow_mut().insert(key.clone(), Rc::clone(&module)));
    // the provider logs c2's INFO "{provider}: loaded PKCS#11 library {library}"
    tracing::debug!(target: "r2::pkcs11", "acquired shared module {}", key.display());
    Ok((key, module))
}

/// Release one reference; the last release removes the entry (dropping the registry
/// borrow first), then finalizes, then drops `raw` and `ctx`. Sessions must already be
/// dropped by the caller.
pub(crate) fn release(key: &Path, module: Rc<SharedModule>) -> BResult<()> {
    let remaining = module.users.get().saturating_sub(1);
    module.users.set(remaining);
    if remaining > 0 {
        return Ok(());
    }
    let removed = MODULES.with(|m| m.borrow_mut().remove(key));
    drop(removed);
    if loader_active(key) {
        // a cache loader may be inside a call: never C_Finalize under it (§5.19); the
        // process is exiting or the next acquire re-initializes (ALREADY_INITIALIZED = ok)
        tracing::info!(
            target: "r2::pkcs11",
            "skipping C_Finalize of {}: a key cache loader is still running",
            key.display()
        );
        drop(module);
        return Ok(());
    }
    let result = module.ctx.clone().finalize();
    drop(module);
    match result {
        Ok(()) => Ok(()),
        Err(err) => Err(super::cryptoki::convert(err, "C_Finalize")),
    }
}

/// One PKCS#11 call at a time across the REPL thread and the key cache loaders (spec
/// §5.19): some modules (SoftHSM's file store among them) fail calls that overlap with a
/// call on another session, so every backend call holds this lock for its duration. The
/// loader takes it per call (one object search batch, one object's attributes), so a
/// command waits at most for one loader call. Re-entrant per thread.
static CALLS: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Commands (REPL thread) waiting for `CALLS`: loaders let them go first.
static WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    static HOLDS_CALLS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Held while one backend call runs (a no-op guard when this thread already holds it).
pub(crate) struct CallGuard(Option<std::sync::MutexGuard<'static, ()>>);

pub(crate) fn serialize_calls() -> CallGuard {
    if HOLDS_CALLS.try_with(std::cell::Cell::get).unwrap_or(false) {
        return CallGuard(None);
    }
    use std::sync::atomic::Ordering;
    WAITING.fetch_add(1, Ordering::SeqCst);
    let guard = CALLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    WAITING.fetch_sub(1, Ordering::SeqCst);
    let _ = HOLDS_CALLS.try_with(|held| held.set(true));
    CallGuard(Some(guard))
}

/// A key cache loader's call: like `serialize_calls`, but it yields to every command
/// waiting for the lock, so a command waits for at most the one loader call already
/// running (std's Mutex is not fair).
pub(crate) fn serialize_loader_call() -> CallGuard {
    use std::sync::atomic::Ordering;
    loop {
        while WAITING.load(Ordering::SeqCst) > 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let guard = CALLS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if WAITING.load(Ordering::SeqCst) == 0 {
            return CallGuard(Some(guard));
        }
        drop(guard); // a command queued meanwhile: it goes first
    }
}

impl Drop for CallGuard {
    fn drop(&mut self) {
        // (a loader's guard never set the flag; clearing it on that thread is a no-op)
        if self.0.is_some() {
            let _ = HOLDS_CALLS.try_with(|held| held.set(false));
        }
    }
}

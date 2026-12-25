// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The functions OpenSSL calls into: to verify a certificate of a
//! session's peer, which calls the Rust closure the session keeps for it,
//! to choose a protocol by ALPN, which calls the one its context keeps, and
//! to seal and open a session ticket, which asks the keys its context
//! keeps.
//!
//! OpenSSL's verification callback carries no pointer of the caller's; the
//! closure is found from the store context it is given -- the session that
//! verifies, through the context's extra data, and the closure, through the
//! session's. A session with no closure found refuses the certificate: a
//! verification asked for and not made is a refusal, never a pass. A panic
//! of the closure is caught at the boundary, refuses the certificate, and
//! is resumed once OpenSSL has returned (OS-8), as the stream's are.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use libc::{c_int, c_uchar, c_uint, c_void};

use crate::rand::rand_bytes;
use crate::raw::foreign::{ForeignType, ForeignTypeRef};
use crate::raw::ossl_param::OsslParamBuilder;
use crate::raw::sys as ffi;
use crate::ssl::{
    SslRef, TICKET_IV_LENGTH, TICKET_NAME_LENGTH, TicketAsk, TicketKey, Unagreed, alpn_panic_index,
    ticket_keys_index, verify_callback_index,
};
use crate::util;
use crate::x509::{X509StoreContext, X509StoreContextRef};

/// The closure a verification calls: told whether OpenSSL's own checks
/// passed for the certificate the context is at, it answers whether the
/// certificate is accepted.
type Verify = dyn Fn(bool, &mut X509StoreContextRef) -> bool + Send + Sync;

/// A session's verification of its peer's certificates: the closure, and
/// the panic it raised until the session resumes it.
pub(super) struct Verifier {
    /// The closure.
    verify: Box<Verify>,
    /// The panic the closure raised, until the handshake that called it
    /// returns and resumes it.
    panic: Mutex<Option<Box<dyn Any + Send>>>,
}

impl Verifier {
    /// The verification by `verify`.
    pub(super) fn new(
        verify: impl Fn(bool, &mut X509StoreContextRef) -> bool + Send + Sync + 'static,
    ) -> Verifier {
        Verifier {
            verify: Box::new(verify),
            panic: Mutex::new(None),
        }
    }

    /// The panic the closure raised, taken.
    fn take_panic(&self) -> Option<Box<dyn Any + Send>> {
        self.panic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// What a session keeps of its verification: shared (`Arc`), so that it
/// lives through its own call even if the closure replaces it.
pub(super) type VerifyCallback = Arc<Verifier>;

/// The verification the session `ssl` keeps, if any.
fn kept(ssl: &SslRef) -> Option<VerifyCallback> {
    ssl.ex_data(verify_callback_index().ok()?).cloned()
}

/// The panic the verification of `ssl` or its choice of a protocol
/// raised, taken, if either raised one.
pub(super) fn take_panic(ssl: &SslRef) -> Option<Box<dyn Any + Send>> {
    kept(ssl)
        .and_then(|verifier| verifier.take_panic())
        .or_else(|| {
            ssl.ex_data(alpn_panic_index().ok()?)?
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        })
}

/// The verification the session being verified keeps, if any.
fn stored(context: &X509StoreContextRef) -> Option<VerifyCallback> {
    kept(context.ex_data(X509StoreContext::ssl_index().ok()?)?)
}

/// The verification callback of a session (`SSL_verify_cb`): the kept
/// closure's answer, 1 to accept and 0 to refuse; 0 where the session
/// keeps none, and where the closure panicked, its panic kept.
pub(super) extern "C" fn verify(preverify_ok: c_int, context: *mut ffi::X509_STORE_CTX) -> c_int {
    // SAFETY: OS-3, OS-8: OpenSSL calls the callback with the live store
    // context of the verification under way, which nothing else uses while
    // the callback runs.
    let context = unsafe { X509StoreContextRef::from_ptr_mut(context) };
    let Some(verifier) = stored(context) else {
        return 0;
    };
    match catch_unwind(AssertUnwindSafe(|| {
        (verifier.verify)(preverify_ok != 0, context)
    })) {
        Ok(accepted) => c_int::from(accepted),
        Err(panic) => {
            *verifier
                .panic
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(panic);
            0
        }
    }
}

/// The closure a server's choice of a protocol by ALPN calls: handed the
/// session and the list the client offered, it answers one of the list's
/// protocols, or why it chose none.
type Select = dyn for<'a> Fn(&mut SslRef, &'a [u8]) -> Result<&'a [u8], Unagreed> + Send + Sync;

/// A context's choice of a protocol by ALPN: the closure.
pub(super) struct Selector {
    /// The closure.
    select: Box<Select>,
}

impl Selector {
    /// The choice by `select`.
    pub(super) fn new(
        select: impl for<'a> Fn(&mut SslRef, &'a [u8]) -> Result<&'a [u8], Unagreed>
        + Send
        + Sync
        + 'static,
    ) -> Selector {
        Selector {
            select: Box::new(select),
        }
    }
}

/// The panic a session's choice of a protocol raised, kept in the session
/// until its handshake returns and resumes it.
pub(super) type Selection = Mutex<Option<Box<dyn Any + Send>>>;

/// The protocols of `list`, ALPN's wire form (RFC 7301 section 3.1), each
/// with its length byte: the entries up to the first that is empty or cut
/// short, which ends the list.
pub(super) fn protocols(list: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = list;
    std::iter::from_fn(move || {
        let (&length, after) = rest.split_first()?;
        let (protocol, remaining) = after.split_at_checked(usize::from(length))?;
        rest = remaining;
        (!protocol.is_empty()).then_some((length, protocol))
    })
}

/// The ALPN selection callback of a context
/// (`SSL_CTX_alpn_select_cb_func`): the kept closure's protocol, written
/// to `out` and `out_length` as the entry of the client's own list it is,
/// and `SSL_TLSEXT_ERR_OK`; `SSL_TLSEXT_ERR_ALERT_FATAL` -- the alert
/// RFC 7301 section 3.2 asks for -- where the context keeps no closure,
/// where the closure chose none or one the client did not offer, and where
/// it panicked, its panic kept in the session.
pub(super) extern "C" fn select_alpn(
    ssl: *mut ffi::SSL,
    out: *mut *const c_uchar,
    out_length: *mut c_uchar,
    offered: *const c_uchar,
    offered_length: c_uint,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: OS-8: the argument is null or the selector the context's
    // extra data keeps for as long as the context lives, which is through
    // every handshake of its sessions.
    let Some(selector) = (unsafe { argument.cast::<Selector>().as_ref() }) else {
        return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    // SAFETY: OS-3, OS-8: OpenSSL calls the callback with the live session
    // whose handshake is under way, which nothing else uses while it runs.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };
    let length = usize::try_from(offered_length).unwrap_or(0);
    // SAFETY: OS-6: OpenSSL hands the client's list with its length, valid
    // for the call; it is borrowed for the call alone.
    let offered = unsafe { util::from_raw_parts(offered, length) };
    let chosen = match catch_unwind(AssertUnwindSafe(|| (selector.select)(ssl, offered))) {
        Ok(Ok(chosen)) => chosen,
        Ok(Err(_)) => return ffi::SSL_TLSEXT_ERR_ALERT_FATAL,
        Err(panic) => {
            let selection: Selection = Mutex::new(Some(panic));
            // Not kept (out of memory), the panic is dropped: the handshake
            // still ends refused.
            let _kept = alpn_panic_index().and_then(|index| ssl.set_ex_data(index, selection));
            return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    };
    // RFC 7301 section 3.2: one of the client's own protocols, or none.
    let Some((length, entry)) = protocols(offered).find(|(_, protocol)| *protocol == chosen) else {
        return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    // SAFETY: OS-6: OpenSSL's two places for the answer, valid for writes
    // through the call; the entry lies within the client's list, which
    // OpenSSL copies before it frees the list.
    unsafe {
        *out = entry.as_ptr();
        *out_length = length;
    }
    ffi::SSL_TLSEXT_ERR_OK
}

/// The closure a context's keys of session tickets are asked through.
type Keys = dyn Fn(TicketAsk<'_>) -> Option<TicketKey> + Send + Sync;

/// A context's keys of session tickets: the closure that is asked for
/// them.
pub(super) struct TicketKeys {
    /// The closure.
    keys: Box<Keys>,
}

impl TicketKeys {
    /// The keys `keys` answers.
    pub(super) fn new(
        keys: impl Fn(TicketAsk<'_>) -> Option<TicketKey> + Send + Sync + 'static,
    ) -> TicketKeys {
        TicketKeys {
            keys: Box::new(keys),
        }
    }
}

/// The ticket key callback of a context
/// (`SSL_CTX_set_tlsext_ticket_key_evp_cb`), called with `enc` 1 as a
/// ticket is sealed and 0 as one is opened: the key the kept closure
/// answers, set into `cipher` (AES-256-CBC) and `mac` (HMAC-SHA-256) --
/// sealing, its name written to `name` and a fresh IV to `iv` -- and 1,
/// or 2 as a ticket is opened, which has a new one issued in its place;
/// 0 where the closure answers none, which issues no ticket, or passes
/// the ticket over; -1, which ends the handshake, where the context keeps
/// no closure, where OpenSSL refused a step, and where the closure
/// panicked, its panic kept in the session.
pub(super) extern "C" fn ticket_key(
    ssl: *mut ffi::SSL,
    name: *mut c_uchar,
    iv: *mut c_uchar,
    cipher: *mut ffi::EVP_CIPHER_CTX,
    mac: *mut ffi::EVP_MAC_CTX,
    enc: c_int,
) -> c_int {
    // SAFETY: OS-3, OS-8: OpenSSL calls the callback with the live session
    // whose handshake is under way, which nothing else uses while it runs;
    // its context lives at least as long.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };
    // SAFETY: OS-3: the session's context, live with it; the slot is null
    // or the `Box<TicketKeys>` `set_ticket_keys` put there, borrowed for
    // the call.
    let kept = ticket_keys_index().ok().and_then(|index| unsafe {
        ffi::SSL_CTX_get_ex_data(ffi::SSL_get_SSL_CTX(ssl.as_ptr()), index.as_raw())
            .cast::<TicketKeys>()
            .as_ref()
    });
    let Some(keys) = kept else { return -1 };
    // SAFETY: OS-6: OpenSSL hands the ticket's name and IV as arrays of
    // `TLSEXT_KEYNAME_LENGTH` and `EVP_MAX_IV_LENGTH` bytes, valid for
    // reads and writes through the call, and its two contexts live.
    let (name, iv) = unsafe {
        (
            &mut *name.cast::<[u8; TICKET_NAME_LENGTH]>(),
            &mut *iv.cast::<[u8; TICKET_IV_LENGTH]>(),
        )
    };
    let sealing = enc == 1;
    let asked = catch_unwind(AssertUnwindSafe(|| {
        if sealing {
            (keys.keys)(TicketAsk::Seal)
        } else {
            (keys.keys)(TicketAsk::Open {
                name: &*name,
                iv: &*iv,
            })
        }
    }));
    let key = match asked {
        Ok(Some(key)) => key,
        Ok(None) => return 0,
        Err(panic) => {
            let selection: Selection = Mutex::new(Some(panic));
            // Not kept (out of memory), the panic is dropped: the handshake
            // still ends refused.
            let _kept = alpn_panic_index().and_then(|index| ssl.set_ex_data(index, selection));
            return -1;
        }
    };
    if sealing {
        *name = *key.name();
    }
    // A sealed ticket's IV is drawn anew; an opened one's is the ticket's.
    let drawn = !sealing || rand_bytes(iv).is_ok();
    let ready = drawn && keyed(&key, iv, cipher, mac, sealing).is_some();
    // -1, the handshake ended; 1, the key set; 2, the key set and a new
    // ticket to be issued in place of the one opened, so that a client
    // need never offer one twice.
    if ready { 2 - c_int::from(sealing) } else { -1 }
}

/// `cipher` and `mac` set up under `key` and `iv`, to seal where `sealing`
/// says, else to open: `None` where OpenSSL refused.
fn keyed(
    key: &TicketKey,
    iv: &[u8; TICKET_IV_LENGTH],
    cipher: *mut ffi::EVP_CIPHER_CTX,
    mac: *mut ffi::EVP_MAC_CTX,
    sealing: bool,
) -> Option<()> {
    let (cipher_key, mac_key) = key.secrets();
    let init = if sealing {
        ffi::EVP_EncryptInit_ex
    } else {
        ffi::EVP_DecryptInit_ex
    };
    // SAFETY: OS-3, OS-6: the cipher's context is OpenSSL's, live for the
    // callback; AES-256-CBC's key and IV are the 32 and 16 bytes it
    // reads, borrowed for the call. OS-4: the cipher is OpenSSL's static.
    let initialised = unsafe {
        init(
            cipher,
            ffi::EVP_aes_256_cbc(),
            std::ptr::null_mut(),
            cipher_key.as_ptr(),
            iv.as_ptr(),
        )
    };
    (initialised == 1).then_some(())?;
    let mut builder = OsslParamBuilder::new().ok()?;
    builder.add_utf8_string(c"digest", b"SHA256").ok()?;
    builder.add_octet_string(c"key", mac_key).ok()?;
    let params = builder.finish().ok()?;
    // SAFETY: OS-3: the MAC's context is OpenSSL's, live for the callback;
    // the array is ours, live for the call, which copies what it reads.
    let set = unsafe { ffi::EVP_MAC_CTX_set_params(mac, params.as_ptr()) };
    (set == 1).then_some(())
}

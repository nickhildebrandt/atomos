// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The functions OpenSSL calls into: to verify a certificate of a
//! session's peer, which calls the Rust closure the session keeps for it,
//! and to choose a protocol by ALPN, which calls the one its context
//! keeps.
//!
//! OpenSSL's verification callback carries no pointer of the caller's; the
//! closure is found from the store context it is given -- the session that
//! verifies, through the context's extra data, and the closure, through the
//! session's. A session with no closure found refuses the certificate: a
//! verification asked for and not made is a refusal, never a pass. A panic
//! of the closure is caught at the boundary, refuses the certificate, and
//! is resumed once OpenSSL has returned (OS-8), as the stream's are.

use core::ffi::{c_int, c_uchar, c_uint, c_void};
use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::ssl::{SslRef, Unagreed, callback_panic_index, verify_callback_index};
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
            ssl.ex_data(callback_panic_index().ok()?)?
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

/// The panic a callback of a session raised -- its choice of a protocol,
/// QUIC's pre-shared key's -- kept in the session until the call into
/// OpenSSL returns and resumes it (OS-8).
pub(super) type KeptPanic = Mutex<Option<Box<dyn Any + Send>>>;

/// Keeps `panic`, which a callback of `ssl` raised and caught before it
/// reached OpenSSL, in the session, for the caller of the call into
/// OpenSSL to resume ([`take_panic`]). Not kept (out of memory), it is
/// dropped: the callback still answered its refusal, so the handshake
/// still ends refused.
pub(super) fn keep_panic(ssl: &mut SslRef, panic: Box<dyn Any + Send>) {
    let kept: KeptPanic = Mutex::new(Some(panic));
    let _kept = callback_panic_index().and_then(|index| ssl.set_ex_data(index, kept));
}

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
            keep_panic(ssl, panic);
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

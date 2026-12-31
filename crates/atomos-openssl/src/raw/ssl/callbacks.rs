// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/ssl/callbacks.rs`; each callback's state reached
//! through its argument.
//!
//! The functions OpenSSL calls into: to verify a certificate of a
//! session's peer, which calls the Rust closure the session keeps for it;
//! to verify a peer in place of OpenSSL's verification of its chain, to
//! choose a protocol by ALPN, and to read a client's hello before the
//! server answers it, which call the one their context keeps.
//!
//! OpenSSL's verification callback carries no pointer of the caller's; the
//! closure is found from the store context it is given -- the session that
//! verifies, through the context's extra data, and the closure, through the
//! session's. A session with no closure found refuses the certificate: a
//! verification asked for and not made is a refusal, never a pass. A panic
//! of a closure is caught at the boundary, refuses what it was asked, and
//! is resumed once OpenSSL has returned (OS-8), as the stream's are.

use core::ffi::{c_int, c_uchar, c_uint, c_void};
use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::ErrorStack;
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::ssl::{SslRef, Unagreed, callback_panic_index, verify_callback_index};
use crate::util;
use crate::x509::{X509StoreContext, X509StoreContextRef, X509VerifyResult};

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

/// The panic the verification of `ssl`, a callback of its context's --
/// its verification of the peer, its choice of a protocol or its reading of
/// a client's hello -- raised, taken, if one raised one.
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

/// The closure a context's verification of its peers calls in place of
/// OpenSSL's: handed the store context the handshake prepared -- the
/// peer's own certificate ([`X509StoreContextRef::certificate`]) and the
/// others it sent, none of them verified -- it answers whether the peer is
/// accepted, or the verify result its refusal is.
type CertVerify = dyn Fn(&mut X509StoreContextRef) -> Result<(), X509VerifyResult> + Send + Sync;

/// A context's verification of its peers in place of OpenSSL's: the
/// closure.
pub(super) struct CertVerifier {
    /// The closure.
    verify: Box<CertVerify>,
}

impl CertVerifier {
    /// The verification by `verify`.
    pub(super) fn new(
        verify: impl Fn(&mut X509StoreContextRef) -> Result<(), X509VerifyResult>
        + Send
        + Sync
        + 'static,
    ) -> CertVerifier {
        CertVerifier {
            verify: Box::new(verify),
        }
    }
}

/// The certificate verification callback of a context (the function
/// `SSL_CTX_set_cert_verify_callback` takes), called by a handshake in
/// place of `X509_verify_cert`: the kept closure's answer, 1 to accept the
/// peer and 0 to refuse it; 0 where the context keeps no closure, and
/// where the closure panicked, its panic kept in the session. A refusal is
/// written into the store context's result as the closure said it -- the
/// session's verify result then says it, and libssl tells the peer the
/// alert its table gives it -- and as the application's
/// ([`X509VerifyResult::APPLICATION_VERIFICATION`]) where no closure said
/// one, or said `X509_V_OK`, which no refused peer may be left with; an
/// acceptance leaves the result as the handshake prepared it, `X509_V_OK`.
/// The answer is never negative, which OpenSSL would take as a
/// verification to retry later.
pub(super) extern "C" fn verify_certificates(
    context: *mut ffi::X509_STORE_CTX,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: OS-3, OS-8: OpenSSL calls the callback with the live store
    // context of the handshake's verification, which nothing else uses
    // while the callback runs.
    let context = unsafe { X509StoreContextRef::from_ptr_mut(context) };
    // SAFETY: OS-8: the argument is null or the verifier the context's
    // extra data keeps for as long as the context lives, which is through
    // every handshake of its sessions.
    let verifier = unsafe { argument.cast::<CertVerifier>().as_ref() };
    let answer = verifier.map_or(
        Err(X509VerifyResult::APPLICATION_VERIFICATION),
        |verifier| match catch_unwind(AssertUnwindSafe(|| (verifier.verify)(context))) {
            Ok(answer) => answer,
            Err(panic) => {
                if let Some(ssl) = session(context) {
                    keep_panic(ssl, panic);
                }
                Err(X509VerifyResult::APPLICATION_VERIFICATION)
            }
        },
    );
    match answer {
        Ok(()) => 1,
        Err(refusal) => {
            context.set_error(if refusal == X509VerifyResult::OK {
                X509VerifyResult::APPLICATION_VERIFICATION
            } else {
                refusal
            });
            0
        }
    }
}

/// The session whose handshake the store context `context` verifies for:
/// the one libssl put in the context's extra data before it called the
/// verification, `None` where there is none.
fn session(context: &mut X509StoreContextRef) -> Option<&mut SslRef> {
    let ssl = context
        .ex_data(X509StoreContext::ssl_index().ok()?)?
        .as_ptr();
    // SAFETY: OS-3, OS-8: the session whose handshake is under way, live
    // through it; libssl does nothing else with it while the callback
    // runs, and the shared borrow it was read through has ended: it is
    // borrowed mutably with the context, as the context's own.
    Some(unsafe { SslRef::from_ptr_mut(ssl) })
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

/// The panic a callback of a session raised -- its verification of the
/// peer in place of OpenSSL's, its choice of a protocol, its reading of a
/// client's hello -- kept in the session until the call into OpenSSL
/// returns and resumes it (OS-8).
pub(super) type CallbackPanic = Mutex<Option<Box<dyn Any + Send>>>;

/// Keeps `panic`, which a callback of `ssl` raised and caught before it
/// reached OpenSSL, in the session, for the caller of the call into
/// OpenSSL to resume ([`take_panic`]). Not kept (out of memory), it is
/// dropped: the callback still answered its refusal, so the handshake
/// still ends refused.
pub(super) fn keep_panic(ssl: &mut SslRef, panic: Box<dyn Any + Send>) {
    let kept: CallbackPanic = Mutex::new(Some(panic));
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
    // SAFETY: OS-6: OpenSSL's place for the answer, valid for writes
    // through the call; the entry lies within the client's list, which
    // OpenSSL copies before it frees the list.
    unsafe { *out = entry.as_ptr() };
    // SAFETY: OS-6: OpenSSL's place for the answer's length, valid for
    // writes through the call.
    unsafe { *out_length = length };
    ffi::SSL_TLSEXT_ERR_OK
}

/// The closure a server's reading of a client's hello calls: handed the
/// session, before the server reads the hello's version, groups and
/// shares, it sets what the session agrees for that client
/// ([`SslRef::client_hello_server_name`], [`SslRef::set_groups_list`]), or
/// answers why the handshake ends.
type Greet = dyn Fn(&mut SslRef) -> Result<(), ErrorStack> + Send + Sync;

/// A context's reading of a client's hello: the closure.
pub(super) struct Greeter {
    /// The closure.
    greet: Box<Greet>,
}

impl Greeter {
    /// The reading by `greet`.
    pub(super) fn new(
        greet: impl Fn(&mut SslRef) -> Result<(), ErrorStack> + Send + Sync + 'static,
    ) -> Greeter {
        Greeter {
            greet: Box::new(greet),
        }
    }
}

/// The client hello callback of a context (`SSL_client_hello_cb_fn`):
/// `SSL_CLIENT_HELLO_SUCCESS` where the kept closure answered; else
/// `SSL_CLIENT_HELLO_ERROR` with the alert `internal_error` -- where the
/// context keeps no closure, where the closure failed, and where it
/// panicked, its panic kept in the session.
pub(super) extern "C" fn client_hello(
    ssl: *mut ffi::SSL,
    alert: *mut c_int,
    argument: *mut c_void,
) -> c_int {
    let refused = || {
        // SAFETY: OS-6: OpenSSL's place for the alert, valid for a write
        // through the call, or null, which is left alone.
        if let Some(alert) = unsafe { alert.as_mut() } {
            *alert = ffi::SSL_AD_INTERNAL_ERROR;
        }
        ffi::SSL_CLIENT_HELLO_ERROR
    };
    // SAFETY: OS-8: the argument is null or the greeter the context's extra
    // data keeps for as long as the context lives, which is through every
    // handshake of its sessions.
    let Some(greeter) = (unsafe { argument.cast::<Greeter>().as_ref() }) else {
        return refused();
    };
    // SAFETY: OS-3, OS-8: OpenSSL calls the callback with the live session
    // whose handshake is under way, which nothing else uses while it runs.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };
    match catch_unwind(AssertUnwindSafe(|| (greeter.greet)(ssl))) {
        Ok(Ok(())) => ffi::SSL_CLIENT_HELLO_SUCCESS,
        Ok(Err(_)) => refused(),
        Err(panic) => {
            keep_panic(ssl, panic);
            refused()
        }
    }
}

/// The host name a client's hello asks for, read from the body of its
/// `server_name` extension (RFC 6066 section 3): the list's first entry of
/// the type `host_name`, where it is ASCII alone and not empty; none where
/// the list is cut short, runs beyond its length, or holds none.
pub(super) fn server_name(extension: &[u8]) -> Option<&str> {
    let (length, mut list) = extension.split_first_chunk::<2>()?;
    if usize::from(u16::from_be_bytes(*length)) != list.len() {
        return None;
    }
    while let Some((&kind, rest)) = list.split_first() {
        let (length, rest) = rest.split_first_chunk::<2>()?;
        let (name, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
        if c_int::from(kind) == ffi::TLSEXT_NAMETYPE_host_name {
            return std::str::from_utf8(name)
                .ok()
                .filter(|name| !name.is_empty() && name.is_ascii());
        }
        list = rest;
    }
    None
}

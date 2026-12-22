// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The function OpenSSL calls to verify a certificate of a session's peer,
//! which calls the Rust closure the session keeps for it.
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

use libc::c_int;

use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::ssl::{SslRef, verify_callback_index};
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

/// The panic the verification of `ssl` raised, taken, if it raised one.
pub(super) fn take_panic(ssl: &SslRef) -> Option<Box<dyn Any + Send>> {
    kept(ssl)?.take_panic()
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

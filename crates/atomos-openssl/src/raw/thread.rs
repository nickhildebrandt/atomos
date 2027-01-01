// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! OpenSSL's thread pool: `OSSL_set_max_threads()` of `<openssl/thread.h>`,
//! OpenSSL 3.2 and later (`CRYPTO_THREAD_run_once(3)`, which documents it).
//!
//! OpenSSL runs a computation whose parts are independent on threads of its
//! own only where a program has allowed it some, in the library context
//! the computation runs in; it allows none by default, and never starts one
//! of its own accord. In OpenSSL 3.5 the one such computation is Argon2's
//! lanes (`EVP_KDF-ARGON2(7)`, its `threads` parameter;
//! `providers/implementations/kdfs/argon2.c`), which a derivation asks a
//! number of threads for up front and is refused if fewer are free
//! (`kdf::argon2id`).
//!
//! atomos's own, not taken from rust-openssl, whose binding offers the call
//! only through `openssl-sys`, as `unsafe` code.

use core::ffi::c_int;

use crate::raw::sys as ffi;

atomos_error::error! {
    /// OpenSSL built without its thread pool -- configured `no-thread-pool`,
    /// `no-default-thread-pool` or `no-threads` -- whose
    /// `OSSL_set_max_threads` refuses every limit and queues no error
    /// (`crypto/thread/api.c`): every computation runs on the thread that asks
    /// for it, and one that asks for more is refused.
    #[error("OpenSSL was built without its thread pool")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unthreaded;
}

/// `OSSL_set_max_threads()` (`openssl/thread.h`): lifts the limit of the
/// default library context's thread pool to the widest OpenSSL counts
/// (`u64::MAX`): every thread a computation asks for is allowed, so that no
/// computation is refused or kept waiting for one that runs beside it. A limit, never a target: a thread is started only
/// for a computation that asks for one, and ends with it; what bounds them
/// is each computation's own count (Argon2's lanes). The one form offered:
/// a lower limit, set process-wide, would refuse the computations of every
/// other part of the process that asks for more, or let two that started
/// together wait for each other without end (`kdf::argon2id`).
///
/// # Errors
///
/// [`Unthreaded`], where the library has no thread pool.
#[doc(alias = "OSSL_set_max_threads")]
pub fn lift_limit() -> Result<(), Unthreaded> {
    set_max_threads(u64::MAX)
}

/// `OSSL_set_max_threads()` (`openssl/thread.h`, OpenSSL 3.2 and later;
/// `CRYPTO_THREAD_run_once(3)`) for the default library context: how many
/// threads OpenSSL may run at once for the computations it divides among
/// threads. Zero allows none, as before any limit is set. Lower limits
/// than [`lift_limit`]'s are the tests' alone, each in a process of its
/// own.
pub(crate) fn set_max_threads(limit: u64) -> Result<(), Unthreaded> {
    crate::init();
    // SAFETY: OS-2: initialised above; the null library context asks for
    // the default one, which OpenSSL keeps for the whole process. The call
    // stores the limit under the pool's own lock, which any thread may take
    // at any time (crypto/thread/api.c).
    answered(unsafe { ffi::OSSL_set_max_threads(std::ptr::null_mut(), limit) })
}

/// What `OSSL_set_max_threads` answered: one where the limit is set, zero
/// where the library has no pool to set it on. Zero has no other cause
/// once OpenSSL is initialised: a library context makes its pool's state
/// as it is made, and is not made without it (`crypto/context.c`,
/// `context_init`), so a pool missing now is missing for the process.
fn answered(set: c_int) -> Result<(), Unthreaded> {
    if set == 1 { Ok(()) } else { Err(Unthreaded) }
}

#[cfg(test)]
mod tests {
    use super::{Unthreaded, answered, lift_limit};
    use crate::raw::sys as ffi;

    /// The limit the default library context's pool holds, as
    /// `OSSL_get_max_threads` reports it.
    fn max_threads() -> u64 {
        // SAFETY: OS-2: the test lifted the limit through `lift_limit`
        // first, which initialised OpenSSL; the null library context asks
        // for the default one, which lives for the process.
        unsafe { ffi::OSSL_get_max_threads(std::ptr::null_mut()) }
    }

    /// Verifies: REQ-CRYPTO-265. Technique: partition. Oracle: specification.
    ///
    /// The library linked has its pool, and a limit lifted is the widest
    /// it counts: the one limit any test of this process sets, so that no
    /// test that derives on threads meets a lower one (a lower limit is set
    /// only in a process of its own, `kdf`'s tests).
    #[test]
    fn a_limit_lifted_is_the_widest_the_pool_reports() {
        lift_limit().expect("OpenSSL's thread pool");
        assert_eq!(max_threads(), u64::MAX);
    }

    /// Verifies: REQ-CRYPTO-265. Technique: partition. Oracle: specification.
    ///
    /// `CRYPTO_THREAD_run_once(3)`'s two answers: one sets the limit, zero is
    /// a library without a pool, said as such.
    #[test]
    fn one_is_a_limit_set_and_zero_a_library_without_a_pool() {
        assert_eq!(answered(1), Ok(()));
        assert_eq!(answered(0), Err(Unthreaded));
        assert_eq!(
            Unthreaded.to_string(),
            "OpenSSL was built without its thread pool"
        );
    }
}

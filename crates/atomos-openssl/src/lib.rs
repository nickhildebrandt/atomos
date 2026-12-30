// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! OpenSSL 3.5, the LTS series, behind a safe interface: rust-openssl adopted
//! (the owner's decision of 2026-12-22).
//!
//! The crate is rust-openssl's `openssl` crate taken in, its paths kept --
//! [`x509::X509`], [`pkey::PKey`], [`ssl::SslConnector`],
//! [`error::ErrorStack`] -- and trimmed: to OpenSSL 3.5 and newer alone
//! (none of the libraries forked from it, no branch for an older OpenSSL),
//! and to what atomos calls. In place of `openssl-sys` it declares OpenSSL's C
//! interface itself, generated once by bindgen from OpenSSL 3.5's headers,
//! and links libssl and libcrypto dynamically (CONTRIBUTING §3): today
//! Debian 13's, after the exit from Debian (the owner, 2026-12-23 02:06)
//! atomos's own build of the official release; the crate itself compiles
//! no C.
//!
//! It is the one place of atomos where `unsafe` code calls OpenSSL: every
//! such line is in its `raw` module, and only `atomos-cryptography` depends
//! on the crate.
//!
//! Each public function opens its documentation with the C functions of
//! OpenSSL 3.5 it calls and the header that declares them --
//! `` `EVP_DigestInit_ex()` (`openssl/evp.h`) `` -- and carries each one's
//! name as an alias where its own differs, so that a search of these pages
//! for the C name finds it (CONTRIBUTING §3, "A binding names what it
//! binds"). The references resolve in OpenSSL 3.5's manual, section 3
//! (`man 3 EVP_DigestInit_ex`), and in the headers of Debian 13's
//! libssl-dev the binding is generated from (`bindings.h`).

#![deny(unsafe_code)]

mod raw;

use core::ffi::c_int;

use crate::error::ErrorStack;
use raw::{bio, ossl_param, util};

pub use raw::init;
pub use raw::{
    asn1, base64, bn, cipher, cipher_ctx, derive, ec, ecdsa, error, ex_data, hash, kdf, md, memcmp,
    nid, pdf, pem, pkcs5, pkey, pkey_ctx, quic, rand, rsa, secret_service, sha, sign, ssl, stack,
    string, symm, thread, tpm_credential, x509,
};

/// The C type OpenSSL counts a buffer's length in, where a call takes one
/// as an `int`.
type LenType = c_int;

/// A pointer OpenSSL returned, or the error it queued if that is null: the
/// null check of precondition OS-4, which every constructor passes its
/// pointer through before an owner wraps it.
#[inline]
fn cvt_p<T>(r: *mut T) -> Result<*mut T, ErrorStack> {
    if r.is_null() {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

/// OpenSSL's answer of success (above zero), or the error it queued.
#[inline]
fn cvt(r: c_int) -> Result<c_int, ErrorStack> {
    if r <= 0 {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

/// OpenSSL's answer where zero is a result and only a negative number an
/// error.
#[inline]
fn cvt_n(r: c_int) -> Result<c_int, ErrorStack> {
    if r < 0 { Err(ErrorStack::get()) } else { Ok(r) }
}

#[cfg(test)]
mod tests {
    use super::{cvt, cvt_n, cvt_p};

    /// Verifies: OS-4. Technique: partition. Oracle: specification.
    ///
    /// A pointer OpenSSL answers is checked for null before anything wraps
    /// it: null is OpenSSL's error, any other pointer is passed on.
    #[test]
    fn a_null_pointer_is_refused_and_any_other_passed_on() {
        let mut object = 0_u8;
        let pointer = std::ptr::from_mut(&mut object);
        assert_eq!(cvt_p(pointer).ok(), Some(pointer));
        assert!(cvt_p(std::ptr::null_mut::<u8>()).is_err());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn an_answer_above_zero_is_success_and_zero_or_below_an_error() {
        assert_eq!(cvt(1).ok(), Some(1));
        assert_eq!(cvt(64).ok(), Some(64));
        assert!(cvt(0).is_err());
        assert!(cvt(-1).is_err());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_of_zero_is_a_result_and_only_a_negative_answer_an_error() {
        assert_eq!(cvt_n(0).ok(), Some(0));
        assert_eq!(cvt_n(3).ok(), Some(3));
        assert!(cvt_n(-1).is_err());
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    ///
    /// The binding says in its manifest that it does cryptography: the
    /// category the contract stage's cryptography audit knows a crate by
    /// (decision 0261), so that the audit holds every edge into it to
    /// atomos-cryptography's alone.
    #[test]
    fn the_manifest_says_the_binding_does_cryptography() {
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest
                .lines()
                .any(|line| line == "categories = [\"cryptography\"]"),
            "{manifest}"
        );
    }
}

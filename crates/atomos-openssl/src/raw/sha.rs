// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The SHA family of FIPS 180-4 through OpenSSL's direct functions: the
//! digest of bytes in one call, and SHA-256 taken in parts.
//!
//! ```
//! use atomos_openssl::sha::{Sha256, sha256};
//!
//! let mut parts = Sha256::new();
//! parts.update(b"Hello, ");
//! parts.update(b"world");
//! assert_eq!(parts.finish(), sha256(b"Hello, world"));
//! ```

use std::fmt;
use std::mem::MaybeUninit;

use crate::raw::sys as ffi;

/// The SHA-1 digest of `data` (`SHA1`): for the formats that name it, such
/// as an OpenPGP v4 key's fingerprint; never a new signature's digest.
#[inline]
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut digest = MaybeUninit::<[u8; 20]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 20
    // bytes of a SHA-1 digest, which `digest` holds, all of them.
    unsafe { ffi::SHA1(data.as_ptr(), data.len(), digest.as_mut_ptr().cast()) };
    // SAFETY: OS-6: the call above wrote every byte of `digest`.
    unsafe { digest.assume_init() }
}

/// The SHA-224 digest of `data` (`SHA224`).
#[inline]
#[must_use]
pub fn sha224(data: &[u8]) -> [u8; 28] {
    let mut digest = MaybeUninit::<[u8; 28]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 28
    // bytes of a SHA-224 digest, which `digest` holds, all of them.
    unsafe { ffi::SHA224(data.as_ptr(), data.len(), digest.as_mut_ptr().cast()) };
    // SAFETY: OS-6: the call above wrote every byte of `digest`.
    unsafe { digest.assume_init() }
}

/// The SHA-256 digest of `data` (`SHA256`).
#[inline]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut digest = MaybeUninit::<[u8; 32]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 32
    // bytes of a SHA-256 digest, which `digest` holds, all of them.
    unsafe { ffi::SHA256(data.as_ptr(), data.len(), digest.as_mut_ptr().cast()) };
    // SAFETY: OS-6: the call above wrote every byte of `digest`.
    unsafe { digest.assume_init() }
}

/// The SHA-384 digest of `data` (`SHA384`).
#[inline]
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut digest = MaybeUninit::<[u8; 48]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 48
    // bytes of a SHA-384 digest, which `digest` holds, all of them.
    unsafe { ffi::SHA384(data.as_ptr(), data.len(), digest.as_mut_ptr().cast()) };
    // SAFETY: OS-6: the call above wrote every byte of `digest`.
    unsafe { digest.assume_init() }
}

/// The SHA-512 digest of `data` (`SHA512`).
#[inline]
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut digest = MaybeUninit::<[u8; 64]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 64
    // bytes of a SHA-512 digest, which `digest` holds, all of them.
    unsafe { ffi::SHA512(data.as_ptr(), data.len(), digest.as_mut_ptr().cast()) };
    // SAFETY: OS-6: the call above wrote every byte of `digest`.
    unsafe { digest.assume_init() }
}

/// A SHA-256 digest taken in parts (`SHA256_Init`, `SHA256_Update`,
/// `SHA256_Final`); a clone continues from where it was cloned.
#[derive(Clone)]
pub struct Sha256(ffi::SHA256_CTX);

impl Default for Sha256 {
    #[inline]
    fn default() -> Sha256 {
        Sha256::new()
    }
}

impl fmt::Debug for Sha256 {
    /// By its name alone: its state is of what it was given.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Sha256")
    }
}

impl Sha256 {
    /// A digest of nothing yet.
    #[inline]
    #[must_use]
    pub fn new() -> Sha256 {
        let mut state = MaybeUninit::uninit();
        // SAFETY: OS-6: `SHA256_Init` writes the whole state, a
        // `SHA256_CTX`, which `state` is room for.
        unsafe { ffi::SHA256_Init(state.as_mut_ptr()) };
        // SAFETY: OS-6: the call above wrote the whole state.
        Sha256(unsafe { state.assume_init() })
    }

    /// Takes `data` in, after what was taken before.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        // SAFETY: OS-3: the state is this value's, borrowed mutably. OS-6:
        // OpenSSL reads `data` as its length.
        unsafe {
            ffi::SHA256_Update(&raw mut self.0, data.as_ptr().cast(), data.len());
        }
    }

    /// The digest of everything taken in.
    #[inline]
    #[must_use]
    pub fn finish(mut self) -> [u8; 32] {
        let mut digest = MaybeUninit::<[u8; 32]>::uninit();
        // SAFETY: OS-3: the state is this value's, owned. OS-6: OpenSSL
        // writes the 32 bytes of a SHA-256 digest, which `digest` holds, all
        // of them.
        unsafe { ffi::SHA256_Final(digest.as_mut_ptr().cast(), &raw mut self.0) };
        // SAFETY: OS-6: the call above wrote every byte of `digest`.
        unsafe { digest.assume_init() }
    }
}

#[cfg(test)]
mod tests {
    use super::{Sha256, sha1, sha224, sha256, sha384, sha512};

    // FIPS 180-4's examples: the digests of "abc".

    #[test]
    fn sha1_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn sha224_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    #[test]
    fn sha256_of_abc_is_fips_180_s_digest_at_once_and_in_parts() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(hex::encode(sha256(b"abc")), expected);
        let mut parts = Sha256::default();
        parts.update(b"a");
        parts.update(b"bc");
        assert_eq!(hex::encode(parts.finish()), expected);
        assert_eq!(format!("{:?}", Sha256::new()), "Sha256");
    }

    #[test]
    fn sha384_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn sha512_of_abc_is_fips_180_s_digest() {
        assert_eq!(
            hex::encode(sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn a_clone_continues_from_where_it_was_cloned() {
        let mut parts = Sha256::new();
        parts.update(b"a");
        let mut clone = parts.clone();
        clone.update(b"bc");
        assert_eq!(clone.finish(), sha256(b"abc"));
        assert_eq!(parts.finish(), sha256(b"a"));
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The SHA family of FIPS 180-4: the digest of bytes in one call, through
//! OpenSSL's direct functions, and SHA-256 taken in parts, through its
//! digest context (`EVP_MD_CTX`) -- never the `SHA256_CTX` functions
//! OpenSSL 3.0 deprecated.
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
use std::ptr;
use std::sync::OnceLock;

use crate::raw::foreign::{ForeignType, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;

/// The SHA-1 digest of `data` (`SHA1`): for the formats that name it, such
/// as an OpenPGP v4 key's fingerprint; never a new signature's digest.
#[inline]
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut digest = MaybeUninit::<[u8; 20]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 20
    // bytes of a SHA-1 digest, which `digest` holds, all of them.
    unsafe {
        ffi::SHA1(data.as_ptr(), data.len(), digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

/// The SHA-224 digest of `data` (`SHA224`).
#[inline]
#[must_use]
pub fn sha224(data: &[u8]) -> [u8; 28] {
    let mut digest = MaybeUninit::<[u8; 28]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 28
    // bytes of a SHA-224 digest, which `digest` holds, all of them.
    unsafe {
        ffi::SHA224(data.as_ptr(), data.len(), digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

/// The SHA-256 digest of `data` (`SHA256`).
#[inline]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut digest = MaybeUninit::<[u8; 32]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 32
    // bytes of a SHA-256 digest, which `digest` holds, all of them.
    unsafe {
        ffi::SHA256(data.as_ptr(), data.len(), digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

/// The SHA-384 digest of `data` (`SHA384`).
#[inline]
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut digest = MaybeUninit::<[u8; 48]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 48
    // bytes of a SHA-384 digest, which `digest` holds, all of them.
    unsafe {
        ffi::SHA384(data.as_ptr(), data.len(), digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

/// The SHA-512 digest of `data` (`SHA512`).
#[inline]
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut digest = MaybeUninit::<[u8; 64]>::uninit();
    // SAFETY: OS-6: OpenSSL reads `data` as its length and writes the 64
    // bytes of a SHA-512 digest, which `digest` holds, all of them.
    unsafe {
        ffi::SHA512(data.as_ptr(), data.len(), digest.as_mut_ptr().cast());
        digest.assume_init()
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_MD_CTX;
    fn drop = ffi::EVP_MD_CTX_free;

    /// A digest context, owned: the state of a digest taken in parts.
    pub(crate) struct MdCtx;
    /// A digest context, borrowed.
    pub(crate) struct MdCtxRef;
}

/// The message of a failure the SHA-256 of OpenSSL's default provider can
/// only meet when memory runs out: its update and its end cannot fail
/// otherwise (FIPS 180-4 takes any input), and its start fails only where
/// it cannot allocate its state.
const OUT_OF_MEMORY: &str = "OpenSSL could not allocate a SHA-256 state: out of memory";

/// The message where OpenSSL has no SHA-256 to fetch: a library whose
/// configuration loads no provider of it, which no atomos system is.
const NO_SHA_256: &str = "OpenSSL offers no SHA-256: no provider of it is loaded";

/// A digest fetched once and kept for the rest of the program.
struct Fetched(*mut ffi::EVP_MD);

// SAFETY: OS-9: a fetched `EVP_MD` is never changed after the fetch, and
// OpenSSL lets any thread use it, several at once (openssl-threads(7)).
unsafe impl Send for Fetched {}
// SAFETY: OS-9: as for `Send`.
unsafe impl Sync for Fetched {}

/// OpenSSL's SHA-256, fetched once for the program (`EVP_MD_fetch`, the
/// name `SHA2-256`) and never freed: a start with it skips the lookup in
/// OpenSSL's store of algorithms that a start with `EVP_sha256` makes
/// every time, which OpenSSL 3's migration guide names as the cost of an
/// implicit fetch.
///
/// # Panics
///
/// Where OpenSSL has no SHA-256.
fn sha_256() -> *mut ffi::EVP_MD {
    static FETCHED: OnceLock<Fetched> = OnceLock::new();
    FETCHED
        .get_or_init(|| {
            crate::init();
            let name = c"SHA2-256".as_ptr();
            // SAFETY: OS-2: initialised above. OS-7: the name is a C string
            // literal; the null library context and properties ask for the
            // default's. OS-4: the answer is checked for null below and kept
            // for the program, its one reference never handed back.
            let digest = unsafe { ffi::EVP_MD_fetch(ptr::null_mut(), name, ptr::null()) };
            assert!(!digest.is_null(), "{NO_SHA_256}");
            Fetched(digest)
        })
        .0
}

/// A context made anew (`EVP_MD_CTX_new`).
///
/// # Panics
///
/// Where OpenSSL cannot allocate it.
fn context() -> MdCtx {
    crate::init();
    // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
    // null before it is owned, and `new` hands its one reference over.
    let made = unsafe { ffi::EVP_MD_CTX_new() };
    assert!(!made.is_null(), "{OUT_OF_MEMORY}");
    // SAFETY: OS-4, OS-5: the context's one reference, owned once.
    unsafe { MdCtx::from_ptr(made) }
}

/// A SHA-256 digest taken in parts (`EVP_DigestInit_ex`,
/// `EVP_DigestUpdate`, `EVP_DigestFinal_ex` over SHA-256 fetched once); a
/// clone continues from where it was cloned (`EVP_MD_CTX_copy_ex`).
///
/// Its functions answer no error: SHA-256 takes any input, and what can
/// fail is the allocation of its state, which panics, as an allocation of
/// Rust's own aborts, and a library that offers no SHA-256 at all, which
/// panics as a broken installation.
pub struct Sha256(MdCtx);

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

impl Clone for Sha256 {
    /// A digest that continues from where this one is.
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate the copy's state.
    fn clone(&self) -> Sha256 {
        let copy = context();
        // SAFETY: OS-3: both contexts are live for the call, the copy ours
        // alone; OpenSSL copies the state into it.
        let copied = unsafe { ffi::EVP_MD_CTX_copy_ex(copy.as_ptr(), self.0.as_ptr()) };
        assert_eq!(copied, 1, "{OUT_OF_MEMORY}");
        Sha256(copy)
    }
}

impl Sha256 {
    /// A digest of nothing yet.
    ///
    /// # Panics
    ///
    /// Where OpenSSL cannot allocate its state, or offers no SHA-256.
    #[inline]
    #[must_use]
    pub fn new() -> Sha256 {
        let digest = sha_256();
        let state = context();
        // SAFETY: OS-3: the fetched digest lives as long as the program; the
        // context is live and ours; a null engine is OpenSSL 3's only one.
        let started = unsafe { ffi::EVP_DigestInit_ex(state.as_ptr(), digest, ptr::null_mut()) };
        assert_eq!(started, 1, "{OUT_OF_MEMORY}");
        Sha256(state)
    }

    /// Takes `data` in, after what was taken before.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Sha256::new`] started: OpenSSL's answer is
    /// held to its success all the same, so that a broken library cannot
    /// leave a digest of nothing behind.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let (bytes, length) = (data.as_ptr().cast(), data.len());
        // SAFETY: OS-3: the context is this value's, borrowed mutably. OS-6:
        // OpenSSL reads `data` as its length.
        let taken = unsafe { ffi::EVP_DigestUpdate(self.0.as_ptr(), bytes, length) };
        // SHA-256's update takes any input: an answer of 0 would be a
        // context that was never started, which `new` rules out.
        assert_eq!(taken, 1, "a started SHA-256 takes any input");
    }

    /// The digest of everything taken in.
    ///
    /// # Panics
    ///
    /// Never for a digest [`Sha256::new`] started, as for
    /// [`Sha256::update`].
    #[inline]
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        let mut digest = [0_u8; 32];
        let mut length = 0;
        // SAFETY: OS-3: the context is this value's, owned. OS-6: OpenSSL
        // writes the 32 bytes of a SHA-256 digest, which `digest` holds,
        // and says how many in `length`.
        let ended = unsafe {
            ffi::EVP_DigestFinal_ex(self.0.as_ptr(), digest.as_mut_ptr(), &raw mut length)
        };
        assert_eq!(
            (ended, length),
            (1, 32),
            "a started SHA-256 ends in 32 bytes"
        );
        digest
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

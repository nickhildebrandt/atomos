// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Message digests of OpenSSL's digest interface (`EVP_MD`): the algorithm
//! as a value, the digest of bytes in one call, and a digest fed piece by
//! piece ([`Hasher`]) for bytes that are never in memory at once.
//!
//! ```
//! use atomos_openssl::hash::{MessageDigest, hash};
//!
//! let digest = hash(MessageDigest::sha256(), b"abc").expect("a digest");
//! assert_eq!(
//!     atomos_hexadecimal::encode(&*digest),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//! ```

use std::ffi::{c_int, c_uint};
use std::ops::Deref;
use std::{fmt, ptr};

use crate::error::ErrorStack;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// The most bytes a digest of OpenSSL's has (`EVP_MAX_MD_SIZE`).
const MAXIMUM: usize = ffi::EVP_MAX_MD_SIZE as usize;

/// A digest algorithm: one of OpenSSL's static `EVP_MD` objects, which live
/// as long as the program and are never changed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MessageDigest(*const ffi::EVP_MD);

// SAFETY: OS-9: the object is one of OpenSSL's static `EVP_MD`s, never
// changed, which any thread may read, and several at once.
unsafe impl Send for MessageDigest {}
// SAFETY: OS-9: as for `Send`: a static object only ever read.
unsafe impl Sync for MessageDigest {}

impl MessageDigest {
    /// No digest (`EVP_md_null`): what a signature over the message itself
    /// names, Ed25519's (RFC 8410).
    #[must_use]
    pub fn null() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_md_null() })
    }

    /// MD5 (`EVP_md5`), for the formats that name it, such as dpkg's
    /// `md5sums` and CHAP; never a signature's digest.
    #[must_use]
    pub fn md5() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_md5() })
    }

    /// SHA-1 (`EVP_sha1`), for the formats that name it, such as an
    /// OpenPGP v4 key's fingerprint; never a new signature's digest.
    #[must_use]
    pub fn sha1() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha1() })
    }

    /// SHA-224 (`EVP_sha224`).
    #[must_use]
    pub fn sha224() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha224() })
    }

    /// SHA-256 (`EVP_sha256`).
    #[must_use]
    pub fn sha256() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha256() })
    }

    /// SHA-384 (`EVP_sha384`).
    #[must_use]
    pub fn sha384() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha384() })
    }

    /// SHA-512 (`EVP_sha512`).
    #[must_use]
    pub fn sha512() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha512() })
    }

    /// The object, for a call that takes the algorithm.
    #[must_use]
    pub fn as_ptr(self) -> *const ffi::EVP_MD {
        self.0
    }

    /// The length of the algorithm's digest in bytes (`EVP_MD_get_size`).
    #[must_use]
    pub fn size(self) -> usize {
        // SAFETY: OS-3: the object is static, live for the program.
        let size = unsafe { ffi::EVP_MD_size(self.0) };
        // A digest's size is never negative; were it, it is none.
        usize::try_from(size).unwrap_or(0)
    }

    /// OpenSSL's number of the algorithm (`EVP_MD_get_type`).
    fn number(self) -> c_int {
        // SAFETY: OS-3: the object is static, live for the program.
        unsafe { ffi::EVP_MD_type(self.0) }
    }
}

impl fmt::Debug for MessageDigest {
    /// By OpenSSL's number of the algorithm.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("MessageDigest")
            .field(&self.number())
            .finish()
    }
}

/// A digest's bytes, held inline up to the longest digest OpenSSL has; it
/// dereferences to the digest's own length of them.
#[derive(Clone, Copy)]
pub struct DigestBytes {
    /// Room for the longest digest; the digest is its first `length`
    /// bytes.
    bytes: [u8; MAXIMUM],
    /// The digest's length, never above `MAXIMUM`.
    length: usize,
}

impl DigestBytes {
    /// The digest a call of OpenSSL's writes: `write` is handed room for
    /// the longest digest and the place of its length, set to that room's
    /// size, and answers whether OpenSSL wrote it (OS-6: OpenSSL writes at
    /// most `EVP_MAX_MD_SIZE` bytes and says how many).
    ///
    /// # Errors
    ///
    /// What `write` answers.
    pub(crate) fn written(
        write: impl FnOnce(*mut u8, *mut c_uint) -> Result<c_int, ErrorStack>,
    ) -> Result<DigestBytes, ErrorStack> {
        let mut digest = DigestBytes {
            bytes: [0; MAXIMUM],
            length: 0,
        };
        let mut length = c_uint::try_from(MAXIMUM).unwrap_or(0);
        write(digest.bytes.as_mut_ptr(), &raw mut length)?;
        // OpenSSL writes no more than the room; were it to say so, the
        // length is held to the room, and the digest to what it holds.
        digest.length = usize::try_from(length).map_or(MAXIMUM, |length| length.min(MAXIMUM));
        Ok(digest)
    }
}

impl Deref for DigestBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl fmt::Debug for DigestBytes {
    /// As the digest's bytes.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, formatter)
    }
}

/// The digest of `data` under `algorithm`, in one call (`EVP_Digest`).
///
/// # Errors
///
/// OpenSSL's error stack where it cannot compute the digest.
pub fn hash(algorithm: MessageDigest, data: &[u8]) -> Result<DigestBytes, ErrorStack> {
    ffi::init();
    DigestBytes::written(|buffer, length| {
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `data` as
        // its length, and writes the digest into the room `written` hands
        // over, `EVP_MAX_MD_SIZE` bytes, the most any digest has, saying how
        // many in `length`. OS-3: the algorithm is a static object.
        cvt(unsafe {
            ffi::EVP_Digest(
                data.as_ptr().cast(),
                data.len(),
                buffer,
                length,
                algorithm.as_ptr(),
                ptr::null_mut(),
            )
        })
    })
}

/// A digest fed piece by piece (`EVP_MD_CTX`): the bytes of a stream as
/// they come, which no call of [`hash`] could hold at once.
pub struct Hasher {
    /// The digest context, owned: made by [`Hasher::new`], freed on drop.
    context: *mut ffi::EVP_MD_CTX,
}

// SAFETY: OS-9: OpenSSL's digest contexts may be used from any thread, and
// this one is changed through `&mut self` or by value alone.
unsafe impl Send for Hasher {}

impl Drop for Hasher {
    fn drop(&mut self) {
        // SAFETY: OS-5: the hasher owns the context and frees it once, here.
        unsafe { ffi::EVP_MD_CTX_free(self.context) };
    }
}

impl fmt::Debug for Hasher {
    /// The type's name alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Hasher").finish_non_exhaustive()
    }
}

impl Hasher {
    /// A digest of nothing yet under `algorithm` (`EVP_MD_CTX_new`,
    /// `EVP_DigestInit_ex`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it makes no context, or will not
    /// compute the algorithm -- MD5 under a configuration that forbids it.
    pub fn new(algorithm: MessageDigest) -> Result<Hasher, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference to the hasher at once,
        // which frees it on every way out (OS-5).
        let context = cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let hasher = Hasher { context };
        // SAFETY: OS-3: the context is live, made above; the algorithm is a
        // static object; a null engine asks for the default.
        cvt(unsafe {
            ffi::EVP_DigestInit_ex(hasher.context, algorithm.as_ptr(), ptr::null_mut())
        })?;
        Ok(hasher)
    }

    /// `data` fed in, after what was before (`EVP_DigestUpdate`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it refuses the bytes.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: OpenSSL reads `data.len()` bytes, the slice's own length.
        cvt(unsafe { ffi::EVP_DigestUpdate(self.context, data.as_ptr().cast(), data.len()) })?;
        Ok(())
    }

    /// The digest of everything fed in (`EVP_DigestFinal_ex`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it cannot finish the digest.
    pub fn finish(self) -> Result<DigestBytes, ErrorStack> {
        DigestBytes::written(|buffer, length| {
            // SAFETY: OS-3: the context is live, owned by `self`. OS-6:
            // OpenSSL writes the digest into the room `written` hands over,
            // `EVP_MAX_MD_SIZE` bytes, the most any digest has, saying how
            // many in `length`.
            cvt(unsafe { ffi::EVP_DigestFinal_ex(self.context, buffer, length) })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_uint;

    use super::{DigestBytes, Hasher, MAXIMUM, MessageDigest, hash};
    use crate::error::ErrorStack;

    /// The digest of `data`, a hexadecimal text, under `algorithm`, in
    /// hexadecimal.
    fn digest(algorithm: MessageDigest, data: &str) -> String {
        let data = atomos_hexadecimal::decode_either_case::<Vec<u8>>(data).expect("hexadecimal");
        atomos_hexadecimal::encode(&*hash(algorithm, &data).expect("a digest"))
    }

    #[test]
    fn md5_answers_the_nsrl_known_answers() {
        // The NIST NSRL test vectors.
        for (data, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("7F", "83acb6e67e50e31db6ed341dd2de1595"),
            ("EC9C", "0b07f0d4ca797d8ac58874f887cb0b68"),
            ("FEE57A", "e0d583171eb06d56198fc0ef22173907"),
            ("42F497E0", "7c430f178aefdf1487fee7144e9641e2"),
            ("C53B777F1C", "75ef141d64cb37ec423da2d9d440c925"),
            (
                "AAED18DBE8938C19ED734A8D",
                "6f80fb775f27e0a4ce5c2f42fc72c5f1",
            ),
        ] {
            assert_eq!(digest(MessageDigest::md5(), data), expected, "{data}");
        }
        assert_eq!(MessageDigest::md5().size(), 16);
    }

    #[test]
    fn the_sha_family_answers_fips_180_s_known_answers_for_abc() {
        // FIPS 180-4's examples, the message "abc".
        for (algorithm, size, expected) in [
            (
                MessageDigest::sha1(),
                20,
                "a9993e364706816aba3e25717850c26c9cd0d89d",
            ),
            (
                MessageDigest::sha224(),
                28,
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                MessageDigest::sha256(),
                32,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                MessageDigest::sha384(),
                48,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                MessageDigest::sha512(),
                64,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ] {
            assert_eq!(digest(algorithm, "616263"), expected, "{algorithm:?}");
            assert_eq!(algorithm.size(), size, "{algorithm:?}");
        }
    }

    #[test]
    fn no_digest_is_of_no_bytes() {
        assert_eq!(MessageDigest::null().size(), 0);
        assert!(
            hash(MessageDigest::null(), b"anything")
                .expect("no digest")
                .is_empty()
        );
    }

    #[test]
    fn algorithms_are_told_apart_and_said_by_their_number() {
        assert_eq!(MessageDigest::sha256(), MessageDigest::sha256());
        assert_ne!(MessageDigest::sha256(), MessageDigest::sha384());
        // NID_sha256 of obj_mac.h.
        assert_eq!(
            format!("{:?}", MessageDigest::sha256()),
            "MessageDigest(672)"
        );
        assert!(!MessageDigest::sha256().as_ptr().is_null());
    }

    #[test]
    fn a_digest_is_said_and_copied_as_its_bytes() {
        let digest = hash(MessageDigest::sha1(), b"").expect("a digest");
        let copy = digest;
        assert_eq!(copy.len(), 20);
        assert_eq!(format!("{digest:?}"), format!("{:?}", &*copy));
    }

    #[test]
    fn a_written_length_beyond_the_room_is_held_to_it_and_a_refusal_passed_on() {
        let digest = DigestBytes::written(|_, length| {
            // SAFETY: OS-6: the place `written` hands over, live for the call.
            unsafe { *length = c_uint::MAX };
            Ok(1)
        })
        .expect("written");
        assert_eq!(digest.len(), MAXIMUM);
        let refused = DigestBytes::written(|_, _| Err(ErrorStack::internal_error("refused")))
            .expect_err("refused");
        assert!(
            refused.to_string().ends_with(":refused"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_digest_fed_piece_by_piece_is_the_digest_of_the_bytes_at_once() {
        // Technique: known answer, then metamorphic; oracle: the NSRL
        // vector "42F497E0" fed in two pieces, as rust-openssl's own
        // example feeds it, and for every algorithm the one-call digest of
        // the same bytes, however they are cut.
        let mut hasher = Hasher::new(MessageDigest::md5()).expect("a hasher");
        hasher.update(&[0x42, 0xF4]).expect("fed");
        hasher.update(&[0x97, 0xE0]).expect("fed");
        assert_eq!(
            atomos_hexadecimal::encode(&*hasher.finish().expect("a digest")),
            "7c430f178aefdf1487fee7144e9641e2"
        );
        let bytes: Vec<u8> = (0..=255).cycle().take(1000).collect();
        for algorithm in [
            MessageDigest::md5(),
            MessageDigest::sha1(),
            MessageDigest::sha256(),
            MessageDigest::sha512(),
        ] {
            for size in [1, 7, 64, 999, 1000] {
                let mut hasher = Hasher::new(algorithm).expect("a hasher");
                for piece in bytes.chunks(size) {
                    hasher.update(piece).expect("fed");
                }
                let fed = hasher.finish().expect("a digest");
                let at_once = hash(algorithm, &bytes).expect("a digest");
                assert_eq!(&*fed, &*at_once, "{algorithm:?} in pieces of {size}");
            }
            let nothing = Hasher::new(algorithm).expect("a hasher").finish();
            assert_eq!(
                &*nothing.expect("a digest"),
                &*hash(algorithm, b"").expect("a digest"),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn a_hasher_left_unfinished_is_freed_and_says_nothing_of_its_state() {
        let mut hasher = Hasher::new(MessageDigest::sha256()).expect("a hasher");
        hasher.update(b"never finished").expect("fed");
        assert_eq!(format!("{hasher:?}"), "Hasher { .. }");
        drop(hasher);
    }
}

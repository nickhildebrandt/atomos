// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Message digests of OpenSSL's digest interface (`EVP_MD`): the algorithm
//! as a value, the digest of bytes in one call, and one fed piece by piece
//! ([`Hasher`]).
//!
//! ```
//! use atomos_openssl::hash::{MessageDigest, hash};
//!
//! let digest = hash(MessageDigest::sha256(), b"abc").expect("a digest");
//! assert_eq!(
//!     hex::encode(&*digest),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//! ```

use std::ffi::{c_int, c_uint};
use std::ops::Deref;
use std::{fmt, ptr};

use crate::cvt;
use crate::error::ErrorStack;
use crate::raw::sys as ffi;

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
    pub(crate) fn as_ptr(self) -> *const ffi::EVP_MD {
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

/// A digest fed piece by piece (`EVP_DigestInit_ex`, `EVP_DigestUpdate`,
/// `EVP_DigestFinal_ex`): for bytes that are not in memory at once, or not
/// in one place -- a file as it is read, a signed message and the trailer
/// a signature hashes after it.
///
/// It is finished once: [`Hasher::finish`] takes it, so no byte is fed
/// after the digest was read, and nothing is reset or reused. It is
/// neither `Send` nor `Sync`: OS-9 would allow a digest context to move to
/// another thread, and nothing of atomos moves one, so no `unsafe` says so.
pub struct Hasher {
    /// The digest context, owned: freed when the hasher is dropped.
    context: *mut ffi::EVP_MD_CTX,
}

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
    /// A digest of nothing yet under `algorithm`.
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it cannot make the context or set it up
    /// for the algorithm.
    pub fn new(algorithm: MessageDigest) -> Result<Hasher, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over to the hasher, which
        // frees it (OS-5) -- on the error below too, by its drop.
        let context = crate::cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let hasher = Hasher { context };
        // SAFETY: OS-3: the context is the hasher's own and live; the
        // algorithm is one of OpenSSL's static objects; no engine is named.
        cvt(unsafe {
            ffi::EVP_DigestInit_ex(hasher.context, algorithm.as_ptr(), ptr::null_mut())
        })?;
        Ok(hasher)
    }

    /// `data` fed in, after what was before.
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it refuses the bytes.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is the hasher's own, set up by `new`,
        // and reached through `&mut self`. OS-6: OpenSSL reads `data` as
        // its length.
        cvt(unsafe { ffi::EVP_DigestUpdate(self.context, data.as_ptr().cast(), data.len()) })?;
        Ok(())
    }

    /// The digest of everything fed in.
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it cannot finish the digest.
    pub fn finish(self) -> Result<DigestBytes, ErrorStack> {
        DigestBytes::written(|buffer, length| {
            // SAFETY: OS-3: the context is the hasher's own, set up by
            // `new`, and finished once, as `finish` takes the hasher. OS-6:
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
    use crate::error::{ErrorStack, Refusal};

    /// The digest of `data`, a hexadecimal text, under `algorithm`, in
    /// hexadecimal.
    fn digest(algorithm: MessageDigest, data: &str) -> String {
        let data = hex::decode(data).expect("hexadecimal");
        hex::encode(&*hash(algorithm, &data).expect("a digest"))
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

    /// Technique: equivalence of the two interfaces, over each split of
    /// FIPS 180-4's two-block message. Oracle: `EVP_Digest` of the whole,
    /// itself held to FIPS 180-4's answers above.
    #[test]
    fn a_digest_fed_piece_by_piece_is_the_digest_of_the_whole() {
        let message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        for algorithm in [
            MessageDigest::sha1(),
            MessageDigest::sha224(),
            MessageDigest::sha256(),
            MessageDigest::sha384(),
            MessageDigest::sha512(),
        ] {
            let whole = hash(algorithm, message).expect("a digest");
            for at in 0..=message.len() {
                let (first, rest) = message.split_at(at);
                let mut hasher = Hasher::new(algorithm).expect("a hasher");
                hasher.update(first).expect("fed");
                hasher.update(&[]).expect("nothing fed");
                hasher.update(rest).expect("fed");
                assert_eq!(
                    *hasher.finish().expect("finished"),
                    *whole,
                    "{algorithm:?} {at}"
                );
            }
            let empty = Hasher::new(algorithm).expect("a hasher");
            assert_eq!(
                *empty.finish().expect("finished"),
                *hash(algorithm, b"").expect("a digest")
            );
        }
        assert_eq!(
            format!(
                "{:?}",
                Hasher::new(MessageDigest::sha256()).expect("a hasher")
            ),
            "Hasher { .. }"
        );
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
        let refused =
            DigestBytes::written(|_, _| Err(ErrorStack::refused(Refusal::Unsupported("refused"))))
                .expect_err("refused");
        assert!(
            refused.to_string().ends_with(":refused"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

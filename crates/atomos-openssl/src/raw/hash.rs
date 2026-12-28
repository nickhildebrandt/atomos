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
//!     hex::encode(&*digest),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//! ```

use std::ffi::{c_int, c_uint, c_ulong};
use std::ops::Deref;
use std::{fmt, ptr};

use crate::error::{ErrorStack, Refusal};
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

    /// SHA3-256 (`EVP_sha3_256`, FIPS 202): the hybrid KEMs' combiner
    /// (draft-irtf-cfrg-hybrid-kems).
    #[must_use]
    pub fn sha3_256() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_sha3_256() })
    }

    /// SHAKE256 (`EVP_shake256`, FIPS 202), the extendable-output function:
    /// as many bytes as are asked of it, through [`Hasher::finish_xof`].
    #[must_use]
    pub fn shake_256() -> MessageDigest {
        // SAFETY: OS-1: the call takes nothing and answers a static object.
        MessageDigest(unsafe { ffi::EVP_shake256() })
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

    /// Whether the algorithm is an extendable-output function, whose
    /// output is as long as it is asked to be (`EVP_MD_FLAG_XOF` of
    /// `EVP_MD_get_flags`): SHAKE256's.
    #[must_use]
    pub fn extendable(self) -> bool {
        // SAFETY: OS-3: the object is static, live for the program.
        let flags = unsafe { ffi::EVP_MD_get_flags(self.0) };
        flags & ffi::EVP_MD_FLAG_XOF as c_ulong != 0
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
    /// The algorithm the context computes, whose length
    /// [`Hasher::finish_into`] holds its buffer to.
    algorithm: MessageDigest,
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
        let hasher = Hasher { context, algorithm };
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

    /// The digest of everything fed in, written into `out`
    /// (`EVP_DigestFinal_ex`): a digest that is a secret, in a buffer the
    /// caller wipes, never copied onto the stack in a [`DigestBytes`].
    ///
    /// # Errors
    ///
    /// Where `out` is not the algorithm's own length, the algorithm is an
    /// extendable-output function (read through [`Hasher::finish_xof`]),
    /// or OpenSSL cannot finish the digest.
    pub fn finish_into(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        if self.algorithm.extendable() {
            return Err(ErrorStack::refused(Refusal::Unsupported(
                "a fixed digest of an extendable-output function",
            )));
        }
        if out.len() != self.algorithm.size() {
            return Err(ErrorStack::refused(Refusal::WrongLength(
                "a buffer of another length than the digest's",
            )));
        }
        let mut length: c_uint = 0;
        // SAFETY: OS-3: the context is live, owned by `self`. OS-6: OpenSSL
        // writes the digest's length of bytes -- an algorithm of a length
        // of its own, held above, whose length is `out`'s own -- and says
        // how many in `length`.
        cvt(unsafe { ffi::EVP_DigestFinal_ex(self.context, out.as_mut_ptr(), &raw mut length) })?;
        Ok(())
    }

    /// `out` filled with an extendable-output function's output of
    /// everything fed in (`EVP_DigestFinalXOF`): SHAKE256's, as many bytes
    /// as `out` holds.
    ///
    /// # Errors
    ///
    /// Where the algorithm is no extendable-output function, or OpenSSL
    /// cannot finish.
    pub fn finish_xof(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        // OpenSSL 3.5 hands a digest of fixed length its own length of the
        // buffer, and leaves the rest as it was: refused here instead.
        if !self.algorithm.extendable() {
            return Err(ErrorStack::refused(Refusal::Unsupported(
                "an extendable output of a digest that has a length of its own",
            )));
        }
        // SAFETY: OS-3: the context is live, owned by `self`. OS-6: OpenSSL
        // writes `out.len()` bytes, the buffer's own length.
        cvt(unsafe { ffi::EVP_DigestFinalXOF(self.context, out.as_mut_ptr(), out.len()) })?;
        Ok(())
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
            hex::encode(&*hasher.finish().expect("a digest")),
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
    fn sha3_256_and_shake256_answer_fips_202_s_known_answers() {
        // Technique: known answer; oracle: NIST's FIPS 202 examples, the
        // empty message and "abc" -- SHA3-256's 32 bytes, SHAKE256's first
        // 256 and 512 bits -- fed in pieces as at once.
        assert_eq!(MessageDigest::sha3_256().size(), 32);
        for (data, expected) in [
            (
                &b""[..],
                "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            ),
            (
                b"abc",
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            ),
        ] {
            assert_eq!(
                hex::encode(&*hash(MessageDigest::sha3_256(), data).expect("a digest")),
                expected
            );
            let mut hasher = Hasher::new(MessageDigest::sha3_256()).expect("a hasher");
            for piece in data.chunks(2) {
                hasher.update(piece).expect("fed");
            }
            let mut out = [0u8; 32];
            hasher.finish_into(&mut out).expect("a digest");
            assert_eq!(hex::encode(out), expected);
        }
        for (data, expected) in [
            (
                &b""[..],
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
            ),
            (
                b"abc",
                "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
                 d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
            ),
        ] {
            let mut hasher = Hasher::new(MessageDigest::shake_256()).expect("a hasher");
            for piece in data.chunks(1) {
                hasher.update(piece).expect("fed");
            }
            let mut out = vec![0u8; expected.len() / 2];
            hasher.finish_xof(&mut out).expect("an output");
            assert_eq!(hex::encode(out), expected);
        }
    }

    #[test]
    fn a_buffer_of_another_length_or_a_digest_of_the_other_kind_is_refused() {
        // Technique: boundary and partition; oracle: the digest's length
        // (FIPS 202: SHA3-256's 32 bytes) and EVP_DigestFinalXOF(3), which
        // takes an extendable-output function alone.
        for length in [31, 33, 0] {
            let mut out = vec![0u8; length];
            let refused = Hasher::new(MessageDigest::sha3_256())
                .expect("a hasher")
                .finish_into(&mut out)
                .expect_err("refused");
            assert!(
                refused
                    .to_string()
                    .ends_with(":a buffer of another length than the digest's"),
                "{}",
                atomos_error::said(&refused)
            );
            assert!(out.iter().all(|byte| *byte == 0), "nothing written");
        }
        // SHA-256 is no extendable-output function, which OpenSSL 3.5's
        // EVP_DigestFinalXOF would answer with 32 bytes and the rest of the
        // buffer left as it was.
        assert!(MessageDigest::shake_256().extendable());
        assert!(!MessageDigest::sha256().extendable() && !MessageDigest::sha3_256().extendable());
        let mut out = [0u8; 48];
        let refused = Hasher::new(MessageDigest::sha256())
            .expect("a hasher")
            .finish_xof(&mut out)
            .expect_err("refused");
        assert!(
            refused
                .to_string()
                .ends_with(":an extendable output of a digest that has a length of its own"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(out, [0u8; 48], "nothing written");
        // And SHAKE256 has no length of its own to write into a buffer.
        let mut out = [0u8; 64];
        let refused = Hasher::new(MessageDigest::shake_256())
            .expect("a hasher")
            .finish_into(&mut out)
            .expect_err("refused");
        assert!(
            refused
                .to_string()
                .ends_with(":a fixed digest of an extendable-output function"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(out, [0u8; 64], "nothing written");
        let mut out = [0u8; 32];
        // The same function, a fixed digest's own way: SHA-256 of nothing.
        Hasher::new(MessageDigest::sha256())
            .expect("a hasher")
            .finish_into(&mut out)
            .expect("a digest");
        assert_eq!(
            hex::encode(out),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn a_hasher_left_unfinished_is_freed_and_says_nothing_of_its_state() {
        let mut hasher = Hasher::new(MessageDigest::sha256()).expect("a hasher");
        hasher.update(b"never finished").expect("fed");
        assert_eq!(format!("{hasher:?}"), "Hasher { .. }");
        drop(hasher);
    }
}

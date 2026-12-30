// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/hash.rs`; a digest's length bounded by
//! `DigestBytes::written`.
//!
//! Message digests of OpenSSL's digest interface (`EVP_MD`): the algorithm
//! as a value, the digest of bytes in one call, and a digest fed piece by
//! piece ([`Hasher`]) for bytes that are never in memory at once. Each
//! initialises libcrypto alone (`init_crypto`),
//! as `md` and `sha` do, so that a program that only digests links no
//! libssl (OS-2).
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

use core::ffi::{c_int, c_uint};
use std::ops::Deref;
use std::{fmt, ptr};

use crate::error::{ErrorStack, Refusal};
use crate::md::{Algorithm, MAX_LENGTH};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// A digest algorithm: a digest fetched once for the program
/// ([`crate::md`]) at its first use, or OpenSSL's static `EVP_md_null`,
/// which live as long as the program and are never changed. The fetch
/// waits for the call that uses the algorithm, which answers OpenSSL's
/// refusal where the library's configuration forbids the digest -- as a
/// FIPS provider's properties forbid MD5 -- rather than panicking at a
/// constructor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MessageDigest(Digest);

/// What a [`MessageDigest`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Digest {
    /// No digest (`EVP_md_null`).
    Null,
    /// A digest fetched by name, once.
    Fetched(Algorithm),
}

impl MessageDigest {
    /// `EVP_md_null()` (`openssl/evp.h`), at its use: no digest: what a
    /// signature over the message itself names, Ed25519's (RFC 8410).
    #[doc(alias = "EVP_md_null")]
    #[must_use]
    pub fn null() -> MessageDigest {
        MessageDigest(Digest::Null)
    }

    /// MD5, fetched by `EVP_MD_fetch` of `MD5` once, at its first use,
    /// for the formats that name it, such as dpkg's `md5sums` and CHAP; never a
    /// signature's digest.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn md5() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Md5))
    }

    /// SHA-1, fetched by `EVP_MD_fetch` of `SHA1` once, at its first use,
    /// for the formats that name it, such as an OpenPGP v4 key's
    /// fingerprint; never a new signature's digest.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha1() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha1))
    }

    /// SHA-224, fetched by `EVP_MD_fetch` of `SHA2-224` once, at its first use.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha224() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha224))
    }

    /// SHA-256, fetched by `EVP_MD_fetch` of `SHA2-256` once, at its first use.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha256() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha256))
    }

    /// SHA-384, fetched by `EVP_MD_fetch` of `SHA2-384` once, at its first use.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha384() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha384))
    }

    /// SHA-512, fetched by `EVP_MD_fetch` of `SHA2-512` once, at its first use.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha512() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha512))
    }

    /// SHA3-256 (FIPS 202), fetched by `EVP_MD_fetch` of `SHA3-256` once, at
    /// its first use: the hybrid KEMs' combiner (draft-irtf-cfrg-hybrid-kems).
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha3_256() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Sha3_256))
    }

    /// SHAKE256 (FIPS 202), the extendable-output function, fetched by
    /// `EVP_MD_fetch` of `SHAKE-256` once, at its first use: as many bytes
    /// as are asked of it, through [`Hasher::finish_xof`].
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn shake_256() -> MessageDigest {
        MessageDigest(Digest::Fetched(Algorithm::Shake256))
    }

    /// The object, for a call that takes the algorithm: fetched at its
    /// first use (`EVP_MD_fetch`, [`crate::md`]).
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it offers no such digest: one its
    /// configuration forbids.
    pub(crate) fn as_ptr(self) -> Result<*const ffi::EVP_MD, ErrorStack> {
        match self.0 {
            Digest::Null => {
                crate::raw::init_crypto();
                // SAFETY: OS-1, OS-2: initialised above; the call takes
                // nothing and answers a static object.
                Ok(unsafe { ffi::EVP_md_null() })
            }
            Digest::Fetched(algorithm) => algorithm.fetched(),
        }
    }

    /// The length of the algorithm's digest in bytes, as its standard
    /// fixes it (RFC 1321, FIPS 180-4, FIPS 202), and none for no digest and
    /// for SHAKE256, whose output is as long as it is asked to be: what
    /// `EVP_MD_get_size` answers of it (a test holds the two to each other),
    /// known without a fetch.
    #[must_use]
    pub fn size(self) -> usize {
        match self.0 {
            // No length of its own: none, or as long as it is asked to be.
            Digest::Null | Digest::Fetched(Algorithm::Shake256) => 0,
            Digest::Fetched(Algorithm::Md5) => 16,
            Digest::Fetched(Algorithm::Sha1) => 20,
            Digest::Fetched(Algorithm::Sha224) => 28,
            Digest::Fetched(Algorithm::Sha256 | Algorithm::Sha3_256) => 32,
            Digest::Fetched(Algorithm::Sha384) => 48,
            Digest::Fetched(Algorithm::Sha512) => 64,
        }
    }

    /// Whether the algorithm is an extendable-output function, whose
    /// output is as long as it is asked to be (FIPS 202's SHAKE256), known
    /// without a fetch.
    #[must_use]
    pub(crate) fn extendable(self) -> bool {
        matches!(self.0, Digest::Fetched(Algorithm::Shake256))
    }
}

impl fmt::Debug for MessageDigest {
    /// By the algorithm's name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Digest::Null => formatter.write_str("MessageDigest(Null)"),
            Digest::Fetched(algorithm) => formatter
                .debug_tuple("MessageDigest")
                .field(&algorithm)
                .finish(),
        }
    }
}

/// A digest's bytes, held inline up to the longest digest OpenSSL has; it
/// dereferences to the digest's own length of them.
#[derive(Clone, Copy)]
pub struct DigestBytes {
    /// Room for the longest digest; the digest is its first `length`
    /// bytes.
    bytes: [u8; MAX_LENGTH],
    /// The digest's length, never above `MAX_LENGTH`.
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
            bytes: [0; MAX_LENGTH],
            length: 0,
        };
        let mut length = c_uint::try_from(MAX_LENGTH).unwrap_or(0);
        write(digest.bytes.as_mut_ptr(), &raw mut length)?;
        // OpenSSL writes no more than the room; were it to say so, the
        // length is held to the room, and the digest to what it holds.
        digest.length = usize::try_from(length).map_or(MAX_LENGTH, |length| length.min(MAX_LENGTH));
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

/// `EVP_Digest()` (`openssl/evp.h`): the digest of `data` under `algorithm`, in
/// one call.
///
/// # Errors
///
/// [`Refusal::Unsupported`] for an extendable-output function, which has no
/// length of its own (read through [`Hasher::finish_xof`]); OpenSSL's error
/// stack where it offers no such digest (one its configuration forbids), or
/// cannot compute it.
#[doc(alias = "EVP_Digest")]
pub fn hash(algorithm: MessageDigest, data: &[u8]) -> Result<DigestBytes, ErrorStack> {
    if algorithm.extendable() {
        return Err(ErrorStack::refused(FIXED_OF_EXTENDABLE));
    }
    crate::raw::init_crypto();
    let algorithm = algorithm.as_ptr()?;
    DigestBytes::written(|buffer, length| {
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `data` as
        // its length, and writes the digest into the room `written` hands
        // over, `EVP_MAX_MD_SIZE` bytes, the most any digest has, saying how
        // many in `length`. OS-3: the algorithm lives as long as the program.
        cvt(unsafe {
            ffi::EVP_Digest(
                data.as_ptr().cast(),
                data.len(),
                buffer,
                length,
                algorithm,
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
    /// `EVP_MD_CTX_new()` and `EVP_DigestInit_ex()` (`openssl/evp.h`): a digest
    /// of nothing yet under `algorithm`.
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it offers no such digest (one its
    /// configuration forbids), makes no context, or its provider will not
    /// initialise the algorithm.
    #[doc(alias = "EVP_MD_CTX_new")]
    #[doc(alias = "EVP_DigestInit_ex")]
    pub fn new(algorithm: MessageDigest) -> Result<Hasher, ErrorStack> {
        crate::raw::init_crypto();
        let fetched = algorithm.as_ptr()?;
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference to the hasher at once,
        // which frees it on every way out (OS-5).
        let context = cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let hasher = Hasher { context, algorithm };
        // SAFETY: OS-3: the context is live, made above; the algorithm lives
        // as long as the program; a null engine asks for the default.
        cvt(unsafe { ffi::EVP_DigestInit_ex(hasher.context, fetched, ptr::null_mut()) })?;
        Ok(hasher)
    }

    /// `EVP_DigestUpdate()` (`openssl/evp.h`): `data` fed in, after what was
    /// before.
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it refuses the bytes.
    #[doc(alias = "EVP_DigestUpdate")]
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: OpenSSL reads `data.len()` bytes, the slice's own length.
        cvt(unsafe { ffi::EVP_DigestUpdate(self.context, data.as_ptr().cast(), data.len()) })?;
        Ok(())
    }

    /// `EVP_DigestFinal_ex()` (`openssl/evp.h`): the digest of everything fed
    /// in.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] for an extendable-output function (read
    /// through [`Hasher::finish_xof`]); OpenSSL's error stack where it
    /// cannot finish the digest.
    #[doc(alias = "EVP_DigestFinal_ex")]
    pub fn finish(self) -> Result<DigestBytes, ErrorStack> {
        if self.algorithm.extendable() {
            return Err(ErrorStack::refused(FIXED_OF_EXTENDABLE));
        }
        DigestBytes::written(|buffer, length| {
            // SAFETY: OS-3: the context is live, owned by `self`. OS-6:
            // OpenSSL writes the digest into the room `written` hands over,
            // `EVP_MAX_MD_SIZE` bytes, the most any digest has, saying how
            // many in `length`.
            cvt(unsafe { ffi::EVP_DigestFinal_ex(self.context, buffer, length) })
        })
    }

    /// `EVP_DigestFinal_ex()` (`openssl/evp.h`): the digest of everything
    /// fed in, written into `out`: a digest that is a secret, in a buffer the
    /// caller wipes, never copied onto the stack in a [`DigestBytes`].
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] where the algorithm is an extendable-output
    /// function (read through [`Hasher::finish_xof`]),
    /// [`Refusal::WrongLength`] where `out` is not the algorithm's own
    /// length, or OpenSSL's error stack where it cannot finish the digest.
    #[doc(alias = "EVP_DigestFinal_ex")]
    pub fn finish_into(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        if self.algorithm.extendable() {
            return Err(ErrorStack::refused(FIXED_OF_EXTENDABLE));
        }
        if out.len() != self.algorithm.size() {
            return Err(ErrorStack::refused(OTHER_LENGTH));
        }
        let mut length: c_uint = 0;
        // SAFETY: OS-3: the context is live, owned by `self`. OS-6: OpenSSL
        // writes the digest's length of bytes -- an algorithm of a length
        // of its own, held above, whose length is `out`'s own -- and says
        // how many in `length`.
        cvt(unsafe { ffi::EVP_DigestFinal_ex(self.context, out.as_mut_ptr(), &raw mut length) })?;
        Ok(())
    }

    /// `EVP_DigestFinalXOF()` (`openssl/evp.h`): `out` filled with an
    /// extendable-output function's output of everything fed in: SHAKE256's,
    /// as many bytes as `out` holds.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] where the algorithm is no extendable-output
    /// function, or OpenSSL's error stack where it cannot finish.
    #[doc(alias = "EVP_DigestFinalXOF")]
    pub fn finish_xof(self, out: &mut [u8]) -> Result<(), ErrorStack> {
        // OpenSSL 3.5 hands a digest of fixed length its own length of the
        // buffer, and leaves the rest as it was: refused here instead.
        if !self.algorithm.extendable() {
            return Err(ErrorStack::refused(EXTENDABLE_OF_FIXED));
        }
        // SAFETY: OS-3: the context is live, owned by `self`. OS-6: OpenSSL
        // writes `out.len()` bytes, the buffer's own length.
        cvt(unsafe { ffi::EVP_DigestFinalXOF(self.context, out.as_mut_ptr(), out.len()) })?;
        Ok(())
    }
}

/// [`Hasher::finish_into`]'s refusal of an extendable-output function,
/// which has no length of its own to fill a buffer to.
const FIXED_OF_EXTENDABLE: Refusal =
    Refusal::Unsupported("a fixed digest of an extendable-output function");

/// [`Hasher::finish_into`]'s refusal of a buffer of another length than
/// the digest's.
const OTHER_LENGTH: Refusal = Refusal::WrongLength("a buffer of another length than the digest's");

/// [`Hasher::finish_xof`]'s refusal of a digest of a length of its own,
/// which OpenSSL 3.5 would write its own length of and leave the rest.
const EXTENDABLE_OF_FIXED: Refusal =
    Refusal::Unsupported("an extendable output of a digest that has a length of its own");

#[cfg(test)]
mod tests {
    use std::ffi::c_uint;

    use super::{
        DigestBytes, EXTENDABLE_OF_FIXED, FIXED_OF_EXTENDABLE, Hasher, MAX_LENGTH, MessageDigest,
        OTHER_LENGTH, hash,
    };
    use crate::error::{ErrorStack, Refusal};
    use crate::raw::sys as ffi;

    /// The digest of `data`, a hexadecimal text, under `algorithm`, in
    /// hexadecimal.
    fn digest(algorithm: MessageDigest, data: &str) -> String {
        let data = atomos_hexadecimal::decode_either_case::<Vec<u8>>(data).expect("hexadecimal");
        atomos_hexadecimal::encode(&*hash(algorithm, &data).expect("a digest"))
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn the_sha_family_answers_fips_180_s_known_answers_for_abc() {
        // FIPS 180-2's examples, the message "abc" (A.1, B.1, D.1, C.1; SHA-224's
        // from its change notice; 180-4 prints none).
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

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn no_digest_is_of_no_bytes() {
        assert_eq!(MessageDigest::null().size(), 0);
        assert!(
            hash(MessageDigest::null(), b"anything")
                .expect("no digest")
                .is_empty()
        );
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn algorithms_are_told_apart_and_said_by_their_name() {
        assert_eq!(MessageDigest::sha256(), MessageDigest::sha256());
        assert_ne!(MessageDigest::sha256(), MessageDigest::sha384());
        assert_eq!(
            format!("{:?}", MessageDigest::sha256()),
            "MessageDigest(Sha256)"
        );
        assert_eq!(
            format!("{:?}", MessageDigest::null()),
            "MessageDigest(Null)"
        );
        assert!(!MessageDigest::sha256().as_ptr().expect("SHA-256").is_null());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_digest_is_said_and_copied_as_its_bytes() {
        let digest = hash(MessageDigest::sha1(), b"").expect("a digest");
        let copy = digest;
        assert_eq!(copy.len(), 20);
        assert_eq!(format!("{digest:?}"), format!("{:?}", &*copy));
    }

    /// Verifies: OS-6. Technique: fault-injection, boundary. Oracle: specification.
    #[test]
    fn a_written_length_beyond_the_room_is_held_to_it_and_a_refusal_passed_on() {
        let digest = DigestBytes::written(|_, length| {
            // SAFETY: OS-6: the place `written` hands over, live for the call.
            unsafe { *length = c_uint::MAX };
            Ok(1)
        })
        .expect("written");
        assert_eq!(digest.len(), MAX_LENGTH);
        let refused =
            DigestBytes::written(|_, _| Err(ErrorStack::refused(Refusal::Unsupported("refused"))))
                .expect_err("refused");
        assert!(
            refused.to_string().ends_with(":refused"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CRYPTO-269, REQ-CRYPTO-268. Technique: metamorphic. Oracle: relation.
    #[test]
    fn a_digest_fed_piece_by_piece_is_the_digest_of_the_bytes_at_once() {
        // Inputs: known answer, then metamorphic; decided by: the NSRL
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

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    ///
    /// NIST's FIPS 202 examples, the empty message and "abc" -- SHA3-256's
    /// 32 bytes, SHAKE256's first 256 and 512 bits -- fed in pieces as at
    /// once.
    #[test]
    fn sha3_256_and_shake256_answer_fips_202_s_known_answers() {
        assert_eq!(MessageDigest::sha3_256().size(), 32);
        assert_eq!(MessageDigest::shake_256().size(), 0);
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
                atomos_hexadecimal::encode(
                    &*hash(MessageDigest::sha3_256(), data).expect("a digest")
                ),
                expected
            );
            let mut hasher = Hasher::new(MessageDigest::sha3_256()).expect("a hasher");
            for piece in data.chunks(2) {
                hasher.update(piece).expect("fed");
            }
            let mut out = [0u8; 32];
            hasher.finish_into(&mut out).expect("a digest");
            assert_eq!(atomos_hexadecimal::encode(out), expected);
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
            assert_eq!(atomos_hexadecimal::encode(out), expected);
        }
    }

    /// Verifies: REQ-CRYPTO-271, REQ-CRYPTO-275, OS-6. Technique: boundary, partition. Oracle: specification.
    ///
    /// The digest's length (FIPS 202: SHA3-256's 32 bytes) and
    /// `EVP_DigestFinalXOF(3)`, which takes an extendable-output function
    /// alone: each other buffer and kind refused by its own kind, nothing
    /// written.
    #[test]
    fn a_buffer_of_another_length_or_a_digest_of_the_other_kind_is_refused() {
        for length in [31, 33, 0] {
            let mut out = vec![0u8; length];
            let refused = Hasher::new(MessageDigest::sha3_256())
                .expect("a hasher")
                .finish_into(&mut out)
                .expect_err("refused");
            assert_eq!(
                refused.refusal(),
                Some(OTHER_LENGTH),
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
        assert_eq!(
            refused.refusal(),
            Some(EXTENDABLE_OF_FIXED),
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
        assert_eq!(
            refused.refusal(),
            Some(FIXED_OF_EXTENDABLE),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(out, [0u8; 64], "nothing written");
        // Nor in a digest's own room, at once or fed.
        for refused in [
            hash(MessageDigest::shake_256(), b"abc").expect_err("refused"),
            Hasher::new(MessageDigest::shake_256())
                .expect("a hasher")
                .finish()
                .expect_err("refused"),
        ] {
            assert_eq!(refused.refusal(), Some(FIXED_OF_EXTENDABLE));
        }
        let mut out = [0u8; 32];
        // The same function, a fixed digest's own way: SHA-256 of nothing.
        Hasher::new(MessageDigest::sha256())
            .expect("a hasher")
            .finish_into(&mut out)
            .expect("a digest");
        assert_eq!(
            atomos_hexadecimal::encode(out),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: exhaustive. Oracle: reference.
    ///
    /// Every digest's length known without a fetch is what OpenSSL answers
    /// of the fetched algorithm (`EVP_MD_get_size`), and the one that has
    /// none is the one extendable-output function: the room `finish_into`
    /// holds a buffer to is the room OpenSSL writes.
    #[test]
    fn each_digest_s_length_is_what_openssl_answers_of_it() {
        for algorithm in [
            MessageDigest::null(),
            MessageDigest::md5(),
            MessageDigest::sha1(),
            MessageDigest::sha224(),
            MessageDigest::sha256(),
            MessageDigest::sha384(),
            MessageDigest::sha512(),
            MessageDigest::sha3_256(),
            MessageDigest::shake_256(),
        ] {
            let fetched = algorithm.as_ptr().expect("offered");
            // SAFETY: OS-3: the algorithm is kept for the program, or
            // OpenSSL's static null digest.
            let size = unsafe { ffi::EVP_MD_get_size(fetched) };
            assert_eq!(
                usize::try_from(size).expect("no length below nought"),
                algorithm.size(),
                "{algorithm:?}"
            );
            assert_eq!(
                algorithm.extendable(),
                algorithm == MessageDigest::shake_256(),
                "{algorithm:?}"
            );
        }
    }

    /// Verifies: OS-5. Technique: state-transition. Oracle: invariant.
    #[test]
    fn a_hasher_left_unfinished_is_freed_and_says_nothing_of_its_state() {
        let mut hasher = Hasher::new(MessageDigest::sha256()).expect("a hasher");
        hasher.update(b"never finished").expect("fed");
        assert_eq!(format!("{hasher:?}"), "Hasher { .. }");
        drop(hasher);
    }
}

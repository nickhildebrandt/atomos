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

use std::ffi::{c_int, c_uint};
use std::ops::Deref;
use std::{fmt, ptr};

use crate::error::ErrorStack;
use crate::md::Algorithm;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// The most bytes a digest of OpenSSL's has (`EVP_MAX_MD_SIZE`).
const MAXIMUM: usize = ffi::EVP_MAX_MD_SIZE as usize;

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
                ffi::init();
                // SAFETY: OS-1, OS-2: initialised above; the call takes
                // nothing and answers a static object.
                Ok(unsafe { ffi::EVP_md_null() })
            }
            Digest::Fetched(algorithm) => algorithm.fetched(),
        }
    }

    /// The length of the algorithm's digest in bytes, as its standard
    /// fixes it (RFC 1321, FIPS 180-4): what `EVP_MD_get_size` answers of
    /// it, known without a fetch.
    #[must_use]
    pub fn size(self) -> usize {
        match self.0 {
            Digest::Null => 0,
            Digest::Fetched(Algorithm::Md5) => 16,
            Digest::Fetched(Algorithm::Sha1) => 20,
            Digest::Fetched(Algorithm::Sha224) => 28,
            Digest::Fetched(Algorithm::Sha256) => 32,
            Digest::Fetched(Algorithm::Sha384) => 48,
            Digest::Fetched(Algorithm::Sha512) => 64,
        }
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

/// `EVP_Digest()` (`openssl/evp.h`): the digest of `data` under `algorithm`, in
/// one call.
///
/// # Errors
///
/// OpenSSL's error stack where it offers no such digest (one its
/// configuration forbids), or cannot compute it.
#[doc(alias = "EVP_Digest")]
pub fn hash(algorithm: MessageDigest, data: &[u8]) -> Result<DigestBytes, ErrorStack> {
    ffi::init();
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
        ffi::init();
        let algorithm = algorithm.as_ptr()?;
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference to the hasher at once,
        // which frees it on every way out (OS-5).
        let context = cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let hasher = Hasher { context };
        // SAFETY: OS-3: the context is live, made above; the algorithm lives
        // as long as the program; a null engine asks for the default.
        cvt(unsafe { ffi::EVP_DigestInit_ex(hasher.context, algorithm, ptr::null_mut()) })?;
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
    /// OpenSSL's error stack where it cannot finish the digest.
    #[doc(alias = "EVP_DigestFinal_ex")]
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
    use crate::error::{ErrorStack, Refusal};

    /// The digest of `data`, a hexadecimal text, under `algorithm`, in
    /// hexadecimal.
    fn digest(algorithm: MessageDigest, data: &str) -> String {
        let data = hex::decode(data).expect("hexadecimal");
        hex::encode(&*hash(algorithm, &data).expect("a digest"))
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

    /// Verifies: OS-5. Technique: state-transition. Oracle: invariant.
    #[test]
    fn a_hasher_left_unfinished_is_freed_and_says_nothing_of_its_state() {
        let mut hasher = Hasher::new(MessageDigest::sha256()).expect("a hasher");
        hasher.update(b"never finished").expect("fed");
        assert_eq!(format!("{hasher:?}"), "Hasher { .. }");
        drop(hasher);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/md.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! Digest algorithms as OpenSSL's newer interfaces take them: a borrowed
//! `EVP_MD`, [`MdRef`], of a digest fetched once for the program.
//!
//! Every digest of the crate is fetched here, by name, from the default
//! library context's providers (`EVP_MD_fetch`), once, and kept: OpenSSL's
//! guide (ossl-guide-libcrypto-introduction(7), "Performance") names an
//! explicitly fetched object reused as faster than a fetch at each use,
//! which a start with OpenSSL's static objects (`EVP_sha256`) or a one-shot
//! function (`SHA256`, through `EVP_Q_digest`) makes every time.

use std::fmt;

#[cfg(test)]
use self::kept::Fetched;
use self::kept::kept;
use crate::error::ErrorStack;
use crate::nid::Nid;
use crate::raw::foreign::{ForeignTypeRef, Opaque};
use crate::raw::sys as ffi;

pub(crate) use self::kept::Algorithm;

/// The digests fetched once, `sha`'s and
/// [`MessageDigest`](crate::hash::MessageDigest)'s: their fetch initialises
/// libcrypto alone ([`init_crypto`](crate::raw::init_crypto)), never
/// libssl, and answers a refusal as `None`, its [`ErrorStack`] read by the
/// caller; so that a program that only digests calls nothing of libssl and
/// links none (`tests/digests_alone.rs`, and what `atomos-login`'s and
/// `atomos-pools'` tests hold they link).
mod kept {
    use std::ffi::CStr;
    use std::ptr;
    use std::sync::OnceLock;

    use crate::raw::sys as ffi;

    /// A digest algorithm the crate fetches by name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Algorithm {
        /// MD5, for the formats that name it.
        Md5,
        /// SHA-1, for the formats that name it.
        Sha1,
        /// SHA-224 (FIPS 180-4).
        Sha224,
        /// SHA-256 (FIPS 180-4).
        Sha256,
        /// SHA-384 (FIPS 180-4).
        Sha384,
        /// SHA-512 (FIPS 180-4).
        Sha512,
        /// SHA3-256 (FIPS 202).
        Sha3_256,
        /// SHAKE256 (FIPS 202), an extendable-output function.
        Shake256,
    }

    /// A digest fetched by name, owned: its one reference, given back when
    /// it is dropped -- which a digest kept in its slot for the program
    /// never is.
    pub(super) struct Fetched(pub(super) *mut ffi::EVP_MD);

    // SAFETY: OS-9: a fetched `EVP_MD` is never changed after the fetch, and
    // OpenSSL lets any thread use it, several at once (openssl-threads(7)).
    unsafe impl Send for Fetched {}
    // SAFETY: OS-9: as for `Send`.
    unsafe impl Sync for Fetched {}

    impl Drop for Fetched {
        fn drop(&mut self) {
            // SAFETY: OS-5: the fetch's one reference, owned by this value
            // alone, given back once, here.
            unsafe { ffi::EVP_MD_free(self.0) };
        }
    }

    impl Algorithm {
        /// How many algorithms the crate fetches: the places
        /// [`Algorithm::index`] gives them.
        pub(crate) const KINDS: usize = 8;

        /// Its place among the [`Algorithm::KINDS`], its own: where a table
        /// of one entry an algorithm keeps its entry (`sha`'s contexts kept
        /// a thread).
        pub(crate) const fn index(self) -> usize {
            match self {
                Self::Md5 => 0,
                Self::Sha1 => 1,
                Self::Sha224 => 2,
                Self::Sha256 => 3,
                Self::Sha384 => 4,
                Self::Sha512 => 5,
                Self::Sha3_256 => 6,
                Self::Shake256 => 7,
            }
        }

        /// Its name in OpenSSL's default provider (EVP_MD-SHA2(7),
        /// EVP_MD-MD5(7), EVP_MD-SHA1(7), EVP_MD-SHA3(7), EVP_MD-SHAKE(7)).
        pub(super) fn name(self) -> &'static CStr {
            match self {
                Self::Md5 => c"MD5",
                Self::Sha1 => c"SHA1",
                Self::Sha224 => c"SHA2-224",
                Self::Sha256 => c"SHA2-256",
                Self::Sha384 => c"SHA2-384",
                Self::Sha512 => c"SHA2-512",
                Self::Sha3_256 => c"SHA3-256",
                Self::Shake256 => c"SHAKE-256",
            }
        }

        /// The place it is kept in once fetched.
        pub(super) fn slot(self) -> &'static OnceLock<Fetched> {
            static MD5: OnceLock<Fetched> = OnceLock::new();
            static SHA1: OnceLock<Fetched> = OnceLock::new();
            static SHA224: OnceLock<Fetched> = OnceLock::new();
            static SHA256: OnceLock<Fetched> = OnceLock::new();
            static SHA384: OnceLock<Fetched> = OnceLock::new();
            static SHA512: OnceLock<Fetched> = OnceLock::new();
            static SHA3_256: OnceLock<Fetched> = OnceLock::new();
            static SHAKE256: OnceLock<Fetched> = OnceLock::new();
            match self {
                Self::Md5 => &MD5,
                Self::Sha1 => &SHA1,
                Self::Sha224 => &SHA224,
                Self::Sha256 => &SHA256,
                Self::Sha384 => &SHA384,
                Self::Sha512 => &SHA512,
                Self::Sha3_256 => &SHA3_256,
                Self::Shake256 => &SHAKE256,
            }
        }

        /// The algorithm, fetched once for the program, for the digests every
        /// provider of OpenSSL's offers -- SHA-1 and SHA-2, the FIPS
        /// provider's among them.
        ///
        /// # Panics
        ///
        /// Where OpenSSL offers none the same: a library that loads no
        /// provider of them, which no atomos system is -- a broken
        /// installation, as an allocation that fails aborts.
        pub(crate) fn offered(self) -> *const ffi::EVP_MD {
            // Not through `fetched`: OpenSSL's error stack is read with libssl's
            // strings loaded (`init`), which a program that only digests is not
            // to link.
            let fetched = kept(self.slot(), self.name());
            assert!(
                fetched.is_some(),
                "OpenSSL offers no {:?}: no provider of it is loaded",
                self.name()
            );
            fetched.unwrap_or(ptr::null())
        }
    }

    /// The digest `slot` keeps, fetched by `name` into it where it holds none
    /// yet (`crate::raw::kept`). `None` where OpenSSL offers no digest of
    /// that name, its reasons left on the thread's error queue for the
    /// caller to read.
    pub(super) fn kept(
        slot: &'static OnceLock<Fetched>,
        name: &CStr,
    ) -> Option<*const ffi::EVP_MD> {
        crate::raw::kept(slot, || fetch(name).ok_or(()))
            .ok()
            .map(|kept| kept.0.cast_const())
    }

    /// The digest named `name`, fetched from the default library context's
    /// providers (`EVP_MD_fetch`): its one reference, the caller's; `None`
    /// where OpenSSL offers none of that name.
    fn fetch(name: &CStr) -> Option<Fetched> {
        crate::raw::init_crypto();
        // SAFETY: OS-2: initialised above, libcrypto being all a fetch
        // reaches. OS-7: the name is a C string; the null library context
        // and properties ask for the default's. OS-4: the answer is checked
        // for null before it is owned.
        let fetched = unsafe { ffi::EVP_MD_fetch(ptr::null_mut(), name.as_ptr(), ptr::null()) };
        (!fetched.is_null()).then_some(Fetched(fetched))
    }
}

impl Algorithm {
    /// The algorithm, fetched once for the program (`EVP_MD_fetch`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error stack where it offers no such digest: one its
    /// configuration forbids, as a FIPS provider's properties forbid MD5.
    /// The refusal is not kept: a later call fetches again.
    pub(crate) fn fetched(self) -> Result<*const ffi::EVP_MD, ErrorStack> {
        kept(self.slot(), self.name()).ok_or_else(ErrorStack::get)
    }

    /// The algorithm, borrowed for the program.
    ///
    /// # Panics
    ///
    /// As [`Algorithm::offered`] says.
    fn borrowed(self) -> &'static MdRef {
        // SAFETY: OS-3: the fetched object lives as long as the program and
        // is not null, and the borrowed form only reads it.
        unsafe { MdRef::from_ptr(self.offered().cast_mut()) }
    }
}

/// The digest algorithms the crate fetched once, each borrowed for the
/// program's lifetime: no digest object is owned by a caller, so the type
/// has no values.
#[expect(
    clippy::empty_enums,
    reason = "a namespace of the digests fetched once, of which none is made or owned"
)]
#[derive(Debug)]
pub enum Md {}

impl Md {
    /// `EVP_MD_fetch()` (`openssl/evp.h`): SHA-256, fetched once
    /// (`EVP_MD_fetch` of `SHA2-256`).
    ///
    /// # Panics
    ///
    /// Where the library loads no provider of the digest: a broken
    /// installation, which no atomos system is.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha256() -> &'static MdRef {
        Algorithm::Sha256.borrowed()
    }

    /// `EVP_MD_fetch()` (`openssl/evp.h`): SHA-384, fetched once
    /// (`EVP_MD_fetch` of `SHA2-384`).
    ///
    /// # Panics
    ///
    /// Where the library loads no provider of the digest: a broken
    /// installation, which no atomos system is.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha384() -> &'static MdRef {
        Algorithm::Sha384.borrowed()
    }

    /// `EVP_MD_fetch()` (`openssl/evp.h`): SHA-512, fetched once
    /// (`EVP_MD_fetch` of `SHA2-512`).
    ///
    /// # Panics
    ///
    /// Where the library loads no provider of the digest: a broken
    /// installation, which no atomos system is.
    #[doc(alias = "EVP_MD_fetch")]
    #[must_use]
    pub fn sha512() -> &'static MdRef {
        Algorithm::Sha512.borrowed()
    }
}

/// A digest algorithm, borrowed (`EVP_MD`).
pub struct MdRef(Opaque);

impl ForeignTypeRef for MdRef {
    type CType = ffi::EVP_MD;
}

// SAFETY: OS-9: the object is a fetched `EVP_MD`, never changed after its
// fetch, which any thread may read, and several at once.
unsafe impl Send for MdRef {}
// SAFETY: OS-9: as for `Send`: an object only ever read.
unsafe impl Sync for MdRef {}

impl MdRef {
    /// `EVP_MD_get_size()` (`openssl/evp.h`): the length of the algorithm's
    /// digest in bytes.
    #[doc(alias = "EVP_MD_get_size")]
    #[must_use]
    pub fn size(&self) -> usize {
        // SAFETY: OS-3: the borrowed object is live for the call.
        let size = unsafe { ffi::EVP_MD_size(self.as_ptr()) };
        // A digest's size is never negative; were it, it is none.
        usize::try_from(size).unwrap_or(0)
    }

    /// The algorithm's [`Nid`] (`EVP_MD_get_type`).
    #[must_use]
    pub(crate) fn type_(&self) -> Nid {
        // SAFETY: OS-3: the borrowed object is live for the call.
        Nid::from_raw(unsafe { ffi::EVP_MD_type(self.as_ptr()) })
    }
}

impl fmt::Debug for MdRef {
    /// By the algorithm's [`Nid`].
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("MdRef").field(&self.type_()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::{Algorithm, Fetched, Md, kept};
    use crate::nid::Nid;

    /// Verifies: REQ-CRYPTO-269. Technique: state-transition. Oracle: specification.
    ///
    /// Each digest is fetched once for the program (archreview-r50 R50-7)
    /// and kept in its slot. OpenSSL's own store answers a second fetch of a
    /// name with the same object, so the address alone would not tell a
    /// fetch from a kept one: a slot that holds its digest is asked for a
    /// name no provider has -- a fetch of which is refused -- and answers
    /// what it holds, as it fetches no more; an empty slot asked for such a
    /// name is refused and stays empty.
    #[test]
    fn each_digest_is_fetched_once_and_kept() {
        static SLOT: OnceLock<Fetched> = OnceLock::new();
        static NONE: OnceLock<Fetched> = OnceLock::new();
        let first = kept(&SLOT, c"SHA2-256").expect("SHA-256");
        assert_eq!(kept(&SLOT, c"NO-SUCH-DIGEST"), Some(first));
        assert_eq!(kept(&NONE, c"NO-SUCH-DIGEST"), None);
        assert!(NONE.get().is_none());
        // The refused fetch's reasons, off this thread's queue.
        drop(crate::error::ErrorStack::get());
        for algorithm in [
            Algorithm::Md5,
            Algorithm::Sha1,
            Algorithm::Sha224,
            Algorithm::Sha256,
            Algorithm::Sha384,
            Algorithm::Sha512,
            Algorithm::Sha3_256,
            Algorithm::Shake256,
        ] {
            let fetched = algorithm.fetched().expect("offered");
            assert_eq!(
                algorithm.slot().get().map(|kept| kept.0.cast_const()),
                Some(fetched),
                "{algorithm:?}"
            );
            assert_eq!(algorithm.offered(), fetched, "{algorithm:?}");
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn each_digest_is_its_algorithm_of_its_length() {
        assert_eq!(Md::sha256().size(), 32);
        assert_eq!(Md::sha384().size(), 48);
        assert_eq!(Md::sha512().size(), 64);
        // NID_sha256, NID_sha384 and NID_sha512 of obj_mac.h.
        assert_eq!(Md::sha256().type_(), Nid::from_raw(672));
        assert_eq!(Md::sha384().type_(), Nid::from_raw(673));
        assert_eq!(Md::sha512().type_(), Nid::from_raw(674));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_digest_is_said_by_its_nid() {
        assert_eq!(
            format!("{:?}", Md::sha256()),
            format!("MdRef({:?})", Nid::from_raw(672))
        );
    }
}

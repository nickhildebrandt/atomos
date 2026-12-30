// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Symmetric ciphers as OpenSSL 3 fetches them from its providers
//! (`EVP_CIPHER_fetch`): an owned [`Cipher`], borrowed as a [`CipherRef`]
//! by a cipher context.
//!
//! Four ciphers are fetched, each by a function of its own name, and all
//! authenticated: AES-256-GCM-SIV, the long-lived seal's; AES-256-GCM, the
//! object seal's under a key used once; and AES-SIV's two sizes, the AEADs
//! of Network Time Security (RFC 8915). A cipher of a name the caller
//! chooses is not: ECB or a bare CBC, which authenticate nothing, would be
//! one argument away (decision 0261). Two modules of the crate fetch a
//! mode that authenticates nothing, each by a fixed name and inside one
//! construction alone: `quic`'s header protection (AES-ECB, one block) and
//! `tpm_credential` (AES-CFB under an IV of noughts, which the
//! construction's HMAC authenticates).
//!
//! ```compile_fail,E0624
//! let ecb = atomos_openssl::cipher::Cipher::fetch(c"AES-256-ECB");
//! ```

use std::ffi::CStr;
use std::sync::OnceLock;
use std::{fmt, ptr};

use crate::cvt_p;
use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::util::check_up_ref;

foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_CIPHER;
    fn drop = ffi::EVP_CIPHER_free;

    /// A symmetric cipher fetched from a provider, freed when it is
    /// dropped.
    pub struct Cipher;
    /// A symmetric cipher, borrowed.
    pub struct CipherRef;
}

impl Cipher {
    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-256-GCM-SIV (RFC 8452), the nonce-misuse-resistant AEAD, from the
    /// providers of OpenSSL's default library context, under no property query.
    /// Every cipher offered here is an AEAD one, each by its own function: no
    /// name of a caller's own is fetched, so that no unauthenticated mode (ECB,
    /// bare CBC) is one argument away.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher: OpenSSL before 3.2.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_256_gcm_siv() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Self::fetched_once(&FETCHED, c"AES-256-GCM-SIV")
    }

    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-SIV (RFC 5297) with a key of 256 bits -- two AES-128 keys, one for
    /// S2V's CMAC and one for CTR -- `AEAD_AES_SIV_CMAC_256` (RFC 5297 section
    /// 6.1), the AEAD every NTS implementation speaks (RFC 8915 section 5.1),
    /// from the providers of OpenSSL's default library context
    /// (`EVP_CIPHER_fetch` of `AES-128-SIV`).
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_128_siv() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Self::fetched_once(&FETCHED, c"AES-128-SIV")
    }

    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-SIV with a key of 512 bits, two AES-256 keys --
    /// `AEAD_AES_SIV_CMAC_512` (RFC 5297 section 6.3), NTS's other AEAD -- as
    /// [`Self::aes_128_siv`] fetches its smaller size (`EVP_CIPHER_fetch` of
    /// `AES-256-SIV`).
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_256_siv() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Self::fetched_once(&FETCHED, c"AES-256-SIV")
    }

    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-128-GCM (NIST SP 800-38D): the AEAD of QUIC's Initial packets and of
    /// its Retry integrity tag (RFC 9001 sections 5.2 and 5.8), fetched as
    /// [`Self::aes_256_gcm_siv`] is.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_128_gcm() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Self::fetched_once(&FETCHED, c"AES-128-GCM")
    }

    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-256-GCM (NIST SP 800-38D): the AEAD of TLS 1.3's
    /// `TLS_AES_256_GCM_SHA384`, and of QUIC's packets under it (RFC 9001
    /// section 5.3), and the one for a key that seals once, whose nonces never
    /// come up twice under it (the object seal's, decision 0261 as amended
    /// 2026-12-24), fetched as [`Self::aes_256_gcm_siv`] is.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_256_gcm() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Self::fetched_once(&FETCHED, c"AES-256-GCM")
    }

    /// The cipher of the name `algorithm`, fetched once into `slot` and
    /// kept for the program; each call hands a reference of its own
    /// (`EVP_CIPHER_up_ref`), so that a cipher's use costs no lookup in
    /// OpenSSL's store of algorithms (ossl-guide-libcrypto-introduction(7),
    /// "Performance"). A fetch that failed is tried again at the next call.
    pub(crate) fn fetched_once(
        slot: &'static OnceLock<Cipher>,
        algorithm: &CStr,
    ) -> Result<Self, ErrorStack> {
        let kept = Self::kept(slot, algorithm)?;
        // SAFETY: OS-3: the kept cipher is live for the program. OS-4, OS-5:
        // the reference `up_ref` adds is the new owner's, freed once by its
        // drop; a failed `up_ref` aborts (`check_up_ref`).
        unsafe {
            check_up_ref(ffi::EVP_CIPHER_up_ref(kept.as_ptr()));
            Ok(Cipher::from_ptr(kept.as_ptr()))
        }
    }

    /// The cipher `slot` keeps, fetched by the name `algorithm` into it
    /// where it holds none yet (`crate::raw::kept`): its cipher lives as
    /// long as the program.
    pub(crate) fn kept(
        slot: &'static OnceLock<Cipher>,
        algorithm: &CStr,
    ) -> Result<&'static Self, ErrorStack> {
        crate::raw::kept(slot, || Self::fetch(algorithm))
    }

    /// The cipher of the name `algorithm`, as [`Self::aes_256_gcm_siv`]
    /// says: the crate's own and no caller's -- for its tests of other
    /// ciphers' contexts, for `quic::HeaderProtection`'s two fetches of
    /// AES-ECB, the one-block mask of QUIC's header protection (RFC 9001
    /// section 5.4.3), and for [`crate::pdf`]'s AES-256 on one block, PDF's
    /// `/Perms` (ISO 32000-2 Algorithms 10 and 13), which nothing else
    /// reaches.
    pub(crate) fn fetch(algorithm: &CStr) -> Result<Self, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above. OS-3: no library context (null):
        // OpenSSL's default one. OS-7: the name is a `CStr` that lives to
        // the end of the call; no property query (null). OS-4: a null
        // answer is refused by `cvt_p` before the owner takes the reference
        // the fetch hands over.
        unsafe {
            let cipher = cvt_p(ffi::EVP_CIPHER_fetch(
                ptr::null_mut(),
                algorithm.as_ptr(),
                ptr::null(),
            ))?;
            Ok(Cipher::from_ptr(cipher))
        }
    }
}

impl CipherRef {
    /// The length of the cipher's keys in bytes
    /// (`EVP_CIPHER_get_key_length`).
    #[must_use]
    pub(crate) fn key_length(&self) -> usize {
        // SAFETY: OS-3: the borrowed cipher is live for the call.
        let length = unsafe { ffi::EVP_CIPHER_key_length(self.as_ptr()) };
        // A key's length is never negative; were it, it is none.
        usize::try_from(length).unwrap_or(0)
    }

    /// The length of the cipher's IV in bytes, 0 where it takes none
    /// (`EVP_CIPHER_get_iv_length`).
    #[must_use]
    pub(crate) fn iv_length(&self) -> usize {
        // SAFETY: OS-3: the borrowed cipher is live for the call.
        let length = unsafe { ffi::EVP_CIPHER_iv_length(self.as_ptr()) };
        // An IV's length is never negative; were it, it is none.
        usize::try_from(length).unwrap_or(0)
    }
}

impl fmt::Debug for CipherRef {
    /// By the lengths of its key and IV.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CipherRef")
            .field("key_length", &self.key_length())
            .field("iv_length", &self.iv_length())
            .finish()
    }
}

impl fmt::Debug for Cipher {
    /// As its borrowed form.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, formatter)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::Cipher;
    use crate::raw::foreign::ForeignType;

    /// Verifies: REQ-CRYPTO-269, OS-5. Technique: state-transition. Oracle: specification.
    ///
    /// Each cipher is fetched once for the program, each call handed a
    /// reference of its own (archreview-r62 R62-1, item 1): the kept object
    /// is the one every call answers, and OpenSSL's reference count
    /// (`EVP_CIPHER_up_ref(3)`) keeps it live after a handed reference is
    /// dropped. OpenSSL's own store answers a second fetch of a name with the
    /// same object, so the address alone would not tell a fetch from a kept
    /// one: a slot that holds its cipher is asked for a name no provider
    /// has, and answers what it holds, as it fetches no more.
    #[test]
    fn each_cipher_is_fetched_once_and_each_call_holds_a_reference() {
        static SLOT: OnceLock<Cipher> = OnceLock::new();
        static NONE: OnceLock<Cipher> = OnceLock::new();
        let first = Cipher::fetched_once(&SLOT, c"AES-128-GCM").expect("fetched");
        let again = Cipher::fetched_once(&SLOT, c"NO-SUCH-CIPHER").expect("kept, not fetched");
        assert_eq!(again.as_ptr(), first.as_ptr());
        let calls: [fn() -> Result<Cipher, crate::error::ErrorStack>; 5] = [
            Cipher::aes_256_gcm_siv,
            Cipher::aes_128_siv,
            Cipher::aes_256_siv,
            Cipher::aes_128_gcm,
            Cipher::aes_256_gcm,
        ];
        for call in calls {
            let first = call().expect("fetched");
            let address = first.as_ptr().addr();
            drop(first);
            let again = call().expect("kept");
            assert_eq!(again.as_ptr().addr(), address);
            assert!(again.key_length() > 0, "still live");
        }
        assert!(Cipher::fetched_once(&NONE, c"NO-SUCH-CIPHER").is_err());
        assert!(NONE.get().is_none(), "a failed fetch is not kept");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn aes_256_gcm_siv_has_its_key_and_nonce_lengths() {
        let cipher = Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV");
        assert_eq!(cipher.key_length(), 32);
        assert_eq!(cipher.iv_length(), 12);
        assert_eq!(
            format!("{cipher:?}"),
            "CipherRef { key_length: 32, iv_length: 12 }"
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn aes_256_gcm_has_its_key_and_nonce_lengths() {
        let cipher = Cipher::aes_256_gcm().expect("AES-256-GCM");
        assert_eq!((cipher.key_length(), cipher.iv_length()), (32, 12));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn aes_siv_s_two_sizes_have_the_keys_of_two_aes_keys_and_no_nonce_of_their_own() {
        // RFC 5297: the key is two AES keys, S2V's and CTR's; the IV is the
        // synthetic one the cipher makes, so it is handed none.
        for (cipher, key) in [
            (Cipher::aes_128_siv().expect("AES-128-SIV"), 32),
            (Cipher::aes_256_siv().expect("AES-256-SIV"), 64),
        ] {
            assert_eq!((cipher.key_length(), cipher.iv_length()), (key, 0));
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn aes_gcm_has_its_key_and_nonce_lengths() {
        let cipher = Cipher::aes_128_gcm().expect("AES-128-GCM");
        assert_eq!((cipher.key_length(), cipher.iv_length()), (16, 12));
        let cipher = Cipher::aes_256_gcm().expect("AES-256-GCM");
        assert_eq!((cipher.key_length(), cipher.iv_length()), (32, 12));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_cipher_no_provider_has_is_refused() {
        let refused = Cipher::fetch(c"no such cipher").expect_err("refused");
        assert_eq!(refused.errors()[0].reason(), Some("unsupported"));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/sign.rs`; the nonce type and ML-DSA's context string
//! set on `Signer` and `Verifier`.
//!
//! Signatures and MACs: a [`Signer`] signs data with a private key, or
//! computes its MAC with an HMAC key, and a [`Verifier`] checks a signature
//! with the public key (`EVP_DigestSign*`, `EVP_DigestVerify*`). Each sets
//! what its scheme takes beside the key on its key's context: an ECDSA
//! signer RFC 6979's deterministic nonce, an ML-DSA signer and verifier
//! FIPS 204's context string (`EVP_PKEY_CTX_set_params`).
//!
//! A signature is written only into a buffer at least as long as OpenSSL
//! asks for, a shorter one refused as [`Refusal::ShortBuffer`] before
//! OpenSSL is asked to sign into it: openssl pull request 2740's fix for
//! the MAC keys, whose providers wrote past the length given in OpenSSL
//! 1.1.1. OpenSSL 3.5's providers refuse a buffer one byte short
//! themselves; the check keeps the bound the crate's own, whichever
//! provider signs.
//!
//! # Examples
//!
//! An RSA signature over two pieces of data, verified:
//!
//! ```rust
//! use atomos_openssl::hash::MessageDigest;
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::sign::{Signer, Verifier};
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! let key = PKey::generate_rsa(2048)?;
//! let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
//! signer.update(b"hello, ")?;
//! signer.update(b"world")?;
//! let signature = signer.sign_to_vec()?;
//!
//! let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
//! verifier.update(b"hello, world")?;
//! assert!(verifier.verify(&signature)?);
//! # Ok(()) }
//! ```
//!
//! An HMAC, compared in constant time (a [`Verifier`] checks no MAC):
//!
//! ```rust
//! use atomos_openssl::hash::MessageDigest;
//! use atomos_openssl::memcmp;
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::sign::Signer;
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! let key = PKey::hmac(b"a secret")?;
//! let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
//! signer.update(b"hello, world")?;
//! let mac = signer.sign_to_vec()?;
//! # let expected = mac.clone();
//! assert!(memcmp::eq(&mac, &expected));
//! # Ok(()) }
//! ```

use core::ffi::c_int;
use std::ffi::CStr;
use std::fmt;
use std::marker::PhantomData;
use std::ptr;

use crate::error::{ErrorStack, Refusal};
use crate::hash::MessageDigest;
use crate::ossl_param::OsslParamBuilder;
use crate::pkey::{HasPrivate, HasPublic, PKeyRef};
use crate::pkey_ctx::{NonceType, set_param};
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::rsa::Padding;
use crate::{cvt, cvt_p};

/// Signs data, or computes its MAC, with a key.
pub struct Signer<'a> {
    /// The digest context, owned: freed when the signer is dropped.
    digest_context: *mut ffi::EVP_MD_CTX,
    /// The key's context, owned by the digest context.
    key_context: *mut ffi::EVP_PKEY_CTX,
    /// The lifetime callers name the signer by; the context holds a
    /// reference of its own to the key.
    lifetime: PhantomData<&'a ()>,
}

// SAFETY: OS-9: the contexts are used from one thread at a time where they
// change (`&mut self`); `sign` and `len`, through `&self`, finish a copy of
// the context OpenSSL makes, and leave the shared one as it was.
unsafe impl Sync for Signer<'_> {}
// SAFETY: OS-9: OpenSSL's contexts may be used from any thread.
unsafe impl Send for Signer<'_> {}

impl Drop for Signer<'_> {
    fn drop(&mut self) {
        // SAFETY: OS-5: the signer owns the digest context and frees it once,
        // here; the key's context is the digest context's and freed with it.
        unsafe { ffi::EVP_MD_CTX_free(self.digest_context) };
    }
}

impl fmt::Debug for Signer<'_> {
    /// The type's name alone; nothing of the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer").finish_non_exhaustive()
    }
}

/// The name of ML-DSA's context string parameter (FIPS 204, section 5.2).
const CONTEXT_STRING: &CStr = c"context-string";

/// The name of ECDSA's and DSA's nonce kind parameter (RFC 6979).
const NONCE_TYPE: &CStr = c"nonce-type";

/// The parameters of FIPS 204's context string `context`
/// (`context-string`), as an ML-DSA signer and verifier set them.
fn context_string(context: &[u8]) -> Result<crate::ossl_param::OsslParamArray, ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    builder.add_octet_string(CONTEXT_STRING, context)?;
    builder.finish()
}

/// The length of signature or MAC the digest context `context` makes, as
/// OpenSSL asks for it (`EVP_DigestSign` without a buffer).
///
/// # Safety
///
/// `context` is a live digest context prepared to sign.
// SAFETY: OS-3: the caller's contract: a live context.
unsafe fn signature_length(context: *mut ffi::EVP_MD_CTX) -> Result<usize, ErrorStack> {
    let mut length = 0;
    // SAFETY: OS-3: the caller's contract. OS-6: a null buffer asks for the
    // length alone, which OpenSSL writes to `length`.
    cvt(unsafe { ffi::EVP_DigestSign(context, ptr::null_mut(), &raw mut length, ptr::null(), 0) })?;
    Ok(length)
}

impl Signer<'_> {
    /// `EVP_DigestSignInit()` (`openssl/evp.h`): a signer with `pkey` over
    /// the digest `digest`.
    ///
    /// Ed25519 and Ed448 take no digest: [`Signer::new_without_digest`].
    ///
    /// # Errors
    ///
    /// If the key cannot sign over the digest.
    #[doc(alias = "EVP_DigestSignInit")]
    pub fn new<'a, T>(digest: MessageDigest, pkey: &PKeyRef<T>) -> Result<Signer<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        Self::with_digest(Some(digest), pkey)
    }

    /// `EVP_DigestSignInit()` (`openssl/evp.h`): a signer with `pkey`
    /// without a digest: Ed25519 and Ed448, which sign the message itself
    /// ([`Signer::sign_oneshot_to_vec`]).
    ///
    /// # Errors
    ///
    /// If the key cannot sign without a digest.
    #[doc(alias = "EVP_DigestSignInit")]
    pub fn new_without_digest<'a, T>(pkey: &PKeyRef<T>) -> Result<Signer<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        Self::with_digest(None, pkey)
    }

    /// A signer with `pkey` over `digest`, if any (`EVP_DigestSignInit`).
    fn with_digest<'a, T>(
        digest: Option<MessageDigest>,
        pkey: &PKeyRef<T>,
    ) -> Result<Signer<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        crate::init();
        let digest = digest.map_or(Ok(ptr::null()), MessageDigest::as_ptr)?;
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let digest_context = cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let mut key_context: *mut ffi::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: OS-3: the digest context is live, made above, and the key
        // is live for the call; the key's context OpenSSL makes takes a
        // reference of its own to the key and belongs to the digest context.
        // A null digest asks for none, a null engine for the default.
        let prepared = unsafe {
            ffi::EVP_DigestSignInit(
                digest_context,
                &raw mut key_context,
                digest,
                ptr::null_mut(),
                pkey.as_ptr(),
            )
        };
        if prepared != 1 || key_context.is_null() {
            // SAFETY: OS-5: the digest context is freed once, here, on the
            // path where no signer owns it.
            unsafe { ffi::EVP_MD_CTX_free(digest_context) };
            return Err(ErrorStack::get());
        }
        Ok(Signer {
            digest_context,
            key_context,
            lifetime: PhantomData,
        })
    }

    /// `EVP_PKEY_CTX_set_rsa_padding()` (`openssl/rsa.h`): sets the padding
    /// of an RSA signature.
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    #[doc(alias = "EVP_PKEY_CTX_set_rsa_padding")]
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the key's context lives as long as the signer, and
        // is reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_padding(self.key_context, padding.as_raw()) })?;
        Ok(())
    }

    /// `EVP_PKEY_CTX_settable_params()`, `EVP_PKEY_CTX_set_params()`
    /// (`openssl/evp.h`) and `OSSL_PARAM_locate_const()` (`openssl/params.h`):
    /// sets how ECDSA chooses its nonce (`nonce-type`):
    /// [`NonceType::DETERMINISTIC_K`], RFC 6979's, so that the same key and
    /// message give the same signature.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsettable`] for a key whose scheme takes no nonce kind
    /// (ML-DSA, Ed25519); OpenSSL's error where it cannot hold the
    /// parameter.
    #[doc(alias = "EVP_PKEY_CTX_settable_params")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "OSSL_PARAM_locate_const")]
    pub fn set_nonce_type(&mut self, nonce_type: NonceType) -> Result<(), ErrorStack> {
        let mut builder = OsslParamBuilder::new()?;
        builder.add_uint(NONCE_TYPE, nonce_type.as_raw())?;
        let params = builder.finish()?;
        // SAFETY: OS-3: the key's context lives as long as the signer, and
        // is reached through `&mut`.
        unsafe { set_param(self.key_context, NONCE_TYPE, &params) }
    }

    /// `EVP_PKEY_CTX_settable_params()`, `EVP_PKEY_CTX_set_params()`
    /// (`openssl/evp.h`) and `OSSL_PARAM_locate_const()` (`openssl/params.h`):
    /// sets the context string an ML-DSA signature is made under (FIPS 204,
    /// section 5.2, `context-string`): at most 255 bytes, which the verifier
    /// must name alike.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsettable`] for a key whose scheme takes no context
    /// string (ECDSA, RSA); OpenSSL's error where the scheme refuses it: a
    /// context longer than 255 bytes.
    #[doc(alias = "EVP_PKEY_CTX_settable_params")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "OSSL_PARAM_locate_const")]
    pub fn set_context_string(&mut self, context: &[u8]) -> Result<(), ErrorStack> {
        let params = context_string(context)?;
        // SAFETY: OS-3: the key's context lives as long as the signer, and
        // is reached through `&mut`.
        unsafe { set_param(self.key_context, CONTEXT_STRING, &params) }
    }

    /// `EVP_DigestUpdate()` (`openssl/evp.h`): feeds `data` into the
    /// signature.
    ///
    /// Ed25519 and Ed448 sign the message whole:
    /// [`Signer::sign_oneshot_to_vec`].
    ///
    /// # Errors
    ///
    /// If the key signs no stream of data.
    #[doc(alias = "EVP_DigestUpdate")]
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the digest context is live and reached through
        // `&mut`. OS-6: OpenSSL reads `data.len()` bytes, the slice's own
        // length.
        cvt(unsafe {
            ffi::EVP_DigestUpdate(self.digest_context, data.as_ptr().cast(), data.len())
        })?;
        Ok(())
    }

    /// The length a buffer needs for the signature; the signature itself
    /// may be shorter (an ECDSA one), and [`Signer::sign`] says how long.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot say.
    pub(crate) fn len(&self) -> Result<usize, ErrorStack> {
        // SAFETY: OS-3: the digest context is live and prepared to sign; the
        // length is asked of a copy OpenSSL makes, so `&self` suffices.
        unsafe { signature_length(self.digest_context) }
    }

    /// Refuses `buffer` if it is shorter than the signature may be, before
    /// OpenSSL is asked to sign into it: the bound is the crate's own, not
    /// each provider's (HMAC's, CMAC's and Poly1305's wrote past it in
    /// OpenSSL 1.1.1).
    fn check_output_length(&self, buffer: &[u8]) -> Result<(), ErrorStack> {
        if buffer.len() < self.len()? {
            return Err(ErrorStack::refused(Refusal::ShortBuffer(
                "signature output buffer is too small",
            )));
        }
        Ok(())
    }

    /// `EVP_DigestSign()` and `EVP_DigestSignFinal()` (`openssl/evp.h`):
    /// writes the signature of the data fed in into `buffer`, and returns
    /// its length (`EVP_DigestSignFinal`, after `EVP_DigestSign` was asked
    /// the length a buffer needs); the signer may sign again.
    ///
    /// # Errors
    ///
    /// If `buffer` is shorter than the signature OpenSSL says it writes,
    /// or the key signs no stream of data.
    #[doc(alias = "EVP_DigestSign")]
    #[doc(alias = "EVP_DigestSignFinal")]
    pub fn sign(&self, buffer: &mut [u8]) -> Result<usize, ErrorStack> {
        self.check_output_length(buffer)?;
        let mut length = buffer.len();
        // SAFETY: OS-3: the digest context is live; OpenSSL finishes a copy
        // of it, so `&self` suffices. OS-6: the buffer is passed with its
        // own length, at least what OpenSSL asked for above, and OpenSSL
        // writes back what it wrote.
        cvt(unsafe {
            ffi::EVP_DigestSignFinal(self.digest_context, buffer.as_mut_ptr(), &raw mut length)
        })?;
        Ok(length)
    }

    /// `EVP_DigestSign()` and `EVP_DigestSignFinal()` (`openssl/evp.h`): the
    /// signature of the data fed in.
    ///
    /// # Errors
    ///
    /// As `Signer::sign`.
    #[doc(alias = "EVP_DigestSign")]
    #[doc(alias = "EVP_DigestSignFinal")]
    pub fn sign_to_vec(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut signature = vec![0; self.len()?];
        let length = self.sign(&mut signature)?;
        signature.truncate(length);
        Ok(signature)
    }

    /// Writes the signature of `data` into `signature`, and returns its
    /// length (`EVP_DigestSign`): the one way Ed25519 and Ed448 sign.
    ///
    /// # Errors
    ///
    /// If `signature` is shorter than `Signer::len`, or the signer has
    /// signed in one go before.
    pub(crate) fn sign_oneshot(
        &mut self,
        signature: &mut [u8],
        data: &[u8],
    ) -> Result<usize, ErrorStack> {
        self.check_output_length(signature)?;
        let mut length = signature.len();
        // SAFETY: OS-3: the digest context is live and reached through
        // `&mut`. OS-6: the signature's buffer is passed with its own length,
        // at least what OpenSSL asked for above, and OpenSSL writes back
        // what it wrote; it reads `data.len()` bytes.
        cvt(unsafe {
            ffi::EVP_DigestSign(
                self.digest_context,
                signature.as_mut_ptr(),
                &raw mut length,
                data.as_ptr(),
                data.len(),
            )
        })?;
        Ok(length)
    }

    /// `EVP_DigestSign()` (`openssl/evp.h`): the signature of `data`, made
    /// in one go.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the key cannot sign `data`, or the signer has
    /// signed in one go before.
    #[doc(alias = "EVP_DigestSign")]
    pub fn sign_oneshot_to_vec(&mut self, data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut signature = vec![0; self.len()?];
        let length = self.sign_oneshot(&mut signature, data)?;
        signature.truncate(length);
        Ok(signature)
    }
}

/// Checks a signature over data with a public key.
pub struct Verifier<'a> {
    /// The digest context, owned: freed when the verifier is dropped.
    digest_context: *mut ffi::EVP_MD_CTX,
    /// The key's context, owned by the digest context.
    key_context: *mut ffi::EVP_PKEY_CTX,
    /// The key's borrow; the context holds a reference of its own to it.
    lifetime: PhantomData<&'a ()>,
}

// SAFETY: OS-9: the contexts are used from one thread at a time where they
// change (`&mut self`); `verify`, through `&self`, finishes a copy of the
// context OpenSSL makes, and leaves the shared one as it was.
unsafe impl Sync for Verifier<'_> {}
// SAFETY: OS-9: OpenSSL's contexts may be used from any thread.
unsafe impl Send for Verifier<'_> {}

impl Drop for Verifier<'_> {
    fn drop(&mut self) {
        // SAFETY: OS-5: the verifier owns the digest context and frees it
        // once, here; the key's context is the digest context's and freed
        // with it.
        unsafe { ffi::EVP_MD_CTX_free(self.digest_context) };
    }
}

impl fmt::Debug for Verifier<'_> {
    /// The type's name alone; nothing of the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

/// OpenSSL's answer to a verification: 1 a signature that holds, 0 one
/// that does not (its queued reason dropped), and below 0 an error.
pub(crate) fn verified(answer: c_int) -> Result<bool, ErrorStack> {
    match answer {
        1 => Ok(true),
        0 => {
            drop(ErrorStack::get());
            Ok(false)
        }
        _ => Err(ErrorStack::get()),
    }
}

impl<'a> Verifier<'a> {
    /// `EVP_DigestVerifyInit()` (`openssl/evp.h`): a verifier with `pkey`
    /// over the digest `digest`.
    ///
    /// Ed25519 and Ed448 take no digest: [`Verifier::new_without_digest`].
    ///
    /// # Errors
    ///
    /// If the key cannot verify over the digest.
    #[doc(alias = "EVP_DigestVerifyInit")]
    pub fn new<T>(digest: MessageDigest, pkey: &'a PKeyRef<T>) -> Result<Verifier<'a>, ErrorStack>
    where
        T: HasPublic,
    {
        Verifier::with_digest(Some(digest), pkey)
    }

    /// `EVP_DigestVerifyInit()` (`openssl/evp.h`): a verifier with `pkey`
    /// without a digest: Ed25519 and Ed448 ([`Verifier::verify_oneshot`]).
    ///
    /// # Errors
    ///
    /// If the key cannot verify without a digest.
    #[doc(alias = "EVP_DigestVerifyInit")]
    pub fn new_without_digest<T>(pkey: &'a PKeyRef<T>) -> Result<Verifier<'a>, ErrorStack>
    where
        T: HasPublic,
    {
        Verifier::with_digest(None, pkey)
    }

    /// A verifier with `pkey` over `digest`, if any (`EVP_DigestVerifyInit`).
    fn with_digest<T>(
        digest: Option<MessageDigest>,
        pkey: &'a PKeyRef<T>,
    ) -> Result<Verifier<'a>, ErrorStack>
    where
        T: HasPublic,
    {
        crate::init();
        let digest = digest.map_or(Ok(ptr::null()), MessageDigest::as_ptr)?;
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let digest_context = cvt_p(unsafe { ffi::EVP_MD_CTX_new() })?;
        let mut key_context: *mut ffi::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: OS-3: the digest context is live, made above, and the key
        // is live for the call; the key's context OpenSSL makes takes a
        // reference of its own to the key and belongs to the digest context.
        // A null digest asks for none, a null engine for the default.
        let prepared = unsafe {
            ffi::EVP_DigestVerifyInit(
                digest_context,
                &raw mut key_context,
                digest,
                ptr::null_mut(),
                pkey.as_ptr(),
            )
        };
        if prepared != 1 || key_context.is_null() {
            // SAFETY: OS-5: the digest context is freed once, here, on the
            // path where no verifier owns it.
            unsafe { ffi::EVP_MD_CTX_free(digest_context) };
            return Err(ErrorStack::get());
        }
        Ok(Verifier {
            digest_context,
            key_context,
            lifetime: PhantomData,
        })
    }

    /// `EVP_PKEY_CTX_set_rsa_padding()` (`openssl/rsa.h`): sets the padding
    /// of an RSA signature.
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    #[doc(alias = "EVP_PKEY_CTX_set_rsa_padding")]
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the key's context lives as long as the verifier, and
        // is reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_padding(self.key_context, padding.as_raw()) })?;
        Ok(())
    }

    /// `EVP_PKEY_CTX_set_rsa_padding()`, `EVP_PKEY_CTX_set_rsa_mgf1_md()` and
    /// `EVP_PKEY_CTX_set_rsa_pss_saltlen()` (`openssl/rsa.h`): sets
    /// RSASSA-PSS (RFC 8017, section 8.1) as the scheme of the RSA
    /// signature, its mask generated by MGF1 over `mgf1` and its salt `salt`
    /// bytes long. A verifier's alone: a [`Signer`] has no such setter. A
    /// key restricted to PSS, or one on P-521, could still sign through the
    /// binding by OpenSSL's defaults; that atomos never makes such a
    /// signature is `atomos-cryptography`'s to hold, whose keys sign only by
    /// the kinds its policy names. A salt is at most as long as the key's
    /// modulus, which no key of 524,280 bits or fewer outgrows, so its
    /// length is a `u16`.
    ///
    /// # Errors
    ///
    /// If the key is no RSA key, or an RSA key restricted to PSS whose
    /// parameters forbid the digest or a salt that short, or OpenSSL offers
    /// no such MGF1 digest (one its configuration forbids).
    #[doc(alias = "EVP_PKEY_CTX_set_rsa_padding")]
    #[doc(alias = "EVP_PKEY_CTX_set_rsa_mgf1_md")]
    #[doc(alias = "EVP_PKEY_CTX_set_rsa_pss_saltlen")]
    pub fn set_rsa_pss(&mut self, mgf1: MessageDigest, salt: u16) -> Result<(), ErrorStack> {
        let mgf1 = mgf1.as_ptr()?;
        // SAFETY: OS-3: the key's context lives as long as the verifier, and
        // is reached through `&mut`; the padding is OpenSSL's own constant.
        cvt(unsafe {
            ffi::EVP_PKEY_CTX_set_rsa_padding(self.key_context, ffi::RSA_PKCS1_PSS_PADDING)
        })?;
        // SAFETY: OS-3: the key's context as above; the digest is fetched
        // once and kept, live for the program.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_mgf1_md(self.key_context, mgf1) })?;
        // SAFETY: OS-3: the key's context as above; the length is a `u16`,
        // which an `int` holds whole.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_pss_saltlen(self.key_context, c_int::from(salt)) })?;
        Ok(())
    }

    /// `EVP_PKEY_CTX_settable_params()`, `EVP_PKEY_CTX_set_params()`
    /// (`openssl/evp.h`) and `OSSL_PARAM_locate_const()` (`openssl/params.h`):
    /// sets the context string the ML-DSA signature was made under (FIPS
    /// 204, section 5.2, `context-string`): a signature made under another
    /// does not verify.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsettable`] for a key whose scheme takes no context
    /// string (ECDSA, RSA); OpenSSL's error where the scheme refuses it: a
    /// context longer than 255 bytes.
    #[doc(alias = "EVP_PKEY_CTX_settable_params")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "OSSL_PARAM_locate_const")]
    pub fn set_context_string(&mut self, context: &[u8]) -> Result<(), ErrorStack> {
        let params = context_string(context)?;
        // SAFETY: OS-3: the key's context lives as long as the verifier, and
        // is reached through `&mut`.
        unsafe { set_param(self.key_context, CONTEXT_STRING, &params) }
    }

    /// `EVP_DigestUpdate()` (`openssl/evp.h`): feeds `data` into the
    /// verification.
    ///
    /// Ed25519 and Ed448 verify the message whole:
    /// [`Verifier::verify_oneshot`].
    ///
    /// # Errors
    ///
    /// If the key verifies no stream of data.
    #[doc(alias = "EVP_DigestUpdate")]
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the digest context is live and reached through
        // `&mut`. OS-6: OpenSSL reads `data.len()` bytes, the slice's own
        // length.
        cvt(unsafe {
            ffi::EVP_DigestUpdate(self.digest_context, data.as_ptr().cast(), data.len())
        })?;
        Ok(())
    }

    /// `EVP_DigestVerifyFinal()` (`openssl/evp.h`): whether `signature` is a
    /// signature of the data fed in.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot read the signature as one of the key's kind.
    #[doc(alias = "EVP_DigestVerifyFinal")]
    pub fn verify(&self, signature: &[u8]) -> Result<bool, ErrorStack> {
        // SAFETY: OS-3: the digest context is live; OpenSSL finishes a copy
        // of it, so `&self` suffices. OS-6: it reads `signature.len()`
        // bytes, the slice's own length.
        verified(unsafe {
            ffi::EVP_DigestVerifyFinal(self.digest_context, signature.as_ptr(), signature.len())
        })
    }

    /// `EVP_DigestVerify()` (`openssl/evp.h`): whether `signature` is a
    /// signature of `data`, checked in one go: the one way Ed25519 and
    /// Ed448 verify.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot read the signature as one of the key's kind.
    #[doc(alias = "EVP_DigestVerify")]
    pub fn verify_oneshot(&mut self, signature: &[u8], data: &[u8]) -> Result<bool, ErrorStack> {
        // SAFETY: OS-3: the digest context is live and reached through
        // `&mut`. OS-6: OpenSSL reads `signature.len()` and `data.len()`
        // bytes, the slices' own lengths.
        verified(unsafe {
            ffi::EVP_DigestVerify(
                self.digest_context,
                signature.as_ptr(),
                signature.len(),
                data.as_ptr(),
                data.len(),
            )
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::{Signer, Verifier};
    use crate::bn::{BigNum, BigNumContext};
    use crate::ec::{EcGroup, EcPoint, PointConversionForm};
    use crate::error::{ErrorStack, Refusal};
    use crate::hash::MessageDigest;
    use crate::nid::Nid;
    use crate::pkey::{Id, KeyType, PKey, Private, Public};
    use crate::pkey_ctx::NonceType;
    use crate::rsa::Padding;

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::generate_ec(&group).expect("a key")
    }

    /// Whether `said` is the crate's refusal of the parameter `name`.
    fn unsettable(said: Result<(), ErrorStack>, name: &str) -> bool {
        matches!(said.map_err(|error| error.refusal()), Err(Some(Refusal::Unsettable(n))) if n == name)
    }

    /// Verifies: REQ-CRYPTO-273, REQ-CRYPTO-275. Technique: decision-table. Oracle: specification.
    ///
    /// A parameter the key's scheme does not know is refused, never ignored
    /// (archreview-r46 Q2-2). The rules: each scheme, each parameter: known,
    /// unknown. The specification: the schemes' parameters, OpenSSL's
    /// EVP_SIGNATURE-ECDSA(7) and EVP_SIGNATURE-ML-DSA(7).
    #[test]
    fn a_signer_sets_a_parameter_its_scheme_takes_and_refuses_one_it_does_not() {
        let ecdsa = p256();
        let ml_dsa = PKey::private_key_from_seed(KeyType::ML_DSA_87, &[7; 32]).expect("a key");
        let mut signer = Signer::new(MessageDigest::sha256(), &ecdsa).expect("a signer");
        signer
            .set_nonce_type(NonceType::DETERMINISTIC_K)
            .expect("ECDSA takes a nonce kind");
        assert!(unsettable(
            signer.set_context_string(b"atomos"),
            "context-string"
        ));
        let mut signer = Signer::new_without_digest(&ml_dsa).expect("a signer");
        signer
            .set_context_string(b"atomos")
            .expect("ML-DSA takes a context string");
        assert!(unsettable(
            signer.set_nonce_type(NonceType::DETERMINISTIC_K),
            "nonce-type"
        ));
        // Nothing is left on the queue by a refusal.
        assert!(ErrorStack::get().errors().is_empty());
        let mut verifier = Verifier::new(MessageDigest::sha256(), &ecdsa).expect("a verifier");
        assert!(unsettable(
            verifier.set_context_string(b"atomos"),
            "context-string"
        ));
        let mut verifier = Verifier::new_without_digest(&ml_dsa).expect("a verifier");
        verifier
            .set_context_string(b"atomos")
            .expect("ML-DSA takes a context string");
    }

    /// An HMAC case: the MD5 key, the SHA-1 key, the data, and the two
    /// MACs in hexadecimal.
    type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a str, &'a str);

    /// The HMAC of `data` under `key` over `digest`.
    fn hmac(digest: MessageDigest, key: &[u8], data: &[u8]) -> String {
        let key = PKey::hmac(key).expect("an HMAC key");
        let mut signer = Signer::new(digest, &key).expect("a signer");
        signer.update(data).expect("fed");
        atomos_hexadecimal::encode(signer.sign_to_vec().expect("a MAC"))
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn the_hmacs_of_rfc_2202_are_computed() {
        let long_key = [0xaa; 80];
        // The key, the data, and the HMAC-MD5 and HMAC-SHA1 of RFC 2202's
        // cases 1, 2, 6 and 7; case 1 keys each with its digest's length.
        let cases: [Case<'_>; 4] = [
            (
                &[0x0b; 16],
                &[0x0b; 20],
                b"Hi There",
                "9294727a3638bb1c13f48ef8158bfc9d",
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                b"Jefe",
                b"Jefe",
                b"what do ya want for nothing?",
                "750c783e6ab0b503eaa86e310a5db738",
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                &long_key,
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
                "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            ),
            (
                &long_key,
                &long_key,
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
                "6f630fad67cda0ee1fb1f562db3aa53e",
                "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
            ),
        ];
        for (md5_key, sha1_key, data, md5, sha1) in cases {
            assert_eq!(hmac(MessageDigest::md5(), md5_key, data), md5);
            assert_eq!(hmac(MessageDigest::sha1(), sha1_key, data), sha1);
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_ecdsa_signature_verifies_over_its_data_and_not_over_other_data() {
        let key = p256();
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        signer.update(b"hello world").expect("fed");
        let signature = signer.sign_to_vec().expect("signed");
        assert!(signature.len() <= signer.len().expect("the bound"));

        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.update(b"hello world").expect("fed");
        assert!(verifier.verify(&signature).expect("checked"));
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.update(b"hello there").expect("fed");
        assert!(!verifier.verify(&signature).expect("checked"));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: syntax. Oracle: specification.
    #[test]
    fn a_signature_openssl_cannot_read_is_an_error_not_a_refusal() {
        let key = p256();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.update(b"data").expect("fed");
        assert!(verifier.verify(b"no DER").is_err());
        assert!(verifier.verify_oneshot(b"no DER", b"data").is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: state-transition. Oracle: relation.
    #[test]
    fn an_ed25519_signature_is_made_and_verified_in_one_go_only() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        let mut signer = Signer::new_without_digest(&key).expect("a signer");
        let signature = signer.sign_oneshot_to_vec(b"hello world").expect("signed");
        assert_eq!(signature.len(), 64);
        assert!(signer.update(b"a stream").is_err());
        assert!(signer.sign(&mut [0; 64]).is_err(), "no stream to finish");

        // A verifier checks in one go once: each check has its own.
        let mut verifier = Verifier::new_without_digest(&key).expect("a verifier");
        assert!(
            verifier
                .verify_oneshot(&signature, b"hello world")
                .expect("checked")
        );
        let mut verifier = Verifier::new_without_digest(&key).expect("a verifier");
        assert!(
            !verifier
                .verify_oneshot(&signature, b"hello there")
                .expect("checked")
        );
        assert!(verifier.update(b"a stream").is_err());
    }

    /// Verifies: REQ-CRYPTO-273. Technique: partition. Oracle: specification.
    #[test]
    fn a_digest_ed25519_takes_none_of_is_refused() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        assert!(Signer::new(MessageDigest::sha256(), &key).is_err());
        assert!(Verifier::new(MessageDigest::sha256(), &key).is_err());
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-273. Technique: partition. Oracle: relation.
    #[test]
    fn an_rsa_pkcs1_signature_verifies_and_rsa_padding_is_refused_for_ec() {
        let key = PKey::generate_rsa(2048).expect("a key");
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        signer.set_rsa_padding(Padding::PKCS1).expect("PKCS 1");
        let signature = signer.sign_oneshot_to_vec(b"data").expect("signed");
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.set_rsa_padding(Padding::PKCS1).expect("PKCS 1");
        assert!(
            verifier
                .verify_oneshot(&signature, b"data")
                .expect("checked")
        );

        let key = p256();
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        assert!(signer.set_rsa_padding(Padding::PKCS1).is_err());
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        assert!(verifier.set_rsa_padding(Padding::PKCS1).is_err());
    }

    /// `openssl` run with `arguments` in `directory`, whatever its exit:
    /// the reference implementation the binding's tests hold it to -- the
    /// signer of a scheme this binding only verifies, the decryption of a
    /// seed it encrypts (`tpm_credential`).
    pub(crate) fn openssl_run(directory: &Path, arguments: &[&str]) -> std::process::Output {
        atomos_testkit::run::command("openssl")
            .args(arguments)
            .current_dir(directory)
            .output()
            .expect("openssl runs")
    }

    /// `openssl` run with `arguments` in `directory`, and ended well.
    pub(crate) fn openssl(directory: &Path, arguments: &[&str]) {
        let done = openssl_run(directory, arguments);
        assert!(
            done.status.success(),
            "openssl {arguments:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    /// The public half of the key `openssl genpkey` makes in `directory`
    /// with `options`, and its signature of `message` made by `openssl
    /// dgst` with `signing`.
    fn signed_by_openssl(
        directory: &Path,
        options: &[&str],
        signing: &[&str],
        message: &[u8],
    ) -> (PKey<Public>, Vec<u8>) {
        let mut generating = vec!["genpkey", "-out", "key.pem"];
        generating.extend_from_slice(options);
        openssl(directory, &generating);
        openssl(
            directory,
            &["pkey", "-in", "key.pem", "-pubout", "-out", "public.pem"],
        );
        std::fs::write(directory.join("message"), message).expect("written");
        let mut dgst = vec!["dgst", "-sign", "key.pem", "-out", "signature"];
        dgst.extend_from_slice(signing);
        dgst.push("message");
        openssl(directory, &dgst);
        let public = std::fs::read(directory.join("public.pem")).expect("the key");
        let key = PKey::public_key_from_pem(&public).expect("a public key");
        let signature = std::fs::read(directory.join("signature")).expect("the signature");
        (key, signature)
    }

    /// Verifies: REQ-SIGN-154. Technique: partition. Oracle: reference.
    ///
    /// An RSASSA-PSS signature someone else made verifies under the
    /// digest, the MGF1 digest and the salt length it was made with, and
    /// under no other, each parameter changed one at a time; a key of
    /// another kind refuses the scheme. The reference is the `openssl`
    /// command's signature (RFC 8017, section 8.1).
    #[test]
    fn an_rsa_pss_signature_verifies_under_its_own_mask_and_salt_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let (key, signature) = signed_by_openssl(
            directory.path(),
            &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            &[
                "-sha384",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_mgf1_md:sha384",
                "-sigopt",
                "rsa_pss_saltlen:48",
            ],
            b"a list",
        );
        assert_eq!(key.id(), Id::RSA);
        let judged = |digest: MessageDigest, mgf1: MessageDigest, salt: u16, message: &[u8]| {
            let mut verifier = Verifier::new(digest, &key).expect("a verifier");
            verifier.set_rsa_pss(mgf1, salt).expect("PSS");
            verifier.update(message).expect("fed");
            verifier.verify(&signature).expect("checked")
        };
        let sha384 = MessageDigest::sha384;
        assert!(judged(sha384(), sha384(), 48, b"a list"));
        assert!(!judged(sha384(), sha384(), 48, b"a lisT"));
        assert!(!judged(sha384(), sha384(), 32, b"a list"));
        assert!(!judged(sha384(), MessageDigest::sha256(), 48, b"a list"));
        assert!(!judged(MessageDigest::sha512(), sha384(), 48, b"a list"));
        let mut pkcs1 = Verifier::new(sha384(), &key).expect("a verifier");
        pkcs1.set_rsa_padding(Padding::PKCS1).expect("PKCS 1");
        assert!(
            !pkcs1
                .verify_oneshot(&signature, b"a list")
                .expect("checked"),
            "a PSS signature is no PKCS 1 v1.5 signature"
        );

        let key = p256();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        assert!(verifier.set_rsa_pss(MessageDigest::sha256(), 32).is_err());
    }

    /// Verifies: REQ-SIGN-154. Technique: partition. Oracle: reference.
    ///
    /// A key restricted to PSS (RFC 4055, `id-RSASSA-PSS`) is told by its
    /// kind, and verifies a PSS signature it made; the reference is the
    /// `openssl` command's key and signature.
    #[test]
    fn a_key_restricted_to_pss_is_its_own_kind_and_verifies_pss() {
        let directory = tempfile::tempdir().expect("a directory");
        let (key, signature) = signed_by_openssl(
            directory.path(),
            &["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"],
            &[
                "-sha256",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_mgf1_md:sha256",
                "-sigopt",
                "rsa_pss_saltlen:32",
            ],
            b"a list",
        );
        assert_eq!(key.id(), Id::RSA_PSS);
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier
            .set_rsa_pss(MessageDigest::sha256(), 32)
            .expect("PSS");
        assert!(
            verifier
                .verify_oneshot(&signature, b"a list")
                .expect("checked")
        );
    }

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
    #[test]
    fn debug_shows_nothing_of_the_key() {
        let key = PKey::hmac(b"a secret").expect("HMAC");
        let signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        assert_eq!(format!("{signer:?}"), "Signer { .. }");
        let key = p256();
        let verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        assert_eq!(format!("{verifier:?}"), "Verifier { .. }");
    }

    // The buffers below are prefixes of longer ones, so that a write past
    // the end of the slice a signer is given shows in the bytes after it
    // instead of corrupting memory (openssl pull request 2740).

    /// The byte a buffer holds before a signer is given it.
    const UNWRITTEN: u8 = 0xaa;

    /// How many bytes follow the slice a signer is given, to show a write
    /// past it.
    const BEYOND: usize = 16;

    /// The message the signature keys of the bound's test sign.
    const MESSAGE: &[u8] = b"hello";

    /// OpenSSL's `NID_poly1305` (`openssl/obj_mac.h`): a kind of MAC key
    /// the crate names no [`Id`] for, reachable through `Id::from_raw`,
    /// whose provider wrote past a short buffer in OpenSSL 1.1.1, as
    /// openssl pull request 2740 says.
    const POLY1305: Id = Id::from_raw(1061);

    /// OpenSSL's `NID_siphash` (`openssl/obj_mac.h`): the other kind of MAC
    /// key reachable so, signed through the same provider as Poly1305.
    const SIPHASH: Id = Id::from_raw(1062);

    /// The way a signer writes into a caller's buffer.
    #[derive(Debug, Clone, Copy)]
    enum Way {
        /// After the data was fed in: `Signer::sign`, `EVP_DigestSignFinal`.
        Stream,
        /// In one go: `Signer::sign_oneshot`, `EVP_DigestSign`.
        OneGo,
    }

    /// A key a signer can hold; the digest it signs over and the message
    /// it signs; the length a buffer needs for its signature, as the
    /// scheme's standard says; for a MAC's key, which no verifier checks,
    /// the MAC's known answer in hexadecimal; and the ways it signs.
    struct Signing {
        name: &'static str,
        key: PKey<Private>,
        digest: Option<MessageDigest>,
        message: &'static [u8],
        maximum: usize,
        answer: Option<&'static str>,
        ways: &'static [Way],
    }

    impl Signing {
        /// A signer of the key, the message fed in where it signs a stream.
        fn signer(&self, way: Way) -> Signer<'static> {
            let mut signer = match self.digest {
                Some(digest) => Signer::new(digest, &self.key),
                None => Signer::new_without_digest(&self.key),
            }
            .expect(self.name);
            if let Way::Stream = way {
                signer.update(self.message).expect(self.name);
            }
            signer
        }

        /// Signs the message by `signer`, `way`, into `buffer`, and
        /// returns the signature's length.
        fn signed_into(
            &self,
            signer: &mut Signer<'_>,
            way: Way,
            buffer: &mut [u8],
        ) -> Result<usize, ErrorStack> {
            match way {
                Way::Stream => signer.sign(buffer),
                Way::OneGo => signer.sign_oneshot(buffer, self.message),
            }
        }

        /// Whether `signature` is the key's over the message: a MAC its
        /// known answer, a signature as the key's verifier checks it.
        fn holds(&self, signature: &[u8]) -> bool {
            if let Some(answer) = self.answer {
                return atomos_hexadecimal::encode(signature) == answer;
            }
            let mut verifier = match self.digest {
                Some(digest) => Verifier::new(digest, &self.key),
                None => Verifier::new_without_digest(&self.key),
            }
            .expect(self.name);
            verifier
                .verify_oneshot(signature, self.message)
                .expect(self.name)
        }
    }

    /// The key of `hexadecimal` of the kind `id`, from its raw bytes.
    fn raw_key(hexadecimal: &str, id: Id) -> PKey<Private> {
        let bytes = atomos_hexadecimal::decode::<Vec<u8>>(hexadecimal).expect("hex");
        PKey::private_key_from_raw_bytes(&bytes, id).expect("a key")
    }

    /// Every kind of signing key the crate makes, and the MAC keys
    /// `Id::from_raw` reaches, each with the digest atomos signs over and the
    /// ways it signs: the MACs, ECDSA and RSA both ways; Ed25519 and Ed448,
    /// which sign the message whole (RFC 8032), and ML-DSA-87, as
    /// `atomos-cryptography` signs with it, in one go. The MACs' keys, messages
    /// and answers are known answers: RFC 4231's test case 2, RFC 8439's
    /// section 2.5.2, and the first 128-bit vector of the reference
    /// implementation of [`SIPHASH`]'s MAC (Aumasson and Bernstein,
    /// `vectors.h`). The lengths: a MAC's own; an ECDSA signature's DER of two
    /// integers one byte longer than the order (SEC 1, section C.5); the
    /// modulus (RFC 8017); RFC 8032's and FIPS 204's fixed lengths.
    fn signings() -> Vec<Signing> {
        let both: &[Way] = &[Way::Stream, Way::OneGo];
        let one_go: &[Way] = &[Way::OneGo];
        let p384 = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let sha256 = Some(MessageDigest::sha256());
        vec![
            Signing {
                name: "HMAC-SHA-512",
                key: PKey::hmac(b"Jefe").expect("HMAC"),
                digest: Some(MessageDigest::sha512()),
                message: b"what do ya want for nothing?",
                maximum: 64,
                answer: Some(
                    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                     9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
                ),
                ways: both,
            },
            Signing {
                name: "Poly1305",
                key: raw_key(
                    "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
                    POLY1305,
                ),
                digest: None,
                message: b"Cryptographic Forum Research Group",
                maximum: 16,
                answer: Some("a8061dc1305136c6c22b8baf0c0127a9"),
                ways: both,
            },
            Signing {
                name: "SipHash",
                key: raw_key("000102030405060708090a0b0c0d0e0f", SIPHASH),
                digest: None,
                message: b"",
                maximum: 16,
                answer: Some("a3817f04ba25a8e66df67214c7550293"),
                ways: both,
            },
            Signing {
                name: "ECDSA P-256",
                key: p256(),
                digest: sha256,
                message: MESSAGE,
                maximum: 72,
                answer: None,
                ways: both,
            },
            Signing {
                name: "ECDSA P-384",
                key: PKey::generate_ec(&p384).expect("P-384"),
                digest: Some(MessageDigest::sha384()),
                message: MESSAGE,
                maximum: 104,
                answer: None,
                ways: both,
            },
            Signing {
                name: "RSA-2048 PKCS 1",
                key: PKey::generate_rsa(2048).expect("RSA"),
                digest: sha256,
                message: MESSAGE,
                maximum: 256,
                answer: None,
                ways: both,
            },
            Signing {
                name: "Ed25519",
                key: PKey::generate_ed25519().expect("Ed25519"),
                digest: None,
                message: MESSAGE,
                maximum: 64,
                answer: None,
                ways: one_go,
            },
            Signing {
                name: "Ed448",
                key: PKey::private_key_from_raw_bytes(&[7; 57], Id::ED448).expect("Ed448"),
                digest: None,
                message: MESSAGE,
                maximum: 114,
                answer: None,
                ways: one_go,
            },
            Signing {
                name: "ML-DSA-87",
                key: PKey::private_key_from_seed(KeyType::ML_DSA_87, &[7; 32]).expect("ML-DSA"),
                digest: None,
                message: MESSAGE,
                maximum: 4627,
                answer: None,
                ways: one_go,
            },
        ]
    }

    /// Checks that a signer of `signing` needs the length its standard
    /// says; that it refuses, `way`, a buffer of none, one and one byte
    /// fewer, as the crate's own refusal, with nothing of the buffer
    /// written; and that the same signer then signs into a buffer of the
    /// length needed, nothing past it written, a signature that holds.
    fn check_bounded(signing: &Signing, way: Way) {
        let case = format!("{} {way:?}", signing.name);
        let mut signer = signing.signer(way);
        let maximum = signing.maximum;
        assert_eq!(
            signer.len().expect(&case),
            maximum,
            "{case}: the length needed"
        );
        for short in [0, 1, maximum - 1] {
            let mut buffer = vec![UNWRITTEN; maximum + BEYOND];
            let refused = signing
                .signed_into(&mut signer, way, &mut buffer[..short])
                .expect_err(&case);
            assert_eq!(
                refused.refusal(),
                Some(Refusal::ShortBuffer("signature output buffer is too small")),
                "{case}: {short} bytes"
            );
            assert!(
                buffer.iter().all(|&byte| byte == UNWRITTEN),
                "{case}: written into a buffer of {short} bytes"
            );
        }
        let mut buffer = vec![UNWRITTEN; maximum + BEYOND];
        let length = signing
            .signed_into(&mut signer, way, &mut buffer[..maximum])
            .expect(&case);
        assert!(
            length <= maximum,
            "{case}: {length} bytes said of {maximum}"
        );
        assert!(
            buffer[maximum..].iter().all(|&byte| byte == UNWRITTEN),
            "{case}: written past {maximum} bytes"
        );
        assert!(signing.holds(&buffer[..length]), "{case}: no signature");
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary, partition. Oracle: specification.
    ///
    /// A buffer shorter than a signature needs is the crate's own refusal,
    /// made before OpenSSL is asked to sign into it, and nothing of it is
    /// written (openssl pull request 2740, an out-of-bounds write of the
    /// MAC keys' providers); one of the length needed is signed into,
    /// nothing past it written, and the signature holds. The partition:
    /// every kind of signing key the crate makes and the MAC keys
    /// `Id::from_raw` reaches, each way it signs; the boundary: the length
    /// the scheme's standard says a buffer needs, one byte fewer, and the
    /// empty and one-byte buffers.
    #[test]
    fn a_buffer_short_of_the_signature_is_refused_by_the_crate_and_not_written() {
        for signing in signings() {
            for &way in signing.ways {
                check_bounded(&signing, way);
            }
        }
    }

    /// RFC 6979's P-384 key of appendix A.2.6: its private scalar, and its
    /// public point, uncompressed.
    const RFC_6979_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba\
                              9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
    const RFC_6979_U: &str = "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e\
                              06aae5286b300c64def8f0ea9055866064a254515480bc13\
                              8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9\
                              f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-272. Technique: partition. Oracle: specification.
    #[test]
    fn rfc_6979_s_p_384_key_signs_sample_with_its_deterministic_nonce() {
        // Appendix A.2.6, SHA-384, message "sample": r and s, in DER.
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new().expect("a context");
        let scalar =
            BigNum::from_slice(&atomos_hexadecimal::decode::<Vec<u8>>(RFC_6979_X).expect("hex"))
                .expect("x");
        let mut point = EcPoint::new(&group).expect("a point");
        point
            .mul_generator(&group, &scalar, &mut context)
            .expect("multiplied");
        let written = point
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
            .expect("written");
        assert_eq!(atomos_hexadecimal::encode(written), RFC_6979_U);
        let key = PKey::private_key_from_ec_scalar(&group, &scalar).expect("the key");
        let mut signer = Signer::new(MessageDigest::sha384(), &key).expect("a signer");
        signer
            .set_nonce_type(NonceType::DETERMINISTIC_K)
            .expect("deterministic");
        let signature = signer.sign_oneshot_to_vec(b"sample").expect("signed");
        assert_eq!(
            atomos_hexadecimal::encode(&signature),
            "3066023100\
             94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
             81a648152e44acf96e36dd1e80fabe46\
             023100\
             99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
             a329c145786e679e7b82c71a38628ac8"
        );
        // The public key alone, read from the point's bytes, verifies it.
        let point = EcPoint::from_bytes(
            &group,
            &atomos_hexadecimal::decode::<Vec<u8>>(RFC_6979_U).expect("hex"),
            &mut context,
        )
        .expect("on the curve");
        let public = PKey::public_key_from_ec_point(&group, &point).expect("the key");
        let mut verifier = Verifier::new(MessageDigest::sha384(), &public).expect("a verifier");
        assert!(
            verifier
                .verify_oneshot(&signature, b"sample")
                .expect("verified")
        );
        let mut verifier = Verifier::new(MessageDigest::sha384(), &public).expect("a verifier");
        assert!(
            !verifier
                .verify_oneshot(&signature, b"samples")
                .expect("checked")
        );
    }

    /// RFC 10073's known answers for ML-DSA-87 with ECDSA P-384 (appendix
    /// E), in `atomos-cryptography`'s data, the crate whose composite they
    /// are: one field a line, its name and its base64.
    fn rfc_10073() -> BTreeMap<&'static str, Vec<u8>> {
        include_str!("../../../atomos-cryptography/data/composite/id-MLDSA87-ECDSA-P384-SHA512.txt")
            .lines()
            .map(|line| {
                let (name, value) = line.split_once(' ').expect("a name and a value");
                (name, crate::base64::decode_block(value).expect("base64"))
            })
            .collect()
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn ml_dsa_87_s_half_of_rfc_10073_s_answer_verifies_under_its_context_string_alone() {
        // The composite signs M' -- its prefix, its label, the context's
        // length and the context, SHA-512 of the message -- with ML-DSA-87
        // under the label as FIPS 204's context string (RFC 10073, 2.2).
        let known = rfc_10073();
        let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
        let mut representative = b"CompositeAlgorithmSignatures2025".to_vec();
        representative.extend_from_slice(label);
        representative.push(0);
        representative.extend_from_slice(&crate::sha::sha512(&known["m"]));
        let public = PKey::public_key_from_raw_bytes_ex(KeyType::ML_DSA_87, &known["pk"][..2592])
            .expect("the RFC's key");
        let signature = &known["s"][..4627];
        let holds = |context: &[u8]| {
            let mut verifier = Verifier::new_without_digest(&public).expect("a verifier");
            verifier.set_context_string(context).expect("a context");
            verifier
                .verify_oneshot(signature, &representative)
                .unwrap_or(false)
        };
        assert!(holds(label));
        assert!(!holds(b""));
        assert!(!holds(b"COMPSIG-MLDSA87-ECDSA-P384-SHA51"));
        // Its seed, the first 32 bytes of the private key, gives the key;
        // what that key signs under the label verifies under it alone.
        let private = PKey::private_key_from_seed(KeyType::ML_DSA_87, &known["sk"][..32])
            .expect("the RFC's seed");
        assert_eq!(
            private.raw_public_key().expect("its public key"),
            known["pk"][..2592]
        );
        let mut signer = Signer::new_without_digest(&private).expect("a signer");
        signer.set_context_string(label).expect("a context");
        let made = signer.sign_oneshot_to_vec(b"a message").expect("signed");
        assert_eq!(made.len(), 4627);
        let mut verifier = Verifier::new_without_digest(&public).expect("a verifier");
        verifier.set_context_string(label).expect("a context");
        assert!(
            verifier
                .verify_oneshot(&made, b"a message")
                .expect("verified")
        );
        // FIPS 204 bounds a context string at 255 bytes: one longer is
        // refused before anything is signed or verified.
        assert!(signer.set_context_string(&[0; 256]).is_err());
        assert!(verifier.set_context_string(&[0; 256]).is_err());
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Signatures and MACs: a [`Signer`] signs data with a private key, or
//! computes its MAC with an HMAC key, and a [`Verifier`] checks a signature
//! with the public key (`EVP_DigestSign*`, `EVP_DigestVerify*`).
//!
//! A signature is written only into a buffer at least as long as OpenSSL
//! asks for: upstream's fix of 2026-12-18 (commit `9c5f077`) for MAC keys,
//! whose providers do not all bound their writes by the length given.
//!
//! # Examples
//!
//! An RSA signature over two pieces of data, verified:
//!
//! ```rust
//! use atomos_openssl::hash::MessageDigest;
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::rsa::Rsa;
//! use atomos_openssl::sign::{Signer, Verifier};
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! let key = PKey::from_rsa(Rsa::generate(2048)?)?;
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

use std::fmt;
use std::marker::PhantomData;
use std::ptr;

use crate::error::ErrorStack;
use crate::hash::MessageDigest;
use crate::pkey::{HasPrivate, HasPublic, PKeyRef};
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

#[expect(
    clippy::len_without_is_empty,
    reason = "the length of a signature to come, which is never empty"
)]
impl Signer<'_> {
    /// A signer with `pkey` over the digest `digest`.
    ///
    /// Ed25519 and Ed448 take no digest: [`Signer::new_without_digest`].
    ///
    /// # Errors
    ///
    /// If the key cannot sign over the digest.
    pub fn new<'a, T>(digest: MessageDigest, pkey: &PKeyRef<T>) -> Result<Signer<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        Self::with_digest(Some(digest), pkey)
    }

    /// A signer with `pkey` without a digest: Ed25519 and Ed448, which sign
    /// the message itself ([`Signer::sign_oneshot`]).
    ///
    /// # Errors
    ///
    /// If the key cannot sign without a digest.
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
                digest.map_or(ptr::null(), MessageDigest::as_ptr),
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

    /// Sets the padding of an RSA signature (`EVP_PKEY_CTX_set_rsa_padding`).
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the key's context lives as long as the signer, and
        // is reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_padding(self.key_context, padding.as_raw()) })?;
        Ok(())
    }

    /// Feeds `data` into the signature (`EVP_DigestUpdate`).
    ///
    /// Ed25519 and Ed448 sign the message whole: [`Signer::sign_oneshot`].
    ///
    /// # Errors
    ///
    /// If the key signs no stream of data.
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
    pub fn len(&self) -> Result<usize, ErrorStack> {
        // SAFETY: OS-3: the digest context is live and prepared to sign; the
        // length is asked of a copy OpenSSL makes, so `&self` suffices.
        unsafe { signature_length(self.digest_context) }
    }

    /// Refuses `buffer` if it is shorter than the signature may be: not
    /// every provider bounds its writes by the length it is given (HMAC,
    /// CMAC and Poly1305 did not in OpenSSL 1.1.1).
    fn check_output_length(&self, buffer: &[u8]) -> Result<(), ErrorStack> {
        if buffer.len() < self.len()? {
            return Err(ErrorStack::internal_error(
                "signature output buffer is too small",
            ));
        }
        Ok(())
    }

    /// Writes the signature of the data fed in into `buffer`, and returns
    /// its length (`EVP_DigestSignFinal`); the signer may sign again.
    ///
    /// # Errors
    ///
    /// If `buffer` is shorter than [`Signer::len`], or the key signs no
    /// stream of data.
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

    /// The signature of the data fed in.
    ///
    /// # Errors
    ///
    /// As [`Signer::sign`].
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
    /// If `signature` is shorter than [`Signer::len`], or the signer has
    /// signed in one go before.
    pub fn sign_oneshot(&mut self, signature: &mut [u8], data: &[u8]) -> Result<usize, ErrorStack> {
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

    /// The signature of `data`, made in one go.
    ///
    /// # Errors
    ///
    /// As [`Signer::sign_oneshot`].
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
fn verified(answer: libc::c_int) -> Result<bool, ErrorStack> {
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
    /// A verifier with `pkey` over the digest `digest`.
    ///
    /// Ed25519 and Ed448 take no digest: [`Verifier::new_without_digest`].
    ///
    /// # Errors
    ///
    /// If the key cannot verify over the digest.
    pub fn new<T>(digest: MessageDigest, pkey: &'a PKeyRef<T>) -> Result<Verifier<'a>, ErrorStack>
    where
        T: HasPublic,
    {
        Verifier::with_digest(Some(digest), pkey)
    }

    /// A verifier with `pkey` without a digest: Ed25519 and Ed448
    /// ([`Verifier::verify_oneshot`]).
    ///
    /// # Errors
    ///
    /// If the key cannot verify without a digest.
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
                digest.map_or(ptr::null(), MessageDigest::as_ptr),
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

    /// Sets the padding of an RSA signature (`EVP_PKEY_CTX_set_rsa_padding`).
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    pub fn set_rsa_padding(&mut self, padding: Padding) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the key's context lives as long as the verifier, and
        // is reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_padding(self.key_context, padding.as_raw()) })?;
        Ok(())
    }

    /// Feeds `data` into the verification (`EVP_DigestUpdate`).
    ///
    /// Ed25519 and Ed448 verify the message whole:
    /// [`Verifier::verify_oneshot`].
    ///
    /// # Errors
    ///
    /// If the key verifies no stream of data.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the digest context is live and reached through
        // `&mut`. OS-6: OpenSSL reads `data.len()` bytes, the slice's own
        // length.
        cvt(unsafe {
            ffi::EVP_DigestUpdate(self.digest_context, data.as_ptr().cast(), data.len())
        })?;
        Ok(())
    }

    /// Whether `signature` is a signature of the data fed in
    /// (`EVP_DigestVerifyFinal`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot read the signature as one of the key's kind.
    pub fn verify(&self, signature: &[u8]) -> Result<bool, ErrorStack> {
        // SAFETY: OS-3: the digest context is live; OpenSSL finishes a copy
        // of it, so `&self` suffices. OS-6: it reads `signature.len()`
        // bytes, the slice's own length.
        verified(unsafe {
            ffi::EVP_DigestVerifyFinal(self.digest_context, signature.as_ptr(), signature.len())
        })
    }

    /// Whether `signature` is a signature of `data`, checked in one go
    /// (`EVP_DigestVerify`): the one way Ed25519 and Ed448 verify.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot read the signature as one of the key's kind.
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
mod tests {
    use super::{Signer, Verifier};
    use crate::ec::{EcGroup, EcKey};
    use crate::hash::MessageDigest;
    use crate::nid::Nid;
    use crate::pkey::{Id, PKey, Private};
    use crate::raw::sys as ffi;
    use crate::rsa::{Padding, Rsa};

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a PKey")
    }

    /// An HMAC case: the MD5 key, the SHA-1 key, the data, and the two
    /// MACs in hexadecimal.
    type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a str, &'a str);

    /// The HMAC of `data` under `key` over `digest`.
    fn hmac(digest: MessageDigest, key: &[u8], data: &[u8]) -> String {
        let key = PKey::hmac(key).expect("an HMAC key");
        let mut signer = Signer::new(digest, &key).expect("a signer");
        signer.update(data).expect("fed");
        hex::encode(signer.sign_to_vec().expect("a MAC"))
    }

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

    #[test]
    fn a_signature_openssl_cannot_read_is_an_error_not_a_refusal() {
        let key = p256();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.update(b"data").expect("fed");
        assert!(verifier.verify(b"no DER").is_err());
        assert!(verifier.verify_oneshot(b"no DER", b"data").is_err());
    }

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

    #[test]
    fn a_digest_ed25519_takes_none_of_is_refused() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        assert!(Signer::new(MessageDigest::sha256(), &key).is_err());
        assert!(Verifier::new(MessageDigest::sha256(), &key).is_err());
    }

    #[test]
    fn an_rsa_pkcs1_signature_verifies_and_rsa_padding_is_refused_for_ec() {
        let key = PKey::from_rsa(Rsa::generate(2048).expect("a key")).expect("a PKey");
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        signer.set_rsa_padding(Padding::PKCS1).expect("PKCS #1");
        let signature = signer.sign_oneshot_to_vec(b"data").expect("signed");
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        verifier.set_rsa_padding(Padding::PKCS1).expect("PKCS #1");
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

    #[test]
    fn debug_shows_nothing_of_the_key() {
        let key = PKey::hmac(b"a secret").expect("HMAC");
        let signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        assert_eq!(format!("{signer:?}"), "Signer { .. }");
        let key = p256();
        let verifier = Verifier::new(MessageDigest::sha256(), &key).expect("a verifier");
        assert_eq!(format!("{verifier:?}"), "Verifier { .. }");
    }

    // The short buffers below are prefixes of longer ones, so that a write
    // past the end of the output slice shows in the bytes after it instead
    // of corrupting memory (upstream's commit 9c5f077).

    /// Checks that a signer `new_signer` makes refuses buffers of no, one
    /// and one byte too few, writes nothing past them, and still signs
    /// into a buffer long enough.
    fn check_sign_short_buffer(new_signer: impl Fn() -> Signer<'static>) {
        let mut signer = new_signer();
        signer.update(b"hello").expect("fed");
        let expected = signer.sign_to_vec().expect("signed");

        for short in [0, 1, expected.len() - 1] {
            let mut signer = new_signer();
            signer.update(b"hello").expect("fed");
            let mut buffer = vec![0xaa; expected.len()];
            let refused = signer.sign(&mut buffer[..short]).expect_err("too short");
            assert_eq!(
                refused.errors()[0].data(),
                Some("signature output buffer is too small")
            );
            assert!(buffer[short..].iter().all(|&byte| byte == 0xaa));

            assert_eq!(signer.sign(&mut buffer).expect("signed"), expected.len());
            assert_eq!(buffer, expected);
        }
    }

    #[test]
    fn an_hmac_is_never_written_past_a_short_buffer() {
        let key = PKey::hmac(b"secret").expect("HMAC");
        check_sign_short_buffer(|| Signer::new(MessageDigest::sha512(), &key).expect("a signer"));
    }

    #[test]
    fn a_poly1305_mac_is_never_written_past_a_short_buffer() {
        let key = PKey::private_key_from_raw_bytes(&[1; 32], Id::from_raw(ffi::EVP_PKEY_POLY1305))
            .expect("Poly1305");
        check_sign_short_buffer(|| Signer::new_without_digest(&key).expect("a signer"));
    }

    #[test]
    fn an_hmac_in_one_go_is_never_written_past_a_short_buffer() {
        let key = PKey::hmac(b"secret").expect("HMAC");
        let mut signer = Signer::new(MessageDigest::sha512(), &key).expect("a signer");
        let expected = signer.sign_oneshot_to_vec(b"hello").expect("signed");

        for short in [0, 1, expected.len() - 1] {
            let mut signer = Signer::new(MessageDigest::sha512(), &key).expect("a signer");
            let mut buffer = vec![0xaa; expected.len()];
            assert!(signer.sign_oneshot(&mut buffer[..short], b"hello").is_err());
            assert!(buffer[short..].iter().all(|&byte| byte == 0xaa));

            assert_eq!(
                signer.sign_oneshot(&mut buffer, b"hello").expect("signed"),
                expected.len()
            );
            assert_eq!(buffer, expected);
        }
    }
}

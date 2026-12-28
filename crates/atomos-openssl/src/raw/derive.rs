// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Key agreement (`EVP_PKEY_derive`): the secret two parties share, each
//! from its private key and the other's public key -- X25519, or ECDH on a
//! named curve.
//!
//! # Example
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use atomos_openssl::derive::Deriver;
//! use atomos_openssl::pkey::PKey;
//!
//! let (ours, theirs) = (PKey::generate_x25519()?, PKey::generate_x25519()?);
//! let mut deriver = Deriver::new(&ours)?;
//! deriver.set_peer(&theirs)?;
//! let mut other = Deriver::new(&theirs)?;
//! other.set_peer(&ours)?;
//! assert_eq!(deriver.derive_secret()?.expose_secret().to_vec(), other.derive_secret()?.expose_secret().to_vec());
//! # Ok(()) }
//! ```

use std::fmt;
use std::marker::PhantomData;
use std::ptr;

use crate::error::{ErrorStack, Refusal};
use crate::ossl_param::OsslParamBuilder;
use crate::pkey::{HasPrivate, HasPublic, PKeyRef};
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// Derives the secret a private key shares with a peer's public key.
pub struct Deriver<'a> {
    /// The key's context, owned: freed when the deriver is dropped.
    context: *mut ffi::EVP_PKEY_CTX,
    /// The keys' borrow; the context holds a reference of its own to each.
    lifetime: PhantomData<&'a ()>,
}

// SAFETY: OS-9: the context is used from one thread at a time, through
// `&mut self` in every method.
unsafe impl Sync for Deriver<'_> {}
// SAFETY: OS-9: OpenSSL's contexts may be used from any thread.
unsafe impl Send for Deriver<'_> {}

impl Drop for Deriver<'_> {
    fn drop(&mut self) {
        // SAFETY: OS-5: the deriver owns the context and frees it once, here.
        unsafe { ffi::EVP_PKEY_CTX_free(self.context) };
    }
}

impl fmt::Debug for Deriver<'_> {
    /// The type's name alone; nothing of the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deriver").finish_non_exhaustive()
    }
}

impl<'a> Deriver<'a> {
    /// `EVP_PKEY_CTX_new()` and `EVP_PKEY_derive_init()` (`openssl/evp.h`): a
    /// deriver with the private key `key`.
    ///
    /// # Errors
    ///
    /// If the key's kind agrees on no secret.
    #[doc(alias = "EVP_PKEY_CTX_new")]
    #[doc(alias = "EVP_PKEY_derive_init")]
    pub fn new<T>(key: &'a PKeyRef<T>) -> Result<Deriver<'a>, ErrorStack>
    where
        T: HasPrivate,
    {
        // SAFETY: OS-3: the key is live for the call, and the context takes
        // a reference of its own to it. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over, owned at once.
        let context = cvt_p(unsafe { ffi::EVP_PKEY_CTX_new(key.as_ptr(), ptr::null_mut()) })?;
        let deriver = Deriver {
            context,
            lifetime: PhantomData,
        };
        // SAFETY: OS-3: the context is live, owned above.
        cvt(unsafe { ffi::EVP_PKEY_derive_init(deriver.context) })?;
        Ok(deriver)
    }

    /// `EVP_PKEY_derive_set_peer()` (`openssl/evp.h`): sets the peer's public
    /// key `key`.
    ///
    /// # Errors
    ///
    /// If the peer's key is not of the private key's kind or group.
    #[doc(alias = "EVP_PKEY_derive_set_peer")]
    pub fn set_peer<T>(&mut self, key: &'a PKeyRef<T>) -> Result<(), ErrorStack>
    where
        T: HasPublic,
    {
        // SAFETY: OS-3: the context is live and reached through `&mut`, the
        // key live for the call; the context takes a reference of its own.
        cvt(unsafe { ffi::EVP_PKEY_derive_set_peer(self.context, key.as_ptr()) })?;
        Ok(())
    }

    /// Asks for a finite-field Diffie-Hellman secret written as the
    /// group's full length, its leading zeros kept (the exchange's
    /// parameter `pad`, `EVP_PKEY_CTX_set_params`), as the Secret Service's
    /// transfer reads it ([`crate::secret_service`]). An exchange of
    /// another kind of key takes no such parameter and lets it pass.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot build or set the parameter.
    pub(crate) fn set_dh_pad(&mut self) -> Result<(), ErrorStack> {
        let mut builder = OsslParamBuilder::new()?;
        builder.add_uint(c"pad", 1)?;
        let params = builder.finish()?;
        // SAFETY: OS-3: the context is live and reached through `&mut`; the
        // parameters are live for the call, and OpenSSL copies what it
        // keeps of them.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_params(self.context, params.as_ptr()) })?;
        Ok(())
    }

    /// The length of the shared secret, as OpenSSL asks for it.
    ///
    /// # Errors
    ///
    /// If no peer was set.
    pub(crate) fn len(&mut self) -> Result<usize, ErrorStack> {
        let mut length = 0;
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: a null buffer asks for the length alone, which OpenSSL
        // writes to `length`.
        cvt(unsafe { ffi::EVP_PKEY_derive(self.context, ptr::null_mut(), &raw mut length) })?;
        Ok(length)
    }

    /// Writes the shared secret into `buffer`, and returns its length.
    ///
    /// # Errors
    ///
    /// If `buffer` is shorter than [`Deriver::len`], or no peer was set.
    pub(crate) fn derive(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorStack> {
        if buffer.len() < self.len()? {
            return Err(ErrorStack::refused(Refusal::ShortBuffer(
                "a shared secret's output buffer is shorter than OpenSSL asks for",
            )));
        }
        let mut length = buffer.len();
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: the buffer is passed with its own length, at least what
        // OpenSSL asked for above, and OpenSSL writes back what it wrote.
        cvt(unsafe { ffi::EVP_PKEY_derive(self.context, buffer.as_mut_ptr(), &raw mut length) })?;
        Ok(length)
    }

    /// `EVP_PKEY_derive()` (`openssl/evp.h`): the shared secret, in a box that
    /// wipes it when it goes.
    ///
    /// # Errors
    ///
    /// If no peer was set.
    #[doc(alias = "EVP_PKEY_derive")]
    pub fn derive_secret(&mut self) -> Result<atomos_secret::Bytes, ErrorStack> {
        let room = self.len()?;
        let mut secret = atomos_secret::Bytes::from(vec![0; room].into_boxed_slice());
        let length = self.derive(secret.expose_secret_mut())?;
        // A shorter secret (an ECDH one is the field's length) is copied
        // into a box of its own, and this one wiped.
        if length < room {
            return Ok(atomos_secret::bytes(
                secret.expose_secret().get(..length).unwrap_or_default(),
            ));
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::Deriver;
    use crate::ec::EcGroup;
    use crate::nid::Nid;
    use crate::pkey::{PKey, Private};

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::generate_ec(&group).expect("a key")
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn both_sides_of_ecdh_derive_the_same_secret() {
        let (ours, theirs) = (p256(), p256());
        let mut deriver = Deriver::new(&ours).expect("a deriver");
        deriver.set_peer(&theirs).expect("the peer");
        let mut other = Deriver::new(&theirs).expect("a deriver");
        other.set_peer(&ours).expect("the peer");
        let shared = deriver
            .derive_secret()
            .expect("a secret")
            .expose_secret()
            .to_vec();
        assert_eq!(shared.len(), 32);
        assert_eq!(
            shared,
            other
                .derive_secret()
                .expect("a secret")
                .expose_secret()
                .to_vec()
        );
        assert_eq!(format!("{deriver:?}"), "Deriver { .. }");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: state-transition. Oracle: specification.
    #[test]
    fn without_a_peer_no_secret_is_derived() {
        let key = p256();
        let mut deriver = Deriver::new(&key).expect("a deriver");
        assert!(deriver.len().is_err());
        assert!(deriver.derive_secret().is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_that_agrees_on_nothing_and_a_peer_of_another_kind_are_refused() {
        let rsa = PKey::generate_rsa(2048).expect("a key");
        assert!(Deriver::new(&rsa).is_err());
        let key = PKey::generate_x25519().expect("X25519");
        let ed25519 = PKey::generate_ed25519().expect("Ed25519");
        let mut deriver = Deriver::new(&key).expect("a deriver");
        assert!(deriver.set_peer(&ed25519).is_err());
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn a_buffer_shorter_than_the_secret_is_refused_and_not_written_past() {
        let (ours, theirs) = (
            PKey::generate_x25519().expect("X25519"),
            PKey::generate_x25519().expect("X25519"),
        );
        let mut deriver = Deriver::new(&ours).expect("a deriver");
        deriver.set_peer(&theirs).expect("the peer");
        let mut buffer = [0xaa_u8; 32];
        let refused = deriver.derive(&mut buffer[..4]).expect_err("too short");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a shared secret's output buffer is shorter than OpenSSL asks for")
        );
        assert_eq!(buffer, [0xaa; 32]);
        assert_eq!(deriver.derive(&mut buffer).expect("derived"), 32);
    }
}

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
//! let (mut one, mut two) = ([0; 32], [0; 32]);
//! assert_eq!(deriver.derive(&mut one)?, 32);
//! other.derive(&mut two)?;
//! assert_eq!(one, two);
//! # Ok(()) }
//! ```

use std::fmt;
use std::marker::PhantomData;
use std::ptr;

use crate::error::ErrorStack;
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

#[expect(
    clippy::len_without_is_empty,
    reason = "the length of a secret to come, which is never empty"
)]
impl<'a> Deriver<'a> {
    /// A deriver with the private key `key` (`EVP_PKEY_derive_init`).
    ///
    /// # Errors
    ///
    /// If the key's kind agrees on no secret.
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

    /// Sets the peer's public key `key` (`EVP_PKEY_derive_set_peer`).
    ///
    /// # Errors
    ///
    /// If the peer's key is not of the private key's kind or group.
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
    /// group's full length, its leading zeros kept
    /// (`EVP_PKEY_CTX_set_dh_pad`), as the Secret Service's transfer reads
    /// it ([`crate::secret_service`]).
    ///
    /// # Errors
    ///
    /// If the key is no Diffie-Hellman key.
    pub(crate) fn set_dh_pad(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_dh_pad(self.context, 1) })?;
        Ok(())
    }

    /// The length of the shared secret, as OpenSSL asks for it.
    ///
    /// # Errors
    ///
    /// If no peer was set.
    pub fn len(&mut self) -> Result<usize, ErrorStack> {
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
    pub fn derive(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorStack> {
        if buffer.len() < self.len()? {
            return Err(ErrorStack::internal_error(
                "a shared secret's output buffer is shorter than OpenSSL asks for",
            ));
        }
        let mut length = buffer.len();
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: the buffer is passed with its own length, at least what
        // OpenSSL asked for above, and OpenSSL writes back what it wrote.
        cvt(unsafe { ffi::EVP_PKEY_derive(self.context, buffer.as_mut_ptr(), &raw mut length) })?;
        Ok(length)
    }
}

#[cfg(test)]
mod tests {
    use super::Deriver;
    use crate::ec::{EcGroup, EcKey};
    use crate::nid::Nid;
    use crate::pkey::{PKey, Private};
    use crate::rsa::Rsa;

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a PKey")
    }

    #[test]
    fn both_sides_of_ecdh_derive_the_same_secret() {
        let (ours, theirs) = (p256(), p256());
        let mut deriver = Deriver::new(&ours).expect("a deriver");
        deriver.set_peer(&theirs).expect("the peer");
        let mut other = Deriver::new(&theirs).expect("a deriver");
        other.set_peer(&ours).expect("the peer");
        let (mut shared, mut seen) = ([0; 33], [0; 32]);
        // Room for one byte more than the secret: the count says its end.
        assert_eq!(deriver.len().expect("a length"), 32);
        assert_eq!(deriver.derive(&mut shared).expect("a secret"), 32);
        other.derive(&mut seen).expect("a secret");
        assert_eq!(shared[..32], seen);
        // Room for one byte less: refused before OpenSSL writes.
        assert!(deriver.derive(&mut [0; 31]).is_err());
        assert_eq!(format!("{deriver:?}"), "Deriver { .. }");
    }

    #[test]
    fn without_a_peer_no_secret_is_derived() {
        let key = p256();
        let mut deriver = Deriver::new(&key).expect("a deriver");
        assert!(deriver.len().is_err());
        assert!(deriver.derive(&mut [0; 32]).is_err());
    }

    #[test]
    fn a_key_that_agrees_on_nothing_and_a_peer_of_another_kind_are_refused() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).expect("a key")).expect("a PKey");
        assert!(Deriver::new(&rsa).is_err());
        let key = PKey::generate_x25519().expect("X25519");
        let ed25519 = PKey::generate_ed25519().expect("Ed25519");
        let mut deriver = Deriver::new(&key).expect("a deriver");
        assert!(deriver.set_peer(&ed25519).is_err());
    }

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

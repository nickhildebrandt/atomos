// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! RSA keys (`RSA`): a modulus, the product of two large primes, and a
//! public exponent, and for a private key the private exponent and the
//! primes; what an RSA signature is made and verified with.

use std::fmt;
use std::mem;
use std::ptr;

use libc::c_int;

use crate::bn::{BigNum, BigNumRef};
use crate::error::ErrorStack;
use crate::pkey::{HasPublic, Private, Public};
use crate::raw::foreign::{ForeignType, ForeignTypeRef, generic_foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::util::ForeignTypeRefExt;
use crate::{cvt, cvt_p};

/// The padding of an RSA signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Padding(c_int);

impl Padding {
    /// PKCS #1 v1.5 (RFC 8017, section 8.2), the padding of an OpenPGP RSA
    /// signature.
    pub const PKCS1: Padding = Padding(ffi::RSA_PKCS1_PADDING);

    /// OpenSSL's number of the padding.
    #[must_use]
    pub fn as_raw(self) -> c_int {
        self.0
    }
}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::RSA;
    fn drop = ffi::RSA_free;

    /// An RSA key, owned.
    pub struct Rsa<T>;
    /// An RSA key, borrowed.
    pub struct RsaRef<T>;
}

impl<T> RsaRef<T>
where
    T: HasPublic,
{
    /// The key's modulus, borrowed for as long as the key is.
    #[must_use]
    pub fn modulus(&self) -> &BigNumRef {
        let mut modulus = ptr::null();
        // SAFETY: OS-3: the key is live for the call; OpenSSL writes the
        // modulus's pointer to `modulus` and nothing to the null pointers.
        unsafe {
            ffi::RSA_get0_key(
                self.as_ptr(),
                &raw mut modulus,
                ptr::null_mut(),
                ptr::null_mut(),
            );
        }
        // SAFETY: OS-11: a key tagged `HasPublic` holds its public part, so
        // the modulus is not null. OS-4: `get0` lends it, borrowed here for
        // the key's lifetime.
        unsafe { BigNumRef::from_const_ptr(modulus) }
    }

    /// The key's public exponent, borrowed for as long as the key is.
    #[must_use]
    pub fn public_exponent(&self) -> &BigNumRef {
        let mut exponent = ptr::null();
        // SAFETY: OS-3: the key is live for the call; OpenSSL writes the
        // exponent's pointer to `exponent` and nothing to the null pointers.
        unsafe {
            ffi::RSA_get0_key(
                self.as_ptr(),
                ptr::null_mut(),
                &raw mut exponent,
                ptr::null_mut(),
            );
        }
        // SAFETY: OS-11: a key tagged `HasPublic` holds its public part, so
        // the exponent is not null. OS-4: `get0` lends it, borrowed here for
        // the key's lifetime.
        unsafe { BigNumRef::from_const_ptr(exponent) }
    }
}

impl Rsa<Public> {
    /// A public key of `modulus` and the public exponent `exponent`
    /// (`RSA_new`, `RSA_set0_key`), which the key takes over.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    pub fn from_public_components(
        modulus: BigNum,
        exponent: BigNum,
    ) -> Result<Rsa<Public>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above.
        let made = cvt_p(unsafe { ffi::RSA_new() })?;
        // SAFETY: OS-4: checked for null above, and `new` hands its one
        // reference over to the owner made here.
        let key = unsafe { Rsa::from_ptr(made) };
        // SAFETY: OS-3: the key and both numbers are live for the call.
        // OS-5: `set0` takes both numbers over when it succeeds, so their
        // owners are forgotten only then; on a failure they free them.
        cvt(unsafe {
            ffi::RSA_set0_key(
                key.as_ptr(),
                modulus.as_ptr(),
                exponent.as_ptr(),
                ptr::null_mut(),
            )
        })?;
        mem::forget((modulus, exponent));
        Ok(key)
    }
}

impl Rsa<Private> {
    /// A new key pair whose modulus is `bits` long, of the public exponent
    /// 65537 (`RSA_generate_key_ex`).
    ///
    /// # Errors
    ///
    /// If `bits` is shorter than OpenSSL makes a key of (512), or longer
    /// than a C `int` counts.
    pub fn generate(bits: u32) -> Result<Rsa<Private>, ErrorStack> {
        let bits = c_int::try_from(bits)
            .map_err(|_| ErrorStack::internal_error("an RSA key longer than OpenSSL counts"))?;
        // RSA_F4, 65537, a constant of the headers and positive.
        let exponent = BigNum::from_u32(ffi::RSA_F4.unsigned_abs())?;
        // SAFETY: OS-2: `BigNum::from_u32` initialised OpenSSL.
        let made = cvt_p(unsafe { ffi::RSA_new() })?;
        // SAFETY: OS-4: checked for null above, and `new` hands its one
        // reference over to the owner made here.
        let key = unsafe { Rsa::from_ptr(made) };
        // SAFETY: OS-3: the key and the exponent are live for the call; a
        // null callback reports no progress.
        cvt(unsafe {
            ffi::RSA_generate_key_ex(key.as_ptr(), bits, exponent.as_ptr(), ptr::null_mut())
        })?;
        Ok(key)
    }
}

impl<T> fmt::Debug for RsaRef<T> {
    /// The type's name alone; nothing of the key itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rsa").finish_non_exhaustive()
    }
}

impl<T> fmt::Debug for Rsa<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::{Padding, Rsa};
    use crate::bn::BigNum;
    use crate::pkey::PKey;

    #[test]
    fn a_generated_key_has_the_length_asked_for_and_the_exponent_65537() {
        let key = Rsa::generate(2048).expect("a key");
        assert_eq!(key.modulus().num_bits(), 2048);
        assert_eq!(key.public_exponent().to_vec(), [0x01, 0x00, 0x01]);
        assert_eq!(format!("{key:?}"), "Rsa { .. }");
        assert_eq!(Padding::PKCS1.as_raw(), 1);
    }

    #[test]
    fn a_length_openssl_makes_no_key_of_is_refused() {
        assert!(Rsa::generate(256).is_err(), "below 512 bits");
        let refused = Rsa::generate(u32::MAX).expect_err("beyond a C int");
        assert_eq!(
            refused.errors()[0].data(),
            Some("an RSA key longer than OpenSSL counts")
        );
    }

    #[test]
    fn a_public_key_of_components_holds_them_and_is_the_key_they_came_from() {
        let private = Rsa::generate(2048).expect("a key");
        let modulus = BigNum::from_slice(&private.modulus().to_vec()).expect("n");
        let exponent = BigNum::from_slice(&private.public_exponent().to_vec()).expect("e");
        let public = Rsa::from_public_components(modulus, exponent).expect("a public key");
        assert_eq!(public.modulus(), private.modulus());
        assert_eq!(public.public_exponent(), private.public_exponent());
        let public = PKey::from_rsa(public).expect("a PKey");
        assert!(public.public_eq(&PKey::from_rsa(private).expect("a PKey")));
    }
}

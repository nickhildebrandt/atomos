// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! An ECDSA signature as its two integers (`ECDSA_SIG`), read from the DER
//! OpenSSL's signers write -- SEC 1's `ECDSA-Sig-Value` (RFC 5480 section
//! 2.2.3), a SEQUENCE of `r` and `s` -- for a format that carries the two
//! integers themselves, as a JSON Web Signature does (RFC 7518 section
//! 3.4).

use std::fmt;

use crate::bn::BigNumRef;
use crate::raw::foreign::{ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::macros::from_der;
use crate::raw::sys as ffi;
use crate::util::ForeignTypeRefExt;

foreign_type_and_impl_send_sync! {
    type CType = ffi::ECDSA_SIG;
    fn drop = ffi::ECDSA_SIG_free;

    /// An ECDSA signature, owned.
    pub struct EcdsaSig;
    /// An ECDSA signature, borrowed.
    pub struct EcdsaSigRef;
}

impl EcdsaSig {
    from_der! {
        /// `d2i_ECDSA_SIG()` (`openssl/ec.h`): the signature a DER
        /// `ECDSA-Sig-Value` writes.
        ///
        /// # Errors
        ///
        /// If `der` is no such structure.
        #[doc(alias = "d2i_ECDSA_SIG")]
        pub from_der,
        EcdsaSig,
        ffi::d2i_ECDSA_SIG
    }
}

impl EcdsaSigRef {
    /// `ECDSA_SIG_get0_r()` (`openssl/ec.h`): its integer `r`, borrowed for
    /// as long as the signature is.
    #[doc(alias = "ECDSA_SIG_get0_r")]
    #[must_use]
    pub fn r(&self) -> &BigNumRef {
        // SAFETY: OS-3: the signature is live for the call. OS-10: `r` is a
        // required INTEGER of the structure `d2i` read, so it is not null.
        // OS-4: `get0` lends it, borrowed here for the signature's lifetime.
        let r = unsafe { ffi::ECDSA_SIG_get0_r(self.as_ptr()) };
        // SAFETY: OS-4, OS-10: not null, as above; `get0` lends it, borrowed
        // here for the signature's lifetime.
        unsafe { BigNumRef::from_const_ptr(r) }
    }

    /// `ECDSA_SIG_get0_s()` (`openssl/ec.h`): its integer `s`, borrowed for
    /// as long as the signature is.
    #[doc(alias = "ECDSA_SIG_get0_s")]
    #[must_use]
    pub fn s(&self) -> &BigNumRef {
        // SAFETY: OS-3: the signature is live for the call. OS-10: `s` is a
        // required INTEGER of the structure `d2i` read, so it is not null.
        // OS-4: `get0` lends it, borrowed here for the signature's lifetime.
        let s = unsafe { ffi::ECDSA_SIG_get0_s(self.as_ptr()) };
        // SAFETY: OS-4, OS-10: not null, as above; `get0` lends it, borrowed
        // here for the signature's lifetime.
        unsafe { BigNumRef::from_const_ptr(s) }
    }
}

impl fmt::Debug for EcdsaSigRef {
    /// The type's name alone: a signature is read by its integers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaSig").finish_non_exhaustive()
    }
}

impl fmt::Debug for EcdsaSig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::EcdsaSig;

    /// Verifies: REQ-CRYPTO-268, OS-10. Technique: syntax. Oracle: specification.
    ///
    /// A signature's integers are read as its DER writes them, the sign
    /// byte of an integer whose high bit is set left out, and a structure
    /// that is no `ECDSA-Sig-Value` is refused.
    #[test]
    fn a_signature_s_integers_are_read_from_its_der() {
        // SEQUENCE { INTEGER 1, INTEGER 0x0080 }
        let signature = EcdsaSig::from_der(&[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80])
            .expect("an ECDSA-Sig-Value");
        assert_eq!(signature.r().to_vec(), [0x01]);
        assert_eq!(signature.s().to_vec(), [0x80]);
        assert_eq!(format!("{signature:?}"), "EcdsaSig { .. }");
        // One INTEGER alone, and no SEQUENCE at all.
        assert!(EcdsaSig::from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_err());
        assert!(EcdsaSig::from_der(&[0x02, 0x01, 0x01]).is_err());
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The padding of an RSA signature. RSA keys themselves are
//! [`PKey`](crate::pkey::PKey)s, made, read and taken apart through
//! OpenSSL 3's provider interface ([`PKey::generate_rsa`],
//! [`PKey::public_key_from_rsa_components`], [`PKeyRef::rsa_modulus`]), never
//! through the `RSA` structure OpenSSL 3.0 deprecated.
//!
//! [`PKey::generate_rsa`]: crate::pkey::PKey::generate_rsa
//! [`PKey::public_key_from_rsa_components`]: crate::pkey::PKey::public_key_from_rsa_components
//! [`PKeyRef::rsa_modulus`]: crate::pkey::PKeyRef::rsa_modulus

use core::ffi::c_int;
use std::fmt;

use crate::raw::sys as ffi;

/// The padding of an RSA signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Padding(c_int);

impl Padding {
    /// PKCS #1 v1.5 (RFC 8017, section 8.2), the padding of an OpenPGP RSA
    /// signature.
    pub const PKCS1: Padding = Padding(ffi::RSA_PKCS1_PADDING);

    /// OpenSSL's number of the padding.
    #[must_use]
    pub(crate) fn as_raw(self) -> c_int {
        self.0
    }
}

impl fmt::Debug for Padding {
    /// The padding's name, as the crate names it: `Padding::PKCS1`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::PKCS1 => f.write_str("Padding::PKCS1"),
            Self(other) => f.debug_tuple("Padding").field(&other).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Padding;

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn pkcs_1_is_openssl_s_padding_one_and_shows_its_name() {
        assert_eq!(Padding::PKCS1.as_raw(), 1);
        assert_eq!(format!("{:?}", Padding::PKCS1), "Padding::PKCS1");
        assert_eq!(format!("{:?}", Padding(6)), "Padding(6)");
    }
}

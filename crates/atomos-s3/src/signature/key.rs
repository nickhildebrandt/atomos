// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/sha256_sum.rs`; every
//! comparison through `atomos-cryptography`.
//!
//! The signature a key makes: the 32 bytes `SigV4`'s HMAC-SHA-256 signs a
//! string with, read and written as 64 lower-case hexadecimal digits, and
//! compared in constant time (decision 0074). The key itself is the
//! signer's alone ([`super::AccessKeys`]).
//!
//! s3s-sigv4's digest compared in constant time (`sha256_sum.rs`'s
//! `Sha256Sum`, here [`Signature`]): its comparison is `subtle`'s; here it
//! is OpenSSL's.

use std::fmt;

use atomos_cryptography::secret;

/// How long a signature is, in bytes: HMAC-SHA-256's.
pub const SIGNATURE: usize = 32;

/// A `SigV4` signature: 32 bytes, written as 64 lower-case hexadecimal
/// digits, and compared in constant time -- its `==` is the one
/// comparison there is, so that no comparison of a signature can tell an
/// attacker how much of it was right.
#[derive(Clone, Copy)]
pub struct Signature {
    /// The bytes.
    bytes: [u8; SIGNATURE],
}

/// The text is not 64 lower-case hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a signature is 64 lower-case hexadecimal digits")]
pub struct Unwritten;

impl Signature {
    /// The signature of `bytes`, as a MAC made them.
    pub(crate) const fn of_bytes(bytes: [u8; SIGNATURE]) -> Self {
        Self { bytes }
    }

    /// Its bytes, as the seam carries them.
    pub(crate) const fn bytes(&self) -> &[u8; SIGNATURE] {
        &self.bytes
    }

    /// The signature `text` writes: exactly 64 digits `0-9a-f`, as `SigV4`
    /// writes one; an upper-case digit is refused, since a client that
    /// signs writes lower case and a second spelling of one signature is
    /// no signature of `SigV4`'s.
    ///
    /// # Errors
    ///
    /// [`Unwritten`], for anything else.
    pub fn read(text: &[u8]) -> Result<Self, Unwritten> {
        let bytes = atomos_hexadecimal::decode(text).map_err(|_| Unwritten)?;
        Ok(Self { bytes })
    }
}

impl PartialEq for Signature {
    /// Whether `other` is this signature, compared in constant time.
    fn eq(&self, other: &Self) -> bool {
        secret::equal(&self.bytes, &other.bytes)
    }
}

impl Eq for Signature {}

impl fmt::Display for Signature {
    /// 64 lower-case hexadecimal digits, as [`Signature::read`] reads them.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.bytes))
    }
}

impl fmt::Debug for Signature {
    /// Its digits: a signature is sent in the clear and is no secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signature({self})")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Signature, Unwritten};

    #[test]
    fn a_signature_is_read_from_its_64_lower_case_digits_alone() {
        // Partition: the digits' count and case. Oracle: SigV4 writes a
        // signature as 64 lower-case hexadecimal digits.
        let text = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        let signature = Signature::read(text.as_bytes()).expect("read");
        assert_eq!(signature.to_string(), text);
        assert_eq!(format!("{signature:?}"), format!("Signature({text})"));
        for refused in [
            &text[..63],
            &text.to_uppercase(),
            &format!("{text}0"),
            &format!("{}g", &text[..63]),
            "",
        ] {
            assert_eq!(
                Signature::read(refused.as_bytes()),
                Err(Unwritten),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_signature_matches_itself_and_no_other() {
        let one = Signature::read(&[b'a'; 64]).expect("read");
        let mut digits = [b'a'; 64];
        digits[63] = b'b';
        let other = Signature::read(&digits).expect("read");
        assert_eq!(one, one);
        assert_ne!(one, other);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_signature_written_reads_back_to_itself(bytes in any::<[u8; 32]>()) {
            let text = atomos_hexadecimal::encode(bytes);
            let signature = Signature::read(text.as_bytes()).expect("read");
            prop_assert_eq!(signature.to_string(), text);
            // The bytes a MAC made are the signature its digits write, and
            // the bytes the seam carries.
            let made = Signature::of_bytes(bytes);
            prop_assert_eq!(made, signature);
            prop_assert_eq!(made.bytes(), &bytes);
        }
    }
}

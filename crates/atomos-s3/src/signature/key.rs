// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/crypto.rs`,
//! `crates/s3s-sigv4/src/methods.rs`, `crates/s3s-sigv4/src/sha256_sum.rs`;
//! every MAC and comparison through `atomos-cryptography`.
//!
//! The key a request is signed with and the signature it makes: `SigV4`'s
//! HMAC-SHA-256 chain from the secret access key down the credential's
//! scope, and the 32 bytes it signs a string with -- every MAC through
//! `atomos-cryptography` (decision 0074), every comparison in constant
//! time.
//!
//! s3s-sigv4's HMAC (`crypto.rs`), its signing parts (`methods.rs`'s
//! `derive_signing_key` and `calculate_signature`) and its digest compared
//! in constant time (`sha256_sum.rs`'s `Sha256Sum`, here [`Signature`]):
//! their HMAC is `RustCrypto`'s and their comparison `subtle`'s; here both
//! are OpenSSL's, and the chain's intermediate keys never leave a wiped
//! buffer.

use std::fmt;

use atomos_cryptography::digest::Sha2;
use atomos_cryptography::{mac, secret};
use atomos_secret::SecretString;

use crate::signature::Scope;

/// How long a signature is, in bytes: HMAC-SHA-256's.
pub const SIGNATURE: usize = 32;

/// `SigV4` fixes HMAC-SHA-256, whose MAC is 32 bytes: the policy's MAC
/// profile, which the signing key is made under, is held to it here, at
/// build time.
const _: () = assert!(mac::LENGTH == SIGNATURE);

/// What `SigV4` puts before the secret access key, the chain's first key.
const PREFIX: &str = "AWS4";

/// OpenSSL would not make or use a key: no answer about the signature at
/// all, which a request is refused for.
#[derive(Debug, thiserror::Error)]
pub enum Unkeyed {
    /// OpenSSL refused.
    #[error("the signing key could not be made or used")]
    Refused(#[source] mac::Refused),
}

/// The key a scope's signatures are made with: HMAC-SHA-256 of
/// `aws4_request` under the service's key, under the region's, under the
/// day's, under `AWS4` and the secret access key (`SigV4`'s "derive a
/// signing key").
pub struct SigningKey {
    /// The last key of the chain.
    key: mac::Key,
}

impl fmt::Debug for SigningKey {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningKey { .. }")
    }
}

impl SigningKey {
    /// The key `secret` signs `scope`'s requests with. The chain's first
    /// key is `AWS4` and the secret access key, of the length `SigV4` and
    /// the key's issuer fix, not atomos's: a key the policy's row of the
    /// MAC names, taken by [`mac::Key::over`] (EX-5).
    ///
    /// # Errors
    ///
    /// [`Unkeyed`], where OpenSSL would not hold or use a key of the chain.
    pub fn derive(secret: &SecretString, scope: &Scope) -> Result<Self, Unkeyed> {
        let prefixed = prefixed(secret);
        let chain = (|| {
            mac::Key::over(Sha2::Sha256, prefixed.expose_secret())?
                .chained(scope.day().as_bytes())?
                .chained(scope.region().as_bytes())?
                .chained(scope.service().as_bytes())?
                .chained(super::credential::TERMINATOR.as_bytes())
        })();
        chain.map(|key| Self { key }).map_err(Unkeyed::Refused)
    }

    /// The signature of `string_to_sign` under this key.
    ///
    /// # Errors
    ///
    /// [`Unkeyed`], where OpenSSL would not sign.
    pub fn sign(&self, string_to_sign: &[u8]) -> Result<Signature, Unkeyed> {
        let bytes = self.key.sign(string_to_sign).map_err(Unkeyed::Refused)?;
        Ok(Signature { bytes })
    }
}

/// `AWS4` and the secret access key, in a buffer that is wiped.
fn prefixed(secret: &SecretString) -> atomos_secret::Bytes {
    let text = secret.expose_secret().as_bytes();
    let mut whole = vec![0; PREFIX.len() + text.len()].into_boxed_slice();
    whole[..PREFIX.len()].copy_from_slice(PREFIX.as_bytes());
    whole[PREFIX.len()..].copy_from_slice(text);
    atomos_secret::Bytes::new(whole)
}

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
    /// The signature `text` writes: exactly 64 digits `0-9a-f`, as `SigV4`
    /// writes one; an upper-case digit is refused, since a client that
    /// signs writes lower case and a second spelling of one signature is
    /// no signature of `SigV4`'s.
    ///
    /// # Errors
    ///
    /// [`Unwritten`], for anything else.
    pub fn read(text: &[u8]) -> Result<Self, Unwritten> {
        if text.len() != 2 * SIGNATURE
            || !text
                .iter()
                .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Unwritten);
        }
        let mut bytes = [0; SIGNATURE];
        hex::decode_to_slice(text, &mut bytes).map_err(|_| Unwritten)?;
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
        formatter.write_str(&hex::encode(self.bytes))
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
    use atomos_secret::SecretString;
    use proptest::prelude::*;

    use super::{Signature, SigningKey, Unwritten};
    use crate::signature::Scope;

    fn secret(text: &str) -> SecretString {
        SecretString::new(text.into())
    }

    #[test]
    fn aws_s_signing_key_example_signs_as_aws_documents() {
        // Oracle: AWS's "Examples of how to derive a signing key for
        // Signature Version 4" -- the signature of the documented string
        // to sign of the GetObject example ("Example: GET Object" of the
        // S3 API reference's header signing page): the whole chain from
        // the secret through the scope.
        let scope = Scope::new("20130524", "us-east-1", "s3").expect("a scope");
        let key = SigningKey::derive(&secret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), &scope)
            .expect("a key");
        let string_to_sign = "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972";
        let signature = key.sign(string_to_sign.as_bytes()).expect("signed");
        assert_eq!(
            signature.to_string(),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(format!("{key:?}"), "SigningKey { .. }");
    }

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
            let text = hex::encode(bytes);
            let signature = Signature::read(text.as_bytes()).expect("read");
            prop_assert_eq!(signature.to_string(), text);
        }
    }
}

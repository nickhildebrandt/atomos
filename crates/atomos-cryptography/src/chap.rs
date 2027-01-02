// SPDX-License-Identifier: Apache-2.0

//! CHAP's response (RFC 1994 section 4.1): MD5 over the identifier, the
//! shared secret and the challenge, as the access concentrator of a PPPoE
//! line dictates it ([`policy::Purpose::PppAuthentication`], standing
//! exception EX-5; the owner's A-7 of 2026-12-18). atomos's code computes
//! MD5 in four places, each for the format that fixes it and for nothing
//! else: this response; dpkg's `md5sums` lists
//! ([`crate::digest::md5_listed`]); S3's `ETag` and `Content-MD5`
//! ([`crate::digest::Checksum::Md5`], EX-5); and the key derivations of
//! PDF's security handlers of revisions 2 to 4 ([`crate::pdf`], EX-10).
//!
//! MD5 is broken for collisions, and CHAP does not rest on them: what an
//! eavesdropper holds after a session is a challenge and its digest, which
//! a dictionary attack on a weak password can use, and which a strong
//! password -- a provider's are long and random -- makes worthless. The
//! alternative a peer may ask for instead, PAP, hands over the password
//! itself.
//!
//! [`policy::Purpose::PppAuthentication`]: crate::policy::Purpose::PppAuthentication

use atomos_openssl::hash::{MessageDigest, hash};

use crate::secret;

/// How long a response is, in bytes: an MD5 digest.
pub const LENGTH: usize = 16;

atomos_error::error! {
    /// OpenSSL would not compute the digest.
    #[error("{why}")]
    #[derive(Debug)]
    pub struct Refused {
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

/// The response to the challenge `challenge` of identifier `identifier`,
/// by the holder of `secret`: MD5 of the three, in that order.
///
/// # Errors
///
/// [`Refused`], where OpenSSL would not compute MD5 -- a library whose
/// configuration forbids it.
pub fn response(
    identifier: u8,
    secret: &atomos_secret::Bytes,
    challenge: &[u8],
) -> Result<[u8; LENGTH], Refused> {
    let secret = secret.expose_secret();
    // The input holds the secret: in a box that wipes it when it goes.
    let mut input = atomos_secret::bytes(&vec![0; 1 + secret.len() + challenge.len()]);
    let bytes = input.expose_secret_mut();
    bytes[0] = identifier;
    bytes[1..=secret.len()].copy_from_slice(secret);
    bytes[1 + secret.len()..].copy_from_slice(challenge);
    #[expect(
        clippy::disallowed_methods,
        reason = "CHAP's MD5 is RFC 1994's, which a PPPoE line's concentrator dictates and no named digest is (CONTRIBUTING.md §13)"
    )]
    let digest = hash(MessageDigest::md5(), input.expose_secret());
    let digest = digest.map_err(|why| Refused { why: why.into() })?;
    let mut answer = [0; LENGTH];
    answer.copy_from_slice(&digest);
    Ok(answer)
}

/// Whether `answer` is the response to `challenge` of `identifier` by the
/// holder of `secret`, compared in constant time: what an authenticator
/// checks -- the test's access concentrator.
///
/// # Errors
///
/// [`Refused`], as [`response`].
pub fn verified(
    identifier: u8,
    secret: &atomos_secret::Bytes,
    challenge: &[u8],
    answer: &[u8],
) -> Result<bool, Refused> {
    Ok(secret::equal(
        &response(identifier, secret, challenge)?,
        answer,
    ))
}

#[cfg(test)]
mod tests {
    use super::{LENGTH, response, verified};

    /// MD5 of the identifier 0x01, the secret `secret` and a challenge of
    /// sixteen bytes 0x00 to 0x0f, as Python's `hashlib` computes it.
    const KNOWN: &str = "740e86463bda3a4d7017d6e0fba0699d";

    #[test]
    fn the_response_is_md5_of_the_identifier_the_secret_and_the_challenge() {
        let challenge: Vec<u8> = (0..16).collect();
        let secret = atomos_secret::bytes(b"secret");
        let answer = response(1, &secret, &challenge).expect("MD5");
        assert_eq!(answer.len(), LENGTH);
        // RFC 1321's own example, the digest of "abc", through the same
        // three parts: the identifier 'a', the secret "b", the challenge "c".
        assert_eq!(
            atomos_hexadecimal::encode(
                response(b'a', &atomos_secret::bytes(b"b"), b"c").expect("MD5")
            ),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(atomos_hexadecimal::encode(answer), KNOWN);
        assert!(verified(1, &secret, &challenge, &answer).expect("MD5"));
        // Another identifier, secret or challenge is another answer.
        assert!(!verified(2, &secret, &challenge, &answer).expect("MD5"));
        assert!(!verified(1, &atomos_secret::bytes(b"Secret"), &challenge, &answer).expect("MD5"));
        assert!(!verified(1, &secret, &challenge[1..], &answer).expect("MD5"));
        assert!(!verified(1, &secret, &challenge, &answer[1..]).expect("MD5"));
    }
}

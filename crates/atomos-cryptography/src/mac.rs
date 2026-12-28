// SPDX-License-Identifier: Apache-2.0

//! A MAC, where a protocol asks for one: HMAC (RFC 2104) over the digest
//! the policy names, [`policy::MAC`] -- HMAC-SHA-256, which TSIG (RFC 8945
//! section 6) requires every implementation to have. atomos's own integrity
//! is an AEAD or a signature; this is for the protocols that fix it.

use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sign::Signer;

use crate::policy;
use crate::secret;

/// How long a MAC of the policy's profile is, in bytes ([`policy::MAC`]).
pub const LENGTH: usize = policy::MAC.digest.length();

/// OpenSSL would not hold the secret as a key, or would not sign with it.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// A key a peer shares.
pub struct Key {
    /// The key, as OpenSSL holds it.
    key: PKey<Private>,
    /// How many bytes its secret is.
    length: usize,
}

impl std::fmt::Debug for Key {
    /// Nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Key { .. }")
    }
}

impl Key {
    /// The key whose secret is `secret`, of the policy's profile
    /// ([`policy::MAC`]).
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not hold it.
    pub fn new(secret: &atomos_secret::Bytes) -> Result<Self, Refused> {
        PKey::hmac(secret.expose_secret())
            .map(|key| Self {
                key,
                length: secret.expose_secret().len(),
            })
            .map_err(|why| Refused { why: why.into() })
    }

    /// How many bytes its secret is: what a use that asks for a key as long
    /// as the digest's output (RFC 7518 section 3.2) holds it to.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }

    /// The MAC of `message` under this key.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        signed(&self.key, policy::MAC.digest, message)
    }

    /// The key whose secret is this key's MAC of `message`: the step of a
    /// key derived as a chain of MACs, as `SigV4` derives its signing key --
    /// `HMAC(HMAC(HMAC(HMAC("AWS4" + secret, date), region), service),
    /// "aws4_request")`. The MAC is written into a wiped box and handed to
    /// OpenSSL from there: no step of the chain is held anywhere else.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign, or would not hold the MAC
    /// as a key.
    pub fn chained(&self, message: &[u8]) -> Result<Self, Refused> {
        let made = (|| {
            let mut signer = Signer::new(policy::MAC.digest.message_digest(), &self.key)?;
            signer.update(message)?;
            let mut mac = atomos_secret::bytes(&[0; LENGTH]);
            let written = signer.sign(mac.expose_secret_mut())?;
            PKey::hmac(&mac.expose_secret()[..written])
        })();
        let key = made.map_err(|why| Refused { why: why.into() })?;
        Ok(Self {
            key,
            length: LENGTH,
        })
    }

    /// Whether `mac` is the MAC of `message` under this key, compared in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not sign.
    pub fn verify(&self, message: &[u8], mac: &[u8]) -> Result<bool, Refused> {
        Ok(secret::equal(&self.sign(message)?, mac))
    }
}

/// The MAC of `message` under `key`, HMAC over `digest`: [`Key::sign`]'s
/// over the policy's digest, and [`hmac`]'s over a digest a construction
/// fixes.
fn signed(key: &PKey<Private>, digest: policy::Digest, message: &[u8]) -> Result<Vec<u8>, Refused> {
    let made = (|| {
        let mut signer = Signer::new(digest.message_digest(), key)?;
        signer.update(message)?;
        signer.sign_to_vec()
    })();
    made.map_err(|why| Refused { why: why.into() })
}

/// The HMAC of `message` under `secret` over `digest`, where a construction
/// of the policy's fixes another digest than [`policy::MAC`]'s: a
/// one-time password's (RFC 6238 section 1.2, [`policy::ONE_TIME`]).
///
/// # Errors
///
/// [`Refused`], where OpenSSL would not hold the secret as a key, or would
/// not sign.
pub(crate) fn hmac(
    digest: policy::Digest,
    secret: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Refused> {
    let key = PKey::hmac(secret).map_err(|why| Refused { why: why.into() })?;
    signed(&key, digest, message)
}

#[cfg(test)]
mod tests {
    use atomos_secret::bytes;

    use super::{Key, LENGTH, Refused};

    #[test]
    fn a_secret_of_no_bytes_is_no_key_openssl_holds() {
        // OpenSSL 3 refuses an HMAC key of length zero.
        let refused = Key::new(&bytes(&[])).expect_err("no key");
        assert_eq!(refused.why.to_string(), "OpenSSL error");
    }

    #[test]
    fn rfc_4231_s_first_two_cases_come_out_and_verify() {
        // Section 4.2 and 4.3: HMAC-SHA-256.
        for (key, message, expected) in [
            (
                &[0x0b; 20][..],
                &b"Hi There"[..],
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ] {
            let key = Key::new(&bytes(key)).expect("a key");
            let mac = key.sign(message).expect("signed");
            assert_eq!(mac.len(), LENGTH);
            assert_eq!(hex::encode(&mac), expected);
            assert_eq!(key.verify(message, &mac).ok(), Some(true));
            let mut forged = mac.clone();
            forged[LENGTH - 1] ^= 1;
            assert_eq!(key.verify(message, &forged).ok(), Some(false));
            assert_eq!(key.verify(message, &mac[..LENGTH - 1]).ok(), Some(false));
        }
    }

    #[test]
    fn a_chain_of_macs_derives_aws_s_documented_sigv4_signing_key() {
        // Technique: known answer; oracle: AWS's documentation of SigV4's
        // signing key ("Examples of how to derive a signing key"): the
        // secret below, 20120215, us-east-1, iam.
        let secret = bytes(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        let signing = Key::new(&secret)
            .and_then(|key| key.chained(b"20120215"))
            .and_then(|key| key.chained(b"us-east-1"))
            .and_then(|key| key.chained(b"iam"))
            .and_then(|key| key.chained(b"aws4_request"))
            .expect("derived");
        // The derived key's secret is the chain's last MAC: a MAC made under
        // it is the MAC under a key of those bytes.
        let expected =
            hex::decode("f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d")
                .expect("hex");
        let under_expected = Key::new(&bytes(&expected)).expect("a key");
        assert_eq!(
            signing.sign(b"a message").expect("signed"),
            under_expected.sign(b"a message").expect("signed")
        );
        // And a step is the MAC of its message under the step before.
        let first = Key::new(&secret).expect("a key");
        let step = first.sign(b"20120215").expect("signed");
        assert_eq!(
            first
                .chained(b"20120215")
                .expect("chained")
                .sign(b"m")
                .expect("signed"),
            Key::new(&bytes(&step))
                .expect("a key")
                .sign(b"m")
                .expect("signed")
        );
    }

    #[test]
    fn a_key_says_nothing_of_its_secret() {
        let key = Key::new(&bytes(b"a shared secret")).expect("a key");
        assert_eq!(format!("{key:?}"), "Key { .. }");
        let said = Refused {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert_eq!(said, atomos_openssl::error::ErrorStack::get().to_string());
    }
}

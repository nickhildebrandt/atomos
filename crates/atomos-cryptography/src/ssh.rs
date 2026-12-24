// SPDX-License-Identifier: Apache-2.0

//! SSH's signatures by a key of atomos's own: an Ed25519 key (RFC 8032, in
//! SSH by RFC 8709) that signs as one of OpenSSH's certificate authorities
//! does, kept as PKCS#8 (RFC 8410).
//!
//! The standard's row for SSH's host, user and CA keys
//! ([`Purpose::SshSignatures`](crate::policy::Purpose::SshSignatures)) is
//! Ed25519 under a standing exception, EX-4: OpenSSH has no post-quantum
//! signature, and a certificate a client is to take has to be of a kind it
//! reads. What signs SSH's certificates is therefore an Ed25519 key, and it
//! is made, kept and used here -- the project's SSH host authority
//! ([decision 0268](../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md))
//! is one. What the signature is over -- the certificate's fields, in
//! OpenSSH's wire form -- is the caller's; checking one is the caller's too,
//! by the public half's own code.

use atomos_secret::SecretBox;
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;

use crate::Refused;

/// Why a kept key was not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// What it holds is no private key OpenSSL reads.
    #[error("it is no private key OpenSSL reads: {why}")]
    Unreadable {
        /// What OpenSSL said.
        why: Refused,
    },

    /// A private key, of another kind than Ed25519.
    #[error("it is a private key, and not an Ed25519 one")]
    OtherKind,
}

/// An Ed25519 key that signs SSH's certificates.
pub struct SigningKey {
    /// OpenSSL's, which wipes it when it goes.
    key: PKey<Private>,
}

impl std::fmt::Debug for SigningKey {
    /// Nothing of the key: a private half is never said.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// A new key, from the machine's randomness.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot make one.
    pub fn made() -> Result<Self, Refused> {
        Ok(Self {
            key: PKey::generate_ed25519()?,
        })
    }

    /// The key `kept` holds, as [`SigningKey::kept`] writes it: PKCS#8 in
    /// PEM.
    ///
    /// # Errors
    ///
    /// [`Unread`], where it is no private key, or another kind's.
    pub fn read(kept: &[u8]) -> Result<Self, Unread> {
        let key = PKey::private_key_from_pem(kept)
            .map_err(|why| Unread::Unreadable { why: why.into() })?;
        if key.id() != Id::ED25519 {
            return Err(Unread::OtherKind);
        }
        Ok(Self { key })
    }

    /// What keeps it: its private half as PKCS#8, in PEM.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot write it.
    pub fn kept(&self) -> Result<SecretBox<Vec<u8>>, Refused> {
        Ok(SecretBox::new(Box::new(
            self.key.private_key_to_pem_pkcs8()?,
        )))
    }

    /// Its public half, the 32 bytes of RFC 8032's encoding.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot say it.
    pub fn public(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.key.raw_public_key()?)
    }

    /// Its signature over `message`: RFC 8032's Ed25519, the message whole,
    /// 64 bytes.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot sign.
    pub fn signed(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        let mut signer = Signer::new_without_digest(&self.key)?;
        Ok(signer.sign_oneshot_to_vec(message)?)
    }
}

#[cfg(test)]
mod tests {
    use openssl::pkey::{Id, PKey};
    use openssl::sign::Verifier;

    use super::{SigningKey, Unread};

    fn hex(digits: &str) -> Vec<u8> {
        atomos_hexadecimal::decode(digits).expect("hexadecimal")
    }

    #[test]
    fn a_key_is_kept_as_pkcs8_and_read_back_as_itself() {
        let key = SigningKey::made().expect("a key");
        let kept = key.kept().expect("kept");
        assert!(
            kept.expose_secret()
                .starts_with(b"-----BEGIN PRIVATE KEY-----\n"),
            "PKCS#8 in PEM"
        );
        let read = SigningKey::read(kept.expose_secret()).expect("read back");
        assert_eq!(read.public().ok(), key.public().ok());
        assert_eq!(key.public().expect("its public half").len(), 32);
        assert_eq!(
            format!("{read:?}"),
            "SigningKey { .. }",
            "nothing of the key"
        );
    }

    #[test]
    fn its_signature_is_ed25519_over_the_message_whole() {
        // RFC 8032's first test vector (section 7.1): its secret key, as
        // PKCS#8, and the signature of the empty message.
        let secret = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let mut der = hex("302e020100300506032b657004220420");
        der.extend_from_slice(&secret);
        let pem = PKey::private_key_from_der(&der)
            .and_then(|key| key.private_key_to_pem_pkcs8())
            .expect("the vector's key");
        let key = SigningKey::read(&pem).expect("an Ed25519 key");
        assert_eq!(
            key.public().expect("its public half"),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            key.signed(b"").expect("a signature"),
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        let public = PKey::public_key_from_raw_bytes(&key.public().expect("public"), Id::ED25519)
            .expect("the public half");
        let signature = key.signed(b"a certificate's fields").expect("signed");
        assert!(
            Verifier::new_without_digest(&public)
                .and_then(
                    |mut verifier| verifier.verify_oneshot(&signature, b"a certificate's fields")
                )
                .expect("checked")
        );
    }

    #[test]
    fn what_is_no_ed25519_private_key_is_not_read() {
        match SigningKey::read(b"not a key") {
            Err(Unread::Unreadable { why }) => {
                assert!(
                    Unread::Unreadable { why }
                        .to_string()
                        .starts_with("it is no private key OpenSSL reads: ")
                );
            }
            other => panic!("read as {other:?}"),
        }
        let p256 = openssl::ec::EcKey::generate(
            &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
                .expect("the curve"),
        )
        .and_then(PKey::from_ec_key)
        .and_then(|key| key.private_key_to_pem_pkcs8())
        .expect("a P-256 key");
        assert!(matches!(SigningKey::read(&p256), Err(Unread::OtherKind)));
        assert_eq!(
            Unread::OtherKind.to_string(),
            "it is a private key, and not an Ed25519 one"
        );
    }
}

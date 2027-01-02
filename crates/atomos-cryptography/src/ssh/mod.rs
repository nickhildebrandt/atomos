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
//! ([decision 0268](../../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md))
//! is one. What the signature is over -- the certificate's fields -- is the
//! caller's; checking one is the caller's too, by the public half's own code.
//!
//! The wire form those fields are written in is [`wire`]'s, the one place
//! every structure of SSH's atomos writes or reads is written and read: the
//! encoding's types (RFC 4251, section 5) and a public key's blob (RFC 4253,
//! section 6.6; RFC 8709) -- the vault's administrators, certificates and
//! revocation lists, and the offer of a server the test daemon's SSH
//! auditor reads -- and the messages a key is handed to an SSH agent with
//! ([`agent`]). OpenSSH's own formats of an Ed25519 key -- the public line
//! and the private key file -- are [`key_file`]'s, their one writer and
//! reader.

pub mod agent;
pub mod key_file;
pub mod wire;

use atomos_secret::Buffer;

use crate::Refused;
use crate::key::{Kind, PrivateKey};
use crate::policy::keys::KeyKind;

atomos_error::error! {
    /// Why a kept key was not read.
    #[derive(Debug)]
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
}

/// An Ed25519 key that signs SSH's certificates.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
pub struct SigningKey {
    /// The key, which OpenSSL wipes when it goes.
    key: PrivateKey,
}

impl std::fmt::Debug for SigningKey {
    /// Nothing of the key: a private half is never said.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
impl SigningKey {
    /// A new key of the kind of the register `kind` is, from the machine's
    /// randomness: SSH's keys are Ed25519 (EX-4).
    ///
    /// # Errors
    ///
    /// [`Refused`] for a kind whose keys are not Ed25519, and where OpenSSL
    /// cannot make one.
    pub fn made(kind: KeyKind) -> Result<Self, Refused> {
        let key = PrivateKey::made(kind)?;
        if key.kind() != Some(Kind::Ed25519) {
            return Err(Refused::policy("an SSH signing key is Ed25519"));
        }
        Ok(Self { key })
    }

    /// The key `kept` holds, as [`SigningKey::kept`] writes it: PKCS#8 in
    /// PEM.
    ///
    /// # Errors
    ///
    /// [`Unread`], where it is no private key, or another kind's.
    pub fn read(kept: &[u8]) -> Result<Self, Unread> {
        let key = PrivateKey::read_pem(kept).map_err(|why| Unread::Unreadable { why })?;
        if key.kind() != Some(Kind::Ed25519) {
            return Err(Unread::OtherKind);
        }
        Ok(Self { key })
    }

    /// What keeps it: its private half as PKCS#8, in PEM.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot write it.
    pub fn kept(&self) -> Result<Buffer, Refused> {
        let pem = self.key.pem()?;
        Ok(Buffer::from(pem.expose_secret().as_bytes()))
    }

    /// Its public half, the 32 bytes of RFC 8032's encoding.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot say it.
    pub fn public(&self) -> Result<Vec<u8>, Refused> {
        self.key.public()?.raw()
    }

    /// Its signature over `message`: RFC 8032's Ed25519, the message whole,
    /// 64 bytes.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL cannot sign.
    pub fn signed(&self, message: &[u8]) -> Result<Vec<u8>, Refused> {
        self.key.sign(message)
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
mod tests {
    use super::{SigningKey, Unread};
    use crate::key::{Kind, PrivateKey, PublicKey};
    use crate::policy::keys::KeyKind;

    fn hex(digits: &str) -> Vec<u8> {
        atomos_hexadecimal::decode::<Vec<u8>>(digits).expect("hexadecimal")
    }

    #[test]
    fn a_key_is_kept_as_pkcs8_and_read_back_as_itself() {
        let key = SigningKey::made(KeyKind::SshHostAuthority).expect("a key");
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
        let secret: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .expect("32 bytes");
        let pem = PrivateKey::ed25519_from_seed(&secret)
            .and_then(|key| key.pem())
            .expect("the vector's key");
        let key = SigningKey::read(pem.expose_secret().as_bytes()).expect("an Ed25519 key");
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
        let raw: [u8; 32] = key.public().expect("public").try_into().expect("32 bytes");
        let public = PublicKey::ed25519(&raw).expect("the public half");
        let signature = key.signed(b"a certificate's fields").expect("signed");
        assert!(public.verify(b"a certificate's fields", &signature));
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
        let p384 = PrivateKey::generated(Kind::EcdsaP384)
            .and_then(|key| key.pem())
            .expect("a P-384 key");
        assert!(matches!(
            SigningKey::read(p384.expose_secret().as_bytes()),
            Err(Unread::OtherKind)
        ));
        assert_eq!(
            Unread::OtherKind.to_string(),
            "it is a private key, and not an Ed25519 one"
        );
    }

    #[test]
    fn an_ssh_signing_key_is_made_of_an_ed25519_kind_alone() {
        // Verifies: EX-4 (SSH's keys are Ed25519) by the register's kinds.
        // Technique: partition of the kinds by algorithm (oracle: the
        // register's algorithm of each).
        assert!(SigningKey::made(KeyKind::SshHostAuthority).is_ok());
        let refused = SigningKey::made(KeyKind::Receiver).expect_err("a P-384 kind");
        assert_eq!(refused.to_string(), "an SSH signing key is Ed25519");
        assert!(SigningKey::made(KeyKind::WireGuardLink).is_err());
    }
}

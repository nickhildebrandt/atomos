// SPDX-License-Identifier: Apache-2.0

//! A QUIC version's own cryptographic constants: the salt its Initial keys
//! are extracted with (RFC 9001 section 5.2) and the key and nonce of its
//! Retry integrity tag (section 5.8) -- QUIC version 1's public ones, or the
//! project's, derived from its contact key and secret (roadmap M4.189,
//! contactproof section 4.2), used exactly as RFC 9001 uses version 1's:
//! the mechanism by which RFC 9369 gives QUIC version 2 values of its own.

use atomos_openssl::cipher::{Cipher, CipherRef};
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_openssl::kdf;
use atomos_secret::SecretBox;

use super::Side;
use super::protection::{Keys, TAG_LENGTH, TrafficSecret, expand};
use crate::Refused;

/// The length of a version's Initial salt (RFC 9001 section 5.2).
pub(crate) const SALT_LENGTH: usize = 20;
/// The length of a version's Retry key, AES-128-GCM's (section 5.8).
pub(crate) const RETRY_KEY_LENGTH: usize = 16;
/// The length of a version's Retry nonce (section 5.8).
pub(crate) const RETRY_NONCE_LENGTH: usize = 12;

/// The cryptographic constants of a QUIC version.
pub struct Version {
    /// Its number on the wire.
    number: u32,
    /// The salt of its Initial secrets.
    pub(super) salt: SecretBox<[u8; SALT_LENGTH]>,
    /// The key of its Retry integrity tag.
    pub(super) retry_key: SecretBox<[u8; RETRY_KEY_LENGTH]>,
    /// The nonce of its Retry integrity tag.
    retry_nonce: SecretBox<[u8; RETRY_NONCE_LENGTH]>,
}

impl std::fmt::Debug for Version {
    /// Its number, and nothing of its keys: a project's are secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Version")
            .field("number", &format_args!("{:#010x}", self.number))
            .finish_non_exhaustive()
    }
}

impl Version {
    /// The version `number` with its constants.
    pub(crate) fn new(
        number: u32,
        salt: SecretBox<[u8; SALT_LENGTH]>,
        retry_key: SecretBox<[u8; RETRY_KEY_LENGTH]>,
        retry_nonce: SecretBox<[u8; RETRY_NONCE_LENGTH]>,
    ) -> Self {
        Version {
            number,
            salt,
            retry_key,
            retry_nonce,
        }
    }

    /// QUIC version 1 (RFC 9000), its constants public as RFC 9001 sections
    /// 5.2 and 5.8 give them: what a stranger speaks, for the tests that
    /// prove the link refuses it and the layer against RFC 9001's vectors
    /// and other implementations of it.
    #[must_use]
    pub fn quic_v1() -> Self {
        Version::new(
            1,
            SecretBox::new(Box::new([
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ])),
            SecretBox::new(Box::new([
                0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
                0xc8, 0x4e,
            ])),
            SecretBox::new(Box::new([
                0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
            ])),
        )
    }

    /// Its number on the wire.
    #[must_use]
    pub fn number(&self) -> u32 {
        self.number
    }

    /// The Initial secrets of a connection whose client chose the
    /// Destination Connection ID `destination` (after a Retry, the Retry's
    /// Source Connection ID): the client's and the server's (RFC 9001
    /// section 5.2).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn initial_secrets(
        &self,
        destination: &[u8],
    ) -> Result<(TrafficSecret, TrafficSecret), Refused> {
        let suite = crate::policy::QUIC_PACKETS.initial;
        let mut initial = SecretBox::new(Box::new([0; 32]));
        kdf::hkdf_extract(
            suite.digest().md(),
            self.salt.expose_secret(),
            destination,
            initial.expose_secret_mut(),
        )?;
        let initial = initial.expose_secret();
        let client = expand(suite, initial, b"client in", suite.digest().length())?;
        let server = expand(suite, initial, b"server in", suite.digest().length())?;
        Ok((
            TrafficSecret::new(suite, client)?,
            TrafficSecret::new(suite, server)?,
        ))
    }

    /// The Initial keys of `side` for the Destination Connection ID
    /// `destination`: its own secret's to send, the peer's to receive.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn initial_keys(&self, destination: &[u8], side: Side) -> Result<Keys, Refused> {
        let (client, server) = self.initial_secrets(destination)?;
        let (local, remote) = match side {
            Side::Client => (client, server),
            Side::Server => (server, client),
        };
        Ok(Keys {
            local: local.protection()?,
            remote: remote.protection()?,
        })
    }

    /// The Retry integrity tag of the Retry packet `retry`, all of it but
    /// the tag, answering a client's Initial to the Destination Connection
    /// ID `original` (RFC 9001 section 5.8): AES-128-GCM of nothing under
    /// the version's key and nonce, with the pseudo-packet as its
    /// associated data.
    ///
    /// # Errors
    ///
    /// Where `original` is longer than a connection ID may be (20 bytes,
    /// RFC 9000 section 17.2), or OpenSSL refuses.
    pub fn retry_tag(&self, original: &[u8], retry: &[u8]) -> Result<[u8; TAG_LENGTH], Refused> {
        let length = u8::try_from(original.len())
            .ok()
            .filter(|length| *length <= 20)
            .ok_or_else(|| Refused::policy("a connection ID longer than 20 bytes"))?;
        let cipher = Cipher::aes_128_gcm()?;
        let cipher: &CipherRef = &cipher;
        let mut context = CipherCtx::new()?;
        context.encrypt_init(
            Some(cipher),
            Some(self.retry_key.expose_secret()),
            Some(self.retry_nonce.expose_secret()),
        )?;
        context.cipher_update(&[length], None)?;
        context.cipher_update(original, None)?;
        context.cipher_update(retry, None)?;
        context.cipher_final_vec(&mut Vec::new())?;
        let mut tag = [0; TAG_LENGTH];
        context.tag(&mut tag)?;
        Ok(tag)
    }

    /// Whether `packet`, a whole Retry packet, ends in the tag of the rest of
    /// it as an answer to `original` (compared in constant time).
    #[must_use]
    pub fn retry_is_valid(&self, original: &[u8], packet: &[u8]) -> bool {
        let Some(split) = packet.len().checked_sub(TAG_LENGTH) else {
            return false;
        };
        let (retry, tag) = packet.split_at(split);
        self.retry_tag(original, retry)
            .is_ok_and(|expected| crate::secret::equal(&expected, tag))
    }
}

#[cfg(test)]
mod tests;

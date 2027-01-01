// SPDX-License-Identifier: Apache-2.0

//! RFC 9001's packet protection (section 5): the packet keys a traffic
//! secret gives, the AEAD over a packet's payload, the mask over its header,
//! and the key update (section 6).

use atomos_openssl::cipher::{Cipher, CipherRef};
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_openssl::kdf;
use atomos_openssl::quic::HeaderProtection;
use atomos_secret::{Bytes, SecretBox};

use crate::Refused;
use crate::policy::Digest;

/// The length of every AEAD's tag here, AES-GCM's (RFC 9001 section 5.3).
pub const TAG_LENGTH: usize = 16;

/// The length of an AEAD's nonce and of the IV it is made from (RFC 9001
/// section 5.3).
const IV_LENGTH: usize = 12;

atomos_error::error! {
    /// A packet whose protection did not open: its tag does not check, or it is
    /// shorter than a tag.
    #[error("a QUIC packet's protection did not open")]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unopened;
}

/// What a traffic secret protects packets with: the AEAD, its hash and the
/// block cipher of its header protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// AES-128-GCM with SHA-256: every version's Initial packets, and its
    /// Retry tag (RFC 9001 sections 5.2 and 5.8).
    Aes128GcmSha256,
    /// AES-256-GCM with SHA-384: `TLS_AES_256_GCM_SHA384`'s, the link's one
    /// suite (roadmap M4.189).
    Aes256GcmSha384,
}

impl Suite {
    /// Its name, as the standard writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Suite::Aes128GcmSha256 => "AES-128-GCM with SHA-256",
            Suite::Aes256GcmSha384 => "AES-256-GCM with SHA-384",
        }
    }

    /// The hash of its key schedule.
    pub(crate) const fn digest(self) -> Digest {
        match self {
            Suite::Aes128GcmSha256 => Digest::Sha256,
            Suite::Aes256GcmSha384 => Digest::Sha384,
        }
    }

    /// The length of its keys.
    fn key_length(self) -> usize {
        match self {
            Suite::Aes128GcmSha256 => 16,
            Suite::Aes256GcmSha384 => 32,
        }
    }

    /// OpenSSL's AEAD of it.
    fn aead(self) -> Result<Cipher, Refused> {
        Ok(match self {
            Suite::Aes128GcmSha256 => Cipher::aes_128_gcm()?,
            Suite::Aes256GcmSha384 => Cipher::aes_256_gcm()?,
        })
    }

    /// OpenSSL's block cipher of its header protection.
    fn header(self) -> Result<HeaderProtection, Refused> {
        Ok(match self {
            Suite::Aes128GcmSha256 => HeaderProtection::aes_128()?,
            Suite::Aes256GcmSha384 => HeaderProtection::aes_256()?,
        })
    }

    /// The most packets one key protects (RFC 9001 section 6.6): 2^23 for
    /// AES-GCM's confidentiality.
    #[must_use]
    pub fn confidentiality_limit(self) -> u64 {
        1 << 23
    }

    /// The most forged packets one key may be tried with before the
    /// connection ends (RFC 9001 section 6.6): 2^52 for AES-GCM.
    #[must_use]
    pub fn integrity_limit(self) -> u64 {
        1 << 52
    }
}

/// `HKDF-Expand-Label(secret, label, "", length)` over `suite`'s hash (RFC
/// 9001 section 5.1), into a secret.
pub(crate) fn expand(
    suite: Suite,
    secret: &[u8],
    label: &[u8],
    length: usize,
) -> Result<Bytes, Refused> {
    let mut out = atomos_secret::SecretBox::new(vec![0; length].into_boxed_slice());
    kdf::tls13_expand_label(
        suite.digest().md(),
        secret,
        label,
        &[],
        out.expose_secret_mut(),
    )?;
    Ok(out)
}

/// A traffic secret of one direction, and the suite it is of: what the
/// packet keys of a level are made from, and the next generation of 1-RTT
/// keys after an update.
pub struct TrafficSecret {
    /// The suite.
    suite: Suite,
    /// The secret, as long as the suite's hash.
    pub(super) secret: Bytes,
}

impl std::fmt::Debug for TrafficSecret {
    /// Nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrafficSecret")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl TrafficSecret {
    /// `secret` of `suite`.
    ///
    /// # Errors
    ///
    /// Where the secret is not as long as the suite's hash.
    pub fn new(suite: Suite, secret: Bytes) -> Result<Self, Refused> {
        if secret.expose_secret().len() != suite.digest().length() {
            return Err(Refused::policy(
                "a traffic secret not as long as its suite's hash",
            ));
        }
        Ok(TrafficSecret { suite, secret })
    }

    /// The secret of the next generation (RFC 9001 section 6.1,
    /// `HKDF-Expand-Label(secret, "quic ku", "", hash length)`).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn next(&self) -> Result<Self, Refused> {
        let length = self.suite.digest().length();
        let secret = expand(self.suite, self.secret.expose_secret(), b"quic ku", length)?;
        Ok(TrafficSecret {
            suite: self.suite,
            secret,
        })
    }

    /// The packet and header keys of the secret (RFC 9001 section 5.1:
    /// `quic key`, `quic iv`, `quic hp`).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn protection(&self) -> Result<Protection, Refused> {
        Ok(Protection {
            packet: self.packet_key()?,
            header: self.header_key()?,
        })
    }

    /// The packet key alone: what a key update changes (RFC 9001 section
    /// 6: the header protection key is not updated).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn packet_key(&self) -> Result<PacketKey, Refused> {
        let secret = self.secret.expose_secret();
        let key = expand(self.suite, secret, b"quic key", self.suite.key_length())?;
        let iv = expand(self.suite, secret, b"quic iv", IV_LENGTH)?;
        let mut fixed = SecretBox::new(Box::new([0; IV_LENGTH]));
        fixed
            .expose_secret_mut()
            .copy_from_slice(iv.expose_secret());
        Ok(PacketKey {
            suite: self.suite,
            cipher: self.suite.aead()?,
            key,
            iv: fixed,
        })
    }

    /// The header key alone.
    fn header_key(&self) -> Result<HeaderKey, Refused> {
        let secret = self.secret.expose_secret();
        Ok(HeaderKey {
            cipher: self.suite.header()?,
            key: expand(self.suite, secret, b"quic hp", self.suite.key_length())?,
        })
    }
}

/// The keys of one direction of a level: its packets' and its headers'.
#[derive(Debug)]
pub struct Protection {
    /// The AEAD's.
    pub packet: PacketKey,
    /// The header protection's.
    pub header: HeaderKey,
}

/// The keys of a level, both ways.
#[derive(Debug)]
pub struct Keys {
    /// What this end sends with.
    pub local: Protection,
    /// What this end receives with.
    pub remote: Protection,
}

/// The length of a header protection sample, AES's block (RFC 9001
/// section 5.4.2): atomos-openssl's, said here so that no item of its
/// leaves.
pub const SAMPLE_LENGTH: usize = 16;

const _: () = assert!(SAMPLE_LENGTH == atomos_openssl::quic::SAMPLE_LENGTH);

/// A packet key: the AEAD's key and IV (RFC 9001 section 5.3).
pub struct PacketKey {
    /// Its suite.
    suite: Suite,
    /// OpenSSL's AEAD.
    cipher: Cipher,
    /// The key.
    key: Bytes,
    /// The IV the nonces are made from.
    iv: SecretBox<[u8; IV_LENGTH]>,
}

impl std::fmt::Debug for PacketKey {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PacketKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl PacketKey {
    /// The nonce of packet number `number`: the IV, its last eight bytes
    /// exclusive-ored with the number's (RFC 9001 section 5.3).
    #[must_use]
    pub fn nonce(&self, number: u64) -> [u8; IV_LENGTH] {
        let mut nonce = *self.iv.expose_secret();
        for (byte, number) in nonce[IV_LENGTH - 8..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        nonce
    }

    /// Its suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Protects `payload` in place, as packet number `number` under the
    /// header `header` (the AEAD's associated data), and answers the tag.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn seal(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LENGTH], Refused> {
        let mut context = self.context(number, true)?;
        context.cipher_update(header, None)?;
        // The plaintext's copy is cleansed as it is dropped.
        let plain = Bytes::from(payload.to_vec());
        context.cipher_update(plain.expose_secret(), Some(payload))?;
        context.cipher_final_vec(&mut Vec::new())?;
        let mut tag = [0; TAG_LENGTH];
        context.tag(&mut tag)?;
        Ok(tag)
    }

    /// Opens `payload` in place: the protected bytes and then the tag, as
    /// packet number `number` under the header `header`; answers the
    /// plaintext's length, the payload's but its tag.
    ///
    /// # Errors
    ///
    /// [`Unopened`], where the tag does not check (the payload's bytes
    /// are then not the plaintext, and are not to be read), or the payload
    /// is shorter than a tag.
    pub fn open(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Unopened> {
        let length = payload.len().checked_sub(TAG_LENGTH).ok_or(Unopened)?;
        let (sealed, tag) = payload.split_at_mut(length);
        let opened = (|| -> Result<(), Refused> {
            let mut context = self.context(number, false)?;
            context.set_tag(tag)?;
            context.cipher_update(header, None)?;
            let protected = sealed.to_vec();
            context.cipher_update(&protected, Some(sealed))?;
            context.cipher_final_vec(&mut Vec::new())?;
            Ok(())
        })();
        opened.map(|()| length).map_err(|_| Unopened)
    }

    /// A context of the AEAD, keyed, with packet `number`'s nonce.
    fn context(&self, number: u64, encrypt: bool) -> Result<CipherCtx, Refused> {
        let cipher: &CipherRef = &self.cipher;
        let mut context = CipherCtx::new()?;
        let key = Some(self.key.expose_secret());
        let nonce = self.nonce(number);
        if encrypt {
            context.encrypt_init(Some(cipher), key, Some(&nonce))?;
        } else {
            context.decrypt_init(Some(cipher), key, Some(&nonce))?;
        }
        Ok(context)
    }
}

/// A header protection key (RFC 9001 section 5.4).
pub struct HeaderKey {
    /// OpenSSL's block cipher, for the one block of a sample.
    cipher: HeaderProtection,
    /// The key.
    key: Bytes,
}

impl std::fmt::Debug for HeaderKey {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HeaderKey").finish_non_exhaustive()
    }
}

/// The bits of a packet's first byte header protection masks: a long
/// header's low four, a short header's low five (RFC 9001 section 5.4.1).
fn first_byte_bits(first: u8) -> u8 {
    if first & 0x80 == 0 { 0x1f } else { 0x0f }
}

impl HeaderKey {
    /// The length of the sample it takes (RFC 9001 section 5.4.2).
    #[must_use]
    pub fn sample_length(&self) -> usize {
        SAMPLE_LENGTH
    }

    /// The five bytes of the mask of `sample` (RFC 9001 section 5.4.3).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses.
    pub fn mask(&self, sample: &[u8; SAMPLE_LENGTH]) -> Result<[u8; 5], Refused> {
        let block = self.cipher.mask(self.key.expose_secret(), sample)?;
        let mut mask = [0; 5];
        mask.copy_from_slice(&block[..5]);
        Ok(mask)
    }

    /// Protects the header of `packet`, whose packet number begins at
    /// `number_at` and whose first byte says its length unprotected (RFC
    /// 9001 section 5.4.1); the sample is the four bytes after the number's
    /// first.
    ///
    /// # Errors
    ///
    /// [`Unopened`], where the packet is too short for its sample or its
    /// number begins at the first byte; a refusal of OpenSSL's is one too.
    pub fn protect(&self, number_at: usize, packet: &mut [u8]) -> Result<(), Unopened> {
        let first = *packet.first().ok_or(Unopened)?;
        let mask = self.packet_mask(number_at, packet)?;
        let length = usize::from(first & 0x03) + 1;
        Self::apply(mask, number_at, length, packet)
    }

    /// Removes the header protection of `packet`, whose packet number
    /// begins at `number_at`; its first byte, unmasked, says the number's
    /// length.
    ///
    /// # Errors
    ///
    /// [`Unopened`], where the packet is too short for its sample or for
    /// the number its first byte says, or its number begins at the first
    /// byte; a refusal of OpenSSL's is one too.
    pub fn unprotect(&self, number_at: usize, packet: &mut [u8]) -> Result<(), Unopened> {
        let first = *packet.first().ok_or(Unopened)?;
        let mask = self.packet_mask(number_at, packet)?;
        let unmasked = first ^ (mask[0] & first_byte_bits(first));
        let length = usize::from(unmasked & 0x03) + 1;
        Self::apply(mask, number_at, length, packet)
    }

    /// The mask of `packet`'s sample; a packet number at the first byte,
    /// which no header has, is refused: the masks of the two would overlap.
    fn packet_mask(&self, number_at: usize, packet: &[u8]) -> Result<[u8; 5], Unopened> {
        if number_at == 0 {
            return Err(Unopened);
        }
        let start = number_at.checked_add(4).ok_or(Unopened)?;
        let sample = packet
            .get(start..start.saturating_add(SAMPLE_LENGTH))
            .and_then(|sample| <&[u8; SAMPLE_LENGTH]>::try_from(sample).ok())
            .ok_or(Unopened)?;
        self.mask(sample).map_err(|_| Unopened)
    }

    /// `mask` laid over the first byte and the `length` bytes of the number
    /// at `number_at`.
    fn apply(
        mask: [u8; 5],
        number_at: usize,
        length: usize,
        packet: &mut [u8],
    ) -> Result<(), Unopened> {
        let number = packet
            .get_mut(number_at..number_at + length)
            .ok_or(Unopened)?;
        for (byte, mask) in number.iter_mut().zip(&mask[1..]) {
            *byte ^= mask;
        }
        packet[0] ^= mask[0] & first_byte_bits(packet[0]);
        Ok(())
    }
}

#[cfg(test)]
mod tests;

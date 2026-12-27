// SPDX-License-Identifier: Apache-2.0

//! RFC 9180's key schedule in base mode (section 5.1) over HKDF-SHA384,
//! its labelled extraction and expansion (section 4), and the contexts it
//! makes: AES-256-GCM's key and base nonce with the sequence number of the
//! next message (section 5.2), and the exporter's secret (section 5.3).

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_openssl::kdf;
use atomos_openssl::md::Md;
use atomos_secret::SecretBox;

use super::hybrid::{EncapsulatedKey, PrivateKey, PublicKey, SHARED_SECRET, VERSION};
use crate::Refused;

/// The length of the AEAD's tag in bytes, `Nt`, after every sealed
/// message.
pub const TAG: usize = 16;

/// The suite's `suite_id` in the key schedule: "HPKE", then the KEM's
/// identifier 0x0051, the KDF's 0x0002 (HKDF-SHA384) and the AEAD's 0x0002
/// (AES-256-GCM).
const SUITE: &[u8] = b"HPKE\x00\x51\x00\x02\x00\x02";

/// The mode's byte in the key schedule's context: base mode, `mode_base`.
const MODE_BASE: u8 = 0x00;

/// The length of AES-256-GCM's key in bytes, `Nk`.
const KEY: usize = 32;

/// The length of AES-256-GCM's nonce in bytes, `Nn`.
const NONCE: usize = 12;

/// The length of HKDF-SHA384's output in bytes, `Nh`: of an extraction, and
/// of the exporter's secret.
const HASH: usize = 48;

/// A message that did not open: its tag does not check under this context
/// and its sequence number, it is shorter than a tag, or the context's
/// messages are spent. Deliberately nothing more (RFC 9180's `OpenError`).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("an HPKE message did not open")]
pub struct Unopened;

/// A sender's context (`ContextS`, RFC 9180 section 5.2): it seals, and
/// opens nothing.
pub struct SenderContext(pub(super) Context);

impl std::fmt::Debug for SenderContext {
    /// By its sequence number alone: nothing of its keys is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SenderContext")
            .field("sequence", &self.0.sequence)
            .finish_non_exhaustive()
    }
}

/// A recipient's context (`ContextR`, RFC 9180 section 5.2): it opens, and
/// seals nothing.
pub struct RecipientContext(pub(super) Context);

impl std::fmt::Debug for RecipientContext {
    /// By its sequence number alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecipientContext")
            .field("sequence", &self.0.sequence)
            .finish_non_exhaustive()
    }
}

/// What the key schedule makes, and the sequence number of the next
/// message.
pub(super) struct Context {
    /// AES-256-GCM, OpenSSL's.
    cipher: Cipher,
    /// The AEAD's key.
    pub(super) key: SecretBox<[u8; KEY]>,
    /// The nonce the sequence number is exclusive-ored into.
    pub(super) base_nonce: SecretBox<[u8; NONCE]>,
    /// The exporter's secret.
    pub(super) exporter: SecretBox<[u8; HASH]>,
    /// The sequence number of the next message.
    pub(super) sequence: u64,
}

impl SenderContext {
    /// `SetupBaseS(pkR, info)`: a shared secret encapsulated to
    /// `recipient`, the encapsulated key to send it with, and the context
    /// its key schedule makes under `info`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refuses.
    pub fn new(recipient: &PublicKey, info: &[u8]) -> Result<(EncapsulatedKey, Self), Refused> {
        let (secret, encapsulated) = recipient.encapsulate()?;
        Ok((encapsulated, Self::scheduled(&secret, info)?))
    }

    /// The context of the shared secret `secret` under `info`, as the
    /// sender's.
    pub(super) fn scheduled(
        secret: &SecretBox<[u8; SHARED_SECRET]>,
        info: &[u8],
    ) -> Result<Self, Refused> {
        Ok(Self(Context::scheduled(secret, info)?))
    }

    /// `ContextS.Seal(aad, pt)`: `plain` sealed as the next message, bound
    /// to `aad` -- its ciphertext and then its [`TAG`].
    ///
    /// # Errors
    ///
    /// [`Refused`] where the context's messages are spent (2^64 - 1 of
    /// them; RFC 9180's `MessageLimitReachedError`) or OpenSSL refuses.
    pub fn seal(&mut self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Refused> {
        let next = self.0.next()?;
        let mut context = CipherCtx::new()?;
        let nonce = self.0.nonce();
        context.encrypt_init(
            Some(&self.0.cipher),
            Some(self.0.key.expose_secret()),
            Some(&nonce),
        )?;
        context.cipher_update(aad, None)?;
        let mut sealed = Vec::with_capacity(plain.len() + TAG);
        context.cipher_update_vec(plain, &mut sealed)?;
        context.cipher_final_vec(&mut sealed)?;
        let mut tag = [0u8; TAG];
        context.tag(&mut tag)?;
        sealed.extend_from_slice(&tag);
        self.0.sequence = next;
        Ok(sealed)
    }

    /// `ContextS.Export(exporter_context, L)`: `into` filled with the
    /// secret this context exports under `exporter_context`, which its
    /// recipient's context exports too.
    ///
    /// # Errors
    ///
    /// [`Refused`] for `into` longer than 255 times 48 bytes, and where
    /// OpenSSL refuses.
    pub fn export(&self, exporter_context: &[u8], into: &mut [u8]) -> Result<(), Refused> {
        self.0.export(exporter_context, into)
    }
}

impl RecipientContext {
    /// `SetupBaseR(enc, skR, info)`: the shared secret `encapsulated`
    /// carries to `key`, and the context its key schedule makes under
    /// `info`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL refuses.
    pub fn new(
        key: &PrivateKey,
        encapsulated: &EncapsulatedKey,
        info: &[u8],
    ) -> Result<Self, Refused> {
        let secret = key.decapsulate(encapsulated)?;
        Ok(Self(Context::scheduled(&secret, info)?))
    }

    /// `ContextR.Open(aad, ct)`: the next message, `sealed` as
    /// [`SenderContext::seal`] sealed it, bound to `aad`, in a box that
    /// wipes it. A message that does not open leaves the sequence number
    /// where it was.
    ///
    /// # Errors
    ///
    /// [`Unopened`], whatever kept it shut.
    pub fn open(&mut self, aad: &[u8], sealed: &[u8]) -> Result<SecretBox<Vec<u8>>, Unopened> {
        let next = self.0.next().map_err(|_| Unopened)?;
        let length = sealed.len().checked_sub(TAG).ok_or(Unopened)?;
        let (body, tag) = sealed.split_at(length);
        // Opened into the box it is kept in, room made first: a vector that
        // grew would leave the bytes it held before where nothing wipes
        // them.
        let mut plain = SecretBox::new(Box::new(Vec::with_capacity(length + TAG)));
        let opened = (|| -> Result<(), Refused> {
            let mut context = CipherCtx::new()?;
            let nonce = self.0.nonce();
            context.decrypt_init(
                Some(&self.0.cipher),
                Some(self.0.key.expose_secret()),
                Some(&nonce),
            )?;
            context.set_tag(tag)?;
            context.cipher_update(aad, None)?;
            let out = plain.expose_secret_mut();
            context.cipher_update_vec(body, out)?;
            context.cipher_final_vec(out)?;
            Ok(())
        })();
        opened.map_err(|_| Unopened)?;
        self.0.sequence = next;
        Ok(plain)
    }

    /// `ContextR.Export(exporter_context, L)`, as [`SenderContext::export`].
    ///
    /// # Errors
    ///
    /// As [`SenderContext::export`].
    pub fn export(&self, exporter_context: &[u8], into: &mut [u8]) -> Result<(), Refused> {
        self.0.export(exporter_context, into)
    }
}

impl Context {
    /// `KeyScheduleS` and `KeyScheduleR` in base mode (RFC 9180 section
    /// 5.1): no PSK and no PSK ID; the context `mode || psk_id_hash ||
    /// info_hash`, and the key, the base nonce and the exporter's secret
    /// expanded from `LabeledExtract(shared_secret, "secret", psk)`.
    fn scheduled(secret: &SecretBox<[u8; SHARED_SECRET]>, info: &[u8]) -> Result<Self, Refused> {
        let psk_id_hash = labelled_extract(b"", b"psk_id_hash", b"")?;
        let info_hash = labelled_extract(b"", b"info_hash", info)?;
        let context = [
            &[MODE_BASE][..],
            psk_id_hash.expose_secret(),
            info_hash.expose_secret(),
        ]
        .concat();
        let extracted = labelled_extract(secret.expose_secret(), b"secret", b"")?;
        let mut key = SecretBox::new(Box::new([0u8; KEY]));
        labelled_expand(
            extracted.expose_secret(),
            b"key",
            &context,
            key.expose_secret_mut(),
        )?;
        let mut base_nonce = SecretBox::new(Box::new([0u8; NONCE]));
        labelled_expand(
            extracted.expose_secret(),
            b"base_nonce",
            &context,
            base_nonce.expose_secret_mut(),
        )?;
        let mut exporter = SecretBox::new(Box::new([0u8; HASH]));
        labelled_expand(
            extracted.expose_secret(),
            b"exp",
            &context,
            exporter.expose_secret_mut(),
        )?;
        Ok(Self {
            cipher: Cipher::aes_256_gcm()?,
            key,
            base_nonce,
            exporter,
            sequence: 0,
        })
    }

    /// The sequence number after this message's, or a refusal where this
    /// one would be the last a 64-bit number counts: the context's messages
    /// are spent before its count could wrap (RFC 9180 section 5.2 bounds
    /// it at 2^96 - 1, which this bound is within).
    fn next(&self) -> Result<u64, Refused> {
        self.sequence.checked_add(1).ok_or_else(|| {
            Refused::policy("an HPKE context's messages are spent: no sequence number is left")
        })
    }

    /// `ComputeNonce(seq)`: the base nonce exclusive-ored with the sequence
    /// number, written big-endian in its 12 bytes.
    pub(super) fn nonce(&self) -> [u8; NONCE] {
        let mut nonce = *self.base_nonce.expose_secret();
        for (byte, number) in nonce[NONCE - 8..]
            .iter_mut()
            .zip(self.sequence.to_be_bytes())
        {
            *byte ^= number;
        }
        nonce
    }

    /// `Context.Export(exporter_context, L)`: `LabeledExpand(
    /// exporter_secret, "sec", exporter_context, L)`.
    fn export(&self, exporter_context: &[u8], into: &mut [u8]) -> Result<(), Refused> {
        labelled_expand(
            self.exporter.expose_secret(),
            b"sec",
            exporter_context,
            into,
        )
    }
}

/// `LabeledExtract(salt, label, ikm)` (RFC 9180 section 4): HKDF-SHA384's
/// extraction of `"HPKE-v1" || suite_id || label || ikm` under `salt`.
fn labelled_extract(
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<SecretBox<[u8; HASH]>, Refused> {
    let labelled = joined(&[VERSION, SUITE, label, ikm]);
    let mut extracted = SecretBox::new(Box::new([0u8; HASH]));
    kdf::hkdf_extract(
        Md::sha384(),
        salt,
        labelled.expose_secret(),
        extracted.expose_secret_mut(),
    )?;
    Ok(extracted)
}

/// `LabeledExpand(prk, label, info, L)` (RFC 9180 section 4):
/// HKDF-SHA384's expansion of `prk` under `I2OSP(L, 2) || "HPKE-v1" ||
/// suite_id || label || info`, `L` the length of `output`.
fn labelled_expand(
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Refused> {
    // HKDF-Expand's output of no length is no bytes (RFC 5869 section
    // 2.3), which OpenSSL refuses to be asked for.
    if output.is_empty() {
        return Ok(());
    }
    let length = u16::try_from(output.len()).map_err(|_| {
        Refused::policy("an HPKE expansion is at most 65535 bytes long, which two bytes count")
    })?;
    let labelled = joined(&[&length.to_be_bytes(), VERSION, SUITE, label, info]);
    kdf::hkdf_expand(Md::sha384(), prk, labelled.expose_secret(), output)?;
    Ok(())
}

/// `parts` written one after the other into a box that wipes them -- the
/// key material among them -- its room made first, so that no grown
/// vector leaves a copy behind.
fn joined(parts: &[&[u8]]) -> SecretBox<Vec<u8>> {
    let length = parts.iter().map(|part| part.len()).sum();
    let mut joined = SecretBox::new(Box::new(Vec::with_capacity(length)));
    for part in parts {
        joined.expose_secret_mut().extend_from_slice(part);
    }
    joined
}

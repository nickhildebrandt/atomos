// SPDX-License-Identifier: Apache-2.0

//! A record's seal (decision 0316 point 4; personalsecrets' finding A19):
//! AES-256-GCM under a key used once, through atomos-cryptography's one
//! such seal ([`atomos_cryptography::one_seal`]) -- HKDF-SHA-384 of the
//! generation's key under a 256-bit salt drawn inside the seal and the
//! label `atomos collection entry v1` with the collection, the record, the
//! generation and the author; a nonce of zeros and a 128-bit tag. Every
//! seal is made where its batch is written, at its place in the log, so a
//! record written again -- changed, re-based onto another head, sealed anew
//! under a new generation -- is always sealed anew.
//!
//! **What it is bound to**, as its associated data: the format's version,
//! the collection, the record, the generation, the record's kind, the
//! author, the batch's place in the log and the salt, each of its fixed
//! width -- so that a sealed record moved to another collection, record,
//! kind, author or place, or under another salt, opens nowhere.
//!
//! **Padded** to steps of [`STEP`] bytes before it is sealed -- its length,
//! four bytes, then its bytes, then zeros -- so that what the server keeps
//! says of a record's length only its step (passwordmanagerdesign §4.4).

use atomos_cryptography::Refused;
use atomos_cryptography::one_seal::{Opening, Sealing};
use atomos_secret::Buffer;

use crate::batch::{RecordKind, Sealed, VERSION};
use crate::id::{CollectionId, DeviceId, RecordId};
use crate::key::CollectionKey;

/// The steps a record is padded to, in bytes.
pub const STEP: usize = 512;

/// The longest record, in bytes, before it is padded: what leaves a batch
/// of one record room within one entry of the log beside the longest
/// signature and a header that names the heads of a hundred other
/// collections.
pub const LONGEST: usize = 48 * 1024;

/// The label every record's key is derived under.
const LABEL: &[u8] = b"atomos collection entry v1";

/// How long the length before a record's bytes is.
const LENGTH: usize = 4;

/// Where a record is sealed: its collection, the record, its kind, its
/// author, and the batch's place in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The collection.
    pub collection: CollectionId,
    /// The record.
    pub record: RecordId,
    /// Its kind.
    pub kind: RecordKind,
    /// The device that writes it.
    pub author: DeviceId,
    /// The batch's place in the log.
    pub index: u64,
}

atomos_error::error! {
    /// Why a record was not sealed.
    #[derive(Debug)]
    pub enum Unsealed {
        /// It is longer than a record may be.
        #[error("a record is {LONGEST} bytes at the most, and this one is {length}")]
        Long {
            /// How long it is.
            length: usize,
        },
        /// The seal failed.
        #[error("the record could not be sealed")]
        Refused(#[source] Refused),
    }
}

atomos_error::error! {
    /// A sealed record that did not open: under the key it names, at the place
    /// it stands, it is not what was sealed, or its padding is not the form's.
    #[error("the record does not open under its generation's key at its place")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unopened;
}

/// `content` sealed at `place` under `key`.
///
/// # Errors
///
/// [`Unsealed`], where it is longer than [`LONGEST`] or the seal failed.
pub fn seal(key: &CollectionKey, place: &Place, content: &[u8]) -> Result<Sealed, Unsealed> {
    if content.len() > LONGEST {
        return Err(Unsealed::Long {
            length: content.len(),
        });
    }
    let sealing = Sealing::new(key.key(), &label(place, key)).map_err(Unsealed::Refused)?;
    let salt = *sealing.salt();
    let mut padded = Buffer::new();
    padded.resize(padded_length(content.len()));
    let length = u32::try_from(content.len()).unwrap_or(u32::MAX);
    padded.expose_secret_mut()[..LENGTH].copy_from_slice(&length.to_be_bytes());
    padded.expose_secret_mut()[LENGTH..LENGTH + content.len()].copy_from_slice(content);
    let sealed = sealing
        .seal(&bound(place, key, salt.bytes()), padded.expose_secret())
        .map_err(Unsealed::Refused)?;
    Ok(Sealed {
        record: place.record,
        generation: key.generation(),
        kind: place.kind,
        salt,
        sealed,
    })
}

/// The record `sealed` holds, written by `author` at `index` of
/// `collection`, opened under `key`, its generation's: [`Unopened`] where
/// it does not open there or its padding is not the form's -- a verdict on
/// the record, on which a reseal removes it.
///
/// # Errors
///
/// [`Refused`], where OpenSSL refused to derive the record's key: no
/// verdict on the record, so that no caller takes it for one that opens
/// nowhere.
pub fn open(
    key: &CollectionKey,
    collection: CollectionId,
    author: DeviceId,
    index: u64,
    sealed: &Sealed,
) -> Result<Result<Buffer, Unopened>, Refused> {
    let place = Place {
        collection,
        record: sealed.record,
        kind: sealed.kind,
        author,
        index,
    };
    if sealed.generation != key.generation() {
        return Ok(Err(Unopened));
    }
    // No test makes OpenSSL refuse this derivation: the key and the label
    // are of fixed lengths HKDF derives from, so what refuses is OpenSSL's
    // own failure -- an allocation, its provider -- passed on as it said it.
    let opening = Opening::new(key.key(), &label(&place, key), &sealed.salt)?;
    Ok(opened(opening, &place, key, sealed))
}

/// The record `opening` opens of `sealed` at `place` under `key`, its
/// padding taken away.
fn opened(
    opening: Opening,
    place: &Place,
    key: &CollectionKey,
    sealed: &Sealed,
) -> Result<Buffer, Unopened> {
    let padded = opening
        .open(&bound(place, key, sealed.salt.bytes()), &sealed.sealed)
        .map_err(|_| Unopened)?;
    let bytes = padded.expose_secret();
    let (length, rest) = bytes.split_first_chunk::<LENGTH>().ok_or(Unopened)?;
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Unopened)?;
    if bytes.len() != padded_length(length) || rest[length..].iter().any(|byte| *byte != 0) {
        return Err(Unopened);
    }
    let mut content = Buffer::new();
    content.resize(length);
    content.expose_secret_mut().copy_from_slice(&rest[..length]);
    Ok(content)
}

/// How long a record of `length` bytes is, padded: its length's four bytes
/// and its own, up to the next step.
fn padded_length(length: usize) -> usize {
    (LENGTH + length).div_ceil(STEP) * STEP
}

/// The label a record's key is derived under at `place` from `key`.
fn label(place: &Place, key: &CollectionKey) -> Vec<u8> {
    let mut label = LABEL.to_vec();
    label.extend_from_slice(place.collection.bytes());
    label.extend_from_slice(place.record.bytes());
    label.extend_from_slice(&key.generation().number().to_be_bytes());
    label.extend_from_slice(place.author.bytes());
    label
}

/// The associated data a record is sealed with at `place` under `key` and
/// `salt`, each part of its fixed width.
fn bound(place: &Place, key: &CollectionKey, salt: &[u8]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(128);
    bound.extend_from_slice(&VERSION.to_be_bytes());
    bound.extend_from_slice(place.collection.bytes());
    bound.extend_from_slice(place.record.bytes());
    bound.extend_from_slice(&key.generation().number().to_be_bytes());
    bound.extend_from_slice(&place.kind.0.to_be_bytes());
    bound.extend_from_slice(place.author.bytes());
    bound.extend_from_slice(&place.index.to_be_bytes());
    bound.extend_from_slice(salt);
    bound
}

#[cfg(test)]
mod tests;

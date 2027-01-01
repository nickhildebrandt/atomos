// SPDX-License-Identifier: Apache-2.0

//! A batch: what one device appends to a collection at once, one entry of
//! the collection's log (an opaque leaf of `atomos-ledger`, decision
//! 0307), under one signature of RFC 10073's composite by its author.
//!
//! **Its form** is CBOR in RFC 8949's deterministic encoding, by the one
//! codec (`atomos-cbor`, decision 0322), so that one batch is one byte
//! string: an array of the body's bytes and the signature over them, under
//! the namespace `atomos/collection-batch/v1`. The body is an array of the
//! format's version, the collection, its reach, the batch's place in the
//! log, its author, what its author saw, and its entries:
//!
//! ```text
//! batch   = [body: bytes, signature: bytes]
//! body    = [1, collection: bytes .size 16, reach: 0 / 1, index: uint,
//!            author: bytes .size 16, seen, [* entry]]
//! seen    = [collection-size: uint, collection-root: bytes .size 32,
//!            roster-size: uint, roster-root: bytes .size 32,
//!            [* [collection: bytes .size 16, size: uint, root: bytes .size 32]]]
//! entry   = [0, record: bytes .size 16, generation: uint, kind: uint,
//!            salt: bytes .size 32, sealed: bytes]           ; a record
//!         / [1, record: bytes .size 16]                     ; a removal
//!         / [2, generation: uint, [* wrap], commitment: bytes .size 32]
//!         / [3, minimum: uint]                              ; a pruning
//! wrap    = [to, [kem: uint, kdf: uint, aead: uint], wrapped: bytes]
//! to      = [0, device: bytes .size 16] / [1]               ; the recovery key
//! ```
//!
//! **Read in two steps**, so that a verifier tells the server's forgery
//! from a device's mistake: [`Signed::read`] reads the batch and its
//! body's header -- what the signature is checked by -- and
//! [`Signed::entries`] its entries, once the signature holds. A batch
//! whose header does not read, or whose signature does not hold, is
//! nothing a device signed; a signed batch whose entries do not read -- a
//! suite not on the list among them -- is a device's, recorded and passed
//! over (passwordmanagerdesign §4.4, second pass N6).

use atomos_cbor::{Admission, Form, Value};
use atomos_cryptography::hpke::{COMMITMENT, Commitment, Wrapped};
use atomos_cryptography::one_seal::{SALT, Salt};
use atomos_cryptography::signature::{Namespace, PublicKey, SigningKey};
use atomos_ledger::hash::SIZE;

use crate::id::{CollectionId, DeviceId, Generation, Head, IDENTIFIER, RecordId};
use crate::suite::{Suite, Unlisted};

/// The format's version every batch names.
pub const VERSION: u64 = 1;

/// The most bytes a batch takes: what one entry of the log holds
/// (`atomos_ledger::bundle::LONGEST`).
pub const LONGEST: usize = atomos_ledger::bundle::LONGEST;

/// The namespace every batch is signed under.
pub const NAMESPACE: Namespace = Namespace::CollectionBatch;

/// What the reader admits: no tag, no float, the deterministic form, and
/// the nesting the form above has.
const ADMISSION: Admission<'static> = Admission {
    depth: 6,
    length: LONGEST,
    tags: &[],
    floats: false,
    form: Some(Form::Deterministic),
};

/// Whether a collection's batches may leave the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// Offered to the transport, kept by Identity without reading it, and
    /// read by every device of the person.
    Synchronised,
    /// Kept on this device alone, in the same form: a device's bound items
    /// (decision 0316 point 3). Nothing offers its batches to a transport.
    Local,
}

impl Reach {
    /// Its number in a batch.
    const fn number(self) -> u64 {
        match self {
            Self::Synchronised => 0,
            Self::Local => 1,
        }
    }
}

/// What kind of record a record is: its collection's content's own
/// number, bound into its seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordKind(pub u16);

/// What the author of a batch had verified as it wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The collection's log as the batch extends it: its size is the
    /// batch's index, its root the tree before the batch.
    pub collection: Head,
    /// The roster's head, which the batch's author and roles are judged
    /// against.
    pub roster: Head,
    /// In the person's own collection, the heads of the author's other
    /// collections as it last verified them; none elsewhere
    /// (passwordmanagerdesign §4.4, review L17).
    pub others: Vec<(CollectionId, Head)>,
}

/// A record sealed under a key used once ([`crate::record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The record.
    pub record: RecordId,
    /// The generation of the collection's key it is sealed under.
    pub generation: Generation,
    /// The kind of record.
    pub kind: RecordKind,
    /// The salt its key was derived under.
    pub salt: Salt,
    /// The record, padded, sealed, and its tag.
    pub sealed: Vec<u8>,
}

/// To whom a generation of the collection's key is wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum To {
    /// A device of the roster.
    Device(DeviceId),
    /// The person's recovery key.
    Recovery,
}

/// A generation of the collection's key wrapped to one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrap {
    /// The recipient.
    pub to: To,
    /// The recipient's suite.
    pub suite: Suite,
    /// The key, wrapped.
    pub wrapped: Wrapped,
}

/// A generation of the collection's key: its wraps, and the commitment
/// every recipient holds the key it opened to ([`crate::key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    /// The generation.
    pub generation: Generation,
    /// Its wraps.
    pub wraps: Vec<Wrap>,
    /// The key's commitment over the wraps.
    pub commitment: Commitment,
}

/// One entry of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A record written, or written again.
    Record(Sealed),
    /// A record removed.
    Removal(RecordId),
    /// A generation of the collection's key.
    Keys(Keys),
    /// A statement that every entry below `minimum` is superseded: the
    /// collection's log may be pruned to it ([`atomos_ledger::log::Log::prune`]).
    Pruning {
        /// The first entry kept.
        minimum: u64,
    },
}

impl Entry {
    /// What it does, as the roster's roles judge it.
    #[must_use]
    pub fn act(&self) -> crate::roster::Act {
        use crate::roster::Act;
        match self {
            Self::Record(_) => Act::Record,
            Self::Removal(_) => Act::Removal,
            Self::Keys(_) => Act::Keys,
            Self::Pruning { .. } => Act::Pruning,
        }
    }
}

/// A batch's body: who wrote what, where, having seen what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The collection.
    pub collection: CollectionId,
    /// Its reach.
    pub reach: Reach,
    /// The batch's place in the collection's log.
    pub index: u64,
    /// The device that wrote and signed it.
    pub author: DeviceId,
    /// What its author had verified.
    pub seen: Seen,
    /// Its entries.
    pub entries: Vec<Entry>,
}

/// A batch's body's header: all of it but its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The collection.
    pub collection: CollectionId,
    /// Its reach.
    pub reach: Reach,
    /// The batch's place in the collection's log.
    pub index: u64,
    /// The device that wrote and signed it.
    pub author: DeviceId,
    /// What its author had verified.
    pub seen: Seen,
}

atomos_error::error! {
    /// Why bytes are no batch, or a batch's entries no entries.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Not CBOR as the reader admits it.
        #[error("not a batch's CBOR")]
        Cbor(#[source] atomos_cbor::Error),
        /// A part that is not what the form says stands there.
        #[error("the batch's {part} is not what its form says")]
        Part {
            /// The part.
            part: &'static str,
        },
        /// Another version of the format.
        #[error("the batch is of the format's version {version}, and this reader reads 1")]
        Version {
            /// The version it names.
            version: u64,
        },
        /// A wrap by a suite not on the list.
        #[error(transparent)]
        Unlisted(#[from] Unlisted),
    }
}

/// The part `part` where it is not what it should be.
fn part(part: &'static str) -> Malformed {
    Malformed::Part { part }
}

/// A batch as it was signed: its body's bytes, the signature over them,
/// and the header they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    body: Vec<u8>,
    signature: Vec<u8>,
    header: Header,
    entries: Vec<Value>,
}

atomos_error::error! {
    /// A batch's signature could not be made.
    #[derive(Debug)]
    pub enum Unwritten {
        /// The composite key did not sign.
        #[error("the batch was not signed")]
        Signed(#[from] atomos_cryptography::signature::Unsigned),
        /// It would be longer than one entry of the log holds.
        #[error("the batch is {length} bytes, and an entry of the log holds {LONGEST}")]
        Long {
            /// How long it would be.
            length: usize,
        },
    }
}

impl Signed {
    /// `body` written and signed by `key`, its author's.
    ///
    /// # Errors
    ///
    /// [`Unwritten`], where the key did not sign or the batch is longer
    /// than a log's entry holds.
    pub fn new(body: &Body, key: &SigningKey) -> Result<Self, Unwritten> {
        let written = written(&body_value(body));
        let signature = key.sign(NAMESPACE, &written)?.into_bytes();
        let signed = Self {
            body: written,
            signature,
            header: Header {
                collection: body.collection,
                reach: body.reach,
                index: body.index,
                author: body.author,
                seen: body.seen.clone(),
            },
            entries: body.entries.iter().map(entry_value).collect(),
        };
        let length = signed.bytes().len();
        if length > LONGEST {
            return Err(Unwritten::Long { length });
        }
        Ok(signed)
    }

    /// The batch `bytes` hold, its header read; its entries are read by
    /// [`Signed::entries`], and its signature checked by
    /// [`Signed::verify`].
    ///
    /// # Errors
    ///
    /// [`Malformed`], where they are no batch or its header does not read.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let outer = atomos_cbor::read(bytes, &ADMISSION)
            .map_err(Malformed::Cbor)?
            .value;
        let [body, signature] = fields::<2>(&outer, "batch")?;
        let body = bytes_of(body, "body")?;
        let signature = bytes_of(signature, "signature")?;
        let value = atomos_cbor::read(body, &ADMISSION)
            .map_err(Malformed::Cbor)?
            .value;
        let [version, collection, reach, index, author, seen, entries] =
            fields::<7>(&value, "body")?;
        let version = number(version, "version")?;
        if version != VERSION {
            return Err(Malformed::Version { version });
        }
        let header = Header {
            collection: CollectionId::of(identifier(collection, "collection")?),
            reach: match number(reach, "reach")? {
                0 => Reach::Synchronised,
                1 => Reach::Local,
                _ => return Err(part("reach")),
            },
            index: number(index, "index")?,
            author: DeviceId::of(identifier(author, "author")?),
            seen: seen_of(seen)?,
        };
        let entries = entries.as_array().ok_or_else(|| part("entries"))?;
        Ok(Self {
            body: body.to_vec(),
            signature: signature.to_vec(),
            header,
            entries: entries.to_vec(),
        })
    }

    /// Its bytes, as the log holds it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        written(&Value::Array(vec![
            Value::Bytes(self.body.clone()),
            Value::Bytes(self.signature.clone()),
        ]))
    }

    /// Its header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Whether `key` signed it: its author's, as the roster knows it.
    #[must_use]
    pub fn verify(&self, key: &PublicKey) -> bool {
        key.verify(NAMESPACE, &self.body, &self.signature)
    }

    /// Its entries.
    ///
    /// # Errors
    ///
    /// [`Malformed`], where an entry does not read.
    pub fn entries(&self) -> Result<Vec<Entry>, Malformed> {
        self.entries.iter().map(entry_of).collect()
    }
}

impl Body {
    /// How many bytes its entries may take, written, so that the batch --
    /// its header, the longest signature and the framing around them --
    /// stays within one entry of the log.
    #[must_use]
    pub fn room(&self) -> usize {
        let header = written(&body_value(&Self {
            entries: Vec::new(),
            ..self.clone()
        }))
        .len();
        // The outer array's head, the two byte strings' heads, and the
        // entries' array's head grown from none: nine bytes each at most.
        LONGEST.saturating_sub(header + atomos_cryptography::signature::SIGNATURE_MAX + 4 * 9)
    }
}

/// How many bytes `entry` takes, written into a batch.
#[must_use]
pub fn length(entry: &Entry) -> usize {
    written(&entry_value(entry)).len()
}

/// `value` in the deterministic form, which every value has.
fn written(value: &Value) -> Vec<u8> {
    atomos_cbor::write(value, Form::Deterministic).unwrap_or_default()
}

/// A number's value.
fn uint(number: u64) -> Value {
    Value::from(number)
}

/// A head's two values.
fn head_values(head: &Head) -> [Value; 2] {
    [uint(head.size), Value::Bytes(head.root.to_vec())]
}

/// The body's value.
fn body_value(body: &Body) -> Value {
    let [collection_size, collection_root] = head_values(&body.seen.collection);
    let [roster_size, roster_root] = head_values(&body.seen.roster);
    let others = body
        .seen
        .others
        .iter()
        .map(|(collection, head)| {
            let [size, root] = head_values(head);
            Value::Array(vec![Value::Bytes(collection.bytes().to_vec()), size, root])
        })
        .collect();
    Value::Array(vec![
        uint(VERSION),
        Value::Bytes(body.collection.bytes().to_vec()),
        uint(body.reach.number()),
        uint(body.index),
        Value::Bytes(body.author.bytes().to_vec()),
        Value::Array(vec![
            collection_size,
            collection_root,
            roster_size,
            roster_root,
            Value::Array(others),
        ]),
        Value::Array(body.entries.iter().map(entry_value).collect()),
    ])
}

/// An entry's value.
fn entry_value(entry: &Entry) -> Value {
    match entry {
        Entry::Record(sealed) => Value::Array(vec![
            uint(0),
            Value::Bytes(sealed.record.bytes().to_vec()),
            uint(u64::from(sealed.generation.number())),
            uint(u64::from(sealed.kind.0)),
            Value::Bytes(sealed.salt.bytes().to_vec()),
            Value::Bytes(sealed.sealed.clone()),
        ]),
        Entry::Removal(record) => {
            Value::Array(vec![uint(1), Value::Bytes(record.bytes().to_vec())])
        }
        Entry::Keys(keys) => Value::Array(vec![
            uint(2),
            uint(u64::from(keys.generation.number())),
            Value::Array(keys.wraps.iter().map(wrap_value).collect()),
            Value::Bytes(keys.commitment.bytes().to_vec()),
        ]),
        Entry::Pruning { minimum } => Value::Array(vec![uint(3), uint(*minimum)]),
    }
}

/// A wrap's value.
fn wrap_value(wrap: &Wrap) -> Value {
    let to = match wrap.to {
        To::Device(device) => vec![uint(0), Value::Bytes(device.bytes().to_vec())],
        To::Recovery => vec![uint(1)],
    };
    Value::Array(vec![
        Value::Array(to),
        Value::Array(
            wrap.suite
                .identifiers()
                .into_iter()
                .map(|identifier| uint(u64::from(identifier)))
                .collect(),
        ),
        Value::Bytes(wrap.wrapped.bytes().to_vec()),
    ])
}

/// The `N` values of the array `value`, named `name` where it is not one
/// of `N`.
fn fields<'v, const N: usize>(
    value: &'v Value,
    name: &'static str,
) -> Result<&'v [Value; N], Malformed> {
    value
        .as_array()
        .and_then(|values| values.try_into().ok())
        .ok_or_else(|| part(name))
}

/// The bytes `value` holds.
fn bytes_of<'v>(value: &'v Value, name: &'static str) -> Result<&'v [u8], Malformed> {
    value.as_bytes().ok_or_else(|| part(name))
}

/// The bytes `value` holds, `N` of them.
fn exactly<const N: usize>(value: &Value, name: &'static str) -> Result<[u8; N], Malformed> {
    bytes_of(value, name)?.try_into().map_err(|_| part(name))
}

/// The identifier `value` holds.
fn identifier(value: &Value, name: &'static str) -> Result<[u8; IDENTIFIER], Malformed> {
    exactly::<IDENTIFIER>(value, name)
}

/// The unsigned number `value` holds.
fn number(value: &Value, name: &'static str) -> Result<u64, Malformed> {
    match value {
        Value::Integer(integer) => u64::try_from(*integer).map_err(|_| part(name)),
        _ => Err(part(name)),
    }
}

/// The generation `value` holds.
fn generation(value: &Value) -> Result<Generation, Malformed> {
    u32::try_from(number(value, "generation")?)
        .ok()
        .and_then(Generation::of)
        .ok_or_else(|| part("generation"))
}

/// The head `size` and `root` hold.
fn head_of(size: &Value, root: &Value) -> Result<Head, Malformed> {
    Ok(Head {
        size: number(size, "head's size")?,
        root: exactly::<SIZE>(root, "head's root")?,
    })
}

/// What an author saw, from its value.
fn seen_of(value: &Value) -> Result<Seen, Malformed> {
    let [
        collection_size,
        collection_root,
        roster_size,
        roster_root,
        others,
    ] = fields::<5>(value, "seen")?;
    let others = others
        .as_array()
        .ok_or_else(|| part("other heads"))?
        .iter()
        .map(|other| {
            let [collection, size, root] = fields::<3>(other, "other head")?;
            Ok((
                CollectionId::of(identifier(collection, "other collection")?),
                head_of(size, root)?,
            ))
        })
        .collect::<Result<_, Malformed>>()?;
    Ok(Seen {
        collection: head_of(collection_size, collection_root)?,
        roster: head_of(roster_size, roster_root)?,
        others,
    })
}

/// An entry, from its value.
fn entry_of(value: &Value) -> Result<Entry, Malformed> {
    let values = value.as_array().ok_or_else(|| part("entry"))?;
    let (kind, rest) = values.split_first().ok_or_else(|| part("entry"))?;
    match (number(kind, "entry's kind")?, rest) {
        (0, [record, generation_value, kind, salt, sealed]) => Ok(Entry::Record(Sealed {
            record: RecordId::of(identifier(record, "record")?),
            generation: generation(generation_value)?,
            kind: RecordKind(
                u16::try_from(number(kind, "record's kind")?).map_err(|_| part("record's kind"))?,
            ),
            salt: Salt::read(exactly::<SALT>(salt, "salt")?),
            sealed: bytes_of(sealed, "sealed record")?.to_vec(),
        })),
        (1, [record]) => Ok(Entry::Removal(RecordId::of(identifier(record, "record")?))),
        (2, [generation_value, wraps, commitment]) => Ok(Entry::Keys(Keys {
            generation: generation(generation_value)?,
            wraps: wraps
                .as_array()
                .ok_or_else(|| part("wraps"))?
                .iter()
                .map(wrap_of)
                .collect::<Result<_, _>>()?,
            commitment: Commitment::read(exactly::<COMMITMENT>(commitment, "commitment")?),
        })),
        (3, [minimum]) => Ok(Entry::Pruning {
            minimum: number(minimum, "minimum")?,
        }),
        _ => Err(part("entry")),
    }
}

/// A wrap, from its value.
fn wrap_of(value: &Value) -> Result<Wrap, Malformed> {
    let [to, suite, wrapped] = fields::<3>(value, "wrap")?;
    let to = match to.as_array() {
        Some([kind, device]) if number(kind, "recipient")? == 0 => {
            To::Device(DeviceId::of(identifier(device, "device")?))
        }
        Some([kind]) if number(kind, "recipient")? == 1 => To::Recovery,
        _ => return Err(part("recipient")),
    };
    let [kem, kdf, aead] = fields::<3>(suite, "suite")?;
    let identifier =
        |value: &Value| u16::try_from(number(value, "suite")?).map_err(|_| part("suite"));
    let suite = Suite::named([identifier(kem)?, identifier(kdf)?, identifier(aead)?])?;
    let wrapped =
        Wrapped::read(bytes_of(wrapped, "wrapped key")?).map_err(|_| part("wrapped key"))?;
    Ok(Wrap { to, suite, wrapped })
}

#[cfg(test)]
mod tests;

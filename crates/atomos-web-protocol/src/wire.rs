// SPDX-License-Identifier: Apache-2.0

//! The encoding every generated type is written and read by: one value of
//! CBOR (RFC 8949) through `atomos-cbor`, written in the deterministic form
//! and read in it alone, every bound of the schema checked both ways.
//!
//! The generated code calls a function here for each member: an integer in
//! its range, a string of its length, a list of its count, a descriptor in
//! its turn. A value that breaks a bound is refused before it is written
//! ([`Unwritable`]); bytes that are no value of the type are refused with
//! the place in the schema they broke ([`Malformed`]), never with a panic,
//! whatever they hold: the surface reads every message of the engine host
//! through [`decode`].
//!
//! # Secrets and a person's data
//!
//! A secret -- a password, a PIN, a value the password manager fills -- is
//! held in `atomos_secret::SecretString`, read into it from the value
//! decoded ([`read_secret`]) and written from it ([`write_secret`]); every
//! other text or byte string that is not public is a person's, held in
//! [`Personal`], whose `Debug` says its length alone. A refusal names the
//! member and the kind of what broke it, never what it held. On the way
//! between, the codec makes copies in ordinary memory -- the CBOR values a
//! message is written from and read into, and the bytes written -- and
//! wipes each before it returns: the values once the bytes are written or
//! the message is read, whatever the outcome, and those `atomos-cbor` read
//! and lets go of where it refuses the bytes (`wipe`); the members of a
//! record written before a later one is refused (`Members`); and the
//! bytes written when they go ([`Encoded`]), which `atomos-cbor` writes in
//! one allocation of their length, so that no copy of them is left behind
//! as they grow. The seam wipes the record it received once it is decoded.

use std::fmt;

use atomos_cbor::{Admission, Form, Value};
use atomos_secret::{SecretString, Zeroize as _};

/// A text or byte string of a person's -- an address they visit, a page's
/// words, what they typed, a file's name --: its `Debug` says its length
/// alone, so that a message printed for a log, a panic or an assertion
/// prints nothing of it. Read through [`Personal::get`] or taken out by
/// [`Personal::into_inner`]; it has no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Personal<T>(T);

impl<T> Personal<T> {
    /// `value`, a person's.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The value, to be read.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.0
    }

    /// The value, taken out.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: AsRef<[u8]>> fmt::Debug for Personal<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Personal({} bytes)", self.0.as_ref().len())
    }
}

/// A sealed memory file named by a message: its index among the
/// descriptors that travel beside the message. The descriptors a message
/// names are its indices from 0, in the order they come in it, whatever
/// their kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SealedFile(pub u8);

/// A socket named by a message -- the engine's Wayland connection --: its
/// index among the descriptors that travel beside the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Socket(pub u8);

/// What a descriptor beside a message is, as the schema types it: the
/// receiver holds each one it takes to its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A memory file sealed against writing, growing and shrinking
    /// (`atomos_confinement::sealed`).
    SealedFile,
    /// A socket.
    Socket,
}

/// A descriptor member's type: its kind, and its index.
pub trait Descriptor: Copy {
    /// The kind of descriptor it names.
    const KIND: Kind;

    /// Its index among the message's descriptors.
    fn index(self) -> u8;

    /// The one of index `index`.
    fn at(index: u8) -> Self;
}

impl Descriptor for SealedFile {
    const KIND: Kind = Kind::SealedFile;

    fn index(self) -> u8 {
        self.0
    }

    fn at(index: u8) -> Self {
        Self(index)
    }
}

impl Descriptor for Socket {
    const KIND: Kind = Kind::Socket;

    fn index(self) -> u8 {
        self.0
    }

    fn at(index: u8) -> Self {
        Self(index)
    }
}

/// A type of the protocol, written and read as one value of CBOR.
pub trait Item: Sized {
    /// The most bytes a value of it takes, encoded, by the schema's
    /// bounds.
    const MOST: usize;
    /// The most arrays nested in a value of it, its own counted.
    const DEPTH: u8;

    /// Its value of CBOR.
    ///
    /// # Errors
    ///
    /// A member that breaks a bound of the schema, or a descriptor out of
    /// its turn.
    fn write(&self, writing: &mut Writing) -> Result<Value, Unwritable>;

    /// It, read from `value`.
    ///
    /// # Errors
    ///
    /// A value that is none of the type's.
    fn read(value: &Value, reading: &mut Reading) -> Result<Self, Malformed>;
}

atomos_error::error! {
    /// A value that cannot be written: the member, and what it breaks.
    #[error("{at}: {what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unwritable {
        /// The member, as the schema names it: `rule.member`.
        pub at: &'static str,
        /// What it breaks.
        pub what: Breach,
    }
}

atomos_error::error! {
    /// Bytes that are no message of the protocol, and why.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// No CBOR item `atomos-cbor` admits: too long, nested too deep, not
        /// in the deterministic form, a float or a tag, or no CBOR at all.
        #[error("the bytes are no CBOR the protocol admits")]
        Cbor(#[source] atomos_cbor::Error),
        /// A value that breaks the schema at a member.
        #[error("{at}: {what}")]
        Shape {
            /// The member or the rule, as the schema names it.
            at: &'static str,
            /// What it breaks.
            what: Breach,
        },
    }
}

impl Malformed {
    /// A message of a kind the choice `rule` has no record of.
    #[must_use]
    pub const fn kind(rule: &'static str, kind: u64) -> Self {
        Self::Shape {
            at: rule,
            what: Breach::Kind(kind),
        }
    }

    /// A number the enumeration `rule` names no value by.
    #[must_use]
    pub const fn value(rule: &'static str, number: u64) -> Self {
        Self::Shape {
            at: rule,
            what: Breach::Value(number),
        }
    }

    /// `what`, at `at`.
    const fn shape(at: &'static str, what: Breach) -> Self {
        Self::Shape { at, what }
    }
}

atomos_error::error! {
    /// What a value breaks of the schema.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Breach {
        /// Another type of CBOR value than the member's.
        #[error("a value of another type")]
        Type,
        /// An array of another count of members than the record's.
        #[error("{found} members where the record has {count}")]
        Members {
            /// The record's.
            count: usize,
            /// The array's.
            found: usize,
        },
        /// A kind its choice has no record of, or another than the record's.
        #[error("the kind {0}, which is no record's here")]
        Kind(u64),
        /// A number its enumeration names no value by.
        #[error("the number {0}, which names no value")]
        Value(u64),
        /// An integer outside its range.
        #[error("an integer outside its range")]
        Range,
        /// A string or a list of a length outside its bounds.
        #[error("a length outside its bounds")]
        Length,
        /// A descriptor's index other than the next one of the message.
        #[error("a descriptor out of its turn")]
        Descriptor,
    }
}

/// The descriptors of a message being written, each one's kind in the
/// order of their indices.
#[derive(Debug, Default)]
pub struct Writing {
    /// The kinds named so far.
    kinds: Vec<Kind>,
}

impl Writing {
    /// `descriptor`'s value, where it is the next of the message.
    ///
    /// # Errors
    ///
    /// [`Breach::Descriptor`] where it is not.
    pub fn descriptor<D: Descriptor>(
        &mut self,
        descriptor: D,
        at: &'static str,
    ) -> Result<Value, Unwritable> {
        if usize::from(descriptor.index()) != self.kinds.len() {
            return Err(Unwritable {
                at,
                what: Breach::Descriptor,
            });
        }
        self.kinds.push(D::KIND);
        Ok(Value::from(u64::from(descriptor.index())))
    }
}

/// The descriptors of a message being read, each one's kind in the order
/// of their indices.
#[derive(Debug, Default)]
pub struct Reading {
    /// The kinds named so far.
    kinds: Vec<Kind>,
}

impl Reading {
    /// The descriptor `value` names, where it is the next of the message.
    ///
    /// # Errors
    ///
    /// No integer, or one other than the next index.
    pub fn descriptor<D: Descriptor>(
        &mut self,
        value: &Value,
        at: &'static str,
    ) -> Result<D, Malformed> {
        let index = number(value, at)?;
        if usize::try_from(index).ok() != Some(self.kinds.len()) {
            return Err(Malformed::shape(at, Breach::Descriptor));
        }
        // The schema bounds a message's descriptors to 253, indices 0 to
        // 252 (the generator's `MOST_DESCRIPTORS`): the index is a byte.
        let index = u8::try_from(index).map_err(|_| Malformed::shape(at, Breach::Descriptor))?;
        self.kinds.push(D::KIND);
        Ok(D::at(index))
    }
}

/// A value written: its bytes, and the descriptors it names. The bytes may
/// hold a secret or a person's data: they are wiped when they go, and its
/// `Debug` says their length alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Encoded {
    /// The bytes, in the deterministic form.
    pub bytes: Vec<u8>,
    /// The kinds of the descriptors it names, which travel beside it in
    /// their order.
    pub descriptors: Vec<Kind>,
}

impl fmt::Debug for Encoded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Encoded")
            .field("bytes", &self.bytes.len())
            .field("descriptors", &self.descriptors)
            .finish()
    }
}

impl Drop for Encoded {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The members of a record being written, wiped where the record is not:
/// where a later member is refused, the ones written before it go with
/// their texts and bytes wiped. The generated code gathers every record's
/// members here. It has no `Debug`: what it holds may be a secret.
pub(crate) struct Members(Vec<Value>);

impl Members {
    /// Room for `count` members, none written yet.
    #[must_use]
    pub(crate) fn with_capacity(count: usize) -> Self {
        Self(Vec::with_capacity(count))
    }

    /// `member`, written, after the ones before it.
    pub(crate) fn push(&mut self, member: Value) {
        self.0.push(member);
    }

    /// The record's value: an array of its members, in their order.
    #[must_use]
    pub(crate) fn into_value(mut self) -> Value {
        Value::Array(std::mem::take(&mut self.0))
    }
}

impl Drop for Members {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(wipe);
    }
}

/// Every text and byte string `value` holds wiped, at any depth, and left
/// empty -- a map's pairs taken out of it and wiped, the map left empty --:
/// what a message was written from or read into, which may hold a secret
/// or a person's data in ordinary memory.
pub(crate) fn wipe(value: &mut Value) {
    match value {
        Value::Text(text) => text.zeroize(),
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(map) => {
            for (mut key, mut value) in std::mem::take(map) {
                wipe(&mut key);
                wipe(&mut value);
            }
        }
        Value::Tag(_, content) => wipe(content),
        Value::Integer(_)
        | Value::Bool(_)
        | Value::Null
        | Value::Undefined
        | Value::Simple(_)
        | Value::Float(_) => {}
    }
}

/// A value read, and the descriptors it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<T> {
    /// The value.
    pub value: T,
    /// The kinds of the descriptors it names, in their order.
    pub descriptors: Vec<Kind>,
}

/// `item` written in the deterministic form.
///
/// # Errors
///
/// A member that breaks a bound of the schema.
pub fn encode<T: Item>(item: &T) -> Result<Encoded, Unwritable> {
    let mut writing = Writing::default();
    let mut value = item.write(&mut writing)?;
    // `atomos-cbor` writes every value in the deterministic form: the
    // error is the one of the other form, which no message is written in.
    let bytes = atomos_cbor::write(&value, Form::Deterministic).map_err(unwritten);
    wipe(&mut value);
    let bytes = bytes?;
    Ok(Encoded {
        bytes,
        descriptors: writing.kinds,
    })
}

/// What `atomos-cbor`'s refusal to write a value says of the message.
pub(crate) const fn unwritten(_refused: atomos_cbor::Error) -> Unwritable {
    Unwritable {
        at: "the message",
        what: Breach::Type,
    }
}

/// `bytes` read as one whole value of `T`, in the deterministic form, no
/// longer and no deeper than `T`'s bounds.
///
/// # Errors
///
/// Bytes that are no CBOR the protocol admits, or no value of `T`.
pub fn decode<T: Item>(bytes: &[u8]) -> Result<Decoded<T>, Malformed> {
    let admission = Admission {
        depth: T::DEPTH,
        length: T::MOST,
        tags: &[],
        floats: false,
        form: Some(Form::Deterministic),
    };
    let mut decoded =
        atomos_cbor::read_discarding(bytes, &admission, &mut wipe).map_err(Malformed::Cbor)?;
    let mut reading = Reading::default();
    let value = T::read(&decoded.value, &mut reading);
    wipe(&mut decoded.value);
    let value = value?;
    Ok(Decoded {
        value,
        descriptors: reading.kinds,
    })
}

/// The members of `value`, an array of `N` that begins with `kind` where
/// the record has one; `rule` names it in an error.
///
/// # Errors
///
/// No array, another count, or another kind.
pub fn record<'a, const N: usize>(
    value: &'a Value,
    kind: Option<u64>,
    rule: &'static str,
) -> Result<&'a [Value; N], Malformed> {
    let items = value
        .as_array()
        .ok_or(Malformed::shape(rule, Breach::Type))?;
    let members: &[Value; N] = items.try_into().map_err(|_| {
        Malformed::shape(
            rule,
            Breach::Members {
                count: N,
                found: items.len(),
            },
        )
    })?;
    if let Some(kind) = kind {
        let found = self::kind(value, rule)?;
        if found != kind {
            return Err(Malformed::kind(rule, found));
        }
    }
    Ok(members)
}

/// The kind `value` begins with: a message of the choice `rule`.
///
/// # Errors
///
/// No array, or one that begins with no unsigned integer.
pub fn kind(value: &Value, rule: &'static str) -> Result<u64, Malformed> {
    let first = value
        .as_array()
        .and_then(<[Value]>::first)
        .ok_or(Malformed::shape(rule, Breach::Type))?;
    number(first, rule)
}

/// The unsigned integer `value` is.
///
/// # Errors
///
/// Another value.
pub fn number(value: &Value, at: &'static str) -> Result<u64, Malformed> {
    value
        .as_integer()
        .and_then(|integer| u64::try_from(integer).ok())
        .ok_or(Malformed::shape(at, Breach::Type))
}

/// The value of `integer`, where it is in `low..=high`.
///
/// # Errors
///
/// An integer outside the range.
pub fn write_integer(
    integer: i128,
    low: i128,
    high: i128,
    at: &'static str,
) -> Result<Value, Unwritable> {
    if !(low..=high).contains(&integer) {
        return Err(Unwritable {
            at,
            what: Breach::Range,
        });
    }
    // The schema's ranges are inside -2^63..2^63-1 (atomos-cddl's model),
    // which `i64` holds.
    i64::try_from(integer)
        .map(Value::from)
        .map_err(|_| Unwritable {
            at,
            what: Breach::Range,
        })
}

/// The integer `value` is, where it is in `low..=high`, as `T`.
///
/// # Errors
///
/// No integer, or one outside the range or `T`.
pub fn read_integer<T: TryFrom<i128>>(
    value: &Value,
    low: i128,
    high: i128,
    at: &'static str,
) -> Result<T, Malformed> {
    let integer = value
        .as_integer()
        .ok_or(Malformed::shape(at, Breach::Type))?
        .value();
    if !(low..=high).contains(&integer) {
        return Err(Malformed::shape(at, Breach::Range));
    }
    T::try_from(integer).map_err(|_| Malformed::shape(at, Breach::Range))
}

/// The boolean `value` is.
///
/// # Errors
///
/// Another value.
pub fn read_bool(value: &Value, at: &'static str) -> Result<bool, Malformed> {
    value.as_bool().ok_or(Malformed::shape(at, Breach::Type))
}

/// Whether `length` is in `least..=most`.
const fn within(length: usize, least: usize, most: usize) -> bool {
    length >= least && length <= most
}

/// The value of `text`, where its length in bytes is in `least..=most`.
///
/// # Errors
///
/// A length outside the bounds.
pub fn write_text(
    text: &str,
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<Value, Unwritable> {
    if !within(text.len(), least, most) {
        return Err(Unwritable {
            at,
            what: Breach::Length,
        });
    }
    Ok(Value::from(text))
}

/// The text `value` is, where its length in bytes is in `least..=most`.
///
/// # Errors
///
/// No text, or one of a length outside the bounds.
pub fn read_text(
    value: &Value,
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<String, Malformed> {
    let text = value.as_text().ok_or(Malformed::shape(at, Breach::Type))?;
    if !within(text.len(), least, most) {
        return Err(Malformed::shape(at, Breach::Length));
    }
    Ok(text.to_owned())
}

/// The value of `secret`, where its length in bytes is in `least..=most`:
/// a copy in ordinary memory, which [`encode`] wipes once it is written.
///
/// # Errors
///
/// A length outside the bounds.
pub fn write_secret(
    secret: &SecretString,
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<Value, Unwritable> {
    write_text(secret.expose_secret(), least, most, at)
}

/// The secret text `value` is, where its length in bytes is in
/// `least..=most`, copied into secret memory; the value it was read from
/// is [`decode`]'s to wipe. A refusal says the member and the kind of the
/// breach, never the text.
///
/// # Errors
///
/// No text, or one of a length outside the bounds.
pub fn read_secret(
    value: &Value,
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<SecretString, Malformed> {
    let text = value.as_text().ok_or(Malformed::shape(at, Breach::Type))?;
    if !within(text.len(), least, most) {
        return Err(Malformed::shape(at, Breach::Length));
    }
    Ok(SecretString::copied(text))
}

/// The value of `bytes`, where their length is in `least..=most`.
///
/// # Errors
///
/// A length outside the bounds.
pub fn write_bytes(
    bytes: &[u8],
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<Value, Unwritable> {
    if !within(bytes.len(), least, most) {
        return Err(Unwritable {
            at,
            what: Breach::Length,
        });
    }
    Ok(Value::from(bytes))
}

/// The bytes `value` is, where their length is in `least..=most`.
///
/// # Errors
///
/// No byte string, or one of a length outside the bounds.
pub fn read_bytes(
    value: &Value,
    least: usize,
    most: usize,
    at: &'static str,
) -> Result<Vec<u8>, Malformed> {
    let bytes = value.as_bytes().ok_or(Malformed::shape(at, Breach::Type))?;
    if !within(bytes.len(), least, most) {
        return Err(Malformed::shape(at, Breach::Length));
    }
    Ok(bytes.to_vec())
}

/// The value of `items`, where their count is in `least..=most`, each
/// written by `write`.
///
/// # Errors
///
/// A count outside the bounds, or an item that cannot be written.
pub fn write_list<T>(
    items: &[T],
    least: usize,
    most: usize,
    at: &'static str,
    write: impl FnMut(&T) -> Result<Value, Unwritable>,
) -> Result<Value, Unwritable> {
    if !within(items.len(), least, most) {
        return Err(Unwritable {
            at,
            what: Breach::Length,
        });
    }
    // Gathered as a record's members are: a refused item wipes the ones
    // written before it.
    let mut written = Members::with_capacity(items.len());
    for item in items.iter().map(write) {
        written.push(item?);
    }
    Ok(written.into_value())
}

/// The items of `value`, an array of a count in `least..=most`, each read
/// by `read`.
///
/// # Errors
///
/// No array, one of a count outside the bounds, or an item that is no
/// value of its type.
pub fn read_list<T>(
    value: &Value,
    least: usize,
    most: usize,
    at: &'static str,
    read: impl FnMut(&Value) -> Result<T, Malformed>,
) -> Result<Vec<T>, Malformed> {
    let items = value.as_array().ok_or(Malformed::shape(at, Breach::Type))?;
    if !within(items.len(), least, most) {
        return Err(Malformed::shape(at, Breach::Length));
    }
    items.iter().map(read).collect()
}

/// The value of `item`, written by `write`, or `null` where there is none.
///
/// # Errors
///
/// What `write` refuses.
pub fn write_optional<T>(
    item: Option<&T>,
    write: impl FnOnce(&T) -> Result<Value, Unwritable>,
) -> Result<Value, Unwritable> {
    item.map_or(Ok(Value::Null), write)
}

/// The value `value` holds, read by `read`, or none where it is `null`.
///
/// # Errors
///
/// What `read` refuses.
pub fn read_optional<T>(
    value: &Value,
    read: impl FnOnce(&Value) -> Result<T, Malformed>,
) -> Result<Option<T>, Malformed> {
    if *value == Value::Null {
        return Ok(None);
    }
    read(value).map(Some)
}

/// A source of numbers that values are drawn from within their bounds:
/// the workspace's one seeded stream
/// ([`atomos_syscall_process::random::Seeded`], §5d rule 28), seeded by the
/// test, so that a property's failing case is its seed.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Source {
    /// The stream every number is drawn from.
    drawn: atomos_syscall_process::random::Seeded,
    /// The next descriptor's index of the message being drawn.
    descriptors: u8,
    /// How long a string or a list is drawn: short, at its most, or
    /// anywhere between its bounds.
    reach: Reach,
}

/// How long the strings and lists of a value are drawn.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// At most a few, as most messages are.
    Short,
    /// Each at its most: the longest value the schema allows.
    Longest,
}

#[cfg(test)]
impl Source {
    /// A source seeded with `seed`, its strings and lists as `reach` says.
    pub(crate) const fn new(seed: u64, reach: Reach) -> Self {
        Self {
            drawn: atomos_syscall_process::random::Seeded::new(seed),
            descriptors: 0,
            reach,
        }
    }

    /// The next 64 bits.
    pub(crate) fn next(&mut self) -> u64 {
        self.drawn.draw()
    }

    /// A number below `bound`, a `bound` of 0 taken as 1.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    /// An integer in `low..=high`: either end half as often as any other.
    pub(crate) fn integer<T: TryFrom<i128>>(&mut self, low: i128, high: i128) -> T
    where
        <T as TryFrom<i128>>::Error: std::fmt::Debug,
    {
        let span = u128::try_from(high - low).unwrap_or(0) + 1;
        let drawn = match self.next() % 4 {
            0 => low,
            1 => high,
            _ => low + i128::try_from(u128::from(self.next()) % span).unwrap_or(0),
        };
        T::try_from(drawn).expect("the schema's range holds in its type")
    }

    /// A length in `least..=most`, as the source's reach says.
    fn length(&mut self, least: usize, most: usize) -> usize {
        match self.reach {
            Reach::Longest => most,
            Reach::Short => least + self.below(most.min(least + 8) - least + 1),
        }
    }

    /// A text of `least..=most` bytes of UTF-8: ASCII, and characters of
    /// two, three and four bytes.
    pub(crate) fn text(&mut self, least: usize, most: usize) -> String {
        const CHARACTERS: [char; 6] = ['a', 'Z', '7', '\u{e9}', '\u{20ac}', '\u{1f310}'];
        let length = self.length(least, most);
        let mut text = String::with_capacity(length);
        while text.len() < length {
            let character = CHARACTERS[self.below(CHARACTERS.len())];
            let room = length - text.len();
            text.push(if character.len_utf8() <= room {
                character
            } else {
                'a'
            });
        }
        text
    }

    /// `least..=most` bytes.
    pub(crate) fn bytes(&mut self, least: usize, most: usize) -> Vec<u8> {
        let length = self.length(least, most);
        (0..length).map(|_| self.next().to_le_bytes()[0]).collect()
    }

    /// The message's next descriptor.
    pub(crate) fn descriptor<D: Descriptor>(&mut self) -> D {
        let descriptor = D::at(self.descriptors);
        self.descriptors += 1;
        descriptor
    }

    /// `least..=most` items, each drawn by `draw`.
    pub(crate) fn list<T>(
        &mut self,
        least: usize,
        most: usize,
        mut draw: impl FnMut(&mut Self) -> T,
    ) -> Vec<T> {
        let count = self.length(least, most);
        (0..count).map(|_| draw(self)).collect()
    }

    /// The next message's descriptors counted from 0 again.
    pub(crate) const fn begin_message(&mut self) {
        self.descriptors = 0;
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The objects the writer holds and writes (ISO 32000-2 section 7.3), owned
//! and compared by value.
//!
//! The reader's objects (`atomos-pdf-syntax`) borrow a file's bytes and read
//! lazily; what a session makes and what a save writes is held here
//! instead, whole, so that an overlay can keep it across any number of
//! saves and a save can compare what a fresh read of its file says with
//! what it wrote (its module `read` turns the one into the other).
//!
//! A value is a direct object ([`Object`]); what a file holds under an
//! object number is an [`Indirect`] object: a direct object, or a
//! [`Stream`], which section 7.3.8 allows only as an indirect object. So a
//! stream inside an array or a dictionary cannot be written: the type
//! has no place for it.

mod read;
mod write;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub(crate) use read::read_dictionary;
pub use read::{Unread, read_indirect};
pub(crate) use write::{write_indirect, write_object};

/// The identifier of an indirect object: its number and generation
/// (section 7.3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reference {
    /// The object number, from 1.
    pub number: u32,
    /// The generation, 0 for every object the writer makes.
    pub generation: u16,
}

impl Reference {
    /// Object `number` of generation 0.
    #[must_use]
    pub const fn new(number: u32) -> Self {
        Self {
            number,
            generation: 0,
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} R", self.number, self.generation)
    }
}

/// A name (section 7.3.5): its bytes, escapes decoded; never empty of
/// meaning, but may be empty, as `/` alone is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Arc<[u8]>);

impl Name {
    /// The name whose decoded bytes are `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    /// Its decoded bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A name is looked up by its bytes: it is ordered as they are.
impl std::borrow::Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl From<&str> for Name {
    fn from(name: &str) -> Self {
        Self::new(name.as_bytes())
    }
}

/// A string (section 7.3.4): its bytes, escapes decoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct String(Arc<[u8]>);

impl String {
    /// The string of `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    /// A text string (section 7.9.2.2) of `text`: `PDFDocEncoding`'s
    /// printable ASCII where the text is that alone, else UTF-16BE after
    /// its byte order mark, which every reader of PDF 1.2 and later reads.
    #[must_use]
    pub fn text(text: &str) -> Self {
        if text.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
            return Self::new(text.as_bytes());
        }
        let mut bytes = vec![0xfe, 0xff];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        Self(Arc::from(bytes))
    }

    /// Its decoded bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A real number (section 7.3.3): finite, since PDF writes no infinity
/// and no NaN; compared by its bits, `-0` written and read as `0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Real(f64);

impl Real {
    /// The real `value`, where it is finite; `-0` is taken as `0`.
    #[must_use]
    pub fn new(value: f64) -> Option<Self> {
        value
            .is_finite()
            .then_some(Self(if value == 0.0 { 0.0 } else { value }))
    }

    /// Its value.
    #[must_use]
    pub fn get(self) -> f64 {
        self.0
    }
}

/// Reals are equal where their values are: no NaN is held.
impl Eq for Real {}

/// A dictionary (section 7.3.7): its entries ordered by key, so that it is
/// written the same way each time; an entry whose value is null is an
/// absent entry, and is not held.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dictionary(BTreeMap<Name, Object>);

impl Dictionary {
    /// The empty dictionary.
    #[must_use]
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// The value at `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&Object> {
        self.0.get(key)
    }

    /// `value` at `key`, in place of what was there; a null value
    /// removes the entry (section 7.3.7).
    pub fn set(&mut self, key: impl Into<Name>, value: impl Into<Object>) {
        let key = key.into();
        match value.into() {
            Object::Null => {
                self.0.remove(key.as_bytes());
            }
            value => {
                self.0.insert(key, value);
            }
        }
    }

    /// `value` at `key`, as [`set`](Self::set) puts it, the dictionary
    /// returned: for building one in an expression.
    #[must_use]
    pub fn with(mut self, key: impl Into<Name>, value: impl Into<Object>) -> Self {
        self.set(key, value);
        self
    }

    /// The entry at `key` removed, its value returned.
    pub fn remove(&mut self, key: &[u8]) -> Option<Object> {
        self.0.remove(key)
    }

    /// The entries, ordered by key.
    pub fn entries(&self) -> impl Iterator<Item = (&Name, &Object)> {
        self.0.iter()
    }

    /// Every reference the dictionary holds given to `change`, as
    /// [`Object::map_references`] does; an entry whose value becomes null
    /// goes (section 7.3.7).
    pub fn map_references(&mut self, change: &mut impl FnMut(Reference) -> Object) {
        for value in self.0.values_mut() {
            value.map_references(change);
        }
        self.0.retain(|_, value| !matches!(value, Object::Null));
    }

    /// How many entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The name at `key`, where the value there is one.
    #[must_use]
    pub fn name(&self, key: &[u8]) -> Option<&Name> {
        match self.get(key)? {
            Object::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The reference at `key`, where the value there is one.
    #[must_use]
    pub fn reference(&self, key: &[u8]) -> Option<Reference> {
        match self.get(key)? {
            Object::Reference(reference) => Some(*reference),
            _ => None,
        }
    }
}

impl From<&str> for Object {
    /// A name, as `"Page"` is `/Page`.
    fn from(name: &str) -> Self {
        Self::Name(Name::from(name))
    }
}

/// A direct object (section 7.3): any object but a stream, which is
/// indirect alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// The null object.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// An integer.
    Integer(i64),
    /// A real number.
    Real(Real),
    /// A string.
    String(String),
    /// A name.
    Name(Name),
    /// An array.
    Array(Vec<Object>),
    /// A dictionary.
    Dictionary(Dictionary),
    /// An indirect reference.
    Reference(Reference),
}

impl Object {
    /// The references the object holds, at any depth, in the order they
    /// are written.
    pub fn references(&self, into: &mut Vec<Reference>) {
        match self {
            Self::Reference(reference) => into.push(*reference),
            Self::Array(items) => items.iter().for_each(|item| item.references(into)),
            Self::Dictionary(dictionary) => dictionary
                .entries()
                .for_each(|(_, value)| value.references(into)),
            Self::Null
            | Self::Boolean(_)
            | Self::Integer(_)
            | Self::Real(_)
            | Self::String(_)
            | Self::Name(_) => {}
        }
    }

    /// Every reference the object holds, at any depth, given to `change`
    /// to be replaced: how an object copied from another document is
    /// renumbered.
    pub fn map_references(&mut self, change: &mut impl FnMut(Reference) -> Object) {
        match self {
            Self::Reference(reference) => *self = change(*reference),
            Self::Array(items) => items
                .iter_mut()
                .for_each(|item| item.map_references(change)),
            Self::Dictionary(dictionary) => dictionary.map_references(change),
            Self::Null
            | Self::Boolean(_)
            | Self::Integer(_)
            | Self::Real(_)
            | Self::String(_)
            | Self::Name(_) => {}
        }
    }

    /// The dictionary the object is.
    #[must_use]
    pub fn as_dictionary(&self) -> Option<&Dictionary> {
        match self {
            Self::Dictionary(dictionary) => Some(dictionary),
            _ => None,
        }
    }

    /// The integer the object is.
    #[must_use]
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }
}

impl From<bool> for Object {
    fn from(value: bool) -> Self {
        Self::Boolean(value)
    }
}

impl From<i64> for Object {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<String> for Object {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<Name> for Object {
    fn from(value: Name) -> Self {
        Self::Name(value)
    }
}

impl From<Vec<Object>> for Object {
    fn from(value: Vec<Object>) -> Self {
        Self::Array(value)
    }
}

impl From<Dictionary> for Object {
    fn from(value: Dictionary) -> Self {
        Self::Dictionary(value)
    }
}

impl From<Reference> for Object {
    fn from(value: Reference) -> Self {
        Self::Reference(value)
    }
}

/// A stream (section 7.3.8): its dictionary and its encoded data. Its
/// `/Length` is the data's, written by the writer and never held, so that
/// no stream can say a length its data does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    dictionary: Dictionary,
    data: Arc<[u8]>,
}

impl Stream {
    /// The stream of `data`, encoded as `dictionary`'s `/Filter` says,
    /// any `/Length` it gives left out.
    #[must_use]
    pub fn new(mut dictionary: Dictionary, data: impl Into<Arc<[u8]>>) -> Self {
        dictionary.remove(b"Length");
        Self {
            dictionary,
            data: data.into(),
        }
    }

    /// Its dictionary, without `/Length`.
    #[must_use]
    pub fn dictionary(&self) -> &Dictionary {
        &self.dictionary
    }

    /// Its data as written, encoded.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// What a file holds under an object number: a direct object, or a
/// stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Indirect {
    /// A direct object.
    Object(Object),
    /// A stream.
    Stream(Stream),
}

impl Indirect {
    /// The dictionary the object is, or its stream's.
    #[must_use]
    pub fn dictionary(&self) -> Option<&Dictionary> {
        match self {
            Self::Object(object) => object.as_dictionary(),
            Self::Stream(stream) => Some(stream.dictionary()),
        }
    }

    /// The references the object holds, its stream's dictionary's for a
    /// stream.
    #[must_use]
    pub fn references(&self) -> Vec<Reference> {
        let mut references = Vec::new();
        match self {
            Self::Object(object) => object.references(&mut references),
            Self::Stream(stream) => {
                Object::Dictionary(stream.dictionary.clone()).references(&mut references);
            }
        }
        references
    }

    /// Every reference the object holds given to `change`, as
    /// [`Object::map_references`] does.
    pub fn map_references(&mut self, change: &mut impl FnMut(Reference) -> Object) {
        match self {
            Self::Object(object) => object.map_references(change),
            Self::Stream(stream) => stream.dictionary.map_references(change),
        }
    }
}

impl From<Object> for Indirect {
    fn from(object: Object) -> Self {
        Self::Object(object)
    }
}

impl From<Dictionary> for Indirect {
    fn from(dictionary: Dictionary) -> Self {
        Self::Object(Object::Dictionary(dictionary))
    }
}

impl From<Stream> for Indirect {
    fn from(stream: Stream) -> Self {
        Self::Stream(stream)
    }
}

#[cfg(test)]
mod tests;

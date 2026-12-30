// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/object/ref.rs`; one type for an
//! object's number and generation, and comments read between them, are atomos's
//! own.
//!
//! Indirect references (ISO 32000-2 section 7.3.10).
//!
//! An indirect object is labelled `N G obj ... endobj`, its object number
//! `N` a positive integer and its generation `G` a non-negative one; it is
//! referred to anywhere a direct object may stand by `N G R`. A reference
//! to an object the file does not define is a reference to the null
//! object, not an error. Object numbers are read up to `u32::MAX` and
//! generations up to `i32::MAX`; a reference whose numbers exceed them is
//! no reference, and its three tokens are read as they stand. Where
//! references do not exist -- in a content stream -- `N G R` is two
//! integers and the operator `R`.

use core::fmt::{Debug, Display, Formatter};

use crate::object::{Object, ObjectIdentifier, Origin};
use crate::reader::SyntaxReader;

impl ObjectIdentifier {
    /// The indirect reference `N G R` at the reader, white space and
    /// comments between its tokens: the identifier of the object it refers
    /// to.
    pub(crate) fn read_reference(reader: &mut SyntaxReader<'_>) -> Option<Self> {
        reader.attempt(|reader| {
            let number = reader.read_integer()?;
            reader.skip_white_spaces_and_comments();
            let generation = reader.read_integer()?;
            reader.skip_white_spaces_and_comments();
            reader.read_keyword(b"R")?;
            Some(Self::new(number, generation))
        })
    }
}

/// A value as the file writes it: a direct object, or an indirect
/// reference not yet resolved.
#[derive(PartialEq)]
pub enum MaybeReference<'a> {
    /// An indirect reference, `N G R`, to the object it identifies.
    Indirect(ObjectIdentifier),
    /// A direct object.
    Direct(Object<'a>),
}

impl<'a> MaybeReference<'a> {
    /// The object the value refers to, where it is an indirect reference.
    #[must_use]
    pub fn reference(&self) -> Option<ObjectIdentifier> {
        match self {
            Self::Indirect(identifier) => Some(*identifier),
            Self::Direct(_) => None,
        }
    }

    /// The indirect reference or the direct object at the reader.
    pub(crate) fn read(reader: &mut SyntaxReader<'a>, origin: Origin<'a>) -> Option<Self> {
        if origin.has_references()
            && let Some(identifier) = ObjectIdentifier::read_reference(reader)
        {
            return Some(Self::Indirect(identifier));
        }
        Object::read(reader, origin).map(Self::Direct)
    }
}

/// As the identifier's or the object's own.
impl Debug for MaybeReference<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Indirect(identifier) => Debug::fmt(identifier, f),
            Self::Direct(object) => Debug::fmt(object, f),
        }
    }
}

/// As the file writes it: the reference `N G R`, or the object's own.
impl Display for MaybeReference<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Indirect(identifier) => Display::fmt(identifier, f),
            Self::Direct(object) => Display::fmt(object, f),
        }
    }
}

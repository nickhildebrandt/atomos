// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::ref` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md).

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
use crate::reader::Reader;

/// A reference to an indirect object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjRef {
    /// The object number.
    pub number: u32,
    /// The generation number.
    pub generation: i32,
}

impl ObjRef {
    /// The reference to object `number` of generation `generation`.
    #[must_use]
    pub fn new(number: u32, generation: i32) -> Self {
        Self { number, generation }
    }

    /// The reference `N G R` at `r`, white space and comments between its
    /// tokens.
    pub(crate) fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.attempt(|r| {
            let number = r.read_integer()?;
            r.skip_white_spaces_and_comments();
            let generation = r.read_integer()?;
            r.skip_white_spaces_and_comments();
            r.read_keyword(b"R")?;
            Some(Self::new(number, generation))
        })
    }
}

/// The reference as written, `N G R`.
impl Display for ObjRef {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {} R", self.number, self.generation)
    }
}

impl From<ObjRef> for ObjectIdentifier {
    fn from(value: ObjRef) -> Self {
        Self::new(value.number, value.generation)
    }
}

impl From<ObjectIdentifier> for ObjRef {
    fn from(value: ObjectIdentifier) -> Self {
        Self::new(value.number, value.generation)
    }
}

/// An object, or a reference to one not yet resolved.
#[derive(PartialEq)]
pub enum MaybeRef<'a> {
    /// A reference.
    Ref(ObjRef),
    /// A direct object.
    NotRef(Object<'a>),
}

impl<'a> MaybeRef<'a> {
    /// The reference, where it is one.
    #[must_use]
    pub fn as_obj_ref(&self) -> Option<ObjRef> {
        match self {
            Self::Ref(reference) => Some(*reference),
            Self::NotRef(_) => None,
        }
    }

    /// The reference or the direct object at `r`.
    pub(crate) fn read(r: &mut Reader<'a>, origin: Origin<'a>) -> Option<Self> {
        if origin.has_refs()
            && let Some(reference) = ObjRef::read(r)
        {
            return Some(Self::Ref(reference));
        }
        Object::read(r, origin).map(Self::NotRef)
    }
}

/// As the reference's or the object's own.
impl Debug for MaybeRef<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ref(reference) => Debug::fmt(reference, f),
            Self::NotRef(object) => Debug::fmt(object, f),
        }
    }
}

/// As the reference's or the object's own.
impl Display for MaybeRef<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ref(reference) => Display::fmt(reference, f),
            Self::NotRef(object) => Display::fmt(object, f),
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::array` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the nesting bound of the document's limits, the work
// its walk spends and the unchecked slicing replaced are atomos's own.

//! Arrays (ISO 32000-2 section 7.3.6).
//!
//! An array is a sequence of objects of any kinds, between `[` and `]`,
//! separated where the grammar needs it by white space or comments; an
//! item may be an indirect reference. An [`Array`] keeps the bytes between
//! its brackets and reads each item only as it is iterated, so an array
//! of many items costs nothing until its items are asked for. Reading the
//! array once walked over all of its items to find its `]`, nested no
//! deeper than the bound (see [`crate::object`]), and spends the document's
//! work for the bytes walked, as a dictionary does; a token that is no
//! object reads as the null object there, and does not end the array.

use core::fmt::{Debug, Display, Formatter};

use crate::object::{FromObject, MaybeRef, Object, Origin, enter};
use crate::reader::Reader;

/// An array of objects, read lazily.
#[derive(Clone)]
pub struct Array<'a> {
    data: &'a [u8],
    origin: Origin<'a>,
}

impl<'a> Array<'a> {
    /// The items, references left unresolved.
    #[must_use]
    pub fn raw_iter(&self) -> ArrayIter<'a> {
        ArrayIter {
            reader: Reader::new(self.data),
            origin: self.origin,
        }
    }

    /// The items, references resolved, up to the first that is not a `T`.
    pub fn iter<T: FromObject<'a>>(&self) -> impl Iterator<Item = T> + use<'a, T> {
        let mut items = self.raw_iter();
        core::iter::from_fn(move || items.next_as()).fuse()
    }

    /// The items in pairs, up to the first that is not a `T`.
    pub fn pairs<T: FromObject<'a>>(&self) -> impl Iterator<Item = (T, T)> + use<'a, T> {
        let mut items = self.raw_iter();
        core::iter::from_fn(move || Some((items.next_as()?, items.next_as()?))).fuse()
    }

    /// The items that resolve to a `T`, all others left out.
    pub fn filter_iter<T: FromObject<'a>>(&self) -> impl Iterator<Item = T> + use<'a, T> {
        let origin = self.origin;
        self.raw_iter()
            .filter_map(move |item| origin.resolve(item)?.cast())
    }

    /// The bytes between the brackets, as the file holds them.
    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The array at the reader, `[` first (section 7.3.6), its objects
    /// resolved through `origin`; the walk over its bytes spends the
    /// document's work, as a dictionary's does.
    pub(crate) fn read(r: &mut Reader<'a>, origin: Origin<'a>) -> Option<Self> {
        let bytes = r.span(|r| Self::skip(r, origin, 0))?;
        origin.spend_walk(bytes.len())?;
        Some(Self {
            data: bytes.strip_prefix(b"[")?.strip_suffix(b"]")?,
            origin,
        })
    }

    /// Moves over an array inside `depth` containers.
    pub(super) fn skip(r: &mut Reader<'_>, origin: Origin<'_>, depth: usize) -> Option<()> {
        let level = enter(r, origin, depth)?;
        r.forward_tag(b"[")?;
        loop {
            r.skip_white_spaces_and_comments();
            if r.forward_tag(b"]").is_some() {
                return Some(());
            }
            Object::skip_nested(r, origin, level)?;
        }
    }
}

/// Two arrays are equal where their bytes are: white space and comments
/// count.
impl PartialEq for Array<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.data == other.data
    }
}

impl Debug for Array<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.raw_iter()).finish()
    }
}

impl Display for Array<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (index, item) in self.raw_iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            Display::fmt(&item, f)?;
        }
        f.write_str("]")
    }
}

/// The empty array.
impl Default for Array<'_> {
    fn default() -> Self {
        Self {
            data: &[],
            origin: Origin::Detached,
        }
    }
}

/// An iterator over the items of an array, references unresolved.
#[derive(Debug)]
pub struct ArrayIter<'a> {
    reader: Reader<'a>,
    origin: Origin<'a>,
}

impl<'a> ArrayIter<'a> {
    /// The next item, its reference resolved, as a `T`.
    pub fn next_as<T: FromObject<'a>>(&mut self) -> Option<T> {
        let item = self.next()?;
        self.origin.resolve(item)?.cast()
    }
}

impl<'a> Iterator for ArrayIter<'a> {
    type Item = MaybeRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.reader.skip_white_spaces_and_comments();
        MaybeRef::read(&mut self.reader, self.origin)
    }
}

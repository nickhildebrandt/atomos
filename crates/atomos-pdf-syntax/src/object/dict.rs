// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::dict` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the one walk that reading and skipping share, the
// first of duplicate keys chosen whatever the dictionary's size, a key
// without a value left out, the nesting bound of the document's limits,
// the budgeted index, the entries listed without allocating and the public
// reading of inline-image dictionaries are atomos's own.

//! Dictionaries (ISO 32000-2 section 7.3.7).
//!
//! A dictionary is a table of entries between `<<` and `>>`, each a name,
//! its key, followed by any object, its value. A [`Dict`] reads its bytes
//! once to find its `>>` and to note where each key's value starts; a
//! value is read only when it is asked for, and a reference in it resolved
//! then, through the file the dictionary came from. A small dictionary is
//! searched in its order, a large one (more than 16 keys) by its keys
//! sorted once.
//!
//! The clause says a key should not occur twice in one dictionary, and
//! that if it does, its value is undefined. The reading takes the first
//! occurrence, whatever the size of the dictionary, as hayro does; it is
//! one deterministic choice among the undefined ones.
//!
//! The clause also says an entry whose value is `null` is the same as no
//! entry. The reading keeps such entries -- a caller asking for a `T`
//! gets none either way -- and leaves out a key with no value at all
//! before the closing `>>`. Where a key is expected and another object
//! stands, the object is skipped (see the leniencies of
//! [`crate::object`]).
//!
//! The same grammar, ended by the operator `ID` instead of `>>` and
//! holding no references, is the dictionary of an inline image in a
//! content stream (section 8.9.7), which [`Dict::read_inline`] reads.

use core::fmt::{Debug, Display, Formatter};
use std::sync::Arc;

use crate::context::Context;
use crate::held::HeldVec;
use crate::object::name::read_text;
use crate::object::{
    FromObject, MaybeRef, Name, ObjRef, Object, ObjectIdentifier, Origin, Watch, enter,
};
use crate::reader::Reader;

/// The most keys a dictionary is searched for in its order; a larger one
/// is searched by its keys sorted.
const MOST_UNSORTED: usize = 16;

/// A dictionary, read lazily.
#[derive(Clone, Default)]
pub struct Dict<'a>(Option<Arc<Repr<'a>>>);

impl<'a> Dict<'a> {
    /// The empty dictionary.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// The dictionary of an inline image (section 8.9.7) at the start of
    /// `bytes`, the operator `BI` before it already read: its entries up
    /// to the operator `ID`, and the number of bytes up to and including
    /// `ID`. Its values hold no references, as a content stream's
    /// operands do not; the image's data follows `ID` after one white
    /// space. The content stream is `context`'s document's: the
    /// dictionary's index and its tokens' bytes are held of its budget,
    /// and its walks spend its work, as its other objects' do (REQ-PDF-5).
    #[must_use]
    pub fn read_inline(bytes: &'a [u8], context: &'a Context) -> Option<(Self, usize)> {
        let mut r = Reader::new(bytes);
        let dict = Self::read_entries(&mut r, Origin::Content { context }, 0, End::Inline)?;
        Some((dict, r.offset()))
    }

    /// The bytes of the dictionary, from `<<` to `>>`, as the file holds
    /// them.
    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.0.as_ref().map_or(&[], |repr| repr.data)
    }

    /// How many distinct keys the dictionary has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets().len()
    }

    /// Whether the dictionary has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.offsets().is_empty()
    }

    /// Whether the dictionary has an entry for `key`.
    #[must_use]
    pub fn contains_key(&self, key: impl AsRef<[u8]>) -> bool {
        self.offset(key.as_ref()).is_some()
    }

    /// The value of `key` as a `T`, its reference resolved.
    #[must_use]
    pub fn get<T: FromObject<'a>>(&self, key: impl AsRef<[u8]>) -> Option<T> {
        self.origin().resolve(self.get_raw(key)?)?.cast()
    }

    /// The value of `key` as a `T`, its reference resolved, read so that
    /// every stop of the budget in its reading -- its walk, its tokens,
    /// the objects it loads, and what is read from it later -- is noted in
    /// `watch`, if one is given.
    pub(crate) fn get_watched<'w, T: FromObject<'w>>(
        &self,
        key: &[u8],
        watch: Option<&'w Watch>,
    ) -> Option<T>
    where
        'a: 'w,
    {
        let origin: Origin<'w> = self.origin();
        let origin = watch.map_or(origin, |watch| origin.watched(watch));
        let value = MaybeRef::read(
            &mut Reader::new(self.data().get(self.offset(key)?..)?),
            origin,
        )?;
        origin.resolve(value)?.cast()
    }

    /// The reference that is the value of `key`, where it is one.
    #[must_use]
    pub fn get_ref(&self, key: impl AsRef<[u8]>) -> Option<ObjRef> {
        if !self.origin().has_refs() {
            return None;
        }
        let offset = self.offset(key.as_ref())?;
        ObjRef::read(&mut Reader::new(self.data().get(offset..)?))
    }

    /// The value of `key`, its reference left unresolved.
    #[must_use]
    pub fn get_raw(&self, key: impl AsRef<[u8]>) -> Option<MaybeRef<'a>> {
        self.read_at(self.offset(key.as_ref())?)
    }

    /// The keys, in no particular order.
    pub fn keys(&self) -> impl Iterator<Item = Name<'a>> + '_ {
        self.offsets().iter().map(|(key, _)| key.clone())
    }

    /// The entries, sorted by key, references left unresolved.
    ///
    /// Listing them allocates nothing (REQ-PDF-5): a large dictionary's
    /// index is sorted already, and a small one's order is found in a
    /// fixed array of sixteen places, as many as a small one has keys.
    pub fn entries(&self) -> impl Iterator<Item = (Name<'a>, MaybeRef<'a>)> + '_ {
        let offsets = self.offsets();
        let mut order = [0_usize; MOST_UNSORTED];
        let small = order.get_mut(..offsets.len());
        let sorted = small.is_none();
        if let Some(small) = small {
            for (place, index) in small.iter_mut().zip(0..) {
                *place = index;
            }
            // An unstable sort allocates nothing; the keys are distinct.
            small.sort_unstable_by(|a, b| {
                let key = |index: &usize| offsets.get(*index).map(|(name, _)| name);
                key(a).cmp(&key(b)).then(a.cmp(b))
            });
        }
        (0..offsets.len())
            .filter_map(move |index| {
                if sorted {
                    Some(index)
                } else {
                    order.get(index).copied()
                }
            })
            .filter_map(move |index| {
                let (name, offset) = offsets.get(index)?;
                Some((name.clone(), self.read_at(*offset)?))
            })
    }

    /// The identifier of the indirect object the dictionary is, or is in.
    #[must_use]
    pub fn obj_id(&self) -> Option<ObjectIdentifier> {
        self.origin().id()
    }

    /// Where the dictionary was read: its file and object, or nowhere.
    pub(crate) fn origin(&self) -> Origin<'a> {
        self.0.as_ref().map_or(Origin::Detached, |repr| repr.origin)
    }

    /// The dictionary at the reader, `<<` first (section 7.3.7), its
    /// values resolved through `origin`.
    pub(crate) fn read(r: &mut Reader<'a>, origin: Origin<'a>) -> Option<Self> {
        r.attempt(|r| {
            let start = r.offset();
            let level = enter(r, origin, 0)?;
            r.forward_tag(b"<<")?;
            Self::read_entries(r, origin, start, End::Dict { level })
        })
    }

    /// Moves over a dictionary inside `depth` containers.
    pub(super) fn skip(r: &mut Reader<'_>, origin: Origin<'_>, depth: usize) -> Option<()> {
        let level = enter(r, origin, depth)?;
        r.forward_tag(b"<<")?;
        walk(r, origin, End::Dict { level }, |_, _| {})
    }

    /// The entries from `r`'s position to `end`, the dictionary's bytes
    /// starting at `start`.
    fn read_entries(
        r: &mut Reader<'a>,
        origin: Origin<'a>,
        start: usize,
        end: End,
    ) -> Option<Self> {
        // The index of a document's dictionary holds its bytes from the
        // document's budget, its keys' decoded bytes among them
        // (REQ-PDF-5); one read from bytes on their own is its caller's.
        let budget = origin.budget();
        let mut offsets = budget.map_or_else(HeldVec::unheld, HeldVec::new);
        let mut held = Ok(());
        // `at` is never before `start`: the walk began there.
        walk(r, origin, end, |key, at| {
            if held.is_ok() {
                held = Name::decoded(key, budget)
                    .and_then(|name| offsets.push((name, at.saturating_sub(start))));
            }
        })?;
        if let Err(exhausted) = held {
            origin.refused(exhausted);
            return None;
        }
        origin.spend_walk(r.offset().saturating_sub(start))?;
        if offsets.len() > MOST_UNSORTED {
            // Duplicates sorted by their place: the first occurrence
            // stays. An unstable sort allocates nothing beside the index
            // the budget holds.
            offsets.sort_unstable_by(|(a, first), (b, second)| a.cmp(b).then(first.cmp(second)));
            offsets.dedup_by(|(later, _), (first, _)| later == first);
        } else {
            let mut index = 1;
            while let Some((name, _)) = offsets.get(index) {
                let repeated = offsets
                    .get(..index)
                    .is_some_and(|before| before.iter().any(|(held, _)| held == name));
                if repeated {
                    offsets.remove(index);
                } else {
                    index += 1;
                }
            }
        }
        Some(Self(Some(Arc::new(Repr {
            data: r.range(start..r.offset())?,
            offsets,
            origin,
        }))))
    }

    fn read_at(&self, offset: usize) -> Option<MaybeRef<'a>> {
        MaybeRef::read(&mut Reader::new(self.data().get(offset..)?), self.origin())
    }

    fn offsets(&self) -> &[(Name<'a>, usize)] {
        self.0.as_ref().map_or(&[], |repr| &repr.offsets)
    }

    /// Where the value of `key` starts in the dictionary's bytes.
    pub(crate) fn offset(&self, key: &[u8]) -> Option<usize> {
        let offsets = self.offsets();
        if offsets.len() > MOST_UNSORTED {
            let found = offsets
                .binary_search_by(|(name, _)| name.as_ref().cmp(key))
                .ok()?;
            offsets.get(found).map(|(_, offset)| *offset)
        } else {
            offsets
                .iter()
                .find(|(name, _)| name.as_ref() == key)
                .map(|(_, offset)| *offset)
        }
    }
}

/// Two dictionaries are equal where their bytes are: white space,
/// comments and the order of entries count.
impl PartialEq for Dict<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.data() == other.data()
    }
}

impl Debug for Dict<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        let mut map = f.debug_map();
        for (key, value) in self.entries() {
            map.entry(&key, &value);
        }
        map.finish()
    }
}

impl Display for Dict<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str("<<")?;
        for (key, value) in self.entries() {
            write!(f, " {key} {value}")?;
        }
        if !self.is_empty() {
            f.write_str(" ")?;
        }
        f.write_str(">>")
    }
}

/// What ends a dictionary's entries.
#[derive(Clone, Copy)]
enum End {
    /// `>>`, the entries `level` containers deep; garbage between entries
    /// is skipped.
    Dict { level: usize },
    /// The operator `ID` of an inline image, one container deep; anything
    /// but a key where a key is expected ends the reading.
    Inline,
}

impl End {
    /// Moves over the end, where it is next.
    fn read(self, r: &mut Reader<'_>) -> Option<()> {
        match self {
            Self::Dict { .. } => r.forward_tag(b">>"),
            Self::Inline => r.read_keyword(b"ID"),
        }
    }

    /// Whether the end is next.
    fn is_next(self, r: &Reader<'_>) -> bool {
        self.read(&mut r.clone()).is_some()
    }

    fn level(self) -> usize {
        match self {
            Self::Dict { level } => level,
            Self::Inline => 1,
        }
    }
}

/// Walks over a dictionary's entries up to and including `end`, handing
/// each key's text (escapes undecoded) and the offset of its value in
/// `r`'s data to `entry`: the walk both reading and skipping make, so that
/// the two accept the same dictionaries.
fn walk<'a>(
    r: &mut Reader<'a>,
    origin: Origin<'_>,
    end: End,
    mut entry: impl FnMut(&'a [u8], usize),
) -> Option<()> {
    loop {
        r.skip_white_spaces_and_comments();
        if end.read(r).is_some() {
            return Some(());
        }
        let Some(key) = read_text(r) else {
            if matches!(end, End::Inline) {
                return None;
            }
            Object::skip_nested(r, origin, end.level())?;
            continue;
        };
        r.skip_white_spaces_and_comments();
        if end.is_next(r) {
            continue;
        }
        let at = r.offset();
        Object::skip_nested(r, origin, end.level())?;
        entry(key, at);
    }
}

struct Repr<'a> {
    data: &'a [u8],
    offsets: HeldVec<(Name<'a>, usize)>,
    origin: Origin<'a>,
}

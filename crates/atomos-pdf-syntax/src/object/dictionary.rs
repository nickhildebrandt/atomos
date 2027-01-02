// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/object/dict.rs`; the one walk that
//! reading and skipping share, the first of duplicate keys chosen whatever the
//! dictionary's size, a key without a value left out, the nesting bound of the
//! document's limits, the budgeted index, the entries listed without allocating
//! and the public reading of inline-image dictionaries are atomos's own.
//!
//! Dictionaries (ISO 32000-2 section 7.3.7).
//!
//! A dictionary is a table of entries between `<<` and `>>`, each a name,
//! its key, followed by any object, its value. A [`Dictionary`] reads its bytes
//! once to find its `>>` and to note where each key's value starts; a
//! value is read only when it is asked for, and a reference in it resolved
//! then, through the file the dictionary came from. A small dictionary is
//! searched in its order, a large one (more than 16 keys) by its keys
//! sorted once.
//!
//! The clause says a key should not occur twice in one dictionary, and that
//! if it does, its value is undefined. The reading takes the first
//! occurrence, whatever the size of the dictionary and however it is
//! searched: one deterministic choice among the undefined ones, so that a
//! key has one answer.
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
//! content stream (section 8.9.7), which [`Dictionary::read_inline`] reads.

use core::fmt::{Debug, Display, Formatter};
use std::sync::Arc;

use atomos_budget::HeldVec;

use crate::context::Context;
use crate::diagnostic::Code;
use crate::object::keys::{
    BITS_PER_COMPONENT, BPC, COLORSPACE, CONTENTS, CS, D, DECODE, DECODE_PARMS, DOC_TIME_STAMP, DP,
    F, FILTER, H, HEIGHT, I, IM, IMAGE_MASK, INTERPOLATE, L, LENGTH, SIG, TYPE, W, WIDTH,
};
use crate::object::name::read_text;
use crate::object::{
    FromObject, MaybeReference, Name, Object, ObjectIdentifier, Origin, Watch, enter, is_stray,
};
use crate::reader::SyntaxReader;

/// The most keys a dictionary is searched for in its order; a larger one
/// is searched by its keys sorted.
const MOST_UNSORTED: usize = 16;

/// A dictionary, read lazily.
#[derive(Clone, Default)]
pub struct Dictionary<'a>(Option<Arc<Indexed<'a>>>);

impl<'a> Dictionary<'a> {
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
        let mut reader = SyntaxReader::new(bytes);
        let dictionary =
            Self::read_entries(&mut reader, Origin::Content { context }, 0, End::Inline)?;
        Some((dictionary, reader.offset()))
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
        let origin = self.origin();
        origin.cast(origin.resolve(self.value(key)?)?)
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
        let value = MaybeReference::read(
            &mut SyntaxReader::new(self.data().get(self.offset(key)?..)?),
            origin,
        )?;
        origin.cast(origin.resolve(value)?)
    }

    /// The reference that is the value of `key`, where it is one.
    #[must_use]
    pub fn reference(&self, key: impl AsRef<[u8]>) -> Option<ObjectIdentifier> {
        if !self.origin().has_references() {
            return None;
        }
        let offset = self.offset(key.as_ref())?;
        ObjectIdentifier::read_reference(&mut SyntaxReader::new(self.data().get(offset..)?))
    }

    /// The value of `key`, its reference left unresolved.
    #[must_use]
    pub fn value(&self, key: impl AsRef<[u8]>) -> Option<MaybeReference<'a>> {
        let key = key.as_ref();
        self.read_at(key, self.offset(key)?)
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
    pub fn entries(&self) -> impl Iterator<Item = (Name<'a>, MaybeReference<'a>)> + '_ {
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
                Some((name.clone(), self.read_at(name.as_ref(), *offset)?))
            })
    }

    /// The identifier of the indirect object the dictionary is, or is in.
    #[must_use]
    pub fn object_identifier(&self) -> Option<ObjectIdentifier> {
        self.origin().identifier()
    }

    /// Where the dictionary was read: its file and object, or nowhere.
    pub(crate) fn origin(&self) -> Origin<'a> {
        self.0.as_ref().map_or(Origin::Detached, |repr| repr.origin)
    }

    /// The dictionary at the reader, `<<` first (section 7.3.7), its
    /// values resolved through `origin`.
    pub(crate) fn read(reader: &mut SyntaxReader<'a>, origin: Origin<'a>) -> Option<Self> {
        reader.attempt(|reader| {
            let start = reader.offset();
            let level = enter(reader, origin, 0)?;
            reader.forward_tag(b"<<")?;
            Self::read_entries(reader, origin, start, End::Dictionary { level })
        })
    }

    /// Moves over a dictionary inside `depth` containers.
    pub(super) fn skip(
        reader: &mut SyntaxReader<'_>,
        origin: Origin<'_>,
        depth: usize,
    ) -> Option<()> {
        let level = enter(reader, origin, depth)?;
        reader.forward_tag(b"<<")?;
        walk(reader, origin, End::Dictionary { level }, |_, _| {})
    }

    /// The entries from `reader`'s position to `end`, the dictionary's bytes
    /// starting at `start`.
    fn read_entries(
        reader: &mut SyntaxReader<'a>,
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
        walk(reader, origin, end, |key, at| {
            if held.is_ok() {
                held = Name::decoded(key, budget)
                    .and_then(|name| offsets.push((name, at.saturating_sub(start))));
            }
        })?;
        if let Err(exhausted) = held {
            origin.refused(exhausted);
            return None;
        }
        origin.spend_walk(reader.offset().saturating_sub(start))?;
        if matches!(end, End::Inline) {
            expand_abbreviations(&mut offsets);
        }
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
        Some(Self(Some(Arc::new(Indexed {
            data: reader.range(start..reader.offset())?,
            offsets,
            origin,
        }))))
    }

    /// The value of `key`, which starts at `offset`: a signature's
    /// `/Contents` read as it stands in the file, every other value through
    /// the dictionary's origin.
    fn read_at(&self, key: &[u8], offset: usize) -> Option<MaybeReference<'a>> {
        let origin = if key == CONTENTS && self.is_signature() {
            self.origin().plain()
        } else {
            self.origin()
        };
        MaybeReference::read(&mut SyntaxReader::new(self.data().get(offset..)?), origin)
    }

    /// Whether the dictionary is a signature's (`/Type /Sig`) or a
    /// document timestamp's (`/Type /DocTimeStamp`), whose `/Contents` is
    /// never encrypted (ISO 32000-2 section 7.6.2): the signed bytes'
    /// digest is computed over the file as it stands, `/Contents` left
    /// out, and the signature in it is checked as written.
    fn is_signature(&self) -> bool {
        self.get::<Name<'_>>(TYPE)
            .is_some_and(|kind| kind.as_ref() == SIG || kind.as_ref() == DOC_TIME_STAMP)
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
impl PartialEq for Dictionary<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.data() == other.data()
    }
}

impl Debug for Dictionary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        let mut map = f.debug_map();
        for (key, value) in self.entries() {
            map.entry(&key, &value);
        }
        map.finish()
    }
}

impl Display for Dictionary<'_> {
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
    Dictionary { level: usize },
    /// The operator `ID` of an inline image, one container deep; anything
    /// but a key where a key is expected ends the reading.
    Inline,
}

impl End {
    /// Moves over the end, where it is next.
    fn read(self, reader: &mut SyntaxReader<'_>) -> Option<()> {
        match self {
            Self::Dictionary { .. } => reader.forward_tag(b">>"),
            Self::Inline => reader.read_keyword(b"ID"),
        }
    }

    /// Whether the end is next.
    fn is_next(self, reader: &SyntaxReader<'_>) -> bool {
        self.read(&mut reader.clone()).is_some()
    }

    fn level(self) -> usize {
        match self {
            Self::Dictionary { level } => level,
            Self::Inline => 1,
        }
    }
}

/// Walks over a dictionary's entries up to and including `end`, handing
/// each key's text (escapes undecoded) and the offset of its value in
/// `reader`'s data to `entry`: the walk both reading and skipping make, so that
/// the two accept the same dictionaries.
fn walk<'a>(
    reader: &mut SyntaxReader<'a>,
    origin: Origin<'_>,
    end: End,
    mut entry: impl FnMut(&'a [u8], usize),
) -> Option<()> {
    loop {
        reader.skip_white_spaces_and_comments();
        if end.read(reader).is_some() {
            return Some(());
        }
        let key_at = reader.offset();
        let Some(key) = read_text(reader) else {
            if matches!(end, End::Inline) {
                return None;
            }
            // An object where a key is expected: skipped, and said.
            origin.record_at(Code::ValueUnreadable, reader.data(), key_at);
            Object::skip_nested(reader, origin, end.level())?;
            continue;
        };
        reader.skip_white_spaces_and_comments();
        if end.is_next(reader) {
            // A key without a value: left out, and said.
            origin.record_at(Code::ValueUnreadable, reader.data(), key_at);
            continue;
        }
        let at = reader.offset();
        if origin.says() && is_stray(reader) {
            origin.record_at(Code::ValueUnreadable, reader.data(), at);
        }
        Object::skip_nested(reader, origin, end.level())?;
        entry(key, at);
    }
}

/// The abbreviated keys of an inline image's dictionary, each with the key
/// it stands for (ISO 32000-2 section 8.9.7, Table 91). They are an inline
/// image's alone: in any other dictionary `/F` is a file specification
/// and `/DP`, `/W` and the others are keys of their own.
const ABBREVIATIONS: [(&[u8], &[u8]); 10] = [
    (BPC, BITS_PER_COMPONENT),
    (CS, COLORSPACE),
    (D, DECODE),
    (DP, DECODE_PARMS),
    (F, FILTER),
    (H, HEIGHT),
    (I, INTERPOLATE),
    (IM, IMAGE_MASK),
    (L, LENGTH),
    (W, WIDTH),
];

/// Gives an inline image's abbreviated keys the names they stand for, so
/// that its dictionary is read by the same keys as any image's. Where a key
/// is written both ways, the abbreviation is taken (hayro-syntax pull
/// request 2180): the full key is left out before the names change.
fn expand_abbreviations(offsets: &mut HeldVec<(Name<'_>, usize)>) {
    let written = |key: &[u8]| offsets.iter().any(|(name, _)| name.as_ref() == key);
    let mut abbreviated = [false; ABBREVIATIONS.len()];
    for (present, (abbreviation, _)) in abbreviated.iter_mut().zip(ABBREVIATIONS) {
        *present = written(abbreviation);
    }
    offsets.retain(|(name, _)| {
        !ABBREVIATIONS
            .iter()
            .zip(abbreviated)
            .any(|((_, full), present)| present && name.as_ref() == *full)
    });
    for (name, _) in offsets.iter_mut() {
        if let Some((_, full)) = ABBREVIATIONS
            .iter()
            .find(|(abbreviation, _)| name.as_ref() == *abbreviation)
        {
            *name = Name::new(full);
        }
    }
}

struct Indexed<'a> {
    data: &'a [u8],
    offsets: HeldVec<(Name<'a>, usize)>,
    origin: Origin<'a>,
}

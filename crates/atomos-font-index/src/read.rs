// SPDX-License-Identifier: Apache-2.0

//! The reader: an index's bytes, mapped or read, checked whole and
//! answered as a [`View`] that borrows them.
//!
//! Nothing read is believed of a length it states: a count makes nothing
//! before the values it counts are read, each from at least a byte of the
//! input, and every bound is held as values are read, so that what a
//! reading holds is bounded by the input's length and by the bounds. The
//! faces' and chains' facts are taken out as views of the input; a face's
//! coverage stays where it lies, checked range by range once as it is read
//! and decoded a group at a time when it is asked.
//!
//! **Checked whole, at a program's start.** Every range of every face is
//! checked as the index is read, none left to the first question of it:
//! timed on 2026-12-30, an optimised build on a build VM (atomos-build2,
//! under load) read an index of 2,000 faces -- the VM's 84 faces of 84
//! files repeated, 259,133 ranges, 885,759 bytes -- in 1.22 ms (median of
//! 41; 0.74 to 1.88 ms), and one of 4,000 faces in 2.46 ms, where GTK's
//! fontconfig thread takes about 5 ms a start, as the UI library's design
//! found it. Checking a group only when it is first asked would save at
//! most that millisecond, and would leave a broken group to a later
//! question.

use atomos_leb128::{Fault as Leb128Fault, Form};

use crate::write::{generic, slant};
use crate::{
    Axis, Chain, Coverage, Error, Face, Fault, GROUP, Generic, Index, LAST_CODE_POINT,
    LONGEST_TEXT, MAGIC, MOST_CHAINS, MOST_FACES, MOST_RANGES, Script, Slant, VERSION, rules,
};

/// The bytes a group's entry of a coverage's table takes: its first code
/// point and its offset, four bytes each.
const ENTRY: usize = 8;

/// An index read: its faces and its chains, each a view of the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View<'a> {
    pub(crate) faces: Vec<FaceView<'a>>,
    pub(crate) chains: Vec<ChainView<'a>>,
}

/// A face of an index read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaceView<'a> {
    path: &'a str,
    index: u32,
    family: &'a str,
    style: &'a str,
    names: Vec<&'a str>,
    weight: u16,
    width: u16,
    slant: Slant,
    fixed_pitch: bool,
    panose: [u8; 10],
    family_class: i16,
    code_pages: u64,
    axes: Vec<Axis>,
    coverage: Ranges<'a>,
}

/// A chain of an index read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainView<'a> {
    pub(crate) generic: Generic,
    pub(crate) script: Script,
    pub(crate) language: &'a str,
    pub(crate) families: Vec<&'a str>,
}

/// A coverage as the bytes hold it: its count of ranges, its group table
/// and its groups, checked as they were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ranges<'a> {
    count: usize,
    table: &'a [u8],
    groups: &'a [u8],
}

/// The index `input` holds.
///
/// # Errors
///
/// [`Error`], at the byte that breaks a rule, where `input` is not what
/// [`write`](crate::write) writes for any index: another magic or version,
/// cut short or longer, a number written longer than it is or past its
/// field, a text that is no UTF-8 or too long, a byte that names nothing,
/// past a bound, or anything [`Index::new`] refuses ([`Fault`] says which).
pub fn read(input: &[u8]) -> Result<View<'_>, Error> {
    let mut reader = Reader { input, at: 0 };
    if reader.bytes(MAGIC.len())? != MAGIC {
        return Err(Error::new(0, Fault::NotIndex));
    }
    let start = reader.at;
    let version = reader.unsigned(64)?;
    if version != VERSION {
        return Err(Error::new(start, Fault::Version(version)));
    }
    let count = reader.count(MOST_FACES, "faces")?;
    let mut faces: Vec<FaceView<'_>> = Vec::new();
    for _ in 0..count {
        let start = reader.at;
        let face = reader.face()?;
        if faces
            .last()
            .is_some_and(|before| (before.path, before.index) >= (face.path, face.index))
        {
            return Err(Error::new(start, Fault::OutOfOrder));
        }
        faces.push(face);
    }
    let count = reader.count(MOST_CHAINS, "chains")?;
    // The faces' families, sorted, so that each family a chain names is
    // found by bisection.
    let mut families: Vec<&str> = faces.iter().map(|face| face.family).collect();
    families.sort_unstable();
    families.dedup();
    let mut chains: Vec<ChainView<'_>> = Vec::new();
    for _ in 0..count {
        let start = reader.at;
        let chain = reader.chain(&families)?;
        if chains.last().is_some_and(|before| {
            (before.generic, before.script, before.language)
                >= (chain.generic, chain.script, chain.language)
        }) {
            return Err(Error::new(start, Fault::OutOfOrder));
        }
        chains.push(chain);
    }
    if reader.at != input.len() {
        return Err(Error::new(reader.at, Fault::TrailingBytes));
    }
    Ok(View { faces, chains })
}

/// Where reading is.
struct Reader<'a> {
    input: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` bytes.
    fn bytes(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let bytes = self
            .input
            .get(self.at..self.at.saturating_add(count))
            .ok_or_else(|| Error::new(self.input.len(), Fault::CutShort))?;
        self.at += count;
        Ok(bytes)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let start = self.at;
        <[u8; N]>::try_from(self.bytes(N)?).map_err(|_| Error::new(start, Fault::CutShort))
    }

    /// A number in LEB128, no wider than `bits` and in its fewest bytes,
    /// by the one reader of the encoding.
    fn unsigned(&mut self, bits: u32) -> Result<u64, Error> {
        let start = self.at;
        let rest = self.input.get(start..).unwrap_or_default();
        let (value, length) = atomos_leb128::read_unsigned(rest, bits, Form::Shortest).map_err(
            |fault| match fault {
                Leb128Fault::CutShort => Error::new(self.input.len(), Fault::CutShort),
                Leb128Fault::Overflow { .. } => Error::new(start, Fault::Overflow),
                Leb128Fault::Overlong => Error::new(start, Fault::Overlong),
            },
        )?;
        self.at += length;
        Ok(value)
    }

    /// A number of 16 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a number read no wider than 16 bits"
    )]
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(self.unsigned(16)? as u16)
    }

    /// A number of 32 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a number read no wider than 32 bits"
    )]
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(self.unsigned(32)? as u32)
    }

    /// A count or a length: a number of 64 bits, which a `usize` holds on
    /// the 64-bit machines atomos runs on.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "atomos is built for 64-bit machines alone, where a usize is 64 bits wide"
    )]
    fn size(&mut self) -> Result<usize, Error> {
        Ok(self.unsigned(64)? as usize)
    }

    /// A zigzagged number of 16 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a zigzagged number of 16 bits is a signed number of 16 bits"
    )]
    fn i16(&mut self) -> Result<i16, Error> {
        Ok(atomos_leb128::unzigzag(self.unsigned(16)?) as i16)
    }

    /// A zigzagged number of 32 bits.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a zigzagged number of 32 bits is a signed number of 32 bits"
    )]
    fn i32(&mut self) -> Result<i32, Error> {
        Ok(atomos_leb128::unzigzag(self.unsigned(32)?) as i32)
    }

    /// A count of no more than `most` of `what`.
    fn count(&mut self, most: usize, what: &'static str) -> Result<usize, Error> {
        let start = self.at;
        let count = self.size()?;
        rules::counted(count, most, what).map_err(|fault| Error::new(start, fault))?;
        Ok(count)
    }

    /// A text: its length, no more than [`LONGEST_TEXT`], and its bytes,
    /// UTF-8.
    fn text(&mut self) -> Result<&'a str, Error> {
        let start = self.at;
        let length = self.size()?;
        if length > LONGEST_TEXT {
            return Err(Error::new(start, Fault::TooLong));
        }
        let bytes = self.bytes(length)?;
        std::str::from_utf8(bytes).map_err(|_| Error::new(start, Fault::NotText))
    }

    /// A face.
    fn face(&mut self) -> Result<FaceView<'a>, Error> {
        let start = self.at;
        let refused = |fault| Error::new(start, fault);
        let path = self.text()?;
        let index = self.u32()?;
        let family = self.text()?;
        let style = self.text()?;
        let count = self.count(crate::MOST_NAMES, "names")?;
        let mut names = Vec::new();
        for _ in 0..count {
            names.push(self.text()?);
        }
        rules::names(family, names.iter().copied()).map_err(refused)?;
        let weight = self.u16()?;
        let width = self.u16()?;
        let at = self.at;
        let slant = match self.byte()? {
            byte if byte == slant(Slant::Upright) => Slant::Upright,
            byte if byte == slant(Slant::Italic) => Slant::Italic,
            byte if byte == slant(Slant::Oblique) => Slant::Oblique,
            byte => return Err(Error::new(at, Fault::UnknownByte(byte))),
        };
        let at = self.at;
        let fixed_pitch = match self.byte()? {
            0 => false,
            1 => true,
            byte => return Err(Error::new(at, Fault::UnknownByte(byte))),
        };
        let panose = self.array()?;
        let family_class = self.i16()?;
        let code_pages = self.unsigned(64)?;
        let count = self.count(crate::MOST_AXES, "axes")?;
        let mut axes = Vec::new();
        for _ in 0..count {
            axes.push(Axis {
                tag: self.array()?,
                least: self.i32()?,
                default: self.i32()?,
                greatest: self.i32()?,
            });
        }
        rules::measures(weight, width, &axes).map_err(refused)?;
        let coverage = self.coverage()?;
        Ok(FaceView {
            path,
            index,
            family,
            style,
            names,
            weight,
            width,
            slant,
            fixed_pitch,
            panose,
            family_class,
            code_pages,
            axes,
            coverage,
        })
    }

    /// A coverage, every range of it checked: each group's offset where
    /// the one before it ends, the first at nought and the last ending with
    /// the groups' bytes, and no range touching the one before it.
    fn coverage(&mut self) -> Result<Ranges<'a>, Error> {
        let count = self.count(MOST_RANGES, "ranges")?;
        let length = self.size()?;
        let table = self.bytes(count.div_ceil(GROUP).saturating_mul(ENTRY))?;
        let start = self.at;
        let groups = self.bytes(length)?;
        let ranges = Ranges {
            count,
            table,
            groups,
        };
        let mut ends = 0;
        let mut last: Option<u32> = None;
        for group in 0..table.len() / ENTRY {
            let (first, offset) = ranges.entry(group);
            // Where the group begins, as the one before it ends: an offset
            // that says otherwise is refused there, within the input.
            let at = start.saturating_add(ends);
            if offset != ends {
                return Err(Error::new(at, Fault::Groups));
            }
            if last.is_some_and(|last| first <= last.saturating_add(1)) {
                return Err(Error::new(at, Fault::Touching));
            }
            ends = ranges
                .walk(group, |_, end| {
                    last = Some(end);
                    true
                })
                .map_err(|fault| Error::new(at, fault))?;
        }
        if ends != groups.len() {
            return Err(Error::new(start.saturating_add(ends), Fault::Groups));
        }
        Ok(ranges)
    }

    /// A chain, each family it names one of `families_known`, sorted.
    fn chain(&mut self, families_known: &[&str]) -> Result<ChainView<'a>, Error> {
        let start = self.at;
        let generic = match self.byte()? {
            byte if byte == generic(Generic::SansSerif) => Generic::SansSerif,
            byte if byte == generic(Generic::Serif) => Generic::Serif,
            byte if byte == generic(Generic::Monospace) => Generic::Monospace,
            byte => return Err(Error::new(start, Fault::UnknownByte(byte))),
        };
        let at = self.at;
        let script = Script::new(self.array()?).map_err(|fault| Error::new(at, fault))?;
        let language = self.text()?;
        let count = self.count(crate::MOST_FAMILIES, "families")?;
        let mut families = Vec::new();
        for _ in 0..count {
            families.push(self.text()?);
        }
        rules::chain(language, families.iter().copied(), |family| {
            families_known.binary_search(&family).is_ok()
        })
        .map_err(|fault| Error::new(start, fault))?;
        Ok(ChainView {
            generic,
            script,
            language,
            families,
        })
    }
}

impl Ranges<'_> {
    /// The `group`th entry of the table: its first code point and its
    /// offset into the groups; nought past the table.
    fn entry(&self, group: usize) -> (u32, usize) {
        let word = |at: usize| {
            self.table
                .get(at..at + 4)
                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                .map_or(0, u32::from_le_bytes)
        };
        let at = group.saturating_mul(ENTRY);
        (word(at), word(at + 4) as usize)
    }

    /// The `group`th group's ranges, each handed to `each` in order until
    /// it answers `false`, and the offset the group's bytes end at, or that
    /// of the range it stopped at. Nothing is held: a lookup decodes no
    /// more than the ranges it passes.
    fn walk(&self, group: usize, mut each: impl FnMut(u32, u32) -> bool) -> Result<usize, Fault> {
        let (first, offset) = self.entry(group);
        let count = (self.count - group * GROUP).min(GROUP);
        let mut at = offset;
        let mut start = u64::from(first);
        let mut last = 0;
        for range in 0..count {
            if range > 0 {
                start = last + 2 + number(self.groups, &mut at)?;
            }
            let end = start + number(self.groups, &mut at)?;
            if end > u64::from(LAST_CODE_POINT) {
                return Err(Fault::CodePoint);
            }
            if !each(code_point(start), code_point(end)) {
                break;
            }
            last = end;
        }
        Ok(at)
    }

    /// Whether `character` lies in a range.
    fn covers(&self, character: char) -> bool {
        let c = u32::from(character);
        let groups = self.table.len() / ENTRY;
        // The last group whose first code point is at or before `c`, and
        // in it the first range that ends at or after `c`.
        let after = partition_point(groups, |group| self.entry(group).0 <= c);
        let mut covered = false;
        if let Some(group) = after.checked_sub(1) {
            let _walked = self.walk(group, |first, last| {
                covered = first <= c && c <= last;
                last < c
            });
        }
        covered
    }

    /// Every range, decoded.
    fn decoded(&self) -> Vec<(u32, u32)> {
        let mut ranges = Vec::with_capacity(self.count);
        for group in 0..self.table.len() / ENTRY {
            let _walked = self.walk(group, |first, last| {
                ranges.push((first, last));
                true
            });
        }
        ranges
    }
}

/// The gap or span at `at` in `groups`, 21 bits at most, which hold every
/// one within Unicode; `at` moved past it.
fn number(groups: &[u8], at: &mut usize) -> Result<u64, Fault> {
    let rest = groups.get(*at..).unwrap_or_default();
    let (value, length) =
        atomos_leb128::read_unsigned(rest, 21, Form::Shortest).map_err(|fault| match fault {
            Leb128Fault::CutShort => Fault::CutShort,
            Leb128Fault::Overflow { .. } => Fault::Overflow,
            Leb128Fault::Overlong => Fault::Overlong,
        })?;
    *at += length;
    Ok(value)
}

/// A code point already held to Unicode's last.
#[expect(
    clippy::cast_possible_truncation,
    reason = "held at or below Unicode's last code point, 0x10ffff, by its caller"
)]
const fn code_point(value: u64) -> u32 {
    value as u32
}

/// The first of `0..count` for which `before` is false, where it is true
/// of every one before it and false of every one after.
fn partition_point(count: usize, before: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (0, count);
    while low < high {
        let middle = low + (high - low) / 2;
        if before(middle) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

impl<'a> FaceView<'a> {
    /// Its file's absolute path on the image: the file to map.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Its place in the file.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Its family.
    #[must_use]
    pub const fn family(&self) -> &'a str {
        self.family
    }

    /// Its style within the family.
    #[must_use]
    pub const fn style(&self) -> &'a str {
        self.style
    }

    /// Its other names.
    #[must_use]
    pub fn names(&self) -> &[&'a str] {
        &self.names
    }

    /// Its weight, 1 to 1000.
    #[must_use]
    pub const fn weight(&self) -> u16 {
        self.weight
    }

    /// Its width in per cent, 50 to 200.
    #[must_use]
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// How it slants.
    #[must_use]
    pub const fn slant(&self) -> Slant {
        self.slant
    }

    /// Whether every glyph advances alike.
    #[must_use]
    pub const fn fixed_pitch(&self) -> bool {
        self.fixed_pitch
    }

    /// Its PANOSE classification.
    #[must_use]
    pub const fn panose(&self) -> [u8; 10] {
        self.panose
    }

    /// Its IBM font class and subclass.
    #[must_use]
    pub const fn family_class(&self) -> i16 {
        self.family_class
    }

    /// The code pages it says it is made for.
    #[must_use]
    pub const fn code_pages(&self) -> u64 {
        self.code_pages
    }

    /// Its variation axes.
    #[must_use]
    pub fn axes(&self) -> &[Axis] {
        &self.axes
    }

    /// Whether it covers `character`: a binary search of its groups and
    /// one group decoded.
    #[must_use]
    pub fn covers(&self, character: char) -> bool {
        self.coverage.covers(character)
    }

    /// The face as an owned value, its coverage decoded.
    #[must_use]
    pub fn face(&self) -> Face {
        Face {
            path: self.path.to_owned(),
            index: self.index,
            family: self.family.to_owned(),
            style: self.style.to_owned(),
            names: self.names.iter().map(|name| (*name).to_owned()).collect(),
            weight: self.weight,
            width: self.width,
            slant: self.slant,
            fixed_pitch: self.fixed_pitch,
            panose: self.panose,
            family_class: self.family_class,
            code_pages: self.code_pages,
            axes: self.axes.clone(),
            coverage: Coverage(self.coverage.decoded()),
        }
    }
}

impl<'a> View<'a> {
    /// Its faces, in the order of their files and places.
    #[must_use]
    pub fn faces(&self) -> &[FaceView<'a>] {
        &self.faces
    }

    /// The index as an owned value, which [`write`](crate::write) writes
    /// as the very bytes it was read from.
    #[must_use]
    pub fn contents(&self) -> Index {
        Index {
            faces: self.faces.iter().map(FaceView::face).collect(),
            chains: self
                .chains
                .iter()
                .map(|chain| Chain {
                    generic: chain.generic,
                    script: chain.script,
                    language: chain.language.to_owned(),
                    families: chain
                        .families
                        .iter()
                        .map(|family| (*family).to_owned())
                        .collect(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{
        Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::read;
    use crate::tests::{chain, face};
    use crate::{
        Axis, Chain, Coverage, Error, Face, Fault, Generic, Index, LAST_CODE_POINT, Script, Slant,
        write,
    };

    /// An index of two faces and a chain, the second face of several
    /// groups.
    fn example() -> Index {
        let mut wide = face(
            "/b.ttf",
            "B",
            (0..100).map(|n| (n * 10, n * 10 + 3)).collect(),
        );
        wide.axes = vec![Axis {
            tag: *b"wght",
            least: -(1 << 16),
            default: 0,
            greatest: 1 << 16,
        }];
        wide.family_class = -5;
        wide.code_pages = u64::MAX;
        wide.slant = Slant::Oblique;
        wide.fixed_pitch = true;
        Index::new(
            vec![face("/a.ttf", "A", vec![(0x41, 0x5a)]), wide],
            vec![chain(Generic::Monospace, *b"Latn", "en", &["A", "B"])],
        )
        .expect("an index")
    }

    /// `bytes` read, or the refusal.
    fn refusal(bytes: &[u8]) -> Option<Error> {
        read(bytes).err()
    }

    /// Verifies: REQ-FONTINDEX-3. Technique: partition. Oracle: relation.
    #[test]
    fn an_index_written_reads_back_as_itself_and_its_faces_cover_what_they_did() {
        let index = example();
        let bytes = write(&index);
        let view = read(&bytes).expect("an index");
        assert_eq!(view.contents(), index);
        let [a, b] = view.faces() else {
            panic!("two faces");
        };
        assert_eq!(
            (a.path(), a.index(), a.family(), a.style()),
            ("/a.ttf", 0, "A", "Regular")
        );
        assert!(a.names().is_empty() && a.axes().is_empty());
        assert_eq!(
            (b.weight(), b.width(), b.slant(), b.fixed_pitch()),
            (400, 100, Slant::Oblique, true)
        );
        assert_eq!(
            (b.panose(), b.family_class(), b.code_pages()),
            ([0; 10], -5, u64::MAX)
        );
        for c in (0..1100).filter_map(char::from_u32) {
            assert_eq!(b.covers(c), index.faces()[1].coverage.covers(c), "{c:?}");
        }
        assert!(!a.covers('\u{10ffff}'));
    }

    /// Verifies: REQ-FONTINDEX-5. Technique: boundary. Oracle:
    /// specification (an index cut anywhere ends inside a value).
    #[test]
    fn an_index_cut_anywhere_is_refused_where_it_ends() {
        let bytes = write(&example());
        for end in 0..bytes.len() {
            let refused = refusal(&bytes[..end]).expect("refused");
            assert!(
                refused.fault == Fault::CutShort || refused.fault == Fault::NotIndex,
                "{end}: {refused}"
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            refusal(&longer),
            Some(Error::new(bytes.len(), Fault::TrailingBytes))
        );
    }

    /// Verifies: REQ-FONTINDEX-4, REQ-FONTINDEX-5. Technique:
    /// decision-table. Oracle: specification (each rule of the form broken
    /// alone, at the byte the crate's page puts it).
    #[test]
    fn each_rule_of_the_form_broken_is_refused_at_its_byte() {
        let bytes =
            write(&Index::new(vec![face("/a", "A", vec![(1, 2)])], vec![]).expect("an index"));
        // magic 0..8, version 8, faces 9, path 10..13, place 13, family
        // 14..16, style 16..24, names 24, weight 25..27, width 27, slant 28,
        // fixed 29, PANOSE 30..40, class 40, code pages 41, axes 42,
        // ranges 43, bytes 44, table 45..53, the group 53, chains 54.
        assert_eq!(bytes.len(), 55);
        let changed = |at: usize, byte: u8| {
            let mut bytes = bytes.clone();
            bytes[at] = byte;
            refusal(&bytes)
        };
        let spliced = |range: std::ops::Range<usize>, with: &[u8]| {
            let mut bytes = bytes.clone();
            bytes.splice(range, with.iter().copied());
            refusal(&bytes)
        };
        assert_eq!(changed(0, b'b'), Some(Error::new(0, Fault::NotIndex)));
        assert_eq!(changed(8, 2), Some(Error::new(8, Fault::Version(2))));
        assert_eq!(changed(28, 3), Some(Error::new(28, Fault::UnknownByte(3))));
        assert_eq!(changed(29, 2), Some(Error::new(29, Fault::UnknownByte(2))));
        assert_eq!(changed(12, 0xff), Some(Error::new(10, Fault::NotText)));
        assert_eq!(changed(27, 49), Some(Error::new(10, Fault::Width)));
        // The group's offset one byte on, and its bytes said two.
        assert_eq!(changed(49, 1), Some(Error::new(53, Fault::Groups)));
        assert_eq!(changed(52, 1), Some(Error::new(53, Fault::Groups)));
        assert_eq!(changed(44, 2), Some(Error::new(54, Fault::Groups)));
        // No bytes for the group: cut short where it begins.
        assert_eq!(changed(44, 0), Some(Error::new(53, Fault::CutShort)));
        // A width in two bytes where one holds it; a span past 21 bits.
        assert_eq!(
            spliced(27..28, &[0xe4, 0x00]),
            Some(Error::new(27, Fault::Overlong))
        );
        let mut wide = bytes.clone();
        wide[44] = 4;
        wide.splice(53..54, [0x80, 0x80, 0x80, 0x01]);
        assert_eq!(refusal(&wide), Some(Error::new(53, Fault::Overflow)));
        // More ranges than the table and the bytes hold.
        assert_eq!(changed(43, 33), Some(Error::new(55, Fault::CutShort)));
        // The group's span in two bytes.
        let mut overlong = bytes.clone();
        overlong[44] = 2;
        overlong.splice(53..54, [0x81, 0x00]);
        assert_eq!(refusal(&overlong), Some(Error::new(53, Fault::Overlong)));
        // A weight of 1001, written as it is: past 1000; and one past 16
        // bits.
        assert_eq!(
            spliced(25..27, &[0xe9, 0x07]),
            Some(Error::new(10, Fault::Weight))
        );
        assert_eq!(
            spliced(25..27, &[0x80, 0x80, 0x04]),
            Some(Error::new(25, Fault::Overflow))
        );
        // A range past Unicode: its first at 0x10ffff, its span 1.
        assert_eq!(
            spliced(45..49, &LAST_CODE_POINT.to_le_bytes()),
            Some(Error::new(53, Fault::CodePoint))
        );
        // Counts and lengths past their bounds.
        assert_eq!(
            spliced(9..10, &[0x81, 0x80, 0x04]),
            Some(Error::new(
                9,
                Fault::TooMany {
                    what: "faces",
                    most: 65_536
                }
            ))
        );
        assert_eq!(
            spliced(10..11, &[0x81, 0x20]),
            Some(Error::new(10, Fault::TooLong))
        );
    }

    /// Verifies: REQ-FONTINDEX-4. Technique: decision-table. Oracle:
    /// specification (faces and chains in their order, ranges touching
    /// none across groups, a chain's script and families).
    #[test]
    fn what_is_out_of_order_touches_or_names_nothing_is_refused() {
        let two = Index::new(
            vec![face("/a", "A", vec![(1, 2)]), face("/b", "B", vec![(1, 2)])],
            vec![
                chain(Generic::SansSerif, *b"Latn", "", &["A"]),
                chain(Generic::SansSerif, *b"Latn", "de", &["B"]),
            ],
        )
        .expect("an index");
        let bytes = write(&two);
        // The second face's path, "/b", made "/a".
        let mut same = bytes.clone();
        let at = same
            .windows(3)
            .position(|window| window == b"\x02/b")
            .expect("the second path");
        same[at + 2] = b'a';
        assert_eq!(refusal(&same), Some(Error::new(at, Fault::OutOfOrder)));
        // The second chain's language, "de", made empty: the first again.
        let chains = bytes
            .windows(5)
            .rposition(|window| window == b"\x00Latn")
            .expect("the second chain");
        let mut twice = bytes.clone();
        twice.splice(chains + 5..chains + 8, [0]);
        assert_eq!(refusal(&twice), Some(Error::new(chains, Fault::OutOfOrder)));
        let mut script = bytes.clone();
        script[chains + 1] = b'l';
        assert_eq!(
            refusal(&script),
            Some(Error::new(chains + 1, Fault::Script))
        );
        let mut generic = bytes.clone();
        generic[chains] = 3;
        assert_eq!(
            refusal(&generic),
            Some(Error::new(chains, Fault::UnknownByte(3)))
        );
        let mut family = bytes.clone();
        let last = family.len() - 1;
        family[last] = b'C';
        assert_eq!(
            refusal(&family),
            Some(Error::new(chains, Fault::NoSuchFamily))
        );
        // Two groups, the second's first touching the first's last.
        let wide = face("/w", "W", (0..40).map(|n| (n * 3, n * 3)).collect());
        let bytes = write(&Index::new(vec![wide], vec![]).expect("an index"));
        let table = bytes
            .windows(4)
            .position(|window| window == 96_u32.to_le_bytes())
            .expect("the second group's first");
        let mut touching = bytes;
        touching.splice(table..table + 4, 94_u32.to_le_bytes());
        let refused = refusal(&touching).expect("refused");
        assert_eq!(refused.fault, Fault::Touching);
    }

    /// A text of a few letters.
    fn text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 /._-]{0,12}"
    }

    /// Any face: its family one of three, so that chains name it.
    fn any_face() -> impl Strategy<Value = Face> {
        (
            (
                text(),
                0..4_u32,
                prop_oneof![Just("A"), Just("B"), Just("C")],
                text(),
            ),
            (1..=1000_u16, 50..=200_u16, 0..3_usize, any::<bool>()),
            (any::<[u8; 10]>(), any::<i16>(), any::<u64>()),
            proptest::collection::vec(
                (any::<[u8; 4]>(), any::<i32>(), any::<i32>(), any::<i32>()),
                0..3,
            ),
            proptest::collection::btree_set(0..=LAST_CODE_POINT, 0..80),
        )
            .prop_map(
                |(
                    (path, index, family, style),
                    (weight, width, slant, fixed_pitch),
                    (panose, family_class, code_pages),
                    axes,
                    points,
                )| {
                    let mut ranges: Vec<(u32, u32)> = Vec::new();
                    for point in points {
                        match ranges.last_mut() {
                            Some((_, last)) if point <= *last + 1 => *last = point,
                            _ => ranges.push((point, point)),
                        }
                    }
                    Face {
                        path,
                        index,
                        family: family.to_owned(),
                        style,
                        names: vec![format!("{family}-Name")],
                        weight,
                        width,
                        slant: Slant::ALL[slant],
                        fixed_pitch,
                        panose,
                        family_class,
                        code_pages,
                        axes: axes
                            .into_iter()
                            .map(|(tag, a, b, c)| {
                                let mut range = [a, b, c];
                                range.sort_unstable();
                                Axis {
                                    tag,
                                    least: range[0],
                                    default: range[1],
                                    greatest: range[2],
                                }
                            })
                            .collect(),
                        coverage: Coverage::new(ranges).expect("ranges that touch none"),
                    }
                },
            )
    }

    /// Any index.
    fn any_index() -> impl Strategy<Value = Index> {
        (
            proptest::collection::vec(any_face(), 0..6),
            proptest::collection::vec(
                (
                    0..3_usize,
                    prop_oneof![Just(*b"Zyyy"), Just(*b"Latn"), Just(*b"Hani")],
                    prop_oneof![Just(""), Just("ja"), Just("zh-hant-hk")],
                    proptest::collection::vec(prop_oneof![Just("A"), Just("B")], 0..3),
                ),
                0..4,
            ),
        )
            .prop_map(|(mut faces, chains)| {
                faces.sort_by(|a, b| (&a.path, a.index).cmp(&(&b.path, b.index)));
                faces.dedup_by(|a, b| (&a.path, a.index) == (&b.path, b.index));
                let families: Vec<String> = faces.iter().map(|face| face.family.clone()).collect();
                let mut chains: Vec<Chain> = chains
                    .into_iter()
                    .map(|(generic, script, language, named)| Chain {
                        generic: Generic::ALL[generic],
                        script: Script::new(script).expect("a script"),
                        language: language.to_owned(),
                        families: named
                            .into_iter()
                            .map(str::to_owned)
                            .filter(|family| families.contains(family))
                            .collect(),
                    })
                    .collect();
                chains.sort_by(|a, b| {
                    (a.generic, a.script, &a.language).cmp(&(b.generic, b.script, &b.language))
                });
                chains.dedup_by(|a, b| {
                    (a.generic, a.script, &a.language) == (b.generic, b.script, &b.language)
                });
                Index::new(faces, chains).expect("an index")
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any index written reads back as itself.
        ///
        /// Verifies: REQ-FONTINDEX-3. Technique: property. Oracle: relation.
        #[test]
        fn any_index_written_reads_back_as_itself(index in any_index()) {
            let bytes = write(&index);
            let view = read(&bytes).expect("an index written reads");
            prop_assert_eq!(view.contents(), index.clone());
            for (face, read) in index.faces().iter().zip(view.faces()) {
                for range in face.coverage.ranges() {
                    for c in [range.0.saturating_sub(1), range.0, range.1, range.1 + 1] {
                        if let Some(c) = char::from_u32(c) {
                            prop_assert_eq!(read.covers(c), face.coverage.covers(c));
                        }
                    }
                }
            }
        }

        /// Any bytes read without a panic; what reads is written back as
        /// the very bytes, and a byte changed in an index is refused or
        /// read as another index, never as the same.
        ///
        /// Verifies: REQ-FONTINDEX-4, REQ-FONTINDEX-5. Technique: property.
        /// Oracle: relation.
        #[test]
        fn what_reads_is_written_back_as_the_same_bytes(
            index in any_index(),
            at in any::<usize>(),
            byte in any::<u8>(),
        ) {
            let bytes = write(&index);
            let mut changed = bytes.clone();
            let at = at % changed.len();
            changed[at] = byte;
            if let Ok(view) = read(&changed) {
                prop_assert_eq!(write(&view.contents()), changed.clone());
                prop_assert!(changed == bytes || view.contents() != index);
            }
        }
    }
}

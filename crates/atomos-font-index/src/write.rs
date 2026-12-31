// SPDX-License-Identifier: Apache-2.0

//! The writer: one writing of each index, the one the reader takes (the
//! crate's page says the form).

use atomos_leb128::{write_signed, write_unsigned};

use crate::{Axis, Chain, Coverage, Face, GROUP, Generic, Index, MAGIC, Slant, VERSION};

/// The bytes of `index`.
#[must_use]
pub fn write(index: &Index) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    write_unsigned(&mut out, VERSION);
    write_unsigned(&mut out, length(index.faces().len()));
    for face in index.faces() {
        self::face(&mut out, face);
    }
    write_unsigned(&mut out, length(index.chains().len()));
    for chain in index.chains() {
        self::chain(&mut out, chain);
    }
    out
}

/// `count` as the number it is: a `usize` is at most 64 bits wide.
const fn length(count: usize) -> u64 {
    count as u64
}

/// A text: its length and its bytes.
fn text(out: &mut Vec<u8>, text: &str) {
    write_unsigned(out, length(text.len()));
    out.extend_from_slice(text.as_bytes());
}

/// The byte of a slant.
pub(crate) const fn slant(slant: Slant) -> u8 {
    match slant {
        Slant::Upright => 0,
        Slant::Italic => 1,
        Slant::Oblique => 2,
    }
}

/// The byte of a generic family.
pub(crate) const fn generic(generic: Generic) -> u8 {
    match generic {
        Generic::SansSerif => 0,
        Generic::Serif => 1,
        Generic::Monospace => 2,
    }
}

/// A face.
fn face(out: &mut Vec<u8>, face: &Face) {
    text(out, &face.path);
    write_unsigned(out, face.index.into());
    text(out, &face.family);
    text(out, &face.style);
    write_unsigned(out, length(face.names.len()));
    for name in &face.names {
        text(out, name);
    }
    write_unsigned(out, face.weight.into());
    write_unsigned(out, face.width.into());
    out.push(slant(face.slant));
    out.push(face.fixed_pitch.into());
    out.extend_from_slice(&face.panose);
    write_signed(out, face.family_class.into());
    write_unsigned(out, face.code_pages);
    write_unsigned(out, length(face.axes.len()));
    for axis in &face.axes {
        self::axis(out, axis);
    }
    coverage(out, &face.coverage);
}

/// An axis: its tag and its range.
fn axis(out: &mut Vec<u8>, axis: &Axis) {
    out.extend_from_slice(&axis.tag);
    write_signed(out, axis.least.into());
    write_signed(out, axis.default.into());
    write_signed(out, axis.greatest.into());
}

/// A coverage: its count of ranges, its groups' length, their table and
/// the groups.
fn coverage(out: &mut Vec<u8>, coverage: &Coverage) {
    let mut table = Vec::new();
    let mut groups = Vec::new();
    for group in coverage.ranges().chunks(GROUP) {
        let first = group.first().map_or(0, |(first, _)| *first);
        table.extend_from_slice(&first.to_le_bytes());
        table.extend_from_slice(&offset(groups.len()).to_le_bytes());
        let mut last: Option<u32> = None;
        for &(first, end) in group {
            if let Some(last) = last {
                write_unsigned(&mut groups, (first - last - 2).into());
            }
            write_unsigned(&mut groups, (end - first).into());
            last = Some(end);
        }
    }
    write_unsigned(out, length(coverage.ranges().len()));
    write_unsigned(out, length(groups.len()));
    out.extend_from_slice(&table);
    out.extend_from_slice(&groups);
}

/// An offset into a coverage's groups: they are at most the ranges'
/// count, half of Unicode's code points, times ten bytes, which 32 bits
/// hold.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coverage's groups take at most 557,056 ranges of ten bytes each"
)]
const fn offset(at: usize) -> u32 {
    at as u32
}

/// A chain.
fn chain(out: &mut Vec<u8>, chain: &Chain) {
    out.push(generic(chain.generic));
    out.extend_from_slice(&chain.script.code());
    text(out, &chain.language);
    write_unsigned(out, length(chain.families.len()));
    for family in &chain.families {
        text(out, family);
    }
}

#[cfg(test)]
mod tests {
    use super::write;
    use crate::tests::{chain, face};
    use crate::{Generic, Index};

    /// Verifies: REQ-FONTINDEX-3. Technique: partition. Oracle:
    /// specification (the crate's page's form, written out byte by byte).
    #[test]
    fn an_index_is_written_in_the_form_its_page_says() {
        let mut thai = face("/t.ttf", "T", vec![(0x20, 0x7e), (0x0e01, 0x0e5b)]);
        thai.names = vec!["T-Regular".to_owned()];
        let index = Index::new(
            vec![thai],
            vec![chain(Generic::Serif, *b"Thai", "th", &["T"])],
        )
        .expect("an index");
        let mut expected = b"atomosFI".to_vec();
        expected.extend([1, 1]);
        expected.extend(b"\x06/t.ttf\x00\x01T\x07Regular\x01\x09T-Regular");
        // 400 and 100, upright, not fixed, PANOSE, class 0, code pages 0,
        // no axes.
        expected.extend([0x90, 0x03, 100, 0, 0]);
        expected.extend([0; 10]);
        expected.extend([0, 0, 0]);
        // Two ranges in one group of four bytes: 0x20 + 0x5e, then
        // 0x0e01 - 0x7e - 2 = 0x0d81 and 0x5a.
        expected.extend([2, 4, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x5e, 0x81, 0x1b, 0x5a]);
        expected.extend(b"\x01\x01Thai\x02th\x01\x01T");
        assert_eq!(write(&index), expected);
        assert_eq!(write(&Index::default()), b"atomosFI\x01\x00\x00");
    }
}

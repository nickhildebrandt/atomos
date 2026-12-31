// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/hpack/decoder.rs`; fields handed out borrowed from the
//! block, the table or one reused buffer, a block decoded whole, the size
//! update a lowered setting asks,
//! refused where it is missing as nghttp2 refuses it, and a third size update
//! at a block's start refused, which h2 0.4.21 and libnghttp2 1.64.0 take,
//! are atomos's own.
//!
//! What is h2's: the decoder -- its representations, its integers bounded to
//! five octets, its strings, its dynamic table, the size updates taken at a
//! block's start up to the largest size acknowledged -- and its tests.
//!
//! The decoder of the field blocks a peer sends (RFC 7541 sections 3 and
//! 6), keeping its dynamic table in step with the peer's encoder.
//!
//! A field is handed to the caller as it is decoded, its name and value
//! borrowed from the block itself, from the dynamic table, or from the
//! decoder's one buffer for Huffman-encoded strings, which is reused from
//! field to field: nothing is allocated for a field but the dynamic table's
//! entry where the field is inserted, its name and value copied together.
//! A field the caller passes over is decoded all the same, so that the
//! table stays in step and every string is checked, a block whose fields
//! nobody takes as much as any (RFC 9113 section 4.3; the coordinator's
//! ruling h2pad-1 of 2026-12-31).
//!
//! The table's size is the peer's to change, at a block's start, by two
//! updates at most, up to the `SETTINGS_HEADER_TABLE_SIZE` atomos sent: the
//! largest acknowledged since the last block, as h2 allows it, where several
//! were. Where atomos
//! lowered it below the table's size, the next block must begin with a
//! size update to at most the lowest -- the peer's encoder must say it
//! (RFC 7541 section 4.2) -- so that the table never holds more than the
//! setting allows.

use std::collections::VecDeque;
use std::ops::Range;

use super::{DYNAMIC, STATIC, Undecodable, huffman};

/// The most octets an integer takes, its prefix's among them: four octets
/// of seven bits after the prefix hold any value below 2^28 (h2's bound).
const INTEGER_OCTETS: usize = 5;

/// Decodes field blocks (RFC 7541 section 3), keeping the dynamic table.
#[derive(Debug)]
pub(crate) struct Decoder {
    table: Table,
    /// The largest size an update of the next block may name (h2's
    /// `last_max_update`).
    allowed: usize,
    /// The largest setting acknowledged since the last block (h2's
    /// `max_size_update`).
    pending: Option<usize>,
    /// The lowest setting acknowledged since the last block, where it is
    /// below the table's size: the next block's first size update is at
    /// most it.
    lowered: Option<usize>,
    /// The Huffman-encoded strings of the field being decoded, decoded.
    scratch: Vec<u8>,
}

/// Where a string of a field lies.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Text {
    /// In the block, as it was sent.
    Block(Range<usize>),
    /// In the decoder's buffer, Huffman-decoded.
    Scratch(Range<usize>),
    /// A name in the static or the dynamic table, at the index.
    Indexed(usize),
}

/// The decoder's dynamic table (RFC 7541 section 2.3.2): the newest entry
/// first.
#[derive(Debug)]
struct Table {
    /// Each entry's name and value, one after the other, and where the
    /// name ends.
    entries: VecDeque<(Box<[u8]>, usize)>,
    /// The entries' sizes (RFC 7541 section 4.1).
    size: usize,
    /// The most they may take, as the last size update said.
    max_size: usize,
}

/// A block read from its start.
#[derive(Debug)]
struct Cursor<'a> {
    block: &'a [u8],
    at: usize,
}

impl Decoder {
    /// A decoder whose dynamic table holds at most `size` bytes: the
    /// `SETTINGS_HEADER_TABLE_SIZE` atomos sends, 4096 by default.
    pub(crate) fn new(size: usize) -> Self {
        Self {
            table: Table {
                entries: VecDeque::new(),
                size: 0,
                max_size: size,
            },
            allowed: size,
            pending: None,
            lowered: None,
            scratch: Vec::new(),
        }
    }

    /// Atomos's `SETTINGS_HEADER_TABLE_SIZE`, changed to `size` and
    /// acknowledged: the peer's next block may update the table's size to
    /// at most the largest acknowledged since the last block, and must
    /// begin with an update to at most the lowest where that is below the
    /// table's size (RFC 7541 section 4.2).
    pub(crate) fn resize(&mut self, size: usize) {
        self.pending = Some(self.pending.map_or(size, |pending| pending.max(size)));
        if size < self.table.max_size {
            self.lowered = Some(self.lowered.map_or(size, |lowered| lowered.min(size)));
        }
    }

    /// The whole field block `block` decoded, `each(name, value)` called
    /// for every field in order, the dynamic table kept in step whatever
    /// `each` does with them. A size update is taken only before the
    /// block's first field line, at most two of them (RFC 7541 section
    /// 4.2), and only to the size the setting allows.
    pub(crate) fn decode(
        &mut self,
        block: &[u8],
        mut each: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), Undecodable> {
        if let Some(size) = self.pending.take() {
            self.allowed = size;
        }
        let mut cursor = Cursor { block, at: 0 };
        let mut fields = false;
        let mut updates = 0_usize;
        while let Some(&first) = block.get(cursor.at) {
            if first & 0b1110_0000 == 0b0010_0000 {
                if fields {
                    return Err(Undecodable::LateSizeUpdate);
                }
                // An encoder needs two at most: the smallest size since
                // the last block, then the last (RFC 7541 section 4.2).
                updates += 1;
                if updates > 2 {
                    return Err(Undecodable::SizeUpdates);
                }
                let size = cursor.integer(5)?;
                let limit = self.lowered.take().unwrap_or(self.allowed);
                if size > limit {
                    return Err(Undecodable::SizeAbove { size, limit });
                }
                self.table.resize(size);
                continue;
            }
            if self.lowered.is_some() {
                return Err(Undecodable::SizeUpdateMissing);
            }
            fields = true;
            if first & 0b1000_0000 != 0 {
                let index = cursor.integer(7)?;
                let (name, value) = self.table.field(index)?;
                each(name, value);
                continue;
            }
            let indexing = first & 0b0100_0000 != 0;
            let index = cursor.integer(if indexing { 6 } else { 4 })?;
            self.scratch.clear();
            let name = if index == 0 {
                cursor.string(&mut self.scratch)?
            } else {
                self.table.field(index)?;
                Text::Indexed(index)
            };
            let value = cursor.string(&mut self.scratch)?;
            let name = self.text(block, &name);
            let value = self.text(block, &value);
            each(name, value);
            if indexing {
                let mut field = Vec::with_capacity(name.len() + value.len());
                field.extend_from_slice(name);
                field.extend_from_slice(value);
                let split = name.len();
                self.table.insert(field.into_boxed_slice(), split);
            }
        }
        Ok(())
    }

    /// The bytes it holds allocated: its buffer for Huffman-encoded strings
    /// and its table's list of entries, whether used or not (the list
    /// keeps its room once entries are evicted), and its dynamic table's
    /// size as RFC 7541 section 4.1 counts it.
    pub(crate) fn held(&self) -> (usize, usize) {
        (
            self.scratch.capacity()
                + self.table.entries.capacity() * size_of::<(Box<[u8]>, usize)>(),
            self.table.size,
        )
    }

    /// Its buffer for Huffman-encoded strings held to `kept` bytes, after a
    /// block whose strings were longer.
    pub(crate) fn release(&mut self, kept: usize) {
        self.scratch.clear();
        self.scratch.shrink_to(kept);
    }

    /// The octets `text` names.
    fn text<'a>(&'a self, block: &'a [u8], text: &Text) -> &'a [u8] {
        match text {
            Text::Block(range) => &block[range.clone()],
            Text::Scratch(range) => &self.scratch[range.clone()],
            Text::Indexed(index) => self.table.field(*index).map_or(&[], |(name, _)| name),
        }
    }
}

impl Cursor<'_> {
    /// An integer of a `prefix` of bits (RFC 7541 section 5.1), at most
    /// five octets.
    fn integer(&mut self, prefix: u32) -> Result<usize, Undecodable> {
        let mask = (1_u8 << prefix) - 1;
        let first = self.octet()?;
        let mut value = usize::from(first & mask);
        if value < usize::from(mask) {
            return Ok(value);
        }
        let mut shift = 0;
        for _ in 1..INTEGER_OCTETS {
            let octet = self.octet()?;
            value += usize::from(octet & 0b0111_1111) << shift;
            shift += 7;
            if octet & 0b1000_0000 == 0 {
                return Ok(value);
            }
        }
        Err(Undecodable::Integer)
    }

    /// A string literal (RFC 7541 section 5.2): where in the block it lies,
    /// or, Huffman-encoded, where in `scratch` it was decoded to. Its
    /// length is held to what the block holds before anything is decoded.
    fn string(&mut self, scratch: &mut Vec<u8>) -> Result<Text, Undecodable> {
        let encoded = self
            .block
            .get(self.at)
            .is_some_and(|first| first & 0b1000_0000 != 0);
        let length = self.integer(7)?;
        let start = self.at;
        if length > self.block.len() - start {
            return Err(Undecodable::Truncated);
        }
        self.at += length;
        if !encoded {
            return Ok(Text::Block(start..self.at));
        }
        let from = scratch.len();
        huffman::decode(&self.block[start..self.at], scratch)?;
        Ok(Text::Scratch(from..scratch.len()))
    }

    /// The next octet.
    fn octet(&mut self) -> Result<u8, Undecodable> {
        let octet = *self.block.get(self.at).ok_or(Undecodable::Truncated)?;
        self.at += 1;
        Ok(octet)
    }
}

impl Table {
    /// The field at `index` of the static and the dynamic table, counted as
    /// one (RFC 7541 section 2.3.3): index 1 the static table's first.
    fn field(&self, index: usize) -> Result<(&[u8], &[u8]), Undecodable> {
        if let Some(&field) = index.checked_sub(1).and_then(|at| STATIC.get(at)) {
            return Ok(field);
        }
        index
            .checked_sub(DYNAMIC)
            .and_then(|at| self.entries.get(at))
            .map(|(field, name)| field.split_at(*name))
            .ok_or(Undecodable::Index { index })
    }

    /// An entry put in front, the oldest evicted until it fits; where it
    /// is larger than the table, the table is emptied and nothing put in
    /// (RFC 7541 section 4.4).
    fn insert(&mut self, field: Box<[u8]>, name: usize) {
        let size = 32 + field.len();
        while self.size + size > self.max_size && self.evict() {}
        if self.size + size <= self.max_size {
            self.size += size;
            self.entries.push_front((field, name));
        }
    }

    /// The table held to `size` bytes, the oldest entries evicted (RFC 7541
    /// section 4.3).
    fn resize(&mut self, size: usize) {
        self.max_size = size;
        while self.size > self.max_size && self.evict() {}
    }

    /// The oldest entry evicted: whether there was one.
    fn evict(&mut self) -> bool {
        let Some((field, _)) = self.entries.pop_back() else {
            return false;
        };
        self.size -= 32 + field.len();
        true
    }
}

#[cfg(feature = "harness")]
impl Decoder {
    /// The bytes the dynamic table's entries take, and the most they may.
    pub(super) fn bounds(&self) -> (usize, usize) {
        (self.table.size, self.table.max_size)
    }
}

/// A dynamic table's entry as the tests see it: its name and its value.
#[cfg(test)]
type Entry<'a> = (&'a [u8], &'a [u8]);

#[cfg(test)]
impl Decoder {
    /// The dynamic table's entries, the newest first, and its size.
    pub(super) fn table(&self) -> (Vec<Entry<'_>>, usize) {
        let entries = self
            .table
            .entries
            .iter()
            .map(|(field, name)| field.split_at(*name))
            .collect();
        (entries, self.table.size)
    }

    /// The most the dynamic table may take.
    pub(super) fn max_size(&self) -> usize {
        self.table.max_size
    }
}

#[cfg(test)]
mod tests {
    use super::{Decoder, Undecodable};
    use crate::http2::hpack::huffman;

    /// The fields of `block`, decoded by `decoder`.
    fn fields_of(
        decoder: &mut Decoder,
        block: &[u8],
    ) -> Result<Vec<(String, String)>, Undecodable> {
        let mut fields = Vec::new();
        decoder
            .decode(block, |name, value| {
                fields.push((
                    String::from_utf8_lossy(name).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                ));
            })
            .map(|()| fields)
    }

    /// `text` Huffman-encoded.
    fn huffman_of(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        huffman::encode(text, &mut out);
        out
    }

    /// A field named and valued as `name` and `value`.
    fn field(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    // Ports h2 0.4.21: src/hpack/decoder.rs test_decode_empty
    // Boundary: a block of nothing is no field, and refuses nothing.
    #[test]
    fn an_empty_block_holds_no_field() {
        assert_eq!(fields_of(&mut Decoder::new(0), b""), Ok(Vec::new()));
    }

    // Ports h2 0.4.21: src/hpack/decoder.rs test_decode_string_empty
    // Ports h2 0.4.21: src/hpack/decoder.rs test_decode_continuation_header_with_non_huff_encoded_name
    // Partition of the places a block ends early: before a literal's name,
    // inside an integer, inside a name, before a value, inside a
    // Huffman-encoded value -- h2 waits for more there, but a block is
    // decoded whole here, the codec having joined its CONTINUATION frames.
    #[test]
    fn a_block_that_ends_inside_a_representation_is_refused() {
        let value = huffman_of(b"bar");
        let mut cut = vec![0b0100_0000, 3];
        cut.extend_from_slice(b"foo");
        cut.push(0x80 | 3);
        cut.push(value[0]);
        for block in [
            &[0b0100_0000][..],
            &[0b1111_1111, 0x80],
            &[0b0100_0000, 3, b'f'],
            &[0b0100_0000, 3, b'f', b'o', b'o'],
            &cut,
        ] {
            assert_eq!(
                fields_of(&mut Decoder::new(0), block),
                Err(Undecodable::Truncated),
                "{block:?}"
            );
        }
    }

    // Ports h2 0.4.21: src/hpack/decoder.rs test_decode_indexed_larger_than_table
    // Boundary: a table of no bytes takes no entry, and the field is
    // decoded all the same.
    #[test]
    fn a_field_larger_than_the_table_is_decoded_and_not_kept() {
        let mut decoder = Decoder::new(0);
        let mut block = vec![0b0100_0000, 0x80 | 2];
        block.extend(huffman_of(b"foo"));
        block.push(0x80 | 3);
        block.extend(huffman_of(b"bar"));
        assert_eq!(
            fields_of(&mut decoder, &block),
            Ok(vec![field("foo", "bar")])
        );
        assert_eq!(decoder.table(), (Vec::new(), 0));
    }

    // Boundary of RFC 7541 section 5.1's integers: the largest of five
    // octets taken, a fifth continuation refused.
    #[test]
    fn an_integer_past_five_octets_is_refused() {
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0xff, 0xff, 0xff, 0xff, 0x7f]),
            Err(Undecodable::Index {
                index: 127 + (1 << 28) - 1
            })
        );
        assert_eq!(
            fields_of(&mut decoder, &[0xff, 0xff, 0xff, 0xff, 0xff, 0x00]),
            Err(Undecodable::Integer)
        );
    }

    // Boundary of RFC 7541 section 2.3.3's index space: 0 refused, 61 the
    // static table's last, 62 past an empty dynamic table refused, then
    // held once an entry is in it, and 63 past it again.
    #[test]
    fn an_index_past_the_tables_is_refused() {
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0x80]),
            Err(Undecodable::Index { index: 0 })
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x80 + 61]),
            Ok(vec![field("www-authenticate", "")])
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x80 + 62]),
            Err(Undecodable::Index { index: 62 })
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x40 + 62, 1, b'x']),
            Err(Undecodable::Index { index: 62 })
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x40 | 1, 1, b'x', 0x80 + 62]),
            Ok(vec![field(":authority", "x"), field(":authority", "x")])
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x80 + 63]),
            Err(Undecodable::Index { index: 63 })
        );
    }

    // State transition of RFC 7541 section 4.2's size updates: two at a
    // block's start taken, one after a field line refused, one above the
    // setting refused.
    #[test]
    fn a_size_update_is_taken_only_at_the_start_and_within_the_setting() {
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0x20, 0x3f, 0x45, 0x82]),
            Ok(vec![field(":method", "GET")])
        );
        assert_eq!(decoder.max_size(), 100);
        assert_eq!(
            fields_of(&mut decoder, &[0x82, 0x20]),
            Err(Undecodable::LateSizeUpdate)
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x3f, 0xe2, 0x1f]),
            Err(Undecodable::SizeAbove {
                size: 4097,
                limit: 4096
            })
        );
    }

    // Decision table of RFC 7541 section 4.2's count of size updates at a
    // block's start (archreview-r152 R152-6): an encoder signals two at
    // most, the smallest size since the last block and then the last.
    // Rows: two, the smaller then the final, taken and the table at the
    // final size; three refused, whatever their sizes; one, and none,
    // taken. Oracle: specification. h2 0.4.21 refuses a size update only
    // after a field line (its `src/hpack/decoder.rs`:187-249) and
    // libnghttp2 1.64.0 took 8,000 at a block's start (archreview-r146
    // Q2-4): both take the third.
    #[test]
    fn a_third_size_update_at_a_block_s_start_is_refused() {
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0x20, 0x3f, 0xe1, 0x1f, 0x82]),
            Ok(vec![field(":method", "GET")])
        );
        assert_eq!(decoder.max_size(), 4096);
        assert_eq!(decoder.table().1, 0);
        for three in [
            &[0x20, 0x20, 0x20, 0x82][..],
            &[0x20, 0x3f, 0xe1, 0x1f, 0x3f, 0x45],
        ] {
            assert_eq!(
                fields_of(&mut Decoder::new(4096), three),
                Err(Undecodable::SizeUpdates),
                "{three:?}"
            );
        }
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0x3f, 0x45, 0x82]),
            Ok(vec![field(":method", "GET")])
        );
        assert_eq!(decoder.max_size(), 100);
        assert_eq!(
            fields_of(&mut decoder, &[0x82]),
            Ok(vec![field(":method", "GET")])
        );
        // Each block counts its own.
        assert_eq!(
            fields_of(&mut decoder, &[0x20, 0x20, 0x82]),
            Ok(vec![field(":method", "GET")])
        );
    }

    // Boundary: the buffer for Huffman-encoded strings grows to a long
    // value's length and is held to what it is given back to.
    #[test]
    fn the_strings_buffer_is_given_back_after_a_long_block() {
        let mut decoder = Decoder::new(4096);
        let long = huffman_of(&[b'a'; 10_000]);
        let mut block = vec![0x00, 1, b'x', 0xff];
        let mut length = Vec::new();
        let mut rest = long.len() - 127;
        while rest >= 128 {
            length.push(u8::try_from(rest % 128).expect("seven bits") | 0x80);
            rest /= 128;
        }
        length.push(u8::try_from(rest).expect("seven bits"));
        block.extend(length);
        block.extend(&long);
        assert_eq!(
            fields_of(&mut decoder, &block).map(|fields| fields[0].1.len()),
            Ok(10_000)
        );
        assert!(decoder.held().0 >= 10_000);
        decoder.release(4096);
        assert!(decoder.held().0 <= 4096);
        assert_eq!(decoder.held().1, 0);
    }

    // State transition of a lowered setting (RFC 7541 section 4.2): the
    // next block without an update refused, one above the lowest refused,
    // one at the lowest taken and a second up to the largest after it;
    // a raised setting asks nothing; an empty block leaves the update owed.
    #[test]
    fn a_lowered_setting_asks_a_size_update_first() {
        let mut decoder = Decoder::new(4096);
        decoder.resize(100);
        assert_eq!(fields_of(&mut decoder, &[]), Ok(Vec::new()));
        assert_eq!(
            fields_of(&mut decoder, &[0x82]),
            Err(Undecodable::SizeUpdateMissing)
        );

        let mut decoder = Decoder::new(4096);
        decoder.resize(100);
        decoder.resize(2000);
        assert_eq!(
            fields_of(&mut decoder, &[0x3f, 0x46]),
            Err(Undecodable::SizeAbove {
                size: 101,
                limit: 100
            })
        );

        let mut decoder = Decoder::new(4096);
        decoder.resize(100);
        decoder.resize(2000);
        assert_eq!(
            fields_of(&mut decoder, &[0x3f, 0x45, 0x3f, 0xb1, 0x0f, 0x82]),
            Ok(vec![field(":method", "GET")])
        );
        assert_eq!(decoder.max_size(), 2000);
        decoder.resize(3000);
        assert_eq!(
            fields_of(&mut decoder, &[0x82]),
            Ok(vec![field(":method", "GET")])
        );
        assert_eq!(decoder.max_size(), 2000);
    }

    // State transition of the dynamic table (RFC 7541 sections 4.3 and
    // 4.4): an entry that evicts the entry its name is taken from keeps
    // the name; one larger than the table empties it; a size update to
    // nothing empties it too.
    #[test]
    fn an_entry_keeps_the_name_of_the_entry_it_evicts() {
        let mut decoder = Decoder::new(80);
        let mut first = vec![0x40, 9];
        first.extend_from_slice(b"x-long-nm");
        first.extend_from_slice(&[10]);
        first.extend_from_slice(b"0123456789");
        assert_eq!(
            fields_of(&mut decoder, &first),
            Ok(vec![field("x-long-nm", "0123456789")])
        );
        let mut second = vec![0x40 + 62, 20];
        second.extend_from_slice(b"01234567890123456789");
        assert_eq!(
            fields_of(&mut decoder, &second),
            Ok(vec![field("x-long-nm", "01234567890123456789")])
        );
        assert_eq!(
            decoder.table(),
            (vec![(&b"x-long-nm"[..], &b"01234567890123456789"[..])], 61)
        );
        let mut large = vec![0x40 + 62, 60];
        large.extend_from_slice(&[b'v'; 60]);
        assert_eq!(
            fields_of(&mut decoder, &large).map(|fields| fields.len()),
            Ok(1)
        );
        assert_eq!(decoder.table(), (Vec::new(), 0));
        assert_eq!(
            fields_of(&mut decoder, &[0x41, 1, b'a']),
            Ok(vec![field(":authority", "a")])
        );
        assert_eq!(fields_of(&mut decoder, &[0x20]), Ok(Vec::new()));
        assert_eq!(decoder.table(), (Vec::new(), 0));
    }

    // Partition of the literal representations (RFC 7541 section 6.2):
    // without indexing and never indexed, with a literal name and an
    // indexed one, plain and Huffman-encoded -- none inserted.
    #[test]
    fn literals_not_indexed_leave_the_table_alone() {
        let mut decoder = Decoder::new(4096);
        let mut block = vec![0x00, 0x80 | 2];
        block.extend(huffman_of(b"ab"));
        block.extend_from_slice(&[1, b'c', 0x10, 1, b'd', 0x80 | 1]);
        block.extend(huffman_of(b"e"));
        block.extend_from_slice(&[0x1f, 23 - 15, 1, b'f']);
        assert_eq!(
            fields_of(&mut decoder, &block),
            Ok(vec![
                field("ab", "c"),
                field("d", "e"),
                field("authorization", "f")
            ])
        );
        assert_eq!(decoder.table(), (Vec::new(), 0));
    }

    // Partition: a Huffman-encoded string with bad padding refused in a
    // name and in a value.
    #[test]
    fn a_bad_huffman_string_refuses_the_block() {
        let mut decoder = Decoder::new(4096);
        assert_eq!(
            fields_of(&mut decoder, &[0x00, 0x81, 0xff, 0x00]),
            Err(Undecodable::Huffman)
        );
        assert_eq!(
            fields_of(&mut decoder, &[0x04, 0x81, 0x00]),
            Err(Undecodable::Huffman)
        );
    }
}

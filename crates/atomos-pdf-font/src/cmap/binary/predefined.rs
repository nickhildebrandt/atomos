// SPDX-License-Identifier: Apache-2.0
//
// From hayro-cmap's `bcmap/embedded.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the set held as an `Option`, so that data that does not
// decode is no panic, and its entries checked against the predefined names
// by a test, are atomos's own.

//! The compiled-in set of predefined `CMap`s: Adobe's `cmap-resources`
//! (BSD-3-Clause, Adobe 1990-2023; `data/cmaps/LICENSE`), each `CMap` in
//! hayro's binary form, all of them in one Brotli stream
//! (`data/cmaps/cmaps.brotli`, made by `LaurenzV/cmap-resources` on its
//! branch `hayro`).
//!
//! The stream decodes to the two Huffman tables every entry shares -- four
//! bytes of their length, then the tables -- followed by the entries, each
//! a binary `CMap` whose header gives its own length, in the order of the
//! predefined names ([`CMapName::PREDEFINED`](crate::cmap::CMapName::PREDEFINED)).
//! It is decoded once a process, when a predefined `CMap` is first asked
//! for, by the Brotli decoder the `BrotliDecode` filter takes (decision 0254
//! section 5); it is the crate's own data, so no document's budget pays:
//! the decoder's cells are taken by [`Cells`], which counts none. The
//! decoder is built without its standard library support (decision 0254 as
//! amended 2026-12-29), so it is driven here a piece of output at a time.

use std::ops::Range;
use std::sync::LazyLock;

use brotli_decompressor::{
    Allocator, BrotliDecompressStream, BrotliResult, BrotliState, SliceWrapper, SliceWrapperMut,
};

use crate::cmap::binary::file_length;
use crate::cmap::binary::huffman::{self, HuffmanTable};
use crate::cmap::binary::reader::Reader;

/// The set, Brotli-compressed.
const COMPRESSED: &[u8] = include_bytes!("../../../data/cmaps/cmaps.brotli");

/// The piece of output the decoder is handed at a time.
const PIECE: usize = 1 << 16;

/// The set, decoded when it is first asked for; none where the data does
/// not decode, which a test holds never to be the case.
static SET: LazyLock<Option<Set>> = LazyLock::new(Set::decode);

/// The set, decoded: its bytes, the shared tables and where each entry is.
#[derive(Debug)]
pub(super) struct Set {
    data: Vec<u8>,
    gaps: HuffmanTable,
    lengths: HuffmanTable,
    entries: Vec<Range<usize>>,
}

impl Set {
    /// The set, decoded once a process.
    pub(super) fn get() -> Option<&'static Self> {
        SET.as_ref()
    }

    /// The binary `CMap` at `index` in the order of the predefined names.
    pub(super) fn entry(&self, index: usize) -> Option<&[u8]> {
        self.data.get(self.entries.get(index)?.clone())
    }

    /// The table of gaps between consecutive codes.
    pub(super) fn gaps(&self) -> &HuffmanTable {
        &self.gaps
    }

    /// The table of the lengths of ranges.
    pub(super) fn lengths(&self) -> &HuffmanTable {
        &self.lengths
    }

    /// The set decoded from [`COMPRESSED`].
    fn decode() -> Option<Self> {
        let data = decompressed(COMPRESSED)?;
        let (gaps, lengths, entries) = {
            let mut reader = Reader::new(&data);
            let tables_length = usize::try_from(reader.read_u32()?).ok()?;
            let (gaps, lengths) = huffman::decode_tables(reader.read_bytes(tables_length)?)?;
            let mut entries = Vec::new();
            while !reader.at_end() {
                let start = reader.position();
                let length = file_length(data.get(start..)?)?;
                reader.read_bytes(length)?;
                entries.push(start..start.checked_add(length)?);
            }
            (gaps, lengths, entries)
        };
        Some(Self {
            data,
            gaps,
            lengths,
            entries,
        })
    }
}

/// What the Brotli stream `compressed` decodes to; none where it is no
/// whole stream of RFC 7932 -- damaged, cut short, or of the large window,
/// which the strict decoder refuses.
fn decompressed(compressed: &[u8]) -> Option<Vec<u8>> {
    let mut state = BrotliState::new_strict(Cells, Cells, Cells);
    let mut data = Vec::new();
    let mut piece = vec![0; PIECE];
    let mut available_in = compressed.len();
    let mut input_offset = 0;
    let mut total_out = 0;
    loop {
        let mut available_out = piece.len();
        let mut written = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            compressed,
            &mut available_out,
            &mut written,
            &mut piece,
            &mut total_out,
            &mut state,
        );
        data.extend_from_slice(piece.get(..written)?);
        match result {
            BrotliResult::ResultSuccess => return Some(data),
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => return None,
        }
    }
}

/// The allocator of the decoder's cells for the crate's own data: each
/// cell a boxed slice of its own, given back when it is dropped.
#[derive(Debug, Clone, Copy, Default)]
struct Cells;

/// One cell of [`Cells`].
#[derive(Debug, Default)]
struct Cell<T>(Box<[T]>);

impl<T> SliceWrapper<T> for Cell<T> {
    fn slice(&self) -> &[T] {
        &self.0
    }
}

impl<T> SliceWrapperMut<T> for Cell<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Clone + Default> Allocator<T> for Cells {
    type AllocatedMemory = Cell<T>;

    fn alloc_cell(&mut self, length: usize) -> Cell<T> {
        Cell(vec![T::default(); length].into_boxed_slice())
    }

    fn free_cell(&mut self, _cell: Cell<T>) {}
}

#[cfg(test)]
mod tests {
    use crate::cmap::CMapName;
    use crate::cmap::binary::predefined::{COMPRESSED, PIECE, Set, decompressed};

    /// Verifies: REQ-PDF-36. Technique: equivalence
    /// partitioning (the one compiled-in set). Oracle: specification (one
    /// entry for each predefined name, each a binary `CMap` of its own
    /// length).
    #[test]
    fn the_compiled_in_set_decodes_whole_with_an_entry_for_every_predefined_name() {
        let set = Set::get().expect("the compiled-in set decodes");
        let count = CMapName::PREDEFINED.len();
        for index in 0..count {
            let entry = set.entry(index).expect("every entry is within the data");
            assert!(
                entry.starts_with(b"bcmap\x01"),
                "entry {index} is a binary CMap"
            );
        }
        assert_eq!(set.entry(count), None, "there are no more entries");
    }

    /// Verifies: REQ-PDF-36. Technique: boundary (a stream whose output
    /// spans more than one piece; one cut short; no bytes; the stream of
    /// one empty last meta-block). Oracle: specification -- RFC 7932: a
    /// whole stream decodes whole whatever the pieces, and one cut short,
    /// or none, decodes to nothing.
    #[test]
    fn a_stream_decodes_whole_across_pieces_and_nothing_else_decodes() {
        let data = decompressed(COMPRESSED).expect("the compiled-in set decodes");
        assert!(data.len() > 2 * PIECE, "{}", data.len());
        assert_eq!(decompressed(&COMPRESSED[..COMPRESSED.len() / 2]), None);
        assert_eq!(decompressed(&[]), None);
        // The one-byte stream of an empty meta-block that is the last: 6.
        assert_eq!(decompressed(&[6]), Some(Vec::new()));
    }
}

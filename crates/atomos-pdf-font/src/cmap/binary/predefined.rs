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
//! for, by `atomos-archive-decoder`'s Brotli, the decoder the
//! `BrotliDecode` filter takes too (decision 0254 section 5); it is the
//! crate's own data, so no document's budget pays.

use std::ops::Range;
use std::sync::LazyLock;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Brotli;

use crate::cmap::binary::file_length;
use crate::cmap::binary::huffman::{self, HuffmanTable};
use crate::cmap::binary::reader::Reader;

/// The set, Brotli-compressed.
const COMPRESSED: &[u8] = include_bytes!("../../../data/cmaps/cmaps.brotli");

/// The most the set may decode to: 1 MiB. The set of `cmap-resources`
/// compiled in decodes to 467,235 bytes; the bound holds it twice over, and
/// the test that decodes the set holds a newer set to it.
const DECODED_BOUND: u64 = 1 << 20;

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
        let bounds = Bounds {
            expanded_bytes: DECODED_BOUND,
            memory_bytes: PRESET_MEMORY,
        };
        let data = decode(Brotli::default(), COMPRESSED, bounds).ok()?;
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

#[cfg(test)]
mod tests {
    use crate::cmap::CMapName;
    use crate::cmap::binary::predefined::Set;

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
}

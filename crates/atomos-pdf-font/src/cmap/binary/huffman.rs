// SPDX-License-Identifier: Apache-2.0
//
// From hayro-cmap's `bcmap/huffman.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the checked sums of a table's counts are atomos's own.

//! The two canonical Huffman tables of the binary `CMap` form: one for the
//! gaps between the codes of consecutive entries, one for the lengths of
//! ranges. A table is given by how many codes there are of each length,
//! shortest first, and its symbols in the order of their codes (the
//! canonical code of RFC 1951 section 3.2.2, read most significant bit
//! first).

use crate::cmap::binary::reader::Reader;

/// A canonical Huffman table.
#[derive(Debug)]
pub(super) struct HuffmanTable {
    counts: Vec<u16>,
    symbols: Vec<u32>,
}

impl HuffmanTable {
    /// The symbol of the next code `reader` holds; none where the bits end
    /// first or the code is none of the table's.
    pub(super) fn decode(&self, reader: &mut Reader<'_>) -> Option<u32> {
        let mut code = 0_u32;
        let mut first = 0_u32;
        let mut index = 0_usize;
        for &count in &self.counts {
            code |= u32::from(reader.read_bit()?);
            let count = u32::from(count);
            if let Some(offset) = code.checked_sub(first)
                && offset < count
            {
                return self
                    .symbols
                    .get(index.checked_add(usize::try_from(offset).ok()?)?)
                    .copied();
            }
            index = index.checked_add(usize::try_from(count).ok()?)?;
            first = first.checked_add(count)?.checked_mul(2)?;
            code = code.checked_mul(2)?;
        }
        None
    }
}

/// The table of gaps, whose symbols are four bytes, and the table of
/// range lengths, whose symbols are one, as `data` holds them in turn.
pub(super) fn decode_tables(data: &[u8]) -> Option<(HuffmanTable, HuffmanTable)> {
    let mut reader = Reader::new(data);
    #[expect(
        clippy::redundant_closure_for_method_calls,
        reason = "the method's lifetime is early-bound, so it is no function of every reader"
    )]
    let gaps = decode_table(&mut reader, |reader| reader.read_u32())?;
    let lengths = decode_table(&mut reader, |reader| reader.read_u8().map(u32::from))?;
    Some((gaps, lengths))
}

/// One table: the number of its symbols, its longest code's length, the
/// count of codes of each length, then the symbols, each read by
/// `read_symbol`.
fn decode_table(
    reader: &mut Reader<'_>,
    read_symbol: fn(&mut Reader<'_>) -> Option<u32>,
) -> Option<HuffmanTable> {
    let symbol_count = reader.read_u16()?;
    let longest = reader.read_u8()?;
    if symbol_count == 0 {
        return Some(HuffmanTable {
            counts: Vec::new(),
            symbols: Vec::new(),
        });
    }
    let counts = (0..longest)
        .map(|_| reader.read_u16())
        .collect::<Option<Vec<u16>>>()?;
    let total = counts
        .iter()
        .map(|count| usize::from(*count))
        .sum::<usize>();
    let symbols = (0..total)
        .map(|_| read_symbol(reader))
        .collect::<Option<Vec<u32>>>()?;
    Some(HuffmanTable { counts, symbols })
}

#[cfg(test)]
mod tests {
    use crate::cmap::binary::huffman::decode_tables;
    use crate::cmap::binary::reader::Reader;

    /// Verifies: REQ-PDF-36. Technique: equivalence
    /// partitioning (a code of each length a table holds, a code it does
    /// not hold, bits that end inside a code). Oracle: specification (the
    /// canonical code, RFC 1951 section 3.2.2: of lengths 1, 2 and 2 the
    /// codes are 0, 10 and 11).
    #[test]
    fn a_canonical_table_decodes_each_of_its_codes_and_refuses_others() {
        // Gaps: three symbols, codes of at most two bits -- one of length
        // 1 (symbol 7), two of length 2 (symbols 9 and 11). Lengths: an
        // empty table.
        let data = [
            0, 3, 2, 0, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 9, 0, 0, 0, 11, 0, 0, 0,
        ];
        let (gaps, lengths) = decode_tables(&data).expect("the tables are well formed");
        let bits = [0b0101_1000];
        let mut reader = Reader::new(&bits);
        assert_eq!(gaps.decode(&mut reader), Some(7));
        assert_eq!(gaps.decode(&mut reader), Some(9));
        assert_eq!(gaps.decode(&mut reader), Some(11));
        assert_eq!(gaps.decode(&mut reader), Some(7));
        assert_eq!(lengths.decode(&mut Reader::new(&[0xFF])), None);
        assert_eq!(gaps.decode(&mut Reader::new(&[])), None);
    }

    /// Verifies: REQ-PDF-36. Technique: boundary value
    /// analysis (tables cut inside their counts and inside their symbols).
    /// Oracle: specification (a table is whole or none).
    #[test]
    fn a_table_cut_short_is_none() {
        assert!(decode_tables(&[0, 3, 2, 0]).is_none());
        assert!(decode_tables(&[0, 3, 2, 0, 1, 0, 2, 0, 0, 0, 7]).is_none());
        assert!(decode_tables(&[]).is_none());
    }
}

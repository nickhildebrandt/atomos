// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `huffman_table.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the tables read from a stream held to the budget, the
// fuel of building one and the code base's names are atomos's own.

//! The Huffman tables of T.88 Annex B: the fifteen standard tables of
//! section B.5, generated (`huffman_tables_generated.rs`), and the tables a
//! stream defines in its table segments (section B.2), each built into a
//! binary tree of its codes by the assignment of section B.3.

use std::borrow::Cow;
use std::num::NonZeroU32;

use atomos_budget::{HeldVec, Reservation};

use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::segment_reader::SegmentReader;

include!("huffman_tables_generated.rs");

/// A Huffman table as the tree of its codes, its root the first node.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HuffmanTable(Cow<'static, [HuffmanNode]>);

/// A table built from a stream's lines, with the reservation that holds
/// its nodes.
#[derive(Debug)]
pub(crate) struct HeldTable {
    table: HuffmanTable,
    /// Held for as long as the table lives, and given back with it.
    _reservation: Option<Reservation>,
}

impl HeldTable {
    /// The table.
    pub(crate) fn table(&self) -> &HuffmanTable {
        &self.table
    }
}

impl HuffmanTable {
    /// The table of `lines`, its codes assigned as section B.3 assigns
    /// them: by prefix length, then in the order of the lines. Spends the
    /// work of the assignment, and reserves each node before it is added.
    ///
    /// # Errors
    ///
    /// [`Error::HuffmanCode`] when the codes overflow their lengths,
    /// [`Error::Stopped`] when the budget refuses.
    pub(crate) fn build(lines: &[TableLine], budget: &Fuel<'_>) -> Result<HeldTable, Error> {
        let max_prefix_length = lines
            .iter()
            .map(|line| line.prefix_length)
            .max()
            .unwrap_or(0);
        budget.charge(
            u64::try_from(lines.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::from(max_prefix_length))
                .saturating_add(fuel::STEP),
        )?;

        // The tree as it grows: each node's children and, for a leaf, its
        // line; the root first.
        let mut tree = Tree {
            children: HeldVec::new(budget),
            leaves: HeldVec::new(budget),
        };
        tree.add()?;

        // Prefix lengths go up to 255, so codes are bit vectors; none once
        // a code overflows its length.
        let mut current_code = Some(Vec::with_capacity(usize::from(max_prefix_length)));

        for current_length in 1..=max_prefix_length {
            if let Some(code) = &mut current_code {
                code.push(false);
            }

            for line in lines {
                if line.prefix_length == current_length {
                    let code = current_code.as_mut().ok_or(Error::HuffmanCode)?;
                    tree.insert(code, line)?;

                    match code.iter().rposition(|&bit| !bit) {
                        Some(index) => {
                            code.truncate(index);
                            code.push(true);
                            code.resize(usize::from(current_length), false);
                        }
                        None => current_code = None,
                    }
                }
            }
        }

        let mut nodes = HeldVec::filled(
            budget,
            tree.children.len(),
            HuffmanNode::Intermediate([None; 2]),
        )?;
        let built = tree.children.iter().zip(tree.leaves.iter());
        for (node, (&children, &leaf)) in nodes.iter_mut().zip(built) {
            *node = match leaf {
                Some(leaf) => HuffmanNode::Leaf(leaf),
                None => HuffmanNode::Intermediate(children),
            };
        }
        drop(tree);

        let (nodes, reservation) = nodes.into_parts();
        Ok(HeldTable {
            table: Self(Cow::Owned(nodes)),
            _reservation: reservation,
        })
    }

    /// The table a table segment defines (section B.2), built.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the segment ends in its header,
    /// [`Error::HuffmanCode`] when its lines are broken, and what
    /// [`Self::build`] refuses.
    pub(crate) fn read_custom(
        reader: &mut SegmentReader<'_>,
        budget: &Fuel<'_>,
    ) -> Result<HeldTable, Error> {
        let flags = reader.read_byte().ok_or(Error::Truncated)?;

        let has_out_of_band = (flags & 1) != 0;
        let prefix_length_bits = ((flags >> 1) & 7) + 1;
        let range_length_bits = ((flags >> 4) & 7) + 1;

        let minimum_value = reader.read_i32().ok_or(Error::Truncated)?;
        let maximum_value = reader.read_i32().ok_or(Error::Truncated)?;

        let mut lines = HeldVec::new(budget);
        let mut current_range_low = minimum_value;

        while current_range_low < maximum_value {
            let prefix_length = read_field(reader, prefix_length_bits)?;
            let range_length = read_field(reader, range_length_bits)?;

            lines.push(TableLine::new(
                current_range_low,
                prefix_length,
                range_length,
            ))?;

            let range_size = 1_i64
                .checked_shl(u32::from(range_length))
                .ok_or(Error::HuffmanCode)?;
            current_range_low = i64::from(current_range_low)
                .checked_add(range_size)
                .and_then(|next| i32::try_from(next).ok())
                .ok_or(Error::HuffmanCode)?;
        }

        lines.push(TableLine::lower(
            i64::from(minimum_value) - 1,
            read_field(reader, prefix_length_bits)?,
        ))?;
        lines.push(TableLine::new(
            maximum_value,
            read_field(reader, prefix_length_bits)?,
            32,
        ))?;

        if has_out_of_band {
            lines.push(TableLine::out_of_band(read_field(
                reader,
                prefix_length_bits,
            )?))?;
        }

        Self::build(&lines, budget)
    }

    /// The next value (section B.4); none for OOB.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the data ends in a code,
    /// [`Error::HuffmanCode`] when it holds no code of the table or a
    /// value past `i32`.
    pub(crate) fn decode(&self, reader: &mut SegmentReader<'_>) -> Result<Option<i32>, Error> {
        let mut index = 0_usize;

        loop {
            match self.0.get(index).ok_or(Error::HuffmanCode)? {
                HuffmanNode::Intermediate(children) => {
                    let bit = reader.read_bit().ok_or(Error::Truncated)?;
                    let child = children[usize::from(bit != 0)].ok_or(Error::HuffmanCode)?;
                    index = child.get() as usize;
                }
                HuffmanNode::Leaf(leaf) => {
                    if leaf.is_out_of_band {
                        return Ok(None);
                    }

                    let range_offset = i64::from(
                        reader
                            .read_bits(leaf.range_length)
                            .ok_or(Error::HuffmanCode)?,
                    );

                    let value = if leaf.is_lower {
                        leaf.range_low - range_offset
                    } else {
                        leaf.range_low + range_offset
                    };

                    return i32::try_from(value)
                        .map(Some)
                        .map_err(|_| Error::HuffmanCode);
                }
            }
        }
    }

    /// The next value, which must not be OOB.
    ///
    /// # Errors
    ///
    /// What [`Self::decode`] refuses, and [`Error::OutOfBand`] for OOB.
    pub(crate) fn decode_no_out_of_band(
        &self,
        reader: &mut SegmentReader<'_>,
    ) -> Result<i32, Error> {
        self.decode(reader)?.ok_or(Error::OutOfBand)
    }
}

/// A field of up to 8 bits of a table segment.
fn read_field(reader: &mut SegmentReader<'_>, bits: u8) -> Result<u8, Error> {
    reader
        .read_bits(bits)
        .and_then(|value| u8::try_from(value).ok())
        .ok_or(Error::HuffmanCode)
}

/// The tables a region's flags select, field by field, a custom table
/// taken in the order the region refers to them.
#[derive(Debug)]
pub(crate) struct TableSelection<'a> {
    flags: u16,
    custom_tables: std::slice::Iter<'a, &'a HuffmanTable>,
}

impl<'a> TableSelection<'a> {
    /// The selection of `flags`, its custom tables `custom_tables`.
    pub(crate) fn new(flags: u16, custom_tables: &'a [&'a HuffmanTable]) -> Self {
        Self {
            flags,
            custom_tables: custom_tables.iter(),
        }
    }

    /// The table the field of `bits` bits at `shift` selects: a standard
    /// table by its index, the next custom table by the field's largest
    /// value.
    ///
    /// # Errors
    ///
    /// [`Error::MissingHuffmanTables`] when no custom table is left,
    /// [`Error::HuffmanSelection`] when no standard table has the index.
    pub(crate) fn select(
        &mut self,
        shift: u32,
        bits: u32,
        standard_tables: &[&'static HuffmanTable],
    ) -> Result<&'a HuffmanTable, Error> {
        let custom = (1 << bits) - 1;
        let value = (self.flags >> shift) & custom;

        if value == custom {
            self.custom_tables
                .next()
                .copied()
                .ok_or(Error::MissingHuffmanTables)
        } else {
            standard_tables
                .get(usize::from(value))
                .copied()
                .ok_or(Error::HuffmanSelection)
        }
    }
}

/// A line of a table (section B.2): a range of values, the length of
/// its prefix code and the bits of the offset within the range.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TableLine {
    range_low: i64,
    prefix_length: u8,
    range_length: u8,
    is_lower: bool,
    is_out_of_band: bool,
}

impl TableLine {
    /// The range from `range_low` of `2^range_length` values.
    pub(crate) fn new(range_low: i32, prefix_length: u8, range_length: u8) -> Self {
        Self {
            range_low: i64::from(range_low),
            prefix_length,
            range_length,
            is_lower: false,
            is_out_of_band: false,
        }
    }

    /// The lower range line: every value up to `range_high`, the offset
    /// in 32 bits.
    fn lower(range_high: i64, prefix_length: u8) -> Self {
        Self {
            range_low: range_high,
            prefix_length,
            range_length: 32,
            is_lower: true,
            is_out_of_band: false,
        }
    }

    /// The line of OOB.
    fn out_of_band(prefix_length: u8) -> Self {
        Self {
            range_low: 0,
            prefix_length,
            range_length: 0,
            is_lower: false,
            is_out_of_band: true,
        }
    }
}

/// A node of a table's tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HuffmanNode {
    /// The nodes that follow a 0 and a 1.
    Intermediate([Option<NonZeroU32>; 2]),
    /// The end of a code.
    Leaf(LeafData),
}

/// What a code's line gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeafData {
    range_low: i64,
    range_length: u8,
    is_lower: bool,
    is_out_of_band: bool,
}

/// A table's tree while it is built: the children of each node and the
/// leaf it is, if it is one, node by node, both lists the same length.
#[derive(Debug)]
struct Tree {
    children: HeldVec<[Option<NonZeroU32>; 2]>,
    leaves: HeldVec<Option<LeafData>>,
}

impl Tree {
    /// Adds a node of no child, and returns its index.
    fn add(&mut self) -> Result<usize, Error> {
        let index = self.leaves.len();
        self.children.push([None; 2])?;
        self.leaves.push(None)?;
        Ok(index)
    }

    /// Adds the path of `code`, `line`'s leaf at its end.
    fn insert(&mut self, code: &[bool], line: &TableLine) -> Result<(), Error> {
        // `index` is the root or a node added or followed below, so both
        // lists hold it. Codes are assigned in increasing order and length
        // (section B.3), so no code passes through another's leaf.
        let mut index = 0;

        for &bit in code {
            index = if let Some(child) = self.children[index][usize::from(bit)] {
                child.get() as usize
            } else {
                let child = self.add()?;
                // The root is node 0, so a new node is never 0.
                self.children[index][usize::from(bit)] =
                    u32::try_from(child).ok().and_then(NonZeroU32::new);
                child
            };
        }

        self.leaves[index] = Some(LeafData {
            range_low: line.range_low,
            range_length: line.range_length,
            is_lower: line.is_lower,
            is_out_of_band: line.is_out_of_band,
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource, Stop};

    use super::{
        HuffmanNode, HuffmanTable, LeafData, TABLE_A, TABLE_B, TABLE_C, TABLE_D, TABLE_E, TABLE_F,
        TABLE_G, TABLE_H, TABLE_I, TABLE_J, TABLE_K, TABLE_L, TABLE_M, TABLE_N, TABLE_O, TableLine,
        TableSelection,
    };
    use crate::error::Error;
    use crate::fuel::Fuel;
    use crate::segment_reader::SegmentReader;

    /// The codes of `table`'s leaves, in the order of their bits, 0
    /// before 1: what the tree decodes, whatever order its nodes are in.
    fn codes(table: &HuffmanTable) -> Vec<(Vec<u8>, LeafData)> {
        let mut codes = Vec::new();
        let mut pending = vec![(0_usize, Vec::new())];
        while let Some((index, code)) = pending.pop() {
            match table.0[index] {
                HuffmanNode::Intermediate(children) => {
                    let present = [0_u8, 1]
                        .into_iter()
                        .zip(children)
                        .filter_map(|(bit, child)| Some((bit, child?)));
                    for (bit, child) in present.rev() {
                        let mut longer = code.clone();
                        longer.push(bit);
                        pending.push((child.get() as usize, longer));
                    }
                }
                HuffmanNode::Leaf(leaf) => codes.push((code, leaf)),
            }
        }
        codes
    }

    /// A line of a standard table: range, prefix length, range length.
    fn line(range_low: i32, prefix_length: u8, range_length: u8) -> TableLine {
        TableLine::new(range_low, prefix_length, range_length)
    }

    /// The lower range line of a standard table, up to `range_high`.
    fn lower(range_high: i64, prefix_length: u8) -> TableLine {
        TableLine::lower(range_high, prefix_length)
    }

    /// The OOB line of a standard table.
    fn out_of_band(prefix_length: u8) -> TableLine {
        TableLine::out_of_band(prefix_length)
    }

    /// Tables B.1 to B.15 of T.88 Annex B.5, line by line, as the
    /// specification prints them (upper range lines have 32 bits).
    #[rustfmt::skip]
    #[expect(clippy::too_many_lines, reason = "the fifteen tables of Annex B.5, written out")]
    fn annex_b() -> Vec<(&'static HuffmanTable, Vec<TableLine>)> {
        vec![
            (&TABLE_A, vec![line(0, 1, 4), line(16, 2, 8), line(272, 3, 16), line(65_808, 3, 32)]),
            (
                &TABLE_B,
                vec![
                    line(0, 1, 0), line(1, 2, 0), line(2, 3, 0), line(3, 4, 3), line(11, 5, 6),
                    line(75, 6, 32), out_of_band(6),
                ],
            ),
            (
                &TABLE_C,
                vec![
                    line(-256, 8, 8), line(0, 1, 0), line(1, 2, 0), line(2, 3, 0), line(3, 4, 3),
                    line(11, 5, 6), lower(-257, 8), line(75, 7, 32), out_of_band(6),
                ],
            ),
            (
                &TABLE_D,
                vec![
                    line(1, 1, 0), line(2, 2, 0), line(3, 3, 0), line(4, 4, 3), line(12, 5, 6),
                    line(76, 5, 32),
                ],
            ),
            (
                &TABLE_E,
                vec![
                    line(-255, 7, 8), line(1, 1, 0), line(2, 2, 0), line(3, 3, 0), line(4, 4, 3),
                    line(12, 5, 6), lower(-256, 7), line(76, 6, 32),
                ],
            ),
            (
                &TABLE_F,
                vec![
                    line(-2048, 5, 10), line(-1024, 4, 9), line(-512, 4, 8), line(-256, 4, 7),
                    line(-128, 5, 6), line(-64, 5, 5), line(-32, 4, 5), line(0, 2, 7),
                    line(128, 3, 7), line(256, 3, 8), line(512, 4, 9), line(1024, 4, 10),
                    lower(-2049, 6), line(2048, 6, 32),
                ],
            ),
            (
                &TABLE_G,
                vec![
                    line(-1024, 4, 9), line(-512, 3, 8), line(-256, 4, 7), line(-128, 5, 6),
                    line(-64, 5, 5), line(-32, 4, 5), line(0, 4, 5), line(32, 5, 5),
                    line(64, 5, 6), line(128, 4, 7), line(256, 3, 8), line(512, 3, 9),
                    line(1024, 3, 10), lower(-1025, 5), line(2048, 5, 32),
                ],
            ),
            (
                &TABLE_H,
                vec![
                    line(-15, 8, 3), line(-7, 9, 1), line(-5, 8, 1), line(-3, 9, 0),
                    line(-2, 7, 0), line(-1, 4, 0), line(0, 2, 1), line(2, 5, 0), line(3, 6, 0),
                    line(4, 3, 4), line(20, 6, 1), line(22, 4, 4), line(38, 4, 5),
                    line(70, 5, 6), line(134, 5, 7), line(262, 6, 7), line(390, 7, 8),
                    line(646, 6, 10), lower(-16, 9), line(1670, 9, 32), out_of_band(2),
                ],
            ),
            (
                &TABLE_I,
                vec![
                    line(-31, 8, 4), line(-15, 9, 2), line(-11, 8, 2), line(-7, 9, 1),
                    line(-5, 7, 1), line(-3, 4, 1), line(-1, 3, 1), line(1, 3, 1), line(3, 5, 1),
                    line(5, 6, 1), line(7, 3, 5), line(39, 6, 2), line(43, 4, 5), line(75, 4, 6),
                    line(139, 5, 7), line(267, 5, 8), line(523, 6, 8), line(779, 7, 9),
                    line(1291, 6, 11), lower(-32, 9), line(3339, 9, 32), out_of_band(2),
                ],
            ),
            (
                &TABLE_J,
                vec![
                    line(-21, 7, 4), line(-5, 8, 0), line(-4, 7, 0), line(-3, 5, 0),
                    line(-2, 2, 2), line(2, 5, 0), line(3, 6, 0), line(4, 7, 0), line(5, 8, 0),
                    line(6, 2, 6), line(70, 5, 5), line(102, 6, 5), line(134, 6, 6),
                    line(198, 6, 7), line(326, 6, 8), line(582, 6, 9), line(1094, 6, 10),
                    line(2118, 7, 11), lower(-22, 8), line(4166, 8, 32), out_of_band(2),
                ],
            ),
            (
                &TABLE_K,
                vec![
                    line(1, 1, 0), line(2, 2, 1), line(4, 4, 0), line(5, 4, 1), line(7, 5, 1),
                    line(9, 5, 2), line(13, 6, 2), line(17, 7, 2), line(21, 7, 3),
                    line(29, 7, 4), line(45, 7, 5), line(77, 7, 6), line(141, 7, 32),
                ],
            ),
            (
                &TABLE_L,
                vec![
                    line(1, 1, 0), line(2, 2, 0), line(3, 3, 1), line(5, 5, 0), line(6, 5, 1),
                    line(8, 6, 1), line(10, 7, 0), line(11, 7, 1), line(13, 7, 2),
                    line(17, 7, 3), line(25, 7, 4), line(41, 8, 5), line(73, 8, 32),
                ],
            ),
            (
                &TABLE_M,
                vec![
                    line(1, 1, 0), line(2, 3, 0), line(3, 4, 0), line(4, 5, 0), line(5, 4, 1),
                    line(7, 3, 3), line(15, 6, 1), line(17, 6, 2), line(21, 6, 3),
                    line(29, 6, 4), line(45, 6, 5), line(77, 7, 6), line(141, 7, 32),
                ],
            ),
            (
                &TABLE_N,
                vec![line(-2, 3, 0), line(-1, 3, 0), line(0, 1, 0), line(1, 3, 0), line(2, 3, 0)],
            ),
            (
                &TABLE_O,
                vec![
                    line(-24, 7, 4), line(-8, 6, 2), line(-4, 5, 1), line(-2, 4, 0),
                    line(-1, 3, 0), line(0, 1, 0), line(1, 3, 0), line(2, 4, 0), line(3, 5, 1),
                    line(5, 6, 2), line(9, 7, 4), lower(-25, 7), line(25, 7, 32),
                ],
            ),
        ]
    }

    /// Verifies: REQ-PDF-20. Technique: exhaustive. Oracle: specification.
    /// (Every line of the fifteen standard tables of T.88 Annex B.5,
    /// built by section B.3's assignment, gives the generated table's
    /// codes, leaf for leaf -- the generator orders its nodes otherwise;
    /// the nodes are reserved while built.)
    #[test]
    fn every_generated_standard_table_is_the_tree_of_its_annex_b_lines() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let mut kept = Vec::new();
        for (index, (generated, lines)) in annex_b().into_iter().enumerate() {
            let built = HuffmanTable::build(&lines, &fuel).expect("a standard table builds");
            let built_codes = codes(built.table());
            assert_eq!(built_codes.len(), lines.len(), "table B.{}", index + 1);
            assert_eq!(built_codes, codes(generated), "table B.{}", index + 1);
            kept.push(built);
        }
        assert!(budget.drawn(Resource::Bytes) > 0);
        drop(kept);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
    /// (Table B.2's codes as section B.5 lists them: 0 is 0, 1 is 10, 3
    /// is 1110 then 3 bits, 75 and more 111110 then 32 bits, OOB 111111;
    /// table B.3's lower range line counts down.)
    #[test]
    fn standard_codes_decode_to_their_values_and_out_of_band() {
        // 0, 10, 1110 010, 111110 and 32 bits of 3, 111111, 11 cut short.
        let mut reader = SegmentReader::new(&[0x5C, 0xBE, 0x00, 0x00, 0x00, 0x03, 0xFF]);
        assert_eq!(TABLE_B.decode(&mut reader), Ok(Some(0)));
        assert_eq!(TABLE_B.decode(&mut reader), Ok(Some(1)));
        assert_eq!(TABLE_B.decode(&mut reader), Ok(Some(5)));
        assert_eq!(TABLE_B.decode(&mut reader), Ok(Some(75 + 3)));
        assert_eq!(
            TABLE_B.decode_no_out_of_band(&mut reader),
            Err(Error::OutOfBand)
        );
        assert_eq!(TABLE_B.decode(&mut reader), Err(Error::Truncated));
        // B.3's lower range line: 11111110 then 32 bits, -257 less them.
        let mut reader = SegmentReader::new(&[0xFF, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(TABLE_C.decode(&mut reader), Ok(Some(-259)));
        // An offset of 32 bits past `i32` from B.1's last line.
        let mut reader = SegmentReader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0xE0]);
        assert_eq!(TABLE_A.decode(&mut reader), Err(Error::HuffmanCode));
    }

    /// Verifies: REQ-PDF-20. Technique: syntax. Oracle: specification.
    /// (A table segment of section B.2 -- the lines 0 to 1 and 2 to 3, the
    /// lower and upper range lines, OOB -- reads back its values; codes
    /// that collide or overflow their lengths, an empty code, a header cut
    /// short and a range past `i32` are refused.)
    #[test]
    fn a_table_segment_defines_the_table_of_its_lines() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        // Flags: OOB, prefix lengths of 3 bits, range lengths of 1 bit;
        // low 0, high 4; lines (1, 1), (2, 1); lower 3; upper 4; OOB 4.
        // The fields: 001 1, 010 1, 011, 100, 100.
        let segment = [0x05, 0, 0, 0, 0, 0, 0, 0, 4, 0b0011_0101, 0b0111_0010, 0];
        let table = HuffmanTable::read_custom(&mut SegmentReader::new(&segment), &fuel)
            .expect("the table reads");
        // Codes: 0 (line 0..1), 10 (line 2..3), 110 (lower), 1110
        // (upper), 1111 (OOB): 0 1, 10 0, 110 and 32 zeros, 1110 and 32
        // zeros, 1111.
        let mut reader = SegmentReader::new(&[0x66, 0, 0, 0, 0, 0xE0, 0, 0, 0, 0x0F]);
        assert_eq!(table.table().decode(&mut reader), Ok(Some(1)));
        assert_eq!(table.table().decode(&mut reader), Ok(Some(2)));
        assert_eq!(table.table().decode(&mut reader), Ok(Some(-1)));
        assert_eq!(table.table().decode(&mut reader), Ok(Some(4)));
        assert_eq!(table.table().decode(&mut reader), Ok(None));
        drop(table);

        for broken in [
            &[0x05, 0, 0, 0][..],
            &[0x05, 0, 0, 0, 0, 0, 0, 0, 4, 0b0011_0101],
            &[0x7E, 0x80, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        ] {
            assert!(HuffmanTable::read_custom(&mut SegmentReader::new(broken), &fuel).is_err());
        }
        assert_eq!(
            HuffmanTable::build(&[line(0, 1, 0), line(1, 1, 0), line(2, 1, 0)], &fuel).err(),
            Some(Error::HuffmanCode)
        );
        // The codes 0 and 1 use up length 1; a code of length 2 is left.
        assert_eq!(
            HuffmanTable::build(&[line(0, 1, 0), line(1, 1, 0), line(2, 2, 0)], &fuel).err(),
            Some(Error::HuffmanCode)
        );
        assert_eq!(
            HuffmanTable::build(&[line(0, 1, 0), line(1, 0, 0)], &fuel)
                .map(|table| table.table().decode(&mut SegmentReader::new(&[0x80]))),
            Ok(Err(Error::HuffmanCode))
        );
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-PDF-20. Technique: decision-table. Oracle:
    /// specification. (A field selects a standard table by its value and
    /// the next custom table by its largest value; a value past the
    /// standard tables and a custom table not referred to are refused.)
    #[test]
    fn a_selection_takes_standard_tables_by_value_and_custom_tables_in_order() {
        let custom = [&TABLE_N];
        let mut selection = TableSelection::new(0b11_10_01, &custom);
        assert_eq!(selection.select(0, 2, &[&TABLE_A, &TABLE_B]), Ok(&TABLE_B));
        assert_eq!(
            selection.select(2, 2, &[&TABLE_A, &TABLE_B]),
            Err(Error::HuffmanSelection)
        );
        assert_eq!(selection.select(4, 2, &[&TABLE_A]), Ok(&TABLE_N));
        assert_eq!(
            selection.select(4, 2, &[&TABLE_A]),
            Err(Error::MissingHuffmanTables)
        );
    }

    /// Verifies: REQ-PDF-17. Technique: exhaustive, boundary. Oracle:
    /// invariant. (Two table segments -- one of no range line, one of
    /// fifteen, whose lines outgrow their first reservation -- read under
    /// every byte limit from 0 up: each is refused by the budget, holding
    /// nothing, until the least limit that reads it.)
    #[test]
    fn every_byte_limit_below_a_tables_need_refuses_it() {
        // Prefix lengths of 3 bits, range lengths of 1 bit; 5 to 5, the
        // lower and upper lines of prefix length 5; and 0 to 30, fifteen
        // lines of prefix length 5 and range length 1, then the two.
        let mut lines = vec![0x04, 0, 0, 0, 0, 0, 0, 0, 30];
        lines.extend_from_slice(&[0xBB; 8]);
        lines.push(0x40);
        for segment in [&[0x04, 0, 0, 0, 5, 0, 0, 0, 5, 0xB4][..], &lines] {
            let mut limit = 0;
            loop {
                let budget = Budget::new(Limits {
                    bytes: limit,
                    work: u64::MAX,
                });
                let fuel = Fuel::new(&budget);
                match HuffmanTable::read_custom(&mut SegmentReader::new(segment), &fuel) {
                    Ok(table) => {
                        assert!(budget.drawn(Resource::Bytes) <= limit);
                        drop(table);
                        break;
                    }
                    Err(error) => assert!(
                        matches!(error, Error::Stopped(Stop::Exhausted(_))),
                        "{} at {limit} bytes",
                        atomos_error::said(&error)
                    ),
                }
                assert_eq!(budget.drawn(Resource::Bytes), 0, "at {limit} bytes");
                limit += 1;
            }
            assert!(limit > 0, "a table needs bytes");
        }
    }

    /// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
    /// (The generated tables' non-zero node indices: the generator's
    /// helper gives the index it is handed.)
    #[test]
    fn a_generated_node_index_is_the_index_it_names() {
        assert_eq!(super::nz(1).get(), 1);
        assert_eq!(super::nz(u32::MAX).get(), u32::MAX);
    }
}

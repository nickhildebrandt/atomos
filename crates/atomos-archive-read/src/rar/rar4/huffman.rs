// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0, adopted and changed for atomos as decision 0339
// records, which ported libarchive's archive_read_support_format_rar.c (libarchive 3.8.11): create_code,
// add_value, new_node, make_table, make_table_recurse and read_next_symbol.
//
// Copyright (c) 2003-2007 Tim Kientzle
// Copyright (c) 2011 Andres Mejia
// Copyright (c) 2026 Josh Lambert
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! RAR 4 prefix codes: a tree built from code lengths in canonical order,
//! and a lookup table of up to ten bits made from it when the code is
//! first read -- lazily, as libarchive makes it, so that a code that is
//! never read is never held to being complete.

use crate::rar::Error;
use crate::rar::bits::BitReader;

/// The longest code a RAR 4 table gives: its lengths are four bits.
const LONGEST: u8 = 15;
/// The most bits the lookup table resolves at once.
const TABLE_BITS: u32 = 10;

/// The refusal of lengths that do not form a prefix code.
const NOT_PREFIX_FREE: Error = Error::Malformed {
    structure: "RAR 4 Huffman table",
    fault: "does not form a prefix code: a code is the prefix of another, or its lengths oversubscribe the code space",
};

/// A node of a code's tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    /// A branch: the node each bit leads to, none where no code goes on.
    Branch([Option<usize>; 2]),
    /// A leaf: the symbol its code stands for.
    Leaf(u16),
}

/// What the lookup table says of the bits it is indexed by.
#[derive(Debug, Clone, Copy)]
enum Lookup {
    /// A code no longer than the table's bits.
    Symbol {
        /// The symbol it stands for.
        symbol: u16,
        /// Its length in bits.
        length: u32,
    },
    /// A code longer than the table's bits: the node its first bits lead
    /// to.
    Deeper(usize),
}

/// A RAR 4 prefix code (libarchive's `huffman_code`): its tree, and the
/// lookup table made from it when the code is first read.
#[derive(Debug)]
pub(crate) struct HuffmanCode {
    /// The tree, its root first. A link only ever leads to a node made
    /// after its own, so the tree has no cycle and is at most fifteen deep.
    tree: Vec<Node>,
    /// The longest code's length, 0 for a code of no symbol.
    longest: u32,
    /// How many bits the table resolves: the longest code's length, ten
    /// where it is longer or there is no code.
    table_bits: u32,
    /// The lookup table, `1 << table_bits` long once made, empty until
    /// then.
    table: Vec<Lookup>,
}

impl HuffmanCode {
    /// A code of no symbol: its tree a root that leads nowhere.
    pub(crate) fn empty() -> Self {
        Self {
            tree: vec![Node::Branch([None, None])],
            longest: 0,
            table_bits: TABLE_BITS,
            table: Vec::new(),
        }
    }

    /// The code for the symbols `0..lengths.len()` of their code lengths
    /// (0 for a symbol that has no code), the lengths above `longest` --
    /// at most fifteen -- not counted: canonical, its codes given in the
    /// order of their length and then of their symbol (libarchive's
    /// `create_code`).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where the lengths do not form a prefix code.
    pub(crate) fn create(lengths: &[u8], longest: u8) -> Result<Self, Error> {
        let mut code = Self::empty();
        // RAR 4's lengths are four bits; a bound past fifteen would let a
        // code pass the 32 bits it is counted in.
        let longest = longest.min(LONGEST);
        // Below 2^16: once the codes of a length fill the code space, the
        // next one ends where another is, and is refused.
        let mut bits = 0u32;
        let mut left = lengths.len();
        for length in 1..=longest {
            // RAR 4's codes have at most 299 symbols; a longer list is
            // read as far as 65 536.
            for (symbol, &given) in (0..=u16::MAX).zip(lengths) {
                if given != length {
                    continue;
                }
                code.add(symbol, bits, u32::from(length))?;
                bits += 1;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
            if left == 0 {
                break;
            }
            bits <<= 1;
        }
        Ok(code)
    }

    /// Adds `symbol`, whose code is the `length` lowest bits of `bits`
    /// (libarchive's `add_value`).
    fn add(&mut self, symbol: u16, bits: u32, length: u32) -> Result<(), Error> {
        self.longest = self.longest.max(length);
        // Every node is one the tree holds: the root, or one a link leads
        // to.
        let mut node = 0;
        for position in (0..length).rev() {
            let bit = usize::from((bits >> position) & 1 == 1);
            let Node::Branch(mut links) = self.tree[node] else {
                return Err(NOT_PREFIX_FREE);
            };
            node = if let Some(next) = links[bit] {
                next
            } else {
                let next = self.tree.len();
                self.tree.push(Node::Branch([None, None]));
                links[bit] = Some(next);
                self.tree[node] = Node::Branch(links);
                next
            };
        }
        if self.tree[node] != Node::Branch([None, None]) {
            return Err(NOT_PREFIX_FREE);
        }
        self.tree[node] = Node::Leaf(symbol);
        Ok(())
    }

    /// Makes the lookup table (libarchive's `make_table`).
    fn make_table(&mut self) -> Result<(), Error> {
        self.table_bits = if self.longest == 0 || self.longest > TABLE_BITS {
            TABLE_BITS
        } else {
            self.longest
        };
        let mut table = vec![Lookup::Deeper(0); 1 << self.table_bits];
        self.fill(0, &mut table, 0)?;
        self.table = table;
        Ok(())
    }

    /// Fills `table`, the part of the lookup table whose first `depth` bits
    /// lead to `node` (libarchive's `make_table_recurse`), at most ten deep.
    fn fill(&self, node: usize, table: &mut [Lookup], depth: u32) -> Result<(), Error> {
        match self.tree[node] {
            Node::Leaf(symbol) => table.fill(Lookup::Symbol {
                symbol,
                length: depth,
            }),
            Node::Branch(_) if depth == self.table_bits => table.fill(Lookup::Deeper(node)),
            Node::Branch(links) => {
                let (zero, one) = table.split_at_mut(table.len() / 2);
                for (link, half) in links.into_iter().zip([zero, one]) {
                    let next = link.ok_or(Error::Malformed {
                        structure: "RAR 4 Huffman table",
                        fault: "is incomplete: a sequence of bits no longer than its lookup table leads to no symbol",
                    })?;
                    self.fill(next, half, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    /// The next symbol `reader` holds, its bits consumed; none where the
    /// input ends first (libarchive's `read_next_symbol`). The table is
    /// made on the first read.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where the code is incomplete within its table's
    /// bits, or the input holds bits that lead to no symbol.
    pub(crate) fn read_symbol(&mut self, reader: &mut BitReader<'_>) -> Result<Option<u32>, Error> {
        if self.table.is_empty() {
            self.make_table()?;
        }
        if !reader.read_ahead(self.table_bits) {
            return Ok(None);
        }
        // Below `1 << table_bits`, the table's length.
        let bits = reader.bits(self.table_bits) as usize;
        let mut node = match self.table[bits] {
            Lookup::Symbol { symbol, length } => {
                reader.consume(length);
                return Ok(Some(u32::from(symbol)));
            }
            Lookup::Deeper(node) => node,
        };
        reader.consume(self.table_bits);
        // Each turn reads a bit and goes a node deeper, or ends.
        loop {
            let links = match self.tree[node] {
                Node::Leaf(symbol) => return Ok(Some(u32::from(symbol))),
                Node::Branch(links) => links,
            };
            if !reader.read_ahead(1) {
                return Ok(None);
            }
            // A single bit: 0 or 1.
            let bit = reader.bits(1) as usize;
            reader.consume(1);
            node = links[bit].ok_or(Error::Malformed {
                structure: "RAR 4 compressed data",
                fault: "holds a sequence of bits its Huffman table has no symbol for",
            })?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HuffmanCode;
    use crate::rar::Error;
    use crate::rar::bits::BitReader;

    /// The bytes of a string of `0` and `1`, the first bit highest, padded
    /// with zeros to a whole byte; anything else in it is passed over.
    fn bytes_of(bits: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut byte = 0u8;
        let mut count = 0;
        for digit in bits.chars().filter(|digit| *digit == '0' || *digit == '1') {
            byte = (byte << 1) | u8::from(digit == '1');
            count += 1;
            if count == 8 {
                bytes.push(byte);
                byte = 0;
                count = 0;
            }
        }
        if count > 0 {
            bytes.push(byte << (8 - count));
        }
        bytes
    }

    /// The code of `lengths`, which must form one.
    fn code(lengths: &[u8]) -> HuffmanCode {
        HuffmanCode::create(lengths, 15)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The symbols `code` reads from `data`, `count` of them, none where
    /// the input ends.
    fn read(code: &mut HuffmanCode, data: &[u8], count: usize) -> Vec<Option<u32>> {
        let mut source = data;
        let mut reader = BitReader::new(&mut source);
        (0..count)
            .map(|_| {
                code.read_symbol(&mut reader)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            })
            .collect()
    }

    /// The error `code` refuses `data`'s first symbol with.
    fn refused(code: &mut HuffmanCode, data: &[u8]) -> Error {
        let mut source = data;
        let mut reader = BitReader::new(&mut source);
        match code.read_symbol(&mut reader) {
            Ok(symbol) => panic!("read {symbol:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn codes_are_given_in_order_of_length_then_of_symbol() {
        // Lengths A=2 B=1 C=3 D=3: B is 0, A 10, C 110 and D 111.
        let mut code = code(&[2, 1, 3, 3]);
        let data = bytes_of("0 10 110 111 0 111 10");
        let read = read(&mut code, &data, 7);
        assert_eq!(read, [1, 0, 2, 3, 1, 3, 0].map(Some));
    }

    #[test]
    fn codes_longer_than_the_table_walk_the_tree() {
        // Symbols of the lengths 1 to 12 and one more of 12: a complete
        // code deeper than the table's ten bits. As in libarchive, a symbol
        // is read only where a whole table's width is there, so the input
        // ends in padding.
        let mut lengths: Vec<u8> = (1..=12).collect();
        lengths.push(12);
        let mut code = code(&lengths);
        let data = bytes_of("111111111110 111111111111 0 10 0000000000");
        assert_eq!(read(&mut code, &data, 4), [11, 12, 0, 1].map(Some));
    }

    #[test]
    fn a_code_that_is_the_prefix_of_another_is_refused() {
        // Two codes of a bit fill the space: a third of a bit ends where
        // the first does, and one of two bits begins with it.
        for lengths in [[1, 1, 1], [1, 1, 2]] {
            let Err(error) = HuffmanCode::create(&lengths, 15) else {
                panic!("{lengths:?} formed a code");
            };
            assert!(
                matches!(
                    error,
                    Error::Malformed {
                        structure: "RAR 4 Huffman table",
                        ..
                    }
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn an_incomplete_code_is_refused_when_it_is_first_read() {
        // No symbol, and a code of "0" alone: as in libarchive, each is
        // built, and its table cannot be made for the bits that lead
        // nowhere.
        for lengths in [&[0u8, 0, 0][..], &[1][..]] {
            let mut code = code(lengths);
            let error = refused(&mut code, &[0, 0]);
            assert!(
                matches!(
                    error,
                    Error::Malformed {
                        structure: "RAR 4 Huffman table",
                        ..
                    }
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn bits_past_the_table_that_lead_to_no_symbol_are_refused() {
        // Symbols of the lengths 1 to 10 and one of 11: 11111111110 is the
        // last, and 11111111111 leads to no symbol below the table.
        let mut lengths: Vec<u8> = (1..=10).collect();
        lengths.push(11);
        let mut code = code(&lengths);
        let data = bytes_of("11111111110 11111111111 00");
        let mut source = &data[..];
        let mut reader = BitReader::new(&mut source);
        let first = code
            .read_symbol(&mut reader)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(first, Some(10));
        let Err(error) = code.read_symbol(&mut reader) else {
            panic!("an open branch was read");
        };
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 compressed data",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn input_that_ends_inside_a_code_gives_no_symbol() {
        // Lengths 1 to 14 and two of 15: after two zeros, fourteen ones end
        // inside the walk below the table, and then no table's width is
        // left.
        let mut lengths: Vec<u8> = (1..=14).collect();
        lengths.extend([15, 15]);
        let mut code = code(&lengths);
        let data = bytes_of("0 0 11111111111111");
        assert_eq!(read(&mut code, &data, 4), [Some(0), Some(0), None, None]);
    }

    #[test]
    fn a_length_past_fifteen_is_no_code() {
        let mut code = HuffmanCode::create(&[16, 1, 1], u8::MAX)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read(&mut code, &bytes_of("01"), 2), [Some(1), Some(2)]);
    }
}

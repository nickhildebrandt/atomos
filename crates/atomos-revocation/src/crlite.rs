// SPDX-License-Identifier: Apache-2.0

//! Mozilla's CRLite filter, as Mozilla publishes it: encoding 3, read by
//! atomos's own bounded reader.
//!
//! Encoding 3 is a version byte, 3, a reserved byte, nought, and then
//! bincode 1's fixed-width little-endian form of clubcard's
//! `Clubcard<4, CRLiteCoverage, ()>` (clubcard-crlite 0.6.2's `to_bytes`):
//!
//! - the coverage: a `u64` count of logs, each its 32-byte identifier and
//!   the first and last moment read of it, two `u64`;
//! - the index: a `u64` count of blocks, each its issuer's key -- a `u64`
//!   length, 32, and the SHA-256 of the issuer's `SubjectPublicKeyInfo` --,
//!   then the approximate filter's width, the exact filter's width, the
//!   approximate rank, the approximate offset and the exact offset, five
//!   `u64`, the inversion, one byte, and the exceptions, a `u64` count of
//!   serials, each a `u64` length and its octets;
//! - the approximate filter: a `u64` count of columns, each a `u64` count
//!   of words and the words;
//! - the exact filter: a `u64` count of words and the words.
//!
//! The reader reads it without bincode or serde and refuses more than
//! bincode would: an issuer's key of other than 32 bytes, blocks out of
//! order or twice, a log twice, an inversion of neither nought nor one, a
//! rank past the columns, a block reaching further past its column than
//! one equation's window ([`WINDOW`]), an exception
//! longer than any serial, and bytes after the end. Each field is taken
//! from what remains, and a count larger than what remains could hold is
//! refused before anything is reserved for it. What it keeps of a filter
//! is where things lie, and the filter is asked where it lies, through
//! `atomos-clubcard`'s query.

use std::ops::Range;

use atomos_clubcard::{Block, Clubcard, Column, Digest, Interval, Status};

use crate::bytes::Cursor;
use crate::{Leaf, Unread};

/// The encoding read: Mozilla's, the one it publishes.
const ENCODING: u8 = 3;

/// The longest serial an exception may list, in octets: an INTEGER of
/// a certificate is at most 20 (RFC 5280 4.1.2.2), and clubcard-crlite's
/// own encoding 4 bounds it at 255.
const LONGEST_SERIAL: u64 = 255;

/// The most approximate columns a filter may hold, as clubcard-crlite's
/// encoding 4 bounds them.
const MOST_COLUMNS: usize = 255;

/// Bytes of a log of the coverage: its identifier and two moments.
const LOG: usize = 32 + 8 + 8;

/// The fewest bytes of a block of the index: the key's length and key,
/// five widths and places, the inversion and the exceptions' count.
const LEAST_BLOCK: usize = 8 + 32 + 5 * 8 + 1 + 8;

/// One filter read, on the bytes it was read from.
#[derive(Debug, Clone)]
pub struct Filter<'a> {
    /// Where its parts lie.
    layout: Layout,
    /// Its bytes.
    bytes: &'a [u8],
}

impl<'a> Filter<'a> {
    /// Reads `bytes` as a filter in encoding 3, every bound held.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the byte where the filter departs from the
    /// encoding or from what the reader holds it to.
    pub fn read(bytes: &'a [u8]) -> Result<Self, Unread> {
        Ok(Self {
            layout: Layout::read(bytes)?,
            bytes,
        })
    }

    /// What the filter answers of `leaf`, by its key and the moments its
    /// logs gave.
    #[must_use]
    pub fn status(&self, leaf: &Leaf<'_>) -> Status {
        self.layout
            .on(self.bytes)
            .status(leaf.key(), leaf.timestamps())
    }
}

/// How far past its column a block may reach, in bits: one equation's
/// window, the 256 bits an equation is evaluated over. clubcard's builder
/// drops a column's last words where they are nought, so a block's part
/// may end past its column -- Mozilla's published filters hold blocks
/// whose exact part reaches one or two bits past the exact column
/// (measured 2026-12-28, in two files) -- and an empty block laid after
/// it may begin there. The query reads every bit past a column as nought,
/// as clubcard does, so such a block is answered as Mozilla's own reader
/// answers it. A block reaching further is refused.
pub const WINDOW: u64 = 256;

/// Where the parts of one filter lie in its bytes: what reading it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Each log read and its interval, in the order of the logs.
    coverage: Vec<(Digest, Interval)>,
    /// The place of each block's issuer key, in the order of the keys.
    blocks: Vec<usize>,
    /// The bytes of each approximate column's words.
    approximate: Vec<Range<usize>>,
    /// The bytes of the exact column's words.
    exact: Range<usize>,
}

impl Layout {
    /// Reads `bytes` as a filter in encoding 3: where its parts lie, every
    /// bound held.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Unread> {
        let mut cursor = Cursor::new(bytes);
        let at = cursor.at();
        let encoding = cursor.byte("the encoding")?;
        if encoding != ENCODING {
            return Err(Unread::Encoding {
                at,
                found: encoding,
            });
        }
        let at = cursor.at();
        let reserved = cursor.byte("the reserved byte")?;
        if reserved != 0 {
            return Err(Unread::Reserved {
                at,
                found: reserved,
            });
        }
        let coverage = coverage(&mut cursor)?;
        let blocks = index(&mut cursor)?;
        let at = cursor.at();
        let columns = cursor.count(Cursor::u64, 8, "the approximate columns")?;
        if columns > MOST_COLUMNS {
            return Err(Unread::Columns { at, columns });
        }
        let mut approximate = Vec::with_capacity(columns);
        for _ in 0..columns {
            approximate.push(words(&mut cursor, "an approximate column")?);
        }
        let exact = words(&mut cursor, "the exact column")?;
        cursor.end()?;
        let layout = Self {
            coverage,
            blocks,
            approximate,
            exact,
        };
        for at in &layout.blocks {
            layout.reach(bytes, *at)?;
        }
        Ok(layout)
    }

    /// The filter laid on `bytes`, the bytes it was read from: what the
    /// query asks.
    pub(crate) fn on<'a>(&'a self, bytes: &'a [u8]) -> Laid<'a> {
        Laid {
            layout: self,
            bytes,
        }
    }

    /// Holds the block whose key lies at `at` within its columns: its rank
    /// at most the columns, each offset and width within the column the
    /// block is asked in.
    fn reach(&self, bytes: &[u8], at: usize) -> Result<(), Unread> {
        let (block, _) = self.on(bytes).block_at(at)?;
        let Some(asked) = self.approximate.get(..block.approximate_rank) else {
            return Err(Unread::Rank {
                at,
                rank: block.approximate_rank,
                columns: self.approximate.len(),
            });
        };
        let within = |offset: u64, width: u64, column: &Range<usize>| {
            let bits = u64::try_from(column.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(8);
            offset
                .checked_add(width)
                .is_some_and(|end| end <= bits.saturating_add(WINDOW))
        };
        let approximate = asked
            .iter()
            .all(|column| within(block.approximate_offset, block.approximate_width, column));
        if approximate && within(block.exact_offset, block.exact_width, &self.exact) {
            Ok(())
        } else {
            Err(Unread::Reach { at })
        }
    }
}

/// The coverage: each log once, kept in the order of the logs.
fn coverage(cursor: &mut Cursor<'_>) -> Result<Vec<(Digest, Interval)>, Unread> {
    let count = cursor.count(Cursor::u64, LOG, "the coverage's logs")?;
    let mut read = Vec::with_capacity(count);
    for _ in 0..count {
        let at = cursor.at();
        let log = cursor.array::<32>("a log's identifier")?;
        let low = cursor.u64("a log's first moment")?;
        let high = cursor.u64("a log's last moment")?;
        read.push((log, at, Interval { low, high }));
    }
    read.sort_unstable_by_key(|(log, at, _)| (*log, *at));
    if let Some(pair) = read.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(Unread::Twice {
            at: pair[1].1,
            field: "a log of the coverage",
        });
    }
    Ok(read
        .into_iter()
        .map(|(log, _, interval)| (log, interval))
        .collect())
}

/// The index: the place of each block's key, the keys in increasing order,
/// each block's fields and exceptions bounded.
fn index(cursor: &mut Cursor<'_>) -> Result<Vec<usize>, Unread> {
    let count = cursor.count(Cursor::u64, LEAST_BLOCK, "the index's blocks")?;
    let mut blocks: Vec<usize> = Vec::with_capacity(count);
    let mut previous: Option<Digest> = None;
    for _ in 0..count {
        let at = cursor.at();
        let length = cursor.u64("an issuer's key's length")?;
        if length != 32 {
            return Err(Unread::IssuerKey { at, length });
        }
        let place = cursor.at();
        let issuer = cursor.array::<32>("an issuer's key")?;
        if previous.is_some_and(|previous| previous >= issuer) {
            return Err(Unread::Order {
                at: place,
                field: "an issuer's block",
            });
        }
        previous = Some(issuer);
        for field in [
            "the approximate width",
            "the exact width",
            "the approximate rank",
            "the approximate offset",
            "the exact offset",
        ] {
            cursor.u64(field)?;
        }
        let at = cursor.at();
        let inverted = cursor.byte("the inversion")?;
        if inverted > 1 {
            return Err(Unread::Inversion {
                at,
                found: inverted,
            });
        }
        let exceptions = cursor.count(Cursor::u64, 8, "the exceptions")?;
        for _ in 0..exceptions {
            let at = cursor.at();
            let length = cursor.u64("an exception's length")?;
            if length > LONGEST_SERIAL {
                return Err(Unread::Serial { at, length });
            }
            cursor.take(
                usize::try_from(length).unwrap_or(usize::MAX),
                "an exception",
            )?;
        }
        blocks.push(place);
    }
    Ok(blocks)
}

/// A column: its count of words and where the words lie.
fn words(cursor: &mut Cursor<'_>, field: &'static str) -> Result<Range<usize>, Unread> {
    let count = cursor.count(Cursor::u64, 8, field)?;
    let start = cursor.at();
    cursor.take(count * 8, field)?;
    Ok(start..cursor.at())
}

/// A filter laid on the bytes it was read from: what the query asks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Laid<'a> {
    /// Where the parts lie.
    layout: &'a Layout,
    /// The filter's bytes.
    bytes: &'a [u8],
}

impl<'a> Laid<'a> {
    /// The block whose issuer key lies at `at`, and where its exceptions
    /// begin.
    fn block_at(&self, at: usize) -> Result<(Block, Exceptions<'a>), Unread> {
        let mut cursor = Cursor::new(self.bytes);
        cursor.take(at + 32, "an issuer's key")?;
        let approximate_width = cursor.u64("the approximate width")?;
        let exact_width = cursor.u64("the exact width")?;
        let rank = cursor.u64("the approximate rank")?;
        let approximate_offset = cursor.u64("the approximate offset")?;
        let exact_offset = cursor.u64("the exact offset")?;
        let inverted = cursor.byte("the inversion")? == 1;
        let count = cursor.u64("the exceptions")?;
        let block = Block {
            approximate_width,
            approximate_rank: usize::try_from(rank).unwrap_or(usize::MAX),
            approximate_offset,
            exact_width,
            exact_offset,
            inverted,
        };
        Ok((block, Exceptions { cursor, count }))
    }
}

impl Clubcard for Laid<'_> {
    type Exceptions<'b>
        = Exceptions<'b>
    where
        Self: 'b;

    fn interval(&self, log: &Digest) -> Option<Interval> {
        let coverage = &self.layout.coverage;
        coverage
            .binary_search_by(|(each, _)| each.cmp(log))
            .ok()
            .map(|found| coverage[found].1)
    }

    fn block(&self, issuer: &Digest) -> Option<(Block, Exceptions<'_>)> {
        let blocks = &self.layout.blocks;
        let found = blocks
            .binary_search_by(|at| self.bytes.get(*at..*at + 32).cmp(&Some(&issuer[..])))
            .ok()?;
        self.block_at(blocks[found]).ok()
    }

    fn approximate(&self, index: usize) -> Column<'_> {
        let words = self.layout.approximate.get(index).cloned();
        Column::new(
            words
                .and_then(|words| self.bytes.get(words))
                .unwrap_or_default(),
        )
    }

    fn exact(&self) -> Column<'_> {
        Column::new(
            self.bytes
                .get(self.layout.exact.clone())
                .unwrap_or_default(),
        )
    }
}

/// A block's exceptions, read where they lie: each serial's octets.
#[derive(Debug, Clone)]
pub(crate) struct Exceptions<'a> {
    /// The bytes from the next exception on.
    cursor: Cursor<'a>,
    /// How many exceptions remain.
    count: u64,
}

impl<'a> Iterator for Exceptions<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        self.count = self.count.checked_sub(1)?;
        let length = self.cursor.u64("an exception's length").ok()?;
        self.cursor
            .take(usize::try_from(length).ok()?, "an exception")
            .ok()
    }
}

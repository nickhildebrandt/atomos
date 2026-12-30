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
//! is where things lie -- the coverage, and each block's and column's
//! place -- and the filter is asked where it lies, through
//! `atomos-clubcard`'s query: in memory, or in the machine's list file,
//! a few bytes copied out of their place by each read ([`Place`]).

use std::io;
use std::ops::Range;

use atomos_clubcard::{Block, Clubcard, Column, Digest, Interval, Place, Status};

use crate::bytes::Cursor;
use crate::{Leaf, Unread};

/// The encoding read: Mozilla's, the one it publishes.
const ENCODING: u8 = 3;

/// The longest serial an exception may list, in octets: an INTEGER of
/// a certificate is at most 20 (RFC 5280 4.1.2.2), and clubcard-crlite's
/// own encoding 4 bounds it at 255.
const LONGEST_SERIAL: usize = 255;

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
    /// Its issuers, whose blocks the layout holds in their order.
    issuers: Vec<Digest>,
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
        let (layout, issuers) = Layout::read(&bytes, 0, bytes.len())?;
        Ok(Self {
            layout,
            issuers,
            bytes,
        })
    }

    /// What the filter answers of `leaf`, by its key and the moments its
    /// logs gave.
    ///
    /// # Errors
    ///
    /// What its bytes answered, where a read of them failed: never, for
    /// bytes in memory a filter was read from.
    pub fn status(&self, leaf: &Leaf<'_>) -> Result<Status, io::Error> {
        self.layout
            .on(&self.bytes, 0, &self.issuers)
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

/// Where the parts of one filter lie in its bytes, each place counted from
/// the filter's first byte: what reading it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Each log read and its interval, in the order of the logs.
    coverage: Vec<(Digest, Interval)>,
    /// The place of each issuer's block -- of its key -- in the order of
    /// the issuers its owner holds ([`Layout::indexed`]), [`NO_BLOCK`] for
    /// an issuer the filter has no block of.
    blocks: Vec<u32>,
    /// The bytes of each approximate column's words.
    approximate: Vec<Range<usize>>,
    /// The bytes of the exact column's words.
    exact: Range<usize>,
    /// The most exceptions a block of it held as it was read: a block
    /// asked since that holds more no longer fits it.
    exceptions: u64,
    /// The exceptions of all its blocks, each one a read a question of
    /// its block may make: what a list counts among what it holds.
    excepted: u64,
}

impl Layout {
    /// Reads the `length` bytes at `base` of `place` as a filter in
    /// encoding 3: where its parts lie, every bound held, a window of them
    /// held at a time -- its blocks in the order of its issuers, which come
    /// with it.
    pub(crate) fn read(
        place: &dyn Place,
        base: u64,
        length: usize,
    ) -> Result<(Self, Vec<Digest>), Unread> {
        let mut cursor = Cursor::on(place, base, length);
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
        let (index, exceptions, excepted) = index(&mut cursor)?;
        let (issuers, blocks): (Vec<Digest>, Vec<u32>) = index.into_iter().unzip();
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
            exceptions,
            excepted,
        };
        let laid = layout.on(place, base, &issuers);
        for at in &layout.blocks {
            layout.reach(&laid, *at)?;
        }
        Ok((layout, issuers))
    }

    /// The exceptions of all its blocks.
    pub(crate) const fn excepted(&self) -> u64 {
        self.excepted
    }

    /// Its blocks, which lie in the order of `own`, its issuers, laid in
    /// the order of `issuers` -- every issuer of a list's filters, each
    /// once, held once for them all -- so that a question searches the
    /// issuers once, in memory, and reads no key of any filter.
    pub(crate) fn indexed(&mut self, own: &[Digest], issuers: &[Digest]) {
        let mut blocks = vec![NO_BLOCK; issuers.len()];
        let mut own = own.iter().zip(&self.blocks).peekable();
        for (block, issuer) in blocks.iter_mut().zip(issuers) {
            while own.next_if(|(key, _)| *key < issuer).is_some() {}
            if let Some((_, at)) = own.next_if(|(key, _)| *key == issuer) {
                *block = *at;
            }
        }
        self.blocks = blocks;
    }

    /// The filter laid at `base` of `place`, where it was read from, its
    /// blocks in the order of `issuers`: what the query asks.
    pub(crate) fn on<'a>(
        &'a self,
        place: &'a dyn Place,
        base: u64,
        issuers: &'a [Digest],
    ) -> Laid<'a> {
        Laid {
            layout: self,
            place,
            base,
            issuers,
        }
    }

    /// Holds the block whose key lies at `at` within its columns: its rank
    /// at most the columns, each offset and width within the column the
    /// block is asked in.
    fn reach(&self, laid: &Laid<'_>, at: u32) -> Result<(), Unread> {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let (block, _) = laid.block_at(at).map_err(|error| Unread::Failed {
            at,
            field: "an issuer's block",
            kind: error.kind(),
        })?;
        if block.approximate_rank > self.approximate.len() {
            return Err(Unread::Rank {
                at,
                rank: block.approximate_rank,
                columns: self.approximate.len(),
            });
        }
        if self.fits(&block) {
            Ok(())
        } else {
            Err(Unread::Reach { at })
        }
    }

    /// Whether `block` fits the layout: its rank at most the columns, each
    /// offset and width within the column the block is asked in -- what
    /// its reading held of every block, and what a question holds of the
    /// block it reads again where it lies.
    fn fits(&self, block: &Block) -> bool {
        let Some(asked) = self.approximate.get(..block.approximate_rank) else {
            return false;
        };
        let within = |offset: u64, width: u64, column: &Range<usize>| {
            let bits = u64::try_from(column.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(8);
            offset
                .checked_add(width)
                .is_some_and(|end| end <= bits.saturating_add(WINDOW))
        };
        asked
            .iter()
            .all(|column| within(block.approximate_offset, block.approximate_width, column))
            && within(block.exact_offset, block.exact_width, &self.exact)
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

/// A filter's index as read: each block's issuer and the place of its
/// key, the most exceptions a block holds, and the exceptions of all its
/// blocks.
type Index = (Vec<(Digest, u32)>, u64, u64);

/// The index: the place of each block's key, the keys in increasing order,
/// each block's fields and exceptions bounded ([`Index`]).
fn index(cursor: &mut Cursor<'_>) -> Result<Index, Unread> {
    let count = cursor.count(Cursor::u64, LEAST_BLOCK, "the index's blocks")?;
    let mut blocks: Vec<(Digest, u32)> = Vec::with_capacity(count);
    let mut most = 0;
    let mut total: u64 = 0;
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
        let counted = u64::try_from(exceptions).unwrap_or(u64::MAX);
        most = most.max(counted);
        total = total.saturating_add(counted);
        for _ in 0..exceptions {
            let at = cursor.at();
            let length = cursor.u64("an exception's length")?;
            if !usize::try_from(length).is_ok_and(|length| length <= LONGEST_SERIAL) {
                return Err(Unread::Serial { at, length });
            }
            cursor.skip(
                usize::try_from(length).unwrap_or(usize::MAX),
                "an exception",
            )?;
        }
        // A filter of a list lies within its bound, far below four
        // gigabytes; bytes of a filter alone that reach past them are
        // refused as long.
        let place = u32::try_from(place).map_err(|_| Unread::Long {
            at: place,
            length: cursor.remaining() + place,
            bound: usize::try_from(NO_BLOCK).unwrap_or(usize::MAX),
            format: "a CRLite filter",
        })?;
        blocks.push((issuer, place));
    }
    Ok((blocks, most, total))
}

/// A column: its count of words and where the words lie.
fn words(cursor: &mut Cursor<'_>, field: &'static str) -> Result<Range<usize>, Unread> {
    let count = cursor.count(Cursor::u64, 8, field)?;
    let start = cursor.at();
    cursor.skip(count * 8, field)?;
    Ok(start..cursor.at())
}

/// The bytes of a block's fields after its issuer's key: five `u64`, the
/// inversion and the count of its exceptions.
const FIELDS: usize = 5 * 8 + 1 + 8;

/// A filter laid where it was read from: what the query asks, each read a
/// copy of the few bytes it needs.
#[derive(Clone, Copy)]
pub(crate) struct Laid<'a> {
    /// Where the parts lie, from the filter's first byte.
    layout: &'a Layout,
    /// Where the filter lies.
    place: &'a dyn Place,
    /// Where in the place its first byte lies.
    base: u64,
    /// The issuers its blocks are laid in the order of.
    issuers: &'a [Digest],
}

/// The place of a block a filter does not hold.
const NO_BLOCK: u32 = u32::MAX;

impl Laid<'_> {
    /// The place in the place of the filter's byte `at`.
    fn at(&self, at: usize) -> Result<u64, io::Error> {
        u64::try_from(at)
            .ok()
            .and_then(|at| self.base.checked_add(at))
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    /// The block whose issuer key lies at `at`, and where its exceptions
    /// lie: its fields copied out by one read.
    fn block_at(&self, at: usize) -> Result<(Block, Exceptions), io::Error> {
        let mut fields = [0; FIELDS];
        let after = at.checked_add(32).ok_or(io::ErrorKind::UnexpectedEof)?;
        self.place.copy_at(self.at(after)?, &mut fields)?;
        let (words, rest) = fields.split_at(5 * 8);
        let (words, _) = words.as_chunks::<8>();
        let [
            approximate_width,
            exact_width,
            rank,
            approximate_offset,
            exact_offset,
        ] = [0, 1, 2, 3, 4].map(|index| words.get(index).copied().map_or(0, u64::from_le_bytes));
        let (inverted, count) = rest.split_at(1);
        let count = count
            .as_chunks::<8>()
            .0
            .first()
            .copied()
            .map_or(0, u64::from_le_bytes);
        let block = Block {
            approximate_width,
            approximate_rank: usize::try_from(rank).unwrap_or(usize::MAX),
            approximate_offset,
            exact_width,
            exact_offset,
            inverted: inverted == [1],
        };
        Ok((
            block,
            Exceptions {
                at: after + FIELDS,
                count,
            },
        ))
    }

    /// A column laid at `place` of the filter.
    fn column(&self, place: &Range<usize>) -> Column<'_> {
        Column::new(
            self.place,
            self.at(place.start).unwrap_or(u64::MAX),
            u64::try_from(place.len()).unwrap_or(0),
        )
    }
}

/// Where a block's exceptions lie: the first's place in the filter, and
/// how many there are, each a `u64` length and its octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exceptions {
    /// Where the first lies.
    at: usize,
    /// How many there are.
    count: u64,
}

impl Clubcard for Laid<'_> {
    type Exceptions = Exceptions;

    fn interval(&self, log: &Digest) -> Option<Interval> {
        let coverage = &self.layout.coverage;
        coverage
            .binary_search_by(|(each, _)| each.cmp(log))
            .ok()
            .map(|found| coverage[found].1)
    }

    /// The issuer's block: the issuer searched by halves among the
    /// issuers, in memory, and its block's fields read where they lie --
    /// refused as data no longer the list's where they no longer fit the
    /// layout its reading held (a file changed in place since).
    fn block(&self, issuer: &Digest) -> Result<Option<(Block, Exceptions)>, io::Error> {
        let at = self
            .issuers
            .binary_search(issuer)
            .ok()
            .and_then(|index| self.layout.blocks.get(index))
            .filter(|at| **at != NO_BLOCK);
        let Some(at) = at else {
            return Ok(None);
        };
        let (block, exceptions) = self.block_at(usize::try_from(*at).unwrap_or(usize::MAX))?;
        if self.layout.fits(&block) && exceptions.count <= self.layout.exceptions {
            Ok(Some((block, exceptions)))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an issuer's block no longer fits its filter's layout",
            ))
        }
    }

    /// Whether the exceptions list `serial`: each one's length read, and
    /// its octets only where the length is the serial's.
    fn excepts(&self, exceptions: Exceptions, serial: &[u8]) -> Result<bool, io::Error> {
        let mut at = exceptions.at;
        let mut octets = [0; LONGEST_SERIAL];
        for _ in 0..exceptions.count {
            let mut length = [0; 8];
            self.place.copy_at(self.at(at)?, &mut length)?;
            let length = usize::try_from(u64::from_le_bytes(length))
                .ok()
                .filter(|length| *length <= LONGEST_SERIAL)
                .ok_or(io::ErrorKind::InvalidData)?;
            let after = at.checked_add(8).ok_or(io::ErrorKind::UnexpectedEof)?;
            if length == serial.len() {
                let octets = octets.get_mut(..length).ok_or(io::ErrorKind::InvalidData)?;
                self.place.copy_at(self.at(after)?, octets)?;
                if octets == serial {
                    return Ok(true);
                }
            }
            at = after
                .checked_add(length)
                .ok_or(io::ErrorKind::UnexpectedEof)?;
        }
        Ok(false)
    }

    fn approximate(&self, index: usize) -> Column<'_> {
        self.layout
            .approximate
            .get(index)
            .map_or_else(|| Column::of(&[]), |words| self.column(words))
    }

    fn exact(&self) -> Column<'_> {
        self.column(&self.layout.exact)
    }
}

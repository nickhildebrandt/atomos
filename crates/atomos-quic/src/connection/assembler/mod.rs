// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/assembler.rs`; its storage written
//! anew, blocks of 4,096 bytes with arrival bitmaps bounded by the receive
//! window, in place of a heap of chunks bounded by their count.
//!
//! The reassembly of one stream's data -- which the peer sends in frames of
//! any offset and length, lost, reordered and repeated -- into the bytes its
//! reader takes, in order or as they come.
//!
//! The stream's part from the end of the prefix read whole to the highest
//! offset received is held in blocks of `BLOCK` bytes, each with a bitmap of
//! the bytes that arrived. A block is made when its first byte arrives and
//! dropped when the prefix read passes its end; an ordered read hands out the
//! arrived run at the prefix without a copy (`BytesMut::split_to`). The caller
//! refuses by flow control every byte beyond the prefix read plus the window
//! it granted before it inserts it, so the blocks span at most that window
//! and two blocks more: the memory is at most that span and an eighth of it
//! for the bitmaps (a quarter once reads are unordered), whatever the frames'
//! arrangement -- gaps, overlaps, duplicates and frames of one byte alike.
//!
//! quinn-proto kept each frame's buffer, merged them when they cost too much
//! memory, and closed the connection with `INTERNAL_ERROR` once more than 1024
//! fragments stayed apart; a lossy path with a large window reached that with
//! legitimate traffic. Here there is no count of fragments, nothing to merge
//! and no refusal.

use std::collections::VecDeque;
use std::ops::Range;

use bytes::{Buf, Bytes, BytesMut};

/// The bytes of the stream one block holds.
const BLOCK: usize = 4096;

/// `BLOCK` as a length of the stream.
const BLOCK_LENGTH: u64 = BLOCK as u64;

/// The words of a block's bitmap, one bit for each of its bytes.
const WORDS: usize = BLOCK / 64;

/// The reassembly of one stream's data, in order or as it comes (the
/// module's documentation says how it is held).
#[derive(Debug, Default)]
pub(super) struct Assembler {
    /// The blocks from the one `consumed` lies in onwards, in the stream's
    /// order; `None` where no byte of the block has arrived yet.
    blocks: VecDeque<Option<Box<Block>>>,
    /// The offset below which the reader has taken every byte: the end of the
    /// stream's prefix read whole.
    consumed: u64,
    /// The number of distinct bytes the reader has taken; past `consumed` by
    /// those an unordered read took beyond a gap.
    bytes_read: u64,
    /// Whether reads hand out data as it comes; once they do, they stay so.
    unordered: bool,
    /// In unordered reads, an offset at or below the first arrived byte not
    /// yet read: every arrived byte from `consumed` up to it has been read.
    unread_from: u64,
}

impl Assembler {
    /// An assembler of a stream nothing of which has arrived.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Returns the assembler to the state `Assembler::new` makes, keeping the
    /// allocation of its list of blocks.
    pub(super) fn reinit(&mut self) {
        self.blocks.clear();
        self.consumed = 0;
        self.bytes_read = 0;
        self.unordered = false;
        self.unread_from = 0;
    }

    /// Settles whether reads take the stream in order, before the first read
    /// of a `Chunks`.
    ///
    /// # Errors
    ///
    /// `IllegalOrderedRead` where an ordered read follows unordered ones,
    /// which may have handed out bytes past a gap that the ordered read would
    /// then hand out again.
    pub(super) fn ensure_ordering(&mut self, ordered: bool) -> Result<(), IllegalOrderedRead> {
        if ordered && self.unordered {
            return Err(IllegalOrderedRead);
        }
        if !ordered && !self.unordered {
            self.unordered = true;
            self.unread_from = self.consumed;
        }
        Ok(())
    }

    /// Hands out the next run of arrived bytes not read yet, at most
    /// `max_length` of them: in order, the run at the prefix read, or none
    /// where its first byte has not arrived; as they come, the arrived run of
    /// the lowest offset. A run never crosses the end of a block.
    pub(super) fn read(&mut self, max_length: usize, ordered: bool) -> Option<Chunk> {
        if ordered {
            self.read_in_order(max_length)
        } else {
            self.read_as_it_comes(max_length)
        }
    }

    /// Takes `data`, the stream's bytes from `offset` on.
    ///
    /// Bytes below the prefix read are dropped; bytes that arrived before are
    /// written again, which the same data leaves as it was (RFC 9000 section
    /// 2.2 lets a receiver keep either copy). The caller refuses data past
    /// `Assembler::consumed_prefix` plus the window it granted before it
    /// inserts it -- by flow control, or by the size of the cryptographic
    /// buffer -- which bounds what is held.
    pub(super) fn insert(&mut self, offset: u64, data: &[u8]) {
        let skipped = self.consumed.saturating_sub(offset);
        let Some(mut data) = usize::try_from(skipped)
            .ok()
            .and_then(|skipped| data.get(skipped..))
        else {
            // Every byte lies below the prefix read.
            return;
        };
        let mut offset = offset.max(self.consumed);
        if self.unordered && !data.is_empty() {
            self.unread_from = self.unread_from.min(offset);
        }
        // Every offset here lies at or past the prefix read, for which
        // `block_mut` always gives a block.
        while !data.is_empty()
            && let Some(block) = self.block_mut(offset / BLOCK_LENGTH)
        {
            let from = position(offset);
            let (head, rest) = data.split_at(data.len().min(BLOCK - from));
            block.write(from, head);
            offset += head.len() as u64;
            data = rest;
        }
    }

    /// The number of distinct bytes the reader has taken: the connection's
    /// flow-control credit its reads of this stream have returned.
    pub(super) fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// The end of the stream's prefix the reader has taken whole, from which
    /// the stream's flow-control window is granted.
    pub(super) fn consumed_prefix(&self) -> u64 {
        self.consumed
    }

    /// Drops every byte held, so that reads hand out nothing more.
    pub(super) fn clear(&mut self) {
        self.blocks.clear();
    }

    /// The bytes it holds by construction: each block's own size, its
    /// `BLOCK` bytes of data and its read bitmap where made, and the slots
    /// of its list of blocks.
    #[cfg(any(test, feature = "harness"))]
    pub(super) fn held(&self) -> usize {
        let blocks: usize = self
            .blocks
            .iter()
            .flatten()
            .map(|block| {
                size_of::<Block>()
                    + BLOCK
                    + block.read.as_ref().map_or(0, |_| size_of::<[u64; WORDS]>())
            })
            .sum();
        blocks + self.blocks.capacity() * size_of::<Option<Box<Block>>>()
    }

    /// The most it may hold for data within `window` of its prefix read,
    /// read as it reads now (`bound`).
    #[cfg(any(test, feature = "harness"))]
    pub(super) fn bound(&self, window: u64) -> usize {
        bound(
            usize::try_from(window).unwrap_or(usize::MAX),
            !self.unordered,
        )
    }

    /// The block of number `number` (its first offset divided by `BLOCK`),
    /// made where it is not; `None` only for a block below the prefix read,
    /// which no caller asks for.
    fn block_mut(&mut self, number: u64) -> Option<&mut Block> {
        let index = usize::try_from(number.checked_sub(self.consumed / BLOCK_LENGTH)?).ok()?;
        if self.blocks.len() <= index {
            self.blocks.resize_with(index + 1, || None);
        }
        let consumed = self.consumed;
        let slot = self.blocks.get_mut(index)?;
        Some(slot.get_or_insert_with(|| Block::new(number, consumed)))
    }

    /// An ordered read: the arrived run at the prefix read.
    fn read_in_order(&mut self, max_length: usize) -> Option<Chunk> {
        let offset = self.consumed;
        let block = self.blocks.front_mut()?.as_mut()?;
        let from = position(offset);
        let to = first_set(from, |word| !block.arrived_word(word)).unwrap_or(BLOCK);
        if to == from {
            return None;
        }
        let bytes = block.take_front((to - from).min(max_length));
        self.pass(bytes.len());
        Some(Chunk::new(offset, bytes))
    }

    /// An unordered read: the arrived run not read yet of the lowest offset,
    /// taken without a copy where it starts at the prefix read and copied
    /// where it lies past a gap.
    fn read_as_it_comes(&mut self, max_length: usize) -> Option<Chunk> {
        let first = self.consumed / BLOCK_LENGTH;
        let start = self.unread_from.max(self.consumed);
        let mut index = usize::try_from(start / BLOCK_LENGTH - first).ok()?;
        let mut from = position(start);
        loop {
            let base = (first + index as u64) * BLOCK_LENGTH;
            if let Some(block) = self.blocks.get_mut(index)?.as_mut()
                && let Some(at) = first_set(from, |word| block.unread_word(word))
            {
                let to = first_set(at, |word| !block.unread_word(word)).unwrap_or(BLOCK);
                let length = (to - at).min(max_length);
                let offset = base + at as u64;
                let bytes = if offset == self.consumed {
                    let bytes = block.take_front(length);
                    self.pass(bytes.len());
                    self.pass_read();
                    bytes
                } else {
                    let bytes = block.copy(at..at + length);
                    self.bytes_read += bytes.len() as u64;
                    bytes
                };
                self.unread_from = offset + bytes.len() as u64;
                return Some(Chunk::new(offset, bytes));
            }
            index += 1;
            from = 0;
        }
    }

    /// Moves the prefix read past `length` bytes the reader took at it,
    /// dropping the front block once the prefix leaves it.
    fn pass(&mut self, length: usize) {
        if length == 0 {
            return;
        }
        self.consumed += length as u64;
        self.bytes_read += length as u64;
        if position(self.consumed) == 0 {
            self.blocks.pop_front();
        }
    }

    /// Moves the prefix read past the bytes an unordered read took beyond a
    /// gap that has filled since, which are counted read already.
    fn pass_read(&mut self) {
        while let Some(Some(block)) = self.blocks.front_mut() {
            let from = position(self.consumed);
            let to = first_set(from, |word| !block.read_word(word)).unwrap_or(BLOCK);
            if to == from {
                return;
            }
            block.drop_front(to - from);
            self.consumed += (to - from) as u64;
            if to != BLOCK {
                return;
            }
            self.blocks.pop_front();
        }
    }
}

/// `BLOCK` bytes of the stream: those from the prefix read on, where that
/// lies in this block.
#[derive(Debug)]
struct Block {
    /// The block's bytes from the prefix read, or from its start, to its end;
    /// a byte not arrived is zero.
    data: BytesMut,
    /// A bit for each byte of the block by its position, set where it arrived.
    arrived: [u64; WORDS],
    /// A bit for each byte of the block by its position, set where an
    /// unordered read took it beyond a gap; made by the first such read.
    read: Option<Box<[u64; WORDS]>>,
}

impl Block {
    /// The block of number `number`, from the prefix read `consumed` on where
    /// that lies in it.
    fn new(number: u64, consumed: u64) -> Box<Self> {
        let start = (number * BLOCK_LENGTH).max(consumed);
        Box::new(Self {
            data: BytesMut::zeroed(BLOCK - position(start)),
            arrived: [0; WORDS],
            read: None,
        })
    }

    /// The position in the block of the first byte `data` holds.
    fn start(&self) -> usize {
        BLOCK - self.data.len()
    }

    /// Writes `bytes` from position `from` on, marking them arrived.
    ///
    /// `insert` writes no byte below the prefix read, where `data` starts,
    /// nor past the block's end; the indices are cut to `data` all the same.
    fn write(&mut self, from: usize, bytes: &[u8]) {
        let indices = self.indices(from..from + bytes.len());
        let length = indices.len();
        self.data[indices].copy_from_slice(&bytes[..length]);
        mark(&mut self.arrived, from..from + length);
    }

    /// Hands out the first `length` bytes `data` holds, fewer where it holds
    /// fewer, without a copy.
    fn take_front(&mut self, length: usize) -> Bytes {
        self.data.split_to(length.min(self.data.len())).freeze()
    }

    /// Drops the first `length` bytes `data` holds, fewer where it holds fewer.
    fn drop_front(&mut self, length: usize) {
        self.data.advance(length.min(self.data.len()));
    }

    /// A copy of the bytes at the positions `range`, which it marks read.
    ///
    /// An unordered read copies only arrived bytes past the prefix read,
    /// which `data` holds; the indices are cut to `data` all the same.
    fn copy(&mut self, range: Range<usize>) -> Bytes {
        let bytes = Bytes::copy_from_slice(&self.data[self.indices(range.clone())]);
        mark(self.read.get_or_insert_with(|| Box::new([0; WORDS])), range);
        bytes
    }

    /// The indices in `data` of the block's positions `positions`, cut to
    /// those `data` holds.
    fn indices(&self, positions: Range<usize>) -> Range<usize> {
        let start = self.start();
        let length = self.data.len();
        let from = positions.start.saturating_sub(start).min(length);
        from..positions.end.saturating_sub(start).clamp(from, length)
    }

    /// Word `index` of the bitmap of the bytes arrived.
    fn arrived_word(&self, index: usize) -> u64 {
        self.arrived.get(index).copied().unwrap_or(0)
    }

    /// Word `index` of the bitmap of the bytes an unordered read took beyond
    /// a gap.
    fn read_word(&self, index: usize) -> u64 {
        self.read
            .as_ref()
            .and_then(|read| read.get(index))
            .copied()
            .unwrap_or(0)
    }

    /// Word `index` of the bitmap of the bytes arrived and not read yet.
    fn unread_word(&self, index: usize) -> u64 {
        self.arrived_word(index) & !self.read_word(index)
    }
}

/// The most an assembler may hold for data within `window` of its prefix
/// read (decision 0382 item 7): every block the window and the two at its
/// ends touch, each with its bitmap of the bytes arrived, and where reads
/// are unordered its bitmap of those read, and two slots a block for the
/// list's growth -- in order 1.14 times the window, unordered 1.27 times
/// it, for windows of many blocks.
#[cfg(any(test, feature = "harness"))]
pub(super) fn bound(window: usize, ordered: bool) -> usize {
    let read = if ordered {
        0
    } else {
        size_of::<[u64; WORDS]>()
    };
    (window / BLOCK)
        .saturating_add(2)
        .saturating_mul(BLOCK + size_of::<Block>() + read + 2 * size_of::<Option<Box<Block>>>())
}

/// The position of `offset` in its block.
fn position(offset: u64) -> usize {
    (offset % BLOCK_LENGTH) as usize
}

/// Sets the bits of `positions`, which lie in the block, in `words`.
fn mark(words: &mut [u64; WORDS], positions: Range<usize>) {
    let mut position = positions.start;
    while position < positions.end.min(BLOCK) {
        let bit = position % 64;
        let count = (64 - bit).min(positions.end - position);
        let mask = if count == 64 {
            u64::MAX
        } else {
            ((1 << count) - 1) << bit
        };
        words[position / 64] |= mask;
        position += count;
    }
}

/// The first position at or after `from` whose bit is set in the bitmap
/// whose words `word` gives by index; `None` where no bit is up to `BLOCK`.
fn first_set(from: usize, word: impl Fn(usize) -> u64) -> Option<usize> {
    // Every caller asks from a position in the block, below `BLOCK`, so
    // the first word is one of the bitmap's.
    let mut index = from / 64;
    let mut bits = word(index) & (u64::MAX << (from % 64));
    loop {
        if bits != 0 {
            return Some(index * 64 + bits.trailing_zeros() as usize);
        }
        index += 1;
        if index >= WORDS {
            return None;
        }
        bits = word(index);
    }
}

/// A run of a stream's bytes that a read hands out.
#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    /// The offset in the stream of the run's first byte.
    pub offset: u64,
    /// The run's bytes.
    pub bytes: Bytes,
}

impl Chunk {
    /// The run `bytes` from `offset` on.
    fn new(offset: u64, bytes: Bytes) -> Self {
        Self { offset, bytes }
    }
}

/// An ordered read asked of a stream that has been read unordered.
#[derive(Debug)]
pub(crate) struct IllegalOrderedRead;

#[cfg(test)]
mod tests;

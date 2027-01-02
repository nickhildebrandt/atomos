// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vtestream-base.h, src/vtestream-file.h,
// src/vtestream.h), by Behdad Esfahbod and Egmont Koblinger, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vtestream-base.h`, `src/vtestream-file.h`,
//! `src/vtestream.h`; VTE's file stream translated into Rust, its blocks
//! kept in memory with no file and no cipher, and one kind of stream in
//! place of a class.
//!
//! An append-only stream of bytes kept in blocks, which a ring's frozen
//! rows are written to and read back from (VTE's `VteFileStream`). Bytes
//! are appended at the head and read anywhere between the tail and the
//! head; the newest can be taken back (truncated) and the oldest let go
//! (the tail advanced). A block, once full, is handed to [`Blocks`], the
//! one interface a stream's blocks are written through and read back by;
//! the bytes of the block not yet full wait in a write buffer, and the
//! block read last is kept for the next read.
//!
//! VTE layers its stream three times over a file: the snake maps blocks
//! onto the file, the boa compresses and encrypts each block, and the file
//! stream buffers. Here the blocks stay in the memory of the daemon that
//! holds the terminal, which no other process can read (the study
//! rustterminal, section 3.4): no file, and no cipher. A block is its bytes
//! alone, with none of the boa's length, overwrite counter and tag.

use std::collections::VecDeque;

/// The bytes a block holds (VTE's `VTE_SNAKE_BLOCKSIZE`).
pub(crate) const BLOCK_SIZE: usize = 65_536;

/// The bytes `length` as an offset of a stream.
fn offset_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The full blocks of a stream, oldest first, each `BLOCK` bytes (VTE's
/// snake and boa, in memory): the one interface the stream's blocks are
/// written through and read back by.
#[derive(Debug, Clone)]
pub(crate) struct Blocks<const BLOCK: usize> {
    /// Where the oldest block held begins, a multiple of `BLOCK`.
    first: u64,
    /// The blocks held, from `first` on.
    held: VecDeque<Box<[u8]>>,
}

impl<const BLOCK: usize> Blocks<BLOCK> {
    /// The bytes of a block, as an offset.
    const SIZE: u64 = BLOCK as u64;

    /// No block.
    const fn new() -> Self {
        Self {
            first: 0,
            held: VecDeque::new(),
        }
    }

    /// Where the newest block held ends.
    fn end(&self) -> u64 {
        self.first + offset_of(self.held.len()) * Self::SIZE
    }

    /// The block at `offset`, if held.
    fn block(&self, offset: u64) -> Option<&[u8]> {
        let index = usize::try_from(offset.checked_sub(self.first)? / Self::SIZE).ok()?;
        self.held.get(index).map(AsRef::as_ref)
    }

    /// Writes `block` at `offset`, a multiple of `BLOCK`, in place of the
    /// blocks held from there on (VTE's `_vte_boa_write`, which appends at
    /// the head or overwrites a block a truncation left behind); a block
    /// written past a gap begins the blocks anew.
    fn write(&mut self, offset: u64, block: &[u8]) {
        self.truncate(offset);
        if self.end() != offset {
            self.held.clear();
            self.first = offset;
        }
        self.held.push_back(block.into());
    }

    /// Copies the block at `offset` into `out`, as much of it as `out`
    /// takes; whether it is held (VTE's `_vte_boa_read`).
    fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        let Some(block) = self.block(offset) else {
            return false;
        };
        for (target, &byte) in out.iter_mut().zip(block) {
            *target = byte;
        }
        true
    }

    /// Drops the blocks from `offset` on.
    fn truncate(&mut self, offset: u64) {
        let kept = offset.saturating_sub(self.first) / Self::SIZE;
        self.held
            .truncate(usize::try_from(kept).unwrap_or(usize::MAX));
    }

    /// Drops the blocks that end at `offset` or before, a multiple of
    /// `BLOCK` (VTE's `_vte_boa_advance_tail`).
    fn advance_tail(&mut self, offset: u64) {
        let dropped = offset.saturating_sub(self.first) / Self::SIZE;
        let held = offset_of(self.held.len());
        self.held
            .drain(..usize::try_from(dropped.min(held)).unwrap_or(usize::MAX));
        self.first += dropped * Self::SIZE;
    }

    /// Drops every block, the next to be written at `offset`, a multiple
    /// of `BLOCK` (VTE's `_vte_boa_reset`).
    fn reset(&mut self, offset: u64) {
        self.held.clear();
        self.first = offset;
    }
}

/// A stream (VTE's `VteFileStream`): its bytes from its tail to its head,
/// in blocks of `BLOCK` bytes.
#[derive(Debug, Clone)]
pub(crate) struct Stream<const BLOCK: usize = BLOCK_SIZE> {
    /// The full blocks.
    blocks: Blocks<BLOCK>,
    /// The block read last (VTE's `rbuf`).
    read_buffer: Vec<u8>,
    /// Where the block read last begins; none while `read_buffer` holds
    /// none (VTE's `rbuf_offset`, which says none by 1).
    read_offset: Option<u64>,
    /// The bytes of the block not yet full, from its beginning (VTE's
    /// `wbuf` and `wbuf_len`).
    write_buffer: Vec<u8>,
    /// Where the bytes held begin.
    tail: u64,
    /// Where the bytes held end.
    head: u64,
}

impl<const BLOCK: usize> Stream<BLOCK> {
    /// The bytes of a block, as an offset.
    const SIZE: u64 = BLOCK as u64;

    /// An empty stream (VTE's `_vte_file_stream_new`).
    pub(crate) const fn new() -> Self {
        const { assert!(BLOCK > 0, "a block holds one byte at least") };
        Self {
            blocks: Blocks::new(),
            read_buffer: Vec::new(),
            read_offset: None,
            write_buffer: Vec::new(),
            tail: 0,
            head: 0,
        }
    }

    /// Where the block holding `offset` begins (VTE's `ALIGN_BOA`).
    const fn align(offset: u64) -> u64 {
        offset / Self::SIZE * Self::SIZE
    }

    /// Where `offset` stands in its block (VTE's `MOD_BOA`).
    fn within(offset: u64) -> usize {
        usize::try_from(offset % Self::SIZE).unwrap_or(BLOCK)
    }

    /// Where the bytes held begin (VTE's `_vte_file_stream_tail`).
    pub(crate) const fn tail(&self) -> u64 {
        self.tail
    }

    /// Where the bytes held end, the next byte's offset (VTE's
    /// `_vte_file_stream_head`).
    pub(crate) const fn head(&self) -> u64 {
        self.head
    }

    /// Empties the stream, its bytes to go on from `offset` (VTE's
    /// `_vte_file_stream_reset`). VTE asks that `offset` be at the head or
    /// past it; an offset before it drops the bytes past it too.
    pub(crate) fn reset(&mut self, offset: u64) {
        self.blocks.reset(Self::align(offset));
        self.tail = offset;
        self.head = offset;
        // The block's bytes before `offset` are never read; VTE writes
        // them as zeros rather than leave what was there.
        self.write_buffer.clear();
        self.write_buffer.resize(Self::within(offset), 0);
        self.read_offset = None;
    }

    /// Copies the bytes from `offset` on into `data`; whether the stream
    /// holds them all (VTE's `_vte_file_stream_read`, which asserts that a
    /// read is wholly held or wholly not).
    pub(crate) fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(offset_of(data.len())) else {
            return false;
        };
        if offset < self.tail || end > self.head {
            return false;
        }
        let written = Self::align(self.head);
        let mut offset = offset;
        let mut data = data;
        while !data.is_empty() && offset < written {
            let aligned = Self::align(offset);
            if self.read_offset != Some(aligned) {
                self.read_buffer.resize(BLOCK, 0);
                if !self.blocks.read(aligned, &mut self.read_buffer) {
                    return false;
                }
                self.read_offset = Some(aligned);
            }
            let within = Self::within(offset);
            let length = (BLOCK - within).min(data.len());
            let (now, rest) = data.split_at_mut(length);
            now.copy_from_slice(&self.read_buffer[within..within + length]);
            offset += offset_of(length);
            data = rest;
        }
        if data.is_empty() {
            return true;
        }
        // The rest lies in the write buffer, which holds the bytes from the
        // last block's beginning to the head.
        let within = Self::within(offset);
        data.copy_from_slice(&self.write_buffer[within..within + data.len()]);
        true
    }

    /// Appends `data` at the head (VTE's `_vte_file_stream_append`).
    pub(crate) fn append(&mut self, data: &[u8]) {
        let mut data = data;
        while !data.is_empty() {
            let room = BLOCK - self.write_buffer.len();
            let (now, rest) = data.split_at(room.min(data.len()));
            self.write_buffer.extend_from_slice(now);
            if self.write_buffer.len() == BLOCK {
                self.blocks
                    .write(Self::align(self.head), &self.write_buffer);
                self.write_buffer.clear();
            }
            self.head += offset_of(now.len());
            data = rest;
        }
    }

    /// Takes back the bytes from `offset` on, the head moving back to it
    /// (VTE's `_vte_file_stream_truncate`). VTE asserts that `offset` lies
    /// between the tail and the head; an offset outside them is taken at
    /// the nearer.
    pub(crate) fn truncate(&mut self, offset: u64) {
        let offset = offset.clamp(self.tail, self.head);
        if offset < Self::align(self.head) {
            // The block the new head lies in is full and written: its
            // bytes go back to the write buffer, and it and the blocks
            // after it are dropped, to be written again.
            let aligned = Self::align(offset);
            self.write_buffer.clear();
            self.write_buffer.resize(BLOCK, 0);
            self.blocks.read(aligned, &mut self.write_buffer);
            self.blocks.truncate(aligned);
            if self.read_offset >= Some(aligned) {
                self.read_offset = None;
            }
        }
        self.write_buffer.truncate(Self::within(offset));
        self.head = offset;
    }

    /// Lets go of the bytes before `offset` (VTE's
    /// `_vte_file_stream_advance_tail`), the blocks that end there or
    /// before dropped. VTE asserts that `offset` lies between the tail and
    /// the head; an offset outside them is taken at the nearer.
    pub(crate) fn advance_tail(&mut self, offset: u64) {
        let offset = offset.clamp(self.tail, self.head);
        if Self::align(offset) > Self::align(self.tail) {
            self.blocks.advance_tail(Self::align(offset));
        }
        self.tail = offset;
    }
}

#[cfg(test)]
mod tests {
    use super::Stream;

    /// VTE's block in its stream's tests: a snake block of 10 bytes, less
    /// the boa's length, counter and tag of a byte each
    /// (`vtestream-file.h`, `VTESTREAM_MAIN`).
    const TEST_BLOCK: usize = 7;

    /// The stream of VTE's tests.
    type TestStream = Stream<TEST_BLOCK>;

    /// Asserts the stream's tail, head and bytes (VTE's `assert_stream`).
    #[track_caller]
    fn assert_stream(stream: &mut TestStream, tail: u64, head: u64, contents: &str) {
        assert_eq!((stream.tail(), stream.head()), (tail, head));
        let mut read = vec![0; contents.len()];
        assert!(stream.read(tail, &mut read));
        assert_eq!(read, contents.as_bytes());
    }

    /// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: VTE
    /// 0.80.1's `test_stream` (`vtestream-file.h`), its assertions of the
    /// stream, whole, in its order; those of the snake and the boa, the
    /// layers over a file and a cipher, have no counterpart here.
    #[test]
    fn the_stream_appends_truncates_advances_and_resets_as_vte_s_tests_say() {
        let mut stream = TestStream::new();
        // Append.
        stream.append(b"axolot");
        assert_stream(&mut stream, 0, 6, "axolot");
        stream.append(b"l");
        assert_stream(&mut stream, 0, 7, "axolotl");
        stream.append(b"beeee");
        assert_stream(&mut stream, 0, 12, "axolotlbeeee");
        stream.append(b"escat");
        assert_stream(&mut stream, 0, 17, "axolotlbeeeeescat");
        // Truncate.
        stream.truncate(14);
        assert_stream(&mut stream, 0, 14, "axolotlbeeeees");
        stream.truncate(10);
        assert_stream(&mut stream, 0, 10, "axolotlbee");
        // Overwrite with a shorter block.
        stream.append(b"eeeecat");
        assert_stream(&mut stream, 0, 17, "axolotlbeeeeeecat");
        // The block read last is forgotten on a truncation.
        let mut read = [0; 2];
        assert!(stream.read(12, &mut read));
        assert_eq!(stream.read_offset, Some(7));
        stream.truncate(13);
        assert_eq!(stream.read_offset, None);
        stream.append(b"zcat");
        assert!(stream.read(12, &mut read));
        assert_eq!(stream.read_offset, Some(7));
        assert_eq!(&read, b"ez");
        assert_stream(&mut stream, 0, 17, "axolotlbeeeeezcat");
        // Truncate again.
        stream.truncate(10);
        assert_stream(&mut stream, 0, 10, "axolotlbee");
        // Advance the tail.
        stream.advance_tail(6);
        assert_stream(&mut stream, 6, 10, "lbee");
        stream.advance_tail(7);
        assert_stream(&mut stream, 7, 10, "bee");
        // The tail and the head within one block of the stream.
        stream.advance_tail(9);
        assert_stream(&mut stream, 9, 10, "e");
        // The tail reaches the head.
        stream.advance_tail(10);
        assert_stream(&mut stream, 10, 10, "");
        // The snake's second state, in VTE.
        stream.append(b"eeeecatfish");
        stream.advance_tail(15);
        stream.append(b"dolphinechi");
        assert_stream(&mut stream, 15, 32, "atfishdolphinechi");
        // The tail and the head within one block.
        stream.advance_tail(30);
        assert_stream(&mut stream, 30, 32, "hi");
        stream.append(b"dna");
        assert_stream(&mut stream, 30, 35, "hidna");
        // Blocks written whole.
        stream.advance_tail(35);
        stream.append(b"flickergrizzly");
        assert_stream(&mut stream, 35, 49, "flickergrizzly");
        stream.append(b"hamster");
        assert_stream(&mut stream, 35, 56, "flickergrizzlyhamster");
        stream.advance_tail(49);
        assert_stream(&mut stream, 49, 56, "hamster");
        // The snake's second, third and fourth states, in VTE.
        stream.append(b"ibexxxx");
        assert_stream(&mut stream, 49, 63, "hamsteribexxxx");
        stream.append(b"jjjjjjj");
        assert_stream(&mut stream, 49, 70, "hamsteribexxxxjjjjjjj");
        stream.append(b"karakul");
        assert_stream(&mut stream, 49, 77, "hamsteribexxxxjjjjjjjkarakul");
        stream.advance_tail(56);
        assert_stream(&mut stream, 56, 77, "ibexxxxjjjjjjjkarakul");
        stream.append(b"llllama");
        assert_stream(&mut stream, 56, 84, "ibexxxxjjjjjjjkarakulllllama");
        // A reset to the middle of a block.
        stream.reset(88);
        stream.append(b"kat");
        assert_stream(&mut stream, 88, 91, "kat");
        // A reset to a block's beginning.
        stream.reset(175);
        stream.append(b"zebraaa");
        assert_stream(&mut stream, 175, 182, "zebraaa");
        // VTE's bug 748484
        // (<https://bugzilla.gnome.org/show_bug.cgi?id=748484>): a
        // truncation across a block's beginning, then a reset.
        stream.truncate(178);
        assert_stream(&mut stream, 175, 178, "zeb");
        stream.reset(178);
        assert_stream(&mut stream, 178, 178, "");
        stream.append(b"raaa");
        assert_stream(&mut stream, 178, 182, "raaa");
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle:
    /// specification -- VTE's `_vte_file_stream_read` answers false for a
    /// read not held, and asserts where VTE's callers never go: a read
    /// partly held, a truncation or an advance past the ends, a reset
    /// before the head; each is answered here.
    #[test]
    fn a_read_outside_the_stream_is_refused_and_moves_past_its_ends_are_kept_to_them() {
        let mut stream = TestStream::new();
        stream.append(b"abcdefghij");
        let mut read = [0; 4];
        assert!(!stream.read(8, &mut read), "past the head");
        assert!(!stream.read(u64::MAX, &mut read), "an offset that wraps");
        stream.advance_tail(8);
        assert!(!stream.read(7, &mut read[..2]), "before the tail");
        assert!(stream.read(8, &mut read[..2]));
        assert_eq!(&read[..2], b"ij");
        stream.advance_tail(3);
        assert_eq!(stream.tail(), 8, "an advance before the tail stays");
        stream.advance_tail(40);
        assert_eq!(stream.tail(), 10, "an advance past the head stops there");
        stream.truncate(2);
        assert_eq!(
            stream.head(),
            10,
            "a truncation before the tail stops there"
        );
        stream.truncate(40);
        assert_eq!(stream.head(), 10);
        stream.append(b"klmnopq");
        assert_stream(&mut stream, 10, 17, "klmnopq");
        stream.reset(3);
        stream.append(b"xyzw");
        assert_stream(&mut stream, 3, 7, "xyzw");
        // A block the stream no longer holds is not read.
        stream.blocks.reset(70);
        stream.read_offset = None;
        assert!(!stream.read(3, &mut read));
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: the bytes
    /// appended -- a read that ends within a block written whole, before
    /// the write buffer, gives its bytes whatever the write buffer holds,
    /// and a truncation within a later block keeps the block read last.
    #[test]
    fn a_read_ending_in_a_block_before_the_last_gives_its_bytes() {
        let mut stream = TestStream::new();
        stream.append(b"axolotlbe");
        let mut read = [0; 4];
        assert!(stream.read(0, &mut read), "ends within the first block");
        assert_eq!(&read, b"axol");
        stream.append(b"eeeescatfish");
        assert!(stream.read(5, &mut read), "ends within the second block");
        assert_eq!(&read, b"tlbe");
        assert!(stream.read(0, &mut read[..2]));
        assert_eq!(stream.read_offset, Some(0));
        stream.truncate(17);
        assert_eq!(stream.read_offset, Some(0), "a block before the cut");
        assert_stream(&mut stream, 0, 17, "axolotlbeeeeescat");
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle:
    /// specification -- a block written past a gap in the blocks begins
    /// them anew; the blocks are VTE's snake and boa, kept in memory.
    #[test]
    fn a_block_written_past_a_gap_begins_the_blocks_anew() {
        let mut blocks = super::Blocks::<TEST_BLOCK>::new();
        blocks.write(0, b"abcdefg");
        blocks.write(21, b"hijklmn");
        let mut out = [0; TEST_BLOCK];
        assert!(!blocks.read(0, &mut out));
        assert!(blocks.read(21, &mut out));
        assert_eq!(&out, b"hijklmn");
        assert_eq!(blocks.end(), 28);
        blocks.advance_tail(100);
        assert_eq!((blocks.first, blocks.end()), (98, 98));
    }
}

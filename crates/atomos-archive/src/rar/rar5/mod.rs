// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0, adopted and changed for atomos as decision 0339
// records, which ported libarchive's archive_read_support_format_rar5.c (libarchive 3.8.11): the
// decompression functions (init_unpack, create_decode_tables, decode_number, parse_tables,
// parse_block_header, parse_filter_data, parse_filter, decode_code_length, copy_string,
// do_uncompress_block, process_block, apply_filters, run_filter, the delta, E8/E9 and ARM
// filters, push_data and do_uncompress_file).
//
// Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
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
//
// Changed after libarchive 3.8.11 as libarchive 3.8.12 changed it: a
// Huffman table is checked before it is built (#3909), and a solid
// stream's window never shrinks and grows keeping its history (#3898).

//! The RAR 5 decoder: LZSS over a window of 128 KiB to 4 GiB, Huffman
//! tables per block, and the delta, x86 and ARM filters -- its window, its
//! tables and its distances carried on across the files of a solid stream.

pub(crate) mod header;

use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Seek};

use crate::limits::Limits;
use crate::rar::archive::Sink;
use crate::rar::packed::Packed;
use crate::rar::signature::filled;
use crate::rar::{Error, Unsupported};

/// The symbols of the table that codes the other tables' lengths.
const LENGTH_SYMBOLS: usize = 20;
/// The literal table's symbols: 256 bytes, a filter, four repeats and 44
/// lengths of a match.
const LITERALS: usize = 306;
/// The distance table's.
const DISTANCES: usize = 64;
/// The low distance table's.
const LOW_DISTANCES: usize = 16;
/// The repeat table's: lengths of a repeated distance.
const REPEATS: usize = 44;
/// The lengths of all four tables a block may carry.
const ALL_LENGTHS: usize = LITERALS + DISTANCES + LOW_DISTANCES + REPEATS;

/// The most filters waiting at once: libarchive's queue holds 8192.
const FILTERS_MOST: usize = 8192;
/// The longest block a filter may change: 4 MiB.
const FILTER_BLOCK_MOST: usize = 0x40_0000;
/// The longest compressed block: three bytes give its size.
const BLOCK_MOST: usize = 0xff_ffff;
/// Bytes after a block for the bit reader to read ahead into: it reads
/// up to four bytes past the byte it stands at.
const PADDING: usize = 8;
/// What a decoder holds beside its window, at most: a filter's block, the
/// block being decoded and its padding.
const BESIDE_WINDOW: u64 = (FILTER_BLOCK_MOST + BLOCK_MOST + PADDING) as u64;
/// The smallest window: the dictionary of size code 0.
const SMALLEST_WINDOW: u64 = 0x2_0000;
/// The largest window: compression version 0's largest dictionary.
const LARGEST_WINDOW: u64 = 4 << 30;

/// The place in a window of mask `mask` of the byte at `position` of the
/// stream.
#[expect(
    clippy::cast_possible_truncation,
    reason = "masked to the window, whose length is a usize"
)]
fn place(position: u64, mask: u64) -> usize {
    (position & mask) as usize
}

/// `window` held to the format -- a power of two from 128 KiB to 4 GiB --
/// and, with `held` bytes the decoder holds already and what it holds
/// beside its window, to `memory`: its length.
fn window_length(window: u64, held: u64, memory: u64) -> Result<usize, Error> {
    if !(SMALLEST_WINDOW..=LARGEST_WINDOW).contains(&window) || !window.is_power_of_two() {
        return Err(Error::Field {
            structure: "RAR 5 file header",
            field: "dictionary",
            found: window,
            expected: "a power of two from 128 KiB to 4 GiB",
        });
    }
    // At most 4 GiB twice and some mebibytes: no overflow.
    let needed = window + held + BESIDE_WINDOW;
    match usize::try_from(window) {
        Ok(length) if needed <= memory => Ok(length),
        _ => Err(Error::Memory {
            what: "dictionary",
            found: needed,
            limit: memory,
        }),
    }
}

/// Fills `into` from `input`, or answers that it ends inside `structure`.
fn take(input: &mut impl Read, into: &mut [u8], structure: &'static str) -> Result<(), Error> {
    if filled(input, into)? < into.len() {
        return Err(Error::Short(structure));
    }
    Ok(())
}

/// The four filters RAR 5 names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterKind {
    /// Bytes stored as differences, channel by channel.
    Delta,
    /// x86's relative calls made absolute.
    E8,
    /// x86's relative calls and jumps made absolute.
    E8E9,
    /// ARM's relative branches made absolute.
    Arm,
}

/// A filter waiting for the block it changes to be decoded.
#[derive(Debug, Clone, Copy)]
struct Filter {
    /// Which.
    kind: FilterKind,
    /// The delta filter's channels, 1 to 32; 0 for the others.
    channels: usize,
    /// Where its block begins in the file's bytes.
    start: u64,
    /// How long its block is, 4 bytes to 4 MiB.
    length: usize,
}

/// A Huffman decode table, as libarchive's `create_decode_tables` makes
/// it: a quick lookup of the first 10 bits (the literal table) or 7, and
/// the canonical code's limits for longer codes.
#[derive(Debug, Clone)]
pub(crate) struct DecodeTable {
    /// How many symbols it codes.
    size: usize,
    /// For each length, the lowest 16-bit field of a longer code.
    decode_len: [usize; 16],
    /// For each length, where its symbols begin in `decode_num`.
    decode_pos: [usize; 16],
    /// How many bits the quick lookup takes.
    quick_bits: usize,
    /// The code length of each quick field.
    quick_len: [u8; 1 << 10],
    /// The symbol of each quick field.
    quick_num: [u16; 1 << 10],
    /// The symbols in the canonical code's order.
    decode_num: [u16; LITERALS],
}

impl DecodeTable {
    /// The zeroed table libarchive starts from: it decodes every field as
    /// the symbol 0.
    pub(crate) fn zeroed() -> Self {
        Self {
            size: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: [0; 1 << 10],
            quick_num: [0; 1 << 10],
            decode_num: [0; LITERALS],
        }
    }

    /// Builds the table of the code `lengths` gives each symbol, 0 for a
    /// symbol not coded (libarchive's `create_decode_tables`, only the low
    /// four bits of a length counted). `false`, the table left as it was,
    /// where the lengths oversubscribe the code space -- checked before
    /// the table is touched, as libarchive 3.8.12 does (#3909) -- or where
    /// there are more lengths than the literal table's, which no RAR 5
    /// table has.
    pub(crate) fn create(&mut self, lengths: &[u8]) -> bool {
        if lengths.len() > LITERALS {
            return false;
        }
        let mut counts = [0usize; 16];
        for &length in lengths {
            counts[usize::from(length & 15)] += 1;
        }
        counts[0] = 0;
        // At most 306 codes of 15 bits: the sum stays far within usize.
        let space = counts[1..]
            .iter()
            .fold(0, |space, &count| (space + count) << 1);
        if space > 1 << 16 {
            return false;
        }
        self.decode_num = [0; LITERALS];
        self.size = lengths.len();
        self.quick_bits = if lengths.len() == LITERALS { 10 } else { 7 };
        self.decode_len[0] = 0;
        self.decode_pos[0] = 0;
        let mut upper = 0;
        for length in 1..16 {
            upper += counts[length];
            self.decode_len[length] = upper << (16 - length);
            self.decode_pos[length] = self.decode_pos[length - 1] + counts[length - 1];
            upper <<= 1;
        }
        let mut next = self.decode_pos;
        for (symbol, &length) in (0u16..).zip(lengths) {
            let length = usize::from(length & 15);
            if length > 0 {
                // Below `decode_pos[length] + counts[length]`, which is at
                // most the number of lengths: within `decode_num`.
                self.decode_num[next[length]] = symbol;
                next[length] += 1;
            }
        }
        self.quick_table();
        true
    }

    /// Fills the quick lookup, as libarchive does.
    fn quick_table(&mut self) {
        let fields = 1usize << self.quick_bits;
        let mut length = 1u8;
        let quick = self.quick_len.iter_mut().zip(self.quick_num.iter_mut());
        for (code, (quick_length, quick_number)) in quick.take(fields).enumerate() {
            let field = code << (16 - self.quick_bits);
            while length < 16 && field >= self.decode_len[usize::from(length)] {
                length += 1;
            }
            *quick_length = length;
            let at = usize::from(length);
            // `decode_len` never falls as the length grows, and the field
            // passed the length before: the difference is never negative.
            let distance = field.saturating_sub(self.decode_len[at - 1]) >> (16 - at);
            let position = self.decode_pos[at & 15] + distance;
            *quick_number = if at < 16 && position < self.size {
                self.decode_num[position]
            } else {
                0
            };
        }
    }

    /// The table built of `lengths`, or a refusal that names `structure`.
    fn built(&mut self, lengths: &[u8], structure: &'static str) -> Result<(), Error> {
        if self.create(lengths) {
            Ok(())
        } else {
            Err(Error::Malformed {
                structure,
                fault: "does not form a prefix code: its lengths oversubscribe the code space",
            })
        }
    }
}

/// The five tables of a stream.
#[derive(Debug)]
struct Tables {
    /// The table of the other tables' lengths.
    lengths: DecodeTable,
    /// The literals', the filter's, the repeats' and the matches' lengths.
    literals: DecodeTable,
    /// The matches' distance slots.
    distances: DecodeTable,
    /// The low four bits of long distances.
    low_distances: DecodeTable,
    /// The lengths of repeated distances.
    repeats: DecodeTable,
}

impl Tables {
    /// The five zeroed tables a stream starts from.
    fn zeroed() -> Self {
        Self {
            lengths: DecodeTable::zeroed(),
            literals: DecodeTable::zeroed(),
            distances: DecodeTable::zeroed(),
            low_distances: DecodeTable::zeroed(),
            repeats: DecodeTable::zeroed(),
        }
    }
}

/// The compressed block being decoded and the bit it stands at.
#[derive(Debug)]
struct Block {
    /// Its bytes, and `PADDING` zeros after them.
    bytes: Vec<u8>,
    /// How many bytes it has.
    size: usize,
    /// The byte it stands at (libarchive's `in_addr`).
    at: usize,
    /// The bit in that byte, 0 to 7 (`bit_addr`).
    bit: usize,
    /// Its header's flags: the bits used of its last byte in the low three.
    flags: u8,
}

impl Block {
    /// The 32 bits after the bit it stands at.
    fn read_bits_32(&self) -> Result<u32, Error> {
        let bytes = self
            .bytes
            .get(self.at..self.at + 5)
            .filter(|_| self.at < self.size)
            .ok_or(Error::Short("RAR 5 compressed block"))?;
        let high = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) << self.bit;
        Ok(high | (u32::from(bytes[4]) >> (8 - self.bit)))
    }

    /// The 16 bits after the bit it stands at.
    fn read_bits_16(&self) -> Result<u16, Error> {
        let bytes = self
            .bytes
            .get(self.at..self.at + 3)
            .filter(|_| self.at < self.size)
            .ok_or(Error::Short("RAR 5 compressed block"))?;
        let bits = ((u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]))
            >> (8 - self.bit);
        Ok((bits & 0xffff) as u16)
    }

    /// Passes over `bits` bits.
    fn skip_bits(&mut self, bits: usize) {
        let total = self.bit + bits;
        self.at += total >> 3;
        self.bit = total & 7;
    }

    /// The next `count` bits, 1 to 16, read and passed over.
    fn read_consume_bits(&mut self, count: usize) -> Result<usize, Error> {
        let value = usize::from(self.read_bits_16()?);
        self.skip_bits(count);
        Ok(value >> (16 - count))
    }

    /// The next symbol of `table`, as libarchive's `decode_number` reads
    /// it: a field outside the table's symbols reads as its first.
    fn decode_number(&mut self, table: &DecodeTable) -> Result<u16, Error> {
        let field = usize::from(self.read_bits_16()? & 0xfffe);
        if field < table.decode_len[table.quick_bits] {
            // Below 2^16: `code` is below 2^quick_bits, within the lookup.
            let code = field >> (16 - table.quick_bits);
            self.skip_bits(usize::from(table.quick_len[code]));
            return Ok(table.quick_num[code]);
        }
        let bits = (table.quick_bits + 1..15)
            .find(|&length| field < table.decode_len[length])
            .unwrap_or(15);
        self.skip_bits(bits);
        // The field passed `decode_len[bits - 1]`: never negative.
        let distance = field.saturating_sub(table.decode_len[bits - 1]) >> (16 - bits);
        let position = table.decode_pos[bits] + distance;
        let position = if position < table.size { position } else { 0 };
        Ok(table.decode_num[position])
    }

    /// Whether its bits are used up: past its last byte, or at the bits
    /// its header says that byte uses.
    fn finished(&self) -> bool {
        let bit_size = 1 + usize::from(self.flags & 7);
        self.size == 0
            || self.at > self.size - 1
            || (self.at == self.size - 1 && self.bit >= bit_size)
    }
}

/// Where a decoder stands, which a round that makes progress changes: the
/// bytes written and decoded, the input left, the bit in the block and the
/// filters waiting.
type Mark = (u64, u64, u64, usize, usize, usize);

/// The stall detector: a decoder that stands where it stood for three
/// rounds in a row is stopped, whatever the cause -- each round must read
/// input or write output.
#[derive(Debug, Default)]
struct Stall {
    /// Where the decoder stood at the last round.
    last: Option<Mark>,
    /// How many rounds in a row left it there.
    rounds: u32,
}

impl Stall {
    /// Where the decoder stands at the start of a round, `now`, held to
    /// where it stood.
    fn check(&mut self, now: Mark) -> Result<(), Error> {
        if self.last == Some(now) {
            self.rounds += 1;
            if self.rounds > 2 {
                return Err(Error::Malformed {
                    structure: "RAR 5 compressed stream",
                    fault: "makes no progress: three rounds of the decoder read and wrote nothing",
                });
            }
        } else {
            self.rounds = 0;
        }
        self.last = Some(now);
        Ok(())
    }
}

/// The RAR 5 decoder: its window, its tables and its distances carry on
/// across the files of a solid stream.
pub(crate) struct Decoder {
    /// The window: the last bytes decoded, a power of two of them.
    window: Vec<u8>,
    /// The window's length less one.
    mask: u64,
    /// The memory a decoder may hold, which a grown window is held to.
    memory: u64,
    /// How many bytes from the window's start may be other than zero:
    /// the bytes decoded since it was last zeroed, or all of it once it
    /// grew. A new stream zeroes these alone (review finding 12: zeroing
    /// the whole window for each of many small files is work no input
    /// pays for).
    touched: u64,
    /// Where in the stream the file being decoded begins.
    solid_offset: u64,
    /// The file's bytes decoded into the window (libarchive's `write_ptr`).
    produced: u64,
    /// The file's bytes written on (`last_write_ptr`).
    emitted: u64,
    /// The file's size.
    size: u64,
    /// The filters waiting, in order.
    filters: VecDeque<Filter>,
    /// Where the last filter's block begins.
    last_filter_start: u64,
    /// How long it is.
    last_filter_length: u64,
    /// The last four distances, the latest first.
    distances: [u64; 4],
    /// The last match's length.
    last_length: usize,
    /// The tables.
    tables: Box<Tables>,
    /// The block being decoded.
    block: Block,
    /// Whether the block's bits are used up, so that the next round reads
    /// a block.
    block_done: bool,
    /// Whether no filter could run at the last round, so that the next one
    /// decodes.
    filters_applied: bool,
    /// The buffer a filter writes into, kept for the next.
    filtered: Vec<u8>,
}

impl fmt::Debug for Decoder {
    /// Its sizes and where it stands, never its window's bytes.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Decoder")
            .field("window", &self.window.len())
            .field("produced", &self.produced)
            .field("emitted", &self.emitted)
            .field("size", &self.size)
            .field("filters", &self.filters.len())
            .finish_non_exhaustive()
    }
}

/// What one round of the decoder did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// It went on; another round follows.
    Again,
    /// The file's last block made no more data.
    Ended,
}

impl Decoder {
    /// A decoder with a zeroed window of `window` bytes, a power of two
    /// from 128 KiB to 4 GiB, held to `limits.memory` with what it holds
    /// beside the window.
    ///
    /// # Errors
    ///
    /// [`Error::Field`] for a window the format does not allow,
    /// [`Error::Memory`] for one larger than the limit.
    pub(crate) fn new(window: u64, limits: &Limits) -> Result<Self, Error> {
        let length = window_length(window, 0, limits.memory)?;
        Ok(Self {
            window: vec![0u8; length],
            mask: window - 1,
            memory: limits.memory,
            touched: 0,
            solid_offset: 0,
            produced: 0,
            emitted: 0,
            size: 0,
            filters: VecDeque::new(),
            last_filter_start: 0,
            last_filter_length: 0,
            distances: [0; 4],
            last_length: 0,
            tables: Box::new(Tables::zeroed()),
            block: Block {
                bytes: Vec::new(),
                size: 0,
                at: 0,
                bit: 0,
                flags: 0,
            },
            block_done: true,
            filters_applied: true,
            filtered: Vec::new(),
        })
    }

    /// The window's length.
    fn window_size(&self) -> u64 {
        self.mask + 1
    }

    /// The window grown to `window` bytes, held as [`Decoder::new`] holds
    /// it and, with the window it replaces, to the memory limit; the
    /// history moved to where the larger mask expects it (libarchive
    /// 3.8.12, #3898): the byte at stream position `p` lies at `p & mask`,
    /// so each of the last old-window's bytes before the position the
    /// decoder stands at moves from `(position - i) & old_mask` to
    /// `(position - i) & new_mask`, for `i` from 1 to the old length.
    fn grow(&mut self, window: u64) -> Result<(), Error> {
        let old = self.window.len();
        let length = window_length(window, self.window_size(), self.memory)?;
        let mut grown = vec![0u8; length];
        let position = self.solid_offset.wrapping_add(self.produced);
        let old_at = place(position, self.mask);
        let new_at = place(position, window - 1);
        // Both lengths are powers of two and the new one the larger, so the
        // old one divides it: `new_at` is `old_at` plus a multiple of the
        // old length. The bytes before the position that lie at
        // `old[..old_at]` go right before `new_at`; those at `old[old_at..]`
        // right before them, which wraps to the end of the new window only
        // where `new_at` is `old_at`, and then ends at the new window's end.
        grown[new_at - old_at..new_at].copy_from_slice(&self.window[..old_at]);
        let before = (new_at + length - old) & (length - 1);
        grown[before..before + (old - old_at)].copy_from_slice(&self.window[old_at..]);
        self.window = grown;
        self.mask = window - 1;
        self.touched = u64::MAX;
        Ok(())
    }

    /// The decoder made new for a stream of `window` bytes, as
    /// [`Decoder::new`] makes one, its window kept where it has that
    /// length and zeroed as far as it was written; otherwise dropped before
    /// the new one is made, so that two are never held at once.
    fn restart(&mut self, window: u64) -> Result<(), Error> {
        let length = window_length(window, 0, self.memory)?;
        if length == self.window.len() {
            let touched =
                usize::try_from(self.touched).map_or(length, |touched| touched.min(length));
            self.window[..touched].fill(0);
        } else {
            // The old window is dropped before the new one is made.
            self.window = Vec::new();
            self.window = vec![0u8; length];
        }
        self.mask = window - 1;
        self.touched = 0;
        self.solid_offset = 0;
        self.produced = 0;
        self.distances = [0; 4];
        self.last_length = 0;
        *self.tables = Tables::zeroed();
        Ok(())
    }

    /// Decodes one file of `size` bytes, stored in `input`, into `sink`.
    /// `solid` continues the stream of the file this decoder decoded
    /// before, and a dictionary of `window` bytes larger than its window
    /// grows it while a smaller one leaves it, as libarchive 3.8.12 does
    /// (#3898); otherwise a new stream begins, as in a new decoder of
    /// `window` bytes, whose window is reused where it fits.
    ///
    /// # Errors
    ///
    /// [`Error`], naming what in the stream is wrong; a window it cannot
    /// grow to as [`Decoder::new`] refuses one.
    pub(crate) fn decode_file(
        &mut self,
        input: &mut Packed<'_, impl Read + Seek>,
        size: u64,
        window: u64,
        solid: bool,
        sink: &mut Sink<'_>,
    ) -> Result<(), Error> {
        self.touched = self.touched.saturating_add(self.produced);
        if !solid {
            self.restart(window)?;
        } else if window > self.window_size() {
            self.grow(window)?;
        }
        // libarchive's reset_file_context. Positions in the stream matter
        // only below the window's mask: the offset wraps as libarchive's
        // does.
        self.solid_offset = self.solid_offset.wrapping_add(self.produced);
        self.produced = 0;
        self.emitted = 0;
        self.size = size;
        self.filters.clear();
        self.last_filter_start = 0;
        self.last_filter_length = 0;
        self.block_done = true;
        self.filters_applied = true;
        let mut stall = Stall::default();
        loop {
            if self.emitted == size && input.remaining() == 0 && self.block_done {
                return Ok(());
            }
            stall.check((
                self.emitted,
                self.produced,
                input.remaining(),
                self.block.at,
                self.block.bit,
                self.filters.len(),
            ))?;
            if self.do_uncompress_file(input, sink)? == Step::Ended {
                return Ok(());
            }
        }
    }

    /// One round: a block decoded where no filter waits to run, a filter
    /// run or the bytes before it written, and what is decoded and needs
    /// no filter written (libarchive's `do_uncompress_file`).
    fn do_uncompress_file(
        &mut self,
        input: &mut Packed<'_, impl Read + Seek>,
        sink: &mut Sink<'_>,
    ) -> Result<Step, Error> {
        if self.filters_applied {
            // Again only where a block made no data: a block of filters
            // alone, common in large files. Each turn reads a block.
            loop {
                self.process_block(input)?;
                if self.emitted != self.produced {
                    break;
                }
                if self.block.flags & 0x40 != 0 && self.block_done {
                    return Ok(Step::Ended);
                }
                if input.remaining() == 0 && self.block_done {
                    break;
                }
            }
        }
        if self.apply_filters(sink)? {
            return Ok(Step::Again);
        }
        let end = self
            .filters
            .front()
            .map_or(self.produced, |filter| filter.start.min(self.produced));
        if end > self.emitted {
            self.emit(end, sink)?;
        }
        Ok(Step::Again)
    }

    /// Reads the next block where the last one is used up, its tables
    /// with it, and decodes it on (libarchive's `process_block` and
    /// `parse_block_header`; a block across volumes is one in `input`).
    fn process_block(&mut self, input: &mut Packed<'_, impl Read + Seek>) -> Result<(), Error> {
        if self.block_done {
            let mut head = [0u8; 2];
            take(input, &mut head, "RAR 5 compressed block header")?;
            let flags = head[0];
            let size_length = usize::from((flags >> 3) & 7) + 1;
            if size_length > 3 {
                return Err(Error::Field {
                    structure: "RAR 5 compressed block header",
                    field: "size's length",
                    found: size_length as u64,
                    expected: "1 to 3 bytes",
                });
            }
            let mut size = [0u8; 3];
            take(
                input,
                &mut size[..size_length],
                "RAR 5 compressed block header",
            )?;
            let computed = 0x5a ^ flags ^ size[0] ^ size[1] ^ size[2];
            if computed != head[1] {
                return Err(Error::HeaderChecksum {
                    header: "RAR 5 compressed block header",
                    stored: u32::from(head[1]),
                    computed: u32::from(computed),
                });
            }
            let length =
                usize::from(size[0]) | (usize::from(size[1]) << 8) | (usize::from(size[2]) << 16);
            // At most BLOCK_MOST, which the window's memory bound counts.
            self.block.bytes.clear();
            self.block.bytes.resize(length + PADDING, 0);
            take(
                input,
                &mut self.block.bytes[..length],
                "RAR 5 compressed block",
            )?;
            self.block.size = length;
            self.block.at = 0;
            self.block.bit = 0;
            self.block.flags = flags;
            self.block_done = false;
            if flags & 0x80 != 0 {
                self.parse_tables()?;
            }
        }
        self.do_uncompress_block()
    }

    /// The block's tables: the lengths of the table of lengths, four bits
    /// each with a run of zeros escaped, then the four tables' lengths in
    /// that code (libarchive's `parse_tables`).
    fn parse_tables(&mut self) -> Result<(), Error> {
        /// The nibble that escapes a 15 or a run of zeros.
        const ESCAPE: u8 = 15;
        let block = &mut self.block;
        let mut lengths = [0u8; LENGTH_SYMBOLS];
        let mut written = 0;
        let mut at = 0;
        let mut high = true;
        while written < LENGTH_SYMBOLS {
            if at >= block.size {
                return Err(Error::Short("RAR 5 Huffman table"));
            }
            let value = nibble(&block.bytes, &mut at, &mut high);
            if value == ESCAPE {
                // `at` is at most the block's size here: within its padding.
                let count = nibble(&block.bytes, &mut at, &mut high);
                if count == 0 {
                    lengths[written] = ESCAPE;
                    written += 1;
                } else {
                    // The lengths start as zeros: a run moves on past them.
                    written = (written + usize::from(count) + 2).min(LENGTH_SYMBOLS);
                }
            } else {
                lengths[written] = value;
                written += 1;
            }
        }
        block.at = at;
        block.bit = if high { 0 } else { 4 };
        self.tables
            .lengths
            .built(&lengths, "RAR 5 table of code lengths")?;
        let mut all = [0u8; ALL_LENGTHS];
        let mut given = 0;
        while given < ALL_LENGTHS {
            let symbol = block.decode_number(&self.tables.lengths)?;
            // The table of lengths codes symbols below 20.
            match u8::try_from(symbol) {
                Ok(length @ 0..=15) => {
                    all[given] = length;
                    given += 1;
                }
                Ok(code @ (16 | 17)) => {
                    let count = run(block, code == 16)?;
                    if given == 0 {
                        return Err(Error::Malformed {
                            structure: "RAR 5 Huffman table",
                            fault: "repeats a length before any is given",
                        });
                    }
                    let end = (given + count).min(ALL_LENGTHS);
                    let previous = all[given - 1];
                    all[given..end].fill(previous);
                    given = end;
                }
                // The lengths start as zeros: a run moves on past them.
                _ => given = (given + run(block, symbol == 18)?).min(ALL_LENGTHS),
            }
        }
        let (literals, rest) = all.split_at(LITERALS);
        let (distances, rest) = rest.split_at(DISTANCES);
        let (low_distances, repeats) = rest.split_at(LOW_DISTANCES);
        let tables = &mut self.tables;
        tables.literals.built(literals, "RAR 5 literal table")?;
        tables.distances.built(distances, "RAR 5 distance table")?;
        tables
            .low_distances
            .built(low_distances, "RAR 5 low distance table")?;
        tables.repeats.built(repeats, "RAR 5 repeat table")
    }

    /// A filter's number: two bits give how many bytes, one to four, then
    /// the bytes, the lowest first (libarchive's `parse_filter_data`).
    fn filter_number(&mut self) -> Result<usize, Error> {
        let count = self.block.read_consume_bits(2)? + 1;
        let mut value = 0;
        for index in 0..count {
            let [byte, _] = self.block.read_bits_16()?.to_be_bytes();
            value |= usize::from(byte) << (index * 8);
            self.block.skip_bits(8);
        }
        Ok(value)
    }

    /// A filter defined: its block's start and length, its type and a
    /// delta filter's channels (libarchive's `parse_filter`).
    fn parse_filter(&mut self) -> Result<(), Error> {
        let start = self.filter_number()?;
        let length = self.filter_number()?;
        let [kind, _] = self.block.read_bits_16()?.to_be_bytes();
        let kind = kind >> 5;
        self.block.skip_bits(3);
        let start = (start as u64).saturating_add(self.produced);
        if !(4..=FILTER_BLOCK_MOST).contains(&length) || length as u64 > self.window_size() >> 1 {
            return Err(Error::Field {
                structure: "RAR 5 filter",
                field: "block's length",
                found: length as u64,
                expected: "4 bytes to 4 MiB, and at most half the window",
            });
        }
        if self.last_filter_start != 0
            && self.last_filter_length != 0
            && start
                < self
                    .last_filter_start
                    .saturating_add(self.last_filter_length)
        {
            return Err(Error::Malformed {
                structure: "RAR 5 filter",
                fault: "begins inside the block of the filter before it",
            });
        }
        if self.filters.len() >= FILTERS_MOST {
            return Err(Error::Malformed {
                structure: "RAR 5 compressed stream",
                fault: "has more than 8192 filters waiting at once",
            });
        }
        // libarchive refuses another type when the filter is to run; here
        // it is refused when it is read.
        let kind = match kind {
            0 => FilterKind::Delta,
            1 => FilterKind::E8,
            2 => FilterKind::E8E9,
            3 => FilterKind::Arm,
            other => return Err(Error::Unsupported(Unsupported::Filter(other))),
        };
        self.last_filter_start = start;
        self.last_filter_length = length as u64;
        let channels = if kind == FilterKind::Delta {
            self.block.read_consume_bits(5)? + 1
        } else {
            0
        };
        self.filters.push_back(Filter {
            kind,
            channels,
            start,
            length,
        });
        Ok(())
    }

    /// A match's length from its `code`, 0 to 43, and the bits after it
    /// (libarchive's `decode_code_length`).
    fn code_length(&mut self, code: u16) -> Result<usize, Error> {
        if code < 8 {
            return Ok(2 + usize::from(code));
        }
        // A code below 44: at most nine bits more.
        let bits = usize::from(code / 4 - 1);
        let base = 2 + (usize::from(4 | (code & 3)) << bits);
        Ok(base + self.block.read_consume_bits(bits)?)
    }

    /// Whether `count` more bytes fit the file's size, which no decoded
    /// byte passes.
    fn room(&self, count: u64) -> Result<(), Error> {
        if count > self.size.saturating_sub(self.produced) {
            return Err(Error::Malformed {
                structure: "RAR 5 compressed stream",
                fault: "decodes more bytes than its file's size",
            });
        }
        Ok(())
    }

    /// Copies `length` bytes from `distance` back (libarchive's
    /// `copy_string`): at once where neither run wraps nor they overlap,
    /// byte by byte otherwise, as an overlapping copy repeats its bytes.
    fn copy_string(&mut self, length: usize, distance: u64) -> Result<(), Error> {
        let count = length as u64;
        self.room(count)?;
        let position = self.solid_offset.wrapping_add(self.produced);
        let to = place(position, self.mask);
        let from = place(position.wrapping_sub(distance), self.mask);
        let size = self.window.len();
        if to + length <= size && from + length <= size {
            if distance >= count && (from + length <= to || to + length <= from) {
                self.window.copy_within(from..from + length, to);
            } else {
                for offset in 0..length {
                    self.window[to + offset] = self.window[from + offset];
                }
            }
        } else {
            for offset in 0..count {
                let target = place(position.wrapping_add(offset), self.mask);
                let source = place(
                    position.wrapping_add(offset).wrapping_sub(distance),
                    self.mask,
                );
                self.window[target] = self.window[source];
            }
        }
        self.produced += count;
        Ok(())
    }

    /// Decodes the block on until it is used up, or until the bytes
    /// decoded and not written pass half the window (libarchive's
    /// `do_uncompress_block`). Each turn reads at least one bit.
    fn do_uncompress_block(&mut self) -> Result<(), Error> {
        loop {
            // `emitted` never passes `produced`.
            if self.produced - self.emitted > self.window_size() >> 1 {
                return Ok(());
            }
            if self.block.finished() {
                self.block_done = true;
                return Ok(());
            }
            let symbol = self.block.decode_number(&self.tables.literals)?;
            if let Ok(byte) = u8::try_from(symbol) {
                self.room(1)?;
                let at = place(self.solid_offset.wrapping_add(self.produced), self.mask);
                self.window[at] = byte;
                self.produced += 1;
                continue;
            }
            match symbol {
                256 => self.parse_filter()?,
                257 => {
                    if self.last_length != 0 {
                        self.copy_string(self.last_length, self.distances[0])?;
                    }
                }
                258..=261 => self.repeat(symbol)?,
                // The literal table codes symbols below 306: 262 to 305.
                _ => self.matched(symbol - 262)?,
            }
        }
    }

    /// A match of the length `code`: its distance slot, the distance's
    /// bits, and the length its distance adds to.
    fn matched(&mut self, code: u16) -> Result<(), Error> {
        let mut length = self.code_length(code)?;
        // The distance table codes slots below 64.
        let slot = self.block.decode_number(&self.tables.distances)?;
        let mut distance = 1u64;
        if slot < 4 {
            distance += u64::from(slot);
        } else {
            // From 1 to 30 bits.
            let bits = usize::from(slot / 2 - 1);
            distance += u64::from(2 | (slot & 1)) << bits;
            if bits >= 4 {
                if bits > 4 {
                    let more = self.block.read_bits_32()?;
                    self.block.skip_bits(bits - 4);
                    distance += u64::from((more >> (36 - bits)) << 4);
                }
                distance += u64::from(self.block.decode_number(&self.tables.low_distances)?);
            } else {
                distance += self.block.read_consume_bits(bits)? as u64;
            }
        }
        if distance > 0x100 {
            length += 1;
            if distance > 0x2000 {
                length += 1;
                if distance > 0x4_0000 {
                    length += 1;
                }
            }
        }
        self.distances = [
            distance,
            self.distances[0],
            self.distances[1],
            self.distances[2],
        ];
        self.last_length = length;
        self.copy_string(length, distance)
    }

    /// A match at one of the four last distances, `symbol` 258 to 261 its
    /// index, moved to the front, and its length.
    fn repeat(&mut self, symbol: u16) -> Result<(), Error> {
        let index = usize::from(symbol - 258);
        let distance = self.distances[index];
        self.distances.copy_within(0..index, 1);
        self.distances[0] = distance;
        // The repeat table codes symbols below 44.
        let code = self.block.decode_number(&self.tables.repeats)?;
        let length = self.code_length(code)?;
        self.last_length = length;
        self.copy_string(length, distance)
    }

    /// Writes the decoded bytes up to `end` of the file on. They lie in
    /// the window: at most half of it and one match, 4100 bytes, are ever
    /// decoded and not written, and a window has 128 KiB at least.
    fn emit(&mut self, end: u64, sink: &mut Sink<'_>) -> Result<(), Error> {
        // Below the window's length: masking leaves it as it is.
        let length = place(end - self.emitted, self.mask);
        let start = place(self.solid_offset.wrapping_add(self.emitted), self.mask);
        let first = length.min(self.window.len() - start);
        sink.put(&self.window[start..start + first])?;
        sink.put(&self.window[..length - first])?;
        self.emitted = end;
        Ok(())
    }

    /// Runs the first filter where its block is decoded, or writes the
    /// bytes before it; `false` where it cannot run yet (libarchive's
    /// `apply_filters`).
    fn apply_filters(&mut self, sink: &mut Sink<'_>) -> Result<bool, Error> {
        self.filters_applied = false;
        if let Some(&filter) = self.filters.front() {
            // libarchive asks for `produced > start` too, which a block of
            // four bytes or more implies.
            if self.produced >= filter.start.saturating_add(filter.length as u64) {
                if filter.start < self.emitted {
                    return Err(Error::Malformed {
                        structure: "RAR 5 filter",
                        fault: "begins before the bytes already written",
                    });
                }
                if self.emitted == filter.start {
                    self.run_filter(filter, sink)?;
                    self.filters.pop_front();
                } else {
                    self.emit(filter.start, sink)?;
                }
                return Ok(true);
            }
        }
        self.filters_applied = true;
        Ok(false)
    }

    /// The window's byte at stream position `position`.
    fn window_byte(&self, position: u64) -> u8 {
        self.window[place(position, self.mask)]
    }

    /// The little-endian number of the window's four bytes at `position`.
    fn window_word(&self, position: u64) -> u32 {
        u32::from_le_bytes([
            self.window_byte(position),
            self.window_byte(position.wrapping_add(1)),
            self.window_byte(position.wrapping_add(2)),
            self.window_byte(position.wrapping_add(3)),
        ])
    }

    /// Runs `filter` over its block and writes what it makes on
    /// (libarchive's `run_filter` and its three filters).
    fn run_filter(&mut self, filter: Filter, sink: &mut Sink<'_>) -> Result<(), Error> {
        let length = filter.length;
        let base = self.solid_offset.wrapping_add(filter.start);
        let mut out = std::mem::take(&mut self.filtered);
        out.clear();
        // At most FILTER_BLOCK_MOST, which the window's memory bound counts.
        out.resize(length, 0);
        if filter.kind == FilterKind::Delta {
            let mut source = 0u64;
            // A delta filter has 1 to 32 channels.
            for channel in 0..filter.channels {
                let mut previous = 0u8;
                for target in (channel..length).step_by(filter.channels) {
                    previous = previous.wrapping_sub(self.window_byte(base.wrapping_add(source)));
                    out[target] = previous;
                    source += 1;
                }
            }
        } else {
            for (offset, byte) in (0u64..).zip(out.iter_mut()) {
                *byte = self.window_byte(base.wrapping_add(offset));
            }
            if filter.kind == FilterKind::Arm {
                self.arm(filter, &mut out);
            } else {
                self.x86(filter, &mut out);
            }
        }
        let written = sink.put(&out);
        self.filtered = out;
        written?;
        self.emitted += length as u64;
        Ok(())
    }

    /// x86's relative calls -- and jumps, for the E8E9 filter -- made
    /// absolute again in `out`, a copy of the block.
    fn x86(&self, filter: Filter, out: &mut [u8]) {
        /// The file size the x86 filters assume: 16 MiB.
        const FILE_SIZE: u32 = 0x100_0000;
        let base = self.solid_offset.wrapping_add(filter.start);
        let jumps = filter.kind == FilterKind::E8E9;
        let mut at = 0;
        // Each turn moves on a byte, or five.
        while at + 4 < filter.length {
            let byte = self.window_byte(base.wrapping_add(at as u64));
            at += 1;
            // 0xE8 is x86's call, 0xE9 its jump, each with a relative
            // address of 32 bits after it.
            if byte == 0xe8 || (jumps && byte == 0xe9) {
                // libarchive's `(i + block_start) % file_size`.
                let offset = ((at as u64).wrapping_add(filter.start) & 0xff_ffff) as u32;
                let address = self.window_word(base.wrapping_add(at as u64));
                // `at` is at most the length less four here.
                let word = &mut out[at..at + 4];
                if address & 0x8000_0000 != 0 {
                    if address.wrapping_add(offset) & 0x8000_0000 == 0 {
                        word.copy_from_slice(&address.wrapping_add(FILE_SIZE).to_le_bytes());
                    }
                } else if address.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
                    word.copy_from_slice(&address.wrapping_sub(offset).to_le_bytes());
                }
                at += 4;
            }
        }
    }

    /// ARM's relative branches made absolute again in `out`, a copy of the
    /// block.
    fn arm(&self, filter: Filter, out: &mut [u8]) {
        let base = self.solid_offset.wrapping_add(filter.start);
        for at in (0..filter.length.saturating_sub(3)).step_by(4) {
            // 0xEB is ARM's BL, branch and link, its offset before it.
            if self.window_byte(base.wrapping_add(at as u64 + 3)) == 0xeb {
                let offset = self.window_word(base.wrapping_add(at as u64)) & 0x00ff_ffff;
                // libarchive's `(uint32_t)((i + block_start) / 4)`.
                let step = (((at as u64).wrapping_add(filter.start) / 4) & 0xffff_ffff) as u32;
                let offset = (offset.wrapping_sub(step) & 0x00ff_ffff) | 0xeb00_0000;
                out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            }
        }
    }
}

/// The next four bits of `bytes` at `at`, the high half of a byte first.
fn nibble(bytes: &[u8], at: &mut usize, high: &mut bool) -> u8 {
    let byte = bytes[*at];
    let value = if *high {
        byte >> 4
    } else {
        *at += 1;
        byte & 0x0f
    };
    *high = !*high;
    value
}

/// A run's count read from `block`: three bits and 3 where `short`, seven
/// bits and 11 otherwise.
fn run(block: &mut Block, short: bool) -> Result<usize, Error> {
    let bits = usize::from(block.read_bits_16()?);
    if short {
        block.skip_bits(3);
        Ok((bits >> 13) + 3)
    } else {
        block.skip_bits(7);
        Ok((bits >> 9) + 11)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::{BESIDE_WINDOW, Block, DecodeTable, Decoder, LITERALS, Stall};
    use crate::limits::Limits;
    use crate::rar::archive::Sink;
    use crate::rar::entry::Segment;
    use crate::rar::packed::Packed;
    use crate::rar::{Error, Unsupported};

    /// The smallest window, which the streams here are decoded in.
    const WINDOW: u64 = 0x2_0000;

    /// Bits written the most significant first.
    #[derive(Debug, Default)]
    struct Bits {
        /// The bytes written.
        bytes: Vec<u8>,
        /// The bits used of the last byte, 0 where it is full.
        used: usize,
    }

    impl Bits {
        /// Writes the low `count` bits of `value`.
        fn put(&mut self, value: u64, count: usize) {
            for index in (0..count).rev() {
                if self.used == 0 {
                    self.bytes.push(0);
                }
                let bit = ((value >> index) & 1) as u8;
                if let Some(last) = self.bytes.last_mut() {
                    *last |= bit << (7 - self.used);
                }
                self.used = (self.used + 1) % 8;
            }
        }
    }

    /// The canonical code of `symbol` in the table of `lengths`: codes
    /// given in the order of their lengths, then of their symbols.
    fn code(lengths: &[u8], symbol: usize) -> (u64, usize) {
        let mut code = 0;
        for bits in 1..=15 {
            for (other, &length) in lengths.iter().enumerate() {
                if length == bits {
                    if other == symbol {
                        return (code, usize::from(bits));
                    }
                    code += 1;
                }
            }
            code <<= 1;
        }
        panic!("symbol {symbol} has no code");
    }

    /// A block's tables, and the symbols written in them after.
    struct Coder {
        /// The lengths of the four tables, one after the other.
        lengths: [u8; 430],
        /// The bits written.
        bits: Bits,
    }

    impl Coder {
        /// The tables of `coded` -- a place in the four tables, and its
        /// length, 1 to 5 -- written: the table of lengths codes the
        /// lengths 0 to 5 and both runs of zeros, three bits each.
        fn new(coded: &[(usize, u8)]) -> Self {
            let mut lengths = [0u8; 430];
            for &(at, length) in coded {
                lengths[at] = length;
            }
            let mut bits = Bits::default();
            for nibble in [3, 3, 3, 3, 3, 3, 15, 10, 3, 3] {
                bits.put(nibble, 4);
            }
            let mut at = 0;
            while at < lengths.len() {
                let zeros = lengths[at..]
                    .iter()
                    .take_while(|&&length| length == 0)
                    .count();
                match zeros {
                    0 => {
                        bits.put(u64::from(lengths[at]), 3);
                        at += 1;
                    }
                    1 | 2 => {
                        bits.put(0, 3);
                        at += 1;
                    }
                    3..=10 => {
                        bits.put(6, 3);
                        bits.put(zeros as u64 - 3, 3);
                        at += zeros;
                    }
                    _ => {
                        let take = if zeros <= 138 {
                            zeros
                        } else if zeros - 138 >= 3 {
                            138
                        } else {
                            zeros - 3
                        };
                        bits.put(7, 3);
                        bits.put(take as u64 - 11, 7);
                        at += take;
                    }
                }
            }
            Self { lengths, bits }
        }

        /// Writes `symbol` of the table at `offset` of `size` symbols.
        fn put(&mut self, offset: usize, size: usize, symbol: usize) {
            let (code, length) = code(&self.lengths[offset..offset + size], symbol);
            self.bits.put(code, length);
        }

        /// Writes a symbol of the literal table.
        fn literal(&mut self, symbol: usize) {
            self.put(0, 306, symbol);
        }

        /// Writes a distance slot.
        fn distance(&mut self, slot: usize) {
            self.put(306, 64, slot);
        }

        /// Writes a symbol of the low distance table.
        fn low(&mut self, symbol: usize) {
            self.put(370, 16, symbol);
        }

        /// Writes a symbol of the repeat table.
        fn repeat(&mut self, symbol: usize) {
            self.put(386, 44, symbol);
        }

        /// Writes a filter of `kind` over `length` bytes from `start`, and
        /// a delta filter's `channels`.
        fn filter(&mut self, start: u32, length: u32, kind: u64, channels: u64) {
            self.literal(256);
            for value in [start, length] {
                let bytes = value.to_le_bytes();
                let count = bytes
                    .iter()
                    .rposition(|&byte| byte != 0)
                    .map_or(1, |last| last + 1);
                self.bits.put(count as u64 - 1, 2);
                for &byte in &bytes[..count] {
                    self.bits.put(u64::from(byte), 8);
                }
            }
            self.bits.put(kind, 3);
            if kind == 0 {
                self.bits.put(channels - 1, 5);
            }
        }

        /// The block of what was written, its tables with it, the last.
        fn block(&self) -> Vec<u8> {
            block(&self.bits, true, true)
        }
    }

    /// A block of `bits`, its header flagging `tables` and the `last`.
    fn block(bits: &Bits, tables: bool, last: bool) -> Vec<u8> {
        let size = bits.bytes.len();
        let used = if bits.used == 0 { 8 } else { bits.used };
        let [low, middle, high, _] = u32::try_from(size)
            .expect("a test's block is small")
            .to_le_bytes();
        let size_length: u8 = if size < 0x100 {
            1
        } else if size < 0x1_0000 {
            2
        } else {
            3
        };
        let used = u8::try_from(used).expect("at most eight bits");
        let flags =
            (u8::from(tables) << 7) | (u8::from(last) << 6) | ((size_length - 1) << 3) | (used - 1);
        let mut whole = vec![flags, 0x5a ^ flags ^ low ^ middle ^ high];
        whole.extend(&[low, middle, high][..usize::from(size_length)]);
        whole.extend(&bits.bytes);
        whole
    }

    /// Decodes `stream` with `decoder` as a file of `size` bytes in a
    /// window of `window`, `solid` or not, into `out`.
    fn file(
        decoder: &mut Decoder,
        stream: &[u8],
        size: u64,
        window: u64,
        solid: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut volumes = [Cursor::new(stream.to_vec())];
        let segments = [Segment {
            volume: 0,
            offset: 0,
            length: stream.len() as u64,
        }];
        let mut input = Packed::new(&mut volumes, &segments);
        let mut sink = Sink::new(Some(out as &mut dyn Write), "test", size);
        decoder.decode_file(&mut input, size, window, solid, &mut sink)
    }

    /// What `stream` decodes to as a file of `size` bytes, in a new
    /// decoder of the smallest window.
    fn decoded(stream: &[u8], size: u64) -> Result<Vec<u8>, Error> {
        let mut decoder = Decoder::new(WINDOW, &Limits::default())?;
        let mut out = Vec::new();
        file(&mut decoder, stream, size, WINDOW, false, &mut out)?;
        Ok(out)
    }

    /// Why `stream` is refused as a file of `size` bytes.
    fn refusal(stream: &[u8], size: u64) -> Error {
        decoded(stream, size).expect_err("a stream that is refused")
    }

    /// What a block of the bytes `data` as literals decodes to, a filter
    /// of `kind` over `length` bytes from `start` defined after `before`
    /// of them.
    fn filtered(data: &[u8], filter: (u32, u32, u64, u64), before: usize) -> Vec<u8> {
        let mut table: Vec<(usize, u8)> = data.iter().map(|&byte| (usize::from(byte), 4)).collect();
        table.push((256, 4));
        let mut coder = Coder::new(&table);
        for &byte in &data[..before] {
            coder.literal(usize::from(byte));
        }
        let (start, length, kind, channels) = filter;
        coder.filter(start, length, kind, channels);
        for &byte in &data[before..] {
            coder.literal(usize::from(byte));
        }
        decoded(&coder.block(), data.len() as u64)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The stream of literals, a match, repeats and a cached distance
    /// that decodes to "abababbbbbbb".
    fn repeats_stream() -> Vec<u8> {
        let mut coder = Coder::new(&[
            (97, 4),
            (98, 4),
            (257, 4),
            (259, 4),
            (262, 4),
            (264, 4),
            (306, 1),
            (307, 1),
            (386, 1),
        ]);
        // "ab"; a match of 2 at distance 2; the last match again; a match
        // of 4 at distance 1, which overlaps itself; then the second last
        // distance, 2, with a length of 2.
        for symbol in [97, 98, 262] {
            coder.literal(symbol);
        }
        coder.distance(1);
        coder.literal(257);
        coder.literal(264);
        coder.distance(0);
        coder.literal(259);
        coder.repeat(0);
        coder.block()
    }

    #[test]
    fn literals_matches_and_repeats_decode_as_libarchive_decodes_them() {
        let out = decoded(&repeats_stream(), 12)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out, b"abababbbbbbb");
        assert!(matches!(
            refusal(&repeats_stream(), 11),
            Error::Malformed {
                fault: "decodes more bytes than its file's size",
                ..
            }
        ));
        let mut coder = Coder::new(&[(97, 4)]);
        coder.literal(97);
        assert!(matches!(
            refusal(&coder.block(), 0),
            Error::Malformed {
                fault: "decodes more bytes than its file's size",
                ..
            }
        ));
    }

    #[test]
    fn the_last_match_again_before_any_match_copies_nothing() {
        // Symbol 257 repeats the last match, of which there is none yet:
        // before the literal and after it alike.
        let mut coder = Coder::new(&[(97, 4), (257, 4)]);
        coder.literal(257);
        coder.literal(97);
        coder.literal(257);
        let out = decoded(&coder.block(), 1)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out, b"a");
    }

    #[test]
    fn a_length_of_fifteen_in_the_table_of_lengths_is_escaped() {
        // The table of lengths: symbol 0 of fifteen bits -- the nibble 15,
        // escaped by a count of 0 -- 1 of one bit, 2 to 18 of none -- a
        // run of 15 + 2 -- and 19 of two.
        let mut table = [0u8; 20];
        table[0] = 15;
        table[1] = 1;
        table[19] = 2;
        let mut bits = Bits::default();
        for nibble in [15, 0, 1, 15, 15, 2] {
            bits.put(nibble, 4);
        }
        let write = |bits: &mut Bits, symbol: usize| {
            let (value, length) = code(&table, symbol);
            bits.put(value, length);
        };
        // The literal table's 0 to 96: a 0 in the fifteen bits of symbol
        // 0, then a run of 11 + 85 zeros.
        write(&mut bits, 0);
        write(&mut bits, 19);
        bits.put(85, 7);
        // 97, the literal 'a', of one bit; then the 332 lengths left none.
        write(&mut bits, 1);
        for zeros in [138, 138, 56] {
            write(&mut bits, 19);
            bits.put(zeros - 11, 7);
        }
        // 'a', the literal table's one code: 0.
        bits.put(0, 1);
        let out = decoded(&block(&bits, true, true), 1)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out, b"a");
    }

    #[test]
    fn a_block_that_makes_no_data_is_followed_by_the_next() {
        // The first block holds the tables and a delta filter alone and is
        // not the last; the second, without tables, decodes in the first's
        // and the filter runs over its bytes.
        let mut coder = Coder::new(&[(0xfe, 4), (0xff, 4), (256, 4)]);
        coder.filter(0, 4, 0, 2);
        let mut stream = block(&coder.bits, true, false);
        let mut literals = Bits::default();
        for byte in [0xff, 0xff, 0xfe, 0xff] {
            let (value, length) = code(&coder.lengths[..LITERALS], byte);
            literals.put(value, length);
        }
        stream.extend(block(&literals, false, true));
        let out =
            decoded(&stream, 4).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out, [1, 2, 2, 3]);
    }

    #[test]
    fn long_distances_take_their_bits_and_add_to_their_lengths() {
        let mut table = vec![(97, 4), (262, 4), (370, 1), (373, 1)];
        table.extend([1, 4, 10, 17, 28, 36].map(|slot| (306 + slot, 3)));
        let mut coder = Coder::new(&table);
        coder.literal(97);
        // Distance 2: the copy wraps around the window's end.
        coder.literal(262);
        coder.distance(1);
        // Slot 4: one bit more, 6.
        coder.literal(262);
        coder.distance(4);
        coder.bits.put(1, 1);
        // Slot 10: four bits from the low distance table, 33 + 3.
        coder.literal(262);
        coder.distance(10);
        coder.low(3);
        // Slot 17: three bits, then the low four: 385 + 80 + 0, past 256,
        // a byte longer.
        coder.literal(262);
        coder.distance(17);
        coder.bits.put(5, 3);
        coder.low(0);
        // Slot 28: 16385, past 8 KiB, two bytes longer.
        coder.literal(262);
        coder.distance(28);
        coder.bits.put(0, 9);
        coder.low(0);
        // Slot 36: 262145, past 256 KiB, three longer; twice the window
        // and one, the byte before.
        coder.literal(97);
        coder.literal(262);
        coder.distance(36);
        coder.bits.put(0, 13);
        coder.low(0);
        let out = decoded(&coder.block(), 20)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut expected = b"a\0a".to_vec();
        expected.extend([0; 11]);
        expected.extend(b"aaaaaa");
        assert_eq!(out, expected);
    }

    #[test]
    fn a_long_file_is_written_half_a_window_at_a_time() {
        let mut coder = Coder::new(&[(97, 4), (305, 4), (306, 1)]);
        coder.literal(97);
        // Forty matches of the longest length, 4097, at distance 1: more
        // than the window, written as it fills.
        for _ in 0..40 {
            coder.literal(305);
            coder.bits.put(511, 9);
            coder.distance(0);
        }
        let out = decoded(&coder.block(), 1 + 40 * 4097)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.len(), 1 + 40 * 4097);
        assert!(out.iter().all(|&byte| byte == b'a'));
    }

    #[test]
    fn a_block_without_tables_decodes_with_the_zeroed_tables() {
        // Every field of a zeroed table is the symbol 0 in fifteen bits:
        // two in the four bytes, and one more in their last bits.
        let mut bits = Bits::default();
        bits.put(u64::from(u32::MAX), 32);
        let out = decoded(&block(&bits, false, true), 3)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out, [0, 0, 0]);
    }

    #[test]
    fn empty_blocks_end_a_file_of_no_bytes() {
        for last in [true, false] {
            let out = decoded(&block(&Bits::default(), false, last), 0)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(out, b"");
        }
    }

    #[test]
    fn the_four_filters_restore_what_they_changed() {
        // Two channels of differences.
        assert_eq!(
            filtered(&[0xff, 0xff, 0xfe, 0xff], (0, 4, 0, 2), 0),
            [1, 2, 2, 3]
        );
        // A call to 0x10 at offset 1 made relative again: 0x0f.
        assert_eq!(
            filtered(&[0xe8, 0x10, 0, 0, 0, 0x90, 0x90, 0x90], (0, 8, 1, 0), 0),
            [0xe8, 0x0f, 0, 0, 0, 0x90, 0x90, 0x90]
        );
        // A negative address the call's offset makes positive, and one it
        // leaves negative.
        let jump = [0xe9, 0xff, 0xff, 0xff, 0xff, 0x90, 0x90, 0x90];
        assert_eq!(
            filtered(&jump, (0, 8, 2, 0), 0),
            [0xe9, 0xff, 0xff, 0xff, 0x00, 0x90, 0x90, 0x90]
        );
        assert_eq!(filtered(&jump, (0, 8, 1, 0), 0), jump);
        let call = [0xe8, 0xf0, 0xff, 0xff, 0xff, 0x90, 0x90, 0x90];
        assert_eq!(filtered(&call, (0, 8, 1, 0), 0), call);
        // A branch at offset 4: its offset less one word.
        let branch = [0, 0, 0, 0, 0x10, 0, 0, 0xeb];
        let expected = [0, 0, 0, 0, 0x0f, 0, 0, 0xeb];
        assert_eq!(filtered(&branch, (4, 4, 3, 0), 0), expected);
        assert_eq!(filtered(&branch, (0, 4, 3, 0), 4), expected);
    }

    #[test]
    fn a_filter_the_format_does_not_allow_is_refused() {
        let refused = |filters: &[(u32, u32, u64)], literals: usize| {
            let mut coder = Coder::new(&[(97, 4), (256, 4)]);
            for &(start, length, kind) in filters {
                coder.filter(start, length, kind, 1);
            }
            for _ in 0..literals {
                coder.literal(97);
            }
            refusal(&coder.block(), 8)
        };
        for length in [3, 0x1_0001] {
            assert!(matches!(
                refused(&[(0, length, 1)], 0),
                Error::Field {
                    field: "block's length",
                    found,
                    ..
                } if found == u64::from(length)
            ));
        }
        assert!(matches!(
            refused(&[(10, 4, 1), (0, 4, 1)], 0),
            Error::Malformed {
                fault: "begins inside the block of the filter before it",
                ..
            }
        ));
        assert!(matches!(
            refused(&[(0, 4, 5)], 0),
            Error::Unsupported(Unsupported::Filter(5))
        ));
        // A first filter at 0 lets every later one begin anywhere, as in
        // libarchive: two over the same bytes, the second of which would
        // run over bytes written already.
        assert!(matches!(
            refused(&[(0, 4, 1), (0, 4, 1)], 8),
            Error::Malformed {
                fault: "begins before the bytes already written",
                ..
            }
        ));
        assert!(matches!(
            refused(&vec![(0, 4, 1); 8193], 0),
            Error::Malformed {
                fault: "has more than 8192 filters waiting at once",
                ..
            }
        ));
    }

    #[test]
    fn a_block_header_that_is_cut_or_damaged_is_refused() {
        assert!(matches!(
            refusal(&[], 1),
            Error::Short("RAR 5 compressed block header")
        ));
        assert!(matches!(
            refusal(&[0x00, 0x5a], 1),
            Error::Short("RAR 5 compressed block header")
        ));
        assert!(matches!(
            refusal(&[0x18, 0x42, 0, 0, 0, 0], 1),
            Error::Field {
                field: "size's length",
                found: 4,
                ..
            }
        ));
        let mut damaged = repeats_stream();
        damaged[1] ^= 1;
        assert!(matches!(
            refusal(&damaged, 12),
            Error::HeaderChecksum {
                header: "RAR 5 compressed block header",
                ..
            }
        ));
        let mut cut = repeats_stream();
        cut.truncate(cut.len() - 2);
        assert!(matches!(
            refusal(&cut, 12),
            Error::Short("RAR 5 compressed block")
        ));
    }

    #[test]
    fn tables_that_form_no_prefix_code_are_refused() {
        assert!(matches!(
            refusal(&block(&Bits::default(), true, true), 0),
            Error::Short("RAR 5 Huffman table")
        ));
        let mut ones = Bits::default();
        for _ in 0..20 {
            ones.put(1, 4);
        }
        assert!(matches!(
            refusal(&block(&ones, true, true), 0),
            Error::Malformed {
                structure: "RAR 5 table of code lengths",
                ..
            }
        ));
        // Sixteen zeros, the symbol 16 of one bit, three zeros: then 16,
        // a repeat, before any length.
        let mut first = Bits::default();
        for nibble in [15, 14, 1, 15, 1] {
            first.put(nibble, 4);
        }
        first.put(0, 4);
        assert!(matches!(
            refusal(&block(&first, true, true), 0),
            Error::Malformed {
                fault: "repeats a length before any is given",
                ..
            }
        ));
        let oversubscribed = Coder::new(&[(97, 1), (98, 1), (99, 1)]);
        assert!(matches!(
            refusal(&oversubscribed.block(), 1),
            Error::Malformed {
                structure: "RAR 5 literal table",
                ..
            }
        ));
    }

    #[test]
    fn a_decode_table_is_built_of_its_lengths_or_left_as_it_was() {
        // The lengths 2, 1, 3, 3 give B 0, A 10, C 110, D 111.
        let mut table = DecodeTable::zeroed();
        assert!(table.create(&[2, 1, 3, 3]));
        let mut block = Block {
            bytes: vec![0b0101_1011, 0b1000_0000, 0, 0, 0, 0, 0, 0, 0, 0],
            size: 2,
            at: 0,
            bit: 0,
            flags: 0,
        };
        let symbols: Vec<u16> = (0..4)
            .map(|_| {
                block
                    .decode_number(&table)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            })
            .collect();
        assert_eq!(symbols, [1, 0, 2, 3]);
        // Refused, and the table as it was: still four symbols.
        assert!(!table.create(&[1, 1, 1]));
        assert!(!table.create(&[1; LITERALS + 1]));
        assert_eq!(table.size, 4);
    }

    #[test]
    fn codes_are_read_through_the_quick_lookup_or_bit_by_bit() {
        // Fifteen symbols of four bits and two of five, 11110 and 11111.
        let mut lengths = vec![4u8; 15];
        lengths.extend([5, 5]);
        let mut table = DecodeTable::zeroed();
        assert!(table.create(&lengths));
        let mut block = Block {
            bytes: vec![0b1111_0111, 0b1100_0000, 0, 0, 0, 0, 0, 0, 0, 0],
            size: 2,
            at: 0,
            bit: 0,
            flags: 0,
        };
        assert!(matches!(block.decode_number(&table), Ok(15)));
        assert!(matches!(block.decode_number(&table), Ok(16)));
        // A code of eight bits, longer than the seven quick ones: 10000000.
        let mut long = DecodeTable::zeroed();
        assert!(long.create(&[1, 8]));
        let mut slow = Block {
            bytes: vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            size: 2,
            at: 0,
            bit: 0,
            flags: 0,
        };
        assert!(matches!(slow.decode_number(&long), Ok(1)));
        assert_eq!((slow.at, slow.bit), (1, 0));
        // A field past every code reads as the table's first symbol, in
        // fifteen bits.
        let mut single = DecodeTable::zeroed();
        assert!(single.create(&[0, 1]));
        let mut past = Block {
            bytes: vec![0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0],
            size: 2,
            at: 0,
            bit: 0,
            flags: 0,
        };
        assert!(matches!(past.decode_number(&single), Ok(1)));
        assert_eq!((past.at, past.bit), (1, 7));
    }

    #[test]
    fn bits_are_read_within_the_block_and_its_end_is_seen() {
        let mut block = Block {
            bytes: vec![0xa5, 0x0f, 0xf0, 0x81, 0x7e, 0, 0, 0, 0, 0],
            size: 2,
            at: 0,
            bit: 0,
            flags: 7,
        };
        assert!(matches!(block.read_consume_bits(4), Ok(0xa)));
        assert!(matches!(block.read_consume_bits(8), Ok(0x50)));
        assert!(matches!(block.read_bits_32(), Ok(0xff08_17e0)));
        assert!(!block.finished());
        block.skip_bits(4);
        assert!(block.finished());
        assert!(matches!(
            block.read_bits_16(),
            Err(Error::Short("RAR 5 compressed block"))
        ));
        assert!(matches!(
            block.read_bits_32(),
            Err(Error::Short("RAR 5 compressed block"))
        ));
    }

    #[test]
    fn a_match_s_length_takes_its_code_s_bits() {
        let mut decoder = Decoder::new(WINDOW, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        decoder.block = Block {
            bytes: vec![0xff; 16],
            size: 8,
            at: 0,
            bit: 0,
            flags: 0,
        };
        assert!(matches!(decoder.code_length(0), Ok(2)));
        assert!(matches!(decoder.code_length(7), Ok(9)));
        // Code 8: one bit more, 2 + (4 << 1) + 1.
        assert!(matches!(decoder.code_length(8), Ok(11)));
        // Code 43: nine bits more, 2 + (7 << 9) + 511.
        assert!(matches!(decoder.code_length(43), Ok(4097)));
    }

    #[test]
    fn a_window_the_format_or_the_limit_does_not_allow_is_refused() {
        for window in [3 << 17, 0x1_0000, 8 << 30] {
            assert!(matches!(
                Decoder::new(window, &Limits::default()),
                Err(Error::Field {
                    field: "dictionary",
                    found,
                    ..
                }) if found == window
            ));
        }
        // The window, a filter's block and a compressed block: one byte
        // short of them is refused.
        let limits = Limits {
            memory: WINDOW + BESIDE_WINDOW - 1,
            ..Limits::default()
        };
        assert!(matches!(
            Decoder::new(WINDOW, &limits),
            Err(Error::Memory {
                what: "dictionary",
                found,
                limit,
            }) if found == WINDOW + BESIDE_WINDOW && limit == limits.memory
        ));
        let decoder = Decoder::new(WINDOW, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = format!("{decoder:?}");
        assert!(
            said.contains("window: 131072") && said.len() < 200,
            "{said}"
        );
    }

    #[test]
    fn a_grown_window_keeps_its_history_where_libarchive_3_8_12_puts_it() {
        for position in [5, WINDOW, WINDOW + 5, 3 * WINDOW + 0x1_2345] {
            let mut decoder = Decoder::new(WINDOW, &Limits::default())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            for (at, byte) in decoder.window.iter_mut().enumerate() {
                *byte = u8::try_from(at % 251 + 1).unwrap_or_else(|_| unreachable!("below 252"));
            }
            let old = decoder.window.clone();
            decoder.solid_offset = position;
            decoder
                .grow(4 * WINDOW)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            // libarchive's loop, byte by byte.
            let mut expected = vec![0u8; 0x8_0000];
            for back in 1..=WINDOW {
                let at = position.wrapping_sub(back);
                expected[(at & 0x7_ffff) as usize] = old[(at & 0x1_ffff) as usize];
            }
            assert!(decoder.window == expected, "position {position}");
            assert_eq!(decoder.window_size(), 4 * WINDOW);
        }
        let limits = Limits {
            memory: WINDOW + BESIDE_WINDOW,
            ..Limits::default()
        };
        let mut decoder = Decoder::new(WINDOW, &limits)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            decoder.grow(2 * WINDOW),
            Err(Error::Memory { found, .. }) if found == 3 * WINDOW + BESIDE_WINDOW
        ));
        assert_eq!(decoder.window_size(), WINDOW);
    }

    #[test]
    fn a_solid_stream_grows_its_window_and_never_shrinks_it() {
        let empty = block(&Bits::default(), false, true);
        let mut decoder = Decoder::new(2 * WINDOW, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut out = Vec::new();
        file(&mut decoder, &empty, 0, WINDOW, true, &mut out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoder.window_size(), 2 * WINDOW);
        file(&mut decoder, &empty, 0, 4 * WINDOW, true, &mut out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoder.window_size(), 4 * WINDOW);
        // A new stream takes its own window.
        file(&mut decoder, &empty, 0, WINDOW, false, &mut out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoder.window_size(), WINDOW);
        assert_eq!(out, b"");
    }

    #[test]
    fn a_new_stream_zeroes_the_window_as_far_as_it_was_written() {
        let mut decoder = Decoder::new(WINDOW, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut out = Vec::new();
        file(&mut decoder, &repeats_stream(), 12, WINDOW, false, &mut out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(&decoder.window[..12], b"abababbbbbbb");
        // The same file again in a new stream: the history is gone, and
        // what it decodes is the same.
        let mut again = Vec::new();
        file(
            &mut decoder,
            &repeats_stream(),
            12,
            WINDOW,
            false,
            &mut again,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (out.as_slice(), again.as_slice()),
            (&b"abababbbbbbb"[..], &b"abababbbbbbb"[..])
        );
        decoder.touched = decoder.touched.saturating_add(decoder.produced);
        decoder
            .restart(WINDOW)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(decoder.window.iter().all(|&byte| byte == 0));
        assert_eq!(
            (decoder.touched, decoder.produced, decoder.distances),
            (0, 0, [0; 4])
        );
    }

    #[test]
    fn the_stall_detector_stops_a_decoder_that_stands_still() {
        let mut stall = Stall::default();
        for round in 0..10 {
            assert!(stall.check((round, 0, 0, 0, 0, 0)).is_ok());
        }
        for _ in 0..3 {
            assert!(stall.check((7, 7, 7, 7, 7, 7)).is_ok());
        }
        assert!(matches!(
            stall.check((7, 7, 7, 7, 7, 7)),
            Err(Error::Malformed {
                fault: "makes no progress: three rounds of the decoder read and wrote nothing",
                ..
            })
        ));
    }
}

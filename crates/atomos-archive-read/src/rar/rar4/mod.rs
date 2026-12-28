// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0, adopted and changed for atomos as decision 0339
// records, which ported libarchive's archive_read_support_format_rar.c (libarchive 3.8.11):
// read_data_compressed, parse_codes, expand, the LZSS window functions, the PPMd glue, and the
// filter functions (read_filter, parse_filter, run_filters, compile_program, the memory bit
// reader and execute_filter_*).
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

//! The RAR 2.9 to 4.x decoder: LZSS with Huffman tables, PPMd blocks and
//! the standard filters (libarchive's `read_data_compressed`, `parse_codes`,
//! `expand` and the window's functions).
//!
//! What it holds is counted against `Limits::memory` before it is
//! allocated: the window, at most 4 MiB; the PPMd model, at most 256 MiB;
//! and the filters' memory, 256 KiB and 4 bytes. Besides them it holds
//! buffers bounded by constants and not counted: the bit reader's chunk of
//! 64 KiB, a filter's code of at most 64 KiB, and four Huffman codes of at
//! most 4500 nodes and 1024 table entries each.

pub(crate) mod filters;
pub(crate) mod header;
pub(crate) mod huffman;

use std::io::Read;

use crate::limits::Limits;
use crate::ppmd::{ByteIn, Ppmd7, RarRangeDecoder};
use crate::rar::archive::Sink;
use crate::rar::bits::BitReader;
use crate::rar::{Error, Unsupported};
use filters::Filters;
use huffman::HuffmanCode;

/// RAR 4's method byte of data stored as it is.
pub(crate) const STORED: u8 = 0x30;
/// Its method byte of the best compression, the last of its methods.
pub(crate) const BEST: u8 = 0x35;

/// The largest window libarchive gives an entry: 4 MiB.
const WINDOW_MOST: u32 = 0x40_0000;
/// The longest match, which the window keeps room for: 260 bytes.
const LONGEST_MATCH: u32 = 260;
/// The main code's symbols: 256 literals, the end of a block, a filter, a
/// repeat of the last match, four matches at old offsets, eight short
/// matches and 28 lengths of a long one.
const MAIN_SYMBOLS: usize = 299;
/// The offset code's symbols.
const OFFSET_SYMBOLS: usize = 60;
/// The low offset code's symbols: sixteen low bits, and a repeat of the
/// last.
const LOW_OFFSET_SYMBOLS: usize = 17;
/// The length code's symbols.
const LENGTH_SYMBOLS: usize = 28;
/// The four codes' lengths, held in one table.
const TABLE_LENGTHS: usize = MAIN_SYMBOLS + OFFSET_SYMBOLS + LOW_OFFSET_SYMBOLS + LENGTH_SYMBOLS;
/// The longest code a table gives.
const LONGEST: u8 = 15;
/// The precode's symbols: sixteen lengths, two repeats of the length
/// before and two runs of zeros.
const PRECODE_SYMBOLS: usize = 20;
/// The packed bytes read for each PPMd model of a size other than the
/// model before's: an encoder sizes every model of an entry alike, and
/// each such model is allocated anew, zeroed.
const MODEL_INPUT: u64 = 4096;

/// The lengths a length symbol stands for, less 2 or 3.
const LENGTH_BASES: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
/// The bits read after a length symbol.
const LENGTH_BITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
/// The offsets an offset symbol stands for, less 1.
const OFFSET_BASES: [u32; 60] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12_288, 16_384, 24_576, 32_768, 49_152, 65_536, 98_304, 131_072,
    196_608, 262_144, 327_680, 393_216, 458_752, 524_288, 589_824, 655_360, 720_896, 786_432,
    851_968, 917_504, 983_040, 1_048_576, 1_310_720, 1_572_864, 1_835_008, 2_097_152, 2_359_296,
    2_621_440, 2_883_584, 3_145_728, 3_407_872, 3_670_016, 3_932_160,
];
/// The bits read after an offset symbol.
const OFFSET_BITS: [u8; 60] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];
/// The offsets of the eight short matches, less 1.
const SHORT_BASES: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
/// The bits read after a short match's symbol.
const SHORT_BITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// The refusal of packed data that ends before the entry does.
const SHORT: Error = Error::Short("RAR 4 compressed data");

/// The window libarchive gives an entry of `size` bytes, whatever its
/// header's dictionary: twice the highest power of two in the size, at
/// most 4 MiB.
fn window_size(size: u64) -> u32 {
    if size >= u64::from(WINDOW_MOST) {
        WINDOW_MOST
    } else {
        // An entry of no bytes is never decoded; `max` keeps this total.
        2 << size.max(1).ilog2()
    }
}

/// The LZSS window: a ring of a power of two bytes, and the position of the
/// next byte decoded.
#[derive(Debug)]
pub(crate) struct Lzss {
    /// The ring: at least a byte, its length a power of two.
    window: Vec<u8>,
    /// The position of the next byte, counted from the entry's first:
    /// below 2^63 and a match, as the entry's size is.
    position: u64,
}

impl Lzss {
    /// A window of a byte, which the first table replaces.
    fn new() -> Self {
        Self {
            window: vec![0],
            position: 0,
        }
    }

    /// The ring's index of `position`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "masked to the window's length, a usize, first"
    )]
    fn index(&self, position: u64) -> usize {
        (position & (self.window.len() as u64 - 1)) as usize
    }

    /// Writes a byte (libarchive's `lzss_emit_literal`).
    fn emit_literal(&mut self, literal: u8) {
        let index = self.index(self.position);
        self.window[index] = literal;
        self.position += 1;
    }

    /// Copies `length` bytes from `offset` back (libarchive's
    /// `lzss_emit_match`), the ring wrapped.
    fn emit_match(&mut self, offset: u32, length: u32) {
        let mask = self.window.len() - 1;
        let mut target = self.index(self.position);
        let mut source = target.wrapping_sub(offset as usize) & mask;
        let mut remaining = length as usize;
        // Each turn copies at least a byte: neither index is at the end.
        while remaining > 0 {
            let run = remaining.min(self.window.len() - target.max(source));
            if source < target && target < source + run {
                // The match overlaps the bytes it writes: byte by byte, so
                // that they repeat.
                for step in 0..run {
                    let byte = self.window[source + step];
                    self.window[target + step] = byte;
                }
            } else {
                self.window.copy_within(source..source + run, target);
            }
            remaining -= run;
            target = (target + run) & mask;
            source = (source + run) & mask;
        }
        self.position += u64::from(length);
    }

    /// Copies the bytes from `position` on into `into` (libarchive's
    /// `copy_from_lzss_window`): as many as it holds, the ring wrapped
    /// once. A filter's block is never longer than the window: its length
    /// is held to the window's size when it is read, and the window keeps
    /// its size from its first allocation.
    fn copy_out(&self, into: &mut [u8], position: u64) {
        let (before, after) = self.window.split_at(self.index(position));
        let (first, rest) = into.split_at_mut(after.len().min(into.len()));
        first.copy_from_slice(&after[..first.len()]);
        let wrapped = rest.len().min(before.len());
        rest[..wrapped].copy_from_slice(&before[..wrapped]);
    }

    /// Writes `length` bytes, at most the window's, from `position` on to
    /// `sink`, the ring wrapped once.
    fn write_out(&self, position: u64, length: usize, sink: &mut Sink<'_>) -> Result<(), Error> {
        let (before, after) = self.window.split_at(self.index(position));
        let first = after.len().min(length);
        sink.put(&after[..first])?;
        sink.put(&before[..(length - first).min(before.len())])
    }
}

/// The bytes of a PPMd block, read from the bit stream a byte at a time
/// (libarchive's `ppmd_read`), and whether it ran out.
struct PpmdInput<'r, 'a> {
    /// The bit stream.
    reader: &'r mut BitReader<'a>,
    /// Whether a byte was asked for past its end: zero was handed instead.
    short: bool,
}

impl ByteIn for PpmdInput<'_, '_> {
    fn read_byte(&mut self) -> u8 {
        if let Some(byte) = self.reader.take_byte(8) {
            byte
        } else {
            self.short = true;
            0
        }
    }
}

/// Decodes one RAR 2.9 to 4.x entry of `size` bytes that continues no
/// solid stream, from its packed data `input` into `sink`, holding no more
/// than `limits.memory`.
///
/// # Errors
///
/// [`Error::Short`] for data that ends early, [`Error::Read`] where
/// `input` fails, [`Error::Malformed`] and [`Error::Field`] for data the
/// format does not allow, [`Error::Memory`] for a window, model or filters'
/// memory past the limit, [`Error::Unsupported`] for a filter in a PPMd
/// block or a filter program that is no standard filter; and the sink's.
pub(crate) fn decode(
    input: &mut dyn Read,
    size: u64,
    limits: &Limits,
    sink: &mut Sink<'_>,
) -> Result<(), Error> {
    if size == 0 {
        return Ok(());
    }
    let mut decoder = Decoder::new(input, size, limits.memory);
    let result = decoder.run(sink);
    // A read that failed ended the input: that, not the shortness it left,
    // is the cause.
    match decoder.reader.failure() {
        Some(error) => Err(Error::from(error)),
        None => result,
    }
}

/// One RAR 4 entry's decoding (libarchive's `struct rar`, its decoding's
/// part).
struct Decoder<'a> {
    /// The packed data.
    reader: BitReader<'a>,
    /// The most bytes the window, the model and the filters may hold.
    memory: u64,
    /// The entry's size, which no output passes.
    size: u64,
    /// How many bytes were written out, or passed over past the size.
    offset: u64,
    /// The bytes decoded into the window since the last were written.
    uncopied: u64,
    /// The dictionary's size: the window's, or a PPMd block's model's
    /// until the window is sized again.
    dictionary: u32,
    /// The window.
    lzss: Lzss,
    /// The main code: literals, matches, and the block's symbols.
    main: HuffmanCode,
    /// The offset code.
    offsets: HuffmanCode,
    /// The low offset code.
    low_offsets: HuffmanCode,
    /// The length code.
    lengths: HuffmanCode,
    /// The four codes' lengths, which a table may change rather than give
    /// anew.
    table: [u8; TABLE_LENGTHS],
    /// The last match's length, 0 before the first.
    last_length: u32,
    /// The last match's offset.
    last_offset: u32,
    /// The last four offsets, the last first.
    old_offsets: [u32; 4],
    /// The low four bits of the last offset that read them.
    last_low_offset: u32,
    /// How many offsets more take those bits again.
    low_offset_repeats: u32,
    /// Whether a table comes next.
    new_table: bool,
    /// Whether the block is PPMd's, not LZSS's.
    ppmd_block: bool,
    /// Whether a PPMd block ended the data.
    ppmd_ended: bool,
    /// The byte that escapes in a PPMd block.
    escape: u8,
    /// The PPMd model, kept from block to block.
    ppmd: Option<Ppmd7>,
    /// How many PPMd models were allocated.
    models: u64,
    /// The PPMd range decoder.
    range: RarRangeDecoder,
    /// The filters.
    filters: Filters,
}

impl<'a> Decoder<'a> {
    /// The decoding of an entry of `size` bytes from `input`, holding at
    /// most `memory` bytes.
    fn new(input: &'a mut dyn Read, size: u64, memory: u64) -> Self {
        Self {
            reader: BitReader::new(input),
            memory,
            size,
            offset: 0,
            uncopied: 0,
            dictionary: 0,
            lzss: Lzss::new(),
            main: HuffmanCode::empty(),
            offsets: HuffmanCode::empty(),
            low_offsets: HuffmanCode::empty(),
            lengths: HuffmanCode::empty(),
            table: [0; TABLE_LENGTHS],
            last_length: 0,
            last_offset: 0,
            old_offsets: [0; 4],
            last_low_offset: 0,
            low_offset_repeats: 0,
            new_table: true,
            ppmd_block: false,
            ppmd_ended: false,
            escape: 2,
            ppmd: None,
            models: 0,
            range: RarRangeDecoder::new(),
            filters: Filters::new(),
        }
    }

    /// The bytes the decoder holds: its window, its PPMd model and its
    /// filters' memory.
    fn held(&self) -> u64 {
        let model = self
            .ppmd
            .as_ref()
            .map_or(0, |model| u64::from(model.size()));
        self.lzss.window.len() as u64 + model + self.filters.memory_held() as u64
    }

    /// Whether the decoder may hold `found` bytes, `what` among them.
    fn admit(&self, what: &'static str, found: u64) -> Result<(), Error> {
        if found > self.memory {
            return Err(Error::Memory {
                what,
                found,
                limit: self.memory,
            });
        }
        Ok(())
    }

    /// The next `count` bits, at most 32.
    fn take(&mut self, count: u32) -> Result<u32, Error> {
        self.reader.take(count).ok_or(SHORT)
    }

    /// The next `count` bits, at most 8, as a byte.
    fn take_byte(&mut self, count: u32) -> Result<u8, Error> {
        self.reader.take_byte(count).ok_or(SHORT)
    }

    /// The next symbol of `code`.
    fn symbol(code: &mut HuffmanCode, reader: &mut BitReader<'_>) -> Result<u32, Error> {
        code.read_symbol(reader)?.ok_or(SHORT)
    }

    /// Decodes the entry into `sink` (libarchive's `read_data_compressed`,
    /// a loop where it returns a buffer at a time). Each turn writes
    /// output, runs a filter that waits, or reads a table or a step of
    /// data -- input -- or ends.
    ///
    /// libarchive first writes what is left of the window's bytes, where
    /// its buffer of 128 KiB took only part of them; here each step's bytes
    /// are written whole, and nothing is left.
    fn run(&mut self, sink: &mut Sink<'_>) -> Result<(), Error> {
        loop {
            if self.write_filtered(sink)? {
                continue;
            }
            if self.ppmd_ended || (self.dictionary != 0 && self.offset >= self.size) {
                return Ok(());
            }
            if let Some((start, length)) = self.filters.due() {
                self.run_filters(start, length)?;
                continue;
            }
            if self.new_table {
                self.parse_codes()?;
            }
            if self.ppmd_block {
                self.ppmd_step()?;
            } else {
                self.lz_step()?;
            }
            let count = std::mem::take(&mut self.uncopied);
            self.emit_window(count, sink)?;
        }
    }

    /// Writes the bytes the last filter made, as far as the entry's size
    /// goes, and moves the output on by all of them; whether there were
    /// any.
    fn write_filtered(&mut self, sink: &mut Sink<'_>) -> Result<bool, Error> {
        let ready = self.filters.take_ready();
        if ready.is_empty() {
            return Ok(false);
        }
        let left = self.size.saturating_sub(self.offset);
        let wanted = usize::try_from(left).map_or(ready.len(), |left| left.min(ready.len()));
        sink.put(&ready[..wanted])?;
        self.offset += ready.len() as u64;
        Ok(true)
    }

    /// Writes the window's `count` bytes from the output's position on, as
    /// far as the entry's size goes, and moves the output on by all of them
    /// (libarchive's `copy_from_lzss_window_to_unp`).
    fn emit_window(&mut self, count: u64, sink: &mut Sink<'_>) -> Result<(), Error> {
        let length = usize::try_from(count)
            .ok()
            .filter(|&length| length <= self.lzss.window.len())
            .ok_or(Error::Malformed {
                structure: "RAR 4 compressed data",
                fault: "decodes more at once than its window holds: a PPMd match longer than a small entry's window",
            })?;
        let left = self.size.saturating_sub(self.offset);
        let wanted = usize::try_from(left).map_or(length, |left| left.min(length));
        self.lzss.write_out(self.offset, wanted, sink)?;
        self.offset += count;
        Ok(())
    }

    /// Decodes a PPMd symbol, and what an escape brings (libarchive's
    /// `read_data_compressed`, its PPMd part).
    ///
    /// As libarchive's, a PPMd block applies no filter an LZSS block before
    /// it left waiting: its bytes are written as they are decoded, and a
    /// filter whose block they passed is refused when LZSS decoding resumes
    /// ([`Decoder::lz_step`]).
    fn ppmd_step(&mut self) -> Result<(), Error> {
        let symbol = self.ppmd_symbol()?;
        if symbol == self.escape {
            let code = self.ppmd_symbol()?;
            return self.escaped(code);
        }
        self.lzss.emit_literal(symbol);
        self.uncopied += 1;
        Ok(())
    }

    /// Takes the code after a PPMd escape: a new table (0), the end of the
    /// data (2), a filter (3), a match (4 and 5), or the escape byte itself.
    fn escaped(&mut self, code: u8) -> Result<(), Error> {
        match code {
            0 => self.new_table = true,
            2 => self.ppmd_ended = true,
            3 => return Err(Error::Unsupported(Unsupported::PpmdFilter)),
            4 => {
                let mut offset = 0;
                for _ in 0..3 {
                    offset = (offset << 8) | u32::from(self.ppmd_symbol()?);
                }
                let length = u32::from(self.ppmd_symbol()?) + 32;
                self.lzss.emit_match(offset + 2, length);
                self.uncopied += u64::from(length);
            }
            5 => {
                let length = u32::from(self.ppmd_symbol()?) + 4;
                self.lzss.emit_match(1, length);
                self.uncopied += u64::from(length);
            }
            _ => {
                self.lzss.emit_literal(self.escape);
                self.uncopied += 1;
            }
        }
        Ok(())
    }

    /// The next symbol of the PPMd model.
    fn ppmd_symbol(&mut self) -> Result<u8, Error> {
        // A PPMd block's table began a model or continued the one before.
        let model = self.ppmd.as_mut().ok_or(Error::Malformed {
            structure: "RAR 4 PPMd block",
            fault: "has no model",
        })?;
        let mut input = PpmdInput {
            reader: &mut self.reader,
            short: false,
        };
        let symbol = model.decode_symbol(&mut self.range, &mut input);
        if input.short {
            return Err(SHORT);
        }
        if symbol == -1 {
            return Err(Error::Malformed {
                structure: "RAR 4 PPMd block",
                fault: "escapes past its model's root, the end of PPMd data, where RAR ends it with its escape code 2",
            });
        }
        let broken = Error::Malformed {
            structure: "RAR 4 PPMd block",
            fault: "drives its model or its range decoder into a state no encoder makes",
        };
        u8::try_from(symbol).map_err(|_| broken)
    }

    /// Decodes LZSS symbols as far as the window, a filter that waits and
    /// the entry's size allow (libarchive's `read_data_compressed`, its
    /// LZSS part).
    fn lz_step(&mut self) -> Result<(), Error> {
        let start = self.offset;
        // Below the entry's size, under 2^63; the dictionary under 2^29.
        let mut end = start + u64::from(self.dictionary);
        // Room for the longest match, which must not overwrite bytes not
        // yet written; a dictionary that small comes with an entry as small.
        if self.dictionary > LONGEST_MATCH {
            end -= u64::from(LONGEST_MATCH);
        }
        // Never past the entry's size: libarchive decodes on to the
        // stream's end, and stopping at the size gives the same bytes for
        // every stream that ends where its size says.
        end = end.min(self.filters.start()).min(self.size);
        self.expand(&mut end)?;
        // A filter's block that starts before the output -- a PPMd block, or
        // a filter's output longer than its block, passed it -- cannot be
        // filtered: libarchive goes on with a negative count, where this
        // reader refuses it.
        self.uncopied = end.checked_sub(start).ok_or(Error::Malformed {
            structure: "RAR 4 filter",
            fault: "starts before the data already written: a PPMd block or a filter's output passed it",
        })?;
        self.filters.decoded_to(end);
        if self.uncopied == 0 && end != self.filters.start() {
            return Err(Error::Malformed {
                structure: "RAR 4 compressed data",
                fault: "ends a block without a byte, where no filter is due",
            });
        }
        Ok(())
    }

    /// Decodes LZSS symbols into the window until its position reaches
    /// `end`, which the end of the file's data or a filter may bring nearer
    /// (libarchive's `expand`). Each turn reads a symbol, at least a bit,
    /// or ends.
    fn expand(&mut self, end: &mut u64) -> Result<(), Error> {
        *end = (*end).min(self.filters.start());
        loop {
            if self.lzss.position >= *end {
                return Ok(());
            }
            if self.ppmd_block {
                *end = self.lzss.position;
                return Ok(());
            }
            let symbol = Self::symbol(&mut self.main, &mut self.reader)?;
            if let Ok(literal) = u8::try_from(symbol) {
                self.lzss.emit_literal(literal);
                continue;
            }
            let (offset, length) = match symbol {
                256 => {
                    if self.take(1)? == 0 {
                        // The end of the file's data; a table may follow.
                        self.new_table = self.take(1)? != 0;
                        *end = self.lzss.position;
                        return Ok(());
                    }
                    self.parse_codes()?;
                    continue;
                }
                257 => {
                    self.read_filter(end)?;
                    continue;
                }
                258 => {
                    if self.last_length == 0 {
                        continue;
                    }
                    (self.last_offset, self.last_length)
                }
                259..=262 => self.repeated_match(symbol - 259)?,
                263..=270 => self.short_match(symbol - 263)?,
                // The main code has 299 symbols: a long match's is below 28.
                _ => self.long_match(symbol - 271)?,
            };
            self.last_offset = offset;
            self.last_length = length;
            self.lzss.emit_match(offset, length);
        }
    }

    /// A match at the old offset of `index`, 0 to 3, its length from the
    /// length code; the offset moves to the front.
    fn repeated_match(&mut self, index: u32) -> Result<(u32, u32), Error> {
        let index = index as usize;
        let offset = self.old_offsets[index];
        // The length code has 28 symbols.
        let symbol = Self::symbol(&mut self.lengths, &mut self.reader)? as usize;
        let length =
            u32::from(LENGTH_BASES[symbol]) + 2 + self.take(u32::from(LENGTH_BITS[symbol]))?;
        self.old_offsets.copy_within(0..index, 1);
        self.old_offsets[0] = offset;
        Ok((offset, length))
    }

    /// A short match of two bytes, its offset of `index`, 0 to 7.
    fn short_match(&mut self, index: u32) -> Result<(u32, u32), Error> {
        let index = index as usize;
        let offset = u32::from(SHORT_BASES[index]) + 1 + self.take(u32::from(SHORT_BITS[index]))?;
        self.push_offset(offset);
        Ok((offset, 2))
    }

    /// A long match, its length of `index`, 0 to 27, its offset from the
    /// offset code.
    fn long_match(&mut self, index: u32) -> Result<(u32, u32), Error> {
        let index = index as usize;
        let mut length =
            u32::from(LENGTH_BASES[index]) + 3 + self.take(u32::from(LENGTH_BITS[index]))?;
        // The offset code has 60 symbols.
        let symbol = Self::symbol(&mut self.offsets, &mut self.reader)? as usize;
        let bits = u32::from(OFFSET_BITS[symbol]);
        let mut offset = OFFSET_BASES[symbol] + 1;
        if symbol > 9 {
            // At least four bits: the high ones as they are, the low four
            // from the low offset code.
            offset += self.take(bits - 4)? << 4;
            offset += self.low_offset()?;
        } else {
            offset += self.take(bits)?;
        }
        if offset >= 0x4_0000 {
            length += 1;
        }
        if offset >= 0x2000 {
            length += 1;
        }
        self.push_offset(offset);
        Ok((offset, length))
    }

    /// The low four bits of an offset: from the low offset code, or the
    /// last ones again sixteen times where it says so.
    fn low_offset(&mut self) -> Result<u32, Error> {
        if self.low_offset_repeats > 0 {
            self.low_offset_repeats -= 1;
            return Ok(self.last_low_offset);
        }
        let low = Self::symbol(&mut self.low_offsets, &mut self.reader)?;
        if low == 16 {
            self.low_offset_repeats = 15;
            return Ok(self.last_low_offset);
        }
        self.last_low_offset = low;
        Ok(low)
    }

    /// Moves `offset` to the front of the old offsets.
    fn push_offset(&mut self, offset: u32) {
        self.old_offsets.copy_within(0..3, 1);
        self.old_offsets[0] = offset;
    }

    /// Reads a filter's code and queues it (libarchive's `read_filter`);
    /// its block's start may bring `end` nearer.
    fn read_filter(&mut self, end: &mut u64) -> Result<(), Error> {
        let flags = self.take_byte(8)?;
        let length = match flags & 0x07 {
            6 => u16::from(self.take_byte(8)?) + 7,
            7 => u16::from_be_bytes([self.take_byte(8)?, self.take_byte(8)?]),
            short => u16::from(short) + 1,
        };
        // At most 65 535 bytes: the length is sixteen bits.
        let mut code = vec![0u8; usize::from(length)];
        for byte in &mut code {
            *byte = self.take_byte(8)?;
        }
        let window = self.lzss.window.len();
        self.filters
            .parse_filter(&code, flags, self.lzss.position, self.dictionary, window)?;
        *end = (*end).min(self.filters.start());
        Ok(())
    }

    /// Decodes the block of the filter that is due, `length` bytes from
    /// `start`, and runs the filter over it (libarchive's `run_filters`).
    fn run_filters(&mut self, start: u64, length: u32) -> Result<(), Error> {
        self.filters.begin();
        // A filter's start is a 32-bit number and 258 past a position below
        // 2^63 and a match: no overflow.
        let end = start + u64::from(length);
        let mut reached = end;
        self.expand(&mut reached)?;
        if self.filters.memory_held() == 0 {
            self.admit("filters' memory", self.held() + filters::MEMORY as u64)?;
        }
        self.filters
            .run(&self.lzss, start, end, reached, self.offset)
    }

    /// Reads a table: a PPMd block's, or an LZSS block's four codes; and
    /// sizes the window (libarchive's `parse_codes`).
    fn parse_codes(&mut self) -> Result<(), Error> {
        for code in [
            &mut self.main,
            &mut self.offsets,
            &mut self.low_offsets,
            &mut self.lengths,
        ] {
            *code = HuffmanCode::empty();
        }
        self.reader.consume_unaligned_bits();
        self.ppmd_block = self.take(1)? != 0;
        if self.ppmd_block {
            self.ppmd_codes()?;
        } else {
            self.lz_codes()?;
        }
        self.allocate_window()?;
        self.new_table = false;
        Ok(())
    }

    /// Reads a PPMd block's table: its flags, its model's size, its escape
    /// byte; begins a model or continues the one before; and starts the
    /// range decoder.
    fn ppmd_codes(&mut self) -> Result<(), Error> {
        let flags = self.take_byte(7)?;
        if flags & 0x20 != 0 {
            // In mebibytes: at least one, at most 256.
            self.dictionary = (u32::from(self.take_byte(8)?) + 1) << 20;
        }
        let escape = if flags & 0x40 == 0 {
            None
        } else {
            Some(self.take_byte(8)?)
        };
        self.escape = escape.unwrap_or(2);
        if flags & 0x20 == 0 {
            let model = self.ppmd.as_mut().ok_or(Error::Malformed {
                structure: "RAR 4 PPMd block",
                fault: "continues a model, where no block before began one",
            })?;
            if let Some(escape) = escape {
                model.set_init_esc(u32::from(escape));
            }
            return self.start_range();
        }
        let order = u32::from(flags & 0x1f) + 1;
        let order = if order > 16 {
            16 + (order - 16) * 3
        } else {
            order
        };
        if order == 1 {
            return Err(Error::Field {
                structure: "RAR 4 PPMd block",
                field: "model order",
                found: 1,
                expected: "2 to 64",
            });
        }
        let mut model = self.model()?;
        self.start_range()?;
        model.init(order);
        if let Some(escape) = escape {
            model.set_init_esc(u32::from(escape));
        }
        self.ppmd = Some(model);
        Ok(())
    }

    /// The model a PPMd block begins: the one before, restarted, where it
    /// has the size the block asks; else a model made, the one before freed
    /// first and its `InitEsc` carried over, as libarchive's model structure
    /// carries it.
    fn model(&mut self) -> Result<Ppmd7, Error> {
        let carried = match self.ppmd.take() {
            Some(model) if model.size() == self.dictionary => return Ok(model),
            Some(model) => model.init_esc(),
            None => 0,
        };
        // A model of a new size is allocated and zeroed: one per
        // `MODEL_INPUT` bytes read from the packed data -- counted with the
        // chunk the bit reader reads ahead, so up to 17 within its first
        // 64 KiB -- so that the work stays the input's.
        self.models += 1;
        if self.models > 1 + self.reader.fetched() / MODEL_INPUT {
            return Err(Error::Malformed {
                structure: "RAR 4 PPMd block",
                fault: "asks for a model of another size within 4 KiB of the last, more often than an encoder does",
            });
        }
        let found = self.held() + u64::from(self.dictionary);
        self.admit("PPMd model", found)?;
        let mut model = Ppmd7::new(self.dictionary).ok_or(Error::Memory {
            what: "PPMd model",
            found,
            limit: self.memory,
        })?;
        model.set_init_esc(carried);
        Ok(model)
    }

    /// Starts the PPMd range decoder on the next four bytes.
    fn start_range(&mut self) -> Result<(), Error> {
        let mut input = PpmdInput {
            reader: &mut self.reader,
            short: false,
        };
        let started = self.range.init(&mut input);
        if input.short {
            return Err(SHORT);
        }
        if !started {
            return Err(Error::Malformed {
                structure: "RAR 4 PPMd block",
                fault: "begins its range decoder with the code 0xffffffff, which no encoder writes",
            });
        }
        Ok(())
    }

    /// Reads an LZSS block's table: the precode, the four codes' lengths
    /// through it, and the codes.
    fn lz_codes(&mut self) -> Result<(), Error> {
        // The low offsets' repeat belongs to the table before.
        self.last_low_offset = 0;
        self.low_offset_repeats = 0;
        if self.take(1)? == 0 {
            self.table = [0; TABLE_LENGTHS];
        }
        let mut precode = self.precode()?;
        self.read_lengths(&mut precode)?;
        let (main, rest) = self.table.split_at(MAIN_SYMBOLS);
        let (offsets, rest) = rest.split_at(OFFSET_SYMBOLS);
        let (low_offsets, lengths) = rest.split_at(LOW_OFFSET_SYMBOLS);
        self.main = HuffmanCode::create(main, LONGEST)?;
        self.offsets = HuffmanCode::create(offsets, LONGEST)?;
        self.low_offsets = HuffmanCode::create(low_offsets, LONGEST)?;
        self.lengths = HuffmanCode::create(lengths, LONGEST)?;
        Ok(())
    }

    /// The precode: twenty lengths of four bits, 15 followed by a count of
    /// zeros where the count is not 0.
    fn precode(&mut self) -> Result<HuffmanCode, Error> {
        let mut lengths = [0u8; PRECODE_SYMBOLS];
        let mut index = 0;
        while index < PRECODE_SYMBOLS {
            let length = self.take_byte(4)?;
            lengths[index] = length;
            index += 1;
            if length == 0x0f {
                let zeros = self.take_byte(4)?;
                if zeros != 0 {
                    // The 15 was the first of `zeros + 2` zeros, as far as
                    // the precode goes.
                    index -= 1;
                    let run = (usize::from(zeros) + 2).min(PRECODE_SYMBOLS - index);
                    lengths[index..index + run].fill(0);
                    index += run;
                }
            }
        }
        HuffmanCode::create(&lengths, LONGEST)
    }

    /// Reads the four codes' lengths through `precode`: a length added to
    /// the one before, a run of the length before, or a run of zeros. Each
    /// turn sets one length or more.
    fn read_lengths(&mut self, precode: &mut HuffmanCode) -> Result<(), Error> {
        let mut index = 0;
        while index < TABLE_LENGTHS {
            let value = Self::symbol(precode, &mut self.reader)?;
            if let Ok(added @ 0..=15) = u8::try_from(value) {
                self.table[index] = (self.table[index] + added) & 0x0f;
                index += 1;
                continue;
            }
            // 16 and 17 repeat the length before; 18 and 19 give zeros.
            let repeated = if value < 18 {
                index
                    .checked_sub(1)
                    .map(|before| self.table[before])
                    .ok_or(Error::Malformed {
                        structure: "RAR 4 Huffman tables",
                        fault: "repeat the length before their first, where there is none",
                    })?
            } else {
                0
            };
            let count = if value % 2 == 0 {
                self.take(3)? + 3
            } else {
                self.take(7)? + 11
            };
            let run = (count as usize).min(TABLE_LENGTHS - index);
            self.table[index..index + run].fill(repeated);
            index += run;
        }
        Ok(())
    }

    /// Sizes the window by the entry where it has no size yet (libarchive's
    /// end of `parse_codes`), whatever the dictionary asks -- the same size
    /// each time.
    ///
    /// libarchive allocates it again, zeroed, each time a PPMd block asks
    /// for a model larger than the window, and so loses the window's
    /// history and the bytes not yet handed on; RAR keeps its window
    /// across blocks, as unRAR does, and so does this reader: the window
    /// of the same size is kept.
    fn allocate_window(&mut self) -> Result<(), Error> {
        let window = self.lzss.window.len() as u64;
        let size = window_size(self.size);
        if window != u64::from(size) {
            self.admit("window", self.held() - window + u64::from(size))?;
            self.lzss.window = vec![0; size as usize];
        }
        // libarchive's dictionary size: the model's where the window holds
        // it, else the window's.
        if self.dictionary == 0 || self.dictionary > size {
            self.dictionary = size;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::filters::MEMORY;
    use super::{Decoder, Lzss, TABLE_LENGTHS, WINDOW_MOST, decode, window_size};
    use crate::limits::Limits;
    use crate::ppmd::Ppmd7;
    use crate::rar::archive::Sink;
    use crate::rar::{Error, Unsupported};

    /// Bits written the most significant first, the last byte padded with
    /// zeros: the packed data of a test, and a filter's code.
    #[derive(Default)]
    pub(super) struct Bits {
        /// The bytes so far.
        bytes: Vec<u8>,
        /// How many bits were written.
        count: u32,
    }

    impl Bits {
        /// Writes the `width` low bits of `value`.
        pub(super) fn put(&mut self, value: u32, width: u32) -> &mut Self {
            for shift in (0..width).rev() {
                if self.count.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                let bit = u8::from(value.checked_shr(shift).unwrap_or(0) & 1 == 1);
                if let Some(last) = self.bytes.last_mut() {
                    *last |= bit << (7 - self.count % 8);
                }
                self.count += 1;
            }
            self
        }

        /// Writes zeros to the next byte's boundary.
        pub(super) fn align(&mut self) -> &mut Self {
            while !self.count.is_multiple_of(8) {
                self.put(0, 1);
            }
            self
        }

        /// Writes the bits of a string of `0` and `1`; anything else in it
        /// is passed over.
        pub(super) fn text(&mut self, bits: &str) -> &mut Self {
            for digit in bits.chars().filter(|digit| *digit == '0' || *digit == '1') {
                self.put(u32::from(digit == '1'), 1);
            }
            self
        }

        /// Writes `value` as a virtual machine number, in its shortest
        /// form.
        pub(super) fn number(&mut self, value: u32) -> &mut Self {
            match value {
                0..=15 => self.put(0, 2).put(value, 4),
                16..=255 => self.put(1, 2).put(value, 8),
                256..=0xffff => self.put(2, 2).put(value, 16),
                _ => self.put(3, 2).put(value, 32),
            }
        }

        /// The bytes written.
        pub(super) fn bytes(&self) -> Vec<u8> {
            self.bytes.clone()
        }
    }

    /// Writes an LZSS block's table: no PPMd, a table of its own, and a
    /// precode that gives each of the lengths 0 to 15 a code of four bits,
    /// the length's own value; then the table's lengths through it,
    /// `lengths` for the symbols they name and 0 for the rest.
    fn table(bits: &mut Bits, lengths: &[(usize, u8)]) {
        bits.put(0, 1).put(0, 1);
        for _ in 0..16 {
            bits.put(4, 4);
        }
        for _ in 0..4 {
            bits.put(0, 4);
        }
        let mut table = [0u8; TABLE_LENGTHS];
        for &(symbol, length) in lengths {
            table[symbol] = length;
        }
        for length in table {
            bits.put(u32::from(length), 4);
        }
    }

    /// The main code's symbols in the table, the offset code's after them,
    /// the low offset code's and the length code's.
    const OFFSETS: usize = 299;
    /// Where the low offset code's lengths begin.
    const LOW_OFFSETS: usize = OFFSETS + 60;
    /// Where the length code's lengths begin.
    const LENGTHS: usize = LOW_OFFSETS + 17;

    /// A source that fails with `kind` when it is read.
    struct Failing(io::ErrorKind);

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "the source fails"))
        }
    }

    /// What decoding `packed` as an entry of `size` bytes under `limits`
    /// writes, or the error it ends with.
    fn decoded(packed: &[u8], size: u64, limits: &Limits) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        {
            let mut input = packed;
            let mut sink = Sink::new(Some(&mut out), "entry", size);
            decode(&mut input, size, limits, &mut sink)?;
        }
        Ok(out)
    }

    /// What decoding `packed` as an entry of `size` bytes writes.
    fn written(packed: &[u8], size: u64) -> Vec<u8> {
        decoded(packed, size, &Limits::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The error decoding `packed` as an entry of `size` bytes under
    /// `limits` ends with.
    fn refused(packed: &[u8], size: u64, limits: &Limits) -> Error {
        match decoded(packed, size, limits) {
            Ok(out) => panic!("decoded {out:?}"),
            Err(error) => error,
        }
    }

    /// A PPMd block's table: a model of order 2 and a mebibyte, beginning
    /// its range decoder with `code`.
    fn ppmd_table(code: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![0b1010_0001, 0x00];
        bytes.extend(code);
        bytes
    }

    #[test]
    fn the_window_is_twice_the_highest_power_of_two_in_the_size() {
        assert_eq!(window_size(0), 2);
        assert_eq!(window_size(1), 2);
        assert_eq!(window_size(3), 4);
        assert_eq!(window_size(4), 8);
        assert_eq!(window_size(20), 32);
        assert_eq!(window_size(0x3f_ffff), WINDOW_MOST);
        assert_eq!(window_size(0x40_0000), WINDOW_MOST);
        assert_eq!(window_size(u64::MAX), WINDOW_MOST);
    }

    #[test]
    fn matches_overlap_their_output_and_wrap_around_the_window() {
        let mut lzss = Lzss {
            window: vec![0; 16],
            position: 0,
        };
        for byte in b"abc" {
            lzss.emit_literal(*byte);
        }
        // A match longer than its distance repeats its bytes.
        lzss.emit_match(3, 9);
        assert_eq!(&lzss.window[..12], b"abcabcabcabc");
        // One that wraps around the ring's end.
        lzss.emit_match(12, 8);
        assert_eq!(lzss.position, 20);
        let mut out = [0u8; 8];
        lzss.copy_out(&mut out, 12);
        assert_eq!(&out, b"abcabcab");
        // Asked for more than the ring holds, the copy wraps once.
        let mut more = [0xeeu8; 20];
        lzss.copy_out(&mut more, 0);
        assert_eq!(&more[..16], &lzss.window[..]);
        assert_eq!(&more[16..], &[0xee; 4]);
    }

    #[test]
    fn literals_decode_to_their_bytes() {
        let mut bits = Bits::default();
        table(&mut bits, &[(97, 1), (256, 1)]);
        bits.text("000");
        assert_eq!(written(&bits.bytes(), 3), b"aaa");
    }

    #[test]
    fn each_kind_of_match_copies_from_its_offset() {
        let mut bits = Bits::default();
        // Main: a, 258 and 271 of two bits, 259 and 263 of three; lengths
        // 0 and 8; offsets 0 and 10; low offsets 0 and 16.
        table(
            &mut bits,
            &[
                (97, 2),
                (258, 2),
                (271, 2),
                (259, 3),
                (263, 3),
                (LENGTHS, 1),
                (LENGTHS + 8, 1),
                (OFFSETS, 1),
                (OFFSETS + 10, 1),
                (LOW_OFFSETS, 1),
                (LOW_OFFSETS + 16, 1),
            ],
        );
        // 258 before any match is passed over; a; a short match of 2 at
        // offset 1; 258 repeats it; 259 at the old offset 1, length 8 + 2
        // and a bit of 1; a long match of 3 at offset 1; three of 3 at
        // offset 33, its low bits 0 read, then 16 -- the last again -- and
        // then repeated. The entry's 28 bytes have a window of 32: an
        // offset of 33 reaches the byte before, round the ring.
        bits.text("01 00 111 00 01 110 1 1 10 0 10 1 0 10 1 1 10 1")
            .put(0, 16);
        assert_eq!(written(&bits.bytes(), 28), [b'a'; 28]);
    }

    #[test]
    fn a_long_match_at_256_kib_or_more_is_two_bytes_longer() {
        let mut bits = Bits::default();
        // Main: b of a bit, a and 271 of two; offsets 0 and 36 (262 145
        // and sixteen bits); low offsets 0 and 16.
        table(
            &mut bits,
            &[
                (98, 1),
                (97, 2),
                (271, 2),
                (OFFSETS, 1),
                (OFFSETS + 36, 1),
                (LOW_OFFSETS, 1),
                (LOW_OFFSETS + 16, 1),
            ],
        );
        // a; 271, a match of 3, at the offset symbol 36, its twelve high
        // bits 0 and its low bits 0: the offset 262 145, past 0x40000 and
        // 0x2000, makes it one of 5. The window of 8 bytes reaches the
        // byte before. The zeros after it are b's, which a match of 3 or
        // 4 would leave room for.
        bits.text("10 11 1 0000 0000 0000 0").put(0, 16);
        assert_eq!(written(&bits.bytes(), 6), [b'a'; 6]);
    }

    #[test]
    fn a_table_inside_a_block_replaces_the_codes() {
        let mut bits = Bits::default();
        table(&mut bits, &[(97, 1), (256, 1)]);
        // a, then 256 and a 1: a new table, from the next byte on.
        bits.text("0 1 1").align();
        table(&mut bits, &[(98, 1), (256, 1)]);
        bits.text("0").put(0, 8);
        assert_eq!(written(&bits.bytes(), 2), b"ab");
    }

    #[test]
    fn a_block_that_ends_without_a_byte_is_refused() {
        let mut bits = Bits::default();
        table(&mut bits, &[(97, 1), (256, 1)]);
        // 256, the end of the file's data, no table after it.
        bits.text("1 0 0").put(0, 8);
        let error = refused(&bits.bytes(), 5, &Limits::default());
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
    fn a_filter_is_read_in_each_of_its_length_forms() {
        // Filters of a byte and of six, their length in their flags; one
        // of seven bytes after a length byte, and one of a byte after two:
        // zeros, a program of no byte, which is refused.
        for (flags, length) in [
            (0x00u32, vec![]),
            (0x05, vec![]),
            (0x06, vec![0x00u32]),
            (0x07, vec![0x00, 0x01]),
        ] {
            let mut bits = Bits::default();
            table(&mut bits, &[(97, 1), (257, 1)]);
            bits.text("1").put(flags, 8);
            for byte in &length {
                bits.put(*byte, 8);
            }
            bits.put(0, 64);
            let error = refused(&bits.bytes(), 5, &Limits::default());
            assert!(
                matches!(
                    error,
                    Error::Field {
                        field: "program length",
                        found: 0,
                        ..
                    }
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn tables_that_form_no_code_are_refused() {
        // A precode of twenty lengths of a bit.
        let mut precode = Bits::default();
        precode.put(0, 2);
        for _ in 0..20 {
            precode.put(1, 4);
        }
        // A precode that gives 0 and 16 a bit each, and 16 first: a repeat
        // of the length before the first.
        let mut repeat = Bits::default();
        repeat.put(0, 2).put(1, 4);
        for symbol in 1..20 {
            repeat.put(u32::from(symbol == 16), 4);
        }
        repeat.text("1").put(0, 16);
        // A main code of three symbols of a bit.
        let mut main = Bits::default();
        table(&mut main, &[(0, 1), (1, 1), (2, 1)]);
        for (bits, structure) in [
            (precode, "RAR 4 Huffman table"),
            (repeat, "RAR 4 Huffman tables"),
            (main, "RAR 4 Huffman table"),
        ] {
            let error = refused(&bits.bytes(), 5, &Limits::default());
            assert!(
                matches!(error, Error::Malformed { structure: found, .. } if found == structure),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_precode_length_of_15_may_begin_a_run_of_zeros() {
        // 15 and a count of 1: three zeros. The lengths 1 and 2 for 0 and
        // 4, three zeros from 1, and 15 and 0 -- a length of 15 -- for 5;
        // the rest zeros, run by run.
        let mut bits = Bits::default();
        bits.put(0, 2).put(1, 4).put(15, 4).put(1, 4).put(2, 4);
        bits.put(15, 4).put(0, 4).put(15, 4).put(15, 4);
        bits.put(0, 64);
        // The precode is incomplete -- 0 has "0", 4 has "10" and 5 its
        // fifteen bits -- and is refused when it is first read.
        let error = refused(&bits.bytes(), 5, &Limits::default());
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

    #[test]
    fn data_that_ends_early_is_short() {
        let mut bits = Bits::default();
        table(&mut bits, &[(97, 1), (256, 1)]);
        let error = refused(&bits.bytes(), 100, &Limits::default());
        assert!(
            matches!(error, Error::Short("RAR 4 compressed data")),
            "{}",
            atomos_error::said(&error)
        );
        let error = refused(&[], 100, &Limits::default());
        assert!(
            matches!(error, Error::Short("RAR 4 compressed data")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_failed_read_is_the_cause_and_an_empty_entry_reads_nothing() {
        for (kind, read) in [
            (io::ErrorKind::Other, true),
            (io::ErrorKind::UnexpectedEof, false),
        ] {
            let mut source = Failing(kind);
            let mut out = Vec::new();
            let mut sink = Sink::new(Some(&mut out), "entry", 4);
            let Err(error) = decode(&mut source, 4, &Limits::default(), &mut sink) else {
                panic!("a failing source decoded");
            };
            if read {
                assert!(
                    matches!(error, Error::Read(_)),
                    "{}",
                    atomos_error::said(&error)
                );
            } else {
                assert!(
                    matches!(error, Error::Short("data")),
                    "{}",
                    atomos_error::said(&error)
                );
            }
        }
        let mut source = Failing(io::ErrorKind::Other);
        let mut sink = Sink::new(None, "entry", 0);
        decode(&mut source, 0, &Limits::default(), &mut sink)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_window_past_the_memory_limit_is_refused() {
        let mut bits = Bits::default();
        table(&mut bits, &[(97, 1), (256, 1)]);
        bits.text("000");
        let limits = Limits {
            memory: 3,
            ..Limits::default()
        };
        let error = refused(&bits.bytes(), 3, &limits);
        assert!(
            matches!(
                error,
                Error::Memory {
                    what: "window",
                    found: 4,
                    limit: 3
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_ppmd_block_decodes_its_symbols() {
        // The root context's 256 symbols are equally likely: the code
        // 0x40bf40bf is the 65th of 257 parts of the range, 'A'.
        let mut packed = ppmd_table([0x40, 0xbf, 0x40, 0xbf]);
        packed.extend([0; 8]);
        assert_eq!(written(&packed, 1), b"A");
    }

    #[test]
    fn a_ppmd_block_past_its_model_s_root_is_refused() {
        // The 257th part of the range is the root's escape, which has no
        // context to escape to.
        let mut packed = ppmd_table([0xff, 0x00, 0xff, 0x00]);
        packed.extend([0; 8]);
        let error = refused(&packed, 1, &Limits::default());
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 PPMd block",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn ppmd_data_that_ends_inside_a_symbol_is_short() {
        // The model's first symbol needs no byte past the table; the
        // symbols after it do, and there are none.
        let error = refused(
            &ppmd_table([0x40, 0xbf, 0x40, 0xbf]),
            1000,
            &Limits::default(),
        );
        assert!(
            matches!(error, Error::Short("RAR 4 compressed data")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn ppmd_tables_the_format_does_not_allow_are_refused() {
        let defaults = Limits::default();
        let error = refused(&ppmd_table([0xff; 4]), 1, &defaults);
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 PPMd block",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        let error = refused(&[0b1010_0001, 0x00], 1, &defaults);
        assert!(
            matches!(error, Error::Short("RAR 4 compressed data")),
            "{}",
            atomos_error::said(&error)
        );
        let error = refused(&[0b1010_0000, 0x00], 1, &defaults);
        assert!(
            matches!(
                error,
                Error::Field {
                    field: "model order",
                    found: 1,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        let error = refused(&[0b1000_0000, 0x00], 1, &defaults);
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 PPMd block",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        let limits = Limits {
            memory: 1 << 20,
            ..Limits::default()
        };
        let error = refused(&ppmd_table([0x40, 0xbf, 0x40, 0xbf]), 1, &limits);
        assert!(
            matches!(error, Error::Memory { what: "PPMd model", found, .. } if found == (1 << 20) + 1),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_ppmd_model_is_restarted_at_its_size_and_held_to_a_budget_at_another() {
        // Two tables of a mebibyte, the second with an escape byte, and a
        // third that continues the model with another.
        let mut packed = vec![0b1110_0001, 0x00, 0x41, 0x40, 0xbf, 0x40, 0xbf];
        packed.extend(ppmd_table([0x40, 0xbf, 0x40, 0xbf]));
        packed.extend([0b1100_0000, 0x05, 0x40, 0xbf, 0x40, 0xbf]);
        let mut input = &packed[..];
        let mut decoder = Decoder::new(&mut input, 1, Limits::default().memory);
        // The restarted model keeps its escape frequency, as libarchive's
        // model structure does, where its table gives none.
        for (escape, frequency) in [(0x41, 0x41), (2, 0x41), (5, 5)] {
            decoder
                .parse_codes()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let init_esc = decoder.ppmd.as_ref().map(Ppmd7::init_esc);
            assert_eq!((decoder.escape, decoder.models), (escape, 1));
            assert_eq!(init_esc, Some(frequency));
        }
        // A model of two mebibytes within the same 4 KiB is refused.
        let mut packed = ppmd_table([0x40, 0xbf, 0x40, 0xbf]);
        packed.extend([0b1010_0001, 0x01, 0x40, 0xbf, 0x40, 0xbf]);
        let mut input = &packed[..];
        let mut decoder = Decoder::new(&mut input, 1, Limits::default().memory);
        decoder
            .parse_codes()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Err(error) = decoder.parse_codes() else {
            panic!("a model of another size was made");
        };
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 PPMd block",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_ppmd_model_larger_than_the_window_keeps_what_it_holds() {
        let packed = ppmd_table([0x40, 0xbf, 0x40, 0xbf]);
        let mut input = &packed[..];
        let mut decoder = Decoder::new(&mut input, 3, Limits::default().memory);
        decoder.lzss.window = vec![0; 4];
        decoder.dictionary = 4;
        for byte in b"abc" {
            decoder.lzss.emit_literal(*byte);
        }
        decoder
            .parse_codes()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoder.lzss.window, *b"abc\0");
        assert_eq!((decoder.dictionary, decoder.lzss.position), (4, 3));
    }

    #[test]
    fn the_codes_after_a_ppmd_escape_do_what_they_say() {
        /// Takes `code` after an escape, which must be taken.
        fn outcome(decoder: &mut Decoder<'_>, code: u8) {
            decoder
                .escaped(code)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let mut input: &[u8] = &[];
        let mut decoder = Decoder::new(&mut input, 8, Limits::default().memory);
        decoder.lzss.window = vec![0; 8];
        decoder.escape = 0x7e;
        outcome(&mut decoder, 0);
        assert!(decoder.new_table);
        outcome(&mut decoder, 2);
        assert!(decoder.ppmd_ended);
        outcome(&mut decoder, 7);
        assert_eq!((decoder.lzss.window[0], decoder.uncopied), (0x7e, 1));
        let Err(error) = decoder.escaped(3) else {
            panic!("a filter in a PPMd block was taken");
        };
        assert!(
            matches!(error, Error::Unsupported(Unsupported::PpmdFilter)),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_ppmd_escape_of_5_repeats_the_last_byte_by_the_next_symbol_and_4() {
        // The model's first symbol is 'A', 65: a match of 69 bytes at the
        // offset 1, in the window of 128 bytes of an entry of 100.
        let mut packed = ppmd_table([0x40, 0xbf, 0x40, 0xbf]);
        packed.extend([0; 8]);
        let mut input = &packed[..];
        let mut decoder = Decoder::new(&mut input, 100, Limits::default().memory);
        decoder
            .parse_codes()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        decoder.lzss.emit_literal(b'z');
        decoder
            .escaped(5)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!((decoder.lzss.position, decoder.uncopied), (70, 69));
        assert_eq!(&decoder.lzss.window[..70], &[b'z'; 70]);
        assert_eq!(decoder.lzss.window[70], 0);
    }

    #[test]
    fn a_ppmd_block_that_asks_for_more_than_the_window_keeps_its_history() {
        // Two PPMd tables of a model of a mebibyte, in an entry of 100
        // bytes, whose window is 128: libarchive zeroes the window at the
        // second, RAR keeps it.
        let mut packed = ppmd_table([0x40, 0xbf, 0x40, 0xbf]);
        packed.extend(ppmd_table([0x40, 0xbf, 0x40, 0xbf]));
        let mut input = &packed[..];
        let mut decoder = Decoder::new(&mut input, 100, Limits::default().memory);
        decoder
            .parse_codes()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!((decoder.lzss.window.len(), decoder.dictionary), (128, 128));
        decoder.lzss.emit_literal(b'z');
        decoder
            .parse_codes()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!((decoder.lzss.window.len(), decoder.dictionary), (128, 128));
        assert_eq!((decoder.lzss.window[0], decoder.lzss.position), (b'z', 1));
    }

    #[test]
    fn more_bytes_at_once_than_the_window_holds_are_refused() {
        let mut input: &[u8] = &[];
        let mut decoder = Decoder::new(&mut input, 8, Limits::default().memory);
        decoder.lzss.window = vec![0; 2];
        let mut sink = Sink::new(None, "entry", 8);
        let Err(error) = decoder.emit_window(3, &mut sink) else {
            panic!("three bytes were written from a window of two");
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

    /// A decoder of an entry of 100 bytes whose window of 16 bytes holds
    /// 0xff in its first four and is decoded to 16, and a filter of no
    /// standard program whose block of four bytes starts at `start`.
    fn with_filter<'a>(input: &'a mut &'a [u8], start: u64, memory: u64) -> Decoder<'a> {
        let mut decoder = Decoder::new(input, 100, memory);
        decoder.lzss.window = vec![0; 16];
        decoder.lzss.window[..4].fill(0xff);
        decoder.lzss.position = 16;
        decoder.dictionary = 16;
        let code = Bits::default()
            .number(0)
            .number(4)
            .number(1)
            .put(0, 8)
            .bytes();
        decoder
            .filters
            .parse_filter(&code, 0x20, start, 16, 16)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        decoder
    }

    #[test]
    fn a_filter_behind_the_output_is_refused() {
        let mut input: &[u8] = &[];
        let mut decoder = with_filter(&mut input, 5, Limits::default().memory);
        decoder.offset = 10;
        let Err(error) = decoder.lz_step() else {
            panic!("a filter behind the output was passed");
        };
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 filter",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_filter_s_memory_is_counted_and_its_program_must_be_standard() {
        let mut input: &[u8] = &[];
        let mut decoder = with_filter(&mut input, 0, 100);
        assert_eq!(decoder.filters.due(), Some((0, 4)));
        let Err(error) = decoder.run_filters(0, 4) else {
            panic!("the filters' memory was held");
        };
        let found = 16 + MEMORY as u64;
        assert!(
            matches!(error, Error::Memory { what: "filters' memory", found: held, limit: 100 } if held == found),
            "{}",
            atomos_error::said(&error)
        );
        let mut input: &[u8] = &[];
        let mut decoder = with_filter(&mut input, 0, Limits::default().memory);
        let Err(error) = decoder.run_filters(0, 4) else {
            panic!("a program that is no standard filter ran");
        };
        assert!(
            matches!(error, Error::Unsupported(Unsupported::VirtualMachine)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(decoder.held(), 16 + MEMORY as u64);
    }
}

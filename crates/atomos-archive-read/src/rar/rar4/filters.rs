// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0, adopted and changed for atomos as decision 0339
// records, which ported libarchive's archive_read_support_format_rar.c (libarchive 3.8.11): parse_filter,
// create_filter, run_filters, compile_program, membr_* (the memory bit reader), execute_filter
// and execute_filter_delta, _e8, _rgb and _audio.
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

//! RAR 3 and 4 filters. An archive carries each filter as a program for
//! RAR's virtual machine; as libarchive does, this reader runs no program
//! but recognises the five standard filters -- delta, x86 E8, x86 E8 and
//! E9, RGB and audio -- by the CRC-32 and the length of their code, and
//! refuses any other program by name.
//!
//! Every allocation here is bounded by a constant before it is made: a
//! program's code by 65 536 bytes, the machine's memory by 256 KiB and 4
//! bytes (which the decoder counts against `Limits::memory`), the filters
//! waiting by 8192 and the programs by 1024.

use std::collections::VecDeque;
use std::ops::Range;

use super::Lzss;
use crate::rar::{Error, Unsupported};

/// The virtual machine's memory, as its programs see it.
const VM_MEMORY: u32 = 0x4_0000;
/// The bytes of memory held: the machine's, and four more that a
/// program's last 32-bit word may reach.
pub(crate) const MEMORY: usize = VM_MEMORY as usize + 4;
/// The part of the memory a filter works in.
const WORK: u32 = 0x3_c000;
/// Where the system's global data begins, which register 3 points to.
const SYSTEM_GLOBAL_ADDRESS: u32 = WORK;
/// The most global data of its own a filter may give its program: the
/// global area less the system's part.
const USER_GLOBAL: u32 = 0x2000 - 0x40;
/// The most filters that wait for their block at once. RAR's encoder has a
/// filter or a few waiting; unrar holds 8192 (`MAX3_UNPACK_FILTERS`), and
/// so does this reader's RAR 5 decoder -- libarchive bounds none, and
/// without a bound a stream of two bytes a filter would hold sixty bytes
/// of memory each.
const WAITING_MOST: usize = 8192;
/// The most programs a stream may define. RAR's encoder uses the five
/// standard filters' at most; without a bound every few bytes of a stream
/// would hold a program's record.
const PROGRAMS_MOST: usize = 1024;

/// A standard filter, recognised by the CRC-32 and the length of its
/// program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Bytes stored as the differences of each channel's.
    Delta,
    /// x86 code whose calls (E8) were made absolute.
    E8,
    /// x86 code whose calls and jumps (E8, E9) were made absolute.
    E8E9,
    /// Pixels predicted from their neighbours.
    Rgb,
    /// Audio samples predicted from the ones before.
    Audio,
}

/// The standard filter whose program has the CRC-32 `crc` and `length`
/// bytes, if it is one (libarchive's fingerprints).
fn kind_of(crc: u32, length: usize) -> Option<Kind> {
    match (length, crc) {
        (0x1d, 0x0e06_077d) => Some(Kind::Delta),
        (0x35, 0xad57_6887) => Some(Kind::E8),
        (0x39, 0x3cd7_e57e) => Some(Kind::E8E9),
        (0x95, 0x1c2c_5dc8) => Some(Kind::Rgb),
        (0xd8, 0xbc85_e701) => Some(Kind::Audio),
        _ => None,
    }
}

/// A program a filter of the stream defined.
#[derive(Debug, Clone, Copy)]
struct Program {
    /// The standard filter it is, none for any other program.
    kind: Option<Kind>,
    /// How many filters used it after the one that defined it.
    usage: u32,
    /// The block length its last filter gave, which the next one may
    /// take.
    previous_length: u32,
}

/// A filter waiting for its block.
#[derive(Debug, Clone, Copy)]
struct Filter {
    /// Its program's standard filter, none for any other program.
    kind: Option<Kind>,
    /// The machine's registers it starts with: the channels or the
    /// stride, the byte offset, and the length in register 4.
    registers: [u32; 8],
    /// Where its block starts in the entry's data.
    start: u64,
    /// Its block's length.
    length: u32,
}

/// Reads bits from bytes, the most significant first; past their end it
/// reads zeros and says so (libarchive's `memory_bit_reader`).
#[derive(Debug)]
pub(crate) struct MemBitReader<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// The next byte to move into `bits`.
    next: usize,
    /// The bits moved in, the next ones the highest of the `available`
    /// lowest.
    bits: u64,
    /// How many bits of `bits` are not read yet.
    available: u32,
    /// Whether a read went past the bytes' end.
    ended: bool,
}

impl<'a> MemBitReader<'a> {
    /// A reader of `bytes`.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            next: 0,
            bits: 0,
            available: 0,
            ended: false,
        }
    }

    /// Whether a read went past the bytes' end.
    pub(crate) fn ended(&self) -> bool {
        self.ended
    }

    /// The next `count` bits, at most 32; zero once they run out.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "masked to at most 32 bits first"
    )]
    pub(crate) fn bits(&mut self, count: u32) -> u32 {
        // Each turn moves a byte in; at most five turns.
        while self.available < count {
            let Some(&byte) = self.bytes.get(self.next) else {
                self.ended = true;
                return 0;
            };
            self.bits = (self.bits << 8) | u64::from(byte);
            self.next += 1;
            self.available += 8;
        }
        self.available -= count;
        ((self.bits >> self.available) & ((1u64 << count) - 1)) as u32
    }

    /// The next eight bits, as a byte.
    #[expect(clippy::cast_possible_truncation, reason = "eight bits are read")]
    fn byte(&mut self) -> u8 {
        self.bits(8) as u8
    }

    /// The next of RAR's virtual machine numbers: two bits saying its
    /// form, then 4, 8 (with 4 more for a negative one), 16 or 32 bits
    /// (libarchive's `membr_next_rarvm_number`).
    pub(crate) fn number(&mut self) -> u32 {
        match self.bits(2) {
            0 => self.bits(4),
            1 => {
                let value = self.bits(8);
                if value >= 16 {
                    return value;
                }
                0xffff_ff00 | (value << 4) | self.bits(4)
            }
            2 => self.bits(16),
            _ => self.bits(32),
        }
    }
}

/// The filters of one entry: the programs its stream defined, the filters
/// waiting for their blocks, and the machine's memory they run in
/// (libarchive's `rar_filters`).
#[derive(Debug)]
pub(crate) struct Filters {
    /// The programs, in the order the stream defined them.
    programs: Vec<Program>,
    /// The filters waiting, the first the next to run.
    waiting: VecDeque<Filter>,
    /// Where the first waiting filter's block starts: `u64::MAX` for none,
    /// and while a filter's own block is decoded (libarchive's
    /// `filterstart`).
    start: u64,
    /// The number of the program the last filter that named one named.
    last_number: usize,
    /// Where the data decoded last ends (libarchive's `lastend`).
    end: u64,
    /// Whether a filter cleared the programs and the waiting filters since
    /// the running one's block began.
    cleared: bool,
    /// The machine's memory, empty until a filter first runs.
    memory: Vec<u8>,
    /// Where in `memory` the last filter's output lies, empty once it is
    /// written.
    ready: Range<usize>,
}

impl Filters {
    /// No program and no filter yet.
    pub(crate) fn new() -> Self {
        Self {
            programs: Vec::new(),
            waiting: VecDeque::new(),
            start: u64::MAX,
            last_number: 0,
            end: 0,
            cleared: false,
            memory: Vec::new(),
            ready: 0..0,
        }
    }

    /// Where the first waiting filter's block starts, `u64::MAX` for none
    /// and while a filter's own block is decoded.
    pub(crate) fn start(&self) -> u64 {
        self.start
    }

    /// Says the data decoded last ends at `end`.
    pub(crate) fn decoded_to(&mut self, end: u64) {
        self.end = end;
    }

    /// The first waiting filter's block, its start and its length, where
    /// the data decoded last ends where it starts.
    pub(crate) fn due(&self) -> Option<(u64, u32)> {
        self.waiting
            .front()
            .filter(|_| self.end == self.start)
            .map(|filter| (self.start, filter.length))
    }

    /// Begins to decode the block of the filter that is due: no filter's
    /// start ends the decoding until it has run (libarchive's
    /// `run_filters`, before its `expand`).
    pub(crate) fn begin(&mut self) {
        self.start = u64::MAX;
        self.cleared = false;
    }

    /// How many bytes of the machine's memory are held.
    pub(crate) fn memory_held(&self) -> usize {
        self.memory.len()
    }

    /// The last filter's output, handed over once; empty where there is
    /// none.
    pub(crate) fn take_ready(&mut self) -> &[u8] {
        // Within the memory: a filter's output ends within its work area.
        let ready = std::mem::take(&mut self.ready);
        &self.memory[ready]
    }

    /// Reads a filter from its code, `bytes`, given with `flags` where the
    /// window is at `position` (libarchive's `parse_filter`): its program,
    /// defined there or one before, and its block, at most `dictionary`
    /// and `window` bytes long; and queues it.
    ///
    /// # Errors
    ///
    /// [`Error::Field`] for a program number, a block length, a program's
    /// length or its global data out of their range; [`Error::Malformed`]
    /// for a program that fails its check, or a filter or a program past
    /// the most this reader holds; [`Error::Short`] for code that ends
    /// before the filter does.
    pub(crate) fn parse_filter(
        &mut self,
        bytes: &[u8],
        flags: u8,
        position: u64,
        dictionary: u32,
        window: usize,
    ) -> Result<(), Error> {
        let mut reader = MemBitReader::new(bytes);
        let number = self.program_number(&mut reader, flags)?;
        if let Some(program) = self.programs.get_mut(number) {
            // A count libarchive keeps in 32 bits, and lets wrap.
            program.usage = program.usage.wrapping_add(1);
        }
        // A 32-bit number past a position below 2^63 + 2^9: an entry's
        // size is below 2^63 and the window runs a match past it at most.
        let mut start = u64::from(reader.number()) + position;
        if flags & 0x40 != 0 {
            start += 258;
        }
        let length = if flags & 0x20 == 0 {
            self.programs
                .get(number)
                .map_or(0, |program| program.previous_length)
        } else {
            reader.number()
        };
        if length > dictionary || length as usize > window {
            return Err(Error::Field {
                structure: "RAR 4 filter",
                field: "block length",
                found: u64::from(length),
                expected: "at most the dictionary's and the window's size",
            });
        }
        let usage = self.programs.get(number).map_or(0, |program| program.usage);
        let registers = initial_registers(&mut reader, flags, length, usage);
        let kind = if let Some(program) = self.programs.get_mut(number) {
            program.previous_length = length;
            program.kind
        } else {
            self.define(&mut reader, length)?
        };
        if flags & 0x08 != 0 {
            let global = reader.number();
            if global > USER_GLOBAL {
                return Err(Error::Field {
                    structure: "RAR 4 filter",
                    field: "global data length",
                    found: u64::from(global),
                    expected: "at most 8128 bytes",
                });
            }
            // Handed to the program, which no standard filter reads: passed
            // over, as far as the code goes.
            for _ in 0..global {
                reader.byte();
            }
        }
        if reader.ended() {
            return Err(Error::Short("RAR 4 filter"));
        }
        if self.waiting.len() >= WAITING_MOST {
            return Err(Error::Malformed {
                structure: "RAR 4 filter",
                fault: "would wait behind 8192 others, more than a RAR decoder holds",
            });
        }
        self.waiting.push_back(Filter {
            kind,
            registers,
            start,
            length,
        });
        if self.waiting.len() == 1 {
            self.start = start;
        }
        Ok(())
    }

    /// The number of the program a filter with `flags` names: the one its
    /// code gives -- 0 clears the programs and the waiting filters first --
    /// or the one the filter before named.
    fn program_number(&mut self, reader: &mut MemBitReader<'_>, flags: u8) -> Result<usize, Error> {
        if flags & 0x80 == 0 {
            return Ok(self.last_number);
        }
        let count = self.programs.len();
        let given = reader.number();
        let number = if given == 0 {
            self.waiting.clear();
            self.programs.clear();
            self.cleared = true;
            0
        } else {
            given as usize - 1
        };
        if number > count {
            return Err(Error::Field {
                structure: "RAR 4 filter",
                field: "program number",
                found: u64::from(given),
                expected: "at most one past the programs defined before it",
            });
        }
        self.last_number = number;
        Ok(number)
    }

    /// Reads the program a filter defines from `reader`, the filter's block
    /// `length` bytes long, and adds it to the programs; its standard
    /// filter, if it is one.
    fn define(
        &mut self,
        reader: &mut MemBitReader<'_>,
        length: u32,
    ) -> Result<Option<Kind>, Error> {
        let size = reader.number();
        if size == 0 || size > 0x1_0000 {
            return Err(Error::Field {
                structure: "RAR 4 filter",
                field: "program length",
                found: u64::from(size),
                expected: "1 to 65536 bytes",
            });
        }
        // At most 65 536 bytes; past the code's end they are zeros, and the
        // filter is refused once it is read.
        let code: Vec<u8> = (0..size).map(|_| reader.byte()).collect();
        let kind = compile_program(&code)?;
        if self.programs.len() >= PROGRAMS_MOST {
            return Err(Error::Malformed {
                structure: "RAR 4 filter",
                fault: "defines a program past the 1024 a RAR decoder holds",
            });
        }
        self.programs.push(Program {
            kind,
            usage: 0,
            previous_length: length,
        });
        Ok(kind)
    }

    /// Runs the filter that was due over the window's bytes from `start` to
    /// `end`, which its decoding reached to `reached`, the entry's output
    /// at `position` (the second half of libarchive's `run_filters`); its
    /// output is then ready.
    ///
    /// libarchive's loop over the filters chained to the same block
    /// compares each with `filterstart`, which `run_filters` has set to
    /// `INT64_MAX` for the decoding and nothing sets back before the loop:
    /// it never runs, and a filter chained so is refused below as one that
    /// starts inside the block. This reader keeps that behaviour and has no
    /// such loop.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] where a filter cleared the filters during the
    /// decoding, the decoding stopped short of the block's end, the filter
    /// does not take its parameters or the next one starts inside the
    /// block; [`Error::Field`] for a block larger than the machine's
    /// memory; [`Error::Unsupported`] for a program that is no standard
    /// filter.
    pub(crate) fn run(
        &mut self,
        window: &Lzss,
        start: u64,
        end: u64,
        reached: u64,
        position: u64,
    ) -> Result<(), Error> {
        // Not cleared, the filter that was due is still the first.
        let filter =
            self.waiting
                .pop_front()
                .filter(|_| !self.cleared)
                .ok_or(Error::Malformed {
                    structure: "RAR 4 filter",
                    fault: "clears the filters while the block of the filter before it is decoded",
                })?;
        if reached != end {
            return Err(Error::Malformed {
                structure: "RAR 4 filter's block",
                fault: "ends before its length: a new table or the end of the file comes first",
            });
        }
        if filter.length > VM_MEMORY {
            return Err(Error::Field {
                structure: "RAR 4 filter",
                field: "block length",
                found: u64::from(filter.length),
                expected: "at most 262144 bytes, the filter's memory",
            });
        }
        if self.memory.is_empty() {
            self.memory = vec![0; MEMORY];
        }
        window.copy_out(&mut self.memory[..filter.length as usize], start);
        let output = self.execute(&filter, position)?;
        if let Some(next) = self.waiting.front() {
            if next.start < end {
                return Err(Error::Malformed {
                    structure: "RAR 4 filter",
                    fault: "starts inside the block of the filter before it",
                });
            }
            self.start = next.start;
        }
        self.end = end;
        self.ready = output;
        Ok(())
    }

    /// Runs `filter` in the machine's memory, the entry's output at
    /// `position` (libarchive's `execute_filter`): where its output lies.
    fn execute(&mut self, filter: &Filter, position: u64) -> Result<Range<usize>, Error> {
        let [first, second, _, _, length, ..] = filter.registers;
        let (done, address) = match filter.kind {
            Some(Kind::Delta) => (execute_delta_raw(&mut self.memory, length, first), length),
            Some(Kind::E8) => (execute_e8_raw(&mut self.memory, length, position, false), 0),
            Some(Kind::E8E9) => (execute_e8_raw(&mut self.memory, length, position, true), 0),
            Some(Kind::Rgb) => (
                execute_rgb_raw(&mut self.memory, first, second, length),
                length,
            ),
            Some(Kind::Audio) => (execute_audio_raw(&mut self.memory, length, first), length),
            None => return Err(Error::Unsupported(Unsupported::VirtualMachine)),
        };
        if !done {
            return Err(Error::Malformed {
                structure: "RAR 4 filter",
                fault: "gives its standard filter parameters it does not take",
            });
        }
        // Each filter that ran took a length of at most the work area, or
        // half of it where its output follows its input: the output ends
        // within the work area.
        let (address, length) = (address as usize, length as usize);
        Ok(address..address + length)
    }
}

/// The registers a filter starts with: the system's global data's address,
/// its block's `length`, its program's `usage` and the memory's size; and
/// those of the first seven its code gives where `flags` say it gives
/// some, a bit for each.
fn initial_registers(
    reader: &mut MemBitReader<'_>,
    flags: u8,
    length: u32,
    usage: u32,
) -> [u32; 8] {
    let mut registers = [0, 0, 0, SYSTEM_GLOBAL_ADDRESS, length, usage, 0, VM_MEMORY];
    if flags & 0x10 != 0 {
        let given = reader.bits(7);
        for (bit, register) in registers.iter_mut().take(7).enumerate() {
            if given & (1 << bit) != 0 {
                *register = reader.number();
            }
        }
    }
    registers
}

/// The standard filter a program's code is, if any, and none for another
/// program that passes its check (libarchive's `compile_program`): its first
/// byte is the XOR of the rest, and the static data it may declare is
/// smaller than the machine's memory. The static data is not read: no
/// standard filter reads it, and libarchive's copy of it is never used.
///
/// # Errors
///
/// [`Error::Malformed`] for code that is empty or fails its check byte;
/// [`Error::Field`] for static data as large as the machine's memory.
fn compile_program(code: &[u8]) -> Result<Option<Kind>, Error> {
    let (&check, rest) = code.split_first().ok_or(Error::Malformed {
        structure: "RAR 4 filter program",
        fault: "is empty, where it begins with a check byte",
    })?;
    if rest.iter().fold(0, |sum, byte| sum ^ byte) != check {
        return Err(Error::Malformed {
            structure: "RAR 4 filter program",
            fault: "does not match its check byte, the XOR of its other bytes",
        });
    }
    let mut reader = MemBitReader::new(rest);
    if reader.bits(1) != 0 {
        let length = reader.number();
        if length >= VM_MEMORY {
            return Err(Error::Field {
                structure: "RAR 4 filter program",
                field: "static data length",
                found: u64::from(length),
                expected: "below 262144 bytes, the filter's memory",
            });
        }
    }
    Ok(kind_of(atomos_checksum::IEEE.checksum(code), code.len()))
}

/// RAR's delta filter (libarchive's `execute_filter_delta`): the `length`
/// bytes at the start of `vm` hold each of `channels` channels' bytes,
/// stored as the negated differences of the ones before, one channel after
/// the other; they are written interleaved after them. `false` for
/// parameters the filter does not take, or memory too short for its
/// output.
pub(crate) fn execute_delta_raw(vm: &mut [u8], length: u32, channels: u32) -> bool {
    if length > WORK / 2 || !(1..=128).contains(&channels) {
        return false;
    }
    let (length, channels) = (length as usize, channels as usize);
    let Some(block) = vm.get_mut(..2 * length) else {
        return false;
    };
    let (source, target) = block.split_at_mut(length);
    // The channels' positions part the block: each source byte is read
    // once, so `read` stays below the length (libarchive's check that the
    // source does not reach the output cannot fail).
    let mut read = 0;
    for channel in 0..channels {
        let mut last = 0u8;
        for position in (channel..length).step_by(channels) {
            last = last.wrapping_sub(source[read]);
            target[position] = last;
            read += 1;
        }
    }
    true
}

/// The low 32 bits of `value`, which libarchive keeps of the output's
/// position in its 32-bit arithmetic.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the low 32 bits are wanted"
)]
fn low_32(value: u64) -> u32 {
    value as u32
}

/// RAR's x86 filter (libarchive's `execute_filter_e8`): in the `length`
/// bytes at the start of `vm`, the entry's output at `position`, each call
/// -- and with `e9` each jump -- whose target was made absolute is made
/// relative again, in place. `false` for a length the filter does not take,
/// or memory too short for it.
pub(crate) fn execute_e8_raw(vm: &mut [u8], length: u32, position: u64, e9: bool) -> bool {
    /// The file size the encoder assumed: 16 MiB.
    const FILE_SIZE: u32 = 0x100_0000;
    if length > WORK || length <= 4 {
        return false;
    }
    let Some(block) = vm.get_mut(..length as usize) else {
        return false;
    };
    let mut index: u32 = 0;
    // Each turn moves on a byte, or five past an address.
    while index <= length - 5 {
        let at = index as usize;
        if block[at] == 0xe8 || (e9 && block[at] == 0xe9) {
            // libarchive's 32-bit arithmetic, which wraps.
            let here = low_32(position).wrapping_add(index).wrapping_add(1);
            let address =
                u32::from_le_bytes([block[at + 1], block[at + 2], block[at + 3], block[at + 4]]);
            let negative = address & 0x8000_0000 != 0;
            let written = if negative && here >= address.wrapping_neg() {
                Some(address.wrapping_add(FILE_SIZE))
            } else if !negative && address < FILE_SIZE {
                Some(address.wrapping_sub(here))
            } else {
                None
            };
            if let Some(written) = written {
                block[at + 1..at + 5].copy_from_slice(&written.to_le_bytes());
            }
            index += 4;
        }
        index += 1;
    }
    true
}

/// RAR's RGB filter (libarchive's `execute_filter_rgb`): the `length` bytes
/// at the start of `vm` hold an image's three colours, one after the
/// other, each byte the negated difference from its prediction by the
/// pixel before and the one a row of `stride` bytes above; the pixels are
/// written after them, the green added back to the red and the blue from
/// the colour at `offset` on. `false` for parameters the filter does not
/// take, or memory too short for it.
pub(crate) fn execute_rgb_raw(vm: &mut [u8], stride: u32, offset: u32, length: u32) -> bool {
    if length > WORK / 2 || stride > length || length < 3 || offset > 2 {
        return false;
    }
    let (stride, offset, length) = (stride as usize, offset as usize, length as usize);
    // A stride under three predicts from up to three bytes past the output.
    let Some(block) = vm.get_mut(..2 * length + 3) else {
        return false;
    };
    let (source, target) = block.split_at_mut(length);
    // Each source byte is read once, as in the delta filter.
    let mut read = 0;
    for colour in 0..3 {
        let mut byte = 0u8;
        for position in (colour..length).step_by(3) {
            if let Some(back) = position.checked_sub(stride) {
                // Below `position + 3`, within the output and its three
                // bytes after.
                let (left, up) = (target[back], target[back + 3]);
                let (left_value, up_value, guess) =
                    (i32::from(left), i32::from(up), i32::from(byte));
                let across = (up_value - left_value).unsigned_abs();
                let toward = (guess - left_value).unsigned_abs();
                let both = (up_value - left_value + guess - left_value).unsigned_abs();
                if across > toward || across > both {
                    byte = if toward <= both { up } else { left };
                }
            }
            byte = byte.wrapping_sub(source[read]);
            read += 1;
            target[position] = byte;
        }
    }
    let mut position = offset;
    while position + 2 < length {
        target[position] = target[position].wrapping_add(target[position + 1]);
        target[position + 2] = target[position + 2].wrapping_add(target[position + 1]);
        position += 3;
    }
    true
}

/// One channel's state in RAR's audio filter (libarchive's `audio_state`).
#[derive(Debug, Default)]
struct Audio {
    /// The weights of the three deltas in the prediction, from -17 to 16.
    weights: [i8; 3],
    /// The last delta, the difference of the last two, and the one before.
    deltas: [i16; 3],
    /// The difference of the last two samples.
    last_delta: i8,
    /// How far each of seven predictions missed since the weights last
    /// moved: below 32 samples of at most 1279 each.
    errors: [i32; 7],
    /// How many samples were decoded.
    count: u32,
    /// The last sample.
    last: u8,
}

impl Audio {
    /// The sample `stored`, the negated difference from its prediction,
    /// stands for; the weights moved toward the best prediction every 32
    /// samples.
    fn decoded(&mut self, stored: u8) -> u8 {
        let delta = i32::from(stored.cast_signed());
        self.deltas[2] = self.deltas[1];
        self.deltas[1] = i16::from(self.last_delta) - self.deltas[0];
        self.deltas[0] = i16::from(self.last_delta);
        let [first, second, third] = self.deltas.map(i32::from);
        let [first_weight, second_weight, third_weight] = self.weights.map(i32::from);
        let predicted = (8 * i32::from(self.last)
            + first_weight * first
            + second_weight * second
            + third_weight * third)
            >> 3;
        // The prediction's low byte, less the delta: libarchive's `& 0xFF`.
        let byte = predicted.to_le_bytes()[0].wrapping_sub(stored);
        let missed = delta * 8;
        for (sum, miss) in self.errors.iter_mut().zip([
            missed,
            missed - first,
            missed + first,
            missed - second,
            missed + second,
            missed - third,
            missed + third,
        ]) {
            *sum += miss.abs();
        }
        self.last_delta = byte.wrapping_sub(self.last).cast_signed();
        self.last = byte;
        if self.count.trailing_zeros() >= 5 {
            let best = (1..7).fold(0, |best, index| {
                if self.errors[index] < self.errors[best] {
                    index
                } else {
                    best
                }
            });
            self.errors = [0; 7];
            let weights = &mut self.weights;
            match best {
                1 if weights[0] >= -16 => weights[0] -= 1,
                2 if weights[0] < 16 => weights[0] += 1,
                3 if weights[1] >= -16 => weights[1] -= 1,
                4 if weights[1] < 16 => weights[1] += 1,
                5 if weights[2] >= -16 => weights[2] -= 1,
                6 if weights[2] < 16 => weights[2] += 1,
                _ => {}
            }
        }
        self.count += 1;
        byte
    }
}

/// RAR's audio filter (libarchive's `execute_filter_audio`): the `length`
/// bytes at the start of `vm` hold each of `channels` channels' samples,
/// one channel after the other, each the negated difference from its
/// prediction; they are written interleaved after them. `false` for
/// parameters the filter does not take, or memory too short for its
/// output.
pub(crate) fn execute_audio_raw(vm: &mut [u8], length: u32, channels: u32) -> bool {
    if length > WORK / 2 || !(1..=128).contains(&channels) {
        return false;
    }
    let (length, channels) = (length as usize, channels as usize);
    let Some(block) = vm.get_mut(..2 * length) else {
        return false;
    };
    let (source, target) = block.split_at_mut(length);
    // Each source byte is read once, as in the delta filter.
    let mut read = 0;
    for channel in 0..channels {
        let mut state = Audio::default();
        for position in (channel..length).step_by(channels) {
            target[position] = state.decoded(source[read]);
            read += 1;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::{
        Audio, Filter, Filters, Kind, MEMORY, MemBitReader, PROGRAMS_MOST, Program, WAITING_MOST,
        WORK, compile_program, execute_audio_raw, execute_delta_raw, execute_e8_raw,
        execute_rgb_raw, kind_of,
    };
    use crate::rar::rar4::Lzss;
    use crate::rar::rar4::tests::Bits;
    use crate::rar::{Error, Unsupported};

    /// A program of one byte, which passes its check and is no standard
    /// filter.
    const PLAIN: u32 = 0;

    /// A filter of `kind` waiting with `registers`, its block `length`
    /// bytes from `start`.
    fn filter(kind: Option<Kind>, registers: [u32; 8], start: u64, length: u32) -> Filter {
        Filter {
            kind,
            registers,
            start,
            length,
        }
    }

    /// Filters with `waiting` queued, the first due at its start.
    fn due(waiting: &[Filter]) -> Filters {
        let mut filters = Filters::new();
        filters.waiting = waiting.iter().copied().collect::<VecDeque<_>>();
        filters.start = waiting.first().map_or(u64::MAX, |first| first.start);
        filters.end = filters.start;
        filters
    }

    /// A window of 16 bytes that holds `data` from its start.
    fn window(data: &[u8]) -> Lzss {
        let mut window = vec![0u8; 16];
        window[..data.len()].copy_from_slice(data);
        Lzss {
            window,
            position: 16,
        }
    }

    /// The output of the filter due in `filters` over the block of `length`
    /// bytes at the window's start.
    fn ran(filters: &mut Filters, window: &Lzss, length: u64) -> Vec<u8> {
        filters.begin();
        filters
            .run(window, 0, length, length, 0)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        filters.take_ready().to_vec()
    }

    /// The error running the filter due in `filters` ends with.
    fn refused_run(filters: &mut Filters, end: u64, reached: u64) -> Error {
        let Err(error) = filters.run(&window(&[]), 0, end, reached, 0) else {
            panic!("the filter ran");
        };
        error
    }

    /// The error reading the filter `code` with `flags` ends with, in a
    /// window and a dictionary of 64 bytes.
    fn refused(filters: &mut Filters, code: &[u8], flags: u8) -> Error {
        let Err(error) = filters.parse_filter(code, flags, 0, 64, 64) else {
            panic!("the filter was read");
        };
        error
    }

    #[test]
    fn numbers_are_read_in_their_four_forms() {
        let bytes = Bits::default()
            .put(0, 2)
            .put(10, 4)
            .put(1, 2)
            .put(0x20, 8)
            .put(1, 2)
            .put(0x03, 8)
            .put(5, 4)
            .put(2, 2)
            .put(0x1234, 16)
            .put(3, 2)
            .put(0xdead_beef, 32)
            .bytes();
        let mut reader = MemBitReader::new(&bytes);
        assert_eq!(reader.number(), 10);
        assert_eq!(reader.number(), 0x20);
        assert_eq!(reader.number(), 0xffff_ff35);
        assert_eq!(reader.number(), 0x1234);
        assert_eq!(reader.number(), 0xdead_beef);
        assert!(!reader.ended());
        // Six bits are left: sixteen are zeros, and the end is said.
        assert_eq!(reader.bits(16), 0);
        assert!(reader.ended());
    }

    #[test]
    fn the_standard_filters_are_known_by_their_crc_and_length() {
        assert_eq!(kind_of(0x0e06_077d, 0x1d), Some(Kind::Delta));
        assert_eq!(kind_of(0xad57_6887, 0x35), Some(Kind::E8));
        assert_eq!(kind_of(0x3cd7_e57e, 0x39), Some(Kind::E8E9));
        assert_eq!(kind_of(0x1c2c_5dc8, 0x95), Some(Kind::Rgb));
        assert_eq!(kind_of(0xbc85_e701, 0xd8), Some(Kind::Audio));
        assert_eq!(kind_of(0x0e06_077d, 0x1e), None);
    }

    #[test]
    fn a_program_is_held_to_its_check_byte_and_its_static_data() {
        assert!(matches!(
            compile_program(&[]),
            Err(Error::Malformed {
                structure: "RAR 4 filter program",
                ..
            })
        ));
        assert!(matches!(
            compile_program(&[0x00, 0x01, 0x02]),
            Err(Error::Malformed {
                structure: "RAR 4 filter program",
                ..
            })
        ));
        assert!(matches!(
            compile_program(&[0x01 ^ 0x02, 0x01, 0x02]),
            Ok(None)
        ));
        // Static data just below the machine's memory is taken, and not
        // read: the code holds none of it. As large as the memory, it is
        // refused.
        for (length, taken) in [(0x3_ffff, true), (0x4_0000, false)] {
            let mut code = Bits::default().put(1, 1).number(length).bytes();
            code.insert(0, code.iter().fold(0, |sum, byte| sum ^ byte));
            let compiled = compile_program(&code);
            assert_eq!(compiled.is_ok(), taken, "{length:#x}: {compiled:?}");
            if !taken {
                assert!(matches!(
                    compiled,
                    Err(Error::Field {
                        field: "static data length",
                        found: 0x4_0000,
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn a_filter_is_queued_with_its_program_block_and_registers() {
        let mut filters = Filters::new();
        // A new program, its block 10 bytes at 5 past the window.
        let first = Bits::default()
            .number(1)
            .number(5)
            .number(10)
            .number(1)
            .put(PLAIN, 8)
            .bytes();
        filters
            .parse_filter(&first, 0x80 | 0x20, 100, 64, 64)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(filters.start(), 105);
        assert_eq!(filters.programs.len(), 1);
        assert_eq!(filters.programs[0].previous_length, 10);
        let queued = filters.waiting[0];
        assert_eq!((queued.kind, queued.start, queued.length), (None, 105, 10));
        assert_eq!(queued.registers, [0, 0, 0, WORK, 10, 0, 0, 0x4_0000]);
        // The same program again, 258 past the window, its block length the
        // program's last and its register 0 given; then once more, by the
        // last number, with global data.
        let second = Bits::default()
            .number(1)
            .number(0)
            .put(1, 7)
            .number(3)
            .bytes();
        filters
            .parse_filter(&second, 0x80 | 0x40 | 0x10, 200, 64, 64)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let third = Bits::default().number(0).number(2).put(0xabcd, 16).bytes();
        filters
            .parse_filter(&third, 0x08, 300, 64, 64)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let again = filters.waiting[1];
        assert_eq!((again.start, again.length), (458, 10));
        assert_eq!(again.registers, [3, 0, 0, WORK, 10, 1, 0, 0x4_0000]);
        assert_eq!(filters.waiting[2].registers[5], 2);
        // The first still starts first.
        assert_eq!(filters.start(), 105);
        assert_eq!(filters.programs.len(), 1);
    }

    #[test]
    fn program_number_zero_clears_the_programs_and_the_filters() {
        let mut filters = due(&[filter(None, [0; 8], 7, 4)]);
        filters.programs.push(Program {
            kind: None,
            usage: 0,
            previous_length: 4,
        });
        let code = Bits::default()
            .number(0)
            .number(0)
            .number(1)
            .put(PLAIN, 8)
            .bytes();
        filters
            .parse_filter(&code, 0x80, 30, 64, 64)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(filters.cleared);
        assert_eq!(filters.waiting.len(), 1);
        assert_eq!(filters.programs.len(), 1);
        assert_eq!(filters.start(), 30);
    }

    #[test]
    fn a_filter_out_of_its_ranges_is_refused() {
        let mut filters = Filters::new();
        // Program 3 where none is defined.
        let error = refused(&mut filters, &Bits::default().number(4).bytes(), 0x80);
        assert!(
            matches!(
                error,
                Error::Field {
                    field: "program number",
                    found: 4,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // A block longer than the window.
        let code = Bits::default().number(0).number(65).bytes();
        let error = refused(&mut filters, &code, 0x20);
        assert!(
            matches!(
                error,
                Error::Field {
                    field: "block length",
                    found: 65,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // A program of no byte, and one of more than 64 KiB.
        for size in [0, 0x1_0001] {
            let code = Bits::default().number(0).number(size).bytes();
            let error = refused(&mut filters, &code, 0);
            assert!(
                matches!(
                    error,
                    Error::Field {
                        field: "program length",
                        ..
                    }
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A program that fails its check.
        let code = Bits::default().number(0).number(1).put(1, 8).bytes();
        let error = refused(&mut filters, &code, 0);
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 filter program",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // Global data past the global area.
        let code = Bits::default()
            .number(0)
            .number(1)
            .put(PLAIN, 8)
            .number(0x1fc1)
            .bytes();
        let error = refused(&mut filters, &code, 0x08);
        assert!(
            matches!(
                error,
                Error::Field {
                    field: "global data length",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_filter_whose_code_ends_early_is_refused() {
        let mut filters = Filters::new();
        filters.programs.push(Program {
            kind: None,
            usage: 0,
            previous_length: 4,
        });
        let error = refused(&mut filters, &[], 0);
        assert!(
            matches!(error, Error::Short("RAR 4 filter")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn filters_and_programs_past_their_bounds_are_refused() {
        let mut filters = Filters::new();
        filters.programs.push(Program {
            kind: None,
            usage: 0,
            previous_length: 4,
        });
        filters.waiting = vec![filter(None, [0; 8], 1000, 4); WAITING_MOST].into();
        let error = refused(&mut filters, &Bits::default().number(0).bytes(), 0);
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
        assert_eq!(filters.waiting.len(), WAITING_MOST);
        let mut filters = Filters::new();
        let plain = Program {
            kind: None,
            usage: 0,
            previous_length: 4,
        };
        filters.programs = vec![plain; PROGRAMS_MOST];
        let given = u32::try_from(PROGRAMS_MOST + 1).unwrap_or(u32::MAX);
        let code = Bits::default()
            .number(given)
            .number(0)
            .number(1)
            .put(PLAIN, 8)
            .bytes();
        let error = refused(&mut filters, &code, 0x80);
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
        assert_eq!(filters.programs.len(), PROGRAMS_MOST);
    }

    #[test]
    fn each_standard_filter_runs_over_its_block() {
        // Delta, one channel: 1, 2, 3, 4 stored as negated differences.
        let mut filters = due(&[filter(Some(Kind::Delta), [1, 0, 0, 0, 4, 0, 0, 0], 0, 4)]);
        assert_eq!(ran(&mut filters, &window(&[0xff; 4]), 4), [1, 2, 3, 4]);
        // x86 code without a call comes out as it went in.
        let code = [0x90, 0x55, 0x89, 0xe5, 0x5d, 0xc3, 0x90, 0x90];
        for kind in [Kind::E8, Kind::E8E9] {
            let mut filters = due(&[filter(Some(kind), [0, 0, 0, 0, 8, 0, 0, 0], 0, 8)]);
            assert_eq!(ran(&mut filters, &window(&code), 8), code);
        }
        // Two pixels with no row above: the colours' negated differences,
        // the green added back to the red and the blue.
        let stored = [0xff, 0xff, 0xfe, 0xff, 0xfd, 0xff];
        let mut filters = due(&[filter(Some(Kind::Rgb), [6, 0, 0, 0, 6, 0, 0, 0], 0, 6)]);
        assert_eq!(ran(&mut filters, &window(&stored), 6), [3, 2, 5, 5, 3, 7]);
        // Audio: a first sample of 100, predicted 0, and then its repeats.
        let mut stored = [0u8; 8];
        stored[0] = 0u8.wrapping_sub(100);
        let mut filters = due(&[filter(Some(Kind::Audio), [1, 0, 0, 0, 8, 0, 0, 0], 0, 8)]);
        assert_eq!(ran(&mut filters, &window(&stored), 8), [100; 8]);
        // The output is handed over once.
        assert_eq!(filters.take_ready(), b"");
        assert_eq!(filters.memory_held(), MEMORY);
    }

    #[test]
    fn the_next_filter_is_due_after_the_block() {
        let mut filters = due(&[
            filter(Some(Kind::Delta), [1, 0, 0, 0, 4, 0, 0, 0], 0, 4),
            filter(Some(Kind::Delta), [1, 0, 0, 0, 4, 0, 0, 0], 4, 4),
        ]);
        assert_eq!(filters.due(), Some((0, 4)));
        assert_eq!(ran(&mut filters, &window(&[0xff; 4]), 4), [1, 2, 3, 4]);
        assert_eq!((filters.start(), filters.due()), (4, Some((4, 4))));
        filters.decoded_to(3);
        assert_eq!(filters.due(), None);
    }

    #[test]
    fn a_filter_that_cannot_run_is_refused() {
        // No standard filter.
        let mut filters = due(&[filter(None, [0; 8], 0, 4)]);
        let error = refused_run(&mut filters, 4, 4);
        assert!(
            matches!(error, Error::Unsupported(Unsupported::VirtualMachine)),
            "{}",
            atomos_error::said(&error)
        );
        // A delta filter of no channel.
        let mut filters = due(&[filter(Some(Kind::Delta), [0, 0, 0, 0, 4, 0, 0, 0], 0, 4)]);
        let error = refused_run(&mut filters, 4, 4);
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
        // A block larger than the machine's memory.
        let mut filters = due(&[filter(Some(Kind::E8), [0; 8], 0, 0x4_0001)]);
        let error = refused_run(&mut filters, 0x4_0001, 0x4_0001);
        assert!(
            matches!(
                error,
                Error::Field {
                    field: "block length",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // A block whose decoding stopped short of its end.
        let mut filters = due(&[filter(Some(Kind::E8), [0; 8], 0, 8)]);
        let error = refused_run(&mut filters, 8, 6);
        assert!(
            matches!(
                error,
                Error::Malformed {
                    structure: "RAR 4 filter's block",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        // A filter cleared while its block was decoded.
        let mut filters = due(&[filter(Some(Kind::E8), [0; 8], 0, 8)]);
        filters.begin();
        filters.cleared = true;
        let error = refused_run(&mut filters, 8, 8);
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
        // The next filter starts inside the block, as a filter chained to
        // the same block does.
        let mut filters = due(&[
            filter(Some(Kind::Delta), [1, 0, 0, 0, 4, 0, 0, 0], 0, 4),
            filter(Some(Kind::Delta), [1, 0, 0, 0, 4, 0, 0, 0], 0, 4),
        ]);
        let error = refused_run(&mut filters, 4, 4);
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
    fn delta_undoes_each_channel_s_differences() {
        // Two channels: 10, 20, 30 ... and 1, 2, 3 ..., stored as negated
        // differences, one channel after the other.
        let plain: Vec<u8> = (0..16u8)
            .map(|index| {
                if index % 2 == 0 {
                    10 * (index / 2 + 1)
                } else {
                    index / 2 + 1
                }
            })
            .collect();
        let mut vm = vec![0u8; 64];
        let mut read = 0;
        for channel in 0..2 {
            let mut last = 0u8;
            for value in plain.iter().skip(channel).step_by(2) {
                vm[read] = last.wrapping_sub(*value);
                last = *value;
                read += 1;
            }
        }
        assert!(execute_delta_raw(&mut vm, 16, 2));
        assert_eq!(&vm[16..32], &plain[..]);
        assert!(!execute_delta_raw(&mut vm, 16, 0));
        assert!(!execute_delta_raw(&mut vm, 16, 129));
        assert!(!execute_delta_raw(&mut vm, WORK, 1));
        assert!(!execute_delta_raw(&mut vm[..31], 16, 2));
    }

    #[test]
    fn e8_turns_absolute_calls_back_into_relative_ones() {
        let mut vm = vec![0u8; 32];
        // At 2 a call whose absolute target is 0x100, the output at 0x40.
        vm[2] = 0xe8;
        vm[3..7].copy_from_slice(&0x100u32.to_le_bytes());
        // A jump that only the E8 and E9 filter converts.
        vm[10] = 0xe9;
        vm[11..15].copy_from_slice(&0x200u32.to_le_bytes());
        let read =
            |vm: &[u8], at: usize| u32::from_le_bytes([vm[at], vm[at + 1], vm[at + 2], vm[at + 3]]);
        let mut calls = vm.clone();
        assert!(execute_e8_raw(&mut calls, 32, 0x40, false));
        assert_eq!(read(&calls, 3), 0x100 - (0x40 + 2 + 1));
        assert_eq!(read(&calls, 11), 0x200);
        let mut both = vm.clone();
        assert!(execute_e8_raw(&mut both, 32, 0x40, true));
        assert_eq!(read(&both, 11), 0x200 - (0x40 + 10 + 1));
        // A negative address within reach moves up by the 16 MiB file
        // size; one out of reach, and one past the file size, stay.
        let mut negative = vec![0u8; 16];
        negative[0] = 0xe8;
        negative[1..5].copy_from_slice(&(-5i32).to_le_bytes());
        negative[5] = 0xe8;
        negative[6..10].copy_from_slice(&(-500i32).to_le_bytes());
        negative[10] = 0xe8;
        negative[11..15].copy_from_slice(&0x100_0000u32.to_le_bytes());
        assert!(execute_e8_raw(&mut negative, 16, 100, false));
        assert_eq!(
            read(&negative, 1),
            (-5i32).cast_unsigned().wrapping_add(0x100_0000)
        );
        assert_eq!(read(&negative, 6), (-500i32).cast_unsigned());
        assert_eq!(read(&negative, 11), 0x100_0000);
        assert!(!execute_e8_raw(&mut negative, 4, 0, false));
        assert!(!execute_e8_raw(&mut negative, WORK + 1, 0, false));
        assert!(!execute_e8_raw(&mut negative, 17, 0, false));
    }

    #[test]
    fn rgb_predicts_from_the_pixel_above_and_adds_the_green_back() {
        // A stride of one pixel: the second red byte is predicted from the
        // first (10) and the byte above it, which is still 0: the
        // prediction takes 0, so the stored 0xfb gives 5, not 15.
        let mut vm = vec![0u8; 15];
        vm[..6].copy_from_slice(&[246, 0xfb, 0, 0, 0, 0]);
        assert!(execute_rgb_raw(&mut vm, 3, 0, 6));
        assert_eq!(&vm[6..12], &[10, 0, 0, 5, 0, 0]);
        // Bounds: an offset past the blue, a stride past the block, a
        // block of less than a pixel or past half the work area, and
        // memory too short.
        assert!(!execute_rgb_raw(&mut vm, 3, 3, 6));
        assert!(!execute_rgb_raw(&mut vm, 7, 0, 6));
        assert!(!execute_rgb_raw(&mut vm, 0, 0, 2));
        assert!(!execute_rgb_raw(&mut vm, 3, 0, WORK / 2 + 1));
        assert!(!execute_rgb_raw(&mut vm[..14], 3, 0, 6));
        // At the largest block, in the machine's memory.
        let mut memory = vec![0u8; MEMORY];
        assert!(execute_rgb_raw(&mut memory, 3, 0, WORK / 2));
    }

    #[test]
    fn audio_predicts_a_constant_signal_and_moves_its_weights() {
        let mut vm = vec![0u8; 256];
        // The first sample is predicted 0 and is 100; the rest repeat it.
        vm[0] = 0u8.wrapping_sub(100);
        assert!(execute_audio_raw(&mut vm, 64, 1));
        assert!(vm[64..128].iter().all(|&byte| byte == 100));
        assert!(!execute_audio_raw(&mut vm, 64, 0));
        assert!(!execute_audio_raw(&mut vm, WORK, 1));
        assert!(!execute_audio_raw(&mut vm[..127], 64, 1));
        // Stored bytes rising by 7: after 32 samples the first weight moves
        // up, toward the prediction that missed least, as libarchive's does.
        let mut state = Audio::default();
        for sample in 0..33u8 {
            state.decoded(sample.wrapping_mul(7));
        }
        assert_eq!(state.weights, [1, 0, 0]);
        assert_eq!(state.count, 33);
    }

    #[test]
    fn audio_moves_the_weight_of_the_best_prediction_by_one_within_its_bounds() {
        // The predictions that missed least: the plain one (0), then each
        // weight's down (odd) and up (even), the first weight's first.
        for best in 0..7 {
            let mut errors = [1; 7];
            errors[best] = 0;
            // Moved from 0, and held at the bound: -17 down, 16 up.
            let mut moved = [0i8; 3];
            let mut bound = [0i8; 3];
            if let Some(index) = best.checked_sub(1) {
                let (step, limit) = if best % 2 == 1 { (-1, -17) } else { (1, 16) };
                moved[index / 2] = step;
                bound[index / 2] = limit;
            }
            for (weights, expected) in [([0i8; 3], moved), (bound, bound)] {
                let mut state = Audio {
                    weights,
                    errors,
                    ..Audio::default()
                };
                // The first sample moves the weights. Its deltas are 0, and
                // a stored 0 misses no prediction: the errors stay as set.
                assert_eq!(state.decoded(0), 0);
                assert_eq!(
                    (state.weights, state.errors, state.count),
                    (expected, [0; 7], 1)
                );
            }
        }
    }
}

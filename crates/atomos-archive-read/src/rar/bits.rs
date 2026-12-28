// SPDX-License-Identifier: Apache-2.0
//
// The notice of the upstream code this file follows, as its source
// carries it:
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

//! Follows `rar-reader`: `src/bits.rs`; `libarchive`:
//! `libarchive/archive_read_support_format_rar.c`; the bytes fetched counted
//! and a failure handed over once.
//!
//! The RAR 4 bit stream reader: the most significant bit first, with a
//! 64-bit cache refilled a byte at a time from a chunk read ahead.

use std::io::{self, Read};

/// How many bytes are read from the source at a time.
const CHUNK: usize = 64 * 1024;

/// Reads bits from a byte source, the most significant first. Running out
/// of input is no error here: [`BitReader::read_ahead`] answers `false`,
/// and the decoder says its data is short, as libarchive's
/// `rar_br_read_ahead` does.
pub(crate) struct BitReader<'a> {
    /// Where the bytes come from.
    source: &'a mut dyn Read,
    /// The bytes read from the source and not yet in the cache.
    chunk: Box<[u8]>,
    /// Where the next byte lies in `chunk`.
    next: usize,
    /// How many bytes of `chunk` the last read filled.
    filled: usize,
    /// How many bytes were read from the source.
    fetched: u64,
    /// Whether the source has ended, or failed.
    ended: bool,
    /// The failure that ended the source, kept for the decoder to say.
    failure: Option<io::Error>,
    /// The bits read ahead: the next ones are the highest of the
    /// `available` lowest.
    cache: u64,
    /// How many bits of `cache` are not consumed yet.
    available: u32,
}

impl<'a> BitReader<'a> {
    /// A reader of `source`'s bits, nothing read yet.
    pub(crate) fn new(source: &'a mut dyn Read) -> Self {
        Self {
            source,
            chunk: vec![0u8; CHUNK].into_boxed_slice(),
            next: 0,
            filled: 0,
            fetched: 0,
            ended: false,
            failure: None,
            cache: 0,
            available: 0,
        }
    }

    /// Reads the next chunk from the source; `false` once it has ended or
    /// failed. A read that is interrupted is made again.
    fn refill(&mut self) -> bool {
        if self.ended {
            return false;
        }
        loop {
            match self.source.read(&mut self.chunk) {
                Ok(0) => {
                    self.ended = true;
                    return false;
                }
                Ok(read) => {
                    self.next = 0;
                    self.filled = read;
                    self.fetched += read as u64;
                    return true;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.failure = Some(error);
                    self.ended = true;
                    return false;
                }
            }
        }
    }

    /// Fills the cache with the bytes after the bits it holds, as far as
    /// it has room for a whole byte or the source goes (libarchive's
    /// `rar_br_fillup`). Each turn moves a byte, or eight, into the cache,
    /// or ends.
    fn fill_cache(&mut self) {
        while self.available <= 56 {
            if self.next >= self.filled && !self.refill() {
                return;
            }
            if self.available == 0 && self.filled - self.next >= 8 {
                let mut word = [0u8; 8];
                word.copy_from_slice(&self.chunk[self.next..self.next + 8]);
                self.cache = u64::from_be_bytes(word);
                self.next += 8;
                self.available = 64;
                return;
            }
            self.cache = (self.cache << 8) | u64::from(self.chunk[self.next]);
            self.next += 1;
            self.available += 8;
        }
    }

    /// Whether the cache holds `count` bits, filled first where it does
    /// not; `false` where the input ends before them.
    pub(crate) fn read_ahead(&mut self, count: u32) -> bool {
        if self.available < count {
            self.fill_cache();
        }
        self.available >= count
    }

    /// The next `count` bits, at most 32, which [`BitReader::read_ahead`]
    /// has made sure of; not consumed.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "masked to at most 32 bits first"
    )]
    pub(crate) fn bits(&self, count: u32) -> u32 {
        if count == 0 {
            return 0;
        }
        ((self.cache >> (self.available - count)) & ((1u64 << count) - 1)) as u32
    }

    /// Consumes `count` bits, at most those the cache holds.
    pub(crate) fn consume(&mut self, count: u32) {
        self.available -= count.min(self.available);
    }

    /// Skips to the next byte boundary of the input.
    pub(crate) fn consume_unaligned_bits(&mut self) {
        self.available &= !7;
    }

    /// The next `count` bits, at most 32, consumed; none at the end of the
    /// input.
    pub(crate) fn take(&mut self, count: u32) -> Option<u32> {
        if !self.read_ahead(count) {
            return None;
        }
        let bits = self.bits(count);
        self.consume(count);
        Some(bits)
    }

    /// The next `count` bits, at most eight, consumed, as a byte; none at
    /// the end of the input.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "at most eight bits are read"
    )]
    pub(crate) fn take_byte(&mut self, count: u32) -> Option<u8> {
        self.take(count.min(8)).map(|bits| bits as u8)
    }

    /// How many bytes were read from the source so far: those consumed,
    /// and up to a chunk read ahead.
    pub(crate) fn fetched(&self) -> u64 {
        self.fetched
    }

    /// The failure that ended the source, if one did: handed over once.
    pub(crate) fn failure(&mut self) -> Option<io::Error> {
        self.failure.take()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::BitReader;

    /// A source whose first read is interrupted and whose second fails.
    struct Faulty {
        /// How many reads were made.
        reads: u32,
    }

    impl Read for Faulty {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads == 1 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Err(io::Error::other("the source fails"))
            }
        }
    }

    #[test]
    fn bits_are_read_most_significant_first_across_refills() {
        let data: Vec<u8> = (0..200_000u32)
            .map(|index| (index * 31 + 7).to_le_bytes()[0])
            .collect();
        let mut source = &data[..];
        let mut reader = BitReader::new(&mut source);
        let widths = [3u32, 5, 13, 1, 7, 32, 2];
        let mut read: Vec<u32> = Vec::new();
        for width in widths.iter().cycle() {
            let Some(value) = reader.take(*width) else {
                break;
            };
            read.extend((0..*width).rev().map(|shift| (value >> shift) & 1));
        }
        let total = data.len() * 8;
        assert!(read.len() <= total && total - read.len() < 32);
        for (index, bit) in read.iter().enumerate() {
            let expected = u32::from((data[index / 8] >> (7 - index % 8)) & 1);
            assert_eq!(*bit, expected, "bit {index}");
        }
    }

    #[test]
    fn alignment_skips_to_the_next_byte_and_the_end_gives_none() {
        let data = [0b1010_1100u8, 0xff, 0x01];
        let mut source = &data[..];
        let mut reader = BitReader::new(&mut source);
        assert_eq!(reader.take(3), Some(0b101));
        reader.consume_unaligned_bits();
        assert_eq!(reader.take(8), Some(0xff));
        assert_eq!(reader.take(4), Some(0));
        assert!(!reader.read_ahead(8));
        assert_eq!(reader.take(4), Some(1));
        assert_eq!(reader.take(1), None);
        assert_eq!(reader.take_byte(1), None);
        assert_eq!(reader.fetched(), 3);
    }

    #[test]
    fn no_bits_are_zero_and_a_byte_is_at_most_eight_bits() {
        let data = [0xa5u8, 0x5a];
        let mut source = &data[..];
        let mut reader = BitReader::new(&mut source);
        assert_eq!(reader.take(0), Some(0));
        assert_eq!(reader.bits(0), 0);
        assert_eq!(reader.take_byte(4), Some(0x0a));
        // A byte asked for in more than eight bits is read in eight.
        assert_eq!(reader.take_byte(12), Some(0x55));
        assert_eq!(reader.take_byte(4), Some(0x0a));
    }

    #[test]
    fn an_interrupted_read_is_made_again_and_a_failure_is_kept() {
        let mut source = Faulty { reads: 0 };
        {
            let mut reader = BitReader::new(&mut source);
            assert_eq!(reader.take(1), None);
            // Ended, the source is not read again.
            assert_eq!(reader.take(1), None);
            let failure = reader.failure().expect("the source's failure is kept");
            assert_eq!(failure.kind(), io::ErrorKind::Other);
            assert!(reader.failure().is_none(), "it is handed over once");
        }
        assert_eq!(source.reads, 2);
    }
}

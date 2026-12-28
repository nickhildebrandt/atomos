// SPDX-License-Identifier: Apache-2.0

//! LZW, the Lempel-Ziv-Welch code (Welch, "A Technique for
//! High-Performance Data Compression", 1984): the one LZW of atomos, held
//! to what its formats differ in, [`Lzw`]'s parameters. Written here, as a
//! decoder that hands its output on piece by piece, against Welch's paper
//! and ISO 32000-2 section 7.4.4.2; it replaces the PDF engine's own, which
//! was adopted from hayro-syntax and wrote into the whole output.
//!
//! The data is a sequence of codes, 9 bits wide at first and growing to
//! the widest the format allows. Codes 0 to 255 stand for their byte; a
//! format may give 256 to clearing the table, and the code after its last
//! special one to the end of the data; each later code stands for an entry
//! of the table, which grows by one entry per code: the previous code's
//! string and the first byte of this code's. A code one past the table
//! names the entry being made (the string `KwKwK` of Welch's paper). The
//! width grows by one bit when the table reaches a power of two, or one
//! entry earlier with the early change PDF's `/EarlyChange 1` and TIFF
//! make; a full table grows no further.
//!
//! The table is a fixed one: for each entry, the code it extends, its last
//! byte and its first, so that a string is written back to front from its
//! last code alone, and is handed on piece by piece as its reader asks.
//! The table and the string being handed on take [`Lzw::memory`]; a bound
//! below it is refused before a code is read. A code past the table, or an
//! entry's code before the table holds one, breaks the data; data of a
//! format with an end code that stops without it is cut short, but where
//! the format's readers take it as ended ([`Lzw::pdf`]).
//!
//! The codes follow one another bit by bit. `compress`'s `.Z` is not read
//! so: it writes its codes in groups of eight and moves on to the next
//! group where the width grows or the table is cleared (as gzip's `unlzw`
//! reads it), which no parameter here says; a reader of `.Z` adds it.

use std::io::{self, Read};

use super::library::{Begin, Library, Tapped};
use super::{Bounds, Encoding, Error};

/// The order a byte's bits are read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitOrder {
    /// The most significant bit first: PDF's `LZWDecode` and TIFF.
    MostSignificantFirst,
    /// The least significant bit first, as GIF's.
    LeastSignificantFirst,
}

/// An LZW stream (with the feature `lzw`), by the parameters its format
/// gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lzw {
    /// The order of a byte's bits.
    order: BitOrder,
    /// Whether the width grows one entry early.
    early_change: bool,
    /// Whether 256 clears the table.
    clear_code: bool,
    /// How the data ends.
    end: EndOfData,
    /// The widest code, 9 to 16 bits.
    widest: u8,
}

/// How an LZW stream's data ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndOfData {
    /// Where the input ends: the format has no end code.
    InputEnd,
    /// At the end code, the code after the special ones: data that stops
    /// before it is cut short.
    EndCode,
    /// At the end code, or where the input ends before it: the lenient
    /// ending PDF's readers take (pdf.js's `LZWStream` and hayro's, which
    /// the PDF engine adopted, end at the input's end), which the PDF
    /// engine alone asks for.
    EndCodeOrInputEnd,
}

impl EndOfData {
    /// Whether the format has an end code.
    const fn has_code(self) -> bool {
        !matches!(self, Self::InputEnd)
    }
}

/// The bytes of input read at once: a reader of a file without a buffer of
/// its own is asked in pieces, never a byte at a time.
const INPUT_PIECE: usize = 4096;

/// The narrowest code of every LZW.
const NARROWEST: u8 = 9;

/// The widest code read: 16 bits, the widest of `compress`, the widest
/// any format of LZW names.
const WIDEST: u8 = 16;

impl Lzw {
    /// PDF's `LZWDecode` with its default parameters (ISO 32000-2 section
    /// 7.4.4.2, table 8): `/EarlyChange 1`.
    pub const PDF: Self = Self::pdf(true);

    /// PDF's `LZWDecode` (ISO 32000-2 section 7.4.4.2): most significant
    /// bit first, 9 to 12 bits, 256 clears and 257 ends, the width growing
    /// early where `early_change`, `/EarlyChange`, says so; data that stops
    /// without its end code ends where it stops
    /// ([`EndOfData::EndCodeOrInputEnd`]).
    #[must_use]
    pub const fn pdf(early_change: bool) -> Self {
        Self {
            order: BitOrder::MostSignificantFirst,
            early_change,
            clear_code: true,
            end: EndOfData::EndCodeOrInputEnd,
            widest: 12,
        }
    }

    /// An LZW of codes in `order`, the width growing early where
    /// `early_change`, 256 clearing the table where `clear_code`, its data
    /// ending as `end` says, and codes of at most `widest` bits; nothing
    /// where `widest` is not 9 to 16.
    #[must_use]
    pub const fn new(
        order: BitOrder,
        early_change: bool,
        clear_code: bool,
        end: EndOfData,
        widest: u8,
    ) -> Option<Self> {
        if widest < NARROWEST || widest > WIDEST {
            return None;
        }
        Some(Self {
            order,
            early_change,
            clear_code,
            end,
            widest,
        })
    }

    /// The memory its decoder takes: for each code, the code it extends and
    /// its last and first bytes, a string being handed on, and the piece of
    /// input read ahead.
    #[must_use]
    pub const fn memory(self) -> u64 {
        let codes = 1_u64 << self.widest;
        codes * (2 + 1 + 1) + codes + INPUT_PIECE as u64
    }

    /// The code that clears the table, where the format has one.
    fn clear(self) -> Option<usize> {
        self.clear_code.then_some(256)
    }

    /// The code that ends the data, where the format has one.
    fn end(self) -> Option<usize> {
        self.end
            .has_code()
            .then_some(256 + usize::from(self.clear_code))
    }

    /// The first code of an entry of the table.
    fn first_entry(self) -> usize {
        256 + usize::from(self.clear_code) + usize::from(self.end.has_code())
    }

    /// The width of the next code while `next` is the code the table gives
    /// its next entry.
    pub(crate) fn width(self, next: usize) -> u8 {
        let mut width = NARROWEST;
        while width < self.widest && next + usize::from(self.early_change) >= 1 << width {
            width += 1;
        }
        width
    }
}

impl Begin for Lzw {
    fn encoding(&self) -> Encoding {
        Encoding::Lzw
    }

    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        bounds: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        if bounds.memory_bytes < self.memory() {
            return Err(Error::Memory {
                encoding: Encoding::Lzw,
                limit: bounds.memory_bytes,
            });
        }
        let codes = 1 << self.widest;
        Ok(Box::new(Decoding {
            parameters: self,
            input,
            piece: vec![0; INPUT_PIECE],
            start: 0,
            end: 0,
            accumulated: 0,
            bits: 0,
            prefix: vec![0; codes],
            last: vec![0; codes],
            first: vec![0; codes],
            next: self.first_entry(),
            previous: None,
            pending: Vec::with_capacity(codes),
            ended: false,
        }))
    }
}

/// An LZW stream being decoded from its input.
struct Decoding<R> {
    /// The format's parameters.
    parameters: Lzw,
    /// The input.
    input: Tapped<R>,
    /// The piece of it read and not yet taken.
    piece: Vec<u8>,
    /// Where in the piece the codes go on.
    start: usize,
    /// How much of the piece was read.
    end: usize,
    /// The bits read and not yet taken, the newest the least significant
    /// (most significant first) or the most (least significant first).
    accumulated: u32,
    /// How many.
    bits: u8,
    /// Each entry's code it extends.
    prefix: Vec<u16>,
    /// Each entry's last byte.
    last: Vec<u8>,
    /// Each entry's first byte.
    first: Vec<u8>,
    /// The code the next entry is given.
    next: usize,
    /// The code before, where one was read since the table was cleared.
    previous: Option<usize>,
    /// The string being handed on, back to front.
    pending: Vec<u8>,
    /// Whether the data ended.
    ended: bool,
}

impl<R: Read> Decoding<R> {
    /// The next code of `width` bits; nothing where the input ends first.
    fn code(&mut self, width: u8) -> Result<Option<usize>, io::Error> {
        while self.bits < width {
            if self.start == self.end {
                let read = self.input.read(&mut self.piece)?;
                if read == 0 {
                    return Ok(None);
                }
                (self.start, self.end) = (0, read);
            }
            let byte = u32::from(self.piece[self.start]);
            self.start += 1;
            match self.parameters.order {
                BitOrder::MostSignificantFirst => {
                    self.accumulated = self.accumulated << 8 | byte;
                }
                BitOrder::LeastSignificantFirst => {
                    self.accumulated |= byte << self.bits;
                }
            }
            self.bits += 8;
        }
        let mask = (1_u32 << width) - 1;
        let code = match self.parameters.order {
            BitOrder::MostSignificantFirst => {
                self.bits -= width;
                let code = self.accumulated >> self.bits & mask;
                self.accumulated &= (1_u32 << self.bits) - 1;
                code
            }
            BitOrder::LeastSignificantFirst => {
                let code = self.accumulated & mask;
                self.accumulated >>= width;
                self.bits -= width;
                code
            }
        };
        Ok(Some(code as usize))
    }

    /// The first byte of `code`'s string.
    fn first_of(&self, code: usize) -> u8 {
        u8::try_from(code).unwrap_or_else(|_| self.first[code])
    }

    /// `code`'s string, back to front, onto what is pending.
    fn push_string(&mut self, mut code: usize) {
        let first_entry = self.parameters.first_entry();
        while code >= first_entry {
            self.pending.push(self.last[code]);
            code = usize::from(self.prefix[code]);
        }
        self.pending.push(u8::try_from(code).unwrap_or_default());
    }

    /// Reads codes until a string is pending or the data ends.
    fn decode_next(&mut self) -> Result<(), io::Error> {
        let parameters = self.parameters;
        let first_entry = parameters.first_entry();
        let table = self.prefix.len();
        while self.pending.is_empty() && !self.ended {
            let Some(code) = self.code(parameters.width(self.next))? else {
                if parameters.end == EndOfData::EndCode {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the LZW data stops before its end code",
                    ));
                }
                self.ended = true;
                break;
            };
            if Some(code) == parameters.clear() {
                self.next = first_entry;
                self.previous = None;
                continue;
            }
            if Some(code) == parameters.end() {
                self.ended = true;
                break;
            }
            let first = match self.previous {
                _ if code < 256 || (code >= first_entry && code < self.next) => {
                    self.push_string(code);
                    self.first_of(code)
                }
                Some(previous) if code == self.next => {
                    let first = self.first_of(previous);
                    self.pending.push(first);
                    self.push_string(previous);
                    first
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "an LZW code past its table",
                    ));
                }
            };
            if let Some(previous) = self.previous
                && self.next < table
            {
                self.prefix[self.next] = u16::try_from(previous).unwrap_or_default();
                self.last[self.next] = first;
                self.first[self.next] = self.first_of(previous);
                self.next += 1;
            }
            self.previous = Some(code);
        }
        Ok(())
    }
}

impl<R: Read> Read for Decoding<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < buffer.len() {
            if self.pending.is_empty() {
                // What is written is handed on before a code that may
                // break the data is read.
                if written > 0 {
                    break;
                }
                self.decode_next()?;
                if self.pending.is_empty() {
                    break;
                }
            }
            let take = (buffer.len() - written).min(self.pending.len());
            for byte in &mut buffer[written..written + take] {
                *byte = self.pending.pop().unwrap_or_default();
            }
            written += take;
        }
        Ok(written)
    }
}

impl<R: Read> Library for Decoding<R> {
    fn input_failed(&self) -> bool {
        self.input.failed()
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Brotli (RFC 7932), by `brotli-decompressor`, the strict decoder of the
//! RFC: the "large window" variant, whose window reaches 1 GiB, is not
//! Brotli as RFC 7932 defines it and is refused as damaged.
//!
//! The decoder's own memory -- its ring buffer, the sliding window of RFC
//! 7932 section 9.2 of up to 16 MiB less 16 bytes, its Huffman tables and
//! context maps -- is taken through [`Counted`], which counts every cell
//! against [`Bounds::memory_bytes`] before it allocates it and gives it
//! back when the cell goes; a cell past the bound is refused, which the
//! decoder reports as a failed allocation, said as [`Error::Memory`] (the
//! PDF engine's own counted allocator, which this one replaces). The
//! decoder sizes its ring buffer to hold what it has decoded and what the
//! next meta-block declares, up to the window
//! (`BrotliCalculateRingBufferSize`): a stream whose first meta-block
//! declares more than its bound holds is refused before it hands on a
//! byte.
//!
//! The decoder hands on a meta-block's bytes when it needs more room or
//! more input, and empties the ring buffer before it reads more input:
//! what it decoded before a fault is handed on and the fault said at the
//! read after. Bytes decoded from the piece of input the fault is in stay
//! in the ring buffer, as `brotli-decompressor` keeps them.
//!
//! The memory a stream may take is known from its first byte, which names
//! its window ([`brotli_memory`]): a caller that accounts for memory
//! reserves that much before the decoder begins and bounds the decoder by
//! it, so that what the decoder takes was drawn from the caller's account
//! first, whoever else draws on it.
//!
//! [`Error::Memory`]: super::Error::Memory
//! [`brotli_memory`]: super::brotli_memory

use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;

use brotli_decompressor::{
    Allocator, BrotliDecompressStream, BrotliResult, BrotliState, SliceWrapper, SliceWrapperMut,
};

use super::library::{Begin, Library, Tapped, Want};
use super::{Bounds, Brotli, Encoding, Error};

/// The piece of the input the decoder is handed at a time.
const INPUT_PIECE: usize = 16 << 10;

/// The most the decoder's tables take, in bytes, whatever the stream: its
/// three groups of prefix codes -- at most 256 trees each, of a table of at
/// most the alphabet's size and 376 codes (`BrotliHuffmanMaxTableSize`):
/// literals 632, insert-and-copy lengths 1,080 and distances 896 (16 codes,
/// 120 direct and 48 shifted by three postfix bits: RFC 7932 section 4),
/// four bytes a code -- each grown by half again as it fills, the new block
/// taken before the old goes, so that a group holds at most 1.5 times its
/// need and one group being grown its need once more; the context maps
/// (64 and 4 contexts for each of 256 block types), the context map's,
/// block types' and block lengths' own tables (646, 3 times 632 and 3 times
/// 396 codes) and the trees' offsets: 5,147,464 bytes, held to 5.5 MiB.
const TABLES: u64 = 11 << 19;

/// The ring buffer's slack past its window, `kRingBufferAllocationSlack`'s
/// 542 bytes, held to a KiB.
const RING_SLACK: u64 = 1 << 10;

/// The window's logarithm, `WBITS`, the first byte of a stream names (RFC
/// 7932 section 9.1); nothing where there is no first byte, or where it
/// names the large window, which the strict decoder refuses before it
/// takes any memory.
pub(crate) const fn window_bits(first: Option<u8>) -> Option<u32> {
    let Some(byte) = first else {
        return None;
    };
    if byte & 1 == 0 {
        return Some(16);
    }
    match (byte >> 1 & 7, byte >> 4 & 7) {
        (0, 0) => Some(17),
        (0, 1) => None,
        (0, low) => Some(8 + low as u32),
        (high, _) => Some(17 + high as u32),
    }
}

/// The most memory the decoder of a stream that begins with `head` takes:
/// the ring buffer of the window its first byte names, at most one and a
/// half times it while it grows to it (the new block taken before the old
/// goes) with its slack each, and the tables' most; a first byte that
/// names no window, the least window's, as its decoder refuses the stream
/// before it takes more.
pub(crate) const fn memory(head: &[u8]) -> u64 {
    let bits = match window_bits(head.first().copied()) {
        Some(bits) => bits,
        None => 10,
    };
    (3_u64 << (bits - 1)) + 2 * RING_SLACK + TABLES
}

/// What the decoder may still take of its bound, shared by its three
/// allocators.
pub(crate) type Left = Rc<Cell<u64>>;

/// Brotli, by `brotli-decompressor`: one stream, the strict decoder of the
/// RFC, whatever quality and window it was written with.
impl Begin for Brotli {
    fn encoding(&self) -> Encoding {
        Encoding::Brotli
    }

    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        bounds: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        let left: Left = Rc::new(Cell::new(bounds.memory_bytes));
        let counted = || Counted {
            left: Rc::clone(&left),
            refused: Rc::new(Cell::new(false)),
        };
        let (u8s, u32s, codes) = (counted(), counted(), counted());
        let refused = [
            Rc::clone(&u8s.refused),
            Rc::clone(&u32s.refused),
            Rc::clone(&codes.refused),
        ];
        Ok(Box::new(Decoding {
            input,
            piece: vec![0; INPUT_PIECE],
            start: 0,
            end: 0,
            input_ended: false,
            output_held: false,
            consumed: 0,
            state: BrotliState::new_strict(u8s, u32s, codes),
            total_out: 0,
            ended: false,
            refused,
            fault: None,
        }))
    }
}

/// A Brotli stream being decoded from its input.
struct Decoding<R> {
    /// The input.
    input: Tapped<R>,
    /// The piece of it read and not yet all decoded.
    piece: Vec<u8>,
    /// Where in the piece the decoder goes on.
    start: usize,
    /// How much of the piece was read.
    end: usize,
    /// Whether the input has ended.
    input_ended: bool,
    /// Whether the last call filled the buffer it was given: the library
    /// may still hold decoded bytes in its ring buffer, which it gives out
    /// before it is handed more input -- else a fault in that input would
    /// take them with it.
    output_held: bool,
    /// How many bytes of the input the decoder took.
    consumed: u64,
    /// The decoder.
    state: BrotliState<Counted, Counted, Counted>,
    /// How many bytes it decoded.
    total_out: usize,
    /// Whether the stream's last meta-block was decoded.
    ended: bool,
    /// Whether an allocator refused a cell past the bound.
    refused: [Rc<Cell<bool>>; 3],
    /// The fault found after the last bytes handed on, said next.
    fault: Option<io::Error>,
}

atomos_error::error! {
    /// The decoder's word where a cell was refused, told apart from a stream
    /// it refuses by [`Library::want`].
    #[error("the Brotli decoder's memory went past its bound")]
    #[derive(Debug)]
    struct MemoryRefused;
}

impl<R: Read> Read for Decoding<R> {
    #[expect(
        clippy::disallowed_methods,
        reason = "brotli-decompressor's decoder, the decoder's alone (C-TECHNOLOGIES-1): the owner \
                  table grants this file"
    )]
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(fault) = self.fault.take() {
            return Err(fault);
        }
        if self.ended || buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.start == self.end && !self.input_ended && !self.output_held {
                let read = self.input.read(&mut self.piece)?;
                self.start = 0;
                self.end = read;
                self.input_ended = read == 0;
            }
            let mut available_in = self.end - self.start;
            let mut offset = self.start;
            let mut available_out = buffer.len();
            let mut written = 0;
            let result = BrotliDecompressStream(
                &mut available_in,
                &mut offset,
                &self.piece[..self.end],
                &mut available_out,
                &mut written,
                buffer,
                &mut self.total_out,
                &mut self.state,
            );
            self.consumed += (offset - self.start) as u64;
            self.start = offset;
            self.output_held = available_out == 0;
            match result {
                BrotliResult::ResultSuccess => {
                    self.ended = true;
                    return Ok(written);
                }
                // What was written is handed on: the buffer is full, or the
                // input is to be read again.
                BrotliResult::NeedsMoreOutput | BrotliResult::NeedsMoreInput if written > 0 => {
                    return Ok(written);
                }
                BrotliResult::NeedsMoreInput if self.input_ended => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the Brotli stream ends before its last meta-block",
                    ));
                }
                BrotliResult::NeedsMoreOutput | BrotliResult::NeedsMoreInput => {}
                BrotliResult::ResultFailure => {
                    let fault = if self.refused.iter().any(|cell| cell.get()) {
                        io::Error::other(MemoryRefused)
                    } else {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the Brotli stream does not decode",
                        )
                    };
                    // What it decoded before the fault is handed on, and
                    // the fault said at the read after.
                    if written == 0 {
                        return Err(fault);
                    }
                    self.fault = Some(fault);
                    return Ok(written);
                }
            }
        }
    }
}

impl<R: Read> Library for Decoding<R> {
    fn input_failed(&self) -> bool {
        self.input.failed()
    }

    fn consumed(&self) -> Option<u64> {
        Some(self.consumed)
    }

    fn want(&self, error: &io::Error) -> Option<Want> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<MemoryRefused>())
            .map(|_| Want::Bounded)
    }
}

/// An allocator of the decoder's cells that counts each against what is
/// left of the bound, and remembers a refusal.
pub(crate) struct Counted {
    /// What is left of the bound, shared with the decoder's other
    /// allocators.
    pub(crate) left: Left,
    /// Whether it refused a cell.
    pub(crate) refused: Rc<Cell<bool>>,
}

impl<T: Clone + Default> Allocator<T> for Counted {
    type AllocatedMemory = Allotment<T>;

    fn alloc_cell(&mut self, length: usize) -> Allotment<T> {
        let bytes = length
            .checked_mul(size_of::<T>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .unwrap_or(u64::MAX);
        let Some(left) = self.left.get().checked_sub(bytes) else {
            self.refused.set(true);
            return Allotment::default();
        };
        self.left.set(left);
        Allotment {
            memory: vec![T::default(); length],
            counted: Some((Rc::clone(&self.left), bytes)),
        }
    }

    fn free_cell(&mut self, _cell: Allotment<T>) {}
}

/// One cell of the decoder, and what of the bound it holds: given back
/// when it goes.
pub(crate) struct Allotment<T> {
    /// The cell.
    memory: Vec<T>,
    /// What is left of the bound, and how much of it the cell took.
    counted: Option<(Left, u64)>,
}

impl<T> Default for Allotment<T> {
    fn default() -> Self {
        Self {
            memory: Vec::new(),
            counted: None,
        }
    }
}

impl<T> Drop for Allotment<T> {
    fn drop(&mut self) {
        if let Some((left, bytes)) = self.counted.take() {
            left.set(left.get().saturating_add(bytes));
        }
    }
}

impl<T> SliceWrapper<T> for Allotment<T> {
    fn slice(&self) -> &[T] {
        &self.memory
    }
}

impl<T> SliceWrapperMut<T> for Allotment<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.memory
    }
}

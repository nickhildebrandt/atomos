// SPDX-License-Identifier: Apache-2.0

//! The Brotli copy of a file of the website (decision 0237), by the
//! `brotli` crate's encoder as it builds without its standard library
//! support: its memory taken through [`Cells`], the website's own
//! allocator of the encoder's cells, and its input and output handed over
//! by [`Read`] and [`Written`]. The crate's `std` feature would bring
//! `alloc-stdlib`, which ships no licence file and so cannot be named in
//! the Debian package's copyright file (decision 0069). Built without it,
//! the encoder estimates its costs by its own tables rather than the
//! platform's `log2`, so its bytes are the same on every target: the
//! copies changed once with it, by a few bytes a file, and are the same
//! from build to build as before.

use brotli::enc::BrotliEncoderParams;
use brotli::{Allocator, CustomRead, CustomWrite, SliceWrapper, SliceWrapperMut};

/// The pieces the encoder reads its input in and writes its output in.
const PIECE: usize = 1 << 12;

/// The Brotli copy of `bytes`, as a server would send it at its best:
/// quality 11 and a window of 4 MiB less 16 bytes (RFC 7932, 9.1), the
/// same bytes for the same file at every build.
pub(super) fn brotli_copy(bytes: &[u8]) -> Vec<u8> {
    let parameters = BrotliEncoderParams {
        quality: 11,
        lgwin: 22,
        ..BrotliEncoderParams::default()
    };
    let mut copy = Vec::new();
    // Reading from and writing to memory cannot fail.
    let _ = brotli::BrotliCompressCustomIo(
        &mut Read(bytes),
        &mut Written(&mut copy),
        &mut [0; PIECE],
        &mut [0; PIECE],
        &parameters,
        Cells,
        &mut |_, _, _, _| (),
        Unending,
    );
    copy
}

/// The bytes Brotli's `stream` decodes to, as a browser reads a copy:
/// none where it is not Brotli.
#[cfg(test)]
pub(super) fn decoded(stream: &[u8]) -> Option<Vec<u8>> {
    let mut plain = Vec::new();
    brotli::BrotliDecompressCustomIo(
        &mut Read(stream),
        &mut Written(&mut plain),
        &mut [0; PIECE],
        &mut [0; PIECE],
        Cells,
        Cells,
        Cells,
        Unending,
    )
    .ok()?;
    Some(plain)
}

/// The one failure of reading memory: a stream that ends before its last
/// meta-block, which the decoder says with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unending;

/// The input, read from its start.
struct Read<'a>(&'a [u8]);

impl CustomRead<Unending> for Read<'_> {
    fn read(&mut self, data: &mut [u8]) -> Result<usize, Unending> {
        let length = data.len().min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        for (room, byte) in data.iter_mut().zip(taken) {
            *room = *byte;
        }
        self.0 = rest;
        Ok(length)
    }
}

/// The output, written at its end.
struct Written<'a>(&'a mut Vec<u8>);

impl CustomWrite<Unending> for Written<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Unending> {
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), Unending> {
        Ok(())
    }
}

/// The website's allocator of the encoder's and the decoder's cells: each
/// cell a boxed slice of its own, given back when it is dropped.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Cells;

/// One cell of [`Cells`].
#[derive(Debug, Default)]
pub(super) struct Cell<T>(Box<[T]>);

impl<T> SliceWrapper<T> for Cell<T> {
    fn slice(&self) -> &[T] {
        &self.0
    }
}

impl<T> SliceWrapperMut<T> for Cell<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Clone + Default> Allocator<T> for Cells {
    type AllocatedMemory = Cell<T>;

    fn alloc_cell(&mut self, length: usize) -> Cell<T> {
        Cell(vec![T::default(); length].into_boxed_slice())
    }

    fn free_cell(&mut self, _cell: Cell<T>) {}
}

impl brotli::enc::BrotliAlloc for Cells {}

#[cfg(test)]
mod tests {
    use brotli::{Allocator, CustomRead, CustomWrite, SliceWrapper, SliceWrapperMut};

    use super::{Cell, Cells, Read, Written, brotli_copy, decoded};

    /// Verifies: REQ-DOCS-37. Technique: metamorphic (a text of the site's
    /// kind, an empty file, and bytes that are no Brotli). Oracle:
    /// specification -- RFC 7932: what the encoder writes decodes to the
    /// bytes it was given, the empty file to a stream of its own, and
    /// bytes that end before their last meta-block decode to nothing.
    #[test]
    fn a_copy_decodes_to_the_file_it_was_made_of() {
        let text = "<!DOCTYPE html>\n<p>atomos</p>\n".repeat(400);
        let copy = brotli_copy(text.as_bytes());
        assert!(copy.len() < text.len() / 20, "{}", copy.len());
        assert_eq!(decoded(&copy).as_deref(), Some(text.as_bytes()));
        assert_eq!(decoded(&brotli_copy(b"")).as_deref(), Some(&b""[..]));
        assert_eq!(decoded(&copy[..copy.len() / 2]), None);
    }

    /// Verifies: REQ-DOCS-36, REQ-DOCS-37. Technique: metamorphic (the
    /// same input twice). Oracle: specification -- the same file has the
    /// same copy at every build, its window the one its first byte names:
    /// `WBITS` 22, the low four bits 0b1011 -- a set bit, the window is not
    /// 16, then 22 less 17 in three bits (RFC 7932, 9.1).
    #[test]
    fn a_copy_is_the_same_at_every_build_and_names_its_window() {
        let text = b"atomos ".repeat(1_000);
        let copy = brotli_copy(&text);
        assert_eq!(copy, brotli_copy(&text));
        assert_eq!(copy.first().map(|byte| byte & 0x0f), Some(0b1011));
    }

    /// Verifies: REQ-DOCS-37. Technique: partition (a cell asked
    /// for, written and given back). Oracle: specification -- a cell is as
    /// long as asked, of default values, and writable.
    #[test]
    fn a_cell_is_as_long_as_asked_and_of_default_values() {
        let mut cells = Cells;
        let mut cell: Cell<u32> = cells.alloc_cell(3);
        assert_eq!(cell.slice(), &[0, 0, 0]);
        cell.slice_mut().copy_from_slice(&[0, 7, 0]);
        assert_eq!(cell.slice(), &[0, 7, 0]);
        cells.free_cell(cell);
        let empty: Cell<u8> = Allocator::<u8>::alloc_cell(&mut cells, 0);
        assert_eq!(empty.slice(), b"");
    }

    /// Verifies: REQ-DOCS-37. Technique: partition (an input read in
    /// pieces shorter and longer than it; an output written and flushed).
    /// Oracle: specification -- the encoder's `CustomRead` hands on the
    /// input in order and then nothing, and its `CustomWrite` keeps each
    /// piece at the end, a flush changing nothing.
    #[test]
    fn the_input_is_read_in_order_and_the_output_kept_as_written() {
        let mut read = Read(b"brotli");
        let mut piece = [0; 4];
        assert_eq!(read.read(&mut piece), Ok(4));
        assert_eq!(&piece, b"brot");
        assert_eq!(read.read(&mut piece), Ok(2));
        assert_eq!(piece.get(..2), Some(&b"li"[..]));
        assert_eq!(read.read(&mut piece), Ok(0));
        let mut kept = Vec::new();
        let mut written = Written(&mut kept);
        assert_eq!(written.write(b"br"), Ok(2));
        assert_eq!(written.flush(), Ok(()));
        assert_eq!(written.write(b"otli"), Ok(4));
        assert_eq!(kept, b"brotli");
    }
}

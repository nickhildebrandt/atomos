// SPDX-License-Identifier: Apache-2.0

//! Metadata blocks: how squashfs stores everything that is not file contents.
//!
//! Inodes, directory listings, the id table and the extended-attribute tables
//! all live in the same structure — a stream chopped into blocks of at most
//! **8 KiB uncompressed**, each compressed on its own and prefixed by a
//! two-byte length. The top bit of that length says the block was stored
//! uncompressed, which is what happens when compressing it would make it
//! bigger.
//!
//! The consequence that shapes everything above: a thing in this stream is
//! addressed by **where its block starts and how far into the block it sits**,
//! not by a byte offset. Those two numbers are packed into one 64-bit value in
//! the places the format uses them, so they travel together and are produced
//! together — see [`Reference`].
//!
//! A record may straddle a block boundary. Nothing here pads to avoid it: the
//! format does not, and a writer that did would be writing a different format.

use crate::squashfs::{Compressor, Decompressor, Uncompressed, Undecompressed};

atomos_error::error! {
    /// What is wrong with a metadata block that [`read`] was given.
    #[derive(Debug)]
    pub enum Error {
        /// The stream ends before the block's header.
        #[error("metadata block at {at} has no header")]
        Headless {
            /// Where the block was to start.
            at: usize,
        },
        /// The header declares an empty block.
        #[error("metadata block at {at} declares a length of zero")]
        Empty {
            /// Where the block starts.
            at: usize,
        },
        /// The header declares more than the stream holds.
        #[error("metadata block at {at} declares {length} bytes it does not have")]
        Short {
            /// Where the block starts.
            at: usize,
            /// What its header declares.
            length: usize,
        },
        /// The body does not decompress.
        #[error("{why}")]
        Undecompressed {
            /// What the decompressor said.
            why: Undecompressed,
        },
        /// The block is larger than the format allows.
        #[error(
            "metadata block at {at} decompresses to {length} bytes, past the {BLOCK_SIZE} the format \
             allows"
        )]
        Overlong {
            /// Where the block starts.
            at: usize,
            /// How long it is.
            length: usize,
        },
    }
}

/// The largest a metadata block is before compression. Fixed by the format.
pub const BLOCK_SIZE: usize = 8192;

/// The bit in a block's length that says it was stored uncompressed.
const UNCOMPRESSED: u16 = 0x8000;

/// Where something sits in a metadata stream.
///
/// Two numbers rather than one offset, because that is what the format stores
/// and what a reader has to be given: the block cannot be found by dividing,
/// since blocks are compressed and therefore of unequal size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    /// Byte offset of the block's two-byte header, from the start of the
    /// stream this writer produced.
    pub block: u32,
    /// Offset within the block, once decompressed.
    pub offset: u16,
}

impl Reference {
    /// The packed form the format stores: block start in the upper 48 bits,
    /// offset in the lower 16.
    #[must_use]
    pub fn packed(self) -> u64 {
        (u64::from(self.block) << 16) | u64::from(self.offset)
    }
}

/// A metadata stream being written.
///
/// Records are appended with [`push`](Self::push), which answers where the
/// record went *before* writing it — the caller almost always needs that
/// reference, and asking afterwards would mean subtracting a length the caller
/// should not have to know.
#[derive(Debug, Default)]
pub struct Writer {
    /// Blocks already sealed, as they will appear on disk.
    sealed: Vec<u8>,
    /// The block being filled, uncompressed.
    pending: Vec<u8>,
}

impl Writer {
    /// An empty stream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a record and say where it starts.
    ///
    /// # Errors
    ///
    /// [`Uncompressed`], when sealing a block that filled up.
    pub fn push(
        &mut self,
        record: &[u8],
        compressor: &dyn Compressor,
    ) -> Result<Reference, Uncompressed> {
        let at = self.position();
        self.pending.extend_from_slice(record);
        while self.pending.len() >= BLOCK_SIZE {
            let rest = self.pending.split_off(BLOCK_SIZE);
            let block = std::mem::replace(&mut self.pending, rest);
            self.seal(&block, compressor)?;
        }
        Ok(at)
    }

    /// Where the next record would start.
    #[must_use]
    pub fn position(&self) -> Reference {
        Reference {
            block: u32::try_from(self.sealed.len()).unwrap_or(u32::MAX),
            offset: u16::try_from(self.pending.len()).unwrap_or(u16::MAX),
        }
    }

    /// Seal the last partial block and return the stream.
    ///
    /// # Errors
    ///
    /// [`Uncompressed`].
    pub fn finish(mut self, compressor: &dyn Compressor) -> Result<Vec<u8>, Uncompressed> {
        if !self.pending.is_empty() {
            let block = std::mem::take(&mut self.pending);
            self.seal(&block, compressor)?;
        }
        Ok(self.sealed)
    }

    /// Compress one block and append it with its header.
    ///
    /// A block that does not get smaller is stored as it is. That is not an
    /// optimisation: the format says so, and a reader that trusted the
    /// compressed flag would otherwise be handed something libzstd cannot
    /// decode back to 8 KiB.
    fn seal(&mut self, block: &[u8], compressor: &dyn Compressor) -> Result<(), Uncompressed> {
        let compressed = compressor.compress(block)?;
        let (body, flag) = if compressed.len() < block.len() {
            (compressed.as_slice(), 0)
        } else {
            (block, UNCOMPRESSED)
        };
        // The caller splits at BLOCK_SIZE and the compressed form is only used
        // when it is shorter, so the length always fits the format's two
        // bytes. The assertion states that rather than a fallible conversion
        // whose failing arm nothing could reach and nothing could test.
        debug_assert!(
            body.len() <= BLOCK_SIZE,
            "a metadata block over the ceiling"
        );
        let length = u16::try_from(body.len()).unwrap_or(u16::MAX);
        self.sealed
            .extend_from_slice(&(length | flag).to_le_bytes());
        self.sealed.extend_from_slice(body);
        Ok(())
    }
}

/// Read one metadata block, returning its contents and where the next one
/// starts.
///
/// Needed by the round-trip test that [decision 0005] makes the correctness
/// property, and by nothing on a build path.
///
/// # Errors
///
/// [`Error`], naming what was wrong with the stream. This function is reached
/// by the fuzz target, so every malformed input has to arrive here as an error
/// rather than as a panic.
///
/// [decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md
pub fn read(
    stream: &[u8],
    at: usize,
    decompressor: &dyn Decompressor,
) -> Result<(Vec<u8>, usize), Error> {
    let header = stream.get(at..at + 2).ok_or(Error::Headless { at })?;
    let header = u16::from_le_bytes([header[0], header[1]]);
    let length = usize::from(header & !UNCOMPRESSED);
    if length == 0 {
        return Err(Error::Empty { at });
    }
    let body = stream
        .get(at + 2..at + 2 + length)
        .ok_or(Error::Short { at, length })?;

    let contents = if header & UNCOMPRESSED == 0 {
        decompressor
            .decompress(body, BLOCK_SIZE)
            .map_err(|why| Error::Undecompressed { why })?
    } else {
        body.to_vec()
    };
    if contents.len() > BLOCK_SIZE {
        return Err(Error::Overlong {
            at,
            length: contents.len(),
        });
    }
    Ok((contents, at + 2 + length))
}

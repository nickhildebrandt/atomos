// SPDX-License-Identifier: Apache-2.0

//! The caller's text, a chunk at a time: the cursor a caller hands the
//! search ([`Chunks`]), the simplest one, over slices ([`Pieces`]), and the
//! walk the search makes on it, every step to another chunk counted
//! against the query's ticket.

use crate::queries::Ticket;
use crate::search::Stopped;

/// A text held in chunks, as its owner keeps it: a cursor standing on one
/// chunk, stepped to the next or to the one before.
///
/// The search reads the bytes of the chunk it stands on and never copies
/// them; it steps back where a match's start lies in a chunk it has left,
/// and so needs a cursor that goes both ways -- the terminal's ring of
/// blocks, each decompressed where it is stood on, and the editor's rope
/// are both one.
///
/// The chunks follow each other without a gap: a chunk begins at the
/// offset the one before it ends at, its [`offset`](Chunks::offset) and
/// its length. Offsets are the caller's own -- a terminal's ring begins
/// where its oldest kept block does -- and every range the search gives is
/// in them. A chunk may be empty. The text is UTF-8: a match is found
/// across a border that splits a character.
pub trait Chunks {
    /// The bytes of the chunk the cursor stands on.
    fn bytes(&self) -> &[u8];

    /// The caller's offset of that chunk's first byte.
    fn offset(&self) -> u64;

    /// Steps to the next chunk; `false`, standing still, at the last.
    fn forward(&mut self) -> bool;

    /// Steps to the chunk before; `false`, standing still, at the first.
    fn backward(&mut self) -> bool;
}

/// A text held as a list of byte slices, the first beginning at offset 0:
/// the simplest [`Chunks`], for a text a caller holds in memory as pieces.
#[derive(Debug, Clone)]
pub struct Pieces<'t> {
    /// The pieces, in their order.
    list: &'t [&'t [u8]],
    /// The piece stood on.
    index: usize,
    /// Its first byte's offset.
    offset: u64,
}

impl<'t> Pieces<'t> {
    /// A cursor over `pieces`, standing on the first.
    #[must_use]
    pub const fn new(pieces: &'t [&'t [u8]]) -> Self {
        Self {
            list: pieces,
            index: 0,
            offset: 0,
        }
    }
}

impl Chunks for Pieces<'_> {
    fn bytes(&self) -> &[u8] {
        self.list.get(self.index).copied().unwrap_or_default()
    }

    fn offset(&self) -> u64 {
        self.offset
    }

    fn forward(&mut self) -> bool {
        if self.index + 1 >= self.list.len() {
            return false;
        }
        self.offset += widened(self.bytes().len());
        self.index += 1;
        true
    }

    fn backward(&mut self) -> bool {
        if self.index == 0 {
            return false;
        }
        self.index -= 1;
        self.offset -= widened(self.bytes().len());
        true
    }
}

/// A count of bytes as an offset counts it.
pub(crate) fn widened(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// The place of `at` in a chunk that begins at `offset` and holds `length`
/// bytes: its index, at most the chunk's end.
pub(crate) fn index(at: u64, offset: u64, length: usize) -> usize {
    usize::try_from(at.saturating_sub(offset)).map_or(length, |index| index.min(length))
}

/// The search's walk over the caller's chunks: each step to another chunk
/// asks the ticket first, so that a query replaced visits no chunk more.
pub(crate) struct Walker<'c, C: Chunks + ?Sized> {
    /// The caller's cursor.
    chunks: &'c mut C,
    /// The query's ticket.
    ticket: &'c Ticket,
}

impl<'c, C: Chunks + ?Sized> Walker<'c, C> {
    /// A walk over `chunks` for the query of `ticket`.
    pub(crate) const fn new(chunks: &'c mut C, ticket: &'c Ticket) -> Self {
        Self { chunks, ticket }
    }

    /// Whether the query is still the latest.
    ///
    /// # Errors
    ///
    /// [`Stopped::Cancelled`] where a newer query began.
    pub(crate) fn current(&self) -> Result<(), Stopped> {
        if self.ticket.is_current() {
            Ok(())
        } else {
            Err(Stopped::Cancelled)
        }
    }

    /// The bytes of the chunk stood on.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.chunks.bytes()
    }

    /// The offset of the chunk stood on.
    pub(crate) fn offset(&self) -> u64 {
        self.chunks.offset()
    }

    /// The offset the chunk stood on ends at.
    pub(crate) fn end(&self) -> u64 {
        self.offset().saturating_add(widened(self.bytes().len()))
    }

    /// Steps to the next chunk; `false` at the last.
    pub(crate) fn forward(&mut self) -> Result<bool, Stopped> {
        self.current()?;
        Ok(self.chunks.forward())
    }

    /// Steps to the chunk before; `false` at the first.
    pub(crate) fn backward(&mut self) -> Result<bool, Stopped> {
        self.current()?;
        Ok(self.chunks.backward())
    }

    /// Stands on the chunk that holds the byte at `at`, and gives `at`
    /// held to the text: the text's start for an offset before it, its end
    /// for one past it, each with the first or the last chunk stood on.
    pub(crate) fn seek(&mut self, at: u64) -> Result<u64, Stopped> {
        while at < self.offset() {
            if !self.backward()? {
                return Ok(self.offset());
            }
        }
        while at >= self.end() {
            if !self.forward()? {
                return Ok(at.min(self.end()));
            }
        }
        Ok(at.max(self.offset()))
    }

    /// The byte at `at`, none at or past the text's end.
    pub(crate) fn byte(&mut self, at: u64) -> Result<Option<u8>, Stopped> {
        self.seek(at)?;
        Ok(at
            .checked_sub(self.offset())
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.bytes().get(index).copied()))
    }

    /// The byte before `at`, none at the text's start.
    pub(crate) fn byte_before(&mut self, at: u64) -> Result<Option<u8>, Stopped> {
        match at.checked_sub(1) {
            Some(before) => self.byte(before),
            None => Ok(None),
        }
    }

    /// Stands on the first chunk and gives the text's start.
    pub(crate) fn rewind(&mut self) -> Result<u64, Stopped> {
        while self.backward()? {}
        Ok(self.offset())
    }
}

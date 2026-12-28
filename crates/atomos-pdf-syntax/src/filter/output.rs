// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one sink every filter writes into: a byte buffer that reserves its
//! bytes of the budget before it grows, so that no filter allocates what
//! the document's budget has not granted (REQ-PDF-5).
//!
//! The buffer grows geometrically, as a vector does, so that a filter
//! writing byte by byte asks the budget's atomic counters only a
//! logarithmic number of times. Where the budget refuses the doubling, the
//! buffer grows to what the budget has left, and only where it refuses
//! even the bytes asked for is the write refused: so a stream that
//! decodes to exactly its budget is decoded whole, and one byte more is
//! refused (boundary value analysis of the decompression bomb).

use atomos_budget::{Budget, Exhausted, Reservation};

/// The least a buffer grows by: small steps would ask the budget's
/// atomic counters for every few bytes.
const GROWTH_STEP: usize = 64 * 1024;

/// A filter's output, held to a budget.
#[derive(Debug)]
pub(crate) struct Output {
    bytes: Vec<u8>,
    reservation: Reservation,
}

impl Output {
    /// An empty output whose growth is drawn from `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            bytes: Vec::new(),
            reservation: budget.nothing(),
        }
    }

    /// Makes room for `more` bytes, reserving them before the buffer grows.
    ///
    /// The buffer's capacity never exceeds what its reservation holds.
    pub(crate) fn make_room(&mut self, more: usize) -> Result<(), Exhausted> {
        let needed = self.bytes.len().saturating_add(more);
        if needed <= self.bytes.capacity() {
            return Ok(());
        }
        let wanted = needed
            .max(self.bytes.capacity().saturating_mul(2))
            .max(GROWTH_STEP);
        let held = usize::try_from(self.reservation.bytes()).unwrap_or(usize::MAX);
        let asked = u64::try_from(wanted.saturating_sub(held)).unwrap_or(u64::MAX);
        let target = match self.reservation.grow(asked) {
            Ok(()) => wanted,
            Err(refusal) => self.grow_within(refusal, needed, held)?,
        };
        self.bytes.reserve_exact(target - self.bytes.len());
        Ok(())
    }

    /// After the budget refused the doubling: the most the reservation
    /// can grow to that still holds `needed` bytes, or the refusal.
    fn grow_within(
        &mut self,
        refusal: Exhausted,
        needed: usize,
        held: usize,
    ) -> Result<usize, Exhausted> {
        let least = u64::try_from(needed.saturating_sub(held)).unwrap_or(u64::MAX);
        if refusal.available > least && self.reservation.grow(refusal.available).is_ok() {
            let grown = held.saturating_add(usize::try_from(refusal.available).unwrap_or(0));
            return Ok(grown);
        }
        self.reservation.grow(least)?;
        Ok(needed.max(held))
    }

    /// Appends one byte.
    pub(crate) fn push(&mut self, byte: u8) -> Result<(), Exhausted> {
        self.make_room(1)?;
        self.bytes.push(byte);
        Ok(())
    }

    /// Appends `bytes`.
    pub(crate) fn extend(&mut self, bytes: &[u8]) -> Result<(), Exhausted> {
        self.make_room(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends `count` copies of `byte` (run-length's runs).
    pub(crate) fn fill(&mut self, byte: u8, count: usize) -> Result<(), Exhausted> {
        self.make_room(count)?;
        self.bytes.resize(self.bytes.len() + count, byte);
        Ok(())
    }

    /// Appends the `length` bytes written from `start` on (LZW's strings,
    /// which are each an earlier string and one byte); a range reaching
    /// past what is written is cut to it.
    pub(crate) fn extend_from_within(
        &mut self,
        start: usize,
        length: usize,
    ) -> Result<(), Exhausted> {
        let end = start.saturating_add(length).min(self.bytes.len());
        self.make_room(end.saturating_sub(start))?;
        self.bytes.extend_from_within(start.min(end)..end);
        Ok(())
    }

    /// The buffer's spare capacity appended as zeros, for a writer that
    /// fills a slice (the Brotli decoder); [`Self::truncate`] then cuts it
    /// to what was written. Its bytes are reserved already.
    pub(crate) fn spare_zeroed(&mut self) -> &mut [u8] {
        let start = self.bytes.len();
        self.bytes.resize(self.bytes.capacity(), 0);
        self.bytes.get_mut(start..).unwrap_or_default()
    }

    /// The buffer, for a writer that fills its spare capacity itself
    /// (`flate2`'s `decompress_vec`, which writes no further than the
    /// capacity [`Self::make_room`] reserved).
    pub(crate) fn vec_with_room(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }

    /// The bytes so far, to be changed in place (the predictors).
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Drops the bytes from `length` on; their reservation stays for what
    /// is written next.
    pub(crate) fn truncate(&mut self, length: usize) {
        self.bytes.truncate(length);
    }

    /// How many bytes so far.
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// The bytes, and the reservation that holds them, trimmed to them.
    pub(crate) fn finish(mut self) -> (Vec<u8>, Reservation) {
        self.bytes.shrink_to_fit();
        self.reservation
            .shrink_to(u64::try_from(self.bytes.capacity()).unwrap_or(u64::MAX));
        (self.bytes, self.reservation)
    }
}

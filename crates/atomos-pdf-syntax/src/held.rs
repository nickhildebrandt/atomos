// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Tallies and shared bytes whose memory is reserved from the document's
//! budget before it grows (REQ-PDF-5). The cross-reference data, the
//! repair's scan, the revisions and the page index grow with the file a
//! person hands over, so each holds the bytes it takes: a list is
//! atomos-budget's [`HeldVec`], and a hash table admits each new entry
//! against the room its tally holds.

use std::sync::Arc;

use atomos_budget::{Budget, Exhausted, HeldVec, Reservation};

/// The capacity a list or a tally starts with.
const FIRST_ROOM: usize = 16;

/// Bytes a token decodes to, shared by the clones of the value that owns
/// them: the allocation that shares them -- the list's own record and the
/// two counts of its [`Arc`] -- held of their budget beside them.
///
/// # Errors
///
/// [`Exhausted`] when the budget refuses the record's bytes.
pub(crate) fn shared(mut bytes: HeldVec<u8>) -> Result<Arc<HeldVec<u8>>, Exhausted> {
    bytes.hold(self::bytes(
        1,
        size_of::<HeldVec<u8>>() + 2 * size_of::<usize>(),
    ))?;
    Ok(Arc::new(bytes))
}

/// The room of a hash table, reserved before the table grows past it.
///
/// A hash table of the standard library holds its entries in a power of
/// two of buckets, at most seven eighths full, each bucket an entry and a
/// control byte: `n` entries take at most `2 * 8/7 * n` buckets. A tally
/// reserves that much for each entry it admits.
#[derive(Debug)]
pub(crate) struct Tally {
    reservation: Reservation,
    room: usize,
    per_entry: u64,
}

impl Tally {
    /// A tally of a hash table whose entries take `entry` bytes each,
    /// drawing on `budget`.
    pub(crate) fn new(budget: &Budget, entry: usize) -> Self {
        Self {
            reservation: budget.nothing(),
            room: 0,
            per_entry: bytes(16, entry.saturating_add(1)).div_ceil(7),
        }
    }

    /// Makes room for one entry more than `len`, doubling the room first
    /// where it is full.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the larger room.
    pub(crate) fn admit(&mut self, len: usize) -> Result<(), Exhausted> {
        if len >= self.room {
            let more = self.room.max(FIRST_ROOM);
            self.reservation.grow(
                u64::try_from(more)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(self.per_entry),
            )?;
            self.room = self.room.saturating_add(more);
        }
        Ok(())
    }
}

/// The bytes of `count` items of `size` bytes each.
fn bytes(count: usize, size: usize) -> u64 {
    u64::try_from(count)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(size).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::Tally;

    /// Verifies: REQ-PDF-5. Technique: boundary value analysis (the entry
    /// that fills the room, and the one past it). Oracle: the tally's
    /// arithmetic (`(entry + 1) * 16 / 7` bytes an entry, the room
    /// doubling).
    #[test]
    fn a_tally_reserves_its_room_before_each_doubling() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut tally = Tally::new(&budget, 6);
        // (6 + 1) * 16 / 7 = 16 bytes an entry.
        assert!(tally.admit(0).is_ok());
        assert_eq!(budget.drawn(Resource::Bytes), 16 * 16);
        assert!(tally.admit(15).is_ok());
        assert_eq!(budget.drawn(Resource::Bytes), 16 * 16);
        assert!(tally.admit(16).is_ok());
        assert_eq!(budget.drawn(Resource::Bytes), 32 * 16);
        let refusing = Budget::new(Limits { bytes: 0, work: 0 });
        assert!(Tally::new(&refusing, 6).admit(0).is_err());
    }
}

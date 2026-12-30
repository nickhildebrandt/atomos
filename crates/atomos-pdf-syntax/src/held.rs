// SPDX-License-Identifier: Apache-2.0

//! Lists and tallies whose memory is reserved from the document's budget
//! before it grows (REQ-PDF-5). The cross-reference data, the repair's
//! scan, the revisions and the page index grow with the file a person
//! hands over, so each holds the bytes it takes: a list doubles its
//! capacity, asking the budget first, and a hash table admits each new
//! entry against the room its tally holds.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use atomos_budget::{Budget, Exhausted, Reservation};

/// The capacity a list or a tally starts with.
const FIRST_ROOM: usize = 16;

/// A list whose capacity is reserved before it grows.
#[derive(Debug)]
pub(crate) struct HeldVec<T> {
    items: Vec<T>,
    reservation: Option<Reservation>,
}

impl<T> HeldVec<T> {
    /// An empty list drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            items: Vec::new(),
            reservation: Some(budget.nothing()),
        }
    }

    /// An empty list whose growth `reservation` holds, beside what it
    /// holds already: the parts of one value held as one.
    pub(crate) fn on(reservation: Reservation) -> Self {
        Self {
            items: Vec::new(),
            reservation: Some(reservation),
        }
    }

    /// The items, and the reservation that holds them, if a budget does.
    pub(crate) fn into_parts(self) -> (Vec<T>, Option<Reservation>) {
        (self.items, self.reservation)
    }

    /// Removes every item; the room stays, held.
    pub(crate) fn clear(&mut self) {
        self.items.clear();
    }

    /// An empty list of bytes no document's budget holds: what is read
    /// from bytes on their own, which belong to their caller.
    pub(crate) fn unheld() -> Self {
        Self {
            items: Vec::new(),
            reservation: None,
        }
    }

    /// An empty list with room for `capacity` items, reserved of `budget`
    /// first, or of no budget for bytes on their own: what a token decodes
    /// to, whose length its bytes bound before it is decoded.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the room.
    pub(crate) fn with_capacity(
        budget: Option<&Budget>,
        capacity: usize,
    ) -> Result<Self, Exhausted> {
        let mut list = budget.map_or_else(Self::unheld, Self::new);
        list.hold(bytes(capacity, size_of::<T>()))?;
        list.items.reserve_exact(capacity);
        Ok(list)
    }

    /// Appends `item`, doubling the capacity first where it is full.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the larger capacity; the
    /// list is left as it was.
    pub(crate) fn push(&mut self, item: T) -> Result<(), Exhausted> {
        if self.items.len() == self.items.capacity() {
            let more = self.items.capacity().max(FIRST_ROOM);
            self.hold(bytes(more, size_of::<T>()))?;
            self.items.reserve_exact(more);
        }
        self.items.push(item);
        Ok(())
    }

    /// Appends each of `items`, as [`Self::push`] does.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses; the items before stay.
    pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = T>) -> Result<(), Exhausted> {
        for item in items {
            self.push(item)?;
        }
        Ok(())
    }

    /// Lets `write` append to the list as a vector, with room for `room`
    /// more items held first, and holds whatever capacity it took beyond
    /// that afterwards: what a writer outside the crate -- a decryption --
    /// fills, the room it asked for counted before and every byte it took
    /// counted after.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the room before `write` runs,
    /// or what it took beyond it; the list is then emptied.
    pub(crate) fn writing<R>(
        &mut self,
        room: usize,
        write: impl FnOnce(&mut Vec<T>) -> R,
    ) -> Result<R, Exhausted> {
        let before = self.items.capacity();
        let wanted = self.items.len().saturating_add(room);
        if wanted > before {
            self.hold(bytes(wanted - before, size_of::<T>()))?;
            self.items.reserve_exact(wanted - self.items.len());
        }
        let held = self.items.capacity().max(before);
        let written = write(&mut self.items);
        let after = self.items.capacity();
        if after > held
            && let Err(exhausted) = self.hold(bytes(after - held, size_of::<T>()))
        {
            self.items.clear();
            return Err(exhausted);
        }
        Ok(written)
    }

    /// Holds `bytes` more, for what the items own beyond themselves.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub(crate) fn hold(&mut self, bytes: u64) -> Result<(), Exhausted> {
        self.reservation
            .as_mut()
            .map_or(Ok(()), |reservation| reservation.grow(bytes))
    }

    /// Removes the item at `index`, which is in the list.
    pub(crate) fn remove(&mut self, index: usize) -> T {
        self.items.remove(index)
    }

    /// Keeps the items `keep` takes, in their order.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.items.retain(keep);
    }

    /// Keeps the first of each run of items `same` takes for one.
    pub(crate) fn dedup_by(&mut self, same: impl FnMut(&mut T, &mut T) -> bool) {
        self.items.dedup_by(same);
    }
}

impl<T: Ord> HeldVec<T> {
    /// Sorts the items and keeps one of each.
    pub(crate) fn sort_and_dedup(&mut self) {
        self.items.sort_unstable();
        self.items.dedup();
    }
}

impl<T> Deref for HeldVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T> DerefMut for HeldVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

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

    use super::{HeldVec, Tally};

    /// Verifies: REQ-PDF-5. Technique: boundary value analysis (a budget
    /// of exactly the first capacity). Oracle: specification of REQ-PDF-5
    /// (the bytes are reserved before the list grows; a refusal leaves
    /// the list as it was).
    #[test]
    fn a_list_holds_its_capacity_and_refuses_past_its_budget() {
        let budget = Budget::new(Limits {
            bytes: 16 * 8,
            work: 0,
        });
        let mut list: HeldVec<u64> = HeldVec::new(&budget);
        for item in 0..16 {
            assert!(list.push(item).is_ok());
        }
        assert_eq!(budget.drawn(Resource::Bytes), 16 * 8);
        assert!(list.push(16).is_err());
        assert!(list.extend([16, 17]).is_err());
        assert_eq!(list.len(), 16);
        assert!(list.hold(1).is_err());
    }

    /// Verifies: REQ-PDF-5. Technique: boundary value analysis (room for
    /// exactly the capacity asked, and a byte less; and no budget). Oracle:
    /// specification of REQ-PDF-5 (the room is reserved before it is
    /// allocated, and pushes within it ask for no more; refused, there is
    /// no list; bytes on their own are held of no budget).
    #[test]
    fn a_list_made_with_room_holds_exactly_that_room() {
        let budget = Budget::new(Limits { bytes: 40, work: 0 });
        assert!(HeldVec::<u8>::with_capacity(Some(&budget), 41).is_err());
        let mut list = HeldVec::with_capacity(Some(&budget), 40).expect("the room");
        assert!(list.items.capacity() >= 40);
        for byte in 0..40_u8 {
            assert!(list.push(byte).is_ok());
        }
        assert_eq!(budget.drawn(Resource::Bytes), 40);
        drop(list);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        let mut unheld = HeldVec::with_capacity(None, 1000).expect("no budget refuses");
        assert!(unheld.push(1_u64).is_ok());
        assert_eq!(&*unheld, &[1]);
    }

    /// Verifies: REQ-PDF-5. Technique: equivalence partitioning (a writer
    /// within the room it asked for, one asking for none where the
    /// capacity holds it, one writing past its room with the budget's
    /// consent and without, and room the budget refuses). Oracle:
    /// specification of REQ-PDF-5 (the room is held before the writer
    /// runs and what it took beyond it after; refused, nothing runs, or
    /// what was written is given up).
    #[test]
    fn a_writer_is_held_to_the_room_it_asked_for_and_what_it_took() {
        let budget = Budget::new(Limits { bytes: 64, work: 0 });
        let mut list: HeldVec<u8> = HeldVec::new(&budget);
        assert_eq!(
            list.writing(8, |out| out.extend_from_slice(&[1; 8])),
            Ok(())
        );
        let held = budget.drawn(Resource::Bytes);
        assert!(held >= 8);
        assert_eq!(list.writing(0, |out| out.len()), Ok(8));
        assert_eq!(budget.drawn(Resource::Bytes), held);
        assert!(
            list.writing(0, |out| out.extend_from_slice(&[2; 100]))
                .is_err()
        );
        assert!(list.is_empty());
        assert!(list.writing(1000, |out| out.push(9)).is_err());
        assert!(list.is_empty(), "refused before it ran");
        let unlimited = Budget::new(Limits::UNLIMITED);
        let mut grown: HeldVec<u8> = HeldVec::new(&unlimited);
        assert_eq!(
            grown.writing(0, |out| out.extend_from_slice(&[3; 100])),
            Ok(())
        );
        assert!(unlimited.drawn(Resource::Bytes) >= 100);
        assert_eq!(grown.len(), 100);
    }

    /// Verifies: REQ-PDF-2. Technique: equivalence partitioning (repeats
    /// and order). Oracle: invariant (sorted, each item once).
    #[test]
    fn a_sorted_list_keeps_one_of_each() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut list = HeldVec::new(&budget);
        assert!(list.extend([3, 1, 3, 2, 1]).is_ok());
        list.sort_and_dedup();
        assert_eq!(&*list, &[1, 2, 3]);
    }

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

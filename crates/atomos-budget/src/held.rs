// SPDX-License-Identifier: Apache-2.0

//! The one growing list whose memory is reserved from a budget before it
//! is allocated or grows (decision 0254 section 2, REQ-PDF-5, REQ-PDF-17).
//!
//! A document decides how long the lists of its reader grow: the
//! cross-reference data, a JBIG2 symbol dictionary, a JPEG 2000 tile's
//! code-blocks. Each such list is a [`HeldVec`]: its capacity is reserved
//! before the list takes it, a refusal leaves the list as it was, and the
//! bytes go back to the budget when the list is dropped, so that what the
//! budget holds is what the reader holds. A size past what a `u64` counts
//! is a refusal, as a size past the budget is.
//!
//! A [`Stored`](crate::Stored) is another thing: one value of the store and
//! the reservation of its bytes, made once.

use std::ops::{Deref, DerefMut};

use crate::budget::{Budget, Exhausted, Reservation, Resource};

/// The capacity a growing list starts with.
const FIRST_ROOM: usize = 16;

/// A list whose capacity is reserved of a budget before it is allocated
/// or grows, and given back when the list is dropped.
///
/// # Examples
///
/// A list that grows within its budget and is refused past it, as it was:
///
/// ```
/// use atomos_budget::{Budget, HeldVec, Limits, Resource};
///
/// let budget = Budget::new(Limits { bytes: 64, work: 0 });
/// let mut list: HeldVec<u32> = HeldVec::new(&budget);
/// for item in 0..16 {
///     list.push(item)?;
/// }
/// assert_eq!(budget.drawn(Resource::Bytes), 64);
/// assert!(list.push(16).is_err());
/// assert_eq!(list.len(), 16);
/// drop(list);
/// assert_eq!(budget.drawn(Resource::Bytes), 0);
/// # Ok::<(), atomos_budget::Exhausted>(())
/// ```
#[derive(Debug)]
pub struct HeldVec<T> {
    items: Vec<T>,
    /// The bytes held; none for a list of bytes on their own, which
    /// belong to their caller and no document's budget holds.
    reservation: Option<Reservation>,
}

impl<T> HeldVec<T> {
    /// An empty list drawing on `budget`.
    #[must_use]
    pub fn new(budget: &Budget) -> Self {
        Self::on(budget.nothing())
    }

    /// An empty list whose growth `reservation` holds, beside what it
    /// holds already: the parts of one value held as one.
    #[must_use]
    pub fn on(reservation: Reservation) -> Self {
        Self {
            items: Vec::new(),
            reservation: Some(reservation),
        }
    }

    /// An empty list no budget holds: what is read from bytes on their
    /// own, which belong to their caller.
    #[must_use]
    pub fn unheld() -> Self {
        Self {
            items: Vec::new(),
            reservation: None,
        }
    }

    /// An empty list with room for `capacity` items, reserved of `budget`
    /// first, or of no budget for bytes on their own.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the room.
    pub fn with_capacity(budget: Option<&Budget>, capacity: usize) -> Result<Self, Exhausted> {
        let mut list = budget.map_or_else(Self::unheld, Self::new);
        list.make_room(capacity)?;
        Ok(list)
    }

    /// Makes room for `more` items beyond the length, reserving the
    /// capacity it adds first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses, or when the length and
    /// `more` together pass what a `u64` of bytes counts; the list is as
    /// it was.
    pub fn make_room(&mut self, more: usize) -> Result<(), Exhausted> {
        let needed = self
            .items
            .len()
            .checked_add(more)
            .ok_or_else(|| self.beyond())?;
        let added = needed.saturating_sub(self.items.capacity());
        if added == 0 {
            return Ok(());
        }
        let bytes = bytes_of(added, size_of::<T>()).ok_or_else(|| self.beyond())?;
        self.hold(bytes)?;
        self.items.reserve_exact(needed - self.items.len());
        Ok(())
    }

    /// Appends `item`, doubling the capacity first where it is full.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the larger capacity; the list
    /// is left as it was.
    pub fn push(&mut self, item: T) -> Result<(), Exhausted> {
        if self.items.len() == self.items.capacity() {
            self.make_room(self.items.capacity().max(FIRST_ROOM))?;
        }
        self.items.push(item);
        Ok(())
    }

    /// Appends each of `items`, as [`Self::push`] does.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses; the items before stay.
    pub fn extend(&mut self, items: impl IntoIterator<Item = T>) -> Result<(), Exhausted> {
        for item in items {
            self.push(item)?;
        }
        Ok(())
    }

    /// Holds `bytes` more, for what the items own beyond themselves.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub fn hold(&mut self, bytes: u64) -> Result<(), Exhausted> {
        self.reservation
            .as_mut()
            .map_or(Ok(()), |reservation| reservation.grow(bytes))
    }

    /// Removes every item; the capacity stays, held.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Shortens the list to `length` items; the capacity stays, held.
    pub fn truncate(&mut self, length: usize) {
        self.items.truncate(length);
    }

    /// Removes the item at `index`, which is in the list.
    pub fn remove(&mut self, index: usize) -> T {
        self.items.remove(index)
    }

    /// Keeps the items `keep` takes, in their order.
    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.items.retain(keep);
    }

    /// Keeps the first of each run of items `same` takes for one.
    pub fn dedup_by(&mut self, same: impl FnMut(&mut T, &mut T) -> bool) {
        self.items.dedup_by(same);
    }

    /// The bytes the list holds of its budget: its capacity's and what
    /// [`Self::hold`] added.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.reservation.as_ref().map_or(0, Reservation::bytes)
    }

    /// The items, and the reservation that holds them where a budget does.
    #[must_use]
    pub fn into_parts(self) -> (Vec<T>, Option<Reservation>) {
        (self.items, self.reservation)
    }

    /// Lets `write` append to the list as a vector, with room for `room`
    /// more items held first, and holds whatever capacity it took beyond
    /// that afterwards: what a writer outside the budget's reach -- a
    /// decryption -- fills, the room it asked for counted before and every
    /// byte it took counted after.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the room before `write` runs
    /// (the list is as it was), or what it took beyond it (the list is
    /// then emptied).
    pub fn writing<R>(
        &mut self,
        room: usize,
        write: impl FnOnce(&mut Vec<T>) -> R,
    ) -> Result<R, Exhausted> {
        self.make_room(room)?;
        let held = self.items.capacity();
        let written = write(&mut self.items);
        let after = self.items.capacity();
        if after > held {
            let beyond = bytes_of(after - held, size_of::<T>()).ok_or_else(|| self.beyond());
            if let Err(exhausted) = beyond.and_then(|bytes| self.hold(bytes)) {
                self.items.clear();
                return Err(exhausted);
            }
        }
        Ok(written)
    }

    /// The refusal of a size no `u64` of bytes counts.
    fn beyond(&self) -> Exhausted {
        Exhausted {
            resource: Resource::Bytes,
            asked: u64::MAX,
            available: self.reservation.as_ref().map_or(0, Reservation::available),
        }
    }
}

impl<T: Clone> HeldVec<T> {
    /// `length` copies of `value`, their bytes reserved of `budget` first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub fn filled(budget: &Budget, length: usize, value: T) -> Result<Self, Exhausted> {
        let mut list = Self::new(budget);
        list.resize(length, value)?;
        Ok(list)
    }

    /// Sets the length to `length`, filling new items with `value`, after
    /// reserving the capacity it adds.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses; the list is as it was.
    pub fn resize(&mut self, length: usize, value: T) -> Result<(), Exhausted> {
        self.make_room(length.saturating_sub(self.items.len()))?;
        self.items.resize(length, value);
        Ok(())
    }

    /// Appends the items of `more`, reserving the room first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses; the list is as it was.
    pub fn extend_from_slice(&mut self, more: &[T]) -> Result<(), Exhausted> {
        self.make_room(more.len())?;
        self.items.extend_from_slice(more);
        Ok(())
    }

    /// A copy of the list, its bytes reserved of `budget` first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub fn copied(&self, budget: &Budget) -> Result<Self, Exhausted> {
        let mut copy = Self::new(budget);
        copy.extend_from_slice(&self.items)?;
        Ok(copy)
    }
}

impl<T: Ord> HeldVec<T> {
    /// Sorts the items and keeps one of each.
    pub fn sort_and_dedup(&mut self) {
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

/// The bytes of `count` items of `size` bytes each, if a `u64` counts
/// them.
#[must_use]
pub fn bytes_of(count: usize, size: usize) -> Option<u64> {
    u64::try_from(count)
        .ok()?
        .checked_mul(u64::try_from(size).ok()?)
}

#[cfg(test)]
mod tests {
    use super::{HeldVec, bytes_of};
    use crate::budget::{Budget, Limits, Resource};

    /// Verifies: REQ-PDF-5, REQ-PDF-17. Technique: boundary value analysis
    /// (a budget of exactly the first capacity, and one item past it).
    /// Oracle: specification (the bytes are reserved before the list grows,
    /// a refusal leaves the list as it was, and dropping it gives every
    /// byte back).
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
        assert_eq!(list.bytes(), 16 * 8);
        assert!(list.push(16).is_err());
        assert!(list.extend([16, 17]).is_err());
        assert!(list.extend_from_slice(&[16]).is_err());
        assert!(list.resize(17, 0).is_err());
        assert_eq!(list.len(), 16);
        assert!(list.hold(1).is_err());
        assert!(list.copied(&budget).is_err());
        drop(list);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-PDF-5. Technique: boundary value analysis (room for
    /// exactly the capacity asked, and a byte less; and no budget). Oracle:
    /// specification (the room is reserved before it is allocated, and
    /// pushes within it ask for no more; refused, there is no list; bytes
    /// on their own are held of no budget).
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
        assert!(unheld.hold(u64::MAX).is_ok());
        assert_eq!((&*unheld, unheld.bytes()), (&[1][..], 0));
        assert!(unheld.into_parts().1.is_none());
    }

    /// Verifies: REQ-PDF-17. Technique: boundary value analysis (a length
    /// and a size whose bytes pass `u64::MAX`). Oracle: specification (a
    /// size past what a `u64` counts is a refusal naming `u64::MAX`, not a
    /// wrap; the list is as it was).
    #[test]
    fn a_size_past_what_a_u64_counts_is_refused() {
        let budget = Budget::new(Limits::UNLIMITED);
        assert_eq!(bytes_of(usize::MAX, 16), None);
        assert_eq!(bytes_of(3, 5), Some(15));
        let mut list: HeldVec<u64> = HeldVec::new(&budget);
        assert!(matches!(
            list.make_room(usize::MAX),
            Err(exhausted) if exhausted.asked == u64::MAX && exhausted.resource == Resource::Bytes
        ));
        list.push(1).expect("one item fits");
        assert!(list.make_room(usize::MAX).is_err());
        assert_eq!((&*list, budget.drawn(Resource::Bytes)), (&[1][..], 16 * 8));
        let mut unheld: HeldVec<u64> = HeldVec::unheld();
        assert!(matches!(
            unheld.make_room(usize::MAX),
            Err(exhausted) if exhausted.available == 0
        ));
    }

    /// Verifies: REQ-PDF-5. Technique: equivalence partitioning (each way a
    /// list shrinks or is reordered). Oracle: invariant (the capacity's
    /// bytes stay held; the items are those `Vec`'s own methods leave).
    #[test]
    fn a_list_shrinks_and_reorders_as_a_vec_and_keeps_its_room() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut list = HeldVec::filled(&budget, 3, 7_u8).expect("unlimited");
        list.extend([3, 1, 3, 2, 1]).expect("unlimited");
        let held = budget.drawn(Resource::Bytes);
        assert_eq!(list.remove(0), 7);
        list.retain(|item| *item != 2);
        list.dedup_by(|later, earlier| later == earlier);
        assert_eq!(&*list, &[7, 3, 1, 3, 1]);
        list.sort_and_dedup();
        assert_eq!(&*list, &[1, 3, 7]);
        list.truncate(1);
        list[0] = 9;
        assert_eq!(&*list, &[9]);
        list.clear();
        assert!(list.is_empty());
        assert_eq!(budget.drawn(Resource::Bytes), held);
        let copy = HeldVec::filled(&budget, 2, 5_u8)
            .and_then(|list| list.copied(&budget))
            .expect("unlimited");
        let (items, reservation) = copy.into_parts();
        assert_eq!(
            (items, reservation.map(|held| held.bytes())),
            (vec![5, 5], Some(2))
        );
    }

    /// Verifies: REQ-PDF-17. Technique: boundary value analysis (room
    /// asked within the capacity, and one item past it). Oracle:
    /// invariant (room the list has costs nothing more; room past it is
    /// reserved before it is made).
    #[test]
    fn room_within_the_capacity_reserves_nothing_more() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut list = HeldVec::<u32>::with_capacity(Some(&budget), 4).expect("unlimited");
        let held = budget.drawn(Resource::Bytes);
        assert_eq!(held, 16);
        list.push(1).expect("unlimited");
        list.make_room(3).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Bytes), held);
        list.make_room(4).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Bytes), 20);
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
}
